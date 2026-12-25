//! Linux poll(2) readiness for the current single-task descriptor model.

use super::fd_table;
use crate::process::Awaited;

pub(super) const POLLIN: u16 = 0x001;
const POLLOUT: u16 = 0x004;
const POLLERR: u16 = 0x008;
const POLLHUP: u16 = 0x010;
const POLLNVAL: u16 = 0x020;

const POLLFD_SIZE: usize = 8;
/// The words in which a set of `select` has all descriptors.
const SET_WORDS: usize = fd_table::NOFILE_LIMIT / 64;
const PIPE_BUFFERED_COUNT_OFFSET: usize = fd_table::PIPE_COUNT_OFFSET;
const EVENTFD_COUNTER_OFFSET: usize = 0;

const ERRNO_EFAULT: i64 = -14;
const ERRNO_EINVAL: i64 = -22;

use crate::elf64::plan_query::kernel_user_range_writable;

use crate::storage::{kernel_user_eventfds, kernel_user_pipes};

#[inline]
fn pipes_pointer() -> *mut u8 {
    address!(kernel_user_pipes, *mut u8)
}

#[inline]
fn eventfds_pointer() -> *mut u8 {
    address!(kernel_user_eventfds, *mut u8)
}

fn user_range_is_writable(address: u64, length: u64) -> bool {
    kernel_user_range_writable(address, length) != 0
}

fn eventfd_counter(index: usize) -> u64 {
    let offset = index * fd_table::EVENTFD_SIZE + EVENTFD_COUNTER_OFFSET;
    let base = eventfds_pointer();
    // SAFETY: the eventfd index is masked to 0..EVENTFD_COUNT by the descriptor
    // encoding and the 8-byte counter is contained in the selected row.
    unsafe { core::ptr::read_unaligned(base.wrapping_add(offset).cast::<u64>()) }
}

fn pipe_state(index: usize) -> (u32, u32, u32) {
    let offset = index * fd_table::PIPE_SIZE;
    let base = pipes_pointer();
    // SAFETY: the pipe index is masked to 0..PIPE_COUNT by the descriptor
    // encoding; count, readers and writers are all inside the selected row.
    unsafe {
        let count = core::ptr::read_unaligned(
            base.wrapping_add(offset + PIPE_BUFFERED_COUNT_OFFSET).cast::<u32>(),
        );
        let readers = core::ptr::read_unaligned(
            base.wrapping_add(offset + fd_table::PIPE_READERS_OFFSET).cast::<u32>(),
        );
        let writers = core::ptr::read_unaligned(
            base.wrapping_add(offset + fd_table::PIPE_WRITERS_OFFSET).cast::<u32>(),
        );
        (count, readers, writers)
    }
}

/// Compute readiness from one descriptor and a snapshot of its backing state.
fn compute_revents(
    state: u32,
    events: u16,
    pipe_count: u32,
    pipe_readers: u32,
    pipe_writers: u32,
    eventfd_value: u64,
) -> u16 {
    if state == 0 {
        return POLLNVAL;
    }

    let kind = state & fd_table::FD_TYPE_MASK;
    if fd_table::is_terminal(kind) {
        let input = if super::terminal::readable() { POLLIN } else { 0 };
        return events & (POLLOUT | input);
    }
    if fd_table::device_index(kind).is_some() {
        return events & (POLLIN | POLLOUT);
    }

    if kind & fd_table::FD_EXT4_READ != 0 {
        return events & (POLLIN | POLLOUT);
    }

    if kind & fd_table::FD_EVENTFD != 0 {
        let mut ready = events & (POLLIN | POLLOUT);
        if eventfd_value == 0 {
            ready &= !POLLIN;
        }
        if eventfd_value >= u64::MAX - 1 {
            ready &= !POLLOUT;
        }
        return ready;
    }

    if kind & (u32::from(fd_table::FD_PIPE_READ) | u32::from(fd_table::FD_PIPE_WRITE)) != 0 {
        if kind & u32::from(fd_table::FD_PIPE_READ) != 0 {
            let mut ready = events & POLLIN;
            if pipe_count == 0 {
                ready = 0;
            }
            if pipe_writers == 0 {
                ready |= POLLHUP;
            }
            return ready;
        }

        let mut ready = events & POLLOUT;
        if pipe_count > fd_table::PIPE_CAPACITY - fd_table::PIPE_BUF {
            ready = 0;
        }
        if pipe_readers == 0 {
            ready |= POLLERR;
        }
        return ready;
    }

    if kind & fd_table::FD_EXT4_DIR != 0 {
        return events & (POLLIN | POLLOUT);
    }

    0
}

/// The state of one descriptor.

/// The state of the file that a descriptor state stands for.
pub(super) fn file_readiness(state: u32, events: u16) -> u16 {
    if state & fd_table::FD_EPOLL != 0 {
        return if super::epoll::is_ready(state) { events & POLLIN } else { 0 };
    }
    if state & fd_table::FD_SOCKET != 0 {
        return super::sockets::ready(state, events);
    }
    if let Some((way, [is_ready, is_wrong])) = super::event_files::sound_readiness(state) {
        const POLLRDNORM: u16 = 0x40;
        const POLLWRNORM: u16 = 0x100;
        let wanted = match way {
            super::sound::Way::Play => POLLOUT | POLLWRNORM,
            super::sound::Way::Record => POLLIN | POLLRDNORM,
        };
        let ready = if is_ready { events & wanted } else { 0 };
        return ready | if is_wrong { POLLERR } else { 0 };
    }
    if state & fd_table::FD_EVENT_FILE != 0 {
        // NVIDIA's driver calls its news urgent as well.
        const POLLPRI: u16 = 2;
        let answers = POLLIN | if super::event_files::driver_file(state).is_some() { POLLPRI } else { 0 };
        return if super::event_files::is_ready(state) { events & answers } else { 0 };
    }
    if let Some([reading, writing]) = super::named_pipes::ends(state) {
        let ready = |end: Option<u32>| end.map_or(0, |end| file_readiness(end, events));
        let hidden = if super::named_pipes::never_had_writers(state) { POLLHUP } else { 0 };
        return ready(reading) & !hidden | ready(writing);
    }
    let kind = state & fd_table::FD_TYPE_MASK;
    let index = fd_table::object_index(kind);
    let plain = state == 0 || fd_table::is_terminal(kind) || fd_table::device_index(kind).is_some();
    let pipe = u32::from(fd_table::FD_PIPE_READ) | u32::from(fd_table::FD_PIPE_WRITE);
    let (count, readers, writers) =
        if !plain && kind & pipe != 0 { pipe_state(index) } else { (0, 0, 0) };
    let value = if !plain && kind & fd_table::FD_EVENTFD != 0 { eventfd_counter(index) } else { 0 };
    compute_revents(state, events, count, readers, writers, value)
}

/// Whether waiting calls can go on, seen from outside of their processes.
#[cfg(target_os = "none")]
pub(crate) struct Look {
    /// What was found out about `epoll` instances: for threads without and with signals.
    instances: [super::epoll::Found; 2],
}

#[cfg(target_os = "none")]
impl Look {
    pub(crate) const fn new() -> Self {
        Self { instances: [super::epoll::Found::NOTHING; 2] }
    }

    pub(crate) fn is_due(&mut self, files: &[(u32, u16)], has_signals: bool) -> bool {
        files.iter().any(|&(file, events)| {
            if file & fd_table::FD_EPOLL != 0 {
                let [without, with] = &mut self.instances;
                let found = if has_signals { with } else { without };
                return super::epoll::is_ready_outside(file, has_signals, found);
            }
            if super::event_files::is_about_signals(file) {
                return has_signals;
            }
            // Zero stands for an unused place.
            file != 0 && file_readiness(file, events) != 0
        })
    }
}

/// The call in progress waits until this descriptor is ready, if it waits at all.
pub(super) fn await_file(fd: u64, events: u16) {
    let mut awaited = Awaited::NO_FILES;
    awaited.add(fd_table::kernel_user_fd_state_impl(u64::from(fd as u32)), events);
    #[cfg(target_os = "none")]
    crate::process::kernel::wait_only_for(awaited);
}

/// Make this system call again until a time limit in nanoseconds has passed.
/// Returns false when it has.
pub(super) fn wait(limit: Option<u64>) -> bool {
    #[cfg(target_os = "none")]
    if limit != Some(0) {
        let (_, hz, _) = super::clock_entry::clock_snapshot();
        let ticks = |limit| super::sleep::ticks_for_nanoseconds(limit, hz);
        return crate::process::kernel::wait_for(limit.map(ticks));
    }
    let _ = limit;
    false
}

/// Block other signals during this call.
pub(super) fn use_mask(address: u64, size: u64) -> Result<(), i64> {
    #[cfg(target_os = "none")]
    return super::signal_state::use_mask(address, size);
    #[cfg(not(target_os = "none"))]
    {
        let _ = (address, size);
        Ok(())
    }
}

/// Read a time limit made of seconds and a fraction of `unit` nanoseconds.
pub(super) fn time_limit(address: u64, unit: u64) -> Result<Option<u64>, i64> {
    const SECOND: u64 = 1_000_000_000;
    if address == 0 {
        return Ok(None);
    }
    if super::plan_query::kernel_user_range_readable(address, 16) == 0 {
        return Err(ERRNO_EFAULT);
    }
    // SAFETY: both words were just checked; they may be unaligned.
    let [seconds, fraction] = unsafe { (address as *const [i64; 2]).read_unaligned() };
    if seconds < 0 || fraction < 0 || fraction as u64 >= SECOND / unit {
        return Err(ERRNO_EINVAL);
    }
    // Nobody waits for more than thirty years.
    Ok(Some((seconds as u64).min(SECOND) * SECOND + fraction as u64 * unit))
}

/// Linux poll(fds, nfds, timeout) with a timeout in milliseconds.
pub extern "sysv64" fn kernel_user_poll(fds: u64, nfds: u64, timeout: i32) -> i64 {
    poll(fds, nfds, u64::try_from(timeout).ok().map(|limit| limit * 1_000_000))
}

/// `ppoll`.
pub(super) fn ppoll(frame: &super::IrqFrame) -> i64 {
    match time_limit(frame.rdx, 1).and_then(|limit| {
        use_mask(frame.r10, frame.r8)?;
        Ok(limit)
    }) {
        Ok(limit) => poll(frame.rdi, frame.rsi, limit),
        Err(error) => error,
    }
}

fn poll(fds: u64, nfds: u64, limit: Option<u64>) -> i64 {
    if nfds > super::rlimit::descriptors() {
        return ERRNO_EINVAL;
    }
    let length = nfds * POLLFD_SIZE as u64;
    if nfds != 0 && !user_range_is_writable(fds, length) {
        return ERRNO_EFAULT;
    }

    let mut ready_count = 0i64;
    let mut awaited = Awaited::NO_FILES;
    for index in 0..nfds as usize {
        let entry = (fds as *mut u8).wrapping_add(index * POLLFD_SIZE);
        // SAFETY: the range validator accepted all nfds * 8 bytes; these
        // unaligned fields are fully contained within the current pollfd.
        let (fd, events) = unsafe {
            (entry.cast::<i32>().read_unaligned(), entry.wrapping_add(4).cast::<u16>().read_unaligned())
        };
        let state = if fd < 0 { 0 } else { fd_table::kernel_user_fd_state_impl(fd as u64) };
        let revents = if fd < 0 { 0 } else { file_readiness(state, events) };
        if state != 0 && ready_count == 0 {
            awaited.add(state, events);
        }
        // SAFETY: revents is the 2-byte field at offset six in the validated row.
        unsafe { entry.wrapping_add(6).cast::<u16>().write_unaligned(revents) };
        ready_count += i64::from(revents != 0);
        if revents != 0 {
            super::event_files::was_reported(state);
        }
    }
    if ready_count == 0 && wait(limit) {
        #[cfg(target_os = "none")]
        crate::process::kernel::wait_only_for(awaited);
    }
    ready_count
}

/// The three sets of `select`: what they ask for and which answers count.
const SETS: [(u16, u16); 3] = [
    (POLLIN, POLLIN | POLLHUP | POLLERR),
    (POLLOUT, POLLOUT | POLLERR),
    (0, 0), // Nothing here has exceptional conditions.
];

/// `select` and `pselect6`, whose time limits count fractions of `unit`
/// nanoseconds. Unlike Linux, they do not store the time that was left.
pub(super) fn select(frame: &super::IrqFrame, unit: u64) -> i64 {
    let limit = match time_limit(frame.r8, unit) {
        Ok(limit) => limit,
        Err(error) => return error,
    };
    let count = frame.rdi as i32;
    if count < 0 {
        return ERRNO_EINVAL;
    }
    if frame.rax == super::nr::PSELECT6 && frame.r9 != 0 {
        if super::plan_query::kernel_user_range_readable(frame.r9, 16) == 0 {
            return ERRNO_EFAULT;
        }
        // SAFETY: just checked: the address and the size of the signal mask.
        let [mask, size] = unsafe { (frame.r9 as *const [u64; 2]).read_unaligned() };
        if let Err(error) = use_mask(mask, size) {
            return error;
        }
    }
    let count = (count as usize).min(fd_table::NOFILE_LIMIT);
    let sets = [frame.rsi, frame.rdx, frame.r10];
    let mut words = [[0u64; SET_WORDS]; 3];
    let used = count.div_ceil(64);
    for (set, words) in sets.iter().zip(&mut words) {
        if *set == 0 || used == 0 {
            continue;
        }
        if !user_range_is_writable(*set, used as u64 * 8) {
            return ERRNO_EFAULT;
        }
        for (index, word) in words.iter_mut().take(used).enumerate() {
            // SAFETY: inside the range that was just checked.
            *word = unsafe { ((*set + index as u64 * 8) as *const u64).read_unaligned() };
        }
    }
    let look = |fd, events| {
        let state = fd_table::kernel_user_fd_state_impl(fd as u64);
        let found = file_readiness(state, events);
        if found & events != 0 {
            super::event_files::was_reported(state);
        }
        found
    };
    let ready = match select_ready(&mut words, count, look) {
        Ok(ready) => ready,
        Err(error) => return error,
    };
    if ready == 0 && wait(limit) {
        return 0; // The sets still hold the question.
    }
    for (set, words) in sets.iter().zip(&words) {
        for (index, word) in words.iter().take(if *set == 0 { 0 } else { used }).enumerate() {
            // SAFETY: checked above.
            unsafe { ((*set + index as u64 * 8) as *mut u64).write_unaligned(*word) };
        }
    }
    ready
}

/// Leave only the ready descriptors in the sets and count them.
fn select_ready(
    sets: &mut [[u64; SET_WORDS]; 3], count: usize, readiness: impl Fn(i32, u16) -> u16,
) -> Result<i64, i64> {
    const ERRNO_EBADF: i64 = -9;
    let mut ready = 0;
    for (words, (events, answers)) in sets.iter_mut().zip(SETS) {
        for (index, word) in words.iter_mut().enumerate() {
            let mut asked = core::mem::take(word);
            while asked != 0 {
                let bit = asked.trailing_zeros() as usize;
                asked &= asked - 1;
                let fd = index * 64 + bit;
                if fd >= count {
                    break;
                }
                let found = readiness(fd as i32, events);
                if found & POLLNVAL != 0 {
                    return Err(ERRNO_EBADF);
                }
                if found & answers != 0 {
                    *word |= 1 << bit;
                    ready += 1;
                }
            }
        }
    }
    Ok(ready)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invalid_console_and_ext4_descriptors_report_linux_readiness() {
        assert_eq!(compute_revents(0, POLLIN | POLLOUT, 0, 0, 0, 0), POLLNVAL);
        assert_eq!(
            compute_revents(
                u32::from(fd_table::FD_CONSOLE) | 0x80,
                POLLIN | POLLOUT,
                0,
                0,
                0,
                0,
            ),
            POLLOUT,
        );
        assert_eq!(
            compute_revents(fd_table::FD_EXT4_READ | 2, POLLIN | POLLOUT | POLLHUP, 0, 0, 0, 0),
            POLLIN | POLLOUT,
        );
        assert_eq!(
            compute_revents(fd_table::FD_EXT4_DIR | 3, POLLIN | POLLOUT, 0, 0, 0, 0),
            POLLIN | POLLOUT,
        );
    }

    #[test]
    fn eventfd_readiness_tracks_empty_and_saturated_counters() {
        let state = fd_table::FD_EVENTFD | 5;
        assert_eq!(
            compute_revents(state, POLLIN | POLLOUT, 0, 0, 0, 0),
            POLLOUT,
        );
        assert_eq!(
            compute_revents(state, POLLIN | POLLOUT, 0, 0, 0, 1),
            POLLIN | POLLOUT,
        );
        assert_eq!(
            compute_revents(state, POLLIN | POLLOUT, 0, 0, 0, u64::MAX - 2),
            POLLIN | POLLOUT,
        );
        assert_eq!(
            compute_revents(state, POLLIN | POLLOUT, 0, 0, 0, u64::MAX - 1),
            POLLIN,
        );
    }

    #[test]
    fn pipe_readiness_tracks_buffered_data_and_peer_lifecycle() {
        let read_end = fd_table::FD_PIPE_READ | 5;
        assert_eq!(
            compute_revents(read_end, POLLIN | POLLOUT, 3, 1, 0, 0),
            POLLIN | POLLHUP,
        );
        assert_eq!(
            compute_revents(read_end, POLLIN, 0, 1, 1, 0),
            0,
        );
        assert_eq!(
            compute_revents(read_end, POLLIN, 0, 1, 0, 0),
            POLLHUP,
        );

        let write_end = fd_table::FD_PIPE_WRITE | 5;
        assert_eq!(
            compute_revents(write_end, POLLIN | POLLOUT, 61440, 0, 1, 0),
            POLLOUT | POLLERR,
        );
        assert_eq!(
            compute_revents(write_end, POLLOUT, 61441, 1, 1, 0),
            0,
        );
        assert_eq!(
            compute_revents(write_end, POLLOUT, 0, 1, 1, 0),
            POLLOUT,
        );
    }

    #[test]
    fn select_keeps_only_ready_descriptors() {
        let mut sets = [[0u64; SET_WORDS]; 3];
        sets[0][0] = 0b1011;
        sets[1][1] = 1;
        sets[2][0] = 1;
        let answer = |fd: i32, events: u16| match fd {
            0 => 0,
            1 => POLLHUP,
            64 => events & POLLOUT,
            _ => POLLNVAL,
        };
        // Descriptor 3 is closed.
        assert_eq!(select_ready(&mut sets.clone(), 65, answer), Err(-9));
        sets[0][0] = 0b11;
        assert_eq!(select_ready(&mut sets, 65, answer), Ok(2));
        assert_eq!((sets[0][0], sets[1][1], sets[2][0]), (0b10, 1, 0));
    }
}
