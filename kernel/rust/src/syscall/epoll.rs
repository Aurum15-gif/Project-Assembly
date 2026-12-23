//! Linux `epoll`: a set of descriptors that a program asks about at once.
//!
//! A watch belongs to an open file, not to a descriptor number, and ends when
//! the last descriptor of the file is closed. Instances may watch each other.
//! Readiness is looked up when a program asks. Files count what happens to
//! them, so that an edge-triggered watch also notices data that arrived after
//! the old data was read.

use super::fd_table::{self, FD_CONSOLE, FD_EPOLL, FD_EVENTFD, FD_PIPE_READ, FD_PIPE_WRITE, FD_TYPE_MASK};

const INSTANCES: usize = 32;
const WATCHES: usize = 512;

const POLLIN: u16 = 0x001;
/// Errors and hang-ups are always reported.
const ALWAYS: u32 = 0x018;
const EXCLUSIVE: u32 = 1 << 28;
const ONE_SHOT: u32 = 1 << 30;
const EDGE: u32 = 1 << 31;
/// What is left of a one-shot watch after its report.
const MODES: u32 = 0xf << 28;

const ENOENT: i64 = -2;
const EBADF: i64 = -9;
const EFAULT: i64 = -14;
const EEXIST: i64 = -17;
const EINVAL: i64 = -22;
const ENFILE: i64 = -23;
const EMFILE: i64 = -24;
const ENOSPC: i64 = -28;
const ELOOP: i64 = -40;

#[derive(Clone, Copy)]
struct Watch {
    /// One more than the number of the instance, or zero if this is free.
    owner: u8,
    /// What the last look found, and how much had happened by then.
    last: u16,
    seen: u32,
    events: u32,
    /// The file and the descriptor number it was added with.
    file: u32,
    fd: u32,
    data: u64,
}

/// The files that instances watch.
trait Files {
    fn ready(&self, file: u32, events: u16) -> u16;
    fn activity(&self, file: u32) -> u32;
}

struct Epolls {
    /// How many descriptors each instance has, and where its next look starts.
    users: [u32; INSTANCES],
    next: [usize; INSTANCES],
    watches: [Watch; WATCHES],
}

const fn is_instance(file: u32) -> bool {
    file & FD_EPOLL != 0
}

const fn bit(instance: usize) -> u32 {
    1 << (instance % INSTANCES)
}

impl Watch {
    const FREE: Self = Self { owner: 0, last: 0, seen: 0, events: 0, file: 0, fd: 0, data: 0 };

    fn belongs_to(&self, instances: u32) -> bool {
        self.owner != 0 && instances & bit(usize::from(self.owner) - 1) != 0
    }
}

impl Epolls {
    const NEW: Self =
        Self { users: [0; INSTANCES], next: [0; INSTANCES], watches: [Watch::FREE; WATCHES] };

    /// This instance and all that it watches, directly or not.
    fn reached(&self, instance: usize) -> u32 {
        let mut found = bit(instance);
        loop {
            let before = found;
            for watch in &self.watches {
                if watch.belongs_to(found) && is_instance(watch.file) {
                    found |= bit(fd_table::object_index(watch.file));
                }
            }
            if found == before {
                return found;
            }
        }
    }

    fn activity(&self, file: u32, files: &impl Files) -> u32 {
        if !is_instance(file) {
            return files.activity(file);
        }
        let instances = self.reached(fd_table::object_index(file));
        self.watches.iter()
            .filter(|watch| watch.belongs_to(instances) && !is_instance(watch.file))
            .fold(0, |sum, watch| sum.wrapping_add(files.activity(watch.file)))
    }

    /// What this watch reports, given the instances that have a report, and
    /// what it found.
    fn look(&self, watch: &Watch, instances: u32, files: &impl Files) -> (u16, u16) {
        let asked = watch.events as u16;
        let found = if asked == 0 {
            0
        } else if !is_instance(watch.file) {
            files.ready(watch.file, asked) & asked
        } else if instances & bit(fd_table::object_index(watch.file)) != 0 {
            POLLIN & asked
        } else {
            0
        };
        let old = watch.events & EDGE != 0
            && found & !watch.last == 0
            && self.activity(watch.file, files) == watch.seen;
        (if old { 0 } else { found }, found)
    }

    /// The instances with something to report.
    fn ready(&self, files: &impl Files) -> u32 {
        let mut ready = 0;
        loop {
            let before = ready;
            for watch in self.watches.iter().filter(|watch| watch.owner != 0) {
                // Skip the instances that are known already.
                if !watch.belongs_to(ready) && self.look(watch, ready, files).0 != 0 {
                    ready |= bit(usize::from(watch.owner) - 1);
                }
            }
            if ready == before {
                return ready;
            }
        }
    }

    /// Hand up to `limit` reports to `store`, which returns false when the
    /// program's memory is not writable. That report is then kept.
    fn collect(
        &mut self, instance: usize, limit: usize, files: &impl Files,
        mut store: impl FnMut(usize, u32, u64) -> bool,
    ) -> Result<usize, usize> {
        let ready = self.ready(files);
        let first = self.next.get(instance).copied().unwrap_or(0);
        let mut count = 0;
        for index in (first..WATCHES).chain(0..first) {
            let Some(mut watch) = self.watches.get(index).copied() else { break };
            if !watch.belongs_to(bit(instance)) {
                continue;
            }
            let (report, found) = self.look(&watch, ready, files);
            if found == 0 {
                watch.last = 0;
            } else if report != 0 {
                if count == limit {
                    // The others come first the next time.
                    if let Some(next) = self.next.get_mut(instance) {
                        *next = index;
                    }
                    break;
                }
                if !store(count, u32::from(report), watch.data) {
                    return Err(count);
                }
                count += 1;
                watch.last = found;
                watch.seen = self.activity(watch.file, files);
                if watch.events & ONE_SHOT != 0 {
                    watch.events &= MODES;
                }
            }
            if let Some(slot) = self.watches.get_mut(index) {
                *slot = watch;
            }
        }
        Ok(count)
    }

    /// `epoll_ctl` after its descriptors were checked.
    fn control(
        &mut self, instance: usize, operation: u32, file: u32, fd: u32, events: u32, data: u64,
    ) -> Result<(), i64> {
        const ADD: u32 = 1;
        const DELETE: u32 = 2;
        const MODIFY: u32 = 3;
        let own = bit(instance);
        if is_instance(file) && fd_table::object_index(file) == instance {
            return Err(EINVAL);
        }
        if operation != DELETE && events & EXCLUSIVE != 0 && (operation == MODIFY || is_instance(file)) {
            return Err(EINVAL);
        }
        let known = self.watches.iter()
            .position(|watch| watch.belongs_to(own) && watch.file == file && watch.fd == fd);
        let new = Watch { owner: instance as u8 + 1, events: events | ALWAYS, file, fd, data, ..Watch::FREE };
        let (index, value) = match (operation, known) {
            (ADD, Some(_)) => return Err(EEXIST),
            (ADD, None) => {
                if is_instance(file) && self.reached(fd_table::object_index(file)) & own != 0 {
                    return Err(ELOOP);
                }
                (self.watches.iter().position(|watch| watch.owner == 0).ok_or(ENOSPC)?, new)
            }
            (DELETE, Some(index)) => (index, Watch::FREE),
            (MODIFY, Some(index)) => (index, new),
            (DELETE | MODIFY, None) => return Err(ENOENT),
            _ => return Err(EINVAL),
        };
        if let Some(slot) = self.watches.get_mut(index) {
            *slot = value;
        }
        Ok(())
    }

    /// The last descriptor of a file was closed.
    fn forget(&mut self, file: u32) {
        for watch in &mut self.watches {
            if watch.owner != 0 && watch.file == file {
                *watch = Watch::FREE;
            }
        }
    }

    fn release(&mut self, instance: usize) {
        let Some(users) = self.users.get_mut(instance) else { return };
        *users = users.saturating_sub(1);
        if *users != 0 {
            return;
        }
        for watch in &mut self.watches {
            if watch.belongs_to(bit(instance)) {
                *watch = Watch::FREE;
            }
        }
        if let Some(next) = self.next.get_mut(instance) {
            *next = 0;
        }
        self.forget(FD_EPOLL | FD_EVENTFD | fd_table::object_bits(instance));
    }
}

static mut EPOLLS: Epolls = Epolls::NEW;

fn epolls() -> &'static mut Epolls {
    // SAFETY: system calls run one at a time, and no caller keeps this
    // reference while it calls something that takes another one.
    unsafe { &mut *core::ptr::addr_of_mut!(EPOLLS) }
}

/// How often each file changed: what was written to and read from each pipe,
/// what happened to each event counter, and the input of the terminal.
struct Activity {
    written: [u32; fd_table::PIPE_COUNT],
    read: [u32; fd_table::PIPE_COUNT],
    counters: [u32; fd_table::EVENTFD_COUNT],
    terminal: u32,
}

static mut ACTIVITY: Activity = Activity {
    written: [0; fd_table::PIPE_COUNT],
    read: [0; fd_table::PIPE_COUNT],
    counters: [0; fd_table::EVENTFD_COUNT],
    terminal: 0,
};

/// The counter that the readers of a pipe look at if `readers`, else the one
/// for its writers. Other files have only one.
fn counter(state: u32, readers: bool) -> Option<&'static mut u32> {
    // SAFETY: as for `epolls`.
    let activity = unsafe { &mut *core::ptr::addr_of_mut!(ACTIVITY) };
    let index = fd_table::object_index(state);
    if fd_table::is_terminal(state) {
        Some(&mut activity.terminal)
    } else if state & FD_EVENTFD != 0 {
        activity.counters.get_mut(index)
    } else if readers {
        activity.written.get_mut(index)
    } else {
        activity.read.get_mut(index)
    }
}

/// Something was read or written through a descriptor with this state.
pub(super) fn note(state: u32) {
    if let Some(count) = counter(state, state & FD_PIPE_WRITE != 0) {
        *count = count.wrapping_add(1);
    }
}

struct Open;

impl Files for Open {
    fn ready(&self, file: u32, events: u16) -> u16 {
        super::poll::file_readiness(file, events)
    }

    fn activity(&self, file: u32) -> u32 {
        if file & fd_table::FD_SOCKET != 0 {
            return super::sockets::activity(file);
        }
        if file & fd_table::FD_EVENT_FILE != 0 {
            return super::event_files::activity(file);
        }
        counter(file, file & FD_PIPE_READ != 0).map_or(0, |count| *count)
    }
}

/// The files as the kernel sees them when it looks at a waiting thread. Which signals
/// a `signalfd` would tell is known only while the thread runs. So this only says
/// whether there are any, and the thread looks itself.
struct FromOutside(bool);

impl Files for FromOutside {
    fn ready(&self, file: u32, events: u16) -> u16 {
        if super::event_files::is_about_signals(file) {
            if self.0 { events } else { 0 }
        } else {
            Open.ready(file, events)
        }
    }

    fn activity(&self, file: u32) -> u32 {
        Open.activity(file)
    }
}

/// The instances for which `epoll_wait` may return something, one bit for each.
pub(super) fn ready_instances(has_signals: bool) -> u32 {
    epolls().ready(&FromOutside(has_signals))
}

pub(super) fn is_among(state: u32, instances: u32) -> bool {
    instances & bit(fd_table::object_index(state)) != 0
}

/// Whether `epoll_wait` would return something.
pub(super) fn is_ready(state: u32) -> bool {
    is_among(state, epolls().ready(&Open))
}

pub(super) fn acquire(state: u32) {
    if let Some(users) = epolls().users.get_mut(fd_table::object_index(state)) {
        *users += 1;
    }
}

pub(super) fn release(state: u32) {
    epolls().release(fd_table::object_index(state));
}

/// Nobody has this file open any more.
pub(super) fn forget(state: u32) {
    epolls().forget(state & FD_TYPE_MASK);
}

/// The file behind a descriptor, or nothing if it cannot be waited for.
fn watchable(state: u32) -> Option<u32> {
    if fd_table::is_terminal(state) {
        return Some(u32::from(FD_CONSOLE));
    }
    let waits = FD_EVENTFD | FD_PIPE_READ | FD_PIPE_WRITE;
    let other = state & fd_table::FD_EXT4_READ != 0 || fd_table::device_index(state).is_some();
    (state & waits != 0 && !other).then_some(state & FD_TYPE_MASK)
}

fn open_file(fd: u64) -> Result<u32, i64> {
    match fd_table::kernel_user_fd_state_impl(u64::from(fd as u32)) {
        0 => Err(EBADF),
        state => Ok(state),
    }
}

/// `epoll_create1`.
pub(super) fn create(flags: u32) -> i64 {
    const O_CLOEXEC: u32 = 0x80000;
    if flags & !O_CLOEXEC != 0 {
        return EINVAL;
    }
    let fd = fd_table::kernel_user_fd_lowest_free_impl(0);
    if fd >= fd_table::NOFILE_LIMIT as u64 {
        return EMFILE;
    }
    let Some(instance) = epolls().users.iter().position(|&users| users == 0) else { return ENFILE };
    let state = FD_EPOLL | FD_EVENTFD | fd_table::object_bits(instance);
    acquire(state);
    fd_table::kernel_user_fd_store_impl(fd, state | if flags == 0 { 0 } else { !FD_TYPE_MASK & 0xff });
    fd as i64
}

/// `epoll_create`, whose size only has to be positive.
pub(super) fn create_sized(size: u64) -> i64 {
    if size as i32 <= 0 { EINVAL } else { create(0) }
}

/// The size of `struct epoll_event`, which is packed.
const EVENT: u64 = 12;

/// `epoll_ctl(epfd, operation, fd, event)`.
pub(super) fn control(epfd: u64, operation: u64, fd: u64, event: u64) -> i64 {
    const DELETE: u32 = 2;
    const EPERM: i64 = -1;
    let operation = operation as u32;
    let (mut events, mut data) = (0, 0);
    if operation != DELETE {
        if super::plan_query::kernel_user_range_readable(event, EVENT) == 0 {
            return EFAULT;
        }
        // SAFETY: the whole record was just checked; it may be unaligned.
        (events, data) = unsafe {
            ((event as *const u32).read_unaligned(), ((event + 4) as *const u64).read_unaligned())
        };
    }
    let checked = || {
        let epoll = open_file(epfd)?;
        let file = watchable(open_file(fd)?).ok_or(EPERM)?;
        if !is_instance(epoll) {
            return Err(EINVAL);
        }
        Ok((fd_table::object_index(epoll), file))
    };
    let result = checked().and_then(|(instance, file)| {
        epolls().control(instance, operation, file, fd as u32, events, data)
    });
    result.err().unwrap_or(0)
}

/// `epoll_wait`, `epoll_pwait` and `epoll_pwait2`.
pub(super) fn wait(frame: &super::IrqFrame) -> i64 {
    use super::{nr, poll};
    let checked = || {
        let limit = if frame.rax == nr::EPOLL_PWAIT2 {
            poll::time_limit(frame.r10, 1)?
        } else {
            u64::try_from(frame.r10 as i32).ok().map(|limit| limit * 1_000_000)
        };
        let count = frame.rdx as i32;
        if !(1..=i32::MAX / EVENT as i32).contains(&count) {
            return Err(EINVAL);
        }
        let epoll = open_file(frame.rdi)?;
        if !is_instance(epoll) {
            return Err(EINVAL);
        }
        if frame.rax != nr::EPOLL_WAIT {
            poll::use_mask(frame.r8, frame.r9)?;
        }
        Ok((limit, count as usize, fd_table::object_index(epoll)))
    };
    let (limit, count, instance) = match checked() {
        Ok(checked) => checked,
        Err(error) => return error,
    };
    let store = |index: usize, events: u32, data: u64| {
        let Some(address) = frame.rsi.checked_add(index as u64 * EVENT) else { return false };
        if super::plan_query::kernel_user_range_writable(address, EVENT) == 0 {
            return false;
        }
        // SAFETY: the whole record was just checked; it may be unaligned.
        unsafe {
            (address as *mut u32).write_unaligned(events);
            ((address + 4) as *mut u64).write_unaligned(data);
        }
        true
    };
    match epolls().collect(instance, count, &Open, store) {
        Err(0) => EFAULT,
        Ok(0) => {
            poll::await_file(frame.rdi, POLLIN);
            poll::wait(limit);
            0
        }
        Ok(count) | Err(count) => count as i64,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    const OUT: u32 = 4;
    const IN: u32 = 1;
    const ADD: u32 = 1;
    const DELETE: u32 = 2;
    const MODIFY: u32 = 3;

    /// Files 0 to 3: what is ready and how often it changed.
    #[derive(Default)]
    struct Mock([Cell<(u16, u32)>; 4]);

    impl Mock {
        fn set(&self, file: usize, ready: u32) {
            let (_, count) = self.0[file].get();
            self.0[file].set((ready as u16, count + 1));
        }
    }

    impl Files for Mock {
        fn ready(&self, file: u32, _events: u16) -> u16 {
            self.0[fd_table::object_index(file)].get().0
        }
        fn activity(&self, file: u32) -> u32 {
            self.0[fd_table::object_index(file)].get().1
        }
    }

    fn file(index: usize) -> u32 {
        FD_PIPE_READ | fd_table::object_bits(index)
    }

    fn instance(index: usize) -> u32 {
        FD_EPOLL | FD_EVENTFD | fd_table::object_bits(index)
    }

    fn new() -> Box<Epolls> {
        let mut epolls = Box::new(Epolls::NEW);
        epolls.users[..4].fill(1);
        epolls
    }

    fn look(epolls: &mut Epolls, instance: usize, limit: usize, files: &Mock) -> Vec<(u32, u64)> {
        let mut found = Vec::new();
        let count = epolls.collect(instance, limit, files, |index, events, data| {
            assert_eq!(index, found.len());
            found.push((events, data));
            true
        });
        assert_eq!(count, Ok(found.len()));
        found
    }

    #[test]
    fn a_level_is_reported_until_it_is_gone() {
        let (mut epolls, files) = (new(), Mock::default());
        epolls.control(0, ADD, file(1), 7, IN, 70).unwrap();
        assert_eq!(look(&mut epolls, 0, 8, &files), []);
        files.set(1, IN | OUT);
        assert_eq!(look(&mut epolls, 0, 8, &files), [(IN, 70)]);
        assert_eq!(look(&mut epolls, 0, 8, &files), [(IN, 70)]);
        // A hang-up needs no asking.
        files.set(1, 0x10);
        assert_eq!(look(&mut epolls, 0, 8, &files), [(0x10, 70)]);
        assert_eq!(look(&mut epolls, 1, 8, &files), []);
    }

    #[test]
    fn an_edge_is_reported_once_for_each_change() {
        let (mut epolls, files) = (new(), Mock::default());
        epolls.control(0, ADD, file(1), 7, IN | EDGE, 70).unwrap();
        files.set(1, IN);
        assert_eq!(look(&mut epolls, 0, 8, &files), [(IN, 70)]);
        assert_eq!(look(&mut epolls, 0, 8, &files), []);
        // It was read and written again before the next look.
        files.set(1, IN);
        assert_eq!(look(&mut epolls, 0, 8, &files), [(IN, 70)]);
        // The same without a count, but seen empty in between.
        files.0[1].set((0, 2));
        assert_eq!(look(&mut epolls, 0, 8, &files), []);
        files.0[1].set((IN as u16, 2));
        assert_eq!(look(&mut epolls, 0, 8, &files), [(IN, 70)]);
    }

    #[test]
    fn one_shot_watches_rest_until_they_are_changed() {
        let (mut epolls, files) = (new(), Mock::default());
        files.set(1, IN | 0x10);
        epolls.control(0, ADD, file(1), 7, IN | ONE_SHOT, 70).unwrap();
        assert_eq!(look(&mut epolls, 0, 8, &files), [(IN | 0x10, 70)]);
        assert_eq!(look(&mut epolls, 0, 8, &files), []);
        epolls.control(0, MODIFY, file(1), 7, IN | ONE_SHOT, 71).unwrap();
        assert_eq!(look(&mut epolls, 0, 8, &files), [(IN | 0x10, 71)]);
    }

    #[test]
    fn short_looks_take_turns() {
        let (mut epolls, files) = (new(), Mock::default());
        for index in 0..3 {
            files.set(index, IN);
            epolls.control(0, ADD, file(index), index as u32, IN, index as u64).unwrap();
        }
        let mut order = Vec::new();
        for _ in 0..3 {
            order.extend(look(&mut epolls, 0, 2, &files).iter().map(|&(_, data)| data));
        }
        assert_eq!(order, [0, 1, 2, 0, 1, 2]);
        // What could not be stored is reported again.
        assert_eq!(epolls.collect(0, 8, &files, |index, _, _| index < 2), Err(2));
    }

    #[test]
    fn instances_may_watch_each_other_but_not_in_a_circle() {
        let (mut epolls, files) = (new(), Mock::default());
        epolls.control(0, ADD, instance(1), 5, IN | EDGE, 1).unwrap();
        epolls.control(1, ADD, instance(2), 6, IN, 2).unwrap();
        epolls.control(2, ADD, file(3), 7, IN, 3).unwrap();
        assert_eq!(epolls.control(0, ADD, instance(0), 4, IN, 0), Err(EINVAL));
        assert_eq!(epolls.control(2, ADD, instance(0), 4, IN, 0), Err(ELOOP));
        assert_eq!(epolls.ready(&files), 0);
        files.set(3, IN);
        assert_eq!(epolls.ready(&files), 0b111);
        assert_eq!(look(&mut epolls, 0, 8, &files), [(IN, 1)]);
        assert_eq!(look(&mut epolls, 0, 8, &files), []);
        files.set(3, IN);
        assert_eq!(look(&mut epolls, 0, 8, &files), [(IN, 1)]);
        // The end of the instance in the middle ends both of its watches.
        epolls.release(1);
        assert_eq!(epolls.watches.iter().filter(|watch| watch.owner != 0).count(), 1);
    }

    #[test]
    fn a_watch_is_known_by_its_file_and_number() {
        let mut epolls = new();
        assert_eq!(epolls.control(0, DELETE, file(1), 7, 0, 0), Err(ENOENT));
        assert_eq!(epolls.control(0, MODIFY, file(1), 7, IN, 0), Err(ENOENT));
        assert_eq!(epolls.control(0, 9, file(1), 7, IN, 0), Err(EINVAL));
        epolls.control(0, ADD, file(1), 7, IN, 0).unwrap();
        assert_eq!(epolls.control(0, ADD, file(1), 7, IN, 0), Err(EEXIST));
        epolls.control(0, ADD, file(1), 8, IN, 0).unwrap();
        epolls.control(0, DELETE, file(1), 7, 0, 0).unwrap();
        epolls.forget(file(1));
        assert_eq!(epolls.control(0, DELETE, file(1), 8, 0, 0), Err(ENOENT));
        for fd in 0..WATCHES as u32 {
            epolls.control(0, ADD, file(1), fd, IN, 0).unwrap();
        }
        assert_eq!(epolls.control(0, ADD, file(2), 0, IN, 0), Err(ENOSPC));
    }

    #[test]
    fn regular_files_and_devices_cannot_be_watched() {
        assert_eq!(watchable(fd_table::FD_EXT4_READ | 5), None);
        assert_eq!(watchable(fd_table::FD_EXT4_DIR | 1), None);
        assert_eq!(watchable(fd_table::FD_DEVICE | 1), None);
        assert_eq!(watchable(fd_table::FD_CONSOLE_NONBLOCK | 0x80), Some(1));
        assert_eq!(watchable(file(9) | 0x80), Some(file(9)));
        assert_eq!(watchable(instance(2)), Some(instance(2)));
    }
}
