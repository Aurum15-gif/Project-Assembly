//! Linux poll(2) readiness for the current single-task descriptor model.

use super::fd_table;

const POLLIN: u16 = 0x001;
const POLLOUT: u16 = 0x004;
const POLLERR: u16 = 0x008;
const POLLHUP: u16 = 0x010;
const POLLNVAL: u16 = 0x020;

const POLLFD_SIZE: usize = 8;
const MAX_POLL_FDS: u64 = 1024;
const PIPE_BUFFERED_COUNT_OFFSET: usize = 4100;
const EVENTFD_COUNTER_OFFSET: usize = 0;

const ERRNO_EFAULT: i64 = -14;
const ERRNO_EINVAL: i64 = -22;

#[cfg(not(test))]
extern "sysv64" {
    fn kernel_user_range_writable(address: u64, length: u64) -> u32;
}

#[cfg(not(test))]
extern "C" {
    static mut kernel_user_pipes: [u8; fd_table::PIPE_COUNT * fd_table::PIPE_SIZE];
    static mut kernel_user_eventfds: [u8; fd_table::EVENTFD_COUNT * fd_table::EVENTFD_SIZE];
}

#[cfg(test)]
#[allow(non_upper_case_globals)]
static mut kernel_user_pipes: [u8; fd_table::PIPE_COUNT * fd_table::PIPE_SIZE] =
    [0; fd_table::PIPE_COUNT * fd_table::PIPE_SIZE];

#[cfg(test)]
#[allow(non_upper_case_globals)]
static mut kernel_user_eventfds: [u8; fd_table::EVENTFD_COUNT * fd_table::EVENTFD_SIZE] =
    [0; fd_table::EVENTFD_COUNT * fd_table::EVENTFD_SIZE];

#[cfg(target_os = "none")]
macro_rules! kernel_symbol_pointer {
    ($symbol:ident) => {{
        let address: u64;
        // SAFETY: RIP-relative LEA obtains a flat-image symbol address without
        // introducing a GOT relocation into the kernel text section.
        unsafe {
            core::arch::asm!(
                "lea {}, [rip + {}]",
                out(reg) address,
                sym $symbol,
                options(nomem, nostack, preserves_flags)
            );
        }
        address as *mut u8
    }};
}

#[cfg(target_os = "none")]
#[inline]
fn pipes_pointer() -> *mut u8 {
    kernel_symbol_pointer!(kernel_user_pipes)
}

#[cfg(not(target_os = "none"))]
#[inline]
fn pipes_pointer() -> *mut u8 {
    // SAFETY: the test/harness storage is a fixed-size descriptor array.
    unsafe { core::ptr::addr_of_mut!(kernel_user_pipes).cast::<u8>() }
}

#[cfg(target_os = "none")]
#[inline]
fn eventfds_pointer() -> *mut u8 {
    kernel_symbol_pointer!(kernel_user_eventfds)
}

#[cfg(not(target_os = "none"))]
#[inline]
fn eventfds_pointer() -> *mut u8 {
    // SAFETY: the test/harness storage is a fixed-size descriptor array.
    unsafe { core::ptr::addr_of_mut!(kernel_user_eventfds).cast::<u8>() }
}

#[cfg(test)]
fn user_range_is_writable(address: u64, length: u64) -> bool {
    address != 0 && length != 0
}

#[cfg(not(test))]
fn user_range_is_writable(address: u64, length: u64) -> bool {
    // SAFETY: this kernel validator checks the complete process mapping before
    // the handler reads or writes the user-provided pollfd array.
    unsafe { kernel_user_range_writable(address, length) != 0 }
}

fn eventfd_counter(index: usize) -> u64 {
    let offset = index * fd_table::EVENTFD_SIZE + EVENTFD_COUNTER_OFFSET;
    let base = eventfds_pointer();
    // SAFETY: the eventfd index is masked to 0..EVENTFD_COUNT by the descriptor
    // encoding and the 8-byte counter is contained in the selected row.
    unsafe { core::ptr::read_unaligned(base.wrapping_add(offset).cast::<u64>()) }
}

fn pipe_state(index: usize) -> (u32, u8, u8) {
    let offset = index * fd_table::PIPE_SIZE;
    let base = pipes_pointer();
    // SAFETY: the pipe index is masked to 0..PIPE_COUNT by the descriptor
    // encoding; count, readers and writers are all inside the selected row.
    unsafe {
        let count = core::ptr::read_unaligned(
            base.wrapping_add(offset + PIPE_BUFFERED_COUNT_OFFSET).cast::<u32>(),
        );
        let readers = core::ptr::read_unaligned(
            base.wrapping_add(offset + fd_table::PIPE_READERS_OFFSET),
        );
        let writers = core::ptr::read_unaligned(
            base.wrapping_add(offset + fd_table::PIPE_WRITERS_OFFSET),
        );
        (count, readers, writers)
    }
}

/// Compute readiness from one descriptor and a snapshot of its backing state.
fn compute_revents(
    state: u32,
    events: u16,
    pipe_count: u32,
    pipe_readers: u8,
    pipe_writers: u8,
    eventfd_value: u64,
) -> u16 {
    if state == 0 {
        return POLLNVAL;
    }

    let kind = state & 0x7f;
    if kind == u32::from(fd_table::FD_CONSOLE) {
        return events & POLLOUT;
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
        if pipe_count >= 4096 {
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

/// Linux poll(fds, nfds, timeout) for the current single-task descriptor model.
///
/// Timeouts are not waited: without another runnable task or an input device,
/// no additional readiness can arrive while this syscall is executing.
#[no_mangle]
pub extern "sysv64" fn kernel_user_poll(fds: u64, nfds: u64) -> i64 {
    if nfds > MAX_POLL_FDS {
        return ERRNO_EINVAL;
    }
    if nfds == 0 {
        return 0;
    }

    let Some(length) = nfds.checked_mul(POLLFD_SIZE as u64) else {
        return ERRNO_EINVAL;
    };
    if !user_range_is_writable(fds, length) {
        return ERRNO_EFAULT;
    }

    let mut ready_count = 0i64;
    let mut index = 0usize;
    let count = nfds as usize;
    while index < count {
        let entry = (fds as *mut u8).wrapping_add(index * POLLFD_SIZE);
        // SAFETY: the range validator accepted all nfds * 8 bytes; these
        // unaligned fields are fully contained within the current pollfd.
        let fd = unsafe { core::ptr::read_unaligned(entry.cast::<i32>()) };
        // SAFETY: events is the 2-byte field at offset four in the validated row.
        let events = unsafe { core::ptr::read_unaligned(entry.wrapping_add(4).cast::<u16>()) };

        let revents = if fd < 0 {
            0
        } else {
            let state = fd_table::kernel_user_fd_state_impl(fd as u64);
            let kind = state & 0x7f;
            let (pipe_count, pipe_readers, pipe_writers) =
                if state != 0
                    && kind & (u32::from(fd_table::FD_PIPE_READ)
                        | u32::from(fd_table::FD_PIPE_WRITE)) != 0
                {
                    let index = (kind & fd_table::FD_PIPE_INDEX_MASK) as usize;
                    pipe_state(index)
                } else {
                    (0, 0, 0)
                };
            let eventfd_value = if state != 0 && kind & fd_table::FD_EVENTFD != 0 {
                let index = (kind & fd_table::FD_PIPE_INDEX_MASK) as usize;
                eventfd_counter(index)
            } else {
                0
            };
            compute_revents(
                state,
                events,
                pipe_count,
                pipe_readers,
                pipe_writers,
                eventfd_value,
            )
        };

        // SAFETY: revents is the 2-byte field at offset six in the validated row.
        unsafe {
            core::ptr::write_unaligned(entry.wrapping_add(6).cast::<u16>(), revents);
        }
        if revents != 0 {
            ready_count += 1;
        }
        index += 1;
    }

    ready_count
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
            compute_revents(write_end, POLLIN | POLLOUT, 4095, 0, 1, 0),
            POLLOUT | POLLERR,
        );
        assert_eq!(
            compute_revents(write_end, POLLOUT, 4096, 1, 1, 0),
            0,
        );
        assert_eq!(
            compute_revents(write_end, POLLOUT, 0, 1, 1, 0),
            POLLOUT,
        );
    }
}
