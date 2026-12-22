//! Linux pidfd operations for the current single-process task model.
//!
//! The descriptor refers to the initial process only. Cross-process handles,
//! custom siginfo payloads and process-lifecycle readiness remain unavailable
//! until the kernel has general process objects and signal frames.

use super::{fd_dup, fd_table, nr, IrqFrame};

const PIDFD_NONBLOCK: u32 = 0x0800;
const PIDFD_THREAD: u32 = 0x0080;
const VALID_OPEN_FLAGS: u32 = PIDFD_NONBLOCK | PIDFD_THREAD;
const FD_TYPE_MASK: u32 = super::fd_table::FD_TYPE_MASK;
const FD_CLOEXEC: u32 = 0x80;
const INIT_PID: u32 = 1;
const SIGNAL_COUNT: u32 = 64;

const EINVAL: i64 = -22;
const EBADF: i64 = -9;
const ESRCH: i64 = -3;
const EMFILE: i64 = -24;

trait DescriptorTable {
    fn state(&self, fd: u64) -> u32;
    fn store(&mut self, fd: u64, state: u32);
    fn lowest_free(&self, first: u64) -> u64;
}

struct KernelDescriptorTable;

impl DescriptorTable for KernelDescriptorTable {
    fn state(&self, fd: u64) -> u32 {
        fd_table::kernel_user_fd_state_impl(fd)
    }

    fn store(&mut self, fd: u64, state: u32) {
        fd_table::kernel_user_fd_store_impl(fd, state);
    }

    fn lowest_free(&self, first: u64) -> u64 {
        fd_table::kernel_user_fd_lowest_free_impl(first)
    }
}

fn open_with<T: DescriptorTable>(
    table: &mut T,
    pid: i32,
    flags: u32,
    current_pid: u32,
) -> i64 {
    if pid <= 0 || flags & !VALID_OPEN_FLAGS != 0 {
        return EINVAL;
    }
    if pid as u32 != current_pid {
        return ESRCH;
    }

    let fd = table.lowest_free(0);
    if fd == u64::MAX || fd >= fd_table::NOFILE_LIMIT as u64 {
        return EMFILE;
    }
    // Linux pidfd_open returns descriptors with FD_CLOEXEC set by default.
    table.store(fd, fd_table::FD_PIDFD | FD_CLOEXEC);
    fd as i64
}

/// pidfd_open(pid, flags): return a close-on-exec descriptor for this task.
#[no_mangle]
pub extern "sysv64" fn kernel_user_pidfd_open(pid: u64, flags: u64) -> i64 {
    let current_pid = super::task_identity::current(super::task_identity::PID_OFFSET, 0);
    if current_pid < 0 {
        return current_pid;
    }
    open_with(
        &mut KernelDescriptorTable,
        pid as u32 as i32,
        flags as u32,
        current_pid as u32,
    )
}

fn getfd_with<F>(pidfd_state: u32, target_fd: u64, flags: u32, mut duplicate: F) -> i64
where
    F: FnMut(u64, bool) -> i64,
{
    // Preserve Linux's flags-before-descriptor validation order.
    if flags != 0 {
        return EINVAL;
    }
    if pidfd_state & FD_TYPE_MASK != fd_table::FD_PIDFD {
        return EBADF;
    }
    // Self-ptrace access is permitted. pidfd_getfd always sets close-on-exec
    // on the newly installed descriptor.
    duplicate(target_fd, true)
}

/// pidfd_getfd(pidfd, targetfd, flags): duplicate a descriptor from this task.
pub fn kernel_user_pidfd_getfd(pidfd: u64, target_fd: u64, flags: u64) -> i64 {
    let pidfd = u64::from(pidfd as u32);
    let state = fd_table::kernel_user_fd_state_impl(pidfd);
    getfd_with(state, target_fd, flags as u32, |fd, close_on_exec| {
        fd_dup::fcntl_dupfd(fd, 0, close_on_exec)
    })
}

fn signal_with<F>(
    pidfd_state: u32,
    signal: u32,
    info: u64,
    flags: u32,
    mut send: F,
) -> super::signal_state::Delivery
where
    F: FnMut(u32) -> super::signal_state::Delivery,
{
    if flags != 0 {
        return super::signal_state::Delivery::Return(EINVAL);
    }
    if pidfd_state & FD_TYPE_MASK != fd_table::FD_PIDFD {
        return super::signal_state::Delivery::Return(EBADF);
    }
    // User-supplied siginfo delivery is not implemented by this bootstrap
    // signal model; NULL requests ordinary process-directed signal semantics.
    if info != 0 || signal > SIGNAL_COUNT {
        return super::signal_state::Delivery::Return(EINVAL);
    }
    send(signal)
}

/// Validate process_mrelease(pidfd, flags) for the current-task-only model.
/// The descriptor target is alive and is not exiting while it invokes this call,
/// so Linux's live-task result is EINVAL after the pidfd/flags checks.
fn mrelease_with(pidfd_state: u32, flags: u32) -> i64 {
    if flags != 0 {
        return EINVAL;
    }
    if pidfd_state & FD_TYPE_MASK != fd_table::FD_PIDFD {
        return EBADF;
    }
    EINVAL
}

/// process_mrelease(pidfd, flags): a live self-target cannot be reaped.
pub fn kernel_user_process_mrelease(pidfd: u64, flags: u64) -> i64 {
    let pidfd = u64::from(pidfd as u32);
    let state = fd_table::kernel_user_fd_state_impl(pidfd);
    mrelease_with(state, flags as u32)
}

/// pidfd_send_signal(pidfd, sig, info, flags) for the current process.
pub(super) fn kernel_user_pidfd_send_signal(
    frame: &IrqFrame,
) -> super::signal_state::Delivery {
    let pidfd = u64::from(frame.rdi as u32);
    let state = fd_table::kernel_user_fd_state_impl(pidfd);
    signal_with(
        state,
        frame.rsi as u32,
        frame.rdx,
        frame.r10 as u32,
        |signal| {
            let current_pid = super::task_identity::current(super::task_identity::PID_OFFSET, 0);
            if current_pid < 0 {
                return super::signal_state::Delivery::Return(current_pid);
            }
            let signal_frame = IrqFrame {
                rax: nr::KILL,
                rdi: current_pid as u64,
                rsi: u64::from(signal),
                ..IrqFrame::default()
            };
            super::signal_state::send(&signal_frame)
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockDescriptorTable {
        states: [u32; 8],
    }

    impl MockDescriptorTable {
        fn new() -> Self {
            let mut states = [0; 8];
            states[0] = u32::from(fd_table::FD_CONSOLE);
            states[1] = u32::from(fd_table::FD_CONSOLE);
            states[2] = u32::from(fd_table::FD_CONSOLE);
            Self { states }
        }
    }

    impl DescriptorTable for MockDescriptorTable {
        fn state(&self, fd: u64) -> u32 {
            self.states.get(fd as usize).copied().unwrap_or(0)
        }

        fn store(&mut self, fd: u64, state: u32) {
            if let Some(slot) = self.states.get_mut(fd as usize) {
                *slot = state;
            }
        }

        fn lowest_free(&self, first: u64) -> u64 {
            let mut fd = first;
            while fd < self.states.len() as u64 {
                if self.state(fd) == 0 {
                    return fd;
                }
                fd += 1;
            }
            u64::MAX
        }
    }

    #[test]
    fn pidfd_open_allocates_a_real_close_on_exec_descriptor() {
        let mut table = MockDescriptorTable::new();
        assert_eq!(open_with(&mut table, 1, 0, INIT_PID), 3);
        assert_eq!(table.state(3), fd_table::FD_PIDFD | FD_CLOEXEC);
        assert_eq!(open_with(&mut table, 1, PIDFD_NONBLOCK | PIDFD_THREAD, INIT_PID), 4);
        assert_eq!(table.state(4), fd_table::FD_PIDFD | FD_CLOEXEC);
    }

    #[test]
    fn pidfd_open_preserves_flag_pid_and_descriptor_exhaustion_errors() {
        let mut table = MockDescriptorTable::new();
        assert_eq!(open_with(&mut table, 0, 0, INIT_PID), EINVAL);
        assert_eq!(open_with(&mut table, -1, 0, INIT_PID), EINVAL);
        assert_eq!(open_with(&mut table, 1, 1, INIT_PID), EINVAL);
        assert_eq!(open_with(&mut table, 1, VALID_OPEN_FLAGS | 0x4000, INIT_PID), EINVAL);
        assert_eq!(open_with(&mut table, 2, 0, INIT_PID), ESRCH);
        for fd in 3..table.states.len() {
            table.states[fd] = fd_table::FD_PIDFD | FD_CLOEXEC;
        }
        assert_eq!(open_with(&mut table, 1, 0, INIT_PID), EMFILE);
    }

    #[test]
    fn pidfd_getfd_requires_a_pidfd_and_zero_flags_then_duplicates_cloexec() {
        let mut captured = None;
        let duplicate = getfd_with(fd_table::FD_PIDFD | FD_CLOEXEC, 7, 0, |target, close_on_exec| {
            captured = Some((target, close_on_exec));
            9
        });
        assert_eq!(duplicate, 9);
        assert_eq!(captured, Some((7, true)));
        assert_eq!(getfd_with(0, 7, 0, |_, _| 10), EBADF);
        assert_eq!(getfd_with(fd_table::FD_PIDFD, 7, 1, |_, _| 10), EINVAL);
        assert_eq!(getfd_with(fd_table::FD_PIDFD, 1024, 0, |_, _| EBADF), EBADF);
    }

    #[test]
    fn process_mrelease_checks_flags_before_pidfd_and_rejects_a_live_target() {
        assert_eq!(mrelease_with(0, 1), EINVAL);
        assert_eq!(mrelease_with(0, 0), EBADF);
        assert_eq!(mrelease_with(fd_table::FD_PIDFD | FD_CLOEXEC, 1), EINVAL);
        assert_eq!(mrelease_with(fd_table::FD_PIDFD | FD_CLOEXEC, 0), EINVAL);
    }

    #[test]
    fn pidfd_send_signal_validates_descriptor_flags_and_siginfo() {
        assert!(matches!(
            signal_with(fd_table::FD_PIDFD, 0, 0, 0, |_| super::super::signal_state::Delivery::Return(0)),
            super::super::signal_state::Delivery::Return(0)
        ));
        assert!(matches!(
            signal_with(0, 0, 0, 0, |_| super::super::signal_state::Delivery::Return(0)),
            super::super::signal_state::Delivery::Return(EBADF)
        ));
        assert!(matches!(
            signal_with(fd_table::FD_PIDFD, 0, 0, 1, |_| super::super::signal_state::Delivery::Return(0)),
            super::super::signal_state::Delivery::Return(EINVAL)
        ));
        assert!(matches!(
            signal_with(fd_table::FD_PIDFD, 1, 0x1000, 0, |_| super::super::signal_state::Delivery::Return(0)),
            super::super::signal_state::Delivery::Return(EINVAL)
        ));
        assert!(matches!(
            signal_with(fd_table::FD_PIDFD, SIGNAL_COUNT + 1, 0, 0, |_| super::super::signal_state::Delivery::Return(0)),
            super::super::signal_state::Delivery::Return(EINVAL)
        ));
    }
}
