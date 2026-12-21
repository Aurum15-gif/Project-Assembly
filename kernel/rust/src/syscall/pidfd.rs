//! Linux pidfd_open(2) argument validation.

const ERRNO_ESRCH: i64 = -3;
const ERRNO_EINVAL: i64 = -22;
const ERRNO_ENOSYS: i64 = -38;

const O_NONBLOCK: u32 = 0x0800;
const PIDFD_THREAD: u32 = 0x0080;
const VALID_FLAGS: u32 = O_NONBLOCK | PIDFD_THREAD;

/// Preserve pidfd_open's PID and flag checks while pid descriptors are absent.
fn pidfd_open_result(pid: i32, flags: u32, current_pid: u32) -> i64 {
    if pid <= 0 || flags & !VALID_FLAGS != 0 {
        return ERRNO_EINVAL;
    }
    if pid as u32 != current_pid {
        return ERRNO_ESRCH;
    }
    ERRNO_ENOSYS
}

/// Validate pidfd_open(pid, flags) against the current task identity.
#[no_mangle]
pub extern "sysv64" fn kernel_user_pidfd_open(pid: u64, flags: u64) -> i64 {
    let current_pid = super::task_identity::current(super::task_identity::PID_OFFSET, 0);
    if current_pid < 0 {
        return current_pid;
    }
    pidfd_open_result(pid as u32 as i32, flags as u32, current_pid as u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_only_supported_flags_for_the_current_pid() {
        assert_eq!(pidfd_open_result(1, 0, 1), ERRNO_ENOSYS);
        assert_eq!(pidfd_open_result(1, O_NONBLOCK, 1), ERRNO_ENOSYS);
        assert_eq!(pidfd_open_result(1, PIDFD_THREAD, 1), ERRNO_ENOSYS);
        assert_eq!(
            pidfd_open_result(1, O_NONBLOCK | PIDFD_THREAD, 1),
            ERRNO_ENOSYS
        );
        assert_eq!(pidfd_open_result(1, 1, 1), ERRNO_EINVAL);
        assert_eq!(
            pidfd_open_result(1, VALID_FLAGS | 0x4000, 1),
            ERRNO_EINVAL
        );
    }

    #[test]
    fn rejects_nonpositive_pids_before_pid_lookup() {
        assert_eq!(pidfd_open_result(0, 0, 1), ERRNO_EINVAL);
        assert_eq!(pidfd_open_result(-1, 0, 1), ERRNO_EINVAL);
    }

    #[test]
    fn reports_absent_positive_pids() {
        assert_eq!(pidfd_open_result(2, 0, 1), ERRNO_ESRCH);
        assert_eq!(pidfd_open_result(41, O_NONBLOCK, 1), ERRNO_ESRCH);
    }

    #[test]
    fn exported_entry_uses_the_current_task_record() {
        assert_eq!(kernel_user_pidfd_open(1, 0), ERRNO_ENOSYS);
        assert_eq!(kernel_user_pidfd_open(1, O_NONBLOCK as u64), ERRNO_ENOSYS);
        assert_eq!(kernel_user_pidfd_open(2, 0), ERRNO_ESRCH);
        assert_eq!(kernel_user_pidfd_open(0, 0), ERRNO_EINVAL);
        assert_eq!(kernel_user_pidfd_open(1, 1), ERRNO_EINVAL);
    }
}
