//! PID validation for Linux sched_rr_get_interval.

const ERRNO_ESRCH: i64 = -3;
const ERRNO_EINVAL: i64 = -22;

/// Validate a sched_rr_get_interval PID for the single existing task.
///
/// PID zero denotes the current task. There is no SCHED_RR class in the
/// current scheduler, so the caller writes a zero timespec after this check.
#[no_mangle]
pub extern "sysv64" fn kernel_user_sched_rr_interval_validate(pid: i64) -> i64 {
    if pid < 0 {
        return ERRNO_EINVAL;
    }
    if pid > 1 {
        return ERRNO_ESRCH;
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn current_task_pids_are_valid() {
        assert_eq!(kernel_user_sched_rr_interval_validate(0), 0);
        assert_eq!(kernel_user_sched_rr_interval_validate(1), 0);
    }

    #[test]
    fn negative_pids_are_invalid() {
        for pid in [-1, -2, i64::MIN] {
            assert_eq!(kernel_user_sched_rr_interval_validate(pid), ERRNO_EINVAL);
        }
    }

    #[test]
    fn unknown_positive_pids_do_not_exist() {
        for pid in [2, 3, 1_i64 << 31, i64::MAX] {
            assert_eq!(kernel_user_sched_rr_interval_validate(pid), ERRNO_ESRCH);
        }
    }
}
