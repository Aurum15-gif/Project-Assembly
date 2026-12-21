//! Linux sched_rr_get_interval for the single current task.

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

const INTERVAL_RECORD_SIZE: u64 = 16;
const ERRNO_EFAULT: i64 = -14;

extern "sysv64" {
    fn kernel_user_range_writable(address: u64, length: u64) -> u32;
}

/// Validate the PID and write the current zero-length scheduler interval.
///
/// # Safety
/// The validator must prove that the complete 16-byte output range remains
/// writable until the byte fill completes.
unsafe fn interval_with_validator<F>(pid: i64, interval: u64, mut is_writable: F) -> i64
where
    F: FnMut(u64, u64) -> bool,
{
    let pid_result = kernel_user_sched_rr_interval_validate(pid);
    if pid_result != 0 {
        return pid_result;
    }
    if !is_writable(interval, INTERVAL_RECORD_SIZE) {
        return ERRNO_EFAULT;
    }

    // SAFETY: the supplied validator accepted the complete 16-byte timespec.
    unsafe { core::ptr::write_bytes(interval as *mut u8, 0, INTERVAL_RECORD_SIZE as usize) };
    0
}

/// Linux sched_rr_get_interval(pid, interval) implementation.
#[no_mangle]
pub extern "sysv64" fn kernel_user_sched_rr_interval(pid: i64, interval: u64) -> i64 {
    let writable = |address, length| {
        // SAFETY: the active process load plan is stable throughout the syscall.
        unsafe { kernel_user_range_writable(address, length) != 0 }
    };
    // SAFETY: the range check covers the complete output record.
    unsafe { interval_with_validator(pid, interval, writable) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writes_zero_timespec_to_complete_unaligned_output() {
        for pid in [0, 1] {
            let mut storage = [0xa5u8; 18];
            let interval = storage.as_mut_ptr().wrapping_add(1) as u64;
            // SAFETY: bytes 1 through 16 form a live, writable timespec.
            let result = unsafe {
                interval_with_validator(pid, interval, |address, length| {
                    address == interval && length == INTERVAL_RECORD_SIZE
                })
            };
            assert_eq!(result, 0);
            assert_eq!(storage[0], 0xa5);
            assert_eq!(&storage[1..17], &[0; 16]);
            assert_eq!(storage[17], 0xa5);
        }
    }

    #[test]
    fn pid_errors_precede_output_pointer_validation() {
        let mut calls = 0;
        for (pid, expected) in [(-1, ERRNO_EINVAL), (i64::MIN, ERRNO_EINVAL), (2, ERRNO_ESRCH)] {
            // SAFETY: invalid PIDs return before the null pointer is inspected.
            let result = unsafe {
                interval_with_validator(pid, 0, |_, _| {
                    calls += 1;
                    false
                })
            };
            assert_eq!(result, expected);
        }
        assert_eq!(calls, 0);
    }

    #[test]
    fn invalid_output_range_returns_efault_without_writing() {
        // SAFETY: the validator rejects the output before any pointer access.
        assert_eq!(
            unsafe { interval_with_validator(0, 0, |_, _| false) },
            ERRNO_EFAULT
        );
    }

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
