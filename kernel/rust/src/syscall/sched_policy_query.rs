//! Linux sched_getscheduler() and sched_getparam() query handling.

pub const SYS_SCHED_GETPARAM: u64 = 143;
pub const SYS_SCHED_GETSCHEDULER: u64 = 145;

const INIT_PID: u64 = 1;

const ERRNO_EINVAL: i64 = -22;
const ERRNO_ESRCH: i64 = -3;
const ERRNO_EFAULT: i64 = -14;

extern "sysv64" {
    fn kernel_user_range_writable(address: u64, length: u64) -> u32;
}

/// Validate a scheduler query and optionally write the zero static priority.
///
/// # Safety
/// For sched_getparam, parameter must point to at least four writable bytes
/// when the validator accepts the complete range. The helper may write
/// unaligned user memory, as the x86 syscall ABI permits.
unsafe fn policy_query_with_validator<F>(
    pid: u64,
    operation: u64,
    current_policy: u64,
    parameter: u64,
    mut is_writable: F,
) -> i64
where
    F: FnMut(u64, u64) -> bool,
{
    if (pid as i64) < 0 {
        return ERRNO_EINVAL;
    }
    if pid != 0 && pid != INIT_PID {
        return ERRNO_ESRCH;
    }

    match operation {
        SYS_SCHED_GETSCHEDULER => current_policy as i64,
        SYS_SCHED_GETPARAM => {
            if parameter == 0 {
                return ERRNO_EINVAL;
            }
            if !is_writable(parameter, 4) {
                return ERRNO_EFAULT;
            }
            // SAFETY: the validator accepted all four user bytes.
            unsafe { core::ptr::write_unaligned(parameter as *mut u32, 0) };
            0
        }
        _ => ERRNO_EINVAL,
    }
}

/// Query the current task's scheduling policy or zero static priority.
///
/// The syscall entry passes the current policy snapshot and this helper
/// validates the PID and optional user parameter buffer before writing.
///
/// # Safety
/// parameter must be a user virtual address; this helper validates its
/// complete four-byte range before writing.
#[no_mangle]
pub unsafe extern "sysv64" fn kernel_user_sched_policy_query(
    pid: u64,
    operation: u64,
    current_policy: u64,
    parameter: u64,
) -> i64 {
    // SAFETY: policy_query_with_validator writes only after the kernel's
    // existing user-range checker accepts the complete output word.
    unsafe {
        policy_query_with_validator(
            pid,
            operation,
            current_policy,
            parameter,
            |address, length| {
                // SAFETY: the kernel range checker validates user virtual ranges.
                {
                    // SAFETY: kernel_user_range_writable validates user virtual ranges.
                    let writable = kernel_user_range_writable(address, length);
                    writable != 0
                }
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SCHED_OTHER: u64 = 0;
    const SCHED_BATCH: u64 = 3;
    const SCHED_IDLE: u64 = 5;

    #[test]
    fn getscheduler_accepts_only_current_task_pid_and_returns_policy() {
        for pid in [0, INIT_PID] {
            for policy in [SCHED_OTHER, SCHED_BATCH, SCHED_IDLE] {
                // SAFETY: getscheduler does not dereference the parameter.
                let result = unsafe {
                    policy_query_with_validator(
                        pid,
                        SYS_SCHED_GETSCHEDULER,
                        policy,
                        0,
                        |_, _| panic!("getscheduler must not validate a parameter pointer"),
                    )
                };
                assert_eq!(result, policy as i64);
            }
        }
        // SAFETY: invalid PIDs exit before the parameter pointer is accessed.
        assert_eq!(unsafe {
            policy_query_with_validator(2, SYS_SCHED_GETSCHEDULER, 0, 0, |_, _| true)
        }, ERRNO_ESRCH);
        // SAFETY: a negative PID exits before the parameter pointer is accessed.
        assert_eq!(unsafe {
            policy_query_with_validator(u64::MAX, SYS_SCHED_GETPARAM, 0, 0, |_, _| true)
        }, ERRNO_EINVAL);
    }

    #[test]
    fn getparam_zeroes_an_unaligned_parameter_word() {
        let mut storage = [0xa5u8; 6];
        let parameter = unsafe { storage.as_mut_ptr().add(1) } as u64;
        // SAFETY: offset one leaves a complete four-byte writable output word.
        let result = unsafe {
            policy_query_with_validator(1, SYS_SCHED_GETPARAM, 0, parameter, |address, length| {
                address == parameter && length == 4
            })
        };
        assert_eq!(result, 0);
        assert_eq!(storage[0], 0xa5);
        assert_eq!(&storage[1..5], &[0, 0, 0, 0]);
        assert_eq!(storage[5], 0xa5);
    }

    #[test]
    fn getparam_preserves_null_and_unwritable_pointer_errors() {
        // SAFETY: a null parameter returns EINVAL before invoking the validator.
        assert_eq!(unsafe {
            policy_query_with_validator(0, SYS_SCHED_GETPARAM, 0, 0, |_, _| true)
        }, ERRNO_EINVAL);
        let mut storage = [0xa5u8; 4];
        let parameter = storage.as_mut_ptr() as u64;
        // SAFETY: the validator rejects the output before the helper writes.
        assert_eq!(unsafe {
            policy_query_with_validator(1, SYS_SCHED_GETPARAM, 0, parameter, |_, _| false)
        }, ERRNO_EFAULT);
        assert_eq!(storage, [0xa5; 4]);
    }

    #[test]
    fn invalid_operation_is_rejected_after_pid_validation() {
        // SAFETY: no output write occurs for an unsupported operation.
        assert_eq!(unsafe {
            policy_query_with_validator(1, 999, 0, 0, |_, _| panic!("unused"))
        }, ERRNO_EINVAL);
        // SAFETY: PID validation takes precedence over operation validation.
        assert_eq!(unsafe {
            policy_query_with_validator(2, 999, 0, 0, |_, _| panic!("unused"))
        }, ERRNO_ESRCH);
    }
}
