//! Linux sched_setscheduler/sched_setparam validation and policy state update.

pub const SYS_SCHED_SETPARAM: u64 = 142;
pub const SYS_SCHED_SETSCHEDULER: u64 = 144;

const SCHED_OTHER: u32 = 0;
const SCHED_FIFO: u32 = 1;
const SCHED_RR: u32 = 2;
const SCHED_BATCH: u32 = 3;
const SCHED_IDLE: u32 = 5;
const SCHED_RESET_ON_FORK: u32 = 0x4000_0000;
const RT_PRIORITY_MAX: u32 = 99;

const ERRNO_EPERM: i32 = -1;
const ERRNO_ESRCH: i32 = -3;
const ERRNO_EFAULT: i32 = -14;
const ERRNO_EINVAL: i32 = -22;

extern "sysv64" {
    fn kernel_user_range_readable(address: u64, length: u64) -> u32;
}

#[inline]
const fn pack(result: i32, policy: u32) -> u64 {
    ((policy as u64) << 32) | (result as u32 as u64)
}

/// Validate a scheduler policy request and return its result with next policy.
///
/// For sched_setscheduler, arg2 is the requested policy and arg3 is the
/// parameter pointer. For sched_setparam, arg2 is the parameter pointer and
/// the current policy is preserved.
///
/// # Safety
/// If is_readable returns true, the four-byte parameter word at that address
/// must remain readable for the duration of the read.
unsafe fn update_with_validator<F>(
    operation: u64,
    pid: u64,
    arg2: u64,
    arg3: u64,
    current_policy: u32,
    mut is_readable: F,
) -> u64
where
    F: FnMut(u64, u64) -> bool,
{
    if (pid as i64) < 0 {
        return pack(ERRNO_EINVAL, current_policy);
    }

    let (policy, parameter) = match operation {
        SYS_SCHED_SETSCHEDULER => {
            let policy = (arg2 as u32) & !SCHED_RESET_ON_FORK;
            if (policy as i32) < 0 {
                return pack(ERRNO_EINVAL, current_policy);
            }
            (policy, arg3)
        }
        SYS_SCHED_SETPARAM => (current_policy, arg2),
        _ => return pack(ERRNO_EINVAL, current_policy),
    };

    if parameter == 0 {
        return pack(ERRNO_EINVAL, current_policy);
    }
    if pid != 0 && pid != 1 {
        return pack(ERRNO_ESRCH, current_policy);
    }
    if !is_readable(parameter, 4) {
        return pack(ERRNO_EFAULT, current_policy);
    }

    // SAFETY: the validator accepted the complete four-byte user parameter.
    // read_unaligned preserves the original x86 load behavior for odd addresses.
    let priority = unsafe { core::ptr::read_unaligned(parameter as *const u32) };

    if policy == SCHED_FIFO || policy == SCHED_RR {
        if priority == 0 || priority > RT_PRIORITY_MAX {
            return pack(ERRNO_EINVAL, current_policy);
        }
        return pack(ERRNO_EPERM, current_policy);
    }

    if priority != 0 {
        return pack(ERRNO_EINVAL, current_policy);
    }

    if !matches!(policy, SCHED_OTHER | SCHED_BATCH | SCHED_IDLE) {
        return pack(ERRNO_EINVAL, current_policy);
    }

    pack(0, policy)
}

#[no_mangle]
pub extern "sysv64" fn kernel_user_sched_policy_update(
    operation: u64,
    pid: u64,
    arg2: u64,
    arg3: u64,
    current_policy: u32,
) -> u64 {
    // SAFETY: the kernel range checker validates the complete parameter word
    // before update_with_validator reads it.
    unsafe {
        update_with_validator(
            operation,
            pid,
            arg2,
            arg3,
            current_policy,
            |address, length| {
                // SAFETY: kernel_user_range_readable validates user virtual ranges.
                kernel_user_range_readable(address, length) != 0
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn invoke(
        operation: u64,
        pid: u64,
        arg2: u64,
        arg3: u64,
        current_policy: u32,
        bytes: &[u8],
    ) -> u64 {
        // SAFETY: the supplied slice backs the parameter pointer and the
        // validator accepts only the exact in-bounds four-byte range.
        unsafe {
            update_with_validator(
                operation,
                pid,
                arg2,
                arg3,
                current_policy,
                |address, length| {
                    let start = bytes.as_ptr() as u64;
                    let end = start.saturating_add(bytes.len() as u64);
                    match address.checked_add(length) {
                        Some(limit) => address >= start && limit <= end && length == 4,
                        None => false,
                    }
                },
            )
        }
    }

    fn result_code(value: u64) -> i32 {
        value as u32 as i32
    }

    fn policy_of(value: u64) -> u32 {
        (value >> 32) as u32
    }

    #[test]
    fn stores_supported_non_realtime_policies_and_strips_reset_on_fork() {
        let param = 0u32.to_ne_bytes();
        let pointer = param.as_ptr() as u64;
        for requested in [
            SCHED_OTHER,
            SCHED_BATCH,
            SCHED_IDLE,
            SCHED_OTHER | SCHED_RESET_ON_FORK,
        ] {
            let packed = invoke(
                SYS_SCHED_SETSCHEDULER,
                0,
                u64::from(requested),
                pointer,
                SCHED_OTHER,
                &param,
            );
            assert_eq!(result_code(packed), 0);
            assert_eq!(policy_of(packed), requested & !SCHED_RESET_ON_FORK);
        }
    }

    #[test]
    fn validates_realtime_priority_then_reports_unsupported_class() {
        let priority = 50u32.to_ne_bytes();
        let pointer = priority.as_ptr() as u64;
        for realtime in [SCHED_FIFO, SCHED_RR] {
            let packed = invoke(
                SYS_SCHED_SETSCHEDULER,
                1,
                u64::from(realtime),
                pointer,
                SCHED_OTHER,
                &priority,
            );
            assert_eq!(result_code(packed), ERRNO_EPERM);
            assert_eq!(policy_of(packed), SCHED_OTHER);
        }

        for invalid in [0u32, 100u32] {
            let param = invalid.to_ne_bytes();
            let packed = invoke(
                SYS_SCHED_SETSCHEDULER,
                1,
                u64::from(SCHED_FIFO),
                param.as_ptr() as u64,
                SCHED_OTHER,
                &param,
            );
            assert_eq!(result_code(packed), ERRNO_EINVAL);
        }
    }

    #[test]
    fn setparam_uses_current_policy_without_changing_it() {
        let priority = 0u32.to_ne_bytes();
        let pointer = priority.as_ptr() as u64;
        let packed = invoke(
            SYS_SCHED_SETPARAM,
            0,
            pointer,
            0,
            SCHED_BATCH,
            &priority,
        );
        assert_eq!(result_code(packed), 0);
        assert_eq!(policy_of(packed), SCHED_BATCH);

        let rt_priority = 1u32.to_ne_bytes();
        let packed = invoke(
            SYS_SCHED_SETPARAM,
            1,
            rt_priority.as_ptr() as u64,
            0,
            SCHED_RR,
            &rt_priority,
        );
        assert_eq!(result_code(packed), ERRNO_EPERM);
        assert_eq!(policy_of(packed), SCHED_RR);
    }

    #[test]
    fn preserves_pid_pointer_and_priority_error_ordering() {
        let param = 0u32.to_ne_bytes();
        let pointer = param.as_ptr() as u64;

        let negative = invoke(
            SYS_SCHED_SETSCHEDULER,
            u64::MAX,
            0,
            0,
            SCHED_OTHER,
            &[],
        );
        assert_eq!(result_code(negative), ERRNO_EINVAL);

        let missing = invoke(
            SYS_SCHED_SETSCHEDULER,
            2,
            0,
            pointer,
            SCHED_OTHER,
            &param,
        );
        assert_eq!(result_code(missing), ERRNO_ESRCH);

        let null_param = invoke(
            SYS_SCHED_SETSCHEDULER,
            1,
            0,
            0,
            SCHED_OTHER,
            &[],
        );
        assert_eq!(result_code(null_param), ERRNO_EINVAL);

        // SAFETY: the supplied validator rejects the nonzero pointer before
        // the helper reads from it.
        let bad_range = unsafe {
            update_with_validator(
                SYS_SCHED_SETSCHEDULER,
                1,
                0,
                pointer,
                SCHED_OTHER,
                |_, _| false,
            )
        };
        assert_eq!(result_code(bad_range), ERRNO_EFAULT);
    }

    #[test]
    fn rejects_unknown_policy_and_nonzero_priority_for_non_rt_classes() {
        let priority = 0u32.to_ne_bytes();
        for unsupported in [4u32, 6, 7] {
            let packed = invoke(
                SYS_SCHED_SETSCHEDULER,
                1,
                u64::from(unsupported),
                priority.as_ptr() as u64,
                SCHED_OTHER,
                &priority,
            );
            assert_eq!(result_code(packed), ERRNO_EINVAL);
        }

        let nonzero = 1u32.to_ne_bytes();
        for normal in [SCHED_OTHER, SCHED_BATCH, SCHED_IDLE] {
            let packed = invoke(
                SYS_SCHED_SETSCHEDULER,
                1,
                u64::from(normal),
                nonzero.as_ptr() as u64,
                SCHED_OTHER,
                &nonzero,
            );
            assert_eq!(result_code(packed), ERRNO_EINVAL);
        }
    }

    #[test]
    fn rejects_unsupported_operation() {
        let packed = invoke(999, 1, 0, 0, SCHED_OTHER, &[]);
        assert_eq!(result_code(packed), ERRNO_EINVAL);
    }
}
