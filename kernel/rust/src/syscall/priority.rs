//! Linux getpriority/setpriority validation and per-process nice state.

pub const SYS_GETPRIORITY: u64 = 140;
pub const SYS_SETPRIORITY: u64 = 141;

const PRIO_USER: u64 = 2;

const NICE_MIN: i32 = -20;
const NICE_MAX: i32 = 19;

const ERRNO_ESRCH: i32 = -3;
const ERRNO_EINVAL: i32 = -22;

#[inline]
const fn pack(result: i32, nice: i32) -> u64 {
    ((nice as u32 as u64) << 32) | (result as u32 as u64)
}

/// Validate selectors and perform the current-task priority operation.
///
/// The task model has one PID/PGRP (1), one UID (0), and a single nice value.
/// The 64-bit selector arguments are retained so upper bits cannot be
/// truncated into a valid process or selector.
#[no_mangle]
pub extern "sysv64" fn kernel_user_priority_syscall(
    operation: u64,
    which: u64,
    who: u64,
    priority: u32,
    current_nice: i32,
) -> u64 {
    if which > PRIO_USER {
        return pack(ERRNO_EINVAL, current_nice);
    }
    if who != 0 && (which == PRIO_USER || who != 1) {
        return pack(ERRNO_ESRCH, current_nice);
    }

    match operation {
        SYS_GETPRIORITY => pack(20i32.saturating_sub(current_nice), current_nice),
        SYS_SETPRIORITY => {
            let requested = priority as i32;
            let next = if requested < NICE_MIN {
                NICE_MIN
            } else if requested > NICE_MAX {
                NICE_MAX
            } else {
                requested
            };
            pack(0, next)
        }
        _ => pack(ERRNO_EINVAL, current_nice),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PRIO_PROCESS: u64 = 0;
    const PRIO_PGRP: u64 = 1;

    fn result_code(value: u64) -> i32 {
        value as u32 as i32
    }

    fn nice_value(value: u64) -> i32 {
        (value >> 32) as u32 as i32
    }

    #[test]
    fn getpriority_returns_linux_positive_nice_translation() {
        for (nice, expected) in [(-20, 40), (0, 20), (19, 1)] {
            let result = kernel_user_priority_syscall(SYS_GETPRIORITY, 0, 0, 0, nice);
            assert_eq!(result_code(result), expected);
            assert_eq!(nice_value(result), nice);
        }
    }

    #[test]
    fn setpriority_clamps_requested_nice_to_the_supported_range() {
        for (requested, expected) in [
            (-100, -20),
            (-20, -20),
            (-1, -1),
            (0, 0),
            (19, 19),
            (100, 19),
        ] {
            let result = kernel_user_priority_syscall(
                SYS_SETPRIORITY,
                PRIO_PROCESS,
                1,
                requested as u32,
                0,
            );
            assert_eq!(result_code(result), 0);
            assert_eq!(nice_value(result), expected);
        }
    }

    #[test]
    fn validates_process_group_and_user_selectors() {
        for which in [PRIO_PROCESS, PRIO_PGRP, PRIO_USER] {
            let result = kernel_user_priority_syscall(SYS_GETPRIORITY, which, 0, 0, 0);
            assert_eq!(result_code(result), 20);
        }

        assert_eq!(
            result_code(kernel_user_priority_syscall(SYS_GETPRIORITY, 3, 0, 0, 0)),
            ERRNO_EINVAL
        );
        assert_eq!(
            result_code(kernel_user_priority_syscall(SYS_GETPRIORITY, PRIO_PROCESS, 2, 0, 0)),
            ERRNO_ESRCH
        );
        assert_eq!(
            result_code(kernel_user_priority_syscall(SYS_GETPRIORITY, PRIO_USER, 1, 0, 0)),
            ERRNO_ESRCH
        );
    }

    #[test]
    fn preserves_full_width_selector_validation() {
        assert_eq!(
            result_code(kernel_user_priority_syscall(
                SYS_GETPRIORITY,
                0x1_0000_0000,
                0,
                0,
                0,
            )),
            ERRNO_EINVAL
        );
        assert_eq!(
            result_code(kernel_user_priority_syscall(
                SYS_GETPRIORITY,
                PRIO_PROCESS,
                0x1_0000_0001,
                0,
                0,
            )),
            ERRNO_ESRCH
        );
    }

    #[test]
    fn rejects_unknown_operation_after_selector_validation() {
        assert_eq!(
            result_code(kernel_user_priority_syscall(999, 0, 0, 0, 0)),
            ERRNO_EINVAL
        );
        assert_eq!(
            result_code(kernel_user_priority_syscall(999, 3, 0, 0, 0)),
            ERRNO_EINVAL
        );
        assert_eq!(
            result_code(kernel_user_priority_syscall(999, 0, 2, 0, 0)),
            ERRNO_ESRCH
        );
    }
}
