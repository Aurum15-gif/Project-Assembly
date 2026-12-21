//! Linux sched_get_priority_min/max policy validation and static bounds.

pub use super::nr::{
    SCHED_GET_PRIORITY_MAX as SYS_SCHED_GET_PRIORITY_MAX,
    SCHED_GET_PRIORITY_MIN as SYS_SCHED_GET_PRIORITY_MIN,
};

const SCHED_OTHER: u64 = 0;
const SCHED_FIFO: u64 = 1;
const SCHED_RR: u64 = 2;
const SCHED_BATCH: u64 = 3;
const SCHED_IDLE: u64 = 5;

const RT_PRIORITY_MIN: i64 = 1;
const RT_PRIORITY_MAX: i64 = 99;
const ERRNO_EINVAL: i64 = -22;

/// Return the Linux static priority bound for a supported scheduling policy.
///
/// SCHED_OTHER, SCHED_BATCH and SCHED_IDLE have a zero bound for both
/// operations. SCHED_FIFO and SCHED_RR have the real-time bounds 1..99.
#[no_mangle]
pub extern "sysv64" fn kernel_user_sched_priority_range(
    operation: u64,
    policy: u64,
) -> i64 {
    if !matches!(
        policy,
        SCHED_OTHER | SCHED_FIFO | SCHED_RR | SCHED_BATCH | SCHED_IDLE
    ) {
        return ERRNO_EINVAL;
    }

    match operation {
        SYS_SCHED_GET_PRIORITY_MIN if matches!(policy, SCHED_FIFO | SCHED_RR) => {
            RT_PRIORITY_MIN
        }
        SYS_SCHED_GET_PRIORITY_MAX if matches!(policy, SCHED_FIFO | SCHED_RR) => {
            RT_PRIORITY_MAX
        }
        SYS_SCHED_GET_PRIORITY_MIN | SYS_SCHED_GET_PRIORITY_MAX => 0,
        _ => ERRNO_EINVAL,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn non_realtime_policies_have_zero_minimum_and_maximum() {
        for policy in [SCHED_OTHER, SCHED_BATCH, SCHED_IDLE] {
            assert_eq!(
                kernel_user_sched_priority_range(SYS_SCHED_GET_PRIORITY_MIN, policy),
                0
            );
            assert_eq!(
                kernel_user_sched_priority_range(SYS_SCHED_GET_PRIORITY_MAX, policy),
                0
            );
        }
    }

    #[test]
    fn fifo_and_round_robin_have_linux_realtime_bounds() {
        for policy in [SCHED_FIFO, SCHED_RR] {
            assert_eq!(
                kernel_user_sched_priority_range(SYS_SCHED_GET_PRIORITY_MIN, policy),
                RT_PRIORITY_MIN
            );
            assert_eq!(
                kernel_user_sched_priority_range(SYS_SCHED_GET_PRIORITY_MAX, policy),
                RT_PRIORITY_MAX
            );
        }
    }

    #[test]
    fn rejects_unsupported_and_full_width_policy_values() {
        for policy in [4, 6, 7, 1u64 << 32, u64::MAX] {
            assert_eq!(
                kernel_user_sched_priority_range(SYS_SCHED_GET_PRIORITY_MAX, policy),
                ERRNO_EINVAL
            );
        }
    }

    #[test]
    fn rejects_unknown_operations() {
        assert_eq!(
            kernel_user_sched_priority_range(999, SCHED_OTHER),
            ERRNO_EINVAL
        );
    }
}
