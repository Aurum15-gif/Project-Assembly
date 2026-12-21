//! Linux wait4(2) and waitid(2) argument validation for the one-task model.

const ECHILD: i64 = -10;
const EINVAL: i64 = -22;
const WAIT4_VALID_OPTIONS: u32 = 0xe000_000b;
const WAITID_VALID_OPTIONS: u32 = 0xe100_000f;
const WAITID_EVENT_OPTIONS: u32 = 0x0000_000e;
const P_PIDFD: u32 = 3;

/// Validate wait4 options, then report that this task has no children.
pub fn wait4(options: u64) -> i64 {
    let options = options as u32;
    if options & !WAIT4_VALID_OPTIONS != 0 {
        return EINVAL;
    }
    ECHILD
}

/// Validate waitid's id type/options, then report that no child can be waited on.
pub fn waitid(id_type: u64, options: u64) -> i64 {
    let id_type = id_type as u32;
    let options = options as u32;
    if id_type > P_PIDFD
        || options & !WAITID_VALID_OPTIONS != 0
        || options & WAITID_EVENT_OPTIONS == 0
    {
        return EINVAL;
    }
    ECHILD
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wait4_validates_option_bits_before_reporting_no_children() {
        for options in [0u32, 1, 2, 8, 0x2000_0001, 0x4000_0002, 0x8000_0008, 0xe000_000b] {
            assert_eq!(wait4(u64::from(options)), ECHILD);
        }
        assert_eq!(wait4(0x10), EINVAL);
        assert_eq!(wait4(0x1_0000_0010), EINVAL);
        assert_eq!(wait4(0x1_0000_0001), ECHILD);
    }

    #[test]
    fn waitid_checks_id_type_option_mask_and_event_requirement() {
        for id_type in 0..=P_PIDFD {
            assert_eq!(waitid(u64::from(id_type), 4), ECHILD);
            assert_eq!(waitid(u64::from(id_type), 2), ECHILD);
            assert_eq!(waitid(u64::from(id_type), 8), ECHILD);
        }
        assert_eq!(waitid(u64::from(P_PIDFD + 1), 4), EINVAL);
        assert_eq!(waitid(0, 0), EINVAL);
        assert_eq!(waitid(0, 1), EINVAL);
        assert_eq!(waitid(0, 0x10), EINVAL);
        assert_eq!(waitid(0, 0x1_0000_0004), ECHILD);
        assert_eq!(waitid(0x1_0000_0004, 4), EINVAL);
    }
}
