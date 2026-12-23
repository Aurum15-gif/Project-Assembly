//! Linux wait4(2) and waitid(2) argument validation, then the search for a child.

const EINVAL: i64 = -22;
const WAIT4_VALID_OPTIONS: u32 = 0xe000_000b;
const WAITID_VALID_OPTIONS: u32 = 0xe100_000f;
const WAITID_EVENT_OPTIONS: u32 = 0x0000_000e;
const P_PIDFD: u32 = 3;
const WNOHANG: u32 = 1;

#[cfg(target_os = "none")]
use crate::process::kernel as children;

/// Tests outside the kernel have no children.
#[cfg(not(target_os = "none"))]
mod children {
    pub const ECHILD: i64 = -10;

    pub fn wait4(_pid: i32, _status: u64, _options: u32, _usage: u64) -> i64 {
        ECHILD
    }
    pub fn waitid(_kind: u32, _id: u32, _info: u64, _options: u32, _usage: u64) -> i64 {
        ECHILD
    }
}

/// wait4(pid, status, options, usage)
pub fn wait4(pid: u64, status: u64, options: u64, usage: u64) -> i64 {
    let options = options as u32;
    if options & !WAIT4_VALID_OPTIONS != 0 {
        return EINVAL;
    }
    children::wait4(pid as i32, status, options, usage)
}

/// waitid(id_type, id, info, options, usage)
pub fn waitid(id_type: u64, id: u64, info: u64, options: u64, usage: u64) -> i64 {
    let id_type = id_type as u32;
    let options = options as u32;
    if id_type > P_PIDFD
        || options & !WAITID_VALID_OPTIONS != 0
        || options & WAITID_EVENT_OPTIONS == 0
    {
        return EINVAL;
    }
    if id_type == P_PIDFD {
        const P_PID: u32 = 1;
        return match super::pidfd::child(id, options & WNOHANG == 0) {
            Ok(pid) => children::waitid(P_PID, pid, info, options, usage),
            Err(error) => error,
        };
    }
    children::waitid(id_type, id as u32, info, options, usage)
}

#[cfg(test)]
mod tests {
    use super::children::ECHILD;
    use super::*;

    fn wait4(options: u64) -> i64 {
        super::wait4(u64::MAX, 0, options, 0)
    }

    fn waitid(id_type: u64, options: u64) -> i64 {
        super::waitid(id_type, 0, 0, options, 0)
    }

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
        for id_type in 0..P_PIDFD {
            assert_eq!(waitid(u64::from(id_type), 4), ECHILD);
            assert_eq!(waitid(u64::from(id_type), 2), ECHILD);
            assert_eq!(waitid(u64::from(id_type), 8), ECHILD);
        }
        // No descriptor has this number.
        assert_eq!(super::waitid(u64::from(P_PIDFD), u64::from(u32::MAX), 0, 4, 0), -9);
        assert_eq!(waitid(u64::from(P_PIDFD + 1), 4), EINVAL);
        assert_eq!(waitid(0, 0), EINVAL);
        assert_eq!(waitid(0, 1), EINVAL);
        assert_eq!(waitid(0, 0x10), EINVAL);
        assert_eq!(waitid(0, 0x1_0000_0004), ECHILD);
        assert_eq!(waitid(0x1_0000_0004, 4), EINVAL);
    }
}
