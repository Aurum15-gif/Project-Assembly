//! Linux iopl(2) and ioperm(2) checks for the kernel's no-I/O-bitmap model.

use super::credentials::current_effective_capabilities;

const ERRNO_EPERM: i64 = -1;
const ERRNO_EOPNOTSUPP: i64 = -95;
const ERRNO_EINVAL: i64 = -22;

const CAP_SYS_RAWIO: u32 = 17;
const IO_PORT_LIMIT: u64 = 65_536;

/// iopl accepts levels 0..=3, but this kernel never grants user I/O privilege.
fn iopl_result(level: u64, effective: u64) -> i64 {
    let level = level as u32;
    if level > 3 {
        return ERRNO_EINVAL;
    }
    if level == 0 {
        return 0;
    }
    if effective & (1u64 << CAP_SYS_RAWIO) == 0 {
        return ERRNO_EPERM;
    }
    ERRNO_EOPNOTSUPP
}

/// Validate the port range before checking the requested permission change.
/// A disable request succeeds; enable remains unsupported even with CAP_SYS_RAWIO.
fn ioperm_result(from: u64, count: u64, turn_on: u64, effective: u64) -> i64 {
    let Some(end) = from.checked_add(count) else {
        return ERRNO_EINVAL;
    };
    if end <= from || end > IO_PORT_LIMIT {
        return ERRNO_EINVAL;
    }
    if turn_on as u32 == 0 {
        return 0;
    }
    if effective & (1u64 << CAP_SYS_RAWIO) == 0 {
        return ERRNO_EPERM;
    }
    ERRNO_EOPNOTSUPP
}

/// Linux iopl(level).
#[no_mangle]
pub extern "sysv64" fn kernel_user_iopl(level: u64) -> i64 {
    iopl_result(level, current_effective_capabilities())
}

/// Linux ioperm(from, num, turn_on).
#[no_mangle]
pub extern "sysv64" fn kernel_user_ioperm(from: u64, count: u64, turn_on: u64) -> i64 {
    ioperm_result(from, count, turn_on, current_effective_capabilities())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iopl_checks_low_32_bit_level_before_capability() {
        assert_eq!(iopl_result(0, 0), 0);
        assert_eq!(iopl_result(1, 0), ERRNO_EPERM);
        assert_eq!(iopl_result(1, 1u64 << CAP_SYS_RAWIO), ERRNO_EOPNOTSUPP);
        assert_eq!(iopl_result(3, 0), ERRNO_EPERM);
        assert_eq!(iopl_result(4, 1u64 << CAP_SYS_RAWIO), ERRNO_EINVAL);
        assert_eq!(iopl_result(u64::from(u32::MAX), 0), ERRNO_EINVAL);
        assert_eq!(iopl_result(1u64 << 32, 0), 0);
    }

    #[test]
    fn ioperm_validates_port_bounds_before_permission_checks() {
        assert_eq!(ioperm_result(0, 1, 1, 0), ERRNO_EPERM);
        assert_eq!(
            ioperm_result(0, IO_PORT_LIMIT, 1, 1u64 << CAP_SYS_RAWIO),
            ERRNO_EOPNOTSUPP
        );
        assert_eq!(ioperm_result(65_535, 1, 1, 0), ERRNO_EPERM);
        assert_eq!(ioperm_result(65_535, 2, 0, 0), ERRNO_EINVAL);
        assert_eq!(ioperm_result(0, 0, 0, 0), ERRNO_EINVAL);
        assert_eq!(ioperm_result(u64::MAX, 1, 0, 0), ERRNO_EINVAL);
        assert_eq!(ioperm_result(1, u64::MAX, 0, 0), ERRNO_EINVAL);
    }

    #[test]
    fn ioperm_disable_is_a_noop_but_enable_is_never_granted() {
        assert_eq!(ioperm_result(0x3f8, 8, 0, 0), 0);
        assert_eq!(ioperm_result(0x3f8, 8, 0x1_0000_0000, 0), 0);
        assert_eq!(
            ioperm_result(0x3f8, 8, 1, 1u64 << CAP_SYS_RAWIO),
            ERRNO_EOPNOTSUPP
        );
    }
}


