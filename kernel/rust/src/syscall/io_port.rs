//! Linux iopl/ioperm argument and capability policy.
//!
//! User port I/O is deliberately never enabled by this kernel. Preserve the
//! Linux validation/no-op behavior and the existing CAP_SYS_RAWIO gate before
//! returning EOPNOTSUPP for requests that would grant access.

const EINVAL: i64 = -22;
const EPERM: i64 = -1;
const EOPNOTSUPP: i64 = -95;
const CAP_SYS_RAWIO: u64 = 1 << 17;
const IOPORT_LIMIT: u64 = 65_536;

#[repr(C)]
#[derive(Clone, Copy)]
struct CapabilityRegisters {
    effective: u64,
    permitted: u64,
}

#[cfg(not(test))]
unsafe extern "sysv64" {
    fn kernel_user_caps_load() -> CapabilityRegisters;
}

fn port_access_result(load_effective: impl FnOnce() -> u64) -> i64 {
    if load_effective() & CAP_SYS_RAWIO == 0 {
        EPERM
    } else {
        EOPNOTSUPP
    }
}

/// iopl(level) validates the low 32-bit argument. Level zero is a no-op;
/// raising I/O privilege requires CAP_SYS_RAWIO, but access remains disabled.
fn iopl_result(level: u64, load_effective: impl FnOnce() -> u64) -> i64 {
    let level = level as u32;
    if level > 3 {
        return EINVAL;
    }
    if level == 0 {
        return 0;
    }
    port_access_result(load_effective)
}

/// Validate one ioperm(from, num, turn_on) request and preserve the
/// non-enabling no-op. Port ranges are half-open and bounded by 65536.
fn ioperm_result(
    from: u64,
    count: u64,
    turn_on: u64,
    load_effective: impl FnOnce() -> u64,
) -> i64 {
    let Some(end) = from.checked_add(count) else {
        return EINVAL;
    };
    if end <= from || end > IOPORT_LIMIT {
        return EINVAL;
    }
    if turn_on as u32 == 0 {
        return 0;
    }
    port_access_result(load_effective)
}

/// SysV adapter used by the syscall dispatcher.
#[cfg(not(test))]
#[no_mangle]
pub extern "sysv64" fn kernel_user_iopl_compat(level: u64) -> i64 {
    iopl_result(level, || {
        // SAFETY: the syscall runs in the current serialized task context and
        // kernel_user_caps_load returns the live effective capability mask.
        unsafe { kernel_user_caps_load().effective }
    })
}

/// SysV adapter used by the syscall dispatcher.
#[cfg(not(test))]
#[no_mangle]
pub extern "sysv64" fn kernel_user_ioperm_compat(
    from: u64,
    count: u64,
    turn_on: u64,
) -> i64 {
    ioperm_result(from, count, turn_on, || {
        // SAFETY: the syscall runs in the current serialized task context and
        // kernel_user_caps_load returns the live effective capability mask.
        unsafe { kernel_user_caps_load().effective }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::cell::Cell;

    #[test]
    fn iopl_validates_level_before_reading_capabilities() {
        let reads = Cell::new(0);
        assert_eq!(
            iopl_result(4, || {
                reads.set(reads.get() + 1);
                0
            }),
            EINVAL
        );
        assert_eq!(reads.get(), 0);
        assert_eq!(
            iopl_result(0, || {
                reads.set(reads.get() + 1);
                0
            }),
            0
        );
        assert_eq!(reads.get(), 0);
    }

    #[test]
    fn iopl_requires_rawio_and_never_grants_port_access() {
        assert_eq!(iopl_result(1, || 0), EPERM);
        assert_eq!(iopl_result(3, || CAP_SYS_RAWIO), EOPNOTSUPP);
        assert_eq!(iopl_result(1, || u64::MAX), EOPNOTSUPP);
        // The assembly handler compares EAX, so high bits of RDI are ignored.
        assert_eq!(iopl_result(1u64 << 32, || 0), 0);
        assert_eq!(iopl_result((1u64 << 32) | 2, || 0), EPERM);
    }

    #[test]
    fn ioperm_rejects_empty_overflowing_and_out_of_range_requests_first() {
        let reads = Cell::new(0);
        for (from, count) in [
            (0, 0),
            (u64::MAX, 1),
            (65_536, 1),
            (65_535, 2),
            (1, u64::MAX),
        ] {
            assert_eq!(
                ioperm_result(from, count, 1, || {
                    reads.set(reads.get() + 1);
                    0
                }),
                EINVAL
            );
        }
        assert_eq!(reads.get(), 0);
    }

    #[test]
    fn ioperm_disable_is_a_noop_and_does_not_require_rawio() {
        let reads = Cell::new(0);
        assert_eq!(
            ioperm_result(65_535, 1, 0, || {
                reads.set(reads.get() + 1);
                0
            }),
            0
        );
        assert_eq!(
            ioperm_result(0, 65_536, 1u64 << 32, || {
                reads.set(reads.get() + 1);
                0
            }),
            0
        );
        assert_eq!(reads.get(), 0);
    }

    #[test]
    fn ioperm_enable_requires_rawio_and_remains_disabled() {
        assert_eq!(ioperm_result(0, 1, 1, || 0), EPERM);
        assert_eq!(ioperm_result(0, 65_536, 1, || CAP_SYS_RAWIO), EOPNOTSUPP);
        assert_eq!(ioperm_result(8, 1, u64::MAX, || CAP_SYS_RAWIO), EOPNOTSUPP);
    }
}
