//! Linux getitimer selector validation and inactive itimerval output.

pub const ITIMERVAL_SIZE: usize = 32;
const ERRNO_EFAULT: i64 = -14;
const ERRNO_EINVAL: i64 = -22;

extern "sysv64" {
    fn kernel_user_range_writable(address: u64, length: u64) -> u32;
}

#[inline]
fn valid_which(which: u64) -> bool { which <= 2 }

/// Validate the timer selector and clear the complete itimerval output.
///
/// The current task model does not arm interval timers, so REAL, VIRTUAL and
/// PROF all report a zeroed 32-byte value.
///
/// # Safety
/// If the range validator returns true, the complete output range must remain
/// writable for the duration of the clear.
unsafe fn getitimer_with_validator<F>(which: u64, current: u64, mut is_writable: F) -> i64
where F: FnMut(u64, u64) -> bool {
    if !valid_which(which) { return ERRNO_EINVAL; }
    if !is_writable(current, ITIMERVAL_SIZE as u64) { return ERRNO_EFAULT; }
    // SAFETY: the validator accepted all 32 bytes; u8 supports unaligned output.
    unsafe { core::ptr::write_bytes(current as *mut u8, 0, ITIMERVAL_SIZE); }
    0
}

/// Linux getitimer(which, curr) syscall implementation.
///
/// # Safety
/// The kernel range checker validates the complete user output range first.
#[no_mangle]
pub extern "sysv64" fn kernel_user_getitimer(which: u64, current: u64) -> i64 {
    // SAFETY: kernel_user_range_writable validates user virtual ranges.
    unsafe {
        getitimer_with_validator(which, current, |address, length| {
            kernel_user_range_writable(address, length) != 0
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_all_linux_interval_timer_selectors() {
        for which in [0, 1, 2] { assert!(valid_which(which)); }
    }

    #[test]
    fn rejects_invalid_selector_before_range_validation() {
        for which in [3, 4, 1u64 << 32, u64::MAX] {
            let mut calls = 0;
            // SAFETY: invalid selectors return before the output can be used.
            let result = unsafe { getitimer_with_validator(which, 0, |_, _| { calls += 1; false }) };
            assert_eq!(result, ERRNO_EINVAL);
            assert_eq!(calls, 0);
        }
    }

    #[test]
    fn zeros_the_complete_unaligned_itimerval() {
        let mut bytes = [0x5au8; ITIMERVAL_SIZE + 2];
        let current = bytes.as_mut_ptr().wrapping_add(1) as u64;
        // SAFETY: the test buffer covers the full unaligned result.
        let result = unsafe {
            getitimer_with_validator(2, current, |_, length| length == ITIMERVAL_SIZE as u64)
        };
        assert_eq!(result, 0);
        assert_eq!(bytes[0], 0x5a);
        assert_eq!(&bytes[1..1 + ITIMERVAL_SIZE], &[0; ITIMERVAL_SIZE]);
        assert_eq!(bytes[ITIMERVAL_SIZE + 1], 0x5a);
    }

    #[test]
    fn invalid_output_range_returns_efault_without_writing() {
        let mut bytes = [0x5au8; ITIMERVAL_SIZE];
        let current = bytes.as_mut_ptr() as u64;
        // SAFETY: the validator rejects the buffer, preventing any write.
        let result = unsafe { getitimer_with_validator(0, current, |_, _| false) };
        assert_eq!(result, ERRNO_EFAULT);
        assert_eq!(bytes, [0x5a; ITIMERVAL_SIZE]);
    }
}
