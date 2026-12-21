//! Linux futex WAIT/WAKE behavior for the current single-task model.

pub const FUTEX_WAIT: u64 = 0;
pub const FUTEX_WAKE: u64 = 1;
pub const FUTEX_CMD_MASK: u64 = 0x7f;
pub const FUTEX_PRIVATE_FLAG: u64 = 128;

const ERRNO_EFAULT: i64 = -14;
const ERRNO_EINVAL: i64 = -22;
const ERRNO_EAGAIN: i64 = -11;
const ERRNO_ETIMEDOUT: i64 = -110;
const ERRNO_ENOSYS: i64 = -38;
const FUTEX_WORD_SIZE: u64 = 4;

extern "sysv64" {
    fn kernel_user_range_readable(address: u64, length: u64) -> u32;
}

/// Execute WAIT/WAKE with an injectable user-range validator.
///
/// The one-task model has no futex waiters: WAKE always returns zero, while
/// WAIT returns EAGAIN for a value mismatch and ETIMEDOUT when it matches.
unsafe fn futex_with_validator<F>(
    address: u64,
    operation: u64,
    expected: u64,
    mut is_readable: F,
) -> i64
where
    F: FnMut(u64, u64) -> bool,
{
    match operation & FUTEX_CMD_MASK {
        FUTEX_WAKE => {
            if address & (FUTEX_WORD_SIZE - 1) != 0 {
                return ERRNO_EINVAL;
            }
            if operation & FUTEX_PRIVATE_FLAG == 0
                && !is_readable(address, FUTEX_WORD_SIZE)
            {
                return ERRNO_EFAULT;
            }
            0
        }
        FUTEX_WAIT => {
            if address & (FUTEX_WORD_SIZE - 1) != 0 {
                return ERRNO_EINVAL;
            }
            if !is_readable(address, FUTEX_WORD_SIZE) {
                return ERRNO_EFAULT;
            }
            // SAFETY: the validator accepted the complete aligned 4-byte word.
            let actual = unsafe { core::ptr::read_volatile(address as *const u32) };
            if actual != expected as u32 {
                ERRNO_EAGAIN
            } else {
                ERRNO_ETIMEDOUT
            }
        }
        _ => ERRNO_ENOSYS,
    }
}

/// Linux futex(uaddr, op, val, ...) syscall implementation.
///
/// # Safety
/// User addresses are validated by the kernel range checker before dereference.
#[no_mangle]
pub extern "sysv64" fn kernel_user_futex_syscall(
    address: u64,
    operation: u64,
    expected: u64,
) -> i64 {
    // SAFETY: kernel_user_range_readable validates the complete user range.
    unsafe {
        futex_with_validator(address, operation, expected, |user_address, length| {
            // SAFETY: the kernel range checker validates this user address range.
            unsafe { kernel_user_range_readable(user_address, length) != 0 }
        })
    }
}

/// Host-only entry point for tests using live process buffers.
#[cfg(not(target_os = "none"))]
#[no_mangle]
pub extern "sysv64" fn kernel_user_futex_host(
    address: u64,
    operation: u64,
    expected: u64,
) -> i64 {
    // SAFETY: tests pass aligned live buffers; validation is deliberately injected.
    unsafe { futex_with_validator(address, operation, expected, |_, _| true) }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run<F>(address: u64, operation: u64, expected: u64, validator: F) -> i64
    where
        F: FnMut(u64, u64) -> bool,
    {
        // SAFETY: tests either provide a live address accepted by validator
        // or reject before the supplied address can be dereferenced.
        unsafe { futex_with_validator(address, operation, expected, validator) }
    }

    #[test]
    fn wake_returns_zero_and_private_wake_skips_readability_check() {
        let mut calls = 0;
        assert_eq!(run(0x1000, FUTEX_WAKE | FUTEX_PRIVATE_FLAG, 0, |_, _| {
            calls += 1;
            false
        }), 0);
        assert_eq!(calls, 0);
        assert_eq!(run(0x1000, FUTEX_WAKE, 0, |address, length| {
            address == 0x1000 && length == FUTEX_WORD_SIZE
        }), 0);
    }

    #[test]
    fn wake_checks_alignment_before_range_validation() {
        let mut calls = 0;
        assert_eq!(run(0x1001, FUTEX_WAKE, 0, |_, _| {
            calls += 1;
            true
        }), ERRNO_EINVAL);
        assert_eq!(calls, 0);
    }

    #[test]
    fn shared_wake_returns_efault_when_address_is_not_readable() {
        assert_eq!(run(0x1000, FUTEX_WAKE, 0, |_, _| false), ERRNO_EFAULT);
    }

    #[test]
    fn wait_compares_the_low_32_bits_of_the_expected_value() {
        let mut word = 0x1234_5678u32;
        let address = &mut word as *mut u32 as u64;
        assert_eq!(run(address, FUTEX_WAIT, 0xFFFF_1234_5678, |_, length| {
            length == FUTEX_WORD_SIZE
        }), ERRNO_ETIMEDOUT);
        assert_eq!(run(address, FUTEX_WAIT, 0x8765_4321, |_, _| true), ERRNO_EAGAIN);
    }

    #[test]
    fn wait_validates_alignment_and_readability_before_loading() {
        let mut calls = 0;
        assert_eq!(run(0x1001, FUTEX_WAIT, 0, |_, _| {
            calls += 1;
            true
        }), ERRNO_EINVAL);
        assert_eq!(calls, 0);
        assert_eq!(run(0x1000, FUTEX_WAIT, 0, |_, _| false), ERRNO_EFAULT);
    }

    #[test]
    fn unknown_commands_return_enosys_without_range_checks() {
        let mut calls = 0;
        assert_eq!(run(0x1000, 2, 0, |_, _| {
            calls += 1;
            true
        }), ERRNO_ENOSYS);
        assert_eq!(calls, 0);
    }
}
