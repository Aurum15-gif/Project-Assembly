//! Linux getrusage validation and zero-initialized usage output.

pub const RUSAGE_SIZE: usize = 144;

const ERRNO_EFAULT: i64 = -14;
const ERRNO_EINVAL: i64 = -22;

extern "sysv64" {
    fn kernel_user_range_writable(address: u64, length: u64) -> u32;
}

fn valid_who(who: i64) -> bool {
    matches!(who, -1 | 0 | 1)
}

/// Validate the selector and clear the complete output buffer.
///
/// # Safety
/// If the validator returns true, the 144-byte range at usage must remain
/// writable in the current address space for the duration of the clear.
unsafe fn getrusage_with_validator<F>(who: i64, usage: u64, mut is_writable: F) -> i64
where
    F: FnMut(u64, u64) -> bool,
{
    if !valid_who(who) {
        return ERRNO_EINVAL;
    }
    if !is_writable(usage, RUSAGE_SIZE as u64) {
        return ERRNO_EFAULT;
    }

    // SAFETY: the validator accepted the complete 144-byte range; the u8
    // pointer has alignment 1, so this also supports unaligned user buffers.
    unsafe {
        core::ptr::write_bytes(usage as *mut u8, 0, RUSAGE_SIZE);
    }
    0
}

#[no_mangle]
pub extern "sysv64" fn kernel_user_getrusage(who: i64, usage: u64) -> i64 {
    // SAFETY: the kernel validator checks the complete current user range
    // before getrusage_with_validator writes any of its bytes.
    unsafe {
        getrusage_with_validator(who, usage, |address, length| {
            // SAFETY: kernel_user_range_writable validates user virtual ranges.
            kernel_user_range_writable(address, length) != 0
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_linux_who_values_and_rejects_others() {
        for who in [-1, 0, 1] {
            assert!(valid_who(who));
        }
        for who in [-2, 2, i64::MIN, i64::MAX] {
            assert!(!valid_who(who));
        }
    }

    #[test]
    fn rejects_invalid_who_before_range_validation() {
        let mut calls = 0;
        // SAFETY: the validator rejects every address; invalid who returns
        // before an output address can be used.
        let result = unsafe {
            getrusage_with_validator(2, 0, |_, _| {
                calls += 1;
                false
            })
        };
        assert_eq!(result, ERRNO_EINVAL);
        assert_eq!(calls, 0);
    }

    #[test]
    fn zeros_the_complete_unaligned_usage_buffer() {
        let mut bytes = [0x5au8; RUSAGE_SIZE + 2];
        let usage = bytes.as_mut_ptr().wrapping_add(1) as u64;
        // SAFETY: the local buffer covers the full unaligned result span.
        let result = unsafe {
            getrusage_with_validator(1, usage, |_, length| {
                length == RUSAGE_SIZE as u64
            })
        };
        assert_eq!(result, 0);
        assert_eq!(bytes[0], 0x5a);
        assert_eq!(&bytes[1..1 + RUSAGE_SIZE], &[0; RUSAGE_SIZE]);
        assert_eq!(bytes[RUSAGE_SIZE + 1], 0x5a);
    }

    #[test]
    fn invalid_output_range_returns_efault_without_writing() {
        let mut bytes = [0x5au8; RUSAGE_SIZE];
        let usage = bytes.as_mut_ptr() as u64;
        // SAFETY: the validator rejects the buffer, so no write occurs.
        let result = unsafe { getrusage_with_validator(-1, usage, |_, _| false) };
        assert_eq!(result, ERRNO_EFAULT);
        assert_eq!(bytes, [0x5a; RUSAGE_SIZE]);
    }
}
