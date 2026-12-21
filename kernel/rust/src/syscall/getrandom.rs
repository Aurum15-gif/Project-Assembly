//! Linux getrandom() using bounded RDRAND retries.

const MAX_RANDOM_BYTES: u64 = 4096;
const RDRAND_RETRY_LIMIT: u32 = 10;
const RDRAND_MASK: u32 = 1 << 30;
const ERRNO_EAGAIN: i64 = -11;
const ERRNO_EFAULT: i64 = -14;
const ERRNO_EINVAL: i64 = -22;
const ERRNO_ENOSYS: i64 = -38;

const fn rdrand_supported(leaf1_ecx: u32) -> bool {
    leaf1_ecx & RDRAND_MASK != 0
}

fn rdrand_available() -> bool {
    // SAFETY: CPUID leaf 1 is available on x86-64 processors.
    let features = unsafe { core::arch::x86_64::__cpuid(1) };
    rdrand_supported(features.ecx)
}

fn rdrand_word() -> Option<u64> {
    let value: u64;
    let success: u8;
    // SAFETY: callers check CPUID.1:ECX.RDRAND before requesting words. The
    // instruction updates CF; SETC captures it without preserving flags.
    unsafe {
        core::arch::asm!(
            "rdrand {value}",
            "setc {success}",
            value = lateout(reg) value,
            success = lateout(reg_byte) success,
            options(nomem, nostack)
        );
    }
    if success != 0 { Some(value) } else { None }
}

fn fill_with_rng(
    output: &mut [u8],
    mut next_word: impl FnMut() -> Option<u64>,
) -> Result<usize, i64> {
    let mut written = 0usize;
    while written < output.len() {
        let mut attempts = 0u32;
        let word = loop {
            if let Some(value) = next_word() {
                break Some(value);
            }
            attempts += 1;
            if attempts >= RDRAND_RETRY_LIMIT {
                break None;
            }
        };

        let Some(value) = word else {
            return if written == 0 {
                Err(ERRNO_EAGAIN)
            } else {
                Ok(written)
            };
        };

        let bytes = value.to_le_bytes();
        let remaining = output.len() - written;
        let amount = core::cmp::min(remaining, bytes.len());
        let Some(destination) = output.get_mut(written..written + amount) else {
            return Err(ERRNO_EINVAL);
        };
        let Some(source) = bytes.get(..amount) else {
            return Err(ERRNO_EINVAL);
        };
        destination.copy_from_slice(source);
        written += amount;
    }
    Ok(written)
}

/// Return whether this CPU advertises the RDRAND instruction.
///
/// This small query exists for host-harness tests; syscall entry uses its
/// captured CPUID record for the production feature gate.
#[no_mangle]
pub extern "sysv64" fn kernel_user_getrandom_rdrand_supported() -> u32 {
    u32::from(rdrand_available())
}

/// Fill up to 4096 bytes and return the number written, or a Linux errno.
///
/// # Safety
/// For nonzero count, output must point to a writable range of at least
/// min(count, 4096) bytes which syscall entry has validated. The pointer
/// may be unaligned.
#[no_mangle]
pub unsafe extern "sysv64" fn kernel_user_getrandom_fill(
    output: *mut u8,
    count: u64,
) -> i64 {
    if count == 0 {
        return 0;
    }
    if output.is_null() {
        return ERRNO_EFAULT;
    }
    if !rdrand_available() {
        return ERRNO_ENOSYS;
    }

    let length = core::cmp::min(count, MAX_RANDOM_BYTES) as usize;
    // SAFETY: syscall entry validates the capped output range before calling.
    let destination = unsafe { core::slice::from_raw_parts_mut(output, length) };
    match fill_with_rng(destination, rdrand_word) {
        Ok(written) => written as i64,
        Err(error) => error,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fills_full_words_and_a_little_endian_tail() {
        let mut output = [0xa5u8; 10];
        let mut words = [
            Some(0x0807_0605_0403_0201),
            Some(0x100f_0e0d_0c0b_0a09),
        ]
        .into_iter();
        assert_eq!(fill_with_rng(&mut output, || words.next().flatten()), Ok(10));
        assert_eq!(output, [1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
    }

    #[test]
    fn exhausted_retries_before_the_first_word_return_eagain() {
        let mut calls = 0u32;
        let mut output = [0xa5u8; 8];
        assert_eq!(
            fill_with_rng(&mut output, || {
                calls += 1;
                None
            }),
            Err(ERRNO_EAGAIN)
        );
        assert_eq!(calls, RDRAND_RETRY_LIMIT);
        assert_eq!(output, [0xa5; 8]);
    }

    #[test]
    fn exhausted_retries_after_a_word_return_a_short_read() {
        let mut calls = 0u32;
        let mut output = [0xa5u8; 16];
        assert_eq!(
            fill_with_rng(&mut output, || {
                calls += 1;
                if calls == 1 { Some(0x0807_0605_0403_0201) } else { None }
            }),
            Ok(8)
        );
        assert_eq!(&output[..8], &[1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(&output[8..], &[0xa5; 8]);
        assert_eq!(calls, RDRAND_RETRY_LIMIT + 1);
    }

    #[test]
    fn empty_output_does_not_request_a_random_word() {
        let mut calls = 0;
        let mut output = [];
        assert_eq!(
            fill_with_rng(&mut output, || {
                calls += 1;
                None
            }),
            Ok(0)
        );
        assert_eq!(calls, 0);
    }

    #[test]
    fn cpuid_feature_query_reads_the_rdrand_bit() {
        assert!(!rdrand_supported(0));
        assert!(rdrand_supported(RDRAND_MASK));
        assert!(!rdrand_supported(1 << 29));
    }
}
