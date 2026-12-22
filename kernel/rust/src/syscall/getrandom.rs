//! Linux getrandom() using bounded RDRAND retries.

const MAX_RANDOM_BYTES: u64 = 4096;
const RDRAND_RETRY_LIMIT: u32 = 10;
const RDRAND_MASK: u32 = 1 << 30;
const ERRNO_EAGAIN: i64 = -11;
const ERRNO_EFAULT: i64 = -14;
const ERRNO_EINVAL: i64 = -22;
const ERRNO_ENOSYS: i64 = -38;

const GRND_VALID_FLAGS: u64 = 7;

extern "sysv64" {
    fn kernel_user_range_writable(address: u64, length: u64) -> u32;
}

fn getrandom_with_hooks<S, V, F>(
    output: u64,
    count: u64,
    flags: u64,
    mut is_supported: S,
    mut is_writable: V,
    mut fill: F,
) -> i64
where
    S: FnMut() -> bool,
    V: FnMut(u64, u64) -> bool,
    F: FnMut(u64, u64) -> i64,
{
    if flags & !GRND_VALID_FLAGS != 0 {
        return ERRNO_EINVAL;
    }
    if count == 0 {
        return 0;
    }
    if !is_supported() {
        return ERRNO_ENOSYS;
    }
    let length = core::cmp::min(count, MAX_RANDOM_BYTES);
    if !is_writable(output, length) {
        return ERRNO_EFAULT;
    }
    fill(output, length)
}

/// Linux getrandom(2): validate flags and the capped destination before filling.
#[no_mangle]
pub extern "sysv64" fn kernel_user_getrandom(output: u64, count: u64, flags: u64) -> i64 {
    getrandom_with_hooks(
        output, count, flags, rdrand_available,
        |address, length| {
            // SAFETY: the kernel range checker validates the complete output range.
            unsafe { kernel_user_range_writable(address, length) != 0 }
        },
        |address, length| {
            // SAFETY: the range is checked immediately before this call.
            unsafe { kernel_user_getrandom_fill(address as *mut u8, length) }
        },
    )
}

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

/// A number for the kernel that others can hardly guess.
#[cfg(target_os = "none")]
pub(crate) fn kernel_word() -> u64 {
    let random = if rdrand_available() { (0..RDRAND_RETRY_LIMIT).find_map(|_| rdrand_word()) } else { None };
    random.unwrap_or_else(|| {
        // SAFETY: reading the time stamp counter has no effects.
        let time = unsafe { core::arch::x86_64::_rdtsc() };
        time.wrapping_mul(0x9E37_79B9_7F4A_7C15).rotate_left(32)
    })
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
    fn syscall_rejects_unknown_flags_before_zero_count_fast_path() {
        let mut support_calls = 0;
        let mut range_calls = 0;
        let mut fill_calls = 0;
        assert_eq!(
            getrandom_with_hooks(0, 0, 8,
                || { support_calls += 1; true },
                |_, _| { range_calls += 1; true },
                |_, _| { fill_calls += 1; 8 }),
            ERRNO_EINVAL
        );
        assert_eq!((support_calls, range_calls, fill_calls), (0, 0, 0));
    }

    #[test]
    fn syscall_zero_count_skips_feature_and_user_range_checks() {
        let mut support_calls = 0;
        let mut range_calls = 0;
        assert_eq!(
            getrandom_with_hooks(0, 0, 7,
                || { support_calls += 1; false },
                |_, _| { range_calls += 1; false },
                |_, _| panic!("zero count must not fill")),
            0
        );
        assert_eq!((support_calls, range_calls), (0, 0));
    }

    #[test]
    fn syscall_reports_enosys_before_checking_the_user_range() {
        let mut range_calls = 0;
        assert_eq!(
            getrandom_with_hooks(0x1000, 16, 0,
                || false,
                |_, _| { range_calls += 1; true },
                |_, _| panic!("unsupported hardware must not fill")),
            ERRNO_ENOSYS
        );
        assert_eq!(range_calls, 0);
    }

    #[test]
    fn syscall_caps_count_and_validates_the_full_destination_before_fill() {
        let mut seen_range = None;
        let mut seen_fill = None;
        assert_eq!(
            getrandom_with_hooks(0x1234, u64::MAX, 7,
                || true,
                |address, length| { seen_range = Some((address, length)); true },
                |address, length| { seen_fill = Some((address, length)); length as i64 }),
            MAX_RANDOM_BYTES as i64
        );
        assert_eq!(seen_range, Some((0x1234, MAX_RANDOM_BYTES)));
        assert_eq!(seen_fill, Some((0x1234, MAX_RANDOM_BYTES)));
        let mut fill_calls = 0;
        assert_eq!(
            getrandom_with_hooks(0x5678, 64, 1,
                || true, |_, _| false,
                |_, _| { fill_calls += 1; 64 }),
            ERRNO_EFAULT
        );
        assert_eq!(fill_calls, 0);
    }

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
