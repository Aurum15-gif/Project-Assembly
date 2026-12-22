//! Read-only Linux adjtimex() and CLOCK_REALTIME clock_adjtime() output.

pub(super) const TIMEX_SIZE: usize = 208;
const NSEC_PER_SEC: u64 = 1_000_000_000;
const NSEC_PER_USEC: u64 = 1_000;
const ERRNO_EFAULT: i64 = -14;
const TIME_ERROR: i64 = 5;

#[inline]
fn read_tsc() -> u64 {
    let low: u32;
    let high: u32;
    // SAFETY: RDTSC is available on the target x86-64 CPU. It reads the
    // timestamp counter without accessing memory or changing the flags.
    unsafe {
        core::arch::asm!(
            "rdtsc",
            lateout("eax") low,
            lateout("edx") high,
            options(nomem, nostack, preserves_flags)
        );
    }
    (u64::from(high) << 32) | u64::from(low)
}

/// Nanoseconds since the kernel started.
pub(super) fn elapsed_nanoseconds(tsc_base: u64, tsc_hz: u64) -> u64 {
    elapsed_nanoseconds_at(read_tsc(), tsc_base, tsc_hz)
}

fn elapsed_nanoseconds_at(tsc_now: u64, tsc_base: u64, tsc_hz: u64) -> u64 {
    if tsc_hz == 0 {
        return 0;
    }

    let delta = tsc_now.wrapping_sub(tsc_base);
    let nanoseconds: u64;
    // Preserve the original x86 128-by-64-bit conversion without pulling a
    // wide-integer division helper into the no_std kernel.
    unsafe {
        core::arch::asm!(
            "mul rcx",
            "div r8",
            inlateout("rax") delta => nanoseconds,
            in("rcx") NSEC_PER_SEC,
            in("r8") tsc_hz,
            lateout("rdx") _,
            options(nomem, nostack)
        );
    }
    nanoseconds
}

fn wall_time_at(
    tsc_now: u64,
    tsc_base: u64,
    tsc_hz: u64,
    boot_epoch_seconds: u64,
) -> (u64, u64) {
    let nanoseconds = elapsed_nanoseconds_at(tsc_now, tsc_base, tsc_hz);
    let seconds = boot_epoch_seconds.wrapping_add(nanoseconds / NSEC_PER_SEC);
    let microseconds = (nanoseconds % NSEC_PER_SEC) / NSEC_PER_USEC;
    (seconds, microseconds)
}

/// Zero and populate the Linux x86-64 struct timex read-only clock fields.
///
/// # Safety
/// info must point to a writable TIMEX_SIZE-byte range. The pointer may be
/// unaligned, as user structs need not satisfy kernel alignment.
unsafe fn write_timex(info: *mut u8, seconds: u64, microseconds: u64) {
    // SAFETY: callers prove the complete 208-byte output range is writable.
    unsafe {
        core::ptr::write_bytes(info, 0, TIMEX_SIZE);
        core::ptr::write_unaligned(info.add(24).cast::<i64>(), 16_000_000);
        core::ptr::write_unaligned(info.add(32).cast::<i64>(), 16_000_000);
        core::ptr::write_unaligned(info.add(40).cast::<u32>(), 0x40); // STA_UNSYNC
        core::ptr::write_unaligned(info.add(48).cast::<i64>(), 2); // constant
        core::ptr::write_unaligned(info.add(56).cast::<i64>(), 1); // precision, us
        core::ptr::write_unaligned(info.add(64).cast::<i64>(), 500 << 16); // ppm
        core::ptr::write_unaligned(info.add(72).cast::<i64>(), seconds as i64);
        core::ptr::write_unaligned(info.add(80).cast::<i64>(), microseconds as i64);
        core::ptr::write_unaligned(info.add(88).cast::<i64>(), 10_000); // tick, us
    }
}

/// Fill the read-only timex state and return TIME_ERROR, as an unsynchronized
/// clock does. Argument/mode validation remains in the syscall entry.
///
/// # Safety
/// info must be non-null and point to a writable 208-byte range already
/// validated by the syscall entry. The pointer may be unaligned.
#[no_mangle]
pub unsafe extern "sysv64" fn kernel_user_adjtimex_read(
    info: *mut u8,
    tsc_base: u64,
    tsc_hz: u64,
    boot_epoch_seconds: u64,
) -> i64 {
    if info.is_null() {
        return ERRNO_EFAULT;
    }

    let tsc_now = if tsc_hz == 0 { 0 } else { read_tsc() };
    let (seconds, microseconds) =
        wall_time_at(tsc_now, tsc_base, tsc_hz, boot_epoch_seconds);

    // SAFETY: the syscall entry checked the full output range before calling.
    unsafe { write_timex(info, seconds, microseconds) };
    TIME_ERROR
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wall_time_uses_boot_epoch_when_tsc_is_uncalibrated() {
        assert_eq!(wall_time_at(u64::MAX, 123, 0, 1_700_000_000), (1_700_000_000, 0));
    }

    #[test]
    fn wall_time_converts_seconds_and_microseconds_from_tsc_delta() {
        assert_eq!(
            wall_time_at(2_500_000_000, 0, 1_000_000_000, 1_700_000_000),
            (1_700_000_002, 500_000)
        );
        assert_eq!(
            wall_time_at(5, u64::MAX - 4, 2, 10),
            (15, 0)
        );
    }

    #[test]
    fn read_only_timex_fields_and_reserved_bytes_are_exact() {
        let mut storage = [0xa5u8; TIMEX_SIZE + 1];
        // SAFETY: offset one leaves exactly TIMEX_SIZE writable bytes.
        let output = unsafe { storage.as_mut_ptr().add(1) };
        // SAFETY: output points to the complete output buffer.
        unsafe { write_timex(output, 1_700_000_002, 500_000) };

        assert_eq!(storage[0], 0xa5);
        assert_eq!(u64::from_le_bytes(storage[25..33].try_into().unwrap()), 16_000_000);
        assert_eq!(u64::from_le_bytes(storage[33..41].try_into().unwrap()), 16_000_000);
        assert_eq!(u32::from_le_bytes(storage[41..45].try_into().unwrap()), 0x40);
        assert_eq!(i64::from_le_bytes(storage[49..57].try_into().unwrap()), 2);
        assert_eq!(i64::from_le_bytes(storage[57..65].try_into().unwrap()), 1);
        assert_eq!(i64::from_le_bytes(storage[65..73].try_into().unwrap()), 500 << 16);
        assert_eq!(i64::from_le_bytes(storage[73..81].try_into().unwrap()), 1_700_000_002);
        assert_eq!(i64::from_le_bytes(storage[81..89].try_into().unwrap()), 500_000);
        assert_eq!(i64::from_le_bytes(storage[89..97].try_into().unwrap()), 10_000);

        for (offset, byte) in storage[1..].iter().enumerate() {
            let field = (24..32).contains(&offset)
                || (32..40).contains(&offset)
                || (40..44).contains(&offset)
                || (48..56).contains(&offset)
                || (56..64).contains(&offset)
                || (64..72).contains(&offset)
                || (72..80).contains(&offset)
                || (80..88).contains(&offset)
                || (88..96).contains(&offset);
            if !field {
                assert_eq!(*byte, 0, "nonzero reserved byte at offset {offset}");
            }
        }
    }

    #[test]
    fn ffi_returns_efault_for_null_buffer() {
        // SAFETY: null is rejected before dereferencing the pointer.
        assert_eq!(
            unsafe { kernel_user_adjtimex_read(core::ptr::null_mut(), 0, 0, 0) },
            ERRNO_EFAULT
        );
    }
}
