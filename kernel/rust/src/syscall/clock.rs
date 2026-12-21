//! Linux clock_gettime(), clock_getres() and gettimeofday() output helpers.

const NSEC_PER_SEC: u64 = 1_000_000_000;
const NSEC_PER_USEC: u64 = 1_000;
const ERRNO_EFAULT: i64 = -14;
const ERRNO_EINVAL: i64 = -22;

#[inline]
pub(super) fn read_tsc() -> u64 {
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

fn elapsed_nanoseconds_at(tsc_now: u64, tsc_base: u64, tsc_hz: u64) -> u64 {
    if tsc_hz == 0 {
        return 0;
    }
    let delta = tsc_now.wrapping_sub(tsc_base);
    let nanoseconds: u64;
    // Match the existing x86 path: unsigned 128-bit product in RDX:RAX,
    // followed by DIV with the calibrated TSC rate. Avoids a u128 division
    // runtime helper in the no_std kernel.
    unsafe {
        core::arch::asm!(
            "mul rcx",
            "div r8",
            inlateout("rax") delta => nanoseconds,
            in("rcx") NSEC_PER_SEC,
            in("r8") tsc_hz,
            lateout("rdx") _,
            options(nostack)
        );
    }
    nanoseconds
}

fn timespec_at(
    tsc_now: u64,
    tsc_base: u64,
    tsc_hz: u64,
    seconds_offset: u64,
) -> (u64, u64) {
    let nanoseconds = elapsed_nanoseconds_at(tsc_now, tsc_base, tsc_hz);
    (
        seconds_offset.wrapping_add(nanoseconds / NSEC_PER_SEC),
        nanoseconds % NSEC_PER_SEC,
    )
}

fn timeval_at(
    tsc_now: u64,
    tsc_base: u64,
    tsc_hz: u64,
    epoch_seconds: u64,
) -> (u64, u64) {
    let (seconds, nanoseconds) = timespec_at(tsc_now, tsc_base, tsc_hz, epoch_seconds);
    (seconds, nanoseconds / NSEC_PER_USEC)
}

/// Fill a timespec with the selected clock's epoch offset and TSC uptime.
///
/// # Safety
/// output must point to a writable 16-byte range validated by syscall entry.
/// The pointer may be unaligned.
#[no_mangle]
pub unsafe extern "sysv64" fn kernel_user_clock_gettime(
    output: *mut u8,
    tsc_base: u64,
    tsc_hz: u64,
    seconds_offset: u64,
) -> i64 {
    if output.is_null() {
        return ERRNO_EFAULT;
    }
    if tsc_hz == 0 {
        return ERRNO_EINVAL;
    }
    let (seconds, nanoseconds) = timespec_at(read_tsc(), tsc_base, tsc_hz, seconds_offset);
    // SAFETY: syscall entry validated the complete timespec; fields are
    // written unaligned to preserve the original x86 behavior.
    unsafe {
        core::ptr::write_unaligned(output.cast::<u64>(), seconds);
        core::ptr::write_unaligned(output.add(8).cast::<u64>(), nanoseconds);
    }
    0
}

/// Write a one-nanosecond clock resolution; a null result pointer is allowed.
///
/// # Safety
/// output must be null or point to a writable 16-byte range validated by
/// syscall entry. The pointer may be unaligned.
#[no_mangle]
pub unsafe extern "sysv64" fn kernel_user_clock_getres(output: *mut u8) -> i64 {
    if !output.is_null() {
        // SAFETY: syscall entry validated the complete timespec.
        unsafe {
            core::ptr::write_unaligned(output.cast::<u64>(), 0);
            core::ptr::write_unaligned(output.add(8).cast::<u64>(), 1);
        }
    }
    0
}

/// Fill optional timeval and timezone outputs.
///
/// # Safety
/// Each non-null output pointer must designate its complete writable range:
/// 16 bytes for timeval and 8 bytes for timezone. Syscall entry validates
/// both ranges before calling; pointers may be unaligned.
#[no_mangle]
pub unsafe extern "sysv64" fn kernel_user_gettimeofday(
    timeval: *mut u8,
    timezone: *mut u64,
    tsc_base: u64,
    tsc_hz: u64,
    epoch_seconds: u64,
    timezone_value: u64,
) -> i64 {
    if !timezone.is_null() {
        // SAFETY: the syscall entry validated all eight timezone output bytes.
        unsafe { core::ptr::write_unaligned(timezone, timezone_value) };
    }
    if !timeval.is_null() {
        let nanoseconds = if tsc_hz == 0 {
            0
        } else {
            elapsed_nanoseconds_at(read_tsc(), tsc_base, tsc_hz)
        };
        let seconds = epoch_seconds.wrapping_add(nanoseconds / NSEC_PER_SEC);
        let microseconds = (nanoseconds % NSEC_PER_SEC) / NSEC_PER_USEC;
        // SAFETY: the syscall entry validated all 16 timeval output bytes.
        unsafe {
            core::ptr::write_unaligned(timeval.cast::<u64>(), seconds);
            core::ptr::write_unaligned(timeval.add(8).cast::<u64>(), microseconds);
        }
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn converts_tsc_delta_to_nanoseconds_with_wraparound() {
        assert_eq!(elapsed_nanoseconds_at(1_000_000_050, 50, 1_000_000_000), 1_000_000_000);
        assert_eq!(elapsed_nanoseconds_at(5, u64::MAX - 4, 2), 5_000_000_000);
        assert_eq!(elapsed_nanoseconds_at(1_000, 0, 0), 0);
    }

    #[test]
    fn builds_monotonic_and_realtime_timespec_values() {
        assert_eq!(timespec_at(1_500_000_000, 500_000_000, 2_000_000_000, 7), (7, 500_000_000));
        assert_eq!(timespec_at(2_500_000_000, 500_000_000, 1_000_000_000, 1_700_000_000), (1_700_000_002, 0));
    }

    #[test]
    fn converts_timespec_remainder_to_microseconds() {
        assert_eq!(timeval_at(1_250_000_000, 250_000_000, 2_000_000_000, 100), (100, 500_000));
        assert_eq!(timeval_at(9, 0, 0, 123), (123, 0));
    }

    #[test]
    fn clock_gettime_writes_an_unaligned_timespec() {
        let mut storage = [0xa5u8; 17];
        // SAFETY: offset one leaves a full 16-byte timespec.
        let output = unsafe { storage.as_mut_ptr().add(1) };
        // SAFETY: output points to 16 writable bytes; the huge rate keeps
        // the elapsed subsecond value bounded while exercising the live TSC.
        let result = unsafe { kernel_user_clock_gettime(output, 0, u64::MAX, 9) };
        assert_eq!(result, 0);
        // SAFETY: the helper just initialized both unaligned qwords.
        assert_eq!(unsafe { core::ptr::read_unaligned(output.cast::<u64>()) }, 9);
        // SAFETY: the second qword is inside the same initialized record.
        assert!(unsafe { core::ptr::read_unaligned(output.add(8).cast::<u64>()) } < NSEC_PER_SEC);
    }

    #[test]
    fn clock_getres_allows_null_and_writes_one_nanosecond_when_present() {
        // SAFETY: null is explicitly accepted.
        assert_eq!(unsafe { kernel_user_clock_getres(core::ptr::null_mut()) }, 0);
        let mut storage = [0xa5u8; 17];
        // SAFETY: offset one leaves a full 16-byte timespec.
        let output = unsafe { storage.as_mut_ptr().add(1) };
        // SAFETY: output points to the complete writable record.
        assert_eq!(unsafe { kernel_user_clock_getres(output) }, 0);
        // SAFETY: the helper initialized both unaligned fields.
        assert_eq!(unsafe { core::ptr::read_unaligned(output.cast::<u64>()) }, 0);
        // SAFETY: the second qword is within the initialized timespec.
        assert_eq!(unsafe { core::ptr::read_unaligned(output.add(8).cast::<u64>()) }, 1);
    }

    #[test]
    fn gettimeofday_writes_unaligned_timeval_and_timezone() {
        let mut tv_storage = [0xa5u8; 17];
        let mut tz_storage = [0xa5u8; 9];
        // SAFETY: each offset leaves the complete requested output range.
        let tv = unsafe { tv_storage.as_mut_ptr().add(1) };
        let tz = unsafe { tz_storage.as_mut_ptr().add(1).cast::<u64>() };
        // SAFETY: both output ranges are valid; hz=0 selects the boot-epoch fallback.
        assert_eq!(unsafe { kernel_user_gettimeofday(tv, tz, 0, 0, 1_700_000_000, 0xffff_ffff_ffff_ffc4) }, 0);
        // SAFETY: the helper just initialized each unaligned qword.
        assert_eq!(unsafe { core::ptr::read_unaligned(tv.cast::<u64>()) }, 1_700_000_000);
        // SAFETY: second timeval field is part of the initialized record.
        assert_eq!(unsafe { core::ptr::read_unaligned(tv.add(8).cast::<u64>()) }, 0);
        // SAFETY: timezone storage has eight initialized bytes from offset one.
        assert_eq!(unsafe { core::ptr::read_unaligned(tz) }, 0xffff_ffff_ffff_ffc4);
    }

    #[test]
    fn gettimeofday_can_write_timezone_without_a_timeval() {
        let mut timezone = 0u64;
        // SAFETY: timezone points to eight writable bytes; a null timeval is allowed.
        assert_eq!(unsafe { kernel_user_gettimeofday(core::ptr::null_mut(), &mut timezone, 0, 0, 1, 42) }, 0);
        assert_eq!(timezone, 42);
    }

    #[test]
    fn rejects_invalid_clock_gettime_output_and_uncalibrated_rate() {
        // SAFETY: null is handled before any dereference.
        assert_eq!(unsafe { kernel_user_clock_gettime(core::ptr::null_mut(), 0, 1, 0) }, ERRNO_EFAULT);
        let mut output = [0u8; 16];
        // SAFETY: output is a valid 16-byte buffer; the zero rate is rejected.
        assert_eq!(unsafe { kernel_user_clock_gettime(output.as_mut_ptr(), 0, 0, 0) }, ERRNO_EINVAL);
    }
}
