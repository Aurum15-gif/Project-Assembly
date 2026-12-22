//! Linux nanosleep/clock_nanosleep validation and calibrated TSC waits.

const CLOCK_REALTIME: u64 = 0;
const CLOCK_MONOTONIC: u64 = 1;
const CLOCK_MONOTONIC_RAW: u64 = 4;
const CLOCK_BOOTTIME: u64 = 7;
const TIMER_ABSTIME: u64 = 1;
const NSEC_PER_SEC: u64 = 1_000_000_000;
const SLEEP_MAX_SECONDS: u64 = 1_000_000_000;
const TIMESPEC_SIZE: u64 = 16;

const ERRNO_EFAULT: i64 = -14;
const ERRNO_EINVAL: i64 = -22;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Timespec {
    seconds: u64,
    nanoseconds: u64,
}

#[inline]
fn valid_clock(clock: u64) -> bool {
    matches!(clock, CLOCK_REALTIME | CLOCK_MONOTONIC | CLOCK_MONOTONIC_RAW | CLOCK_BOOTTIME)
}

#[inline]
fn valid_timespec(value: Timespec) -> bool {
    value.seconds <= SLEEP_MAX_SECONDS && value.nanoseconds < NSEC_PER_SEC
}

/// Read a timespec through unaligned accesses.
///
/// # Safety
/// The caller must validate the full 16-byte input range before this read.
unsafe fn read_timespec(address: u64) -> Timespec {
    // SAFETY: caller validated all sixteen input bytes before reading.
    unsafe {
        Timespec {
            seconds: core::ptr::read_unaligned(address as *const u64),
            nanoseconds: core::ptr::read_unaligned(address.wrapping_add(8) as *const u64),
        }
    }
}

/// Return ceil/truncated TSC ticks using the same multiply/divide sequence as
/// the previous x86 syscall path (unsigned 128-bit product, divided by 1e9).
pub(super) fn ticks_for_nanoseconds(nanoseconds: u64, tsc_hz: u64) -> u64 {
    let ticks: u64;
    // SAFETY: MUL produces the full RDX:RAX product and DIV performs unsigned
    // division by the fixed nonzero NSEC_PER_SEC constant.
    unsafe {
        core::arch::asm!(
            "mul rcx",
            "div r8",
            inlateout("rax") nanoseconds => ticks,
            in("rcx") tsc_hz,
            in("r8") NSEC_PER_SEC,
            lateout("rdx") _,
            options(nostack)
        );
    }
    ticks
}

/// The seconds and nanoseconds until this processor time.
#[cfg(target_os = "none")]
pub(crate) fn time_until(deadline: u64) -> [u64; 2] {
    let (_, hz, _) = super::clock_entry::clock_snapshot();
    let ticks = deadline.saturating_sub(read_tsc());
    match (ticks.checked_div(hz), ticks.checked_rem(hz)) {
        // The rest is below the frequency, so its product fits.
        (Some(seconds), Some(rest)) => [seconds, rest.saturating_mul(NSEC_PER_SEC) / hz.max(1)],
        _ => [0; 2],
    }
}

#[inline]
fn read_tsc() -> u64 {
    let low: u32;
    let high: u32;
    // SAFETY: RDTSC is available on the target x86-64 CPU.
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

#[inline]
fn pause_cpu() {
    // SAFETY: PAUSE is a non-privileged hint and does not access memory.
    unsafe { core::arch::asm!("pause", options(nomem, nostack, preserves_flags)) };
}

fn spin_until<R, P>(deadline: u64, read_clock: &mut R, pause: &mut P)
where
    R: FnMut() -> u64,
    P: FnMut(),
{
    // The kernel lets other processes run until then.
    #[cfg(target_os = "none")]
    {
        let _ = (read_clock, pause);
        crate::process::kernel::sleep_until(deadline);
    }
    #[cfg(not(target_os = "none"))]
    while read_clock() < deadline {
        pause();
    }
}

/// Relative nanosleep implementation with an injectable user-range checker.
///
/// # Safety
/// A successful range check must guarantee that all 16 request bytes remain
/// readable until the timespec has been copied.
unsafe fn nanosleep_with_validator<F, R, P>(
    request: u64,
    tsc_hz: u64,
    mut is_readable: F,
    mut read_clock: R,
    mut pause: P,
) -> i64
where
    F: FnMut(u64, u64) -> bool,
    R: FnMut() -> u64,
    P: FnMut(),
{
    if !is_readable(request, TIMESPEC_SIZE) {
        return ERRNO_EFAULT;
    }
    // SAFETY: the validator accepted the full timespec range.
    let value = unsafe { read_timespec(request) };
    if !valid_timespec(value) || tsc_hz == 0 {
        return ERRNO_EINVAL;
    }

    // The one-billion-second bound keeps this sum within u64.
    let nanoseconds = value.seconds * NSEC_PER_SEC + value.nanoseconds;
    let ticks = ticks_for_nanoseconds(nanoseconds, tsc_hz);
    let deadline = read_clock().wrapping_add(ticks);
    spin_until(deadline, &mut read_clock, &mut pause);
    0
}

/// Absolute/relative clock_nanosleep implementation for the supported clocks.
///
/// Relative requests use nanosleep's timing origin. Absolute REALTIME requests
/// are translated from epoch seconds to seconds since the boot-time clock.
unsafe fn clock_nanosleep_with_validator<F, R, P>(
    clock: u64,
    flags: u64,
    request: u64,
    tsc_base: u64,
    tsc_hz: u64,
    boot_epoch_seconds: u64,
    mut is_readable: F,
    mut read_clock: R,
    mut pause: P,
) -> i64
where
    F: FnMut(u64, u64) -> bool,
    R: FnMut() -> u64,
    P: FnMut(),
{
    if !valid_clock(clock) || flags & !TIMER_ABSTIME != 0 {
        return ERRNO_EINVAL;
    }
    if flags == 0 {
        // SAFETY: relative clock_nanosleep has the same input and result
        // semantics as nanosleep in the existing syscall path.
        return unsafe {
            nanosleep_with_validator(
                request,
                tsc_hz,
                &mut is_readable,
                &mut read_clock,
                &mut pause,
            )
        };
    }
    if !is_readable(request, TIMESPEC_SIZE) {
        return ERRNO_EFAULT;
    }
    // SAFETY: the validator accepted the complete 16-byte timespec.
    let mut value = unsafe { read_timespec(request) };
    if value.nanoseconds >= NSEC_PER_SEC || tsc_hz == 0 {
        return ERRNO_EINVAL;
    }

    if clock == CLOCK_REALTIME {
        if value.seconds < boot_epoch_seconds {
            return 0;
        }
        value.seconds -= boot_epoch_seconds;
    }
    if value.seconds > SLEEP_MAX_SECONDS {
        return ERRNO_EINVAL;
    }

    let nanoseconds = value.seconds * NSEC_PER_SEC + value.nanoseconds;
    let ticks = ticks_for_nanoseconds(nanoseconds, tsc_hz);
    let deadline = tsc_base.wrapping_add(ticks);
    spin_until(deadline, &mut read_clock, &mut pause);
    0
}

extern "sysv64" {
    fn kernel_user_range_readable(address: u64, length: u64) -> u32;
}

/// Linux nanosleep(request, rem) implementation.
///
/// Signals cannot interrupt a sleep yet, so the remainder pointer is intentionally left untouched.
#[no_mangle]
pub unsafe extern "sysv64" fn kernel_user_nanosleep(
    request: u64,
    tsc_hz: u64,
) -> i64 {
    // SAFETY: the kernel range checker validates all 16 input bytes.
    unsafe {
        nanosleep_with_validator(
            request,
            tsc_hz,
            |address, length| {
                // SAFETY: kernel_user_range_readable validates this user range.
                unsafe { kernel_user_range_readable(address, length) != 0 }
            },
            read_tsc,
            pause_cpu,
        )
    }
}

/// Linux clock_nanosleep(clock, flags, request, remainder) implementation.
///
/// The remainder is unused because signals cannot interrupt a sleep yet.
#[no_mangle]
pub unsafe extern "sysv64" fn kernel_user_clock_nanosleep(
    clock: u64,
    flags: u64,
    request: u64,
    tsc_base: u64,
    tsc_hz: u64,
    boot_epoch_seconds: u64,
) -> i64 {
    // SAFETY: the kernel range checker validates all 16 input bytes.
    unsafe {
        clock_nanosleep_with_validator(
            clock,
            flags,
            request,
            tsc_base,
            tsc_hz,
            boot_epoch_seconds,
            |address, length| {
                // SAFETY: kernel_user_range_readable validates this user range.
                unsafe { kernel_user_range_readable(address, length) != 0 }
            },
            read_tsc,
            pause_cpu,
        )
    }
}

/// Host harness entry point using live userspace buffers.
#[cfg(not(target_os = "none"))]
#[no_mangle]
pub extern "sysv64" fn kernel_user_nanosleep_host(
    request: u64,
    tsc_hz: u64,
) -> i64 {
    // SAFETY: host tests pass live timespec objects; null is rejected by the validator.
    unsafe {
        nanosleep_with_validator(
            request,
            tsc_hz,
            |address, length| address != 0 && length == TIMESPEC_SIZE,
            read_tsc,
            pause_cpu,
        )
    }
}

/// Host harness entry point for absolute and relative clock_nanosleep tests.
#[cfg(not(target_os = "none"))]
#[no_mangle]
pub extern "sysv64" fn kernel_user_clock_nanosleep_host(
    clock: u64,
    flags: u64,
    request: u64,
    tsc_base: u64,
    tsc_hz: u64,
    boot_epoch_seconds: u64,
) -> i64 {
    // SAFETY: host tests pass live timespec objects; null is rejected by the validator.
    unsafe {
        clock_nanosleep_with_validator(
            clock,
            flags,
            request,
            tsc_base,
            tsc_hz,
            boot_epoch_seconds,
            |address, length| address != 0 && length == TIMESPEC_SIZE,
            read_tsc,
            pause_cpu,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn relative<F, R, P>(
        request: u64,
        tsc_hz: u64,
        readable: F,
        read_clock: R,
        pause: P,
    ) -> i64
    where
        F: FnMut(u64, u64) -> bool,
        R: FnMut() -> u64,
        P: FnMut(),
    {
        // SAFETY: each test passes a valid local timespec or rejects its address.
        unsafe {
            nanosleep_with_validator(request, tsc_hz, readable, read_clock, pause)
        }
    }

    fn absolute<F, R, P>(
        clock: u64,
        flags: u64,
        request: u64,
        tsc_base: u64,
        tsc_hz: u64,
        epoch: u64,
        readable: F,
        read_clock: R,
        pause: P,
    ) -> i64
    where
        F: FnMut(u64, u64) -> bool,
        R: FnMut() -> u64,
        P: FnMut(),
    {
        // SAFETY: each test passes a valid local timespec or rejects its address.
        unsafe {
            clock_nanosleep_with_validator(
                clock, flags, request, tsc_base, tsc_hz, epoch, readable, read_clock, pause
            )
        }
    }

    #[test]
    fn validates_relative_pointer_fields_and_rate_in_order() {
        let valid = [0u64, 0u64];
        let invalid_nsec = [0u64, NSEC_PER_SEC];
        let too_long = [SLEEP_MAX_SECONDS + 1, 0];
        let mut range_calls = 0;
        assert_eq!(relative(0, 1, |_, _| { range_calls += 1; false }, || 0, || {}), ERRNO_EFAULT);
        assert_eq!(range_calls, 1);
        assert_eq!(
            relative(too_long.as_ptr() as u64, 0, |_, _| true, || 0, || {}),
            ERRNO_EINVAL
        );
        assert_eq!(
            relative(invalid_nsec.as_ptr() as u64, 1, |_, _| true, || 0, || {}),
            ERRNO_EINVAL
        );
        assert_eq!(
            relative(valid.as_ptr() as u64, 0, |_, _| true, || 0, || {}),
            ERRNO_EINVAL
        );
    }

    #[test]
    fn relative_sleep_uses_calibrated_ticks_and_spins_until_deadline() {
        let request = [0u64, 2u64];
        let mut clock_value = 100u64;
        let mut pause_count = 0u32;
        let result = relative(
            request.as_ptr() as u64,
            3 * NSEC_PER_SEC,
            |address, length| address == request.as_ptr() as u64 && length == TIMESPEC_SIZE,
            || { let value = clock_value; clock_value += 1; value },
            || pause_count += 1,
        );
        assert_eq!(result, 0);
        assert_eq!(clock_value, 107);
        assert_eq!(pause_count, 5);
    }

    #[test]
    fn clock_validation_precedes_pointer_checks_and_flags_are_exact() {
        let mut calls = 0;
        assert_eq!(
            absolute(2, 0, 0, 0, 1, 0, |_, _| { calls += 1; false }, || 0, || {}),
            ERRNO_EINVAL
        );
        assert_eq!(
            absolute(CLOCK_MONOTONIC, 2, 0, 0, 1, 0, |_, _| { calls += 1; false }, || 0, || {}),
            ERRNO_EINVAL
        );
        assert_eq!(calls, 0);
    }

    #[test]
    fn absolute_realtime_deadline_before_boot_epoch_is_already_expired() {
        let request = [999u64, NSEC_PER_SEC - 1];
        let mut clock_reads = 0;
        let mut pauses = 0;
        assert_eq!(
            absolute(
                CLOCK_REALTIME, TIMER_ABSTIME, request.as_ptr() as u64,
                1000, NSEC_PER_SEC, 1000,
                |_, length| length == TIMESPEC_SIZE,
                || { clock_reads += 1; 0 },
                || pauses += 1,
            ),
            0
        );
        assert_eq!(clock_reads, 0);
        assert_eq!(pauses, 0);
    }

    #[test]
    fn absolute_monotonic_deadline_uses_tsc_base_without_epoch_offset() {
        let request = [0u64, 3u64];
        let mut reads = 0;
        let mut pauses = 0;
        assert_eq!(
            absolute(
                CLOCK_MONOTONIC, TIMER_ABSTIME, request.as_ptr() as u64,
                500, NSEC_PER_SEC, 1000,
                |_, _| true,
                || { reads += 1; 503 },
                || pauses += 1,
            ),
            0
        );
        assert_eq!(reads, 1);
        assert_eq!(pauses, 0);
    }
}
