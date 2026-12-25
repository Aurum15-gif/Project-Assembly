//! Linux time() and times() syscalls backed by the calibrated TSC.

const USER_HZ: u64 = 100;
pub(super) const TMS_SIZE: usize = 32;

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

fn epoch_seconds_at(tsc_now: u64, tsc_base: u64, tsc_hz: u64, epoch: u64) -> u64 {
    if tsc_hz == 0 {
        return epoch;
    }
    epoch.wrapping_add(tsc_now.wrapping_sub(tsc_base) / tsc_hz)
}

fn clock_ticks_at(tsc_now: u64, tsc_base: u64, tsc_hz: u64) -> u64 {
    if tsc_hz == 0 {
        return 0;
    }
    let ticks_per_clock_tick = tsc_hz / USER_HZ;
    if ticks_per_clock_tick == 0 {
        return 0;
    }
    tsc_now.wrapping_sub(tsc_base) / ticks_per_clock_tick
}

/// Return epoch seconds and optionally store the same value in user memory.
///
/// # Safety
/// user_seconds must be null or point to an eight-byte writable range that
/// the syscall entry has validated. The pointer may be unaligned.
pub unsafe extern "sysv64" fn kernel_user_time_read(
    user_seconds: *mut u64,
    tsc_base: u64,
    tsc_hz: u64,
    boot_epoch_seconds: u64,
) -> i64 {
    let tsc_now = if tsc_hz == 0 { 0 } else { read_tsc() };
    let seconds = epoch_seconds_at(tsc_now, tsc_base, tsc_hz, boot_epoch_seconds);

    if !user_seconds.is_null() {
        // SAFETY: the syscall entry validated the complete eight-byte output
        // range before calling this function; x86 permits unaligned stores.
        unsafe { core::ptr::write_unaligned(user_seconds, seconds) };
    }
    seconds as i64
}

/// Clock ticks of `USER_HZ` in this processor time.
pub(super) fn clock_ticks(time: u64, hz: u64) -> u64 {
    clock_ticks_at(time, 0, hz)
}

/// Tell the processor times of the process and of its children, and return elapsed USER_HZ clock ticks.
///
/// # Safety
/// user_tms must be null or point to a 32-byte writable range that the
/// syscall entry has validated. Byte writes do not require alignment.
pub unsafe fn kernel_user_times_read(
    user_tms: *mut u8,
    tsc_base: u64,
    tsc_hz: u64,
    used: [u64; 2],
) -> i64 {
    if !user_tms.is_null() {
        let [own, children] = used.map(|time| clock_ticks(time, tsc_hz));
        // All of it counts as time outside the kernel.
        // SAFETY: the syscall entry validated all 32 bytes before calling.
        unsafe { user_tms.cast::<[u64; 4]>().write_unaligned([own, 0, children, 0]) };
    }

    if tsc_hz == 0 {
        return 0;
    }
    let ticks_per_clock_tick = tsc_hz / USER_HZ;
    if ticks_per_clock_tick == 0 {
        return 0;
    }

    clock_ticks_at(read_tsc(), tsc_base, tsc_hz) as i64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn time_uses_epoch_when_tsc_is_uncalibrated() {
        assert_eq!(epoch_seconds_at(u64::MAX, 100, 0, 1_700_000_000), 1_700_000_000);
    }

    #[test]
    fn time_converts_wrapping_tsc_delta_to_whole_seconds() {
        assert_eq!(epoch_seconds_at(1_050, 50, 100, 1_700_000_000), 1_700_000_010);
        assert_eq!(epoch_seconds_at(5, u64::MAX - 4, 2, 100), 105);
        assert_eq!(epoch_seconds_at(1, 0, 1, u64::MAX), 0);
    }

    #[test]
    fn times_converts_tsc_delta_to_user_hz_ticks() {
        assert_eq!(clock_ticks_at(1_300, 100, 1_000), 120);
        assert_eq!(clock_ticks_at(5, u64::MAX - 4, 100), 10);
    }

    #[test]
    fn times_returns_zero_without_a_usable_tsc_rate() {
        assert_eq!(clock_ticks_at(1_000, 0, 0), 0);
        assert_eq!(clock_ticks_at(1_000, 0, USER_HZ - 1), 0);
    }

    #[test]
    fn time_entry_writes_an_unaligned_time_t() {
        let mut storage = [0u8; 9];
        // SAFETY: offset one leaves exactly eight writable bytes in storage.
        let output = unsafe { storage.as_mut_ptr().add(1).cast::<u64>() };
        // SAFETY: output is a valid eight-byte writable range.
        let result = unsafe { kernel_user_time_read(output, 0, 0, 1234) };
        assert_eq!(result, 1234);
        // SAFETY: the same unaligned eight-byte range was just initialized.
        assert_eq!(unsafe { core::ptr::read_unaligned(output) }, 1234);
    }

    #[test]
    fn times_entry_fills_the_full_unaligned_tms_record() {
        let mut storage = [0xa5u8; TMS_SIZE + 1];
        // SAFETY: offset one leaves a full TMS_SIZE-byte writable range.
        let output = unsafe { storage.as_mut_ptr().add(1) };
        // SAFETY: output points to the complete validated test buffer.
        let result = unsafe { kernel_user_times_read(output, 0, 0, [70, 80]) };
        assert_eq!(result, 0);
        assert!(storage[1..].iter().all(|byte| *byte == 0));
        // SAFETY: as above.
        unsafe { kernel_user_times_read(output, 0, 1000, [70, 80]) };
        // SAFETY: as above.
        assert_eq!(unsafe { output.cast::<[u64; 4]>().read_unaligned() }, [7, 0, 8, 0]);
    }
}
