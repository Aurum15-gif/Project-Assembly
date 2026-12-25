//! Linux clock selection, user-memory checks and whole-second clock updates.

use super::plan_query::{kernel_user_range_readable, kernel_user_range_writable};
use super::{adjtimex, clock, scheduling, time, IrqFrame};

const GETTIMEOFDAY: u64 = 96;
const TIMES: u64 = 100;
const ADJTIMEX: u64 = 159;
const SETTIMEOFDAY: u64 = 164;
const TIME: u64 = 201;
const CLOCK_SETTIME: u64 = 227;
const CLOCK_GETTIME: u64 = 228;
const CLOCK_GETRES: u64 = 229;
const CLOCK_ADJTIME: u64 = 305;

const REALTIME: u64 = 0;
const MONOTONIC: u64 = 1;
/// The processor time of the process and of the thread.
const PROCESS_TIME: u64 = 2;
const THREAD_TIME: u64 = 3;
const MONOTONIC_RAW: u64 = 4;
/// These may be behind the others, but here they are not.
const REALTIME_COARSE: u64 = 5;
const MONOTONIC_COARSE: u64 = 6;
const BOOTTIME: u64 = 7;
const CAP_SYS_TIME: u64 = 1 << 25;
const EPERM: i64 = -1;
const EFAULT: i64 = -14;
const EINVAL: i64 = -22;
const EOPNOTSUPP: i64 = -95;

use crate::cpu::timekeeping::{kernel_boot_epoch_seconds, kernel_tsc_base, kernel_tsc_hz};

/// The process or thread whose processor time a clock tells, and whether it is a thread.
/// Zero means the running one. Other clocks have positive numbers.
pub(super) fn owner_of(clock: i32) -> Option<(u32, bool)> {
    const OF_THREAD: i32 = 4;
    // All time counts as the program's own, so three kinds of clocks tell the same. The
    // fourth would be a clock behind a file.
    const KIND: i32 = 3;
    if clock >= 0 {
        return match clock as u64 {
            PROCESS_TIME => Some((0, false)),
            THREAD_TIME => Some((0, true)),
            _ => None,
        };
    }
    (clock & KIND != KIND).then_some((!(clock >> 3) as u32, clock & OF_THREAD != 0))
}

/// Per-process timezone retained by gettimeofday and settimeofday.
#[allow(non_upper_case_globals)]
pub static mut kernel_user_timezone: u64 = 0;

#[inline]
fn tsc_base_pointer() -> *mut u64 { address!(kernel_tsc_base, *mut u64) }

#[inline]
fn tsc_hz_pointer() -> *mut u64 { address!(kernel_tsc_hz, *mut u64) }

#[inline]
fn boot_epoch_pointer() -> *mut u64 { address!(kernel_boot_epoch_seconds, *mut u64) }

#[inline]
fn timezone_pointer() -> *mut u64 { address!(kernel_user_timezone, *mut u64) }

/// Read the shared TSC calibration and wall-clock state for clock syscalls.
pub fn clock_snapshot() -> (u64, u64, u64) {
    // SAFETY: startup writes the calibration and RTC epoch before user mode;
    // syscall entry serializes wall-clock updates.
    unsafe {
        (
            core::ptr::read_volatile(tsc_base_pointer()),
            core::ptr::read_volatile(tsc_hz_pointer()),
            core::ptr::read_volatile(boot_epoch_pointer()),
        )
    }
}

/// Syscall-dispatch entry for the Linux clock/time family.
pub extern "sysv64" fn kernel_user_clock_dispatch(frame: &IrqFrame) -> i64 {
    let (base, hz, _) = clock_snapshot();
    let needs_capability = matches!(
        frame.rax,
        ADJTIMEX | CLOCK_ADJTIME | CLOCK_SETTIME | SETTIMEOFDAY
    );
    // SAFETY: the capability ABI returns the effective set in RAX.
    let effective = if needs_capability { super::credentials::current_effective_capabilities() } else { 0 };
    // SAFETY: these are private kernel-owned globals; the syscall path is serialized.
    let result = unsafe {
        kernel_user_clock_syscall(
            frame,
            base,
            hz,
            &mut *boot_epoch_pointer(),
            &mut *timezone_pointer(),
            effective,
        )
    };
    #[cfg(target_os = "none")]
    if matches!(frame.rax, CLOCK_SETTIME | SETTIMEOFDAY) {
        super::vdso::tell_time();
    }
    result
}

fn optional_output(address: u64, size: u64) -> bool {
    address == 0 || kernel_user_range_writable(address, size) != 0
}

fn read_time(address: u64, fraction_limit: u64) -> Result<i64, i64> {
    if kernel_user_range_readable(address, 16) == 0 {
        return Err(EFAULT);
    }
    // SAFETY: a complete, possibly unaligned timeval or timespec is readable.
    let [seconds, fraction] = unsafe { (address as *const [u64; 2]).read_unaligned() };
    if fraction >= fraction_limit {
        return Err(EINVAL);
    }
    Ok(seconds as i64)
}

fn epoch_at(seconds: u64, now: u64, base: u64, hz: u64) -> Option<u64> {
    let elapsed = now.wrapping_sub(base).checked_div(hz)?;
    // Zero is reserved for a machine without a wall clock.
    Some(seconds.saturating_sub(elapsed).max(1))
}

fn set_wall_clock(
    frame: &IrqFrame,
    base: u64,
    hz: u64,
    epoch: &mut u64,
    timezone: &mut u64,
    effective: u64,
) -> Result<(), i64> {
    let (seconds, zone) = if frame.rax == CLOCK_SETTIME {
        if frame.rdi != REALTIME {
            return Err(EINVAL);
        }
        (Some(read_time(frame.rsi, 1_000_000_000)?), 0)
    } else {
        let seconds = if frame.rdi != 0 {
            Some(read_time(frame.rdi, 1_000_000)?)
        } else {
            None
        };
        (seconds, frame.rsi)
    };

    // A timezone fault precedes the signed seconds and privilege checks.
    if zone != 0 && kernel_user_range_readable(zone, 8) == 0 {
        return Err(EFAULT);
    }
    if seconds.is_some_and(|value| value < 0) {
        return Err(EINVAL);
    }
    if effective & CAP_SYS_TIME == 0 {
        return Err(EPERM);
    }
    if zone != 0 {
        // SAFETY: the entire two-word timezone record was checked above.
        let value = unsafe { (zone as *const u64).read_unaligned() };
        if !(-900..=900).contains(&(value as i32)) {
            return Err(EINVAL);
        }
        // The original ABI commits the zone even if the TSC is uncalibrated.
        *timezone = value;
    }
    if let Some(value) = seconds {
        *epoch = epoch_at(value as u64, clock::read_tsc(), base, hz).ok_or(EINVAL)?;
    }
    Ok(())
}

fn query_timex(frame: &IrqFrame, base: u64, hz: u64, epoch: u64, effective: u64) -> i64 {
    let info = if frame.rax == ADJTIMEX {
        frame.rdi
    } else {
        match frame.rdi {
            REALTIME => frame.rsi,
            1..=9 | 11 => return EOPNOTSUPP,
            _ => return EINVAL,
        }
    };
    if kernel_user_range_writable(info, adjtimex::TIMEX_SIZE as u64) == 0 {
        return EFAULT;
    }
    // SAFETY: the checked writable x86 mapping also permits reading modes.
    if unsafe { (info as *const u32).read_unaligned() } != 0 {
        return if effective & CAP_SYS_TIME == 0 { EPERM } else { EINVAL };
    }
    // SAFETY: the whole timex output was validated before inspecting modes.
    unsafe { adjtimex::kernel_user_adjtimex_read(info as *mut u8, base, hz, epoch) }
}

/// The dispatcher passes the current TSC calibration, two system-wide
/// clock words and the effective capability mask for clock control calls.
pub extern "sysv64" fn kernel_user_clock_syscall(
    frame: &IrqFrame,
    base: u64,
    hz: u64,
    epoch: &mut u64,
    timezone: &mut u64,
    effective: u64,
) -> i64 {
    let (first, second) = (frame.rdi, frame.rsi);
    match frame.rax {
        CLOCK_GETTIME | CLOCK_GETRES => {
            // The number of a clock has 32 bits.
            let first = u64::from(first as u32);
            let used = owner_of(first as i32).map(|(owner, is_thread)| scheduling::time_used_by(owner, is_thread));
            let offset = match first {
                REALTIME | REALTIME_COARSE => *epoch,
                MONOTONIC | MONOTONIC_RAW | MONOTONIC_COARSE | BOOTTIME => 0,
                _ if matches!(used, Some(Some(_))) => 0,
                _ => return EINVAL,
            };
            if frame.rax == CLOCK_GETRES {
                if !optional_output(second, 16) {
                    return EFAULT;
                }
                // SAFETY: the optional output fits a complete timespec.
                return unsafe { clock::kernel_user_clock_getres(second as *mut u8) };
            }
            if hz == 0 || (matches!(first, REALTIME | REALTIME_COARSE) && offset == 0) {
                return EINVAL;
            }
            if kernel_user_range_writable(second, 16) == 0 {
                return EFAULT;
            }
            if let Some(Some(used)) = used {
                const SECOND: u64 = 1_000_000_000;
                let used = clock::nanoseconds(used, hz);
                // SAFETY: as below.
                unsafe { (second as *mut [u64; 2]).write_unaligned([used / SECOND, used % SECOND]) };
                return 0;
            }
            // SAFETY: all 16 bytes of the timespec are writable.
            unsafe { clock::kernel_user_clock_gettime(second as *mut u8, base, hz, offset) }
        }
        GETTIMEOFDAY => {
            if !optional_output(first, 16) || !optional_output(second, 8) {
                return EFAULT;
            }
            // SAFETY: both outputs have been checked before either is written.
            unsafe {
                clock::kernel_user_gettimeofday(
                    first as *mut u8, second as *mut u64, base, hz, *epoch, *timezone,
                )
            }
        }
        TIME => {
            if !optional_output(first, 8) {
                return EFAULT;
            }
            // SAFETY: the optional time_t output is writable.
            unsafe { time::kernel_user_time_read(first as *mut u64, base, hz, *epoch) }
        }
        TIMES => {
            if !optional_output(first, time::TMS_SIZE as u64) {
                return EFAULT;
            }
            let used = [scheduling::used_time().1, scheduling::time_of_children()];
            // SAFETY: as above.
            unsafe { time::kernel_user_times_read(first as *mut u8, base, hz, used) }
        }
        ADJTIMEX | CLOCK_ADJTIME => query_timex(frame, base, hz, *epoch, effective),
        CLOCK_SETTIME | SETTIMEOFDAY => {
            set_wall_clock(frame, base, hz, epoch, timezone, effective).err().unwrap_or(0)
        }
        _ => EINVAL,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dispatcher_wrapper_rejects_unknown_clock_syscall_numbers() {
        let mut frame = IrqFrame::default();
        frame.rax = u64::MAX;
        assert_eq!(kernel_user_clock_dispatch(&frame), EINVAL);
    }

    #[test]
    fn a_clock_names_its_process_or_thread() {
        assert_eq!([0, 1, 2, 3, 7].map(owner_of), [None, None, Some((0, false)), Some((0, true)), None]);
        // What the C library makes for process 5 and thread 6.
        assert_eq!([!5 << 3 | 2, !6 << 3 | 6, !5 << 3, !5 << 3 | 3].map(owner_of),
            [Some((5, false)), Some((6, true)), Some((5, false)), None]);
    }

    #[test]
    fn epoch_uses_elapsed_whole_seconds_and_preserves_nonzero_marker() {
        assert_eq!(epoch_at(100, 540, 15, 100), Some(95));
        assert_eq!(epoch_at(100, 5, u64::MAX - 4, 2), Some(95));
        assert_eq!(epoch_at(5, 500, 0, 100), Some(1));
        assert_eq!(epoch_at(0, 500, 0, 100), Some(1));
        assert_eq!(epoch_at(100, 50, 0, 0), None);
    }
}
