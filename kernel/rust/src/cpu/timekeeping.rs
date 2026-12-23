//! BSP startup timebase calibration and CMOS RTC conversion.

use super::pit::Ports;

const RTC_UIP_POLL_BUDGET: u32 = 1_000_000;
const TSC_CALIBRATION_PIT_TICKS: u16 = 59_659; // 50 ms at 1.193182 MHz.
const TSC_CALIBRATION_PER_SECOND: u64 = 20;
const TSC_CALIBRATION_TRIES: u32 = 5;
/// A doubt of one part in this many is good enough.
const TSC_CALIBRATION_PRECISION: u64 = 10_000;
const TSC_CALIBRATION_POLL_BUDGET: u32 = 100_000_000;

#[no_mangle]
pub static mut kernel_tsc_hz: u64 = 0;
#[no_mangle]
pub static mut kernel_tsc_base: u64 = 0;
#[no_mangle]
pub static mut kernel_boot_epoch_seconds: u64 = 0;

struct HardwarePorts;

impl Ports for HardwarePorts {
    fn read(&mut self, port: u16) -> u8 {
        let value: u8;
        // SAFETY: these are the legacy PIT/CMOS ports used during BSP startup.
        unsafe {
            core::arch::asm!(
                "in al, dx",
                in("dx") port,
                out("al") value,
                options(nomem, nostack, preserves_flags)
            );
        }
        value
    }

    fn write(&mut self, port: u16, value: u8) {
        // SAFETY: these are the legacy PIT/CMOS ports used during BSP startup.
        unsafe {
            core::arch::asm!(
                "out dx, al",
                in("dx") port,
                in("al") value,
                options(nomem, nostack, preserves_flags)
            );
        }
    }
}

#[inline]
fn read_tsc() -> u64 {
    let low: u32;
    let high: u32;
    // SAFETY: RDTSC is available on the x86-64 target and has no memory effects.
    unsafe {
        core::arch::asm!(
            "rdtsc",
            out("eax") low,
            out("edx") high,
            options(nomem, nostack, preserves_flags)
        );
    }
    (u64::from(high) << 32) | u64::from(low)
}

macro_rules! global_u64_pointer {
    ($symbol:ident) => {{
        let address: u64;
        // SAFETY: RIP-relative LEA forms a flat-image address without a GOT relocation.
        unsafe {
            core::arch::asm!(
                "lea {}, [rip + {}]",
                out(reg) address,
                sym $symbol,
                options(nomem, nostack, preserves_flags)
            );
        }
        address as *mut u64
    }};
}

#[inline]
fn tsc_hz_pointer() -> *mut u64 {
    global_u64_pointer!(kernel_tsc_hz)
}

#[inline]
fn tsc_base_pointer() -> *mut u64 {
    global_u64_pointer!(kernel_tsc_base)
}

#[inline]
fn boot_epoch_pointer() -> *mut u64 {
    global_u64_pointer!(kernel_boot_epoch_seconds)
}

/// TSC cycles that one 50 ms interval of the PIT takes at least and at most.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Cycles {
    least: u64,
    most: u64,
}

impl Cycles {
    fn doubt(self) -> u64 {
        self.most.saturating_sub(self.least)
    }

    fn middle(self) -> u64 {
        self.least + self.doubt() / 2
    }
}

/// Measure the TSC across one bounded 50 ms PIT channel-2 interval.
///
/// The original gate/speaker bits are restored whether OUT2 fires or times out.
fn measure_interval(
    io: &mut impl Ports,
    read_counter: &mut impl FnMut() -> u64,
    poll_budget: u32,
) -> Option<Cycles> {
    let saved_port61 = io.read(0x61);
    // With the gate open, the interval starts when the count is complete.
    io.write(0x61, (saved_port61 & 0xfc) | 1);
    io.write(0x43, 0xb0);
    let [low, high] = TSC_CALIBRATION_PIT_TICKS.to_le_bytes();
    io.write(0x42, low);
    let before_start = read_counter();
    io.write(0x42, high);
    let after_start = read_counter();

    // The interval ends between the last look without the signal and the first with it.
    let mut before_look = after_start;
    let mut cycles = None;
    for _ in 0..poll_budget {
        let fired = io.read(0x61) & 0x20 != 0;
        let after_look = read_counter();
        if fired {
            cycles = Some(Cycles {
                least: before_look.wrapping_sub(after_start),
                most: after_look.wrapping_sub(before_start),
            });
            break;
        }
        before_look = after_look;
    }

    let current_port61 = io.read(0x61);
    io.write(0x61, (current_port61 & 0xfc) | (saved_port61 & 0x03));
    cycles
}

/// The TSC's rate. Something else can hold the processor up during a
/// measurement (firmware, or the host of a virtual machine), and the clock would
/// then run at a wrong speed. So measure again until the doubt is small, and
/// take the best result. Nothing if the PIT does not answer.
fn calibrate_tsc_with(
    io: &mut impl Ports,
    mut read_counter: impl FnMut() -> u64,
    poll_budget: u32,
) -> Option<u64> {
    let mut best: Option<Cycles> = None;
    for _ in 0..TSC_CALIBRATION_TRIES {
        let cycles = measure_interval(io, &mut read_counter, poll_budget)?;
        if best.is_none_or(|best| cycles.doubt() < best.doubt()) {
            best = Some(cycles);
        }
        if cycles.doubt() <= cycles.middle() / TSC_CALIBRATION_PRECISION {
            break;
        }
    }
    best.map(|best| best.middle().wrapping_mul(TSC_CALIBRATION_PER_SECOND))
}

#[no_mangle]
pub extern "sysv64" fn time_calibrate_tsc() {
    let mut io = HardwarePorts;
    if let Some(hz) = calibrate_tsc_with(&mut io, read_tsc, TSC_CALIBRATION_POLL_BUDGET) {
        // SAFETY: this runs once on the BSP during startup before clock readers.
        unsafe {
            core::ptr::write_volatile(tsc_base_pointer(), read_tsc());
            core::ptr::write_volatile(tsc_hz_pointer(), hz);
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct RtcFields {
    second: u8,
    minute: u8,
    hour: u8,
    day: u8,
    month: u8,
    year: u8,
    status_b: u8,
}

#[inline]
fn bcd_to_binary(value: u8) -> u32 {
    u32::from(value >> 4) * 10 + u32::from(value & 0x0f)
}

/// Convert the 2000-2099 RTC representation to Unix seconds.
///
/// This preserves the firmware's existing bounds checks and proleptic
/// Gregorian day calculation. The CMOS day is range-checked, not normalized
/// against the selected month's length.
fn rtc_fields_to_unix(fields: RtcFields) -> Option<u64> {
    let pm = fields.hour & 0x80 != 0;
    let mut second = u32::from(fields.second);
    let mut minute = u32::from(fields.minute);
    let mut hour = u32::from(fields.hour & 0x7f);
    let day = if fields.status_b & 0x04 == 0 {
        second = bcd_to_binary(fields.second);
        minute = bcd_to_binary(fields.minute);
        hour = bcd_to_binary(fields.hour & 0x7f);
        bcd_to_binary(fields.day)
    } else {
        u32::from(fields.day)
    };
    let month = if fields.status_b & 0x04 == 0 {
        bcd_to_binary(fields.month)
    } else {
        u32::from(fields.month)
    };
    let year = if fields.status_b & 0x04 == 0 {
        bcd_to_binary(fields.year)
    } else {
        u32::from(fields.year)
    };

    if fields.status_b & 0x02 == 0 {
        if hour == 12 {
            hour = 0;
        }
        if pm {
            hour += 12;
        }
    }

    if second >= 60
        || minute >= 60
        || hour >= 24
        || !(1..=31).contains(&day)
        || !(1..=12).contains(&month)
        || year > 99
    {
        return None;
    }

    let full_year = 2000u64 + u64::from(year);
    let march_year = if month <= 2 { full_year - 1 } else { full_year };
    let era = march_year / 400;
    let year_of_era = march_year - era * 400;
    let march_month = if month > 2 { month - 3 } else { month + 9 };
    let day_of_year = (153 * march_month + 2) / 5 + day - 1;
    let day_of_era =
        year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + u64::from(day_of_year);
    let days_since_epoch = era
        .checked_mul(146_097)?
        .checked_add(day_of_era)?
        .checked_sub(719_468)?;

    days_since_epoch
        .checked_mul(86_400)?
        .checked_add(u64::from(hour) * 3_600)?
        .checked_add(u64::from(minute) * 60)?
        .checked_add(u64::from(second))
}

#[inline]
fn read_cmos(io: &mut impl Ports, index: u8) -> u8 {
    io.write(0x70, index);
    io.read(0x71)
}

/// Wait for UIP to clear, then read and convert one CMOS time sample.
fn read_rtc_with(io: &mut impl Ports, uip_poll_budget: u32) -> Option<u64> {
    let mut ready = false;
    for _ in 0..uip_poll_budget {
        if read_cmos(io, 0x0a) & 0x80 == 0 {
            ready = true;
            break;
        }
    }
    if !ready {
        return None;
    }

    let fields = RtcFields {
        second: read_cmos(io, 0x00),
        minute: read_cmos(io, 0x02),
        hour: read_cmos(io, 0x04),
        day: read_cmos(io, 0x07),
        month: read_cmos(io, 0x08),
        year: read_cmos(io, 0x09),
        status_b: read_cmos(io, 0x0b),
    };
    rtc_fields_to_unix(fields)
}

/// The time, and the counter's value at the moment when it was that time. The
/// RTC knows only whole seconds, so wait for the next one to begin. If none
/// begins within `patience`, the RTC stands still and what it says must do.
fn read_rtc_at_new_second(
    io: &mut impl Ports,
    mut read_counter: impl FnMut() -> u64,
    patience: u64,
    uip_poll_budget: u32,
) -> Option<(u64, u64)> {
    let start = read_counter();
    let mut last = read_rtc_with(io, uip_poll_budget)?;
    loop {
        let epoch = read_rtc_with(io, uip_poll_budget)?;
        let now = read_counter();
        // Another step means that one of the two was read during a change.
        if epoch == last + 1 || now.wrapping_sub(start) > patience {
            return Some((epoch, now));
        }
        last = epoch;
    }
}

#[no_mangle]
pub extern "sysv64" fn time_read_rtc() {
    let mut io = HardwarePorts;
    // SAFETY: this runs once on the BSP during startup, after the calibration
    // and before clock readers. Without a rate it does not wait.
    unsafe {
        let patience = core::ptr::read_volatile(tsc_hz_pointer()).wrapping_mul(3);
        if let Some((epoch, counter)) =
            read_rtc_at_new_second(&mut io, read_tsc, patience, RTC_UIP_POLL_BUDGET)
        {
            core::ptr::write_volatile(boot_epoch_pointer(), epoch);
            core::ptr::write_volatile(tsc_base_pointer(), counter);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct FakePorts {
        cmos: [u8; 128],
        cmos_index: u8,
        uip_busy: u32,
        port61: u8,
        pit_armed: bool,
        pit_reads: u32,
        pit_fire_after: Option<u32>,
        /// How many times the seconds are still read before they change.
        seconds_step_after: Option<u32>,
    }

    impl FakePorts {
        fn new() -> Self {
            Self {
                cmos: [0; 128],
                cmos_index: 0,
                uip_busy: 0,
                port61: 0xa6,
                pit_armed: false,
                pit_reads: 0,
                pit_fire_after: Some(2),
                seconds_step_after: None,
            }
        }

        fn set_bcd_midnight(&mut self) {
            self.cmos[0x00] = 0x00;
            self.cmos[0x02] = 0x00;
            self.cmos[0x04] = 0x12;
            self.cmos[0x07] = 0x01;
            self.cmos[0x08] = 0x01;
            self.cmos[0x09] = 0x00;
            self.cmos[0x0b] = 0x00;
        }
    }

    impl Ports for FakePorts {
        fn read(&mut self, port: u16) -> u8 {
            match port {
                0x61 => {
                    if self.pit_armed {
                        self.pit_reads = self.pit_reads.saturating_add(1);
                        if self.pit_fire_after.is_some_and(|limit| self.pit_reads >= limit) {
                            self.port61 |= 0x20;
                        } else {
                            self.port61 &= !0x20;
                        }
                    }
                    self.port61
                }
                0x71 if self.cmos_index == 0x0a => {
                    if self.uip_busy != 0 {
                        self.uip_busy -= 1;
                        0x80
                    } else {
                        0
                    }
                }
                0x71 => {
                    if self.cmos_index == 0 {
                        if let Some(left) = self.seconds_step_after {
                            self.cmos[0] += u8::from(left == 0);
                            self.seconds_step_after = left.checked_sub(1);
                        }
                    }
                    self.cmos[usize::from(self.cmos_index)]
                }
                _ => 0,
            }
        }

        fn write(&mut self, port: u16, value: u8) {
            match port {
                0x61 => {
                    self.port61 = value;
                    self.pit_armed = false;
                }
                // The high byte of the count comes last.
                0x42 => {
                    self.pit_armed = self.port61 & 1 != 0;
                    self.pit_reads = 0;
                }
                0x70 => self.cmos_index = value,
                _ => {}
            }
        }
    }

    #[test]
    fn calibrates_rate_and_restores_pit_gate_bits() {
        let mut io = FakePorts::new();
        // Before and after the start, and after each of the two looks.
        let mut times = [1_000, 1_002, 60_000, 60_002].into_iter();
        let result = calibrate_tsc_with(&mut io, || times.next().unwrap(), 4);
        // Between 58,998 and 59,002 cycles.
        assert_eq!(result, Some(59_000 * 20));
        assert_eq!(io.port61 & 0x03, 0x02);
    }

    #[test]
    fn calibration_repeats_disturbed_measurements() {
        let mut io = FakePorts::new();
        // The first look comes much too late, and then the start takes too long.
        let mut times = [
            0, 2, 50_000, 90_000,
            0, 9_000, 59_996, 60_000,
            0, 2, 59_998, 60_000,
        ].into_iter();
        let result = calibrate_tsc_with(&mut io, || times.next().unwrap(), 4);
        assert_eq!(result, Some(59_998 * 20));
        assert_eq!(times.next(), None);

        // If all of them are disturbed, the best one counts.
        let mut call = 0;
        let mut disturbed = || {
            let (round, step) = (call / 4, call % 4);
            call += 1;
            [0, 2, 50_000, if round == 3 { 60_000 } else { 90_000 }][step]
        };
        assert_eq!(calibrate_tsc_with(&mut io, &mut disturbed, 4), Some(54_999 * 20));
        assert_eq!(call, 20);
    }

    #[test]
    fn calibration_timeout_restores_gate_without_publishing_a_rate() {
        let mut io = FakePorts::new();
        io.pit_fire_after = None;
        assert_eq!(calibrate_tsc_with(&mut io, || 10_000, 3), None);
        assert_eq!(io.port61 & 0x03, 0x02);
    }

    #[test]
    fn the_time_counts_from_the_start_of_a_second() {
        let mut io = FakePorts::new();
        io.set_bcd_midnight();
        // The clock stands still: the last answer counts after the patience.
        let mut now = 0;
        let mut counter = || { now += 10; now };
        assert_eq!(read_rtc_at_new_second(&mut io, &mut counter, 30, 3), Some((946_684_800, 50)));
        io.seconds_step_after = Some(4);
        assert_eq!(read_rtc_at_new_second(&mut io, &mut counter, 1_000, 3), Some((946_684_801, 100)));
        io.uip_busy = 9;
        assert_eq!(read_rtc_at_new_second(&mut io, &mut counter, 1_000, 3), None);
    }

    #[test]
    fn rtc_bcd_midnight_and_noon_are_converted() {
        let mut io = FakePorts::new();
        io.set_bcd_midnight();
        assert_eq!(read_rtc_with(&mut io, 3), Some(946_684_800));

        io.cmos[0x04] = 0x92;
        assert_eq!(read_rtc_with(&mut io, 3), Some(946_728_000));
    }

    #[test]
    fn rtc_handles_bcd_11pm_and_binary_24_hour_time() {
        let mut io = FakePorts::new();
        io.set_bcd_midnight();
        io.cmos[0x04] = 0x91;
        assert_eq!(read_rtc_with(&mut io, 3), Some(946_767_600));

        io.cmos[0x04] = 23;
        io.cmos[0x0b] = 0x06; // Binary data, 24-hour mode.
        assert_eq!(read_rtc_with(&mut io, 3), Some(946_767_600));
    }

    #[test]
    fn rtc_leap_day_and_uip_timeout_are_handled() {
        let mut io = FakePorts::new();
        io.set_bcd_midnight();
        io.cmos[0x07] = 0x29;
        io.cmos[0x08] = 0x02;
        assert_eq!(read_rtc_with(&mut io, 3), Some(951_782_400));

        io.uip_busy = 4;
        assert_eq!(read_rtc_with(&mut io, 2), None);
    }

    #[test]
    fn rtc_rejects_out_of_range_fields() {
        let mut io = FakePorts::new();
        io.set_bcd_midnight();
        io.cmos[0x00] = 0x60;
        assert_eq!(read_rtc_with(&mut io, 3), None);

        io.set_bcd_midnight();
        io.cmos[0x08] = 0x13;
        assert_eq!(read_rtc_with(&mut io, 3), None);
    }
}
