use super::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Event {
    Port(u16, u8), Msr(u32, u32), Mmio(u64, u32), Reset, Interrupts(bool),
    Error(u64), Software, Tick, Eoi, Bsp, Ap,
}
use Event::*;

#[derive(Default)]
struct Machine {
    events: Vec<Event>,
    reads: usize,
    polls: usize,
    fire_at: usize,
    scheduling: bool,
    passed: u32,
}

impl Ports for Machine {
    fn read(&mut self, port: u16) -> u8 {
        assert_eq!(port, 0x61);
        self.reads += 1;
        if self.polls > 0 {
            self.polls += 1;
            if self.polls - 1 == self.fire_at {
                self.polls = 0;
                return 0x21;
            }
        }
        0x80
    }
    fn write(&mut self, port: u16, value: u8) {
        if port == 0x61 && value & 1 != 0 {
            self.polls = 1;
        }
        self.events.push(Port(port, value));
    }
}
impl Timer for Machine {
    fn msr(&mut self, index: u32, value: u32) { self.events.push(Msr(index, value)); }
    fn mmio(&mut self, address: u64, value: u32) { self.events.push(Mmio(address, value)); }
    fn reset_ticks(&mut self) { self.events.push(Reset); }
    fn set_interrupts(&mut self, enabled: bool) { self.events.push(Interrupts(enabled)); }
}
impl TurnTimer for Machine {
    fn count_after_millisecond(&mut self, _mode: u32, _base: u64) -> u32 { u32::MAX - self.passed }
}
impl Callback for Machine {
    fn error(&mut self, code: u64) { self.events.push(Error(code)); }
    fn smoke(&mut self) { self.events.push(Software); }
    fn tick(&mut self) { self.events.push(Tick); }
    fn eoi(&mut self) { self.events.push(Eoi); }
    fn scheduling(&self) -> bool { self.scheduling }
    fn schedule_bsp(&mut self) { self.events.push(Bsp); }
    fn schedule_ap(&mut self) { self.events.push(Ap); }
}

#[test]
fn measurement_masks_before_programming_and_uses_only_the_selected_transport() {
    for mode in [MODE_XAPIC, MODE_X2APIC] {
        let mut machine = Machine { fire_at: 2, ..Default::default() };
        assert!(measure(&mut machine, 0, mode, 0xfee0_0000, mode == MODE_XAPIC, 2));
        let mut expected = vec![Port(0x21, 255), Port(0xa1, 255)];
        if mode == MODE_XAPIC {
            expected.extend([
                Mmio(0xfee0_0080, 0), Mmio(0xfee0_00f0, 0x1ff),
                Mmio(0xfee0_0320, 0x10020), Mmio(0xfee0_03e0, 3),
                Mmio(0xfee0_0380, 100_000), Mmio(0xfee0_0320, 0x20020),
            ]);
        } else {
            expected.extend([
                Msr(0x808, 0), Msr(0x80f, 0x1ff),
                Msr(0x832, 0x10020), Msr(0x83e, 3),
                Msr(0x838, 100_000), Msr(0x832, 0x20020),
            ]);
        }
        expected.extend([Reset, Interrupts(true)]);
        expected.extend([
            Port(0x61, 0x80), Port(0x43, 0xb0),
            Port(0x42, 0x9c), Port(0x42, 0x2e), Port(0x61, 0x81),
        ].repeat(100));
        expected.push(Interrupts(false));
        assert_eq!(machine.events, expected);
        assert_eq!(machine.reads, 400);
    }
}

#[test]
fn turns_last_ten_times_as_long_as_the_measured_millisecond() {
    let masked = [Port(0x21, 255), Port(0xa1, 255)];
    let mut machine = Machine { passed: 6_000, ..Default::default() };
    assert!(start_turns(&mut machine, 0, MODE_X2APIC, 0, false));
    stop_turns(&mut machine, 0, MODE_X2APIC, 0, false);
    assert_eq!(machine.events[..2], masked);
    assert_eq!(machine.events[2..], [
        Msr(0x808, 0), Msr(0x80f, 0x1ff), Msr(0x832, 0x10020), Msr(0x83e, 3), Msr(0x838, u32::MAX),
        Msr(0x838, 60_000), Msr(0x832, 0x20020), Msr(0x832, 0x10020), Msr(0x838, 0),
    ]);
    // Without a usable timer only the old controllers are masked.
    let mut machine = Machine::default();
    assert!(!start_turns(&mut machine, 1, MODE_X2APIC, 0, false));
    stop_turns(&mut machine, 1, MODE_X2APIC, 0, false);
    assert_eq!(machine.events, masked);
    // One that does not count is never let loose.
    assert!(!start_turns(&mut machine, 0, MODE_XAPIC, 0xfee0_0000, true));
    assert!(!machine.events.contains(&Mmio(0xfee0_0320, 0x20020)));
}

#[test]
fn unavailable_or_unmapped_controller_causes_no_io() {
    for (status, mode, base, mapped) in [
        (1, MODE_X2APIC, 0, false), (0, 0, 0xfee0_0000, true),
        (0, MODE_XAPIC, 0xfee0_0000, false), (0, MODE_XAPIC, 0, true),
        (0, MODE_XAPIC, 0xfee0_0001, true),
    ] {
        let mut machine = Machine::default();
        assert!(!measure(&mut machine, status, mode, base, mapped, 1));
        assert!(machine.events.is_empty());
        assert_eq!(machine.reads, 0);
    }
}

#[test]
fn stalled_out2_stops_on_budget_and_clears_if_without_rearming() {
    let mut machine = Machine::default();
    assert!(!measure(&mut machine, 0, MODE_X2APIC, 0, false, 7));
    assert_eq!(machine.reads, 2 + 7);
    assert_eq!(machine.events.last(), Some(&Interrupts(false)));
    assert_eq!(machine.events.iter().filter(|&&e| e == Port(0x43, 0xb0)).count(), 1);
}

#[test]
fn hardware_bsp_tick_acknowledges_before_scheduling_and_ap_owns_its_eoi() {
    for (vector, error, flags, scheduling, expected) in [
        (32, 0, 2, true, vec![Software]),
        (32, 0, 0x202, false, vec![Tick, Eoi]),
        (32, 0, 0x202, true, vec![Tick, Eoi, Bsp]),
        (33, 0, 0x202, true, vec![Ap]),
        (34, 1, 0x202, true, vec![Error(1)]),
        (32, 7, 2, false, vec![Error(2)]),
        (33, 1, 0, true, vec![Error(2)]),
        (33, 0, 2, true, vec![Error(3)]),
    ] {
        let mut machine = Machine { scheduling, ..Default::default() };
        interrupt(vector, error, flags, &mut machine);
        assert_eq!(machine.events, expected);
    }
}
