use super::*;
use std::collections::BTreeMap;

const LENGTH: u32 = 0x4000;
const LEGACY: u32 = 0x500;

/// A controller with four ports that answers each request at once.
struct Fake {
    words: BTreeMap<u32, u32>,
    writes: Vec<(u32, u32)>,
    firmware_keeps: bool,
}

impl Fake {
    fn new() -> Self {
        let words = BTreeMap::from([
            (0x00, 0x0100_0040), (0x04, 0x0400_0140), (0x08, 0x1020_0000),
            (0x10, LEGACY / 4 << 16 | 4), (0x14, 0x2000), (0x18, 0x1000),
            (0x40 + PAGE_SIZE, 1), (0x40, RUN), (LEGACY, FIRMWARE_OWNS | LEGACY_SUPPORT),
            (LEGACY + 4, 0xE011),
        ]);
        Self { words, writes: Vec::new(), firmware_keeps: false }
    }

    fn wrote(&self, offset: u32) -> Vec<u32> {
        self.writes.iter().filter(|write| write.0 == offset).map(|write| write.1).collect()
    }
}

impl Registers for Fake {
    fn read(&mut self, offset: u32) -> u32 {
        self.words.get(&offset).copied().unwrap_or(0)
    }

    fn write(&mut self, offset: u32, value: u32) {
        self.writes.push((offset, value));
        let old = self.read(offset);
        let new = match offset {
            0x40 => {
                self.words.insert(0x44, u32::from(value & RUN == 0));
                value & !RESET
            }
            LEGACY if !self.firmware_keeps => value & !FIRMWARE_OWNS,
            0x440..=0x47F if offset % 0x10 == 0 => {
                let mut port = old & !(value & CHANGES);
                if value & ENABLED != 0 {
                    port &= !ENABLED;
                }
                if value & PORT_RESET != 0 {
                    port |= ENABLED | 1 << 21;
                }
                port | value & POWER
            }
            _ => value,
        };
        self.words.insert(offset, new);
    }

    fn pause(&mut self) {}
}

fn layout(io: &mut Fake) -> Layout {
    Layout::read(io, LENGTH).unwrap()
}

#[test]
fn the_capabilities_describe_the_register_groups() {
    assert_eq!(layout(&mut Fake::new()), Layout {
        operational: 0x40, runtime: 0x1000, doorbells: 0x2000, extended: LEGACY,
        slots: 0x40, ports: 4, scratchpads: 1 << 5 | 2, context_bytes: 64,
    });
}

#[test]
fn a_window_that_misses_registers_is_refused() {
    let doorbells_end = 0x2000 + 0x41 * 4;
    assert!(Layout::read(&mut Fake::new(), doorbells_end).is_some());
    assert!(Layout::read(&mut Fake::new(), doorbells_end - 1).is_none());
    let mut missing = Fake::new();
    missing.words.insert(0, !0);
    assert!(Layout::read(&mut missing, LENGTH).is_none());
}

#[test]
fn the_firmware_gives_the_controller_away() {
    let mut io = Fake::new();
    let layout = layout(&mut io);
    assert!(take_from_firmware(&mut io, &layout, LENGTH, 3));
    assert_eq!(io.words[&LEGACY] & (SYSTEM_OWNS | FIRMWARE_OWNS), SYSTEM_OWNS);
    assert_eq!(io.words[&(LEGACY + 4)], FIRMWARE_EVENTS);

    let mut io = Fake::new();
    io.firmware_keeps = true;
    assert!(!take_from_firmware(&mut io, &layout, LENGTH, 3));
}

#[test]
fn reset_and_start_run_the_controller_with_its_memory() {
    let mut io = Fake::new();
    let layout = layout(&mut io);
    let memory = Memory {
        contexts: 0x1_0000_1000, commands: 0x2000, events: 0x3000, event_table: 0x4000,
    };
    assert!(reset(&mut io, &layout, 3));
    assert!(start(&mut io, &layout, &memory, 3));
    assert_eq!(io.wrote(0x40), [0, RESET, RUN]);
    assert_eq!((io.words[&0x70], io.words[&0x74]), (0x1000, 1));
    assert_eq!(io.words[&0x58], 0x2001);
    assert_eq!((io.words[&0x1030], io.words[&0x1038]), (0x4000, 0x3000));
}

#[test]
fn a_controller_that_disappears_does_not_start() {
    let mut io = Fake::new();
    let layout = layout(&mut io);
    io.words.insert(0x44, !0);
    assert!(!wait(&mut io, layout.operational + STATUS, HALTED, HALTED, 3));
}

struct Entries(Vec<Trb>);

impl Ring for Entries {
    fn write(&mut self, index: usize, trb: Trb) {
        self.0[index] = trb;
    }
}

#[test]
fn a_filled_ring_links_back_and_flips_its_cycle_bit() {
    let mut ring = Entries(vec![[0; 4]; RING_ENTRIES]);
    let mut producer = Producer::NEW;
    for index in 0..RING_ENTRIES as u64 - 1 {
        let address = producer.push(&mut ring, 0x1_0000_0000, command(TYPE_NO_OP));
        assert_eq!(address, 0x1_0000_0000 + index * 16);
    }
    assert_eq!(ring.0[RING_ENTRIES - 1], [0, 1, 0, 6 << 10 | 3]);
    assert_eq!(producer.push(&mut ring, 0x1_0000_0000, command(TYPE_NO_OP)), 0x1_0000_0000);
    assert_eq!(ring.0[0], [0, 0, 0, 23 << 10]);
}

#[test]
fn events_are_read_once_in_each_round() {
    let mut consumer = Consumer::NEW;
    assert_eq!(consumer.take([0; 4]), None);
    for _ in 0..RING_ENTRIES {
        assert!(consumer.take([0, 0, 0, 1]).is_some());
    }
    assert_eq!(consumer.index(), 0);
    assert_eq!(consumer.take([0, 0, 0, 1]), None);
    assert!(consumer.take([0; 4]).is_some());
}

#[test]
fn a_command_event_gives_the_slot_or_the_error() {
    let event = |code: u32| [0x2010, 1, code << 24, 5 << 24 | 33 << 10 | 1];
    assert_eq!(command_result(event(1), 0x1_0000_2010), Some(Ok(5)));
    assert_eq!(command_result(event(9), 0x1_0000_2010), Some(Err(9)));
    assert_eq!(command_result(event(1), 0x2010), None);
    assert_eq!(command_result([0x2010, 1, 1 << 24, 34 << 10 | 1], 0x1_0000_2010), None);
}

#[test]
fn ports_are_powered_reset_and_their_changes_cleared() {
    let mut io = Fake::new();
    let layout = layout(&mut io);
    io.words.insert(0x450, POWER | CONNECTED | 3 << 10 | 1 << 17);
    io.words.insert(0x460, POWER | CONNECTED | ENABLED | 4 << 10 | 1 << 17);
    power_ports(&mut io, &layout);
    assert_eq!(io.words[&0x440], POWER);
    assert!(io.wrote(0x450).is_empty());

    assert_eq!(enable_port(&mut io, &layout, 1, 3), None);
    assert_eq!(enable_port(&mut io, &layout, 2, 3), Some(Speed::High));
    assert_eq!(enable_port(&mut io, &layout, 3, 3), Some(Speed::Super));
    for at in [0x450, 0x460] {
        assert_eq!(io.words[&at] & (ENABLED | CHANGES), ENABLED);
    }
    assert_eq!(enable_port(&mut io, &layout, 0, 3), None);
    assert_eq!(enable_port(&mut io, &layout, 5, 3), None);
}
