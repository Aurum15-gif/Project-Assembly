use super::*;
use std::{boxed::Box, vec, vec::Vec};

const MAC: Mac = [2, 3, 4, 5, 6, 7];

/// A card that remembers what is written, and answers like the target's one as
/// far as it is known.
struct Fake {
    bytes: [u8; 256],
    written: Vec<(u8, u32)>,
    waited: u64,
    /// Never finishes anything.
    stuck: bool,
    /// What the part for the cable says about itself.
    cable: u32,
}

impl Fake {
    fn new(version: u32) -> Self {
        let mut fake = Self { bytes: [0; 256], written: vec![], waited: 0, stuck: false, cable: 1 << 12 };
        fake.bytes[..6].copy_from_slice(&MAC);
        fake.store(SENDING, version << 20 | 1 << 11, 4);
        fake.bytes[usize::from(BUFFERS)] = 0xb2;
        fake.bytes[usize::from(MANAGER) + 3] = 0x20;
        fake
    }

    fn store(&mut self, register: u8, value: u32, length: usize) {
        let at = usize::from(register);
        self.bytes[at..at + length].copy_from_slice(&value.to_le_bytes()[..length]);
    }

    fn change(&mut self, register: u8, value: u32, length: usize) {
        self.written.push((register, value));
        if self.stuck {
            return;
        }
        match register {
            COMMAND => self.store(register, value & !u32::from(RESET), 1),
            // The version cannot be changed.
            SENDING => {}
            CABLE => self.store(register, if value & BUSY == 0 { BUSY | self.cable } else { value & !BUSY }, 4),
            EXTRA => {
                self.store(register, value ^ BUSY, 4);
                if value & BUSY == 0 {
                    let answer = match value & 0xfff { 0xe0 => 0x0504_0302, 0xe4 => 0x0706, _ => 0 };
                    self.store(EXTRA_DATA, answer, 4);
                }
            }
            _ => self.store(register, value, length),
        }
    }
}

impl Registers for &mut Fake {
    fn read8(&mut self, register: u8) -> u8 {
        self.bytes[usize::from(register)]
    }

    fn read32(&mut self, register: u8) -> u32 {
        assert_eq!(register % 4, 0);
        let at = usize::from(register);
        u32::from_le_bytes(self.bytes[at..at + 4].try_into().unwrap())
    }

    fn write8(&mut self, register: u8, value: u8) {
        self.change(register, value.into(), 1);
    }

    fn write16(&mut self, register: u8, value: u16) {
        assert_eq!(register % 2, 0);
        self.change(register, value.into(), 2);
    }

    fn write32(&mut self, register: u8, value: u32) {
        assert_eq!(register % 4, 0);
        self.change(register, value, 4);
    }

    fn wait(&mut self, microseconds: u32) {
        self.waited += u64::from(microseconds);
    }
}

#[repr(align(256))]
struct Rings([[[u32; 4]; RECEIVE_ENTRIES]; 2]);

fn rings() -> (Box<Rings>, [u64; 2]) {
    let mut rings = Box::new(Rings([[[0; 4]; RECEIVE_ENTRIES]; 2]));
    let places = [0, 1].map(|ring| rings.0[ring].as_mut_ptr() as u64);
    (rings, places)
}

fn start(fake: &mut Fake, chip: Chip, places: [u64; 2]) -> Option<(Card<&mut Fake>, Mac)> {
    // SAFETY: the rings outlive the card, and the buffers are never touched.
    unsafe { Card::start(fake, chip, places[0], places[1], |number| 0x10_0000 + number as u64 * 2048) }
}

/// Look at an entry the way the card does.
fn entry(place: u64, number: usize) -> *mut u32 {
    (place as usize + number * 16) as *mut u32
}

#[test]
fn every_version_of_the_chip_starts() {
    for (chip, version) in [
        (Chip::Target, 0x541), (Chip::Target, 0x54a), (Chip::Target, 0x502), (Chip::Target, 0x509),
        (Chip::Emulated, 0x748),
    ] {
        for has_address in [true, false] {
            let mut fake = Fake::new(version);
            if !has_address {
                fake.bytes[..6].fill(0);
            }
            let (_rings, places) = rings();
            let started = start(&mut fake, chip, places).map(|(_, mac)| mac);
            assert_eq!(started, (has_address || chip == Chip::Target).then_some(MAC));
            if started.is_none() {
                continue;
            }
            let mut fake = &mut fake;
            assert_eq!(fake.bytes[..6], MAC);
            assert_eq!(fake.read8(COMMAND), SEND | RECEIVE);
            assert_eq!(fake.read8(LOCK), 0);
            for (register, place) in [(RECEIVE_RING, places[0]), (SEND_RING, places[1])] {
                let high = u64::from(fake.read32(register + 4));
                assert_eq!(high << 32 | u64::from(fake.read32(register)), place);
            }
            if chip == Chip::Target {
                // Frames may come in, and the bus does not sleep.
                assert_eq!(fake.read32(GATE) & 1 << 19, 0);
                assert_eq!((fake.read8(CONFIG2) & 0x80, fake.read8(CONFIG5) & 1), (0, 0));
            }
            let order: Vec<u8> = fake.written.iter().map(|&(register, _)| register).collect();
            let place = |register| order.iter().rposition(|&other| other == register).unwrap();
            assert!(place(RECEIVE_RING) < place(COMMAND) && place(COMMAND) < place(RECEIVING));
            // The cable stays connected.
            assert!(!fake.written.iter().any(|&(register, value)| register == CABLE && value & BUSY != 0));
            assert!(fake.waited < 100_000);
        }
    }
}

#[test]
fn a_cable_part_that_is_off_is_turned_on() {
    let (_rings, places) = rings();
    for (cable, is_changed) in [(1 << 12, false), (1 << 12 | 1 << 11, true), (0, true)] {
        let mut fake = Fake::new(0x541);
        fake.cable = cable;
        start(&mut fake, Chip::Target, places).unwrap();
        let change = (CABLE, BUSY | 0xa400 << 15 | 0x1200);
        assert_eq!(fake.written.contains(&change), is_changed);
    }
}

#[test]
fn a_missing_or_stuck_card_does_not_stop_the_computer() {
    let (_rings, places) = rings();
    let mut fake = Fake::new(0x541);
    fake.bytes = [0xff; 256];
    assert!(start(&mut fake, Chip::Target, places).is_none());
    for version in [0x541, 0x54a] {
        let mut fake = Fake::new(version);
        fake.stuck = true;
        fake.bytes[usize::from(COMMAND)] = RESET;
        assert!(start(&mut fake, Chip::Target, places).is_none());
        assert!(fake.waited < 1_000_000);
    }
}

#[test]
fn frames_go_around_the_rings() {
    let mut fake = Fake::new(0x541);
    let (_rings, places) = rings();
    let (mut card, _) = start(&mut fake, Chip::Target, places).unwrap();
    // SAFETY: the test plays the card in the same memory.
    unsafe {
        assert_eq!(entry(places[0], 3).cast::<u64>().add(1).read(), 0x10_0000 + 3 * 2048);
        for round in 0..1000 {
            let number = round % RECEIVE_ENTRIES;
            assert_eq!(card.take(), None);
            let place = entry(places[0], number);
            let last = if number == RECEIVE_ENTRIES - 1 { LAST_ENTRY } else { 0 };
            assert_eq!(place.read_volatile(), OF_CARD | last | BUFFER);
            let (bits, length) = match round % 3 {
                0 => (WHOLE_FRAME | 104, 100),
                1 => (WHOLE_FRAME | BROKEN | 104, 0),
                _ => (1 << 29 | 2048, 0),
            };
            place.write_volatile(last | bits);
            assert_eq!(card.take(), Some((number, length)));
            card.give_back(number);

            let number = card.room().unwrap();
            assert_eq!(number, round % SEND_ENTRIES);
            card.send(0x20_0000, 60);
            let place = entry(places[1], number);
            let last = if number == SEND_ENTRIES - 1 { LAST_ENTRY } else { 0 };
            assert_eq!(place.read_volatile(), OF_CARD | WHOLE_FRAME | last | 60);
            assert_eq!(place.cast::<u64>().add(1).read_volatile(), 0x20_0000);
            place.write_volatile(last);
        }
        for _ in 0..SEND_ENTRIES {
            assert!(card.room().is_some());
            card.send(0x20_0000, 60);
        }
        assert_eq!(card.room(), None);
    }
}

#[test]
fn frames_for_groups_come_only_when_they_are_wanted() {
    for (chip, version) in [(Chip::Target, 0x541), (Chip::Emulated, 0x748)] {
        let mut fake = Fake::new(version);
        let (_rings, places) = rings();
        let (mut card, _) = start(&mut fake, chip, places).unwrap();
        let before = card.registers.read32(RECEIVING);
        assert_eq!(before & 0x3F, 0b1010);
        card.hear_groups(true);
        assert_eq!(card.registers.read32(RECEIVING), before | 0b100);
        assert_eq!([GROUPS, GROUPS + 4].map(|register| card.registers.read32(register)), [!0; 2]);
        card.hear_groups(false);
        assert_eq!(card.registers.read32(RECEIVING), before);
    }
}

#[test]
fn a_forgotten_frame_is_told_again() {
    let mut fake = Fake::new(0x541);
    let (_rings, places) = rings();
    let (mut card, _) = start(&mut fake, Chip::Target, places).unwrap();
    let told = |card: &Card<&mut Fake>| {
        card.registers.written.iter().filter(|&&(register, value)| (register, value) == (0x38, 0x40)).count()
    };
    card.poll(0);
    assert_eq!(told(&card), 0);
    card.room();
    card.send(0x20_0000, 60);
    assert_eq!(told(&card), 1);
    for (now, count) in [(0, 1), (99_999, 1), (100_000, 2), (299_999, 2), (300_000, 3)] {
        card.poll(now);
        assert_eq!(told(&card), count);
    }
    // SAFETY: the test plays the card in the same memory.
    unsafe { entry(places[1], 0).write_volatile(0) };
    card.poll(1 << 40);
    assert_eq!(told(&card), 3);
}
