//! The emulator's graphics card: how it is started, and the requests that it knows.
//!
//! A request and its answer begin with the same header. Requests for drawing are in the
//! language of one of the card's `Offer`s.

use crate::bus::virtio::{ENTRIES, GIVEN, TAKEN};
use crate::pci_info::PciGraphics;

/// The start of every request and answer: its kind, flags, the number that a finished
/// request reports, and the context that it belongs to.
pub const HEADER: usize = 24;
/// The longest request and answer here.
pub const LONGEST: usize = 64;

const ASK_OFFER: u32 = 0x108;
const OFFER: u32 = 0x1102;

/// The registers of the card, by their distance from the first.
pub trait Registers {
    fn read8(&mut self, offset: u32) -> u8;
    fn read16(&mut self, offset: u32) -> u16;
    fn read32(&mut self, offset: u32) -> u32;
    fn write8(&mut self, offset: u32, value: u8);
    fn write16(&mut self, offset: u32, value: u16);
    fn write32(&mut self, offset: u32, value: u32);
    /// Wait a moment. False if the card has taken too long.
    fn wait(&mut self) -> bool;
}

/// A language in which programs can ask the card to draw.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Offer {
    /// 1 and 2 are OpenGL, 4 is Vulkan.
    pub language: u32,
    pub version: u32,
    /// The size of its description.
    pub bytes: u32,
}

pub const MOST_OFFERS: usize = 8;

// The features of the card. The last is bit 32.
/// It draws in three dimensions.
const DRAWS: u32 = 1 << 0;
/// Memory that programs and the card share without copies.
const SHARED_MEMORY: u32 = 1 << 3;
/// A context can use one of several languages.
const LANGUAGES: u32 = 1 << 4;
const MODERN: u32 = 1 << 0;

/// What the start has found out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Started {
    /// Where to announce new requests.
    pub notice: u32,
    pub offers: u32,
    pub shares_memory: bool,
}

/// Start the card with one queue for requests, whose memory is at `queue`.
pub fn start(io: &mut impl Registers, card: &PciGraphics, queue: u64) -> Option<Started> {
    const FOUND: u8 = 1;
    const DRIVER: u8 = 2;
    const READY: u8 = 4;
    const AGREED: u8 = 8;
    // The common registers.
    let [offered_part, offered, wanted_part, wanted] = [0, 4, 8, 12].map(|at| card.common + at);
    let [status, number, size, enabled, place] = [20, 22, 24, 28, 30].map(|at| card.common + at);
    let addresses = card.common + 32;

    io.write8(status, 0);
    while io.read8(status) != 0 {
        if !io.wait() {
            return None;
        }
    }
    io.write8(status, FOUND);
    io.write8(status, FOUND | DRIVER);
    let [low, high] = [0, 1].map(|part| {
        io.write32(offered_part, part);
        io.read32(offered)
    });
    if high & MODERN == 0 || low & DRAWS == 0 {
        return None;
    }
    let low = low & (DRAWS | SHARED_MEMORY | LANGUAGES);
    for (part, features) in [(0, low), (1, MODERN)] {
        io.write32(wanted_part, part);
        io.write32(wanted, features);
    }
    io.write8(status, FOUND | DRIVER | AGREED);
    if io.read8(status) & AGREED == 0 {
        return None;
    }

    io.write16(number, 0);
    if usize::from(io.read16(size)) < ENTRIES {
        return None;
    }
    io.write16(size, ENTRIES as u16);
    for (index, start) in [0, GIVEN, TAKEN].into_iter().enumerate() {
        let address = queue + start as u64;
        io.write32(addresses + index as u32 * 8, address as u32);
        io.write32(addresses + index as u32 * 8 + 4, (address >> 32) as u32);
    }
    let notice = u32::from(io.read16(place)).checked_mul(card.notice_step)?.checked_add(card.notice)?;
    if u64::from(notice) + 2 > card.registers.bytes {
        return None;
    }
    io.write16(enabled, 1);
    io.write8(status, FOUND | DRIVER | AGREED | READY);
    let offers = io.read32(card.own + 12).min(MOST_OFFERS as u32);
    Some(Started { notice, offers, shares_memory: low & SHARED_MEMORY != 0 })
}

/// A request or an answer.
pub type Message = [u32; LONGEST / 4];

/// Ask for the language with this place in the list of offers.
pub fn ask_offer(place: u32) -> Message {
    let mut message = [0; LONGEST / 4];
    [message[0], message[HEADER / 4]] = [ASK_OFFER, place];
    message
}

pub fn read_offer(answer: &Message) -> Option<Offer> {
    let [kind, _, _, _, _, _, language, version, bytes, ..] = *answer;
    (kind == OFFER).then_some(Offer { language, version, bytes })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pci_info::PciRegisters;

    const CARD: PciGraphics = PciGraphics {
        registers: PciRegisters { base: 0, bytes: 0x4000, bus: 0, device: 0, function: 0, reserved: [0; 5] },
        common: 0, own: 0x2000, notice: 0x3000, notice_step: 4,
    };

    /// A card that remembers what is written, except for what it decides itself.
    struct Fake {
        bytes: Vec<u8>,
        features: [u32; 2],
        wanted: [u32; 2],
        accepts: bool,
        /// How often the status is read until the card has stopped.
        busy: u32,
    }

    impl Fake {
        fn new() -> Self {
            let mut card =
                Self { bytes: vec![0; 0x4000], features: [0x1B, 1], wanted: [0; 2], accepts: true, busy: 2 };
            card.write16(24, 1024);
            card.write16(30, 3);
            card.write32(0x200C, 2);
            card
        }
        fn read<const N: usize>(&self, offset: u32) -> [u8; N] {
            *self.bytes[offset as usize..].first_chunk().unwrap()
        }
        fn write(&mut self, offset: u32, bytes: &[u8]) {
            self.bytes[offset as usize..][..bytes.len()].copy_from_slice(bytes);
        }
    }

    impl Registers for Fake {
        fn read8(&mut self, offset: u32) -> u8 {
            let [value] = self.read(offset);
            if offset == 20 && value == 0 && self.busy != 0 {
                self.busy -= 1;
                return 15;
            }
            if offset == 20 && !self.accepts { value & !8 } else { value }
        }
        fn read16(&mut self, offset: u32) -> u16 {
            u16::from_le_bytes(self.read(offset))
        }
        fn read32(&mut self, offset: u32) -> u32 {
            if offset == 4 {
                return self.features[u32::from_le_bytes(self.read(0)) as usize];
            }
            u32::from_le_bytes(self.read(offset))
        }
        fn write8(&mut self, offset: u32, value: u8) {
            self.write(offset, &[value]);
        }
        fn write16(&mut self, offset: u32, value: u16) {
            self.write(offset, &value.to_le_bytes());
        }
        fn write32(&mut self, offset: u32, value: u32) {
            self.write(offset, &value.to_le_bytes());
            if offset == 12 {
                self.wanted[u32::from_le_bytes(self.read(8)) as usize] = value;
            }
        }
        fn wait(&mut self) -> bool {
            self.busy < 100
        }
    }

    #[test]
    fn a_card_that_draws_starts_with_one_queue() {
        let mut card = Fake::new();
        let started = start(&mut card, &CARD, 0x1_2345_6000);
        assert_eq!(started, Some(Started { notice: 0x300C, offers: 2, shares_memory: true }));
        assert_eq!(card.wanted, [0x19, 1]);
        assert_eq!((card.read16(24), card.read16(28), card.read8(20)), (256, 1, 15));
        let addresses = [32, 40, 48].map(|at| u64::from_le_bytes(card.read(at)));
        assert_eq!(addresses, [0x1_2345_6000, 0x1_2345_7000, 0x1_2345_8000]);
    }

    #[test]
    fn a_card_that_cannot_be_used_does_not_start() {
        let refused = |change: fn(&mut Fake)| {
            let mut card = Fake::new();
            change(&mut card);
            start(&mut card, &CARD, 0x1000).is_none() && card.bytes[20] & 4 == 0
        };
        assert!(!refused(|_| {}));
        assert!(refused(|card| card.features = [0x1A, 1]), "draws only pictures");
        assert!(refused(|card| card.features = [0x1B, 0]), "too old");
        assert!(refused(|card| card.accepts = false));
        assert!(refused(|card| card.busy = 1000));
        assert!(refused(|card| card.write16(24, 64)));
        assert!(refused(|card| card.write16(30, 0x400)), "notice outside the window");
    }

    #[test]
    fn an_offer_is_read_only_from_its_answer() {
        let request = ask_offer(1);
        assert_eq!((request[0], request[6]), (0x108, 1));
        let mut answer = [0; LONGEST / 4];
        answer[..9].copy_from_slice(&[0x1102, 0, 0, 0, 0, 0, 4, 0, 160]);
        assert_eq!(read_offer(&answer), Some(Offer { language: 4, version: 0, bytes: 160 }));
        answer[0] = 0x1200;
        assert_eq!(read_offer(&answer), None);
    }
}
