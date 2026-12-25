//! The network card of the target PC (Realtek RTL8111/8168, `10ec:8168`).
//!
//! QEMU does not have it, but its predecessor RTL8139C+ (`10ec:8139`), which
//! passes frames in the same way. The tests use that one, so only what `prepare`
//! does for the newer chips needs the real PC.

use super::packet::Mac;
use core::sync::atomic::{fence, Ordering};

/// The registers of the card.
pub trait Registers {
    fn read8(&mut self, register: u8) -> u8;
    fn read32(&mut self, register: u8) -> u32;
    fn write8(&mut self, register: u8, value: u8);
    fn write16(&mut self, register: u8, value: u16);
    fn write32(&mut self, register: u8, value: u32);
    fn wait(&mut self, microseconds: u32);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Chip {
    /// `10ec:8168`.
    Target,
    /// `10ec:8139`.
    Emulated,
}

const ADDRESS: u8 = 0x00;
const GROUPS: u8 = 0x08;
const SEND_RING: u8 = 0x20;
const COMMAND: u8 = 0x37;
const INTERRUPTS: u8 = 0x3c;
const EVENTS: u8 = 0x3e;
const SENDING: u8 = 0x40;
const RECEIVING: u8 = 0x44;
const FOR_GROUPS: u32 = 1 << 2;
const LOCK: u8 = 0x50;
const LONGEST: u8 = 0xda;
const MODE: u8 = 0xe0;
const RECEIVE_RING: u8 = 0xe4;

const RESET: u8 = 1 << 4;
const RECEIVE: u8 = 1 << 3;
const SEND: u8 = 1 << 2;

/// Only the newer chips have these.
const CONFIG2: u8 = 0x53;
const CONFIG3: u8 = 0x54;
const CONFIG5: u8 = 0x56;
const EXTRA_DATA: u8 = 0x70;
const EXTRA: u8 = 0x74;
const INNER: u8 = 0xb0;
const CABLE: u8 = 0xb8;
const POWER: u8 = 0xd0;
const BUFFERS: u8 = 0xd3;
const DELAY: u8 = 0xe2;
const EARLY: u8 = 0xec;
const GATE: u8 = 0xf0;
const POWER2: u8 = 0xf2;
const MANAGER: u8 = 0xf8;
const BUSY: u32 = 1 << 31;

/// Entries of the rings: 16 bytes each, a word with bits, one for tags, and the
/// address of a buffer.
pub const RECEIVE_ENTRIES: usize = 256;
pub const SEND_ENTRIES: usize = 64;
/// How long a buffer is. The card wants a multiple of eight.
pub const BUFFER: u32 = 2048;
/// The longest frame that is taken, with its checksum.
const MOST: u16 = 1536;
const OF_CARD: u32 = 1 << 31;
const LAST_ENTRY: u32 = 1 << 30;
const WHOLE_FRAME: u32 = 3 << 28;
const BROKEN: u32 = 1 << 21;
const LENGTH: u32 = 0x3fff;
const CHECKSUM: usize = 4;

/// How long to wait before the card is told again about a frame.
const PATIENCE: u64 = 100_000;
const MOST_PATIENCE: u64 = 100_000_000;

pub struct Card<R> {
    registers: R,
    chip: Chip,
    receive_ring: u64,
    send_ring: u64,
    /// The next entry that the card fills.
    next: usize,
    /// How many frames were given to the card, and sent by it.
    given: usize,
    sent: usize,
    /// When to tell it again, once `poll` has seen the frame.
    remind: Option<u64>,
    patience: u64,
}

impl<R: Registers> Card<R> {
    /// Start the card, and return its hardware address. `buffer` gives the
    /// address of each receive buffer.
    ///
    /// # Safety
    /// The registers belong to such a card that may use memory. Both rings are
    /// zeroed, start at a multiple of 256, and only the card and this use them and
    /// the buffers.
    pub unsafe fn start(
        mut registers: R, chip: Chip, receive_ring: u64, send_ring: u64, buffer: impl Fn(usize) -> u64,
    ) -> Option<(Self, Mac)> {
        const EVERYTHING: u32 = !0;
        let r = &mut registers;
        if r.read32(SENDING) == EVERYTHING {
            return None; // Nobody answers.
        }
        r.write16(INTERRUPTS, 0);
        r.write16(EVENTS, !0);
        let mut mac = [0; 6];
        for (register, byte) in (ADDRESS..).zip(&mut mac) {
            *byte = r.read8(register);
        }
        if chip == Chip::Target {
            stop(r);
            if mac == [0; 6] || mac[0] & 1 != 0 {
                let [first, second] = [0xe0, 0xe4].map(|place| read_extra(r, place).to_le_bytes());
                mac = [first[0], first[1], first[2], first[3], second[0], second[1]];
            }
        }
        if mac == [0; 6] || mac[0] & 1 != 0 {
            return None;
        }
        r.write8(COMMAND, RESET);
        if !until(r, 100, |r| r.read8(COMMAND) & RESET == 0) {
            return None;
        }

        r.write8(LOCK, 0xc0);
        r.write32(ADDRESS + 4, u32::from(u16::from_le_bytes([mac[4], mac[5]])));
        r.write32(ADDRESS, u32::from_le_bytes([mac[0], mac[1], mac[2], mac[3]]));
        match chip {
            Chip::Target => prepare(r),
            // Rings in both directions, and whole cache lines.
            Chip::Emulated => r.write16(MODE, 0b1011),
        }
        r.write16(LONGEST, MOST);
        let mut card = Self {
            registers, chip, receive_ring, send_ring, next: 0, given: 0, sent: 0, remind: None, patience: PATIENCE,
        };
        for number in 0..RECEIVE_ENTRIES {
            card.write(card.receive_ring, number, 8, buffer(number));
            card.give_back(number);
        }
        let r = &mut card.registers;
        for (register, ring) in [(SEND_RING, send_ring), (RECEIVE_RING, receive_ring)] {
            r.write32(register + 4, (ring >> 32) as u32);
            r.write32(register, ring as u32);
        }
        r.write8(LOCK, 0);
        r.write8(COMMAND, SEND | RECEIVE);
        // Both: no limit for one access to memory. Sending: the usual gap
        // between frames, and buffers that adapt themselves.
        const NO_LIMIT: u32 = 7 << 8;
        const GAP: u32 = 3 << 24;
        const ADAPTS: u32 = 1 << 7;
        // Receiving: broadcasts and the own address, and each frame at once. Those for
        // groups only come when `hear_groups` wants them, and then for all groups.
        const WANTED: u32 = 1 << 3 | 1 << 1;
        let (sending, receiving) = match chip {
            Chip::Target => (ADAPTS, 1 << 15 | 1 << 14 | 1 << 11),
            Chip::Emulated => (0, 7 << 13),
        };
        r.write32(SENDING, NO_LIMIT | GAP | sending);
        r.write32(GROUPS, !0);
        r.write32(GROUPS + 4, !0);
        r.write32(RECEIVING, NO_LIMIT | WANTED | receiving);
        Some((card, mac))
    }

    /// Whether frames for groups come in too.
    pub fn hear_groups(&mut self, wanted: bool) {
        let before = self.registers.read32(RECEIVING);
        self.registers.write32(RECEIVING, if wanted { before | FOR_GROUPS } else { before & !FOR_GROUPS });
    }

    fn write<T>(&self, ring: u64, number: usize, offset: usize, value: T) {
        // SAFETY: every caller stays inside the ring, at an aligned place.
        unsafe { ((ring as usize + number * 16 + offset) as *mut T).write_volatile(value) }
    }

    fn read(&self, ring: u64, number: usize) -> u32 {
        // SAFETY: as above.
        unsafe { ((ring as usize + number * 16) as *const u32).read_volatile() }
    }

    /// Let the card fill this buffer again.
    pub fn give_back(&mut self, number: usize) {
        let number = number % RECEIVE_ENTRIES;
        let last = if number == RECEIVE_ENTRIES - 1 { LAST_ENTRY } else { 0 };
        self.write(self.receive_ring, number, 4, 0u32);
        fence(Ordering::Release);
        self.write(self.receive_ring, number, 0, OF_CARD | last | BUFFER);
    }

    /// The buffer of the next frame, and how long the frame is. A broken one has
    /// no length.
    pub fn take(&mut self) -> Option<(usize, usize)> {
        let number = self.next;
        let state = self.read(self.receive_ring, number);
        if state & OF_CARD != 0 {
            return None;
        }
        fence(Ordering::Acquire);
        self.next = (number + 1) % RECEIVE_ENTRIES;
        let is_right = state & WHOLE_FRAME == WHOLE_FRAME && state & BROKEN == 0;
        let length = ((state & LENGTH) as usize).saturating_sub(CHECKSUM);
        Some((number, if is_right { length.min(BUFFER as usize) } else { 0 }))
    }

    /// The number of a buffer for a frame to send.
    pub fn room(&mut self) -> Option<usize> {
        while self.sent != self.given && self.read(self.send_ring, self.sent % SEND_ENTRIES) & OF_CARD == 0 {
            self.sent = self.sent.wrapping_add(1);
        }
        (self.given.wrapping_sub(self.sent) < SEND_ENTRIES).then_some(self.given % SEND_ENTRIES)
    }

    /// Send the frame in the buffer that `room` has named.
    pub fn send(&mut self, address: u64, length: usize) {
        let number = self.given % SEND_ENTRIES;
        let last = if number == SEND_ENTRIES - 1 { LAST_ENTRY } else { 0 };
        self.write(self.send_ring, number, 8, address);
        self.write(self.send_ring, number, 4, 0u32);
        fence(Ordering::Release);
        self.write(self.send_ring, number, 0, OF_CARD | last | WHOLE_FRAME | length as u32 & LENGTH);
        // The card must not look before the entry is there.
        fence(Ordering::SeqCst);
        self.given = self.given.wrapping_add(1);
        (self.remind, self.patience) = (None, PATIENCE);
        self.tell();
    }

    /// Tell the card that there is something to send.
    fn tell(&mut self) {
        let register = match self.chip {
            Chip::Target => 0x38,
            Chip::Emulated => 0xd9,
        };
        self.registers.write8(register, 1 << 6);
    }

    /// The target's card can miss what it is told while it finishes another
    /// frame. If a frame stays, tell it again, less and less often.
    pub fn poll(&mut self, now: u64) {
        if self.given == self.sent {
            return;
        }
        self.room();
        if self.given == self.sent {
            return;
        }
        match self.remind {
            Some(time) if now < time => return,
            Some(_) => {
                self.tell();
                self.patience = (self.patience * 2).min(MOST_PATIENCE);
            }
            None => {}
        }
        self.remind = Some(now + self.patience);
    }
}

/// Wait up to so many times 100 microseconds.
fn until<R: Registers>(r: &mut R, tries: u32, mut done: impl FnMut(&mut R) -> bool) -> bool {
    for _ in 0..tries {
        if done(r) {
            return true;
        }
        r.wait(100);
    }
    done(r)
}

fn change8<R: Registers>(r: &mut R, register: u8, clear: u8, set: u8) {
    let old = r.read8(register);
    r.write8(register, old & !clear | set);
}

fn read_extra<R: Registers>(r: &mut R, place: u32) -> u32 {
    r.write32(EXTRA, 0xf << 12 | place);
    if until(r, 100, |r| r.read32(EXTRA) & BUSY != 0) { r.read32(EXTRA_DATA) } else { 0 }
}

/// `bytes` has a bit for each byte that is written.
fn write_extra<R: Registers>(r: &mut R, place: u32, bytes: u32, value: u32) {
    r.write32(EXTRA_DATA, value);
    r.write32(EXTRA, BUSY | bytes << 12 | place);
    until(r, 100, |r| r.read32(EXTRA) & BUSY == 0);
}

fn write_inner<R: Registers>(r: &mut R, place: u32, value: u32) {
    r.write32(INNER, BUSY | place << 15 | value);
}

fn change_inner<R: Registers>(r: &mut R, place: u32, clear: u32, set: u32) {
    r.write32(INNER, place << 15);
    let old = r.read32(INNER) & 0xffff;
    write_inner(r, place, old & !clear | set);
}

/// The version of the chip.
fn version<R: Registers>(r: &mut R) -> u32 {
    r.read32(SENDING) >> 20 & 0x7cf
}

/// Take the target's card from the firmware, which may have left it receiving.
fn stop<R: Registers>(r: &mut R) {
    // These versions have a second processor for remote management.
    if matches!(version(r), 0x502 | 0x54a | 0x54b) {
        change8(r, MANAGER + 1, 1, 0);
        until(r, 1000, |r| r.read8(MANAGER + 3) & 0x20 != 0);
        change8(r, MANAGER + 3, 0, 0x20);
        change8(r, MANAGER, 1, 0);
    }
    let gate = r.read32(GATE);
    r.write32(GATE, gate | 1 << 19);
    r.wait(2000);
    until(r, 42, |r| r.read32(SENDING) & 1 << 11 != 0);
    until(r, 42, |r| r.read8(BUFFERS) & 0x30 == 0x30);
    change8(r, COMMAND, SEND | RECEIVE, 0);
    r.wait(1000);
    // The computer uses the card now, not the card alone.
    change8(r, BUFFERS, 1 << 7, 0);
    for (clear, set) in [(1 << 14, 0), (0, 1 << 15)] {
        change_inner(r, 0xe8de, clear, set);
        until(r, 42, |r| r.read8(BUFFERS) & 1 << 1 != 0);
    }
}

/// What the target's card needs after a reset. Its registers are not documented;
/// the places and values are known from Linux.
fn prepare<R: Registers>(r: &mut R) {
    // Saving power on the bus would make the first frame after a pause late.
    let is_plain = version(r) == 0x541;
    if is_plain {
        change_inner(r, 0xe092, 0x00ff, 0);
    }
    change8(r, CONFIG2, 1 << 7, 0);
    change8(r, CONFIG5, 1, 0);
    // The computer checks sums itself, and there are no tags.
    r.write16(MODE, 0);
    r.write8(EARLY, 0x27);
    write_extra(r, 0xc8, 0xf, 0x08 << 16 | 0x02);
    write_extra(r, 0xe8, 0xf, 0x10 << 16 | 0x06);
    write_extra(r, 0xcc, 1, if is_plain { 0x38 } else { 0x2f });
    write_extra(r, 0xd0, 1, if is_plain { 0x48 } else { 0x5f });
    // Start the filter for frames anew.
    let filter = read_extra(r, 0xdc);
    write_extra(r, 0xdc, 0xf, filter & !1);
    write_extra(r, 0xdc, 0xf, filter | 1);
    write_extra(r, 0x5f0, 3, 0x4f87);
    let gate = r.read32(GATE);
    r.write32(GATE, gate & !(1 << 19));
    write_extra(r, 0xc0, 3, 0);
    write_extra(r, 0xb8, 3, 0);
    change8(r, POWER, 1 << 6 | 1 << 7, 0);
    change8(r, POWER2, 1 << 6, 0);
    change8(r, CONFIG3, 1 << 1, 0);
    for (place, value) in [(0xe63e, 1), (0xe63e, 0), (0xc094, 0), (0xc09e, 0)] {
        write_inner(r, place, value);
    }
    // No collecting of events.
    r.write16(DELAY, 0);

    // The firmware has agreed with the other end of the cable about the speed.
    // Only do that again, which takes seconds, if the part for the cable is off.
    const CONTROL: u32 = 0xa400;
    const OFF: u32 = 1 << 11;
    const AGREES: u32 = 1 << 12;
    const AGREE_AGAIN: u32 = 1 << 9;
    r.write32(CABLE, CONTROL << 15);
    let is_known = until(r, 10, |r| r.read32(CABLE) & BUSY != 0);
    let control = r.read32(CABLE);
    if is_known && (control & OFF != 0 || control & AGREES == 0) {
        r.write32(CABLE, BUSY | CONTROL << 15 | AGREES | AGREE_AGAIN);
        until(r, 10, |r| r.read32(CABLE) & BUSY == 0);
    }
}

#[cfg(test)]
#[path = "realtek_tests.rs"]
mod tests;
