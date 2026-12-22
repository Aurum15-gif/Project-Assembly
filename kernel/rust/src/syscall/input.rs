//! `/dev/input/event*`: what programs see of keyboards and mice.
//!
//! Every open file has a queue of its own, so that all programs that read a
//! device get all of its events.

use crate::bus::xhci::reports::{self, Event, BTN_LEFT, EV_KEY, EV_REL, EV_SYN, REL_WHEEL, REL_X, REL_Y};

/// Keyboards and mice at once.
pub const DEVICES: usize = 8;
/// The size of `struct input_event`.
pub const EVENT_BYTES: u64 = 24;
const EVENTS: usize = 64;
const SYN_REPORT: u16 = 0;
const SYN_DROPPED: u16 = 3;
/// Words for one bit per key number, up to `KEY_MAX`.
const KEY_WORDS: usize = 0x300 / 64;

const EFAULT: i64 = -14;
const EINVAL: i64 = -22;
const ENOTTY: i64 = -25;
const ENOENT: i64 = -2;
const EBUSY: i64 = -16;

/// An event with its time in nanoseconds.
type Stamped = (u64, Event);

/// The clock that an open file wants for its events.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Clock { Wall, SinceStart }

/// The events that one open file has not read yet.
pub struct Queue {
    events: [Stamped; EVENTS],
    first: usize,
    count: usize,
    /// How many of them are complete, that is, up to the end of a report.
    complete: usize,
    clock: Clock,
}

impl Queue {
    pub const EMPTY: Self = Self {
        events: [(0, Event { kind: 0, code: 0, value: 0 }); EVENTS],
        first: 0, count: 0, complete: 0, clock: Clock::Wall,
    };

    fn clear(&mut self) {
        (self.first, self.count, self.complete) = (0, 0, 0);
    }

    /// Make it ready for a new file.
    pub fn reset(&mut self) {
        self.clear();
        self.clock = Clock::Wall;
    }

    fn put(&mut self, event: Stamped) {
        if let Some(slot) = self.events.get_mut((self.first + self.count) % EVENTS) {
            *slot = event;
            self.count += 1;
        }
    }

    /// Add an event with its time on both clocks. If the reader is too slow,
    /// everything is dropped, and it is told so.
    pub fn push(&mut self, event: Event, since_start: u64, wall: u64) {
        let time = match self.clock {
            Clock::Wall => wall,
            Clock::SinceStart => since_start,
        };
        if self.count == EVENTS {
            self.clear();
            self.put((time, Event { kind: EV_SYN, code: SYN_DROPPED, value: 0 }));
        }
        self.put((time, event));
        if (event.kind, event.code) == (EV_SYN, SYN_REPORT) {
            self.complete = self.count;
        }
    }

    pub fn is_ready(&self) -> bool {
        self.complete != 0
    }

    /// The next event of a complete report.
    pub fn take(&mut self) -> Option<Stamped> {
        self.complete = self.complete.checked_sub(1)?;
        let event = self.events.get(self.first).copied();
        self.first = (self.first + 1) % EVENTS;
        self.count -= 1;
        event
    }
}

/// A `struct input_event`.
pub fn record((time, event): Stamped) -> [u64; 3] {
    const SECOND: u64 = 1_000_000_000;
    let last = u64::from(event.value as u32) << 32 | u64::from(event.code) << 16 | u64::from(event.kind);
    [time / SECOND, time % SECOND / 1000, last]
}

/// The keys that a device holds down, and the open file that has it for
/// itself.
#[derive(Clone, Copy)]
pub struct Device {
    keys: [u64; KEY_WORDS],
    pub owner: Option<usize>,
}

impl Device {
    pub const IDLE: Self = Self { keys: [0; KEY_WORDS], owner: None };

    pub fn note(&mut self, event: Event) {
        if event.kind == EV_KEY {
            set(&mut self.keys, event.code, event.value != 0);
        }
    }

    /// `EVIOCGRAB`.
    fn grab(&mut self, file: usize, wanted: bool) -> Result<u64, i64> {
        match (self.owner, wanted) {
            (None, true) => self.owner = Some(file),
            (Some(owner), false) if owner == file => self.owner = None,
            (Some(_), true) => return Err(EBUSY),
            _ => return Err(EINVAL),
        }
        Ok(0)
    }
}

fn set(words: &mut [u64], bit: u16, value: bool) {
    if let Some(word) = words.get_mut(usize::from(bit) / 64) {
        let mask = 1 << (bit % 64);
        if value { *word |= mask } else { *word &= !mask }
    }
}

/// The event codes of one kind that a device can send; for kind zero, the
/// kinds themselves.
pub fn abilities(keyboard: bool, kind: u16) -> [u64; KEY_WORDS] {
    let mut bits = [0; KEY_WORDS];
    let mut add = |bit| set(&mut bits, bit, true);
    match (kind, keyboard) {
        (EV_SYN, _) => {
            add(EV_SYN);
            add(EV_KEY);
            if !keyboard {
                add(EV_REL);
            }
        }
        (EV_KEY, true) => reports::keys().for_each(add),
        (EV_KEY, false) => (BTN_LEFT..BTN_LEFT + 3).for_each(add),
        (EV_REL, false) => [REL_X, REL_Y, REL_WHEEL].into_iter().for_each(add),
        _ => {}
    }
    bits
}

/// The name of a keyboard or mouse, with its NUL.
pub const fn name(keyboard: bool) -> &'static [u8] {
    if keyboard { b"USB keyboard\0" } else { b"USB mouse\0" }
}

/// How many bytes Linux has for the codes of an event kind.
const fn ability_bytes(kind: u16) -> usize {
    match kind {
        EV_KEY => KEY_WORDS * 8,
        _ => 8,
    }
}

/// Bytes for the caller. `None` if it may not write there.
pub trait User {
    fn store(&mut self, address: u64, bytes: &[u8]) -> Option<()>;
    fn load(&mut self, address: u64) -> Option<u32>;
}

/// An ioctl on an open input device. `file` tells the open files apart.
pub fn control(
    request: u32, argument: u64, keyboard: bool, file: usize, device: &mut Device, queue: &mut Queue,
    user: &mut impl User,
) -> Result<u64, i64> {
    const READ: u32 = 2;
    const WRITE: u32 = 1;
    let [number, group, ..] = request.to_le_bytes();
    let (size, direction) = ((request >> 16 & 0x3FFF) as usize, request >> 30);
    if group != b'E' {
        return Err(ENOTTY);
    }
    let mut store = |bytes: &[u8]| {
        let bytes = bytes.get(..size).unwrap_or(bytes);
        user.store(argument, bytes).map(|()| bytes.len() as u64).ok_or(EFAULT)
    };
    let mut store_bits = |bits: [u64; KEY_WORDS], length: usize| {
        let mut bytes = [0; KEY_WORDS * 8];
        for (place, word) in bytes.chunks_exact_mut(8).zip(bits) {
            place.copy_from_slice(&word.to_le_bytes());
        }
        store(bytes.get(..length).unwrap_or(&bytes))
    };
    match (direction, number) {
        // The version of the interface, and the identity: a USB device.
        (READ, 0x01) if size == 4 => store(&0x01_0001u32.to_le_bytes()).map(|_| 0),
        (READ, 0x02) if size == 8 => store(&[3, 0, 0, 0, 0, 0, 0, 0]).map(|_| 0),
        (READ, 0x06) => store(name(keyboard)),
        // Where it is plugged in, and its serial number.
        (READ, 0x07 | 0x08) => Err(ENOENT),
        // Properties, lights, sounds and switches: it has none.
        (READ, 0x09 | 0x19 | 0x1A | 0x1B) => store_bits([0; KEY_WORDS], 8),
        (READ, 0x18) => {
            // Older events about keys would contradict this answer.
            queue.clear();
            store_bits(device.keys, KEY_WORDS * 8)
        }
        (READ, 0x20..=0x3F) => {
            let kind = u16::from(number - 0x20);
            store_bits(abilities(keyboard, kind), ability_bytes(kind))
        }
        (WRITE, 0x90) => device.grab(file, argument != 0),
        (WRITE, 0xA0) => {
            queue.clock = match user.load(argument).ok_or(EFAULT)? {
                0 => Clock::Wall,
                1 | 7 => Clock::SinceStart,
                _ => return Err(EINVAL),
            };
            queue.clear();
            Ok(0)
        }
        _ => Err(EINVAL),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const END: Event = Event { kind: EV_SYN, code: SYN_REPORT, value: 0 };

    fn key(code: u16, value: i32) -> Event {
        Event { kind: EV_KEY, code, value }
    }

    #[test]
    fn only_complete_reports_can_be_read() {
        let mut queue = Queue::EMPTY;
        queue.push(key(30, 1), 5, 1005);
        assert!(!queue.is_ready() && queue.take().is_none());
        queue.push(END, 5, 1005);
        queue.push(key(30, 0), 6, 1006);
        assert_eq!(queue.take(), Some((1005, key(30, 1))));
        assert_eq!(queue.take(), Some((1005, END)));
        assert_eq!(queue.take(), None);
        queue.push(END, 6, 1006);
        assert_eq!(queue.take(), Some((1006, key(30, 0))));
    }

    #[test]
    fn a_slow_reader_learns_that_events_were_dropped() {
        let mut queue = Queue::EMPTY;
        for _ in 0..EVENTS / 2 {
            queue.push(key(30, 1), 0, 0);
            queue.push(END, 0, 0);
        }
        queue.push(key(31, 1), 0, 0);
        assert!(!queue.is_ready());
        queue.push(END, 0, 0);
        let events: Vec<_> = core::iter::from_fn(|| queue.take()).map(|(_, event)| event).collect();
        assert_eq!(events, [Event { kind: EV_SYN, code: SYN_DROPPED, value: 0 }, key(31, 1), END]);
    }

    #[test]
    fn records_have_the_layout_of_linux() {
        let event = Event { kind: EV_REL, code: REL_Y, value: -2 };
        assert_eq!(record((3_000_004_999, event)), [3, 4, 0xFFFF_FFFE_0001_0002]);
    }

    struct Memory(Vec<u8>, u32);

    impl User for Memory {
        fn store(&mut self, address: u64, bytes: &[u8]) -> Option<()> {
            self.0 = bytes.to_vec();
            (address != 0).then_some(())
        }
        fn load(&mut self, address: u64) -> Option<u32> {
            (address != 0).then_some(self.1)
        }
    }

    fn read(number: u32, size: u32) -> u32 {
        2 << 30 | size << 16 | 0x4500 | number
    }

    #[test]
    fn programs_can_ask_what_a_device_is() {
        let (mut device, mut queue) = (Device::IDLE, Queue::EMPTY);
        let mut ask = |request, keyboard, argument| {
            let mut user = Memory(Vec::new(), 0);
            control(request, argument, keyboard, 0, &mut device, &mut queue, &mut user)
                .map(|result| (result, user.0))
        };
        // Known values of the Linux headers.
        assert_eq!(ask(0x8004_4501, true, 1), Ok((0, vec![1, 0, 1, 0])));
        assert_eq!(ask(0x8008_4502, true, 1).unwrap().1.len(), 8);
        assert_eq!(ask(read(6, 4), true, 1), Ok((4, b"USB ".to_vec())));
        assert_eq!(ask(read(0x20, 4), true, 1), Ok((4, vec![3, 0, 0, 0])));
        assert_eq!(ask(read(0x20, 4), false, 1), Ok((4, vec![7, 0, 0, 0])));
        assert_eq!(ask(read(0x22, 64), false, 1), Ok((8, vec![3, 1, 0, 0, 0, 0, 0, 0])));
        let (length, keys) = ask(read(0x21, 0x3FFF), true, 1).unwrap();
        assert_eq!((length, keys[30 / 8] >> (30 % 8) & 1, keys[0x110 / 8]), (96, 1, 0));
        assert_eq!(ask(read(0x21, 96), false, 1).unwrap().1[0x110 / 8], 7);
        assert_eq!(ask(read(6, 4), true, 0), Err(EFAULT));
        assert_eq!(ask(0x5401, true, 1), Err(ENOTTY));
        assert_eq!(ask(read(0x7F, 4), true, 1), Err(EINVAL));
    }

    #[test]
    fn held_keys_grabs_and_clocks() {
        const GRAB: u32 = 0x4004_4590;
        const CLOCK: u32 = 0x4004_45A0;
        let (mut device, mut queue) = (Device::IDLE, Queue::EMPTY);
        let mut user = Memory(Vec::new(), 1);
        device.note(key(30, 1));
        device.note(key(31, 1));
        device.note(key(30, 0));
        control(read(0x18, 96), 1, true, 0, &mut device, &mut queue, &mut user).unwrap();
        assert_eq!(user.0[3], 0x80);
        let mut call = |request, argument, file| {
            control(request, argument, true, file, &mut device, &mut queue, &mut user)
        };
        assert_eq!(call(GRAB, 0, 4), Err(EINVAL));
        assert_eq!((call(GRAB, 1, 4), call(GRAB, 1, 5), call(GRAB, 0, 5)), (Ok(0), Err(EBUSY), Err(EINVAL)));
        assert_eq!((call(GRAB, 0, 4), call(GRAB, 1, 5)), (Ok(0), Ok(0)));
        assert_eq!(call(CLOCK, 1, 4), Ok(0));
        queue.push(END, 5, 1005);
        assert_eq!(queue.take(), Some((5, END)));
    }
}
