//! The requests that the card is working on.
//!
//! Each has a chain of entries in the queue: the message, pages with more data, and the
//! place for the answer. Requests start in the order in which they were sent, but can
//! end in another one.

use super::virtio::{Message, HAS_QUEUE, LONGEST, WANTS_NUMBER};
use crate::bus::virtio::{Queue, ENTRIES, FOR_CARD};

const PAGE: usize = 4096;
/// The most pages that a request can have if nothing else goes on.
pub const MOST_PAGES: usize = ENTRIES - 32;

/// A message for the card and the place for its answer.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Letter {
    message: Message,
    answer: Message,
}

pub type Letters = [Letter; ENTRIES];

impl Letter {
    pub const EMPTY: Self = Self { message: [0; LONGEST / 4], answer: [0; LONGEST / 4] };
}

/// A request that was sent. All zero stands for none.
#[derive(Clone, Copy)]
struct Pending {
    /// Counts up from 1 with each request.
    number: u64,
    /// One more than the object whose memory is free when this is done, or zero.
    frees: u32,
    has_queue: bool,
}

impl Pending {
    const NONE: Self = Self { number: 0, frees: 0, has_queue: false };
}

/// What came back from the card.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Done {
    pub number: u64,
    pub answer: Message,
    /// The object whose memory the card does not use any more.
    pub freed: Option<usize>,
}

pub struct Requests {
    queue: Queue,
    /// Where the letters are. The one of a request has the number of its first entry.
    letters: *mut Letters,
    /// A bit for each entry that a request uses.
    used: [u64; ENTRIES / 64],
    pending: [Pending; ENTRIES],
    /// The entry after each one in its chain. The last leads to itself.
    next: [u8; ENTRIES],
    count: u64,
}

impl Requests {
    pub const NONE: Self = Self {
        queue: Queue::NONE, letters: core::ptr::null_mut(), used: [0; ENTRIES / 64],
        pending: [Pending::NONE; ENTRIES], next: [0; ENTRIES], count: 0,
    };

    /// Send requests through this queue.
    ///
    /// # Safety
    /// `letters` are used only here and by the card, and stay.
    pub unsafe fn begin(&mut self, queue: Queue, letters: *mut Letters) {
        (self.queue, self.letters) = (queue, letters);
    }

    /// Whether there is room for this many requests, which have so many pages in all.
    pub fn has_room(&self, requests: usize, pages: usize) -> bool {
        let used: u32 = self.used.iter().map(|word| word.count_ones()).sum();
        ENTRIES - used as usize >= requests * 2 + pages
    }

    /// The number of the last request.
    pub fn last(&self) -> u64 {
        self.count
    }

    fn take_entry(&mut self) -> Option<u8> {
        let (place, word) = self.used.iter_mut().enumerate().find(|(_, word)| **word != u64::MAX)?;
        let bit = word.trailing_ones();
        *word |= *word + 1;
        Some((place as u32 * 64 + bit) as u8)
    }

    fn letter(&self, entry: u8) -> *mut Letter {
        self.letters.cast::<Letter>().wrapping_add(usize::from(entry))
    }

    /// Send a message and then `data` bytes, which are in these pages. Returns the number of
    /// the request, or `None` without room.
    pub fn send(&mut self, message: &Message, pages: &[u64], data: usize, frees: Option<usize>) -> Option<u64> {
        if self.letters.is_null() || !self.has_room(1, pages.len()) {
            return None;
        }
        let (first, last) = (self.take_entry()?, self.take_entry()?);
        self.count += 1;
        let mut message = *message;
        let [_, flags, low, high, ..] = &mut message;
        if *flags & WANTS_NUMBER != 0 {
            (*low, *high) = (self.count as u32, (self.count >> 32) as u32);
        }
        let letter = self.letter(first);
        // SAFETY: the card does not use this letter, as its entry was free.
        let (from, to) = unsafe {
            (&raw mut (*letter).message).write_volatile(message);
            (&raw mut (*letter).answer).write_volatile([0; LONGEST / 4]);
            (&raw const (*letter).message as u64, &raw const (*letter).answer as u64)
        };
        let mut before = first;
        let mut place = (from, super::virtio::length(&message) as u32);
        for (index, address) in pages.iter().enumerate() {
            let entry = self.take_entry()?;
            self.queue.describe(before.into(), place.0, place.1, 0, Some(entry.into()));
            self.link(before, entry);
            before = entry;
            place = (*address, data.saturating_sub(index * PAGE).min(PAGE) as u32);
        }
        self.queue.describe(before.into(), place.0, place.1, 0, Some(last.into()));
        self.queue.describe(last.into(), to, LONGEST as u32, FOR_CARD, None);
        self.link(before, last);
        self.link(last, last);
        if let Some(slot) = self.pending.get_mut(usize::from(first)) {
            let has_queue = message.get(1).is_some_and(|flags| flags & HAS_QUEUE != 0);
            *slot = Pending { number: self.count, frees: frees.map_or(0, |object| object as u32 + 1), has_queue };
        }
        self.queue.offer(first.into());
        Some(self.count)
    }

    fn link(&mut self, from: u8, to: u8) {
        if let Some(slot) = self.next.get_mut(usize::from(from)) {
            *slot = to;
        }
    }

    /// Free the entries of a chain.
    fn release(&mut self, first: u8) {
        let mut entry = first;
        for _ in 0..ENTRIES {
            if let Some(word) = self.used.get_mut(usize::from(entry) / 64) {
                *word &= !(1 << (entry % 64));
            }
            let next = self.next.get(usize::from(entry)).copied().unwrap_or(entry);
            if next == entry {
                break;
            }
            entry = next;
        }
    }

    /// The next request that the card has finished. `page` gets each page with data.
    pub fn take(&mut self, mut page: impl FnMut(u64)) -> Option<Done> {
        if self.letters.is_null() {
            return None;
        }
        loop {
            let (first, _) = self.queue.take()?;
            let slot = self.pending.get_mut(usize::from(first))?;
            let done = core::mem::replace(slot, Pending::NONE);
            if done.number == 0 {
                continue;
            }
            let first = first as u8;
            let follow = |entry: u8| self.next.get(usize::from(entry)).copied().unwrap_or(entry);
            let mut entry = follow(first);
            for _ in 0..ENTRIES {
                if follow(entry) == entry {
                    break;
                }
                page(self.queue.address(entry.into()));
                entry = follow(entry);
            }
            self.release(first);
            // SAFETY: the card has written the answer and is done with the letter.
            let answer = unsafe { (&raw const (*self.letter(first)).answer).read_volatile() };
            return Some(Done { number: done.number, answer, freed: (done.frees as usize).checked_sub(1) });
        }
    }

    /// Whether the card still works on this request.
    pub fn is_pending(&self, number: u64) -> bool {
        number != 0 && self.pending.iter().any(|slot| slot.number == number)
    }

    /// Whether the card still works on this request in one of the queues of a context, so
    /// that later work does not wait for it.
    pub fn is_apart(&self, number: u64) -> bool {
        number != 0 && self.pending.iter().any(|slot| slot.number == number && slot.has_queue)
    }

    pub fn wants_notice(&self) -> bool {
        self.queue.wants_notice()
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::bus::virtio::{GIVEN, QUEUE_BYTES, TAKEN};

    #[repr(align(4096))]
    struct Memory([u8; QUEUE_BYTES]);

    /// The card's side of a queue.
    pub struct Card {
        memory: *mut u8,
        seen: u16,
    }

    impl Card {
        fn read<T>(&self, at: usize) -> T {
            // SAFETY: the memory lives as long as the test, and all places are aligned.
            unsafe { self.memory.add(at).cast::<T>().read_volatile() }
        }

        /// The next request: its first entry, and address and length of all.
        pub fn next(&mut self) -> Option<(u16, Vec<(u64, u32)>)> {
            if self.read::<u16>(GIVEN + 2) == self.seen {
                return None;
            }
            let first = self.read::<u16>(GIVEN + 4 + usize::from(self.seen) % ENTRIES * 2);
            self.seen = self.seen.wrapping_add(1);
            let (mut entry, mut parts) = (first, Vec::new());
            loop {
                let at = usize::from(entry) * 16;
                parts.push((self.read(at), self.read(at + 8)));
                let [flags, next] = [12, 14].map(|part| self.read::<u16>(at + part));
                assert_eq!(flags & 2 != 0, flags & 1 == 0, "only the last is for the answer");
                if flags & 1 == 0 {
                    return Some((first, parts));
                }
                entry = next;
            }
        }

        pub fn finish(&self, first: u16, answer: (u64, u32)) {
            self.finish_with(first, answer, 0x1100);
        }

        pub fn finish_with(&self, first: u16, answer: (u64, u32), kind: u32) {
            let count = self.read::<u16>(TAKEN + 2);
            // SAFETY: as in `read`; the answer is in the letters of the test.
            unsafe {
                (answer.0 as *mut u32).write_volatile(kind);
                self.memory.add(TAKEN + 4 + usize::from(count) % ENTRIES * 8).cast::<u32>().write_volatile(first.into());
                self.memory.add(TAKEN + 2).cast::<u16>().write_volatile(count.wrapping_add(1));
            }
        }
    }

    /// A queue and letters that stay until the end of the tests.
    pub fn begin(requests: &mut Requests) -> Card {
        let memory = Box::leak(Box::new(Memory([0; QUEUE_BYTES]))).0.as_mut_ptr();
        let letters = Box::leak(Box::new([Letter::EMPTY; ENTRIES]));
        // SAFETY: nothing else uses either, and neither goes away.
        unsafe { requests.begin(Queue::new(memory as u64), letters) };
        Card { memory, seen: 0 }
    }

    fn message(kind: u32, flags: u32) -> Message {
        let mut message = [0; LONGEST / 4];
        [message[0], message[1]] = [kind, flags];
        message
    }

    #[test]
    fn requests_end_in_any_order_and_give_back_their_pages() {
        let mut requests = Requests::NONE;
        assert_eq!(requests.send(&message(0x201, 0), &[], 0, None), None);
        let mut card = begin(&mut requests);
        assert_eq!(requests.send(&message(0x201, 0), &[], 0, None), Some(1));
        assert_eq!(requests.send(&message(0x207, WANTS_NUMBER), &[0x1_0000, 0x2_0000], 5000, Some(9)), Some(2));
        let (one, two) = (card.next().unwrap(), card.next().unwrap());
        assert_eq!(card.next(), None);
        assert_eq!((one.1.len(), one.1[0].1), (2, 24));
        assert_eq!(two.1[1..3], [(0x1_0000, 4096), (0x2_0000, 904)]);
        assert_eq!((two.1.len(), two.1[0].1, two.1[3].1), (4, 32, LONGEST as u32));
        // SAFETY: the letters stay.
        let numbers = [&one, &two].map(|request| unsafe { (request.1[0].0 as *const Message).read()[2] });
        assert_eq!(numbers, [0, 2]);
        let mut pages = Vec::new();
        assert_eq!(requests.take(|_| panic!()), None);
        card.finish(two.0, two.1[3]);
        let done = requests.take(|page| pages.push(page)).unwrap();
        assert_eq!((done.number, done.answer[0], done.freed), (2, 0x1100, Some(9)));
        assert_eq!(pages, [0x1_0000, 0x2_0000]);
        assert_eq!([0, 1, 2, 3].map(|number| requests.is_pending(number)), [false, true, false, false]);
        card.finish(one.0, one.1[1]);
        assert_eq!(requests.take(|_| panic!()).map(|done| (done.number, done.freed)), Some((1, None)));
        assert!(!requests.is_pending(1) && requests.has_room(ENTRIES / 2, 0));
    }

    #[test]
    fn a_full_queue_takes_nothing() {
        let mut requests = Requests::NONE;
        let mut card = begin(&mut requests);
        let message = message(0x201, 0);
        assert!(requests.has_room(1, ENTRIES - 2) && !requests.has_room(1, ENTRIES - 1));
        assert_eq!(requests.send(&message, &[4096; ENTRIES - 1], 1 << 20, None), None);
        for _ in 0..1000 {
            for _ in 0..ENTRIES / 2 {
                assert!(requests.send(&message, &[], 0, None).is_some());
            }
            assert_eq!(requests.send(&message, &[], 0, None), None);
            while let Some((first, parts)) = card.next() {
                card.finish(first, parts[1]);
            }
            while requests.take(|_| {}).is_some() {}
            assert!(requests.has_room(1, ENTRIES - 2));
        }
    }
}
