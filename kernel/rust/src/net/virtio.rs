//! The queues of the emulator's network card (virtio 1.0, "legacy interface").
//! The target PC has none; the tests use it.

use core::sync::atomic::{fence, Ordering};

/// The size that QEMU gives both queues. It cannot be chosen.
pub const ENTRIES: usize = 256;
const PAGE: usize = 4096;
const TABLE: usize = 16 * ENTRIES;
/// The parts that the driver and the card write.
const GIVEN: usize = TABLE;
const TAKEN: usize = 2 * PAGE;
pub const QUEUE_BYTES: usize = 3 * PAGE;
/// The card writes into this buffer.
pub const FOR_CARD: u16 = 2;

/// One queue in shared memory.
pub struct Queue {
    /// Where its `QUEUE_BYTES` are.
    memory: u64,
    /// How many buffers were given to the card, and taken back.
    given: u16,
    taken: u16,
}

impl Queue {
    /// # Safety
    /// `memory` is the page-aligned address of `QUEUE_BYTES` zero bytes that
    /// only this queue and the card use.
    pub unsafe fn new(memory: u64) -> Self {
        let queue = Self { memory, given: 0, taken: 0 };
        // The kernel looks by itself, so the card need not interrupt.
        const NO_INTERRUPTS: u16 = 1;
        queue.write(GIVEN, NO_INTERRUPTS);
        queue
    }

    fn write<T>(&self, offset: usize, value: T) {
        // SAFETY: all offsets below are aligned and within the memory.
        unsafe { ((self.memory as usize + offset) as *mut T).write_volatile(value) }
    }

    fn read<T>(&self, offset: usize) -> T {
        // SAFETY: as above. Only integers are read.
        unsafe { ((self.memory as usize + offset) as *const T).read_volatile() }
    }

    /// Give a buffer to the card. `number` is below `ENTRIES`.
    pub fn give(&mut self, number: u16, address: u64, length: u32, flags: u16) {
        let entry = usize::from(number) % ENTRIES * 16;
        self.write(entry, address);
        self.write(entry + 8, u64::from(length) | u64::from(flags) << 32);
        self.write(GIVEN + 4 + usize::from(self.given) % ENTRIES * 2, number);
        fence(Ordering::Release);
        self.given = self.given.wrapping_add(1);
        self.write(GIVEN + 2, self.given);
    }

    /// Whether the card wants to know about new buffers.
    pub fn wants_notice(&self) -> bool {
        // The card may stop looking at the moment that a buffer is given.
        fence(Ordering::SeqCst);
        self.read::<u16>(TAKEN) & 1 == 0
    }

    /// Whether the card is done with a buffer.
    pub fn has_done(&self) -> bool {
        self.read::<u16>(TAKEN + 2) != self.taken
    }

    /// Take back a buffer: its number, and how many bytes the card wrote.
    pub fn take(&mut self) -> Option<(u16, u32)> {
        if !self.has_done() {
            return None;
        }
        fence(Ordering::Acquire);
        let entry = TAKEN + 4 + usize::from(self.taken) % ENTRIES * 8;
        self.taken = self.taken.wrapping_add(1);
        Some((self.read::<u32>(entry) as u16, self.read(entry + 4)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[repr(align(4096))]
    struct Memory([u8; QUEUE_BYTES]);

    #[test]
    fn buffers_go_to_the_card_and_come_back() {
        let mut memory = Box::new(Memory([0; QUEUE_BYTES]));
        // SAFETY: the memory lives longer than the queue.
        let mut queue = unsafe { Queue::new(memory.0.as_mut_ptr() as u64) };
        // SAFETY: the test plays the card in the same memory.
        let card = |offset: usize| unsafe { (queue.memory as *mut u8).add(offset) };
        let (table, given, taken) = (card(0), card(4096), card(8192));
        // SAFETY: all places are aligned and in the memory.
        unsafe {
            assert_eq!(given.cast::<u16>().read(), 1);
            // The counters wrap after 65536 buffers.
            for round in 0..70_000u32 {
                let number = (round * 7 % 256) as u16;
                assert!(!queue.has_done());
                queue.give(number, 0x1000 + u64::from(round), 60, FOR_CARD);
                let count = given.add(2).cast::<u16>().read();
                assert_eq!(count, (round + 1) as u16);
                let place = usize::from(count.wrapping_sub(1)) % 256;
                assert_eq!(given.add(4).cast::<u16>().add(place).read(), number);
                let entry = table.cast::<u64>().add(usize::from(number) * 2);
                assert_eq!((entry.read(), entry.add(1).read()), (0x1000 + u64::from(round), 2 << 32 | 60));
                let done = taken.add(4).cast::<u32>().add(place * 2);
                done.write(number.into());
                done.add(1).write(round);
                taken.add(2).cast::<u16>().write(count);
                assert_eq!(queue.take(), Some((number, round)));
            }
            assert_eq!(queue.take(), None);
            assert!(queue.wants_notice());
            taken.cast::<u16>().write(1);
            assert!(!queue.wants_notice());
        }
    }
}
