//! Programs on several processors.
//!
//! One processor at a time is in the kernel for a program: it holds the `Lock`, so everything
//! behind it sees one system call after the other. Programs themselves run at the same time.
//! Who changes page tables that another processor uses pauses that one first: it then waits
//! in the kernel, on the kernel's own page tables, until the lock is free again.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, AtomicUsize, Ordering::{Acquire, Relaxed, Release, SeqCst}};

/// How many processors can run programs, the first one included.
pub const MOST: usize = 16;

/// Gives entrance in the order of arrival.
pub struct Lock {
    next: AtomicU32,
    serving: AtomicU32,
}

impl Lock {
    /// All zero, so that it takes no room in the image.
    pub const FREE: Self = Self { next: AtomicU32::new(0), serving: AtomicU32::new(0) };

    /// Calls `meanwhile` again and again until it is this one's turn.
    pub fn take(&self, mut meanwhile: impl FnMut()) {
        let own = self.next.fetch_add(1, SeqCst);
        while self.serving.load(Acquire) != own {
            meanwhile();
        }
    }

    /// Whether somebody waits while this one has it.
    pub fn is_wanted(&self) -> bool {
        self.next.load(Relaxed) != self.serving.load(Relaxed).wrapping_add(1)
    }

    pub fn release(&self) {
        self.serving.store(self.serving.load(Relaxed).wrapping_add(1), Release);
    }
}

/// What a processor needs to run programs, and what others want from it.
///
/// The entry for system calls uses the first two words, and the whole size.
#[repr(C, align(128))]
pub struct Processor {
    /// Where the entry keeps the program's stack pointer for a moment.
    user_stack: AtomicU64,
    /// The top of its stack in the kernel. Zero for the first processor, which has its own entry.
    pub stack_top: AtomicU64,
    /// The page tables of the program that it runs, or zero. Changes only under the lock.
    pub root: AtomicU64,
    /// The number of the pause that somebody wants, or zero, and of the last one that it kept.
    wanted: AtomicU32,
    kept: AtomicU32,
    pub apic_id: AtomicU32,
    /// Its thread's place in the table.
    pub thread: AtomicUsize,
    /// When its thread's turn began.
    pub turn_start: AtomicU64,
    /// The stack pointer from before it ran programs.
    pub outer: AtomicU64,
    /// Whether it takes part.
    pub is_active: AtomicBool,
    /// Whether it waits for an interrupt, because it has nothing to do.
    pub is_asleep: AtomicBool,
    /// Its thread was taken away.
    pub is_evicted: AtomicBool,
    /// Its thread has to look at something, for example at a signal.
    pub is_called: AtomicBool,
    /// Another processor has given pages of its program more rights.
    pub is_stale: AtomicBool,
    unused: AtomicU8,
}

const _: () = assert!(core::mem::size_of::<Processor>() == 128);

impl Processor {
    pub const NEW: Self = Self {
        user_stack: AtomicU64::new(0), stack_top: AtomicU64::new(0), root: AtomicU64::new(0),
        wanted: AtomicU32::new(0), kept: AtomicU32::new(0), apic_id: AtomicU32::new(0),
        thread: AtomicUsize::new(0), turn_start: AtomicU64::new(0), outer: AtomicU64::new(0),
        is_active: AtomicBool::new(false), is_asleep: AtomicBool::new(false), is_evicted: AtomicBool::new(false),
        is_called: AtomicBool::new(false), is_stale: AtomicBool::new(false), unused: AtomicU8::new(0),
    };

    /// Ask it to pause. The number was not used for a while and is not zero.
    pub fn want_pause(&self, number: u32) {
        self.wanted.store(number, SeqCst);
    }

    pub fn is_pause_wanted(&self) -> bool {
        self.wanted.load(SeqCst) != 0
    }

    /// Whether it uses no program's page tables until `end_pause`.
    pub fn is_paused(&self) -> bool {
        let wanted = self.wanted.load(SeqCst);
        wanted != 0 && self.kept.load(SeqCst) == wanted
    }

    pub fn end_pause(&self) {
        self.wanted.store(0, SeqCst);
    }

    /// Its own part of a pause, for which it has left the program's page tables: tell so.
    /// Returns false when the pause is over.
    pub fn keep_pause(&self) -> bool {
        let wanted = self.wanted.load(SeqCst);
        if wanted != 0 && self.kept.load(Relaxed) != wanted {
            self.kept.store(wanted, SeqCst);
        }
        wanted != 0
    }
}

/// What a changed entry of a page table means for the processors that use it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Change {
    /// It cannot be in their translation caches.
    Unseen,
    /// The same page has more rights now, so they may refuse what they should allow.
    Wider,
    /// They must not use it any more.
    Other,
}

impl Change {
    pub fn new(old: u64, new: u64) -> Self {
        const PRESENT: u64 = 1;
        const WRITE: u64 = 1 << 1;
        const NO_EXECUTE: u64 = 1 << 63;
        /// Bits for the kernel alone.
        const FREE: u64 = 0x7FF << 52 | 7 << 9;
        if old & PRESENT == 0 || (old ^ new) & !FREE == 0 {
            return Self::Unseen;
        }
        let is_wider = (old ^ new) & !FREE & !(WRITE | NO_EXECUTE) == 0
            && old & WRITE <= new & WRITE && old & NO_EXECUTE >= new & NO_EXECUTE;
        if is_wider { Self::Wider } else { Self::Other }
    }
}

#[cfg(target_os = "none")]
pub mod kernel;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_lock_lets_in_one_after_the_other() {
        let lock = Lock::FREE;
        lock.take(|| panic!("it was free"));
        let mut waited = 0;
        lock.take(|| {
            waited += 1;
            if waited == 3 {
                assert!(lock.is_wanted());
                lock.release();
            }
        });
        assert_eq!(waited, 3);
        assert!(!lock.is_wanted());
        lock.release();
        lock.take(|| panic!("it was free again"));
    }

    #[test]
    fn a_pause_begins_when_the_processor_says_so_and_ends_when_the_other_does() {
        let processor = Processor::NEW;
        assert!(!processor.is_paused());
        assert!(!processor.keep_pause());
        processor.want_pause(7);
        assert!(processor.is_pause_wanted() && !processor.is_paused());
        assert!(processor.keep_pause());
        assert!(processor.is_paused());
        processor.end_pause();
        // The next one begins before the processor has seen the end of the last.
        processor.want_pause(8);
        assert!(!processor.is_paused());
        assert!(processor.keep_pause());
        assert!(processor.is_paused());
        processor.end_pause();
        assert!(!processor.keep_pause());
    }

    #[test]
    fn only_what_takes_something_away_needs_a_pause() {
        const FRAME: u64 = 0x5000;
        const NO_EXECUTE: u64 = 1 << 63;
        assert_eq!(Change::new(0, FRAME | 7), Change::Unseen);
        assert_eq!(Change::new(FRAME, 0x6007), Change::Unseen);
        assert_eq!(Change::new(FRAME | 7, FRAME | 7 | 1 << 10), Change::Unseen);
        assert_eq!(Change::new(FRAME | 5, FRAME | 7), Change::Wider);
        assert_eq!(Change::new(FRAME | 5 | NO_EXECUTE, FRAME | 5), Change::Wider);
        assert_eq!(Change::new(FRAME | 7, FRAME | 5), Change::Other);
        assert_eq!(Change::new(FRAME | 5, FRAME | 5 | NO_EXECUTE), Change::Other);
        assert_eq!(Change::new(FRAME | 5 | NO_EXECUTE, FRAME | 7), Change::Wider);
        assert_eq!(Change::new(FRAME | 5, 0x6007), Change::Other);
        assert_eq!(Change::new(FRAME | 7, 0), Change::Other);
    }
}
