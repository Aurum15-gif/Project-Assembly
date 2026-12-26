//! Programs on several processors.
//!
//! One processor at a time is in the kernel for a program: it holds the `Lock`, so everything
//! behind it sees one system call after the other. Programs themselves run at the same time.
//! Who changes page tables that another processor uses pauses that one first: it then waits
//! in the kernel, on the kernel's own page tables, until the lock is free again.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering::{Acquire, Relaxed, Release, SeqCst}};

/// How many processors can run programs, the first one included.
pub const MOST: usize = 16;

/// Whoever is awake and asks first gets in, so that nobody waits for one that has to wake up.
/// One that has waited for long is next.
pub struct Lock {
    is_held: AtomicBool,
    /// How many wait, and how many of them do not sleep.
    waiting: AtomicU32,
    awake: AtomicU32,
    /// Whose turn is next: the place of a processor, counted from one. Zero for anyone's.
    next: AtomicU32,
}

impl Lock {
    /// All zero, so that it takes no room in the image.
    pub const FREE: Self = Self {
        is_held: AtomicBool::new(false), waiting: AtomicU32::new(0), awake: AtomicU32::new(0), next: AtomicU32::new(0),
    };

    fn try_take(&self, place: usize) -> bool {
        let next = self.next.load(SeqCst);
        if next != 0 && next != place as u32 + 1 || self.is_held.load(Relaxed) || self.is_held.swap(true, SeqCst) {
            return false;
        }
        // The one before may have kept the turn for this one in the last moment.
        if self.is_reserved_for(place) {
            self.next.store(0, SeqCst);
        }
        true
    }

    /// Calls `meanwhile` again and again until the processor at this place has the lock.
    pub fn take(&self, place: usize, mut meanwhile: impl FnMut()) {
        if self.try_take(place) {
            return;
        }
        self.waiting.fetch_add(1, SeqCst);
        self.awake.fetch_add(1, SeqCst);
        while !self.try_take(place) {
            meanwhile();
        }
        self.awake.fetch_sub(1, SeqCst);
        self.waiting.fetch_sub(1, SeqCst);
    }

    /// Whether somebody waits while this one has it.
    pub fn is_wanted(&self) -> bool {
        self.waiting.load(Relaxed) != 0
    }

    pub fn is_free(&self) -> bool {
        !self.is_held.load(Relaxed) && !self.is_wanted()
    }

    /// The next turn is that of the processor at this place, which waits, unless it is somebody's.
    pub fn reserve(&self, place: usize) {
        if self.next.load(Relaxed) == 0 {
            let _ = self.next.compare_exchange(0, place as u32 + 1, SeqCst, Relaxed);
        }
    }

    fn is_reserved_for(&self, place: usize) -> bool {
        self.next.load(SeqCst) == place as u32 + 1
    }

    /// Let go of it. Returns the place of the one among `all` that has to be woken for it.
    pub fn release(&self, all: &[Processor]) -> Option<usize> {
        self.is_held.store(false, SeqCst);
        let next = self.next.load(SeqCst);
        if next == 0 && self.awake.load(SeqCst) != 0 {
            return None;
        }
        let parked = |&(index, processor): &(usize, &Processor)| {
            processor.is_parked.load(SeqCst) && (next == 0 || next == index as u32 + 1)
        };
        let (index, processor) = all.iter().enumerate().filter(parked).min_by_key(|(_, one)| one.since.load(Relaxed))?;
        // It counts from now on, so that nobody else is woken as well.
        processor.is_parked.swap(false, SeqCst).then(|| {
            self.awake.fetch_add(1, SeqCst);
            index
        })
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
    /// Whether only an interrupt ends its sleep.
    is_deaf: AtomicBool,
    /// Whether it sleeps until it can take the lock.
    is_parked: AtomicBool,
    /// When it began to wait for the lock, or zero.
    pub since: AtomicU64,
}

const _: () = assert!(core::mem::size_of::<Processor>() == 128);

impl Processor {
    pub const NEW: Self = Self {
        user_stack: AtomicU64::new(0), stack_top: AtomicU64::new(0), root: AtomicU64::new(0),
        wanted: AtomicU32::new(0), kept: AtomicU32::new(0), apic_id: AtomicU32::new(0),
        thread: AtomicUsize::new(0), turn_start: AtomicU64::new(0), outer: AtomicU64::new(0),
        is_active: AtomicBool::new(false), is_asleep: AtomicBool::new(false), is_evicted: AtomicBool::new(false),
        is_called: AtomicBool::new(false), is_stale: AtomicBool::new(false),
        is_deaf: AtomicBool::new(false), is_parked: AtomicBool::new(false), since: AtomicU64::new(0),
    };

    /// Let it stop sleeping. Returns whether it needs an interrupt for that.
    pub fn wake(&self) -> bool {
        self.is_asleep.store(false, SeqCst);
        self.is_deaf()
    }

    pub fn is_deaf(&self) -> bool {
        self.is_deaf.load(SeqCst)
    }

    /// Sleep until `wake`. Calls `linger` as long as it returns true, and after that `sleep`,
    /// from which interrupts come back.
    pub fn nap(&self, mut linger: impl FnMut() -> bool, mut sleep: impl FnMut()) {
        while self.is_asleep.load(SeqCst) && linger() {}
        self.is_deaf.store(true, SeqCst);
        while self.is_asleep.load(SeqCst) {
            sleep();
        }
        self.is_deaf.store(false, SeqCst);
    }

    /// It waits for the lock at this place, and calls `sleep` unless there is a reason to go on
    /// already. A reason that comes later comes with an interrupt.
    pub fn park(&self, lock: &Lock, place: usize, sleep: impl FnOnce()) {
        self.is_parked.store(true, SeqCst);
        lock.awake.fetch_sub(1, SeqCst);
        // Who lets go of the lock after this sees that it sleeps.
        if lock.is_held.load(SeqCst) && !lock.is_reserved_for(place) && !self.is_pause_wanted() {
            sleep();
        }
        if self.is_parked.swap(false, SeqCst) {
            lock.awake.fetch_add(1, SeqCst);
        }
    }

    /// Ask it to pause. The number was not used for a while and is not zero.
    pub fn want_pause(&self, number: u32) {
        self.wanted.store(number, SeqCst);
    }

    pub fn is_pause_wanted(&self) -> bool {
        self.wanted.load(SeqCst) != 0
    }

    /// Whether somebody wants something of it, while its program runs.
    pub fn has_reason_to_enter(&self) -> bool {
        self.is_pause_wanted() || self.is_evicted.load(SeqCst) || self.is_called.load(SeqCst)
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
    fn the_lock_lets_in_one_at_a_time() {
        let lock = Lock::FREE;
        lock.take(0, || panic!("it was free"));
        assert!(!lock.is_wanted() && !lock.is_free());
        let mut waited = 0;
        lock.take(1, || {
            waited += 1;
            if waited == 3 {
                assert!(lock.is_wanted());
                assert_eq!(lock.release(&[]), None);
                assert!(!lock.is_free(), "somebody waits");
            }
        });
        assert_eq!(waited, 3);
        assert!(!lock.is_wanted());
        lock.release(&[]);
        assert!(lock.is_free());
        lock.take(0, || panic!("it was free again"));
    }

    #[test]
    fn a_reserved_turn_is_nobody_elses() {
        let lock = Lock::FREE;
        lock.take(0, || panic!("it was free"));
        lock.reserve(2);
        lock.reserve(1);
        lock.release(&[]);
        assert!(!lock.try_take(0) && !lock.try_take(1) && lock.try_take(2));
        lock.release(&[]);
        assert!(lock.try_take(0), "only the next one was");
    }

    #[test]
    fn one_that_sleeps_is_woken_only_if_nobody_else_waits() {
        let all = [Processor::NEW, Processor::NEW, Processor::NEW];
        let lock = Lock::FREE;
        lock.take(0, || panic!("it was free"));
        // The other two wait, and the last one for longer.
        lock.waiting.store(2, SeqCst);
        lock.awake.store(2, SeqCst);
        all[1].since.store(20, SeqCst);
        all[2].since.store(10, SeqCst);
        all[2].park(&lock, 2, || {
            assert_eq!(lock.release(&all), None, "the first one does not sleep");
            assert!(lock.try_take(0));
            all[1].park(&lock, 1, || {
                assert_eq!(lock.release(&all), Some(2));
                assert!(lock.try_take(0));
                assert_eq!(lock.release(&all), None, "one is on its way");
                assert!(lock.try_take(0));
                lock.reserve(1);
                assert_eq!(lock.release(&all), Some(1));
            });
        });
        assert_eq!(lock.awake.load(SeqCst), 2);
    }

    #[test]
    fn an_interrupt_wakes_only_who_sleeps_for_long() {
        let processor = Processor::NEW;
        processor.is_asleep.store(true, SeqCst);
        let mut looks = 0;
        processor.nap(|| {
            looks += 1;
            assert!(looks != 3 || !processor.wake(), "it looks by itself");
            true
        }, || panic!("it did not sleep for long"));
        assert_eq!(looks, 3);
        processor.is_asleep.store(true, SeqCst);
        let mut interrupts = 0;
        processor.nap(|| false, || {
            interrupts += 1;
            assert!(interrupts != 2 || processor.wake());
        });
        assert_eq!(interrupts, 2, "another interrupt does not end it");
        assert!(!processor.wake());
    }

    #[test]
    fn nobody_sleeps_who_can_go_on() {
        let (lock, processor) = (Lock::FREE, Processor::NEW);
        let mut slept = 0;
        lock.awake.store(1, SeqCst);
        processor.park(&lock, 0, || slept += 1);
        lock.take(1, || panic!("it was free"));
        processor.want_pause(1);
        processor.park(&lock, 0, || slept += 1);
        processor.end_pause();
        lock.reserve(0);
        processor.park(&lock, 0, || slept += 1);
        assert_eq!(slept, 0);
        processor.park(&lock, 2, || slept += 1);
        assert_eq!((slept, lock.awake.load(SeqCst)), (1, 1));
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
