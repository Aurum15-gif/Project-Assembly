//! Locks whose owner runs with the priority of those that wait for it, as Linux's futexes
//! with priority inheritance. So a thread with a high priority never waits for one that does
//! not get its turn.
//!
//! The kernel keeps no lock itself: the word in the program's memory names the owner, and
//! each waiting thread remembers who that was.

use super::*;

/// The bits of such a word: threads wait in the kernel, the last owner ended with the lock,
/// and the owner's number.
pub const WAITERS: u32 = 0x8000_0000;
pub const OWNER_DIED: u32 = 0x4000_0000;
pub const OWNER: u32 = 0x3fff_ffff;

/// Longer chains of threads that wait for each other do not pass their priority on.
const LONGEST_CHAIN: usize = 16;

impl Process {
    /// Its real-time priority, or the highest one of those that wait for its locks. Zero
    /// without any.
    pub(super) fn priority(&self) -> u8 {
        if self.schedule.is_real_time() { self.schedule.priority.max(self.lent) } else { self.lent }
    }
}

impl Table {
    /// Give a thread the priority of those that wait for it, after one came or went. If it
    /// waits as well, its own owner gets that too.
    pub fn lend(&mut self, owner: u32) {
        let mut owner = owner;
        for _ in 0..LONGEST_CHAIN {
            let highest = self.used().iter()
                .filter(|thread| matches!(thread.state, State::Lock(_, of, _) if of == owner))
                .map(Process::priority).max().unwrap_or(0);
            let thread = self.used_mut().iter_mut().find(|thread| thread.alive() && thread.thread == owner);
            let Some(thread) = thread.filter(|thread| thread.lent != highest) else { return };
            thread.lent = highest;
            let State::Lock(_, next, _) = thread.state else { return };
            owner = next;
        }
    }

    /// The running thread took a lock that nobody owned: those that wait for it now wait for
    /// this one. Returns whether there are any.
    pub fn own_lock(&mut self, lock: Word) -> bool {
        let owner = self.current().thread;
        let mut any = false;
        for thread in self.used_mut() {
            if let State::Lock(word, of, _) = &mut thread.state {
                if *word == lock {
                    *of = owner;
                    any = true;
                }
            }
        }
        if any {
            self.lend(owner);
        }
        any
    }

    /// Give the lock to the waiting thread that would run first. Returns the new word, which
    /// is zero if nobody waits.
    pub fn pass_lock_on(&mut self, lock: Word, now: u64) -> u32 {
        let waits = |thread: &Process| matches!(thread.state, State::Lock(word, ..) if word == lock);
        let next = self.used().iter().enumerate().filter(|(_, thread)| waits(thread))
            .min_by_key(|(_, thread)| self.order(thread, now)).map(|(place, _)| place);
        let Some(chosen) = next.and_then(|place| self.processes.get_mut(place)) else { return 0 };
        let State::Lock(_, before, _) = chosen.state else { return 0 };
        chosen.state = State::Woken(0);
        let (owner, reader) = (chosen.thread, chosen.space);
        let mut others = 0;
        for thread in self.used_mut() {
            if let State::Lock(word, of, _) = &mut thread.state {
                if *word == lock {
                    *of = owner;
                    others = WAITERS;
                }
            }
        }
        self.lend(before);
        self.lend(owner);
        self.shown_in(owner, reader) | others
    }

    /// A lock of this thread that others wait for, with the page tables of one of them.
    pub fn lock_of(&self, owner: u32) -> Option<Word> {
        self.used().iter().find_map(|thread| match thread.state {
            State::Lock(word, of, _) if of == owner => Some(word),
            _ => None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::schedule::FIFO;

    const LOCK: Word = (0x5000, 0x40);
    const OTHER_LOCK: Word = (0x5000, 0x80);

    fn table(threads: u32) -> Box<Table> {
        let mut table = super::super::tests::table();
        for _ in 1..threads {
            table.add_child(Process::NONE);
        }
        table
    }

    fn thread(table: &mut Table, number: u32) -> &mut Process {
        table.used_mut().iter_mut().find(|thread| thread.thread == number).unwrap()
    }

    fn wait(table: &mut Table, number: u32, lock: Word, owner: u32, priority: u8) {
        let waiting = thread(table, number);
        waiting.state = State::Lock(lock, owner, 90);
        if priority != 0 {
            waiting.schedule = Schedule { policy: FIFO, priority, ..Schedule::default() };
        }
        table.lend(owner);
    }

    #[test]
    fn an_owner_runs_with_the_priority_of_who_waits_for_it() {
        let mut table = table(4);
        // The second thread computes, and has used much more time than the first.
        thread(&mut table, 2).time = 1 << 50;
        assert!(!table.has_one_before(0));
        wait(&mut table, 3, LOCK, 2, 7);
        assert!(table.has_one_before(0));
        assert_eq!(table.switch(0), Some(State::Ready));
        assert_eq!((table.current().thread, table.current().lent), (2, 7));
        assert_eq!(table.pass_lock_on(LOCK, 0), 3);
        assert_eq!((thread(&mut table, 2).lent, thread(&mut table, 3).state), (0, State::Woken(0)));
        assert_eq!(table.pass_lock_on(LOCK, 0), 0);
        assert_eq!(table.switch(0), Some(State::Woken(0)));
        assert_eq!(table.current().thread, 3);
    }

    #[test]
    fn the_highest_priority_gets_the_lock_and_the_rest_wait_for_it() {
        let mut table = table(5);
        for (number, priority) in [(2, 0), (3, 5), (4, 9), (5, 9)] {
            wait(&mut table, number, LOCK, 1, priority);
        }
        assert_eq!((table.current().lent, table.lock_of(1), table.lock_of(4)), (9, Some(LOCK), None));
        assert_eq!(table.pass_lock_on(LOCK, 0), 4 | WAITERS);
        assert_eq!((table.current().lent, thread(&mut table, 4).lent, table.lock_of(1)), (0, 9, None));
        assert_eq!(thread(&mut table, 2).state, State::Lock(LOCK, 4, 90));
        // One that gives up no longer lends its priority.
        thread(&mut table, 4).state = State::Sleeping(200, 0);
        table.current_mut().unwrap().state = State::Sleeping(200, 0);
        assert_eq!(table.switch(89), None);
        assert_eq!(table.switch(90), Some(State::Lock(LOCK, 4, 90)));
        assert_eq!((table.current().thread, thread(&mut table, 4).lent), (5, 5));
    }

    #[test]
    fn priority_goes_along_a_chain_even_in_a_circle() {
        let mut table = table(4);
        wait(&mut table, 2, LOCK, 1, 0);
        wait(&mut table, 3, OTHER_LOCK, 2, 20);
        assert_eq!((table.current().lent, thread(&mut table, 2).lent), (20, 20));
        assert_eq!(table.pass_lock_on(LOCK, 0), 2);
        assert_eq!((table.current().lent, thread(&mut table, 2).lent), (0, 20));
        wait(&mut table, 2, LOCK, 3, 0);
        assert_eq!(thread(&mut table, 3).lent, 20);
    }

    #[test]
    fn who_takes_a_lock_without_owner_gets_its_waiters() {
        let mut table = table(3);
        assert!(!table.own_lock(LOCK));
        wait(&mut table, 2, LOCK, 3, 4);
        assert!(!table.own_lock(OTHER_LOCK) && table.own_lock(LOCK));
        assert_eq!((table.current().lent, table.lock_of(1), table.lock_of(3)), (4, Some(LOCK), None));
    }
}
