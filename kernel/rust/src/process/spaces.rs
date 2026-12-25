//! Namespaces of processes. In one, the first process has the number 1, and nobody
//! sees processes outside.
//!
//! The kernel knows every process, group and session by one number. A namespace only
//! counts them from its own first process on, so that no list of numbers is needed:
//! they go around in a ring, in which each has one place.

use super::*;

/// The number of the namespace that exists from the start.
pub const FIRST: u32 = 0;
const SPACES: usize = 64;
const MOST_LEVELS: usize = 32;
/// How many numbers there are without that of the very first process.
const RING: u32 = LAST_PID - INIT;
/// What stands for a number that nobody has. Programs may ask for it.
const NOBODY: u32 = i32::MAX as u32;

pub(super) const SIGKILL: u32 = 9;
const ENOSPC: i64 = -28;

#[derive(Clone, Copy)]
struct Space {
    /// Zero if this place is free.
    number: u32,
    above: u32,
    /// Its first process, or zero before that starts.
    first: u32,
}

pub(super) struct Spaces([Space; SPACES]);

impl Spaces {
    pub const NONE: Self = Self([Space { number: 0, above: 0, first: 0 }; SPACES]);

    fn find(&self, number: u32) -> Option<&Space> {
        self.0.iter().find(|space| number != FIRST && space.number == number)
    }

    /// Whether a namespace is this one or below it.
    fn is_within(&self, mut space: u32, outer: u32) -> bool {
        for _ in 0..=MOST_LEVELS {
            if space == outer || outer == FIRST {
                return true;
            }
            let Some(entry) = self.find(space) else { return false };
            space = entry.above;
        }
        false
    }

    /// The number that `reader` has for a process of `space`, or zero if it does
    /// not see that one.
    pub fn shown(&self, number: u32, space: u32, reader: u32) -> u32 {
        if reader == FIRST {
            return number;
        }
        let Some(entry) = self.find(reader).filter(|_| self.is_within(space, reader)) else { return 0 };
        (number + RING - entry.first) % RING + INIT
    }

    /// Whether this is the first process of a namespace that began later.
    fn leads(&self, process: &Process) -> bool {
        self.find(process.space).is_some_and(|space| space.first == process.pid)
    }

    /// Whether the first process of a namespace does not notice this signal, because
    /// it comes from inside.
    pub fn protects(&self, process: &Process, signal: u32, sender: u32) -> bool {
        signal == SIGKILL && self.leads(process) && self.is_within(sender, process.space)
    }
}

impl Table {
    /// Make an empty namespace below that of the running process. `number` is new.
    pub fn add_space(&mut self, number: u32, is_used: impl Fn(u32) -> bool) -> Result<(), i64> {
        let above = self.current().space;
        let (mut level, mut space) = (1, above);
        while let Some(entry) = self.spaces.find(space) {
            (level, space) = (level + 1, entry.above);
        }
        if level > MOST_LEVELS {
            return Err(ENOSPC);
        }
        let names = |process: &Process, number| {
            [process.space, process.group_space, process.session_space, process.namespaces.processes]
                .iter().any(|&space| space == number)
        };
        let is_free = |space: &Space| {
            space.number == 0 || !is_used(space.number)
                && !self.used().iter().any(|process| process.exists() && names(process, space.number))
                && !self.spaces.0.iter().any(|other| other.number != 0 && other.above == space.number)
        };
        let place = self.spaces.0.iter().position(is_free).ok_or(ENOSPC)?;
        *self.spaces.0.get_mut(place).ok_or(ENOSPC)? = Space { number, above, first: 0 };
        Ok(())
    }

    /// A new process goes into this namespace, as its first one if there was none.
    pub(super) fn enter_space(&mut self, space: u32, pid: u32) {
        if let Some(entry) = self.spaces.0.iter_mut().find(|entry| space != FIRST && entry.number == space) {
            if entry.first == 0 {
                entry.first = pid;
            }
        }
    }

    pub fn leads_space(&self, process: &Process) -> bool {
        self.spaces.leads(process)
    }

    /// Whether new processes can start there: not once the first one has ended.
    pub fn takes_processes(&self, space: u32) -> bool {
        self.spaces.find(space).is_none_or(|entry| entry.first == 0 || self.first_of(space).is_some())
    }

    /// The living first process of a namespace.
    fn first_of(&self, space: u32) -> Option<u32> {
        let first = self.spaces.find(space).map_or(INIT, |entry| entry.first);
        self.used().iter().any(|process| process.leads_living() && process.pid == first && process.space == space)
            .then_some(first)
    }

    /// Who gets the children of a process that ends: the closest one above it that
    /// asked for orphans, or else the first one, in the same namespace. Without that it
    /// is nobody, and then they leave no trace.
    pub(super) fn new_parent(&self, ended: &Process) -> u32 {
        let Some(first) = self.first_of(ended.space) else { return 0 };
        let mut above = ended.parent;
        // Nobody has more ancestors than there are processes.
        for _ in 0..self.used {
            let Some(process) = self.find(above).filter(|process| above != 0 && process.space == ended.space) else { break };
            if process.takes_orphans && process.leads_living() {
                return above;
            }
            above = process.parent;
        }
        first
    }

    /// Whether a process has ended and its parent may know. The end of the first
    /// one in a namespace is complete when all others there have ended too.
    pub fn has_ended(&self, process: &Process) -> bool {
        matches!(process.state, State::Zombie(_)) && (!self.spaces.leads(process) || self.is_empty(process.space))
    }

    fn is_empty(&self, space: u32) -> bool {
        !self.used().iter().any(|process| process.leads_living() && self.spaces.is_within(process.space, space))
    }

    /// With the first process of a namespace all others there end.
    pub(super) fn end_space(&mut self, ended: &Process) {
        if !self.spaces.leads(ended) {
            return;
        }
        let spaces = &self.spaces;
        for process in self.processes.iter_mut().filter(|process| process.leads_living()) {
            if spaces.is_within(process.space, ended.space) {
                process.post(true, SIGKILL, Sender::KERNEL, &mut self.records);
            }
        }
        self.sent = self.sent.wrapping_add(1);
    }

    /// A process has ended. If a namespace has only waited for that, tell the
    /// parent of its first one.
    pub(super) fn finish_spaces(&mut self, ended: &Process) {
        let mut space = ended.space;
        while let Some(&Space { above, first, .. }) = self.spaces.find(space) {
            let place = self.used().iter().position(|process| {
                process.leads() && process.pid == first && process.space == space && self.has_ended(process)
            });
            if let (Some(place), true) = (place, first != ended.pid) {
                self.tell_parent(place);
            }
            space = above;
        }
    }

    /// The namespace that belongs to a process, thread, group or session.
    fn space_of(&self, number: u32) -> Option<u32> {
        self.used().iter().filter(|process| process.exists()).find_map(|process| {
            if process.pid == number || process.thread == number {
                Some(process.space)
            } else if process.group == number {
                Some(process.group_space)
            } else {
                Some(process.session_space).filter(|_| process.session == number)
            }
        })
    }

    /// The number that `reader` has for a process, thread, group or session, or zero
    /// if it does not see that one.
    pub fn shown_in(&self, number: u32, reader: u32) -> u32 {
        if number == 0 || reader == FIRST {
            return number;
        }
        self.space_of(number).map_or(0, |space| self.spaces.shown(number, space, reader))
    }

    pub fn shown(&self, number: u32) -> u32 {
        self.shown_in(number, self.current().space)
    }

    /// What the kernel calls something that the running program names. Zero and
    /// negative numbers have other meanings and stay.
    pub fn known(&self, number: u32) -> u32 {
        let reader = self.current().space;
        let Some(space) = self.spaces.find(reader).filter(|_| (1..=NOBODY).contains(&number)) else { return number };
        if number > RING {
            return NOBODY;
        }
        let place = space.first + (number - 1);
        let known = if place > LAST_PID { place - RING } else { place };
        if self.shown(known) == number { known } else { NOBODY }
    }

    /// Whether everybody, for the running process, includes this one: whom it sees
    /// without the first one.
    pub(super) fn is_everybody(&self, process: &Process) -> bool {
        self.spaces.shown(process.pid, process.space, self.current().space) > INIT
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::namespaces::Namespaces;

    fn table() -> Box<Table> {
        let mut table = Box::new(Table::EMPTY);
        table.reset();
        table
    }

    fn start(table: &mut Table, processes: u32) -> u32 {
        table.add_child(Process { exit_signal: SIGCHLD, namespaces: Namespaces { processes, ..Namespaces::FIRST }, ..Process::NONE }).unwrap()
    }

    fn run(table: &mut Table, pid: u32) {
        table.current = table.used().iter().position(|process| process.exists() && process.thread == pid).unwrap();
    }

    fn end(table: &mut Table, pid: u32) {
        run(table, pid);
        table.end_current(0);
    }

    /// Process 3 is the first in the namespace 7 and has the child 4. Process 2 is
    /// outside.
    fn with_space() -> Box<Table> {
        let mut table = table();
        assert_eq!(start(&mut table, FIRST), 2);
        table.add_space(7, |_| false).unwrap();
        assert_eq!(start(&mut table, 7), 3);
        run(&mut table, 3);
        assert_eq!(start(&mut table, 7), 4);
        table
    }

    #[test]
    fn numbers_start_anew_and_nobody_outside_is_seen() {
        let mut table = with_space();
        assert_eq!([1, 2, 3, 4].map(|pid| table.shown(pid)), [0, 0, 1, 2]);
        assert_eq!([1, 2, 3].map(|number| table.known(number)), [3, 4, NOBODY]);
        assert_eq!([0, u32::MAX, 32767, NOBODY].map(|number| table.known(number)), [0, u32::MAX, NOBODY, NOBODY]);
        // The group and the session come from outside.
        assert_eq!(table.shown(table.current().group), 0);
        assert_eq!(table.new_session(), 3);
        assert_eq!(table.set_group(4, 4), EPERM);
        run(&mut table, 4);
        assert_eq!(table.new_session(), 4);
        assert_eq!(start(&mut table, 7), 5);
        // Its group keeps the number when the leader has ended.
        end(&mut table, 4);
        run(&mut table, 3);
        assert_eq!(table.wait(Selection::Pid(4), true), Ok(Some((4, 0))));
        assert_eq!((table.shown(table.find(5).unwrap().group), table.known(2)), (2, 4));
        run(&mut table, 1);
        assert_eq!((table.shown(5), table.known(5), table.known(9)), (5, 5, 9));
    }

    #[test]
    fn numbers_go_around() {
        let mut table = table();
        table.last_pid = LAST_PID - 1;
        table.add_space(7, |_| false).unwrap();
        assert_eq!(start(&mut table, 7), LAST_PID);
        run(&mut table, LAST_PID);
        assert_eq!(start(&mut table, 7), 2);
        assert_eq!((table.shown(LAST_PID), table.shown(2)), (1, 2));
        assert_eq!((table.known(1), table.known(2)), (LAST_PID, 2));
    }

    #[test]
    fn a_namespace_can_be_in_another() {
        let mut table = with_space();
        table.add_space(8, |_| false).unwrap();
        assert_eq!(start(&mut table, 8), 5);
        assert_eq!([4, 5].map(|pid| table.shown(pid)), [2, 3]);
        run(&mut table, 5);
        assert_eq!([3, 4, 5].map(|pid| table.shown(pid)), [0, 0, 1]);
        assert_eq!(table.shown_in(5, 7), 3);
    }

    #[test]
    fn only_an_unused_namespace_is_forgotten() {
        let mut table = with_space();
        for number in 8..7 + SPACES as u32 {
            table.add_space(number, |_| true).unwrap();
        }
        assert_eq!(table.add_space(90, |_| true), Err(ENOSPC));
        table.add_space(91, |number| number != 20).unwrap();
        assert!(table.spaces.find(7).is_some() && table.spaces.find(20).is_none() && table.spaces.find(91).is_some());
    }

    #[test]
    fn there_are_at_most_32_levels() {
        let mut table = table();
        for level in 1..=MOST_LEVELS as u32 {
            table.add_space(level, |_| false).unwrap();
            let pid = start(&mut table, level);
            run(&mut table, pid);
            assert_eq!((table.shown(pid), table.shown_in(pid, 1)), (1, level));
        }
        assert_eq!(table.add_space(40, |_| false), Err(ENOSPC));
    }

    #[test]
    fn orphans_go_to_the_first_process_of_their_namespace() {
        let mut table = with_space();
        run(&mut table, 4);
        assert_eq!(start(&mut table, 7), 5);
        end(&mut table, 4);
        assert_eq!(table.find(5).unwrap().parent, 3);
    }

    #[test]
    fn orphans_go_to_the_closest_ancestor_that_wants_them() {
        let mut table = with_space();
        table.take_orphans(true);
        run(&mut table, 4);
        table.take_orphans(true);
        for pid in 5..=7 {
            assert_eq!(start(&mut table, 7), pid);
            assert!(!table.find(pid).unwrap().takes_orphans);
            run(&mut table, pid);
        }
        end(&mut table, 6);
        assert_eq!(table.find(7).unwrap().parent, 4);
        run(&mut table, 4);
        table.take_orphans(false);
        end(&mut table, 5);
        assert_eq!(table.find(6).unwrap().parent, 3);
        // One outside the namespace gets nobody from it.
        run(&mut table, 1);
        table.take_orphans(true);
        end(&mut table, 3);
        assert_eq!(table.find(4).unwrap().parent, 0);
    }

    #[test]
    fn a_process_hears_of_the_end_of_its_parent_if_it_wants() {
        let mut table = table();
        for pid in 2..=4 {
            assert_eq!(start(&mut table, FIRST), pid);
            run(&mut table, pid);
            table.current_mut().unwrap().parent_signal = if pid == 3 { 0 } else { 10 };
        }
        run(&mut table, 2);
        table.current_mut().unwrap().real_user = 7;
        run(&mut table, 3);
        assert_eq!(start(&mut table, FIRST), 5);
        run(&mut table, 2);
        assert_eq!(start(&mut table, FIRST), 6);
        run(&mut table, 6);
        table.current_mut().unwrap().parent_signal = 12;
        end(&mut table, 2);
        run(&mut table, 6);
        assert_eq!(table.take_signal(u64::MAX), Some((12, Sender { code: 0, pid: 2, uid: 7, status: 0, is_timer: false })));
        run(&mut table, 3);
        assert_eq!(table.pending_signals(), 0);
        end(&mut table, 3);
        run(&mut table, 5);
        // A new process does not inherit the wish.
        assert_eq!(table.pending_signals(), 0);
        run(&mut table, 4);
        assert_eq!(table.pending_signals(), 1 << 9);
    }

    #[test]
    fn a_namespace_ends_with_its_first_process() {
        let mut table = with_space();
        run(&mut table, 4);
        table.add_space(8, |_| false).unwrap();
        assert_eq!(start(&mut table, 8), 5);
        end(&mut table, 3);
        assert!(!table.takes_processes(7) && table.takes_processes(8));
        run(&mut table, 1);
        // Its parent hears of it when all are gone, and only then.
        assert_eq!(table.wait(Selection::Pid(3), true), Ok(None));
        end(&mut table, 2);
        run(&mut table, 1);
        assert_eq!(table.wait(Selection::Pid(2), true), Ok(Some((2, 0))));
        table.take_signal(u64::MAX);
        assert!(!table.has_news_of_children(0));
        assert_eq!(table.pending_signals(), 0);
        for pid in [4, 5] {
            run(&mut table, pid);
            assert_eq!(table.pending_signals(), 1 << (SIGKILL - 1));
        }
        end(&mut table, 4);
        assert!(table.find(4).is_none() && !table.has_ended(&table.find(3).unwrap()));
        end(&mut table, 5);
        assert!(table.find(5).is_none());
        run(&mut table, 1);
        assert_eq!(table.pending_signals(), 1 << (SIGCHLD - 1));
        assert!(table.has_news_of_children(0));
        assert_eq!(table.wait(Selection::Pid(3), true), Ok(Some((3, 0))));
        assert!(!table.takes_processes(7));
    }

    #[test]
    fn only_from_outside_can_the_first_process_be_killed() {
        let mut table = with_space();
        let sender = Sender { code: 0, pid: 3, uid: 0, status: 0, is_timer: false };
        // Everybody is who can be seen, without the first one.
        assert_eq!(table.send(Selection::Any, 15, sender, |_| true), 0);
        let waits = |table: &Table, pid| table.find(pid).unwrap().shared;
        assert_eq!([1, 2, 3, 4].map(|pid| waits(&table, pid) != 0), [false, false, false, true]);
        run(&mut table, 4);
        assert_eq!(table.take_signal(u64::MAX).map(|(signal, sender)| (signal, sender.pid)), Some((15, 1)));
        assert_eq!(table.send(Selection::Pid(3), SIGKILL, Sender { pid: 4, ..sender }, |_| true), 0);
        assert_eq!(waits(&table, 3), 0);
        run(&mut table, 2);
        assert_eq!(table.send(Selection::Pid(3), SIGKILL, Sender { pid: 2, ..sender }, |_| true), 0);
        run(&mut table, 3);
        assert_eq!(table.take_signal(u64::MAX).map(|(signal, sender)| (signal, sender.pid)), Some((SIGKILL, 0)));
    }
}
