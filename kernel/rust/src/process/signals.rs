//! The signals that were sent and not yet acted on.

use super::{Process, Sender, Table};

/// How many can wait with what is known about them, for all processes together.
const RECORDS: usize = 1024;
/// From this one on, a signal can wait several times.
const FIRST_REAL_TIME: u32 = 32;

#[derive(Clone, Copy)]
struct Record {
    /// The thread, or the process if it is for any of its threads.
    receiver: u32,
    for_all: bool,
    signal: u32,
    sender: Sender,
}

/// The records of all waiting signals, in the order in which they came. There are
/// seldom more than a few.
pub(super) struct Records {
    list: [Record; RECORDS],
    used: usize,
}

impl Records {
    pub const NONE: Self =
        Self { list: [Record { receiver: 0, for_all: false, signal: 0, sender: Sender::NONE }; RECORDS], used: 0 };

    pub fn clear(&mut self) {
        self.used = 0;
    }

    fn used(&self) -> &[Record] {
        self.list.get(..self.used).unwrap_or(&[])
    }

    fn add(&mut self, record: Record) -> bool {
        let Some(place) = self.list.get_mut(self.used) else { return false };
        *place = record;
        self.used += 1;
        true
    }

    fn remove(&mut self, place: usize) {
        for index in place + 1..self.used {
            if let Some(&record) = self.list.get(index) {
                self.list.get_mut(index - 1).into_iter().for_each(|before| *before = record);
            }
        }
        self.used = self.used.saturating_sub(1);
    }

    /// Nobody will take the signals for this thread or process any more.
    pub fn forget(&mut self, receiver: u32, for_all: bool) {
        while let Some(place) =
            self.used().iter().position(|record| (record.receiver, record.for_all) == (receiver, for_all))
        {
            self.remove(place);
        }
    }

    /// The thread has another number from now on.
    pub fn rename(&mut self, old: u32, new: u32) {
        for record in self.list.iter_mut().take(self.used) {
            if (record.receiver, record.for_all) == (old, false) {
                record.receiver = new;
            }
        }
    }
}

fn bit(signal: u32) -> u64 {
    signal.checked_sub(1).and_then(|bit| 1u64.checked_shl(bit)).unwrap_or(0)
}

impl Process {
    /// Let a signal wait for this thread, or for any thread of the process that it leads.
    /// Without room, only the signal itself waits, or nothing if it carries a value.
    pub(super) fn post(&mut self, for_all: bool, signal: u32, sender: Sender, records: &mut Records) -> bool {
        let receiver = if for_all { self.pid } else { self.thread };
        let waiting = if for_all { &mut self.shared } else { &mut self.own };
        let bit = bit(signal);
        // Most signals that are already waiting are not sent twice.
        if bit == 0 || *waiting & bit != 0 && signal < FIRST_REAL_TIME && !sender.is_timer {
            return true;
        }
        let has_room = records.add(Record { receiver, for_all, signal, sender });
        if !has_room && signal >= FIRST_REAL_TIME && sender.has_value() {
            return false;
        }
        *waiting |= bit;
        true
    }

    /// Take the lowest waiting signal that is in `wanted`, and of several the oldest.
    pub(super) fn take(&mut self, for_all: bool, wanted: u64, records: &mut Records) -> Option<(u32, Sender)> {
        let receiver = if for_all { self.pid } else { self.thread };
        let waiting = if for_all { &mut self.shared } else { &mut self.own };
        let ready = *waiting & wanted;
        if ready == 0 {
            return None;
        }
        let signal = ready.trailing_zeros() + 1;
        let same = |record: &Record| (record.receiver, record.for_all, record.signal) == (receiver, for_all, signal);
        let mut sender = Sender::NONE;
        if let Some(place) = records.used().iter().position(same) {
            sender = records.used().get(place).map_or(sender, |record| record.sender);
            records.remove(place);
        }
        if !records.used().iter().any(same) {
            *waiting &= !bit(signal);
        }
        Some((signal, sender))
    }
}

impl Table {
    /// Take back the signals that this timer has sent.
    pub fn withdraw(&mut self, timer: u32) {
        while let Some(place) =
            self.records.used().iter().position(|record| record.sender.is_timer && record.sender.pid == timer)
        {
            let Some(&Record { receiver, for_all, signal, .. }) = self.records.used().get(place) else { return };
            self.records.remove(place);
            if self.records.used().iter().any(|record| {
                (record.receiver, record.for_all, record.signal) == (receiver, for_all, signal)
            }) {
                continue;
            }
            for process in self.used_mut() {
                if for_all && process.leads() && process.pid == receiver {
                    process.shared &= !bit(signal);
                } else if !for_all && process.exists() && process.thread == receiver {
                    process.own &= !bit(signal);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::process::{Selection, EAGAIN, SIGCHLD};

    const ALL: u64 = u64::MAX;

    fn table() -> std::boxed::Box<Table> {
        let mut table = std::boxed::Box::new(Table::EMPTY);
        table.reset();
        table
    }

    fn sender(value: u64) -> Sender {
        Sender { code: -1, status: value, ..Sender::NONE }
    }

    fn send(table: &mut Table, signal: u32, sender: Sender) -> i64 {
        table.send(Selection::Pid(1), signal, sender, |_| true)
    }

    /// The signals that wait, with their values.
    fn taken(table: &mut Table) -> std::vec::Vec<(u32, u64)> {
        core::iter::from_fn(|| table.take_signal(ALL)).map(|(signal, sender)| (signal, sender.status)).collect()
    }

    #[test]
    fn each_signal_keeps_its_value_and_some_wait_several_times() {
        let mut table = table();
        for (signal, value) in [(40, 1), (10, 2), (40, 3), (12, 4), (10, 5), (SIGCHLD, 6)] {
            assert_eq!(send(&mut table, signal, sender(value)), 0);
        }
        assert_eq!(taken(&mut table), [(10, 2), (12, 4), (SIGCHLD, 6), (40, 1), (40, 3)]);
        assert_eq!(table.pending_signals(), 0);
    }

    #[test]
    fn a_full_list_refuses_only_signals_with_a_value() {
        let mut table = table();
        for value in 0..RECORDS as u64 {
            assert_eq!(send(&mut table, 40, sender(value)), 0);
        }
        assert_eq!(send(&mut table, 41, sender(1)), EAGAIN);
        assert_eq!(send(&mut table, 42, Sender::KERNEL), 0);
        assert_eq!(send(&mut table, 9, Sender::KERNEL), 0);
        assert_eq!(table.pending_signals(), 1 << 39 | 1 << 41 | 1 << 8);
        assert_eq!(table.take_signal(1 << 8), Some((9, Sender::NONE)));
        assert_eq!(taken(&mut table).len(), RECORDS + 1);
    }

    #[test]
    fn an_ended_receiver_leaves_no_records() {
        let mut table = table();
        assert_eq!(table.add_child(Process::NONE), Some(2));
        for receivers in [Selection::Pid(2), Selection::Thread(2)] {
            assert_eq!(table.send(receivers, 40, sender(1), |_| true), 0);
        }
        assert_eq!(table.records.used, 2);
        while table.current().pid != 2 {
            table.switch(0);
        }
        table.end_current(0);
        assert_eq!(table.records.used, 0);
    }

    #[test]
    fn a_thread_that_becomes_the_process_keeps_its_signals() {
        let mut table = table();
        assert_eq!(table.add_child(Process { pid: 1, ..Process::NONE }), Some(2));
        for (receivers, value) in [(Selection::Pid(1), 1), (Selection::Thread(1), 2), (Selection::Thread(2), 3)] {
            assert_eq!(table.send(receivers, 40, sender(value), |_| true), 0);
        }
        while table.current().thread != 2 {
            table.switch(0);
        }
        assert!(table.remove_other_thread().is_some());
        table.lead_process();
        assert_eq!((table.current().thread, taken(&mut table)), (1, std::vec![(40, 3), (40, 1)]));
        assert_eq!(table.records.used, 0);
    }

    #[test]
    fn a_timer_takes_its_signal_back() {
        let mut table = table();
        let timer = |number| Sender { code: -2, pid: number, is_timer: true, ..Sender::NONE };
        for (signal, number) in [(10, 7), (10, 8), (12, 7)] {
            assert_eq!(send(&mut table, signal, timer(number)), 0);
        }
        table.withdraw(7);
        assert_eq!(table.pending_signals(), 1 << 9);
        assert_eq!(table.take_signal(ALL), Some((10, timer(8))));
        assert_eq!(table.pending_signals(), 0);
    }
}
