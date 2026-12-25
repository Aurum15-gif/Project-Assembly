//! The timers that programs create with `timer_create`.
//!
//! When one ends, it sends a signal with a value. It sends the next one only after the
//! program has taken that, and then tells how often it has ended meanwhile.

use super::clock_entry::owner_of;
use super::event_files::{nanoseconds, store_left, Now, Timer};
use super::plan_query::{kernel_user_range_readable, kernel_user_range_writable};

const EAGAIN: i64 = -11;
const EFAULT: i64 = -14;
const EINVAL: i64 = -22;
const EOPNOTSUPP: i64 = -95;

const REALTIME: i32 = 0;
const SIGALRM: u32 = 14;
/// For all processes together.
const TIMERS: usize = 512;

/// What a timer does when it ends, from a `sigevent`.
#[derive(Clone, Copy, PartialEq, Debug)]
struct Event {
    /// Zero for a timer that sends nothing.
    signal: u32,
    /// The thread that gets it, or zero for any of the process.
    thread: u32,
    value: u64,
}

#[derive(Clone, Copy)]
struct Entry {
    /// The process, or zero if the entry is free.
    pid: u32,
    follows_wall_clock: bool,
    /// Whose processor time it counts and whether that is a thread, or zero for the usual time.
    counted: (u32, bool),
    timer: Timer,
    event: Event,
    /// Whether the program has not yet taken the last signal.
    is_sent: bool,
    overrun: u32,
}

/// A signal to send.
#[derive(Clone, Copy, PartialEq, Debug)]
pub(crate) struct Due {
    pub timer: u32,
    pub pid: u32,
    pub thread: u32,
    pub signal: u32,
    pub value: u64,
}

struct Timers {
    entries: [Entry; TIMERS],
    /// The entries from this one on have not been needed yet.
    used: usize,
    /// How many count processor time.
    counting: usize,
    /// When the first of the others ends, in nanoseconds since the start, and the second
    /// of the wall clock at the start for which this is right.
    first: Option<u64>,
    epoch: u64,
}

impl Entry {
    const FREE: Self = Self {
        pid: 0, follows_wall_clock: false, counted: (0, false), timer: Timer::STOPPED,
        event: Event { signal: 0, thread: 0, value: 0 }, is_sent: false, overrun: 0,
    };

    /// Whether its end is still to be reported.
    fn waits(&self) -> bool {
        self.pid != 0 && self.event.signal != 0 && !self.is_sent
    }

    /// The program takes the signal: count what it has missed, and go on.
    fn go_on(&mut self, now: Now) {
        let count = self.timer.read(now).unwrap_or(0);
        self.overrun = count.saturating_sub(1).min(i32::MAX as u64) as u32;
        self.is_sent = false;
    }
}

impl Timers {
    const NONE: Self = Self { entries: [Entry::FREE; TIMERS], used: 0, counting: 0, first: None, epoch: 0 };

    fn used(&mut self) -> &mut [Entry] {
        self.entries.get_mut(..self.used).unwrap_or(&mut [])
    }

    fn add(&mut self, entry: Entry) -> Option<u32> {
        let place = self.entries.iter().position(|entry| entry.pid == 0)?;
        *self.entries.get_mut(place)? = entry;
        self.used = self.used.max(place + 1);
        self.counting += usize::from(entry.counted.0 != 0);
        Some(place as u32)
    }

    fn find(&mut self, pid: u32, timer: u32) -> Option<&mut Entry> {
        self.used().get_mut(timer as usize).filter(|entry| entry.pid == pid)
    }

    fn remove(&mut self, timer: u32) {
        if let Some(entry) = self.used().get_mut(timer as usize) {
            let counts = core::mem::replace(entry, Entry::FREE).counted.0 != 0;
            self.counting -= usize::from(counts);
        }
        self.find_first(self.epoch);
    }

    fn find_first(&mut self, epoch: u64) {
        let ends = self.used().iter().filter(|entry| entry.waits() && entry.counted.0 == 0);
        self.first = ends.filter_map(|entry| entry.timer.end(epoch)).min();
        self.epoch = epoch;
    }

    /// Report the timers that have ended. `now` tells the time of each clock that they use,
    /// unless it is not known at present, and `report` whether someone gets the signal.
    fn expire(&mut self, now: impl Fn((u32, bool), u32) -> Option<Now>, mut report: impl FnMut(Due) -> bool) {
        for (place, entry) in self.used().iter_mut().enumerate().filter(|(_, entry)| entry.waits()) {
            let Some(now) = now(entry.counted, entry.pid) else { continue };
            if entry.timer.expiries(now) == 0 {
                continue;
            }
            let Event { signal, thread, value } = entry.event;
            entry.is_sent = true;
            if !report(Due { timer: place as u32, pid: entry.pid, thread, signal, value }) {
                entry.go_on(now);
            }
        }
    }

    fn expire_usual(&mut self, now: Now, report: impl FnMut(Due) -> bool) {
        if self.epoch != now.epoch {
            self.find_first(now.epoch);
        }
        if self.first.is_some_and(|first| first <= now.elapsed) {
            self.expire(|counted, _| (counted.0 == 0).then_some(now), report);
            self.find_first(now.epoch);
        }
    }
}

static mut TABLE: Timers = Timers::NONE;

fn table() -> &'static mut Timers {
    // SAFETY: system calls run one at a time, and no caller keeps this reference while it
    // calls something that takes another one.
    unsafe { &mut *address!(TABLE, *mut Timers) }
}

fn usual_now() -> Now {
    super::event_files::now()
}

/// The time that a timer of the process `pid` counts. Only the threads of the running
/// process tell theirs.
fn time_of((number, is_thread): (u32, bool), pid: u32) -> Option<Now> {
    if number == 0 {
        return Some(usual_now());
    }
    #[cfg(target_os = "none")]
    let used = {
        use crate::process::kernel;
        if is_thread && pid != kernel::current_pid() {
            return None;
        }
        kernel::time_used_by(number, is_thread)?
    };
    #[cfg(not(target_os = "none"))]
    let used = {
        let _ = (is_thread, pid);
        super::scheduling::used_time().1
    };
    let (_, hz, _) = super::clock_entry::clock_snapshot();
    Some(Now { elapsed: super::clock::nanoseconds(used, hz), epoch: 0 })
}

/// Let the timers send the signals that are due since the last call.
#[cfg(target_os = "none")]
pub(crate) fn expire(report: impl FnMut(Due) -> bool) {
    // Reading the clock takes longer than finding that no timer runs.
    if table().first.is_some() {
        table().expire_usual(usual_now(), report);
    }
}

/// The same for those that count processor time.
#[cfg(target_os = "none")]
pub(crate) fn expire_used(report: impl FnMut(Due) -> bool) {
    if table().counting != 0 {
        table().expire(|counted, pid| if counted.0 == 0 { None } else { time_of(counted, pid) }, report);
    }
}

/// The program takes the signal of this timer. Returns how often it has ended since.
#[cfg(target_os = "none")]
pub(crate) fn taken(timer: u32) -> u32 {
    let Some(entry) = table().used().get_mut(timer as usize) else { return 0 };
    if let Some(now) = time_of(entry.counted, entry.pid) {
        entry.go_on(now);
    }
    let overrun = entry.overrun;
    let epoch = table().epoch;
    table().find_first(epoch);
    overrun
}

/// The process has ended or starts another program.
#[cfg(target_os = "none")]
pub(crate) fn stop(pid: u32) {
    for timer in 0..table().used as u32 {
        if table().find(pid, timer).is_some() {
            crate::process::kernel::withdraw_signals(timer);
            table().remove(timer);
        }
    }
}

#[cfg(target_os = "none")]
pub(crate) fn reset() {
    let table = table();
    for entry in table.used() {
        *entry = Entry::FREE;
    }
    (table.used, table.counting, table.first) = (0, 0, None);
}

fn withdraw_signals(timer: u32) {
    #[cfg(target_os = "none")]
    crate::process::kernel::withdraw_signals(timer);
    #[cfg(not(target_os = "none"))]
    let _ = timer;
}

fn own_pid() -> u32 {
    #[cfg(target_os = "none")]
    return crate::process::kernel::current_pid();
    #[cfg(not(target_os = "none"))]
    1
}

fn own_thread() -> u32 {
    super::task_identity::known(super::task_identity::own_tid() as u32)
}

/// Whether this is a thread of the running process.
fn is_own_thread(thread: u32) -> bool {
    #[cfg(target_os = "none")]
    return crate::process::kernel::find_thread(thread).is_some_and(|thread| thread.pid == own_pid());
    #[cfg(not(target_os = "none"))]
    {
        thread == 1
    }
}

/// Whether this clock follows the wall clock, and whose processor time it is.
fn check_clock(clock: i32) -> Result<(bool, (u32, bool)), i64> {
    if let Some((number, is_thread)) = owner_of(clock) {
        let number = match (number, is_thread) {
            (0, true) => own_thread(),
            (0, false) => own_pid(),
            _ => super::task_identity::known(number),
        };
        let counted = (number, is_thread);
        return time_of(counted, own_pid()).map(|_| (false, counted)).ok_or(EINVAL);
    }
    match clock {
        REALTIME => Ok((true, (0, false))),
        // The monotonic one, and the one that also counts sleep.
        1 | 7 => Ok((false, (0, false))),
        // The raw and coarse ones have no timers, and nothing wakes a sleeping computer.
        4..=6 | 8 | 9 => Err(EOPNOTSUPP),
        _ => Err(EINVAL),
    }
}

/// What a `sigevent` asks for: a value, the signal and the kind, and a thread.
fn read_event([low, high, signal, kind, thread, _]: [u32; 6], is_own: impl Fn(u32) -> bool) -> Result<Event, i64> {
    const SIGNAL: u32 = 0;
    const NOTHING: u32 = 1;
    /// The C library starts the thread itself.
    const NEW_THREAD: u32 = 2;
    const TO_THREAD: u32 = 4;
    let value = u64::from(high) << 32 | u64::from(low);
    let thread = match kind {
        NOTHING => return Ok(Event { signal: 0, thread: 0, value }),
        SIGNAL | NEW_THREAD => 0,
        TO_THREAD if is_own(thread) => thread,
        _ => return Err(EINVAL),
    };
    if (1..=64).contains(&signal) { Ok(Event { signal, thread, value }) } else { Err(EINVAL) }
}

/// `timer_create(clock, event, timer)`.
pub(super) fn create(clock: i32, event: u64, output: u64) -> i64 {
    let result = check_clock(clock).and_then(|(follows_wall_clock, counted)| {
        let mut chosen = Event { signal: SIGALRM, thread: 0, value: 0 };
        if event != 0 {
            const EVENT_SIZE: u64 = 24;
            if kernel_user_range_readable(event, EVENT_SIZE) == 0 {
                return Err(EFAULT);
            }
            // SAFETY: just checked; user memory may be unaligned.
            let mut words = unsafe { (event as *const [u32; 6]).read_unaligned() };
            words[4] = super::task_identity::known(words[4]);
            chosen = read_event(words, is_own_thread)?;
        }
        if kernel_user_range_writable(output, 4) == 0 {
            return Err(EFAULT);
        }
        let entry = Entry { pid: own_pid(), follows_wall_clock, counted, event: chosen, ..Entry::FREE };
        let timer = table().add(entry).ok_or(EAGAIN)?;
        if let Some(entry) = table().find(own_pid(), timer).filter(|_| event == 0) {
            entry.event.value = timer.into();
        }
        // SAFETY: just checked; user memory may be unaligned.
        unsafe { (output as *mut u32).write_unaligned(timer) };
        Ok(0)
    });
    result.unwrap_or_else(|error| error)
}

/// `timer_settime(timer, flags, new, old)`.
pub(super) fn set(timer: u32, flags: u32, new: u64, old: u64) -> i64 {
    const ABSOLUTE: u32 = 1;
    if new == 0 {
        return EINVAL;
    }
    if kernel_user_range_readable(new, 32) == 0 {
        return EFAULT;
    }
    // SAFETY: the whole record was just checked; it may be unaligned.
    let [interval, first] = unsafe { (new as *const [[i64; 2]; 2]).read_unaligned() };
    let result = nanoseconds(interval).and_then(|interval| {
        let first = nanoseconds(first)?;
        let entry = table().find(own_pid(), timer).ok_or(EINVAL)?;
        let now = time_of(entry.counted, entry.pid).ok_or(EINVAL)?;
        let left = entry.timer.left(now);
        entry.timer = Timer::set(first, interval, flags & ABSOLUTE != 0, entry.follows_wall_clock, false, now);
        (entry.is_sent, entry.overrun) = (false, 0);
        withdraw_signals(timer);
        table().find_first(usual_now().epoch);
        Ok(left)
    });
    match result {
        Ok(left) if old != 0 => store_left(old, left),
        Ok(_) => 0,
        Err(error) => error,
    }
}

/// `timer_gettime(timer, current)`.
pub(super) fn get(timer: u32, current: u64) -> i64 {
    let Some(&mut entry) = table().find(own_pid(), timer) else { return EINVAL };
    let left = time_of(entry.counted, entry.pid).map_or([0; 2], |now| entry.timer.left(now));
    store_left(current, left)
}

/// `timer_getoverrun(timer)`.
pub(super) fn overrun(timer: u32) -> i64 {
    table().find(own_pid(), timer).map_or(EINVAL, |entry| entry.overrun.into())
}

/// `timer_delete(timer)`.
pub(super) fn delete(timer: u32) -> i64 {
    if table().find(own_pid(), timer).is_none() {
        return EINVAL;
    }
    withdraw_signals(timer);
    table().remove(timer);
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    const EVENT: Event = Event { signal: 10, thread: 0, value: 5 };

    fn at(elapsed: u64) -> Now {
        Now { elapsed, epoch: 0 }
    }

    fn timers() -> std::boxed::Box<Timers> {
        std::boxed::Box::new(Timers::NONE)
    }

    fn add(timers: &mut Timers, pid: u32, first: u64, interval: u64) -> u32 {
        let timer = Timer::set(first, interval, false, false, false, at(0));
        let number = timers.add(Entry { pid, event: EVENT, timer, ..Entry::FREE }).unwrap();
        timers.find_first(0);
        number
    }

    fn due(timers: &mut Timers, now: Now) -> std::vec::Vec<u32> {
        let mut found = std::vec::Vec::new();
        timers.expire_usual(now, |due| { found.push(due.timer); true });
        found
    }

    #[test]
    fn the_next_signal_waits_until_the_last_one_is_taken() {
        let mut timers = timers();
        let number = add(&mut timers, 7, 1000, 100);
        assert!(due(&mut timers, at(999)).is_empty());
        assert_eq!(due(&mut timers, at(1000)), [number]);
        assert!(due(&mut timers, at(1300)).is_empty());
        let entry = timers.find(7, number).unwrap();
        assert_eq!(entry.timer.left(at(1350)), [100, 50]);
        entry.go_on(at(1350));
        assert_eq!(entry.overrun, 3);
        timers.find_first(0);
        assert!(due(&mut timers, at(1399)).is_empty());
        assert_eq!(due(&mut timers, at(1400)), [number]);
        timers.find(7, number).unwrap().go_on(at(1400));
        assert_eq!(timers.find(7, number).unwrap().overrun, 0);
    }

    #[test]
    fn a_timer_goes_on_when_nobody_gets_its_signal() {
        let mut timers = timers();
        let number = add(&mut timers, 7, 1000, 100);
        timers.expire_usual(at(1000), |_| false);
        assert_eq!(timers.first, Some(1100));
        timers.remove(number);
        assert_eq!((timers.first, timers.find(7, number).is_none()), (None, true));
    }

    #[test]
    fn each_process_has_its_own_timers() {
        let mut timers = timers();
        let (one, other) = (add(&mut timers, 7, 2000, 0), add(&mut timers, 8, 1000, 0));
        assert!(timers.find(8, one).is_none() && timers.find(0, 5).is_none());
        assert_eq!(due(&mut timers, at(1500)), [other]);
        timers.remove(other);
        assert_eq!(due(&mut timers, at(2500)), [one]);
        // A place is used again.
        assert_eq!(add(&mut timers, 9, 1, 0), other);
        while timers.used < TIMERS {
            add(&mut timers, 9, 0, 0);
        }
        assert_eq!(timers.add(Entry { pid: 9, ..Entry::FREE }), None);
    }

    #[test]
    fn setting_the_wall_clock_moves_the_timers_that_follow_it() {
        const SECOND: u64 = 1_000_000_000;
        let mut timers = timers();
        let now = |seconds, epoch| Now { elapsed: seconds * SECOND, epoch };
        let timer = Timer::set(1100 * SECOND, 0, true, true, false, now(1, 1000));
        let number = timers.add(Entry { pid: 7, event: EVENT, timer, ..Entry::FREE }).unwrap();
        timers.find_first(1000);
        assert_eq!(timers.first, Some(100 * SECOND));
        assert!(due(&mut timers, now(20, 1000)).is_empty());
        assert!(due(&mut timers, now(20, 1079)).is_empty());
        assert_eq!(due(&mut timers, now(20, 1080)), [number]);
    }

    #[test]
    fn only_timers_of_known_clocks_are_asked_for_processor_time() {
        let mut timers = timers();
        add(&mut timers, 7, 1000, 0);
        let timer = Timer::set(1000, 0, false, false, false, at(0));
        let number = timers.add(Entry { pid: 7, counted: (7, false), event: EVENT, timer, ..Entry::FREE }).unwrap();
        timers.find_first(0);
        let mut found = std::vec::Vec::new();
        timers.expire(|counted, pid| (counted == (pid, false)).then_some(at(5000)), |due| { found.push(due); true });
        assert_eq!(found, [Due { timer: number, pid: 7, thread: 0, signal: 10, value: 5 }]);
        assert_eq!(timers.counting, 1);
    }

    #[test]
    fn events_name_a_signal_and_maybe_a_thread() {
        let read = |words| read_event(words, |thread| thread == 3);
        assert_eq!(read([5, 0, 10, 0, 9, 0]), Ok(EVENT));
        assert_eq!(read([5, 0, 10, 2, 0, 0]), Ok(EVENT));
        assert_eq!(read([5, 1, 64, 4, 3, 0]), Ok(Event { signal: 64, thread: 3, value: 1 << 32 | 5 }));
        assert_eq!(read([5, 0, 99, 1, 0, 0]), Ok(Event { signal: 0, ..EVENT }));
        for wrong in [[5, 0, 10, 4, 2, 0], [5, 0, 0, 0, 0, 0], [5, 0, 65, 0, 0, 0], [5, 0, 10, 3, 0, 0]] {
            assert_eq!(read(wrong), Err(EINVAL));
        }
    }

    #[test]
    fn some_clocks_have_no_timers() {
        assert_eq!(check_clock(REALTIME), Ok((true, (0, false))));
        assert_eq!(check_clock(1), Ok((false, (0, false))));
        for (clock, error) in [(4, EOPNOTSUPP), (6, EOPNOTSUPP), (8, EOPNOTSUPP), (99, EINVAL)] {
            assert_eq!(check_clock(clock), Err(error));
        }
    }
}
