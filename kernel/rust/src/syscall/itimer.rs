//! Linux interval timers: `getitimer`, `setitimer` and `alarm`.
//!
//! Every process has one timer that sends it `SIGALRM`, and two that count its processor
//! time and send `SIGVTALRM` and `SIGPROF`. The first of these should leave out the time in
//! the kernel, but as for `getrusage`, all of it counts as time outside.

use super::plan_query::kernel_user_range_readable;

pub const ITIMERVAL_SIZE: usize = 32;
const ERRNO_EFAULT: i64 = -14;
const ERRNO_EINVAL: i64 = -22;
/// As many as there can be processes.
const TIMERS: usize = 64;
const MICROSECOND: u64 = 1000;
const SECOND: u64 = 1_000_000_000;

use crate::elf64::plan_query::kernel_user_range_writable;

/// Times are in nanoseconds since the start, or of the process's processor time.
#[derive(Clone, Copy, PartialEq, Debug)]
struct Timer {
    pid: u32,
    next: u64,
    /// The time between signals, or zero if there is only one.
    interval: u64,
}

struct Timers {
    /// The running timers.
    slots: [Option<Timer>; TIMERS],
    /// When the first of them ends.
    first: Option<u64>,
}

impl Timers {
    const NONE: Self = Self { slots: [None; TIMERS], first: None };

    /// The interval of a process's timer and the time that is left.
    fn left(&self, pid: u32, now: u64) -> [u64; 2] {
        match self.slots.iter().flatten().find(|timer| timer.pid == pid) {
            // A running timer never says that it is stopped.
            Some(timer) => [timer.interval, timer.next.saturating_sub(now).max(MICROSECOND)],
            None => [0, 0],
        }
    }

    /// Replace a process's timer; without a time it is stopped.
    fn set(&mut self, pid: u32, [interval, time]: [u64; 2], now: u64) {
        for slot in &mut self.slots {
            if slot.is_some_and(|timer| timer.pid == pid) {
                *slot = None;
            }
        }
        if time != 0 {
            if let Some(slot) = self.slots.iter_mut().find(|slot| slot.is_none()) {
                *slot = Some(Timer { pid, next: now.saturating_add(time), interval });
            }
        }
        self.find_first();
    }

    fn find_first(&mut self) {
        self.first = self.slots.iter().flatten().map(|timer| timer.next).min();
    }

    /// Report the process of each timer that has ended, once for all the
    /// times it did. With `only`, this is the time of that process alone.
    fn expire(&mut self, now: u64, only: Option<u32>, mut report: impl FnMut(u32)) {
        if self.first.is_none_or(|first| now < first) {
            return;
        }
        for slot in &mut self.slots {
            let Some(timer) = slot else { continue };
            if now < timer.next || only.is_some_and(|pid| pid != timer.pid) {
                continue;
            }
            report(timer.pid);
            match (now - timer.next).checked_div(timer.interval) {
                Some(missed) => {
                    let step = (missed + 1).saturating_mul(timer.interval);
                    timer.next = timer.next.saturating_add(step);
                }
                None => *slot = None,
            }
        }
        self.find_first();
    }
}

/// What a timer counts, by its number for programs.
#[derive(Clone, Copy, PartialEq)]
enum Which {
    Real,
    Virtual,
    Profile,
}

impl Which {
    const ALL: [Self; 3] = [Self::Real, Self::Virtual, Self::Profile];

    fn new(number: u64) -> Option<Self> {
        Self::ALL.into_iter().find(|&which| which as u64 == number)
    }

    /// The time that this timer of the running process counts.
    fn now(self) -> u64 {
        if self == Self::Real { now() } else { used_time() }
    }
}

static mut TIMERS_IN_USE: [Timers; 3] = [Timers::NONE; 3];

fn timers(which: Which) -> &'static mut Timers {
    let address = address!(TIMERS_IN_USE, *mut Timers).wrapping_add(which as usize);
    // SAFETY: there is a table for each; system calls run one at a time, and no caller
    // keeps this reference while it calls something that takes another one.
    unsafe { &mut *address }
}

fn now() -> u64 {
    let (base, hz, _) = super::clock_entry::clock_snapshot();
    super::adjtimex::elapsed_nanoseconds(base, hz)
}

/// The processor time of the running process in nanoseconds.
fn used_time() -> u64 {
    let (_, hz, _) = super::clock_entry::clock_snapshot();
    super::clock::nanoseconds(super::scheduling::used_time().1, hz)
}

fn own_pid() -> u32 {
    #[cfg(target_os = "none")]
    return crate::process::kernel::current_pid();
    #[cfg(not(target_os = "none"))]
    1
}

/// Report the processes whose timers have ended since the last call.
#[cfg(target_os = "none")]
pub(crate) fn expire(report: impl FnMut(u32)) {
    // Reading the clock takes longer than finding that no timer runs.
    if timers(Which::Real).first.is_some() {
        timers(Which::Real).expire(now(), None, report);
    }
}

/// Report the signals of the running process's timers that count processor time and have
/// ended since the last call.
#[cfg(target_os = "none")]
pub(crate) fn expire_used(mut report: impl FnMut(u32, u32)) {
    const SIGVTALRM: u32 = 26;
    const SIGPROF: u32 = 27;
    for (which, signal) in [(Which::Virtual, SIGVTALRM), (Which::Profile, SIGPROF)] {
        if timers(which).first.is_some() {
            timers(which).expire(used_time(), Some(own_pid()), |pid| report(pid, signal));
        }
    }
}

/// A process has ended.
#[cfg(target_os = "none")]
pub(crate) fn stop(pid: u32) {
    for which in Which::ALL {
        timers(which).set(pid, [0, 0], 0);
    }
}

#[cfg(target_os = "none")]
pub(crate) fn reset() {
    for which in Which::ALL {
        *timers(which) = Timers::NONE;
    }
}

/// The nanoseconds of a `timeval`.
fn nanoseconds([seconds, fraction]: [i64; 2]) -> Result<u64, i64> {
    match (u64::try_from(seconds), u64::try_from(fraction)) {
        (Ok(seconds), Ok(fraction)) if fraction < SECOND / MICROSECOND => {
            Ok(seconds.saturating_mul(SECOND).saturating_add(fraction * MICROSECOND))
        }
        _ => Err(ERRNO_EINVAL),
    }
}

/// The `itimerval` for an interval and the time that is left.
fn record([interval, left]: [u64; 2]) -> [u64; 4] {
    let part = |time: u64| time % SECOND / MICROSECOND;
    [interval / SECOND, part(interval), left / SECOND, part(left)]
}

/// What `alarm` returns for this time: whole seconds, but not zero while the
/// timer runs.
fn whole_seconds(left: u64) -> i64 {
    let rounded = (left / SECOND) as i64 + i64::from(left % SECOND >= SECOND / 2);
    if left == 0 { 0 } else { rounded.max(1) }
}

/// Validate the timer selector and store the complete itimerval.
///
/// # Safety
/// If the range validator returns true, the complete output range must remain
/// writable for the duration of the store.
unsafe fn getitimer_with_validator<F>(
    which: u64, current: u64, value: [u64; 4], mut is_writable: F,
) -> i64
where F: FnMut(u64, u64) -> bool {
    if Which::new(which).is_none() { return ERRNO_EINVAL; }
    if !is_writable(current, ITIMERVAL_SIZE as u64) { return ERRNO_EFAULT; }
    // SAFETY: the validator accepted all 32 bytes, which may be unaligned.
    unsafe { (current as *mut [u64; 4]).write_unaligned(value); }
    0
}

fn store(which: u64, address: u64, value: [u64; 4]) -> i64 {
    // SAFETY: kernel_user_range_writable validates user virtual ranges.
    unsafe {
        getitimer_with_validator(which, address, value, |address, length| {
            kernel_user_range_writable(address, length) != 0
        })
    }
}

/// Linux getitimer(which, curr) syscall implementation.
///
/// # Safety
/// The kernel range checker validates the complete user output range first.
pub extern "sysv64" fn kernel_user_getitimer(which: u64, current: u64) -> i64 {
    let left = Which::new(which).map_or([0, 0], |which| timers(which).left(own_pid(), which.now()));
    store(which, current, record(left))
}

/// `setitimer(which, new, old)`. No new value stops the timer.
pub(super) fn setitimer(which: u64, new: u64, old: u64) -> i64 {
    let mut value = [[0i64; 2]; 2];
    if new != 0 {
        if kernel_user_range_readable(new, ITIMERVAL_SIZE as u64) == 0 {
            return ERRNO_EFAULT;
        }
        // SAFETY: the whole record was just checked; it may be unaligned.
        value = unsafe { (new as *const [[i64; 2]; 2]).read_unaligned() };
    }
    let (Ok(interval), Ok(time)) = (nanoseconds(value[0]), nanoseconds(value[1])) else {
        return ERRNO_EINVAL;
    };
    let Some(timer) = Which::new(which) else {
        return ERRNO_EINVAL;
    };
    let now = timer.now();
    let left = timers(timer).left(own_pid(), now);
    timers(timer).set(own_pid(), [interval, time], now);
    if old == 0 { 0 } else { store(which, old, record(left)) }
}

/// `alarm(seconds)`.
pub(super) fn alarm(seconds: u32) -> i64 {
    let now = now();
    let [_, left] = timers(Which::Real).left(own_pid(), now);
    timers(Which::Real).set(own_pid(), [0, u64::from(seconds) * SECOND], now);
    whole_seconds(left)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn expired(timers: &mut Timers, now: u64) -> std::vec::Vec<u32> {
        let mut pids = std::vec::Vec::new();
        timers.expire(now, None, |pid| pids.push(pid));
        pids
    }

    #[test]
    fn a_timer_ends_once_or_again_and_again() {
        let mut timers = Timers::NONE;
        timers.set(7, [0, 5000], 1000);
        timers.set(9, [2000, 3000], 1000);
        assert_eq!(timers.left(9, 2000), [2000, 2000]);
        assert!(expired(&mut timers, 3999).is_empty());
        assert_eq!(expired(&mut timers, 4000), [9]);
        // Several missed times are one signal, and the rhythm stays.
        assert_eq!(expired(&mut timers, 8500), [7, 9]);
        assert_eq!(timers.left(7, 8500), [0, 0]);
        assert_eq!(timers.left(9, 8500), [2000, 1500]);
        timers.set(9, [2000, 0], 8500);
        assert!(expired(&mut timers, u64::MAX - 1).is_empty());
    }

    #[test]
    fn the_time_of_one_process_ends_only_its_own_timer() {
        let mut timers = Timers::NONE;
        timers.set(7, [0, 5000], 0);
        timers.set(9, [0, 3000], 0);
        let mut pids = std::vec::Vec::new();
        timers.expire(8000, Some(7), |pid| pids.push(pid));
        timers.expire(2000, Some(9), |pid| pids.push(pid));
        assert_eq!((pids, timers.left(9, 2000)), (std::vec![7], [0, 1000]));
    }

    #[test]
    fn a_new_timer_replaces_the_old_one() {
        let mut timers = Timers::NONE;
        for time in 1..=2 * TIMERS as u64 {
            timers.set(3, [0, time * 5000], 0);
        }
        assert_eq!(timers.left(3, 0), [0, 2 * TIMERS as u64 * 5000]);
        // A timer that has ended but was not reported yet still runs.
        assert_eq!(timers.left(3, u64::MAX), [0, MICROSECOND]);
        assert_eq!(expired(&mut timers, u64::MAX), [3]);
    }

    #[test]
    fn times_are_converted_as_linux_does() {
        assert_eq!(nanoseconds([2, 3]), Ok(2_000_003_000));
        assert_eq!(nanoseconds([i64::MAX, 0]), Ok(u64::MAX));
        for wrong in [[-1, 0], [0, -1], [0, 1_000_000]] {
            assert_eq!(nanoseconds(wrong), Err(ERRNO_EINVAL));
        }
        assert_eq!(record([1_500_000_000, 2_000_003_999]), [1, 500_000, 2, 3]);
        for (left, seconds) in [(0, 0), (1000, 1), (1_499_999_999, 1), (1_500_000_000, 2)] {
            assert_eq!(whole_seconds(left), seconds);
        }
    }

    #[test]
    fn accepts_all_linux_interval_timer_selectors() {
        for which in [0, 1, 2] { assert!(Which::new(which).is_some_and(|timer| timer as u64 == which)); }
    }

    #[test]
    fn rejects_invalid_selector_before_range_validation() {
        for which in [3, 4, 1u64 << 32, u64::MAX] {
            let mut calls = 0;
            // SAFETY: invalid selectors return before the output can be used.
            let result = unsafe { getitimer_with_validator(which, 0, [0; 4], |_, _| { calls += 1; false }) };
            assert_eq!(result, ERRNO_EINVAL);
            assert_eq!(calls, 0);
        }
    }

    #[test]
    fn zeros_the_complete_unaligned_itimerval() {
        let mut bytes = [0x5au8; ITIMERVAL_SIZE + 2];
        let current = bytes.as_mut_ptr().wrapping_add(1) as u64;
        // SAFETY: the test buffer covers the full unaligned result.
        let result = unsafe {
            getitimer_with_validator(2, current, [0; 4], |_, length| length == ITIMERVAL_SIZE as u64)
        };
        assert_eq!(result, 0);
        assert_eq!(bytes[0], 0x5a);
        assert_eq!(&bytes[1..1 + ITIMERVAL_SIZE], &[0; ITIMERVAL_SIZE]);
        assert_eq!(bytes[ITIMERVAL_SIZE + 1], 0x5a);
    }

    #[test]
    fn invalid_output_range_returns_efault_without_writing() {
        let mut bytes = [0x5au8; ITIMERVAL_SIZE];
        let current = bytes.as_mut_ptr() as u64;
        // SAFETY: the validator rejects the buffer, preventing any write.
        let result = unsafe { getitimer_with_validator(0, current, [0; 4], |_, _| false) };
        assert_eq!(result, ERRNO_EFAULT);
        assert_eq!(bytes, [0x5a; ITIMERVAL_SIZE]);
    }
}
