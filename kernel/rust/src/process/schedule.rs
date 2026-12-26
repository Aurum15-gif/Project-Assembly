//! Which threads go before others: the policies, priorities and `nice` values of Linux.

use super::*;

pub const OTHER: u8 = 0;
pub const FIFO: u8 = 1;
pub const ROUND_ROBIN: u8 = 2;
pub const BATCH: u8 = 3;
pub const IDLE: u8 = 5;

const EACCES: i64 = -13;

/// Real-time threads get no more than 95 % of about a second, so that one that never
/// waits cannot hold up the computer.
const WINDOW: u64 = 1 << 32;
const REAL_TIME: u64 = WINDOW / 20 * 19;

/// How a thread takes its turns. All zero is what the first process begins with.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Schedule {
    pub policy: u8,
    /// 1 to 99 for the real-time policies, otherwise zero.
    pub priority: u8,
    pub nice: i8,
    /// New threads and processes do not get the advantages of this one.
    pub resets: bool,
}

/// What a process without rights may give its threads: the `RLIMIT_NICE` and
/// `RLIMIT_RTPRIO` of Linux, each with the highest value it may set again.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Limits {
    pub nice: [u64; 2],
    pub priority: [u64; 2],
}

/// Who wants to change how a thread runs.
#[derive(Clone, Copy)]
pub struct Caller {
    /// Its effective user.
    pub user: u32,
    /// `CAP_SYS_NICE`.
    pub may_raise: bool,
}

impl Schedule {
    pub fn is_real_time(self) -> bool {
        matches!(self.policy, FIFO | ROUND_ROBIN)
    }

    /// What a new thread or process begins with.
    pub fn for_child(self) -> Self {
        match self {
            Self { resets: false, .. } => self,
            _ if self.is_real_time() => Self::default(),
            _ => Self { nice: self.nice.max(0), resets: false, ..self },
        }
    }

    /// Processor time as it counts for the order. The weights are those of Linux: with
    /// each step of `nice` a thread gets about a fifth less than its neighbours.
    pub(super) fn weigh(self, ticks: u64) -> u64 {
        const NORMAL: u64 = 1024;
        const WEIGHTS: [u32; 40] = [
            88761, 71755, 56483, 46273, 36291, 29154, 23254, 18705, 14949, 11916,
            9548, 7620, 6100, 4904, 3906, 3121, 2501, 1991, 1586, 1277,
            1024, 820, 655, 526, 423, 335, 272, 215, 172, 137,
            110, 87, 70, 56, 45, 36, 29, 23, 18, 15,
        ];
        let weight = match self.policy {
            IDLE => 3,
            _ => WEIGHTS.get((i32::from(self.nice) + 20) as usize).copied().unwrap_or(1024),
        };
        ticks.saturating_mul(NORMAL).checked_div(weight.into()).unwrap_or(ticks)
    }
}

/// How much of the present second the real-time threads have used.
#[derive(Clone, Copy)]
pub(super) struct Budget {
    began: u64,
    used: u64,
}

impl Budget {
    pub(super) const NEW: Self = Self { began: 0, used: 0 };

    pub(super) fn is_left(&self, now: u64) -> bool {
        self.used < REAL_TIME || now.wrapping_sub(self.began) >= WINDOW
    }

    pub(super) fn take(&mut self, ticks: u64, now: u64) {
        if now.wrapping_sub(self.began) >= WINDOW {
            *self = Self { began: now, used: 0 };
        }
        self.used = self.used.saturating_add(ticks);
    }
}

impl Table {
    /// The thread with this number, or the running one for zero.
    fn thread_mut(&mut self, thread: u32) -> Option<&mut Process> {
        if thread == 0 {
            return self.current_mut();
        }
        self.used_mut().iter_mut().find(|process| process.alive() && process.thread == thread)
    }

    pub fn schedule(&mut self, thread: u32) -> Option<Schedule> {
        self.thread_mut(thread).map(|process| process.schedule)
    }

    /// `sched_setscheduler`, for a policy and a priority that belong together.
    pub fn set_schedule(&mut self, thread: u32, policy: u8, priority: u8, resets: bool, caller: Caller) -> i64 {
        let Some(process) = self.thread_mut(thread) else { return ESRCH };
        let (old, limits) = (process.schedule, process.limits);
        let new = Schedule { policy, priority, resets, ..old };
        let limit = limits.priority[0];
        let is_too_much = new.is_real_time() && (
            policy != old.policy && limit == 0
            || priority > old.priority && u64::from(priority) > limit
        );
        let leaves_idle = old.policy == IDLE && policy != IDLE && !limits.allow(old.nice);
        let is_foreign = process.real_user != caller.user;
        if !caller.may_raise && (is_too_much || leaves_idle || is_foreign || old.resets && !resets) {
            return EPERM;
        }
        process.schedule = new;
        0
    }

    /// A thread that has not ended. Zero means the running one.
    pub fn find_running(&mut self, thread: u32) -> Option<Process> {
        self.thread_mut(thread).map(|thread| *thread)
    }

    /// Whether the caller may say on which processors this thread runs.
    pub fn may_exclude(&mut self, thread: u32, caller: Caller) -> Result<(), i64> {
        let thread = self.thread_mut(thread).ok_or(ESRCH)?;
        if caller.may_raise || thread.real_user == caller.user { Ok(()) } else { Err(EPERM) }
    }

    /// Keep the thread away from the processors with these bits.
    pub fn exclude(&mut self, thread: u32, processors: u64) {
        self.has_exclusions = true;
        self.thread_mut(thread).into_iter().for_each(|thread| thread.excluded = processors);
    }

    /// The lowest `nice` value of these threads.
    pub fn nice(&self, include: impl Fn(&Process) -> bool) -> Option<i8> {
        self.used().iter().filter(|process| process.alive() && include(process))
            .map(|process| process.schedule.nice).min()
    }

    pub fn set_nice(&mut self, nice: i8, caller: Caller, include: impl Fn(&Process) -> bool) -> i64 {
        let mut result = ESRCH;
        for process in self.used_mut().iter_mut().filter(|process| process.alive() && include(process)) {
            if !caller.may_raise && process.real_user != caller.user {
                result = EPERM;
            } else if !caller.may_raise && nice < process.schedule.nice && !process.limits.allow(nice) {
                result = EACCES;
            } else {
                process.schedule.nice = nice;
                if result == ESRCH {
                    result = 0;
                }
            }
        }
        result
    }

    /// The limits of the running process, for all its threads.
    pub fn set_limits(&mut self, limits: Limits) {
        let pid = self.current().pid;
        for process in self.used_mut().iter_mut().filter(|process| process.pid == pid) {
            process.limits = limits;
        }
    }
}

impl Limits {
    fn allow(&self, nice: i8) -> bool {
        (20 - i64::from(nice)) as u64 <= self.nice[0]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROOT: Caller = Caller { user: 0, may_raise: true };
    const USER: Caller = Caller { user: 5, may_raise: false };

    fn table(threads: u32) -> Box<Table> {
        let mut table = Box::new(Table::EMPTY);
        table.reset();
        (1..threads).for_each(|_| assert!(table.add_child(Process { real_user: 5, ..Process::NONE }).is_some()));
        table
    }

    fn run(table: &mut Table, now: &mut u64, ticks: u64) -> u32 {
        table.switch(*now).unwrap();
        *now += ticks;
        table.charge(ticks, *now);
        table.current().thread
    }

    #[test]
    fn real_time_threads_run_first_and_share_with_their_equals() {
        let mut table = table(5);
        let mut now = WINDOW;
        for (thread, priority) in [(3, 10), (4, 10), (5, 50)] {
            assert_eq!(table.set_schedule(thread, FIFO, priority, false, ROOT), 0);
        }
        assert_eq!(run(&mut table, &mut now, 1000), 5);
        assert_eq!(run(&mut table, &mut now, 1000), 5);
        table.current_mut().unwrap().state = State::Sleeping(now + 3000, 0);
        let order: Vec<u32> = (0..4).map(|_| {
            // Nobody of the same priority interrupts.
            let thread = run(&mut table, &mut now, 1000);
            assert_eq!(table.has_one_before(now), now == WINDOW + 5000);
            thread
        }).collect();
        assert_eq!(order, [3, 4, 3, 5]);
        (3..=5).for_each(|thread| assert_eq!(table.set_schedule(thread, OTHER, 0, false, ROOT), 0));
        assert!(!table.current().schedule.is_real_time());
    }

    #[test]
    fn a_real_time_thread_that_never_waits_leaves_a_little() {
        let mut table = table(2);
        assert_eq!(table.set_schedule(2, ROUND_ROBIN, 99, false, ROOT), 0);
        let mut now = WINDOW;
        let mut time = [0; 2];
        for _ in 0..10_000 {
            let thread = run(&mut table, &mut now, WINDOW / 1000);
            time[thread as usize - 1] += 1;
        }
        // Afterwards both count as ordinary threads until the second is over.
        assert!((300..=510).contains(&time[0]), "{time:?}");
    }

    #[test]
    fn a_nice_thread_gets_less() {
        let mut table = table(3);
        assert_eq!(table.set_nice(5, ROOT, |process| process.thread == 2), 0);
        assert_eq!(table.set_schedule(3, IDLE, 0, false, ROOT), 0);
        let (mut now, mut turns) = (0, [0; 3]);
        for _ in 0..2000 {
            let thread = run(&mut table, &mut now, 1 << 20);
            turns[thread as usize - 1] += 1;
        }
        assert!((290..340).contains(&(turns[1] * 1000 / turns[0])), "{turns:?}");
        assert!((1..15).contains(&turns[2]), "{turns:?}");
    }

    #[test]
    fn advantages_need_a_right_or_a_limit() {
        let mut table = table(3);
        assert_eq!(table.set_schedule(9, OTHER, 0, false, ROOT), ESRCH);
        assert_eq!(table.set_schedule(1, BATCH, 0, false, USER), EPERM);
        assert_eq!(table.set_schedule(2, FIFO, 1, false, USER), EPERM);
        let is_second = |process: &Process| process.thread == 2;
        assert_eq!(table.set_nice(4, USER, is_second), 0);
        assert_eq!(table.set_nice(3, USER, is_second), EACCES);
        // One of these belongs to somebody else.
        assert_eq!(table.set_nice(4, USER, |_| true), EPERM);
        assert_eq!(table.set_nice(4, USER, |process| process.thread == 9), ESRCH);
        assert_eq!((table.nice(|_| true), table.nice(is_second)), (Some(0), Some(4)));

        table.used_mut()[1].limits = Limits { nice: [31, 31], priority: [88, 88] };
        assert_eq!(table.set_nice(-11, USER, is_second), 0);
        assert_eq!(table.set_nice(-12, USER, is_second), EACCES);
        assert_eq!(table.set_schedule(2, FIFO, 89, true, USER), EPERM);
        assert_eq!(table.set_schedule(2, FIFO, 88, true, USER), 0);
        assert_eq!(table.set_schedule(2, OTHER, 0, false, USER), EPERM);
        assert_eq!(table.schedule(2), Some(Schedule { policy: FIFO, priority: 88, nice: -11, resets: true }));
    }

    #[test]
    fn a_child_inherits_what_its_parent_does_not_keep() {
        let mut table = table(1);
        let limits = Limits { nice: [40, 40], priority: [1, 2] };
        table.set_limits(limits);
        table.set_nice(-3, ROOT, |_| true);
        assert_eq!(table.set_schedule(0, ROUND_ROBIN, 7, false, ROOT), 0);
        let child = table.add_child(Process::NONE).unwrap();
        assert_eq!(table.schedule(child), table.schedule(0));
        assert_eq!(table.used()[1].limits, limits);
        table.set_schedule(0, ROUND_ROBIN, 7, true, ROOT);
        let child = table.add_child(Process::NONE).unwrap();
        assert_eq!(table.schedule(child), Some(Schedule::default()));
        table.set_schedule(0, BATCH, 0, true, ROOT);
        let child = table.add_child(Process::NONE).unwrap();
        assert_eq!(table.schedule(child), Some(Schedule { policy: BATCH, ..Schedule::default() }));
    }
}
