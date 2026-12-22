//! The processes: who exists, who may run, and how one is created and ends.
//!
//! Only the boot processor runs processes, and the kernel never switches
//! inside a system call. A call that must wait gives up the processor before
//! it has changed anything and is made again once another call has completed,
//! so no process needs a kernel stack of its own.

pub const PROCESSES: usize = 64;
pub const INIT: u32 = 1;
const LAST_PID: u32 = 32767;

const EPERM: i64 = -1;
const ESRCH: i64 = -3;
const ECHILD: i64 = -10;
const EINVAL: i64 = -22;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Free,
    Ready,
    /// Make the system call again once `Table::changes` differs from this.
    Retry(u64, u64),
    /// Continue at this processor time. A signal ends the sleep earlier; the
    /// time that was left then goes to this address, unless it is zero.
    Sleeping(u64, u64),
    /// Lent its memory to this child, until the child ends.
    Lent(u32),
    /// Ended with this `wait4` status and not yet collected by its parent.
    Zombie(u32),
}

#[derive(Clone, Copy, Debug)]
pub struct Process {
    pub state: State,
    pub pid: u32,
    pub parent: u32,
    pub group: u32,
    pub session: u32,
    /// Page-table root.
    pub root: u64,
    /// Frames holding the registers and the per-process kernel variables
    /// while another process runs. Zero until they are needed.
    pub registers: u64,
    pub variables: u64,
    /// The row of the working directory while another process runs.
    pub directory: u64,
    /// The memory belongs to the parent.
    pub borrowed: bool,
    /// Signals that were sent and not yet acted on; signal 1 is bit 0.
    pub pending: u64,
    /// Who sent the pending `SIGCHLD`, and the latest of the others.
    senders: [Sender; 2],
    /// The signal for the parent when this process ends, or zero.
    pub exit_signal: u32,
    /// Copies of the process's own variables, valid while others run: the
    /// blocked signals, the real and saved user, and whether ended children
    /// leave no trace.
    pub blocked: u64,
    pub real_user: u32,
    pub saved_user: u32,
    pub forgets_children: bool,
}

/// Where a signal came from, as in `siginfo_t`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sender {
    pub code: i32,
    pub pid: u32,
    pub uid: u32,
    pub status: u32,
}

impl Sender {
    const NONE: Self = Self { code: 0, pid: 0, uid: 0, status: 0 };
    /// The kernel itself.
    pub const KERNEL: Self = Self { code: 0x80, ..Self::NONE };

    /// A child that ended with this `wait4` status.
    fn child(process: &Process, status: u32) -> Self {
        let signal = status & 0x7f;
        let (code, status) = if signal == 0 { (1, status >> 8) } else { (2, signal) };
        Self { code, pid: process.pid, uid: process.real_user, status }
    }
}

pub const SIGCHLD: u32 = 17;

impl Process {
    const NONE: Self = Self {
        state: State::Free, pid: 0, parent: 0, group: 0, session: 0, root: 0, registers: 0,
        variables: 0, directory: 0, borrowed: false, pending: 0, senders: [Sender::NONE; 2],
        exit_signal: 0, blocked: 0, real_user: 0, saved_user: 0, forgets_children: false,
    };
    const FIRST: Self = Self { state: State::Ready, pid: INIT, group: INIT, session: INIT, ..Self::NONE };

    fn exists(&self) -> bool {
        self.state != State::Free
    }

    fn alive(&self) -> bool {
        !matches!(self.state, State::Free | State::Zombie(_))
    }

    pub fn post(&mut self, signal: u32, sender: Sender) {
        let Some(bit) = signal.checked_sub(1).and_then(|bit| 1u64.checked_shl(bit)) else { return };
        // A signal that is already waiting is not sent twice.
        if self.pending & bit == 0 {
            self.pending |= bit;
            let [child, other] = &mut self.senders;
            *(if signal == SIGCHLD { child } else { other }) = sender;
        }
    }

    /// Take the lowest waiting signal that is in `wanted`.
    pub fn take_signal(&mut self, wanted: u64) -> Option<(u32, Sender)> {
        let ready = self.pending & wanted;
        if ready == 0 {
            return None;
        }
        self.pending &= !(ready & ready.wrapping_neg());
        let signal = ready.trailing_zeros() + 1;
        let [child, other] = self.senders;
        Some((signal, if signal == SIGCHLD { child } else { other }))
    }
}

/// Which processes a wait call or `kill` is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Selection {
    Any,
    Pid(u32),
    Group(u32),
}

impl Selection {
    /// Decode the first argument of `wait4` or `kill`; zero means the caller's group.
    pub fn from_argument(pid: i32, own_group: u32) -> Self {
        match pid {
            -1 => Self::Any,
            0 => Self::Group(own_group),
            pid if pid > 0 => Self::Pid(pid as u32),
            group => Self::Group(group.unsigned_abs()),
        }
    }

    fn include(self, process: &Process) -> bool {
        match self {
            Self::Any => true,
            Self::Pid(pid) => process.pid == pid,
            Self::Group(group) => process.group == group,
        }
    }
}

pub struct Table {
    processes: [Process; PROCESSES],
    current: usize,
    last_pid: u32,
    /// Counts completed system calls. Nothing else can end a wait.
    pub changes: u64,
}

impl Table {
    /// Unused until `reset`; all zero, so that it takes no room in the image.
    pub const EMPTY: Self =
        Self { processes: [Process::NONE; PROCESSES], current: 0, last_pid: 0, changes: 0 };

    /// Only the first process exists, and it is running.
    pub fn reset(&mut self) {
        *self = Self::EMPTY;
        self.last_pid = INIT;
        if let Some(first) = self.processes.first_mut() {
            *first = Process::FIRST;
        }
    }

    pub fn is_ready(&self) -> bool {
        self.last_pid != 0
    }

    pub fn current(&self) -> Process {
        self.processes.get(self.current).copied().unwrap_or(Process::FIRST)
    }

    pub fn current_mut(&mut self) -> Option<&mut Process> {
        self.processes.get_mut(self.current)
    }

    /// The process with this pid; zero means the caller.
    pub fn find(&self, pid: u32) -> Option<Process> {
        if pid == 0 {
            return Some(self.current());
        }
        self.processes.iter().find(|process| process.exists() && process.pid == pid).copied()
    }

    /// Processes that are not running now but may run again.
    pub fn parked(&self) -> impl Iterator<Item = &Process> {
        let current = self.current;
        self.processes.iter().enumerate()
            .filter(move |(index, process)| *index != current && process.alive())
            .map(|(_, process)| process)
    }

    /// A group or session keeps its number in use after its leader has gone.
    fn pid_in_use(&self, pid: u32) -> bool {
        self.processes.iter().any(|process| {
            process.exists() && (process.pid == pid || process.group == pid || process.session == pid)
        })
    }

    pub fn has_room(&self) -> bool {
        self.processes.iter().any(|process| !process.exists())
    }

    /// Add a child of the running process and return its pid. The caller
    /// fills in the memory fields of `child`; the table does the rest.
    pub fn add_child(&mut self, child: Process) -> Option<u32> {
        let parent = self.current();
        let mut pid = self.last_pid;
        loop {
            pid = if pid >= LAST_PID { INIT + 1 } else { pid + 1 };
            // There are far fewer processes than numbers, so one is free.
            if !self.pid_in_use(pid) {
                break;
            }
        }
        let slot = self.processes.iter_mut().find(|process| !process.exists())?;
        *slot = Process {
            state: State::Ready, pid, parent: parent.pid, group: parent.group,
            session: parent.session, ..child
        };
        self.last_pid = pid;
        Some(pid)
    }

    /// The running process no longer uses memory it borrowed, so the lender
    /// continues.
    pub fn return_memory(&mut self) {
        let borrower = self.current().pid;
        for process in &mut self.processes {
            if process.state == State::Lent(borrower) {
                process.state = State::Ready;
            }
        }
        if let Some(process) = self.current_mut() {
            process.borrowed = false;
        }
    }

    /// End the running process. Its children go to the first process, and a
    /// parent that lent it memory continues.
    pub fn end_current(&mut self, status: u32) {
        let ended = self.current().pid;
        self.return_memory();
        if let Some(process) = self.current_mut() {
            process.state = State::Zombie(status);
        }
        for index in 0..PROCESSES {
            let Some(process) = self.processes.get_mut(index) else { continue };
            if process.exists() && process.parent == ended {
                process.parent = INIT;
                process.exit_signal = SIGCHLD;
                self.tell_parent(index);
            }
        }
        self.tell_parent(self.current);
        self.changes = self.changes.wrapping_add(1);
    }

    /// If this process has ended, tell its parent. A parent that wants to know
    /// nothing about its children never sees it.
    fn tell_parent(&mut self, index: usize) {
        let Some(&child) = self.processes.get(index) else { return };
        let State::Zombie(status) = child.state else { return };
        let mut forget = false;
        for parent in self.processes.iter_mut().filter(|process| process.alive()) {
            if parent.pid == child.parent {
                forget = parent.forgets_children && child.exit_signal == SIGCHLD;
                parent.post(child.exit_signal, Sender::child(&child, status));
            }
        }
        if let (true, Some(process)) = (forget, self.processes.get_mut(index)) {
            *process = Process::NONE;
        }
    }

    /// Send a signal, or only look for its receivers if it is zero. Everybody
    /// means neither the first process nor the caller.
    pub fn send(
        &mut self, receivers: Selection, signal: u32, sender: Sender,
        allowed: impl Fn(&Process) -> bool,
    ) -> i64 {
        let caller = self.current().pid;
        let mut result = ESRCH;
        for process in self.processes.iter_mut().filter(|process| process.exists()) {
            let excluded = receivers == Selection::Any
                && (process.pid == INIT || process.pid == caller);
            if excluded || !receivers.include(process) {
                continue;
            }
            if process.pid != caller && !allowed(process) {
                if result == ESRCH {
                    result = EPERM;
                }
                continue;
            }
            result = 0;
            if process.alive() {
                process.post(signal, sender);
            }
        }
        self.changes = self.changes.wrapping_add(1);
        result
    }

    /// Choose the next process, in turn, and make it the running one.
    /// Returns the state it was in, or `None` while nobody can run. After
    /// `Retry` it has to make its system call again, and after `Sleeping` it
    /// may have to go on sleeping.
    pub fn switch(&mut self, now: u64) -> Option<State> {
        for step in 1..=PROCESSES {
            let index = (self.current + step) % PROCESSES;
            let Some(process) = self.processes.get_mut(index) else { continue };
            let before = match process.state {
                State::Ready => State::Ready,
                State::Retry(seen, until) if seen != self.changes || now >= until => process.state,
                State::Sleeping(until, _) if now >= until => State::Ready,
                State::Sleeping(..) if process.pending & !process.blocked != 0 => process.state,
                _ => continue,
            };
            process.state = State::Ready;
            self.current = index;
            return Some(before);
        }
        None
    }

    /// Find an ended child: its pid and status, or `None` if there are only
    /// living ones. `collect` removes it from the table.
    pub fn wait(&mut self, children: Selection, collect: bool) -> Result<Option<(u32, u32)>, i64> {
        let parent = self.current().pid;
        let mut any = false;
        for process in &mut self.processes {
            if !process.exists() || process.parent != parent || !children.include(process) {
                continue;
            }
            any = true;
            if let State::Zombie(status) = process.state {
                let pid = process.pid;
                if collect {
                    *process = Process::NONE;
                }
                return Ok(Some((pid, status)));
            }
        }
        if any { Ok(None) } else { Err(ECHILD) }
    }

    /// `setpgid` for the caller or one of its children.
    pub fn set_group(&mut self, pid: u32, group: i32) -> i64 {
        if group < 0 {
            return EINVAL;
        }
        let caller = self.current();
        let Some(target) = self.find(pid).filter(|target| {
            target.pid == caller.pid || target.parent == caller.pid
        }) else {
            return ESRCH;
        };
        let group = if group == 0 { target.pid } else { group as u32 };
        let joinable = group == target.pid || self.processes.iter().any(|process| {
            process.exists() && process.group == group && process.session == target.session
        });
        if target.session == target.pid || target.session != caller.session || !joinable {
            return EPERM;
        }
        for process in self.processes.iter_mut().filter(|process| process.exists()) {
            if process.pid == target.pid {
                process.group = group;
            }
        }
        0
    }

    /// The session a process group belongs to.
    pub fn session_of_group(&self, group: u32) -> Option<u32> {
        self.processes.iter().find(|process| process.exists() && process.group == group)
            .map(|process| process.session)
    }

    /// `setsid`: the caller leads a new session and a new group.
    pub fn new_session(&mut self) -> i64 {
        let pid = self.current().pid;
        if self.processes.iter().any(|process| process.exists() && process.group == pid) {
            return EPERM;
        }
        if let Some(process) = self.current_mut() {
            process.group = pid;
            process.session = pid;
        }
        i64::from(pid)
    }
}

#[cfg(target_os = "none")]
pub mod kernel;
pub mod fault;
pub mod signal_frame;

#[cfg(test)]
mod tests {
    use super::*;

    fn table() -> Box<Table> {
        let mut table = Box::new(Table::EMPTY);
        table.reset();
        table
    }

    fn run(table: &mut Table, pid: u32) {
        while table.current().pid != pid {
            assert_eq!(table.switch(0), Some(State::Ready));
        }
    }

    #[test]
    fn a_child_inherits_its_group_and_runs_in_turn() {
        let mut table = table();
        assert_eq!(table.add_child(Process::NONE), Some(2));
        assert_eq!(table.add_child(Process::NONE), Some(3));
        let child = table.find(2).unwrap();
        assert_eq!((child.parent, child.group, child.session), (1, 1, 1));
        for pid in [2, 3, 1, 2] {
            assert_eq!(table.switch(0), Some(State::Ready));
            assert_eq!(table.current().pid, pid);
        }
        assert_eq!(table.parked().count(), 2);
    }

    #[test]
    fn a_waiting_call_is_repeated_only_after_another_call_completed() {
        let mut table = table();
        table.add_child(Process::NONE);
        table.current_mut().unwrap().state = State::Retry(table.changes, 100);
        assert_eq!(table.switch(0), Some(State::Ready));
        table.current_mut().unwrap().state = State::Sleeping(10, 0);
        assert_eq!(table.switch(9), None);
        assert_eq!(table.switch(10), Some(State::Ready));
        assert_eq!(table.current().pid, 2);
        table.changes += 1;
        assert!(matches!(table.switch(10), Some(State::Retry(..))));
        assert_eq!(table.current().pid, 1);
    }

    #[test]
    fn an_ended_child_is_collected_once() {
        let mut table = table();
        assert_eq!(table.wait(Selection::Any, true), Err(ECHILD));
        table.add_child(Process::NONE);
        assert_eq!(table.wait(Selection::Any, true), Ok(None));
        run(&mut table, 2);
        table.end_current(0x500);
        assert_eq!(table.switch(0), Some(State::Ready));
        assert_eq!(table.wait(Selection::Pid(3), true), Err(ECHILD));
        assert_eq!(table.wait(Selection::Group(1), false), Ok(Some((2, 0x500))));
        assert_eq!(table.wait(Selection::Pid(2), true), Ok(Some((2, 0x500))));
        assert_eq!(table.wait(Selection::Any, true), Err(ECHILD));
        assert!(table.find(2).is_none());
        // Numbers are not reused at once.
        assert_eq!(table.add_child(Process::NONE), Some(3));
    }

    #[test]
    fn orphans_go_to_the_first_process() {
        let mut table = table();
        table.add_child(Process::NONE);
        run(&mut table, 2);
        assert_eq!(table.add_child(Process::NONE), Some(3));
        table.end_current(0);
        assert_eq!(table.find(3).unwrap().parent, INIT);
    }

    #[test]
    fn a_parent_that_lent_its_memory_waits_for_the_child_to_end() {
        let mut table = table();
        table.add_child(Process { borrowed: true, ..Process::NONE });
        table.current_mut().unwrap().state = State::Lent(2);
        assert_eq!(table.switch(0), Some(State::Ready));
        assert_eq!(table.switch(0), Some(State::Ready));
        assert_eq!(table.current().pid, 2);
        table.end_current(0);
        assert_eq!(table.switch(0), Some(State::Ready));
        assert_eq!(table.current().pid, 1);
    }

    #[test]
    fn a_child_that_starts_a_program_returns_the_memory() {
        let mut table = table();
        table.add_child(Process { borrowed: true, ..Process::NONE });
        table.current_mut().unwrap().state = State::Lent(2);
        table.switch(0);
        table.return_memory();
        assert!(!table.current().borrowed);
        assert_eq!(table.switch(0), Some(State::Ready));
        assert_eq!(table.current().pid, 1);
    }

    #[test]
    fn groups_and_sessions_follow_the_linux_rules() {
        let mut table = table();
        table.add_child(Process::NONE);
        table.add_child(Process::NONE);
        assert_eq!(table.set_group(0, 0), EPERM); // A session leader.
        assert_eq!(table.set_group(9, 0), ESRCH);
        assert_eq!(table.set_group(2, -1), EINVAL);
        assert_eq!(table.set_group(3, 2), EPERM); // No such group yet.
        assert_eq!(table.set_group(2, 0), 0);
        assert_eq!(table.set_group(3, 2), 0);
        run(&mut table, 2);
        assert_eq!(table.new_session(), EPERM); // It leads its group.
        run(&mut table, 3);
        assert_eq!(table.new_session(), 3);
        let child = table.find(0).unwrap();
        assert_eq!((child.group, child.session), (3, 3));
        run(&mut table, 1);
        assert_eq!(table.set_group(3, 1), EPERM); // Another session.
    }

    #[test]
    fn the_table_fills_up_and_numbers_wrap_around() {
        let mut table = table();
        table.last_pid = LAST_PID;
        for expected in 2..=PROCESSES as u32 {
            assert_eq!(table.add_child(Process::NONE), Some(expected));
        }
        assert!(!table.has_room());
        assert_eq!(table.add_child(Process::NONE), None);
    }

    #[test]
    fn wait4_selectors() {
        assert_eq!(Selection::from_argument(-1, 7), Selection::Any);
        assert_eq!(Selection::from_argument(0, 7), Selection::Group(7));
        assert_eq!(Selection::from_argument(5, 7), Selection::Pid(5));
        assert_eq!(Selection::from_argument(-5, 7), Selection::Group(5));
    }

    #[test]
    fn a_signal_wakes_a_sleeper_unless_it_is_blocked() {
        let mut table = table();
        table.add_child(Process { blocked: 1 << 9, ..Process::NONE });
        run(&mut table, 2);
        table.current_mut().unwrap().state = State::Sleeping(50, 0);
        run(&mut table, 1);
        table.current_mut().unwrap().state = State::Sleeping(90, 0);
        let sender = Sender { pid: 1, ..Sender::NONE };
        assert_eq!(table.send(Selection::Pid(2), 10, sender, |_| true), 0);
        assert_eq!(table.switch(0), None);
        assert_eq!(table.send(Selection::Pid(2), 15, sender, |_| true), 0);
        assert_eq!(table.switch(0), Some(State::Sleeping(50, 0)));
        let process = table.current_mut().unwrap();
        assert_eq!(process.take_signal(!process.blocked), Some((15, sender)));
        assert_eq!(process.take_signal(!process.blocked), None);
        assert_eq!(process.pending, 1 << 9);
    }

    #[test]
    fn signals_reach_only_whom_the_sender_may_reach() {
        let mut table = table();
        table.add_child(Process { real_user: 5, ..Process::NONE });
        table.add_child(Process::NONE);
        table.set_group(3, 0);
        let allowed = |process: &Process| process.real_user == 5;
        assert_eq!(table.send(Selection::Pid(9), 0, Sender::NONE, allowed), ESRCH);
        assert_eq!(table.send(Selection::Pid(3), 0, Sender::NONE, allowed), EPERM);
        assert_eq!(table.send(Selection::Group(3), 1, Sender::NONE, allowed), EPERM);
        // Everybody: not the first process, which is also the caller here.
        assert_eq!(table.send(Selection::Any, 1, Sender::NONE, allowed), 0);
        let pending = |pid| table.find(pid).unwrap().pending;
        assert_eq!((pending(1), pending(2), pending(3)), (0, 1, 0));
    }

    #[test]
    fn a_parent_hears_of_its_children_unless_it_does_not_care() {
        let mut table = table();
        table.add_child(Process { exit_signal: SIGCHLD, ..Process::NONE });
        run(&mut table, 2);
        table.add_child(Process { exit_signal: 0, ..Process::NONE });
        run(&mut table, 3);
        table.end_current(9);
        assert_eq!(table.find(2).unwrap().pending, 0);
        run(&mut table, 2);
        // The first process also hears of the ended orphan it gets.
        table.end_current(0x300);
        run(&mut table, 1);
        let first = table.current_mut().unwrap();
        assert!(matches!(first.take_signal(u64::MAX), Some((SIGCHLD, _))));
        first.forgets_children = true;
        assert_eq!(table.wait(Selection::Any, true), Ok(Some((2, 0x300))));
        assert_eq!(table.wait(Selection::Any, true), Ok(Some((3, 9))));
        table.add_child(Process { exit_signal: SIGCHLD, ..Process::NONE });
        run(&mut table, 4);
        table.end_current(0);
        run(&mut table, 1);
        assert_eq!(table.wait(Selection::Any, true), Err(ECHILD));
    }
}
