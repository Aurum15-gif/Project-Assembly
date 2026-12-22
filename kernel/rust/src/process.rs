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
    /// Continue at this processor time.
    Sleeping(u64),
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
}

impl Process {
    const NONE: Self = Self {
        state: State::Free, pid: 0, parent: 0, group: 0, session: 0, root: 0, registers: 0,
        variables: 0, directory: 0, borrowed: false,
    };
    const FIRST: Self = Self { state: State::Ready, pid: INIT, group: INIT, session: INIT, ..Self::NONE };

    fn exists(&self) -> bool {
        self.state != State::Free
    }

    fn alive(&self) -> bool {
        !matches!(self.state, State::Free | State::Zombie(_))
    }
}

/// Which children a wait call is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Children {
    Any,
    Pid(u32),
    Group(u32),
}

impl Children {
    /// Decode the first argument of `wait4`; zero means the caller's group.
    pub fn from_wait4(pid: i32, own_group: u32) -> Self {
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
        for process in &mut self.processes {
            if process.parent == ended {
                process.parent = INIT;
            }
        }
        self.return_memory();
        if let Some(process) = self.current_mut() {
            process.state = State::Zombie(status);
        }
        self.changes = self.changes.wrapping_add(1);
    }

    /// Choose the next process, in turn, and make it the running one.
    /// Returns whether it has to make its system call again, or `None` while
    /// nobody can run.
    pub fn switch(&mut self, now: u64) -> Option<bool> {
        for step in 1..=PROCESSES {
            let index = (self.current + step) % PROCESSES;
            let Some(process) = self.processes.get_mut(index) else { continue };
            let again = match process.state {
                State::Ready => false,
                State::Retry(seen, until) if seen != self.changes || now >= until => true,
                State::Sleeping(until) if now >= until => false,
                _ => continue,
            };
            process.state = State::Ready;
            self.current = index;
            return Some(again);
        }
        None
    }

    /// Find an ended child: its pid and status, or `None` if there are only
    /// living ones. `collect` removes it from the table.
    pub fn wait(&mut self, children: Children, collect: bool) -> Result<Option<(u32, u32)>, i64> {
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
            assert_eq!(table.switch(0), Some(false));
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
            assert_eq!(table.switch(0), Some(false));
            assert_eq!(table.current().pid, pid);
        }
        assert_eq!(table.parked().count(), 2);
    }

    #[test]
    fn a_waiting_call_is_repeated_only_after_another_call_completed() {
        let mut table = table();
        table.add_child(Process::NONE);
        table.current_mut().unwrap().state = State::Retry(table.changes, 100);
        assert_eq!(table.switch(0), Some(false));
        table.current_mut().unwrap().state = State::Sleeping(10);
        assert_eq!(table.switch(9), None);
        assert_eq!(table.switch(10), Some(false));
        assert_eq!(table.current().pid, 2);
        table.changes += 1;
        assert_eq!(table.switch(10), Some(true));
        assert_eq!(table.current().pid, 1);
    }

    #[test]
    fn an_ended_child_is_collected_once() {
        let mut table = table();
        assert_eq!(table.wait(Children::Any, true), Err(ECHILD));
        table.add_child(Process::NONE);
        assert_eq!(table.wait(Children::Any, true), Ok(None));
        run(&mut table, 2);
        table.end_current(0x500);
        assert_eq!(table.switch(0), Some(false));
        assert_eq!(table.wait(Children::Pid(3), true), Err(ECHILD));
        assert_eq!(table.wait(Children::Group(1), false), Ok(Some((2, 0x500))));
        assert_eq!(table.wait(Children::Pid(2), true), Ok(Some((2, 0x500))));
        assert_eq!(table.wait(Children::Any, true), Err(ECHILD));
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
        assert_eq!(table.switch(0), Some(false));
        assert_eq!(table.switch(0), Some(false));
        assert_eq!(table.current().pid, 2);
        table.end_current(0);
        assert_eq!(table.switch(0), Some(false));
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
        assert_eq!(table.switch(0), Some(false));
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
        assert_eq!(Children::from_wait4(-1, 7), Children::Any);
        assert_eq!(Children::from_wait4(0, 7), Children::Group(7));
        assert_eq!(Children::from_wait4(5, 7), Children::Pid(5));
        assert_eq!(Children::from_wait4(-5, 7), Children::Group(5));
    }
}
