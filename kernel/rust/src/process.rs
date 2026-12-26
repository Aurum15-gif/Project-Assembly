//! The processes: who exists, who may run, and how one is created and ends.
//!
//! Only the boot processor runs processes, and the kernel never switches
//! inside a system call. A call that must wait gives up the processor before
//! it has changed anything and is made again once another call has completed,
//! so no process needs a kernel stack of its own.
//!
//! Every thread has an entry in the table. The first one of a process leads
//! it: its number is that of the process, and its entry stays until the
//! process has ended and was collected.

use schedule::{Budget, Limits, Schedule};
use signals::Records;
use spaces::Spaces;
use crate::mm::user_memory::Word;
use crate::namespaces::{self, Kind, Namespaces};
use crate::syscall::places::Place;
use crate::syscall::{named_pipes::Partner, semaphores::Wish};

pub const PROCESSES: usize = 1024;
pub const INIT: u32 = 1;
pub const LAST_PID: u32 = 32767;
/// A thread that has waited goes before the others, but it is never further ahead
/// of them than this processor time, which is about five milliseconds.
const HEAD_START: u64 = 1 << 24;

const EPERM: i64 = -1;
pub const ESRCH: i64 = -3;
const ECHILD: i64 = -10;
const EAGAIN: i64 = -11;
const EINVAL: i64 = -22;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Free,
    Ready,
    /// Make the system call again once `Table::changes` differs from this.
    Retry(u64, u64),
    /// Waits for this block of the disk, to make a system call again or else to
    /// repeat an instruction.
    Disk(u64, bool),
    /// The block has arrived.
    Arrived(bool),
    /// Continue at this processor time. A signal ends the sleep earlier; the
    /// time that was left then goes to this address, unless it is zero.
    Sleeping(u64, u64),
    /// Waits for a wake-up of the futex with this name with one of
    /// these bits, until this processor time.
    Futex(Word, u32, u64),
    /// The same for any of this many futexes, whose `Name`s are at this address.
    Futexes(u64, u32, u64),
    /// Waits until this processor time for a lock with priority inheritance, which this
    /// thread owns; see `inherit`.
    Lock(Word, u32, u64),
    /// A wake-up has ended the wait for a futex: the one with this place among them.
    Woken(u32),
    /// Lent its memory to this child, until the child ends.
    Lent(u32),
    /// The leader has ended with this status, but other threads go on.
    Ended(u32),
    /// Ended with this `wait4` status and not yet collected by its parent.
    Zombie(u32),
}

/// A futex that a thread waits for, in 48 bits: its address with the lowest bit clear in
/// the memory of the thread itself, and else its physical address with that bit set.
pub type Name = [u16; 3];

/// How many futexes a thread can wait for at once.
pub const MOST_FUTEXES: usize = 128;

pub fn short_name((root, address): Word) -> Name {
    let bits = address | u64::from(root == 0);
    [bits as u16, (bits >> 16) as u16, (bits >> 32) as u16]
}

/// The names that belong to `State::Futexes`.
///
/// # Safety
/// Both values come from that state of a thread in the table, and the result is not kept.
unsafe fn names<'a>(address: u64, count: u32) -> &'a mut [Name] {
    // SAFETY: forwarded caller contract.
    unsafe { core::slice::from_raw_parts_mut(address as *mut Name, (count as usize).min(MOST_FUTEXES)) }
}

/// Whether another process has stopped a thread to look into it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Held {
    No,
    /// `wait4` has not told that process so far.
    News,
    Told,
}

/// See `Table::order`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Order {
    RealTime(core::cmp::Reverse<u8>),
    Time(u64),
}

/// What a waiting call is about. The kernel looks at it itself, so that the thread
/// runs only when it can go on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Awaited {
    /// The thread has to look again after every change.
    Anything,
    /// Some files, and the events of `poll` for each.
    Files([(u32, u16); 8]),
    /// The end of a child.
    Child,
    Semaphore(Wish),
    /// The other side of a named pipe.
    Partner(Partner),
}

impl Awaited {
    pub const NO_FILES: Self = Self::Files([(0, 0); 8]);

    pub fn add(&mut self, file: u32, events: u16) {
        let Self::Files(files) = self else { return };
        match files.iter_mut().find(|place| place.0 == 0) {
            Some(place) => *place = (file, events),
            None => *self = Self::Anything,
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Process {
    pub state: State,
    /// What a call in `State::Retry` waits for.
    pub awaited: Awaited,
    /// The processor time that the thread has used, as `Schedule` counts it. Of the
    /// threads without a real-time priority, who has the least runs next.
    time: u64,
    /// The processor time that it has really used, and in the leader's entry that of
    /// all threads which the process has had.
    used: u64,
    used_by_all: u64,
    /// In the leader's entry, that of the children which ended and were waited for, and
    /// of theirs.
    used_by_children: u64,
    pub schedule: Schedule,
    /// The highest real-time priority of the threads that wait for its locks, or zero.
    lent: u8,
    pub limits: Limits,
    /// The number of the process, which all its threads share.
    pub pid: u32,
    pub thread: u32,
    /// Where the leader's entry most likely is in the table.
    leader: usize,
    pub parent: u32,
    pub group: u32,
    pub session: u32,
    /// The namespace of processes that it is in, and those of the leaders of its
    /// group and session.
    pub space: u32,
    group_space: u32,
    session_space: u32,
    /// Page-table root.
    pub root: u64,
    /// Frames holding what belongs to the thread and the kernel variables of
    /// the process while another one runs. Zero until they are needed. The
    /// threads of a process share the second one.
    pub registers: u64,
    pub variables: u64,
    /// A frame with the `Records` of the process's memory. Zero until needed.
    pub records: u64,
    /// The processor time when the thread began.
    pub started: u64,
    /// The working directory and the root while another process runs; see
    /// `syscall::places`.
    pub directory: u64,
    pub top: u64,
    /// Processes with the same number share both, and the mask for new files.
    view: u32,
    /// The signals that wait for this thread alone; signal 1 is bit 0. See `signals`.
    own: u64,
    /// Signals for any thread of the process. Only the leader's are used.
    shared: u64,
    /// The signal for the parent when this process ends, or zero.
    pub exit_signal: u32,
    /// Copies of the process's own variables, valid while others run: the
    /// blocked signals, the real and saved user, and whether ended children
    /// leave no trace.
    pub blocked: u64,
    pub real_user: u32,
    pub saved_user: u32,
    pub forgets_children: bool,
    pub namespaces: Namespaces,
    /// The same for all threads of the process, and for no other process.
    pub serial: u32,
    /// The number of the filter for its system calls, and whether programs that
    /// it starts get no more rights than it has. Both also hold for new threads
    /// and processes.
    pub filter: u8,
    pub no_new_privs: bool,
    /// The signal that this thread wants when its parent ends, or zero.
    pub parent_signal: u8,
    /// Whether the process takes the orphans among its descendants.
    pub takes_orphans: bool,
    /// `oom_score_adj`: how soon the process should end when memory runs out, and
    /// the least that it can set without a special right. The same for all threads.
    /// Nothing uses it, because the kernel ends no process for memory.
    pub expendable: [i16; 2],
    /// The process that looks into this thread with `ptrace`, or zero.
    pub tracer: u32,
    /// While it is held, the thread does not run, whatever its state is.
    pub held: Held,
    /// The processor that runs it: its number plus 1, or zero.
    on: u8,
    /// The last one that did, in the same way.
    pub last_on: u8,
    /// A bit for each processor that must not run it.
    pub excluded: u64,
}

/// Where a signal came from, as in `siginfo_t`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sender {
    pub code: i32,
    pub pid: u32,
    pub uid: u32,
    /// How a child ended, or the value that a program sends along.
    pub status: u64,
    /// Whether it is a timer of the process, whose number is then in `pid`.
    pub is_timer: bool,
}

impl Sender {
    const NONE: Self = Self { code: 0, pid: 0, uid: 0, status: 0, is_timer: false };
    /// The kernel itself.
    pub const KERNEL: Self = Self { code: 0x80, ..Self::NONE };

    /// A child that ended, or was stopped, with this `wait4` status.
    fn child(process: &Process, status: u32) -> Self {
        let signal = status & 0x7f;
        let (code, status) = match signal {
            0 => (1, status >> 8),
            0x7f => (4, status >> 8),
            _ => (2, signal),
        };
        Self { code, pid: process.pid, uid: process.real_user, status: status.into(), is_timer: false }
    }

    /// Whether a program sent it with a value, or a timer did.
    fn has_value(&self) -> bool {
        const SI_TKILL: i32 = -6;
        self.code < 0 && self.code != SI_TKILL
    }

    /// The same with the numbers that the receiver knows, of the user and of the
    /// process, which is in this namespace.
    fn shown_to(self, receiver: &Process, space: u32, spaces: &Spaces) -> Self {
        Self {
            pid: spaces.shown(self.pid, space, receiver.space),
            uid: namespaces::shown_to(receiver.namespaces.users, Kind::User, self.uid), ..self
        }
    }
}

pub const SIGCHLD: u32 = 17;
/// The `wait4` status of a thread that was stopped with `SIGSTOP`.
const STOPPED: u32 = 19 << 8 | 0x7f;

impl Process {
    const NONE: Self = Self {
        state: State::Free, awaited: Awaited::Anything, time: 0, used: 0, used_by_all: 0, used_by_children: 0,
        schedule: Schedule { policy: 0, priority: 0, nice: 0, resets: false },
        lent: 0, limits: Limits { nice: [0; 2], priority: [0; 2] }, pid: 0, thread: 0, leader: 0, parent: 0, group: 0, session: 0, space: 0, group_space: 0, session_space: 0, root: 0, registers: 0,
        variables: 0, records: 0, started: 0, directory: 0, top: 0, view: 0, own: 0, shared: 0,
        exit_signal: 0, blocked: 0, real_user: 0, saved_user: 0, forgets_children: false,
        namespaces: Namespaces::FIRST,
        serial: 0, filter: 0, no_new_privs: false, parent_signal: 0, takes_orphans: false, expendable: [0; 2], tracer: 0, held: Held::No,
        on: 0, last_on: 0, excluded: 0,
    };
    const FIRST: Self = Self {
        state: State::Ready, pid: INIT, thread: INIT, group: INIT, session: INIT, on: 1, last_on: 1,
        ..Self::NONE
    };

    /// What all threads of the process have in common and can change.
    fn common(&self) -> impl PartialEq {
        (self.directory, self.top, self.real_user, self.saved_user, self.forgets_children, self.namespaces)
    }

    pub fn exists(&self) -> bool {
        self.state != State::Free
    }

    pub fn alive(&self) -> bool {
        !matches!(self.state, State::Free | State::Zombie(_) | State::Ended(_))
    }

    /// The processor time of the thread, or of the process and of its children.
    pub fn used(&self, by_all: bool) -> (u64, u64) {
        if by_all { (self.used_by_all, self.used_by_children) } else { (self.used, 0) }
    }

    /// The signals that wait for the thread, and those for the whole process in its first entry.
    pub fn waiting_signals(&self) -> [u64; 2] {
        [self.own, self.shared]
    }

    /// Whether this entry stands for a whole process.
    pub fn leads(&self) -> bool {
        self.exists() && self.thread == self.pid
    }

    /// Whether this entry stands for a process that has not ended.
    fn leads_living(&self) -> bool {
        self.leads() && !matches!(self.state, State::Zombie(_))
    }
}

/// Which processes a wait call or `kill` is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Selection {
    Any,
    Pid(u32),
    Group(u32),
    /// One thread, whichever process it belongs to.
    Thread(u32),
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
            Self::Thread(thread) => process.thread == thread,
        }
    }
}

pub struct Table {
    processes: [Process; PROCESSES],
    spaces: Spaces,
    records: Records,
    /// The entries from this one on have not been needed yet.
    used: usize,
    current: usize,
    /// The most time that one had when it was chosen. A thread that waited gets no
    /// more than `HEAD_START` for the time it did not use.
    level: u64,
    /// The processor time of all threads there have been.
    pub busy: [u64; processors::MOST],
    /// Whether any thread was ever kept away from a processor.
    pub has_exclusions: bool,
    /// Whether other threads could go on as well when the present one was chosen.
    pub leaves_work: bool,
    real_time: Budget,
    last_pid: u32,
    /// Counts completed system calls. Nothing else can end a wait.
    pub changes: u64,
    /// Counts the signals that were sent.
    pub sent: u32,
    /// Counts the processes that were created.
    created: u32,
    /// The number of the processor that uses the table.
    pub processor: usize,
}

impl Table {
    /// Unused until `reset`; all zero, so that it takes no room in the image.
    pub const EMPTY: Self =
        Self { processes: [Process::NONE; PROCESSES], spaces: Spaces::NONE, records: Records::NONE, used: 0, current: 0, level: 0, busy: [0; processors::MOST], has_exclusions: false, leaves_work: false, real_time: Budget::NEW, last_pid: 0, changes: 0, sent: 0, created: 0, processor: 0 };

    /// Only the first process exists, and it is running.
    pub fn reset(&mut self) {
        // In place, as the table is too large for the stack.
        self.processes.iter_mut().for_each(|process| *process = Process::NONE);
        (self.used, self.current, self.changes, self.sent, self.created) = (1, 0, 0, 0, 0);
        (self.level, self.busy, self.real_time) = (0, [0; processors::MOST], Budget::NEW);
        (self.has_exclusions, self.leaves_work) = (false, false);
        self.last_pid = INIT;
        self.processor = 0;
        self.spaces = Spaces::NONE;
        self.records.clear();
        if let Some(first) = self.processes.first_mut() {
            *first = Process::FIRST;
        }
    }

    fn used(&self) -> &[Process] {
        self.processes.get(..self.used).unwrap_or(&[])
    }

    fn used_mut(&mut self) -> &mut [Process] {
        self.processes.get_mut(..self.used).unwrap_or(&mut [])
    }

    /// The place of the entry that leads this thread's process.
    fn leader(&self, thread: &Process) -> Option<usize> {
        let leads = |process: &Process| process.leads() && process.pid == thread.pid;
        if self.processes.get(thread.leader).is_some_and(leads) {
            return Some(thread.leader);
        }
        self.used().iter().position(leads)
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
        self.used().iter().find(|process| process.leads() && process.pid == pid).copied()
    }

    /// The entry of a thread or of a whole process at this place in the table,
    /// for listing them.
    pub fn entry(&self, place: usize) -> Option<Process> {
        self.processes.get(place).copied()
    }

    /// The entry of a thread with this number, or of a process that has ended
    /// and was not yet collected.
    pub fn find_listed(&self, thread: u32) -> Option<Process> {
        self.used().iter().find(|process| process.exists() && process.thread == thread).copied()
    }

    /// The living thread with this number.
    pub fn find_thread(&self, thread: u32) -> Option<Process> {
        self.used().iter().find(|process| process.alive() && process.thread == thread).copied()
    }

    /// Threads that are not running now but may run again.
    pub fn parked(&self) -> impl Iterator<Item = &Process> {
        let current = self.current;
        self.used().iter().enumerate()
            .filter(move |(index, process)| *index != current && process.alive())
            .map(|(_, process)| process)
    }

    /// A group or session keeps its number in use after its leader has gone.
    fn pid_in_use(&self, pid: u32) -> bool {
        self.used().iter().any(|process| {
            process.exists()
                && ([process.pid, process.thread, process.group, process.session].contains(&pid)
                    || [process.directory, process.top].into_iter().any(|word| Place::from_word(word).thread() == Some(pid)))
        })
    }

    pub fn has_room(&self) -> bool {
        self.used < PROCESSES || self.used().iter().any(|process| !process.exists())
    }

    /// Add a child of the running process and return its pid. The caller
    /// fills in the memory fields of `child`; the table does the rest. With
    /// the caller's pid the child is another thread of the caller's process.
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
        let is_thread = child.pid == parent.pid;
        let leader = self.leader(&parent).unwrap_or(0);
        let space = if is_thread { parent.space } else { child.namespaces.processes };
        let serial = if is_thread { parent.serial } else { self.created.wrapping_add(1) };
        let place = self.used().iter().position(|process| !process.exists()).unwrap_or(self.used);
        let slot = self.processes.get_mut(place)?;
        *slot = Process {
            state: State::Ready, time: parent.time, schedule: parent.schedule.for_child(), limits: parent.limits,
            thread: pid, leader: if is_thread { leader } else { place }, group: parent.group, session: parent.session, serial,
            space, group_space: parent.group_space, session_space: parent.session_space,
            filter: parent.filter, no_new_privs: parent.no_new_privs, expendable: parent.expendable,
            excluded: parent.excluded,
            takes_orphans: is_thread && parent.takes_orphans, view: if is_thread { parent.view } else { serial },
            ..if is_thread {
                Process { parent: parent.parent, ..child }
            } else {
                Process { pid, parent: parent.pid, ..child }
            }
        };
        self.used = self.used.max(place + 1);
        self.last_pid = pid;
        if !is_thread {
            self.enter_space(space, pid);
            self.created = serial;
        }
        Some(pid)
    }

    /// The running process no longer uses memory it borrowed, so the lender
    /// continues.
    pub fn return_memory(&mut self) {
        let borrower = self.current().pid;
        for process in self.used_mut() {
            if process.state == State::Lent(borrower) {
                process.state = State::Ready;
            }
        }
    }

    /// Whether a process is in this namespace of users.
    pub fn uses_namespace(&self, users: u32) -> bool {
        self.used().iter().any(|process| process.exists() && process.namespaces.users == users)
    }

    /// The other processes with the view of the files of the running one.
    pub fn viewers(&mut self) -> impl Iterator<Item = &mut Process> {
        let Process { pid, namespaces, .. } = self.current();
        self.used_mut().iter_mut().filter(move |process| {
            process.alive() && process.pid != pid && process.namespaces.mounts == namespaces.mounts
        })
    }

    /// Whether a living process has this view of the files.
    pub fn uses_view(&self, mounts: u32) -> bool {
        self.used().iter().any(|process| process.alive() && process.namespaces.mounts.number == mounts)
    }

    /// Whether a living process uses the semaphores of this namespace.
    pub fn uses_semaphores(&self, ipc: u32) -> bool {
        self.used().iter().any(|process| process.alive() && process.namespaces.ipc == ipc)
    }

    /// The namespace that the semaphores of the thread at this place are in.
    pub fn semaphores_of(&self, place: usize) -> u32 {
        self.used().get(place).map_or(0, |thread| thread.namespaces.ipc)
    }

    /// How many threads wait for such a semaphore.
    pub fn count_waiting(&self, is_wanted: impl Fn(&Wish) -> bool) -> usize {
        self.used().iter().filter(|thread| {
            matches!((thread.state, thread.awaited), (State::Retry(..), Awaited::Semaphore(wish)) if is_wanted(&wish))
        }).count()
    }

    /// Whether another process still uses this memory.
    pub fn memory_in_use(&self, root: u64) -> bool {
        let own = self.current().pid;
        self.used().iter().any(|process| process.alive() && process.pid != own && process.root == root)
    }

    /// Let another process share the directories of the running one.
    pub fn share_view(&mut self, pid: u32) {
        let view = self.current().view;
        for process in self.used_mut().iter_mut().filter(|process| process.pid == pid) {
            process.view = view;
        }
    }

    /// The running process shares its directories with no other any more.
    pub fn leave_view(&mut self) {
        // No process has had this number before.
        self.created = self.created.wrapping_add(1);
        let (own, view) = (self.current().pid, self.created);
        for process in self.used_mut().iter_mut().filter(|process| process.pid == own) {
            process.view = view;
        }
    }

    /// The living threads of other processes that share the directories of the
    /// running one.
    pub fn sharers(&mut self) -> impl Iterator<Item = &mut Process> {
        let own = self.current();
        self.used_mut().iter_mut()
            .filter(move |process| process.alive() && process.pid != own.pid && process.view == own.view)
    }

    /// Whether the running process has other living threads.
    pub fn has_other_threads(&self) -> bool {
        let own = self.current().pid;
        self.parked().any(|process| process.pid == own)
    }

    /// Another thread of the running process for which this holds.
    pub fn find_other_thread(&self, holds: impl Fn(&Process) -> bool) -> Option<u32> {
        let own = self.current().pid;
        self.parked().find(|other| other.pid == own && holds(other)).map(|other| other.thread)
    }

    /// Whether this holds for the filter of some living thread.
    pub fn any_filter(&self, holds: impl Fn(u8) -> bool) -> bool {
        self.used().iter().any(|process| process.alive() && process.filter != 0 && holds(process.filter))
    }

    /// Stop a thread of another process, so that the running one can look into it. That
    /// finds out with `wait4`, as on Linux.
    pub fn attach(&mut self, thread: u32) -> Result<(), i64> {
        let own = self.current();
        let place = self.used().iter().position(|process| process.alive() && process.thread == thread).ok_or(ESRCH)?;
        let (spaces, Some(process)) = (&self.spaces, self.processes.get_mut(place)) else { return Err(ESRCH) };
        if process.pid == own.pid || process.pid == INIT || process.tracer != 0 {
            return Err(EPERM);
        }
        (process.tracer, process.held) = (own.pid, Held::News);
        let sender = Sender { pid: thread, ..Sender::child(process, STOPPED) }.shown_to(&own, process.space, spaces);
        if let Some(leader) = self.leader(&own).and_then(|place| self.processes.get_mut(place)) {
            leader.post(true, SIGCHLD, sender, &mut self.records);
        }
        self.sent = self.sent.wrapping_add(1);
        self.changes = self.changes.wrapping_add(1);
        Ok(())
    }

    /// The thread, if the running process has stopped it.
    pub fn stopped(&self, thread: u32) -> Result<Process, i64> {
        let own = self.current().pid;
        self.find_thread(thread)
            .filter(|process| process.tracer == own && process.held != Held::No && process.on == 0).ok_or(ESRCH)
    }

    /// Let a stopped thread go on, with this signal unless it is zero.
    pub fn detach(&mut self, thread: u32, signal: u32) -> Result<(), i64> {
        self.stopped(thread)?;
        for process in self.processes.iter_mut().filter(|process| process.alive() && process.thread == thread) {
            (process.tracer, process.held) = (0, Held::No);
            process.post(false, signal, Sender::KERNEL, &mut self.records);
        }
        self.sent = self.sent.wrapping_add(1);
        self.changes = self.changes.wrapping_add(1);
        Ok(())
    }

    /// Whether this thread has to stay where it is. Only `SIGKILL` changes that.
    fn is_held(&self, thread: &Process) -> bool {
        thread.held != Held::No && self.signals_for(thread) & 1 << (spaces::SIGKILL - 1) == 0
    }

    /// Whether the running thread has to give its processor to others now.
    pub fn must_go(&self) -> bool {
        let own = self.current();
        self.is_held(&own) || !self.may_run_here(&own)
    }

    /// Whether the thread at this place, which another processor runs, has to look at
    /// something in the kernel.
    pub fn is_wanted(&self, place: usize) -> bool {
        self.processes.get(place).is_some_and(|thread| {
            self.is_held(thread) || self.signals_for(thread) & !thread.blocked != 0
        })
    }

    /// Whether this processor can have the thread.
    fn may_run_here(&self, thread: &Process) -> bool {
        Self::may_run_on(self.processor, thread)
    }

    /// The end of the first process leads back to the loader, which only the first processor
    /// can do.
    pub fn may_run_on(processor: usize, thread: &Process) -> bool {
        if thread.pid == INIT {
            return processor == 0;
        }
        thread.excluded.checked_shr(processor as u32).unwrap_or(0) & 1 == 0
    }

    /// Which of the sleeping processors have to be called, both as bits: one for each thread
    /// that could go on, but not on the one that looks for work.
    pub fn needed(&self, asleep: u64, looking: usize, now: u64) -> u64 {
        let mut needed = 0;
        for thread in self.used().iter().filter(|thread| thread.excluded != 0) {
            let processors = asleep & !thread.excluded;
            if processors & needed == 0 && !Self::may_run_on(looking, thread)
                && thread.on == 0 && self.state_to_go_on(thread, now).is_some()
            {
                needed |= processors & processors.wrapping_neg();
            }
        }
        needed
    }

    /// The first of the threads that the running process has stopped and that `wait4`
    /// is about, whose stop it has not told yet, and whether there are any at all.
    fn stopped_for(&self, pid: u32, wanted: Selection) -> (Option<usize>, bool) {
        let mut any = false;
        let place = self.used().iter().position(|thread| {
            let is_wanted = match wanted {
                // Here a number is that of a thread.
                Selection::Pid(number) => thread.thread == number,
                _ => wanted.include(thread),
            };
            let is_mine = thread.alive() && thread.tracer == pid && is_wanted;
            any |= is_mine;
            is_mine && thread.held == Held::News && thread.on == 0
        });
        (place, any)
    }

    /// Set `expendable` of a process. Only `may_lower` allows less than before.
    pub fn set_expendable(&mut self, pid: u32, wanted: i16, may_lower: bool) -> Result<(), i64> {
        const EACCES: i64 = -13;
        let of_process = |process: &&mut Process| process.exists() && process.pid == pid;
        let [_, least] = self.used_mut().iter_mut().find(of_process).ok_or(ESRCH)?.expendable;
        if wanted < least && !may_lower {
            return Err(EACCES);
        }
        let least = if may_lower { wanted } else { least };
        self.used_mut().iter_mut().filter(of_process).for_each(|process| process.expendable = [wanted, least]);
        Ok(())
    }

    /// Give the filter of the running thread to the others of its process.
    pub fn share_filter(&mut self) {
        let own = self.current();
        for process in self.used_mut().iter_mut().filter(|process| process.alive() && process.pid == own.pid) {
            process.filter = own.filter;
            process.no_new_privs |= own.no_new_privs;
        }
    }

    /// End a thread of the running process other than the running one and
    /// return what it was, or `None` when there is no other.
    pub fn remove_other_thread(&mut self) -> Option<Process> {
        let own = self.current().pid;
        let current = self.current;
        let (_, process) = self.used_mut().iter_mut().enumerate()
            .find(|(index, process)| *index != current && process.alive() && process.pid == own)?;
        let removed = *process;
        if process.leads() {
            process.state = State::Ended(0);
        } else {
            *process = Process::NONE;
        }
        self.records.forget(removed.thread, false);
        Some(removed)
    }

    /// End the running thread; the others of its process go on.
    pub fn end_thread(&mut self, status: u32) {
        self.records.forget(self.current().thread, false);
        if let Some(process) = self.current_mut() {
            if process.leads() {
                process.state = State::Ended(status);
            } else {
                *process = Process::NONE;
            }
        }
        self.changes = self.changes.wrapping_add(1);
    }

    /// The status of the running process's leader, if that has already ended.
    pub fn leader_status(&self) -> Option<u32> {
        match self.find(self.current().pid)?.state {
            State::Ended(status) => Some(status),
            _ => None,
        }
    }

    /// The running thread, the only one left, takes the leader's place and
    /// number, because it starts a new program.
    pub fn lead_process(&mut self) {
        let own = self.current();
        if own.leads() {
            return;
        }
        let (mut shared, mut used, mut used_by_children) = (0, 0, 0);
        for process in self.used_mut() {
            if process.leads() && process.pid == own.pid {
                (shared, used, used_by_children) = (process.shared, process.used_by_all, process.used_by_children);
                *process = Process::NONE;
            }
        }
        if let Some(process) = self.current_mut() {
            process.thread = own.pid;
            process.shared = shared;
            process.used_by_all = used;
            process.used_by_children = used_by_children;
        }
        self.records.forget(own.pid, false);
        self.records.rename(own.thread, own.pid);
    }

    /// Remove a living thread, to clear the table when the first process has
    /// ended. Says also whether its memory and its process have other users.
    pub fn take_any(&mut self) -> Option<(Process, bool, bool)> {
        let slot = self.used_mut().iter_mut().find(|process| process.alive())?;
        let taken = core::mem::replace(slot, Process::NONE);
        let others = |same: fn(&Process, &Process) -> bool| {
            self.used().iter().any(|process| process.alive() && same(process, &taken))
        };
        Some((taken, others(|a, b| a.root == b.root), others(|a, b| a.pid == b.pid)))
    }

    /// Let all threads of the running process know what they have in common.
    pub fn publish(&mut self) {
        let own = self.current();
        for process in self.used_mut().iter_mut().filter(|process| process.exists()) {
            if process.pid == own.pid {
                (process.directory, process.top) = (own.directory, own.top);
                process.real_user = own.real_user;
                process.saved_user = own.saved_user;
                process.forgets_children = own.forgets_children;
                process.namespaces = own.namespaces;
            }
        }
    }

    /// End the running process, whose other threads are gone. Its children go
    /// to another one, see `new_parent`, and a parent that lent it memory continues.
    pub fn end_current(&mut self, status: u32) {
        let own = self.current();
        let ended = own.pid;
        self.return_memory();
        self.leave_zombie(status);
        self.records.forget(own.thread, false);
        self.records.forget(ended, true);
        self.end_space(&own);
        let parent = self.new_parent(&own);
        // Nobody looks into those that it has stopped any more.
        for thread in self.used_mut().iter_mut().filter(|thread| thread.tracer == ended) {
            (thread.tracer, thread.held) = (0, Held::No);
        }
        for index in 0..self.used {
            let Some(process) = self.processes.get_mut(index) else { continue };
            if process.exists() && process.parent == ended {
                process.parent = parent;
                process.exit_signal = SIGCHLD;
                let orphan = *process;
                self.tell_orphan(&orphan, &own);
                self.tell_parent(index);
            }
        }
        if let Some(leader) = self.used().iter().position(|process| process.leads() && process.pid == ended) {
            self.tell_parent(leader);
        }
        self.finish_spaces(&own);
        self.changes = self.changes.wrapping_add(1);
    }

    /// Send the signal that this thread wanted for the end of its parent.
    fn tell_orphan(&mut self, orphan: &Process, ended: &Process) {
        if orphan.parent_signal == 0 || !orphan.alive() {
            return;
        }
        let sender = Sender { code: 0, pid: ended.pid, uid: ended.real_user, status: 0, is_timer: false };
        let sender = sender.shown_to(orphan, ended.space, &self.spaces);
        if let Some(leader) = self.leader(orphan).and_then(|place| self.processes.get_mut(place)) {
            leader.post(true, orphan.parent_signal.into(), sender, &mut self.records);
        }
        self.sent = self.sent.wrapping_add(1);
    }

    /// Whether the running process takes the orphans among its descendants.
    pub fn take_orphans(&mut self, takes: bool) {
        let own = self.current().pid;
        self.used_mut().iter_mut().filter(|process| process.pid == own).for_each(|process| process.takes_orphans = takes);
    }

    /// Only the leader's entry of the running process remains, as a zombie.
    fn leave_zombie(&mut self, status: u32) {
        let own = self.current();
        if let Some(process) = self.current_mut() {
            *process = if own.leads() { own } else { Process::NONE };
        }
        for process in self.used_mut() {
            if process.leads() && process.pid == own.pid {
                process.state = State::Zombie(status);
                process.real_user = own.real_user;
            }
        }
    }

    /// If this process has ended, tell its parent. A parent that wants to know
    /// nothing about its children never sees it.
    fn tell_parent(&mut self, index: usize) {
        let Some(&child) = self.processes.get(index) else { return };
        let State::Zombie(status) = child.state else { return };
        if !self.has_ended(&child) {
            return;
        }
        let mut forget = child.parent == 0 && child.pid != INIT;
        self.sent = self.sent.wrapping_add(1);
        let spaces = &self.spaces;
        for parent in self.processes.iter_mut().filter(|process| process.leads_living()) {
            if parent.pid == child.parent {
                forget = parent.forgets_children && child.exit_signal == SIGCHLD;
                let sender = Sender::child(&child, status).shown_to(parent, child.space, spaces);
                parent.post(true, child.exit_signal, sender, &mut self.records);
            }
        }
        if let (true, Some(process)) = (forget, self.processes.get_mut(index)) {
            *process = Process::NONE;
        }
    }

    /// Send a signal, or only look for its receivers if it is zero. Everybody
    /// means neither the first process nor the caller, nor whom the caller does not see.
    pub fn send(
        &mut self, receivers: Selection, signal: u32, sender: Sender,
        allowed: impl Fn(&Process) -> bool,
    ) -> i64 {
        let Process { pid: caller, space, .. } = self.current();
        let one_thread = matches!(receivers, Selection::Thread(_));
        let mut result = ESRCH;
        for index in 0..self.used {
            let Some(process) = self.processes.get(index) else { break };
            if !(if one_thread { process.alive() } else { process.leads() }) {
                continue;
            }
            let excluded = receivers == Selection::Any && (process.pid == caller || !self.is_everybody(process));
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
            let (spaces, Some(process)) = (&self.spaces, self.processes.get_mut(index)) else { break };
            if spaces.protects(process, signal, space) {
                continue;
            }
            // Zero and less come from a program, except for timers.
            let sender = if sender.code <= 0 && !sender.is_timer { sender.shown_to(process, space, spaces) } else { sender };
            if (one_thread || process.leads_living()) && !process.post(!one_thread, signal, sender, &mut self.records) {
                result = EAGAIN;
            }
        }
        self.changes = self.changes.wrapping_add(1);
        self.sent = self.sent.wrapping_add(1);
        result
    }

    /// The signals that wait for this thread, blocked or not.
    fn signals_for(&self, thread: &Process) -> u64 {
        let leader = self.leader(thread).and_then(|place| self.processes.get(place));
        thread.own | leader.map_or(0, |leader| leader.shared)
    }

    /// The signals that wait for the running thread.
    pub fn pending_signals(&self) -> u64 {
        self.signals_for(&self.current())
    }

    /// Take a signal in `wanted` that waits for the running thread.
    pub fn take_signal(&mut self, wanted: u64) -> Option<(u32, Sender)> {
        let own = self.current();
        if let Some(taken) = self.processes.get_mut(self.current)?.take(false, wanted, &mut self.records) {
            return Some(taken);
        }
        let leader = self.leader(&own)?;
        self.processes.get_mut(leader)?.take(true, wanted, &mut self.records)
    }

    /// Wake up to `count` threads that wait for one of these bits of a futex.
    pub fn wake(&mut self, futex: Word, bits: u32, count: u32) -> u32 {
        let mut woken = 0;
        for step in 1..=self.used {
            let Some(index) = (self.current + step).checked_rem(self.used) else { break };
            let Some(process) = self.processes.get_mut(index).filter(|_| woken < count) else { break };
            let place = match process.state {
                State::Futex(at, wanted, _) if at == futex && wanted & bits != 0 => Some(0),
                State::Futexes(at, count, _) if futex.0 == 0 || futex.0 == process.root => {
                    // SAFETY: the state is that of a thread in the table.
                    unsafe { names(at, count) }.iter().position(|&name| name == short_name(futex))
                }
                _ => None,
            };
            if let Some(place) = place {
                process.state = State::Woken(place as u32);
                woken += 1;
            }
        }
        woken
    }

    /// Let up to `count` threads that wait for one futex wait for another.
    pub fn requeue(&mut self, from: Word, to: Word, count: u32) -> u32 {
        let mut moved = 0;
        for process in self.used_mut() {
            match process.state {
                State::Futex(at, bits, until) if at == from && moved < count => {
                    process.state = State::Futex(to, bits, until);
                    moved += 1;
                }
                State::Futexes(at, places, _) if from.0 == 0 || from.0 == process.root => {
                    // SAFETY: the state is that of a thread in the table.
                    for name in unsafe { names(at, places) } {
                        if *name == short_name(from) && moved < count {
                            *name = short_name(to);
                            moved += 1;
                        }
                    }
                }
                _ => {}
            }
        }
        moved
    }

    /// Note which blocks have arrived. Returns whether a thread waits to use one,
    /// and `None` if no thread needs the disk.
    pub fn note_arrivals(&mut self, is_reading: impl Fn(u64) -> bool) -> Option<bool> {
        let mut any = None;
        for process in self.used_mut() {
            if let State::Disk(block, is_call) = process.state {
                if !is_reading(block) {
                    process.state = State::Arrived(is_call);
                }
            }
            any = match process.state {
                State::Arrived(_) => Some(true),
                State::Disk(..) => any.or(Some(false)),
                _ => any,
            };
        }
        any
    }

    pub fn waits_for_disk(&self) -> bool {
        self.processes.iter().take(self.used).any(|process| matches!(process.state, State::Disk(..) | State::Arrived(_)))
    }

    /// What the call of the thread at this place waits for, if it has to be looked at:
    /// something has changed, and no signal and no time ends the wait anyway. Also
    /// whether a blocked signal is there, which a `signalfd` would tell.
    pub fn awaited(&self, place: usize, now: u64) -> Option<(Awaited, bool)> {
        let thread = self.used().get(place)?;
        let State::Retry(seen, until) = thread.state else { return None };
        let signals = self.signals_for(thread);
        (seen != self.changes && now < until && thread.awaited != Awaited::Anything
            && signals & !thread.blocked == 0).then_some((thread.awaited, signals != 0))
    }

    /// Whether `wait4` in the thread at this place has something to tell, or no child
    /// to wait for.
    pub fn has_news_of_children(&self, place: usize) -> bool {
        let pid = self.used().get(place).map_or(0, |thread| thread.pid);
        let (stopped, any) = self.stopped_for(pid, Selection::Any);
        if stopped.is_some() {
            return true;
        }
        let mut children = self.used().iter().filter(|child| child.leads() && child.parent == pid).peekable();
        !any && children.peek().is_none() || children.any(|child| self.has_ended(child))
    }

    /// Nothing that the thread at this place waits for has happened so far.
    pub fn keep_waiting(&mut self, place: usize) {
        let changes = self.changes;
        if let Some(State::Retry(seen, _)) = self.used_mut().get_mut(place).map(|thread| &mut thread.state) {
            *seen = changes;
        }
    }

    /// How many threads could run or wait for the disk, how many there are, and the
    /// newest number.
    pub fn numbers(&self) -> (u64, u64, u32) {
        let (mut busy, mut all) = (0, 0);
        for thread in self.used().iter().filter(|thread| thread.exists()) {
            all += 1;
            busy += u64::from(matches!(
                thread.state, State::Ready | State::Woken(_) | State::Arrived(_) | State::Disk(..)
            ));
        }
        (busy, all, self.last_pid)
    }

    pub fn places(&self) -> usize {
        self.used
    }

    /// The state in which this thread would go on now, or `None` if it waits or runs elsewhere.
    fn next_state(&self, thread: &Process, now: u64) -> Option<State> {
        let is_elsewhere = thread.on != 0 && usize::from(thread.on) != self.processor + 1;
        if is_elsewhere { None } else { self.state_to_go_on(thread, now) }
    }

    fn state_to_go_on(&self, thread: &Process, now: u64) -> Option<State> {
        if self.is_held(thread) {
            return None;
        }
        match thread.state {
            State::Ready | State::Woken(_) | State::Arrived(_) => Some(thread.state),
            State::Retry(seen, until) if seen != self.changes || now >= until => Some(thread.state),
            State::Sleeping(until, _) if now >= until => Some(State::Ready),
            State::Futex(_, _, until) | State::Futexes(_, _, until) | State::Lock(_, _, until) if now >= until => Some(thread.state),
            State::Sleeping(..) | State::Futex(..) | State::Futexes(..) | State::Lock(..) if self.signals_for(thread) & !thread.blocked != 0 => Some(thread.state),
            _ => None,
        }
    }

    /// What decides who runs: threads with the smallest order go first. For those
    /// without a real-time priority that is their time.
    fn order(&self, thread: &Process, now: u64) -> Order {
        if thread.priority() != 0 && self.real_time.is_left(now) {
            return Order::RealTime(core::cmp::Reverse(thread.priority()));
        }
        Order::Time(thread.time.max(self.level.saturating_sub(HEAD_START)))
    }

    /// The thread that should run next, the state it goes on in and its order, and whether
    /// there are others that can go on, if only elsewhere. The running one comes last among
    /// equals.
    fn next(&self, now: u64, others_only: bool) -> Option<(usize, State, Order, bool)> {
        let mut best: Option<(usize, State, Order)> = None;
        let mut has_others = false;
        for step in 1..=self.used - usize::from(others_only) {
            let Some(index) = (self.current + step).checked_rem(self.used) else { break };
            let Some(thread) = self.processes.get(index) else { continue };
            let Some(state) = self.next_state(thread, now) else { continue };
            if !self.may_run_here(thread) {
                has_others = true;
                continue;
            }
            let order = self.order(thread, now);
            has_others |= best.is_some();
            if best.is_none_or(|(_, _, least)| order < least) {
                best = Some((index, state, order));
            }
        }
        best.map(|(index, state, order)| (index, state, order, has_others))
    }

    /// The running thread has used this much processor time since it was chosen.
    pub fn charge(&mut self, ticks: u64, now: u64) {
        self.charge_at(self.current, ticks, now);
    }

    /// Another processor does not run the thread at this place any more, which it did for
    /// this long.
    pub fn stop(&mut self, place: usize, ticks: u64, now: u64) {
        self.charge_at(place, ticks, now);
        self.processes.get_mut(place).into_iter().for_each(|thread| thread.on = 0);
    }

    /// The running thread is saved, so that every processor can take it.
    pub fn park(&mut self) {
        let on = self.processor + 1;
        // Another processor may run it by now.
        let Some(thread) = self.current_mut().filter(|thread| usize::from(thread.on) == on) else { return };
        thread.on = 0;
        // Who has stopped it can look into it now.
        if self.current().held != Held::No {
            self.changes = self.changes.wrapping_add(1);
        }
    }

    /// The place of the running thread.
    pub fn place(&self) -> usize {
        self.current
    }

    /// The thread at this place, which a processor runs, is the one that uses the kernel now.
    pub fn take_over(&mut self, place: usize) {
        self.current = place;
    }

    fn charge_at(&mut self, place: usize, ticks: u64, now: u64) {
        let Some(thread) = self.processes.get_mut(place) else { return };
        let processor = usize::from(thread.on).checked_sub(1).unwrap_or(self.processor);
        self.busy.get_mut(processor).into_iter().for_each(|busy| *busy += ticks);
        let schedule = thread.schedule;
        thread.time = thread.time.saturating_add(schedule.weigh(ticks));
        thread.used += ticks;
        let own = *thread;
        if let Some(leader) = self.leader(&own).and_then(|place| self.processes.get_mut(place)) {
            leader.used_by_all += ticks;
        }
        if own.priority() != 0 {
            self.real_time.take(ticks, now);
        }
    }

    /// The processor time of the running thread and of its process, without
    /// the present turn.
    pub fn used_time(&self) -> (u64, u64) {
        let own = self.current();
        let leader = self.leader(&own).and_then(|place| self.processes.get(place));
        (own.used, leader.map_or(own.used, |leader| leader.used_by_all))
    }

    /// The processor time of a thread of the running process or of any process, without the
    /// present turn. Zero means the running one.
    pub fn time_used_by(&self, number: u32, is_thread: bool) -> Option<u64> {
        let own = self.current();
        if is_thread {
            let thread = if number == 0 { own } else { self.find_thread(number)? };
            return (thread.pid == own.pid).then_some(thread.used);
        }
        // As on Linux, a thread may name its process by its own number.
        let pid = if number == 0 || number == own.thread { own.pid } else { number };
        self.find(pid).map(|process| process.used_by_all)
    }

    /// The processor time of the running process's children that it has waited for.
    pub fn time_of_children(&self) -> u64 {
        let leader = self.leader(&self.current()).and_then(|place| self.processes.get(place));
        leader.map_or(0, |leader| leader.used_by_children)
    }

    /// The processor time of a child that has ended, with that of its own children.
    pub fn time_of_child(&self, pid: u32) -> u64 {
        self.find(pid).map_or(0, |child| child.used_by_all + child.used_by_children)
    }

    /// Whether another thread, which can go on, has a higher priority, or had used less
    /// time than the running one when that was chosen. So it has waited since then.
    pub fn has_one_before(&self, now: u64) -> bool {
        let running = self.current();
        let own = match self.order(&running, now) {
            Order::Time(_) => Order::Time(running.time),
            order => order,
        };
        self.next(now, true).is_some_and(|(_, _, order, _)| order < own)
    }

    /// Put the running thread behind another one that can go on (`sched_yield`).
    pub fn give_way(&mut self, now: u64) {
        if let (Some((_, _, Order::Time(least), _)), Some(thread)) = (self.next(now, true), self.current_mut()) {
            thread.time = thread.time.max(least);
        }
    }

    /// Choose the next thread and make it the running one: of those that can go on,
    /// the one with the highest real-time priority, or else the one that has used the least time. So one that mostly waits runs soon after
    /// what it waited for, and those that compute share the rest.
    /// Returns the state it was in, or `None` while nobody can run. After
    /// `Retry` it has to make its system call again, and after `Sleeping` it
    /// may have to go on sleeping. After `Futex`, `Futexes` and `Lock` nobody has woken it: its time
    /// is over or a signal has come.
    pub fn switch(&mut self, now: u64) -> Option<State> {
        let (index, state, order, more) = self.next(now, false)?;
        self.leaves_work = more;
        self.park();
        let on = self.processor as u8 + 1;
        let thread = self.processes.get_mut(index)?;
        thread.state = State::Ready;
        thread.on = on;
        self.current = index;
        if let Order::Time(time) = order {
            thread.time = time;
            self.level = self.level.max(time);
        }
        if let State::Lock(_, owner, _) = state {
            // It does not wait now.
            self.lend(owner);
        }
        Some(state)
    }

    /// Find an ended child, or a thread that the process has stopped: its number and
    /// status, or `None` if there are only others. `collect` removes the child from
    /// the table, or does not tell of the stop again.
    pub fn wait(&mut self, children: Selection, collect: bool) -> Result<Option<(u32, u32)>, i64> {
        let parent = self.current().pid;
        let (stopped, mut any) = self.stopped_for(parent, children);
        if let Some(thread) = stopped.and_then(|place| self.processes.get_mut(place)) {
            if collect {
                thread.held = Held::Told;
            }
            return Ok(Some((thread.thread, STOPPED)));
        }
        for index in 0..self.used {
            let Some(process) = self.processes.get(index) else { break };
            if !process.leads() || process.parent != parent || !children.include(process) {
                continue;
            }
            any = true;
            if let (State::Zombie(status), true) = (process.state, self.has_ended(process)) {
                let pid = process.pid;
                if collect {
                    let used = process.used_by_all + process.used_by_children;
                    let own = self.current();
                    if let Some(leader) = self.leader(&own).and_then(|place| self.processes.get_mut(place)) {
                        leader.used_by_children += used;
                    }
                    self.processes.get_mut(index).into_iter().for_each(|process| *process = Process::NONE);
                    self.let_parent_look(parent);
                }
                return Ok(Some((pid, status)));
            }
        }
        if any { Ok(None) } else { Err(ECHILD) }
    }

    /// A child of this process has gone or belongs to another group now, so perhaps
    /// another thread waits for one that it no longer has.
    fn let_parent_look(&mut self, parent: u32) {
        for thread in self.used_mut().iter_mut().filter(|thread| thread.pid == parent) {
            if thread.awaited == Awaited::Child {
                thread.awaited = Awaited::Anything;
            }
        }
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
        let joinable = group == target.pid || self.used().iter().any(|process| {
            process.exists() && process.group == group && process.session == target.session
        });
        let space = if group == target.pid { Some(target.space) } else {
            self.used().iter().find(|process| process.exists() && process.group == group).map(|process| process.group_space)
        };
        if target.session == target.pid || target.session != caller.session || !joinable {
            return EPERM;
        }
        for process in self.used_mut().iter_mut().filter(|process| process.exists()) {
            if process.pid == target.pid {
                process.group = group;
                process.group_space = space.unwrap_or(target.space);
            }
        }
        self.let_parent_look(target.parent);
        0
    }

    /// The session a process group belongs to.
    pub fn session_of_group(&self, group: u32) -> Option<u32> {
        self.used().iter().find(|process| process.exists() && process.group == group)
            .map(|process| process.session)
    }

    /// `setsid`: the caller leads a new session and a new group.
    pub fn new_session(&mut self) -> i64 {
        let pid = self.current().pid;
        if self.used().iter().any(|process| process.exists() && process.group == pid) {
            return EPERM;
        }
        for process in self.used_mut().iter_mut().filter(|process| process.pid == pid) {
            process.group = pid;
            process.session = pid;
            (process.group_space, process.session_space) = (process.space, process.space);
        }
        i64::from(pid)
    }
}

#[cfg(target_os = "none")]
pub mod kernel;
#[cfg(target_os = "none")]
pub mod threads;
pub mod processors;
pub mod fault;
pub mod signal_frame;
pub mod narrow_frame;
pub mod segments;
pub mod load;
pub mod inherit;
pub mod schedule;
mod signals;
pub mod spaces;

#[cfg(test)]
mod tests {
    use super::*;

    pub(super) fn table() -> Box<Table> {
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
    fn processes_share_directories_until_one_leaves() {
        let mut table = table();
        let sharers = |table: &mut Table| table.sharers().map(|process| process.pid).collect::<Vec<_>>();
        for _ in 0..3 {
            table.add_child(Process::NONE);
        }
        assert_eq!(sharers(&mut table), []);
        table.share_view(2);
        table.share_view(3);
        assert_eq!(sharers(&mut table), [2, 3]);
        run(&mut table, 2);
        assert_eq!(sharers(&mut table), [1, 3]);
        table.leave_view();
        assert_eq!(sharers(&mut table), []);
        assert_eq!(table.add_child(Process::NONE), Some(5));
        assert_eq!(sharers(&mut table), []);
        run(&mut table, 3);
        assert_eq!(sharers(&mut table), [1]);
    }

    #[test]
    fn a_process_that_still_names_another_keeps_its_number_in_use() {
        let mut table = table();
        // The directory of process 2 in `/proc` is the root of the first one.
        let row = crate::syscall::proc_files::child(crate::syscall::proc_files::TOP, b"1").unwrap();
        table.current_mut().unwrap().top = Place::System(row + (1 << 12)).word();
        assert_eq!(table.add_child(Process::NONE), Some(3));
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

    /// Let the threads run for so long until they wait or their turn ends, and
    /// return the order in which they ran.
    fn order(table: &mut Table, turns: usize, mut run: impl FnMut(&mut Table, u32) -> u64) -> Vec<u32> {
        (0..turns).map(|_| {
            assert!(table.switch(0).is_some());
            let thread = table.current().thread;
            let ticks = run(table, thread);
            table.charge(ticks, 0);
            thread
        }).collect()
    }

    #[test]
    fn a_process_has_used_the_time_of_all_its_threads() {
        let mut table = table();
        table.charge(5, 0);
        table.add_child(Process { pid: 1, ..Process::NONE });
        table.current = 1;
        table.charge(7, 0);
        assert_eq!(table.used_time(), (7, 12));
        let [first, second] = [0, 1].map(|place: usize| table.used()[place].thread);
        assert_eq!([first, second, 0].map(|thread| table.time_used_by(thread, true)), [Some(5), Some(7), Some(7)]);
        assert_eq!([first, second, 0].map(|pid| table.time_used_by(pid, false)), [Some(12); 3]);
        assert_eq!([true, false].map(|is_thread| table.time_used_by(99, is_thread)), [None; 2]);
        table.end_thread(0);
        table.current = 0;
        assert_eq!(table.used_time(), (5, 12));
        table.add_child(Process::NONE);
        table.current = 1;
        assert_eq!(table.used_time(), (0, 0));
        // A thread's own time is only for its process.
        assert_eq!([true, false].map(|is_thread| table.time_used_by(first, is_thread)), [None, Some(12)]);
        table.add_child(Process { pid: 3, ..Process::NONE });
        table.charge(3, 0);
        table.end_thread(0);
        table.current = 2;
        table.charge(4, 0);
        table.lead_process();
        assert_eq!(table.used_time(), (4, 7));
    }

    #[test]
    fn who_waits_for_a_child_gets_its_time_and_that_of_its_children() {
        let mut table = table();
        table.charge(1, 0);
        table.add_child(Process::NONE);
        table.current = 1;
        table.charge(20, 0);
        table.add_child(Process::NONE);
        table.current = 2;
        table.charge(300, 0);
        table.end_current(0);
        table.current = 1;
        assert_eq!((table.time_of_children(), table.time_of_child(3)), (0, 300));
        assert_eq!(table.wait(Selection::Any, false), Ok(Some((3, 0))));
        assert_eq!(table.time_of_children(), 0);
        assert_eq!(table.wait(Selection::Any, true), Ok(Some((3, 0))));
        assert_eq!((table.time_of_children(), table.used_time()), (300, (20, 20)));
        table.end_current(0);
        table.current = 0;
        assert_eq!(table.time_of_child(2), 320);
        assert_eq!(table.wait(Selection::Any, true), Ok(Some((2, 0))));
        assert_eq!((table.time_of_children(), table.used_time(), table.busy.iter().sum()), (320, (1, 1), 321));
    }

    /// This processor uses the kernel now, for the thread at this place.
    fn on(table: &mut Table, processor: usize, place: usize) {
        table.processor = processor;
        table.take_over(place);
    }

    #[test]
    fn two_processors_never_have_the_same_thread() {
        let mut table = table();
        for pid in 2..=3 {
            assert_eq!(table.add_child(Process::NONE), Some(pid));
        }
        // The second processor comes and finds a thread, which is not the first process.
        on(&mut table, 1, 0);
        assert_eq!((table.switch(0), table.current().pid), (Some(State::Ready), 2));
        // The first one gets the one that is left, then its own again.
        on(&mut table, 0, 0);
        assert_eq!((table.switch(0), table.current().pid), (Some(State::Ready), 3));
        assert_eq!((table.switch(0), table.current().pid), (Some(State::Ready), 1));
        // Alone, the second one keeps its thread until that waits.
        on(&mut table, 1, 1);
        table.processes[2].state = State::Sleeping(50, 0);
        assert_eq!((table.switch(0), table.current().pid), (Some(State::Ready), 2));
        table.processes[1].state = State::Sleeping(70, 0);
        assert_eq!(table.switch(0), None);
        table.park();
        assert_eq!((table.switch(50), table.current().pid), (Some(State::Ready), 3));
        // What it had can go on anywhere.
        on(&mut table, 0, 0);
        table.processes[0].state = State::Sleeping(90, 0);
        assert_eq!((table.switch(70), table.current().pid), (Some(State::Ready), 2));
        // A processor without a thread does not give up one of another processor.
        on(&mut table, 2, 1);
        table.park();
        assert_eq!((table.current().on, table.switch(70)), (1, None));
        // Its time counts for the processor that had it.
        on(&mut table, 2, 0);
        table.stop(2, 30, 80);
        assert_eq!((table.busy[1], table.busy[2], table.processes[2].on), (30, 0, 0));
    }

    #[test]
    fn a_thread_stays_away_from_excluded_processors() {
        let mut table = table();
        assert_eq!(table.add_child(Process::NONE), Some(2));
        table.exclude(2, 0b0011);
        table.exclude(1, 0b0001);
        assert!(!table.must_go(), "the first process stays on the first processor");
        assert_eq!(table.needed(0b1010, 0, 0), 0b1000, "the first processor cannot have it, nor the second");
        assert_eq!((table.needed(0b0010, 0, 0), table.needed(0b1010, 2, 0)), (0, 0));
        assert_eq!((table.switch(0), table.current().pid), (Some(State::Ready), 1));
        assert!(table.leaves_work, "another processor could have the second one");
        on(&mut table, 2, 0);
        assert_eq!((table.switch(0), table.current().pid), (Some(State::Ready), 2));
        assert!(!table.leaves_work);
        assert_eq!(table.needed(0b1010, 0, 0), 0, "it runs");
        let child = table.add_child(Process::NONE).and_then(|pid| table.find(pid)).unwrap();
        assert_eq!(child.excluded, 0b0011);
        table.exclude(2, 0b0100);
        assert!(table.must_go());
    }

    #[test]
    fn who_waited_for_the_disk_goes_first_until_it_had_as_much_time() {
        let mut table = table();
        for pid in 2..=4 {
            assert_eq!(table.add_child(Process::NONE), Some(pid));
        }
        const TURN: u64 = HEAD_START * 2;
        assert_eq!(order(&mut table, 8, |_, _| TURN), [2, 3, 4, 1, 2, 3, 4, 1]);
        table.used_mut()[2].state = State::Disk(70, true);
        assert!(table.waits_for_disk());
        assert_eq!(table.note_arrivals(|block| block == 70), Some(false));
        assert_eq!(order(&mut table, 3, |_, _| TURN), [2, 4, 1]);
        // Its data keeps arriving at once, and it computes for half a turn each time.
        assert_eq!(table.note_arrivals(|_| false), Some(true));
        assert!(table.has_one_before(0));
        let order = order(&mut table, 8, |table, thread| {
            if thread != 3 {
                return TURN;
            }
            table.current_mut().unwrap().state = State::Disk(71, false);
            assert_eq!(table.note_arrivals(|_| false), Some(true));
            TURN / 2
        });
        // Two halves in each round are as much as the others get.
        assert_eq!(order, [3, 3, 4, 1, 2, 3, 3, 4]);
        table.used_mut()[2].state = State::Ready;
        assert!(!table.waits_for_disk());
        assert_eq!(table.note_arrivals(|_| true), None);
    }

    #[test]
    fn who_mostly_waits_runs_as_soon_as_it_can() {
        let mut table = table();
        for pid in 2..=3 {
            assert_eq!(table.add_child(Process::NONE), Some(pid));
        }
        // The third one sleeps while the others compute for a long time.
        table.used_mut()[2].state = State::Sleeping(10, 0);
        order(&mut table, 100, |_, _| HEAD_START);
        assert!(!table.has_one_before(9));
        assert!(table.has_one_before(10));
        // It gets a head start, but not all the time that it did not use.
        assert_eq!(table.switch(10), Some(State::Ready));
        assert_eq!(table.current().pid, 3);
        table.charge(1, 10);
        let order = order(&mut table, 9, |_, _| HEAD_START);
        assert_eq!(order.iter().filter(|&&pid| pid == 3).count(), 4, "{order:?}");
        // Who gives way lets another one run, even if it used less.
        table.current_mut().unwrap().time = 0;
        let before = table.current().pid;
        table.give_way(10);
        table.switch(10);
        assert_ne!(table.current().pid, before);
    }

    #[test]
    fn a_waiting_call_is_repeated_only_when_its_files_are_ready() {
        let mut table = table();
        table.add_child(Process::NONE);
        let mut awaited = Awaited::NO_FILES;
        awaited.add(7, 1);
        let seen = table.changes;
        let waiter = &mut table.used_mut()[1];
        (waiter.state, waiter.awaited) = (State::Retry(seen, 100), awaited);
        assert_eq!(table.awaited(1, 0), None);
        table.changes += 1;
        assert_eq!(table.awaited(1, 0), Some((awaited, false)));
        assert!(matches!(awaited, Awaited::Files([(7, 1), (0, 0), ..])));
        table.keep_waiting(1);
        assert_eq!(table.awaited(1, 0), None);
        assert!(!table.has_one_before(0) && table.next(0, true).is_none());
        // Its time ends the wait, and so does a signal.
        assert!(table.next(100, true).is_some());
        assert_eq!(table.send(Selection::Pid(2), 10, Sender::KERNEL, |_| true), 0);
        assert_eq!(table.awaited(1, 0), None);
        assert!(table.next(0, true).is_some());
        // With too many files it has to look itself.
        (0..8).for_each(|file| awaited.add(8 + file, 1));
        table.used_mut()[1].blocked = !0;
        table.used_mut()[1].awaited = awaited;
        table.changes += 1;
        assert_eq!(awaited, Awaited::Anything);
        assert_eq!(table.awaited(1, 0), None);
        // A blocked signal only matters to who reads about signals.
        table.used_mut()[1].awaited = Awaited::Child;
        assert_eq!(table.awaited(1, 0), Some((Awaited::Child, true)));
    }

    #[test]
    fn a_parent_waits_until_a_child_ends_or_none_is_left() {
        let mut table = table();
        assert!(table.has_news_of_children(0));
        table.add_child(Process::NONE);
        table.add_child(Process { pid: 1, ..Process::NONE });
        assert!(!table.has_news_of_children(0));
        run(&mut table, 2);
        assert!(table.has_news_of_children(1));
        table.end_current(7);
        assert!(table.has_news_of_children(0));
        // Another thread waits for the same child, which this one collects.
        table.add_child(Process::NONE);
        run(&mut table, 1);
        let seen = table.changes;
        let waiter = &mut table.used_mut()[2];
        (waiter.state, waiter.awaited) = (State::Retry(seen, u64::MAX), Awaited::Child);
        table.changes += 1;
        assert_eq!(table.awaited(2, 0), Some((Awaited::Child, false)));
        assert_eq!(table.wait(Selection::Pid(2), true), Ok(Some((2, 7))));
        assert_eq!(table.awaited(2, 0), None);
        assert!(table.next_state(&table.used()[2], 0).is_some());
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
        // Numbers are not reused at once, and even then the process is another one.
        assert_eq!(table.add_child(Process::NONE), Some(3));
        assert_eq!(table.find(3).map(|process| process.serial), Some(2));
        table.last_pid = 1;
        assert_eq!(table.add_child(Process::NONE), Some(2));
        assert_eq!(table.find(2).map(|process| process.serial), Some(3));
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
        table.add_child(Process::NONE);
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
        table.current_mut().unwrap().root = 0x1000;
        table.add_child(Process { root: 0x1000, ..Process::NONE });
        table.current_mut().unwrap().state = State::Lent(2);
        table.switch(0);
        assert!(table.memory_in_use(0x1000));
        table.current_mut().unwrap().root = 0x2000;
        assert!(!table.memory_in_use(0x2000));
        table.return_memory();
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
        assert_eq!(table.take_signal(!(1 << 9)), Some((15, sender)));
        assert_eq!(table.take_signal(!(1 << 9)), None);
        assert_eq!(table.pending_signals(), 1 << 9);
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
        let pending = |pid| table.find(pid).unwrap().shared;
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
        assert_eq!(table.find(2).unwrap().shared, 0);
        run(&mut table, 2);
        // The first process also hears of the ended orphan it gets.
        table.end_current(0x300);
        run(&mut table, 1);
        assert!(matches!(table.take_signal(u64::MAX), Some((SIGCHLD, _))));
        table.current_mut().unwrap().forgets_children = true;
        assert_eq!(table.wait(Selection::Any, true), Ok(Some((2, 0x300))));
        assert_eq!(table.wait(Selection::Any, true), Ok(Some((3, 9))));
        table.add_child(Process { exit_signal: SIGCHLD, ..Process::NONE });
        run(&mut table, 4);
        table.end_current(0);
        run(&mut table, 1);
        assert_eq!(table.wait(Selection::Any, true), Err(ECHILD));
    }

    /// Processes 1 and 2, and thread 3 of process 2, which is running.
    fn threads() -> Box<Table> {
        let mut table = table();
        table.add_child(Process { exit_signal: SIGCHLD, ..Process::NONE });
        run(&mut table, 2);
        assert_eq!(table.add_child(Process { pid: 2, ..Process::NONE }), Some(3));
        while table.current().thread != 3 {
            table.switch(0);
        }
        table
    }

    #[test]
    fn a_thread_belongs_to_the_process_of_its_creator() {
        let mut table = threads();
        let thread = table.current();
        assert_eq!((thread.pid, thread.thread, thread.parent, thread.group), (2, 3, 1, 1));
        assert!(table.find(3).is_none() && table.has_other_threads());
        assert_eq!(table.find_thread(3).unwrap().pid, 2);
        // Its children are those of the process.
        assert_eq!(table.add_child(Process::NONE), Some(4));
        assert_eq!(table.find(4).unwrap().parent, 2);
        assert_eq!(table.set_group(0, 0), 0);
        assert!([2, 3].iter().all(|&thread| table.find_thread(thread).unwrap().group == 2));
    }

    #[test]
    fn a_program_can_only_become_more_expendable() {
        const EACCES: i64 = -13;
        let mut table = threads();
        assert_eq!(table.set_expendable(2, -1, false), Err(EACCES));
        table.set_expendable(2, 300, false).unwrap();
        // Back to where it was, for all threads and new children.
        table.set_expendable(2, 200, false).unwrap();
        let child = table.add_child(Process::NONE).unwrap();
        for thread in [2, 3, child] {
            assert_eq!(table.find_thread(thread).unwrap().expendable, [200, 0]);
        }
        assert_eq!(table.find_thread(1).unwrap().expendable, [0, 0]);
        // Who has the right sets the least as well.
        table.set_expendable(2, -500, true).unwrap();
        table.set_expendable(2, 0, false).unwrap();
        table.set_expendable(2, -500, false).unwrap();
        assert_eq!(table.set_expendable(2, -501, false), Err(EACCES));
        assert_eq!(table.set_expendable(99, 0, true), Err(-3));
    }

    #[test]
    fn a_thread_can_be_stopped_by_another_process() {
        // Process 2 with threads 2 and 3, and process 4, which looks into it.
        let mut table = threads();
        table.processes.iter_mut().filter(|process| process.pid == 2).for_each(|process| process.parent = 1);
        run(&mut table, 1);
        let tracer = table.add_child(Process::NONE).unwrap();
        run(&mut table, tracer);
        assert_eq!(table.wait(Selection::Any, true), Err(ECHILD));
        assert_eq!((table.attach(99), table.attach(tracer), table.attach(1)), (Err(ESRCH), Err(EPERM), Err(EPERM)));
        assert_eq!(table.stopped(3).err(), Some(ESRCH));
        table.attach(3).unwrap();
        assert_eq!(table.attach(3), Err(EPERM));
        assert!(table.pending_signals() & 1 << (SIGCHLD - 1) != 0);
        // Its stop is told once, under its own number.
        assert_eq!(table.wait(Selection::Pid(2), true), Err(ECHILD));
        for collect in [false, true] {
            assert_eq!(table.wait(Selection::Pid(3), collect), Ok(Some((3, STOPPED))));
        }
        assert_eq!(table.wait(Selection::Any, true), Ok(None));
        let state = |table: &Table, thread| table.next_state(&table.find_thread(thread).unwrap(), 0);
        assert_eq!((state(&table, 2), state(&table, 3)), (Some(State::Ready), None));
        // Signals wait, except the one that nothing stops.
        table.send(Selection::Thread(3), 10, Sender::KERNEL, |_| true);
        assert_eq!(state(&table, 3), None);
        table.detach(3, 12).unwrap();
        assert_eq!((state(&table, 3), table.stopped(3).err()), (Some(State::Ready), Some(ESRCH)));
        assert_eq!(table.find_thread(3).unwrap().own, 1 << 9 | 1 << 11);
        table.attach(2).unwrap();
        table.send(Selection::Pid(2), 9, Sender::KERNEL, |_| true);
        assert_eq!(state(&table, 2), Some(State::Ready));
        // Who looks into others and ends lets them go on.
        table.end_current(0);
        assert_eq!(table.find_thread(2).map(|thread| (thread.tracer, thread.held)), Some((0, Held::No)));
    }

    #[test]
    fn filters_are_inherited_and_can_be_shared() {
        let mut table = threads();
        let running = table.current_mut().unwrap();
        (running.filter, running.no_new_privs) = (5, true);
        assert_eq!(table.add_child(Process { pid: 2, ..Process::NONE }), Some(4));
        assert_eq!(table.add_child(Process::NONE), Some(5));
        let filter = |table: &Table, thread| {
            let thread = table.find_thread(thread).unwrap();
            (thread.filter, thread.no_new_privs)
        };
        assert_eq!([2, 4, 5].map(|thread| filter(&table, thread)), [(0, false), (5, true), (5, true)]);
        assert_eq!(table.find_other_thread(|other| other.filter != 5), Some(2));
        table.share_filter();
        assert_eq!([1, 2].map(|thread| filter(&table, thread)), [(0, false), (5, true)]);
        assert!(table.any_filter(|filter| filter == 5) && !table.any_filter(|filter| filter == 0));
    }

    #[test]
    fn a_process_ends_with_its_last_thread() {
        let mut table = threads();
        run(&mut table, 1);
        while table.current().thread != 2 {
            table.switch(0);
        }
        table.end_thread(0x700);
        assert!(table.find_thread(2).is_none());
        run(&mut table, 1);
        assert_eq!(table.wait(Selection::Any, true), Ok(None));
        assert_eq!(table.send(Selection::Pid(2), 10, Sender::NONE, |_| true), 0);
        run(&mut table, 2);
        assert_eq!(table.current().thread, 3);
        assert_eq!(table.take_signal(u64::MAX), Some((10, Sender::NONE)));
        assert!(!table.has_other_threads());
        assert_eq!(table.leader_status(), Some(0x700));
        table.end_current(0x700);
        run(&mut table, 1);
        assert!(matches!(table.take_signal(u64::MAX), Some((SIGCHLD, _))));
        assert_eq!(table.wait(Selection::Any, true), Ok(Some((2, 0x700))));
        assert_eq!(table.wait(Selection::Any, true), Err(ECHILD));
    }

    #[test]
    fn a_thread_can_end_the_others_and_lead_the_process() {
        let mut table = threads();
        table.send(Selection::Pid(2), 12, Sender::NONE, |_| true);
        assert_eq!(table.remove_other_thread().unwrap().thread, 2);
        assert!(table.remove_other_thread().is_none());
        table.lead_process();
        assert_eq!((table.current().pid, table.current().thread), (2, 2));
        assert_eq!(table.pending_signals(), 1 << 11);
        assert_eq!(table.processes.iter().filter(|process| process.exists()).count(), 2);
    }

    #[test]
    fn signals_go_to_one_thread_or_to_any_that_does_not_block_them() {
        let mut table = threads();
        assert_eq!(table.send(Selection::Thread(2), 10, Sender::NONE, |_| true), 0);
        assert_eq!(table.pending_signals(), 0);
        table.send(Selection::Pid(2), 12, Sender::NONE, |_| true);
        assert_eq!(table.pending_signals(), 1 << 11);
        table.current_mut().unwrap().blocked = 1 << 11;
        table.current_mut().unwrap().state = State::Sleeping(50, 0);
        run(&mut table, 1);
        table.current_mut().unwrap().state = State::Sleeping(50, 0);
        assert_eq!(table.switch(0), Some(State::Ready));
        assert_eq!(table.current().thread, 2);
        assert_eq!(table.take_signal(!0), Some((10, Sender::NONE)));
        assert_eq!(table.take_signal(!0), Some((12, Sender::NONE)));
        assert_eq!(table.send(Selection::Thread(9), 10, Sender::NONE, |_| true), ESRCH);
    }

    #[test]
    fn a_futex_wakes_as_many_as_asked_and_moves_the_rest() {
        let mut table = table();
        for _ in 0..3 {
            table.add_child(Process::NONE);
        }
        for process in table.processes.iter_mut().filter(|process| process.exists() && process.pid != 1) {
            process.state = State::Futex((0, 0x40), if process.pid == 4 { 2 } else { 1 }, 90);
        }
        assert_eq!(table.wake((0, 0x44), !0, 9), 0);
        assert_eq!(table.wake((0, 0x40), !0, 0), 0);
        assert_eq!(table.wake((0, 0x40), 1, 1), 1);
        assert_eq!(table.find(2).unwrap().state, State::Woken(0));
        assert_eq!(table.requeue((0, 0x40), (0, 0x80), 9), 2);
        assert_eq!(table.wake((0, 0x40), !0, 9), 0);
        assert_eq!(table.wake((0, 0x80), 2, 9), 1);
        // The one left gives up when its time is over.
        table.current_mut().unwrap().state = State::Sleeping(200, 0);
        for pid in [2, 4] {
            assert_eq!(table.switch(0), Some(State::Woken(0)));
            assert_eq!(table.current().pid, pid);
            table.current_mut().unwrap().state = State::Sleeping(200, 0);
        }
        assert_eq!(table.switch(89), None);
        assert_eq!(table.switch(90), Some(State::Futex((0, 0x80), 1, 90)));
        assert_eq!(table.current().pid, 3);
    }

    #[test]
    fn a_thread_can_wait_for_many_futexes() {
        const ROOT: u64 = 0x5000;
        const FAR: u64 = 0x7fff_ffff_fffc;
        let mut table = table();
        let words = [(ROOT, 0x40), (0, 0x40), (ROOT, FAR), (ROOT, 0x40)];
        let mut names = words.map(short_name);
        table.add_child(Process::NONE);
        let state = State::Futexes(names.as_mut_ptr() as u64, 4, 90);
        let mut wait = |table: &mut Table| {
            let thread = table.processes.iter_mut().find(|process| process.pid == 2).unwrap();
            (thread.state, thread.root) = (state, ROOT);
        };
        for (word, place) in [(words[0], 0), (words[1], 1), (words[2], 2)] {
            wait(&mut table);
            // The same address in other memory is another futex.
            assert_eq!(table.wake((ROOT + 0x1000, word.1), !0, 9), 0);
            assert_eq!(table.wake((word.0, word.1 + 4), !0, 9), 0);
            assert_eq!(table.wake(word, 1, 9), 1);
            assert_eq!(table.find(2).unwrap().state, State::Woken(place));
        }
        wait(&mut table);
        assert_eq!(table.requeue((ROOT, 0x40), (ROOT, 0x80), 1), 1);
        assert_eq!(table.requeue((ROOT, 0x40), (0, FAR), 9), 1);
        assert_eq!(table.wake((ROOT, 0x40), !0, 9), 0);
        assert_eq!(table.wake((0, FAR), !0, 9), 1);
        assert_eq!(table.find(2).unwrap().state, State::Woken(3));
        wait(&mut table);
        table.current_mut().unwrap().state = State::Sleeping(200, 0);
        assert_eq!(table.switch(89), None);
        assert_eq!(table.switch(90), Some(state));
    }

    #[test]
    fn clearing_the_table_tells_who_was_the_last_user() {
        let mut table = threads();
        table.processes.iter_mut().for_each(|process| process.root = u64::from(process.pid));
        let taken: Vec<_> = core::iter::from_fn(|| table.take_any())
            .map(|(process, memory, others)| (process.thread, memory, others)).collect();
        assert_eq!(taken, [(1, false, false), (2, true, true), (3, false, false)]);
    }
}
