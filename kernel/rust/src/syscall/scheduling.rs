//! The calls that tell and change how a thread runs, for any thread. The rules are in
//! `process/schedule.rs`.

use super::nr;
use super::plan_query::{kernel_user_range_readable, kernel_user_range_writable};
use super::{credentials, IrqFrame};
use crate::process::schedule::{Caller, Schedule, BATCH, FIFO, IDLE, OTHER, ROUND_ROBIN};
use crate::process::{Process, Table};

const ESRCH: i64 = -3;
const EFAULT: i64 = -14;
const EINVAL: i64 = -22;
const CAP_SYS_NICE: u32 = 23;
const RESET_ON_FORK: u32 = 0x4000_0000;
const RLIMIT_NICE: u64 = 13;
const RLIMIT_RTPRIO: u64 = 14;

#[cfg(target_os = "none")]
pub(super) use crate::process::kernel::table;

/// The tests have only the first process.
#[cfg(not(target_os = "none"))]
pub(super) fn table() -> &'static mut Table {
    static mut TABLE: Table = Table::EMPTY;
    // SAFETY: the tests make one system call at a time.
    let table = unsafe { &mut *address!(TABLE, *mut Table) };
    if table.places() == 0 {
        table.reset();
    }
    table
}

/// The processor time that the running thread and its process have used.
pub(super) fn used_time() -> (u64, u64) {
    #[cfg(target_os = "none")]
    return crate::process::kernel::used_time();
    #[cfg(not(target_os = "none"))]
    table().used_time()
}

/// The processor time of a thread of the process or of any process. Zero means the running one.
pub(super) fn time_used_by(number: u32, is_thread: bool) -> Option<u64> {
    let number = super::task_identity::known(number);
    #[cfg(target_os = "none")]
    return crate::process::kernel::time_used_by(number, is_thread);
    #[cfg(not(target_os = "none"))]
    table().time_used_by(number, is_thread).map(|(used, _)| used)
}

/// The processor time of the children that the process has waited for.
pub(super) fn time_of_children() -> u64 {
    #[cfg(target_os = "none")]
    return crate::process::kernel::time_of_children();
    #[cfg(not(target_os = "none"))]
    table().time_of_children()
}

pub(super) fn has(capability: u32) -> bool {
    credentials::current_effective_capabilities() & 1 << capability != 0
}

/// Who makes the present call. The table may still have the user from before a `setuid`.
fn caller(table: &mut Table) -> Caller {
    let [real, effective, _] = credentials::users();
    if let Some(process) = table.current_mut() {
        process.real_user = real;
    }
    Caller { user: effective, may_raise: has(CAP_SYS_NICE) }
}

/// `sched_setscheduler` and `sched_setparam`.
pub(super) fn set_scheduler(frame: &IrqFrame) -> i64 {
    let (thread, is_whole) = (frame.rdi as i32, frame.rax == nr::SCHED_SETSCHEDULER);
    let (wanted, parameter) = if is_whole { (Some(frame.rsi as u32), frame.rdx) } else { (None, frame.rsi) };
    if wanted.is_some_and(|policy| (policy as i32) < 0) || parameter == 0 || thread < 0 {
        return EINVAL;
    }
    if kernel_user_range_readable(parameter, 4) == 0 {
        return EFAULT;
    }
    // SAFETY: four readable bytes of the program.
    let priority = unsafe { (parameter as *const u32).read_unaligned() };
    let table = table();
    let Some(old) = table.schedule(thread as u32) else { return ESRCH };
    let (policy, resets) = match wanted {
        Some(policy) => (policy & !RESET_ON_FORK, policy & RESET_ON_FORK != 0),
        None => (old.policy.into(), old.resets),
    };
    let is_valid = match policy as u8 {
        FIFO | ROUND_ROBIN => (1..=99).contains(&priority),
        OTHER | BATCH | IDLE => priority == 0,
        _ => false,
    };
    if policy > u8::MAX.into() || !is_valid {
        return EINVAL;
    }
    let caller = caller(table);
    table.set_schedule(thread as u32, policy as u8, priority as u8, resets, caller)
}

/// `sched_getscheduler` and `sched_getparam`.
pub(super) fn get_scheduler(frame: &IrqFrame) -> i64 {
    let (thread, parameter) = (frame.rdi as i32, frame.rsi);
    let is_parameter = frame.rax == nr::SCHED_GETPARAM;
    if thread < 0 || is_parameter && parameter == 0 {
        return EINVAL;
    }
    let Some(Schedule { policy, priority, resets, .. }) = table().schedule(thread as u32) else { return ESRCH };
    if !is_parameter {
        return i64::from(policy) | if resets { RESET_ON_FORK.into() } else { 0 };
    }
    if kernel_user_range_writable(parameter, 4) == 0 {
        return EFAULT;
    }
    // SAFETY: four writable bytes of the program.
    unsafe { (parameter as *mut u32).write_unaligned(priority.into()) };
    0
}

/// `getpriority` and `setpriority`, for a thread, a group of processes or a user.
pub(super) fn priority(frame: &IrqFrame) -> i64 {
    let (which, who) = (frame.rdi, frame.rsi as u32);
    let table = table();
    let caller = caller(table);
    let own = table.current();
    let include = move |process: &Process| match which {
        0 => process.thread == if who == 0 { own.thread } else { who },
        1 => process.group == if who == 0 { own.group } else { who },
        _ => process.real_user == if who == 0 { own.real_user } else { who },
    };
    if which > 2 {
        EINVAL
    } else if frame.rax == nr::GETPRIORITY {
        table.nice(include).map_or(ESRCH, |nice| 20 - i64::from(nice))
    } else {
        table.set_nice((frame.rdx as i32).clamp(-20, 19) as i8, caller, include)
    }
}

/// A limit that can be changed: how far programs may raise priorities.
pub(super) fn limit(resource: u64) -> Option<[u64; 2]> {
    let limits = table().current().limits;
    match resource {
        RLIMIT_NICE => Some(limits.nice),
        RLIMIT_RTPRIO => Some(limits.priority),
        _ => None,
    }
}

/// Set such a limit for the running process.
pub(super) fn set_limit(resource: u64, new: [u64; 2]) {
    let table = table();
    let mut limits = table.current().limits;
    let old = if resource == RLIMIT_NICE { &mut limits.nice } else { &mut limits.priority };
    *old = new;
    table.set_limits(limits);
}
