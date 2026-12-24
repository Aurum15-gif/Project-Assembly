//! Current-task Linux PID, TID, parent, process-group and session identity reads.

use super::{nr, IrqFrame};

pub const PID_OFFSET: u32 = 0;
pub const TID_OFFSET: u32 = 4;
pub const PPID_OFFSET: u32 = 8;
pub const PGID_OFFSET: u32 = 12;
pub const SID_OFFSET: u32 = 16;

#[cfg(not(target_os = "none"))]
const ERRNO_EPERM: i64 = -1;
const ERRNO_ESRCH: i64 = -3;
const ERRNO_EINVAL: i64 = -22;

/// The five-word task record used by identity queries.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TaskIdentity {
    pub pid: u32,
    pub tid: u32,
    pub ppid: u32,
    pub pgid: u32,
    pub sid: u32,
}

const _: () = {
    use core::mem::{offset_of, size_of};
    assert!(size_of::<TaskIdentity>() == 20);
    assert!(offset_of!(TaskIdentity, pid) == PID_OFFSET as usize);
    assert!(offset_of!(TaskIdentity, tid) == TID_OFFSET as usize);
    assert!(offset_of!(TaskIdentity, ppid) == PPID_OFFSET as usize);
    assert!(offset_of!(TaskIdentity, pgid) == PGID_OFFSET as usize);
    assert!(offset_of!(TaskIdentity, sid) == SID_OFFSET as usize);
};

/// The only process outside the kernel, where these calls are tested.
#[cfg(not(target_os = "none"))]
static INIT: TaskIdentity = TaskIdentity {
    pid: 1,
    tid: 1,
    ppid: 0,
    pgid: 1,
    sid: 1,
};

#[cfg(not(target_os = "none"))]
pub(crate) fn current(field: u32, pid: u32) -> i64 {
    // SAFETY: INIT is an aligned immutable record with static lifetime.
    unsafe { kernel_user_task_identity_read(pid, field, 1, &INIT) }
}

#[cfg(not(target_os = "none"))]
pub(super) fn setpgid(pid: u32, pgid: i32) -> i64 {
    if pgid < 0 {
        ERRNO_EINVAL
    } else if pid != 0 && pid != INIT.pid {
        ERRNO_ESRCH
    } else {
        // A session leader cannot change its process group.
        ERRNO_EPERM
    }
}

#[cfg(target_os = "none")]
pub(super) use crate::process::kernel::{new_session as setsid, set_group as setpgid};

/// One identity word of the process `pid`, or of the caller if that is zero.
#[cfg(target_os = "none")]
pub(crate) fn current(field: u32, pid: u32) -> i64 {
    let Some(process) = crate::process::kernel::find(pid) else { return ERRNO_ESRCH };
    let record = TaskIdentity {
        pid: process.pid, tid: process.thread, ppid: process.parent,
        pgid: process.group, sid: process.session,
    };
    // SAFETY: the record is live and aligned.
    unsafe { kernel_user_task_identity_read(0, field, 0, &record) }
}

/// The caller's pid.
pub(super) fn own_pid() -> u64 {
    current(PID_OFFSET, 0) as u64
}

/// The caller's thread number.
pub(super) fn own_tid() -> u64 {
    current(TID_OFFSET, 0) as u64
}

/// The number that the program has for a process, thread, group or session, or zero
/// if it does not see that one.
pub(super) fn shown(number: u32) -> u32 {
    #[cfg(target_os = "none")]
    return crate::process::kernel::table().shown(number);
    #[cfg(not(target_os = "none"))]
    number
}

/// What the kernel calls something that the program names.
pub(super) fn known(number: u32) -> u32 {
    #[cfg(target_os = "none")]
    return crate::process::kernel::table().known(number);
    #[cfg(not(target_os = "none"))]
    number
}

/// Whether the program has other numbers for processes than the kernel.
pub(super) fn has_other_numbers() -> bool {
    #[cfg(target_os = "none")]
    return crate::process::kernel::own_space() != 0;
    #[cfg(not(target_os = "none"))]
    false
}

/// Replace the numbers of processes that a program gives to a system call. The result
/// is what the first two arguments were, if the call takes such numbers.
pub(super) fn replace_numbers(frame: &mut IrqFrame, known: impl Fn(u32) -> u32) -> Option<[u64; 2]> {
    let old = [frame.rdi, frame.rsi];
    // Negative ones stay, because calls refuse them or read them in their own way.
    let one = |word: u64| match known(word as u32) {
        same if same == word as u32 => word,
        number => number.into(),
    };
    // Below -1, this is a group.
    let one_or_group = |word: u64| match word as i32 {
        ..-1 => match known((word as i32).unsigned_abs()) {
            same if same == (word as i32).unsigned_abs() => word,
            number => -i64::from(number) as u64,
        },
        _ => one(word),
    };
    match frame.rax {
        nr::KILL | nr::WAIT4 => frame.rdi = one_or_group(frame.rdi),
        nr::TGKILL | nr::RT_TGSIGQUEUEINFO | nr::SETPGID | nr::KCMP => [frame.rdi, frame.rsi] = old.map(one),
        nr::PTRACE => frame.rsi = one(frame.rsi),
        nr::TKILL | nr::RT_SIGQUEUEINFO | nr::GETPGID | nr::GETSID | nr::PIDFD_OPEN | nr::PRLIMIT64 | nr::GET_ROBUST_LIST
        | nr::SCHED_SETSCHEDULER | nr::SCHED_GETSCHEDULER | nr::SCHED_SETPARAM | nr::SCHED_GETPARAM
        | nr::SCHED_SETAFFINITY | nr::SCHED_GETAFFINITY | nr::SCHED_RR_GET_INTERVAL | nr::MIGRATE_PAGES
        | nr::MOVE_PAGES | nr::PROCESS_VM_READV | nr::PROCESS_VM_WRITEV => frame.rdi = one(frame.rdi),
        // The kind of the number comes first: that of a process or a group.
        nr::GETPRIORITY | nr::SETPRIORITY if matches!(frame.rdi as u32, 0 | 1) => frame.rsi = one(frame.rsi),
        nr::WAITID | nr::IOPRIO_GET | nr::IOPRIO_SET if matches!(frame.rdi as u32, 1 | 2) => {
            frame.rsi = one(frame.rsi);
        }
        _ => return None,
    }
    Some(old)
}

/// Whether this call returns the number of a process that exists, or of its group.
pub(super) fn returns_number(call: u64) -> bool {
    matches!(
        call,
        nr::GETPID | nr::GETTID | nr::GETPPID | nr::GETPGRP | nr::GETPGID | nr::GETSID | nr::SETSID
            | nr::SET_TID_ADDRESS | nr::FORK | nr::VFORK | nr::CLONE
    )
}

/// Translate a pid argument for the calls that work only on the caller: they
/// know it as 0 and 1. The first process is out of reach for the others.
pub(super) fn caller_as_one(pid: u64) -> u64 {
    if pid as u32 == 0 {
        pid
    } else if pid == own_pid() || pid == own_tid() {
        1
    } else if pid == 1 {
        u64::from(u32::MAX >> 1)
    } else {
        pid
    }
}

#[cfg(not(target_os = "none"))]
pub(super) fn setsid() -> i64 {
    // The initial task already leads its process group.
    ERRNO_EPERM
}

/// Read one identity word, optionally requiring the supplied PID to match.
///
/// field_offset is one of the byte offsets in TaskIdentity. A zero
/// requested_pid means the current task, as in Linux getpgid/getsid.
///
/// # Safety
/// record must be null or point to a live, aligned TaskIdentity record that
/// remains readable for the duration of this call. A null pointer returns ESRCH.
pub unsafe extern "sysv64" fn kernel_user_task_identity_read(
    requested_pid: u32,
    field_offset: u32,
    validate_pid: u32,
    record: *const TaskIdentity,
) -> i64 {
    if record.is_null() {
        return ERRNO_ESRCH;
    }

    if validate_pid != 0 && requested_pid != 0 {
        // SAFETY: the caller supplied a live aligned record.
        let current_pid =
            unsafe { core::ptr::read_volatile(core::ptr::addr_of!((*record).pid)) };
        if requested_pid != current_pid {
            return ERRNO_ESRCH;
        }
    }

    // SAFETY: the same caller-owned record remains live for the duration of
    // this call; each selected field is a u32 within the 20-byte ABI record.
    let value = unsafe {
        match field_offset {
            PID_OFFSET => core::ptr::read_volatile(core::ptr::addr_of!((*record).pid)),
            TID_OFFSET => core::ptr::read_volatile(core::ptr::addr_of!((*record).tid)),
            PPID_OFFSET => core::ptr::read_volatile(core::ptr::addr_of!((*record).ppid)),
            PGID_OFFSET => core::ptr::read_volatile(core::ptr::addr_of!((*record).pgid)),
            SID_OFFSET => core::ptr::read_volatile(core::ptr::addr_of!((*record).sid)),
            _ => return ERRNO_EINVAL,
        }
    };
    i64::from(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read_identity(
        requested_pid: u32,
        field_offset: u32,
        validate_pid: u32,
        record: *const TaskIdentity,
    ) -> i64 {
        // SAFETY: tests pass a live local record or null; null is handled before dereference.
        unsafe { kernel_user_task_identity_read(requested_pid, field_offset, validate_pid, record) }
    }

    fn sample() -> TaskIdentity {
        TaskIdentity {
            pid: 41,
            tid: 42,
            ppid: 7,
            pgid: 41,
            sid: 41,
        }
    }

    #[test]
    fn replaces_only_numbers_of_processes() {
        let replaced = |rax, rdi: i64, rsi: i64| {
            let mut frame = IrqFrame { rax, rdi: rdi as u64, rsi: rsi as u64, ..IrqFrame::default() };
            let known = |number: u32| if (1..100).contains(&number) { number + 1000 } else { number };
            let old = replace_numbers(&mut frame, known);
            assert!(old.is_none_or(|old| old == [rdi as u64, rsi as u64]));
            (frame.rdi as i64, frame.rsi as i64)
        };
        assert_eq!(replaced(nr::KILL, 5, 9), (1005, 9));
        assert_eq!(replaced(nr::KILL, -1, 9), (-1, 9));
        assert_eq!(replaced(nr::WAIT4, -5, 9), (-1005, 9));
        assert_eq!(replaced(nr::KILL, i32::MIN.into(), 9), (i32::MIN.into(), 9));
        assert_eq!(replaced(nr::TGKILL, 5, 6), (1005, 1006));
        assert_eq!(replaced(nr::RT_TGSIGQUEUEINFO, 5, 6), (1005, 1006));
        assert_eq!(replaced(nr::RT_SIGQUEUEINFO, 5, 6), (1005, 6));
        assert_eq!(replaced(nr::PTRACE, 5, 6), (5, 1006));
        assert_eq!(replaced(nr::GETPGID, -5, 6), (-5, 6));
        assert_eq!(replaced(nr::SCHED_GETPARAM, 0, 6), (0, 6));
        assert_eq!(replaced(nr::SETPRIORITY, 0, 6), (0, 1006));
        assert_eq!(replaced(nr::SETPRIORITY, 2, 6), (2, 6));
        assert_eq!(replaced(nr::WAITID, 1, 6), (1, 1006));
        assert_eq!(replaced(nr::WAITID, 3, 6), (3, 6));
        assert_eq!(replaced(nr::DUP2, 5, 6), (5, 6));
    }

    #[test]
    fn reads_every_abi_field() {
        let identity = sample();
        let record = &identity as *const TaskIdentity;
        let fields = [
            (PID_OFFSET, 41),
            (TID_OFFSET, 42),
            (PPID_OFFSET, 7),
            (PGID_OFFSET, 41),
            (SID_OFFSET, 41),
        ];
        for (offset, expected) in fields {
            assert_eq!(read_identity(999, offset, 0, record), expected);
        }
    }

    #[test]
    fn validates_explicit_pid_and_accepts_current_task() {
        let identity = sample();
        let record = &identity as *const TaskIdentity;
        assert_eq!(
            read_identity(0, PGID_OFFSET, 1, record),
            41
        );
        assert_eq!(
            read_identity(41, SID_OFFSET, 1, record),
            41
        );
        assert_eq!(
            read_identity(99, PGID_OFFSET, 1, record),
            ERRNO_ESRCH
        );
    }

    #[test]
    fn rejects_invalid_field_offsets_and_null_records() {
        let identity = sample();
        let record = &identity as *const TaskIdentity;
        assert_eq!(
            read_identity(0, 20, 0, record),
            ERRNO_EINVAL
        );
        assert_eq!(
            read_identity(0, PID_OFFSET, 0, core::ptr::null()),
            ERRNO_ESRCH
        );
    }
}
