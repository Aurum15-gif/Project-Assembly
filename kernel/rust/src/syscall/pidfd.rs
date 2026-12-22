//! Linux pidfds: descriptors that stand for a process. They become readable
//! when it has ended, and never stand for a later process with its number.

use super::{event_files, fd_dup, fd_table, nr, signal_state::Delivery, IrqFrame};

const PIDFD_THREAD: u32 = 0x80;
const O_NONBLOCK: u32 = 0x800;
const O_CLOEXEC: u32 = 0x80000;
const LAST_SIGNAL: u32 = 64;

const EPERM: i64 = -1;
const ESRCH: i64 = -3;
const EBADF: i64 = -9;
const ECHILD: i64 = -10;
const EAGAIN: i64 = -11;
const EINVAL: i64 = -22;

/// A process: its number, and a second one that no other process ever has.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Handle {
    pid: u32,
    serial: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    Running,
    /// Its parent has not collected it yet.
    Ended,
    Gone,
}

impl Handle {
    #[cfg(target_os = "none")]
    fn find(pid: u32) -> Result<Self, i64> {
        use crate::process::kernel;
        match kernel::find(pid) {
            Some(process) => Ok(Self { pid, serial: process.serial }),
            // Threads other than the first one have no handles.
            None if kernel::find_thread(pid).is_some() => Err(EINVAL),
            None => Err(ESRCH),
        }
    }

    /// Outside the kernel only the caller exists.
    #[cfg(not(target_os = "none"))]
    fn find(pid: u32) -> Result<Self, i64> {
        if pid == 1 { Ok(Self { pid, serial: 0 }) } else { Err(ESRCH) }
    }

    #[cfg(target_os = "none")]
    fn stage(self) -> Stage {
        use crate::process::{kernel, State};
        match kernel::find(self.pid).filter(|process| process.serial == self.serial) {
            None => Stage::Gone,
            Some(process) if matches!(process.state, State::Zombie(_)) => Stage::Ended,
            Some(_) => Stage::Running,
        }
    }

    #[cfg(not(target_os = "none"))]
    fn stage(self) -> Stage {
        Stage::Running
    }

    pub(super) fn has_ended(self) -> bool {
        self.stage() != Stage::Running
    }

    fn of_descriptor(fd: u64) -> Result<(Self, u32), i64> {
        let state = fd_table::kernel_user_fd_state_impl(u64::from(fd as u32));
        event_files::process(state).map(|handle| (handle, state)).ok_or(EBADF)
    }
}

fn check_open(pid: i32, flags: u32) -> Result<u32, i64> {
    if pid <= 0 || flags & !(O_NONBLOCK | PIDFD_THREAD) != 0 { Err(EINVAL) } else { Ok(pid as u32) }
}

/// `pidfd_open(pid, flags)`. The descriptor is always close-on-exec.
#[cfg(not(test))]
pub(super) fn open(pid: u64, flags: u64) -> i64 {
    let flags = flags as u32;
    match check_open(pid as i32, flags).and_then(Handle::find) {
        Ok(handle) => event_files::open_process(handle, flags & O_NONBLOCK | O_CLOEXEC),
        Err(error) => error,
    }
}

/// `pidfd_getfd(pidfd, fd, flags)`, only for the caller's own descriptors.
pub(super) fn get_descriptor(pidfd: u64, fd: u64, flags: u64) -> i64 {
    if flags as u32 != 0 {
        return EINVAL;
    }
    match Handle::of_descriptor(pidfd) {
        Err(error) => error,
        Ok((handle, _)) if handle.has_ended() => ESRCH,
        Ok((handle, _)) if handle.pid != super::task_identity::own_pid() as u32 => EPERM,
        Ok(_) => fd_dup::fcntl_dupfd(fd, 0, true),
    }
}

/// `process_mrelease(pidfd, flags)`: the memory of an ended process is free
/// already, and that of any other one stays.
pub(super) fn release_memory(pidfd: u64, flags: u64) -> i64 {
    if flags as u32 != 0 {
        return EINVAL;
    }
    match Handle::of_descriptor(pidfd) {
        Err(error) => error,
        Ok((handle, _)) => if handle.has_ended() { ESRCH } else { EINVAL },
    }
}

/// `pidfd_send_signal(pidfd, signal, info, flags)`, without a `siginfo_t`.
pub(super) fn send_signal(frame: &IrqFrame) -> Delivery {
    let signal = frame.rsi as u32;
    if frame.r10 as u32 != 0 {
        return Delivery::Return(EINVAL);
    }
    match Handle::of_descriptor(frame.rdi) {
        Err(error) => Delivery::Return(error),
        Ok(_) if frame.rdx != 0 || signal > LAST_SIGNAL => Delivery::Return(EINVAL),
        Ok((handle, _)) if handle.stage() == Stage::Gone => Delivery::Return(ESRCH),
        Ok((handle, _)) => super::signal_state::send(&IrqFrame {
            rax: nr::KILL, rdi: u64::from(handle.pid), rsi: u64::from(signal), ..IrqFrame::default()
        }),
    }
}

/// The process that `waitid` with `P_PIDFD` is about. `waits` says that the
/// call would wait for its end.
pub(super) fn child(pidfd: u64, waits: bool) -> Result<u32, i64> {
    let (handle, state) = Handle::of_descriptor(pidfd)?;
    match handle.stage() {
        Stage::Gone => Err(ECHILD),
        Stage::Running if waits && event_files::is_nonblocking(state) => Err(EAGAIN),
        _ => Ok(handle.pid),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arguments_are_checked_before_the_process() {
        assert_eq!(check_open(7, 0), Ok(7));
        assert_eq!(check_open(7, O_NONBLOCK | PIDFD_THREAD), Ok(7));
        for (pid, flags) in [(0, 0), (-1, 0), (7, 1), (7, O_CLOEXEC)] {
            assert_eq!(check_open(pid, flags), Err(EINVAL));
        }
        assert_eq!(Handle::find(2), Err(ESRCH));
        let nowhere = u64::from(u32::MAX);
        assert_eq!((get_descriptor(nowhere, 0, 1), get_descriptor(nowhere, 0, 0)), (EINVAL, EBADF));
        assert_eq!((release_memory(nowhere, 1), release_memory(nowhere, 0)), (EINVAL, EBADF));
        assert_eq!(child(nowhere, true), Err(EBADF));
    }
}
