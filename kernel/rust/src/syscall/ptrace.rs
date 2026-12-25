//! `ptrace`, as far as programs use it to look into others: a crash reporter stops
//! the threads of a program, reads their registers and memory, and lets them go on.
//!
//! Only one thread runs at a time, so one that is stopped is simply not chosen. It
//! stays in its system call and does not notice. The other requests, with which a
//! debugger controls a program, do not exist.

use super::IrqFrame;
use crate::process::State;

#[cfg(target_os = "none")]
pub use kernel::ptrace;

/// What the kernel saves of a thread's floating-point registers for programs.
pub const FLOATING_POINT: usize = 512;

/// What a program knows as `user_regs_struct`.
pub type Registers = [u64; 27];

/// The registers of a thread that is stopped in this state. Linux tells programs the
/// number of the system call that the thread waits in, or -1.
pub fn registers(frame: &IrqFrame, state: State, bases: [u64; 2]) -> Registers {
    /// The result while the call may still have to be made again.
    const NOT_DONE: u64 = -512i64 as u64;
    let (result, call) = match state {
        State::Retry(..) | State::Futex(..) | State::Futexes(..) | State::Lock(..) | State::Disk(_, true) | State::Arrived(true) => (NOT_DONE, frame.rax),
        State::Woken(place) => (place.into(), frame.rax),
        _ => (frame.rax, u64::MAX),
    };
    [
        frame.r15, frame.r14, frame.r13, frame.r12, frame.rbp, frame.rbx, frame.r11, frame.r10, frame.r9, frame.r8,
        result, frame.rcx, frame.rdx, frame.rsi, frame.rdi, call, frame.rip, frame.cs, frame.rflags, frame.rsp,
        frame.ss, bases[0], bases[1], 0, 0, 0, 0,
    ]
}

#[cfg(target_os = "none")]
mod kernel {
    use super::super::{plan_query::{kernel_user_range_readable, kernel_user_range_writable}, proc_files};
    use super::*;
    use crate::mm::user_memory::kernel as memory;
    use crate::process::kernel as processes;

    const EPERM: i64 = -1;
    const EIO: i64 = -5;
    const EFAULT: i64 = -14;
    const EINVAL: i64 = -22;

    const PEEK_TEXT: u64 = 1;
    const PEEK_DATA: u64 = 2;
    const PEEK_USER: u64 = 3;
    const GET_REGISTERS: u64 = 12;
    const GET_FLOATING_POINT: u64 = 14;
    const ATTACH: u64 = 16;
    const DETACH: u64 = 17;
    const GET_SET: u64 = 0x4204;

    /// Copy the start of a value to the program.
    fn give<T: Copy>(value: &T, address: u64, room: usize) -> Result<i64, i64> {
        let length = room.min(size_of::<T>());
        if kernel_user_range_writable(address, length as u64) == 0 {
            return Err(EFAULT);
        }
        // SAFETY: the target was just checked. All callers pass integers and arrays
        // of them, and no more than all of the value is copied.
        unsafe { core::ptr::copy_nonoverlapping((&raw const *value).cast::<u8>(), address as *mut u8, length) };
        Ok(0)
    }

    /// `PTRACE_GETREGSET`: one kind of registers, as much of it as there is room.
    fn give_set(kind: u64, vector: u64, registers: &Registers, floating_point: &[u8; FLOATING_POINT]) -> Result<i64, i64> {
        if kernel_user_range_readable(vector, 16) == 0 || kernel_user_range_writable(vector, 16) == 0 {
            return Err(EFAULT);
        }
        // SAFETY: just checked; user memory may be unaligned.
        let [target, room] = unsafe { (vector as *const [u64; 2]).read_unaligned() };
        if room % 8 != 0 {
            return Err(EINVAL);
        }
        let room = usize::try_from(room).unwrap_or(usize::MAX);
        let length = match kind {
            1 => give(registers, target, room).map(|_| size_of::<Registers>())?,
            2 => give(floating_point, target, room).map(|_| FLOATING_POINT)?,
            _ => return Err(EINVAL),
        };
        give(&(length.min(room) as u64), vector + 8, 8)
    }

    pub fn ptrace(request: u64, thread: u64, address: u64, data: u64) -> i64 {
        run(request, thread as u32, address, data).unwrap_or_else(|error| error)
    }

    fn run(request: u64, thread: u32, address: u64, data: u64) -> Result<i64, i64> {
        // The program would wait for a debugger that never comes.
        if request == 0 {
            return Err(EIO);
        }
        if request == ATTACH {
            let process = processes::find_thread(thread).ok_or(crate::process::ESRCH)?;
            if process.pid == processes::running().pid {
                return Err(EPERM);
            }
            proc_files::may_look_into(thread).map_err(|_| EPERM)?;
            return processes::table().attach(thread).map(|()| 0);
        }
        let stopped = processes::table().stopped(thread)?;
        match request {
            DETACH if data > 64 => Err(EIO),
            DETACH => processes::table().detach(thread, data as u32).map(|()| 0),
            PEEK_TEXT | PEEK_DATA => {
                let mut word = [0; 8];
                if memory::read(stopped.root, address, &mut word) != word.len() {
                    return Err(EIO);
                }
                give(&word, data, 8)
            }
            PEEK_USER | GET_REGISTERS | GET_FLOATING_POINT | GET_SET => {
                let (frame, bases, floating_point) = processes::saved_registers(&stopped);
                let registers = registers(frame, stopped.state, [bases.fs, bases.gs]);
                match request {
                    PEEK_USER => {
                        let place = usize::try_from(address / 8).ok().filter(|_| address % 8 == 0);
                        give(place.and_then(|place| registers.get(place)).ok_or(EIO)?, data, 8)
                    }
                    GET_REGISTERS => give(&registers, data, usize::MAX),
                    GET_FLOATING_POINT => give(floating_point, data, usize::MAX),
                    _ => give_set(address, data, &registers, floating_point),
                }
            }
            _ => Err(EIO),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_thread_in_a_system_call_shows_which_one() {
        let frame = IrqFrame { rax: 202, rip: 5, rsp: 6, r15: 7, rdi: 8, ..IrqFrame::default() };
        let look = |state| {
            let registers = registers(&frame, state, [9, 10]);
            assert_eq!((registers[0], registers[14], registers[16], registers[19]), (7, 8, 5, 6));
            assert_eq!(registers[21..23], [9, 10]);
            (registers[10] as i64, registers[15] as i64)
        };
        assert_eq!(look(State::Ready), (202, -1));
        assert_eq!(look(State::Sleeping(1, 0)), (202, -1));
        assert_eq!(look(State::Disk(1, false)), (202, -1));
        assert_eq!(look(State::Retry(1, 0)), (-512, 202));
        assert_eq!(look(State::Disk(1, true)), (-512, 202));
        assert_eq!(look(State::Woken(3)), (3, 202));
    }
}
