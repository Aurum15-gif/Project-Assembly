//! The system calls of 32-bit programs, which they make with `int 0x80`. The numbers are
//! others, and so are the records in memory that contain addresses, times or sizes.
//!
//! Such a call becomes the one of 64-bit programs. Records are copied into the form of
//! those programs and back, in a part of the program's memory that it cannot address itself.
//! A call that has to wait is made again from the start, so nothing has to be kept.

mod layouts;
mod numbers;

use super::plan_query::{kernel_user_range_readable, kernel_user_range_writable};
use super::{dispatch, nr, IrqFrame};
use crate::cpu::user_descriptors::USER32_CS_SELECTOR;
#[cfg(target_os = "none")]
use crate::process::{kernel as process, segments};
#[cfg(target_os = "none")]
use crate::syscall::signal_state;
pub use layouts::signal_information;

const ENOSYS: i64 = -38;
const EFAULT: i64 = -14;
const EINVAL: i64 = -22;
const EOVERFLOW: i64 = -75;
const E2BIG: i64 = -7;

/// Where the copies are, above what a 32-bit program can address.
pub const COPIES: u64 = 0x7FFF_FFFE_0000;
pub const COPIES_END: u64 = COPIES + 0x1_0000;

/// Marks the address for the rest of a sleep whose seconds have 32 bits.
pub const NARROW_TIME: u64 = 1 << 63;

/// Whether these are the registers of 32-bit code.
pub fn is_narrow(frame: &IrqFrame) -> bool {
    frame.cs == u64::from(USER32_CS_SELECTOR)
}

/// The arguments in their order, as a 32-bit program passes them.
pub fn arguments(frame: &IrqFrame) -> [u64; 6] {
    [frame.rbx, frame.rcx, frame.rdx, frame.rsi, frame.rdi, frame.rbp].map(|register| register & 0xffff_ffff)
}

/// The registers of a program whose arguments `with_arguments` has moved. A new process
/// starts with them.
pub fn original(call: &IrqFrame) -> IrqFrame {
    IrqFrame { rsi: call.r10, rdi: call.r8, r8: 0, r9: 0, r10: 0, ..*call }
}

fn with_arguments(frame: &IrqFrame, number: u64, [a, b, c, d, e, f]: [u64; 6]) -> IrqFrame {
    IrqFrame { rax: number, rdi: a, rsi: b, rdx: c, r10: d, r8: e, r9: f, ..*frame }
}

/// The call `number` of `frame`, as 64-bit programs know it. Calls of sockets have one number
/// together.
pub fn wide_number(frame: &IrqFrame, number: u64) -> u64 {
    if !is_narrow(frame) {
        return number;
    }
    match (number as u32, frame.rbx as u32) {
        (SOCKET_CALL, 9 | 11) => nr::SENDTO,
        (SOCKET_CALL, 16) => nr::SENDMSG,
        (own, _) => numbers::wide(own).unwrap_or(u64::MAX),
    }
}

/// Where a sleeping call wants the time that is left when a signal ends it, or zero.
pub fn rest_of_sleep(frame: &IrqFrame, number: u64) -> u64 {
    if !is_narrow(frame) {
        return match number {
            nr::NANOSLEEP => frame.rsi,
            nr::CLOCK_NANOSLEEP if frame.rsi == 0 => frame.r10,
            _ => 0,
        };
    }
    let [_, second, _, rest, ..] = arguments(frame);
    match number {
        162 if second != 0 => second | NARROW_TIME,
        267 if second == 0 && rest != 0 => rest | NARROW_TIME,
        407 if second == 0 => rest,
        _ => 0,
    }
}

const SOCKET_CALL: u32 = 102;
/// The options of sockets whose times are shorter for these programs.
const TIME_TO_RECEIVE: u64 = 20;
const TIME_TO_SEND: u64 = 21;
/// Added to a command for System V objects by programs that know the new records.
const IPC_VERSION: u64 = 0x100;

fn read<T: Copy>(address: u64) -> Result<T, i64> {
    if kernel_user_range_readable(address, size_of::<T>() as u64) == 0 {
        return Err(EFAULT);
    }
    // SAFETY: just checked. All callers read integers and arrays of them.
    Ok(unsafe { (address as *const T).read_unaligned() })
}

fn write<T: Copy>(address: u64, value: T) -> Result<(), i64> {
    if kernel_user_range_writable(address, size_of::<T>() as u64) == 0 {
        return Err(EFAULT);
    }
    // SAFETY: as above.
    unsafe { (address as *mut T).write_unaligned(value) };
    Ok(())
}

/// A call in progress.
struct Call<'a> {
    frame: &'a mut IrqFrame,
    /// Where the next copy goes.
    free: u64,
    is_exit: bool,
}

/// What `make` returns instead of a result if the call is not complete.
const UNFINISHED: i64 = 0;

/// What the caller has to do with the numbers that a call brings back.
type Output = (u64, u64);

impl Call<'_> {
    /// Make a call of 64-bit programs. If it has to be made again or ends the program, this
    /// is an error, so that no records are copied back.
    fn make(&mut self, number: u64, arguments: [u64; 6]) -> Result<i64, i64> {
        let mut call = with_arguments(self.frame, number, arguments);
        if dispatch::kernel_user_dispatch(&mut call) == dispatch::EXIT {
            self.frame.rdi = call.rdi;
            self.is_exit = true;
            return Err(UNFINISHED);
        }
        #[cfg(target_os = "none")]
        if process::is_waiting() {
            return Err(call.rax as i64);
        }
        match call.rax as i64 {
            error @ -4095..0 => Err(error),
            result => {
                if matches!(number, nr::EXECVE | nr::EXECVEAT) {
                    // These are the first registers of another program.
                    *self.frame = call;
                }
                Ok(result)
            }
        }
    }

    /// Room for a copy of this many bytes.
    fn room(&mut self, bytes: u64) -> Result<u64, i64> {
        let start = self.free;
        let end = start.checked_add(bytes).filter(|&end| end <= COPIES_END).ok_or(E2BIG)?;
        if kernel_user_range_writable(start, bytes) == 0 {
            return Err(EFAULT);
        }
        self.free = (end + 15) & !15;
        Ok(start)
    }

    fn copy<T: Copy>(&mut self, value: T) -> Result<u64, i64> {
        let place = self.room(size_of::<T>() as u64)?;
        write(place, value)?;
        Ok(place)
    }

    /// Copy signed numbers, which become longer.
    fn numbers<const N: usize>(&mut self, address: u64) -> Result<u64, i64> {
        if address == 0 {
            return Ok(0);
        }
        let numbers: [u32; N] = read(address)?;
        self.copy(numbers.map(|number| number as i32 as u64))
    }

    /// Copy times that already have 64 bits. The upper half of the nanoseconds means nothing.
    fn times<const N: usize>(&mut self, address: u64) -> Result<u64, i64> {
        if address == 0 {
            return Ok(0);
        }
        let times: [[u64; 2]; N] = read(address)?;
        self.copy(times.map(|[seconds, rest]| [seconds, rest & 0xffff_ffff]))
    }

    /// Copy addresses or sizes.
    fn words<const N: usize>(&mut self, address: u64) -> Result<u64, i64> {
        if address == 0 {
            return Ok(0);
        }
        let words: [u32; N] = read(address)?;
        self.copy(words.map(u64::from))
    }

    /// Room for numbers that the call brings back, unless the program wants none.
    fn output<const N: usize>(&mut self, address: u64) -> Result<Output, i64> {
        Ok((if address == 0 { 0 } else { self.room(8 * N as u64)? }, address))
    }

    fn give<const N: usize>(&self, (place, address): Output) -> Result<(), i64> {
        if address == 0 {
            return Ok(());
        }
        write(address, read::<[u64; N]>(place)?.map(|word| word as u32))
    }

    /// Copy the list of buffers for `readv` and similar calls.
    fn buffers(&mut self, list: u64, count: u64) -> Result<u64, i64> {
        const MOST: u64 = 1024;
        if count > MOST {
            return Err(EINVAL);
        }
        if kernel_user_range_readable(list, count * 8) == 0 {
            return Err(EFAULT);
        }
        let place = self.room(count * 16)?;
        for index in 0..count {
            // SAFETY: both ranges were checked.
            unsafe {
                let buffer = ((list + index * 8) as *const [u32; 2]).read_unaligned();
                ((place + index * 16) as *mut [u64; 2]).write_unaligned(buffer.map(u64::from));
            }
        }
        Ok(place)
    }

    /// A call whose result is a record.
    fn describe<const N: usize>(&mut self, number: u64, first: u64, rest: [u64; 2], at: u64) -> Result<[u64; N], i64> {
        let place = self.room(8 * N as u64)?;
        let arguments = match at {
            0 => [place, 0, 0, 0, 0, 0],
            1 => [first, place, rest[0], rest[1], 0, 0],
            _ => [first, rest[0], place, rest[1], 0, 0],
        };
        self.make(number, arguments)?;
        read(place)
    }

    /// Copy what a `msghdr` describes. For a message to send this includes the control messages.
    fn message(&mut self, message: u64, sends: bool) -> Result<u64, i64> {
        let [name, name_length, list, count, control, length, flags]: [u32; 7] = read(message)?;
        let list = self.buffers(list.into(), count.into())?;
        let (mut place, mut room) = (0, 0);
        if control != 0 && length != 0 {
            place = self.room(layouts::control_room(length as usize) as u64 * if sends { 2 } else { 1 })?;
            room = if sends { 2 * u64::from(length) } else { layouts::control_room(length as usize) as u64 };
        }
        if sends && room != 0 {
            let (from, to) = (part(control.into(), length.into())?, part_to_change(place, room)?);
            room = layouts::control_to_wide(from, to).ok_or(EINVAL)? as u64;
        }
        self.copy([name.into(), name_length.into(), list, count.into(), place, room, flags.into()])
    }

    fn receive(&mut self, socket: u64, message: u64, flags: u64) -> Result<i64, i64> {
        const TRUNCATED: u32 = 8;
        let copy = self.message(message, false)?;
        let result = self.make(nr::RECVMSG, [socket, copy, flags, 0, 0, 0])?;
        let [_, name_length, _, _, place, used, mut told]: [u64; 7] = read(copy)?;
        let [_, _, _, _, control, room, _]: [u32; 7] = read(message)?;
        let mut length = 0;
        if place != 0 {
            let from = part(place, used)?;
            let (end, lost) = layouts::control_to_narrow(from, part_to_change(control.into(), room.into())?);
            length = end as u32;
            if let Some(files) = lost {
                told |= u64::from(TRUNCATED);
                self.close_files(from.get(files..).unwrap_or(&[]));
            }
        }
        write(message + 4, name_length as u32)?;
        write(message + 20, [length, told as u32])?;
        Ok(result)
    }

    /// Close files that a message brought and that the program will not hear of.
    fn close_files(&mut self, numbers: &[u8]) {
        for number in numbers.chunks_exact(4).filter_map(|number| number.try_into().ok()) {
            super::fd_close::close(u32::from_le_bytes(number).into());
        }
    }

    /// `sendmmsg`.
    fn send_many(&mut self, socket: u64, list: u64, count: u64, flags: u64) -> Result<i64, i64> {
        const MOST: u64 = 1024;
        const MESSAGE: u64 = 32;
        const COPY: u64 = 64;
        const SENT: u64 = 28;
        let count = count.min(MOST);
        let copies = self.room(count * COPY)?;
        let mut ready = 0;
        while ready < count {
            // What does not fit is sent the next time.
            match self.message(list + ready * MESSAGE, true).and_then(read::<[u64; 7]>) {
                Ok(message) => write(copies + ready * COPY, message)?,
                Err(error) if ready == 0 => return Err(error),
                Err(_) => break,
            }
            ready += 1;
        }
        let sent = self.make(nr::SENDMMSG, [socket, copies, ready, flags, 0, 0])?;
        for index in 0..sent as u64 {
            write(list + index * MESSAGE + SENT, read::<u32>(copies + index * COPY + 56)?)?;
        }
        Ok(sent)
    }

    /// `fcntl`, which has two forms of locks.
    fn control_file(&mut self, file: u64, command: u64, argument: u64) -> Result<i64, i64> {
        const F_GETLK: u64 = 5;
        const F_OFD_GETLK: u64 = 36;
        match command {
            5..=7 => {
                let lock = self.copy(layouts::lock_from_old(read(argument)?))?;
                let result = self.make(nr::FCNTL, [file, command, lock, 0, 0, 0])?;
                if command == F_GETLK {
                    write(argument, layouts::old_lock(read(lock)?)?)?;
                }
                Ok(result)
            }
            12..=14 | 36..=38 => {
                let command = if command < F_OFD_GETLK { command - 7 } else { command };
                let lock = self.copy(layouts::lock_from_new(read(argument)?))?;
                let result = self.make(nr::FCNTL, [file, command, lock, 0, 0, 0])?;
                if matches!(command, F_GETLK | F_OFD_GETLK) {
                    write(argument, layouts::new_lock(read(lock)?))?;
                }
                Ok(result)
            }
            _ => self.make(nr::FCNTL, [file, command, argument, 0, 0, 0]),
        }
    }

    /// `futex` with a time of either form.
    fn futex(&mut self, [word, operation, value, time, other, bits]: [u64; 6], is_new: bool) -> Result<i64, i64> {
        const COMMAND: u64 = 0x7f;
        let time = match operation & COMMAND {
            0 | 6 | 9 | 11 | 13 if is_new => self.times::<1>(time)?,
            0 | 6 | 9 | 11 | 13 => self.numbers::<2>(time)?,
            _ => time,
        };
        self.make(nr::FUTEX, [word, operation, value, time, other, bits])
    }

    /// The program that a filter consists of: its length and its address.
    fn filter(&mut self, program: u64) -> Result<u64, i64> {
        self.words::<2>(program)
    }

    /// `rt_sigaction` and, with fewer signals, `sigaction`.
    #[cfg(target_os = "none")]
    fn action(&mut self, signal: u64, new: u64, old: u64, is_new: bool) -> Result<i64, i64> {
        let action = if new == 0 {
            0
        } else if is_new {
            let [handler, flags, restorer, low, high]: [u32; 5] = read(new)?;
            let mask = u64::from(high) << 32 | u64::from(low);
            self.copy([handler.into(), flags.into(), restorer.into(), mask])?
        } else {
            let [handler, mask, flags, restorer]: [u32; 4] = read(new)?;
            self.copy([handler, flags, restorer, mask].map(u64::from))?
        };
        let before = if old == 0 { 0 } else { self.room(32)? };
        self.make(nr::RT_SIGACTION, [signal, action, before, 8, 0, 0])?;
        if action != 0 {
            signal_state::expect_narrow_frame(signal);
        }
        if old != 0 {
            let [handler, flags, restorer, mask]: [u64; 4] = read(before)?;
            let words = [handler as u32, flags as u32, restorer as u32, mask as u32, (mask >> 32) as u32];
            if is_new {
                write(old, words)?;
            } else {
                let [handler, flags, restorer, mask, _] = words;
                write(old, [handler, mask, flags, restorer])?;
            }
        }
        Ok(0)
    }

    /// `sigprocmask`, which leaves the signals above 32 alone.
    fn mask(&mut self, how: u64, new: u64, old: u64) -> Result<i64, i64> {
        const REPLACE: u64 = 2;
        let before = self.room(8)?;
        self.make(nr::RT_SIGPROCMASK, [0, 0, before, 8, 0, 0])?;
        let blocked: u64 = read(before)?;
        if new != 0 {
            let kept = if how == REPLACE { blocked & !0xffff_ffff } else { 0 };
            let set = self.copy(kept | u64::from(read::<u32>(new)?))?;
            self.make(nr::RT_SIGPROCMASK, [how, set, 0, 8, 0, 0])?;
        }
        if old != 0 {
            write(old, blocked as u32)?;
        }
        Ok(0)
    }

    /// `select` and `pselect6`, whose time tells afterwards how much is left.
    fn select(&mut self, number: u64, [count, read_set, write_set, others, time, mask]: [u64; 6]) -> Result<i64, i64> {
        let left = self.numbers::<2>(time)?;
        let mask = if number == nr::PSELECT6 { self.words::<2>(mask)? } else { 0 };
        let result = self.make(number, [count, read_set, write_set, others, left, mask])?;
        self.give::<2>((left, time))?;
        Ok(result)
    }

    /// All calls of sockets, with their arguments in memory.
    fn socket_call(&mut self, call: u64, list: u64) -> Result<i64, i64> {
        let count = match call {
            1..=3 | 6 | 7 | 5 | 16 | 17 => 3,
            4 | 13 => 2,
            8..=10 | 18 | 20 => 4,
            14 | 15 => 5,
            11 | 12 => 6,
            _ => return Err(EINVAL),
        };
        let mut arguments = [0u64; 6];
        for (place, address) in arguments.iter_mut().take(count).zip((list..).step_by(4)) {
            *place = read::<u32>(address)?.into();
        }
        let number = match call {
            1 => 359,
            2 => 361,
            3 => 362,
            4 => 363,
            5 | 18 => 364,
            6 => 367,
            7 => 368,
            8 => 360,
            9 | 11 => 369,
            10 | 12 => 371,
            13 => 373,
            14 => 366,
            15 => 365,
            16 => 370,
            17 => 372,
            _ => 345,
        };
        self.run(number, arguments)
    }

    /// The calls of System V semaphores and memory, which have one number together.
    fn ipc_call(&mut self, [call, first, second, third, address, fifth]: [u64; 6]) -> Result<i64, i64> {
        match call & 0xffff {
            1 => self.make(nr::SEMOP, [first, address, second, 0, 0, 0]),
            2 => self.make(nr::SEMGET, [first, second, third, 0, 0, 0]),
            3 => {
                let value = read::<u32>(address)?.into();
                self.run(394, [first, second, third, value, 0, 0])
            }
            4 => {
                let time = self.numbers::<2>(fifth)?;
                self.make(nr::SEMTIMEDOP, [first, address, second, time, 0, 0])
            }
            21 => {
                let start = self.make(nr::SHMAT, [first, address, second, 0, 0, 0])?;
                write(third, start as u32)?;
                Ok(0)
            }
            22 => self.make(nr::SHMDT, [address, 0, 0, 0, 0, 0]),
            23 => self.make(nr::SHMGET, [first, second, third, 0, 0, 0]),
            24 => self.run(396, [first, second, address, 0, 0, 0]),
            _ => Err(ENOSYS),
        }
    }

    #[cfg(target_os = "none")]
    fn thread_area(&mut self, address: u64, sets: bool) -> Result<i64, i64> {
        let wanted: segments::Description = read(address)?;
        let mut own = segments::kernel::read();
        if sets {
            let number = own.describe(wanted)?;
            write(address, number)?;
            // A register that names this entry gets the new address.
            segments::kernel::write(&own);
        } else {
            write(address, own.described(wanted[0])?)?;
        }
        Ok(0)
    }

    /// Calls that need more than another number.
    fn run(&mut self, number: u32, arguments: [u64; 6]) -> Result<i64, i64> {
        let [a, b, c, d, e, f] = arguments;
        let signed = |argument: u64| argument as u32 as i32 as u64;
        let long = |low: u64, high: u64| high << 32 | low;
        let same = numbers::wide(number);
        let wide = same.unwrap_or(u64::MAX);
        match number {
            7 => self.run(114, [a, b, c, 0, 0, 0]),
            13 => {
                let time = self.make(wide, [0; 6])?;
                if a != 0 {
                    write(a, time as u32)?;
                }
                Ok(time)
            }
            19 => match self.make(wide, [a, signed(b), c, 0, 0, 0])? {
                place if place > i32::MAX.into() => Err(EOVERFLOW),
                place => Ok(place),
            },
            22 => self.make(nr::UMOUNT2, [a, 0, 0, 0, 0, 0]),
            30 => {
                let times = self.numbers::<2>(b)?;
                self.make(wide, [a, times, 0, 0, 0, 0])
            }
            43 => {
                let used = self.output::<4>(a)?;
                let now = self.make(wide, [used.0, 0, 0, 0, 0, 0])?;
                self.give::<4>(used)?;
                Ok(now)
            }
            55 | 221 => self.control_file(a, b, c),
            #[cfg(target_os = "none")]
            67 | 174 => self.action(a, b, c, number == 174),
            72 => {
                let mask = self.copy(c)?;
                self.make(wide, [mask, 8, 0, 0, 0, 0])
            }
            73 => {
                let pending = self.output::<1>(a)?;
                self.make(wide, [pending.0, 8, 0, 0, 0, 0])?;
                self.give::<1>(pending)?;
                Ok(0)
            }
            75 | 76 | 191 => {
                if number == 75 {
                    let limits = read::<[u32; 2]>(b)?;
                    let limits = self.copy(limits.map(|limit| if limit == u32::MAX { u64::MAX } else { limit.into() }))?;
                    return self.make(wide, [a, limits, 0, 0, 0, 0]);
                }
                let limits: [u64; 2] = self.describe(wide, a, [0; 2], 1)?;
                let most = if number == 76 { i32::MAX as u32 } else { u32::MAX };
                write(b, limits.map(|limit| u32::try_from(limit).unwrap_or(most).min(most)))?;
                Ok(0)
            }
            77 => {
                let usage = self.output::<18>(b)?;
                self.make(wide, [signed(a), usage.0, 0, 0, 0, 0])?;
                self.give::<18>(usage)?;
                Ok(0)
            }
            78 => {
                let time = self.output::<2>(a)?;
                self.make(wide, [time.0, b, 0, 0, 0, 0])?;
                self.give::<2>(time)?;
                Ok(0)
            }
            79 => {
                let time = self.numbers::<2>(a)?;
                self.make(wide, [time, b, 0, 0, 0, 0])
            }
            82 => {
                let [count, read_set, write_set, others, time]: [u32; 5] = read(a)?;
                self.select(wide, [count, read_set, write_set, others, time, 0].map(u64::from))
            }
            142 | 308 => self.select(wide, arguments),
            90 => self.make(wide, read::<[u32; 6]>(a)?.map(u64::from)),
            192 => self.make(wide, [a, b, c, d, e, f << 12]),
            92 | 93 => self.make(wide, [a, signed(b), 0, 0, 0, 0]),
            193 | 194 => self.make(wide, [a, long(b, c), 0, 0, 0, 0]),
            99 | 100 => {
                let system = self.describe(wide, a, [0; 2], 1)?;
                write(b, layouts::statfs(&system))?;
                Ok(0)
            }
            268 | 269 => {
                if b != size_of::<[u32; 21]>() as u64 {
                    return Err(EINVAL);
                }
                let system = self.describe(wide, a, [0; 2], 1)?;
                write(c, layouts::statfs64(&system))?;
                Ok(0)
            }
            SOCKET_CALL => self.socket_call(a, b),
            104 | 105 => {
                let (new, old) = if number == 104 { (self.numbers::<4>(b)?, c) } else { (0, b) };
                let old = self.output::<4>(old)?;
                let places = if number == 104 { [new, old.0] } else { [old.0, 0] };
                self.make(wide, [a, places[0], places[1], 0, 0, 0])?;
                self.give::<4>(old)?;
                Ok(0)
            }
            106..=108 | 195..=197 => {
                let file = self.describe(wide, a, [0; 2], 1)?;
                if number < 195 {
                    write(b, layouts::stat(&file)?)?;
                } else {
                    write(b, layouts::stat64(&file))?;
                }
                Ok(0)
            }
            300 => {
                let file = self.describe(wide, a, [b, d], 2)?;
                write(c, layouts::stat64(&file))?;
                Ok(0)
            }
            114 => {
                let usage = self.output::<18>(d)?;
                let process = self.make(wide, [signed(a), b, c, usage.0, 0, 0])?;
                if process != 0 {
                    self.give::<18>(usage)?;
                }
                Ok(process)
            }
            116 => {
                let system = self.describe(wide, 0, [0; 2], 0)?;
                write(a, layouts::system(&system))?;
                Ok(0)
            }
            117 => self.ipc_call(arguments),
            126 => self.mask(a, b, c),
            140 => {
                let place = self.make(wide, [a, long(c, b), e, 0, 0, 0])?;
                write(d, place)?;
                Ok(0)
            }
            145 | 146 => {
                let list = self.buffers(b, c)?;
                self.make(wide, [a, list, c, 0, 0, 0])
            }
            333 | 334 | 378 | 379 => {
                let list = self.buffers(b, c)?;
                let flags = if number < 378 { 0 } else { f };
                self.make(wide, [a, list, c, long(d, e), 0, flags])
            }
            347 | 348 => {
                let (own, others) = (self.buffers(b, c)?, self.buffers(d, e)?);
                self.make(wide, [a, own, c, others, e, f])
            }
            161 => {
                let time = self.output::<2>(b)?;
                self.make(wide, [a, time.0, 0, 0, 0, 0])?;
                self.give::<2>(time)?;
                Ok(0)
            }
            162 => {
                let time = self.numbers::<2>(a)?;
                self.make(wide, [time, 0, 0, 0, 0, 0])
            }
            172 => {
                const PR_SET_SECCOMP: u64 = 22;
                const WITH_FILTER: u64 = 2;
                let c = if a == PR_SET_SECCOMP && b == WITH_FILTER { self.filter(c)? } else { c };
                self.make(wide, [a, b, c, d, e, 0])
            }
            354 => {
                const SET_FILTER: u64 = 1;
                let program = if a == SET_FILTER { self.filter(c)? } else { c };
                self.make(wide, [a, b, program, 0, 0, 0])
            }
            177 | 421 => {
                let time = if number == 177 { self.numbers::<2>(c)? } else { self.times::<1>(c)? };
                let information = self.room(128)?;
                let signal = self.make(wide, [a, information, time, d, 0, 0])?;
                if b != 0 {
                    write(b, layouts::signal_information(&read(information)?))?;
                }
                Ok(signal)
            }
            178 | 335 => {
                let information = self.copy(layouts::wide_signal_information(&read(if number == 178 { c } else { d })?))?;
                let places = if number == 178 { [information, 0] } else { [c, information] };
                self.make(wide, [a, b, places[0], places[1], 0, 0])
            }
            180 | 181 => self.make(wide, [a, b, c, long(d, e), 0, 0]),
            186 => {
                let new = self.words::<3>(a)?;
                let old = self.output::<3>(b)?;
                self.make(wide, [new, old.0, 0, 0, 0, 0])?;
                self.give::<3>(old)?;
                Ok(0)
            }
            225 => self.make(wide, [a, long(b, c), d, 0, 0, 0]),
            250 => self.make(wide, [a, long(b, c), d, e, 0, 0]),
            272 => self.make(wide, [a, long(b, c), long(d, e), f, 0, 0]),
            314 => self.make(wide, [a, long(b, c), long(d, e), f, 0, 0]),
            324 => self.make(wide, [a, b, long(c, d), long(e, f), 0, 0]),
            240 | 422 => self.futex(arguments, number == 422),
            #[cfg(target_os = "none")]
            243 | 244 => self.thread_area(a, number == 243),
            264 => {
                let time = self.numbers::<2>(b)?;
                self.make(wide, [a, time, 0, 0, 0, 0])
            }
            404 => {
                let time = self.times::<1>(b)?;
                self.make(wide, [a, time, 0, 0, 0, 0])
            }
            265 | 266 => {
                let time = self.output::<2>(b)?;
                self.make(wide, [a, time.0, 0, 0, 0, 0])?;
                self.give::<2>(time)?;
                Ok(0)
            }
            267 | 407 => {
                let time = if number == 267 { self.numbers::<2>(c)? } else { self.times::<1>(c)? };
                self.make(wide, [a, b, time, 0, 0, 0])
            }
            271 => {
                let times = self.numbers::<4>(b)?;
                self.make(wide, [a, times, 0, 0, 0, 0])
            }
            299 | 320 | 412 => {
                let times = if number == 412 { self.times::<2>(c)? } else { self.numbers::<4>(c)? };
                self.make(wide, [a, b, times, d, 0, 0])
            }
            284 => {
                let information = if c == 0 { 0 } else { self.room(128)? };
                let usage = self.output::<18>(e)?;
                self.make(wide, [a, b, information, d, usage.0, 0])?;
                if c != 0 {
                    write(c, layouts::signal_information(&read(information)?))?;
                }
                self.give::<18>(usage)?;
                Ok(0)
            }
            309 | 414 => {
                let time = if number == 309 { self.numbers::<2>(c)? } else { self.times::<1>(c)? };
                let result = self.make(wide, [a, b, time, d, e, 0])?;
                if number == 309 {
                    self.give::<2>((time, c))?;
                } else if c != 0 {
                    write(c, read::<[u64; 2]>(time)?)?;
                }
                Ok(result)
            }
            413 => {
                let time = self.times::<1>(e)?;
                let mask = self.words::<2>(f)?;
                let result = self.make(wide, [a, b, c, d, time, mask])?;
                if e != 0 {
                    write(e, read::<[u64; 2]>(time)?)?;
                }
                Ok(result)
            }
            #[cfg(target_os = "none")]
            311 => super::robust_list::set_narrow(a, b),
            312 => {
                let head = self.output::<1>(b)?;
                let size = self.output::<1>(c)?;
                self.make(wide, [a, head.0, size.0, 0, 0, 0])?;
                self.give::<1>(head)?;
                write(c, NARROW_LIST_HEAD)?;
                Ok(0)
            }
            260 | 409 if c == 0 => self.make(wide, [a, b, 0, 0, 0, 0]),
            260 | 325 | 409 | 411 => {
                let new = if matches!(number, 260 | 325) { self.numbers::<4>(c)? } else { self.times::<2>(c)? };
                let old = if matches!(number, 260 | 325) { self.output::<4>(d)? } else { (d, 0) };
                self.make(wide, [a, b, new, old.0, 0, 0])?;
                self.give::<4>(old)?;
                Ok(0)
            }
            259 => {
                let mut event = 0;
                if b != 0 {
                    let [value, signal, kind, thread]: [u32; 4] = read(b)?;
                    event = self.copy([value, 0, signal, kind, thread, 0])?;
                }
                self.make(wide, [a, event, c, 0, 0, 0])
            }
            261 | 326 => {
                let left = self.output::<4>(b)?;
                self.make(wide, [a, left.0, 0, 0, 0, 0])?;
                self.give::<4>(left)?;
                Ok(0)
            }
            187 => {
                let offset = self.words::<1>(c)?;
                let result = self.make(wide, [a, b, offset, d, 0, 0]);
                // It moves on even when the call is made again.
                self.give::<1>((offset, c))?;
                result
            }
            345 => self.send_many(a, b, c, d),
            365 if b == 1 && matches!(c, TIME_TO_RECEIVE | TIME_TO_SEND) => {
                let room: u32 = read(e)?;
                if room < 8 {
                    return Err(EINVAL);
                }
                let time = self.output::<2>(d)?;
                let length = self.copy(16u32)?;
                self.make(wide, [a, b, c, time.0, length, 0])?;
                self.give::<2>(time)?;
                write(e, 8u32)?;
                Ok(0)
            }
            366 => {
                const SOCKET: u64 = 1;
                const FILTER: u64 = 26;
                let (value, length) = match c {
                    FILTER if b == SOCKET && e >= 8 => (self.filter(d)?, 16),
                    TIME_TO_RECEIVE | TIME_TO_SEND if b == SOCKET && e >= 8 => (self.numbers::<2>(d)?, 16),
                    _ => (d, e),
                };
                self.make(wide, [a, b, c, value, length, 0])
            }
            370 => {
                let message = self.message(b, true)?;
                self.make(wide, [a, message, c, 0, 0, 0])
            }
            372 => self.receive(a, b, c),
            394 => {
                // Records that nobody has asked for yet.
                match c & !IPC_VERSION {
                    1..=3 | 18..=20 => Err(EINVAL),
                    command => self.make(wide, [a, b, command, d, 0, 0]),
                }
            }
            396 => match b & !IPC_VERSION {
                1 => {
                    let segment = self.copy(layouts::owner_of_segment(&read(c)?))?;
                    self.make(wide, [a, 1, segment, 0, 0, 0])
                }
                2 => {
                    let segment = self.describe(wide, a, [2, 0], 2)?;
                    write(c, layouts::segment(&segment))?;
                    Ok(0)
                }
                command => self.make(wide, [a, command, c, 0, 0, 0]),
            },
            420 => {
                let time = self.times::<1>(d)?;
                self.make(wide, [a, b, c, time, 0, 0])
            }
            _ => same.map_or(Err(ENOSYS), |wide| self.make(wide, arguments)),
        }
    }
}

/// The size of the head of a list of robust futexes.
pub const NARROW_LIST_HEAD: u32 = 12;

/// Part of the program's memory.
fn part(address: u64, length: u64) -> Result<&'static [u8], i64> {
    if kernel_user_range_readable(address, length) == 0 {
        return Err(EFAULT);
    }
    // SAFETY: just checked. The program does not run while the call uses it.
    Ok(unsafe { core::slice::from_raw_parts(address as *const u8, length as usize) })
}

fn part_to_change(address: u64, length: u64) -> Result<&'static mut [u8], i64> {
    if kernel_user_range_writable(address, length) == 0 {
        return Err(EFAULT);
    }
    // SAFETY: as above. The callers use other memory besides.
    Ok(unsafe { core::slice::from_raw_parts_mut(address as *mut u8, length as usize) })
}

/// Make the call that a 32-bit program wants.
#[inline(never)]
pub fn make_call(frame: &mut IrqFrame) -> u32 {
    let number = frame.rax as u32;
    #[cfg(target_os = "none")]
    if matches!(number, 119 | 173) {
        if process::return_from_narrow_handler(frame, number == 173) {
            return dispatch::COMPLETED;
        }
        const SIGSEGV: u64 = 11;
        frame.rdi = 128 + SIGSEGV;
        return dispatch::EXIT;
    }
    let arguments = arguments(frame);
    let mut call = Call { frame, free: COPIES, is_exit: false };
    let result = call.run(number, arguments).unwrap_or_else(|error| error);
    if call.is_exit {
        return dispatch::EXIT;
    }
    call.frame.rax = result as u64 & 0xffff_ffff;
    dispatch::COMPLETED
}
