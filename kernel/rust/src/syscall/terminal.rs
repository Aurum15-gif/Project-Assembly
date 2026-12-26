//! The terminal on the serial port: line editing, echo, output conversion,
//! settings and the session it controls. It backs `/dev/ttyS0`, `/dev/tty`
//! and `/dev/console`.

use super::{fd_table, task_identity, IrqFrame};

const ERRNO_EPERM: i64 = -1;
const ERRNO_ESRCH: i64 = -3;
const ERRNO_EBADF: i64 = -9;
const ERRNO_EAGAIN: i64 = -11;
const ERRNO_EFAULT: i64 = -14;
const ERRNO_EINVAL: i64 = -22;
const ERRNO_ENOTTY: i64 = -25;

// Input flags.
const ISTRIP: u32 = 0o40;
const INLCR: u32 = 0o100;
const IGNCR: u32 = 0o200;
const ICRNL: u32 = 0o400;
const IXON: u32 = 0o2000;
// Output flags.
const OPOST: u32 = 0o1;
const ONLCR: u32 = 0o4;
const OCRNL: u32 = 0o10;
const ONOCR: u32 = 0o20;
const TABDLY: u32 = 0o14000;
// Local flags.
const ISIG: u32 = 0o1;
const ICANON: u32 = 0o2;
const ECHO: u32 = 0o10;
const ECHOE: u32 = 0o20;
const ECHOK: u32 = 0o40;
const ECHONL: u32 = 0o100;
const NOFLSH: u32 = 0o200;
const ECHOCTL: u32 = 0o1000;
const ECHOKE: u32 = 0o4000;
const IEXTEN: u32 = 0o100000;
// Control characters.
const VINTR: usize = 0;
const VQUIT: usize = 1;
const VERASE: usize = 2;
const VKILL: usize = 3;
const VEOF: usize = 4;
const VTIME: usize = 5;
const VMIN: usize = 6;
const VSTART: usize = 8;
const VSTOP: usize = 9;
const VSUSP: usize = 10;
const VEOL: usize = 11;
const VWERASE: usize = 14;
const VLNEXT: usize = 15;
const VEOL2: usize = 16;

/// The kernel's `struct termios`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Settings {
    input: u32,
    output: u32,
    control: u32,
    local: u32,
    line: u8,
    characters: [u8; 19],
}

const SETTINGS_SIZE: u64 = 36;
const _: () = assert!(core::mem::size_of::<Settings>() as u64 == SETTINGS_SIZE);

impl Settings {
    /// Nothing is converted or edited.
    const RAW: Self =
        Self { input: 0, output: 0, control: 0, local: 0, line: 0, characters: [0; 19] };
    const DEFAULT: Self = Self {
        input: ICRNL | IXON,
        output: OPOST | ONLCR,
        control: 0xbf, // 38400 baud, 8 bits, receiver on
        local: ISIG | ICANON | ECHO | ECHOE | ECHOK | ECHOCTL | ECHOKE | IEXTEN,
        line: 0,
        characters: [3, 0x1c, 0x7f, 0x15, 4, 0, 1, 0, 0x11, 0x13, 0x1a, 0, 0x12, 0x0f, 0x17, 0x16, 0, 0, 0],
    };
    /// 24 rows of 80 columns.
    const WINDOW: u64 = 24 | 80 << 16;

    /// Whether `byte` is the control character with this index. Zero turns a
    /// character off.
    fn is(&self, index: usize, byte: u8) -> bool {
        byte != 0 && self.characters.get(index) == Some(&byte)
    }

    fn character(&self, index: usize) -> u8 {
        self.characters.get(index).copied().unwrap_or(0)
    }
}

const SIGINT: u32 = 2;
const SIGQUIT: u32 = 3;
const SIGTSTP: u32 = 20;
const SIGWINCH: u32 = 28;

const CAPACITY: usize = 4096;
/// Marks of an entry in the input: it ends a line; it is the end of the file
/// and no character.
const LINE_END: u16 = 0x100;
const FILE_END: u16 = 0x300;

pub(super) struct Terminal {
    settings: Settings,
    window: u64,
    /// Typed characters, a ring of `length` entries from `start`. In canonical
    /// mode only the first `complete` of them, whole lines, can be read.
    input: [u16; CAPACITY],
    start: usize,
    length: usize,
    complete: usize,
    column: u32,
    /// The next character is taken as it is.
    literal: bool,
    /// The session this terminal controls and its foreground group, or zero.
    session: u32,
    group: u32,
    /// Signals for the foreground group that were not sent yet.
    signals: u64,
}

impl Terminal {
    /// Raw until the first program starts: the boot checks write whole lines.
    const EMPTY: Self = Self {
        settings: Settings::RAW, window: 0, input: [0; CAPACITY], start: 0, length: 0, complete: 0,
        column: 0, literal: false, session: 0, group: 0, signals: 0,
    };

    fn reset(&mut self) {
        self.settings = Settings::DEFAULT;
        self.window = Settings::WINDOW;
        self.flush();
        self.column = 0;
        self.release();
    }

    fn release(&mut self) {
        self.session = 0;
        self.group = 0;
        self.signals = 0;
    }

    fn flush(&mut self) {
        self.length = 0;
        self.complete = 0;
        self.literal = false;
    }

    fn local(&self, flag: u32) -> bool {
        self.settings.local & flag != 0
    }

    fn entry(&self, index: usize) -> u16 {
        self.input.get((self.start + index) % CAPACITY).copied().unwrap_or(0)
    }

    fn push(&mut self, entry: u16) {
        // The last place is for the end of a line.
        let room = if entry & LINE_END != 0 { CAPACITY } else { CAPACITY - 1 };
        if self.length >= room {
            return;
        }
        if let Some(slot) = self.input.get_mut((self.start + self.length) % CAPACITY) {
            *slot = entry;
            self.length += 1;
            if entry & LINE_END != 0 {
                self.complete = self.length;
            }
        }
    }

    /// Remove the last character of the unfinished line.
    fn take_last(&mut self) -> Option<u8> {
        if self.length <= self.complete {
            return None;
        }
        self.length -= 1;
        Some(self.entry(self.length) as u8)
    }

    /// Send one character of output.
    fn put(&mut self, byte: u8, send: &mut impl FnMut(u8)) {
        let flags = self.settings.output;
        if flags & OPOST == 0 {
            return send(byte);
        }
        match byte {
            b'\n' => {
                if flags & ONLCR != 0 {
                    send(b'\r');
                    self.column = 0;
                }
                send(b'\n');
            }
            b'\r' if flags & ONOCR != 0 && self.column == 0 => {}
            b'\r' => {
                self.column = 0;
                send(if flags & OCRNL != 0 { b'\n' } else { b'\r' });
            }
            b'\t' => {
                let spaces = 8 - self.column % 8;
                self.column = self.column.wrapping_add(spaces);
                if flags & TABDLY == TABDLY {
                    (0..spaces).for_each(|_| send(b' '));
                } else {
                    send(b'\t');
                }
            }
            8 => {
                self.column = self.column.saturating_sub(1);
                send(8);
            }
            _ => {
                // The later bytes of a UTF-8 character take no column.
                if byte >= 0x20 && byte & 0xc0 != 0x80 {
                    self.column = self.column.wrapping_add(1);
                }
                send(byte);
            }
        }
    }

    fn shown_as_control(&self, byte: u8) -> bool {
        self.local(ECHOCTL) && (byte < 0x20 || byte == 0x7f) && byte != b'\t' && byte != b'\n'
    }

    fn echo(&mut self, byte: u8, send: &mut impl FnMut(u8)) {
        if self.shown_as_control(byte) {
            self.put(b'^', send);
            self.put(byte ^ 0x40, send);
        } else {
            self.put(byte, send);
        }
    }

    /// Remove one character, and its picture from the screen.
    fn erase(&mut self, send: &mut impl FnMut(u8)) -> Option<u8> {
        let byte = self.take_last()?;
        let mut width = u32::from(byte & 0xc0 != 0x80);
        // Remove the rest of a UTF-8 character too.
        if byte & 0xc0 == 0x80 {
            while let Some(more) = self.take_last() {
                if more & 0xc0 != 0x80 {
                    width = 1;
                    break;
                }
            }
        } else if self.shown_as_control(byte) {
            width = 2;
        }
        if self.local(ECHO) {
            if self.local(ECHOE) {
                for _ in 0..width {
                    for part in [8, b' ', 8] {
                        self.put(part, send);
                    }
                }
            } else {
                let erase = self.settings.character(VERASE);
                self.echo(erase, send);
            }
        }
        Some(byte)
    }

    /// Take one character from the line; `send` prints its echo.
    fn receive(&mut self, mut byte: u8, send: &mut impl FnMut(u8)) {
        let settings = self.settings;
        if settings.input & ISTRIP != 0 {
            byte &= 0x7f;
        }
        let canonical = self.local(ICANON);
        if core::mem::take(&mut self.literal) {
            if self.local(ECHO) {
                self.echo(byte, send);
            }
            return self.push(u16::from(byte));
        }
        if settings.input & IXON != 0 && (settings.is(VSTART, byte) || settings.is(VSTOP, byte)) {
            return; // Output never waits.
        }
        let signal = [(VINTR, SIGINT), (VQUIT, SIGQUIT), (VSUSP, SIGTSTP)].iter()
            .find(|(index, _)| self.local(ISIG) && settings.is(*index, byte));
        if let Some((_, signal)) = signal {
            self.signals |= 1 << (signal - 1);
            if !self.local(NOFLSH) {
                self.flush();
            }
            if self.local(ECHO) {
                self.echo(byte, send);
            }
            return;
        }
        match byte {
            b'\r' if settings.input & IGNCR != 0 => return,
            b'\r' if settings.input & ICRNL != 0 => byte = b'\n',
            b'\n' if settings.input & INLCR != 0 => byte = b'\r',
            _ => {}
        }
        if !canonical {
            if self.local(ECHO) {
                self.echo(byte, send);
            }
            return self.push(u16::from(byte));
        }

        let extended = self.local(IEXTEN);
        if settings.is(VERASE, byte) {
            self.erase(send);
        } else if settings.is(VKILL, byte) {
            if self.local(ECHOE) && self.local(ECHOKE) {
                while self.erase(send).is_some() {}
            } else {
                while self.take_last().is_some() {}
                if self.local(ECHO) {
                    self.echo(byte, send);
                    if self.local(ECHOK) {
                        self.put(b'\n', send);
                    }
                }
            }
        } else if extended && settings.is(VWERASE, byte) {
            let mut in_word = false;
            while self.length > self.complete {
                let last = self.entry(self.length - 1) as u8;
                let word = last.is_ascii_alphanumeric() || last == b'_' || last >= 0x80;
                if in_word && !word {
                    break;
                }
                in_word |= word;
                self.erase(send);
            }
        } else if extended && settings.is(VLNEXT, byte) {
            self.literal = true;
            if self.local(ECHO) && self.local(ECHOCTL) {
                for part in [b'^', 8] {
                    self.put(part, send);
                }
            }
        } else if settings.is(VEOF, byte) {
            self.push(FILE_END);
        } else if byte == b'\n' {
            if self.local(ECHO) || self.local(ECHONL) {
                self.put(b'\n', send);
            }
            self.push(LINE_END | u16::from(byte));
        } else {
            if self.local(ECHO) {
                self.echo(byte, send);
            }
            let ends = settings.is(VEOL, byte) || (extended && settings.is(VEOL2, byte));
            self.push(u16::from(byte) | if ends { LINE_END } else { 0 });
        }
    }

    fn available(&self) -> usize {
        if self.local(ICANON) { self.complete } else { self.length }
    }

    fn take(&mut self) -> u16 {
        let entry = self.entry(0);
        self.start = (self.start + 1) % CAPACITY;
        self.length = self.length.saturating_sub(1);
        self.complete = self.complete.saturating_sub(1);
        entry
    }

    /// Whether a read of any size would return at once.
    fn ready(&self) -> bool {
        let needed = if self.local(ICANON) || self.settings.character(VTIME) != 0 {
            1
        } else {
            usize::from(self.settings.character(VMIN)).max(1)
        };
        self.available() >= needed
    }

    /// Read up to `count` characters, or `None` if there are too few yet.
    fn read(&mut self, count: usize, mut store: impl FnMut(usize, u8)) -> Option<usize> {
        if self.available() == 0 || (!self.ready() && self.available() < count) {
            return None;
        }
        let canonical = self.local(ICANON);
        let mut done = 0;
        while done < count && self.available() != 0 {
            let entry = self.take();
            if entry & FILE_END == FILE_END {
                return Some(done);
            }
            store(done, entry as u8);
            done += 1;
            if canonical && entry & LINE_END != 0 {
                return Some(done);
            }
        }
        // An end of file right after these characters belongs to them.
        if canonical && self.complete != 0 && self.entry(0) & FILE_END == FILE_END {
            self.take();
        }
        Some(done)
    }

    fn change_settings(&mut self, settings: Settings) {
        let was_canonical = self.local(ICANON);
        self.settings = settings;
        if was_canonical != self.local(ICANON) {
            // What was typed so far can be read in either mode.
            self.complete = self.length;
        }
    }

    /// Make `session` the controlled one.
    fn take_session(&mut self, session: u32, group: u32) {
        self.session = session;
        self.group = group;
    }

    /// Revoke the controlling terminal from the caller's session. The
    /// foreground group is returned for SIGHUP/SIGCONT delivery.
    fn hangup(&mut self, caller: Caller) -> Option<u32> {
        if self.session == 0 || self.session != caller.session {
            return None;
        }
        let group = self.group;
        self.flush();
        self.release();
        Some(group)
    }
}

/// The caller, as far as the terminal is concerned.
#[derive(Clone, Copy)]
struct Caller {
    pid: u32,
    group: u32,
    session: u32,
    administrator: bool,
}

const TCGETS: u64 = 0x5401;
const TCSETS: u64 = 0x5402;
const TCSETSW: u64 = 0x5403;
const TCSETSF: u64 = 0x5404;
const TCSBRK: u64 = 0x5409;
const TCXONC: u64 = 0x540a;
const TCFLSH: u64 = 0x540b;
const TIOCEXCL: u64 = 0x540c;
const TIOCNXCL: u64 = 0x540d;
const TIOCSCTTY: u64 = 0x540e;
const TIOCGPGRP: u64 = 0x540f;
const TIOCSPGRP: u64 = 0x5410;
const TIOCOUTQ: u64 = 0x5411;
const TIOCGWINSZ: u64 = 0x5413;
const TIOCSWINSZ: u64 = 0x5414;
const TIOCMGET: u64 = 0x5415;
const TIOCMSET: u64 = 0x5418;
const FIONREAD: u64 = 0x541b;
const FIONBIO: u64 = 0x5421;
const TIOCNOTTY: u64 = 0x5422;
const TCSBRKP: u64 = 0x5425;
const TIOCGSID: u64 = 0x5429;
/// DTR, RTS, CTS, carrier and DSR are on.
const MODEM_LINES: u32 = 0x166;

/// Checked access to the caller's memory.
struct User<R, W> {
    readable: R,
    writable: W,
}

impl<R: FnMut(u64, u64) -> bool, W: FnMut(u64, u64) -> bool> User<R, W> {
    fn get<T: Copy>(&mut self, address: u64) -> Result<T, i64> {
        if !(self.readable)(address, core::mem::size_of::<T>() as u64) {
            return Err(ERRNO_EFAULT);
        }
        // SAFETY: the whole value was just checked. It is used only for types
        // made of integers, which any bytes are valid for.
        Ok(unsafe { (address as *const T).read_unaligned() })
    }

    fn put<T: Copy>(&mut self, address: u64, value: T) -> Result<(), i64> {
        if !(self.writable)(address, core::mem::size_of::<T>() as u64) {
            return Err(ERRNO_EFAULT);
        }
        // SAFETY: the whole destination was just checked.
        unsafe { (address as *mut T).write_unaligned(value) };
        Ok(())
    }
}

impl Terminal {
    /// An ioctl on the terminal. `session_of` finds the session of a group.
    fn control<R, W>(
        &mut self, request: u64, argument: u64, caller: Caller, user: &mut User<R, W>,
        session_of: impl FnOnce(u32) -> Option<u32>,
    ) -> Result<(), i64>
    where R: FnMut(u64, u64) -> bool, W: FnMut(u64, u64) -> bool
    {
        let controls_caller = self.session != 0 && self.session == caller.session;
        match request {
            TCGETS => user.put(argument, self.settings)?,
            TCSETS | TCSETSW | TCSETSF => {
                let settings = user.get(argument)?;
                self.change_settings(settings);
                if request == TCSETSF {
                    self.flush();
                }
            }
            // Output is sent before a write returns, so none is waiting.
            TCSBRK | TCSBRKP | TIOCEXCL | TIOCNXCL => {}
            TCXONC if argument <= 3 => {}
            TCFLSH if argument <= 2 => {
                if argument != 1 {
                    self.flush();
                }
            }
            TCXONC | TCFLSH => return Err(ERRNO_EINVAL),
            TIOCOUTQ => user.put(argument, 0u32)?,
            TIOCGWINSZ => user.put(argument, self.window)?,
            TIOCSWINSZ => {
                let window = user.get(argument)?;
                if window != self.window {
                    self.window = window;
                    self.signals |= 1 << (SIGWINCH - 1);
                }
            }
            TIOCMGET => user.put(argument, MODEM_LINES)?,
            TIOCMGET..=TIOCMSET => {
                user.get::<u32>(argument)?;
            }
            FIONREAD => {
                let mut count = 0u32;
                for index in 0..self.available() {
                    count += u32::from(self.entry(index) & FILE_END != FILE_END);
                }
                user.put(argument, count)?;
            }
            TIOCSCTTY => {
                if controls_caller && caller.session == caller.pid {
                    return Ok(());
                }
                let free = self.session == 0 || (argument == 1 && caller.administrator);
                if caller.session != caller.pid || !free {
                    return Err(ERRNO_EPERM);
                }
                self.take_session(caller.session, caller.group);
            }
            TIOCNOTTY | TIOCGPGRP | TIOCSPGRP | TIOCGSID if !controls_caller => {
                return Err(ERRNO_ENOTTY);
            }
            TIOCNOTTY => {
                // Only the leader's request frees the terminal; the others
                // cannot leave it alone yet.
                if caller.session == caller.pid {
                    self.release();
                }
            }
            TIOCGPGRP => user.put(argument, task_identity::shown(self.group))?,
            TIOCGSID => user.put(argument, task_identity::shown(self.session))?,
            TIOCSPGRP => {
                let group = user.get::<i32>(argument)?;
                if group < 0 {
                    return Err(ERRNO_EINVAL);
                }
                let group = task_identity::known(group as u32);
                match session_of(group) {
                    None => return Err(ERRNO_ESRCH),
                    Some(session) if session != caller.session => return Err(ERRNO_EPERM),
                    Some(_) => self.group = group,
                }
            }
            _ => return Err(ERRNO_ENOTTY),
        }
        Ok(())
    }
}

/// An ioctl on any descriptor.
fn dispatch<R, W>(
    frame: &IrqFrame, state: u32, terminal: &mut Terminal, caller: Caller, user: &mut User<R, W>,
    session_of: impl FnOnce(u32) -> Option<u32>,
) -> Result<(), i64>
where R: FnMut(u64, u64) -> bool, W: FnMut(u64, u64) -> bool
{
    if state == 0 {
        return Err(ERRNO_EBADF);
    }
    let request = u64::from(frame.rsi as u32);
    if request == FIONBIO {
        let flags = if user.get::<u32>(frame.rdx)? != 0 { u64::from(fd_table::O_NONBLOCK) } else { 0 };
        return match fd_table::set_status_flags(frame.rdi, flags) {
            0 => Ok(()),
            error => Err(error),
        };
    }
    if fd_table::is_terminal(state) {
        return terminal.control(request, frame.rdx, caller, user, session_of);
    }
    if request == FIONREAD {
        if state & fd_table::FD_SOCKET != 0 {
            return user.put(frame.rdx, super::sockets::waiting(state)?);
        }
        let state = super::named_pipes::end(state, fd_table::FD_PIPE_READ);
        let count = fd_table::pipe_buffered_count(state).ok_or(ERRNO_ENOTTY)?;
        return user.put(frame.rdx, count);
    }
    Err(ERRNO_ENOTTY)
}

static mut TERMINAL: Terminal = Terminal::EMPTY;

/// The one terminal.
fn terminal() -> &'static mut Terminal {
    let address = address!(TERMINAL, *mut Terminal);
    // SAFETY: system calls run one at a time with interrupts off, and every
    // caller finishes with this reference before another one is taken.
    unsafe { &mut *address }
}

fn caller() -> Caller {
    let own = |field| task_identity::current(field, 0) as u32;
    Caller {
        pid: own(task_identity::PID_OFFSET),
        group: own(task_identity::PGID_OFFSET),
        session: own(task_identity::SID_OFFSET),
        administrator: super::credentials::current_effective_capabilities() & (1 << 21) != 0,
    }
}

fn session_of(group: u32) -> Option<u32> {
    #[cfg(target_os = "none")]
    return crate::process::kernel::session_of_group(group);
    #[cfg(not(target_os = "none"))]
    (group == 1).then_some(1)
}

/// `ioctl`.
pub fn ioctl(frame: &IrqFrame) -> i64 {
    use super::plan_query::{kernel_user_range_readable, kernel_user_range_writable};
    let state = fd_table::kernel_user_fd_state_impl(u64::from(frame.rdi as u32));
    if let (Some(device), true) = (super::event_files::input_device(state), frame.rsi as u32 != FIONBIO as u32) {
        return super::event_files::control_input(state, device, frame.rsi as u32, frame.rdx);
    }
    if super::event_files::is_screen(state) && frame.rsi as u32 != FIONBIO as u32 {
        return super::event_files::control_screen(state, frame.rsi as u32, frame.rdx);
    }
    if super::event_files::is_render(state) && frame.rsi as u32 != FIONBIO as u32 {
        return super::event_files::control_render(state, frame.rsi as u32, frame.rdx);
    }
    if let (Some(file), true) = (super::event_files::driver_file(state), frame.rsi as u32 != FIONBIO as u32) {
        return super::event_files::control_driver(file, frame.rsi as u32, frame.rdx);
    }
    if super::event_files::disk(state).is_some() && frame.rsi as u32 != FIONBIO as u32 {
        return super::disk_device::control(frame.rsi as u32, frame.rdx);
    }
    if let (Some(node), true) = (super::event_files::sound(state), frame.rsi as u32 != FIONBIO as u32) {
        return super::event_files::control_sound(frame.rdi, node, frame.rsi as u32, frame.rdx);
    }
    if (super::event_files::buffer(state).is_some() || super::event_files::drawing(state).is_some())
        && frame.rsi as u32 != FIONBIO as u32 {
        return super::event_files::control_buffer(frame.rsi as u32, frame.rdx);
    }
    if let (Some(fence), true) = (super::event_files::fence(state), frame.rsi as u32 != FIONBIO as u32) {
        return super::event_files::control_fence(fence, frame.rsi as u32, frame.rdx);
    }
    if let (Some(index), true) = (super::event_files::watcher(state), frame.rsi as u32 == FIONREAD as u32) {
        if kernel_user_range_writable(frame.rdx, 4) == 0 {
            return ERRNO_EFAULT;
        }
        // SAFETY: the whole word was just checked; it may be unaligned.
        unsafe { (frame.rdx as *mut u32).write_unaligned(super::inotify::waiting(index)) };
        return 0;
    }
    if let (true, Some(result)) =
        (state & fd_table::FD_SOCKET != 0, super::sockets::control(state, frame.rsi as u32, frame.rdx))
    {
        return result.err().unwrap_or(0);
    }
    let mut user = User {
        readable: |address, length| kernel_user_range_readable(address, length) != 0,
        writable: |address, length| kernel_user_range_writable(address, length) != 0,
    };
    dispatch(frame, state, terminal(), caller(), &mut user, session_of).err().unwrap_or(0)
}

/// Give the terminal its usual settings, before the first program starts.
pub(crate) fn reset() {
    terminal().reset();
}

#[cfg(not(any(test, target_os = "none")))]
pub extern "sysv64" fn kernel_user_terminal_reset() {
    reset();
}

/// A process has ended. If it led the terminal's session, the terminal is free
/// and its foreground group is returned.
#[cfg(target_os = "none")]
pub(crate) fn leader_ended(pid: u32) -> Option<u32> {
    let terminal = terminal();
    let group = terminal.group;
    if terminal.session != pid {
        return None;
    }
    terminal.release();
    Some(group)
}

/// The foreground group and the signals it should get now.
#[cfg(target_os = "none")]
pub(crate) fn take_signals() -> (u32, u64) {
    let terminal = terminal();
    let signals = core::mem::take(&mut terminal.signals);
    (terminal.group, if terminal.session == 0 { 0 } else { signals })
}

/// Opening the terminal gives it to a session leader without one.
pub(super) fn opened() {
    let caller = caller();
    let terminal = terminal();
    if terminal.session == 0 && caller.session == caller.pid {
        terminal.take_session(caller.session, caller.group);
    }
}

/// Revoke the current process's controlling terminal, if it owns this one.
#[cfg(target_os = "none")]
pub(crate) fn vhangup() -> Option<u32> {
    terminal().hangup(caller())
}

/// Whether the terminal controls the calling process.
pub(super) fn controls_caller() -> bool {
    let session = terminal().session;
    session != 0 && session == caller().session
}

/// Whether a read would return at once.
pub(super) fn readable() -> bool {
    terminal().ready()
}

/// Take what has arrived on the serial line. Returns whether there was any.
#[cfg(target_os = "none")]
pub(crate) fn poll() -> bool {
    let terminal = terminal();
    let mut any = false;
    // Bounded, so that a stuck port cannot hold up the processes.
    for _ in 0..64 {
        let Some(byte) = crate::serial::hardware::receive() else { break };
        // SAFETY: one readable byte.
        terminal.receive(byte, &mut |byte| unsafe { arch_serial_write_bytes(&byte, 1) });
        any = true;
    }
    if any {
        super::epoll::note(u32::from(super::fd_table::FD_CONSOLE));
    }
    any
}

/// The same, but only as often as the line needs. To ask the port takes a microsecond,
/// far longer than the rest of what the kernel looks at between two programs.
#[cfg(target_os = "none")]
pub(crate) fn poll_in_time() -> bool {
    /// The port keeps 16 bytes, which take 1.4 milliseconds to arrive.
    const POLLS_PER_SECOND: u64 = 1000;
    static mut LAST: u64 = 0;
    let (_, hz, _) = super::clock_entry::clock_snapshot();
    let now = crate::process::kernel::time();
    // SAFETY: only this function uses it, and it does not run twice at once.
    let last = unsafe { &mut *address!(LAST, *mut u64) };
    if now.wrapping_sub(*last) < hz / POLLS_PER_SECOND {
        return false;
    }
    *last = now;
    poll()
}

extern "sysv64" {
    fn arch_serial_write_bytes(data: *const u8, count: usize);
}

/// Write to the terminal.
///
/// # Safety
/// The process may read all `count` bytes at `buffer`.
pub(super) unsafe fn write(buffer: u64, count: u64) {
    let terminal = terminal();
    let mut line = [0u8; 128];
    let mut used = 0;
    let mut send = |byte| {
        if let Some(slot) = line.get_mut(used) {
            *slot = byte;
            used += 1;
        }
        if used == line.len() {
            // SAFETY: `line` holds `used` bytes.
            unsafe { arch_serial_write_bytes(line.as_ptr(), used) };
            used = 0;
        }
    };
    for offset in 0..count {
        // SAFETY: guaranteed by the caller.
        let byte = unsafe { (buffer.wrapping_add(offset) as *const u8).read_volatile() };
        terminal.put(byte, &mut send);
    }
    // SAFETY: as above.
    unsafe { arch_serial_write_bytes(line.as_ptr(), used) };
}

/// Read from the terminal into a checked, writable range.
///
/// # Safety
/// The process may write all `count` bytes at `buffer`.
pub(super) unsafe fn read(fd: u64, buffer: u64, count: u64) -> i64 {
    if count == 0 {
        return 0;
    }
    // Nothing is connected to the terminal outside the kernel.
    #[cfg(not(target_os = "none"))]
    if !readable() {
        let _ = (fd, ERRNO_EAGAIN);
        return 0;
    }
    #[cfg(target_os = "none")]
    poll();
    let terminal = terminal();
    let store = |index: usize, byte: u8| {
        // SAFETY: `index` is below `count`.
        unsafe { (buffer.wrapping_add(index as u64) as *mut u8).write_volatile(byte) }
    };
    if let Some(done) = terminal.read(usize::try_from(count).unwrap_or(CAPACITY), store) {
        return done as i64;
    }
    #[cfg(target_os = "none")]
    {
        // Without a minimum a read ends after VTIME tenths of a second.
        let settings = &terminal.settings;
        let limit = (settings.local & ICANON == 0 && settings.character(VMIN) == 0)
            .then(|| u64::from(settings.character(VTIME)) * 100_000_000);
        if limit == Some(0) {
            return 0;
        }
        if fd_table::get_status_flags(fd) & i64::from(fd_table::O_NONBLOCK) == 0
            && !super::poll::wait(limit)
        {
            return 0;
        }
    }
    ERRNO_EAGAIN
}

#[cfg(test)]
mod tests {
    use super::*;

    fn terminal() -> Box<Terminal> {
        let mut terminal = Box::new(Terminal::EMPTY);
        terminal.reset();
        terminal
    }

    /// Type a text; returns the echo.
    fn type_in(terminal: &mut Terminal, text: &[u8]) -> Vec<u8> {
        let mut echo = Vec::new();
        for &byte in text {
            terminal.receive(byte, &mut |byte| echo.push(byte));
        }
        echo
    }

    fn read(terminal: &mut Terminal, count: usize) -> Option<Vec<u8>> {
        let mut text = Vec::new();
        let done = terminal.read(count, |index, byte| {
            assert_eq!(index, text.len());
            text.push(byte);
        })?;
        assert_eq!(done, text.len());
        Some(text)
    }

    #[test]
    fn a_line_can_be_edited_until_it_is_complete() {
        let mut terminal = terminal();
        assert_eq!(type_in(&mut terminal, b"helk\x7flo"), b"helk\x08 \x08lo");
        assert_eq!(read(&mut terminal, 100), None);
        assert!(!terminal.ready());
        assert_eq!(type_in(&mut terminal, b"\r"), b"\r\n");
        assert!(terminal.ready());
        assert_eq!(read(&mut terminal, 3).unwrap(), b"hel");
        assert_eq!(read(&mut terminal, 100).unwrap(), b"lo\n");
        assert_eq!(read(&mut terminal, 100), None);
        // Erasing stops at the end of the previous line.
        type_in(&mut terminal, b"a\n\x7f\x15b c d\x17\x17e\n");
        assert_eq!(read(&mut terminal, 100).unwrap(), b"a\n");
        assert_eq!(read(&mut terminal, 100).unwrap(), b"b e\n");
    }

    #[test]
    fn an_end_of_file_ends_a_read() {
        let mut terminal = terminal();
        type_in(&mut terminal, b"\x04ab\x04cd\x04");
        assert_eq!(read(&mut terminal, 100).unwrap(), b"");
        assert_eq!(read(&mut terminal, 100).unwrap(), b"ab");
        // The mark goes with the characters it follows.
        assert_eq!(read(&mut terminal, 2).unwrap(), b"cd");
        assert_eq!(read(&mut terminal, 100), None);
        // A quoted control character is an ordinary one.
        type_in(&mut terminal, b"\x16\x04\n");
        assert_eq!(read(&mut terminal, 100).unwrap(), b"\x04\n");
    }

    #[test]
    fn a_password_is_not_shown() {
        let mut terminal = terminal();
        terminal.settings.local &= !ECHO;
        assert_eq!(type_in(&mut terminal, b"secret\x7f\n"), b"");
        assert_eq!(read(&mut terminal, 100).unwrap(), b"secre\n");
        terminal.settings.local |= ECHONL;
        assert_eq!(type_in(&mut terminal, b"x\n"), b"\r\n");
    }

    #[test]
    fn raw_input_waits_for_the_minimum() {
        let mut terminal = terminal();
        let mut raw = terminal.settings;
        raw.local = 0;
        raw.input = 0;
        raw.characters[VMIN] = 3;
        type_in(&mut terminal, b"a");
        terminal.change_settings(raw);
        assert_eq!(read(&mut terminal, 100), None);
        assert_eq!(read(&mut terminal, 1).unwrap(), b"a");
        assert_eq!(type_in(&mut terminal, b"\r\x03\x7f"), b"");
        assert_eq!(read(&mut terminal, 100).unwrap(), b"\r\x03\x7f");
    }

    #[test]
    fn an_interrupt_drops_the_line() {
        let mut terminal = terminal();
        assert_eq!(type_in(&mut terminal, b"rm\x03"), b"rm^C");
        assert_eq!(terminal.signals, 1 << 1);
        type_in(&mut terminal, b"ls\n");
        assert_eq!(read(&mut terminal, 100).unwrap(), b"ls\n");
    }

    #[test]
    fn a_full_line_keeps_room_for_its_end() {
        let mut terminal = terminal();
        terminal.start = CAPACITY - 2;
        type_in(&mut terminal, &[b'x'; CAPACITY + 5]);
        type_in(&mut terminal, b"\n\n");
        let line = read(&mut terminal, 2 * CAPACITY).unwrap();
        assert_eq!((line.len(), line.last()), (CAPACITY, Some(&b'\n')));
        assert_eq!(read(&mut terminal, 1), None);
    }

    #[test]
    fn output_is_converted_only_after_the_first_program_started() {
        let print = |terminal: &mut Terminal| {
            let mut text = Vec::new();
            for byte in *b"a\tb\n" {
                terminal.put(byte, &mut |byte| text.push(byte));
            }
            text
        };
        let mut empty = Terminal::EMPTY;
        assert_eq!(print(&mut empty), b"a\tb\n");
        let mut terminal = terminal();
        assert_eq!(print(&mut terminal), b"a\tb\r\n");
        terminal.settings.output |= TABDLY;
        assert_eq!(print(&mut terminal), b"a       b\r\n");
    }

    fn control(terminal: &mut Terminal, caller: Caller, request: u64, argument: u64) -> Result<(), i64> {
        let mut user = User { readable: |address, _| address != 0, writable: |address, _| address != 0 };
        terminal.control(request, argument, caller, &mut user, |group| match group {
            5 | 6 => Some(5),
            9 => Some(9),
            _ => None,
        })
    }

    #[test]
    fn a_session_leader_takes_the_terminal() {
        let mut terminal = terminal();
        let leader = Caller { pid: 5, group: 5, session: 5, administrator: false };
        let member = Caller { pid: 6, group: 6, ..leader };
        let other = Caller { pid: 9, group: 9, session: 9, administrator: true };
        let mut value = 0u32;
        let out = core::ptr::addr_of_mut!(value) as u64;
        assert_eq!(control(&mut terminal, leader, TIOCGSID, out), Err(ERRNO_ENOTTY));
        assert_eq!(control(&mut terminal, member, TIOCSCTTY, 0), Err(ERRNO_EPERM));
        assert_eq!(control(&mut terminal, leader, TIOCSCTTY, 0), Ok(()));
        assert_eq!(control(&mut terminal, member, TIOCGSID, out), Ok(()));
        assert_eq!(value, 5);
        for (group, result) in [(6u32, Ok(())), (9, Err(ERRNO_EPERM)), (7, Err(ERRNO_ESRCH)),
            (u32::MAX, Err(ERRNO_EINVAL))]
        {
            let address = core::ptr::addr_of!(group) as u64;
            assert_eq!(control(&mut terminal, leader, TIOCSPGRP, address), result);
        }
        assert_eq!(control(&mut terminal, leader, TIOCGPGRP, out), Ok(()));
        assert_eq!(value, 6);
        assert_eq!(control(&mut terminal, leader, TIOCGPGRP, 0), Err(ERRNO_EFAULT));
        // Only an administrator can take it from another session.
        assert_eq!(control(&mut terminal, other, TIOCSCTTY, 0), Err(ERRNO_EPERM));
        assert_eq!(control(&mut terminal, other, TIOCSCTTY, 1), Ok(()));
        assert_eq!(control(&mut terminal, leader, TIOCGSID, out), Err(ERRNO_ENOTTY));
        assert_eq!(control(&mut terminal, other, TIOCNOTTY, 0), Ok(()));
        assert_eq!(terminal.session, 0);
    }

    #[test]
    fn vhangup_releases_only_the_callers_terminal_and_flushes_pending_input() {
        let mut terminal = terminal();
        let caller = Caller { pid: 5, group: 6, session: 5, administrator: true };
        terminal.take_session(caller.session, caller.group);
        type_in(&mut terminal, b"pending");
        assert_eq!(terminal.length, 7);
        assert_eq!(terminal.hangup(caller), Some(6));
        assert_eq!((terminal.session, terminal.group, terminal.length, terminal.complete), (0, 0, 0, 0));
        assert_eq!(terminal.settings, Settings::DEFAULT);
    }

    #[test]
    fn vhangup_does_not_release_another_sessions_terminal() {
        let mut terminal = terminal();
        terminal.take_session(5, 6);
        type_in(&mut terminal, b"pending");
        let other = Caller { pid: 9, group: 9, session: 9, administrator: true };
        assert_eq!(terminal.hangup(other), None);
        assert_eq!((terminal.session, terminal.group, terminal.length), (5, 6, 7));
    }

    #[test]
    fn settings_and_counts_are_copied_and_pipes_report_their_bytes() {
        let mut terminal = terminal();
        let caller = Caller { pid: 1, group: 1, session: 1, administrator: true };
        let mut settings = Settings::RAW;
        let address = core::ptr::addr_of_mut!(settings) as u64;
        assert_eq!(control(&mut terminal, caller, TCGETS, address), Ok(()));
        assert_eq!(settings, Settings::DEFAULT);
        settings.control = 0x1cb2;
        type_in(&mut terminal, b"abc\nd");
        assert_eq!(control(&mut terminal, caller, TCSETSW, address), Ok(()));
        let mut count = 0u32;
        let out = core::ptr::addr_of_mut!(count) as u64;
        assert_eq!(control(&mut terminal, caller, FIONREAD, out), Ok(()));
        assert_eq!(count, 4);
        assert_eq!(control(&mut terminal, caller, TCSETSF, address), Ok(()));
        assert_eq!(terminal.settings.control, 0x1cb2);
        assert_eq!(terminal.length, 0);
        assert_eq!(control(&mut terminal, caller, 0xdead, out), Err(ERRNO_ENOTTY));

        let frame = IrqFrame { rsi: FIONREAD, rdx: out, ..IrqFrame::default() };
        let mut user = User { readable: |_, _| true, writable: |_, _| true };
        let directory = fd_table::FD_EXT4_DIR;
        for (state, result) in [(0, Err(ERRNO_EBADF)), (directory, Err(ERRNO_ENOTTY))] {
            assert_eq!(dispatch(&frame, state, &mut terminal, caller, &mut user, |_| None), result);
        }
    }
}
