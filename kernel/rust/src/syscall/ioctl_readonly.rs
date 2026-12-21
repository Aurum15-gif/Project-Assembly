//! Linux ioctl handling for the single console and pipe resources.

const TIOCGPGRP: u64 = 0x540f;
const TIOCSPGRP: u64 = 0x5410;
const TIOCGWINSZ: u64 = 0x5413;
const TIOCSWINSZ: u64 = 0x5414;
const FIONREAD: u64 = 0x541b;
const TIOCGSID: u64 = 0x5429;
const TCGETS: u64 = 0x5401;
const TCSETS: u64 = 0x5402;
const TCSETSW: u64 = 0x5403;
const TCSETSF: u64 = 0x5404;

const CONSOLE_ROWS: u16 = 24;
const CONSOLE_COLS: u16 = 80;
const INIT_PID: u32 = 1;
const TERMIOS_SIZE: u64 = 36;
const WINSIZE_SIZE: u64 = 8;

const ERRNO_EPERM: i64 = -1;
const ERRNO_EBADF: i64 = -9;
const ERRNO_EFAULT: i64 = -14;
const ERRNO_EINVAL: i64 = -22;
const ERRNO_ENOTTY: i64 = -25;

use super::fd_table::{self, FD_CONSOLE, FD_PIPE_READ, FD_PIPE_WRITE};
use super::IrqFrame;

const FD_TYPE_MASK: u32 = 0x7f;

const DEFAULT_TERMIOS: [u8; TERMIOS_SIZE as usize] = [
    0x00, 0x05, 0x00, 0x00, // iflag
    0x05, 0x00, 0x00, 0x00, // oflag
    0xbf, 0x00, 0x00, 0x00, // cflag
    0x3b, 0x8a, 0x00, 0x00, // lflag
    0x00, // line
    0x03, 0x1c, 0x7f, 0x15, 0x04, 0x00, 0x01, 0x00,
    0x11, 0x13, 0x1a, 0x00, 0x12, 0x0f, 0x17, 0x16, 0x00, 0x00, 0x00,
];

#[derive(Clone, Copy)]
pub(super) struct ConsoleIoctlState {
    termios: [u8; TERMIOS_SIZE as usize],
    termios_set: u8,
    winsize: u64,
    winsize_set: u8,
}

impl Default for ConsoleIoctlState {
    fn default() -> Self {
        Self {
            termios: [0; TERMIOS_SIZE as usize],
            termios_set: 0,
            winsize: 0,
            winsize_set: 0,
        }
    }
}

static mut CONSOLE_STATE: ConsoleIoctlState = ConsoleIoctlState {
    termios: [0; TERMIOS_SIZE as usize],
    termios_set: 0,
    winsize: 0,
    winsize_set: 0,
};

#[cfg(not(test))]
unsafe extern "sysv64" {
    fn kernel_user_range_readable(address: u64, length: u64) -> u32;
    fn kernel_user_range_writable(address: u64, length: u64) -> u32;
}

/// Write one supported read-only console query result.
///
/// # Safety
/// The validator must prove the requested output range remains writable
/// until the result has been copied out.
unsafe fn ioctl_readonly_with_validator<F>(
    request: u64,
    argument: u64,
    winsize_set: u64,
    saved_winsize: u64,
    mut is_writable: F,
) -> i64
where
    F: FnMut(u64, u64) -> bool,
{
    let (size, value) = match request {
        TIOCGPGRP | TIOCGSID => (4u64, u64::from(INIT_PID)),
        FIONREAD => (4u64, 0),
        TIOCGWINSZ => {
            let value = if winsize_set != 0 {
                saved_winsize
            } else {
                u64::from(CONSOLE_ROWS) | (u64::from(CONSOLE_COLS) << 16)
            };
            (WINSIZE_SIZE, value)
        }
        _ => return ERRNO_ENOTTY,
    };

    if !is_writable(argument, size) {
        return ERRNO_EFAULT;
    }

    // SAFETY: the validator accepted the complete unaligned output record.
    unsafe {
        if size == 4 {
            core::ptr::write_unaligned(argument as *mut u32, value as u32);
        } else {
            core::ptr::write_unaligned(argument as *mut u64, value);
        }
    }
    0
}

/// Dispatch one ioctl after the caller has obtained the descriptor state.
///
/// The validators must cover the complete user extent before the corresponding
/// copy. Pipe byte counts come from the same Rust-owned descriptor resource
/// table used by read, write and poll.
pub(super) fn dispatch_with_validators<R, W>(
    frame: &IrqFrame,
    fd_state: u32,
    console: &mut ConsoleIoctlState,
    mut is_readable: R,
    mut is_writable: W,
) -> i64
where
    R: FnMut(u64, u64) -> bool,
    W: FnMut(u64, u64) -> bool,
{
    if fd_state == 0 {
        return ERRNO_EBADF;
    }

    let request = u64::from(frame.rsi as u32);
    let argument = frame.rdx;

    if fd_state & FD_TYPE_MASK == u32::from(FD_CONSOLE) {
        match request {
            TCGETS => {
                if !is_writable(argument, TERMIOS_SIZE) {
                    return ERRNO_EFAULT;
                }
                let source = if console.termios_set != 0 {
                    &console.termios
                } else {
                    &DEFAULT_TERMIOS
                };
                // SAFETY: the validator accepted the complete output and the
                // source is a fixed 36-byte kernel-owned record.
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        source.as_ptr(),
                        argument as *mut u8,
                        TERMIOS_SIZE as usize,
                    );
                }
                return 0;
            }
            TCSETS | TCSETSW | TCSETSF => {
                if !is_readable(argument, TERMIOS_SIZE) {
                    return ERRNO_EFAULT;
                }
                // SAFETY: the validator accepted the complete input record.
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        argument as *const u8,
                        console.termios.as_mut_ptr(),
                        TERMIOS_SIZE as usize,
                    );
                }
                console.termios_set = 1;
                return 0;
            }
            TIOCSWINSZ => {
                if !is_readable(argument, WINSIZE_SIZE) {
                    return ERRNO_EFAULT;
                }
                // SAFETY: the validator accepted the complete input record;
                // read_unaligned matches Linux's byte-buffer ioctl ABI.
                console.winsize = unsafe {
                    core::ptr::read_unaligned(argument as *const u64)
                };
                console.winsize_set = 1;
                return 0;
            }
            TIOCSPGRP => {
                if !is_readable(argument, 4) {
                    return ERRNO_EFAULT;
                }
                // SAFETY: the validator accepted the complete 32-bit value.
                let pgid = unsafe {
                    core::ptr::read_unaligned(argument as *const i32)
                };
                if pgid < 0 {
                    return ERRNO_EINVAL;
                }
                return if pgid as u32 == INIT_PID { 0 } else { ERRNO_EPERM };
            }
            _ => {
                // SAFETY: this helper validates the full output extent before
                // writing one of the read-only query results.
                return unsafe {
                    ioctl_readonly_with_validator(
                        request,
                        argument,
                        u64::from(console.winsize_set),
                        console.winsize,
                        |address, length| is_writable(address, length),
                    )
                };
            }
        }
    }

    if request == FIONREAD && fd_state & (FD_PIPE_READ | FD_PIPE_WRITE) != 0 {
        let Some(count) = fd_table::pipe_buffered_count(fd_state) else {
            return ERRNO_ENOTTY;
        };
        if !is_writable(argument, 4) {
            return ERRNO_EFAULT;
        }
        // SAFETY: the validator accepted the complete, unaligned result word.
        unsafe {
            core::ptr::write_unaligned(argument as *mut u32, count);
        }
        return 0;
    }

    ERRNO_ENOTTY
}

/// Linux syscall-dispatch adapter for all supported ioctl operations.
#[cfg(not(test))]
pub fn read_from_frame(frame: &IrqFrame) -> i64 {
    let descriptor = u64::from(frame.rdi as u32);
    let fd_state = fd_table::kernel_user_fd_state_impl(descriptor);
    // SAFETY: this single-task BSP kernel serializes syscall entry. The
    // interrupt gate keeps another user syscall from mutating this state.
    let console = unsafe {
        &mut *core::ptr::addr_of_mut!(CONSOLE_STATE)
    };
    dispatch_with_validators(
        frame,
        fd_state,
        console,
        |address, length| {
            // SAFETY: the user-range predicate checks every byte before copy-in.
            unsafe { kernel_user_range_readable(address, length) != 0 }
        },
        |address, length| {
            // SAFETY: the user-range predicate checks every byte before copy-out.
            unsafe { kernel_user_range_writable(address, length) != 0 }
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_only_console_queries_validate_and_copy_complete_outputs() {
        let mut console = ConsoleIoctlState::default();
        for (request, expected, size) in [
            (TIOCGPGRP, INIT_PID, 4usize),
            (TIOCGSID, INIT_PID, 4usize),
            (FIONREAD, 0, 4usize),
        ] {
            let mut bytes = [0xa5u8; 10];
            let pointer = bytes.as_mut_ptr().wrapping_add(1) as u64;
            let mut frame = IrqFrame::default();
            frame.rsi = request;
            frame.rdx = pointer;
            assert_eq!(
                dispatch_with_validators(
                    &frame,
                    u32::from(FD_CONSOLE),
                    &mut console,
                    |_, _| false,
                    |address, length| address == pointer && length == size as u64,
                ),
                0
            );
            assert_eq!(&bytes[1..1 + size], &expected.to_ne_bytes()[..size]);
            assert_eq!(bytes[0], 0xa5);
            assert_eq!(bytes[1 + size], 0xa5);
        }
    }

    #[test]
    fn termios_gets_defaults_then_returns_the_saved_full_record() {
        let mut console = ConsoleIoctlState::default();
        let mut output = [0xa5u8; TERMIOS_SIZE as usize + 2];
        let pointer = output.as_mut_ptr().wrapping_add(1) as u64;
        let mut frame = IrqFrame::default();
        frame.rsi = TCGETS;
        frame.rdx = pointer;
        assert_eq!(
            dispatch_with_validators(
                &frame,
                u32::from(FD_CONSOLE),
                &mut console,
                |_, _| false,
                |address, length| address == pointer && length == TERMIOS_SIZE,
            ),
            0
        );
        assert_eq!(&output[1..1 + TERMIOS_SIZE as usize], &DEFAULT_TERMIOS);
        assert_eq!(output[0], 0xa5);
        assert_eq!(output[TERMIOS_SIZE as usize + 1], 0xa5);

        let input: [u8; TERMIOS_SIZE as usize] =
            core::array::from_fn(|i| (i as u8).wrapping_mul(7));
        frame.rsi = TCSETSW;
        frame.rdx = input.as_ptr() as u64;
        assert_eq!(
            dispatch_with_validators(
                &frame,
                u32::from(FD_CONSOLE),
                &mut console,
                |address, length| address == input.as_ptr() as u64 && length == TERMIOS_SIZE,
                |_, _| false,
            ),
            0
        );
        assert_eq!(console.termios_set, 1);
        assert_eq!(console.termios, input);

        let mut saved = [0u8; TERMIOS_SIZE as usize];
        frame.rsi = TCGETS;
        frame.rdx = saved.as_mut_ptr() as u64;
        assert_eq!(
            dispatch_with_validators(
                &frame,
                u32::from(FD_CONSOLE),
                &mut console,
                |_, _| false,
                |_, length| length == TERMIOS_SIZE,
            ),
            0
        );
        assert_eq!(saved, input);
    }

    #[test]
    fn termios_invalid_ranges_fail_before_mutating_or_copying() {
        let mut console = ConsoleIoctlState::default();
        let before = console;
        let input = [0x5au8; TERMIOS_SIZE as usize];
        let mut frame = IrqFrame::default();
        frame.rsi = TCSETS;
        frame.rdx = input.as_ptr() as u64;
        assert_eq!(
            dispatch_with_validators(
                &frame,
                u32::from(FD_CONSOLE),
                &mut console,
                |_, _| false,
                |_, _| true,
            ),
            ERRNO_EFAULT
        );
        assert_eq!(console.termios, before.termios);
        assert_eq!(console.termios_set, before.termios_set);

        let mut output = [0xa5u8; TERMIOS_SIZE as usize];
        frame.rsi = TCGETS;
        frame.rdx = output.as_mut_ptr() as u64;
        assert_eq!(
            dispatch_with_validators(
                &frame,
                u32::from(FD_CONSOLE),
                &mut console,
                |_, _| true,
                |_, _| false,
            ),
            ERRNO_EFAULT
        );
        assert_eq!(output, [0xa5; TERMIOS_SIZE as usize]);
    }

    #[test]
    fn winsize_mutation_is_visible_to_the_read_only_query() {
        let mut console = ConsoleIoctlState::default();
        let stored = 0x1234_5678_9abc_def0u64;
        let mut frame = IrqFrame::default();
        frame.rsi = TIOCSWINSZ;
        frame.rdx = &stored as *const u64 as u64;
        assert_eq!(
            dispatch_with_validators(
                &frame,
                u32::from(FD_CONSOLE),
                &mut console,
                |address, length| address == &stored as *const u64 as u64 && length == WINSIZE_SIZE,
                |_, _| false,
            ),
            0
        );
        assert_eq!(console.winsize_set, 1);
        assert_eq!(console.winsize, stored);

        let mut output = [0u8; 8];
        frame.rsi = TIOCGWINSZ;
        frame.rdx = output.as_mut_ptr() as u64;
        assert_eq!(
            dispatch_with_validators(
                &frame,
                u32::from(FD_CONSOLE),
                &mut console,
                |_, _| false,
                |_, length| length == WINSIZE_SIZE,
            ),
            0
        );
        assert_eq!(u64::from_ne_bytes(output), stored);
    }

    #[test]
    fn foreground_process_group_checks_signed_value_and_input_extent() {
        let mut console = ConsoleIoctlState::default();
        let mut pgid = INIT_PID as i32;
        let mut frame = IrqFrame::default();
        frame.rsi = TIOCSPGRP;
        frame.rdx = &pgid as *const i32 as u64;
        assert_eq!(
            dispatch_with_validators(
                &frame,
                u32::from(FD_CONSOLE),
                &mut console,
                |address, length| address == &pgid as *const i32 as u64 && length == 4,
                |_, _| false,
            ),
            0
        );
        pgid = -1;
        frame.rdx = &pgid as *const i32 as u64;
        assert_eq!(
            dispatch_with_validators(&frame, u32::from(FD_CONSOLE), &mut console, |_, _| true, |_, _| false),
            ERRNO_EINVAL
        );
        pgid = 2;
        frame.rdx = &pgid as *const i32 as u64;
        assert_eq!(
            dispatch_with_validators(&frame, u32::from(FD_CONSOLE), &mut console, |_, _| true, |_, _| false),
            ERRNO_EPERM
        );
        assert_eq!(
            dispatch_with_validators(&frame, u32::from(FD_CONSOLE), &mut console, |_, _| false, |_, _| false),
            ERRNO_EFAULT
        );
    }

    #[test]
    fn bad_descriptors_and_unsupported_requests_keep_linux_errors() {
        let mut console = ConsoleIoctlState::default();
        let mut frame = IrqFrame::default();
        frame.rsi = 0xdead;
        assert_eq!(
            dispatch_with_validators(&frame, 0, &mut console, |_, _| false, |_, _| false),
            ERRNO_EBADF
        );
        assert_eq!(
            dispatch_with_validators(&frame, fd_table::FD_EVENTFD as u32, &mut console, |_, _| false, |_, _| false),
            ERRNO_ENOTTY
        );
        assert_eq!(
            dispatch_with_validators(&frame, u32::from(FD_CONSOLE), &mut console, |_, _| false, |_, _| false),
            ERRNO_ENOTTY
        );
    }
}
