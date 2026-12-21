//! Read-only console ioctl query results for the single terminal.

const TIOCGPGRP: u64 = 0x540f;
const TIOCSWINSZ: u64 = 0x5414;
const TIOCGWINSZ: u64 = 0x5413;
const FIONREAD: u64 = 0x541b;
const TIOCGSID: u64 = 0x5429;
const CONSOLE_ROWS: u16 = 24;
const CONSOLE_COLS: u16 = 80;
const INIT_PID: u32 = 1;

const ERRNO_EFAULT: i64 = -14;
const ERRNO_ENOTTY: i64 = -25;

use super::fd_table::{self, FD_CONSOLE};
use super::IrqFrame;

const FD_TYPE_MASK: u32 = 0x7f;
const ERRNO_EBADF: i64 = -9;
const CONSOLE_READONLY_REQUESTS: [u64; 4] =
    [TIOCGPGRP, TIOCGWINSZ, FIONREAD, TIOCGSID];

#[cfg(target_os = "none")]
extern "C" {
    static mut kernel_user_winsize: u64;
    static mut kernel_user_winsize_set: u8;
}

#[cfg(target_os = "none")]
fn console_winsize_state() -> (u64, u64) {
    let value_address: u64;
    let set_address: u64;
    // SAFETY: RIP-relative LEA obtains the two NASM-owned BSS addresses
    // without introducing GOT relocations into the flat kernel image.
    unsafe {
        core::arch::asm!(
            "lea {value}, [rip + {winsize}]",
            "lea {set}, [rip + {winsize_set}]",
            value = out(reg) value_address,
            set = out(reg) set_address,
            winsize = sym kernel_user_winsize,
            winsize_set = sym kernel_user_winsize_set,
            options(nomem, nostack, preserves_flags)
        );
    }
    // SAFETY: the terminal state words are kernel-owned and remain resident.
    unsafe {
        (
            u64::from(core::ptr::read_volatile(set_address as *const u8)),
            core::ptr::read_volatile(value_address as *const u64),
        )
    }
}

#[cfg(not(target_os = "none"))]
fn console_winsize_state() -> (u64, u64) {
    (0, 0)
}

/// Route only read-only console queries to Rust. Other descriptors and
/// terminal-mutation requests remain in the existing NASM fallback path.
fn dispatch_with_validator<F>(
    frame: &IrqFrame,
    fd_state: u32,
    winsize_set: u64,
    saved_winsize: u64,
    is_writable: F,
) -> Option<i64>
where
    F: FnMut(u64, u64) -> bool,
{
    if fd_state == 0 {
        return Some(ERRNO_EBADF);
    }
    if fd_state & FD_TYPE_MASK != u32::from(FD_CONSOLE) {
        return None;
    }

    let request = u64::from(frame.rsi as u32);
    if !CONSOLE_READONLY_REQUESTS.contains(&request) {
        return None;
    }

    // SAFETY: the dispatcher forwards the untrusted pointer only to a helper
    // that validates the complete output extent before writing any result.
    Some(unsafe {
        ioctl_readonly_with_validator(
            request,
            frame.rdx,
            winsize_set,
            saved_winsize,
            is_writable,
        )
    })
}

/// Linux syscall-dispatch adapter for console read-only ioctl queries.
#[cfg(not(test))]
pub fn read_from_frame(frame: &IrqFrame) -> Option<i64> {
    let descriptor = u64::from(frame.rdi as u32);
    let fd_state = fd_table::kernel_user_fd_state_impl(descriptor);
    let (winsize_set, saved_winsize) = console_winsize_state();
    dispatch_with_validator(
        frame,
        fd_state,
        winsize_set,
        saved_winsize,
        |address, length| {
            // SAFETY: the user-range predicate checks the complete output.
            unsafe { kernel_user_range_writable(address, length) != 0 }
        },
    )
}

#[cfg(not(test))]
extern "sysv64" {
    fn kernel_user_range_writable(address: u64, length: u64) -> u32;
}

/// Validate and write one of the supported, read-only console ioctl results.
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
            (8u64, value)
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

/// Linux console ioctl query implementation.
#[no_mangle]
pub extern "sysv64" fn kernel_user_ioctl_readonly(
    request: u64,
    argument: u64,
    winsize_set: u64,
    saved_winsize: u64,
) -> i64 {
    let writable = |address, length| {
        // SAFETY: the process load plan remains stable for the syscall.
        unsafe { kernel_user_range_writable(address, length) != 0 }
    };
    // The Linux command argument is an unsigned int.
    let request = u64::from(request as u32);
    // SAFETY: the range checker covers every byte of the selected record.
    unsafe { ioctl_readonly_with_validator(request, argument, winsize_set, saved_winsize, writable) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dispatch_routes_only_supported_console_queries() {
        let mut frame = IrqFrame::default();
        frame.rdi = 1;
        frame.rsi = TIOCGPGRP;
        let mut output = [0u8; 4];
        frame.rdx = output.as_mut_ptr() as u64;
        let mut seen = None;
        let result = dispatch_with_validator(&frame, u32::from(FD_CONSOLE), 0, 0, |address, size| {
            seen = Some((address, size));
            address == output.as_mut_ptr() as u64 && size == 4
        });
        assert_eq!(result, Some(0));
        assert_eq!(seen, Some((output.as_mut_ptr() as u64, 4)));
        assert_eq!(u32::from_ne_bytes(output), INIT_PID);

        frame.rsi = TIOCSWINSZ;
        assert_eq!(
            dispatch_with_validator(&frame, u32::from(FD_CONSOLE), 0, 0, |_, _| true),
            None
        );
        assert_eq!(
            dispatch_with_validator(&frame, fd_table::FD_PIPE_READ, 0, 0, |_, _| true),
            None
        );
        assert_eq!(
            dispatch_with_validator(&frame, 0, 0, 0, |_, _| true),
            Some(ERRNO_EBADF)
        );
    }

    #[test]
    fn dispatch_preserves_saved_console_winsize() {
        let mut storage = [0u8; 8];
        let mut frame = IrqFrame::default();
        frame.rdi = 1;
        frame.rsi = TIOCGWINSZ;
        frame.rdx = storage.as_mut_ptr() as u64;
        let saved = 0x1234_5678_9abc_def0;
        let result = dispatch_with_validator(
            &frame,
            u32::from(FD_CONSOLE),
            1,
            saved,
            |_, size| size == 8,
        );
        assert_eq!(result, Some(0));
        assert_eq!(u64::from_ne_bytes(storage), saved);
    }

    #[test]
    fn pgrp_sid_and_fionread_write_four_byte_values() {
        for (request, expected) in [
            (TIOCGPGRP, INIT_PID),
            (TIOCGSID, INIT_PID),
            (FIONREAD, 0),
        ] {
            let mut bytes = [0xa5u8; 6];
            let pointer = bytes.as_mut_ptr().wrapping_add(1) as u64;
            // SAFETY: the local buffer contains the complete unaligned 4-byte result.
            let result = unsafe {
                ioctl_readonly_with_validator(request, pointer, 0, 0, |address, size| {
                    address == pointer && size == 4
                })
            };
            assert_eq!(result, 0);
            assert_eq!(bytes[0], 0xa5);
            assert_eq!(&bytes[1..5], &expected.to_ne_bytes());
            assert_eq!(bytes[5], 0xa5);
        }
    }

    #[test]
    fn winsize_uses_default_dimensions_or_saved_record() {
        let mut bytes = [0xa5u8; 10];
        let pointer = bytes.as_mut_ptr().wrapping_add(1) as u64;
        // SAFETY: bytes 1..9 are a writable winsize record.
        let default_result = unsafe {
            ioctl_readonly_with_validator(TIOCGWINSZ, pointer, 0, u64::MAX, |_, size| size == 8)
        };
        assert_eq!(default_result, 0);
        let expected = u64::from(CONSOLE_ROWS) | (u64::from(CONSOLE_COLS) << 16);
        assert_eq!(&bytes[1..9], &expected.to_ne_bytes());
        assert_eq!(bytes[0], 0xa5);
        assert_eq!(bytes[9], 0xa5);

        let stored = 0x1234_5678_9abc_def0;
        // SAFETY: bytes 1..9 remain a writable record.
        let stored_result = unsafe {
            ioctl_readonly_with_validator(TIOCGWINSZ, pointer, 1, stored, |_, size| size == 8)
        };
        assert_eq!(stored_result, 0);
        assert_eq!(&bytes[1..9], &stored.to_ne_bytes());
    }

    #[test]
    fn bad_output_range_returns_efault_without_changing_memory() {
        let mut bytes = [0xa5u8; 8];
        let pointer = bytes.as_mut_ptr() as u64;
        // SAFETY: the validator rejects the range before the first write.
        let result = unsafe {
            ioctl_readonly_with_validator(TIOCGWINSZ, pointer, 0, 0, |_, _| false)
        };
        assert_eq!(result, ERRNO_EFAULT);
        assert_eq!(bytes, [0xa5; 8]);
    }

    #[test]
    fn unsupported_request_returns_enotty_before_range_validation() {
        let mut calls = 0;
        // SAFETY: unsupported requests return without accessing the pointer.
        let result = unsafe {
            ioctl_readonly_with_validator(0xdead, 0, 0, 0, |_, _| {
                calls += 1;
                false
            })
        };
        assert_eq!(result, ERRNO_ENOTTY);
        assert_eq!(calls, 0);
    }
}
