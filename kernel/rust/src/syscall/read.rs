//! Linux read(2) dispatch across console, ext4, eventfd and pipe descriptors.

use super::fd_table;

const ERRNO_EBADF: i64 = -9;
const ERRNO_EFAULT: i64 = -14;
const ERRNO_EISDIR: i64 = -21;

const FD_TYPE_MASK: u32 = 0x7f;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ReadKind {
    Console,
    Ext4,
    EventFd,
    PipeRead,
    PipeWrite,
    Directory,
    Device(u32),
    Invalid,
}

fn classify_descriptor(state: u32) -> Result<ReadKind, i64> {
    if state == 0 {
        return Err(ERRNO_EBADF);
    }
    let kind = state & FD_TYPE_MASK;
    if kind == u32::from(fd_table::FD_CONSOLE) {
        return Ok(ReadKind::Console);
    }
    if let Some(index) = fd_table::device_index(kind) {
        return Ok(ReadKind::Device(index));
    }
    if kind & fd_table::FD_EXT4_READ != 0 {
        return Ok(ReadKind::Ext4);
    }
    if kind & fd_table::FD_EVENTFD != 0 {
        return Ok(ReadKind::EventFd);
    }
    if kind & fd_table::FD_PIPE_READ != 0 {
        return Ok(ReadKind::PipeRead);
    }
    if kind & fd_table::FD_PIPE_WRITE != 0 {
        return Ok(ReadKind::PipeWrite);
    }
    if kind & fd_table::FD_EXT4_DIR != 0 {
        return Ok(ReadKind::Directory);
    }
    Ok(ReadKind::Invalid)
}

/// The console has no input device yet: validate one byte and report EOF.
fn console_read_result(count: u64, buffer_writable: bool) -> i64 {
    if count == 0 || buffer_writable {
        0
    } else {
        ERRNO_EFAULT
    }
}

#[cfg(not(test))]
use super::{plan_query::kernel_user_range_writable, IrqFrame};

/// Run the Linux read(2) descriptor routing on the current syscall arguments.
#[cfg(not(test))]
pub fn kernel_user_read(frame: &mut IrqFrame) -> i64 {
    // Linux declares fd as an unsigned 32-bit argument.
    let descriptor = u64::from(frame.rdi as u32);
    let state = fd_table::kernel_user_fd_state_impl(descriptor);
    let kind = match classify_descriptor(state) {
        Ok(kind) => kind,
        Err(error) => return error,
    };

    match kind {
        ReadKind::Console => {
            let writable = frame.rdx == 0
                || kernel_user_range_writable(frame.rsi, 1) != 0;
            console_read_result(frame.rdx, writable)
        }
        ReadKind::Ext4 => {
            // SAFETY: frame is the current mutable syscall frame and the
            // adapter consumes its arguments synchronously.
            unsafe {
                super::read_ext4::kernel_user_read_ext4_compat(frame as *mut IrqFrame);
            }
            frame.rax as i64
        }
        ReadKind::EventFd => {
            // SAFETY: frame is the current mutable syscall frame and the
            // adapter validates the complete user output before modifying state.
            unsafe {
                super::eventfd::kernel_user_eventfd_read_compat(frame as *mut IrqFrame);
            }
            frame.rax as i64
        }
        ReadKind::PipeRead => {
            // SAFETY: frame is the current mutable syscall frame and the
            // adapter validates the destination before advancing the pipe.
            unsafe {
                super::pipe_io::kernel_user_pipe_read_compat(frame as *mut IrqFrame);
            }
            frame.rax as i64
        }
        ReadKind::PipeWrite | ReadKind::Invalid => ERRNO_EBADF,
        ReadKind::Directory => ERRNO_EISDIR,
        ReadKind::Device(index) => {
            if kernel_user_range_writable(frame.rsi, frame.rdx) == 0 {
                return ERRNO_EFAULT;
            }
            // SAFETY: the whole destination was just checked.
            unsafe { super::devices::read(index, frame.rsi, frame.rdx) }
        }
    }
}

/// Exercise the real syscall dispatcher and read implementation from the
/// native host harness. The kernel entry path calls the same dispatcher.
#[cfg(all(not(test), not(target_os = "none")))]
#[no_mangle]
pub extern "sysv64" fn kernel_user_read_host(fd: u64, buffer: u64, count: u64) -> i64 {
    let mut frame = IrqFrame {
        rax: super::nr::READ,
        rdi: fd,
        rsi: buffer,
        rdx: count,
        ..IrqFrame::default()
    };
    if super::dispatch::kernel_user_dispatch(&mut frame) != 1 {
        return -38;
    }
    frame.rax as i64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn descriptor_classification_preserves_the_assembly_order() {
        assert_eq!(classify_descriptor(0), Err(ERRNO_EBADF));
        assert_eq!(classify_descriptor(u32::from(fd_table::FD_CONSOLE)), Ok(ReadKind::Console));
        assert_eq!(
            classify_descriptor(fd_table::FD_EXT4_READ | fd_table::FD_EVENTFD),
            Ok(ReadKind::Ext4)
        );
        assert_eq!(
            classify_descriptor(fd_table::FD_EVENTFD | fd_table::FD_PIPE_READ),
            Ok(ReadKind::EventFd)
        );
        assert_eq!(
            classify_descriptor(fd_table::FD_PIPE_READ | fd_table::FD_PIPE_WRITE),
            Ok(ReadKind::Device(0))
        );
        assert_eq!(classify_descriptor(fd_table::FD_PIPE_WRITE), Ok(ReadKind::PipeWrite));
        assert_eq!(classify_descriptor(fd_table::FD_EXT4_DIR), Ok(ReadKind::Directory));
        assert_eq!(classify_descriptor(2), Ok(ReadKind::Invalid));
        assert_eq!(
            classify_descriptor(fd_table::FD_PIPE_READ | 0x80),
            Ok(ReadKind::PipeRead)
        );
    }

    #[test]
    fn console_read_preserves_zero_count_and_first_byte_validation() {
        assert_eq!(console_read_result(0, false), 0);
        assert_eq!(console_read_result(1, true), 0);
        assert_eq!(console_read_result(1, false), ERRNO_EFAULT);
        assert_eq!(console_read_result(u64::MAX, true), 0);
    }
}
