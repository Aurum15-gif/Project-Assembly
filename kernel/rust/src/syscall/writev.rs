//! Linux writev(2) for console, pipe and regular-file descriptors.

#[cfg(not(test))]
use super::plan_query::kernel_user_range_readable;
#[cfg(not(test))]
use super::IrqFrame;
use super::fd_table;
use core::ptr;

const ERRNO_EBADF: i64 = -9;
const ERRNO_EFAULT: i64 = -14;
const ERRNO_EINVAL: i64 = -22;
const IOV_MAX: u64 = 1024;
const IOVEC_BYTES: u64 = 16;

const COMPLETED: u32 = 1;
const EXIT: u32 = 2;
const FD_TYPE_MASK: u32 = super::fd_table::FD_TYPE_MASK;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct IoVec {
    pub(super) base: u64,
    pub(super) len: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WritevKind {
    Console,
    Pipe,
    Regular,
    Device(u32),
}

fn classify_writev_descriptor(state: u32) -> Result<WritevKind, i64> {
    if state == 0 {
        return Err(ERRNO_EBADF);
    }
    let kind = state & FD_TYPE_MASK;
    if fd_table::is_terminal(kind) {
        return Ok(WritevKind::Console);
    }
    if let Some(index) = fd_table::device_index(kind) {
        return Ok(WritevKind::Device(index));
    }
    if kind & fd_table::FD_EXT4_READ != 0 {
        return Ok(WritevKind::Regular);
    }
    if kind & fd_table::FD_EVENTFD != 0 {
        return Err(ERRNO_EINVAL);
    }
    if kind & fd_table::FD_PIPE_WRITE != 0 {
        return Ok(WritevKind::Pipe);
    }
    Err(ERRNO_EBADF)
}

fn iovec_array_bytes(count: u64) -> Result<u64, i64> {
    count.checked_mul(IOVEC_BYTES).ok_or(ERRNO_EINVAL)
}

fn add_iovec_length(total: u64, length: u64) -> Result<u64, i64> {
    match total.checked_add(length) {
        Some(value) if value <= i64::MAX as u64 => Ok(value),
        _ => Err(ERRNO_EINVAL),
    }
}

/// Read one iovec after the caller has validated the complete containing array.
///
/// # Safety
/// `address + index * 16` through the following 16 bytes must be readable.
/// The user address space must remain stable for the current syscall.
#[cfg(not(test))]
pub(super) unsafe fn read_iovec(address: u64, index: u64) -> Option<IoVec> {
    let byte_offset = index.checked_mul(IOVEC_BYTES)?;
    let entry = address.checked_add(byte_offset)?;
    let length_address = entry.checked_add(8)?;
    // SAFETY: the caller validated the complete iovec array before reading it.
    let (base, len) = unsafe {
        (
            ptr::read_unaligned(entry as *const u64),
            ptr::read_unaligned(length_address as *const u64),
        )
    };
    Some(IoVec { base, len })
}

#[cfg(not(test))]
unsafe extern "C" {
    static mut kernel_user_write_count: u64;
}

#[cfg(not(test))]
unsafe extern "sysv64" {
}

#[cfg(all(not(test), target_os = "none"))]
#[inline]
fn write_count_pointer() -> *mut u64 {
    let address: u64;
    // SAFETY: RIP-relative LEA forms the fixed flat-image counter address.
    unsafe {
        core::arch::asm!(
            "lea {}, [rip + {}]",
            out(reg) address,
            sym kernel_user_write_count,
            options(nomem, nostack, preserves_flags)
        );
    }
    address as *mut u64
}

#[cfg(all(not(test), not(target_os = "none")))]
#[inline]
fn write_count_pointer() -> *mut u64 {
    // SAFETY: the native harness exports this writable diagnostic counter.
    unsafe { ptr::addr_of_mut!(kernel_user_write_count) }
}

#[cfg(not(test))]
fn validate_iovecs(address: u64, count: u64) -> Result<u64, i64> {
    let bytes = iovec_array_bytes(count)?;
    if kernel_user_range_readable(address, bytes) == 0 {
        return Err(ERRNO_EFAULT);
    }

    let mut total = 0u64;
    let mut index = 0u64;
    while index < count {
        // SAFETY: the complete iovec array was validated above.
        let Some(iovec) = (unsafe { read_iovec(address, index) }) else {
            return Err(ERRNO_EFAULT);
        };
        if iovec.len != 0 {
            if kernel_user_range_readable(iovec.base, iovec.len) == 0 {
                return Err(ERRNO_EFAULT);
            }
            total = match add_iovec_length(total, iovec.len) {
                Ok(value) => value,
                Err(error) => return Err(error),
            };
        }
        index += 1;
    }
    Ok(total)
}

#[cfg(not(test))]
fn write_console_iovecs(address: u64, count: u64, total: u64) -> i64 {
    if total == 0 {
        return 0;
    }

    let mut index = 0u64;
    while index < count {
        // SAFETY: validation completed before output and syscall execution is serialized.
        let Some(iovec) = (unsafe { read_iovec(address, index) }) else {
            return ERRNO_EFAULT;
        };
        if iovec.len != 0 {
            // SAFETY: the complete iovec source span passed the user read-range check.
            unsafe { super::terminal::write(iovec.base, iovec.len) };
        }
        index += 1;
    }

    let counter = write_count_pointer();
    // SAFETY: the fixed kernel-owned counter remains resident during syscall entry.
    unsafe {
        let value = ptr::read_volatile(counter);
        ptr::write_volatile(counter, value.wrapping_add(1));
    }
    total as i64
}

/// Write the pieces one after another. After an error, tell how much was
/// written before it.
#[cfg(not(test))]
fn write_file_iovecs(state: u32, address: u64, count: u64) -> i64 {
    let mut written = 0;
    for index in 0..count {
        // SAFETY: the complete array was validated, and system calls run one at a time.
        let Some(piece) = (unsafe { read_iovec(address, index) }) else {
            return ERRNO_EFAULT;
        };
        if piece.len == 0 {
            continue;
        }
        let result = super::write::write_regular_file(state, piece.base, piece.len, None);
        if result < 0 {
            return if written == 0 { result } else { written };
        }
        written += result;
    }
    written
}

/// Dispatch writev(2), returning COMPLETED or EXIT for the normal SIGPIPE path.
#[cfg(not(test))]
pub fn kernel_user_writev(frame: &mut IrqFrame) -> u32 {
    let fd = u64::from(frame.rdi as u32);
    let state = fd_table::kernel_user_fd_state_impl(fd);
    if super::event_files::system_file(state).is_some() {
        let count = if frame.rdx > IOV_MAX { Err(ERRNO_EINVAL) } else { validate_iovecs(frame.rsi, frame.rdx) };
        let result = match count {
            Ok(_) => super::event_files::write_system_file(state, frame.rsi, frame.rdx),
            Err(error) => error,
        };
        frame.rax = result as u64;
        return COMPLETED;
    }
    let kind = match classify_writev_descriptor(state) {
        Ok(value) => value,
        Err(error) => {
            frame.rax = error as u64;
            return COMPLETED;
        }
    };

    if kind == WritevKind::Regular {
        // An empty write tells whether the file is open for writing.
        let allowed = super::write::write_regular_file(state, 0, 0, None);
        if allowed < 0 {
            frame.rax = allowed as u64;
            return COMPLETED;
        }
    }

    let count = frame.rdx;
    if count == 0 {
        frame.rax = 0;
        return COMPLETED;
    }
    if count > IOV_MAX {
        frame.rax = ERRNO_EINVAL as u64;
        return COMPLETED;
    }

    let total = match validate_iovecs(frame.rsi, count) {
        Ok(value) => value,
        Err(error) => {
            frame.rax = error as u64;
            return COMPLETED;
        }
    };
    if total == 0 {
        frame.rax = 0;
        return COMPLETED;
    }

    match kind {
        WritevKind::Console => {
            frame.rax = write_console_iovecs(frame.rsi, count, total) as u64;
            COMPLETED
        }
        WritevKind::Regular => {
            frame.rax = write_file_iovecs(state, frame.rsi, count) as u64;
            COMPLETED
        }
        WritevKind::Device(index) => {
            frame.rax = super::devices::write(index, total) as u64;
            COMPLETED
        }
        WritevKind::Pipe => {
            // SAFETY: validate_iovecs checked the whole vector array and every
            // non-empty source span before pipe state or ring-buffer mutation.
            match unsafe {
                super::pipe_io::write_pipe_vectored(frame.rdi, frame.rsi, count, total)
            } {
                super::pipe_io::PipeDisposition::Return(value) => {
                    frame.rax = super::fd_table::wait_if_blocking(frame.rdi, value) as u64;
                    COMPLETED
                }
                super::pipe_io::PipeDisposition::Exit(status) => {
                    frame.rdi = status;
                    EXIT
                }
            }
        }
    }
}

/// Host adapter that exercises the production Rust syscall dispatcher.
#[cfg(all(not(test), not(target_os = "none")))]
#[no_mangle]
pub extern "sysv64" fn kernel_user_writev_host(fd: u64, iovecs: u64, count: u64) -> i64 {
    let mut frame = super::IrqFrame {
        rax: super::nr::WRITEV,
        rdi: fd,
        rsi: iovecs,
        rdx: count,
        ..super::IrqFrame::default()
    };
    match super::dispatch::kernel_user_dispatch(&mut frame) {
        COMPLETED => frame.rax as i64,
        EXIT => frame.rdi as i64,
        _ => -38,
    }
}

/// Host adapter for the Linux PWRITEV2 position=-1 alias to writev(2).
#[cfg(all(not(test), not(target_os = "none")))]
#[no_mangle]
pub extern "sysv64" fn kernel_user_pwritev2_minus_one_host(
    fd: u64,
    iovecs: u64,
    count: u64,
    flags: u64,
) -> i64 {
    let mut frame = super::IrqFrame {
        rax: super::nr::PWRITEV2,
        rdi: fd,
        rsi: iovecs,
        rdx: count,
        r9: flags,
        r10: u64::MAX,
        ..super::IrqFrame::default()
    };
    match super::dispatch::kernel_user_dispatch(&mut frame) {
        COMPLETED => frame.rax as i64,
        EXIT => frame.rdi as i64,
        _ => -38,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn descriptor_routing_matches_console_pipe_eventfd_and_invalid_fds() {
        assert_eq!(classify_writev_descriptor(0), Err(ERRNO_EBADF));
        assert_eq!(
            classify_writev_descriptor(u32::from(fd_table::FD_CONSOLE)),
            Ok(WritevKind::Console)
        );
        assert_eq!(
            classify_writev_descriptor(fd_table::FD_EVENTFD | 1),
            Err(ERRNO_EINVAL)
        );
        assert_eq!(
            classify_writev_descriptor(fd_table::FD_PIPE_WRITE | 2),
            Ok(WritevKind::Pipe)
        );
        assert_eq!(
            classify_writev_descriptor(fd_table::FD_PIPE_READ | 2),
            Err(ERRNO_EBADF)
        );
        assert_eq!(
            classify_writev_descriptor(fd_table::FD_EXT4_READ | 4),
            Ok(WritevKind::Regular)
        );
    }

    #[test]
    fn iovec_array_size_and_total_length_are_checked() {
        assert_eq!(iovec_array_bytes(0), Ok(0));
        assert_eq!(iovec_array_bytes(IOV_MAX), Ok(IOV_MAX * IOVEC_BYTES));
        assert_eq!(iovec_array_bytes(u64::MAX), Err(ERRNO_EINVAL));
        assert_eq!(add_iovec_length(0, 0), Ok(0));
        assert_eq!(add_iovec_length(5, 7), Ok(12));
        assert_eq!(add_iovec_length(i64::MAX as u64, 1), Err(ERRNO_EINVAL));
        assert_eq!(add_iovec_length(u64::MAX, 1), Err(ERRNO_EINVAL));
    }
}
