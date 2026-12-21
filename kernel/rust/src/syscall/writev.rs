//! Linux writev(2) to the serial console and bounded pipe ring buffers.

use super::{fd_table, plan_query::kernel_user_range_readable, IrqFrame};

const ERRNO_EIO: i64 = -5;
const ERRNO_EBADF: i64 = -9;
const ERRNO_EFAULT: i64 = -14;
const ERRNO_EINVAL: i64 = -22;
const ERRNO_EPIPE: i64 = -32;
const ERRNO_EAGAIN: i64 = -11;

const FD_TYPE_MASK: u32 = 0x7f;
const IOVEC_SIZE: u64 = 16;
const IOV_MAX: u64 = 1024;
const PIPE_CAPACITY: u32 = 4096;
const PIPE_HEAD_OFFSET: usize = 4096;
const PIPE_COUNT_OFFSET: usize = 4100;
const PIPE_READERS_OFFSET: usize = fd_table::PIPE_READERS_OFFSET;

const SIGPIPE: u64 = 13;
const SIGNAL_EXIT_BASE: u64 = 128;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WritevTarget {
    Console,
    Pipe(usize),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Iovec {
    base: u64,
    length: u64,
}

/// The syscall dispatcher consumes Exit as a process-exit disposition, not RAX.
pub(super) enum WritevDisposition {
    Return(i64),
    Exit(u64),
}

#[cfg(not(test))]
unsafe extern "C" {
    static mut kernel_user_pipes: [u8; fd_table::PIPE_COUNT * fd_table::PIPE_SIZE];
    static mut kernel_user_write_count: u64;
}

#[cfg(not(test))]
unsafe extern "sysv64" {
    fn kernel_user_signal_handler(signum: u64) -> u64;
}

#[cfg(target_os = "none")]
unsafe extern "sysv64" {
    fn arch_serial_write_bytes(data: *const u8, count: usize);
}

#[cfg(all(not(target_os = "none"), not(test)))]
fn arch_serial_write_bytes(_data: *const u8, _count: usize) {}

#[cfg(target_os = "none")]
#[inline]
fn pipes_pointer() -> *mut u8 {
    let address: u64;
    // SAFETY: RIP-relative LEA forms the kernel-owned pipe array address
    // without producing a GOT relocation in the flat kernel image.
    unsafe {
        core::arch::asm!(
            "lea {}, [rip + {}]",
            out(reg) address,
            sym kernel_user_pipes,
            options(nomem, nostack, preserves_flags)
        );
    }
    address as *mut u8
}

#[cfg(all(not(target_os = "none"), not(test)))]
#[inline]
fn pipes_pointer() -> *mut u8 {
    // SAFETY: the host harness exports the same fixed pipe array.
    unsafe { core::ptr::addr_of_mut!(kernel_user_pipes).cast::<u8>() }
}

#[inline]
fn writev_target(state: u32) -> Result<WritevTarget, i64> {
    if state == 0 {
        return Err(ERRNO_EBADF);
    }
    let kind = state & FD_TYPE_MASK;
    if kind == u32::from(fd_table::FD_CONSOLE) {
        return Ok(WritevTarget::Console);
    }
    if kind & fd_table::FD_EVENTFD != 0 {
        return Err(ERRNO_EINVAL);
    }
    if kind & fd_table::FD_PIPE_WRITE != 0 {
        let index = (kind & fd_table::FD_PIPE_INDEX_MASK) as usize;
        if index >= fd_table::PIPE_COUNT {
            return Err(ERRNO_EBADF);
        }
        return Ok(WritevTarget::Pipe(index));
    }
    Err(ERRNO_EBADF)
}

/// Return the checked iovec-array byte length, with zero-count precedence.
fn iovec_array_bytes(count: u64) -> Result<Option<u64>, i64> {
    if count == 0 {
        return Ok(None);
    }
    if count > IOV_MAX {
        return Err(ERRNO_EINVAL);
    }
    let Some(bytes) = count.checked_mul(IOVEC_SIZE) else {
        return Err(ERRNO_EINVAL);
    };
    Ok(Some(bytes))
}

/// Validate the whole iovec table before any user buffer is read.
#[cfg(not(test))]
fn validate_iovec_array(address: u64, count: u64) -> Result<bool, i64> {
    let bytes = match iovec_array_bytes(count)? {
        Some(bytes) => bytes,
        None => return Ok(false),
    };
    // SAFETY: this helper only validates a user virtual range and reads no memory.
    if kernel_user_range_readable(address, bytes) == 0 {
        return Err(ERRNO_EFAULT);
    }
    Ok(true)
}

/// Read one entry from the already-validated iovec table.
/// # Safety
/// The caller must validate count * sizeof(iovec) bytes at address first.
#[cfg(not(test))]
unsafe fn read_iovec(address: u64, index: u64) -> Option<Iovec> {
    let offset = index.checked_mul(IOVEC_SIZE)?;
    let entry = address.checked_add(offset)?;
    let length_address = entry.checked_add(8)?;
    // SAFETY: the complete iovec array was checked before this read.
    let (base, length) = unsafe {
        (
            core::ptr::read_unaligned(entry as *const u64),
            core::ptr::read_unaligned(length_address as *const u64),
        )
    };
    Some(Iovec { base, length })
}

/// Validate all non-empty user buffers and total their lengths before writing.
#[cfg(not(test))]
fn validate_iovec_buffers(address: u64, count: u64) -> Result<u64, i64> {
    let mut total = 0u64;
    let mut index = 0u64;
    while index < count {
        // SAFETY: the iovec table range was validated before this loop.
        let Some(vector) = (unsafe { read_iovec(address, index) }) else {
            return Err(ERRNO_EFAULT);
        };
        if vector.length != 0 {
            // SAFETY: validates the entire data buffer without reading it.
            if kernel_user_range_readable(vector.base, vector.length) == 0 {
                return Err(ERRNO_EFAULT);
            }
            let Some(next) = total.checked_add(vector.length) else {
                return Err(ERRNO_EINVAL);
            };
            total = next;
        }
        index += 1;
    }
    Ok(total)
}

/// Calculate how many pipe bytes can be committed for one writev operation.
fn pipe_write_length(queued: u32, requested: u64) -> Result<u32, i64> {
    if queued >= PIPE_CAPACITY {
        return Err(ERRNO_EAGAIN);
    }
    let free = PIPE_CAPACITY - queued;
    if requested <= u64::from(PIPE_CAPACITY) {
        if requested > u64::from(free) {
            return Err(ERRNO_EAGAIN);
        }
        return Ok(requested as u32);
    }
    Ok(core::cmp::min(requested, u64::from(free)) as u32)
}

/// Map the single-task SIGPIPE action to process exit or -EPIPE.
fn sigpipe_disposition(handler: u64) -> WritevDisposition {
    if handler == 0 {
        WritevDisposition::Exit(SIGNAL_EXIT_BASE + SIGPIPE)
    } else {
        WritevDisposition::Return(ERRNO_EPIPE)
    }
}

/// Return the ring-buffer copy split and next head for a bounded write.
fn ring_copy_plan(head: u32, length: u32) -> Option<(usize, usize, u32)> {
    if head >= PIPE_CAPACITY || length > PIPE_CAPACITY {
        return None;
    }
    let first = core::cmp::min(length, PIPE_CAPACITY - head);
    let wrapped = length - first;
    let next_head = head.wrapping_add(length) & (PIPE_CAPACITY - 1);
    Some((first as usize, wrapped as usize, next_head))
}

/// Copy one validated user iovec chunk into the ring and return its next head.
/// # Safety
/// Source must be readable for length bytes, row must be a complete pipe row,
/// and head/length must remain inside the pipe's fixed 4096-byte ring.
#[cfg(not(test))]
unsafe fn copy_user_to_ring(
    row: *mut u8,
    head: u32,
    source: u64,
    length: u32,
) -> Option<u32> {
    let (first, wrapped, next_head) = ring_copy_plan(head, length)?;
    let source_second = source.checked_add(first as u64)?;
    // SAFETY: the complete user source range was validated before writes begin;
    // row and head/length are bounded by the fixed pipe resource table.
    unsafe {
        core::ptr::copy_nonoverlapping(
            source as *const u8,
            row.add(head as usize),
            first,
        );
        if wrapped != 0 {
            core::ptr::copy_nonoverlapping(
                source_second as *const u8,
                row,
                wrapped,
            );
        }
    }
    Some(next_head)
}

#[cfg(not(test))]
#[inline]
unsafe fn pipe_read_u32(row: *const u8, offset: usize) -> u32 {
    // SAFETY: head/count are aligned u32 fields inside a fixed pipe row.
    unsafe { core::ptr::read_volatile(row.add(offset).cast::<u32>()) }
}

#[cfg(not(test))]
#[inline]
unsafe fn pipe_read_u8(row: *const u8, offset: usize) -> u8 {
    // SAFETY: the reader count is a byte inside the fixed pipe row.
    unsafe { core::ptr::read_volatile(row.add(offset)) }
}

#[cfg(not(test))]
#[inline]
unsafe fn pipe_write_u32(row: *mut u8, offset: usize, value: u32) {
    // SAFETY: head/count are aligned u32 fields inside a fixed pipe row.
    unsafe { core::ptr::write_volatile(row.add(offset).cast::<u32>(), value) };
}

#[cfg(not(test))]
fn pipe_row_pointer(index: usize) -> Option<*mut u8> {
    if index >= fd_table::PIPE_COUNT {
        return None;
    }
    let offset = index.checked_mul(fd_table::PIPE_SIZE)?;
    // SAFETY: index selects one row in the fixed-size pipe resource array.
    Some(unsafe { pipes_pointer().add(offset) })
}

#[cfg(not(test))]
fn write_console(iov: u64, count: u64, total: u64) -> i64 {
    let mut index = 0u64;
    while index < count {
        // SAFETY: the complete iovec table was validated before writing.
        let Some(vector) = (unsafe { read_iovec(iov, index) }) else {
            return ERRNO_EFAULT;
        };
        if vector.length != 0 {
            // SAFETY: every non-empty buffer was validated in the full preflight.
            unsafe {
                #[cfg(target_os = "none")]
                arch_serial_write_bytes(vector.base as *const u8, vector.length as usize);
                #[cfg(all(not(target_os = "none"), not(test)))]
                arch_serial_write_bytes(vector.base as *const u8, vector.length as usize);
            }
        }
        index += 1;
    }
    // Match writev's one-count-per-syscall behavior for console output.
    // SAFETY: syscall entry serializes updates to this diagnostic counter.
    unsafe {
        let counter = core::ptr::addr_of_mut!(kernel_user_write_count);
        core::ptr::write_volatile(counter, core::ptr::read_volatile(counter).wrapping_add(1));
    }
    0
}

#[cfg(not(test))]
fn write_pipe(index: usize, iov: u64, iovcnt: u64, requested: u64) -> WritevDisposition {
    let Some(row) = pipe_row_pointer(index) else {
        return WritevDisposition::Return(ERRNO_EIO);
    };
    // SAFETY: the selected row is a fixed kernel pipe resource.
    if unsafe { pipe_read_u8(row, PIPE_READERS_OFFSET) } == 0 {
        // SAFETY: kernel_user_signal_handler only looks up the current handler.
        let handler = unsafe { kernel_user_signal_handler(SIGPIPE) };
        return sigpipe_disposition(handler);
    }
    // SAFETY: count/head are fields inside the validated pipe resource row.
    let queued = unsafe { pipe_read_u32(row, PIPE_COUNT_OFFSET) };
    let head = unsafe { pipe_read_u32(row, PIPE_HEAD_OFFSET) };
    if head >= PIPE_CAPACITY {
        return WritevDisposition::Return(ERRNO_EIO);
    }
    let amount = match pipe_write_length(queued, requested) {
        Ok(amount) => amount,
        Err(error) => return WritevDisposition::Return(error),
    };
    if amount == 0 {
        return WritevDisposition::Return(0);
    }

    let mut index_iov = 0u64;
    let mut left = amount;
    let mut write_head = head;
    while index_iov < iovcnt && left != 0 {
        // SAFETY: the iovec table and every non-empty source buffer were
        // validated before this pipe is mutated.
        let Some(vector) = (unsafe { read_iovec(iov, index_iov) }) else {
            return WritevDisposition::Return(ERRNO_EFAULT);
        };
        let chunk = core::cmp::min(vector.length, u64::from(left)) as u32;
        if chunk != 0 {
            // SAFETY: the preflight validated the complete source vector and
            // the helper bounds its destination to the fixed pipe ring.
            let Some(next_head) =
                (unsafe { copy_user_to_ring(row, write_head, vector.base, chunk) })
            else {
                return WritevDisposition::Return(ERRNO_EIO);
            };
            write_head = next_head;
            left -= chunk;
        }
        index_iov += 1;
    }
    if left != 0 {
        return WritevDisposition::Return(ERRNO_EIO);
    }
    // SAFETY: head/count are the two aligned words inside the same fixed row.
    unsafe {
        pipe_write_u32(row, PIPE_HEAD_OFFSET, write_head);
        pipe_write_u32(row, PIPE_COUNT_OFFSET, queued + amount);
    }
    WritevDisposition::Return(i64::from(amount))
}

/// Linux writev(fd, iov, iovcnt), after descriptor and complete user-buffer preflight.
#[cfg(not(test))]
pub(super) fn kernel_user_writev(
    fd: u64,
    iov: u64,
    iovcnt: u64,
) -> WritevDisposition {
    let state = fd_table::kernel_user_fd_state_impl(u64::from(fd as u32));
    let target = match writev_target(state) {
        Ok(target) => target,
        Err(error) => return WritevDisposition::Return(error),
    };
    let bytes = match iovec_array_bytes(iovcnt) {
        Ok(Some(bytes)) => bytes,
        Ok(None) => return WritevDisposition::Return(0),
        Err(error) => return WritevDisposition::Return(error),
    };
    // SAFETY: this helper checks the user iovec metadata range.
    if kernel_user_range_readable(iov, bytes) == 0 {
        return WritevDisposition::Return(ERRNO_EFAULT);
    }
    let total = match validate_iovec_buffers(iov, iovcnt) {
        Ok(total) => total,
        Err(error) => return WritevDisposition::Return(error),
    };
    if total == 0 {
        return WritevDisposition::Return(0);
    }
    match target {
        WritevTarget::Console => WritevDisposition::Return(write_console(iov, iovcnt, total)),
        WritevTarget::Pipe(index) => write_pipe(index, iov, iovcnt, total),
    }
}


/// SysV adapter for the PWRITEV2 current-position path retained in entry.asm.
///
/// # Safety
/// frame must be a writable pointer to the current kernel-owned IRQ frame.
#[cfg(not(test))]
#[no_mangle]
pub unsafe extern "sysv64" fn kernel_user_writev_compat(frame: *mut IrqFrame) -> u32 {
    if frame.is_null() {
        return 0;
    }
    // SAFETY: the assembly adapter passes the current writable IRQ frame.
    let frame = unsafe { &mut *frame };
    match kernel_user_writev(frame.rdi, frame.rsi, frame.rdx) {
        WritevDisposition::Return(value) => {
            frame.rax = value as u64;
            0
        }
        WritevDisposition::Exit(status) => {
            frame.rdi = status;
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn descriptor_validation_preserves_writev_error_precedence() {
        assert_eq!(writev_target(0), Err(ERRNO_EBADF));
        assert_eq!(
            writev_target(u32::from(fd_table::FD_CONSOLE)),
            Ok(WritevTarget::Console)
        );
        assert_eq!(writev_target(fd_table::FD_EVENTFD), Err(ERRNO_EINVAL));
        assert_eq!(
            writev_target(fd_table::FD_PIPE_WRITE | 3),
            Ok(WritevTarget::Pipe(3))
        );
        assert_eq!(
            writev_target(fd_table::FD_PIPE_READ | 3),
            Err(ERRNO_EBADF)
        );
        assert_eq!(
            writev_target(fd_table::FD_EXT4_READ | 2),
            Err(ERRNO_EBADF)
        );
    }

    #[test]
    fn vector_count_zero_precedes_iov_max_but_descriptor_check_is_separate() {
        assert_eq!(iovec_array_bytes(0), Ok(None));
        assert_eq!(iovec_array_bytes(1), Ok(Some(IOVEC_SIZE)));
        assert_eq!(iovec_array_bytes(IOV_MAX), Ok(Some(IOV_MAX * IOVEC_SIZE)));
        assert_eq!(iovec_array_bytes(IOV_MAX + 1), Err(ERRNO_EINVAL));
    }

    #[test]
    fn pipe_atomicity_and_partial_write_lengths_match_pipe_buf_rules() {
        assert_eq!(pipe_write_length(0, 0), Ok(0));
        assert_eq!(pipe_write_length(0, u64::from(PIPE_CAPACITY)), Ok(PIPE_CAPACITY));
        assert_eq!(pipe_write_length(1, u64::from(PIPE_CAPACITY)), Err(ERRNO_EAGAIN));
        assert_eq!(pipe_write_length(PIPE_CAPACITY - 10, 20), Err(ERRNO_EAGAIN));
        assert_eq!(pipe_write_length(PIPE_CAPACITY - 10, 5000), Ok(10));
        assert_eq!(pipe_write_length(PIPE_CAPACITY, 1), Err(ERRNO_EAGAIN));
        assert_eq!(pipe_write_length(PIPE_CAPACITY + 1, 1), Err(ERRNO_EAGAIN));
    }

    #[test]
    fn sigpipe_default_terminates_but_ignored_or_handled_returns_epipe() {
        assert!(matches!(
            sigpipe_disposition(0),
            WritevDisposition::Exit(141)
        ));
        assert!(matches!(
            sigpipe_disposition(1),
            WritevDisposition::Return(ERRNO_EPIPE)
        ));
        assert!(matches!(
            sigpipe_disposition(0x1000),
            WritevDisposition::Return(ERRNO_EPIPE)
        ));
    }

    #[test]
    fn ring_copy_plan_wraps_without_crossing_pipe_capacity() {
        assert_eq!(ring_copy_plan(0, 8), Some((8, 0, 8)));
        assert_eq!(ring_copy_plan(PIPE_CAPACITY - 4, 8), Some((4, 4, 4)));
        assert_eq!(ring_copy_plan(PIPE_CAPACITY, 1), None);
        assert_eq!(ring_copy_plan(0, PIPE_CAPACITY + 1), None);
    }
}
