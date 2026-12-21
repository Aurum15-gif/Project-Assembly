//! Linux readv(2) over console EOF and the bounded pipe ring buffers.

use super::{
    fd_table,
    plan_query::{kernel_user_range_readable, kernel_user_range_writable},
};

const ERRNO_EIO: i64 = -5;
const ERRNO_EBADF: i64 = -9;
const ERRNO_EFAULT: i64 = -14;
const ERRNO_EINVAL: i64 = -22;
const ERRNO_EISDIR: i64 = -21;
const ERRNO_EAGAIN: i64 = -11;

const FD_TYPE_MASK: u32 = 0x7f;
const IOVEC_SIZE: u64 = 16;
const IOV_MAX: u64 = 1024;
const PIPE_CAPACITY: u32 = 4096;
const PIPE_HEAD_OFFSET: usize = 4096;
const PIPE_COUNT_OFFSET: usize = 4100;
const PIPE_WRITERS_OFFSET: usize = fd_table::PIPE_WRITERS_OFFSET;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ReadvTarget {
    Console,
    Pipe(usize),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Iovec {
    base: u64,
    length: u64,
}

#[cfg(not(test))]
extern "C" {
    static mut kernel_user_pipes: [u8; fd_table::PIPE_COUNT * fd_table::PIPE_SIZE];
}

#[cfg(target_os = "none")]
#[inline]
fn pipes_pointer() -> *mut u8 {
    let address: u64;
    // SAFETY: RIP-relative LEA obtains the kernel-owned pipe array without
    // introducing a GOT relocation into the flat kernel image.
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

/// Apply readv descriptor checks in the original syscall precedence order.
fn readv_target(state: u32) -> Result<ReadvTarget, i64> {
    if state == 0 {
        return Err(ERRNO_EBADF);
    }
    let kind = state & FD_TYPE_MASK;
    if kind == u32::from(fd_table::FD_CONSOLE) {
        return Ok(ReadvTarget::Console);
    }
    if kind & fd_table::FD_EXT4_READ != 0 {
        return Err(ERRNO_EBADF);
    }
    if kind & fd_table::FD_EVENTFD != 0 {
        return Err(ERRNO_EINVAL);
    }
    if kind & fd_table::FD_PIPE_READ != 0 {
        let index = (kind & fd_table::FD_PIPE_INDEX_MASK) as usize;
        if index >= fd_table::PIPE_COUNT {
            return Err(ERRNO_EBADF);
        }
        return Ok(ReadvTarget::Pipe(index));
    }
    if kind & fd_table::FD_PIPE_WRITE != 0 {
        return Err(ERRNO_EBADF);
    }
    if kind & fd_table::FD_EXT4_DIR != 0 {
        return Err(ERRNO_EISDIR);
    }
    Err(ERRNO_EBADF)
}

/// Return the checked iovec-array size or -EINVAL for a count above IOV_MAX.
fn iovec_array_bytes(count: u64) -> Result<Option<u64>, i64> {
    if count > IOV_MAX {
        return Err(ERRNO_EINVAL);
    }
    if count == 0 {
        return Ok(None);
    }
    let Some(bytes) = count.checked_mul(IOVEC_SIZE) else {
        return Err(ERRNO_EINVAL);
    };
    Ok(Some(bytes))
}

/// Return an EOF/would-block result for an empty pipe; non-empty pipes continue.
fn empty_pipe_result(count: u32, writers: u8) -> Option<i64> {
    if count != 0 {
        None
    } else if writers == 0 {
        Some(0)
    } else {
        Some(ERRNO_EAGAIN)
    }
}

#[cfg(not(test))]
fn validate_iovec_array(address: u64, count: u64) -> Result<bool, i64> {
    let bytes = match iovec_array_bytes(count)? {
        Some(bytes) => bytes,
        None => return Ok(false),
    };
    if kernel_user_range_readable(address, bytes) == 0 {
        return Err(ERRNO_EFAULT);
    }
    Ok(true)
}

/// Read one already-validated iovec using unaligned loads.
#[cfg(not(test))]
unsafe fn read_iovec(address: u64, index: u64) -> Option<Iovec> {
    let offset = index.checked_mul(IOVEC_SIZE)?;
    let entry = address.checked_add(offset)?;
    let length_address = entry.checked_add(8)?;
    // SAFETY: the full count * sizeof(iovec) table was validated before entry.
    let (base, length) = unsafe {
        (
            core::ptr::read_unaligned(entry as *const u64),
            core::ptr::read_unaligned(length_address as *const u64),
        )
    };
    Some(Iovec { base, length })
}

#[cfg(not(test))]
#[inline]
fn pipe_row_pointer(index: usize) -> Option<*mut u8> {
    if index >= fd_table::PIPE_COUNT {
        return None;
    }
    let offset = index.checked_mul(fd_table::PIPE_SIZE)?;
    // SAFETY: index selects one row in the fixed kernel pipe array.
    Some(unsafe { pipes_pointer().add(offset) })
}

#[cfg(not(test))]
#[inline]
unsafe fn pipe_read_u32(row: *const u8, offset: usize) -> u32 {
    // SAFETY: head/count are aligned u32 fields inside a fixed pipe row.
    unsafe { core::ptr::read_volatile(row.add(offset).cast::<u32>()) }
}

#[cfg(not(test))]
#[inline]
unsafe fn pipe_write_u32(row: *mut u8, offset: usize, value: u32) {
    // SAFETY: head/count are aligned u32 fields inside a fixed pipe row.
    unsafe { core::ptr::write_volatile(row.add(offset).cast::<u32>(), value) };
}

#[cfg(not(test))]
#[inline]
unsafe fn pipe_read_u8(row: *const u8, offset: usize) -> u8 {
    // SAFETY: writer count is a byte inside the fixed pipe row.
    unsafe { core::ptr::read_volatile(row.add(offset)) }
}

/// Compute the two copy lengths and next ring head without touching memory.
fn ring_copy_plan(head: u32, length: u32) -> Option<(usize, usize, u32)> {
    if head >= PIPE_CAPACITY || length > PIPE_CAPACITY {
        return None;
    }
    let first = core::cmp::min(length, PIPE_CAPACITY - head);
    let wrapped = length - first;
    let next_head = head.wrapping_add(length) & (PIPE_CAPACITY - 1);
    Some((first as usize, wrapped as usize, next_head))
}

/// Copy one validated chunk from the ring into a writable user iovec range.
///
/// # Safety
/// row must point to a complete pipe row, and destination must be writable
/// for length bytes for the duration of this call.
unsafe fn copy_ring_chunk(
    row: *const u8,
    head: u32,
    destination: u64,
    length: u32,
) -> Option<u32> {
    let (first, wrapped, next_head) = ring_copy_plan(head, length)?;
    let destination_second = destination.checked_add(first as u64)?;
    // SAFETY: caller validated the complete destination range. row is a
    // pinned pipe row, and head/length are bounded by the ring capacity.
    unsafe {
        core::ptr::copy_nonoverlapping(
            row.add(head as usize),
            destination as *mut u8,
            first,
        );
        if wrapped != 0 {
            core::ptr::copy_nonoverlapping(
                row,
                destination_second as *mut u8,
                wrapped,
            );
        }
    }
    Some(next_head)
}

#[cfg(not(test))]
fn readv_pipe(index: usize, iov: u64, iovcnt: u64) -> i64 {
    let Some(row) = pipe_row_pointer(index) else {
        return ERRNO_EIO;
    };
    // SAFETY: row points to one of the bounded fixed-size pipe records.
    let initial_count = unsafe { pipe_read_u32(row, PIPE_COUNT_OFFSET) };
    if initial_count > PIPE_CAPACITY {
        return ERRNO_EIO;
    }
    // SAFETY: writer count is in the same fixed pipe record.
    let writers = unsafe { pipe_read_u8(row, PIPE_WRITERS_OFFSET) };
    if let Some(result) = empty_pipe_result(initial_count, writers) {
        return result;
    }

    let mut transferred = 0u64;
    let mut index = 0u64;
    while index < iovcnt {
        // SAFETY: the full iovec array was validated before entering this loop.
        let Some(vector) = (unsafe { read_iovec(iov, index) }) else {
            return if transferred == 0 { ERRNO_EFAULT } else { transferred as i64 };
        };
        // SAFETY: read the producer/consumer state from the selected pipe row.
        let available = unsafe { pipe_read_u32(row, PIPE_COUNT_OFFSET) };
        if available > PIPE_CAPACITY {
            return if transferred == 0 { ERRNO_EIO } else { transferred as i64 };
        }
        if available == 0 {
            break;
        }
        let candidate = core::cmp::min(vector.length, u64::from(available));
        if candidate == 0 {
            index += 1;
            continue;
        }
        if kernel_user_range_writable(vector.base, candidate) == 0 {
            return if transferred == 0 { ERRNO_EFAULT } else { transferred as i64 };
        }

        // Re-read ring state after the range check. Cap the next amount by
        // candidate so the destination span cannot exceed the checked range.
        // SAFETY: the pipe row remains allocated while its descriptor is open.
        let current_count = unsafe { pipe_read_u32(row, PIPE_COUNT_OFFSET) };
        let current_head = unsafe { pipe_read_u32(row, PIPE_HEAD_OFFSET) };
        if current_count > PIPE_CAPACITY || current_head >= PIPE_CAPACITY {
            return if transferred == 0 { ERRNO_EIO } else { transferred as i64 };
        }
        let amount = core::cmp::min(
            core::cmp::min(vector.length, u64::from(current_count)),
            candidate,
        ) as u32;
        if amount == 0 {
            index += 1;
            continue;
        }
        // SAFETY: the complete amount-byte user range was validated above.
        let Some(next_head) =
            (unsafe { copy_ring_chunk(row, current_head, vector.base, amount) })
        else {
            return if transferred == 0 { ERRNO_EIO } else { transferred as i64 };
        };
        // SAFETY: these words remain within this fixed pipe record.
        unsafe {
            pipe_write_u32(row, PIPE_HEAD_OFFSET, next_head);
            pipe_write_u32(row, PIPE_COUNT_OFFSET, current_count - amount);
        }
        transferred += u64::from(amount);
        index += 1;
    }
    transferred as i64
}

/// Linux readv(fd, iov, iovcnt).
#[cfg(not(test))]
#[no_mangle]
pub extern "sysv64" fn kernel_user_readv(fd: u64, iov: u64, iovcnt: u64) -> i64 {
    // Linux declares fd as unsigned int, but iovcnt is an unsigned long.
    let state = fd_table::kernel_user_fd_state_impl(u64::from(fd as u32));
    let target = match readv_target(state) {
        Ok(target) => target,
        Err(error) => return error,
    };
    let has_vectors = match validate_iovec_array(iov, iovcnt) {
        Ok(has_vectors) => has_vectors,
        Err(error) => return error,
    };
    if !has_vectors {
        return 0;
    }
    match target {
        // The console has no input source yet, so validated iovecs observe EOF.
        ReadvTarget::Console => 0,
        ReadvTarget::Pipe(index) => readv_pipe(index, iov, iovcnt),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn descriptor_validation_preserves_readv_error_precedence() {
        assert_eq!(readv_target(0), Err(ERRNO_EBADF));
        assert_eq!(readv_target(fd_table::FD_EXT4_READ), Err(ERRNO_EBADF));
        assert_eq!(readv_target(fd_table::FD_EVENTFD), Err(ERRNO_EINVAL));
        assert_eq!(
            readv_target(fd_table::FD_PIPE_READ | 3),
            Ok(ReadvTarget::Pipe(3))
        );
        assert_eq!(
            readv_target(fd_table::FD_PIPE_WRITE | 3),
            Err(ERRNO_EBADF)
        );
        assert_eq!(
            readv_target(fd_table::FD_EXT4_DIR),
            Err(ERRNO_EISDIR)
        );
        assert_eq!(
            readv_target(u32::from(fd_table::FD_CONSOLE)),
            Ok(ReadvTarget::Console)
        );
    }

    #[test]
    fn vector_count_validation_precedes_array_range_validation() {
        assert_eq!(iovec_array_bytes(0), Ok(None));
        assert_eq!(iovec_array_bytes(1), Ok(Some(IOVEC_SIZE)));
        assert_eq!(iovec_array_bytes(IOV_MAX), Ok(Some(IOV_MAX * IOVEC_SIZE)));
        assert_eq!(iovec_array_bytes(IOV_MAX + 1), Err(ERRNO_EINVAL));
    }

    #[test]
    fn empty_pipe_result_matches_eof_and_single_task_would_block_behavior() {
        assert_eq!(empty_pipe_result(0, 0), Some(0));
        assert_eq!(empty_pipe_result(0, 1), Some(ERRNO_EAGAIN));
        assert_eq!(empty_pipe_result(1, 0), None);
    }

    #[test]
    fn ring_copy_plan_wraps_at_the_pipe_capacity() {
        assert_eq!(ring_copy_plan(0, 8), Some((8, 0, 8)));
        assert_eq!(ring_copy_plan(PIPE_CAPACITY - 4, 8), Some((4, 4, 4)));
        assert_eq!(ring_copy_plan(PIPE_CAPACITY, 1), None);
        assert_eq!(ring_copy_plan(0, PIPE_CAPACITY + 1), None);
    }

    #[test]
    fn ring_copy_copies_both_sides_of_the_wrap_boundary() {
        let mut row = [0u8; fd_table::PIPE_SIZE];
        for (index, byte) in row[..PIPE_CAPACITY as usize].iter_mut().enumerate() {
            *byte = index.wrapping_mul(17) as u8;
        }
        let mut output = [0u8; 8];
        // SAFETY: array contains a pipe row and output is writable.
        let next = unsafe {
            copy_ring_chunk(
                row.as_ptr(),
                PIPE_CAPACITY - 4,
                output.as_mut_ptr() as u64,
                output.len() as u32,
            )
        };
        assert_eq!(next, Some(4));
        assert_eq!(
            output,
            [
                row[PIPE_CAPACITY as usize - 4],
                row[PIPE_CAPACITY as usize - 3],
                row[PIPE_CAPACITY as usize - 2],
                row[PIPE_CAPACITY as usize - 1],
                row[0], row[1], row[2], row[3],
            ]
        );
    }
}
