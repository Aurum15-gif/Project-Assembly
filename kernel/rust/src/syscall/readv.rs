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

const FD_TYPE_MASK: u32 = super::fd_table::FD_TYPE_MASK;
const IOVEC_SIZE: u64 = 16;
const IOV_MAX: u64 = 1024;
const PIPE_CAPACITY: u32 = 4096;
const PIPE_HEAD_OFFSET: usize = 4096;
const PIPE_COUNT_OFFSET: usize = 4100;
const PIPE_WRITERS_OFFSET: usize = fd_table::PIPE_WRITERS_OFFSET;
const EXT4_FD_IN_USE_OFFSET: usize = fd_table::EXT4_FD_IN_USE_OFFSET;
const EXT4_FD_FLAGS_OFFSET: usize = fd_table::EXT4_FD_FLAGS_OFFSET;
const EXT4_FD_OFFSET_OFFSET: usize = 0;
const EXT4_FD_NODE_OFFSET: usize = 24;
const NODE_SIZE_OFFSET: u64 = 20;
const O_ACCMODE: u32 = 3;
use fd_table::{FILE_FD_BASE, FILE_FD_END};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ReadvTarget {
    Console,
    Pipe(usize),
    Ext4(usize),
    Device(u32),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Iovec {
    base: u64,
    length: u64,
}

#[cfg(not(test))]
unsafe extern "C" {
    static mut kernel_user_pipes: [u8; fd_table::PIPE_COUNT * fd_table::PIPE_SIZE];
    static mut kernel_user_ext4_files: [u8; fd_table::EXT4_FD_COUNT * fd_table::EXT4_FD_SIZE];
}

#[cfg(not(test))]
unsafe extern "sysv64" {
    fn ext4_user_read_range(row: u64, offset: u64, count: u64, destination: u64) -> i64;
    fn ext4_user_read_for_call(row: u64, offset: u64, count: u64, destination: u64) -> i64;
    fn ext4_snapshot_touch_atime(row: *mut u8);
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

#[cfg(target_os = "none")]
#[inline]
fn ext4_files_pointer() -> *mut u8 {
    let address: u64;
    // SAFETY: RIP-relative LEA obtains the fixed kernel descriptor table
    // without introducing a GOT relocation into the flat kernel image.
    unsafe {
        core::arch::asm!(
            "lea {}, [rip + {}]",
            out(reg) address,
            sym kernel_user_ext4_files,
            options(nomem, nostack, preserves_flags)
        );
    }
    address as *mut u8
}

#[cfg(all(not(target_os = "none"), not(test)))]
#[inline]
fn ext4_files_pointer() -> *mut u8 {
    // SAFETY: the host harness exports the matching fixed descriptor table.
    unsafe { core::ptr::addr_of_mut!(kernel_user_ext4_files).cast::<u8>() }
}

fn regular_file_index(state: u32) -> Result<usize, i64> {
    if state == 0 {
        return Err(ERRNO_EBADF);
    }
    let kind = state & FD_TYPE_MASK;
    if kind & fd_table::FD_EXT4_READ == 0
        || kind & (fd_table::FD_PIPE_READ | fd_table::FD_PIPE_WRITE | fd_table::FD_EVENTFD) != 0
    {
        return Err(ERRNO_EBADF);
    }
    let index = fd_table::object_index(kind);
    if index < FILE_FD_BASE || index >= FILE_FD_END {
        return Err(ERRNO_EBADF);
    }
    Ok(index)
}

const fn readable_open_flags(flags: u32) -> bool {
    matches!(flags & O_ACCMODE, 0 | 2)
}

fn clipped_file_read_length(offset: u64, size: u64, requested: u64) -> u64 {
    if requested == 0 || offset >= size {
        0
    } else {
        core::cmp::min(requested, size - offset)
    }
}

fn next_file_read_offset(offset: u64, bytes: u64) -> Option<u64> {
    offset.checked_add(bytes)
}

#[cfg(not(test))]
#[inline]
unsafe fn ext4_record_u32(record: *const u8, offset: usize) -> u32 {
    // SAFETY: record is a fixed-size descriptor row and offset is an in-row word.
    unsafe { core::ptr::read_unaligned(record.add(offset).cast::<u32>()) }
}

#[cfg(not(test))]
#[inline]
unsafe fn ext4_record_u64(record: *const u8, offset: usize) -> u64 {
    // SAFETY: record is a fixed-size descriptor row and offset is an in-row qword.
    unsafe { core::ptr::read_unaligned(record.add(offset).cast::<u64>()) }
}

#[cfg(not(test))]
#[inline]
unsafe fn ext4_write_record_u64(record: *mut u8, offset: usize, value: u64) {
    // SAFETY: record is a fixed-size descriptor row and offset is an in-row qword.
    unsafe { core::ptr::write_unaligned(record.add(offset).cast::<u64>(), value) };
}

#[cfg(not(test))]
fn readv_regular_file(index: usize, iov: u64, iovcnt: u64) -> i64 {
    if index < FILE_FD_BASE || index >= FILE_FD_END {
        return ERRNO_EBADF;
    }
    let Some(record_offset) = index.checked_mul(fd_table::EXT4_FD_SIZE) else {
        return ERRNO_EIO;
    };
    // SAFETY: the selected index is one of the regular-file description rows.
    let record = unsafe { ext4_files_pointer().add(record_offset) };
    // SAFETY: in-use, flags, offset and node are fields in that fixed row.
    if unsafe { ext4_record_u32(record, EXT4_FD_IN_USE_OFFSET) } != 1 {
        return ERRNO_EBADF;
    }
    // The descriptor number is not recoverable from the encoded resource index;
    // read access mode directly from the pinned open-description flags word.
    // SAFETY: flags are an aligned u32 inside the validated descriptor row.
    let flags = unsafe { ext4_record_u32(record, EXT4_FD_FLAGS_OFFSET) };
    if !readable_open_flags(flags) {
        return ERRNO_EBADF;
    }
    // SAFETY: these fields are inside the validated 32-byte descriptor record.
    let (mut offset, node) = unsafe {
        (
            ext4_record_u64(record, EXT4_FD_OFFSET_OFFSET),
            ext4_record_u64(record, EXT4_FD_NODE_OFFSET),
        )
    };
    if node == 0 {
        return ERRNO_EIO;
    }
    let Some(size_address) = node.checked_add(NODE_SIZE_OFFSET) else {
        return ERRNO_EIO;
    };
    // SAFETY: the descriptor reference keeps the ext4 row pinned; SIZE is a
    // fixed field in the validated 64-byte EXT4_NODE record.
    let file_size = u64::from(unsafe {
        core::ptr::read_unaligned(size_address as *const u32)
    });
    let mut transferred = 0u64;
    let mut vector_index = 0u64;
    while vector_index < iovcnt {
        // SAFETY: the complete iovec metadata table was validated by readv dispatch.
        let Some(vector) = (unsafe { read_iovec(iov, vector_index) }) else {
            return if transferred == 0 { ERRNO_EFAULT } else { transferred as i64 };
        };
        if vector.length == 0 {
            vector_index += 1;
            continue;
        }
        if offset >= file_size {
            break;
        }
        let length = clipped_file_read_length(offset, file_size, vector.length);
        if length == 0 {
            break;
        }
        if kernel_user_range_writable(vector.base, length) == 0 {
            return if transferred == 0 { ERRNO_EFAULT } else { transferred as i64 };
        }
        // SAFETY: the destination is checked for the exact clipped length and
        // the descriptor pins the namespace row while the ext4 helper runs.
        let result = unsafe {
            if transferred == 0 {
                ext4_user_read_for_call(node, offset, length, vector.base)
            } else {
                ext4_user_read_range(node, offset, length, vector.base)
            }
        };
        if result < 0 {
            return if transferred == 0 { result } else { transferred as i64 };
        }
        if result == 0 {
            break;
        }
        let bytes = result as u64;
        if bytes > length {
            return if transferred == 0 { ERRNO_EIO } else { transferred as i64 };
        }
        let Some(next_offset) = next_file_read_offset(offset, bytes) else {
            return if transferred == 0 { ERRNO_EIO } else { transferred as i64 };
        };
        offset = next_offset;
        // SAFETY: syscall entry serializes updates to this shared open description.
        unsafe { ext4_write_record_u64(record, EXT4_FD_OFFSET_OFFSET, offset) };
        // SAFETY: the pinned node remains valid until its descriptor is closed.
        unsafe {
            ext4_snapshot_touch_atime(node as *mut u8);
            super::inotify::about(node, super::inotify::ACCESS);
        }
        transferred += bytes;
        if bytes < length {
            break;
        }
        vector_index += 1;
    }
    transferred as i64
}

/// Apply readv descriptor checks in the original syscall precedence order.
fn readv_target(state: u32) -> Result<ReadvTarget, i64> {
    if state == 0 {
        return Err(ERRNO_EBADF);
    }
    let kind = state & FD_TYPE_MASK;
    if fd_table::is_terminal(kind) {
        return Ok(ReadvTarget::Console);
    }
    if let Some(index) = fd_table::device_index(kind) {
        return Ok(ReadvTarget::Device(index));
    }
    if kind & fd_table::FD_EXT4_READ != 0 {
        if kind & (fd_table::FD_PIPE_READ | fd_table::FD_PIPE_WRITE | fd_table::FD_EVENTFD) != 0 {
            return Err(ERRNO_EBADF);
        }
        let index = fd_table::object_index(kind);
        if index < FILE_FD_BASE || index >= FILE_FD_END {
            return Err(ERRNO_EBADF);
        }
        return Ok(ReadvTarget::Ext4(index));
    }
    if kind & fd_table::FD_EVENTFD != 0 {
        return Err(ERRNO_EINVAL);
    }
    if kind & fd_table::FD_PIPE_READ != 0 {
        let index = fd_table::object_index(kind);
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
fn readv_pipe(index_of_pipe: usize, iov: u64, iovcnt: u64) -> i64 {
    let Some(row) = pipe_row_pointer(index_of_pipe) else {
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
        super::epoll::note(fd_table::FD_PIPE_READ | fd_table::object_bits(index_of_pipe));
        transferred += u64::from(amount);
        index += 1;
    }
    transferred as i64
}

#[cfg(not(test))]
fn readv_device(device: u32, iov: u64, iovcnt: u64) -> i64 {
    // SAFETY: `readv_each` checks every destination.
    readv_each(iov, iovcnt, |base, length| unsafe { super::devices::read(device, base, length) })
}

/// Fill the buffers one after the other. `read` gets checked ones.
#[cfg(not(test))]
fn readv_each(iov: u64, iovcnt: u64, mut read: impl FnMut(u64, u64) -> i64) -> i64 {
    let mut transferred = 0i64;
    for index in 0..iovcnt {
        // SAFETY: the full iovec array was validated before this call.
        let vector = unsafe { read_iovec(iov, index) };
        let result = match vector {
            Some(vector) if kernel_user_range_writable(vector.base, vector.length) != 0 => {
                read(vector.base, vector.length)
            }
            _ => ERRNO_EFAULT,
        };
        if result < 0 {
            return if transferred == 0 { result } else { transferred };
        }
        transferred = transferred.saturating_add(result);
    }
    transferred
}

/// A terminal gives at most one line, so the first buffer with room gets it.
#[cfg(not(test))]
fn readv_terminal(fd: u64, iov: u64, iovcnt: u64) -> i64 {
    for index in 0..iovcnt {
        // SAFETY: the full iovec array was validated before this call.
        match unsafe { read_iovec(iov, index) } {
            Some(vector) if vector.length == 0 => {}
            Some(vector) if kernel_user_range_writable(vector.base, vector.length) != 0 => {
                // SAFETY: the whole destination was just checked.
                return unsafe { super::terminal::read(fd, vector.base, vector.length) };
            }
            _ => return ERRNO_EFAULT,
        }
    }
    0
}

/// Linux readv(fd, iov, iovcnt).
#[cfg(not(test))]
#[no_mangle]
pub extern "sysv64" fn kernel_user_readv(fd: u64, iov: u64, iovcnt: u64) -> i64 {
    // Linux declares fd as unsigned int, but iovcnt is an unsigned long.
    let state = fd_table::kernel_user_fd_state_impl(u64::from(fd as u32));
    if super::event_files::system_file(state).is_some() {
        return match validate_iovec_array(iov, iovcnt) {
            Ok(_) => readv_each(iov, iovcnt, |base, length| super::event_files::read(fd, base, length)),
            Err(error) => error,
        };
    }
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
        ReadvTarget::Console => readv_terminal(fd, iov, iovcnt),
        ReadvTarget::Pipe(index) => fd_table::wait_if_blocking(fd, readv_pipe(index, iov, iovcnt)),
        ReadvTarget::Device(index) => readv_device(index, iov, iovcnt),
        ReadvTarget::Ext4(index) => readv_regular_file(index, iov, iovcnt),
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
    fn regular_file_descriptors_are_limited_to_the_four_regular_file_rows() {
        assert_eq!(regular_file_index(0), Err(ERRNO_EBADF));
        assert_eq!(regular_file_index(fd_table::FD_EXT4_READ), Err(ERRNO_EBADF));
        assert_eq!(regular_file_index(fd_table::FD_EXT4_READ | 3), Err(ERRNO_EBADF));
        assert_eq!(regular_file_index(fd_table::FD_EXT4_READ | 4), Ok(4));
        assert_eq!(regular_file_index(fd_table::FD_EXT4_READ | 7), Ok(7));
        assert_eq!(
            regular_file_index(fd_table::FD_EXT4_READ | fd_table::FD_PIPE_READ | 4),
            Err(ERRNO_EBADF)
        );
        assert_eq!(
            readv_target(fd_table::FD_EXT4_READ | 4),
            Ok(ReadvTarget::Ext4(4))
        );
    }

    #[test]
    fn regular_file_read_mode_and_iovec_lengths_follow_read_semantics() {
        assert!(readable_open_flags(0));
        assert!(!readable_open_flags(1));
        assert!(readable_open_flags(2));
        assert!(!readable_open_flags(3));
        assert_eq!(clipped_file_read_length(0, 20, 8), 8);
        assert_eq!(clipped_file_read_length(4, 20, 100), 16);
        assert_eq!(clipped_file_read_length(20, 20, 100), 0);
        assert_eq!(clipped_file_read_length(0, 20, 0), 0);
        assert_eq!(next_file_read_offset(8, 12), Some(20));
        assert_eq!(next_file_read_offset(u64::MAX, 1), None);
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
