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

const FD_TYPE_MASK: u32 = super::fd_table::FD_TYPE_MASK;
const IOVEC_SIZE: u64 = 16;
const IOV_MAX: u64 = 1024;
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
        ReadvTarget::Pipe(index) => fd_table::wait_if_blocking(fd, super::pipe_io::read_pipe_vectored(index, iov, iovcnt)),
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
}
