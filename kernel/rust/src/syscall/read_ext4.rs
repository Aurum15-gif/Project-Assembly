//! Linux read(2) for pinned regular-file descriptions.

use super::{fd_table, plan_query::kernel_user_range_writable, IrqFrame};

const ERRNO_EIO: i64 = -5;
const ERRNO_EBADF: i64 = -9;
const ERRNO_EFAULT: i64 = -14;

const FD_TYPE_MASK: u32 = 0x7f;
const O_ACCMODE: u32 = 3;

const FILE_FD_BASE: usize = 4;
const FILE_FD_COUNT: usize = 4;
const FILE_OFFSET_OFFSET: usize = 0;
const FILE_NODE_OFFSET: usize = 24;

/// Decode an open regular-file descriptor into its fixed description row.
fn regular_file_index(state: u32) -> Result<usize, i64> {
    if state == 0 {
        return Err(ERRNO_EBADF);
    }
    let kind = state & FD_TYPE_MASK;
    if kind & fd_table::FD_EXT4_READ == 0 {
        return Err(ERRNO_EBADF);
    }
    let index = (kind & fd_table::FD_PIPE_INDEX_MASK) as usize;
    if index < FILE_FD_BASE || index >= FILE_FD_BASE + FILE_FD_COUNT {
        return Err(ERRNO_EBADF);
    }
    Ok(index)
}

/// Only O_RDONLY and O_RDWR descriptions can satisfy read(2).
const fn readable_open_flags(flags: u32) -> bool {
    matches!(flags & O_ACCMODE, 0 | 2)
}

/// Clip a requested read to the bytes remaining before EOF.
const fn clipped_read_length(offset: u64, file_size: u64, requested: u64) -> u64 {
    if requested == 0 || offset >= file_size {
        0
    } else {
        core::cmp::min(requested, file_size - offset)
    }
}

/// Calculate the next shared open-description offset after a positive read.
fn next_read_offset(offset: u64, bytes_read: u64) -> Option<u64> {
    offset.checked_add(bytes_read)
}

#[cfg(not(test))]
unsafe extern "C" {
    static mut kernel_user_ext4_files: u8;
}

#[cfg(not(test))]
unsafe extern "sysv64" {
    fn ext4_user_regular_file_size(row: u64) -> i64;
    fn ext4_user_read_range(row: u64, offset: u64, count: u64, destination: u64) -> i64;
    fn ext4_snapshot_touch_atime(row: *mut u8);
}

#[cfg(target_os = "none")]
#[inline]
fn ext4_files_pointer() -> *mut u8 {
    let address: u64;
    // SAFETY: RIP-relative LEA forms the fixed kernel descriptor-table
    // address without introducing a GOT relocation into the flat image.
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
    // SAFETY: the native harness exports the same fixed descriptor table.
    unsafe { core::ptr::addr_of_mut!(kernel_user_ext4_files) }
}

#[cfg(not(test))]
#[inline]
unsafe fn read_record_u32(record: *const u8, offset: usize) -> u32 {
    // SAFETY: record is a fixed descriptor row and offset is an in-row word.
    unsafe { core::ptr::read_unaligned(record.add(offset).cast::<u32>()) }
}

#[cfg(not(test))]
#[inline]
unsafe fn read_record_u64(record: *const u8, offset: usize) -> u64 {
    // SAFETY: record is a fixed descriptor row and offset is an in-row qword.
    unsafe { core::ptr::read_unaligned(record.add(offset).cast::<u64>()) }
}

#[cfg(not(test))]
#[inline]
unsafe fn write_record_u64(record: *mut u8, offset: usize, value: u64) {
    // SAFETY: record is a fixed descriptor row and offset is an in-row qword.
    unsafe { core::ptr::write_unaligned(record.add(offset).cast::<u64>(), value) };
}

#[cfg(not(test))]
fn descriptor_record(index: usize) -> Result<*mut u8, i64> {
    if !(FILE_FD_BASE..FILE_FD_BASE + FILE_FD_COUNT).contains(&index) {
        return Err(ERRNO_EBADF);
    }
    let Some(offset) = index.checked_mul(fd_table::EXT4_FD_SIZE) else {
        return Err(ERRNO_EIO);
    };
    // SAFETY: the index is bounded to the last four rows of the descriptor table.
    Ok(unsafe { ext4_files_pointer().add(offset) })
}

#[cfg(not(test))]
fn read_regular_file(fd: u64, buffer: u64, count: u64) -> i64 {
    // The Linux read(2) ABI declares fd as an unsigned int.
    let fd = u64::from(fd as u32);
    let state = fd_table::kernel_user_fd_state_impl(fd);
    let index = match regular_file_index(state) {
        Ok(index) => index,
        Err(error) => return error,
    };
    let record = match descriptor_record(index) {
        Ok(record) => record,
        Err(error) => return error,
    };

    // SAFETY: the record comes from a live regular-file descriptor index.
    if unsafe { read_record_u32(record, fd_table::EXT4_FD_IN_USE_OFFSET) } != 1 {
        return ERRNO_EBADF;
    }
    let flags = fd_table::get_status_flags(fd);
    if flags < 0 {
        return flags;
    }
    if !readable_open_flags(flags as u32) {
        return ERRNO_EBADF;
    }
    if count == 0 {
        return 0;
    }

    // SAFETY: offset and node are in the fixed description row. Open keeps
    // the node pinned through the reference count until this description closes.
    let (offset, node) = unsafe {
        (
            read_record_u64(record, FILE_OFFSET_OFFSET),
            read_record_u64(record, FILE_NODE_OFFSET),
        )
    };
    if node == 0 {
        return ERRNO_EIO;
    }

    // SAFETY: the open description pins this namespace row.
    let file_size = unsafe { ext4_user_regular_file_size(node) };
    if file_size < 0 {
        return file_size;
    }
    let length = clipped_read_length(offset, file_size as u64, count);
    if length == 0 {
        return 0;
    }
    if kernel_user_range_writable(buffer, length) == 0 {
        return ERRNO_EFAULT;
    }

    // SAFETY: destination is writable for the clipped length; the ext4 helper
    // validates the pinned namespace row and preserves the clean/dirty read view.
    let bytes_read = unsafe { ext4_user_read_range(node, offset, length, buffer) };
    if bytes_read < 0 {
        return bytes_read;
    }
    let bytes_read = bytes_read as u64;
    if bytes_read == 0 {
        return 0;
    }
    if bytes_read > length {
        return ERRNO_EIO;
    }
    let Some(next_offset) = next_read_offset(offset, bytes_read) else {
        return ERRNO_EIO;
    };

    // SAFETY: syscall entry serializes updates to this shared open description.
    unsafe { write_record_u64(record, FILE_OFFSET_OFFSET, next_offset) };
    // SAFETY: node remains pinned for the duration of the successful read.
    unsafe { ext4_snapshot_touch_atime(node as *mut u8) };
    bytes_read as i64
}

/// SysV adapter for the regular-file branch of read(fd, buffer, count).
///
/// # Safety
/// frame must point to the current writable, kernel-owned IRQ frame.
#[cfg(not(test))]
#[no_mangle]
pub unsafe extern "sysv64" fn kernel_user_read_ext4_compat(frame: *mut IrqFrame) -> u32 {
    if frame.is_null() {
        return 0;
    }
    // SAFETY: entry.asm passes the current mutable IRQ frame.
    let frame = unsafe { &mut *frame };
    frame.rax = read_regular_file(frame.rdi, frame.rsi, frame.rdx) as u64;
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn regular_file_descriptor_rows_are_separate_from_directory_rows() {
        assert_eq!(regular_file_index(0), Err(ERRNO_EBADF));
        assert_eq!(regular_file_index(fd_table::FD_EXT4_READ | 3), Err(ERRNO_EBADF));
        assert_eq!(regular_file_index(fd_table::FD_EXT4_READ | 4), Ok(4));
        assert_eq!(regular_file_index(fd_table::FD_EXT4_READ | 7), Ok(7));
        assert_eq!(regular_file_index(fd_table::FD_EXT4_DIR | 2), Err(ERRNO_EBADF));
        assert_eq!(regular_file_index(fd_table::FD_PIPE_READ | 4), Err(ERRNO_EBADF));
    }

    #[test]
    fn read_access_mode_is_checked_before_zero_count_and_eof() {
        assert!(readable_open_flags(0));
        assert!(!readable_open_flags(1));
        assert!(readable_open_flags(2));
        assert!(!readable_open_flags(3));
        assert!(!readable_open_flags(0x800 | 1));
    }

    #[test]
    fn reads_clip_to_eof_and_keep_empty_results_at_the_same_offset() {
        assert_eq!(clipped_read_length(0, 20, 8), 8);
        assert_eq!(clipped_read_length(4, 20, 100), 16);
        assert_eq!(clipped_read_length(20, 20, 100), 0);
        assert_eq!(clipped_read_length(21, 20, 100), 0);
        assert_eq!(clipped_read_length(0, 20, 0), 0);
        assert_eq!(next_read_offset(8, 12), Some(20));
        assert_eq!(next_read_offset(8, 0), Some(8));
        assert_eq!(next_read_offset(u64::MAX, 1), None);
    }
}
