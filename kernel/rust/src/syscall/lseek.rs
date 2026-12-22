//! Linux lseek(2) for shared ext4 open descriptions and directory cookies.

#[cfg(not(test))]
use super::fd_table;

const ERRNO_EIO: i64 = -5;
#[cfg(not(test))]
const ERRNO_EBADF: i64 = -9;
const ERRNO_EINVAL: i64 = -22;
#[cfg(not(test))]
const ERRNO_ESPIPE: i64 = -29;
const ERRNO_EOVERFLOW: i64 = -75;

#[cfg(not(test))]
const FD_TYPE_MASK: u32 = super::fd_table::FD_TYPE_MASK;
const SEEK_SET: u32 = 0;
const SEEK_CUR: u32 = 1;
const SEEK_END: u32 = 2;

#[cfg(not(test))]
const FD_IN_USE_OFFSET: usize = fd_table::EXT4_FD_IN_USE_OFFSET;
#[cfg(not(test))]
const FILE_OFFSET_OFFSET: usize = 0;
#[cfg(not(test))]
const FILE_NODE_OFFSET: usize = 24;
#[cfg(not(test))]
const DIRECTORY_NODE_OFFSET: usize = 0;
#[cfg(not(test))]
const DIRECTORY_POSITION_OFFSET: usize = 24;
#[cfg(not(test))]
const NODE_SIZE_OFFSET: usize = 20;

#[cfg(not(test))]
unsafe extern "C" {
    static mut kernel_user_ext4_files: [u8; fd_table::EXT4_FD_COUNT * fd_table::EXT4_FD_SIZE];
}

#[cfg(not(test))]
unsafe extern "sysv64" {
    fn ext4_user_validate_directory(cookie: u64, row: u64) -> u32;
}

#[cfg(all(not(test), target_os = "none"))]
#[inline]
fn ext4_files_pointer() -> *mut u8 {
    let address: u64;
    // SAFETY: RIP-relative LEA obtains the fixed descriptor table address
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

#[cfg(all(not(test), not(target_os = "none")))]
#[inline]
fn ext4_files_pointer() -> *mut u8 {
    // SAFETY: the host harness exports the same fixed descriptor table;
    // unit tests use this module's matching local table.
    unsafe { core::ptr::addr_of_mut!(kernel_user_ext4_files).cast::<u8>() }
}

#[inline]
#[cfg(not(test))]
unsafe fn read_u32(base: *const u8, offset: usize) -> u32 {
    // SAFETY: callers keep offset within a selected fixed-size row or node.
    unsafe { core::ptr::read_unaligned(base.add(offset).cast::<u32>()) }
}

#[inline]
#[cfg(not(test))]
unsafe fn read_u64(base: *const u8, offset: usize) -> u64 {
    // SAFETY: callers keep offset within a selected fixed-size row.
    unsafe { core::ptr::read_unaligned(base.add(offset).cast::<u64>()) }
}

#[inline]
#[cfg(not(test))]
unsafe fn write_u64(base: *mut u8, offset: usize, value: u64) {
    // SAFETY: callers keep offset within a selected fixed-size row.
    unsafe { core::ptr::write_unaligned(base.add(offset).cast::<u64>(), value) };
}

/// Calculate the new file offset with the signed-overflow and negative-result
/// behavior of the Linux x86-64 lseek ABI.
fn seek_position(whence: u32, offset: u64, current: u64, end: u64) -> Result<u64, i64> {
    let base = match whence {
        SEEK_SET => 0,
        SEEK_CUR => current,
        SEEK_END => end,
        _ => return Err(ERRNO_EINVAL),
    };
    let result = (base as i64)
        .checked_add(offset as i64)
        .ok_or(ERRNO_EOVERFLOW)?;
    if result < 0 {
        return Err(ERRNO_EINVAL);
    }
    Ok(result as u64)
}

#[inline]
fn directory_validation_error(status: u32) -> Option<i64> {
    match status {
        0 => None,
        1 => Some(ERRNO_EIO),
        _ => Some(ERRNO_EINVAL),
    }
}

/// Run lseek against the shared descriptor records. The directory validator
/// is injected so the exact status mapping can be unit-tested independently.
#[cfg(not(test))]
fn lseek_with_validator<F>(fd: u64, offset: u64, whence: u64, mut validate_directory: F) -> i64
where
    F: FnMut(u64, u64) -> u32,
{
    // Linux declares fd and whence as unsigned 32-bit syscall arguments.
    let fd = u64::from(fd as u32);
    let state = fd_table::kernel_user_fd_state_impl(fd);
    if state == 0 {
        return ERRNO_EBADF;
    }
    let kind = state & FD_TYPE_MASK;
    let files = ext4_files_pointer();

    if kind & fd_table::FD_EXT4_READ != 0 {
        let index = fd_table::object_index(kind);
        let Some(row_offset) = index.checked_mul(fd_table::EXT4_FD_SIZE) else {
            return ERRNO_EBADF;
        };
        // SAFETY: the descriptor state masks the row index to the fixed
        // ext4 open-description table.
        let row = unsafe { files.add(row_offset) };
        // SAFETY: row is a selected entry in the fixed descriptor table.
        if unsafe { read_u32(row, FD_IN_USE_OFFSET) } != 1 {
            return ERRNO_EBADF;
        }

        let current = if whence as u32 == SEEK_CUR {
            // SAFETY: the regular-file cursor is the first qword in its row.
            unsafe { read_u64(row, FILE_OFFSET_OFFSET) }
        } else {
            0
        };
        let end = if whence as u32 == SEEK_END {
            // SAFETY: an open regular-file description pins its EXT4_NODE.
            let node = unsafe { read_u64(row, FILE_NODE_OFFSET) };
            if node == 0 {
                return ERRNO_EIO;
            }
            // SAFETY: the pinned EXT4_NODE has a 32-bit size field at offset 20.
            u64::from(unsafe { read_u32(node as *const u8, NODE_SIZE_OFFSET) })
        } else {
            0
        };
        let position = match seek_position(whence as u32, offset, current, end) {
            Ok(value) => value,
            Err(error) => return error,
        };
        // SAFETY: syscall entry serializes access to this open-description row.
        unsafe { write_u64(row, FILE_OFFSET_OFFSET, position) };
        return position as i64;
    }

    if let Some(position) = super::event_files::directory_position(state) {
        return match seek_position(whence as u32, offset, *position, 0) {
            Ok(value) => {
                *position = value;
                value as i64
            }
            Err(error) => error,
        };
    }

    // Programs learn the size of a buffer for pictures this way.
    if let Some(size) = super::event_files::buffer_size(state) {
        return match (whence as u32, offset) {
            (SEEK_END, 0) => size as i64,
            (SEEK_SET, 0) => 0,
            _ => ERRNO_EINVAL,
        };
    }

    if fd_table::device_index(kind).is_some() {
        return 0; // As on Linux, these devices have no position.
    }

    // Match the legacy type ordering: eventfds and pipes are ESPIPE even
    // though their encoded state can share low index bits with ext4 handles.
    if kind & fd_table::FD_EVENTFD != 0
        || kind & (fd_table::FD_PIPE_READ | fd_table::FD_PIPE_WRITE) != 0
        || kind & fd_table::FD_EXT4_DIR == 0
    {
        return ERRNO_ESPIPE;
    }

    let index = fd_table::directory_row(kind);
    let Some(row_offset) = index.checked_mul(fd_table::EXT4_FD_SIZE) else {
        return ERRNO_EBADF;
    };
    // SAFETY: the number of an open directory selects a row in the table.
    let row = unsafe { files.add(row_offset) };
    // SAFETY: row is a selected entry in the fixed descriptor table.
    if unsafe { read_u32(row, FD_IN_USE_OFFSET) } != 1 {
        return ERRNO_EBADF;
    }
    let current = if whence as u32 == SEEK_CUR {
        // SAFETY: the directory cookie is the last qword in its row.
        unsafe { read_u64(row, DIRECTORY_POSITION_OFFSET) }
    } else {
        0
    };
    let end = if whence as u32 == SEEK_END {
        // SAFETY: this directory descriptor stores its pinned node pointer
        // in the first qword of the selected row.
        let node = unsafe { read_u64(row, DIRECTORY_NODE_OFFSET) };
        if node == 0 {
            return ERRNO_EIO;
        }
        // SAFETY: the pinned EXT4_NODE has a 32-bit size field at offset 20.
        u64::from(unsafe { read_u32(node as *const u8, NODE_SIZE_OFFSET) })
    } else {
        0
    };
    let position = match seek_position(whence as u32, offset, current, end) {
        Ok(value) => value,
        Err(error) => return error,
    };
    // Match the old handler's validation order: reject an unsupported whence
    // or negative result before loading the pinned directory node pointer.
    // SAFETY: the directory descriptor pins its node in the first qword.
    let node = unsafe { read_u64(row, DIRECTORY_NODE_OFFSET) };
    if node == 0 {
        return ERRNO_EIO;
    }
    if position < super::getdents64::DEVICES_START {
        if let Some(error) = directory_validation_error(validate_directory(position, node)) {
            return error;
        }
    }
    // SAFETY: syscall entry serializes access to this open directory row.
    unsafe { write_u64(row, DIRECTORY_POSITION_OFFSET, position) };
    position as i64
}

/// Linux lseek(fd, offset, whence).
#[cfg(not(test))]
#[no_mangle]
pub extern "sysv64" fn kernel_user_lseek(fd: u64, offset: u64, whence: u64) -> i64 {
    lseek_with_validator(fd, offset, whence, |cookie, node| {
        // SAFETY: the descriptor row pins node and the ext4 stream validator
        // verifies the node and cookie before publishing a directory walk.
        unsafe { ext4_user_validate_directory(cookie, node) }
    })
}

#[cfg(all(not(test), not(target_os = "none")))]
#[no_mangle]
pub extern "sysv64" fn kernel_user_lseek_host(fd: u64, offset: u64, whence: u64) -> i64 {
    kernel_user_lseek(fd, offset, whence)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seek_set_cur_end_and_signed_errors_match_linux_results() {
        assert_eq!(seek_position(SEEK_SET, 12, 99, 100), Ok(12));
        assert_eq!(seek_position(SEEK_CUR, (-4i64) as u64, 12, 100), Ok(8));
        assert_eq!(seek_position(SEEK_END, (-3i64) as u64, 12, 100), Ok(97));
        assert_eq!(seek_position(SEEK_SET, (-1i64) as u64, 0, 0), Err(ERRNO_EINVAL));
        assert_eq!(seek_position(SEEK_END, (-101i64) as u64, 0, 100), Err(ERRNO_EINVAL));
        assert_eq!(seek_position(3, 0, 0, 0), Err(ERRNO_EINVAL));
    }

    #[test]
    fn seek_detects_signed_addition_overflow() {
        assert_eq!(
            seek_position(SEEK_CUR, 1, i64::MAX as u64, 0),
            Err(ERRNO_EOVERFLOW)
        );
        assert_eq!(
            seek_position(SEEK_CUR, (-1i64) as u64, (i64::MIN as u64), 0),
            Err(ERRNO_EOVERFLOW)
        );
    }

    #[test]
    fn directory_validator_statuses_preserve_errno_mapping() {
        assert_eq!(directory_validation_error(0), None);
        assert_eq!(directory_validation_error(1), Some(ERRNO_EIO));
        assert_eq!(directory_validation_error(2), Some(ERRNO_EINVAL));
        assert_eq!(directory_validation_error(u32::MAX), Some(ERRNO_EINVAL));
    }
}
