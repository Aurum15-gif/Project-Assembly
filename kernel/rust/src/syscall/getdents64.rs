//! Linux getdents64(2) over validated ext4 directory streams.

use super::{fd_table, plan_query::kernel_user_range_writable, IrqFrame};

const ERRNO_EBADF: i64 = -9;
const ERRNO_EFAULT: i64 = -14;
const ERRNO_EIO: i64 = -5;
const ERRNO_EINVAL: i64 = -22;
const ERRNO_ENOTDIR: i64 = -20;

const FD_TYPE_MASK: u32 = 0x7f;
const DIR_NODE_OFFSET: usize = 0;
const DIR_POSITION_OFFSET: usize = 24;
const NODE_NLINK_OFFSET: u64 = 16;
const NODE_SIZE_OFFSET: u64 = 20;

const DT_UNKNOWN: u8 = 0;
const DT_FIFO: u8 = 1;
const DT_CHR: u8 = 2;
const DT_DIR: u8 = 4;
const DT_BLK: u8 = 6;
const DT_REG: u8 = 8;
const DT_LNK: u8 = 10;
const DT_SOCK: u8 = 12;

const COMPLETED: u32 = 1;

/// Linux dirent64 size: 19-byte header, name bytes, NUL, then 8-byte padding.
fn linux_dirent64_length(name_length: u16) -> Option<u16> {
    let unaligned = usize::from(name_length).checked_add(20)?;
    let aligned = unaligned.checked_add(7)? & !7;
    u16::try_from(aligned).ok()
}

/// Translate ext4's directory file_type into Linux DT_* values.
const fn linux_dtype(file_type: u8, has_filetype: bool) -> u8 {
    if !has_filetype {
        return DT_UNKNOWN;
    }
    match file_type {
        1 => DT_REG,
        2 => DT_DIR,
        3 => DT_CHR,
        4 => DT_BLK,
        5 => DT_FIFO,
        6 => DT_SOCK,
        7 => DT_LNK,
        _ => DT_UNKNOWN,
    }
}

#[inline]
unsafe fn read_u32(address: u64) -> u32 {
    // SAFETY: callers pass a field address within a pinned kernel-owned row.
    unsafe { core::ptr::read_unaligned(address as *const u32) }
}

#[inline]
unsafe fn read_u64(address: u64) -> u64 {
    // SAFETY: callers pass a field address within a pinned kernel-owned row.
    unsafe { core::ptr::read_unaligned(address as *const u64) }
}

#[inline]
unsafe fn read_u8(address: u64) -> u8 {
    // SAFETY: callers pass a byte address within a validated ext4 dirent.
    unsafe { core::ptr::read(address as *const u8) }
}

#[inline]
unsafe fn read_u16(address: u64) -> u16 {
    // SAFETY: callers pass a field address within a validated ext4 dirent.
    unsafe { core::ptr::read_unaligned(address as *const u16) }
}

/// Return the pinned directory descriptor row after Linux type validation.
#[cfg(not(test))]
fn directory_descriptor_row(fd: u64) -> Result<*mut u8, i64> {
    let state = fd_table::kernel_user_fd_state_impl(fd);
    if state == 0 {
        return Err(ERRNO_EBADF);
    }
    let kind = state & FD_TYPE_MASK;
    // The directory bit overlaps descriptor slot bits on other resource types.
    if kind & fd_table::FD_EXT4_READ != 0
        || kind & fd_table::FD_EVENTFD != 0
        || kind & (fd_table::FD_PIPE_READ | fd_table::FD_PIPE_WRITE) != 0
        || kind & fd_table::FD_EXT4_DIR == 0
    {
        return Err(ERRNO_ENOTDIR);
    }
    let index = (kind & fd_table::FD_EXT4_DIR_INDEX_MASK) as usize;
    let Some(row) = fd_table::ext4_descriptor_row(index) else {
        return Err(ERRNO_EBADF);
    };
    // SAFETY: ext4_descriptor_row bounds the complete descriptor row.
    let in_use = unsafe {
        core::ptr::read_unaligned(row.add(fd_table::EXT4_FD_IN_USE_OFFSET).cast::<u32>())
    };
    if in_use != 1 {
        return Err(ERRNO_EBADF);
    }
    Ok(row)
}

#[cfg(not(test))]
#[inline]
unsafe fn directory_node(row: *mut u8) -> u64 {
    // SAFETY: row is a complete, bounded ext4 descriptor row.
    unsafe { core::ptr::read_unaligned(row.add(DIR_NODE_OFFSET).cast::<u64>()) }
}

#[cfg(not(test))]
#[inline]
unsafe fn directory_position(row: *mut u8) -> u64 {
    // SAFETY: row is a complete, bounded ext4 descriptor row.
    unsafe { core::ptr::read_unaligned(row.add(DIR_POSITION_OFFSET).cast::<u64>()) }
}

#[cfg(not(test))]
#[inline]
unsafe fn store_directory_position(row: *mut u8, position: u64) {
    // SAFETY: row is a complete, bounded ext4 descriptor row.
    unsafe {
        core::ptr::write_unaligned(
            row.add(DIR_POSITION_OFFSET).cast::<u64>(),
            position,
        );
    }
}

/// Fetch the current live ext4 directory record for a previously validated walk.
#[cfg(not(test))]
unsafe fn directory_record(node: u64, position: u64) -> Option<u64> {
    // SAFETY: the caller has validated this pinned row and passes a record boundary.
    let record = unsafe { crate::fs::ext4_stream::ext4_user_directory_record(node, position) };
    if record == 0 { None } else { Some(record) }
}

/// Read the next visible entry's offset, consuming any intervening deleted rows.
#[cfg(not(test))]
unsafe fn next_visible_cookie(node: u64, position: u64, size: u64) -> Option<u64> {
    let mut next = position;
    let current = unsafe { directory_record(node, position) }?;
    // SAFETY: directory_record returns a complete ext4 record after validation.
    let record_length = u64::from(unsafe { read_u16(current + 4) });
    if record_length < 8 {
        return None;
    }
    next = next.checked_add(record_length)?;
    while next < size {
        // SAFETY: the validated directory walk guarantees this is a record boundary.
        let record = unsafe { directory_record(node, next) }?;
        // SAFETY: each validated record has a four-byte inode field.
        let inode = unsafe { read_u32(record) };
        if inode != 0 {
            break;
        }
        // SAFETY: the validated record has a two-byte rec_len field.
        let length = u64::from(unsafe { read_u16(record + 4) });
        if length < 8 {
            return None;
        }
        next = next.checked_add(length)?;
    }
    Some(next)
}

/// Serialize one validated ext4 entry into a Linux dirent64 buffer.
#[cfg(not(test))]
unsafe fn write_dirent64(
    output: u64,
    record: u64,
    inode: u32,
    next_cookie: u64,
    name_length: u16,
    record_length: u16,
    dtype: u8,
) {
    let destination = output as *mut u8;
    let source = record as *const u8;
    let name_bytes = usize::from(name_length);
    let padded_bytes = usize::from(record_length) - (20 + name_bytes);
    // SAFETY: the caller validated the full writable dirent64 range. The
    // source is a current, validated ext4 record kept live until this copy.
    unsafe {
        core::ptr::write_unaligned(destination.cast::<u64>(), u64::from(inode));
        core::ptr::write_unaligned(destination.add(8).cast::<u64>(), next_cookie);
        core::ptr::write_unaligned(destination.add(16).cast::<u16>(), record_length);
        core::ptr::write(destination.add(18), dtype);
        core::ptr::copy_nonoverlapping(source.add(8), destination.add(19), name_bytes);
        core::ptr::write(destination.add(19 + name_bytes), 0);
        core::ptr::write_bytes(destination.add(20 + name_bytes), 0, padded_bytes);
    }
}

#[cfg(not(test))]
#[inline]
unsafe fn finish_read(
    descriptor_row: *mut u8,
    node: u64,
    position: u64,
    bytes_written: u64,
) -> i64 {
    // SAFETY: descriptor_row is the bounded, still-pinned open description.
    unsafe { store_directory_position(descriptor_row, position) };
    if bytes_written != 0 {
        // SAFETY: node is the live, pinned directory row used by the validated walk.
        crate::fs::ext4_times::ext4_snapshot_touch_atime(node as *mut u8);
    }
    bytes_written as i64
}

/// Implement getdents64(2), preserving shared directory cookies and partial reads.
#[cfg(not(test))]
pub fn kernel_user_getdents64(frame: &mut IrqFrame) -> i64 {
    let fd = u64::from(frame.rdi as u32);
    let descriptor_row = match directory_descriptor_row(fd) {
        Ok(row) => row,
        Err(error) => return error,
    };

    // SAFETY: descriptor_row was bounded by the fixed ext4 descriptor table.
    let node = unsafe { directory_node(descriptor_row) };
    if node == 0 {
        return ERRNO_EIO;
    }
    // Preserve the original handler's unlinked-directory EOF behavior.
    // SAFETY: node is the pinned EXT4_NODE referenced by the open description.
    if unsafe { read_u32(node + NODE_NLINK_OFFSET) } == 0 {
        return 0;
    }

    // SAFETY: the position word belongs to the bounded descriptor row.
    let mut position = unsafe { directory_position(descriptor_row) };
    // The ext4 stream validator retires any previous walk, verifies every
    // directory record chain, and confirms that position is a valid cookie.
    // SAFETY: node is pinned by the live descriptor and remains stable here.
    if unsafe {
        crate::fs::ext4_stream::ext4_user_validate_directory(position, node)
    } != 0 {
        return ERRNO_EIO;
    }
    // SAFETY: validation established the complete directory row.
    let size = u64::from(unsafe { read_u32(node + NODE_SIZE_OFFSET) });
    let has_filetype = crate::fs::ext4_directory::ext4_directory_has_filetype();
    let mut output = frame.rsi;
    let mut remaining = u64::from(frame.rdx as u32);
    let mut bytes_written = 0u64;

    while position < size {
        // SAFETY: position is a record boundary in the installed validated walk.
        let first_record = match unsafe { directory_record(node, position) } {
            Some(record) => record,
            None => return finish_or_error(descriptor_row, node, position, bytes_written, ERRNO_EIO),
        };
        // SAFETY: directory_record returns a complete record from the validated chain.
        let inode = unsafe { read_u32(first_record) };
        // SAFETY: the record contains its two-byte ext4 rec_len field.
        let source_record_length = u64::from(unsafe { read_u16(first_record + 4) });
        if source_record_length < 8 {
            return finish_or_error(descriptor_row, node, position, bytes_written, ERRNO_EIO);
        }
        if inode == 0 {
            let Some(next) = position.checked_add(source_record_length) else {
                return finish_or_error(descriptor_row, node, position, bytes_written, ERRNO_EIO);
            };
            position = next;
            continue;
        }

        // FILETYPE ext4 records use one byte for name_len; old-format records
        // use a 16-bit name_len and always report DT_UNKNOWN to Linux.
        let name_length = if has_filetype {
            // SAFETY: the validated record has its 8-byte ext4 header.
            u16::from(unsafe { read_u8(first_record + 6) })
        } else {
            // SAFETY: the validated record has its 8-byte ext4 header.
            unsafe { read_u16(first_record + 6) }
        };
        let Some(record_length) = linux_dirent64_length(name_length) else {
            return finish_or_error(descriptor_row, node, position, bytes_written, ERRNO_EIO);
        };
        let record_bytes = u64::from(record_length);
        if remaining < record_bytes {
            if bytes_written != 0 {
                return finish_read(descriptor_row, node, position, bytes_written);
            }
            // Match ext4's iterator behavior: deleted records before the first
            // visible entry are consumed even when the output buffer is too small.
            // SAFETY: descriptor_row remains the pinned directory description.
            unsafe { store_directory_position(descriptor_row, position) };
            return ERRNO_EINVAL;
        }
        if kernel_user_range_writable(output, record_bytes) == 0 {
            if bytes_written != 0 {
                return finish_read(descriptor_row, node, position, bytes_written);
            }
            // The first visible record remains pending, but deleted records
            // before it have already advanced the iterator.
            // SAFETY: descriptor_row remains the pinned directory description.
            unsafe { store_directory_position(descriptor_row, position) };
            return ERRNO_EFAULT;
        }
        let Some(next_output) = output.checked_add(record_bytes) else {
            if bytes_written != 0 {
                return finish_read(descriptor_row, node, position, bytes_written);
            }
            // SAFETY: descriptor_row remains the pinned directory description.
            unsafe { store_directory_position(descriptor_row, position) };
            return ERRNO_EFAULT;
        };

        // d_off is the next visible directory entry after any deleted records.
        // The current record pointer is reacquired after this scan because disk
        // walks use a shared bounce page that may be replaced by each access.
        // SAFETY: the current and following positions come from the validated walk.
        let Some(next_cookie) = (unsafe { next_visible_cookie(node, position, size) }) else {
            return finish_or_error(descriptor_row, node, position, bytes_written, ERRNO_EIO);
        };
        // SAFETY: reacquire the current record after all next-cookie lookups.
        let record = match unsafe { directory_record(node, position) } {
            Some(record) => record,
            None => return finish_or_error(descriptor_row, node, position, bytes_written, ERRNO_EIO),
        };
        // SAFETY: the current validated record includes a complete inode and name header.
        let inode = unsafe { read_u32(record) };
        let name_length = if has_filetype {
            // SAFETY: the validated record has an 8-byte header.
            u16::from(unsafe { read_u8(record + 6) })
        } else {
            // SAFETY: the validated record has an 8-byte header.
            unsafe { read_u16(record + 6) }
        };
        // SAFETY: the validated record has its ext4 file_type byte.
        let file_type = if has_filetype {
            unsafe { read_u8(record + 7) }
        } else {
            0
        };
        // The second parse must agree with the already preflighted length.
        let Some(actual_length) = linux_dirent64_length(name_length) else {
            return finish_or_error(descriptor_row, node, position, bytes_written, ERRNO_EIO);
        };
        if actual_length != record_length {
            return finish_or_error(descriptor_row, node, position, bytes_written, ERRNO_EIO);
        }
        let dtype = linux_dtype(file_type, has_filetype);
        // SAFETY: output was checked writable for the complete record above;
        // record is live until the next ext4 stream access.
        unsafe {
            write_dirent64(
                output,
                record,
                inode,
                next_cookie,
                name_length,
                record_length,
                dtype,
            );
        }

        position = next_cookie;
        output = next_output;
        remaining -= record_bytes;
        bytes_written = match bytes_written.checked_add(record_bytes) {
            Some(value) => value,
            None => return ERRNO_EIO,
        };
    }

    finish_read(descriptor_row, node, position, bytes_written)
}

#[cfg(not(test))]
fn finish_or_error(
    descriptor_row: *mut u8,
    node: u64,
    position: u64,
    bytes_written: u64,
    error: i64,
) -> i64 {
    if bytes_written != 0 {
        finish_read(descriptor_row, node, position, bytes_written)
    } else {
        error
    }
}

/// Native adapter that exercises the production Rust syscall dispatcher.
#[cfg(all(not(test), not(target_os = "none")))]
#[no_mangle]
pub extern "sysv64" fn kernel_user_getdents64_host(fd: u64, buffer: u64, count: u64) -> i64 {
    let mut frame = IrqFrame {
        rax: super::nr::GETDENTS64,
        rdi: fd,
        rsi: buffer,
        rdx: count,
        ..IrqFrame::default()
    };
    if super::dispatch::kernel_user_dispatch(&mut frame) != COMPLETED {
        return -38;
    }
    frame.rax as i64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn linux_dirent64_records_include_nul_and_align_to_eight_bytes() {
        assert_eq!(linux_dirent64_length(0), Some(24));
        assert_eq!(linux_dirent64_length(1), Some(24));
        assert_eq!(linux_dirent64_length(4), Some(24));
        assert_eq!(linux_dirent64_length(5), Some(32));
        assert_eq!(linux_dirent64_length(255), Some(280));
    }

    #[test]
    fn ext4_file_types_match_linux_dt_values() {
        assert_eq!(linux_dtype(1, true), DT_REG);
        assert_eq!(linux_dtype(2, true), DT_DIR);
        assert_eq!(linux_dtype(3, true), DT_CHR);
        assert_eq!(linux_dtype(4, true), DT_BLK);
        assert_eq!(linux_dtype(5, true), DT_FIFO);
        assert_eq!(linux_dtype(6, true), DT_SOCK);
        assert_eq!(linux_dtype(7, true), DT_LNK);
        assert_eq!(linux_dtype(8, true), DT_UNKNOWN);
        assert_eq!(linux_dtype(2, false), DT_UNKNOWN);
    }
}
