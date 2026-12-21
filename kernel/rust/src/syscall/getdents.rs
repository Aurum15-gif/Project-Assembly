//! Linux getdents64(2) over the validated ext4 directory stream.

use super::{fd_table, plan_query::kernel_user_range_writable};

const ERRNO_EIO: i64 = -5;
const ERRNO_EBADF: i64 = -9;
const ERRNO_EFAULT: i64 = -14;
const ERRNO_EINVAL: i64 = -22;
const ERRNO_ENOTDIR: i64 = -20;

const FD_TYPE_MASK: u32 = 0x7f;
const DIR_NODE_OFFSET: u64 = 0;
const DIR_POS_OFFSET: u64 = 24;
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SourceRecord {
    inode: u32,
    record_len: u16,
    name_len: u16,
    file_type: u8,
}

unsafe extern "sysv64" {
    fn ext4_user_validate_directory(cookie: u64, row: u64) -> u32;
    fn ext4_user_directory_record(row: u64, cookie: u64) -> u64;
    fn ext4_snapshot_touch_atime(row: *mut u8);
}

extern "C" {
    static mut kernel_user_ext4_files:
        [u8; fd_table::EXT4_FD_COUNT * fd_table::EXT4_FD_SIZE];
    static mut ext4_dirent_has_filetype: u32;
}

#[cfg(target_os = "none")]
macro_rules! kernel_symbol_pointer {
    ($symbol:ident, $ty:ty) => {{
        let address: u64;
        // SAFETY: RIP-relative LEA forms a flat-image symbol address without
        // introducing a GOT relocation into kernel text.
        unsafe {
            core::arch::asm!(
                "lea {}, [rip + {}]",
                out(reg) address,
                sym $symbol,
                options(nomem, nostack, preserves_flags)
            );
        }
        address as *mut $ty
    }};
}

#[cfg(not(target_os = "none"))]
macro_rules! kernel_symbol_pointer {
    ($symbol:ident, $ty:ty) => {{
        // SAFETY: the native harness exports these fixed kernel records.
        unsafe { core::ptr::addr_of_mut!($symbol).cast::<$ty>() }
    }};
}

#[inline]
fn ext4_files_pointer() -> *mut u8 {
    kernel_symbol_pointer!(kernel_user_ext4_files, u8)
}

#[inline]
fn filetype_pointer() -> *mut u32 {
    kernel_symbol_pointer!(ext4_dirent_has_filetype, u32)
}

#[inline]
fn descriptor_index(state: u32) -> Result<usize, i64> {
    if state == 0 {
        return Err(ERRNO_EBADF);
    }
    let kind = state & FD_TYPE_MASK;
    if kind & fd_table::FD_EXT4_READ != 0
        || kind & fd_table::FD_EVENTFD != 0
        || kind & (fd_table::FD_PIPE_READ | fd_table::FD_PIPE_WRITE) != 0
        || kind & fd_table::FD_EXT4_DIR == 0
    {
        return Err(ERRNO_ENOTDIR);
    }
    let index = (kind & fd_table::FD_EXT4_DIR_INDEX_MASK) as usize;
    if index >= 4 {
        return Err(ERRNO_EBADF);
    }
    Ok(index)
}

#[inline]
fn linux_record_len(name_len: u16) -> Option<u16> {
    let unaligned = usize::from(name_len).checked_add(20)?;
    let aligned = unaligned.checked_add(7)? & !7;
    u16::try_from(aligned).ok()
}

#[inline]
const fn linux_file_type(ext4_type: u8) -> u8 {
    match ext4_type {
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

/// Read and validate the fixed ext4 directory-entry header.
/// The stream validator has already checked the complete source record chain.
unsafe fn source_record_header(record: u64, has_filetype: bool) -> Option<SourceRecord> {
    if record == 0 {
        return None;
    }
    let record_len_address = record.checked_add(4)?;
    let name_len_address = record.checked_add(6)?;
    let file_type_address = record.checked_add(7)?;
    // SAFETY: ext4_user_directory_record returned a source record inside the
    // validated pinned directory or its private bounce page.
    let (inode, record_len, name_len, file_type) = unsafe {
        let inode = core::ptr::read_unaligned(record as *const u32);
        let record_len =
            core::ptr::read_unaligned(record_len_address as *const u16);
        let (name_len, file_type) = if has_filetype {
            (
                u16::from(core::ptr::read_unaligned(name_len_address as *const u8)),
                core::ptr::read_unaligned(file_type_address as *const u8),
            )
        } else {
            (
                core::ptr::read_unaligned(name_len_address as *const u16),
                0,
            )
        };
        (inode, record_len, name_len, file_type)
    };
    if record_len < 8 || name_len > 255 {
        return None;
    }
    let minimum = 8u32.checked_add(u32::from(name_len))?;
    if u32::from(record_len) < minimum {
        return None;
    }
    Some(SourceRecord { inode, record_len, name_len, file_type })
}

#[inline]
unsafe fn read_kernel_u32(address: u64) -> u32 {
    // SAFETY: the caller supplies an address inside a validated kernel record.
    unsafe { core::ptr::read_unaligned(address as *const u32) }
}

#[inline]
unsafe fn read_kernel_u64(address: u64) -> u64 {
    // SAFETY: the caller supplies an address inside a validated kernel record.
    unsafe { core::ptr::read_unaligned(address as *const u64) }
}

#[inline]
unsafe fn read_kernel_u32_volatile(address: u64) -> u32 {
    // SAFETY: the caller supplies an address inside a validated kernel record.
    unsafe { core::ptr::read_volatile(address as *const u32) }
}

#[inline]
unsafe fn read_kernel_u64_volatile(address: u64) -> u64 {
    // SAFETY: the caller supplies an address inside a validated kernel record.
    unsafe { core::ptr::read_volatile(address as *const u64) }
}

fn descriptor_record_address(index: usize) -> Option<u64> {
    if index >= 4 {
        return None;
    }
    let offset = index.checked_mul(fd_table::EXT4_FD_SIZE)?;
    let base = ext4_files_pointer() as u64;
    base.checked_add(offset as u64)
}

fn save_directory_position(record: u64, position: u64) -> bool {
    let Some(address) = record.checked_add(DIR_POS_OFFSET) else {
        return false;
    };
    // SAFETY: record points to one of the four validated fixed-size directory
    // descriptor rows and DIR_POS_OFFSET names its in-row cursor word.
    unsafe { core::ptr::write_volatile(address as *mut u64, position) };
    true
}

fn finish_directory_read(
    record: u64,
    row: u64,
    position: u64,
    bytes_written: u64,
) -> i64 {
    if !save_directory_position(record, position) {
        return if bytes_written == 0 { ERRNO_EIO } else { bytes_written as i64 };
    }
    if bytes_written != 0 {
        // SAFETY: row is the pinned directory node belonging to this open
        // description; atime update does not retain the pointer.
        unsafe { ext4_snapshot_touch_atime(row as *mut u8) };
    }
    bytes_written as i64
}

fn error_or_partial(
    record: u64,
    row: u64,
    position: u64,
    bytes_written: u64,
    error: i64,
) -> i64 {
    if bytes_written == 0 {
        error
    } else {
        finish_directory_read(record, row, position, bytes_written)
    }
}

/// Find the next visible cookie after the current record, skipping deleted rows.
fn next_visible_cookie(
    row: u64,
    position: u64,
    current_len: u16,
    size: u64,
    has_filetype: bool,
) -> Option<u64> {
    let mut next = position.checked_add(u64::from(current_len))?;
    while next < size {
        // SAFETY: the validated directory walk owns the ext4 stream and each
        // returned pointer is consumed before the next record request.
        let record = unsafe { ext4_user_directory_record(row, next) };
        // SAFETY: record points into the current validated directory record.
        let header = unsafe { source_record_header(record, has_filetype)? };
        if header.inode != 0 {
            break;
        }
        next = next.checked_add(u64::from(header.record_len))?;
    }
    Some(next)
}

/// Write one Linux dirent64 record into an already validated user range.
unsafe fn write_linux_record(
    destination: u64,
    source_record: u64,
    source: SourceRecord,
    next_cookie: u64,
    record_len: u16,
) {
    let output = destination as *mut u8;
    let name_len = usize::from(source.name_len);
    let terminator = 19usize + name_len;
    let padding_start = terminator + 1;
    let padding_len = usize::from(record_len).saturating_sub(padding_start);
    // SAFETY: the caller checked the full record_len-byte user range. The
    // current ext4 source record was returned by the validated stream helper.
    unsafe {
        core::ptr::write_unaligned(output.cast::<u64>(), u64::from(source.inode));
        core::ptr::write_unaligned(output.add(8).cast::<u64>(), next_cookie);
        core::ptr::write_unaligned(output.add(16).cast::<u16>(), record_len);
        output.add(18).write(linux_file_type(source.file_type));
        core::ptr::copy_nonoverlapping(
            (source_record as *const u8).add(8),
            output.add(19),
            name_len,
        );
        output.add(terminator).write(0);
        core::ptr::write_bytes(output.add(padding_start), 0, padding_len);
    }
}

fn getdents64_impl(fd: u64, buffer: u64, count: u64) -> i64 {
    // Linux declares fd and count as unsigned 32-bit syscall arguments.
    let state = fd_table::kernel_user_fd_state_impl(u64::from(fd as u32));
    let index = match descriptor_index(state) {
        Ok(index) => index,
        Err(error) => return error,
    };
    let Some(record) = descriptor_record_address(index) else {
        return ERRNO_EIO;
    };
    let Some(in_use_address) = record.checked_add(fd_table::EXT4_FD_IN_USE_OFFSET as u64) else {
        return ERRNO_EIO;
    };
    // SAFETY: record points to one of the four valid 32-byte directory rows.
    if unsafe { read_kernel_u32_volatile(in_use_address) } != 1 {
        return ERRNO_EBADF;
    }
    let Some(row_address) = record.checked_add(DIR_NODE_OFFSET) else {
        return ERRNO_EIO;
    };
    // SAFETY: the directory node pointer is the first word of this descriptor row.
    let row = unsafe { read_kernel_u64_volatile(row_address) };
    if row == 0 {
        return ERRNO_EIO;
    }
    let Some(nlink_address) = row.checked_add(NODE_NLINK_OFFSET) else {
        return ERRNO_EIO;
    };
    // A detached directory descriptor produces end-of-directory.
    // SAFETY: row is the pinned EXT4_NODE referenced by the open description.
    if unsafe { read_kernel_u32(nlink_address) } == 0 {
        return 0;
    }
    let Some(size_address) = row.checked_add(NODE_SIZE_OFFSET) else {
        return ERRNO_EIO;
    };
    // SAFETY: the size field is inside the same pinned EXT4_NODE row.
    let size = u64::from(unsafe { read_kernel_u32(size_address) });
    let Some(position_address) = record.checked_add(DIR_POS_OFFSET) else {
        return ERRNO_EIO;
    };
    // SAFETY: position is the descriptor's 64-bit directory cookie.
    let mut position = unsafe { read_kernel_u64_volatile(position_address) };
    // SAFETY: validation pins the row and prepares the current serialized walk.
    if unsafe { ext4_user_validate_directory(position, row) } != 0 {
        return ERRNO_EIO;
    }
    // SAFETY: the ext4 feature flag is kernel-owned immutable mount state.
    let has_filetype = unsafe { core::ptr::read_volatile(filetype_pointer()) != 0 };
    let mut output_bytes = 0u64;
    let mut remaining = u64::from(count as u32);

    while position < size {
        // SAFETY: the full directory has been validated and position is its
        // current record boundary.
        let source_record = unsafe { ext4_user_directory_record(row, position) };
        // SAFETY: the stream helper returns a pointer into that validated row.
        let Some(source) = (unsafe { source_record_header(source_record, has_filetype) }) else {
            return error_or_partial(record, row, position, output_bytes, ERRNO_EIO);
        };
        if source.inode == 0 {
            let Some(next) = position.checked_add(u64::from(source.record_len)) else {
                return error_or_partial(record, row, position, output_bytes, ERRNO_EIO);
            };
            position = next;
            continue;
        }

        let Some(record_len) = linux_record_len(source.name_len) else {
            return error_or_partial(record, row, position, output_bytes, ERRNO_EIO);
        };
        let record_len_u64 = u64::from(record_len);
        if remaining < record_len_u64 {
            if output_bytes == 0 {
                let _ = save_directory_position(record, position);
                return ERRNO_EINVAL;
            }
            break;
        }
        let Some(destination) = buffer.checked_add(output_bytes) else {
            if output_bytes == 0 {
                let _ = save_directory_position(record, position);
                return ERRNO_EFAULT;
            }
            break;
        };
        if kernel_user_range_writable(destination, record_len_u64) == 0 {
            if output_bytes == 0 {
                let _ = save_directory_position(record, position);
                return ERRNO_EFAULT;
            }
            break;
        }

        let Some(next_cookie) = next_visible_cookie(
            row,
            position,
            source.record_len,
            size,
            has_filetype,
        ) else {
            return error_or_partial(record, row, position, output_bytes, ERRNO_EIO);
        };

        // A disk-backed directory can reuse its single bounce page during the
        // cookie scan, so reacquire the current record before copying its name.
        // SAFETY: position remains a validated record boundary.
        let current_record = unsafe { ext4_user_directory_record(row, position) };
        // SAFETY: current_record is the requested entry in the validated walk.
        let Some(current) = (unsafe { source_record_header(current_record, has_filetype) }) else {
            return error_or_partial(record, row, position, output_bytes, ERRNO_EIO);
        };
        if current.inode == 0 || current.name_len != source.name_len {
            return error_or_partial(record, row, position, output_bytes, ERRNO_EIO);
        }
        // SAFETY: the entire destination range and the source record were
        // validated above; the helper consumes the record before the next walk.
        unsafe {
            write_linux_record(destination, current_record, current, next_cookie, record_len)
        };

        position = next_cookie;
        remaining -= record_len_u64;
        output_bytes += record_len_u64;
    }

    finish_directory_read(record, row, position, output_bytes)
}

/// Linux getdents64(fd, dirent, count).
#[no_mangle]
pub extern "sysv64" fn kernel_user_getdents64(fd: u64, buffer: u64, count: u64) -> i64 {
    getdents64_impl(fd, buffer, count)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn linux_record_length_accounts_for_header_name_terminator_and_alignment() {
        assert_eq!(linux_record_len(0), Some(24));
        assert_eq!(linux_record_len(1), Some(24));
        assert_eq!(linux_record_len(4), Some(24));
        assert_eq!(linux_record_len(5), Some(32));
        assert_eq!(linux_record_len(255), Some(280));
    }

    #[test]
    fn ext4_file_types_map_to_linux_dirent_types() {
        let cases = [
            (1, DT_REG),
            (2, DT_DIR),
            (3, DT_CHR),
            (4, DT_BLK),
            (5, DT_FIFO),
            (6, DT_SOCK),
            (7, DT_LNK),
            (0, DT_UNKNOWN),
            (8, DT_UNKNOWN),
        ];
        for (source, expected) in cases {
            assert_eq!(linux_file_type(source), expected);
        }
    }

    #[test]
    fn source_header_supports_filetype_and_legacy_dirent_layouts() {
        let mut filetype = [0u8; 16];
        filetype[0..4].copy_from_slice(&7u32.to_le_bytes());
        filetype[4..6].copy_from_slice(&12u16.to_le_bytes());
        filetype[6] = 3;
        filetype[7] = 2;
        // SAFETY: the local array contains the complete 12-byte record header.
        let parsed = unsafe { source_record_header(filetype.as_ptr() as u64, true) };
        assert_eq!(
            parsed,
            Some(SourceRecord { inode: 7, record_len: 12, name_len: 3, file_type: 2 })
        );

        let mut legacy = [0u8; 16];
        legacy[0..4].copy_from_slice(&9u32.to_le_bytes());
        legacy[4..6].copy_from_slice(&16u16.to_le_bytes());
        legacy[6..8].copy_from_slice(&4u16.to_le_bytes());
        // SAFETY: the local array contains the complete 16-byte legacy record.
        let parsed = unsafe { source_record_header(legacy.as_ptr() as u64, false) };
        assert_eq!(
            parsed,
            Some(SourceRecord { inode: 9, record_len: 16, name_len: 4, file_type: 0 })
        );
    }

    #[test]
    fn source_header_rejects_truncated_or_oversized_names() {
        let mut record = [0u8; 16];
        record[4..6].copy_from_slice(&8u16.to_le_bytes());
        record[6] = 2;
        // SAFETY: the local record is readable but declares too little space.
        assert_eq!(
            unsafe { source_record_header(record.as_ptr() as u64, true) },
            None
        );
        record[4..6].copy_from_slice(&280u16.to_le_bytes());
        record[6..8].copy_from_slice(&256u16.to_le_bytes());
        // SAFETY: parser reads the fixed legacy header and rejects name_len > 255.
        assert_eq!(
            unsafe { source_record_header(record.as_ptr() as u64, false) },
            None
        );
    }
}

