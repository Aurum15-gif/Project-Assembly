//! Linux lseek(2) for shared ext4 file offsets and directory cookies.

use super::fd_table;

const ERRNO_EIO: i64 = -5;
const ERRNO_EBADF: i64 = -9;
const ERRNO_EINVAL: i64 = -22;
const ERRNO_ESPIPE: i64 = -29;
const ERRNO_EOVERFLOW: i64 = -75;

const SEEK_SET: u32 = 0;
const SEEK_CUR: u32 = 1;
const SEEK_END: u32 = 2;

const FD_TYPE_MASK: u32 = 0x7f;
// The shared description overlays the file offset with the directory node
// and the file node with the directory cookie (include/elf64.inc).
const EXT4_FD_POSITION_OFFSET: u64 = 0;
const EXT4_FD_NODE_OFFSET: u64 = 24;
const EXT4_FD_DIR_NODE_OFFSET: u64 = 0;
const EXT4_FD_DIR_POSITION_OFFSET: u64 = 24;
const NODE_SIZE_OFFSET: u64 = 20;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SeekDescription {
    File(usize),
    Directory(usize),
}

#[cfg(not(test))]
unsafe extern "C" {
    static mut kernel_user_ext4_files:
        [u8; fd_table::EXT4_FD_COUNT * fd_table::EXT4_FD_SIZE];
}

#[cfg(not(test))]
unsafe extern "sysv64" {
    fn ext4_user_validate_directory(cookie: u64, row: u64) -> u32;
}

#[cfg(target_os = "none")]
#[inline]
fn ext4_files_pointer() -> *mut u8 {
    let address: u64;
    // SAFETY: RIP-relative LEA obtains the kernel-owned descriptor array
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
    // SAFETY: the native harness exports the same fixed descriptor array.
    unsafe { core::ptr::addr_of_mut!(kernel_user_ext4_files).cast::<u8>() }
}

#[inline]
fn seek_description(state: u32) -> Result<SeekDescription, i64> {
    if state == 0 {
        return Err(ERRNO_EBADF);
    }
    let kind = state & FD_TYPE_MASK;
    if kind & fd_table::FD_EXT4_READ != 0 {
        let index = (kind & fd_table::FD_PIPE_INDEX_MASK) as usize;
        if index >= fd_table::EXT4_FD_COUNT {
            return Err(ERRNO_EBADF);
        }
        return Ok(SeekDescription::File(index));
    }
    // The low bits of pipe and eventfd states overlap the directory marker.
    if kind & fd_table::FD_EVENTFD != 0
        || kind & (fd_table::FD_PIPE_READ | fd_table::FD_PIPE_WRITE) != 0
    {
        return Err(ERRNO_ESPIPE);
    }
    if kind & fd_table::FD_EXT4_DIR != 0 {
        let index = (kind & fd_table::FD_EXT4_DIR_INDEX_MASK) as usize;
        if index >= 4 {
            return Err(ERRNO_EBADF);
        }
        return Ok(SeekDescription::Directory(index));
    }
    Err(ERRNO_ESPIPE)
}

#[inline]
fn seek_base(whence: u32, current: u64, size: u64) -> Result<u64, i64> {
    match whence {
        SEEK_SET => Ok(0),
        SEEK_CUR => Ok(current),
        SEEK_END => Ok(size),
        _ => Err(ERRNO_EINVAL),
    }
}

/// Reproduce x86 signed-add overflow and negative-result checks.
#[inline]
fn seek_position(base: u64, offset: i64) -> Result<u64, i64> {
    let (position, overflow) = (base as i64).overflowing_add(offset);
    if overflow {
        return Err(ERRNO_EOVERFLOW);
    }
    if position < 0 {
        return Err(ERRNO_EINVAL);
    }
    Ok(position as u64)
}

#[inline]
fn directory_validation_result(status: u32) -> Result<(), i64> {
    match status {
        0 => Ok(()),
        1 => Err(ERRNO_EIO),
        _ => Err(ERRNO_EINVAL),
    }
}

#[cfg(not(test))]
#[inline]
unsafe fn read_u32(address: u64) -> u32 {
    // SAFETY: the caller supplies an address inside a validated kernel record.
    unsafe { core::ptr::read_unaligned(address as *const u32) }
}

#[cfg(not(test))]
#[inline]
unsafe fn read_u64(address: u64) -> u64 {
    // SAFETY: the caller supplies an address inside a validated kernel record.
    unsafe { core::ptr::read_unaligned(address as *const u64) }
}

#[cfg(not(test))]
#[inline]
unsafe fn write_u64(address: u64, value: u64) {
    // SAFETY: the caller supplies the aligned position word inside a live
    // descriptor row. Volatile publication matches the assembly-owned table.
    unsafe { core::ptr::write_volatile(address as *mut u64, value) };
}

#[cfg(not(test))]
fn descriptor_record(index: usize) -> Result<u64, i64> {
    let Some(offset) = index.checked_mul(fd_table::EXT4_FD_SIZE) else {
        return Err(ERRNO_EIO);
    };
    let base = ext4_files_pointer() as u64;
    base.checked_add(offset as u64).ok_or(ERRNO_EIO)
}

#[cfg(not(test))]
fn lseek_file_or_directory(
    description: SeekDescription,
    offset: i64,
    whence: u32,
) -> i64 {
    let (index, node_offset, position_offset) = match description {
        SeekDescription::File(index) => (index, EXT4_FD_NODE_OFFSET, EXT4_FD_POSITION_OFFSET),
        SeekDescription::Directory(index) => {
            (index, EXT4_FD_DIR_NODE_OFFSET, EXT4_FD_DIR_POSITION_OFFSET)
        }
    };
    let record = match descriptor_record(index) {
        Ok(record) => record,
        Err(error) => return error,
    };
    let Some(in_use_address) = record.checked_add(fd_table::EXT4_FD_IN_USE_OFFSET as u64) else {
        return ERRNO_EIO;
    };
    // SAFETY: record selects one fixed-size ext4 descriptor row.
    if unsafe { read_u32(in_use_address) } != 1 {
        return ERRNO_EBADF;
    }
    let Some(node_address) = record.checked_add(node_offset) else {
        return ERRNO_EIO;
    };
    // SAFETY: node_offset selects the node pointer field in this row.
    let node = unsafe { read_u64(node_address) };
    if node == 0 {
        return ERRNO_EIO;
    }
    let Some(size_address) = node.checked_add(NODE_SIZE_OFFSET) else {
        return ERRNO_EIO;
    };
    // The current EXT4_NODE ABI stores size as a 32-bit field.
    // SAFETY: size_address is inside the pinned node.
    let size = u64::from(unsafe { read_u32(size_address) });
    let Some(position_address) = record.checked_add(position_offset) else {
        return ERRNO_EIO;
    };
    // SAFETY: this word is the shared open-description offset/cookie.
    let current = unsafe { read_u64(position_address) };
    let base = match seek_base(whence, current, size) {
        Ok(base) => base,
        Err(error) => return error,
    };
    let position = match seek_position(base, offset) {
        Ok(position) => position,
        Err(error) => return error,
    };

    if matches!(description, SeekDescription::Directory(_)) {
        // SAFETY: node is pinned by the live directory descriptor; validation
        // walks the mounted ext4 snapshot but does not retain the pointer.
        let status = unsafe { ext4_user_validate_directory(position, node) };
        if let Err(error) = directory_validation_result(status) {
            return error;
        }
    }

    // Publish only after all offset and directory-cookie checks succeed.
    // SAFETY: record remains the live descriptor selected above.
    unsafe { write_u64(position_address, position) };
    position as i64
}

/// Linux lseek(fd, offset, whence).
#[cfg(not(test))]
#[no_mangle]
pub extern "sysv64" fn kernel_user_lseek(fd: u64, offset: u64, whence: u64) -> i64 {
    let state = fd_table::kernel_user_fd_state_impl(u64::from(fd as u32));
    let description = match seek_description(state) {
        Ok(description) => description,
        Err(error) => return error,
    };
    lseek_file_or_directory(description, offset as i64, whence as u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn descriptor_classification_preserves_ebadf_and_espipe_precedence() {
        assert_eq!(seek_description(0), Err(ERRNO_EBADF));
        assert_eq!(
            seek_description(fd_table::FD_EXT4_READ | 3),
            Ok(SeekDescription::File(3))
        );
        assert_eq!(
            seek_description(fd_table::FD_EVENTFD),
            Err(ERRNO_ESPIPE)
        );
        assert_eq!(
            seek_description(fd_table::FD_PIPE_READ | 2),
            Err(ERRNO_ESPIPE)
        );
        assert_eq!(
            seek_description(fd_table::FD_PIPE_WRITE | 2),
            Err(ERRNO_ESPIPE)
        );
        assert_eq!(
            seek_description(fd_table::FD_EXT4_DIR | 3),
            Ok(SeekDescription::Directory(3))
        );
        assert_eq!(seek_description(u32::from(fd_table::FD_CONSOLE)), Err(ERRNO_ESPIPE));
    }

    #[test]
    fn seek_whence_selects_zero_current_position_or_node_size() {
        assert_eq!(seek_base(SEEK_SET, 37, 91), Ok(0));
        assert_eq!(seek_base(SEEK_CUR, 37, 91), Ok(37));
        assert_eq!(seek_base(SEEK_END, 37, 91), Ok(91));
        assert_eq!(seek_base(3, 37, 91), Err(ERRNO_EINVAL));
    }

    #[test]
    fn seek_position_rejects_negative_results_and_signed_overflow() {
        assert_eq!(seek_position(0, 0), Ok(0));
        assert_eq!(seek_position(5, -5), Ok(0));
        assert_eq!(seek_position(5, -6), Err(ERRNO_EINVAL));
        assert_eq!(seek_position(i64::MAX as u64, 1), Err(ERRNO_EOVERFLOW));
        assert_eq!(seek_position(0, i64::MIN), Err(ERRNO_EINVAL));
    }

    #[test]
    fn directory_cookie_status_maps_malformed_and_invalid_cookies() {
        assert_eq!(directory_validation_result(0), Ok(()));
        assert_eq!(directory_validation_result(1), Err(ERRNO_EIO));
        assert_eq!(directory_validation_result(2), Err(ERRNO_EINVAL));
        assert_eq!(directory_validation_result(u32::MAX), Err(ERRNO_EINVAL));
    }
}

