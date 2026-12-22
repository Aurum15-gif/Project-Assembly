//! Linux fallocate(2) for the bounded volatile ext4 snapshot.

use super::fd_table;
use super::IrqFrame;

const ERRNO_EIO: i64 = -5;
const ERRNO_EBADF: i64 = -9;
const ERRNO_ENODEV: i64 = -19;
const ERRNO_ESPIPE: i64 = -29;
const ERRNO_EINVAL: i64 = -22;
const ERRNO_EOPNOTSUPP: i64 = -95;

const FD_TYPE_MASK: u32 = super::fd_table::FD_TYPE_MASK;
const NODE_KIND_OFFSET: u64 = 56;
const NODE_SIZE_OFFSET: u64 = 20;
const NODE_KIND_REGULAR: u32 = 1;
const O_ACCMODE: u32 = 3;

#[cfg(not(test))]
unsafe extern "C" {
    static mut kernel_user_ext4_files: u8;
}

#[cfg(not(test))]
unsafe extern "sysv64" {
    fn ext4_user_materialize_row(row: u64) -> i64;
    fn ext4_user_resize_file(row: u64, size: usize) -> i64;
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
    // SAFETY: the host harness exports the matching fixed descriptor table.
    unsafe { core::ptr::addr_of_mut!(kernel_user_ext4_files) }
}

#[inline]
fn descriptor_index(state: u32) -> Result<usize, i64> {
    if state == 0 {
        return Err(ERRNO_EBADF);
    }
    let kind = state & FD_TYPE_MASK;
    if kind & fd_table::FD_PIPE_READ != 0 {
        return Err(ERRNO_EBADF);
    }
    if kind & fd_table::FD_PIPE_WRITE != 0 {
        return Err(ERRNO_ESPIPE);
    }
    if kind & fd_table::FD_EXT4_READ == 0 {
        return Err(ERRNO_ENODEV);
    }
    let index = fd_table::object_index(kind);
    if index < fd_table::FILE_FD_BASE || index >= fd_table::FILE_FD_END {
        return Err(ERRNO_EBADF);
    }
    Ok(index)
}

/// Validate the signed Linux offset/length and the supported allocation mode.
/// Only mode zero is currently representable by the volatile snapshot allocator.
fn request_end(mode: u32, offset: u64, length: u64) -> Result<u64, i64> {
    if (offset as i64) < 0 || (length as i64) <= 0 {
        return Err(ERRNO_EINVAL);
    }
    if mode & !0x7f != 0 || mode != 0 {
        return Err(ERRNO_EOPNOTSUPP);
    }
    let end = offset.checked_add(length).ok_or(ERRNO_EFBIG)?;
    if end > i64::MAX as u64 {
        return Err(ERRNO_EFBIG);
    }
    Ok(end)
}

const ERRNO_EFBIG: i64 = -27;


#[inline]
const fn writable_open_flags(flags: u32) -> bool {
    matches!(flags & O_ACCMODE, 1 | 2)
}

/// Fallocate extends but never shrinks the logical file length.
#[inline]
const fn target_size(old_size: u64, request_end: u64) -> u64 {
    if request_end > old_size {
        request_end
    } else {
        old_size
    }
}

#[cfg(not(test))]
#[inline]
unsafe fn read_u32(address: u64) -> u32 {
    // SAFETY: caller checks the descriptor or node row and field offset.
    unsafe { core::ptr::read_unaligned(address as *const u32) }
}

#[cfg(not(test))]
#[inline]
unsafe fn read_u64(address: u64) -> u64 {
    // SAFETY: caller checks the descriptor row and field offset.
    unsafe { core::ptr::read_unaligned(address as *const u64) }
}

#[cfg(not(test))]
fn descriptor_record(index: usize) -> Result<u64, i64> {
    if index >= fd_table::EXT4_FD_COUNT {
        return Err(ERRNO_EBADF);
    }
    let Some(offset) = index.checked_mul(fd_table::EXT4_FD_SIZE) else {
        return Err(ERRNO_EIO);
    };
    let base = ext4_files_pointer() as u64;
    base.checked_add(offset as u64).ok_or(ERRNO_EIO)
}

#[cfg(not(test))]
fn fallocate_file(fd: u64, mode: u64, offset: u64, length: u64) -> i64 {
    let fd = u64::from(fd as u32);
    let state = fd_table::kernel_user_fd_state_impl(fd);
    if state == 0 {
        return ERRNO_EBADF;
    }

    let request_end = match request_end(mode as u32, offset, length) {
        Ok(end) => end,
        Err(error) => return error,
    };

    let index = match descriptor_index(state) {
        Ok(index) => index,
        Err(error) => return error,
    };
    let record = match descriptor_record(index) {
        Ok(record) => record,
        Err(error) => return error,
    };
    let Some(in_use_address) = record.checked_add(fd_table::EXT4_FD_IN_USE_OFFSET as u64) else {
        return ERRNO_EIO;
    };
    // SAFETY: record is inside one of the fixed eight 32-byte descriptions.
    if unsafe { read_u32(in_use_address) } != 1 {
        return ERRNO_EBADF;
    }
    let Some(flags_address) = record.checked_add(fd_table::EXT4_FD_FLAGS_OFFSET as u64) else {
        return ERRNO_EIO;
    };
    // SAFETY: the flags word is within this validated descriptor row.
    let flags = unsafe { read_u32(flags_address) };
    if !writable_open_flags(flags) {
        return ERRNO_EBADF;
    }
    let Some(node_address) = record.checked_add(24) else {
        return ERRNO_EIO;
    };
    // SAFETY: the regular-file inode pointer is in the final eight bytes
    // of the fixed 32-byte regular-file description.
    let node = unsafe { read_u64(node_address) };
    if node == 0 {
        return ERRNO_EIO;
    }

    // Materialize even a range wholly within EOF: for an original disk-backed
    // row this is the allocator's bounded preallocation operation.
    // SAFETY: the descriptor pins a regular-file row during serialized syscall
    // entry; the helper validates row membership and restores the process root.
    let materialized = unsafe { ext4_user_materialize_row(node) };
    if materialized != 0 {
        return materialized;
    }
    let Some(kind_address) = node.checked_add(NODE_KIND_OFFSET) else {
        return ERRNO_EIO;
    };
    let Some(size_address) = node.checked_add(NODE_SIZE_OFFSET) else {
        return ERRNO_EIO;
    };
    // SAFETY: materialize_row validated and pinned the complete namespace row.
    let (kind, old_size) = unsafe {
        (
            read_u32(kind_address),
            u64::from(read_u32(size_address)),
        )
    };
    if kind != NODE_KIND_REGULAR {
        return ERRNO_EIO;
    }
    let target = target_size(old_size, request_end);
    let Ok(target) = usize::try_from(target) else {
        return ERRNO_EFBIG;
    };
    // SAFETY: target is bounded by the existing snapshot allocator's capacity
    // check; the resize helper returns ENOSPC without publishing a partial size.
    unsafe {
        let result = ext4_user_resize_file(node, target);
        if result == 0 {
            super::inotify::about(node, super::inotify::MODIFY);
        }
        result
    }
}

/// SysV adapter for fallocate(fd, mode, offset, len).
///
/// # Safety
/// frame must point to the current writable kernel-owned IRQ frame.
#[cfg(not(test))]
#[no_mangle]
pub unsafe extern "sysv64" fn kernel_user_fallocate_compat(frame: *mut IrqFrame) -> u32 {
    if frame.is_null() {
        return 0;
    }
    // SAFETY: the dispatcher passes the current mutable IRQ frame.
    let frame = unsafe { &mut *frame };
    frame.rax = fallocate_file(frame.rdi, frame.rsi, frame.rdx, frame.r10) as u64;
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pipe_descriptor_errors_follow_linux_type_precedence() {
        assert_eq!(descriptor_index(0), Err(ERRNO_EBADF));
        assert_eq!(
            descriptor_index(fd_table::FD_PIPE_READ),
            Err(ERRNO_EBADF)
        );
        assert_eq!(
            descriptor_index(fd_table::FD_PIPE_WRITE),
            Err(ERRNO_ESPIPE)
        );
        assert_eq!(
            descriptor_index(fd_table::FD_EVENTFD),
            Err(ERRNO_ENODEV)
        );
        assert_eq!(
            descriptor_index(u32::from(fd_table::FD_CONSOLE)),
            Err(ERRNO_ENODEV)
        );
        assert_eq!(
            descriptor_index(fd_table::FD_EXT4_DIR),
            Err(ERRNO_ENODEV)
        );
        assert_eq!(
            descriptor_index(fd_table::FD_EXT4_READ | 6),
            Ok(6)
        );
    }


    #[test]
    fn regular_file_rows_exclude_the_directory_description_slots() {
        assert_eq!(descriptor_index(fd_table::FD_EXT4_READ | 3), Err(ERRNO_EBADF));
        assert_eq!(descriptor_index(fd_table::FD_EXT4_READ | 4), Ok(4));
        assert_eq!(descriptor_index(fd_table::FD_EXT4_READ | 7), Ok(7));
    }

    #[test]
    fn fallocate_requires_a_writable_open_description() {
        assert!(!writable_open_flags(0));
        assert!(writable_open_flags(1));
        assert!(writable_open_flags(2));
        assert!(!writable_open_flags(3));
    }

    #[test]
    fn fallocate_validates_signed_range_before_mode_support() {
        assert_eq!(request_end(0, 0, 1), Ok(1));
        assert_eq!(request_end(0, 10, 20), Ok(30));
        assert_eq!(request_end(0, u64::MAX, 1), Err(ERRNO_EINVAL));
        assert_eq!(request_end(0, 0, 0), Err(ERRNO_EINVAL));
        assert_eq!(request_end(0, 0, u64::MAX), Err(ERRNO_EINVAL));
        assert_eq!(request_end(0, i64::MAX as u64, 2), Err(ERRNO_EFBIG));
    }

    #[test]
    fn only_supported_mode_zero_reaches_the_snapshot_allocator() {
        assert_eq!(request_end(0, 1, 1), Ok(2));
        assert_eq!(request_end(1, 1, 1), Err(ERRNO_EOPNOTSUPP));
        assert_eq!(request_end(0x80, 1, 1), Err(ERRNO_EOPNOTSUPP));
    }

    #[test]
    fn fallocate_extends_without_shrinking_existing_file_length() {
        assert_eq!(target_size(0, 20), 20);
        assert_eq!(target_size(12, 20), 20);
        assert_eq!(target_size(32, 20), 32);
    }
}
