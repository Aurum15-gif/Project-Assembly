//! Linux truncate(2) and ftruncate(2) over the writable ext4 snapshot.

use super::fd_table;

const ERRNO_EIO: i64 = -5;
const ERRNO_EBADF: i64 = -9;
const ERRNO_EISDIR: i64 = -21;
const ERRNO_EINVAL: i64 = -22;
const AT_FDCWD: i32 = -100;
const FOLLOW_FINAL_PATH: u32 = 1;
const NODE_KIND_OFFSET: u64 = 56;
const NODE_KIND_REGULAR: u32 = 1;
const NODE_KIND_DIRECTORY: u32 = 2;
const EXT4_FD_IN_USE_OFFSET: usize = 12;
const EXT4_FD_NODE_OFFSET: usize = 24;

#[repr(C)]
struct PathResult {
    value: i64,
    status: u64,
}

extern "sysv64" {
    fn ext4_root_path_lookup(address: u64, dirfd: i32, flags: u32) -> PathResult;
    fn ext4_node_permission(node: *const u8, requested: u32, real_ids: u32) -> i64;
    fn ext4_user_resize_file(row: u64, size: usize) -> i64;
}

extern "C" {
    static mut kernel_user_ext4_files: [u8; fd_table::EXT4_FD_COUNT * fd_table::EXT4_FD_SIZE];
}

#[inline]
fn checked_size(length: u64) -> Result<usize, i64> {
    if length > i64::MAX as u64 {
        return Err(ERRNO_EINVAL);
    }
    Ok(length as usize)
}

#[inline]
fn lookup_result(result: PathResult) -> Result<u64, i64> {
    match result.status {
        0 if result.value != 0 => Ok(result.value as u64),
        0 | 1 => Err(ERRNO_EIO),
        2 => Err(result.value),
        _ => Err(ERRNO_EIO),
    }
}

#[inline]
fn regular_kind_result(kind: u32) -> Result<(), i64> {
    match kind {
        NODE_KIND_REGULAR => Ok(()),
        NODE_KIND_DIRECTORY => Err(ERRNO_EISDIR),
        _ => Err(ERRNO_EINVAL),
    }
}

#[inline]
fn writable_descriptor_result(
    state: u32,
    in_use: u32,
    flags: u32,
    node: u64,
) -> Result<u64, i64> {
    if state == 0 {
        return Err(ERRNO_EBADF);
    }
    if state & fd_table::FD_EXT4_READ == 0 {
        return Err(ERRNO_EINVAL);
    }
    if in_use != 1 {
        return Err(ERRNO_EBADF);
    }
    if flags & 3 == 0 {
        return Err(ERRNO_EINVAL);
    }
    Ok(node)
}

#[cfg(target_os = "none")]
#[inline]
fn ext4_files_pointer() -> *const u8 {
    let address: u64;
    // SAFETY: RIP-relative LEA forms the fixed descriptor-table address
    // without introducing a GOT relocation into the flat kernel image.
    unsafe {
        core::arch::asm!(
            "lea {}, [rip + {}]",
            out(reg) address,
            sym kernel_user_ext4_files,
            options(nomem, nostack, preserves_flags)
        );
    }
    address as *const u8
}

#[cfg(not(target_os = "none"))]
#[inline]
fn ext4_files_pointer() -> *const u8 {
    // SAFETY: the host harness exports the matching fixed 8-by-32-byte table.
    core::ptr::addr_of!(kernel_user_ext4_files).cast::<u8>()
}

#[inline]
unsafe fn read_u32(address: *const u8, offset: usize) -> u32 {
    // SAFETY: callers bound offset to a field within the fixed ext4 descriptor row.
    unsafe { core::ptr::read_unaligned(address.add(offset).cast::<u32>()) }
}

#[inline]
unsafe fn read_u64(address: *const u8, offset: usize) -> u64 {
    // SAFETY: callers bound offset to a field within the fixed ext4 descriptor row.
    unsafe { core::ptr::read_unaligned(address.add(offset).cast::<u64>()) }
}

pub(super) fn writable_file_node(state: u32) -> Result<u64, i64> {
    if state == 0 {
        return Err(ERRNO_EBADF);
    }
    if state & fd_table::FD_EXT4_READ == 0 {
        return Err(ERRNO_EINVAL);
    }
    let index = fd_table::object_index(state);
    if index >= fd_table::EXT4_FD_COUNT {
        return Err(ERRNO_EBADF);
    }
    let Some(offset) = index.checked_mul(fd_table::EXT4_FD_SIZE) else {
        return Err(ERRNO_EBADF);
    };
    let base = ext4_files_pointer();
    // SAFETY: the descriptor kind encodes an index in the fixed 8-row table.
    let (in_use, flags, node) = unsafe {
        let row = base.add(offset);
        (
            read_u32(row, EXT4_FD_IN_USE_OFFSET),
            read_u32(row, fd_table::EXT4_FD_FLAGS_OFFSET),
            read_u64(row, EXT4_FD_NODE_OFFSET),
        )
    };
    writable_descriptor_result(state, in_use, flags, node)
}

/// # Safety
/// The row is a published regular file.
unsafe fn resize(row: u64, size: usize) -> i64 {
    // SAFETY: guaranteed by the caller.
    unsafe {
        let result = ext4_user_resize_file(row, size);
        if result == 0 {
            super::inotify::about(row, super::inotify::MODIFY);
        }
        result
    }
}

/// Linux truncate(path, length). The lookup follows the final symlink just
/// as the former syscall path did, and permissions are checked before resize.
#[no_mangle]
pub extern "sysv64" fn kernel_user_truncate(path: u64, length: u64) -> i64 {
    let size = match checked_size(length) {
        Ok(value) => value,
        Err(error) => return error,
    };

    // SAFETY: ext4_root_path_lookup validates the user path before reading it
    // and returns a pinned namespace row while syscall entry is serialized.
    let result = unsafe { ext4_root_path_lookup(path, AT_FDCWD, FOLLOW_FINAL_PATH) };
    let row = match lookup_result(result) {
        Ok(value) => value,
        Err(error) => return error,
    };

    let Some(kind_address) = row.checked_add(NODE_KIND_OFFSET) else {
        return ERRNO_EIO;
    };
    // SAFETY: the path resolver returned a live, published EXT4_NODE row.
    let kind = unsafe { core::ptr::read_unaligned(kind_address as *const u32) };
    if let Err(error) = regular_kind_result(kind) {
        return error;
    }

    // SAFETY: the resolver returned a pinned node; the helper checks write
    // permission against the process filesystem IDs and effective caps.
    let permission = unsafe { ext4_node_permission(row as *const u8, 2, 0) };
    if permission < 0 {
        return permission;
    }

    // SAFETY: the row remains pinned and mutation is serialized by syscall entry.
    unsafe { resize(row, size) }
}

/// Linux ftruncate(fd, length). Invalid descriptors take precedence over a
/// negative length; only writable regular-file descriptions can be resized.
#[no_mangle]
pub extern "sysv64" fn kernel_user_ftruncate(fd: u64, length: u64) -> i64 {
    let descriptor = u64::from(fd as u32);
    let state = fd_table::kernel_user_fd_state_impl(descriptor);
    if state == 0 {
        return ERRNO_EBADF;
    }
    let size = match checked_size(length) {
        Ok(value) => value,
        Err(error) => return error,
    };
    let row = match writable_file_node(state) {
        Ok(value) => value,
        Err(error) => return error,
    };

    // SAFETY: the descriptor table retains the open file's pinned node row;
    // snapshot mutation is serialized by syscall entry.
    unsafe { resize(row, size) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signed_lengths_reject_the_entire_negative_off_t_range() {
        assert_eq!(checked_size(0), Ok(0));
        assert_eq!(checked_size(i64::MAX as u64), Ok(i64::MAX as usize));
        assert_eq!(checked_size(1u64 << 63), Err(ERRNO_EINVAL));
        assert_eq!(checked_size(u64::MAX), Err(ERRNO_EINVAL));
    }

    #[test]
    fn path_lookup_preserves_ext4_error_mapping() {
        assert_eq!(lookup_result(PathResult { value: 0x1234, status: 0 }), Ok(0x1234));
        assert_eq!(lookup_result(PathResult { value: 0, status: 0 }), Err(ERRNO_EIO));
        assert_eq!(lookup_result(PathResult { value: 0, status: 1 }), Err(ERRNO_EIO));
        assert_eq!(lookup_result(PathResult { value: -2, status: 2 }), Err(-2));
        assert_eq!(lookup_result(PathResult { value: 0, status: 99 }), Err(ERRNO_EIO));
    }

    #[test]
    fn truncate_accepts_only_regular_rows_and_keeps_directory_error() {
        assert_eq!(regular_kind_result(NODE_KIND_REGULAR), Ok(()));
        assert_eq!(regular_kind_result(NODE_KIND_DIRECTORY), Err(ERRNO_EISDIR));
        assert_eq!(regular_kind_result(7), Err(ERRNO_EINVAL));
    }

    #[test]
    fn ftruncate_validates_file_type_liveness_and_writable_open_mode() {
        let state = fd_table::FD_EXT4_READ | 2;
        assert_eq!(writable_descriptor_result(0, 1, 1, 0x1234), Err(ERRNO_EBADF));
        assert_eq!(writable_descriptor_result(1, 1, 1, 0x1234), Err(ERRNO_EINVAL));
        assert_eq!(writable_descriptor_result(state, 0, 1, 0x1234), Err(ERRNO_EBADF));
        assert_eq!(writable_descriptor_result(state, 1, 0, 0x1234), Err(ERRNO_EINVAL));
        assert_eq!(writable_descriptor_result(state, 1, 1, 0x1234), Ok(0x1234));
    }
}
