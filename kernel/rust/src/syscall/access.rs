//! Linux access(2), faccessat(2) and faccessat2(2).
//!
//! Path traversal and inode permissions are provided by the existing Rust
//! ext4 path and permission modules. This module owns syscall ABI validation,
//! descriptor-backed AT_EMPTY_PATH handling and flag selection.

use super::{fd_table, plan_query::kernel_user_range_readable};

const ERRNO_EIO: i64 = -5;
const ERRNO_EBADF: i64 = -9;
const ERRNO_EFAULT: i64 = -14;
const ERRNO_ENOENT: i64 = -2;
const ERRNO_EINVAL: i64 = -22;
const ERRNO_EOPNOTSUPP: i64 = -95;

const AT_FDCWD: i32 = -100;
const AT_SYMLINK_NOFOLLOW: u32 = 0x0100;
const AT_EACCESS: u32 = 0x0200;
const AT_EMPTY_PATH: u32 = 0x1000;
const FACCESSAT2_SUPPORTED_FLAGS: u32 =
    AT_SYMLINK_NOFOLLOW | AT_EACCESS | AT_EMPTY_PATH;

const FLAG_FOLLOW_FINAL: u32 = 1;
const FLAG_REAL_IDS: u32 = 8;
const FD_TYPE_MASK: u32 = super::fd_table::FD_TYPE_MASK;

const NAMESPACE_COUNT_OFFSET: u64 = 48;
const NAMESPACE_NODES_OFFSET: u64 = 56;
const NODE_SIZE: u64 = 64;
/// Same as in `ext4_rows`; `storage` checks it.
pub const MAX_NODES: u32 = 512;

const EXT4_FD_NODE_OFFSET: u64 = 24;
const EXT4_FD_DIR_NODE_OFFSET: u64 = 0;

#[repr(C)]
struct PathResult {
    value: i64,
    status: u64,
}

extern "sysv64" {
    fn ext4_root_path_lookup(address: u64, dirfd: i32, flags: u32) -> PathResult;
    fn ext4_node_permission(node: *const u8, requested: u32, real_ids: u32) -> i64;
}

extern "C" {
    static mut ext4_namespace: u8;
    static mut kernel_user_cwd_node: u64;
    static mut kernel_user_ext4_files:
        [u8; fd_table::EXT4_FD_COUNT * fd_table::EXT4_FD_SIZE];
}

#[cfg(target_os = "none")]
macro_rules! kernel_symbol_pointer {
    ($symbol:ident, $pointer:ty) => {{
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
        address as $pointer
    }};
}

#[cfg(not(target_os = "none"))]
macro_rules! kernel_symbol_pointer {
    ($symbol:ident, $pointer:ty) => {{
        // SAFETY: the native harness exports the same fixed kernel records.
        unsafe { core::ptr::addr_of!($symbol) as $pointer }
    }};
}

#[inline]
fn namespace_pointer() -> *const u8 {
    kernel_symbol_pointer!(ext4_namespace, *const u8)
}

#[inline]
fn cwd_pointer() -> *const u64 {
    kernel_symbol_pointer!(kernel_user_cwd_node, *const u64)
}

#[inline]
fn ext4_files_pointer() -> *const u8 {
    kernel_symbol_pointer!(kernel_user_ext4_files, *const u8)
}

#[inline]
unsafe fn read_u32(address: u64) -> u32 {
    // SAFETY: callers bound the address to a validated kernel record.
    unsafe { core::ptr::read_unaligned(address as *const u32) }
}

#[inline]
unsafe fn read_u64(address: u64) -> u64 {
    // SAFETY: callers bound the address to a validated kernel record.
    unsafe { core::ptr::read_unaligned(address as *const u64) }
}

/// Validate an access mode, which is limited to R_OK, W_OK and X_OK.
fn access_mode(mode: u32) -> Result<u32, i64> {
    if mode & !7 != 0 {
        Err(ERRNO_EINVAL)
    } else {
        Ok(mode)
    }
}

/// Validate the flags accepted by faccessat2(2).
fn access_flags(flags: u32) -> Result<u32, i64> {
    if flags & !FACCESSAT2_SUPPORTED_FLAGS != 0 {
        Err(ERRNO_EINVAL)
    } else {
        Ok(flags)
    }
}

/// Translate faccessat flags to the path walk's final-link and credential flags.
const fn path_lookup_flags(flags: u32) -> u32 {
    (if flags & AT_SYMLINK_NOFOLLOW == 0 {
        FLAG_FOLLOW_FINAL
    } else {
        0
    }) | (if flags & AT_EACCESS == 0 {
        FLAG_REAL_IDS
    } else {
        0
    })
}

#[inline]
const fn permission_uses_real_ids(flags: u32) -> u32 {
    if flags & AT_EACCESS == 0 { 1 } else { 0 }
}

/// Map the ext4 path resolver's two-register result into a row or Linux errno.
fn path_lookup_result(result: PathResult) -> Result<u64, i64> {
    match result.status {
        0 if result.value != 0 => Ok(result.value as u64),
        0 | 1 => Err(ERRNO_EIO),
        2 => Err(result.value),
        _ => Err(ERRNO_EIO),
    }
}

/// Resolve the ext4 file or directory row selected by an open descriptor.
/// Non-ext4 descriptor kinds are not supported for AT_EMPTY_PATH access.
pub(super) fn fd_row_layout(state: u32) -> Result<(usize, u64), i64> {
    if state == 0 {
        return Err(ERRNO_EBADF);
    }
    let kind = state & FD_TYPE_MASK;
    if kind & fd_table::FD_EXT4_READ != 0 {
        return Ok((
            fd_table::object_index(kind),
            EXT4_FD_NODE_OFFSET,
        ));
    }
    if kind & (fd_table::FD_EVENTFD | fd_table::FD_PIPE_READ | fd_table::FD_PIPE_WRITE) != 0 {
        return Err(ERRNO_EOPNOTSUPP);
    }
    if kind & fd_table::FD_EXT4_DIR != 0 {
        return Ok((
            fd_table::directory_row(kind),
            EXT4_FD_DIR_NODE_OFFSET,
        ));
    }
    Err(ERRNO_EOPNOTSUPP)
}

pub(super) fn row_from_fd(fd: u32) -> Result<u64, i64> {
    row_from_state(fd_table::kernel_user_fd_state_impl(u64::from(fd)))
}

/// How many descriptors the open file with this number has.
#[cfg(target_os = "none")]
pub(super) fn descriptors(number: usize) -> u32 {
    let place = number * fd_table::EXT4_FD_SIZE + fd_table::EXT4_FD_REFS_OFFSET;
    // SAFETY: the number of an open file selects a record of the table.
    unsafe { read_u32(ext4_files_pointer() as u64 + place as u64) }
}

/// The row of a file or directory of the disk that is open in any process.
pub(super) fn row_from_state(state: u32) -> Result<u64, i64> {
    let (index, node_offset) = fd_row_layout(state)?;
    if index >= fd_table::EXT4_FD_COUNT {
        return Err(ERRNO_EBADF);
    }
    let Some(byte_offset) = index.checked_mul(fd_table::EXT4_FD_SIZE) else {
        return Err(ERRNO_EIO);
    };
    let files = ext4_files_pointer() as u64;
    let Some(record) = files.checked_add(byte_offset as u64) else {
        return Err(ERRNO_EIO);
    };
    let in_use = unsafe { read_u32(record + fd_table::EXT4_FD_IN_USE_OFFSET as u64) };
    if in_use != 1 {
        return Err(ERRNO_EBADF);
    }
    let Some(node_address) = record.checked_add(node_offset) else {
        return Err(ERRNO_EIO);
    };
    let node = unsafe { read_u64(node_address) };
    if node == 0 {
        return Err(ERRNO_EIO);
    }
    Ok(node)
}

pub(super) fn current_directory_row() -> Result<u64, i64> {
    let namespace = namespace_pointer() as u64;
    if namespace == 0 {
        return Err(ERRNO_EIO);
    }
    let Some(count_address) = namespace.checked_add(NAMESPACE_COUNT_OFFSET) else {
        return Err(ERRNO_EIO);
    };
    let Some(nodes) = namespace.checked_add(NAMESPACE_NODES_OFFSET) else {
        return Err(ERRNO_EIO);
    };
    // SAFETY: the serialized syscall path protects the mounted namespace and
    // the pinned current-directory row while this snapshot is inspected.
    let (count, cwd) = unsafe {
        (
            read_u32(count_address),
            core::ptr::read_volatile(cwd_pointer()),
        )
    };
    if count == 0 {
        return Err(ERRNO_ENOENT);
    }
    if count > MAX_NODES {
        return Err(ERRNO_EIO);
    }
    let Some(bytes) = u64::from(count).checked_mul(NODE_SIZE) else {
        return Err(ERRNO_EIO);
    };
    let Some(end) = nodes.checked_add(bytes) else {
        return Err(ERRNO_EIO);
    };
    let row = if cwd == 0 { nodes } else { cwd };
    let Some(row_end) = row.checked_add(NODE_SIZE) else {
        return Err(ERRNO_EIO);
    };
    if row < nodes || row_end > end || (row - nodes) % NODE_SIZE != 0 {
        return Err(ERRNO_EIO);
    }
    Ok(row)
}

#[inline]
fn check_node(row: u64, mode: u32, real_ids: u32) -> i64 {
    if row == 0 {
        return ERRNO_EIO;
    }
    // SAFETY: path lookup, cwd validation or the descriptor table supplies a
    // pinned 64-byte EXT4_NODE row for the duration of serialized syscall entry.
    unsafe { ext4_node_permission(row as *const u8, mode, real_ids) }
}

pub(super) fn access_common(path: u64, dirfd: i32, mode: u32, flags: u32) -> i64 {
    let real_ids = permission_uses_real_ids(flags);
    if flags & AT_EMPTY_PATH != 0 {
        if kernel_user_range_readable(path, 1) == 0 {
            return ERRNO_EFAULT;
        }
        // SAFETY: the complete first byte of the user path was checked above.
        let empty = unsafe { core::ptr::read_volatile(path as *const u8) == 0 };
        if empty {
            let row = if dirfd == AT_FDCWD {
                current_directory_row()
            } else {
                row_from_fd(dirfd as u32)
            };
            return match row {
                Ok(row) => check_node(row, mode, real_ids),
                Err(error) => error,
            };
        }
    }

    #[cfg(not(test))]
    let of_target = |found| {
        use super::own_files::Target;
        match found {
            Err(error) => error,
            Ok(Target::Device(node)) => node.permission(mode),
            Ok(Target::System(row)) => super::system_files::permission(row, mode),
            Ok(Target::Disk(row)) => check_node(row, mode, real_ids),
        }
    };
    #[cfg(not(test))]
    if let Some(found) = super::own_files::lookup(dirfd, path).filter(|_| flags & AT_SYMLINK_NOFOLLOW == 0) {
        return of_target(found);
    }
    #[cfg(not(test))]
    if let Some(node) = super::devices::lookup(dirfd, path) {
        return node.permission(mode);
    }
    #[cfg(not(test))]
    if let Some(found) = super::system_files::lookup(dirfd, path, flags & AT_SYMLINK_NOFOLLOW == 0) {
        return found.map_or_else(|error| error, |row| super::system_files::permission(row, mode));
    }
    // SAFETY: the resolver copies and validates the user path and checks each
    // traversed directory using the credential selector encoded in flags.
    let resolved = unsafe { ext4_root_path_lookup(path, dirfd, path_lookup_flags(flags)) };
    match path_lookup_result(resolved) {
        Ok(row) => check_node(row, mode, real_ids),
        #[cfg(not(test))]
        Err(ERRNO_ENOENT) if flags & AT_SYMLINK_NOFOLLOW == 0 => {
            super::own_files::behind_link(dirfd, path).map_or(ERRNO_ENOENT, of_target)
        }
        Err(error) => error,
    }
}

/// Linux access(path, mode), using real IDs and real-root permitted DAC caps.
#[no_mangle]
pub extern "sysv64" fn kernel_user_access(path: u64, mode: u64) -> i64 {
    let mode = match access_mode(mode as u32) {
        Ok(mode) => mode,
        Err(error) => return error,
    };
    access_common(path, AT_FDCWD, mode, 0)
}

/// Linux faccessat(dirfd, path, mode), with no flags in the legacy ABI.
#[no_mangle]
pub extern "sysv64" fn kernel_user_faccessat(dirfd: u64, path: u64, mode: u64) -> i64 {
    let mode = match access_mode(mode as u32) {
        Ok(mode) => mode,
        Err(error) => return error,
    };
    access_common(path, dirfd as i32, mode, 0)
}

/// Linux faccessat2(dirfd, path, mode, flags).
#[no_mangle]
pub extern "sysv64" fn kernel_user_faccessat2(
    dirfd: u64,
    path: u64,
    mode: u64,
    flags: u64,
) -> i64 {
    let flags = match access_flags(flags as u32) {
        Ok(flags) => flags,
        Err(error) => return error,
    };
    let mode = match access_mode(mode as u32) {
        Ok(mode) => mode,
        Err(error) => return error,
    };
    access_common(path, dirfd as i32, mode, flags)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn access_modes_only_accept_the_three_linux_permission_bits() {
        for mode in 0..=7 {
            assert_eq!(access_mode(mode), Ok(mode));
        }
        assert_eq!(access_mode(8), Err(ERRNO_EINVAL));
        assert_eq!(access_mode(u32::MAX), Err(ERRNO_EINVAL));
    }

    #[test]
    fn faccessat2_rejects_unknown_flags_and_accepts_the_documented_set() {
        assert_eq!(access_flags(0), Ok(0));
        assert_eq!(access_flags(FACCESSAT2_SUPPORTED_FLAGS), Ok(FACCESSAT2_SUPPORTED_FLAGS));
        assert_eq!(access_flags(AT_EACCESS | AT_EMPTY_PATH), Ok(AT_EACCESS | AT_EMPTY_PATH));
        assert_eq!(access_flags(1), Err(ERRNO_EINVAL));
        assert_eq!(access_flags(0x400), Err(ERRNO_EINVAL));
    }

    #[test]
    fn path_lookup_uses_real_ids_by_default_and_effective_ids_for_at_eaccess() {
        assert_eq!(path_lookup_flags(0), FLAG_FOLLOW_FINAL | FLAG_REAL_IDS);
        assert_eq!(permission_uses_real_ids(0), 1);
        assert_eq!(path_lookup_flags(AT_EACCESS), FLAG_FOLLOW_FINAL);
        assert_eq!(permission_uses_real_ids(AT_EACCESS), 0);
        assert_eq!(path_lookup_flags(AT_SYMLINK_NOFOLLOW), FLAG_REAL_IDS);
        assert_eq!(path_lookup_flags(AT_EACCESS | AT_SYMLINK_NOFOLLOW), 0);
    }

    #[test]
    fn descriptor_layout_distinguishes_ext4_from_other_open_objects() {
        assert_eq!(
            fd_row_layout(fd_table::FD_EXT4_READ | 2),
            Ok((2, EXT4_FD_NODE_OFFSET))
        );
        assert_eq!(
            fd_row_layout(fd_table::FD_EXT4_DIR | 3),
            Ok((3, EXT4_FD_DIR_NODE_OFFSET))
        );
        assert_eq!(fd_row_layout(0), Err(ERRNO_EBADF));
        assert_eq!(fd_row_layout(fd_table::FD_EVENTFD), Err(ERRNO_EOPNOTSUPP));
        assert_eq!(fd_row_layout(fd_table::FD_PIPE_READ), Err(ERRNO_EOPNOTSUPP));
        assert_eq!(fd_row_layout(fd_table::FD_CONSOLE as u32), Err(ERRNO_EOPNOTSUPP));
    }

    #[test]
    fn path_lookup_status_preserves_linux_errno_mapping() {
        assert_eq!(
            path_lookup_result(PathResult { value: 0x1234, status: 0 }),
            Ok(0x1234)
        );
        assert_eq!(
            path_lookup_result(PathResult { value: 0, status: 0 }),
            Err(ERRNO_EIO)
        );
        assert_eq!(
            path_lookup_result(PathResult { value: 0, status: 1 }),
            Err(ERRNO_EIO)
        );
        assert_eq!(
            path_lookup_result(PathResult { value: ERRNO_ENOENT, status: 2 }),
            Err(ERRNO_ENOENT)
        );
    }
}
