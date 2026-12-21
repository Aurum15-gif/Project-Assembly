//! Linux chmod(2), fchmod(2), fchmodat(2), and fchmodat2(2).

use super::{fd_table, plan_query::kernel_user_range_readable};

const ERRNO_EIO: i64 = -5;
const ERRNO_EFAULT: i64 = -14;
const ERRNO_ENOENT: i64 = -2;
const ERRNO_EINVAL: i64 = -22;
const ERRNO_EOPNOTSUPP: i64 = -95;

const AT_FDCWD: i32 = -100;
const AT_SYMLINK_NOFOLLOW: u32 = 0x0100;
const AT_EMPTY_PATH: u32 = 0x1000;
const AT_FCHMODAT2_SUPPORTED_FLAGS: u32 = AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH;
const LOOKUP_FOLLOW_FINAL: u32 = 1;

const NAMESPACE_COUNT_OFFSET: u64 = 48;
const NAMESPACE_NODES_OFFSET: u64 = 56;
const NODE_SIZE: u64 = 64;
const MAX_NODES: u32 = 128;

#[repr(C)]
struct PathResult {
    value: i64,
    status: u64,
}

extern "sysv64" {
    fn ext4_root_path_lookup(address: u64, dirfd: i32, flags: u32) -> PathResult;
    fn ext4_snapshot_chmod(row: u64, requested_mode: u32) -> i64;
}

extern "C" {
    static mut ext4_namespace: u8;
    static mut kernel_user_cwd_node: u64;
}

#[cfg(target_os = "none")]
macro_rules! kernel_symbol_pointer {
    ($symbol:ident) => {{
        let address: u64;
        // SAFETY: RIP-relative LEA obtains the address of a kernel-owned
        // BSS symbol without introducing a GOT relocation into kernel text.
        unsafe {
            core::arch::asm!(
                "lea {}, [rip + {}]",
                out(reg) address,
                sym $symbol,
                options(nomem, nostack, preserves_flags)
            );
        }
        address as *const u8
    }};
}

#[cfg(target_os = "none")]
#[inline]
fn namespace_pointer() -> *const u8 {
    kernel_symbol_pointer!(ext4_namespace)
}

#[cfg(not(target_os = "none"))]
#[inline]
fn namespace_pointer() -> *const u8 {
    // SAFETY: taking the raw address does not read mutable namespace bytes.
    unsafe { core::ptr::addr_of!(ext4_namespace) }
}

#[cfg(target_os = "none")]
#[inline]
fn cwd_pointer() -> *const u64 {
    kernel_symbol_pointer!(kernel_user_cwd_node).cast::<u64>()
}

#[cfg(not(target_os = "none"))]
#[inline]
fn cwd_pointer() -> *const u64 {
    // SAFETY: taking the raw address does not read the mutable cwd value.
    unsafe { core::ptr::addr_of!(kernel_user_cwd_node) }
}

/// Return the current directory row for AT_EMPTY_PATH with AT_FDCWD.
fn current_directory_row() -> Result<u64, i64> {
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
    // SAFETY: namespace and cwd are fixed kernel-owned symbols. Syscall entry
    // serializes the current working directory and namespace metadata updates.
    let (count, cwd) = unsafe {
        (
            core::ptr::read_unaligned(count_address as *const u32),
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
fn path_lookup_result(result: PathResult) -> Result<u64, i64> {
    match result.status {
        0 if result.value != 0 => Ok(result.value as u64),
        0 | 1 => Err(ERRNO_EIO),
        2 => Err(result.value),
        _ => Err(ERRNO_EIO),
    }
}

#[inline]
fn resolve_row(path: u64, dirfd: i32, follow_final: bool) -> Result<u64, i64> {
    // SAFETY: ext4_root_path_lookup copies and validates the user path before
    // entering the pinned namespace walk.
    let result = unsafe {
        ext4_root_path_lookup(
            path,
            dirfd,
            if follow_final { LOOKUP_FOLLOW_FINAL } else { 0 },
        )
    };
    path_lookup_result(result)
}

fn row_for_at_path(path: u64, dirfd: i32, flags: u32) -> Result<u64, i64> {
    if flags & AT_EMPTY_PATH != 0 {
        if kernel_user_range_readable(path, 1) == 0 {
            return Err(ERRNO_EFAULT);
        }
        // SAFETY: the complete one-byte path prefix was validated above.
        let is_empty = unsafe { core::ptr::read_volatile(path as *const u8) == 0 };
        if is_empty {
            return if dirfd == AT_FDCWD {
                current_directory_row()
            } else {
                fd_table::ext4_row_from_fd(u64::from(dirfd as u32))
            };
        }
    }
    resolve_row(path, dirfd, flags & AT_SYMLINK_NOFOLLOW == 0)
}

#[inline]
fn apply_mode(row: u64, mode: u64) -> i64 {
    // SAFETY: callers pass a row returned by the pinned namespace path walker
    // or the validated ext4 descriptor-row resolver.
    unsafe { ext4_snapshot_chmod(row, mode as u32) }
}

#[no_mangle]
pub extern "sysv64" fn kernel_user_chmod(path: u64, mode: u64) -> i64 {
    match resolve_row(path, AT_FDCWD, true) {
        Ok(row) => apply_mode(row, mode),
        Err(error) => error,
    }
}

#[no_mangle]
pub extern "sysv64" fn kernel_user_fchmod(fd: u64, mode: u64) -> i64 {
    match fd_table::ext4_row_from_fd(u64::from(fd as u32)) {
        Ok(row) => apply_mode(row, mode),
        Err(error) => error,
    }
}

#[no_mangle]
pub extern "sysv64" fn kernel_user_fchmodat(dirfd: u64, path: u64, mode: u64) -> i64 {
    match resolve_row(path, dirfd as i32, true) {
        Ok(row) => apply_mode(row, mode),
        Err(error) => error,
    }
}

#[no_mangle]
pub extern "sysv64" fn kernel_user_fchmodat2(
    dirfd: u64,
    path: u64,
    mode: u64,
    flags: u64,
) -> i64 {
    let flags = flags as u32;
    if flags & !AT_FCHMODAT2_SUPPORTED_FLAGS != 0 {
        return ERRNO_EINVAL;
    }
    match row_for_at_path(path, dirfd as i32, flags) {
        Ok(row) => apply_mode(row, mode),
        Err(error) => error,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fchmodat2_only_accepts_the_supported_linux_flags() {
        assert_eq!(AT_FCHMODAT2_SUPPORTED_FLAGS, 0x1100);
        assert_eq!(AT_SYMLINK_NOFOLLOW, 0x100);
        assert_eq!(AT_EMPTY_PATH, 0x1000);
        assert_eq!(AT_FCHMODAT2_SUPPORTED_FLAGS & !AT_FCHMODAT2_SUPPORTED_FLAGS, 0);
    }

    #[test]
    fn path_result_preserves_resolver_error_classes() {
        assert_eq!(path_lookup_result(PathResult { value: 0x1234, status: 0 }), Ok(0x1234));
        assert_eq!(path_lookup_result(PathResult { value: 0, status: 0 }), Err(ERRNO_EIO));
        assert_eq!(path_lookup_result(PathResult { value: 0, status: 1 }), Err(ERRNO_EIO));
        assert_eq!(path_lookup_result(PathResult { value: -2, status: 2 }), Err(ERRNO_ENOENT));
        assert_eq!(path_lookup_result(PathResult { value: -95, status: 2 }), Err(ERRNO_EOPNOTSUPP));
        assert_eq!(path_lookup_result(PathResult { value: 0, status: 99 }), Err(ERRNO_EIO));
    }
}
