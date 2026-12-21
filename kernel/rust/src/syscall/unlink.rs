//! Linux unlink(2), unlinkat(2) and rmdir(2) path dispatch.

const ERRNO_EIO: i64 = -5;
const ERRNO_EINVAL: i64 = -22;
const ERRNO_EISDIR: i64 = -21;

const AT_FDCWD: i32 = -100;
const AT_REMOVEDIR: u32 = 0x200;

const PATH_FOLLOW_FINAL: u32 = 1;
const PATH_PARENT: u32 = 2;
const PATH_TRIM_TRAILING: u32 = 4;
const PATH_PARENT_KEEP_FINAL_NAME: u32 = PATH_PARENT | PATH_FOLLOW_FINAL;
const PATH_PARENT_TRIM_TRAILING: u32 =
    PATH_PARENT | PATH_FOLLOW_FINAL | PATH_TRIM_TRAILING;

const NODE_KIND_OFFSET: u64 = 56;
const KIND_DIRECTORY: u32 = 2;

#[repr(C)]
struct PathResult {
    value: i64,
    status: u64,
}

#[cfg(not(test))]
unsafe extern "sysv64" {
    fn ext4_root_path_lookup(address: u64, dirfd: i32, flags: u32) -> PathResult;
    fn ext4_snapshot_unlink(parent: u64, target: u64, kind: u32) -> i64;
    fn ext4_snapshot_rmdir(parent: u64) -> i64;
}

/// Map ext4_root_path_lookup's two-register status into a pinned row or errno.
fn path_lookup_result(result: PathResult) -> Result<u64, i64> {
    match result.status {
        0 if result.value != 0 => Ok(result.value as u64),
        0 | 1 => Err(ERRNO_EIO),
        2 => Err(result.value),
        _ => Err(ERRNO_EIO),
    }
}

/// Validate unlinkat flags before touching its user path.
fn unlinkat_flags(flags: u32) -> Result<bool, i64> {
    if flags & !AT_REMOVEDIR != 0 {
        Err(ERRNO_EINVAL)
    } else {
        Ok(flags & AT_REMOVEDIR != 0)
    }
}

#[inline]
fn unlink_parent_lookup_flags() -> u32 {
    PATH_PARENT_KEEP_FINAL_NAME
}

#[inline]
fn rmdir_parent_lookup_flags() -> u32 {
    PATH_PARENT_TRIM_TRAILING
}

#[inline]
fn unlink_target_kind_result(kind: u32) -> Result<(), i64> {
    if kind == KIND_DIRECTORY {
        Err(ERRNO_EISDIR)
    } else {
        Ok(())
    }
}

#[cfg(not(test))]
#[inline]
unsafe fn read_u32(address: u64) -> u32 {
    // SAFETY: callers supply the kind field of a validated, pinned EXT4_NODE.
    unsafe { core::ptr::read_unaligned(address as *const u32) }
}

#[cfg(not(test))]
fn resolve_path(path: u64, dirfd: i32, flags: u32) -> Result<u64, i64> {
    // SAFETY: ext4_root_path_lookup copies and validates the user path and
    // pins the returned row for the serialized syscall.
    let result = unsafe { ext4_root_path_lookup(path, dirfd, flags) };
    path_lookup_result(result)
}

#[cfg(not(test))]
fn unlink_file(dirfd: i32, path: u64) -> i64 {
    // Resolve without following the final symlink first, preserving EISDIR
    // precedence before searching for the actual parent/basename.
    let target = match resolve_path(path, dirfd, 0) {
        Ok(row) => row,
        Err(error) => return error,
    };
    let Some(kind_address) = target.checked_add(NODE_KIND_OFFSET) else {
        return ERRNO_EIO;
    };
    // SAFETY: target is a live row returned by the checked path resolver.
    let kind = unsafe { read_u32(kind_address) };
    if let Err(error) = unlink_target_kind_result(kind) {
        return error;
    }
    let parent = match resolve_path(path, dirfd, unlink_parent_lookup_flags()) {
        Ok(row) => row,
        Err(error) => return error,
    };
    // The parent lookup has populated the kernel-owned basename scratch used
    // by ext4_snapshot_unlink. No path operation occurs between these calls.
    // SAFETY: the resolver pins parent and target and the mutation helper
    // revalidates row membership, parent permissions and the selected link.
    unsafe { ext4_snapshot_unlink(parent, target, 0) }
}

#[cfg(not(test))]
fn remove_directory(dirfd: i32, path: u64) -> i64 {
    let parent = match resolve_path(path, dirfd, rmdir_parent_lookup_flags()) {
        Ok(row) => row,
        Err(error) => return error,
    };
    // The parent lookup sets the basename scratch consumed by rmdir. The
    // helper rechecks directory type, root protection, emptiness and access.
    // SAFETY: parent is the checked and pinned directory returned by resolver.
    unsafe { ext4_snapshot_rmdir(parent) }
}

#[cfg(not(test))]
fn unlinkat_common(dirfd: i32, path: u64, flags: u32) -> i64 {
    let is_directory = match unlinkat_flags(flags) {
        Ok(is_directory) => is_directory,
        Err(error) => return error,
    };
    if is_directory {
        remove_directory(dirfd, path)
    } else {
        unlink_file(dirfd, path)
    }
}

/// Linux unlink(path).
#[cfg(not(test))]
#[no_mangle]
pub extern "sysv64" fn kernel_user_unlink(path: u64) -> i64 {
    unlinkat_common(AT_FDCWD, path, 0)
}

/// Linux unlinkat(dirfd, path, flags).
#[cfg(not(test))]
#[no_mangle]
pub extern "sysv64" fn kernel_user_unlinkat(dirfd: u64, path: u64, flags: u64) -> i64 {
    unlinkat_common(dirfd as i32, path, flags as u32)
}

/// Linux rmdir(path).
#[cfg(not(test))]
#[no_mangle]
pub extern "sysv64" fn kernel_user_rmdir(path: u64) -> i64 {
    unlinkat_common(AT_FDCWD, path, AT_REMOVEDIR)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unlinkat_accepts_only_the_removedirectory_flag() {
        assert_eq!(unlinkat_flags(0), Ok(false));
        assert_eq!(unlinkat_flags(AT_REMOVEDIR), Ok(true));
        assert_eq!(unlinkat_flags(1), Err(ERRNO_EINVAL));
        assert_eq!(unlinkat_flags(AT_REMOVEDIR | 1), Err(ERRNO_EINVAL));
        assert_eq!(unlinkat_flags(u32::MAX), Err(ERRNO_EINVAL));
    }

    #[test]
    fn path_resolution_uses_distinct_follow_and_trailing_slash_policies() {
        assert_eq!(unlink_parent_lookup_flags(), PATH_PARENT | PATH_FOLLOW_FINAL);
        assert_eq!(
            rmdir_parent_lookup_flags(),
            PATH_PARENT | PATH_FOLLOW_FINAL | PATH_TRIM_TRAILING
        );
        assert_eq!(PATH_FOLLOW_FINAL, 1);
        assert_eq!(PATH_PARENT, 2);
        assert_eq!(PATH_TRIM_TRAILING, 4);
    }

    #[test]
    fn unlink_rejects_directories_before_parent_mutation() {
        assert_eq!(unlink_target_kind_result(KIND_DIRECTORY), Err(ERRNO_EISDIR));
        assert_eq!(unlink_target_kind_result(1), Ok(()));
        assert_eq!(unlink_target_kind_result(7), Ok(()));
    }

    #[test]
    fn path_lookup_status_preserves_existing_errno_mapping() {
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
            path_lookup_result(PathResult { value: -2, status: 2 }),
            Err(-2)
        );
    }
}

