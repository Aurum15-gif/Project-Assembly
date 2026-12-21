//! Linux mkdir(2) and mkdirat(2) path dispatch to the ext4 snapshot creator.

const ERRNO_EIO: i64 = -5;

const AT_FDCWD: i32 = -100;
const PATH_PARENT: u32 = 2;
const PATH_FOLLOW_FINAL: u32 = 1;
const PATH_TRIM_TRAILING: u32 = 4;
const PARENT_LOOKUP_FLAGS: u32 =
    PATH_PARENT | PATH_FOLLOW_FINAL | PATH_TRIM_TRAILING;
const DIRECTORY_KIND: u32 = 2;

#[repr(C)]
struct PathResult {
    value: i64,
    status: u64,
}

#[cfg(target_os = "none")]
unsafe extern "sysv64" {
    fn ext4_root_path_lookup(address: u64, dirfd: i32, flags: u32) -> PathResult;
    fn ext4_snapshot_create(parent: u64, mode: u32, kind: u32) -> i64;
}

/// Map the ext4 path resolver's result status into a pinned parent row or errno.
fn path_lookup_result(result: PathResult) -> Result<u64, i64> {
    match result.status {
        0 if result.value != 0 => Ok(result.value as u64),
        0 | 1 => Err(ERRNO_EIO),
        2 => Err(result.value),
        _ => Err(ERRNO_EIO),
    }
}

/// The existing snapshot creator returns a row pointer or negative errno.
/// mkdir(2) itself returns zero once creation has succeeded.
fn creation_result(result: i64) -> i64 {
    if result < 0 { result } else { 0 }
}

/// Select the parent lookup policy used by mkdir and mkdirat.
const fn parent_lookup_flags() -> u32 {
    PARENT_LOOKUP_FLAGS
}

/// Linux mkdir(path, mode).
#[cfg(target_os = "none")]
#[no_mangle]
pub unsafe extern "sysv64" fn kernel_user_mkdir(path: u64, mode: u64) -> i64 {
    // SAFETY: this reuses the mkdirat implementation with AT_FDCWD.
    unsafe { kernel_user_mkdirat(AT_FDCWD as u64, path, mode) }
}

/// Linux mkdirat(dirfd, path, mode).
#[cfg(target_os = "none")]
#[no_mangle]
pub unsafe extern "sysv64" fn kernel_user_mkdirat(
    dirfd: u64,
    path: u64,
    mode: u64,
) -> i64 {
    // SAFETY: path resolution copies the untrusted path into kernel-owned
    // scratch, pins the resolved parent, and records the final basename.
    let resolved = unsafe {
        ext4_root_path_lookup(path, dirfd as i32, parent_lookup_flags())
    };
    let parent = match path_lookup_result(resolved) {
        Ok(parent) => parent,
        Err(error) => return error,
    };

    // SAFETY: parent is a live directory row returned by the path resolver.
    // The snapshot creator checks directory type, permissions, name conflicts,
    // allocation and publication before returning its new pinned row.
    let created = unsafe { ext4_snapshot_create(parent, mode as u32, DIRECTORY_KIND) };
    creation_result(created)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parent_lookup_keeps_the_final_name_and_trims_trailing_slashes() {
        assert_eq!(parent_lookup_flags(), 7);
        assert_eq!(PARENT_LOOKUP_FLAGS & PATH_PARENT, PATH_PARENT);
        assert_eq!(PARENT_LOOKUP_FLAGS & PATH_FOLLOW_FINAL, PATH_FOLLOW_FINAL);
        assert_eq!(PARENT_LOOKUP_FLAGS & PATH_TRIM_TRAILING, PATH_TRIM_TRAILING);
    }

    #[test]
    fn path_lookup_preserves_parent_resolution_errors() {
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
            path_lookup_result(PathResult { value: -17, status: 2 }),
            Err(-17)
        );
    }

    #[test]
    fn mkdir_returns_zero_for_a_created_row_and_preserves_negative_errno() {
        assert_eq!(creation_result(0), 0);
        assert_eq!(creation_result(0x1234), 0);
        assert_eq!(creation_result(-17), -17);
        assert_eq!(creation_result(-5), -5);
    }
}
