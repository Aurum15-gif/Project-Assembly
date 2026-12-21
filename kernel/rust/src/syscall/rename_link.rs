//! Linux rename/link syscall argument and flag adapters for ext4 snapshot mutation.

const ERRNO_EINVAL: i64 = -22;
const ERRNO_EOPNOTSUPP: i64 = -95;

const AT_FDCWD: i32 = -100;
const RENAME_NOREPLACE: u32 = 1;
const RENAME_SUPPORTED_MASK: u32 = 7;
const LINKAT_SUPPORTED_FLAGS: u32 = 0x1400;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PathPairArgs {
    old_path: u64,
    old_dirfd: i32,
    new_path: u64,
    new_dirfd: i32,
    flags: u32,
}

#[cfg(target_os = "none")]
unsafe extern "sysv64" {
    fn ext4_snapshot_rename(
        old_path: u64,
        old_dirfd: i32,
        new_path: u64,
        new_dirfd: i32,
        flags: u32,
    ) -> i64;
    fn ext4_snapshot_link(
        old_path: u64,
        old_dirfd: i32,
        new_path: u64,
        new_dirfd: i32,
        flags: u32,
    ) -> i64;
}

/// Match renameat2's supported NOREPLACE flag and existing errno ordering.
fn renameat2_flags(raw_flags: u32) -> Result<u32, i64> {
    if raw_flags & !RENAME_SUPPORTED_MASK != 0 || raw_flags & 3 == 3 {
        return Err(ERRNO_EINVAL);
    }
    if raw_flags & !RENAME_NOREPLACE != 0 {
        return Err(ERRNO_EOPNOTSUPP);
    }
    Ok(raw_flags)
}

/// linkat accepts AT_SYMLINK_FOLLOW and AT_EMPTY_PATH only.
fn linkat_flags(raw_flags: u32) -> Result<u32, i64> {
    if raw_flags & !LINKAT_SUPPORTED_FLAGS != 0 {
        Err(ERRNO_EINVAL)
    } else {
        Ok(raw_flags)
    }
}

#[inline]
const fn direct_path_pair(old_path: u64, new_path: u64) -> PathPairArgs {
    PathPairArgs {
        old_path,
        old_dirfd: AT_FDCWD,
        new_path,
        new_dirfd: AT_FDCWD,
        flags: 0,
    }
}

#[inline]
const fn at_path_pair(
    old_dirfd: u64,
    old_path: u64,
    new_dirfd: u64,
    new_path: u64,
    flags: u32,
) -> PathPairArgs {
    PathPairArgs {
        old_path,
        old_dirfd: old_dirfd as i32,
        new_path,
        new_dirfd: new_dirfd as i32,
        flags,
    }
}

#[cfg(target_os = "none")]
fn rename_with_args(args: PathPairArgs) -> i64 {
    // SAFETY: the ext4 mutation helper copies and validates both user paths,
    // pins both parents, checks permissions and performs the serialized move.
    unsafe {
        ext4_snapshot_rename(
            args.old_path,
            args.old_dirfd,
            args.new_path,
            args.new_dirfd,
            args.flags,
        )
    }
}

#[cfg(target_os = "none")]
fn link_with_args(args: PathPairArgs) -> i64 {
    // SAFETY: the ext4 mutation helper copies and validates both paths,
    // resolves source/destination semantics and publishes the hard link.
    unsafe {
        ext4_snapshot_link(
            args.old_path,
            args.old_dirfd,
            args.new_path,
            args.new_dirfd,
            args.flags,
        )
    }
}

/// Linux rename(oldpath, newpath).
#[cfg(target_os = "none")]
#[no_mangle]
pub extern "sysv64" fn kernel_user_rename(old_path: u64, new_path: u64) -> i64 {
    rename_with_args(direct_path_pair(old_path, new_path))
}

/// Linux renameat(olddirfd, oldpath, newdirfd, newpath).
#[cfg(target_os = "none")]
#[no_mangle]
pub extern "sysv64" fn kernel_user_renameat(
    old_dirfd: u64,
    old_path: u64,
    new_dirfd: u64,
    new_path: u64,
) -> i64 {
    rename_with_args(at_path_pair(old_dirfd, old_path, new_dirfd, new_path, 0))
}

/// Linux renameat2(olddirfd, oldpath, newdirfd, newpath, flags).
#[cfg(target_os = "none")]
#[no_mangle]
pub extern "sysv64" fn kernel_user_renameat2(
    old_dirfd: u64,
    old_path: u64,
    new_dirfd: u64,
    new_path: u64,
    raw_flags: u64,
) -> i64 {
    let flags = match renameat2_flags(raw_flags as u32) {
        Ok(flags) => flags,
        Err(error) => return error,
    };
    rename_with_args(at_path_pair(old_dirfd, old_path, new_dirfd, new_path, flags))
}

/// Linux link(oldpath, newpath).
#[cfg(target_os = "none")]
#[no_mangle]
pub extern "sysv64" fn kernel_user_link(old_path: u64, new_path: u64) -> i64 {
    link_with_args(direct_path_pair(old_path, new_path))
}

/// Linux linkat(olddirfd, oldpath, newdirfd, newpath, flags).
#[cfg(target_os = "none")]
#[no_mangle]
pub extern "sysv64" fn kernel_user_linkat(
    old_dirfd: u64,
    old_path: u64,
    new_dirfd: u64,
    new_path: u64,
    raw_flags: u64,
) -> i64 {
    let flags = match linkat_flags(raw_flags as u32) {
        Ok(flags) => flags,
        Err(error) => return error,
    };
    link_with_args(at_path_pair(old_dirfd, old_path, new_dirfd, new_path, flags))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renameat2_preserves_only_noreplace_and_original_errno_order() {
        assert_eq!(renameat2_flags(0), Ok(0));
        assert_eq!(renameat2_flags(RENAME_NOREPLACE), Ok(RENAME_NOREPLACE));
        assert_eq!(renameat2_flags(3), Err(ERRNO_EINVAL));
        assert_eq!(renameat2_flags(8), Err(ERRNO_EINVAL));
        assert_eq!(renameat2_flags(2), Err(ERRNO_EOPNOTSUPP));
        assert_eq!(renameat2_flags(4), Err(ERRNO_EOPNOTSUPP));
        assert_eq!(renameat2_flags(5), Err(ERRNO_EOPNOTSUPP));
    }

    #[test]
    fn linkat_accepts_only_symlink_follow_and_empty_path() {
        assert_eq!(linkat_flags(0), Ok(0));
        assert_eq!(linkat_flags(0x400), Ok(0x400));
        assert_eq!(linkat_flags(0x1000), Ok(0x1000));
        assert_eq!(linkat_flags(0x1400), Ok(0x1400));
        assert_eq!(linkat_flags(1), Err(ERRNO_EINVAL));
        assert_eq!(linkat_flags(0x2000), Err(ERRNO_EINVAL));
    }

    #[test]
    fn direct_rename_and_link_use_at_fdcwd_for_both_paths() {
        let args = direct_path_pair(0x1111, 0x2222);
        assert_eq!(args.old_path, 0x1111);
        assert_eq!(args.old_dirfd, AT_FDCWD);
        assert_eq!(args.new_path, 0x2222);
        assert_eq!(args.new_dirfd, AT_FDCWD);
        assert_eq!(args.flags, 0);
    }

    #[test]
    fn at_path_pair_preserves_linux_argument_order_and_signed_dirfds() {
        let args = at_path_pair(
            0xffff_ffff_ffff_ff9c,
            0x1111,
            0xffff_ffff_ffff_ff9b,
            0x2222,
            0x1400,
        );
        assert_eq!(args.old_path, 0x1111);
        assert_eq!(args.old_dirfd, -100);
        assert_eq!(args.new_path, 0x2222);
        assert_eq!(args.new_dirfd, -101);
        assert_eq!(args.flags, 0x1400);
    }
}

