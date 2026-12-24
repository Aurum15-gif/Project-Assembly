//! Argument decoding for the system calls that add, remove or move names,
//! and for those that write the snapshot back.

use super::{
    devices, ext4_entries as entries, ext4_path::AT_FDCWD, ext4_user::synchronize, nr, sync, system_files, IrqFrame,
};

const EEXIST: i64 = -17;
const EINVAL: i64 = -22;
const EOPNOTSUPP: i64 = -95;
const AT_REMOVEDIR: u32 = 0x200;
const RENAME_NOREPLACE: u32 = 1;
const RENAME_EXCHANGE: u32 = 2;
const RENAME_WHITEOUT: u32 = 4;

/// Whether an existing target is an error. Exchange needs a target, so it
/// contradicts that. Neither exchange nor whiteout is implemented.
fn rename_flags(flags: u32) -> Result<bool, i64> {
    let both = RENAME_NOREPLACE | RENAME_EXCHANGE;
    if flags & !(both | RENAME_WHITEOUT) != 0 || flags & both == both {
        Err(EINVAL)
    } else if flags & !RENAME_NOREPLACE != 0 {
        Err(EOPNOTSUPP)
    } else {
        Ok(flags & RENAME_NOREPLACE != 0)
    }
}

/// Whether a path names something in `/dev`, `/sys` or `/proc`, which the disk does
/// not know. These three can still be made on the disk.
fn exists_elsewhere(dirfd: i32, path: u64) -> bool {
    if let Some(node) = devices::lookup(dirfd, path) {
        return !node.path().is_empty();
    }
    matches!(system_files::lookup(dirfd, path, false), Some(Ok(row)) if system_files::above(row).is_some())
}

/// Run one of the calls routed here by the dispatcher.
pub(super) fn read_from_frame(frame: &IrqFrame) -> i64 {
    let (a, b, c, d) = (frame.rdi, frame.rsi, frame.rdx, frame.r10);
    let flags = frame.r8 as u32;
    let new = match frame.rax {
        nr::MKDIR => Some((AT_FDCWD, a)),
        nr::MKDIRAT => Some((a as i32, b)),
        nr::LINK | nr::SYMLINK => Some((AT_FDCWD, b)),
        nr::LINKAT if flags & !(entries::AT_SYMLINK_FOLLOW | entries::AT_EMPTY_PATH) == 0 => Some((c as i32, d)),
        nr::SYMLINKAT => Some((b as i32, c)),
        nr::MKNOD | nr::MKNODAT => {
            let (dirfd, path, mode) = if frame.rax == nr::MKNOD { (AT_FDCWD, a, b) } else { (a as i32, b, c) };
            if let Err(error) = entries::new_kind(mode as u32) {
                return error;
            }
            Some((dirfd, path))
        }
        _ => None,
    };
    if new.is_some_and(|(dirfd, path)| exists_elsewhere(dirfd, path)) {
        return EEXIST;
    }
    // SAFETY: syscall preflight pinned the process root, load plan,
    // descriptors and namespace, and the BSP runs one call at a time. Each
    // operation checks user addresses before it reads them.
    let result = unsafe {
        match frame.rax {
            nr::MKDIR => entries::mkdir(a, AT_FDCWD, b as u32),
            nr::MKDIRAT => entries::mkdir(b, a as i32, c as u32),
            nr::MKNOD => entries::mknod(a, AT_FDCWD, b as u32),
            nr::MKNODAT => entries::mknod(b, a as i32, c as u32),
            nr::RMDIR => entries::rmdir(a, AT_FDCWD),
            nr::UNLINK => entries::unlink(a, AT_FDCWD),
            nr::UNLINKAT => match c as u32 {
                0 => entries::unlink(b, a as i32),
                AT_REMOVEDIR => entries::rmdir(b, a as i32),
                _ => Err(EINVAL),
            },
            nr::RENAME => entries::rename(a, AT_FDCWD, b, AT_FDCWD, false),
            nr::RENAMEAT => entries::rename(b, a as i32, d, c as i32, false),
            nr::RENAMEAT2 => rename_flags(flags)
                .and_then(|no_replace| entries::rename(b, a as i32, d, c as i32, no_replace)),
            nr::LINK => entries::link(a, AT_FDCWD, b, AT_FDCWD, 0),
            nr::LINKAT if flags & !(entries::AT_SYMLINK_FOLLOW | entries::AT_EMPTY_PATH) != 0 => {
                Err(EINVAL)
            }
            nr::LINKAT => entries::link(b, a as i32, d, c as i32, flags),
            nr::SYMLINK => entries::symlink(a, b, AT_FDCWD),
            nr::SYMLINKAT => entries::symlink(a, c, b as i32),
            _ => Err(EINVAL),
        }
    };
    result.err().unwrap_or(0)
}

/// Check the descriptor of fsync, fdatasync or syncfs, then write back the
/// whole snapshot. sync has no descriptor to check.
pub(super) fn sync_from_frame(frame: &IrqFrame) -> i64 {
    let status = match frame.rax {
        nr::FSYNC | nr::FDATASYNC => sync::kernel_user_fsync_validate(frame.rdi),
        nr::SYNCFS => sync::kernel_user_syncfs_validate(frame.rdi),
        _ => 0,
    };
    if status != 0 {
        return status;
    }
    // SAFETY: the serialized syscall runs on the process root and holds no
    // reference to user memory or to the snapshot.
    unsafe { synchronize() }
}
