//! Path and descriptor routing for Linux mode and ownership changes.

use super::{
    ext4_path::{metadata_target, AT_FDCWD},
    ext4_permissions::{change_attributes, AttributeChange, AttributeChange::{Mode, Owner}},
    nr, plan_query::kernel_user_range_readable, IrqFrame,
};

const AT_SYMLINK_NOFOLLOW: u32 = 0x100;
const AT_EMPTY_PATH: u32 = 0x1000;
const EFAULT: i64 = -14;
const EINVAL: i64 = -22;
const EPERM: i64 = -1;

fn apply(dirfd: i32, path: Option<u64>, flags: u32, change: AttributeChange) -> Result<(), i64> {
    if flags & !(AT_EMPTY_PATH | AT_SYMLINK_NOFOLLOW) != 0 {
        return Err(EINVAL);
    }
    let empty = match path {
        Some(0) => return Err(EFAULT),
        Some(address) if flags & AT_EMPTY_PATH != 0 => {
            if kernel_user_range_readable(address, 1) == 0 {
                return Err(EFAULT);
            }
            // SAFETY: this byte is in the current readable user mapping.
            unsafe { (address as *const u8).read_volatile() == 0 }
        }
        _ => false,
    };
    let named = path.filter(|_| !empty).and_then(|path| super::devices::lookup(dirfd, path));
    let descriptor = u64::from(dirfd as u32);
    let opened = || {
        super::devices::of_descriptor(super::fd_table::kernel_user_fd_state_impl(descriptor))
    };
    if let Some(node) = named.or_else(|| if path.is_none() || empty { opened() } else { None }) {
        return node.change(change);
    }
    if let Some(path) = path.filter(|_| !empty) {
        if let Some(found) = super::system_files::lookup(dirfd, path, flags & AT_SYMLINK_NOFOLLOW == 0) {
            return found.and(Err(EPERM));
        }
    }
    // A direct fd never selects cwd, even if its low word is AT_FDCWD.
    let follow = flags & AT_SYMLINK_NOFOLLOW == 0;
    // SAFETY: the serialized syscall pins the mount, descriptors and user plan.
    let target = unsafe { metadata_target(dirfd, path.unwrap_or(0), empty, follow) }?;
    match target {
        // SAFETY: the resolved row stays pinned and the mutation checks its index.
        Some(row) => unsafe {
            change_attributes(row, change)?;
            super::inotify::about(row, super::inotify::ATTRIB);
            Ok(())
        },
        None if change == Owner(u32::MAX, u32::MAX) => Ok(()),
        None => Err(EPERM),
    }
}

pub(super) fn read_from_frame(frame: &IrqFrame) -> i64 {
    let (a, b, c) = (frame.rdi, frame.rsi, frame.rdx as u32);
    let (fd, mode_or_uid) = (a as i32, b as u32);
    let result = match frame.rax {
        nr::CHMOD => apply(AT_FDCWD, Some(a), 0, Mode(mode_or_uid)),
        nr::FCHMOD => apply(fd, None, 0, Mode(mode_or_uid)),
        nr::FCHMODAT => apply(fd, Some(b), 0, Mode(c)),
        nr::FCHMODAT2 => apply(fd, Some(b), frame.r10 as u32, Mode(c)),
        nr::CHOWN => apply(AT_FDCWD, Some(a), 0, Owner(mode_or_uid, c)),
        nr::LCHOWN => apply(AT_FDCWD, Some(a), AT_SYMLINK_NOFOLLOW, Owner(mode_or_uid, c)),
        nr::FCHOWN => apply(fd, None, 0, Owner(mode_or_uid, c)),
        nr::FCHOWNAT => apply(fd, Some(b), frame.r8 as u32, Owner(c, frame.r10 as u32)),
        _ => Err(EINVAL),
    };
    result.err().unwrap_or(0)
}
