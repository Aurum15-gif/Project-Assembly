//! Path and descriptor routing for Linux mode and ownership changes.

use super::{
    ext4_path::{metadata_target, AT_FDCWD},
    ext4_permissions::{change_attributes, AttributeChange, AttributeChange::{Mode, Owner}},
    nr, own_files::{self, Target}, plan_query::kernel_user_range_readable, IrqFrame,
};
use crate::namespaces::{self, Kind};

const AT_SYMLINK_NOFOLLOW: u32 = 0x100;
const AT_EMPTY_PATH: u32 = 0x1000;
const EBADF: i64 = -9;
const EFAULT: i64 = -14;
const EINVAL: i64 = -22;
const EPERM: i64 = -1;

/// # Safety
/// The row is published and pinned by the serialized system call.
unsafe fn change_row(row: u64, change: AttributeChange) -> Result<(), i64> {
    // SAFETY: guaranteed by the caller.
    unsafe {
        change_attributes(row, change)?;
        super::inotify::about(row, super::inotify::ATTRIB);
    }
    Ok(())
}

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
    let follow = flags & AT_SYMLINK_NOFOLLOW == 0;
    if let Some(found) = path.filter(|_| !empty && follow).and_then(|path| own_files::lookup(dirfd, path)) {
        return match found? {
            Target::Device(node) => node.change(change),
            Target::System(_) | Target::Unnamed(_) => Err(EPERM),
            // SAFETY: the open file pins its row.
            Target::Disk(row) => unsafe { change_row(row, change) },
        };
    }
    let named = path.filter(|_| !empty).and_then(|path| super::devices::lookup(dirfd, path));
    let descriptor = u64::from(dirfd as u32);
    let state = super::fd_table::kernel_user_fd_state_impl(descriptor);
    if path.is_none() && super::event_files::named_device(state).is_some() {
        return Err(EBADF); // `O_PATH` descriptors only work with an empty path.
    }
    let opened = || super::devices::of_descriptor(state);
    if let Some(node) = named.or_else(|| if path.is_none() || empty { opened() } else { None }) {
        return node.change(change);
    }
    if let Some(path) = path.filter(|_| !empty) {
        if let Some(found) = super::system_files::lookup(dirfd, path, follow) {
            return found.and(Err(EPERM));
        }
    }
    // SAFETY: the serialized syscall pins the mount, descriptors and user plan.
    let target = unsafe { metadata_target(dirfd, path.unwrap_or(0), empty, follow) }?;
    match target {
        // SAFETY: the resolved row stays pinned and the mutation checks its index.
        Some(row) => unsafe { change_row(row, change) },
        None if change == Owner(u32::MAX, u32::MAX) => Ok(()),
        None => Err(EPERM),
    }
}

/// The new user and group as the computer calls them.
fn owner(user: u32, group: u32) -> Result<AttributeChange, i64> {
    let named = |kind, id| if id == u32::MAX { Ok(id) } else { namespaces::outside(kind, id).ok_or(EINVAL) };
    Ok(Owner(named(Kind::User, user)?, named(Kind::Group, group)?))
}

pub(super) fn read_from_frame(frame: &IrqFrame) -> i64 {
    let (a, b, c) = (frame.rdi, frame.rsi, frame.rdx as u32);
    let (fd, mode_or_uid) = (a as i32, b as u32);
    let result = match frame.rax {
        nr::CHMOD => apply(AT_FDCWD, Some(a), 0, Mode(mode_or_uid)),
        nr::FCHMOD => apply(fd, None, 0, Mode(mode_or_uid)),
        nr::FCHMODAT => apply(fd, Some(b), 0, Mode(c)),
        nr::FCHMODAT2 => apply(fd, Some(b), frame.r10 as u32, Mode(c)),
        nr::CHOWN => owner(mode_or_uid, c).and_then(|new| apply(AT_FDCWD, Some(a), 0, new)),
        nr::LCHOWN => owner(mode_or_uid, c).and_then(|new| apply(AT_FDCWD, Some(a), AT_SYMLINK_NOFOLLOW, new)),
        nr::FCHOWN => owner(mode_or_uid, c).and_then(|new| apply(fd, None, 0, new)),
        nr::FCHOWNAT => owner(c, frame.r10 as u32).and_then(|new| apply(fd, Some(b), frame.r8 as u32, new)),
        _ => Err(EINVAL),
    };
    result.err().unwrap_or(0)
}
