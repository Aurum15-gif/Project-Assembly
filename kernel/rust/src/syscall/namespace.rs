//! `unshare` and `setns`.

use super::{credentials, fd_table, places, view};
use crate::namespaces::{self, Namespaces, NEW_IPC, NEW_MOUNTS, NEW_NETWORK, NEW_PROCESSES, NEW_USERS};
use crate::user_capabilities::{publish_sets, CapabilitySets, ALL_CAPABILITIES};

const ERRNO_EPERM: i64 = -1;
const ERRNO_EBADF: i64 = -9;
const ERRNO_EINVAL: i64 = -22;

/// The directories of the caller, which are shared with others after `clone`.
const CLONE_FS: u64 = 0x200;

/// A process always has its own memory, descriptors and signal handlers, so the
/// flags for these change nothing.
const UNSHARE_NOOP_FLAGS: u64 = 0x0005_0f00;
const NEW: u64 = NEW_USERS | NEW_NETWORK | NEW_IPC | NEW_PROCESSES | NEW_MOUNTS;

/// The namespaces of a process that the flags of `clone` or `unshare` ask for.
pub(crate) fn new_namespaces(flags: u64) -> Result<Namespaces, i64> {
    if flags & NEW == 0 {
        return Ok(namespaces::own());
    }
    // With every right in a new namespace, it could leave its root.
    if flags & NEW_USERS != 0 && places::root() != places::Place::TOP && !view::has_whole_view() {
        return Err(ERRNO_EPERM);
    }
    // As on Linux, a process that has children elsewhere cannot do it again.
    if flags & NEW_PROCESSES != 0 && namespaces::own().processes != own_space() {
        return Err(ERRNO_EINVAL);
    }
    let caller = credentials::caller();
    // The entry of the running process may be older than what it did last.
    let new = namespaces::fresh(flags, &caller, |users| users == caller.users || is_used(users))?;
    if flags & NEW_PROCESSES != 0 {
        add_space(new.processes)?;
    }
    if flags & NEW_MOUNTS != 0 {
        view::copy(new.mounts.number, new.users != namespaces::own().mounts.users, uses_view)?;
    }
    Ok(new)
}

#[cfg(target_os = "none")]
use crate::process::kernel::{add_space, has_other_threads, own_space, leave_view, uses_namespace as is_used, uses_view};

#[cfg(not(target_os = "none"))]
use alone::{add_space, has_other_threads, own_space, is_used, leave_view, uses_view};
/// Outside the kernel there is one process with one thread.
#[cfg(not(target_os = "none"))]
mod alone {
    pub fn is_used(_: u32) -> bool {
        false
    }

    pub fn uses_view(_: u32) -> bool {
        false
    }

    pub fn own_space() -> u32 {
        0
    }

    pub fn add_space(_: u32) -> Result<(), i64> {
        Ok(())
    }

    pub fn has_other_threads() -> bool {
        false
    }

    pub fn leave_view() {}
}

/// Go into namespaces. Who comes into new users has every right there.
pub(crate) fn enter(new: Namespaces) {
    if new.users != namespaces::own().users {
        publish_sets(CapabilitySets { effective: ALL_CAPABILITIES, permitted: ALL_CAPABILITIES, inheritable: 0 });
    }
    namespaces::set_own(new);
}

fn unshare(flags: u64) -> Result<(), i64> {
    if flags & !(UNSHARE_NOOP_FLAGS | NEW) != 0 {
        return Err(ERRNO_EINVAL);
    }
    // The threads of a process always share their namespaces.
    if flags & NEW != 0 && has_other_threads() {
        return Err(ERRNO_EINVAL);
    }
    enter(new_namespaces(flags)?);
    if flags & (CLONE_FS | NEW_USERS | NEW_MOUNTS) != 0 {
        leave_view();
    }
    Ok(())
}

/// No descriptor refers to a namespace: an open descriptor gets EINVAL,
/// while a closed or out-of-range descriptor gets EBADF.
fn setns_result(descriptor_state: u32) -> i64 {
    if descriptor_state == 0 {
        ERRNO_EBADF
    } else {
        ERRNO_EINVAL
    }
}

/// Linux unshare(flags).
pub extern "sysv64" fn kernel_user_unshare(flags: u64) -> i64 {
    unshare(flags).err().unwrap_or(0)
}

/// Linux setns(fd, nstype). nstype cannot make a regular descriptor a namespace.
pub extern "sysv64" fn kernel_user_setns(fd: u64, _nstype: u64) -> i64 {
    let state = fd_table::kernel_user_fd_state_impl(fd);
    setns_result(state)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn setns_distinguishes_closed_descriptors_from_open_non_namespace_objects() {
        assert_eq!(setns_result(0), ERRNO_EBADF);
        assert_eq!(setns_result(u32::from(fd_table::FD_CONSOLE)), ERRNO_EINVAL);
        assert_eq!(setns_result(fd_table::FD_EVENTFD), ERRNO_EINVAL);
        assert_eq!(setns_result(fd_table::FD_PIPE_READ | 2), ERRNO_EINVAL);
        assert_eq!(setns_result(fd_table::FD_EXT4_READ | 4), ERRNO_EINVAL);
    }
}
