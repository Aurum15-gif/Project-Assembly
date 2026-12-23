//! `unshare` and `setns`.

use super::fd_table;

const ERRNO_EBADF: i64 = -9;
const ERRNO_EINVAL: i64 = -22;

/// The directories of the caller, which are shared with others after `clone`.
#[cfg(target_os = "none")]
const CLONE_FS: u64 = 0x200;

// A process always has its own memory, descriptors and signal handlers, so the
// flags for these change nothing.
const UNSHARE_NOOP_FLAGS: u64 = 0x0005_0f00;

/// Validate unshare flags against the state that this single-task model supports.
fn unshare_result(flags: u64) -> i64 {
    if flags & !UNSHARE_NOOP_FLAGS == 0 {
        0
    } else {
        ERRNO_EINVAL
    }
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
    let result = unshare_result(flags);
    #[cfg(target_os = "none")]
    if result == 0 && flags & CLONE_FS != 0 {
        crate::process::kernel::leave_view();
    }
    result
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
    fn unshare_accepts_only_the_documented_single_task_noop_flags() {
        assert_eq!(unshare_result(0), 0);
        assert_eq!(unshare_result(UNSHARE_NOOP_FLAGS), 0);
        assert_eq!(unshare_result(0x100), 0);
        assert_eq!(unshare_result(1), ERRNO_EINVAL);
        assert_eq!(unshare_result(UNSHARE_NOOP_FLAGS | (1 << 40)), ERRNO_EINVAL);
        assert_eq!(unshare_result(u64::MAX), ERRNO_EINVAL);
    }

    #[test]
    fn setns_distinguishes_closed_descriptors_from_open_non_namespace_objects() {
        assert_eq!(setns_result(0), ERRNO_EBADF);
        assert_eq!(setns_result(u32::from(fd_table::FD_CONSOLE)), ERRNO_EINVAL);
        assert_eq!(setns_result(fd_table::FD_EVENTFD), ERRNO_EINVAL);
        assert_eq!(setns_result(fd_table::FD_PIPE_READ | 2), ERRNO_EINVAL);
        assert_eq!(setns_result(fd_table::FD_EXT4_READ | 4), ERRNO_EINVAL);
    }
}
