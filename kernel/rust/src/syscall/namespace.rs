//! Namespace-related Linux syscall behavior for the single-process kernel.

use super::fd_table;

const ERRNO_EBADF: i64 = -9;
const ERRNO_EINVAL: i64 = -22;

// The process already owns its VM, filesystem, descriptor and signal state.
// With no namespaces or second task, these existing clone flags are no-ops.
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
#[no_mangle]
pub extern "sysv64" fn kernel_user_unshare(flags: u64) -> i64 {
    unshare_result(flags)
}

/// Linux setns(fd, nstype). nstype cannot make a regular descriptor a namespace.
#[no_mangle]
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
