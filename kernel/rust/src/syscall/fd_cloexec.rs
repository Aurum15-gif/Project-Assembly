//! Linux fcntl close-on-exec descriptor flag operations.

const FD_TYPE_MASK: u32 = super::fd_table::FD_TYPE_MASK;
pub const F_GETFD: u32 = 1;
pub const F_SETFD: u32 = 2;
const FD_CLOEXEC_STATE: u32 = 0x80;
const FD_CLOEXEC: u64 = 1;
const ERRNO_EBADF: i64 = -9;

/// Return F_GETFD's close-on-exec bit for a live descriptor state.
pub const fn getfd_result(fd_state: u32) -> i64 {
    if fd_state == 0 {
        return ERRNO_EBADF;
    }
    ((fd_state & FD_CLOEXEC_STATE) >> 7) as i64
}

/// Build the descriptor state produced by F_SETFD, preserving its type bits.
pub const fn setfd_state(fd_state: u32, flags: u64) -> Option<u32> {
    if fd_state == 0 {
        return None;
    }
    let mut state = fd_state & FD_TYPE_MASK;
    if flags & FD_CLOEXEC != 0 {
        state |= FD_CLOEXEC_STATE;
    }
    Some(state)
}

/// Linux fcntl(F_GETFD) implementation.
#[no_mangle]
pub extern "sysv64" fn kernel_user_fcntl_getfd(fd: u64) -> i64 {
    // The syscall ABI supplies an unsigned-int descriptor.
    let fd = u64::from(fd as u32);
    getfd_result(super::fd_table::kernel_user_fd_state_impl(fd))
}

/// Linux fcntl(F_SETFD) implementation.
#[no_mangle]
pub extern "sysv64" fn kernel_user_fcntl_setfd(fd: u64, flags: u64) -> i64 {
    // The syscall ABI supplies an unsigned-int descriptor.
    let fd = u64::from(fd as u32);
    let current = super::fd_table::kernel_user_fd_state_impl(fd);
    let Some(updated) = setfd_state(current, flags) else {
        return ERRNO_EBADF;
    };
    super::fd_table::kernel_user_fd_store_impl(fd, updated);
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::fd_table::{FD_EVENTFD, FD_EXT4_DIR, FD_EXT4_READ, FD_PIPE_READ};

    #[test]
    fn getfd_returns_only_the_cloexec_bit() {
        assert_eq!(getfd_result(0), ERRNO_EBADF);
        assert_eq!(getfd_result(1), 0);
        assert_eq!(getfd_result(FD_EXT4_READ), 0);
        assert_eq!(getfd_result(FD_EXT4_READ | FD_CLOEXEC_STATE), 1);
        assert_eq!(getfd_result(FD_EXT4_DIR | FD_CLOEXEC_STATE), 1);
    }

    #[test]
    fn setfd_toggles_cloexec_and_preserves_descriptor_type() {
        for kind in [FD_EXT4_READ, FD_EXT4_DIR, FD_EVENTFD, FD_PIPE_READ] {
            assert_eq!(setfd_state(kind, 0), Some(kind));
            assert_eq!(setfd_state(kind, FD_CLOEXEC), Some(kind | FD_CLOEXEC_STATE));
            assert_eq!(setfd_state(kind | FD_CLOEXEC_STATE, 0x100), Some(kind));
            assert_eq!(setfd_state(kind, FD_CLOEXEC | 0x100), Some(kind | FD_CLOEXEC_STATE));
        }
    }

    #[test]
    fn setfd_rejects_closed_descriptors() {
        assert_eq!(setfd_state(0, 0), None);
        assert_eq!(getfd_result(0), ERRNO_EBADF);
    }
}
