//! Descriptor and range validation for Linux fadvise64 and readahead.

use super::fd_table::{
    FD_EVENTFD, FD_EXT4_DIR, FD_EXT4_READ, FD_PIPE_READ, FD_PIPE_WRITE,
};

const FD_TYPE_MASK: u32 = super::fd_table::FD_TYPE_MASK;
const ERRNO_EBADF: i64 = -9;
const ERRNO_EINVAL: i64 = -22;
const ERRNO_ESPIPE: i64 = -29;

/// fadvise64 is a no-op for resident ext4 files and directories.
pub const fn fadvise_result(
    fd_state: u32,
    offset: i64,
    length: i64,
    advice: u64,
) -> i64 {
    if fd_state == 0 {
        return ERRNO_EBADF;
    }

    let descriptor_type = fd_state & FD_TYPE_MASK;
    if descriptor_type & FD_EXT4_READ == 0 {
        if descriptor_type & FD_EVENTFD != 0 {
            return ERRNO_EINVAL;
        }
        if descriptor_type & (FD_PIPE_READ | FD_PIPE_WRITE) != 0 {
            return ERRNO_ESPIPE;
        }
        if descriptor_type & FD_EXT4_DIR == 0 {
            return ERRNO_EINVAL;
        }
    }

    if offset < 0 || length < 0 || (advice as u32) > 5 {
        return ERRNO_EINVAL;
    }

    0
}

/// readahead is a no-op for resident ext4 regular files.
pub const fn readahead_result(fd_state: u32, offset: i64, count: i64) -> i64 {
    if fd_state == 0 {
        return ERRNO_EBADF;
    }
    if fd_state & FD_PIPE_WRITE != 0 {
        return ERRNO_EBADF;
    }
    if fd_state & FD_EXT4_READ == 0 {
        return ERRNO_EINVAL;
    }
    if offset < 0 || count < 0 {
        return ERRNO_EINVAL;
    }
    0
}

/// Linux fadvise64(fd, offset, length, advice) implementation.
#[no_mangle]
pub extern "sysv64" fn kernel_user_fadvise64(
    fd: u64,
    offset: i64,
    length: i64,
    advice: u64,
) -> i64 {
    // The syscall ABI passes the descriptor and advice as unsigned 32-bit values.
    let descriptor = u64::from(fd as u32);
    let state = super::fd_table::kernel_user_fd_state_impl(descriptor);
    fadvise_result(state, offset, length, advice)
}

/// Linux readahead(fd, offset, count) implementation.
#[no_mangle]
pub extern "sysv64" fn kernel_user_readahead(fd: u64, offset: i64, count: i64) -> i64 {
    // The syscall ABI passes the descriptor as a 32-bit value; entry zero-extends it.
    let descriptor = u64::from(fd as u32);
    let state = super::fd_table::kernel_user_fd_state_impl(descriptor);
    readahead_result(state, offset, count)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fadvise_accepts_ext4_files_and_directories() {
        for state in [FD_EXT4_READ, FD_EXT4_DIR] {
            for advice in 0..=5 {
                assert_eq!(fadvise_result(state, 0, i64::MAX, advice), 0);
            }
        }
        assert_eq!(fadvise_result(FD_EXT4_READ, 0, 0, (1u64 << 32) | 5), 0);
    }

    #[test]
    fn fadvise_preserves_descriptor_and_argument_errors() {
        assert_eq!(fadvise_result(0, 0, 0, 0), ERRNO_EBADF);
        assert_eq!(fadvise_result(FD_EVENTFD, 0, 0, 0), ERRNO_EINVAL);
        assert_eq!(fadvise_result(FD_PIPE_READ, 0, 0, 0), ERRNO_ESPIPE);
        assert_eq!(fadvise_result(FD_PIPE_WRITE, 0, 0, 0), ERRNO_ESPIPE);
        assert_eq!(fadvise_result(1, 0, 0, 0), ERRNO_EINVAL);
        assert_eq!(fadvise_result(FD_EXT4_READ, -1, 0, 0), ERRNO_EINVAL);
        assert_eq!(fadvise_result(FD_EXT4_READ, 0, -1, 0), ERRNO_EINVAL);
        assert_eq!(fadvise_result(FD_EXT4_READ, 0, 0, 6), ERRNO_EINVAL);
    }

    #[test]
    fn readahead_only_accepts_ext4_regular_files() {
        assert_eq!(readahead_result(FD_EXT4_READ, 0, 0), 0);
        assert_eq!(readahead_result(FD_EXT4_READ, i64::MAX, i64::MAX), 0);
        assert_eq!(readahead_result(0, 0, 0), ERRNO_EBADF);
        assert_eq!(readahead_result(FD_PIPE_WRITE, 0, 0), ERRNO_EBADF);
        assert_eq!(readahead_result(FD_PIPE_READ, 0, 0), ERRNO_EINVAL);
        assert_eq!(readahead_result(FD_EXT4_DIR, 0, 0), ERRNO_EINVAL);
        assert_eq!(readahead_result(FD_EVENTFD, 0, 0), ERRNO_EINVAL);
        assert_eq!(readahead_result(1, 0, 0), ERRNO_EINVAL);
        assert_eq!(readahead_result(FD_EXT4_READ, -1, 0), ERRNO_EINVAL);
        assert_eq!(readahead_result(FD_EXT4_READ, 0, -1), ERRNO_EINVAL);
    }
}
