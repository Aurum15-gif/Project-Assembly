//! Descriptor validation for Linux fsync, fdatasync and syncfs.

use super::fd_table::{FD_EVENTFD, FD_EXT4_DIR, FD_EXT4_READ, FD_PIPE_READ, FD_PIPE_WRITE};

const FD_TYPE_MASK: u32 = 0x7f;
const ERRNO_EBADF: i64 = -9;
const ERRNO_EINVAL: i64 = -22;

/// Successful validation falls through to the existing snapshot writeback
/// handler. Descriptor errors complete in Rust without touching writeback state.
pub const fn validated_sync_fallback(validation: i64) -> Option<i64> {
    if validation == 0 { None } else { Some(validation) }
}

/// fsync/fdatasync accept only cached ext4 files and directories.
pub const fn fsync_result(fd_state: u32) -> i64 {
    if fd_state == 0 {
        return ERRNO_EBADF;
    }

    let descriptor_type = fd_state & FD_TYPE_MASK;
    // Pipes and eventfds use all three low bits for a slot index.
    // Only interpret bit 2 as a directory tag after excluding those types.
    if descriptor_type & FD_EXT4_READ != 0 {
        return 0;
    }
    if descriptor_type & (FD_PIPE_READ | FD_PIPE_WRITE | FD_EVENTFD) != 0 {
        return ERRNO_EINVAL;
    }
    if descriptor_type & FD_EXT4_DIR != 0 {
        0
    } else {
        ERRNO_EINVAL
    }
}

/// syncfs accepts any open descriptor and synchronizes the mounted snapshot.
pub const fn syncfs_result(fd_state: u32) -> i64 {
    if fd_state == 0 {
        ERRNO_EBADF
    } else {
        0
    }
}

/// Validate an fsync/fdatasync descriptor using the live descriptor table.
#[no_mangle]
pub extern "sysv64" fn kernel_user_fsync_validate(fd: u64) -> i64 {
    // The Linux syscall ABI passes an unsigned-int descriptor.
    let state = super::fd_table::kernel_user_fd_state_impl(u64::from(fd as u32));
    fsync_result(state)
}

/// Validate a syncfs descriptor using the live descriptor table.
#[no_mangle]
pub extern "sysv64" fn kernel_user_syncfs_validate(fd: u64) -> i64 {
    // The Linux syscall ABI passes an unsigned-int descriptor.
    let state = super::fd_table::kernel_user_fd_state_impl(u64::from(fd as u32));
    syncfs_result(state)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_descriptor_falls_through_to_existing_snapshot_writeback() {
        assert_eq!(validated_sync_fallback(0), None);
    }

    #[test]
    fn invalid_descriptor_completes_before_snapshot_writeback() {
        assert_eq!(validated_sync_fallback(ERRNO_EBADF), Some(ERRNO_EBADF));
        assert_eq!(validated_sync_fallback(ERRNO_EINVAL), Some(ERRNO_EINVAL));
    }

    #[test]
    fn fsync_accepts_only_ext4_files_and_directories() {
        assert_eq!(fsync_result(0), ERRNO_EBADF);
        assert_eq!(fsync_result(FD_EXT4_READ), 0);
        assert_eq!(fsync_result(FD_EXT4_DIR), 0);
        assert_eq!(fsync_result(FD_EXT4_READ | 0x80), 0);
        assert_eq!(fsync_result(FD_EXT4_DIR | 0x80), 0);
        for state in [1, FD_EVENTFD, FD_PIPE_READ, FD_PIPE_WRITE, 2] {
            assert_eq!(fsync_result(state), ERRNO_EINVAL);
        }
    }

    #[test]
    fn syncfs_accepts_every_open_descriptor_type() {
        assert_eq!(syncfs_result(0), ERRNO_EBADF);
        for state in [1, FD_EXT4_READ, FD_EXT4_DIR, FD_EVENTFD, FD_PIPE_READ, FD_PIPE_WRITE] {
            assert_eq!(syncfs_result(state), 0);
        }
    }
}
