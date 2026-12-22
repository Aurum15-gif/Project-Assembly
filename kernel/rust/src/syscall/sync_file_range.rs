//! Linux sync_file_range(2) validation for the volatile ext4 snapshot.

use super::{fd_table, IrqFrame};

const ERRNO_EBADF: i64 = -9;
const ERRNO_EINVAL: i64 = -22;
const ERRNO_ESPIPE: i64 = -29;
const ERRNO_EOPNOTSUPP: i64 = -95;

const FD_TYPE_MASK: u32 = super::fd_table::FD_TYPE_MASK;
const ALLOWED_FLAGS: u32 = 0x7;

const SNAPSHOT_DIRTY: u32 = 1;
const SNAPSHOT_WRITEBACK_FAILED: u32 = 2;

#[cfg(not(test))]
unsafe extern "sysv64" {
    fn ext4_user_snapshot_flags() -> u32;
}

/// Validate flags and signed 64-bit range arguments before inspecting fd type.
fn validate_sync_range(offset: u64, length: u64, flags: u32) -> Result<(), i64> {
    if flags & !ALLOWED_FLAGS != 0 {
        return Err(ERRNO_EINVAL);
    }
    if (offset as i64) < 0 || (length as i64) < 0 {
        return Err(ERRNO_EINVAL);
    }
    let end = offset.checked_add(length).ok_or(ERRNO_EINVAL)?;
    if end > i64::MAX as u64 {
        return Err(ERRNO_EINVAL);
    }
    Ok(())
}

/// Apply descriptor, range, access-mode and snapshot durability decisions.
fn sync_file_range_result(
    fd_state: u32,
    fd_status: i64,
    offset: u64,
    length: u64,
    flags: u32,
    snapshot_flags: u32,
) -> i64 {
    if fd_state == 0 {
        return ERRNO_EBADF;
    }
    if let Err(error) = validate_sync_range(offset, length, flags) {
        return error;
    }
    let kind = fd_state & FD_TYPE_MASK;
    if kind & fd_table::FD_EXT4_READ == 0 {
        return ERRNO_ESPIPE;
    }
    if fd_status < 0 {
        return ERRNO_EBADF;
    }
    let access = fd_status as u32 & 3;
    if access == 0 || access == 3 {
        return ERRNO_EBADF;
    }
    if snapshot_flags & (SNAPSHOT_DIRTY | SNAPSHOT_WRITEBACK_FAILED) != 0 {
        return ERRNO_EOPNOTSUPP;
    }
    // A clean snapshot has no pending range writeback; the wait/write hints
    // have nothing to do, so a validated request is already complete.
    0
}

#[cfg(not(test))]
fn sync_file_range(fd: u64, offset: u64, length: u64, flags: u64) -> i64 {
    // Linux declares fd and flags as unsigned ints.
    let fd = u64::from(fd as u32);
    let state = fd_table::kernel_user_fd_state_impl(fd);
    if state == 0 {
        return ERRNO_EBADF;
    }
    let status = fd_table::get_status_flags(fd);
    // SAFETY: the snapshot status helper reads two resident kernel-owned flags.
    let snapshot_flags = unsafe { ext4_user_snapshot_flags() };
    sync_file_range_result(state, status, offset, length, flags as u32, snapshot_flags)
}

/// SysV adapter for sync_file_range(fd, offset, nbytes, flags).
///
/// # Safety
/// frame must point to the current writable, kernel-owned IRQ frame.
#[cfg(not(test))]
#[no_mangle]
pub unsafe extern "sysv64" fn kernel_user_sync_file_range_compat(
    frame: *mut IrqFrame,
) -> u32 {
    if frame.is_null() {
        return 0;
    }
    // SAFETY: the dispatcher passes the current mutable IRQ frame.
    let frame = unsafe { &mut *frame };
    frame.rax = sync_file_range(frame.rdi, frame.rsi, frame.rdx, frame.r10) as u64;
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn descriptor_validation_precedes_range_validation() {
        assert_eq!(
            sync_file_range_result(0, ERRNO_EBADF, u64::MAX, u64::MAX, u32::MAX, 0),
            ERRNO_EBADF
        );
    }

    #[test]
    fn sync_file_range_rejects_unknown_flags_negative_ranges_and_overflow() {
        assert_eq!(validate_sync_range(0, 0, 0), Ok(()));
        assert_eq!(validate_sync_range(10, 0, ALLOWED_FLAGS), Ok(()));
        assert_eq!(validate_sync_range(0, 1, 8), Err(ERRNO_EINVAL));
        assert_eq!(validate_sync_range(u64::MAX, 0, 0), Err(ERRNO_EINVAL));
        assert_eq!(validate_sync_range(0, u64::MAX, 0), Err(ERRNO_EINVAL));
        assert_eq!(
            validate_sync_range(i64::MAX as u64, 1, 0),
            Err(ERRNO_EINVAL)
        );
        assert_eq!(validate_sync_range(1, u64::MAX, 0), Err(ERRNO_EINVAL));
    }

    #[test]
    fn non_regular_descriptors_remain_nonseekable() {
        for state in [
            u32::from(fd_table::FD_CONSOLE),
            fd_table::FD_EXT4_DIR,
            fd_table::FD_PIPE_READ,
            fd_table::FD_PIPE_WRITE,
            fd_table::FD_EVENTFD,
        ] {
            assert_eq!(
                sync_file_range_result(state, 2, 0, 0, 0, 0),
                ERRNO_ESPIPE
            );
        }
    }

    #[test]
    fn only_writable_regular_descriptions_can_sync_a_clean_range() {
        let file = fd_table::FD_EXT4_READ | 4;
        assert_eq!(
            sync_file_range_result(file, 0, 0, 0, 0, 0),
            ERRNO_EBADF
        );
        assert_eq!(
            sync_file_range_result(file, 1, 0, 0, 0, 0),
            0
        );
        assert_eq!(
            sync_file_range_result(file, 2, 4096, 8192, ALLOWED_FLAGS, 0),
            0
        );
        assert_eq!(
            sync_file_range_result(file, 3, 0, 0, 0, 0),
            ERRNO_EBADF
        );
    }

    #[test]
    fn dirty_or_failed_snapshot_writeback_is_not_reported_as_synchronized() {
        let file = fd_table::FD_EXT4_READ | 7;
        assert_eq!(
            sync_file_range_result(file, 2, 0, 4096, 0, SNAPSHOT_DIRTY),
            ERRNO_EOPNOTSUPP
        );
        assert_eq!(
            sync_file_range_result(file, 2, 0, 4096, 0, SNAPSHOT_WRITEBACK_FAILED),
            ERRNO_EOPNOTSUPP
        );
    }
}
