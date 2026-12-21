//! Linux flock(2) validation for the single-task descriptor model.

const LOCK_SH: u32 = 1;
const LOCK_EX: u32 = 2;
const LOCK_NB: u32 = 4;
const LOCK_UN: u32 = 8;

const ERRNO_EBADF: i64 = -9;
const ERRNO_EINVAL: i64 = -22;

/// Validate an operation after resolving the descriptor's kernel state.
///
/// The current kernel has one task and treats shared/exclusive locks as
/// immediately acquired. Unlock is likewise immediately successful.
pub const fn flock_result(fd_state: u32, operation: u64) -> i64 {
    if fd_state == 0 {
        return ERRNO_EBADF;
    }

    // The syscall ABI consumes a 32-bit fd and operation word.
    let operation = (operation as u32) & !LOCK_NB;
    match operation {
        LOCK_SH | LOCK_EX | LOCK_UN => 0,
        _ => ERRNO_EINVAL,
    }
}

/// Linux flock(fd, operation) implementation.
#[no_mangle]
pub extern "sysv64" fn kernel_user_flock(fd: u64, operation: u64) -> i64 {
    // Match the original NASM mov-EDI-from-memory zero-extension semantics.
    let state = super::fd_table::kernel_user_fd_state_impl(u64::from(fd as u32));
    flock_result(state, operation)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_shared_exclusive_and_unlock_operations_with_nonblocking_flag() {
        for operation in [
            LOCK_SH,
            LOCK_EX,
            LOCK_UN,
            LOCK_SH | LOCK_NB,
            LOCK_EX | LOCK_NB,
            LOCK_UN | LOCK_NB,
        ] {
            assert_eq!(flock_result(1, u64::from(operation)), 0);
        }
    }

    #[test]
    fn rejects_unknown_or_combined_operations() {
        for operation in [0, LOCK_NB, LOCK_SH | LOCK_EX, LOCK_SH | LOCK_UN, 16, u32::MAX] {
            assert_eq!(flock_result(1, u64::from(operation)), ERRNO_EINVAL);
        }
    }

    #[test]
    fn closed_descriptor_returns_ebadf_before_operation_validation() {
        assert_eq!(flock_result(0, 0), ERRNO_EBADF);
        assert_eq!(flock_result(0, u64::from(LOCK_SH)), ERRNO_EBADF);
    }

    #[test]
    fn descriptor_and_operation_arguments_keep_32_bit_truncation() {
        assert_eq!(flock_result(1, (1u64 << 32) | u64::from(LOCK_EX)), 0);
        assert_eq!(flock_result(1, (1u64 << 32) | u64::from(LOCK_NB)), ERRNO_EINVAL);
    }
}
