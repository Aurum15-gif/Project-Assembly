//! Rust routing for the currently supported process_vm_readv/writev contract.
//!
//! The initial process model has one task and no cross-address-space transfer
//! implementation. Keep the existing syscall validation and result ordering
//! here until process-memory copying is added.

use super::IrqFrame;

const INIT_PID: u32 = 1;
const UIO_MAXIOV: u64 = 1024;

const ERRNO_ESRCH: i64 = -3;
const ERRNO_EINVAL: i64 = -22;
const ERRNO_ENOSYS: i64 = -38;

/// Return the existing process_vm_readv/writev result for the supplied ABI
/// arguments. The checks intentionally retain the order of the old entry path:
/// flags, both iovec counts, PID, then the empty-vector fast path.
fn process_vm_result(pid: u32, local_count: u64, remote_count: u64, flags: u64) -> i64 {
    if flags != 0 {
        return ERRNO_EINVAL;
    }
    if local_count > UIO_MAXIOV || remote_count > UIO_MAXIOV {
        return ERRNO_EINVAL;
    }
    if pid != INIT_PID {
        return ERRNO_ESRCH;
    }
    if local_count == 0 || remote_count == 0 {
        return 0;
    }
    ERRNO_ENOSYS
}

/// Handle process_vm_readv/writev from the normalized syscall frame.
///
/// Linux x86-64 supplies PID in RDI, local iovec count in RDX, remote iovec
/// count in R8 and flags in R9. The iovec pointers are not read because the
/// current process model does not implement non-empty process-memory copies.
pub(super) fn kernel_user_process_vm(frame: &IrqFrame) -> i64 {
    process_vm_result(frame.rdi as u32, frame.rdx, frame.r8, frame.r9)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(pid: u64, local_count: u64, remote_count: u64, flags: u64) -> IrqFrame {
        IrqFrame {
            rdi: pid,
            rdx: local_count,
            r8: remote_count,
            r9: flags,
            ..IrqFrame::default()
        }
    }

    #[test]
    fn rejects_flags_before_counts_and_pid() {
        let call = frame(0, UIO_MAXIOV + 1, UIO_MAXIOV + 1, 1);
        assert_eq!(kernel_user_process_vm(&call), ERRNO_EINVAL);
    }

    #[test]
    fn rejects_iovec_counts_above_linux_limit_before_pid_lookup() {
        assert_eq!(
            kernel_user_process_vm(&frame(0, UIO_MAXIOV + 1, 0, 0)),
            ERRNO_EINVAL
        );
        assert_eq!(
            kernel_user_process_vm(&frame(0, 0, UIO_MAXIOV + 1, 0)),
            ERRNO_EINVAL
        );
        assert_eq!(
            kernel_user_process_vm(&frame(1, UIO_MAXIOV, UIO_MAXIOV + 1, 0)),
            ERRNO_EINVAL
        );
    }

    #[test]
    fn reports_esrch_for_noncurrent_pids_even_when_no_vectors_are_requested() {
        assert_eq!(kernel_user_process_vm(&frame(0, 0, 0, 0)), ERRNO_ESRCH);
        assert_eq!(kernel_user_process_vm(&frame(2, 0, 0, 0)), ERRNO_ESRCH);
    }

    #[test]
    fn returns_zero_when_either_iovec_side_is_empty() {
        assert_eq!(kernel_user_process_vm(&frame(1, 0, 1, 0)), 0);
        assert_eq!(kernel_user_process_vm(&frame(1, 1, 0, 0)), 0);
        assert_eq!(kernel_user_process_vm(&frame(1, 0, 0, 0)), 0);
    }

    #[test]
    fn nonempty_transfers_remain_enosys() {
        assert_eq!(kernel_user_process_vm(&frame(1, 1, 1, 0)), ERRNO_ENOSYS);
        assert_eq!(
            kernel_user_process_vm(&frame(1, UIO_MAXIOV, UIO_MAXIOV, 0)),
            ERRNO_ENOSYS
        );
    }

    #[test]
    fn pid_argument_uses_the_linux_32bit_pid_width() {
        assert_eq!(
            kernel_user_process_vm(&frame((1u64 << 32) | 1, 1, 1, 0)),
            ERRNO_ENOSYS
        );
    }
}
