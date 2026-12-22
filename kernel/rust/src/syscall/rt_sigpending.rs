//! `rt_sigpending`: the blocked signals that wait for the caller.

pub const SIGSET_BYTES: u64 = 8;

const ERRNO_EFAULT: i64 = -14;
const ERRNO_EINVAL: i64 = -22;

extern "sysv64" {
    fn kernel_user_range_writable(address: u64, length: u64) -> u32;
}

pub(super) fn pending(output: u64, size: u64) -> i64 {
    if size > SIGSET_BYTES {
        return ERRNO_EINVAL;
    }
    // SAFETY: the current task's plan stays fixed during the check and store.
    if size != 0 && unsafe { kernel_user_range_writable(output, size) } == 0 {
        return ERRNO_EFAULT;
    }
    // SAFETY: every nonempty output has been checked in full.
    let result = unsafe { kernel_user_rt_sigpending_zero(output as *mut u8, size) };
    #[cfg(target_os = "none")]
    {
        let waiting = crate::process::kernel::pending_signals() & super::signal_state::blocked();
        for (offset, byte) in waiting.to_le_bytes().iter().take(size as usize).enumerate() {
            // SAFETY: inside the checked output.
            unsafe { (output as *mut u8).add(offset).write(*byte) };
        }
    }
    result
}

/// Clear the caller's pending-signal set output.
///
/// Syscall entry has already validated the complete writable user range.
/// The helper repeats the size and null checks so invalid direct calls fail
/// closed in the host harness as well.
///
/// # Safety
/// When size is nonzero, output must point to a writable range of size bytes.
/// The address may be unaligned.
#[no_mangle]
pub unsafe extern "sysv64" fn kernel_user_rt_sigpending_zero(
    output: *mut u8,
    size: u64,
) -> i64 {
    if size > SIGSET_BYTES {
        return ERRNO_EINVAL;
    }
    if size == 0 {
        return 0;
    }
    if output.is_null() {
        return ERRNO_EFAULT;
    }

    // SAFETY: the syscall entry caller has validated the complete writable
    // user range; the host harness tests pass equally sized live buffers.
    unsafe {
        core::ptr::write_bytes(output, 0, size as usize);
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn clear(output: *mut u8, size: u64) -> i64 {
        // SAFETY: tests pass a live buffer or null; this helper validates null
        // before writing and checks the fixed maximum size.
        unsafe { kernel_user_rt_sigpending_zero(output, size) }
    }

    #[test]
    fn clears_only_the_requested_unaligned_bytes() {
        let mut storage = [0xA5u8; 10];
        assert_eq!(clear(storage[1..].as_mut_ptr(), 8), 0);
        assert_eq!(storage, [0xA5, 0, 0, 0, 0, 0, 0, 0, 0, 0xA5]);
    }

    #[test]
    fn zero_length_does_not_require_a_pointer() {
        assert_eq!(clear(core::ptr::null_mut(), 0), 0);
    }

    #[test]
    fn rejects_oversize_before_pointer_validation() {
        assert_eq!(clear(core::ptr::null_mut(), SIGSET_BYTES + 1), ERRNO_EINVAL);
    }

    #[test]
    fn rejects_null_nonempty_output() {
        assert_eq!(clear(core::ptr::null_mut(), 1), ERRNO_EFAULT);
    }
}
