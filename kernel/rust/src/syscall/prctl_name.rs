//! Linux PR_SET_NAME and PR_GET_NAME task-name record helpers.

pub(super) const TASK_COMM_LEN: usize = 16;
const ERRNO_EFAULT: i64 = -14;

/// Copy either the current task name or its initial default to the caller.
///
/// # Safety
/// output must name 16 writable bytes validated by syscall entry. current
/// and default must each name 16 readable kernel bytes, and is_set must name
/// one readable kernel byte. These ranges must not overlap the output.
#[no_mangle]
pub unsafe extern "sysv64" fn kernel_user_prctl_name_get(
    output: *mut u8,
    current: *const u8,
    is_set: *const u8,
    default_name: *const u8,
) -> i64 {
    if output.is_null() || current.is_null() || is_set.is_null() || default_name.is_null() {
        return ERRNO_EFAULT;
    }
    // SAFETY: syscall entry validated the output buffer; the other pointers
    // name kernel-owned state with their documented sizes.
    let source = unsafe {
        if core::ptr::read_volatile(is_set) != 0 { current } else { default_name }
    };
    // SAFETY: source and output each cover 16 bytes and do not overlap.
    unsafe { core::ptr::copy_nonoverlapping(source, output, TASK_COMM_LEN) };
    0
}

/// Store up to 15 name bytes, stopping at the first NUL and retaining a final NUL.
///
/// # Safety
/// input must name 16 readable bytes validated by syscall entry; current
/// must name 16 writable kernel bytes and is_set one writable kernel byte.
/// The input and kernel output ranges must not overlap.
#[no_mangle]
pub unsafe extern "sysv64" fn kernel_user_prctl_name_set(
    input: *const u8,
    current: *mut u8,
    is_set: *mut u8,
) -> i64 {
    if input.is_null() || current.is_null() || is_set.is_null() {
        return ERRNO_EFAULT;
    }
    let mut index = 0usize;
    let mut terminated = false;
    while index < TASK_COMM_LEN - 1 {
        // SAFETY: input covers 16 validated bytes; index is bounded to 0..15.
        let mut byte = unsafe { core::ptr::read_unaligned(input.add(index)) };
        if terminated || byte == 0 {
            terminated = true;
            byte = 0;
        }
        // SAFETY: current names a writable 16-byte kernel record.
        unsafe { core::ptr::write_unaligned(current.add(index), byte) };
        index += 1;
    }
    // SAFETY: current and is_set are kernel-owned writable storage.
    unsafe {
        core::ptr::write_unaligned(current.add(TASK_COMM_LEN - 1), 0);
        core::ptr::write_volatile(is_set, 1);
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn get_name_uses_default_until_a_name_is_set() {
        let current = [0xa5u8; TASK_COMM_LEN];
        let mut default = [0u8; TASK_COMM_LEN];
        default[..4].copy_from_slice(b"init");
        let flag = 0u8;
        let mut output = [0u8; TASK_COMM_LEN];
        // SAFETY: all buffers have their documented extents.
        assert_eq!(unsafe {
            kernel_user_prctl_name_get(output.as_mut_ptr(), current.as_ptr(), &flag, default.as_ptr())
        }, 0);
        assert_eq!(output, default);
    }

    #[test]
    fn get_name_uses_the_current_record_after_set() {
        let mut current = [0u8; TASK_COMM_LEN];
        current[..6].copy_from_slice(b"worker");
        let default = [0u8; TASK_COMM_LEN];
        let flag = 1u8;
        let mut output = [0u8; TASK_COMM_LEN];
        // SAFETY: all buffers have their documented extents.
        assert_eq!(unsafe {
            kernel_user_prctl_name_get(output.as_mut_ptr(), current.as_ptr(), &flag, default.as_ptr())
        }, 0);
        assert_eq!(output, current);
    }

    #[test]
    fn set_name_stops_at_nul_and_zero_pads_remaining_bytes() {
        let mut input = [0xa5u8; TASK_COMM_LEN];
        input[..4].copy_from_slice(b"ab\0c");
        let mut current = [0xa5u8; TASK_COMM_LEN];
        let mut flag = 0u8;
        // SAFETY: input, current and flag have the required extents.
        assert_eq!(unsafe {
            kernel_user_prctl_name_set(input.as_ptr(), current.as_mut_ptr(), &mut flag)
        }, 0);
        assert_eq!(current[0], b'a');
        assert_eq!(current[1], b'b');
        assert!(current[2..].iter().all(|byte| *byte == 0));
        assert_eq!(flag, 1);
    }

    #[test]
    fn set_name_truncates_to_fifteen_bytes_and_terminates() {
        let input = *b"abcdefghijklmnop";
        let mut current = [0u8; TASK_COMM_LEN];
        let mut flag = 0u8;
        // SAFETY: input, current and flag have the required extents.
        assert_eq!(unsafe {
            kernel_user_prctl_name_set(input.as_ptr(), current.as_mut_ptr(), &mut flag)
        }, 0);
        assert_eq!(&current[..15], b"abcdefghijklmno");
        assert_eq!(current[15], 0);
        assert_eq!(flag, 1);
    }

    #[test]
    fn exported_helpers_reject_null_pointers() {
        // SAFETY: null pointers are rejected before dereferencing.
        assert_eq!(unsafe {
            kernel_user_prctl_name_get(core::ptr::null_mut(), core::ptr::null(), core::ptr::null(), core::ptr::null())
        }, ERRNO_EFAULT);
        // SAFETY: null pointers are rejected before dereferencing.
        assert_eq!(unsafe {
            kernel_user_prctl_name_set(core::ptr::null(), core::ptr::null_mut(), core::ptr::null_mut())
        }, ERRNO_EFAULT);
    }
}
