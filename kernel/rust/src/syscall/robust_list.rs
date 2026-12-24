//! Linux set_robust_list/get_robust_list support for the single task.

pub const ROBUST_LIST_HEAD_SIZE: u64 = 24;
const POINTER_SIZE: u64 = 8;

const ERRNO_EFAULT: i64 = -14;
const ERRNO_EINVAL: i64 = -22;
const ERRNO_ESRCH: i64 = -3;

use crate::elf64::plan_query::kernel_user_range_writable;

/// The registered robust-futex list head for the current task.
#[allow(non_upper_case_globals)]
#[cfg_attr(target_os = "none", link_section = ".bss.thread_state")]
static mut KERNEL_USER_ROBUST_LIST_HEAD: u64 = 0;

#[inline]
fn valid_head_size(size: u64) -> bool {
    size == ROBUST_LIST_HEAD_SIZE
}

/// Record the robust-futex list head after checking its ABI size.
///
/// The user address is retained without dereferencing it, as in the previous
/// syscall path. `process::threads` reads the list when the thread ends.
pub extern "sysv64" fn kernel_user_set_robust_list(head: u64, size: u64) -> i64 {
    if !valid_head_size(size) {
        return ERRNO_EINVAL;
    }
    // SAFETY: this is the current task's kernel-owned registration word.
    unsafe {
        core::ptr::write_volatile(
            core::ptr::addr_of_mut!(KERNEL_USER_ROBUST_LIST_HEAD),
            head,
        );
    }
    0
}

/// Marks a list whose words have 32 bits.
#[cfg(target_os = "none")]
const NARROW: u64 = 1 << 63;

/// The same for a 32-bit program.
#[cfg(target_os = "none")]
pub(super) fn set_narrow(head: u64, size: u64) -> Result<i64, i64> {
    if size != u64::from(super::i386::NARROW_LIST_HEAD) {
        return Err(ERRNO_EINVAL);
    }
    let mark = if head == 0 { 0 } else { NARROW };
    Ok(kernel_user_set_robust_list(head | mark, ROBUST_LIST_HEAD_SIZE))
}

/// Validate the PID and both output words, then write the registered head and
/// the fixed robust_list_head ABI size.
///
/// # Safety
/// Each output range accepted by is_writable must remain writable for the
/// duration of both writes. The output addresses may be unaligned.
unsafe fn get_robust_list_with_validator<F>(
    pid: u32,
    head_output: u64,
    size_output: u64,
    current_head: u64,
    mut is_writable: F,
) -> i64
where
    F: FnMut(u64, u64) -> bool,
{
    if pid > 1 {
        return ERRNO_ESRCH;
    }
    if !is_writable(size_output, POINTER_SIZE) {
        return ERRNO_EFAULT;
    }
    if !is_writable(head_output, POINTER_SIZE) {
        return ERRNO_EFAULT;
    }

    // SAFETY: both complete eight-byte ranges were validated before either
    // write. These unaligned stores preserve the original x86 behavior.
    unsafe {
        core::ptr::write_unaligned(size_output as *mut u64, ROBUST_LIST_HEAD_SIZE);
        core::ptr::write_unaligned(head_output as *mut u64, current_head);
    }
    0
}

/// The registered list, for a thread that ends, and whether its words have 32 bits.
#[cfg(target_os = "none")]
pub(crate) fn take_head() -> (u64, bool) {
    // SAFETY: the running thread's own word.
    let head = unsafe { core::ptr::replace(core::ptr::addr_of_mut!(KERNEL_USER_ROBUST_LIST_HEAD), 0) };
    (head & !NARROW, head & NARROW != 0)
}

/// Return the current task's robust-list head and ABI size.
pub extern "sysv64" fn kernel_user_get_robust_list(
    pid: u32,
    head_output: u64,
    size_output: u64,
) -> i64 {
    if pid > 1 {
        return ERRNO_ESRCH;
    }
    // SAFETY: this reads the kernel-owned current-task state word.
    let current_head = unsafe {
        core::ptr::read_volatile(core::ptr::addr_of!(KERNEL_USER_ROBUST_LIST_HEAD))
    };
    // SAFETY: kernel_user_range_writable validates each complete user word.
    unsafe {
        get_robust_list_with_validator(
            pid,
            head_output,
            size_output,
            current_head,
            |address, length| {
                // SAFETY: kernel range checker verifies this requested range.
                kernel_user_range_writable(address, length) != 0
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn set_robust_list_accepts_only_the_abi_head_size() {
        assert!(valid_head_size(ROBUST_LIST_HEAD_SIZE));
        for size in [0, 23, 25, 1u64 << 32, u64::MAX] {
            assert!(!valid_head_size(size));
        }
    }

    #[test]
    fn set_robust_list_stores_full_head_and_returns_success() {
        for head in [0, 0x1234_5678_9abc_def0, u64::MAX] {
            assert_eq!(kernel_user_set_robust_list(head, ROBUST_LIST_HEAD_SIZE), 0);
            // SAFETY: test reads the kernel-owned word after the write.
            let stored = unsafe {
                core::ptr::read_volatile(core::ptr::addr_of!(KERNEL_USER_ROBUST_LIST_HEAD))
            };
            assert_eq!(stored, head);
        }
    }

    #[test]
    fn get_rejects_noncurrent_pid_before_output_checks() {
        let mut calls = 0;
        // SAFETY: invalid PIDs return without touching output addresses.
        let result = unsafe {
            get_robust_list_with_validator(2, 0, 0, 0x1234, |_, _| {
                calls += 1;
                false
            })
        };
        assert_eq!(result, ERRNO_ESRCH);
        assert_eq!(calls, 0);
    }

    #[test]
    fn size_pointer_is_validated_before_head_pointer() {
        let mut calls = 0;
        // SAFETY: the first output fails validation, preventing any write.
        let result = unsafe {
            get_robust_list_with_validator(1, 0x2000, 0x1000, 0x1234, |address, length| {
                calls += 1;
                assert_eq!(address, 0x1000);
                assert_eq!(length, POINTER_SIZE);
                false
            })
        };
        assert_eq!(result, ERRNO_EFAULT);
        assert_eq!(calls, 1);
    }

    #[test]
    fn rejects_head_pointer_before_writing_either_output_word() {
        let mut head_bytes = [0xA5u8; 10];
        let mut size_bytes = [0x5Au8; 10];
        let head_output = head_bytes.as_mut_ptr().wrapping_add(1) as u64;
        let size_output = size_bytes.as_mut_ptr().wrapping_add(1) as u64;
        let mut calls = 0;
        // SAFETY: the second validator response rejects the head range.
        let result = unsafe {
            get_robust_list_with_validator(
                1,
                head_output,
                size_output,
                0x1234_5678_9abc_def0,
                |_, _| {
                    calls += 1;
                    calls == 1
                },
            )
        };
        assert_eq!(result, ERRNO_EFAULT);
        assert_eq!(calls, 2);
        assert_eq!(head_bytes, [0xA5; 10]);
        assert_eq!(size_bytes, [0x5A; 10]);
    }

    #[test]
    fn writes_both_unaligned_output_words_after_validation() {
        let mut head_bytes = [0xA5u8; 10];
        let mut size_bytes = [0x5Au8; 10];
        let head_output = head_bytes.as_mut_ptr().wrapping_add(1) as u64;
        let size_output = size_bytes.as_mut_ptr().wrapping_add(1) as u64;
        let mut calls = 0;
        // SAFETY: both unaligned output words reside in live local buffers.
        let result = unsafe {
            get_robust_list_with_validator(
                1,
                head_output,
                size_output,
                0x1234_5678_9abc_def0,
                |_, length| {
                    calls += 1;
                    assert_eq!(length, POINTER_SIZE);
                    true
                },
            )
        };
        assert_eq!(result, 0);
        assert_eq!(calls, 2);
        assert_eq!(head_bytes[0], 0xA5);
        assert_eq!(head_bytes[9], 0xA5);
        assert_eq!(size_bytes[0], 0x5A);
        assert_eq!(size_bytes[9], 0x5A);
        assert_eq!(
            u64::from_ne_bytes(head_bytes[1..9].try_into().unwrap()),
            0x1234_5678_9abc_def0
        );
        assert_eq!(
            u64::from_ne_bytes(size_bytes[1..9].try_into().unwrap()),
            ROBUST_LIST_HEAD_SIZE
        );
    }
}
