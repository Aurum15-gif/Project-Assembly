//! Linux sched_getaffinity validation and current-CPU mask output.

pub const CPUMASK_BYTES: u64 = 8;
const INIT_PID: u64 = 1;

const ERRNO_ESRCH: i64 = -3;
const ERRNO_EFAULT: i64 = -14;
const ERRNO_EINVAL: i64 = -22;

/// Validate the request and write a CPU-0-only mask.
///
/// # Safety
/// If the validator returns true, the eight-byte range at mask must remain
/// writable in the current address space for the duration of the write.
unsafe fn sched_getaffinity_with_validator<F>(
    pid: u64,
    length: u64,
    mask: u64,
    mut is_writable: F,
) -> i64
where
    F: FnMut(u64, u64) -> bool,
{
    if pid != 0 && pid != INIT_PID {
        return ERRNO_ESRCH;
    }
    if length < CPUMASK_BYTES || length & (CPUMASK_BYTES - 1) != 0 {
        return ERRNO_EINVAL;
    }
    if !is_writable(mask, CPUMASK_BYTES) {
        return ERRNO_EFAULT;
    }

    // SAFETY: the validator accepted the complete eight-byte range; unaligned
    // stores are required to preserve the x86 syscall's unaligned-pointer behavior.
    unsafe { core::ptr::write_unaligned(mask as *mut u64, 1) };
    CPUMASK_BYTES as i64
}

extern "sysv64" {
    fn kernel_user_range_writable(address: u64, length: u64) -> u32;
}

#[no_mangle]
pub extern "sysv64" fn kernel_user_sched_getaffinity(
    pid: u64,
    length: u64,
    mask: u64,
) -> i64 {
    // SAFETY: the existing kernel validator checks the complete user mask
    // range before the helper writes to it.
    unsafe {
        sched_getaffinity_with_validator(pid, length, mask, |address, size| {
            // SAFETY: kernel_user_range_writable validates user virtual ranges.
            kernel_user_range_writable(address, size) != 0
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_only_current_task_pid_values() {
        let mut calls = 0;
        for pid in [0, INIT_PID] {
            // SAFETY: the validator rejects the null mask after PID validation.
            assert_eq!(
                unsafe {
                    sched_getaffinity_with_validator(pid, CPUMASK_BYTES, 0, |_, _| {
                        calls += 1;
                        false
                    })
                },
                ERRNO_EFAULT
            );
        }
        for pid in [2, u64::MAX, 42] {
            // SAFETY: invalid PID exits before any output pointer access.
            assert_eq!(
                unsafe {
                    sched_getaffinity_with_validator(pid, CPUMASK_BYTES, 0, |_, _| {
                        calls += 1;
                        true
                    })
                },
                ERRNO_ESRCH
            );
        }
        assert_eq!(calls, 2);
    }

    #[test]
    fn validates_mask_length_before_output_pointer() {
        for length in [0, 7, 9, 15] {
            // SAFETY: short or misaligned lengths return before the pointer check.
            assert_eq!(
                unsafe {
                    sched_getaffinity_with_validator(0, length, 0, |_, _| false)
                },
                ERRNO_EINVAL
            );
        }
    }

    #[test]
    fn writes_cpu_zero_bit_to_the_entire_unaligned_output_word() {
        let mut bytes = [0x5au8; 10];
        let mask = bytes.as_mut_ptr().wrapping_add(1) as u64;
        // SAFETY: the test buffer covers the complete unaligned output word.
        let result = unsafe {
            sched_getaffinity_with_validator(1, 16, mask, |address, length| {
                address == mask && length == CPUMASK_BYTES
            })
        };
        assert_eq!(result, CPUMASK_BYTES as i64);
        assert_eq!(bytes[0], 0x5a);
        assert_eq!(&bytes[1..9], &[1, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(bytes[9], 0x5a);
    }

    #[test]
    fn invalid_output_range_returns_efault_without_writing() {
        let mut bytes = [0x5au8; 8];
        let mask = bytes.as_mut_ptr() as u64;
        // SAFETY: the validator rejects the supplied buffer before writing.
        let result = unsafe {
            sched_getaffinity_with_validator(0, 8, mask, |_, _| false)
        };
        assert_eq!(result, ERRNO_EFAULT);
        assert_eq!(bytes, [0x5a; 8]);
    }
}
