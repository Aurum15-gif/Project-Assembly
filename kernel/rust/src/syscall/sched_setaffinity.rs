//! Linux sched_setaffinity validation and current-CPU mask checking.

pub const CPUMASK_BYTES: u64 = 8;
const INIT_PID: u64 = 1;

const ERRNO_ESRCH: i64 = -3;
const ERRNO_EFAULT: i64 = -14;
const ERRNO_EINVAL: i64 = -22;

/// Validate the request and require the CPU-0 bit in the supplied mask.
///
/// Linux accepts a mask longer than the kernel's native mask and only
/// examines the first CPUMASK_BYTES bytes. The current system has only CPU 0.
///
/// # Safety
/// If the validator returns true, the first min(length, CPUMASK_BYTES)
/// bytes at mask must be readable for the duration of this call.
unsafe fn sched_setaffinity_with_validator<F>(
    pid: u64,
    length: u64,
    mask: u64,
    mut is_readable: F,
) -> i64
where
    F: FnMut(u64, u64) -> bool,
{
    if pid != 0 && pid != INIT_PID {
        return ERRNO_ESRCH;
    }
    if length == 0 {
        return ERRNO_EINVAL;
    }

    let read_length = length.min(CPUMASK_BYTES);
    if !is_readable(mask, read_length) {
        return ERRNO_EFAULT;
    }

    // SAFETY: the validator accepted the first byte of the mask, and this
    // byte is sufficient to determine whether the current CPU 0 is selected.
    let first = unsafe { core::ptr::read_volatile(mask as *const u8) };
    if first & 1 == 0 {
        return ERRNO_EINVAL;
    }
    0
}

extern "sysv64" {
    fn kernel_user_range_readable(address: u64, length: u64) -> u32;
}

#[no_mangle]
pub extern "sysv64" fn kernel_user_sched_setaffinity(
    pid: u64,
    length: u64,
    mask: u64,
) -> i64 {
    // SAFETY: the existing kernel validator proves the exact prefix used by
    // the helper is readable before it fetches the CPU-0 bit.
    unsafe {
        sched_setaffinity_with_validator(pid, length, mask, |address, size| {
            // SAFETY: kernel_user_range_readable validates user virtual ranges.
            kernel_user_range_readable(address, size) != 0
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_current_task_pid_values_and_cpu_zero_mask() {
        for pid in [0, INIT_PID] {
            let mask = [1u8];
            let address = mask.as_ptr() as u64;
            // SAFETY: the local byte is readable for the full one-byte prefix.
            let result = unsafe {
                sched_setaffinity_with_validator(pid, 1, address, |_, length| length == 1)
            };
            assert_eq!(result, 0);
        }
    }

    #[test]
    fn rejects_other_pids_before_length_or_mask_validation() {
        let mut calls = 0;
        for pid in [2, u64::MAX] {
            // SAFETY: invalid PID exits before the mask pointer is examined.
            let result = unsafe {
                sched_setaffinity_with_validator(pid, 0, 0, |_, _| {
                    calls += 1;
                    false
                })
            };
            assert_eq!(result, ERRNO_ESRCH);
        }
        assert_eq!(calls, 0);
    }

    #[test]
    fn rejects_zero_length_before_mask_validation() {
        let mut calls = 0;
        // SAFETY: zero length returns before the pointer is examined.
        let result = unsafe {
            sched_setaffinity_with_validator(0, 0, 0, |_, _| {
                calls += 1;
                false
            })
        };
        assert_eq!(result, ERRNO_EINVAL);
        assert_eq!(calls, 0);
    }

    #[test]
    fn only_the_first_eight_bytes_are_checked_and_cpu_zero_must_be_set() {
        let mask = [1u8, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff];
        let address = mask.as_ptr() as u64;
        let mut checked = 0;
        // SAFETY: the local array covers the requested prefix.
        let accepted = unsafe {
            sched_setaffinity_with_validator(0, 9, address, |p, length| {
                checked += 1;
                p == address && length == CPUMASK_BYTES
            })
        };
        assert_eq!(accepted, 0);
        assert_eq!(checked, 1);

        let no_cpu_zero = [2u8];
        let address = no_cpu_zero.as_ptr() as u64;
        // SAFETY: the local byte is readable for the one-byte prefix.
        let rejected = unsafe {
            sched_setaffinity_with_validator(1, 1, address, |_, _| true)
        };
        assert_eq!(rejected, ERRNO_EINVAL);
    }

    #[test]
    fn invalid_mask_range_returns_efault() {
        // SAFETY: the closure rejects the provided range before any read.
        let result = unsafe {
            sched_setaffinity_with_validator(0, 8, 0, |_, _| false)
        };
        assert_eq!(result, ERRNO_EFAULT);
    }
}
