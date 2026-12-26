//! Linux getcpu output handling and writable user-range checks.

const ERRNO_EFAULT: i64 = -14;

use crate::elf64::plan_query::kernel_user_range_writable;

/// The number of the processor that makes the system call.
pub fn processor() -> u32 {
    #[cfg(target_os = "none")]
    return crate::process::processors::kernel::current() as u32;
    #[cfg(not(target_os = "none"))]
    0
}

/// Check and write the non-NULL CPU and NUMA-node output pointers in order.
///
/// This helper preserves the existing behavior: CPU is written before the
/// node pointer is validated, so a bad node pointer can follow a successful
/// CPU write. There is one NUMA node.
/// # Safety
/// If the validator returns true, the selected four-byte address must be
/// writable in the current address space for the duration of the write.
unsafe fn getcpu_with_validator<F>(cpu: u64, node: u64, mut is_writable: F) -> i64
where
    F: FnMut(u64, u64) -> bool,
{
    if cpu != 0 {
        if !is_writable(cpu, 4) {
            return ERRNO_EFAULT;
        }
        // SAFETY: the caller-provided validator confirmed this four-byte user
        // range is mapped writable in the current process address space.
        unsafe { core::ptr::write_unaligned(cpu as *mut u32, processor()) };
    }

    if node != 0 {
        if !is_writable(node, 4) {
            return ERRNO_EFAULT;
        }
        // SAFETY: the caller-provided validator confirmed this four-byte user
        // range is mapped writable in the current process address space.
        unsafe { core::ptr::write_unaligned(node as *mut u32, 0) };
    }

    0
}

/// Implement getcpu(cpu, node); the tcache argument is intentionally ignored.
pub extern "sysv64" fn kernel_user_getcpu(cpu: u64, node: u64) -> i64 {
    // SAFETY: the validator checks each complete user range in the active
    // process address space before getcpu_with_validator writes to it.
    unsafe {
        getcpu_with_validator(cpu, node, |address, length| {
            // SAFETY: kernel_user_range_writable validates user virtual ranges.
            kernel_user_range_writable(address, length) != 0
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn null_outputs_need_no_user_range_validation() {
        let mut calls = 0;
        // SAFETY: both addresses are null, so no write is attempted.
        unsafe {
            assert_eq!(
                getcpu_with_validator(0, 0, |_, _| {
                    calls += 1;
                    false
                }),
                0
            );
        }
        assert_eq!(calls, 0);
    }

    #[test]
    fn writes_cpu_and_node_zero_after_validating_each_pointer() {
        let mut cpu = 7u32;
        let mut node = 9u32;
        let cpu_address = &mut cpu as *mut u32 as u64;
        let node_address = &mut node as *mut u32 as u64;
        let mut seen = 0;
        // SAFETY: the test validator accepts only these live local words.
        unsafe {
            assert_eq!(
                getcpu_with_validator(cpu_address, node_address, |address, length| {
                    assert_eq!(length, 4);
                    assert!(address == cpu_address || address == node_address);
                    seen += 1;
                    true
                }),
                0
            );
        }
        assert_eq!(seen, 2);
        assert_eq!(cpu, 0);
        assert_eq!(node, 0);
    }

    #[test]
    fn invalid_cpu_pointer_fails_before_writing_or_checking_node() {
        let mut cpu = 7u32;
        let mut node = 9u32;
        let cpu_address = &mut cpu as *mut u32 as u64;
        let node_address = &mut node as *mut u32 as u64;
        let mut calls = 0;
        // SAFETY: the validator rejects the addresses before any write.
        unsafe {
            assert_eq!(
                getcpu_with_validator(cpu_address, node_address, |_, _| {
                    calls += 1;
                    false
                }),
                ERRNO_EFAULT
            );
        }
        assert_eq!(calls, 1);
        assert_eq!(cpu, 7);
        assert_eq!(node, 9);
    }

    #[test]
    fn accepts_unaligned_output_addresses() {
        let mut bytes = [0x5au8; 8];
        let address = bytes.as_mut_ptr().wrapping_add(1) as u64;
        assert_eq!(
            // SAFETY: the local byte buffer covers the four-byte unaligned output.
            unsafe { getcpu_with_validator(address, 0, |_, length| length == 4) },
            0
        );
        assert_eq!(&bytes[1..5], &[0, 0, 0, 0]);
        assert_eq!(bytes[0], 0x5a);
        assert_eq!(bytes[5], 0x5a);
    }

    #[test]
    fn invalid_node_pointer_keeps_the_prior_cpu_write() {
        let mut cpu = 7u32;
        let mut node = 9u32;
        let cpu_address = &mut cpu as *mut u32 as u64;
        let node_address = &mut node as *mut u32 as u64;
        assert_eq!(
            // SAFETY: the callback accepts only the live local CPU word.
            unsafe {
                getcpu_with_validator(cpu_address, node_address, |address, _| {
                    address == cpu_address
                })
            },
            ERRNO_EFAULT
        );
        assert_eq!(cpu, 0);
        assert_eq!(node, 9);
    }
}
