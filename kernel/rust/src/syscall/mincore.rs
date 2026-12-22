//! Linux mincore resident-vector reporting for the non-paging memory model.

use super::memory_control::{page_range, PAGE_MASK, PAGE_SIZE};

const ERRNO_EFAULT: i64 = -14;
const ERRNO_ENOMEM: i64 = -12;
const ERRNO_EINVAL: i64 = -22;

extern "sysv64" {
    #[cfg(not(target_os = "none"))]
    fn kernel_user_range_readable(address: u64, length: u64) -> u32;
    fn kernel_user_range_writable(address: u64, length: u64) -> u32;
}

/// Validate the range and fill one resident byte for every covered page.
///
/// # Safety
/// The validators must prove the requested user ranges are readable/writable
/// for the duration of this call. A successful vector check covers all
/// ceil(length / PAGE_SIZE) bytes written below.
unsafe fn mincore_with_validators<F, G, H>(
    address: u64,
    length: u64,
    vector: u64,
    mut is_writable: F,
    mut is_mapped: G,
    mut is_present: H,
) -> i64
where
    F: FnMut(u64, u64) -> bool,
    G: FnMut(u64, u64) -> bool,
    H: FnMut(u64) -> bool,
{
    if address & PAGE_MASK != 0 {
        return ERRNO_EINVAL;
    }

    let Some((_, rounded_length)) = page_range(address, length) else {
        return ERRNO_ENOMEM;
    };
    if rounded_length == 0 {
        return 0;
    }

    let vector_length = rounded_length / PAGE_SIZE;
    if !is_writable(vector, vector_length) {
        return ERRNO_EFAULT;
    }
    if !is_mapped(address, rounded_length) {
        return ERRNO_ENOMEM;
    }

    for index in 0..vector_length {
        let present = is_present(address + index * PAGE_SIZE);
        // SAFETY: the validator accepted the complete vector above.
        unsafe { ((vector + index) as *mut u8).write(present.into()) };
    }
    0
}

/// Linux mincore(addr, length, vector) implementation.
#[no_mangle]
pub extern "sysv64" fn kernel_user_mincore(address: u64, length: u64, vector: u64) -> i64 {
    let writable = |pointer, size| {
        // SAFETY: the process load plan is stable throughout the syscall.
        unsafe { kernel_user_range_writable(pointer, size) != 0 }
    };
    #[cfg(target_os = "none")]
    use crate::mm::user_memory::kernel::{is_mapped, is_present};
    // Host tests have no page tables.
    #[cfg(not(target_os = "none"))]
    let (is_mapped, is_present) = (
        // SAFETY: the test's function only looks at the numbers.
        |pointer, size| unsafe { kernel_user_range_readable(pointer, size) != 0 },
        |_| true,
    );
    // SAFETY: the kernel range checkers validate the complete user ranges.
    unsafe { mincore_with_validators(address, length, vector, writable, is_mapped, is_present) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_unaligned_address_before_range_validation() {
        let calls = core::cell::Cell::new(0);
        let reject = |_, _| {
            calls.set(calls.get() + 1);
            false
        };
        // SAFETY: both validators reject every range, preventing any write.
        let result = unsafe { mincore_with_validators(0x400001, 1, 0, reject, reject, |_| true) };
        assert_eq!(result, ERRNO_EINVAL);
        assert_eq!(calls.get(), 0);
    }

    #[test]
    fn zero_length_succeeds_without_touching_the_vector() {
        let calls = core::cell::Cell::new(0);
        let reject = |_, _| {
            calls.set(calls.get() + 1);
            false
        };
        // SAFETY: both validators reject every range, preventing any write.
        let result = unsafe { mincore_with_validators(0x400000, 0, 0, reject, reject, |_| true) };
        assert_eq!(result, 0);
        assert_eq!(calls.get(), 0);
    }

    #[test]
    fn rounds_length_and_tells_which_covered_pages_are_present() {
        let mut vector = [0xa5u8; 4];
        let pointer = vector.as_mut_ptr() as u64;
        let mut writable_calls = 0;
        let mut readable_calls = 0;
        // SAFETY: the vector has enough writable bytes for the three covered pages.
        let result = unsafe {
            mincore_with_validators(
                0x400000,
                0x2001,
                pointer,
                |address, length| {
                    writable_calls += 1;
                    address == pointer && length == 3
                },
                |address, length| {
                    readable_calls += 1;
                    address == 0x400000 && length == 0x3000
                },
                |page| page != 0x401000,
            )
        };
        assert_eq!(result, 0);
        assert_eq!(writable_calls, 1);
        assert_eq!(readable_calls, 1);
        assert_eq!(vector, [1, 0, 1, 0xa5]);
    }

    #[test]
    fn vector_writability_is_checked_before_source_readability() {
        let mut vector = [0xa5u8; 1];
        let pointer = vector.as_mut_ptr() as u64;
        let mut readable_calls = 0;
        // SAFETY: the output validator rejects before the source range is checked.
        let result = unsafe {
            mincore_with_validators(0x400000, PAGE_SIZE, pointer, |_, _| false, |_, _| {
                readable_calls += 1;
                true
            }, |_| true)
        };
        assert_eq!(result, ERRNO_EFAULT);
        assert_eq!(readable_calls, 0);
        assert_eq!(vector, [0xa5]);

        // SAFETY: this time the vector is valid but the source mapping is not.
        let result = unsafe {
            mincore_with_validators(0x400000, PAGE_SIZE, pointer, |_, _| true, |_, _| false, |_| true)
        };
        assert_eq!(result, ERRNO_ENOMEM);
        assert_eq!(vector, [0xa5]);
    }

    #[test]
    fn address_and_page_rounding_overflow_return_enomem() {
        let mut calls = 0;
        // SAFETY: arithmetic overflows before the vector or source range is accessed.
        let sum_overflow = unsafe {
            mincore_with_validators(0x1000, u64::MAX, 0, |_, _| {
                calls += 1;
                false
            }, |_, _| false, |_| true)
        };
        assert_eq!(sum_overflow, ERRNO_ENOMEM);

        // SAFETY: address + length is u64::MAX; adding PAGE_MASK overflows.
        let rounding_overflow = unsafe {
            mincore_with_validators(0x1000, u64::MAX - 0x1000, 0, |_, _| {
                calls += 1;
                false
            }, |_, _| false, |_| true)
        };
        assert_eq!(rounding_overflow, ERRNO_ENOMEM);
        assert_eq!(calls, 0);
    }
}
