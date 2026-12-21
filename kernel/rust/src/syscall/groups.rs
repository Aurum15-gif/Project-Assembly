//! Linux getgroups() copy-out and setgroups() supplementary-group updates.

const GROUPS_CAPACITY: u32 = 32;
const ERRNO_ENOMEM: i64 = -12;
const ERRNO_EFAULT: i64 = -14;
const ERRNO_EINVAL: i64 = -22;

/// Copy the current supplementary group IDs to a validated user buffer.
///
/// # Safety
/// output must point to count writable u32 values validated by syscall entry.
/// groups must point to the kernel's fixed GROUPS_CAPACITY-entry group array.
/// Both pointers may be unaligned; count must not exceed GROUPS_CAPACITY.
#[no_mangle]
pub unsafe extern "sysv64" fn kernel_user_groups_copy(
    output: *mut u32,
    groups: *const u32,
    count: u32,
) -> i64 {
    if count > GROUPS_CAPACITY {
        return ERRNO_EINVAL;
    }
    if count == 0 {
        return 0;
    }
    if output.is_null() || groups.is_null() {
        return ERRNO_EFAULT;
    }

    let mut index = 0u32;
    while index < count {
        // SAFETY: callers provide count readable kernel entries and count
        // writable user entries; syscall entry validates the user extent.
        let value = unsafe { core::ptr::read_unaligned(groups.add(index as usize)) };
        // SAFETY: the matching output element is inside the validated range.
        unsafe { core::ptr::write_unaligned(output.add(index as usize), value) };
        index += 1;
    }
    0
}

/// Validate and atomically replace the supplementary group list.
///
/// Every input GID is checked before the kernel array or count is modified,
/// so a list containing the reserved all-ones GID leaves the old set intact.
///
/// # Safety
/// groups must point to GROUPS_CAPACITY writable u32 entries, group_count to
/// one writable u32, and input (when count is nonzero) to count readable u32
/// values validated by syscall entry. All pointers may be unaligned.
#[no_mangle]
pub unsafe extern "sysv64" fn kernel_user_groups_replace(
    groups: *mut u32,
    group_count: *mut u32,
    input: *const u32,
    count: u32,
) -> i64 {
    if count > GROUPS_CAPACITY {
        return ERRNO_ENOMEM;
    }
    if groups.is_null() || group_count.is_null() || (count != 0 && input.is_null()) {
        return ERRNO_EFAULT;
    }

    let mut index = 0u32;
    while index < count {
        // SAFETY: the syscall entry validated count readable input values.
        let gid = unsafe { core::ptr::read_unaligned(input.add(index as usize)) };
        if gid == u32::MAX {
            return ERRNO_EINVAL;
        }
        index += 1;
    }

    index = 0;
    while index < count {
        // SAFETY: the source entry was validated and the destination index is
        // bounded by GROUPS_CAPACITY. Unaligned accesses preserve x86 behavior.
        let gid = unsafe { core::ptr::read_unaligned(input.add(index as usize)) };
        // SAFETY: the matching destination entry is within the fixed kernel array.
        unsafe { core::ptr::write_unaligned(groups.add(index as usize), gid) };
        index += 1;
    }
    // SAFETY: group_count points to one writable kernel u32.
    unsafe { core::ptr::write_unaligned(group_count, count) };
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn copies_groups_to_an_unaligned_user_buffer() {
        let groups = [10u32, 20, 30, 40];
        let mut storage = [0xa5u8; 13];
        // SAFETY: offset one leaves 12 writable bytes for three group IDs.
        let output = unsafe { storage.as_mut_ptr().add(1).cast::<u32>() };
        // SAFETY: groups has three readable entries and output has three writable entries.
        assert_eq!(unsafe { kernel_user_groups_copy(output, groups.as_ptr(), 3) }, 0);
        assert_eq!(storage[0], 0xa5);
        assert_eq!(u32::from_le_bytes(storage[1..5].try_into().unwrap()), 10);
        assert_eq!(u32::from_le_bytes(storage[5..9].try_into().unwrap()), 20);
        assert_eq!(u32::from_le_bytes(storage[9..13].try_into().unwrap()), 30);
    }

    #[test]
    fn replaces_group_set_and_stores_count_after_copy() {
        let mut groups = [99u32; GROUPS_CAPACITY as usize];
        let mut count = 2u32;
        let input = [10u32, 20, 30];
        // SAFETY: groups/count have their documented extents and input has three entries.
        assert_eq!(unsafe {
            kernel_user_groups_replace(groups.as_mut_ptr(), &mut count, input.as_ptr(), 3)
        }, 0);
        assert_eq!(count, 3);
        assert_eq!(&groups[..3], &input);
        assert_eq!(groups[3], 99);
    }

    #[test]
    fn rejects_reserved_gid_without_mutating_existing_group_state() {
        let mut groups = [7u32; GROUPS_CAPACITY as usize];
        let mut count = 1u32;
        let input = [10u32, u32::MAX];
        // SAFETY: every pointer names the complete range passed to the helper.
        assert_eq!(unsafe {
            kernel_user_groups_replace(groups.as_mut_ptr(), &mut count, input.as_ptr(), 2)
        }, ERRNO_EINVAL);
        assert_eq!(count, 1);
        assert!(groups.iter().all(|gid| *gid == 7));
    }

    #[test]
    fn zero_count_accepts_null_input_and_clears_the_group_count() {
        let mut groups = [1u32; GROUPS_CAPACITY as usize];
        let mut count = 4u32;
        // SAFETY: kernel storage is writable; zero length does not read input.
        assert_eq!(unsafe {
            kernel_user_groups_replace(groups.as_mut_ptr(), &mut count, core::ptr::null(), 0)
        }, 0);
        assert_eq!(count, 0);
        assert_eq!(groups[0], 1);
    }

    #[test]
    fn reports_capacity_and_pointer_errors() {
        let mut groups = [0u32; GROUPS_CAPACITY as usize];
        let mut count = 0u32;
        let input = [1u32];
        // SAFETY: count overflow and null pointers are rejected before dereference.
        assert_eq!(unsafe {
            kernel_user_groups_replace(groups.as_mut_ptr(), &mut count, input.as_ptr(), 33)
        }, ERRNO_ENOMEM);
        // SAFETY: null input with nonzero count is rejected.
        assert_eq!(unsafe {
            kernel_user_groups_replace(groups.as_mut_ptr(), &mut count, core::ptr::null(), 1)
        }, ERRNO_EFAULT);
        // SAFETY: null output is rejected before dereference.
        assert_eq!(unsafe {
            kernel_user_groups_copy(core::ptr::null_mut(), groups.as_ptr(), 1)
        }, ERRNO_EFAULT);
        // SAFETY: zero count permits null pointers.
        assert_eq!(unsafe {
            kernel_user_groups_copy(core::ptr::null_mut(), core::ptr::null(), 0)
        }, 0);
    }
}
