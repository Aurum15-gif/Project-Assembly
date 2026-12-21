//! Linux getgroups() copy-out and setgroups() supplementary-group updates.

use super::plan_query::{kernel_user_range_readable, kernel_user_range_writable};
use super::IrqFrame;

const CAP_SETGID: u64 = 1 << 6;
const NGROUPS_MAX: u32 = 65536;
const ERRNO_EPERM: i64 = -1;
const GROUPS_CAPACITY: u32 = 32;
const ERRNO_ENOMEM: i64 = -12;
const ERRNO_EFAULT: i64 = -14;
const ERRNO_EINVAL: i64 = -22;

#[cfg(not(test))]
extern "C" {
    static mut kernel_user_groups: [u32; GROUPS_CAPACITY as usize];
    static mut kernel_user_group_count: u32;
}

#[cfg(test)]
static mut kernel_user_groups: [u32; GROUPS_CAPACITY as usize] = [0; GROUPS_CAPACITY as usize];
#[cfg(test)]
static mut kernel_user_group_count: u32 = 0;

#[cfg(target_os = "none")]
macro_rules! group_global_pointer {
    ($symbol:ident) => {{
        let address: u64;
        // SAFETY: RIP-relative LEA obtains the NASM-owned group storage address
        // without introducing a GOT relocation into the flat kernel image.
        unsafe {
            core::arch::asm!(
                "lea {}, [rip + {}]",
                out(reg) address,
                sym $symbol,
                options(nomem, nostack, preserves_flags)
            );
        }
        address
    }};
}

#[cfg(target_os = "none")]
#[inline]
fn group_array_pointer() -> *const u32 {
    group_global_pointer!(kernel_user_groups) as *const u32
}

#[cfg(not(target_os = "none"))]
#[inline]
fn group_array_pointer() -> *const u32 {
    unsafe { core::ptr::addr_of!(kernel_user_groups).cast::<u32>() }
}

#[cfg(target_os = "none")]
#[inline]
fn group_count_pointer() -> *const u32 {
    group_global_pointer!(kernel_user_group_count) as *const u32
}

#[cfg(not(target_os = "none"))]
#[inline]
fn group_count_pointer() -> *const u32 {
    unsafe { core::ptr::addr_of!(kernel_user_group_count) }
}

/// Route getgroups through the Rust reader using the current task's list.
pub fn read_from_frame(frame: &IrqFrame) -> i64 {
    // SAFETY: the group count and fixed array are kernel-owned. The existing
    // reader validates the complete user output range before copying any IDs.
    unsafe {
        kernel_user_getgroups(
            frame,
            group_array_pointer(),
            core::ptr::read_volatile(group_count_pointer()),
        )
    }
}

#[cfg(target_os = "none")]
#[inline]
fn group_array_mut_pointer() -> *mut u32 {
    group_global_pointer!(kernel_user_groups) as *mut u32
}

#[cfg(not(target_os = "none"))]
#[inline]
fn group_array_mut_pointer() -> *mut u32 {
    core::ptr::addr_of_mut!(kernel_user_groups).cast::<u32>()
}

#[cfg(target_os = "none")]
#[inline]
fn group_count_mut_pointer() -> *mut u32 {
    group_global_pointer!(kernel_user_group_count) as *mut u32
}

#[cfg(not(target_os = "none"))]
#[inline]
fn group_count_mut_pointer() -> *mut u32 {
    core::ptr::addr_of_mut!(kernel_user_group_count)
}

#[cfg(not(test))]
#[repr(C)]
#[derive(Clone, Copy)]
struct CapabilityRegisters {
    effective: u64,
    permitted: u64,
}

#[cfg(not(test))]
extern "sysv64" {
    fn kernel_user_caps_load() -> CapabilityRegisters;
}

/// Exercise the real setgroups validation transaction with an explicit
/// effective capability set. Used by the syscall adapter and unit tests.
fn setgroups_with_state(
    frame: &IrqFrame,
    groups: &mut [u32; GROUPS_CAPACITY as usize],
    group_count: &mut u32,
    effective: u64,
) -> i64 {
    // SAFETY: the arrays are the caller's live fixed-capacity kernel group
    // storage; the syscall helper validates user input before mutating either.
    unsafe { kernel_user_setgroups(frame, groups.as_mut_ptr(), group_count, effective) }
}

/// Route setgroups through Rust using the current task's group storage and
/// effective capability set.
#[cfg(not(test))]
pub fn set_from_frame(frame: &IrqFrame) -> i64 {
    // SAFETY: kernel_user_caps_load reads only the current capability snapshot.
    let capabilities = unsafe { kernel_user_caps_load() };
    // SAFETY: the pointers refer to the complete, disjoint kernel-owned
    // supplementary-group array and count word.
    unsafe {
        setgroups_with_state(
            frame,
            &mut *group_array_mut_pointer().cast::<[u32; GROUPS_CAPACITY as usize]>(),
            &mut *group_count_mut_pointer(),
            capabilities.effective,
        )
    }
}

/// A size of zero asks only for the count, independent of the pointer.
///
/// # Safety
/// The group array must contain count initialized IDs from the current task.
#[no_mangle]
pub unsafe extern "sysv64" fn kernel_user_getgroups(
    frame: &IrqFrame,
    groups: *const u32,
    count: u32,
) -> i64 {
    let size = frame.rdi as i32;
    if size < 0 || count > GROUPS_CAPACITY || (size != 0 && (size as u32) < count) {
        return ERRNO_EINVAL;
    }
    if size == 0 || count == 0 {
        return i64::from(count);
    }
    if kernel_user_range_writable(frame.rsi, u64::from(count) * 4) == 0 {
        return ERRNO_EFAULT;
    }
    // SAFETY: the kernel array is live and the complete output was validated.
    let result = unsafe { kernel_user_groups_copy(frame.rsi as *mut u32, groups, count) };
    if result == 0 { i64::from(count) } else { result }
}

/// Reject a count outside the Linux ABI before checking privilege. The
/// smaller per-task storage limit is checked only for privileged callers.
///
/// # Safety
/// The caller supplies the task's exclusive group array and count word.
#[no_mangle]
pub unsafe extern "sysv64" fn kernel_user_setgroups(
    frame: &IrqFrame,
    groups: *mut u32,
    group_count: *mut u32,
    effective: u64,
) -> i64 {
    let count = frame.rdi as u32;
    if count > NGROUPS_MAX {
        return ERRNO_EINVAL;
    }
    if effective & CAP_SETGID == 0 {
        return ERRNO_EPERM;
    }
    if count > GROUPS_CAPACITY {
        return ERRNO_ENOMEM;
    }
    if count != 0 && kernel_user_range_readable(frame.rsi, u64::from(count) * 4) == 0 {
        return ERRNO_EFAULT;
    }
    // SAFETY: the two kernel objects are exclusive and nonempty input spans
    // exactly count readable user IDs. The helper checks each ID before commit.
    unsafe { kernel_user_groups_replace(groups, group_count, frame.rsi as *const u32, count) }
}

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
    fn dispatcher_adapter_returns_the_current_count_for_a_size_zero_query() {
        // SAFETY: the test owns the private host group-count word.
        unsafe { core::ptr::write_volatile(group_count_pointer() as *mut u32, 0) };
        let mut frame = IrqFrame::default();
        frame.rdi = 0;
        frame.rsi = 0;
        assert_eq!(read_from_frame(&frame), 0);
    }


    #[test]
    fn setgroups_preserves_linux_count_privilege_and_storage_error_order() {
        let mut groups = [7u32; GROUPS_CAPACITY as usize];
        let mut count = 2u32;
        let mut frame = IrqFrame::default();

        frame.rdi = u64::from(NGROUPS_MAX) + 1;
        assert_eq!(
            setgroups_with_state(&frame, &mut groups, &mut count, 0),
            ERRNO_EINVAL
        );
        frame.rdi = 1;
        assert_eq!(
            setgroups_with_state(&frame, &mut groups, &mut count, 0),
            ERRNO_EPERM
        );
        frame.rdi = u64::from(GROUPS_CAPACITY + 1);
        assert_eq!(
            setgroups_with_state(&frame, &mut groups, &mut count, CAP_SETGID),
            ERRNO_ENOMEM
        );
        assert_eq!(count, 2);
        assert!(groups.iter().all(|gid| *gid == 7));

        frame.rdi = 0;
        assert_eq!(
            setgroups_with_state(&frame, &mut groups, &mut count, CAP_SETGID),
            0
        );
        assert_eq!(count, 0);
        assert!(groups.iter().all(|gid| *gid == 7));
    }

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
