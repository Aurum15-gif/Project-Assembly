//! Current-task set_tid_address state.

/// User address to clear when the task exits after thread support is added.
///
/// A zero-initialized BSS value means no clear-child-TID address is registered.
#[allow(non_upper_case_globals)]
#[cfg_attr(target_os = "none", link_section = ".bss.process_state")]
static mut KERNEL_USER_CLEAR_CHILD_TID: u64 = 0;

/// Store the clear-child-TID address and return the current task's TID.
///
/// The address is intentionally not dereferenced or validated here. Linux
/// defers the write until task exit, when the kernel will validate it.
#[no_mangle]
pub extern "sysv64" fn kernel_user_set_tid_address(address: u64) -> u64 {
    // SAFETY: this is the single current task's kernel-owned registration word.
    unsafe {
        core::ptr::write_volatile(
            core::ptr::addr_of_mut!(KERNEL_USER_CLEAR_CHILD_TID),
            address,
        );
    }
    super::task_identity::own_pid()
}

/// Exchange the registered address, which a new process starts with.
#[cfg(target_os = "none")]
pub(crate) fn replace(address: u64) -> u64 {
    // SAFETY: as above.
    unsafe { core::ptr::replace(core::ptr::addr_of_mut!(KERNEL_USER_CLEAR_CHILD_TID), address) }
}

/// Host-harness inspection of the current task's registered clear-child-TID address.
#[cfg(not(target_os = "none"))]
#[no_mangle]
pub extern "sysv64" fn kernel_user_clear_child_tid_value() -> u64 {
    // SAFETY: the host test reads the current task's kernel-owned registration word.
    unsafe { core::ptr::read_volatile(core::ptr::addr_of!(KERNEL_USER_CLEAR_CHILD_TID)) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stores_the_complete_address_and_returns_the_current_tid() {
        for address in [0, 0x1234_5678_9abc_def0, u64::MAX] {
            assert_eq!(kernel_user_set_tid_address(address), 1);
            // SAFETY: the test reads the kernel-owned word after the write.
            let stored = unsafe {
                core::ptr::read_volatile(core::ptr::addr_of!(KERNEL_USER_CLEAR_CHILD_TID))
            };
            assert_eq!(stored, address);
        }
    }
}
