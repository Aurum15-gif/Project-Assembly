//! Stand-ins for the two privileged operations in the ext4 syscall adapters.
//! Host tests supply the same process record as the kernel.

use crate::elf64::process_map::ProcessState;

#[no_mangle]
// SAFETY: the ABI record consists entirely of integer fields.
pub static mut kernel_elf64_process_state: ProcessState = unsafe { core::mem::zeroed() };

#[no_mangle]
pub static mut ext4_host_switch_count: u32 = 0;
/// The program's root.
const FIRST_ROOT: u64 = 0x3000;
static mut ROOT: u64 = FIRST_ROOT;

pub fn current_root() -> u64 {
    // SAFETY: host tests run one call at a time.
    unsafe { ROOT }
}

/// # Safety
/// Host tests run one call at a time.
pub unsafe fn set_root(root: u64) {
    // SAFETY: guaranteed by the caller.
    unsafe {
        ROOT = root;
        ext4_host_switch_count = ext4_host_switch_count.wrapping_add(1);
    }
}

#[no_mangle]
pub extern "sysv64" fn kernel_halt() -> ! {
    // SAFETY: terminate the host process on an unexpected fatal transition.
    unsafe { core::arch::asm!("ud2", options(noreturn, nostack)) }
}
