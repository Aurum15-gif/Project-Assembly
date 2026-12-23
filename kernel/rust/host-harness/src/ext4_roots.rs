//! Stand-ins for the two privileged operations in the ext4 syscall adapters.
//! Host tests supply the same process record as the kernel.

use super::process_map::ProcessState;

#[no_mangle]
// SAFETY: the ABI record consists entirely of integer fields.
pub static mut kernel_elf64_process_state: ProcessState = unsafe { core::mem::zeroed() };

#[no_mangle]
pub static mut ext4_host_switch_count: u32 = 0;
/// The page-table roots in the order in which they became active.
#[no_mangle]
pub static mut ext4_host_switch_trace: [u64; 16] = [0; 16];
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
        let trace = &mut *core::ptr::addr_of_mut!(ext4_host_switch_trace);
        if let Some(slot) = trace.get_mut(ext4_host_switch_count as usize) {
            *slot = root;
        }
        ext4_host_switch_count = ext4_host_switch_count.wrapping_add(1);
    }
}

#[no_mangle]
pub extern "sysv64" fn kernel_halt() -> ! {
    // SAFETY: terminate the host process on an unexpected fatal transition.
    unsafe { core::arch::asm!("ud2", options(noreturn, nostack)) }
}

/// Probe the nonstandard getdents64 register contract on RAM, cache-hit and
/// refill paths. A lost register forces a null result instead of a record.
///
/// # Safety
/// The arguments must identify a record in the current validated walk.
#[no_mangle]
#[unsafe(naked)]
pub unsafe extern "sysv64" fn ext4_host_record_probe(row: u64, cookie: u64) -> u64 {
    core::arch::naked_asm!(
        "mov r9, -9", "mov r10, -10", "mov r11, -11",
        "sub rsp, 8", "call {entry}", "add rsp, 8",
        "cmp r9, -9", "jne 2f", "cmp r10, -10", "jne 2f", "cmp r11, -11", "jne 2f",
        "ret", "2:", "xor eax, eax", "ret",
        entry = sym super::ext4_stream::ext4_user_directory_record,
    )
}
