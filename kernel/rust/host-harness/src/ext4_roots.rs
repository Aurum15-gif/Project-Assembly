//! Stand-ins for the two privileged operations in the ext4 syscall adapters.
//! Host tests supply the same process and paging records as the kernel.

use super::{process_map::ProcessState, records::{PagingRootSetInfo, PagingSpaceInfo}};

#[no_mangle]
// SAFETY: both ABI records consist entirely of integer fields.
pub static mut kernel_elf64_process_state: ProcessState = unsafe { core::mem::zeroed() };
#[no_mangle]
// SAFETY: the fake space descriptor starts with all flags and pointers clear.
pub static mut inactive_root_smoke_space_info: PagingSpaceInfo = unsafe { core::mem::zeroed() };

#[no_mangle]
pub static mut ext4_host_switch_count: u32 = 0;
#[no_mangle]
pub static mut ext4_host_switch_trace: [[u64; 5]; 16] = [[0; 5]; 16];

/// # Safety
/// The serialized fixture supplies a live, writable root-set descriptor.
#[no_mangle]
pub unsafe extern "sysv64" fn paging_root_set_switch_active_root(
    set: u64, root: u64, generation: u64, target: u64, current: u64,
) -> u32 {
    // SAFETY: host tests own these records and run one call at a time.
    unsafe {
        let index = ext4_host_switch_count as usize;
        let trace = &mut *core::ptr::addr_of_mut!(ext4_host_switch_trace);
        if let Some(slot) = trace.get_mut(index) {
            *slot = [set, root, generation, target, current];
        }
        ext4_host_switch_count = ext4_host_switch_count.wrapping_add(1);
        let info = &mut *(set as *mut PagingRootSetInfo);
        info.generation = info.generation.wrapping_add(1);
    }
    0
}

#[no_mangle]
pub static mut ext4_host_sync_result: i64 = 0;
/// Calls to the snapshot writer, and the root switches seen by the last one.
#[no_mangle]
pub static mut ext4_host_sync_calls: [u32; 2] = [0; 2];

/// The snapshot writer needs the NVMe device, so host tests supply its result.
#[no_mangle]
pub extern "sysv64" fn ext4_snapshot_sync() -> i64 {
    // SAFETY: host tests own these records and run one call at a time.
    unsafe {
        let calls = &mut *core::ptr::addr_of_mut!(ext4_host_sync_calls);
        *calls = [calls[0].wrapping_add(1), ext4_host_switch_count];
        ext4_host_sync_result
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
