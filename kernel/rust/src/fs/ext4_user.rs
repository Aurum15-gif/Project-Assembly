//! System-call adapters for the single BSP-owned ext4 snapshot. NVMe MMIO
//! is mapped only under the kernel root. A user buffer may be touched only
//! after the process root has been restored.

use super::ext4_growth::{ext4_materialize_row, ext4_snapshot_resize, published_row, CACHE_BYTES};
use super::ext4_rows::{kernel_symbol_pointer, node, r32, r64};
#[cfg(target_os = "none")]
use crate::{elf64::process_map::ProcessState, mm::records::{PagingRootSetInfo, PagingSpaceInfo}};
#[cfg(not(target_os = "none"))]
use super::{process_map::ProcessState, records::{PagingRootSetInfo, PagingSpaceInfo}};

extern "sysv64" {
    static mut kernel_elf64_process_state: ProcessState;
    static mut inactive_root_smoke_space_info: PagingSpaceInfo;
    fn paging_root_set_switch_active_root(
        set: u64, root: u64, generation: u64, target: u64, current: u64,
    ) -> u32;
    fn kernel_halt() -> !;
}

/// # Safety
/// The BSP owns the live process and both registered address spaces, with
/// interrupts disabled. The operation can use only kernel-mapped storage.
/// It must return on the kernel root without retaining aliases to user data.
pub(super) unsafe fn with_kernel_root<T>(operation: impl FnOnce() -> T) -> T {
    let state = kernel_symbol_pointer!(kernel_elf64_process_state, *const ProcessState);
    let kernel = kernel_symbol_pointer!(inactive_root_smoke_space_info, *mut PagingSpaceInfo) as u64;
    // SAFETY: read only the resident process record. Do not borrow either
    // paging-space descriptor across a call that changes its lifecycle.
    let (set, kernel_root, user_root, user) = unsafe {
        ((*state).root_set, (*state).kernel_root_physical, (*state).root_physical, (*state).space_info)
    };
    if set == 0 || set & 7 != 0 || user == 0 || user_root == 0 || kernel_root == 0 {
        // SAFETY: an unavailable return root is fatal before any I/O.
        unsafe { kernel_halt() }
    }
    let switch = |root, target, current| {
        // SAFETY: the BSP owns this root set. Activation changes its
        // generation, so read it anew for each direction of the handoff.
        unsafe {
            let generation = core::ptr::addr_of!((*(set as *const PagingRootSetInfo)).generation)
                .read_volatile();
            if paging_root_set_switch_active_root(set, root, generation, target, current) != 0 {
                kernel_halt();
            }
        }
    };
    switch(kernel_root, kernel, user);
    let result = operation();
    switch(user_root, user, kernel);
    result
}

/// # Safety
/// The BSP is on the process root and holds the pinned snapshot stable.
#[no_mangle]
pub unsafe extern "sysv64" fn ext4_user_materialize_row(row: u64) -> i64 {
    // SAFETY: check row membership before the fast path reads its data field.
    if !unsafe { published_row(row) } {
        return -5;
    }
    // SAFETY: this complete published row is stable for the whole syscall.
    if unsafe { r64(row + node::DATA) } != 0 {
        return 0;
    }
    // SAFETY: the fill uses only the kernel-owned row, arena and I/O callbacks.
    unsafe { with_kernel_root(|| ext4_materialize_row(row)) }
}

/// # Safety
/// The caller owns a pinned regular-file row in the current process and
/// serializes snapshot mutation. Even a shrink needs the original bytes.
#[no_mangle]
pub unsafe extern "sysv64" fn ext4_user_resize_file(row: u64, size: usize) -> i64 {
    if size > CACHE_BYTES {
        return -28;
    }
    // SAFETY: the namespace header is live and the candidate is range checked.
    if !unsafe { published_row(row) } {
        return -5;
    }
    // SAFETY: the checked row stays pinned throughout this syscall.
    if unsafe { r32(row + node::SIZE) as usize } == size {
        return 0;
    }
    // SAFETY: both calls use the same pinned row. The process root is
    // restored before the resize, including after a failed materialization.
    unsafe {
        let status = ext4_user_materialize_row(row);
        if status != 0 {
            return status;
        }
        ext4_snapshot_resize(row, size)
    }
}
