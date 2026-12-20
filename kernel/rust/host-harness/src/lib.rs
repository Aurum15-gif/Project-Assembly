//! Host build of self-contained kernel modules for the Python tests.
//! The `#[no_mangle]` kernel ABI functions are exported unchanged, from a
//! shared library (cdylib) and from a static archive that native tests link
//! with NASM objects that still call them.

#![no_std]

#[path = "../../src/fs/ext4_directory.rs"]
pub mod ext4_directory;

#[path = "../../src/fs/ext4_extents.rs"]
pub mod ext4_extents;

#[path = "../../src/mm/allocator_init.rs"]
pub mod allocator_init;

#[path = "../../src/mm/allocator_claim.rs"]
pub mod allocator_claim;

#[path = "../../src/mm/allocator_owner_validation.rs"]
pub mod allocator_owner_validation;

#[path = "../../src/mm/allocator_mapping.rs"]
pub mod allocator_mapping;

#[path = "../../src/mm/page_access.rs"]
pub mod page_access;

#[path = "../../src/mm/bucket_delta.rs"]
pub mod bucket_delta;

#[path = "../../src/mm/records.rs"]
pub mod records;

#[path = "../../src/mm/guard_canonical.rs"]
pub mod guard_canonical;
#[path = "../../src/mm/smp_lookup.rs"]
pub mod smp_lookup;

#[path = "../../src/mm/guard_ledger.rs"]
pub mod guard_ledger;

#[path = "../../src/mm/guard_registry.rs"]
pub mod guard_registry;

#[path = "../../src/mm/paging_smp_lock.rs"]
pub mod paging_smp_lock;

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}


// Host-harness substitute for the assembly lock-ownership query used by
// paging_guard_forget_root. Tests explicitly control this flag; production
// kernel code resolves the same symbol from kernel/mm/paging_smp.asm.
#[no_mangle]
pub static mut paging_guard_host_lock_owned: u32 = 0;

#[no_mangle]
pub extern "sysv64" fn paging_global_lock_is_owned() -> u32 {
    // SAFETY: the real AtomicU64 is the production synchronization word. The
    // compatibility flag models callers which enter with a pre-owned lock in
    // legacy host tests that do not exercise acquisition.
    let real_lock = paging_smp_lock::paging_smp_host_mutation_lock
        .0
        .load(core::sync::atomic::Ordering::Acquire);
    if real_lock == 1 {
        return paging_smp_lock::paging_global_lock_is_owned_inner();
    }
    unsafe {
        core::ptr::read_volatile(core::ptr::addr_of!(paging_guard_host_lock_owned))
    }
}


// Deterministic host substitutes for the assembly/platform calls used by the
// AP guard reservation and release entry points. These symbols exist only in
// this harness; the kernel resolves them from the paging and aperture modules.
#[no_mangle]
pub static mut paging_guard_host_lock_available: u32 = 1;
#[no_mangle]
pub static mut paging_guard_host_pair_status: u32 = 0;
#[no_mangle]
pub static mut paging_guard_host_ledger_status: u32 = 0;
#[no_mangle]
pub static mut paging_guard_host_walk_present_va: u64 = 0;
#[no_mangle]
pub static mut page_allocator_host_walk_status: u32 = 0;
#[no_mangle]
pub static mut page_allocator_host_walk_any_present: u32 = 0;
#[no_mangle]
pub static mut page_allocator_host_walk_page_size: u64 = 4096;
#[no_mangle]
pub static mut page_allocator_host_walk_leaf_entry: u64 = (1u64 << 63) | 1;
#[no_mangle]
pub static mut page_allocator_host_walk_effective_flags: u64 = 1 | 8;
#[no_mangle]
pub static mut page_allocator_host_walk_resolver: u64 = 0;
#[no_mangle]
pub static mut page_allocator_host_walk_cookie: u64 = 0;
#[no_mangle]
pub static mut page_allocator_host_walk_paging_info: u64 = 0;
#[no_mangle]
pub static mut page_allocator_host_walk_virtual_address: u64 = 0;
#[no_mangle]
pub static mut page_allocator_host_cache_policy_status: u32 = 0;
#[no_mangle]
pub static mut page_allocator_host_cache_policy_info: u64 = 0;
#[no_mangle]
pub static mut page_allocator_host_cache_policy_base: u64 = 0;
#[no_mangle]
pub static mut page_allocator_host_cache_policy_length: u64 = 0;

#[no_mangle]
pub extern "sysv64" fn paging_global_lock_try_acquire() -> u32 {
    // SAFETY: host tests serialize these compatibility controls. The actual
    // ownership decision and publication still use the Rust AtomicU64 lock.
    unsafe {
        let available = core::ptr::read_volatile(core::ptr::addr_of!(paging_guard_host_lock_available));
        let owned = core::ptr::read_volatile(core::ptr::addr_of!(paging_guard_host_lock_owned));
        if available == 0 || owned != 0 {
            return 0;
        }
    }
    let acquired = paging_smp_lock::paging_global_lock_try_acquire_inner();
    if acquired == 1 {
        // SAFETY: only the successful lock owner publishes this compatibility
        // flag, and host tests serialize its reads and writes.
        unsafe {
            core::ptr::write_volatile(core::ptr::addr_of_mut!(paging_guard_host_lock_owned), 1);
        }
    }
    acquired
}

#[no_mangle]
pub extern "sysv64" fn paging_global_lock_release() {
    if paging_smp_lock::paging_global_lock_is_owned_inner() != 1 {
        return;
    }
    paging_smp_lock::paging_global_lock_release_inner();
    // SAFETY: the real owner released the AtomicU64 lock immediately above.
    unsafe {
        core::ptr::write_volatile(core::ptr::addr_of_mut!(paging_guard_host_lock_owned), 0);
    }
}

#[no_mangle]
pub extern "sysv64" fn paging_global_lock_is_held_by(apic_id: u64) -> u32 {
    paging_smp_lock::paging_global_lock_is_held_by_inner(apic_id)
}

#[no_mangle]
pub extern "sysv64" fn paging_space_validate_pair(_space_info: u64, _context: u64) -> u32 {
    // SAFETY: host tests serialize access to the configurable status word.
    unsafe {
        core::ptr::read_volatile(core::ptr::addr_of!(paging_guard_host_pair_status))
    }
}

#[no_mangle]
pub extern "sysv64" fn paging_space_validate_ledger(_space_info: u64, _context: u64) -> u32 {
    // SAFETY: host tests serialize access to the configurable status word.
    unsafe {
        core::ptr::read_volatile(core::ptr::addr_of!(paging_guard_host_ledger_status))
    }
}


#[no_mangle]
pub static mut paging_guard_host_walk_present_pa: u64 = 0x9000;

#[no_mangle]
pub extern "sysv64" fn paging_walk_virtual(
    paging_info: u64,
    virtual_address: u64,
    resolver: u64,
    resolver_cookie: u64,
    result: *mut crate::records::PagingResult,
) -> u32 {
    // SAFETY: host tests serialize access to these deterministic ABI fixtures.
    unsafe {
        core::ptr::write_volatile(core::ptr::addr_of_mut!(page_allocator_host_walk_paging_info), paging_info);
        core::ptr::write_volatile(core::ptr::addr_of_mut!(page_allocator_host_walk_virtual_address), virtual_address);
        core::ptr::write_volatile(core::ptr::addr_of_mut!(page_allocator_host_walk_resolver), resolver);
        core::ptr::write_volatile(core::ptr::addr_of_mut!(page_allocator_host_walk_cookie), resolver_cookie);
    }
    let status = unsafe {
        core::ptr::read_volatile(core::ptr::addr_of!(page_allocator_host_walk_status))
    };
    let present = unsafe {
        core::ptr::read_volatile(core::ptr::addr_of!(paging_guard_host_walk_present_va))
    };
    let any_present = unsafe {
        core::ptr::read_volatile(core::ptr::addr_of!(page_allocator_host_walk_any_present))
    };
    if status != 0 || (any_present == 0 && (present == 0 || present != virtual_address)) || result.is_null() {
        return if status != 0 { status } else { 7 };
    }
    let physical = if any_present != 0 {
        virtual_address
    } else {
        unsafe {
            core::ptr::read_volatile(core::ptr::addr_of!(paging_guard_host_walk_present_pa))
        }
    };
    let page_size = unsafe {
        core::ptr::read_volatile(core::ptr::addr_of!(page_allocator_host_walk_page_size))
    };
    let leaf_entry = unsafe {
        core::ptr::read_volatile(core::ptr::addr_of!(page_allocator_host_walk_leaf_entry))
    };
    let effective_flags = unsafe {
        core::ptr::read_volatile(core::ptr::addr_of!(page_allocator_host_walk_effective_flags))
    };
    let value = crate::records::PagingResult {
        physical_address: physical,
        page_size,
        leaf_entry,
        effective_flags,
    };
    unsafe { core::ptr::write_volatile(result, value) };
    0
}

#[no_mangle]
pub extern "sysv64" fn paging_resolve_uefi_identity(page: u64, _context: u64) -> u64 {
    page
}

#[no_mangle]
pub extern "sysv64" fn cache_policy_range_is_wb(info: u64, base: u64, length: u64) -> u32 {
    // SAFETY: host tests serialize access to this cache-policy fixture.
    unsafe {
        core::ptr::write_volatile(core::ptr::addr_of_mut!(page_allocator_host_cache_policy_info), info);
        core::ptr::write_volatile(core::ptr::addr_of_mut!(page_allocator_host_cache_policy_base), base);
        core::ptr::write_volatile(core::ptr::addr_of_mut!(page_allocator_host_cache_policy_length), length);
        core::ptr::read_volatile(core::ptr::addr_of!(page_allocator_host_cache_policy_status))
    }
}

#[no_mangle]
pub extern "sysv64" fn paging_space_checked_table_resolver(_table: u64, _context: u64) -> u64 {
    0x100000
}


// The aperture-registry host fixture supplies the manifest-hash identity
// symbol that production receives from the Rust mm::manifest module.
#[repr(C, align(64))]
pub struct HostApertureManifestHash(pub [u64; 65_536]);

#[no_mangle]
pub static mut paging_alias_manifest_hash: HostApertureManifestHash =
    HostApertureManifestHash([0; 65_536]);

#[path = "../../src/mm/aperture_registry.rs"]
pub mod aperture_registry;


// Host controls for the Rust sparse-aperture reservation transaction.
#[no_mangle]
pub static mut paging_aperture_host_if_enabled: u32 = 0;
#[no_mangle]
pub static mut paging_aperture_host_root_set_status: u32 = 1;
#[no_mangle]
pub static mut paging_aperture_host_manifest_success: u64 = 1;
#[no_mangle]
pub static mut paging_aperture_host_manifest_fingerprint: u64 = 0x1234_5678;
#[no_mangle]
pub static mut paging_alias_manifest_generation: u64 = 7;
#[no_mangle]
pub static mut paging_alias_manifest_count: u32 = 8;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct HostApertureManifestResult {
    pub success: u64,
    pub value: u64,
}

#[no_mangle]
pub extern "sysv64" fn paging_aperture_host_interrupts_enabled() -> u32 {
    // SAFETY: deterministic host-test input.
    unsafe { core::ptr::read_volatile(core::ptr::addr_of!(paging_aperture_host_if_enabled)) }
}

#[no_mangle]
pub extern "sysv64" fn paging_root_set_validate_locked(_root_set: u64) -> u32 {
    // SAFETY: deterministic host-test input.
    unsafe { core::ptr::read_volatile(core::ptr::addr_of!(paging_aperture_host_root_set_status)) }
}

#[no_mangle]
pub extern "sysv64" fn paging_alias_manifest_validate() -> HostApertureManifestResult {
    // SAFETY: deterministic host-test inputs; ABI returns status in RAX and
    // manifest fingerprint in RDX as two integer eightbytes.
    unsafe {
        HostApertureManifestResult {
            success: core::ptr::read_volatile(core::ptr::addr_of!(paging_aperture_host_manifest_success)),
            value: core::ptr::read_volatile(core::ptr::addr_of!(paging_aperture_host_manifest_fingerprint)),
        }
    }
}


#[no_mangle]
pub static mut paging_aperture_host_manifest_find_success: u64 = 1;
#[no_mangle]
pub static mut paging_aperture_host_manifest_find_slot: u64 = 5;

#[no_mangle]
pub extern "sysv64" fn paging_alias_manifest_find(_page: u64) -> HostApertureManifestResult {
    // SAFETY: deterministic host-test inputs; two integer eightbytes return
    // the success and slot values in RAX and RDX as required by the ABI.
    unsafe {
        HostApertureManifestResult {
            success: core::ptr::read_volatile(
                core::ptr::addr_of!(paging_aperture_host_manifest_find_success)
            ),
            value: core::ptr::read_volatile(
                core::ptr::addr_of!(paging_aperture_host_manifest_find_slot)
            ),
        }
    }
}


// Host fixtures for the Rust direct-map plan and resolver calls.
#[no_mangle]
pub static mut page_allocator_host_direct_plan_status: u32 = 0;
#[no_mangle]
pub static mut page_allocator_host_direct_plan_alias: u64 = 0xFFFF_8000_0000_9000;
#[no_mangle]
pub static mut page_allocator_host_direct_plan_info: u64 = 0;
#[no_mangle]
pub static mut page_allocator_host_direct_plan_physical: u64 = 0;
#[no_mangle]
pub static mut page_allocator_host_direct_plan_length: u64 = 0;

#[no_mangle]
pub extern "sysv64" fn direct_map_plan_address(
    info: u64,
    physical: u64,
    length: u64,
    output_alias: *mut u64,
) -> u32 {
    // SAFETY: host tests serialize fixture access and pass a live output slot.
    unsafe {
        core::ptr::write_volatile(core::ptr::addr_of_mut!(page_allocator_host_direct_plan_info), info);
        core::ptr::write_volatile(core::ptr::addr_of_mut!(page_allocator_host_direct_plan_physical), physical);
        core::ptr::write_volatile(core::ptr::addr_of_mut!(page_allocator_host_direct_plan_length), length);
        let status = core::ptr::read_volatile(core::ptr::addr_of!(page_allocator_host_direct_plan_status));
        if status != 0 || output_alias.is_null() {
            return if status != 0 { status } else { 1 };
        }
        let alias = core::ptr::read_volatile(core::ptr::addr_of!(page_allocator_host_direct_plan_alias));
        core::ptr::write_volatile(output_alias, alias);
        0
    }
}

#[no_mangle]
pub extern "sysv64" fn direct_map_resolve_table(_page: u64, _context: u64) -> u64 {
    0xFFFF_8000_0000_1000
}


#[no_mangle]
pub static mut page_allocator_host_reclamation_allowed: u32 = 1;

#[no_mangle]
pub extern "sysv64" fn paging_smp_reclamation_allowed() -> u32 {
    // SAFETY: host tests serialize access to this modeled reclamation barrier.
    unsafe {
        core::ptr::read_volatile(
            core::ptr::addr_of!(page_allocator_host_reclamation_allowed)
        )
    }
}
