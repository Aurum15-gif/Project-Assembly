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


// The allocator-table callback is self-contained apart from the cookie layout
// that production shares with the direct-map installer.
pub mod direct_map_install {
    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    pub struct TableAllocCookie {
        pub allocator_info: u64,
        pub table_pages_pointer: u64,
        pub table_capacity: u32,
        pub table_count: u32,
        pub flags: u32,
        pub reserved: u32,
    }
}

#[path = "../../src/mm/allocator_tables.rs"]
pub mod allocator_tables;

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

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct HostMappingLeaf {
    pub virtual_page: u64,
    pub physical_page: u64,
    pub map_flags: u32,
    pub valid: u32,
}

#[no_mangle]
pub static mut page_allocator_host_mapping_target_info: u64 = 0;
#[no_mangle]
pub static mut page_allocator_host_mapping_leaf_count: u32 = 0;
#[no_mangle]
pub static mut page_allocator_host_mapping_leaves: [HostMappingLeaf; 8] =
    [HostMappingLeaf { virtual_page:0, physical_page:0, map_flags:0, valid:0 }; 8];
#[no_mangle]
pub static mut page_allocator_host_mapping_plan_status: u32 = 0;
#[no_mangle]
pub static mut page_allocator_host_mapping_commit_status: u32 = 0;
#[no_mangle]
pub static mut page_allocator_host_mapping_register_status: u32 = 0;
#[no_mangle]
pub static mut page_allocator_host_mapping_unmap_status: u32 = 0;
#[no_mangle]
pub static mut page_allocator_host_mapping_commit_calls: u32 = 0;
#[no_mangle]
pub static mut page_allocator_host_mapping_plan_calls: u32 = 0;
#[no_mangle]
pub static mut page_allocator_host_mapping_register_calls: u32 = 0;
#[no_mangle]
pub static mut page_allocator_host_mapping_unmap_calls: u32 = 0;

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
    let target = unsafe {
        core::ptr::read_volatile(core::ptr::addr_of!(page_allocator_host_mapping_target_info))
    };
    if result.is_null() {
        return 1;
    }
    if target != 0 && paging_info == target {
        if status != 0 {
            return status;
        }
        // SAFETY: host mapping tests serialize these bounded synthetic leaf rows.
        unsafe {
            let count = core::ptr::read_volatile(
                core::ptr::addr_of!(page_allocator_host_mapping_leaf_count)
            );
            if count > 8 {
                return 7;
            }
            let rows = core::ptr::addr_of!(page_allocator_host_mapping_leaves) as *const HostMappingLeaf;
            for index in 0..count {
                let row = core::ptr::read_volatile(rows.add(index as usize));
                if row.valid == 1
                    && virtual_address >= row.virtual_page
                    && virtual_address < row.virtual_page.saturating_add(4096)
                {
                    let offset = virtual_address - row.virtual_page;
                    let physical = row.physical_page.saturating_add(offset);
                    let mut leaf = row.physical_page | 1 | (1 << 2);
                    let mut effective = 1 | (1 << 2);
                    if row.map_flags & 1 != 0 {
                        leaf |= 1 << 1;
                        effective |= 1 << 1;
                    }
                    if row.map_flags & 4 != 0 {
                        leaf |= 1 << 63;
                        effective |= 1 << 3;
                    }
                    let value = crate::records::PagingResult {
                        physical_address: physical,
                        page_size: 4096,
                        leaf_entry: leaf,
                        effective_flags: effective,
                    };
                    core::ptr::write_volatile(result, value);
                    return 0;
                }
            }
        }
        return 7;
    }
    let present = unsafe {
        core::ptr::read_volatile(core::ptr::addr_of!(paging_guard_host_walk_present_va))
    };
    let any_present = unsafe {
        core::ptr::read_volatile(core::ptr::addr_of!(page_allocator_host_walk_any_present))
    };
    if status != 0 || (any_present == 0 && (present == 0 || present != virtual_address)) {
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


// Host fixtures for the Rust inactive-root bootstrap. The actual page-access
// registry, allocator and zeroing code remain Rust; only privileged root-set
// and current-CPU paging services are replaced by deterministic host shims.
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct HostRootSetInfo {
    flags:u32, count:u32, capacity:u32, reserved0:u32,
    generation:u64, roots:u64, reserved1:u64,
}
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct HostRootDescriptor {
    paging:u64, resolver:u64, resolver_cookie:u64,
    owner_validator:u64, owner_cookie:u64, flags:u32, reserved:u32,
}
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct HostPagingInfo {
    flags:u32, last_error:u32, cr0:u64, cr3:u64, root:u64,
    cr4:u64, efer:u64, physical_bits:u32, virtual_bits:u32,
    levels:u32, reserved:u32,
}
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct HostSpaceContext {
    target:u64, active:u64, resolver:u64, resolver_cookie:u64,
    table_owner:u64, table_cookie:u64, target_owner:u64, target_cookie:u64,
    lock:u64, flags:u32, reserved:u32,
}
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct HostSpaceInfo {
    flags:u32, error:u32, root:u64, generation:u64,
    count:u32, capacity:u32, rows:u64, pcid:u32, levels:u32,
    activation_generation:u64, release_failures:u32, physical_bits:u32,
}

#[no_mangle]
pub static mut paging_global_mutation_lock: u64 = 0;
#[no_mangle]
pub static mut page_allocator_host_root_register_status: u32 = 0;
#[no_mangle]
pub static mut page_allocator_host_root_unregister_status: u32 = 0;
#[no_mangle]
pub static mut page_allocator_host_root_validate_result: u32 = 1;
#[no_mangle]
pub static mut page_allocator_host_space_init_status: u32 = 0;

#[no_mangle]
pub extern "sysv64" fn paging_root_set_register_inactive(
    set_address:u64, descriptor_address:u64,
)->u32 {
    // Root lifecycle updates serialize under the same mutation lock as paging.
    if unsafe { paging_global_lock_try_acquire() } != 1 { return 3; }
    let result = unsafe { (|| -> u32 {
        let injected=core::ptr::read_volatile(core::ptr::addr_of!(page_allocator_host_root_register_status));
        if injected!=0 { return injected; }
        if set_address==0 || descriptor_address==0 || set_address&7!=0 || descriptor_address&7!=0 { return 1; }
        let set=&mut *(set_address as *mut HostRootSetInfo);
        let descriptor=core::ptr::read(descriptor_address as *const HostRootDescriptor);
        if set.flags!=7 || set.reserved0!=0 || set.reserved1!=0
            || set.count==0 || set.count>=set.capacity || set.capacity>64
            || set.generation==0 || set.generation==u64::MAX
            || descriptor.flags!=5 || descriptor.reserved!=0 || descriptor.paging==0
            || descriptor.resolver==0 || descriptor.resolver_cookie==0
            || descriptor.owner_validator==0 || descriptor.owner_cookie==0
            || set.roots==0 || set.roots&7!=0
            || set.roots.checked_add(u64::from(set.capacity)*48).is_none()
        { return 2; }
        let rows=set.roots as *mut HostRootDescriptor;
        for index in 0..set.count {
            let existing=core::ptr::read(rows.add(index as usize));
            if existing.paging==descriptor.paging { return 5; }
            if existing.paging==0 || existing.flags==0 || existing.reserved!=0 { return 2; }
            let existing_info=core::ptr::read(existing.paging as *const HostPagingInfo);
            let new_info=core::ptr::read(descriptor.paging as *const HostPagingInfo);
            if existing_info.root==new_info.root { return 5; }
        }
        core::ptr::write(rows.add(set.count as usize),descriptor);
        set.count+=1;
        set.generation+=1;
        0
    })() };
    unsafe { paging_global_lock_release(); }
    result
}

#[no_mangle]
pub extern "sysv64" fn paging_root_set_unregister_inactive(
    set_address:u64, root_physical:u64,
)->u32 {
    if unsafe { paging_global_lock_try_acquire() } != 1 { return 3; }
    let result = unsafe { (|| -> u32 {
        let injected=core::ptr::read_volatile(core::ptr::addr_of!(page_allocator_host_root_unregister_status));
        if injected!=0 { return injected; }
        if set_address==0 || set_address&7!=0 || root_physical==0 { return 1; }
        let set=&mut *(set_address as *mut HostRootSetInfo);
        if set.flags!=7 || set.count==0 || set.count>set.capacity
            || set.capacity>64 || set.generation==u64::MAX
        { return 2; }
        let rows=set.roots as *mut HostRootDescriptor;
        for index in 0..set.count {
            let row=core::ptr::read(rows.add(index as usize));
            if row.paging!=0 {
                let paging=core::ptr::read(row.paging as *const HostPagingInfo);
                if paging.root==root_physical {
                    if row.flags!=5 { return 7; }
                    core::ptr::copy(
                        rows.add(index as usize+1),
                        rows.add(index as usize),
                        (set.count-index-1) as usize
                    );
                    set.count-=1;
                    set.generation+=1;
                    core::ptr::write(rows.add(set.count as usize),HostRootDescriptor::default());
                    return 0;
                }
            }
        }
        6
    })() };
    unsafe { paging_global_lock_release(); }
    result
}

#[no_mangle]
pub extern "sysv64" fn paging_root_set_validate_locked(set_address:u64)->u32 {
    // SAFETY: validate only while the modeled global mutation lock is owned.
    unsafe {
        if paging_global_lock_is_owned()!=1 || set_address==0 || set_address&7!=0 { return 0; }
        let set=&*(set_address as *const HostRootSetInfo);
        let injected=core::ptr::read_volatile(core::ptr::addr_of!(page_allocator_host_root_validate_result));
        if injected!=1 || set.flags!=7 || set.reserved0!=0 || set.reserved1!=0
            || set.count==0 || set.count>set.capacity || set.capacity>64
            || set.generation==0 || set.roots==0 || set.roots&7!=0
            || set.roots.checked_add(u64::from(set.capacity)*48).is_none()
        { return 0; }
        let rows=set.roots as *const HostRootDescriptor;
        for index in 0..set.count {
            let row=core::ptr::read(rows.add(index as usize));
            if row.paging==0 || row.flags==0 || row.reserved!=0 { return 0; }
            let paging=core::ptr::read(row.paging as *const HostPagingInfo);
            if paging.flags&1==0 || paging.root&0xFFF!=0 { return 0; }
            for prior in 0..index {
                let other=core::ptr::read(rows.add(prior as usize));
                let prior_paging=core::ptr::read(other.paging as *const HostPagingInfo);
                if prior_paging.root==paging.root { return 0; }
            }
        }
        1
    }
}

#[no_mangle]
pub extern "sysv64" fn paging_space_init(
    info_address:u64, rows:u64, capacity:u32, context_address:u64,
)->u32 {
    if unsafe { paging_global_lock_try_acquire() } != 1 { return 30; }
    let result = unsafe { (|| -> u32 {
        let injected=core::ptr::read_volatile(core::ptr::addr_of!(page_allocator_host_space_init_status));
        if injected!=0 { return injected; }
        if info_address==0 || info_address&7!=0 || rows==0 || rows&7!=0
            || context_address==0 || context_address&7!=0 || capacity==0 || capacity>256
            || u64::from(capacity).checked_mul(40).and_then(|bytes| rows.checked_add(bytes)).is_none()
        { return 26; }
        let context=core::ptr::read(context_address as *const HostSpaceContext);
        if context.flags!=1 || context.reserved!=0
            || context.lock!=core::ptr::addr_of!(paging_global_mutation_lock) as u64
            || context.target==0 || context.active==0
        { return 27; }
        let target=core::ptr::read(context.target as *const HostPagingInfo);
        if target.flags&1==0 || target.root&0xFFF!=0 || target.physical_bits<32 || target.physical_bits>52
        { return 27; }
        core::ptr::write_bytes(rows as *mut u8,0,capacity as usize*40);
        let output=HostSpaceInfo {
            flags:9, error:0, root:target.root, generation:1,
            count:0, capacity, rows, pcid:0, levels:target.levels,
            activation_generation:0, release_failures:0, physical_bits:target.physical_bits,
        };
        core::ptr::write(info_address as *mut HostSpaceInfo,output);
        0
    })() };
    unsafe { paging_global_lock_release(); }
    result
}
