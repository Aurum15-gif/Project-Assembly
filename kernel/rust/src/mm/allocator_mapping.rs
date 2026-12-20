//! ABI adapters and verified resolvers for allocator-backed mapping callbacks.


const PAGE_SIZE: u64 = 4096;
const ALIAS_CONTEXT_VALID: u32 = 1;
const PAGING_FLAG_VALID: u32 = 1;
const PAGING_RESULT_PRESENT: u64 = 1 << 0;
const PAGING_RESULT_WRITABLE: u64 = 1 << 1;
const PAGING_RESULT_USER: u64 = 1 << 2;
const PAGING_RESULT_NO_EXECUTE: u64 = 1 << 3;
const PAT_SMALL_FORBIDDEN: u64 = (1 << 3) | (1 << 4) | (1 << 7);
const PAT_LARGE_FORBIDDEN: u64 = (1 << 3) | (1 << 4) | (1 << 12);

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct AliasPagingInfo {
    flags: u32,
    last_error: u32,
    cr0: u64,
    cr3_raw: u64,
    root_physical: u64,
    cr4: u64,
    efer: u64,
    physical_address_bits: u32,
    virtual_address_bits: u32,
    level_count: u32,
    reserved: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct UefiResolverContext {
    boot_info: u64,
    paging_info: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct AliasContext {
    active_paging_info: u64,
    resolver_cookie: u64,
    cache_policy_info: u64,
    flags: u32,
    reserved: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct WalkResult {
    physical_address: u64,
    page_size: u64,
    leaf_entry: u64,
    effective_flags: u64,
}

const _: () = {
    assert!(core::mem::size_of::<AliasPagingInfo>() == 64);
    assert!(core::mem::size_of::<UefiResolverContext>() == 16);
    assert!(core::mem::size_of::<AliasContext>() == 32);
    assert!(core::mem::size_of::<WalkResult>() == 32);
};

fn readable_record(address: u64, bytes: usize, alignment: u64) -> bool {
    address != 0
        && address & (alignment - 1) == 0
        && address.checked_add(bytes as u64).is_some()
}

extern "sysv64" {
    fn paging_walk_virtual(
        info: u64,
        address: u64,
        resolver: u64,
        resolver_cookie: u64,
        result: *mut WalkResult,
    ) -> u32;
    fn paging_resolve_uefi_identity(page: u64, context: u64) -> u64;
    fn cache_policy_range_is_wb(info: u64, base: u64, length: u64) -> u32;
}

/// Resolve a physical page through the active root's inherited identity map.
///
/// The walk is constrained to the supplied UEFI resolver cookie and must
/// prove an exact identity translation, supervisor RW permissions, an
/// acceptable 4-KiB/2-MiB/1-GiB leaf PAT selector, and effective WB cache
/// policy. Returns the physical address as its identity alias, or zero.
///
/// RDI=physical page, RSI=PAGE_ALLOCATOR_ALIAS_CONTEXT * -> RAX=alias or zero.
///
/// # Safety
/// The context, paging record, UEFI resolver cookie and cache-policy record
/// must be live readable records. The paging tables, memory map and MTRR/PAT
/// snapshot they reference must remain stable for the duration of this call.
#[no_mangle]
pub unsafe extern "sysv64" fn page_allocator_mapping_resolve_writable_alias(
    physical: u64,
    context: u64,
) -> u64 {
    if physical & (PAGE_SIZE - 1) != 0
        || !readable_record(context, core::mem::size_of::<AliasContext>(), 8)
    {
        return 0;
    }
    // SAFETY: the exported ABI requires a readable, aligned context record.
    let alias = unsafe { core::ptr::read(context as *const AliasContext) };
    if alias.flags != ALIAS_CONTEXT_VALID
        || alias.reserved != 0
        || !readable_record(alias.active_paging_info, core::mem::size_of::<AliasPagingInfo>(), 8)
    {
        return 0;
    }
    // SAFETY: validated active paging record and caller pins its lifetime.
    let paging = unsafe { core::ptr::read(alias.active_paging_info as *const AliasPagingInfo) };
    if paging.flags & PAGING_FLAG_VALID == 0
        || !(32..=52).contains(&paging.physical_address_bits)
        || physical >> paging.physical_address_bits != 0
        || !readable_record(
            alias.resolver_cookie,
            core::mem::size_of::<UefiResolverContext>(),
            8,
        )
        || !readable_record(alias.cache_policy_info, 152, 8)
    {
        return 0;
    }
    // SAFETY: validated cookie extent; caller keeps the descriptor map resident.
    let resolver = unsafe {
        core::ptr::read(alias.resolver_cookie as *const UefiResolverContext)
    };
    if resolver.paging_info != alias.active_paging_info {
        return 0;
    }

    let mut result = WalkResult::default();
    // SAFETY: all walk records are valid and the UEFI resolver obeys its ABI.
    let walk_status = unsafe {
        paging_walk_virtual(
            alias.active_paging_info,
            physical,
            paging_resolve_uefi_identity as usize as u64,
            alias.resolver_cookie,
            &mut result,
        )
    };
    if walk_status != 0 || result.physical_address != physical {
        return 0;
    }

    let forbidden_pat_bits = match result.page_size {
        PAGE_SIZE => PAT_SMALL_FORBIDDEN,
        0x20_0000 | 0x4000_0000 => PAT_LARGE_FORBIDDEN,
        _ => return 0,
    };
    if result.leaf_entry & forbidden_pat_bits != 0
        || result.effective_flags & (PAGING_RESULT_PRESENT | PAGING_RESULT_WRITABLE)
            != (PAGING_RESULT_PRESENT | PAGING_RESULT_WRITABLE)
        || result.effective_flags & PAGING_RESULT_USER != 0
    {
        return 0;
    }

    // SAFETY: the context contains the caller-pinned cache-policy snapshot.
    if unsafe { cache_policy_range_is_wb(alias.cache_policy_info, physical, PAGE_SIZE) } != 0 {
        return 0;
    }
    physical
}




#[repr(C)]
#[derive(Clone, Copy, Default)]
struct DirectAliasContext {
    active_paging_info: u64,
    direct_map_context: u64,
    cache_policy_info: u64,
    flags: u32,
    reserved: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct DirectMapResolverContext {
    plan_info: u64,
    install_info: u64,
    flags: u32,
    reserved: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct DirectMapInstallHead {
    flags: u32,
    last_error: u32,
    root_physical: u64,
}

const DIRECT_ALIAS_CONTEXT_VALID: u32 = 1;
const DIRECT_RESOLVER_CONTEXT_VALID: u32 = 1;
const INSTALL_FLAG_VALID: u32 = 1 << 0;
const INSTALL_FLAG_BUILT_INACTIVE: u32 = 1 << 3;
const INSTALL_FLAG_FAILED: u32 = 1 << 4;
const INSTALL_FLAG_PARTIAL: u32 = 1 << 5;
const _: () = {
    assert!(core::mem::size_of::<DirectAliasContext>() == 32);
    assert!(core::mem::size_of::<DirectMapResolverContext>() == 24);
    assert!(core::mem::size_of::<DirectMapInstallHead>() == 16);
};

extern "sysv64" {
    fn direct_map_plan_address(
        info: u64,
        physical: u64,
        length: u64,
        output_alias: *mut u64,
    ) -> u32;
    fn direct_map_resolve_table(page: u64, context: u64) -> u64;
}

/// Resolve a physical extent through the installed high-half direct map.
///
/// The plan must cover the complete extent, the install record must describe
/// a successful inactive build for the currently active root, and the live
/// page-table walk must prove supervisor RW+NX with effective WB cache policy.
///
/// RDI=physical base, RSI=page count, RDX=PAGE_ALLOCATOR_DIRECT_ALIAS_CONTEXT *
/// -> RAX=direct-map alias or zero.
///
/// # Safety
/// The context and all referenced paging, direct-map, install and cache-policy
/// records must remain resident and stable. The active CR3 must continue to
/// reference the root recorded by the successful direct-map installation.
#[no_mangle]
pub unsafe extern "sysv64" fn page_allocator_mapping_resolve_direct_alias(
    physical: u64,
    page_count: u64,
    context: u64,
) -> u64 {
    if physical & (PAGE_SIZE - 1) != 0
        || page_count == 0
        || page_count >> 52 != 0
        || !readable_record(context, core::mem::size_of::<DirectAliasContext>(), 8)
    {
        return 0;
    }
    let Some(length) = page_count.checked_mul(PAGE_SIZE) else {
        return 0;
    };
    if physical.checked_add(length).is_none() {
        return 0;
    }
    // SAFETY: the ABI requires the aligned context record to be readable.
    let alias_context = unsafe { core::ptr::read(context as *const DirectAliasContext) };
    if alias_context.flags != DIRECT_ALIAS_CONTEXT_VALID
        || alias_context.reserved != 0
        || !readable_record(
            alias_context.active_paging_info,
            core::mem::size_of::<AliasPagingInfo>(),
            8,
        )
    {
        return 0;
    }
    // SAFETY: validated active-root record; caller pins its backing storage.
    let paging = unsafe {
        core::ptr::read(alias_context.active_paging_info as *const AliasPagingInfo)
    };
    if paging.flags == 0
        || paging.flags & PAGING_FLAG_VALID == 0
        || (paging.virtual_address_bits != 48 && paging.virtual_address_bits != 57)
        || !readable_record(
            alias_context.direct_map_context,
            core::mem::size_of::<DirectMapResolverContext>(),
            8,
        )
    {
        return 0;
    }
    // SAFETY: validated resolver context.
    let direct = unsafe {
        core::ptr::read(alias_context.direct_map_context as *const DirectMapResolverContext)
    };
    if direct.flags != DIRECT_RESOLVER_CONTEXT_VALID
        || direct.reserved != 0
        || !readable_record(direct.plan_info, 72, 8)
        || !readable_record(direct.install_info, 88, 8)
    {
        return 0;
    }
    // SAFETY: the install record is resident for the complete resolver call.
    let install = unsafe {
        core::ptr::read(direct.install_info as *const DirectMapInstallHead)
    };
    if install.flags & (INSTALL_FLAG_VALID | INSTALL_FLAG_BUILT_INACTIVE)
        != (INSTALL_FLAG_VALID | INSTALL_FLAG_BUILT_INACTIVE)
        || install.flags & (INSTALL_FLAG_FAILED | INSTALL_FLAG_PARTIAL) != 0
        || install.root_physical != paging.root_physical
    {
        return 0;
    }

    let mut direct_alias = 0u64;
    // SAFETY: the plan record is caller-pinned and the output is a live local.
    if unsafe {
        direct_map_plan_address(
            direct.plan_info,
            physical,
            length,
            &mut direct_alias,
        )
    } != 0
        || direct_alias == 0
        || direct_alias & (PAGE_SIZE - 1) != 0
    {
        return 0;
    }

    let mut result = WalkResult::default();
    // SAFETY: the active paging record and installed direct-map resolver stay stable.
    if unsafe {
        paging_walk_virtual(
            alias_context.active_paging_info,
            direct_alias,
            direct_map_resolve_table as usize as u64,
            alias_context.direct_map_context,
            &mut result,
        )
    } != 0
        || result.physical_address != physical
        || result.effective_flags & (
            PAGING_RESULT_PRESENT | PAGING_RESULT_WRITABLE | PAGING_RESULT_NO_EXECUTE
        ) != (PAGING_RESULT_PRESENT | PAGING_RESULT_WRITABLE | PAGING_RESULT_NO_EXECUTE)
        || result.effective_flags & PAGING_RESULT_USER != 0
        || !readable_record(alias_context.cache_policy_info, 152, 8)
    {
        return 0;
    }

    // SAFETY: the policy snapshot is caller-pinned for the complete byte range.
    if unsafe {
        cache_policy_range_is_wb(alias_context.cache_policy_info, physical, length)
    } != 0
    {
        return 0;
    }
    direct_alias
}

/// Resolve exactly one page through the shared direct-map alias validator.
///
/// RDI=table physical address, RSI=direct-alias context -> RAX=verified alias.
///
/// # Safety
/// The context must be a live, aligned direct-alias record accepted by the
/// delegated resolver. Its referenced paging and cache-policy state must stay
/// valid for the duration of the call.
#[no_mangle]
pub unsafe extern "sysv64" fn page_allocator_mapping_resolve_direct_alias_one(
    page: u64,
    context: u64,
) -> u64 {
    // SAFETY: this adapter forwards the caller's context unchanged and pins
    // the extent to the exact single page required by its ABI.
    unsafe { page_allocator_mapping_resolve_direct_alias(page, 1, context) }
}

/// Shared startup scratch word for the inactive-mapping smoke.
#[no_mangle]
pub static mut page_allocator_inactive_mapping_data_base: u64 = 0;
