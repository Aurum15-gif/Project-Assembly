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



const PAGE_ACCESS_MAX_MAPPINGS: u32 = 256;
const PAGE_OWNER_PAGE_TABLE: u32 = 2;
const PAGE_OWNER_GENERIC: u32 = 5;
const PAGE_ALLOCATOR_TABLE_COOKIE_VALID: u32 = 1;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct AllocatorRootSmokeContext {
    allocator_info: u64,
    page_access_info: u64,
    active_paging_info: u64,
    resolver_cookie: u64,
    cache_policy_info: u64,
    root_set: u64,
    target_paging_info: u64,
    root_descriptor: u64,
    space_info: u64,
    space_context: u64,
    mapping_storage: u64,
    mapping_capacity: u32,
    flags: u32,
    reserved: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct PageAllocatorInfo {
    flags: u32,
    last_error: u32,
    free_range_count: u32,
    free_range_capacity: u32,
    owner_count: u32,
    owner_capacity: u32,
    total_pages: u64,
    free_pages: u64,
    owned_pages: u64,
    free_ranges_pointer: u64,
    owners_pointer: u64,
    generation: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct PagingInfo {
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
struct PageAccessInfo {
    flags: u32,
    last_error: u32,
    mapping_count: u32,
    mapping_capacity: u32,
    mappings_pointer: u64,
    allocator_generation: u64,
    virtual_address_bits: u32,
    reserved: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct PageAllocatorTableCookie {
    allocator_info: u64,
    table_pages_pointer: u64,
    table_capacity: u32,
    table_count: u32,
    flags: u32,
    reserved: u32,
}

const _: () = {
    assert!(core::mem::size_of::<AllocatorRootSmokeContext>() == 104);
    assert!(core::mem::size_of::<PageAllocatorInfo>() == 72);
    assert!(core::mem::size_of::<PagingInfo>() == 64);
    assert!(core::mem::size_of::<PageAccessInfo>() == 40);
    assert!(core::mem::size_of::<PageAllocatorTableCookie>() == 32);
};

extern "sysv64" {
    fn page_access_init(
        access_info: u64,
        mappings: u64,
        capacity: u32,
        allocator: u64,
        virtual_address_bits: u32,
    ) -> u32;
    fn page_access_register_verified(
        access_info: u64,
        allocator: u64,
        virtual_address: u64,
        physical_address: u64,
        page_count: u64,
        owner: u32,
    ) -> u32;
}

/// Rebuild the page-access registry after the inactive mapping smoke.
///
/// RDI=PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT *, RSI=PAGE_ALLOCATOR_ALIAS_CONTEXT *,
/// RDX=data physical base, RCX=table-allocation journal (nullable), R8=reserved,
/// R9=data page count. Every registered physical extent is independently
/// checked through the active identity-map/WB resolver before publication.
///
/// # Safety
/// All context records, allocator ledgers, page-access storage, table journal,
/// page tables and cache-policy state must remain resident and stable. The
/// caller serializes allocator and registry mutations and owns the registry.
#[no_mangle]
pub unsafe extern "sysv64" fn page_allocator_mapping_refresh_access(
    root_context: u64,
    alias_context: u64,
    data_base: u64,
    table_cookie: u64,
    _reserved: u64,
    data_page_count: u64,
) -> u32 {
    if !readable_record(
        root_context,
        core::mem::size_of::<AllocatorRootSmokeContext>(),
        8,
    ) || !readable_record(
        alias_context,
        core::mem::size_of::<AliasContext>(),
        8,
    ) {
        return 0;
    }

    // SAFETY: both context extents were checked for alignment and overflow.
    let root = unsafe {
        core::ptr::read(root_context as *const AllocatorRootSmokeContext)
    };
    if !readable_record(
        root.allocator_info,
        core::mem::size_of::<PageAllocatorInfo>(),
        8,
    ) || !readable_record(
        root.page_access_info,
        core::mem::size_of::<PageAccessInfo>(),
        8,
    ) || !readable_record(
        root.active_paging_info,
        core::mem::size_of::<PagingInfo>(),
        8,
    ) || !readable_record(
        root.target_paging_info,
        core::mem::size_of::<PagingInfo>(),
        8,
    ) {
        return 0;
    }

    // SAFETY: all four referenced records are pinned by the callback contract.
    let allocator = unsafe {
        core::ptr::read(root.allocator_info as *const PageAllocatorInfo)
    };
    let access = unsafe {
        core::ptr::read(root.page_access_info as *const PageAccessInfo)
    };
    let active_paging = unsafe {
        core::ptr::read(root.active_paging_info as *const PagingInfo)
    };
    let target_paging = unsafe {
        core::ptr::read(root.target_paging_info as *const PagingInfo)
    };
    if allocator.flags != 1
        || allocator.generation == 0
        || access.mappings_pointer == 0
        || access.mappings_pointer & 7 != 0
        || access.mapping_capacity == 0
        || access.mapping_capacity > PAGE_ACCESS_MAX_MAPPINGS
        || active_paging.flags & PAGING_FLAG_VALID == 0
        || !matches!(active_paging.virtual_address_bits, 48 | 57)
        || target_paging.root_physical == 0
        || target_paging.root_physical & (PAGE_SIZE - 1) != 0
    {
        return 0;
    }

    // SAFETY: the caller supplies a writable page-access header and mapping
    // table. page_access_init revalidates both spans and the allocator header.
    if unsafe {
        page_access_init(
            root.page_access_info,
            access.mappings_pointer,
            access.mapping_capacity,
            root.allocator_info,
            active_paging.virtual_address_bits,
        )
    } != 1
    {
        return 0;
    }

    let root_page = target_paging.root_physical;
    // SAFETY: alias resolver verifies the complete active-root identity mapping
    // and WB policy before its identity alias is registered.
    let root_alias = unsafe {
        page_allocator_mapping_resolve_writable_alias(root_page, alias_context)
    };
    if root_alias != root_page
        || unsafe {
            page_access_register_verified(
                root.page_access_info,
                root.allocator_info,
                root_alias,
                root_page,
                1,
                PAGE_OWNER_PAGE_TABLE,
            )
        } != 1
    {
        return 0;
    }

    let data_pages = if data_base == 0 {
        0
    } else {
        if data_page_count == 0 || data_page_count > u64::from(PAGE_ACCESS_MAX_MAPPINGS) {
            return 0;
        }
        let Some(data_bytes) = data_page_count.checked_mul(PAGE_SIZE) else {
            return 0;
        };
        if data_base & (PAGE_SIZE - 1) != 0
            || data_base.checked_add(data_bytes).is_none()
        {
            return 0;
        }
        data_page_count
    };

    for index in 0..data_pages {
        let Some(offset) = index.checked_mul(PAGE_SIZE) else {
            return 0;
        };
        let Some(physical) = data_base.checked_add(offset) else {
            return 0;
        };
        // SAFETY: each page is independently checked as a writable,
        // supervisor identity alias with effective WB cache policy.
        let alias = unsafe {
            page_allocator_mapping_resolve_writable_alias(physical, alias_context)
        };
        if alias != physical
            || unsafe {
                page_access_register_verified(
                    root.page_access_info,
                    root.allocator_info,
                    alias,
                    physical,
                    1,
                    PAGE_OWNER_GENERIC,
                )
            } != 1
        {
            return 0;
        }
    }

    let mut table_count = 0u32;
    if table_cookie != 0 {
        if !readable_record(
            table_cookie,
            core::mem::size_of::<PageAllocatorTableCookie>(),
            8,
        ) {
            return 0;
        }
        // SAFETY: the table-allocation journal header is a validated record.
        let cookie = unsafe {
            core::ptr::read(table_cookie as *const PageAllocatorTableCookie)
        };
        if cookie.flags != PAGE_ALLOCATOR_TABLE_COOKIE_VALID
            || cookie.reserved != 0
            || cookie.table_count > cookie.table_capacity
            || cookie.table_count > PAGE_ACCESS_MAX_MAPPINGS
        {
            return 0;
        }
        table_count = cookie.table_count;
        if table_count != 0 {
            if !readable_record(
                cookie.table_pages_pointer,
                (table_count as usize) * core::mem::size_of::<u64>(),
                8,
            ) {
                return 0;
            }
            for index in 0..table_count {
                // SAFETY: the count-bounded pointer array has been checked.
                let physical = unsafe {
                    core::ptr::read(
                        (cookie.table_pages_pointer as *const u64).add(index as usize)
                    )
                };
                if physical == 0 || physical & (PAGE_SIZE - 1) != 0 {
                    return 0;
                }
                // SAFETY: independently validate the page-table page's identity alias.
                let alias = unsafe {
                    page_allocator_mapping_resolve_writable_alias(physical, alias_context)
                };
                if alias != physical
                    || unsafe {
                        page_access_register_verified(
                            root.page_access_info,
                            root.allocator_info,
                            alias,
                            physical,
                            1,
                            PAGE_OWNER_PAGE_TABLE,
                        )
                    } != 1
                {
                    return 0;
                }
            }
        }
    }

    let expected = match table_count.checked_add(1)
        .and_then(|count| count.checked_add(data_pages as u32))
    {
        Some(value) => value,
        None => return 0,
    };
    // SAFETY: initialization and every registration wrote the validated
    // PAGE_ACCESS_INFO header in caller-owned storage.
    let result = unsafe {
        core::ptr::read(root.page_access_info as *const PageAccessInfo)
    };
    if result.mapping_count != expected
        || result.allocator_generation != allocator.generation
    {
        return 0;
    }
    1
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
