//! ABI adapters and verified resolvers for allocator-backed mapping callbacks.


// The flat kernel has no GOT. Resolve addresses with a RIP-relative LEA,
// leaving the host shared library to use its normal dynamic relocations.
#[cfg(target_os = "none")]
macro_rules! callback_address {
    ($symbol:ident) => {{
        let address: u64;
        // SAFETY: LEA only computes the address of the named symbol.
        unsafe {
            core::arch::asm!("lea {}, [rip + {}]", out(reg) address, sym $symbol,
                options(nomem, nostack, preserves_flags));
        }
        address
    }};
}

#[cfg(not(target_os = "none"))]
macro_rules! callback_address {
    ($symbol:ident) => { $symbol as *const () as u64 };
}

fn mapping_data_slot() -> *mut u64 {
    #[cfg(target_os = "none")]
    { callback_address!(page_allocator_inactive_mapping_data_base) as *mut u64 }
    #[cfg(not(target_os = "none"))]
    { core::ptr::addr_of_mut!(page_allocator_inactive_mapping_data_base) }
}

fn lock_address() -> u64 {
    #[cfg(target_os = "none")]
    { callback_address!(paging_global_mutation_lock) }
    #[cfg(not(target_os = "none"))]
    { core::ptr::addr_of_mut!(paging_global_mutation_lock) as u64 }
}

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
pub(crate) struct AliasContext {
    pub(crate) active_paging_info: u64,
    pub(crate) resolver_cookie: u64,
    pub(crate) cache_policy_info: u64,
    pub(crate) flags: u32,
    pub(crate) reserved: u32,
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
pub(crate) struct AllocatorRootSmokeContext {
    pub(super) allocator_info: u64,
    pub(super) page_access_info: u64,
    pub(super) active_paging_info: u64,
    pub(super) resolver_cookie: u64,
    pub(super) cache_policy_info: u64,
    pub(super) root_set: u64,
    pub(super) target_paging_info: u64,
    pub(super) root_descriptor: u64,
    pub(super) space_info: u64,
    pub(super) space_context: u64,
    pub(super) mapping_storage: u64,
    pub(super) mapping_capacity: u32,
    pub(super) flags: u32,
    pub(super) reserved: u64,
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
pub(crate) struct PageAccessInfo {
    pub(crate) flags: u32,
    pub(crate) last_error: u32,
    pub(crate) mapping_count: u32,
    pub(crate) mapping_capacity: u32,
    pub(crate) mappings_pointer: u64,
    pub(crate) allocator_generation: u64,
    virtual_address_bits: u32,
    reserved: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(crate) struct PageAllocatorTableCookie {
    pub(crate) allocator_info: u64,
    pub(crate) table_pages_pointer: u64,
    pub(crate) table_capacity: u32,
    pub(crate) table_count: u32,
    pub(crate) flags: u32,
    pub(crate) reserved: u32,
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
            callback_address!(paging_resolve_uefi_identity),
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
pub(crate) struct DirectAliasContext {
    pub active_paging_info: u64,
    pub direct_map_context: u64,
    pub cache_policy_info: u64,
    pub flags: u32,
    pub reserved: u32,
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
            callback_address!(direct_map_resolve_table),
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


const ROOT_SMOKE_CONTEXT_VALID: u32 = 1;
const ROOT_SET_FLAGS_REQUIRED: u32 = 0b111;
const ROOT_FLAG_VALID: u32 = 1 << 0;
const ROOT_FLAG_INACTIVE: u32 = 1 << 2;
const ROOT_DESCRIPTOR_INACTIVE: u32 = ROOT_FLAG_VALID | ROOT_FLAG_INACTIVE;
const SPACE_CONTEXT_VALID: u32 = 1;
const SPACE_FLAG_VALID: u32 = 1;
const SPACE_FLAG_TLB_FLUSH_REQUIRED: u32 = 1 << 3;
const PAGING_FLAG_UEFI_IDENTITY_VALIDATED: u32 = 1 << 7;
const CACHE_POLICY_REQUIRED: u32 = (1 << 0) | (1 << 1) | (1 << 3);
const ROOT_SET_MAX_ROOTS: u32 = 64;
const ROOT_SMOKE_OUTPUT_PAGES: u64 = 1;
const ROOT_SMOKE_PAGE_QWORDS: u64 = PAGE_SIZE / 8;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct RootSetInfo {
    flags: u32,
    count: u32,
    capacity: u32,
    reserved0: u32,
    generation: u64,
    roots_pointer: u64,
    reserved1: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct RootDescriptor {
    paging_info: u64,
    table_resolver: u64,
    resolver_cookie: u64,
    table_owner_validator: u64,
    owner_cookie: u64,
    flags: u32,
    reserved: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct SpaceInfo {
    flags: u32,
    last_error: u32,
    root_physical: u64,
    generation: u64,
    mapping_count: u32,
    mapping_capacity: u32,
    mappings_pointer: u64,
    pcid: u32,
    level_count: u32,
    activation_generation: u64,
    table_page_release_failures: u32,
    physical_address_bits: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct SpaceContext {
    target_paging_info: u64,
    active_paging_info: u64,
    table_resolver: u64,
    resolver_cookie: u64,
    table_owner_validator: u64,
    table_owner_cookie: u64,
    target_validator: u64,
    target_cookie: u64,
    serialization_lock: u64,
    flags: u32,
    reserved: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct SpaceMapping {
    virtual_base: u64,
    physical_base: u64,
    page_count: u64,
    owner_id: u32,
    map_flags: u32,
    flags: u32,
    reserved: u32,
}

const _: () = {
    assert!(core::mem::size_of::<RootSetInfo>() == 40);
    assert!(core::mem::size_of::<RootDescriptor>() == 48);
    assert!(core::mem::size_of::<SpaceInfo>() == 64);
    assert!(core::mem::size_of::<SpaceContext>() == 80);
    assert!(core::mem::size_of::<SpaceMapping>() == 40);
};

extern "sysv64" {
    static mut paging_global_mutation_lock: u64;
    fn paging_global_lock_try_acquire() -> u32;
    fn paging_global_lock_release();
    fn page_allocator_allocate(
        allocator: u64,
        pages: u64,
        alignment_pages: u64,
        owner: u32,
        output: u64,
    ) -> u32;
    fn page_allocator_release(
        allocator: u64,
        base: u64,
        pages: u64,
        owner: u32,
    ) -> u32;
    fn paging_root_set_register_inactive(set: u64, descriptor: u64) -> u32;
    fn paging_root_set_unregister_inactive(set: u64, root: u64) -> u32;
    // Allocator fixtures use a full inventory. Aperture fixtures inject just
    // the status and may use opaque addresses for their root set.
    #[cfg_attr(not(target_os = "none"), link_name = "page_allocator_host_validate_root_set")]
    fn paging_root_set_validate_locked(set: u64) -> u32;
    fn page_access_zero_owned(
        access_info: u64,
        allocator: u64,
        physical: u64,
        pages: u64,
        owner: u32,
    ) -> u32;
    fn page_allocator_validate_table_owner(
        physical: u64,
        required_owner: u32,
        allocator_info: u64,
    ) -> u32;
    fn page_allocator_validate_mapping_owner(
        physical: u64,
        owner: u32,
        map_flags: u64,
        allocator_info: u64,
    ) -> u32;
    fn paging_space_init(
        info: u64,
        mappings: u64,
        capacity: u32,
        context: u64,
    ) -> u32;
}

#[cfg(target_os = "none")]
unsafe fn root_smoke_interrupt_save_disable() -> u64 {
    let flags: u64;
    // SAFETY: this is a BSP kernel entry; CLI is required while root and
    // allocator metadata are being mutated. The original flags are restored.
    unsafe {
        core::arch::asm!(
            "pushfq",
            "pop {flags}",
            "cli",
            flags = out(reg) flags,
        );
    }
    flags
}

#[cfg(not(target_os = "none"))]
unsafe fn root_smoke_interrupt_save_disable() -> u64 {
    extern "sysv64" {
        static mut paging_smp_host_interrupts_enabled: u32;
    }
    // SAFETY: the host harness serializes this deterministic IF-state fixture.
    unsafe {
        let was_enabled = core::ptr::read_volatile(
            core::ptr::addr_of!(paging_smp_host_interrupts_enabled),
        );
        core::ptr::write_volatile(
            core::ptr::addr_of_mut!(paging_smp_host_interrupts_enabled),
            0,
        );
        if was_enabled == 0 { 0 } else { 1 << 9 }
    }
}

#[cfg(target_os = "none")]
unsafe fn root_smoke_interrupt_restore(flags: u64) {
    // SAFETY: restore exactly the RFLAGS snapshot taken on function entry.
    unsafe {
        core::arch::asm!(
            "push {flags}",
            "popfq",
            flags = in(reg) flags,
        );
    }
}

#[cfg(not(target_os = "none"))]
unsafe fn root_smoke_interrupt_restore(flags: u64) {
    extern "sysv64" {
        static mut paging_smp_host_interrupts_enabled: u32;
    }
    // SAFETY: the host harness serializes this deterministic IF-state fixture.
    unsafe {
        core::ptr::write_volatile(
            core::ptr::addr_of_mut!(paging_smp_host_interrupts_enabled),
            u32::from(flags & (1 << 9) != 0),
        );
    }
}

fn spans_disjoint(a: u64, a_len: u64, b: u64, b_len: u64) -> bool {
    if a_len == 0 || b_len == 0 {
        return false;
    }
    match (a.checked_add(a_len), b.checked_add(b_len)) {
        (Some(a_end), Some(b_end)) => a >= b_end || b >= a_end,
        _ => false,
    }
}

unsafe fn root_smoke_read_allocator(address: u64) -> Option<PageAllocatorInfo> {
    if !readable_record(address, core::mem::size_of::<PageAllocatorInfo>(), 8) {
        return None;
    }
    // SAFETY: validated aligned allocator record; caller pins the record.
    Some(unsafe { core::ptr::read_volatile(address as *const PageAllocatorInfo) })
}

unsafe fn root_smoke_cleanup(
    root: &AllocatorRootSmokeContext,
    root_page: u64,
    allocated: bool,
    registered: bool,
) -> bool {
    if registered {
        // SAFETY: the descriptor was registered by this call and root_page
        // identifies that exact inactive root in the sealed inventory.
        if unsafe { paging_root_set_unregister_inactive(root.root_set, root_page) } != 0 {
            return false;
        }
        // SAFETY: space_info was validated before the root was registered.
        unsafe {
            core::ptr::write_volatile(
                root.space_info as *mut u32,
                0,
            );
        }
    }

    if allocated {
        if unsafe { paging_global_lock_try_acquire() } != 1 {
            return false;
        }
        // SAFETY: the page remains allocator-owned until this exact release.
        let released = unsafe {
            page_allocator_release(
                root.allocator_info,
                root_page,
                ROOT_SMOKE_OUTPUT_PAGES,
                PAGE_OWNER_PAGE_TABLE,
            )
        };
        // SAFETY: this invocation acquired the shared lock immediately above.
        unsafe { paging_global_lock_release() };
        if released != 1 {
            return false;
        }
        // Rebase the access registry to the allocator generation after release.
        // SAFETY: every record and storage extent was validated by the caller.
        // SAFETY: the released allocator record and existing access header
        // remain resident; the active paging record supplied the width.
        let active = unsafe {
            core::ptr::read_volatile(root.active_paging_info as *const PagingInfo)
        };
        let access = unsafe {
            core::ptr::read_volatile(root.page_access_info as *const PageAccessInfo)
        };
        // SAFETY: page_access_init validates the destination, table and allocator.
        if unsafe {
            page_access_init(
                root.page_access_info,
                access.mappings_pointer,
                access.mapping_capacity,
                root.allocator_info,
                active.virtual_address_bits,
            )
        } != 1
        {
            return false;
        }
    }
    true
}

/// Construct one zeroed, allocator-owned root and register an empty inactive
/// paging space without activating it.
///
/// RDI=PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT *, EAX=0 on success or the bounded
/// startup stage code used by the serial/READY gate.
///
/// # Safety
/// The context and every referenced record/table must remain resident. The
/// allocator's page tables and physical identity mapping must be live. This
/// routine temporarily disables interrupts and restores the caller's RFLAGS.
#[no_mangle]
pub unsafe extern "sysv64" fn page_allocator_inactive_root_smoke(
    context_address: u64,
) -> u32 {
    if !readable_record(
        context_address,
        core::mem::size_of::<AllocatorRootSmokeContext>(),
        8,
    ) {
        return 1;
    }

    // SAFETY: the 104-byte context extent is aligned and non-wrapping.
    let root = unsafe {
        core::ptr::read(context_address as *const AllocatorRootSmokeContext)
    };
    // SAFETY: preserve entry IF and keep the multi-step root transaction atomic.
    let saved_flags = unsafe { root_smoke_interrupt_save_disable() };
    let mut root_page = 0u64;
    let mut allocated = false;
    let mut registered = false;
    let mut result = 1u32;

    'smoke: {
        if root.flags != ROOT_SMOKE_CONTEXT_VALID || root.reserved != 0 {
            break 'smoke;
        }
        if !readable_record(root.allocator_info, core::mem::size_of::<PageAllocatorInfo>(), 8)
            || !readable_record(root.page_access_info, core::mem::size_of::<PageAccessInfo>(), 8)
            || !readable_record(root.active_paging_info, core::mem::size_of::<PagingInfo>(), 8)
            || !readable_record(root.resolver_cookie, core::mem::size_of::<UefiResolverContext>(), 8)
            || !readable_record(root.cache_policy_info, 152, 8)
            || !readable_record(root.root_set, core::mem::size_of::<RootSetInfo>(), 8)
            || !readable_record(root.target_paging_info, core::mem::size_of::<PagingInfo>(), 8)
            || !readable_record(root.root_descriptor, core::mem::size_of::<RootDescriptor>(), 8)
            || !readable_record(root.space_info, core::mem::size_of::<SpaceInfo>(), 8)
            || !readable_record(root.space_context, core::mem::size_of::<SpaceContext>(), 8)
        {
            break 'smoke;
        }

        // SAFETY: the aligned records above are resident for this smoke call.
        let allocator = unsafe { root_smoke_read_allocator(root.allocator_info) };
        let Some(allocator) = allocator else { break 'smoke };
        let access = unsafe {
            core::ptr::read(root.page_access_info as *const PageAccessInfo)
        };
        let active = unsafe {
            core::ptr::read(root.active_paging_info as *const PagingInfo)
        };
        let resolver = unsafe {
            core::ptr::read(root.resolver_cookie as *const UefiResolverContext)
        };
        let cache_flags = unsafe {
            core::ptr::read_volatile(root.cache_policy_info as *const u32)
        };
        let cache_physical_bits = unsafe {
            core::ptr::read_volatile((root.cache_policy_info + 8) as *const u32)
        };
        let roots = unsafe { core::ptr::read(root.root_set as *const RootSetInfo) };
        let target = root.target_paging_info;
        let mapping_bytes = u64::from(root.mapping_capacity)
            .checked_mul(core::mem::size_of::<SpaceMapping>() as u64);
        let Some(mapping_bytes) = mapping_bytes else { break 'smoke };
        let map_end = root.mapping_storage.checked_add(mapping_bytes);
        let Some(map_end) = map_end else { break 'smoke };
        let mapping_bytes_u64 = mapping_bytes;

        if allocator.flags != 1
            || access.flags != 1
            || access.reserved != 0
            || access.mappings_pointer == 0
            || access.mappings_pointer & 7 != 0
            || access.mapping_capacity == 0
            || access.mapping_capacity > PAGE_ACCESS_MAX_MAPPINGS
            || access.mappings_pointer.checked_add(
                u64::from(access.mapping_capacity) * 32
            ).is_none()
            || active.flags & PAGING_FLAG_VALID == 0
            || active.reserved != 0
            || !matches!((active.level_count, active.virtual_address_bits), (4, 48) | (5, 57))
            || !(32..=52).contains(&active.physical_address_bits)
            || resolver.paging_info != root.active_paging_info
            || cache_flags & CACHE_POLICY_REQUIRED != CACHE_POLICY_REQUIRED
            || cache_physical_bits != active.physical_address_bits
            || roots.flags != ROOT_SET_FLAGS_REQUIRED
            || roots.reserved0 != 0
            || roots.reserved1 != 0
            || roots.count == 0
            || roots.count >= roots.capacity
            || roots.capacity > ROOT_SET_MAX_ROOTS
            || roots.generation == 0
            || roots.generation == u64::MAX
            || roots.roots_pointer == 0
            || roots.roots_pointer & 7 != 0
            || roots.roots_pointer.checked_add(
                u64::from(roots.capacity) * core::mem::size_of::<RootDescriptor>() as u64
            ).is_none()
            || root.mapping_storage == 0
            || root.mapping_storage & 7 != 0
            || root.mapping_capacity == 0
            || root.mapping_capacity > PAGE_ACCESS_MAX_MAPPINGS
            || mapping_bytes_u64 == 0
            || root.mapping_storage >= map_end
        {
            break 'smoke;
        }

        // All scratch/output records must be distinct; an overlapping record
        // could otherwise turn a later publication into metadata corruption.
        let root_rows_bytes = u64::from(roots.capacity)
            .checked_mul(core::mem::size_of::<RootDescriptor>() as u64);
        let Some(root_rows_bytes) = root_rows_bytes else { break 'smoke };
        let ranges = [
            (root.page_access_info, core::mem::size_of::<PageAccessInfo>() as u64),
            (root.active_paging_info, core::mem::size_of::<PagingInfo>() as u64),
            (root.resolver_cookie, core::mem::size_of::<UefiResolverContext>() as u64),
            (root.cache_policy_info, 152),
            (root.root_set, core::mem::size_of::<RootSetInfo>() as u64),
            (roots.roots_pointer, root_rows_bytes),
            (root.target_paging_info, core::mem::size_of::<PagingInfo>() as u64),
            (root.root_descriptor, core::mem::size_of::<RootDescriptor>() as u64),
            (root.space_info, core::mem::size_of::<SpaceInfo>() as u64),
            (root.space_context, core::mem::size_of::<SpaceContext>() as u64),
            (root.mapping_storage, mapping_bytes_u64),
        ];
        for i in 0..ranges.len() {
            for j in i + 1..ranges.len() {
                if !spans_disjoint(ranges[i].0, ranges[i].1, ranges[j].0, ranges[j].1) {
                    break 'smoke;
                }
            }
        }

        // The first inventory row must identify the current live root, and
        // every existing row must be a distinct, bounded descriptor.
        let Some(active_descriptor_bytes) = u64::from(roots.count)
            .checked_mul(core::mem::size_of::<RootDescriptor>() as u64) else {
            break 'smoke;
        };
        if roots.roots_pointer.checked_add(active_descriptor_bytes).is_none() {
            break 'smoke;
        }

        result = 2;
        if unsafe { paging_global_lock_try_acquire() } != 1 {
            break 'smoke;
        }
        let allocation = unsafe {
            page_allocator_allocate(
                root.allocator_info,
                1,
                1,
                PAGE_OWNER_PAGE_TABLE,
                &mut root_page as *mut u64 as u64,
            )
        };
        unsafe { paging_global_lock_release() };
        if allocation != 1 {
            break 'smoke;
        }
        allocated = true;
        if root_page == 0 || root_page & (PAGE_SIZE - 1) != 0 {
            result = 2;
            break 'smoke;
        }

        result = 3;
        let mut walk = WalkResult::default();
        if unsafe {
            paging_walk_virtual(
                root.active_paging_info,
                root_page,
                callback_address!(paging_resolve_uefi_identity),
                root.resolver_cookie,
                &mut walk,
            )
        } != 0
            || walk.physical_address != root_page
        {
            break 'smoke;
        }
        let pat_mask = match walk.page_size {
            PAGE_SIZE => PAT_SMALL_FORBIDDEN,
            0x20_0000 | 0x4000_0000 => PAT_LARGE_FORBIDDEN,
            _ => {
                break 'smoke;
            }
        };
        if walk.leaf_entry & pat_mask != 0
            || walk.effective_flags & (PAGING_RESULT_PRESENT | PAGING_RESULT_WRITABLE)
                != (PAGING_RESULT_PRESENT | PAGING_RESULT_WRITABLE)
            || walk.effective_flags & PAGING_RESULT_USER != 0
        {
            break 'smoke;
        }

        result = 4;
        if unsafe { cache_policy_range_is_wb(root.cache_policy_info, root_page, PAGE_SIZE) } != 0 {
            break 'smoke;
        }

        result = 5;
        if unsafe {
            page_access_init(
                root.page_access_info,
                access.mappings_pointer,
                access.mapping_capacity,
                root.allocator_info,
                active.virtual_address_bits,
            )
        } != 1
        {
            break 'smoke;
        }

        result = 6;
        if unsafe {
            page_access_register_verified(
                root.page_access_info,
                root.allocator_info,
                root_page,
                root_page,
                1,
                PAGE_OWNER_PAGE_TABLE,
            )
        } != 1
        {
            break 'smoke;
        }

        result = 7;
        if unsafe {
            page_access_zero_owned(
                root.page_access_info,
                root.allocator_info,
                root_page,
                1,
                PAGE_OWNER_PAGE_TABLE,
            )
        } != 1
        {
            break 'smoke;
        }

        result = 8;
        for index in 0..ROOT_SMOKE_PAGE_QWORDS {
            let Some(address) = root_page.checked_add(index * 8) else {
                break 'smoke;
            };
            // SAFETY: the registry just proved the page is a writable active
            // identity mapping and page_access_zero_owned initialized it.
            if unsafe { core::ptr::read_volatile(address as *const u64) } != 0 {
                break 'smoke;
            }
        }
        result = 9;
        if !readable_record(target, core::mem::size_of::<PagingInfo>(), 8)
            || !spans_disjoint(target, core::mem::size_of::<PagingInfo>() as u64,
                root.active_paging_info, core::mem::size_of::<PagingInfo>() as u64)
        {
            break 'smoke;
        }
        // SAFETY: active and target paging records are disjoint validated ranges.
        unsafe {
            core::ptr::copy_nonoverlapping(
                root.active_paging_info as *const PagingInfo,
                target as *mut PagingInfo,
                1,
            );
            let target_info = &mut *(target as *mut PagingInfo);
            target_info.root_physical = root_page;
            target_info.cr3_raw = (target_info.cr3_raw & 0xFFF) | root_page;
            target_info.flags &= !PAGING_FLAG_UEFI_IDENTITY_VALIDATED;
            target_info.last_error = 0;
            target_info.reserved = 0;
        }

        let descriptor = RootDescriptor {
            paging_info: target,
            table_resolver: callback_address!(paging_resolve_uefi_identity),
            resolver_cookie: root.resolver_cookie,
            table_owner_validator: callback_address!(page_allocator_validate_table_owner),
            owner_cookie: root.allocator_info,
            flags: ROOT_DESCRIPTOR_INACTIVE,
            reserved: 0,
        };
        // SAFETY: the caller provided a separate aligned descriptor scratch.
        unsafe { core::ptr::write(root.root_descriptor as *mut RootDescriptor, descriptor) };

        result = 9;
        if unsafe {
            paging_root_set_register_inactive(root.root_set, root.root_descriptor)
        } != 0
        {
            break 'smoke;
        }
        registered = true;

        result = 10;
        if unsafe { paging_global_lock_try_acquire() } != 1 {
            break 'smoke;
        }
        let valid_set = unsafe { paging_root_set_validate_locked(root.root_set) };
        unsafe { paging_global_lock_release() };
        if valid_set != 1 {
            break 'smoke;
        }
        let current_set = unsafe { core::ptr::read(root.root_set as *const RootSetInfo) };
        let Some(expected_count) = roots.count.checked_add(1) else {
            break 'smoke;
        };
        let Some(expected_generation) = roots.generation.checked_add(1) else {
            break 'smoke;
        };
        if current_set.count != expected_count || current_set.generation != expected_generation {
            break 'smoke;
        }
        let Some(descriptor_offset) = u64::from(roots.count)
            .checked_mul(core::mem::size_of::<RootDescriptor>() as u64) else {
            break 'smoke;
        };
        let Some(descriptor_address) = roots.roots_pointer.checked_add(descriptor_offset) else {
            break 'smoke;
        };
        // SAFETY: count was below capacity and root-set registration appended exactly one row.
        let appended = unsafe { core::ptr::read(descriptor_address as *const RootDescriptor) };
        if appended.paging_info != target
            || appended.flags != ROOT_DESCRIPTOR_INACTIVE
            || appended.owner_cookie != root.allocator_info
        {
            break 'smoke;
        }

        result = 11;
        let space_context = SpaceContext {
            target_paging_info: target,
            active_paging_info: root.active_paging_info,
            table_resolver: callback_address!(paging_resolve_uefi_identity),
            resolver_cookie: root.resolver_cookie,
            table_owner_validator: callback_address!(page_allocator_validate_table_owner),
            table_owner_cookie: root.allocator_info,
            target_validator: callback_address!(page_allocator_validate_mapping_owner),
            target_cookie: root.allocator_info,
            serialization_lock: lock_address(),
            flags: SPACE_CONTEXT_VALID,
            reserved: 0,
        };
        // SAFETY: the aligned context scratch is validated and is not shared.
        unsafe {
            core::ptr::write(root.space_context as *mut SpaceContext, space_context);
        }
        if unsafe {
            paging_space_init(
                root.space_info,
                root.mapping_storage,
                root.mapping_capacity,
                root.space_context,
            )
        } != 0
        {
            break 'smoke;
        }

        // The bootstrap result must remain a valid, empty and never-activated space.
        // SAFETY: paging_space_init succeeded in caller-owned writable storage.
        let space = unsafe { core::ptr::read(root.space_info as *const SpaceInfo) };
        if space.flags != (SPACE_FLAG_VALID | SPACE_FLAG_TLB_FLUSH_REQUIRED)
            || space.last_error != 0
            || space.root_physical != root_page
            || space.generation != 1
            || space.mapping_count != 0
            || space.mappings_pointer != root.mapping_storage
            || space.mapping_capacity != root.mapping_capacity
        {
            break 'smoke;
        }

        result = 0;
    }

    if result != 0 && allocated {
        let cleanup_ok = unsafe { root_smoke_cleanup(&root, root_page, allocated, registered) };
        if !cleanup_ok {
            result = 0xFF;
        }
    }
    // SAFETY: restore the entry IF state after the complete register/release path.
    unsafe { root_smoke_interrupt_restore(saved_flags) };
    result
}


const MAPPING_SMOKE_CONTEXT_VALID: u32 = 1;
const MAPPING_SMOKE_PAGE_COUNT: u64 = 4;
const MAPPING_SMOKE_TABLE_CAPACITY: u32 = 4;
const MAPPING_SMOKE_MMIO_REGISTRY_READY: u32 = 1;
const MAPPING_SMOKE_EDIT_VALID: u32 = 1;
const MAPPING_SMOKE_COMMIT_VALID: u32 = 1;
const MAPPING_SMOKE_TABLE_ALLOC_VALID: u32 = 1;
const MAPPING_SMOKE_UNMAP_VALID: u32 = 1;
const MAPPING_SMOKE_MAP_USER: u32 = 1 << 1;
const MAPPING_SMOKE_MAP_WRITE: u32 = 1 << 0;
const MAPPING_SMOKE_MAP_NX: u32 = 1 << 2;
const MAPPING_SMOKE_PLAN_VALID: u32 = 1;
const MAPPING_SMOKE_PLAN_MISSING: u32 = 1 << 1;
const MAPPING_SMOKE_PLAN_COMMITTED: u32 = 1 << 2;
const MAPPING_SMOKE_SPACE_MAP_VALID: u32 = 1;
const MAPPING_SMOKE_SPACE_VALID: u32 = 1;
const MAPPING_SMOKE_SPACE_TLB_FLUSH_REQUIRED: u32 = 1 << 3;
const MAPPING_SMOKE_ERROR_NOT_PRESENT: u32 = 7;
const MAPPING_SMOKE_LEAF_FORBIDDEN: u64 = (1 << 3) | (1 << 4) | (1 << 7) | (1 << 8);

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(super) struct MappingSmokeContext {
    pub(super) root_context: u64,
    pub(super) mmio_registry: u64,
    pub(super) virtual_address: u64,
    pub(super) flags: u32,
    pub(super) reserved: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(crate) struct MmioRegistryInfo {
    flags: u32,
    capacity: u32,
    active_count: u32,
    lock: u32,
    entries_pointer: u64,
    next_generation: u64,
    reserved0: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct MappingEditContext {
    paging_info: u64,
    table_resolver: u64,
    resolver_cookie: u64,
    target_validator: u64,
    target_cookie: u64,
    target_owner_id: u32,
    flags: u32,
    reserved: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct MappingEditPlan {
    virtual_address: u64,
    physical_address: u64,
    leaf_entry: u64,
    parent_table_physical: u64,
    indices: [u64; 5],
    level_count: u32,
    missing_level: u32,
    map_flags: u32,
    owner_id: u32,
    plan_flags: u32,
    reserved: u32,
    root_physical: u64,
    cr3_raw: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct MappingCommitContext {
    edit_context: u64,
    active_paging_info: u64,
    table_owner_validator: u64,
    table_owner_cookie: u64,
    writable_alias_resolver: u64,
    writable_cookie: u64,
    serialization_lock: u64,
    flags: u32,
    table_owner_id: u32,
    reserved: u64,
    mmio_registry: u64,
    mmio_handle: u64,
    cache_policy: u64,
    reserved2: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct MappingTableAllocContext {
    allocate_page: u64,
    allocate_cookie: u64,
    release_page: u64,
    release_cookie: u64,
    flags: u32,
    reserved: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct MappingRequest {
    virtual_base: u64,
    physical_base: u64,
    page_count: u64,
    owner_id: u32,
    map_flags: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct MappingUnmapContext {
    space_context: u64,
    writable_alias_resolver: u64,
    writable_cookie: u64,
    release_table_page: u64,
    release_cookie: u64,
    reclaimed_count: u32,
    leaked_count: u32,
    flags: u32,
    reserved: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct MappingTableAllocation {
    success: u64,
    physical: u64,
}

const _: () = {
    assert!(core::mem::size_of::<MappingSmokeContext>() == 32);
    assert!(core::mem::size_of::<MmioRegistryInfo>() == 40);
    assert!(core::mem::size_of::<MappingEditContext>() == 56);
    assert!(core::mem::size_of::<MappingEditPlan>() == 112);
    assert!(core::mem::size_of::<MappingCommitContext>() == 104);
    assert!(core::mem::size_of::<MappingTableAllocContext>() == 40);
    assert!(core::mem::size_of::<MappingRequest>() == 32);
    assert!(core::mem::size_of::<MappingUnmapContext>() == 56);
    assert!(core::mem::size_of::<MappingTableAllocation>() == 16);
};

extern "sysv64" {
    fn paging_plan_map_4k(
        edit_context: u64,
        virtual_address: u64,
        physical_address: u64,
        map_flags: u32,
        output: *mut MappingEditPlan,
    ) -> u32;
    fn paging_commit_map_full(
        commit_context: u64,
        plan: u64,
        allocation_context: u64,
    ) -> u32;
    fn paging_space_register_verified(
        space_info: u64,
        space_context: u64,
        request: u64,
    ) -> u32;
    fn paging_space_unmap_page(
        space_info: u64,
        unmap_context: u64,
        virtual_address: u64,
        owner: u32,
    ) -> u32;
    fn paging_space_checked_table_resolver(table: u64, context: u64) -> u64;
    fn page_allocator_mapping_table_allocate(
        owner: u32,
        cookie: u64,
    ) -> MappingTableAllocation;
    fn page_allocator_mapping_table_release(
        page: u64,
        owner: u32,
        cookie: u64,
    ) -> u32;
}

fn mapping_smoke_canonical(address: u64, bits: u32) -> bool {
    if bits != 48 && bits != 57 {
        return false;
    }
    let shift = 64 - bits;
    (((address << shift) as i64) >> shift) as u64 == address
}

unsafe fn mapping_smoke_leaf_matches(
    target_paging_info: u64,
    space_context: u64,
    virtual_address: u64,
    physical_address: u64,
    map_flags: u32,
) -> bool {
    if !readable_record(target_paging_info, core::mem::size_of::<PagingInfo>(), 8) {
        return false;
    }
    // SAFETY: the checked target paging record remains pinned during this walk.
    let target = unsafe { core::ptr::read(target_paging_info as *const PagingInfo) };
    if !(32..=52).contains(&target.physical_address_bits) {
        return false;
    }
    let address_mask = ((1u64 << target.physical_address_bits) - 1) & !(PAGE_SIZE - 1);
    let mut walk = WalkResult::default();
    // SAFETY: the target record and checked resolver context remain pinned by
    // the mapping-smoke caller. The output is a disjoint local record.
    if unsafe {
        paging_walk_virtual(
            target_paging_info,
            virtual_address,
            callback_address!(paging_space_checked_table_resolver),
            space_context,
            &mut walk,
        )
    } != 0
        || walk.physical_address != physical_address
        || walk.page_size != PAGE_SIZE
        || walk.leaf_entry & MAPPING_SMOKE_LEAF_FORBIDDEN != 0
    {
        return false;
    }
    let expected_write = map_flags & MAPPING_SMOKE_MAP_WRITE != 0;
    let expected_user = map_flags & MAPPING_SMOKE_MAP_USER != 0;
    let expected_nx = map_flags & MAPPING_SMOKE_MAP_NX != 0;
    let leaf = walk.leaf_entry;
    let effective = walk.effective_flags;
    leaf & 1 != 0
        && (leaf & (1 << 1) != 0) == expected_write
        && (leaf & (1 << 2) != 0) == expected_user
        && (leaf & (1 << 63) != 0) == expected_nx
        && effective & PAGING_RESULT_PRESENT != 0
        && (effective & PAGING_RESULT_WRITABLE != 0) == expected_write
        && (effective & PAGING_RESULT_USER != 0) == expected_user
        && (effective & PAGING_RESULT_NO_EXECUTE != 0) == expected_nx
        && leaf & address_mask == physical_address
}

unsafe fn mapping_smoke_absent(
    target_paging_info: u64,
    space_context: u64,
    virtual_address: u64,
) -> bool {
    let mut walk = WalkResult::default();
    // SAFETY: all walk inputs are pinned by the smoke caller.
    let status = unsafe {
        paging_walk_virtual(
            target_paging_info,
            virtual_address,
            callback_address!(paging_space_checked_table_resolver),
            space_context,
            &mut walk,
        )
    };
    status == MAPPING_SMOKE_ERROR_NOT_PRESENT
}

unsafe fn mapping_smoke_space_row(
    space_info: u64,
    index: u32,
) -> Option<SpaceMapping> {
    if !readable_record(space_info, core::mem::size_of::<SpaceInfo>(), 8) {
        return None;
    }
    // SAFETY: the caller has validated and pinned the space header.
    let info = unsafe { core::ptr::read_volatile(space_info as *const SpaceInfo) };
    if info.mapping_count > info.mapping_capacity
        || info.mapping_capacity == 0
        || info.mapping_capacity > PAGE_ACCESS_MAX_MAPPINGS
        || info.mappings_pointer == 0
        || info.mappings_pointer & 7 != 0
        || index >= info.mapping_count
    {
        return None;
    }
    let bytes = u64::from(info.mapping_capacity)
        .checked_mul(core::mem::size_of::<SpaceMapping>() as u64)?;
    if !readable_record(info.mappings_pointer, bytes as usize, 8) {
        return None;
    }
    let offset = u64::from(index)
        .checked_mul(core::mem::size_of::<SpaceMapping>() as u64)?;
    let address = info.mappings_pointer.checked_add(offset)?;
    if !readable_record(address, core::mem::size_of::<SpaceMapping>(), 8) {
        return None;
    }
    // SAFETY: index is below the checked count and capacity; row span is bounded.
    Some(unsafe { core::ptr::read_volatile(address as *const SpaceMapping) })
}

unsafe fn mapping_smoke_rows_match(
    space_info: u64,
    expected_count: u32,
    first_va: u64,
    first_pa: u64,
    first_pages: u64,
    first_flags: u32,
    second_va: u64,
    second_pa: u64,
    second_pages: u64,
    second_flags: u32,
) -> bool {
    // SAFETY: the caller pins the space header and row storage.
    let info = unsafe { core::ptr::read_volatile(space_info as *const SpaceInfo) };
    if info.mapping_count != expected_count || info.last_error != 0 {
        return false;
    }
    if expected_count == 0 {
        return true;
    }
    // SAFETY: the first row is within the validated count.
    let Some(first) = (unsafe { mapping_smoke_space_row(space_info, 0) }) else {
        return false;
    };
    if first.virtual_base != first_va
        || first.physical_base != first_pa
        || first.page_count != first_pages
        || first.owner_id != PAGE_OWNER_GENERIC
        || first.map_flags != first_flags
        || first.flags != MAPPING_SMOKE_SPACE_MAP_VALID
        || first.reserved != 0
    {
        return false;
    }
    if expected_count == 1 {
        return true;
    }
    // SAFETY: the second row is within the validated count.
    let Some(second) = (unsafe { mapping_smoke_space_row(space_info, 1) }) else {
        return false;
    };
    second.virtual_base == second_va
        && second.physical_base == second_pa
        && second.page_count == second_pages
        && second.owner_id == PAGE_OWNER_GENERIC
        && second.map_flags == second_flags
        && second.flags == MAPPING_SMOKE_SPACE_MAP_VALID
        && second.reserved == 0
}

/// Exercise the full inactive-root mapping transaction and its unmap/reclaim path.
///
/// The four caller-owned data pages are mapped as two disjoint user ranges:
/// two read-only executable pages and two writable NX pages. The smoke then
/// unmaps every page, verifies absent translations and reclaims the shared
/// child-table chain. The root and data pages remain allocator-owned.
///
/// RDI=PAGE_ALLOCATOR_MAPPING_SMOKE_CONTEXT *. EAX=0 on success, otherwise a
/// bounded startup stage/status code. No root activation or CR3 write occurs.
///
/// # Safety
/// All context records, ledgers, cache/MMIO registries, root page tables and
/// allocator metadata must remain resident. The caller is the BSP; this
/// routine disables interrupts temporarily and restores the entry RFLAGS.
#[no_mangle]
pub unsafe extern "sysv64" fn page_allocator_inactive_mapping_smoke(
    context_address: u64,
) -> u32 {
    if !readable_record(
        context_address,
        core::mem::size_of::<MappingSmokeContext>(),
        8,
    ) {
        return 1;
    }
    // SAFETY: validated aligned context record.
    let context = unsafe { core::ptr::read(context_address as *const MappingSmokeContext) };
    // SAFETY: use the same bounded BSP IF gate as the inactive-root smoke.
    let saved_flags = unsafe { root_smoke_interrupt_save_disable() };
    // SAFETY: exported static scratch is one aligned resident qword.
    unsafe {
        core::ptr::write_volatile(
            mapping_data_slot(),
            0,
        );
    }

    let mut result = 1u32;
    let mut data_base = 0u64;
    let mut refresh_eligible = false;
    let mut committed = false;
    let mut table_pages = [0u64; MAPPING_SMOKE_TABLE_CAPACITY as usize];
    let mut table_cookie = PageAllocatorTableCookie::default();
    let mut alias_context = AliasContext::default();

    'smoke: {
        if context.flags != MAPPING_SMOKE_CONTEXT_VALID
            || context.reserved != 0
            || context.root_context == 0
            || context.root_context & 7 != 0
            || !readable_record(
                context.root_context,
                core::mem::size_of::<AllocatorRootSmokeContext>(),
                8,
            )
            || !readable_record(context.mmio_registry, core::mem::size_of::<MmioRegistryInfo>(), 8)
            || context.virtual_address == 0
            || context.virtual_address & (PAGE_SIZE - 1) != 0
        {
            break 'smoke;
        }

        // SAFETY: the root-context record was range/alignment checked above.
        let root = unsafe {
            core::ptr::read(context.root_context as *const AllocatorRootSmokeContext)
        };
        if root.flags != ROOT_SMOKE_CONTEXT_VALID
            || root.reserved != 0
            || !readable_record(root.allocator_info, core::mem::size_of::<PageAllocatorInfo>(), 8)
            || !readable_record(root.page_access_info, core::mem::size_of::<PageAccessInfo>(), 8)
            || !readable_record(root.active_paging_info, core::mem::size_of::<PagingInfo>(), 8)
            || !readable_record(root.resolver_cookie, core::mem::size_of::<UefiResolverContext>(), 8)
            || !readable_record(root.cache_policy_info, 152, 8)
            || !readable_record(root.target_paging_info, core::mem::size_of::<PagingInfo>(), 8)
            || !readable_record(root.space_info, core::mem::size_of::<SpaceInfo>(), 8)
            || !readable_record(root.space_context, core::mem::size_of::<SpaceContext>(), 8)
        {
            break 'smoke;
        }

        // SAFETY: all referenced input records are pinned for this transaction.
        let allocator = unsafe {
            core::ptr::read(root.allocator_info as *const PageAllocatorInfo)
        };
        let active = unsafe {
            core::ptr::read(root.active_paging_info as *const PagingInfo)
        };
        let target = unsafe {
            core::ptr::read(root.target_paging_info as *const PagingInfo)
        };
        let space = unsafe {
            core::ptr::read(root.space_info as *const SpaceInfo)
        };
        let space_context = unsafe {
            core::ptr::read(root.space_context as *const SpaceContext)
        };
        let mmio = unsafe {
            core::ptr::read(context.mmio_registry as *const MmioRegistryInfo)
        };
        let resolver = unsafe {
            core::ptr::read(root.resolver_cookie as *const UefiResolverContext)
        };
        let end = context.virtual_address.checked_add(5 * PAGE_SIZE);
        let Some(virtual_end) = end else { break 'smoke };
        if allocator.flags != 1
            || allocator.generation == 0
            || active.flags & PAGING_FLAG_VALID == 0
            || target.flags & PAGING_FLAG_VALID == 0
            || active.reserved != 0
            || target.reserved != 0
            || !matches!((active.level_count, active.virtual_address_bits), (4, 48) | (5, 57))
            || target.level_count != active.level_count
            || target.virtual_address_bits != active.virtual_address_bits
            || target.physical_address_bits != active.physical_address_bits
            || resolver.paging_info != root.active_paging_info
            || space.flags != (MAPPING_SMOKE_SPACE_VALID | MAPPING_SMOKE_SPACE_TLB_FLUSH_REQUIRED)
            || space.last_error != 0
            || space.root_physical != target.root_physical
            || space.generation != 1
            || space.mapping_count != 0
            || space.mapping_capacity != root.mapping_capacity
            || space.mappings_pointer != root.mapping_storage
            || space_context.target_paging_info != root.target_paging_info
            || space_context.active_paging_info != root.active_paging_info
            || space_context.serialization_lock != lock_address()
            || space_context.flags != SPACE_CONTEXT_VALID
            || space_context.reserved != 0
            || mmio.flags != MAPPING_SMOKE_MMIO_REGISTRY_READY
            || mmio.reserved0 != 0
            || mmio.capacity == 0
            || mmio.capacity > 64
            || mmio.active_count > mmio.capacity
            || mmio.entries_pointer == 0
            || mmio.entries_pointer & 7 != 0
            || mmio.entries_pointer.checked_add(u64::from(mmio.capacity) * 48).is_none()
            || mmio.next_generation == 0
            || !mapping_smoke_canonical(context.virtual_address, target.virtual_address_bits)
            || !mapping_smoke_canonical(virtual_end - 1, target.virtual_address_bits)
        {
            break 'smoke;
        }

        let alias = AliasContext {
            active_paging_info: root.active_paging_info,
            resolver_cookie: root.resolver_cookie,
            cache_policy_info: root.cache_policy_info,
            flags: ALIAS_CONTEXT_VALID,
            reserved: 0,
        };
        alias_context = alias;
        table_cookie = PageAllocatorTableCookie {
            allocator_info: root.allocator_info,
            table_pages_pointer: table_pages.as_mut_ptr() as u64,
            table_capacity: MAPPING_SMOKE_TABLE_CAPACITY,
            table_count: 0,
            flags: PAGE_ALLOCATOR_TABLE_COOKIE_VALID,
            reserved: 0,
        };
        refresh_eligible = true;

        // The allocation callback journal is complete before the first page
        // is claimed; callbacks are invoked by the full-commit implementation.
        result = 2;
        if unsafe { paging_global_lock_try_acquire() } != 1 {
            break 'smoke;
        }
        // SAFETY: output is a distinct aligned local; allocation is serialized.
        let allocated = unsafe {
            page_allocator_allocate(
                root.allocator_info,
                MAPPING_SMOKE_PAGE_COUNT,
                1,
                PAGE_OWNER_GENERIC,
                &mut data_base as *mut u64 as u64,
            )
        };
        // SAFETY: this invocation acquired the shared mutation lock above.
        unsafe { paging_global_lock_release() };
        if allocated != 1
            || data_base == 0
            || data_base & (PAGE_SIZE - 1) != 0
            || data_base.checked_add(MAPPING_SMOKE_PAGE_COUNT * PAGE_SIZE).is_none()
        {
            break 'smoke;
        }

        let edit_context = MappingEditContext {
            paging_info: root.target_paging_info,
            table_resolver: callback_address!(paging_resolve_uefi_identity),
            resolver_cookie: root.resolver_cookie,
            target_validator: callback_address!(page_allocator_validate_mapping_owner),
            target_cookie: root.allocator_info,
            target_owner_id: PAGE_OWNER_GENERIC,
            flags: MAPPING_SMOKE_EDIT_VALID,
            reserved: 0,
        };
        let commit_context = MappingCommitContext {
            edit_context: &edit_context as *const MappingEditContext as u64,
            active_paging_info: root.active_paging_info,
            table_owner_validator: callback_address!(page_allocator_validate_table_owner),
            table_owner_cookie: root.allocator_info,
            writable_alias_resolver: callback_address!(page_allocator_mapping_resolve_writable_alias),
            writable_cookie: &alias_context as *const AliasContext as u64,
            serialization_lock: lock_address(),
            flags: MAPPING_SMOKE_COMMIT_VALID,
            table_owner_id: PAGE_OWNER_PAGE_TABLE,
            reserved: 0,
            mmio_registry: context.mmio_registry,
            mmio_handle: 0,
            cache_policy: root.cache_policy_info,
            reserved2: 0,
        };
        let allocation_context = MappingTableAllocContext {
            allocate_page: callback_address!(page_allocator_mapping_table_allocate),
            allocate_cookie: &mut table_cookie as *mut PageAllocatorTableCookie as u64,
            release_page: callback_address!(page_allocator_mapping_table_release),
            release_cookie: &mut table_cookie as *mut PageAllocatorTableCookie as u64,
            flags: MAPPING_SMOKE_TABLE_ALLOC_VALID,
            reserved: 0,
        };

        // Plan and commit each leaf in order. Only the first page should need
        // a missing intermediate chain; later plans must observe that chain.
        for index in 0..MAPPING_SMOKE_PAGE_COUNT {
            let virtual_page_offset = if index < 2 { index } else { index + 1 };
            let Some(virtual_offset) = virtual_page_offset.checked_mul(PAGE_SIZE) else {
                result = 3;
                break 'smoke;
            };
            let Some(virtual_address) = context.virtual_address.checked_add(virtual_offset) else {
                result = 3;
                break 'smoke;
            };
            let Some(physical_offset) = index.checked_mul(PAGE_SIZE) else {
                result = 3;
                break 'smoke;
            };
            let Some(physical_address) = data_base.checked_add(physical_offset) else {
                result = 3;
                break 'smoke;
            };
            let map_flags = if index < 2 {
                MAPPING_SMOKE_MAP_USER
            } else {
                MAPPING_SMOKE_MAP_USER | MAPPING_SMOKE_MAP_WRITE | MAPPING_SMOKE_MAP_NX
            };
            let mut plan = MappingEditPlan::default();
            // SAFETY: edit context and plan are aligned stack records; all
            // referenced paging and allocator metadata stays pinned.
            let status = unsafe {
                paging_plan_map_4k(
                    &edit_context as *const MappingEditContext as u64,
                    virtual_address,
                    physical_address,
                    map_flags,
                    &mut plan,
                )
            };
            if status != 0 {
                result = status;
                break 'smoke;
            }
            let expected_plan_flags = if index == 0 {
                MAPPING_SMOKE_PLAN_VALID | MAPPING_SMOKE_PLAN_MISSING
            } else {
                MAPPING_SMOKE_PLAN_VALID
            };
            // The first absent entry is in the root. The number of child
            // tables needed beneath that entry is one less than its level.
            let expected_missing = if index == 0 { target.level_count } else { 0 };
            if plan.plan_flags != expected_plan_flags
                || plan.missing_level != expected_missing
                || plan.virtual_address != virtual_address
                || plan.physical_address != physical_address
                || plan.level_count != target.level_count
                || plan.map_flags != map_flags
                || plan.owner_id != PAGE_OWNER_GENERIC
                || plan.root_physical != target.root_physical
                || plan.cr3_raw != target.cr3_raw
                || plan.reserved != 0
            {
                result = 0x70 + index as u32;
                break 'smoke;
            }
            // SAFETY: commit receives the freshly generated plan, both
            // callback contexts and caller-pinned metadata.
            let commit_status = unsafe {
                paging_commit_map_full(
                    &commit_context as *const MappingCommitContext as u64,
                    &mut plan as *mut MappingEditPlan as u64,
                    &allocation_context as *const MappingTableAllocContext as u64,
                )
            };
            if commit_status != 0 {
                result = 0x50 + index as u32;
                break 'smoke;
            }
            committed = true;
            if plan.plan_flags != (MAPPING_SMOKE_PLAN_VALID | MAPPING_SMOKE_PLAN_COMMITTED)
                || plan.missing_level != 0
            {
                result = 0x60 + index as u32;
                break 'smoke;
            }
        }

        if !committed {
            // A first-page plan/commit failure leaves the target tree unchanged.
            if result == 0 {
                result = 3;
            }
            break 'smoke;
        }
        if table_cookie.table_count != target.level_count.saturating_sub(1)
            || table_cookie.table_count > table_cookie.table_capacity
        {
            result = 4;
            break 'smoke;
        }

        // Register the executable RX and writable NX data extents separately.
        let first_request = MappingRequest {
            virtual_base: context.virtual_address,
            physical_base: data_base,
            page_count: 2,
            owner_id: PAGE_OWNER_GENERIC,
            map_flags: MAPPING_SMOKE_MAP_USER,
        };
        // SAFETY: the paging-space pair is pinned and both mappings were just
        // committed and independently verified by the target-root walk.
        if unsafe {
            paging_space_register_verified(
                root.space_info,
                root.space_context,
                &first_request as *const MappingRequest as u64,
            )
        } != 0
        {
            result = 5;
            break 'smoke;
        }
        let Some(second_virtual) = context.virtual_address.checked_add(3 * PAGE_SIZE) else {
            result = 5;
            break 'smoke;
        };
        let Some(second_physical) = data_base.checked_add(2 * PAGE_SIZE) else {
            result = 5;
            break 'smoke;
        };
        let second_request = MappingRequest {
            virtual_base: second_virtual,
            physical_base: second_physical,
            page_count: 2,
            owner_id: PAGE_OWNER_GENERIC,
            map_flags: MAPPING_SMOKE_MAP_USER | MAPPING_SMOKE_MAP_WRITE | MAPPING_SMOKE_MAP_NX,
        };
        // SAFETY: same validated space pair; disjoint second request.
        if unsafe {
            paging_space_register_verified(
                root.space_info,
                root.space_context,
                &second_request as *const MappingRequest as u64,
            )
        } != 0
        {
            result = 5;
            break 'smoke;
        }

        // Both ledger records must be sorted, exact and generation-stamped.
        let Some(expected_second_virtual) = context.virtual_address.checked_add(3 * PAGE_SIZE) else {
            result = 6;
            break 'smoke;
        };
        let Some(expected_second_physical) = data_base.checked_add(2 * PAGE_SIZE) else {
            result = 6;
            break 'smoke;
        };
        if unsafe {
            mapping_smoke_rows_match(
                root.space_info,
                2,
                context.virtual_address,
                data_base,
                2,
                MAPPING_SMOKE_MAP_USER,
                expected_second_virtual,
                expected_second_physical,
                2,
                MAPPING_SMOKE_MAP_USER | MAPPING_SMOKE_MAP_WRITE | MAPPING_SMOKE_MAP_NX,
            )
        } == false
        {
            result = 6;
            break 'smoke;
        }
        // SAFETY: the validated mapping rows are two contiguous fixed-size records.
        let space_after_register = unsafe {
            core::ptr::read(root.space_info as *const SpaceInfo)
        };
        if space_after_register.generation != 3 {
            result = 6;
            break 'smoke;
        }

        // Every leaf must resolve to the matching physical page with exactly
        // the expected user permissions. The virtual page at offset two stays absent.
        for index in 0..MAPPING_SMOKE_PAGE_COUNT {
            let virtual_page_offset = if index < 2 { index } else { index + 1 };
            let Some(virtual_address) = context.virtual_address
                .checked_add(virtual_page_offset * PAGE_SIZE) else {
                result = 7;
                break 'smoke;
            };
            let Some(physical_address) = data_base.checked_add(index * PAGE_SIZE) else {
                result = 7;
                break 'smoke;
            };
            let flags = if index < 2 {
                MAPPING_SMOKE_MAP_USER
            } else {
                MAPPING_SMOKE_MAP_USER | MAPPING_SMOKE_MAP_WRITE | MAPPING_SMOKE_MAP_NX
            };
            // SAFETY: the walk uses the validated inactive root and checked
            // space resolver; the mapping was just published.
            if !unsafe {
                mapping_smoke_leaf_matches(
                    root.target_paging_info,
                    root.space_context,
                    virtual_address,
                    physical_address,
                    flags,
                )
            } {
                result = 7;
                break 'smoke;
            }
        }
        if result == 7 {
            break 'smoke;
        }
        let Some(hole) = context.virtual_address.checked_add(2 * PAGE_SIZE) else {
            result = 7;
            break 'smoke;
        };
        // SAFETY: this is an intentional absent-page query in the inactive root.
        if !unsafe {
            mapping_smoke_absent(root.target_paging_info, root.space_context, hole)
        } {
            result = 7;
            break 'smoke;
        }

        // Recheck every child-table claim and its active writable identity alias
        // before the first destructive unmap.
        for index in 0..table_cookie.table_count {
            let Some(slot_offset) = u64::from(index).checked_mul(8) else {
                result = 8;
                break 'smoke;
            };
            let Some(slot_address) = table_cookie.table_pages_pointer.checked_add(slot_offset) else {
                result = 8;
                break 'smoke;
            };
            if !readable_record(slot_address, 8, 8) {
                result = 8;
                break 'smoke;
            }
            // SAFETY: slot is within the bounded callback journal.
            let physical = unsafe { core::ptr::read_volatile(slot_address as *const u64) };
            if physical == 0
                || physical & (PAGE_SIZE - 1) != 0
                || unsafe {
                    page_allocator_validate_table_owner(
                        physical,
                        PAGE_OWNER_PAGE_TABLE,
                        root.allocator_info,
                    )
                } != 1
                || unsafe {
                    page_allocator_mapping_resolve_writable_alias(
                        physical,
                        &alias_context as *const AliasContext as u64,
                    )
                } != physical
            {
                result = 8;
                break 'smoke;
            }
        }
        if result == 8 {
            break 'smoke;
        }

        let mut unmap_context = MappingUnmapContext {
            space_context: root.space_context,
            writable_alias_resolver: callback_address!(page_allocator_mapping_resolve_writable_alias),
            writable_cookie: &alias_context as *const AliasContext as u64,
            release_table_page: callback_address!(page_allocator_mapping_table_release),
            release_cookie: &mut table_cookie as *mut PageAllocatorTableCookie as u64,
            reclaimed_count: 0,
            leaked_count: 0,
            flags: MAPPING_SMOKE_UNMAP_VALID,
            reserved: 0,
        };
        let unmap_offsets = [0u64, 1, 3, 4];
        for (index, offset_pages) in unmap_offsets.into_iter().enumerate() {
            let Some(offset_bytes) = offset_pages.checked_mul(PAGE_SIZE) else {
                result = 9 + index as u32;
                break 'smoke;
            };
            let Some(virtual_address) = context.virtual_address.checked_add(offset_bytes) else {
                result = 9 + index as u32;
                break 'smoke;
            };
            // SAFETY: the unmap context supplies a writable alias verifier and
            // exact LIFO table-release callback; this page is still in the ledger.
            let status = unsafe {
                paging_space_unmap_page(
                    root.space_info,
                    &mut unmap_context as *mut MappingUnmapContext as u64,
                    virtual_address,
                    PAGE_OWNER_GENERIC,
                )
            };
            if status != 0 {
                result = status;
                break 'smoke;
            }
            let (expected_count, expected_generation) = match index {
                0 => (2, 4),
                1 => (1, 5),
                2 => (1, 6),
                3 => (0, 7),
                _ => {
                    result = 9 + index as u32;
                    break 'smoke;
                }
            };
            // SAFETY: paging_space_unmap_page returned with a valid ledger.
            let current = unsafe {
                core::ptr::read(root.space_info as *const SpaceInfo)
            };
            if current.mapping_count != expected_count
                || current.generation != expected_generation
                || current.last_error != 0
                || current.table_page_release_failures != 0
                || unmap_context.leaked_count != 0
            {
                result = 9 + index as u32;
                break 'smoke;
            }
            let page = |page_offset: u64, data_index: u64| -> bool {
                let Some(va) = context.virtual_address.checked_add(page_offset * PAGE_SIZE) else {
                    return false;
                };
                let Some(pa) = data_base.checked_add(data_index * PAGE_SIZE) else {
                    return false;
                };
                let flags = if data_index < 2 {
                    MAPPING_SMOKE_MAP_USER
                } else {
                    MAPPING_SMOKE_MAP_USER | MAPPING_SMOKE_MAP_WRITE | MAPPING_SMOKE_MAP_NX
                };
                // SAFETY: the surviving leaf was left in the inactive root.
                unsafe {
                    mapping_smoke_leaf_matches(
                        root.target_paging_info,
                        root.space_context,
                        va,
                        pa,
                        flags,
                    )
                }
            };
            let missing = |page_offset: u64| -> bool {
                let Some(va) = context.virtual_address.checked_add(page_offset * PAGE_SIZE) else {
                    return false;
                };
                // SAFETY: the unmap just removed this leaf.
                unsafe { mapping_smoke_absent(root.target_paging_info, root.space_context, va) }
            };
            let state_ok = match index {
                0 => missing(0) && page(1, 1) && missing(2) && page(3, 2) && page(4, 3),
                1 => missing(0) && missing(1) && missing(2) && page(3, 2) && page(4, 3),
                2 => missing(0) && missing(1) && missing(2) && missing(3) && page(4, 3),
                3 => missing(0) && missing(1) && missing(2) && missing(3) && missing(4),
                _ => false,
            };
            if !state_ok {
                result = 9 + index as u32;
                break 'smoke;
            }
        }

        // The final unmap must detach/reclaim the entire shared chain. Data
        // pages remain owned by the caller; only child tables are released.
        let expected_reclaimed = target.level_count.saturating_sub(1);
        if unsafe {
            core::ptr::read(root.space_info as *const SpaceInfo)
        }.mapping_count != 0
            || unmap_context.reclaimed_count != expected_reclaimed
            || unmap_context.leaked_count != 0
            || table_cookie.table_count != 0
            || table_pages.iter().any(|page| *page != 0)
        {
            result = 14;
            break 'smoke;
        }
        // SAFETY: read the final empty space header after the four unmaps.
        let empty_space = unsafe {
            core::ptr::read(root.space_info as *const SpaceInfo)
        };
        if empty_space.flags != (MAPPING_SMOKE_SPACE_VALID | MAPPING_SMOKE_SPACE_TLB_FLUSH_REQUIRED)
            || empty_space.root_physical != target.root_physical
            || empty_space.last_error != 0
            || empty_space.generation != 7
        {
            result = 14;
            break 'smoke;
        }

        // Unmapping must retain caller-owned data pages and their exact owner.
        for index in 0..MAPPING_SMOKE_PAGE_COUNT {
            let Some(offset) = index.checked_mul(PAGE_SIZE) else {
                result = 15;
                break 'smoke;
            };
            let Some(physical) = data_base.checked_add(offset) else {
                result = 15;
                break 'smoke;
            };
            if unsafe {
                page_allocator_validate_mapping_owner(
                    physical,
                    PAGE_OWNER_GENERIC,
                    u64::from(MAPPING_SMOKE_MAP_WRITE | MAPPING_SMOKE_MAP_NX),
                    root.allocator_info,
                )
            } != 1
            {
                result = 15;
                break 'smoke;
            }
        }

        result = 16;
        // SAFETY: this validates and rebuilds the page-access registry using
        // only resident records, owned pages and independently verified aliases.
        if unsafe {
            page_allocator_mapping_refresh_access(
                context.root_context,
                &alias_context as *const AliasContext as u64,
                data_base,
                &table_cookie as *const PageAllocatorTableCookie as u64,
                0,
                MAPPING_SMOKE_PAGE_COUNT,
            )
        } != 1
        {
            break 'smoke;
        }
        // SAFETY: one aligned, exported startup diagnostic qword.
        unsafe {
            core::ptr::write_volatile(
                mapping_data_slot(),
                data_base,
            );
        }
        // SAFETY: access header is stable after refresh.
        let access = unsafe {
            core::ptr::read(root.page_access_info as *const PageAccessInfo)
        };
        let allocator_after = unsafe {
            core::ptr::read(root.allocator_info as *const PageAllocatorInfo)
        };
        if access.mapping_count != 1 + MAPPING_SMOKE_PAGE_COUNT as u32
            || access.allocator_generation != allocator_after.generation
        {
            result = 16;
            break 'smoke;
        }
        result = 0;
    }

    if result != 0 && data_base != 0 && !committed {
        // Full commit rolls back all unlinked child tables itself. Return the
        // contiguous data allocation only while the shared lock is acquired.
        if unsafe { paging_global_lock_try_acquire() } == 1 {
            // SAFETY: no mapping was committed and this exact data extent is
            // still owned by PAGE_OWNER_GENERIC.
            let released = unsafe {
                page_allocator_release(
                    core::ptr::read(context.root_context as *const AllocatorRootSmokeContext).allocator_info,
                    data_base,
                    MAPPING_SMOKE_PAGE_COUNT,
                    PAGE_OWNER_GENERIC,
                )
            };
            // SAFETY: this branch owns the lock acquired immediately above.
            unsafe { paging_global_lock_release() };
            if released == 1 {
                data_base = 0;
            }
        }
    }

    if result != 0 && refresh_eligible {
        // Preserve reachable data/table ownership after a post-commit failure.
        // On a pre-commit failure this refresh records only the root page.
        // SAFETY: the root and alias contexts were fully validated before any
        // allocator mutation; cookie count bounds all remaining table slots.
        let refresh = unsafe {
            page_allocator_mapping_refresh_access(
                context.root_context,
                &alias_context as *const AliasContext as u64,
                data_base,
                &table_cookie as *const PageAllocatorTableCookie as u64,
                0,
                if data_base == 0 { 0 } else { MAPPING_SMOKE_PAGE_COUNT },
            )
        };
        if refresh != 1 {
            result = 0xFF;
        }
    }

    // SAFETY: restore the original IF state on every path after disabling it.
    unsafe { root_smoke_interrupt_restore(saved_flags) };
    result
}
