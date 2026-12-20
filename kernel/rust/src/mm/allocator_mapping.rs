//! ABI adapters and verified resolvers for allocator-backed mapping callbacks.


const PAGE_SIZE: u64 = 4096;
const ALIAS_CONTEXT_VALID: u32 = 1;
const PAGING_FLAG_VALID: u32 = 1;
const PAGING_RESULT_PRESENT: u64 = 1 << 0;
const PAGING_RESULT_WRITABLE: u64 = 1 << 1;
const PAGING_RESULT_USER: u64 = 1 << 2;
const RESULT_NO_EXECUTE: u64 = 1 << 3;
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

extern "sysv64" {
    fn page_allocator_mapping_resolve_direct_alias(
        page: u64,
        page_count: u64,
        context: u64,
    ) -> u64;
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
