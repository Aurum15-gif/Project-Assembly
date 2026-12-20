//! Page-owner predicates shared by root inventory and mapping validation.
//!
//! These callbacks translate the existing allocator/page-access status API
//! into the one-or-zero predicate ABI consumed by NASM paging callers.

const PAGE_SIZE: u64 = 4096;
const OWNER_PAGE_TABLE: u32 = 2;

extern "sysv64" {
    fn page_access_owner_contains(
        allocator: u64,
        start: u64,
        end: u64,
        owner: u32,
    ) -> u32;
}

/// Return one only when the complete page is owned as a page-table page.
///
/// RDI=physical page, RSI=required owner, RDX=PAGE_ALLOCATOR_INFO pointer.
///
/// # Safety
/// The allocator record and both metadata tables must remain readable and
/// stable for the duration of the page-access ledger query.
#[no_mangle]
pub unsafe extern "sysv64" fn page_allocator_validate_table_owner(
    physical: u64,
    required_owner: u32,
    allocator_info: u64,
) -> u32 {
    if required_owner != OWNER_PAGE_TABLE || allocator_info == 0 {
        return 0;
    }
    let Some(end) = physical.checked_add(PAGE_SIZE) else {
        return 0;
    };
    // SAFETY: forwarded by the caller's stable allocator-ledger contract.
    u32::from(unsafe {
        page_access_owner_contains(allocator_info, physical, end, OWNER_PAGE_TABLE)
    } == 0)
}

/// Return one only when the complete page has the requested nonzero owner.
///
/// RDI=physical page, RSI=owner ID, RDX=map flags (ignored), RCX=allocator.
///
/// # Safety
/// The allocator record and both metadata tables must remain readable and
/// stable for the duration of the page-access ledger query.
#[no_mangle]
pub unsafe extern "sysv64" fn page_allocator_validate_mapping_owner(
    physical: u64,
    owner: u32,
    _map_flags: u64,
    allocator_info: u64,
) -> u32 {
    if owner == 0 || allocator_info == 0 {
        return 0;
    }
    let Some(end) = physical.checked_add(PAGE_SIZE) else {
        return 0;
    };
    // SAFETY: forwarded by the caller's stable allocator-ledger contract.
    u32::from(unsafe {
        page_access_owner_contains(allocator_info, physical, end, owner)
    } == 0)
}
