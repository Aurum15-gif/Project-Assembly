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


#[repr(C)]
#[derive(Clone, Copy, Default)]
struct PageOwnerRange {
    base: u64,
    page_count: u64,
    owner_id: u32,
    flags: u32,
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

const _: () = {
    assert!(core::mem::size_of::<PageOwnerRange>() == 24);
    assert!(core::mem::size_of::<PageAllocatorInfo>() == 72);
};

const MAX_OWNERS: u32 = 256;
const OWNER_VALID: u32 = 1;

extern "sysv64" {
    fn paging_global_lock_is_owned() -> u32;
    fn paging_global_lock_try_acquire() -> u32;
    fn paging_global_lock_release();
}

unsafe fn contains_unique_table_claim(
    allocator: &PageAllocatorInfo,
    physical: u64,
    page_end: u64,
) -> bool {
    let count = allocator.owner_count;
    if count == 0
        || count > allocator.owner_capacity
        || count > MAX_OWNERS
        || allocator.owner_capacity > MAX_OWNERS
        || allocator.owners_pointer == 0
        || allocator.owners_pointer & 7 != 0
    {
        return false;
    }

    let mut matches = 0u32;
    for index in 0..count {
        let Some(offset) = u64::from(index).checked_mul(
            core::mem::size_of::<PageOwnerRange>() as u64,
        ) else {
            return false;
        };
        let Some(address) = allocator.owners_pointer.checked_add(offset) else {
            return false;
        };
        // SAFETY: the caller's allocator contract keeps the bounded owner table
        // resident and stable for the duration of this locked predicate.
        let owner = unsafe { core::ptr::read(address as *const PageOwnerRange) };
        if owner.flags != OWNER_VALID
            || owner.owner_id == 0
            || owner.page_count == 0
            || owner.page_count >> 52 != 0
            || owner.base & (PAGE_SIZE - 1) != 0
        {
            return false;
        }
        let Some(bytes) = owner.page_count.checked_mul(PAGE_SIZE) else {
            return false;
        };
        let Some(owner_end) = owner.base.checked_add(bytes) else {
            return false;
        };

        if owner.owner_id == OWNER_PAGE_TABLE
            && physical >= owner.base
            && page_end <= owner_end
        {
            matches += 1;
            if matches > 1 {
                return false;
            }
        }
    }
    matches == 1
}

/// Validate a newly allocated page-table page directly in the allocator ledger.
///
/// Unlike page_allocator_validate_table_owner, this callback is usable before
/// the page is registered in the page-access registry. It borrows an already
/// owned mutation lock or acquires/releases the lock for this query.
///
/// RDI=physical page, RSI=required owner, RDX=PAGE_ALLOCATOR_INFO pointer.
///
/// # Safety
/// The allocator record and owner-table capacity must describe readable,
/// resident metadata. The shared lock serializes the owner prefix for this call.
#[no_mangle]
pub unsafe extern "sysv64" fn page_allocator_validate_table_owner_claim(
    physical: u64,
    required_owner: u32,
    allocator_info: u64,
) -> u32 {
    if required_owner != OWNER_PAGE_TABLE
        || allocator_info == 0
        || allocator_info & 7 != 0
        || physical & (PAGE_SIZE - 1) != 0
    {
        return 0;
    }
    let Some(page_end) = physical.checked_add(PAGE_SIZE) else {
        return 0;
    };
    // SAFETY: the caller supplies an aligned, readable allocator record.
    let allocator = unsafe { core::ptr::read(allocator_info as *const PageAllocatorInfo) };
    if allocator.flags != 1 {
        return 0;
    }

    // These lock helpers also enforce IF=0. A true result means this callback
    // must borrow, not release, the caller's lock.
    let borrowed = unsafe { paging_global_lock_is_owned() == 1 };
    if !borrowed && unsafe { paging_global_lock_try_acquire() } != 1 {
        return 0;
    }
    // SAFETY: lock is held or borrowed, and the function's caller pins the record.
    let valid = unsafe { contains_unique_table_claim(&allocator, physical, page_end) };
    if !borrowed {
        // SAFETY: only this callback acquired the lock in the branch above.
        unsafe { paging_global_lock_release() };
    }
    u32::from(valid)
}
