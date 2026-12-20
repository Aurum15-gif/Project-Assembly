//! Transactional physical-page extent claims.

use core::mem::{offset_of, size_of};

const PAGE_SHIFT: u32 = 12;
const PAGE_SIZE: u64 = 1 << PAGE_SHIFT;
const MAX_FREE_RANGES: u32 = 1024;
const MAX_OWNERS: u32 = 256;
const FLAG_VALID: u32 = 1;
const OWNER_VALID: u32 = 1;

const ERROR_NONE: u32 = 0;
const ERROR_INPUT: u32 = 1;
const ERROR_CAPACITY: u32 = 2;
const ERROR_OVERFLOW: u32 = 3;
const ERROR_NOT_FREE: u32 = 4;
const ERROR_LEDGER: u32 = 5;
const ERROR_COUNTER: u32 = 6;
const ERROR_LOCK_REQUIRED: u32 = 9;
const ERROR_SMP_BARRIER: u32 = 10;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct FreeRange {
    base: u64,
    page_count: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct OwnerRange {
    base: u64,
    page_count: u64,
    owner_id: u32,
    flags: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct AllocatorInfo {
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
    assert!(size_of::<FreeRange>() == 16);
    assert!(size_of::<OwnerRange>() == 24);
    assert!(size_of::<AllocatorInfo>() == 72);
    assert!(offset_of!(AllocatorInfo, generation) == 64);
};

extern "sysv64" {
    fn paging_global_lock_is_owned() -> u32;
    fn paging_global_lock_try_acquire() -> u32;
    fn paging_global_lock_release();
    fn paging_smp_reclamation_allowed() -> u32;
}

fn readable_span(address: u64, bytes: u64, alignment: u64) -> bool {
    address != 0
        && address & (alignment - 1) == 0
        && address.checked_add(bytes).is_some()
}

unsafe fn claim(
    info_address: u64,
    base: u64,
    pages: u64,
    owner_id: u32,
) -> Result<(), u32> {
    // SAFETY: the public ABI validates this record's alignment and extent.
    let mut info = unsafe { core::ptr::read(info_address as *const AllocatorInfo) };
    if info.flags != FLAG_VALID {
        return Err(ERROR_INPUT);
    }

    // The caller must own the shared mutation lock with IF clear, and the
    // reclamation barrier must confirm that no stale TLB epoch remains.
    if unsafe { paging_global_lock_is_owned() } != 1 {
        return Err(ERROR_LOCK_REQUIRED);
    }
    if unsafe { paging_smp_reclamation_allowed() } != 1 {
        return Err(ERROR_SMP_BARRIER);
    }
    if info.generation == 0 {
        return Err(ERROR_LEDGER);
    }
    if info.generation == u64::MAX {
        return Err(ERROR_OVERFLOW);
    }

    if base == 0 || base & (PAGE_SIZE - 1) != 0 || pages == 0 || owner_id == 0 {
        return Err(ERROR_INPUT);
    }
    if pages >> 52 != 0 {
        return Err(ERROR_OVERFLOW);
    }
    let bytes = pages.checked_mul(PAGE_SIZE).ok_or(ERROR_OVERFLOW)?;
    let end = base.checked_add(bytes).ok_or(ERROR_OVERFLOW)?;

    if info.free_ranges_pointer == 0
        || info.free_ranges_pointer & 7 != 0
        || info.owners_pointer == 0
        || info.owners_pointer & 7 != 0
    {
        return Err(ERROR_LEDGER);
    }
    if info.free_range_count > info.free_range_capacity
        || info.free_range_count > MAX_FREE_RANGES
        || info.free_range_capacity > MAX_FREE_RANGES
    {
        return Err(ERROR_LEDGER);
    }
    if info.owner_count > info.owner_capacity {
        return Err(ERROR_LEDGER);
    }
    if info.owner_count >= info.owner_capacity {
        return Err(ERROR_CAPACITY);
    }
    if info.owner_capacity > MAX_OWNERS {
        return Err(ERROR_LEDGER);
    }

    let free_bytes = u64::from(info.free_range_capacity)
        .checked_mul(size_of::<FreeRange>() as u64)
        .ok_or(ERROR_OVERFLOW)?;
    let owner_bytes = u64::from(info.owner_capacity)
        .checked_mul(size_of::<OwnerRange>() as u64)
        .ok_or(ERROR_OVERFLOW)?;
    if !readable_span(info.free_ranges_pointer, free_bytes, 8)
        || !readable_span(info.owners_pointer, owner_bytes, 8)
    {
        return Err(ERROR_OVERFLOW);
    }

    let accounted = info.free_pages
        .checked_add(info.owned_pages)
        .ok_or(ERROR_OVERFLOW)?;
    if accounted != info.total_pages {
        return Err(ERROR_COUNTER);
    }
    if pages > info.free_pages {
        return Err(ERROR_NOT_FREE);
    }
    let new_owned_pages = info.owned_pages
        .checked_add(pages)
        .ok_or(ERROR_OVERFLOW)?;
    let free = info.free_ranges_pointer as *const FreeRange;
    let mut free_sum = 0u64;
    let mut previous_end = 0u64;

    // Validate the whole free list and reconcile its total before searching.
    // This routine only reads allocator metadata, never physical page contents.
    for index in 0..info.free_range_count {
        // SAFETY: the complete free-table capacity span was checked above.
        let row = unsafe { core::ptr::read(free.add(index as usize)) };
        if row.page_count == 0
            || row.base == 0
            || row.base & (PAGE_SIZE - 1) != 0
            || row.page_count >> 52 != 0
        {
            return Err(ERROR_LEDGER);
        }
        let Some(row_bytes) = row.page_count.checked_mul(PAGE_SIZE) else {
            return Err(ERROR_LEDGER);
        };
        let Some(row_end) = row.base.checked_add(row_bytes) else {
            return Err(ERROR_LEDGER);
        };
        if row.base < previous_end {
            return Err(ERROR_LEDGER);
        }
        previous_end = row_end;
        free_sum = free_sum.checked_add(row.page_count).ok_or(ERROR_OVERFLOW)?;
    }
    if free_sum != info.free_pages {
        return Err(ERROR_COUNTER);
    }

    // A request must fit in one free extent; adjacent ranges cannot be joined.
    let mut found: Option<(usize, u64, u64)> = None;
    for index in 0..info.free_range_count {
        // SAFETY: this is the same validated, locked free-list prefix.
        let row = unsafe { core::ptr::read(free.add(index as usize)) };
        let row_end = row.base + row.page_count * PAGE_SIZE;
        if base >= row.base && base < row_end && end <= row_end {
            found = Some((index as usize, row.base, row_end));
            break;
        }
    }
    let Some((free_index, old_base, old_end)) = found else {
        return Err(ERROR_NOT_FREE);
    };

    let owners = info.owners_pointer as *const OwnerRange;
    let mut owner_sum = 0u64;
    for index in 0..info.owner_count {
        // SAFETY: the complete owner-table capacity span was checked above.
        let row = unsafe { core::ptr::read(owners.add(index as usize)) };
        if row.flags != OWNER_VALID
            || row.owner_id == 0
            || row.page_count == 0
            || row.base == 0
            || row.base & (PAGE_SIZE - 1) != 0
            || row.page_count >> 52 != 0
        {
            return Err(ERROR_LEDGER);
        }
        let Some(row_bytes) = row.page_count.checked_mul(PAGE_SIZE) else {
            return Err(ERROR_LEDGER);
        };
        let Some(row_end) = row.base.checked_add(row_bytes) else {
            return Err(ERROR_LEDGER);
        };
        owner_sum = owner_sum.checked_add(row.page_count).ok_or(ERROR_LEDGER)?;
        if base < row_end && end > row.base {
            return Err(ERROR_LEDGER);
        }
    }
    if owner_sum != info.owned_pages {
        return Err(ERROR_COUNTER);
    }

    let interior = base != old_base && end != old_end;
    if interior && info.free_range_count >= info.free_range_capacity {
        return Err(ERROR_CAPACITY);
    }
    let owner_slot_bytes = u64::from(info.owner_count)
        .checked_mul(size_of::<OwnerRange>() as u64)
        .ok_or(ERROR_OVERFLOW)?;
    let owner_slot = info.owners_pointer
        .checked_add(owner_slot_bytes)
        .ok_or(ERROR_OVERFLOW)?;
    let new_generation = info.generation + 1;
    let free_rows = info.free_ranges_pointer as *mut FreeRange;
    let remaining = (info.free_range_count as usize) - free_index - 1;

    // All checks are complete. The rest is infallible metadata mutation under
    // the caller's lock: remove, trim or split one free extent, then append owner.
    if base == old_base && end == old_end {
        if remaining != 0 {
            // SAFETY: source and destination remain inside the checked table.
            unsafe {
                core::ptr::copy(
                    free_rows.add(free_index + 1),
                    free_rows.add(free_index),
                    remaining,
                )
            };
        }
        info.free_range_count -= 1;
    } else if end == old_end {
        let left_pages = (base - old_base) >> PAGE_SHIFT;
        // SAFETY: free_index is inside the checked free-list prefix.
        unsafe { (*free_rows.add(free_index)).page_count = left_pages };
    } else if base == old_base {
        let right_pages = (old_end - end) >> PAGE_SHIFT;
        // SAFETY: free_index is inside the checked free-list prefix.
        unsafe {
            let row = &mut *free_rows.add(free_index);
            row.base = end;
            row.page_count = right_pages;
        }
    } else {
        if remaining != 0 {
            // SAFETY: capacity check proved one spare row; ptr::copy allows overlap.
            unsafe {
                core::ptr::copy(
                    free_rows.add(free_index + 1),
                    free_rows.add(free_index + 2),
                    remaining,
                )
            };
        }
        // SAFETY: both rows fit in the checked free table.
        unsafe {
            core::ptr::write(
                free_rows.add(free_index),
                FreeRange {
                    base: old_base,
                    page_count: (base - old_base) >> PAGE_SHIFT,
                },
            );
            core::ptr::write(
                free_rows.add(free_index + 1),
                FreeRange {
                    base: end,
                    page_count: (old_end - end) >> PAGE_SHIFT,
                },
            );
        }
        info.free_range_count += 1;
    }

    // SAFETY: owner_slot is inside the validated owner-table capacity.
    unsafe {
        core::ptr::write(
            owner_slot as *mut OwnerRange,
            OwnerRange {
                base,
                page_count: pages,
                owner_id,
                flags: OWNER_VALID,
            },
        );
    }
    info.owner_count += 1;
    info.free_pages -= pages;
    info.owned_pages = new_owned_pages;
    info.generation = new_generation;
    info.last_error = ERROR_NONE;
    // SAFETY: the allocator header was validated by the exported entry point.
    unsafe { core::ptr::write(info_address as *mut AllocatorInfo, info) };
    Ok(())
}

/// Claim a contiguous physical-page extent from the allocator's free ledger.
///
/// RDI=allocator info, RSI=physical base, RDX=page count, ECX=owner ID.
/// Requires IF=0, mutation-lock ownership and a clear SMP reclamation barrier.
/// Returns EAX=1 on success, zero on failure.
///
/// # Safety
/// The allocator header and its complete free/owner table capacities must be
/// readable and writable, remain resident, and not overlap unrelated storage.
#[no_mangle]
pub unsafe extern "sysv64" fn page_allocator_claim(
    info: u64,
    base: u64,
    pages: u64,
    owner_id: u32,
) -> u32 {
    if !readable_span(info, size_of::<AllocatorInfo>() as u64, 8) {
        return 0;
    }
    // SAFETY: the allocator header passed the public ABI alignment/extent check.
    match unsafe { claim(info, base, pages, owner_id) } {
        Ok(()) => 1,
        Err(error) => {
            // SAFETY: last_error is the second dword in the validated header.
            unsafe {
                core::ptr::write_volatile((info as *mut u32).add(1), error)
            };
            0
        }
    }
}


fn overlaps(a_start: u64, a_end: u64, b_start: u64, b_end: u64) -> bool {
    a_start < b_end && b_start < a_end
}

/// First-fit allocation with a power-of-two page alignment.
///
/// RDI=allocator info, RSI=page count, RDX=power-of-two alignment in pages,
/// ECX=owner ID, R8=caller-owned aligned uint64 output slot. Returns EAX=1/0.
///
/// The output slot must not overlap the allocator header or either metadata
/// table. It is written only after page_allocator_claim commits the extent.
///
/// # Safety
/// The allocator and metadata tables must remain resident and stable under the
/// caller-owned mutation lock; output must address one writable aligned qword.
#[no_mangle]
pub unsafe extern "sysv64" fn page_allocator_allocate(
    info_address: u64,
    pages: u64,
    alignment_pages: u64,
    owner_id: u32,
    output: u64,
) -> u32 {
    if !readable_span(info_address, size_of::<AllocatorInfo>() as u64, 8) {
        return 0;
    }
    // SAFETY: the header passed the public ABI alignment and extent check.
    let info = unsafe { core::ptr::read(info_address as *const AllocatorInfo) };
    let fail = |error: u32| -> u32 {
        // SAFETY: last_error is within the validated allocator header.
        unsafe {
            core::ptr::write_volatile((info_address as *mut u32).add(1), error)
        };
        0
    };
    if info.flags != FLAG_VALID {
        return fail(ERROR_INPUT);
    }
    if unsafe { paging_global_lock_is_owned() } != 1 {
        return fail(ERROR_LOCK_REQUIRED);
    }
    if unsafe { paging_smp_reclamation_allowed() } != 1 {
        return fail(ERROR_SMP_BARRIER);
    }

    if pages == 0 {
        return fail(ERROR_INPUT);
    }
    if pages >> 52 != 0 {
        return fail(ERROR_OVERFLOW);
    }
    if alignment_pages == 0 {
        return fail(ERROR_INPUT);
    }
    if alignment_pages >> 52 != 0 {
        return fail(ERROR_OVERFLOW);
    }
    if alignment_pages & (alignment_pages - 1) != 0
        || owner_id == 0
        || output == 0
        || output & 7 != 0
    {
        return fail(ERROR_INPUT);
    }
    let Some(output_end) = output.checked_add(size_of::<u64>() as u64) else {
        return fail(ERROR_OVERFLOW);
    };

    let Some(info_end) = info_address.checked_add(size_of::<AllocatorInfo>() as u64) else {
        return fail(ERROR_OVERFLOW);
    };
    if overlaps(output, output_end, info_address, info_end) {
        return fail(ERROR_INPUT);
    }
    if info.generation == 0 {
        return fail(ERROR_LEDGER);
    }
    if info.generation == u64::MAX {
        return fail(ERROR_OVERFLOW);
    }

    if info.free_range_count > info.free_range_capacity
        || info.free_range_count > MAX_FREE_RANGES
        || info.free_range_capacity == 0
        || info.free_range_capacity > MAX_FREE_RANGES
        || info.free_ranges_pointer == 0
        || info.free_ranges_pointer & 7 != 0
    {
        return fail(ERROR_LEDGER);
    }
    let Some(free_bytes) = u64::from(info.free_range_capacity)
        .checked_mul(size_of::<FreeRange>() as u64) else {
        return fail(ERROR_OVERFLOW);
    };
    let Some(free_end) = info.free_ranges_pointer.checked_add(free_bytes) else {
        return fail(ERROR_OVERFLOW);
    };
    if overlaps(output, output_end, info.free_ranges_pointer, free_end) {
        return fail(ERROR_INPUT);
    }

    if info.owner_count > info.owner_capacity
        || info.owner_count > MAX_OWNERS
        || info.owner_capacity == 0
        || info.owner_capacity > MAX_OWNERS
        || info.owners_pointer == 0
        || info.owners_pointer & 7 != 0
    {
        return fail(ERROR_LEDGER);
    }
    let Some(owner_bytes) = u64::from(info.owner_capacity)
        .checked_mul(size_of::<OwnerRange>() as u64) else {
        return fail(ERROR_OVERFLOW);
    };
    let Some(owners_end) = info.owners_pointer.checked_add(owner_bytes) else {
        return fail(ERROR_OVERFLOW);
    };
    if overlaps(output, output_end, info.owners_pointer, owners_end) {
        return fail(ERROR_INPUT);
    }

    let Some(accounted) = info.free_pages.checked_add(info.owned_pages) else {
        return fail(ERROR_COUNTER);
    };
    if accounted != info.total_pages {
        return fail(ERROR_COUNTER);
    }
    if pages > info.free_pages {
        return fail(ERROR_NOT_FREE);
    }

    let ranges = info.free_ranges_pointer as *const FreeRange;
    let mut previous_end = 0u64;
    let mut free_sum = 0u64;
    let mut candidate: Option<u64> = None;
    let request_bytes = match pages.checked_mul(PAGE_SIZE) {
        Some(value) => value,
        None => return fail(ERROR_OVERFLOW),
    };
    for index in 0..info.free_range_count {
        // SAFETY: the complete free-range table extent was checked above.
        let row = unsafe { core::ptr::read(ranges.add(index as usize)) };
        if row.page_count == 0
            || row.base == 0
            || row.base & (PAGE_SIZE - 1) != 0
            || row.page_count >> 52 != 0
        {
            return fail(ERROR_LEDGER);
        }
        let Some(extent_bytes) = row.page_count.checked_mul(PAGE_SIZE) else {
            return fail(ERROR_LEDGER);
        };
        let Some(extent_end) = row.base.checked_add(extent_bytes) else {
            return fail(ERROR_LEDGER);
        };
        // Free extents are sorted and coalesced; even adjacency is invalid here.
        if index != 0 && row.base <= previous_end {
            return fail(ERROR_LEDGER);
        }
        previous_end = extent_end;
        let Some(next_sum) = free_sum.checked_add(row.page_count) else {
            return fail(ERROR_OVERFLOW);
        };
        free_sum = next_sum;

        if candidate.is_none() {
            let first_page = row.base >> PAGE_SHIFT;
            let Some(aligned_sum) = first_page.checked_add(alignment_pages - 1) else {
                return fail(ERROR_OVERFLOW);
            };
            let aligned_page = aligned_sum & !(alignment_pages - 1);
            if aligned_page >> 52 != 0 {
                return fail(ERROR_OVERFLOW);
            }
            let Some(candidate_base) = aligned_page.checked_mul(PAGE_SIZE) else {
                return fail(ERROR_OVERFLOW);
            };
            let Some(candidate_end) = candidate_base.checked_add(request_bytes) else {
                return fail(ERROR_OVERFLOW);
            };
            if candidate_end <= extent_end {
                candidate = Some(candidate_base);
            }
        }
    }

    if free_sum != info.free_pages {
        return fail(ERROR_COUNTER);
    }
    let Some(base) = candidate else {
        return fail(ERROR_NOT_FREE);
    };

    // SAFETY: the caller already holds the mutation lock and SMP barrier.
    if unsafe { page_allocator_claim(info_address, base, pages, owner_id) } != 1 {
        return 0;
    }
    // SAFETY: the caller supplied one writable aligned output qword.
    unsafe { core::ptr::write(output as *mut u64, base) };
    1
}


const ERROR_NOT_OWNED: u32 = 7;
const ERROR_OWNER_MISMATCH: u32 = 8;

/// Return one only when two half-open physical intervals intersect.
fn intervals_overlap(a_start: u64, a_end: u64, b_start: u64, b_end: u64) -> bool {
    a_start < b_end && b_start < a_end
}

/// Return a previously claimed extent to the free ledger.
///
/// RDI=allocator info, RSI=physical base, RDX=page count, ECX=expected owner.
/// Requires IF=0, global mutation-lock ownership, and a clear SMP reclamation
/// barrier. Returns EAX=1 on success, zero on failure.
///
/// # Safety
/// The allocator header and complete free/owner table capacities must remain
/// resident, readable and writable under the caller-owned mutation lock.
#[no_mangle]
pub unsafe extern "sysv64" fn page_allocator_release(
    info_address: u64,
    base: u64,
    pages: u64,
    expected_owner: u32,
) -> u32 {
    if !readable_span(info_address, size_of::<AllocatorInfo>() as u64, 8) {
        return 0;
    }
    // SAFETY: the public ABI validates the complete allocator header.
    let mut info = unsafe { core::ptr::read(info_address as *const AllocatorInfo) };
    let fail = |error: u32| -> u32 {
        // SAFETY: last_error is inside the validated allocator header.
        unsafe {
            core::ptr::write_volatile((info_address as *mut u32).add(1), error)
        };
        0
    };

    if info.flags != FLAG_VALID {
        return fail(ERROR_INPUT);
    }
    if unsafe { paging_global_lock_is_owned() } != 1 {
        return fail(ERROR_LOCK_REQUIRED);
    }
    if unsafe { paging_smp_reclamation_allowed() } != 1 {
        return fail(ERROR_SMP_BARRIER);
    }
    if info.generation == 0 {
        return fail(ERROR_LEDGER);
    }
    if info.generation == u64::MAX {
        return fail(ERROR_OVERFLOW);
    }

    if base == 0 || base & (PAGE_SIZE - 1) != 0 || pages == 0 || expected_owner == 0 {
        return fail(ERROR_INPUT);
    }
    if pages >> 52 != 0 {
        return fail(ERROR_OVERFLOW);
    }
    let Some(bytes) = pages.checked_mul(PAGE_SIZE) else {
        return fail(ERROR_OVERFLOW);
    };
    let Some(end) = base.checked_add(bytes) else {
        return fail(ERROR_OVERFLOW);
    };

    if info.free_ranges_pointer == 0
        || info.free_ranges_pointer & 7 != 0
        || info.owners_pointer == 0
        || info.owners_pointer & 7 != 0
    {
        return fail(ERROR_LEDGER);
    }
    if info.free_range_count > info.free_range_capacity
        || info.free_range_count > MAX_FREE_RANGES
        || info.free_range_capacity > MAX_FREE_RANGES
    {
        return fail(ERROR_LEDGER);
    }
    if info.owner_count == 0 {
        return fail(ERROR_NOT_OWNED);
    }
    if info.owner_count > info.owner_capacity
        || info.owner_count > MAX_OWNERS
        || info.owner_capacity > MAX_OWNERS
    {
        return fail(ERROR_LEDGER);
    }

    let Some(free_bytes) = u64::from(info.free_range_capacity)
        .checked_mul(size_of::<FreeRange>() as u64) else {
        return fail(ERROR_OVERFLOW);
    };
    let Some(owner_bytes) = u64::from(info.owner_capacity)
        .checked_mul(size_of::<OwnerRange>() as u64) else {
        return fail(ERROR_OVERFLOW);
    };
    if !readable_span(info.free_ranges_pointer, free_bytes, 8)
        || !readable_span(info.owners_pointer, owner_bytes, 8)
    {
        return fail(ERROR_OVERFLOW);
    }

    let Some(accounted) = info.free_pages.checked_add(info.owned_pages) else {
        return fail(ERROR_OVERFLOW);
    };
    if accounted != info.total_pages {
        return fail(ERROR_COUNTER);
    }
    if pages > info.owned_pages {
        return fail(ERROR_NOT_OWNED);
    }
    let Some(new_free_pages) = info.free_pages.checked_add(pages) else {
        return fail(ERROR_OVERFLOW);
    };

    let free_rows = info.free_ranges_pointer as *mut FreeRange;
    let owner_rows = info.owners_pointer as *mut OwnerRange;
    let mut free_sum = 0u64;
    let mut previous_free_end = 0u64;

    // Validate the complete canonical free list and its aggregate page count.
    for index in 0..info.free_range_count {
        // SAFETY: the complete free table capacity span was checked above.
        let row = unsafe { core::ptr::read(free_rows.add(index as usize)) };
        if row.page_count == 0
            || row.base == 0
            || row.base & (PAGE_SIZE - 1) != 0
            || row.page_count >> 52 != 0
        {
            return fail(ERROR_LEDGER);
        }
        let Some(row_bytes) = row.page_count.checked_mul(PAGE_SIZE) else {
            return fail(ERROR_LEDGER);
        };
        let Some(row_end) = row.base.checked_add(row_bytes) else {
            return fail(ERROR_LEDGER);
        };
        // Free extents are ordered, disjoint, and already coalesced.
        if index != 0 && row.base <= previous_free_end {
            return fail(ERROR_LEDGER);
        }
        previous_free_end = row_end;
        let Some(next_sum) = free_sum.checked_add(row.page_count) else {
            return fail(ERROR_OVERFLOW);
        };
        free_sum = next_sum;
    }
    if free_sum != info.free_pages {
        return fail(ERROR_COUNTER);
    }

    // Validate every owner row; reject owner-owner and owner-free overlap,
    // reconcile the owned-page sum, and find exactly one containing owner.
    let mut owner_sum = 0u64;
    let mut target: Option<(usize, OwnerRange, u64)> = None;
    for index in 0..info.owner_count {
        // SAFETY: owner index is within the validated table capacity.
        let row = unsafe { core::ptr::read(owner_rows.add(index as usize)) };
        if row.flags != OWNER_VALID
            || row.owner_id == 0
            || row.page_count == 0
            || row.base == 0
            || row.base & (PAGE_SIZE - 1) != 0
            || row.page_count >> 52 != 0
        {
            return fail(ERROR_LEDGER);
        }
        let Some(row_bytes) = row.page_count.checked_mul(PAGE_SIZE) else {
            return fail(ERROR_LEDGER);
        };
        let Some(row_end) = row.base.checked_add(row_bytes) else {
            return fail(ERROR_LEDGER);
        };
        let Some(next_owner_sum) = owner_sum.checked_add(row.page_count) else {
            return fail(ERROR_OVERFLOW);
        };
        owner_sum = next_owner_sum;

        for prior_index in 0..index {
            // SAFETY: prior_index is within the already validated owner prefix.
            let prior = unsafe { core::ptr::read(owner_rows.add(prior_index as usize)) };
            let Some(prior_bytes) = prior.page_count.checked_mul(PAGE_SIZE) else {
                return fail(ERROR_LEDGER);
            };
            let Some(prior_end) = prior.base.checked_add(prior_bytes) else {
                return fail(ERROR_LEDGER);
            };
            if intervals_overlap(row.base, row_end, prior.base, prior_end) {
                return fail(ERROR_LEDGER);
            }
        }

        for free_index in 0..info.free_range_count {
            // SAFETY: free_index belongs to the validated free prefix.
            let free = unsafe { core::ptr::read(free_rows.add(free_index as usize)) };
            let Some(free_bytes) = free.page_count.checked_mul(PAGE_SIZE) else {
                return fail(ERROR_LEDGER);
            };
            let Some(free_end) = free.base.checked_add(free_bytes) else {
                return fail(ERROR_LEDGER);
            };
            if intervals_overlap(row.base, row_end, free.base, free_end) {
                return fail(ERROR_LEDGER);
            }
        }

        if base >= row.base && end <= row_end {
            if target.is_some() {
                return fail(ERROR_LEDGER);
            }
            target = Some((index as usize, row, row_end));
            if row.owner_id != expected_owner {
                return fail(ERROR_OWNER_MISMATCH);
            }
        }
    }
    if owner_sum != info.owned_pages {
        return fail(ERROR_COUNTER);
    }
    let Some((owner_index, owner, owner_end)) = target else {
        return fail(ERROR_NOT_OWNED);
    };

    // Find the insertion point and determine whether the release joins either
    // adjacent free extent. The entire free and owner ledgers are now valid.
    let mut insert_index = 0usize;
    while insert_index < info.free_range_count as usize {
        // SAFETY: index is in the validated free-list prefix.
        let row = unsafe { core::ptr::read(free_rows.add(insert_index)) };
        if row.base >= base {
            break;
        }
        insert_index += 1;
    }

    let previous_adjacent = if insert_index == 0 {
        false
    } else {
        // SAFETY: previous row is within the validated free-list prefix.
        let previous = unsafe { core::ptr::read(free_rows.add(insert_index - 1)) };
        let Some(previous_bytes) = previous.page_count.checked_mul(PAGE_SIZE) else {
            return fail(ERROR_LEDGER);
        };
        let Some(previous_end) = previous.base.checked_add(previous_bytes) else {
            return fail(ERROR_LEDGER);
        };
        previous_end == base
    };
    let next_adjacent = if insert_index == info.free_range_count as usize {
        false
    } else {
        // SAFETY: next row is within the validated free-list prefix.
        let next = unsafe { core::ptr::read(free_rows.add(insert_index)) };
        end == next.base
    };

    let mut merged_pages = pages;
    if previous_adjacent {
        // SAFETY: the preceding free row was validated above.
        let previous = unsafe { core::ptr::read(free_rows.add(insert_index - 1)) };
        let Some(sum) = merged_pages.checked_add(previous.page_count) else {
            return fail(ERROR_OVERFLOW);
        };
        merged_pages = sum;
    }
    if next_adjacent {
        // SAFETY: the following free row was validated above.
        let next = unsafe { core::ptr::read(free_rows.add(insert_index)) };
        let Some(sum) = merged_pages.checked_add(next.page_count) else {
            return fail(ERROR_OVERFLOW);
        };
        merged_pages = sum;
    }

    let new_free_count = if previous_adjacent && next_adjacent {
        info.free_range_count - 1
    } else if previous_adjacent || next_adjacent {
        info.free_range_count
    } else {
        let Some(count) = info.free_range_count.checked_add(1) else {
            return fail(ERROR_OVERFLOW);
        };
        count
    };
    if new_free_count > info.free_range_capacity {
        return fail(ERROR_CAPACITY);
    }

    let owner_is_interior = base != owner.base && end != owner_end;
    if owner_is_interior && info.owner_count >= info.owner_capacity {
        return fail(ERROR_CAPACITY);
    }

    // Every validation/capacity check is complete. From here, only in-bounds
    // copies and stores remain, all serialized by the caller's mutation lock.
    if previous_adjacent && next_adjacent {
        // Extend the preceding record and consume the following record.
        let previous = unsafe { &mut *free_rows.add(insert_index - 1) };
        previous.page_count = merged_pages;
        let tail_start = insert_index + 1;
        let tail_count = info.free_range_count as usize - tail_start;
        if tail_count != 0 {
            // SAFETY: shift the remaining validated suffix one row left.
            unsafe {
                core::ptr::copy(
                    free_rows.add(tail_start),
                    free_rows.add(insert_index),
                    tail_count,
                )
            };
        }
        info.free_range_count -= 1;
    } else if previous_adjacent {
        // Extend the preceding record.
        unsafe {
            (*free_rows.add(insert_index - 1)).page_count = merged_pages;
        }
    } else if next_adjacent {
        // Move the following record's base backward over the released pages.
        let next = unsafe { &mut *free_rows.add(insert_index) };
        next.base = base;
        next.page_count = merged_pages;
    } else {
        // Insert a new sorted free record, shifting the suffix one row right.
        let tail_count = info.free_range_count as usize - insert_index;
        if tail_count != 0 {
            // SAFETY: the preflight capacity check guarantees one spare slot.
            unsafe {
                core::ptr::copy(
                    free_rows.add(insert_index),
                    free_rows.add(insert_index + 1),
                    tail_count,
                )
            };
        }
        // SAFETY: insertion index is within the preflight-checked capacity.
        unsafe {
            core::ptr::write(
                free_rows.add(insert_index),
                FreeRange {
                    base,
                    page_count: pages,
                },
            );
        }
        info.free_range_count += 1;
    }

    // Remove, trim, or split the exactly-matching owner row.
    if base == owner.base && end == owner_end {
        let tail_start = owner_index + 1;
        let tail_count = info.owner_count as usize - tail_start;
        if tail_count != 0 {
            // SAFETY: shift the remaining validated owner suffix one row left.
            unsafe {
                core::ptr::copy(
                    owner_rows.add(tail_start),
                    owner_rows.add(owner_index),
                    tail_count,
                )
            };
        }
        info.owner_count -= 1;
    } else if end == owner_end {
        // Release the right edge of an owned extent.
        unsafe {
            (*owner_rows.add(owner_index)).page_count =
                (base - owner.base) >> PAGE_SHIFT;
        }
    } else if base == owner.base {
        // Release the left edge of an owned extent.
        let row = unsafe { &mut *owner_rows.add(owner_index) };
        row.base = end;
        row.page_count = (owner_end - end) >> PAGE_SHIFT;
    } else {
        // Split the owner range around the newly released interior segment.
        let tail_start = owner_index + 1;
        let tail_count = info.owner_count as usize - tail_start;
        if tail_count != 0 {
            // SAFETY: the owner-capacity check above guarantees a spare row.
            unsafe {
                core::ptr::copy(
                    owner_rows.add(tail_start),
                    owner_rows.add(tail_start + 1),
                    tail_count,
                )
            };
        }
        // SAFETY: the original owner row and spare successor fit in capacity.
        unsafe {
            core::ptr::write(
                owner_rows.add(owner_index),
                OwnerRange {
                    base: owner.base,
                    page_count: (base - owner.base) >> PAGE_SHIFT,
                    owner_id: owner.owner_id,
                    flags: OWNER_VALID,
                },
            );
            core::ptr::write(
                owner_rows.add(owner_index + 1),
                OwnerRange {
                    base: end,
                    page_count: (owner_end - end) >> PAGE_SHIFT,
                    owner_id: owner.owner_id,
                    flags: OWNER_VALID,
                },
            );
        }
        info.owner_count += 1;
    }

    info.free_pages = new_free_pages;
    info.owned_pages -= pages;
    info.generation += 1;
    info.last_error = ERROR_NONE;
    // SAFETY: allocator header extent passed validation before any mutation.
    unsafe { core::ptr::write(info_address as *mut AllocatorInfo, info) };
    1
}


const OWNER_GENERIC: u32 = 5;
const OWNER_DRIVER: u32 = 4;

const SMOKE_OUTPUT_SENTINEL: u64 = 0xA55A_3CC3_F00D_BAAD;

#[derive(Clone, Copy)]
struct AllocatorSmokeSnapshot {
    free_pages: u64,
    owned_pages: u64,
    total_pages: u64,
    generation: u64,
    free_range_count: u32,
    owner_count: u32,
}

unsafe fn smoke_read_info(info_address: u64) -> Option<AllocatorInfo> {
    if !readable_span(info_address, size_of::<AllocatorInfo>() as u64, 8) {
        return None;
    }
    // SAFETY: the smoke caller pins the allocator header for its full call.
    Some(unsafe { core::ptr::read_volatile(info_address as *const AllocatorInfo) })
}

unsafe fn smoke_snapshot_matches(
    info_address: u64,
    snapshot: AllocatorSmokeSnapshot,
) -> bool {
    // SAFETY: this helper is called only while the allocator remains pinned.
    let Some(info) = (unsafe { smoke_read_info(info_address) }) else {
        return false;
    };
    info.free_pages == snapshot.free_pages
        && info.owned_pages == snapshot.owned_pages
        && info.total_pages == snapshot.total_pages
        && info.generation == snapshot.generation
        && info.free_range_count == snapshot.free_range_count
        && info.owner_count == snapshot.owner_count
}

unsafe fn smoke_allocated_state_matches(
    info_address: u64,
    snapshot: AllocatorSmokeSnapshot,
    expected_error: u32,
) -> bool {
    // SAFETY: the allocator header remains pinned under the mutation lock.
    let Some(info) = (unsafe { smoke_read_info(info_address) }) else {
        return false;
    };
    let Some(expected_free) = snapshot.free_pages.checked_sub(2) else {
        return false;
    };
    let Some(expected_owned) = snapshot.owned_pages.checked_add(2) else {
        return false;
    };
    let Some(expected_generation) = snapshot.generation.checked_add(1) else {
        return false;
    };
    let Some(expected_owners) = snapshot.owner_count.checked_add(1) else {
        return false;
    };
    info.flags == FLAG_VALID
        && info.last_error == expected_error
        && info.free_pages == expected_free
        && info.owned_pages == expected_owned
        && info.total_pages == snapshot.total_pages
        && info.generation == expected_generation
        && info.owner_count == expected_owners
}

unsafe fn smoke_released_state_matches(
    info_address: u64,
    snapshot: AllocatorSmokeSnapshot,
) -> bool {
    // SAFETY: the allocator header remains pinned under the mutation lock.
    let Some(info) = (unsafe { smoke_read_info(info_address) }) else {
        return false;
    };
    let Some(expected_generation) = snapshot.generation.checked_add(2) else {
        return false;
    };
    info.flags == FLAG_VALID
        && info.last_error == ERROR_NONE
        && info.free_pages == snapshot.free_pages
        && info.owned_pages == snapshot.owned_pages
        && info.total_pages == snapshot.total_pages
        && info.generation == expected_generation
        && info.free_range_count == snapshot.free_range_count
        && info.owner_count == snapshot.owner_count
}

unsafe fn smoke_last_owner_matches(info_address: u64, base: u64) -> bool {
    // SAFETY: the allocator header is pinned by the smoke's mutation lock.
    let Some(info) = (unsafe { smoke_read_info(info_address) }) else {
        return false;
    };
    if info.owner_count == 0
        || info.owner_count > info.owner_capacity
        || info.owner_count > MAX_OWNERS
        || info.owners_pointer == 0
        || info.owners_pointer & 7 != 0
    {
        return false;
    }
    let Some(offset) = u64::from(info.owner_count - 1)
        .checked_mul(size_of::<OwnerRange>() as u64) else {
        return false;
    };
    let Some(address) = info.owners_pointer.checked_add(offset) else {
        return false;
    };
    if !readable_span(address, size_of::<OwnerRange>() as u64, 8) {
        return false;
    }
    // SAFETY: the last owner row is inside the validated owner-table prefix.
    let owner = unsafe { core::ptr::read_volatile(address as *const OwnerRange) };
    owner.base == base
        && owner.page_count == 2
        && owner.owner_id == OWNER_GENERIC
        && owner.flags == OWNER_VALID
}

unsafe fn allocator_runtime_smoke_locked(
    info_address: u64,
    snapshot: &mut AllocatorSmokeSnapshot,
    allocated_base: &mut u64,
    allocation_live: &mut bool,
) -> u32 {
    let mut output = SMOKE_OUTPUT_SENTINEL;
    // SAFETY: the smoke holds the allocator mutation lock and passes a local
    // aligned output slot which is disjoint from allocator metadata.
    let invalid = unsafe {
        page_allocator_allocate(
            info_address,
            2,
            3,
            OWNER_GENERIC,
            &mut output as *mut u64 as u64,
        )
    };
    if invalid == 1 {
        *allocated_base = output;
        *allocation_live = output != SMOKE_OUTPUT_SENTINEL;
        return 3;
    }
    if output != SMOKE_OUTPUT_SENTINEL {
        return 4;
    }
    // SAFETY: only the allocator's validated error field is read here.
    let Some(after_invalid) = (unsafe { smoke_read_info(info_address) }) else {
        return 6;
    };
    if after_invalid.last_error != ERROR_INPUT {
        return 5;
    }
    // SAFETY: the invalid-alignment call must leave the ledger counters unchanged.
    if !unsafe { smoke_snapshot_matches(info_address, *snapshot) } {
        return 6;
    }

    output = 0;
    // SAFETY: the caller lock remains held throughout first-fit selection and claim.
    if unsafe {
        page_allocator_allocate(
            info_address,
            2,
            512,
            OWNER_GENERIC,
            &mut output as *mut u64 as u64,
        )
    } != 1
    {
        return 7;
    }
    *allocated_base = output;
    *allocation_live = true;
    let first_base = output;
    if output == 0 || output & 0x1F_FFFF != 0 {
        return 8;
    }
    // SAFETY: allocator header is stable while the mutation lock is held.
    let Some(after_allocate) = (unsafe { smoke_read_info(info_address) }) else {
        return 9;
    };
    if after_allocate.last_error != ERROR_NONE
        || !unsafe { smoke_allocated_state_matches(info_address, *snapshot, ERROR_NONE) }
    {
        return 9;
    }
    if !unsafe { smoke_last_owner_matches(info_address, output) } {
        return 10;
    }

    // A wrong owner tag must fail without changing the live allocation.
    // SAFETY: the exact interval is still owned by this smoke transaction.
    if unsafe { page_allocator_release(info_address, output, 2, OWNER_DRIVER) } == 1 {
        *allocation_live = false;
        return 11;
    }
    // SAFETY: the allocator error field is readable under the held lock.
    let Some(after_wrong_owner) = (unsafe { smoke_read_info(info_address) }) else {
        return 12;
    };
    if after_wrong_owner.last_error != ERROR_OWNER_MISMATCH {
        return 12;
    }
    if !unsafe { smoke_allocated_state_matches(info_address, *snapshot, ERROR_OWNER_MISMATCH) } {
        return 13;
    }
    if !unsafe { smoke_last_owner_matches(info_address, output) } {
        return 14;
    }

    // SAFETY: release the complete extent using the owner that claimed it.
    if unsafe { page_allocator_release(info_address, output, 2, OWNER_GENERIC) } != 1 {
        return 15;
    }
    *allocation_live = false;
    if !unsafe { smoke_released_state_matches(info_address, *snapshot) } {
        return 16;
    }
    // Rebase the generation after the first successful allocate/release pair.
    // SAFETY: the allocator is still locked and the header remains pinned.
    let Some(released) = (unsafe { smoke_read_info(info_address) }) else {
        return 16;
    };
    snapshot.generation = released.generation;

    output = 0;
    // SAFETY: the same free extent is searched again under the same lock.
    if unsafe {
        page_allocator_allocate(
            info_address,
            2,
            512,
            OWNER_GENERIC,
            &mut output as *mut u64 as u64,
        )
    } != 1
    {
        return 17;
    }
    *allocated_base = output;
    *allocation_live = true;
    if output != first_base || output & 0x1F_FFFF != 0 {
        return 18;
    }
    // SAFETY: read only the stable allocator header while locked.
    let Some(after_reallocate) = (unsafe { smoke_read_info(info_address) }) else {
        return 19;
    };
    if after_reallocate.last_error != ERROR_NONE
        || !unsafe { smoke_allocated_state_matches(info_address, *snapshot, ERROR_NONE) }
    {
        return 19;
    }
    if !unsafe { smoke_last_owner_matches(info_address, output) } {
        return 20;
    }

    // SAFETY: return the second allocation to its exact owner.
    if unsafe { page_allocator_release(info_address, output, 2, OWNER_GENERIC) } != 1 {
        return 21;
    }
    *allocation_live = false;
    if !unsafe { smoke_released_state_matches(info_address, *snapshot) } {
        return 22;
    }
    0
}

/// Exercise allocation, owner rejection, release coalescing and first-fit reuse.
///
/// RDI=initialized PAGE_ALLOCATOR_INFO *. Returns zero on success or the
/// same bounded diagnostic stage codes used by the startup serial gate.
///
/// # Safety
/// The allocator and its complete metadata tables must remain resident. The
/// caller must enter with interrupts disabled; this routine acquires the shared
/// mutation lock and releases it before returning.
#[no_mangle]
pub unsafe extern "sysv64" fn page_allocator_runtime_smoke(
    info_address: u64,
) -> u32 {
    if !readable_span(info_address, size_of::<AllocatorInfo>() as u64, 8) {
        return 1;
    }
    // SAFETY: the ABI header span was checked and the caller pins the record.
    let Some(initial) = (unsafe { smoke_read_info(info_address) }) else {
        return 1;
    };
    if initial.flags != FLAG_VALID {
        return 1;
    }
    // The lock helper enforces IF=0 as well as single-owner acquisition.
    if unsafe { paging_global_lock_try_acquire() } != 1 {
        return 2;
    }

    let mut snapshot = AllocatorSmokeSnapshot {
        free_pages: initial.free_pages,
        owned_pages: initial.owned_pages,
        total_pages: initial.total_pages,
        generation: initial.generation,
        free_range_count: initial.free_range_count,
        owner_count: initial.owner_count,
    };
    let mut allocated_base = 0u64;
    let mut allocation_live = false;
    // SAFETY: this routine owns the lock and the input allocator storage.
    let stage = unsafe {
        allocator_runtime_smoke_locked(
            info_address,
            &mut snapshot,
            &mut allocated_base,
            &mut allocation_live,
        )
    };

    if allocation_live {
        // SAFETY: cleanup returns any still-live test extent before unlock.
        let _ = unsafe {
            page_allocator_release(info_address, allocated_base, 2, OWNER_GENERIC)
        };
    }
    // SAFETY: this invocation acquired the lock above and still owns it.
    unsafe { paging_global_lock_release() };
    stage
}
