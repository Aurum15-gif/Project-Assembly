//! Rust implementation of the bounded physical page allocator initializer.
//!
//! The routine consumes the already-validated usable-memory plan, constructs
//! the initial free extents and clears the owner ledger. It only reads and
//! writes caller-owned metadata; it never dereferences a physical page.

use core::mem::{offset_of, size_of};

const PAGE_SHIFT: u32 = 12;
const PAGE_SIZE: u64 = 1 << PAGE_SHIFT;
const MAX_USABLE_RANGES: u32 = 1024;
const MAX_FREE_RANGES: u32 = 1024;
const MAX_OWNERS: u32 = 256;

const USABLE_VALID: u32 = 1;
const ALLOCATOR_VALID: u32 = 1;

const ERROR_NONE: u32 = 0;
const ERROR_INPUT: u32 = 1;
const ERROR_CAPACITY: u32 = 2;
const ERROR_OVERFLOW: u32 = 3;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct MemoryUsableRange {
    base: u64,
    length: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct MemoryUsableInfo {
    flags: u32,
    candidate_count: u32,
    blocked_count: u32,
    output_count: u32,
    usable_bytes: u64,
    page_count: u64,
    ranges_pointer: u64,
    ranges_capacity: u32,
    reserved0: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(crate) struct PageFreeRange {
    base: u64,
    page_count: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(crate) struct PageOwnerRange {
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
    assert!(size_of::<MemoryUsableRange>() == 16);
    assert!(size_of::<MemoryUsableInfo>() == 48);
    assert!(offset_of!(MemoryUsableInfo, usable_bytes) == 16);
    assert!(offset_of!(MemoryUsableInfo, ranges_pointer) == 32);
    assert!(size_of::<PageFreeRange>() == 16);
    assert!(size_of::<PageOwnerRange>() == 24);
    assert!(size_of::<PageAllocatorInfo>() == 72);
    assert!(offset_of!(PageAllocatorInfo, generation) == 64);
};

fn aligned_span(address: u64, bytes: u64, alignment: u64) -> bool {
    address != 0
        && address & (alignment - 1) == 0
        && address.checked_add(bytes).is_some()
}

fn checked_storage(address: u64, bytes: u64) -> Result<(), u32> {
    if address == 0 || address & 7 != 0 {
        return Err(ERROR_INPUT);
    }
    if address.checked_add(bytes).is_none() {
        return Err(ERROR_OVERFLOW);
    }
    Ok(())
}

unsafe fn initialize(
    usable_info: u64,
    allocator_info: u64,
    free_ranges: u64,
    free_capacity: u32,
    owners: u64,
    owner_capacity: u32,
) -> Result<(), u32> {
    if !aligned_span(usable_info, size_of::<MemoryUsableInfo>() as u64, 8) {
        return Err(ERROR_INPUT);
    }
    // SAFETY: the caller supplies the readable usable-memory plan record.
    let plan = unsafe { core::ptr::read(usable_info as *const MemoryUsableInfo) };
    if plan.flags != USABLE_VALID {
        return Err(ERROR_INPUT);
    }

    if free_ranges == 0 || free_ranges & 7 != 0
        || owners == 0 || owners & 7 != 0
    {
        return Err(ERROR_INPUT);
    }
    if free_capacity == 0 || free_capacity > MAX_FREE_RANGES
        || owner_capacity == 0 || owner_capacity > MAX_OWNERS
    {
        return Err(ERROR_CAPACITY);
    }

    let count = plan.output_count;
    if count > plan.ranges_capacity {
        return Err(ERROR_INPUT);
    }
    if count > free_capacity {
        return Err(ERROR_CAPACITY);
    }
    if count > MAX_USABLE_RANGES {
        return Err(ERROR_INPUT);
    }
    if !aligned_span(plan.ranges_pointer, 0, 8) {
        return Err(ERROR_INPUT);
    }

    let ranges_bytes = u64::from(count)
        .checked_mul(size_of::<MemoryUsableRange>() as u64)
        .ok_or(ERROR_OVERFLOW)?;
    let free_bytes = u64::from(free_capacity)
        .checked_mul(size_of::<PageFreeRange>() as u64)
        .ok_or(ERROR_OVERFLOW)?;
    let owner_bytes = u64::from(owner_capacity)
        .checked_mul(size_of::<PageOwnerRange>() as u64)
        .ok_or(ERROR_OVERFLOW)?;
    checked_storage(plan.ranges_pointer, ranges_bytes)?;
    checked_storage(free_ranges, free_bytes)?;
    checked_storage(owners, owner_bytes)?;

    let input_ranges = plan.ranges_pointer as *const MemoryUsableRange;
    let mut last_end = 0u64;
    let mut total_pages = 0u64;
    for index in 0..count {
        // SAFETY: the caller owns count readable ranges at the validated address.
        let range = unsafe { core::ptr::read(input_ranges.add(index as usize)) };
        // Address zero is the allocation-failure sentinel.
        if range.base == 0
            || range.length == 0
            || range.base & (PAGE_SIZE - 1) != 0
            || range.length & (PAGE_SIZE - 1) != 0
        {
            return Err(ERROR_INPUT);
        }
        let end = range.base.checked_add(range.length).ok_or(ERROR_OVERFLOW)?;
        if range.base < last_end || (index != 0 && range.base == last_end) {
            return Err(ERROR_INPUT);
        }
        last_end = end;
        total_pages = total_pages
            .checked_add(range.length >> PAGE_SHIFT)
            .ok_or(ERROR_OVERFLOW)?;
    }

    if total_pages >> 52 != 0 {
        return Err(ERROR_OVERFLOW);
    }
    let usable_bytes = total_pages.checked_mul(PAGE_SIZE).ok_or(ERROR_OVERFLOW)?;
    if total_pages != plan.page_count || usable_bytes != plan.usable_bytes {
        return Err(ERROR_INPUT);
    }

    let allocator = PageAllocatorInfo {
        flags: ALLOCATOR_VALID,
        last_error: ERROR_NONE,
        free_range_count: count,
        free_range_capacity: free_capacity,
        owner_count: 0,
        owner_capacity,
        total_pages,
        free_pages: total_pages,
        owned_pages: 0,
        free_ranges_pointer: free_ranges,
        owners_pointer: owners,
        generation: 1,
    };
    // SAFETY: output extent was validated by the exported entry point.
    unsafe { core::ptr::write(allocator_info as *mut PageAllocatorInfo, allocator) };

    let output_ranges = free_ranges as *mut PageFreeRange;
    for index in 0..count {
        // SAFETY: input and output extents were validated and remain caller-owned.
        let range = unsafe { core::ptr::read(input_ranges.add(index as usize)) };
        let free = PageFreeRange {
            base: range.base,
            page_count: range.length >> PAGE_SHIFT,
        };
        // SAFETY: index is below the checked output count and capacity.
        unsafe { core::ptr::write(output_ranges.add(index as usize), free) };
    }

    // SAFETY: the complete owner-table byte extent was checked above.
    unsafe {
        core::ptr::write_bytes(owners as *mut u8, 0, owner_bytes as usize)
    };
    Ok(())
}

/// Initialize allocator metadata from the canonical usable-memory plan.
///
/// RDI=usable plan, RSI=allocator info, RDX=free-range storage, ECX=free
/// capacity, R8=owner storage, R9D=owner capacity. Returns EAX=1 on success.
///
/// A valid, aligned output record is cleared and receives the corresponding
/// error code on failure. Invalid or wrapping output pointers are not written.
///
/// # Safety
/// Each non-null input and storage pointer must address the readable or
/// writable extent implied by its count/capacity and remain live for the call.
#[no_mangle]
pub unsafe extern "sysv64" fn page_allocator_init(
    usable_info: u64,
    allocator_info: u64,
    free_ranges: u64,
    free_capacity: u32,
    owners: u64,
    owner_capacity: u32,
) -> u32 {
    if !aligned_span(
        allocator_info,
        size_of::<PageAllocatorInfo>() as u64,
        8,
    ) {
        return 0;
    }

    // SAFETY: the exported ABI requires a writable aligned output record.
    match unsafe {
        initialize(
            usable_info,
            allocator_info,
            free_ranges,
            free_capacity,
            owners,
            owner_capacity,
        )
    } {
        Ok(()) => 1,
        Err(error) => {
            let record = PageAllocatorInfo {
                last_error: error,
                ..PageAllocatorInfo::default()
            };
            // SAFETY: the output span was checked before entering initialize.
            unsafe { core::ptr::write(allocator_info as *mut PageAllocatorInfo, record) };
            0
        }
    }
}
