//! Rust implementation of the boot-continuity identity-map planner and installer.
//!
//! This module owns descriptor lookup, range validation, plan construction,
//! inactive-root commits and post-commit translation verification.

use core::mem::size_of;
use core::sync::atomic::{AtomicU64, Ordering};

use crate::cache_policy::CachePolicyInfo;
use crate::mm::direct_map_install::{
    InstallInfo as DirectMapInstallInfo, PageAllocatorInfo, INFO_BUILT_INACTIVE, INFO_VALID,
};
use crate::mm::records::{
    PagingCommitContext, PagingEditContext, PagingEditPlan, PagingInfo, PagingResult,
    PAGING_COMMIT_CONTEXT_VALID, PAGING_FLAG_VALID, PAGING_RESULT_NO_EXECUTE,
    PAGING_RESULT_PRESENT, PAGING_RESULT_USER, PAGING_RESULT_WRITABLE,
};
use crate::memory_info::{
    MemoryMapInfo, MemoryRange, MEMORY_MAP_FLAG_VALID, MEMORY_MAP_MAX_RANGES,
    MEMORY_RANGE_FLAG_VALID, EFI_MEMORY_MAPPED_IO,
};

const PAGE_SIZE: u64 = 4096;

const BOOT_MAP_INSTALL_INFO_VALID: u32 = 1 << 0;
const BOOT_MAP_INSTALL_INFO_BUILDING: u32 = 1 << 2;
const BOOT_MAP_INSTALL_INFO_BUILT_INACTIVE: u32 = 1 << 3;
const BOOT_MAP_INSTALL_INFO_FAILED: u32 = 1 << 4;
const BOOT_MAP_INSTALL_INFO_PARTIAL: u32 = 1 << 5;
const PAGING_EDIT_CONTEXT_VALID: u32 = 1 << 0;
const PAGING_TABLE_ALLOC_CONTEXT_VALID: u32 = 1 << 0;
const PAGE_ALLOCATOR_FLAG_VALID: u32 = 1 << 0;
const PAGE_OWNER_PAGE_TABLE: u32 = 2;
const BOOT_MAP_ERROR_DIRECT_MAP: u32 = 12;
const BOOT_MAP_ERROR_OWNER: u32 = 13;
const BOOT_MAP_ERROR_LOCKED: u32 = 14;
const BOOT_MAP_ERROR_IF_ENABLED: u32 = 15;
const BOOT_MAP_ERROR_STALE: u32 = 16;
const BOOT_MAP_ERROR_COMMIT: u32 = 18;
const BOOT_MAP_ERROR_VERIFY: u32 = 19;
const BOOT_MAP_ERROR_PARTIAL: u32 = 20;
const BOOT_MAP_CONTEXT_VALID: u32 = 1;
const BOOT_MAP_FLAG_VALID: u32 = 1 << 0;
const BOOT_MAP_FLAG_PLAN_ONLY: u32 = 1 << 1;
const BOOT_MAP_FLAG_FAILED: u32 = 1 << 3;
const BOOT_MAP_FLAG_GOP_FB_UNDESCRIBED: u32 = 1 << 5;
const BOOT_MAP_BOOTINFO_MAGIC: u64 = 0x314D_5341_2D4A_5250;
const BOOT_MAP_BOOTINFO_VERSION: u32 = 2;
const BOOT_MAP_BOOTINFO_SIZE: u64 = 176;
const BOOT_MAP_DESCRIPTOR_VERSION: u32 = 1;
const BOOT_MAP_DESCRIPTOR_MIN_SIZE: u64 = 40;
const BOOT_MAP_DESCRIPTOR_MAX_SIZE: u64 = 4096;
const BOOT_MAP_MEMORY_BUFFER_CAPACITY: u64 = 0x0010_0000;

const BOOT_MAP_PAGING_FLAG_VALID: u32 = 1 << 0;
const BOOT_MAP_PAGING_FLAG_NXE: u32 = 1 << 1;
const BOOT_MAP_PAGING_FLAG_LA57: u32 = 1 << 2;
const BOOT_MAP_PAGING_FLAG_PCID: u32 = 1 << 3;
const BOOT_MAP_PAGING_FLAG_WRITE_PROTECT: u32 = 1 << 4;
const BOOT_MAP_PAGING_FLAG_GLOBAL_PAGES: u32 = 1 << 5;
const BOOT_MAP_PAGING_FLAG_PAGE_1G: u32 = 1 << 6;
const BOOT_MAP_PAGING_FLAG_UEFI_IDENTITY_VALIDATED: u32 = 1 << 7;
const BOOT_MAP_PAGING_FLAGS_KNOWN: u32 =
    BOOT_MAP_PAGING_FLAG_VALID
        | BOOT_MAP_PAGING_FLAG_NXE
        | BOOT_MAP_PAGING_FLAG_LA57
        | BOOT_MAP_PAGING_FLAG_PCID
        | BOOT_MAP_PAGING_FLAG_WRITE_PROTECT
        | BOOT_MAP_PAGING_FLAG_GLOBAL_PAGES
        | BOOT_MAP_PAGING_FLAG_PAGE_1G
        | BOOT_MAP_PAGING_FLAG_UEFI_IDENTITY_VALIDATED;
const BOOT_MAP_ERROR_PAGING: u32 = 11;
const BOOT_MAP_CR0_CACHE_DISABLE: u64 = 1 << 30;
const BOOT_MAP_CR0_NOT_WRITE_THROUGH: u64 = 1 << 29;
const EFI_LOADER_DATA_TYPE: u32 = 2;
const EFI_ACPI_RECLAIM_MEMORY_TYPE: u32 = 9;
const EFI_ACPI_MEMORY_NVS_TYPE: u32 = 10;
const BOOT_MAP_CACHE_TYPE_WC: u32 = 1;

#[repr(C)]
#[derive(Clone, Copy, Default)]
#[allow(dead_code)]
pub(crate) struct BootMapPlanInfo {
    pub(crate) flags: u32,
    pub(crate) last_error: u32,
    pub(crate) range_count: u32,
    pub(crate) range_capacity: u32,
    pub(crate) level_count: u32,
    pub(crate) reserved: u32,
    pub(crate) ranges_pointer: u64,
    pub(crate) total_pages: u64,
    pub(crate) total_bytes: u64,
    pub(crate) table_pages: u64,
    pub(crate) kernel_pages: u64,
    pub(crate) loader_pages: u64,
    pub(crate) acpi_pages: u64,
    pub(crate) framebuffer_pages: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
#[allow(dead_code)]
pub(crate) struct BootMapContext {
    pub(crate) boot_info: u64,
    pub(crate) memory_map_info: u64,
    pub(crate) cache_policy_info: u64,
    pub(crate) target_paging_info: u64,
    pub(crate) direct_map_install_info: u64,
    pub(crate) edit_context: u64,
    pub(crate) commit_context: u64,
    pub(crate) table_alloc_context: u64,
    pub(crate) page_allocator_info: u64,
    pub(crate) plan_info: u64,
    pub(crate) install_info: u64,
    pub(crate) install_lock: u64,
    pub(crate) ranges_pointer: u64,
    pub(crate) ranges_capacity: u32,
    pub(crate) flags: u32,
    pub(crate) reserved: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct BootMapLinkerBounds {
    image_start: u64,
    kernel_header_start: u64,
    kernel_header_end: u64,
    kernel_text_start: u64,
    kernel_text_end: u64,
    kernel_rodata_start: u64,
    kernel_rodata_end: u64,
    kernel_data_start: u64,
    kernel_memory_end: u64,
}

const _: () = {
    assert!(size_of::<BootMapPlanInfo>() == 88);
    assert!(size_of::<BootMapContext>() == 120);
    assert!(size_of::<BootMapLinkerBounds>() == 72);
};

const BOOT_MAP_MAX_RANGES: u32 = MEMORY_MAP_MAX_RANGES + 8;

const BOOT_MAP_ERROR_OVERLAP: u32 = 10;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BucketDelta {
    pub count: u64,
    pub last_bucket: u64,
}

/// Count the new page-table buckets touched by a half-open address interval.
///
/// Returns { count: u64::MAX, last_bucket: 0 } for invalid input. Otherwise,
/// last_bucket is the final bucket in the interval, even when count is zero.
#[no_mangle]
pub extern "sysv64" fn boot_map_bucket_delta(
    start: u64,
    end: u64,
    shift: u32,
    previous_last: u64,
    previous_valid: u32,
) -> BucketDelta {
    if start & (PAGE_SIZE - 1) != 0 || end <= start || shift >= 64 {
        return BucketDelta { count: u64::MAX, last_bucket: 0 };
    }

    let mut first_bucket = start >> shift;
    let last_bucket = (end - 1) >> shift;
    if previous_valid != 0 {
        let Some(next_bucket) = previous_last.checked_add(1) else {
            return BucketDelta { count: 0, last_bucket };
        };
        if first_bucket < next_bucket {
            first_bucket = next_bucket;
        }
    }
    let count = if first_bucket > last_bucket {
        0
    } else {
        last_bucket.wrapping_sub(first_bucket).wrapping_add(1)
    };
    BucketDelta { count, last_bucket }
}

/// Estimate all intermediate page-table pages needed by normalized identity ranges.
///
/// The estimator counts unique 2-MiB, 1-GiB, and 512-GiB buckets, plus
/// 256-TiB buckets for a five-level target. It does not allocate any tables.
///
/// # Safety
/// plan and ranges must be nonzero, aligned, readable and writable/readable as
/// appropriate. The range array must contain plan.range_count initialized
/// records and be disjoint from the writable plan record.
#[no_mangle]
pub unsafe extern "sysv64" fn boot_map_estimate_tables(
    plan: u64,
    ranges: u64,
) -> u32 {
    if plan == 0 || ranges == 0 || plan & 7 != 0 || ranges & 7 != 0 {
        return BOOT_MAP_ERROR_INPUT;
    }

    // SAFETY: The caller guarantees a live, aligned plan record.
    let plan = unsafe { &mut *(plan as *mut BootMapPlanInfo) };
    let count = plan.range_count;
    if count > BOOT_MAP_MAX_RANGES {
        return BOOT_MAP_ERROR_CAPACITY;
    }
    let bytes = u64::from(count) * size_of::<BootMapRange>() as u64;
    if ranges.checked_add(bytes).is_none() {
        return BOOT_MAP_ERROR_OVERFLOW;
    }
    // SAFETY: The caller guarantees a readable, initialized range prefix
    // disjoint from the writable plan record.
    let rows = unsafe {
        core::slice::from_raw_parts(ranges as *const BootMapRange, count as usize)
    };

    let mut previous_2m = 0u64;
    let mut previous_1g = 0u64;
    let mut previous_512g = 0u64;
    let mut previous_256t = 0u64;
    let mut valid = 0u32;
    let mut total = 0u64;
    for row in rows {
        let Some(end) = row.base.checked_add(row.length) else {
            return BOOT_MAP_ERROR_OVERFLOW;
        };

        let delta_2m = boot_map_bucket_delta(
            row.base, end, 21, previous_2m, u32::from(valid & (1 << 0) != 0),
        );
        if delta_2m.count == u64::MAX {
            return BOOT_MAP_ERROR_OVERFLOW;
        }
        let Some(next_total) = total.checked_add(delta_2m.count) else {
            return BOOT_MAP_ERROR_OVERFLOW;
        };
        total = next_total;
        previous_2m = delta_2m.last_bucket;
        valid |= 1 << 0;

        let delta_1g = boot_map_bucket_delta(
            row.base, end, 30, previous_1g, u32::from(valid & (1 << 1) != 0),
        );
        if delta_1g.count == u64::MAX {
            return BOOT_MAP_ERROR_OVERFLOW;
        }
        let Some(next_total) = total.checked_add(delta_1g.count) else {
            return BOOT_MAP_ERROR_OVERFLOW;
        };
        total = next_total;
        previous_1g = delta_1g.last_bucket;
        valid |= 1 << 1;

        let delta_512g = boot_map_bucket_delta(
            row.base, end, 39, previous_512g, u32::from(valid & (1 << 2) != 0),
        );
        if delta_512g.count == u64::MAX {
            return BOOT_MAP_ERROR_OVERFLOW;
        }
        let Some(next_total) = total.checked_add(delta_512g.count) else {
            return BOOT_MAP_ERROR_OVERFLOW;
        };
        total = next_total;
        previous_512g = delta_512g.last_bucket;
        valid |= 1 << 2;

        if plan.level_count == 5 {
            let delta_256t = boot_map_bucket_delta(
                row.base, end, 48, previous_256t, u32::from(valid & (1 << 3) != 0),
            );
            if delta_256t.count == u64::MAX {
                return BOOT_MAP_ERROR_OVERFLOW;
            }
            let Some(next_total) = total.checked_add(delta_256t.count) else {
                return BOOT_MAP_ERROR_OVERFLOW;
            };
            total = next_total;
            previous_256t = delta_256t.last_bucket;
            valid |= 1 << 3;
        }
    }

    plan.table_pages = total;
    0
}
const BOOT_MAP_ERROR_PLAN: u32 = 17;

const BOOT_MAP_OWNER_KERNEL_HEADER: u32 = 0x4B48_4452;
const BOOT_MAP_OWNER_KERNEL_TEXT: u32 = 0x4B54_4558;
const BOOT_MAP_OWNER_KERNEL_RODATA: u32 = 0x4B52_4F44;
const BOOT_MAP_OWNER_KERNEL_DATA: u32 = 0x4B44_4154;
const BOOT_MAP_OWNER_LOADER_DATA: u32 = 0x4C44_5441;
const BOOT_MAP_OWNER_ACPI: u32 = 0x4143_5049;

/// Sort and merge a boot-map range array, then rebuild its page/byte totals.
///
/// Equal-policy overlap and adjacency are coalesced. Conflicting overlap is
/// rejected; holes and adjacent ranges with different owners are preserved.
///
/// # Safety
/// plan and ranges must be nonzero, aligned, readable and writable. The range
/// array must contain at least plan.range_count records. The plan record and
/// range array must be disjoint and remain resident for the complete call.
#[no_mangle]
pub unsafe extern "sysv64" fn boot_map_normalize_ranges(
    plan: u64,
    ranges: u64,
) -> u32 {
    if plan == 0 || ranges == 0 || plan & 7 != 0 || ranges & 7 != 0 {
        return BOOT_MAP_ERROR_INPUT;
    }

    // SAFETY: The caller guarantees a live, aligned, writable plan record.
    let plan = unsafe { &mut *(plan as *mut BootMapPlanInfo) };
    let mut count = plan.range_count;
    if count > BOOT_MAP_MAX_RANGES {
        return BOOT_MAP_ERROR_CAPACITY;
    }

    let bytes = u64::from(count) * size_of::<BootMapRange>() as u64;
    if ranges.checked_add(bytes).is_none() {
        return BOOT_MAP_ERROR_OVERFLOW;
    }
    // SAFETY: The caller guarantees at least count writable, initialized
    // records in a storage region disjoint from the plan record. Raw pointer
    // access below stays within this validated prefix and avoids kernel panic
    // paths from bounds-checked indexing.
    let rows = ranges as *mut BootMapRange;

    // Stable insertion sort by identity-mapped base address.
    for index in 1..count as usize {
        // SAFETY: index is strictly below count, which is bounded by the
        // caller-provided writable record prefix.
        let current = unsafe { rows.add(index).read() };
        let mut insert = index;
        while insert > 0 {
            // SAFETY: insert is nonzero and at most index, so insert - 1 is
            // within the validated range prefix.
            let previous = unsafe { rows.add(insert - 1).read() };
            if previous.base <= current.base {
                break;
            }
            // SAFETY: insert is below count and the prior row was initialized.
            unsafe { rows.add(insert).write(previous) };
            insert -= 1;
        }
        // SAFETY: insert is within the validated range prefix.
        unsafe { rows.add(insert).write(current) };
    }

    // Merge overlaps and same-policy adjacency in-place.
    let mut output = 0usize;
    let mut input = 1usize;
    while input < count as usize {
        // SAFETY: output < input < count, so both rows are in the prefix.
        let previous = unsafe { rows.add(output).read() };
        let current = unsafe { rows.add(input).read() };
        let Some(previous_end) = previous.base.checked_add(previous.length) else {
            return BOOT_MAP_ERROR_OVERFLOW;
        };
        let Some(current_end) = current.base.checked_add(current.length) else {
            return BOOT_MAP_ERROR_OVERFLOW;
        };

        if current.base < previous_end {
            if previous.map_flags != current.map_flags || previous.owner_id != current.owner_id {
                return BOOT_MAP_ERROR_OVERLAP;
            }
            if current_end > previous_end {
                // SAFETY: output is within the validated prefix.
                unsafe { (*rows.add(output)).length = current_end - previous.base };
            }
        } else if current.base == previous_end
            && previous.map_flags == current.map_flags
            && previous.owner_id == current.owner_id
        {
            // SAFETY: output is within the validated prefix.
            unsafe { (*rows.add(output)).length = current_end - previous.base };
        } else {
            output = input;
            input += 1;
            continue;
        }

        // Delete the merged input row while keeping the next input at input.
        let remaining = count as usize - input - 1;
        if remaining != 0 {
            // SAFETY: source and destination are initialized overlapping
            // portions of the same validated range prefix.
            unsafe { core::ptr::copy(rows.add(input + 1), rows.add(input), remaining) };
        }
        count -= 1;
    }

    plan.range_count = count;
    plan.total_pages = 0;
    plan.total_bytes = 0;
    plan.kernel_pages = 0;
    plan.loader_pages = 0;
    plan.acpi_pages = 0;
    plan.framebuffer_pages = 0;

    for index in 0..count as usize {
        // SAFETY: index is below the compacted count, which never exceeds the
        // original validated writable record prefix.
        let row = unsafe { rows.add(index).read() };
        if row.length == 0 || row.length & (PAGE_SIZE - 1) != 0 {
            return BOOT_MAP_ERROR_PLAN;
        }
        let pages = row.length >> 12;
        let Some(total_pages) = plan.total_pages.checked_add(pages) else {
            return BOOT_MAP_ERROR_OVERFLOW;
        };
        plan.total_pages = total_pages;
        let Some(total_bytes) = plan.total_bytes.checked_add(row.length) else {
            return BOOT_MAP_ERROR_OVERFLOW;
        };
        plan.total_bytes = total_bytes;

        let counter = match row.owner_id {
            BOOT_MAP_OWNER_KERNEL_HEADER
            | BOOT_MAP_OWNER_KERNEL_TEXT
            | BOOT_MAP_OWNER_KERNEL_RODATA
            | BOOT_MAP_OWNER_KERNEL_DATA => &mut plan.kernel_pages,
            BOOT_MAP_OWNER_LOADER_DATA => &mut plan.loader_pages,
            BOOT_MAP_OWNER_ACPI => &mut plan.acpi_pages,
            BOOT_MAP_OWNER_FRAMEBUFFER => &mut plan.framebuffer_pages,
            _ => return BOOT_MAP_ERROR_PLAN,
        };
        let Some(total) = counter.checked_add(pages) else {
            return BOOT_MAP_ERROR_OVERFLOW;
        };
        *counter = total;
    }

    0
}

/// Clear the plan record and the caller-provided boot-map range array.
///
/// The context and plan records must be aligned and readable. Their output
/// buffers must be writable, resident, and disjoint from each other and from
/// the context record.
///
/// # Safety
/// The context, plan and range extents must remain readable/writable and
/// resident for the duration of the call.
#[no_mangle]
pub unsafe extern "sysv64" fn boot_map_plan_clear_outputs(
    context: u64,
    level_count: u32,
) -> u32 {
    if context == 0 || context & 7 != 0 {
        return BOOT_MAP_ERROR_INPUT;
    }
    if level_count != 4 && level_count != 5 {
        return BOOT_MAP_ERROR_CONTEXT;
    }

    // SAFETY: The caller guarantees a readable, aligned context record.
    let context_ref = unsafe { &*(context as *const BootMapContext) };
    let plan_address = context_ref.plan_info;
    let ranges_address = context_ref.ranges_pointer;
    let ranges_capacity = context_ref.ranges_capacity;
    if plan_address == 0
        || plan_address & 7 != 0
        || ranges_address == 0
        || ranges_address & 7 != 0
    {
        return BOOT_MAP_ERROR_CONTEXT;
    }
    if ranges_capacity < BOOT_MAP_MAX_RANGES {
        return BOOT_MAP_ERROR_CAPACITY;
    }

    let Some(plan_end) = plan_address.checked_add(size_of::<BootMapPlanInfo>() as u64) else {
        return BOOT_MAP_ERROR_CONTEXT;
    };
    let Some(ranges_bytes) = u64::from(ranges_capacity)
        .checked_mul(size_of::<BootMapRange>() as u64)
    else {
        return BOOT_MAP_ERROR_OVERFLOW;
    };
    let Some(ranges_end) = ranges_address.checked_add(ranges_bytes) else {
        return BOOT_MAP_ERROR_CONTEXT;
    };
    let context_length = size_of::<BootMapContext>() as u64;

    if boot_map_ranges_overlap(context, context_length, plan_address, plan_end - plan_address) != 0
        || boot_map_ranges_overlap(
            context,
            context_length,
            ranges_address,
            ranges_end - ranges_address,
        ) != 0
        || boot_map_ranges_overlap(
            plan_address,
            plan_end - plan_address,
            ranges_address,
            ranges_end - ranges_address,
        ) != 0
    {
        return BOOT_MAP_ERROR_CONTEXT;
    }

    let Ok(ranges_byte_count) = usize::try_from(ranges_bytes) else {
        return BOOT_MAP_ERROR_OVERFLOW;
    };

    // SAFETY: The caller guarantees writable, resident memory for the
    // disjoint plan and range extents validated above.
    unsafe {
        core::ptr::write_bytes(
            plan_address as *mut u8,
            0,
            size_of::<BootMapPlanInfo>(),
        );
        core::ptr::write_bytes(
            ranges_address as *mut u8,
            0,
            ranges_byte_count,
        );
        let plan = &mut *(plan_address as *mut BootMapPlanInfo);
        plan.level_count = level_count;
        plan.range_capacity = ranges_capacity;
        plan.ranges_pointer = ranges_address;
    }
    0
}


/// Validate the target paging mode and captured PAT/MTRR state against CR0.
///
/// Returns the boot-map status, the paging diagnostic detail, and the supported
/// page-table level count. This pure helper lets host tests cover every policy
/// branch without executing privileged register instructions.
fn validate_target_policy(
    paging: &PagingInfo,
    policy: &CachePolicyInfo,
    live_cr0: u64,
) -> (u32, u32, u32) {
    let detail = if paging.flags == 0 {
        1
    } else if paging.flags & BOOT_MAP_PAGING_FLAG_VALID == 0 {
        2
    } else if paging.flags & !BOOT_MAP_PAGING_FLAGS_KNOWN != 0 {
        3
    } else if paging.level_count != 4 && paging.level_count != 5 {
        4
    } else if paging.level_count == 5 && paging.virtual_address_bits != 57 {
        5
    } else if paging.level_count == 5
        && paging.flags & BOOT_MAP_PAGING_FLAG_LA57 == 0
    {
        6
    } else if paging.level_count == 4 && paging.virtual_address_bits != 48 {
        7
    } else if paging.level_count == 4
        && paging.flags & BOOT_MAP_PAGING_FLAG_LA57 != 0
    {
        8
    } else if paging.physical_address_bits < 32 {
        9
    } else if paging.physical_address_bits > 52 {
        10
    } else {
        0
    };
    if detail != 0 {
        return (BOOT_MAP_ERROR_PAGING, detail, 0);
    }

    if policy.flags == 0
        || policy.flags & CACHE_POLICY_FLAGS_REQUIRED != CACHE_POLICY_FLAGS_REQUIRED
        || ((policy.pat_msr >> 24) & 0xFF) != 0
        || live_cr0 != policy.cr0_snapshot
        || live_cr0 & (BOOT_MAP_CR0_CACHE_DISABLE | BOOT_MAP_CR0_NOT_WRITE_THROUGH) != 0
    {
        return (BOOT_MAP_ERROR_CACHE, 0, 0);
    }

    (0, 0, paging.level_count)
}

/// Validate target paging and cache state, returning the page-table depth.
///
/// # Safety
/// context must point to a readable, aligned BootMapContext whose paging and
/// cache-policy records remain resident and stable. Both output pointers must
/// be aligned, writable u32 cells for the duration of the call.
#[no_mangle]
pub unsafe extern "sysv64" fn boot_map_plan_validate_target(
    context: u64,
    level_count_out: u64,
    paging_detail_out: u64,
) -> u32 {
    if context == 0
        || context & 7 != 0
        || level_count_out == 0
        || level_count_out & 3 != 0
        || paging_detail_out == 0
        || paging_detail_out & 3 != 0
    {
        return BOOT_MAP_ERROR_CONTEXT;
    }

    // SAFETY: The caller guarantees an aligned, readable context record.
    let context_ref = unsafe { &*(context as *const BootMapContext) };
    let paging_address = context_ref.target_paging_info;
    let cache_address = context_ref.cache_policy_info;
    if paging_address == 0
        || paging_address & 7 != 0
        || cache_address == 0
        || cache_address & 7 != 0
        || paging_address.checked_add(size_of::<PagingInfo>() as u64).is_none()
        || cache_address.checked_add(size_of::<CachePolicyInfo>() as u64).is_none()
    {
        return BOOT_MAP_ERROR_CONTEXT;
    }

    // SAFETY: Both snapshots are stable and readable for this call.
    let paging = unsafe { &*(paging_address as *const PagingInfo) };
    let policy = unsafe { &*(cache_address as *const CachePolicyInfo) };

    let mut live_cr0: u64;
    // SAFETY: This kernel-only helper executes at CPL0; CR0 is read-only here.
    unsafe {
        core::arch::asm!(
            "mov {}, cr0",
            out(reg) live_cr0,
            options(nomem, nostack, preserves_flags),
        );
    }

    let (status, detail, level_count) =
        validate_target_policy(paging, policy, live_cr0);

    // SAFETY: The caller guarantees both output cells are aligned and writable.
    unsafe {
        (paging_detail_out as *mut u32).write_volatile(detail);
        if status == 0 {
            (level_count_out as *mut u32).write_volatile(level_count);
        }
    }
    status
}

const BOOT_MAP_ERROR_INPUT: u32 = 1;
const BOOT_MAP_ERROR_MEMORY_MAP: u32 = 3;
const BOOT_MAP_ERROR_KERNEL_LAYOUT: u32 = 4;
const BOOT_MAP_ERROR_DESCRIPTOR: u32 = 5;
const BOOT_MAP_ERROR_CACHE: u32 = 6;
const BOOT_MAP_ERROR_CONTEXT: u32 = 2;
const BOOT_MAP_ERROR_CANONICAL: u32 = 7;
const BOOT_MAP_ERROR_OVERFLOW: u32 = 8;
const BOOT_MAP_ERROR_CAPACITY: u32 = 9;

fn is_canonical(address: u64, width: u32) -> bool {
    let shift = 64 - width;
    ((address << shift) as i64 >> shift) as u64 == address
}

/// Append one validated identity-mapping interval to the boot-map plan.
///
/// Only supervisor mappings with WRITE/NX and either WB index zero or UC
/// index three are accepted. The target PagingInfo controls physical and
/// virtual address-width validation.
///
/// # Safety
/// context must point to a readable, aligned BootMapContext. Its referenced
/// PagingInfo, BootMapPlanInfo and range array must remain resident and stable;
/// the range array must be writable for ranges_capacity BootMapRange records.
#[no_mangle]
pub unsafe extern "sysv64" fn boot_map_emit_range(
    context: u64,
    base: u64,
    length: u64,
    map_flags: u32,
    owner_id: u32,
) -> u32 {
    if context == 0 || context & 7 != 0 {
        return BOOT_MAP_ERROR_INPUT;
    }

    if base & (PAGE_SIZE - 1) != 0
        || length & (PAGE_SIZE - 1) != 0
        || length == 0
        || owner_id == 0
    {
        return BOOT_MAP_ERROR_INPUT;
    }
    let Some(end) = base.checked_add(length) else {
        return BOOT_MAP_ERROR_OVERFLOW;
    };

    // SAFETY: The caller guarantees a readable, aligned context record.
    let context = unsafe { &*(context as *const BootMapContext) };
    if context.target_paging_info == 0 || context.target_paging_info & 7 != 0 {
        return BOOT_MAP_ERROR_CONTEXT;
    }

    // SAFETY: The caller keeps the target paging record resident and stable.
    let paging = unsafe { &*(context.target_paging_info as *const PagingInfo) };
    let physical_bits = paging.physical_address_bits;
    if !(32..=52).contains(&physical_bits)
        || (base >> physical_bits) != 0
        || ((end - 1) >> physical_bits) != 0
    {
        return BOOT_MAP_ERROR_CONTEXT;
    }

    let virtual_bits = paging.virtual_address_bits;
    if !matches!(virtual_bits, 48 | 57) {
        return BOOT_MAP_ERROR_CONTEXT;
    }
    if !is_canonical(base, virtual_bits) || !is_canonical(end - 1, virtual_bits) {
        return BOOT_MAP_ERROR_CANONICAL;
    }

    if map_flags & !(PAGING_MAP_FLAG_WRITE | PAGING_MAP_FLAG_NX | PAGING_MAP_FLAG_CACHE_MASK) != 0 {
        return BOOT_MAP_ERROR_INPUT;
    }
    let cache_flags = map_flags & PAGING_MAP_FLAG_CACHE_MASK;
    let framebuffer = owner_id == BOOT_MAP_OWNER_FRAMEBUFFER && cache_flags == PAGING_MAP_FLAG_PWT;
    if cache_flags != 0 && cache_flags != PAGING_MAP_FLAG_CACHE_MASK && !framebuffer {
        return BOOT_MAP_ERROR_INPUT;
    }

    if context.plan_info == 0 || context.plan_info & 7 != 0
        || context.ranges_pointer == 0 || context.ranges_pointer & 7 != 0
    {
        return BOOT_MAP_ERROR_CONTEXT;
    }
    // SAFETY: The caller keeps the plan record readable and writable.
    let plan = unsafe { &mut *(context.plan_info as *mut BootMapPlanInfo) };
    if plan.range_count >= context.ranges_capacity || plan.range_count >= BOOT_MAP_MAX_RANGES {
        return BOOT_MAP_ERROR_CAPACITY;
    }

    let offset = u64::from(plan.range_count) * size_of::<BootMapRange>() as u64;
    let Some(slot_address) = context.ranges_pointer.checked_add(offset) else {
        return BOOT_MAP_ERROR_CONTEXT;
    };
    // SAFETY: range_count is below the caller-provided capacity, and the caller
    // guarantees writable storage for the full range array.
    unsafe {
        (slot_address as *mut BootMapRange).write(BootMapRange {
            base,
            length,
            map_flags,
            owner_id,
        });
    }
    plan.range_count += 1;
    0
}


/// Add a runtime kernel section as an identity-mapped WB range.
///
/// The requested byte interval is rounded outward to page boundaries, then
/// required to fit inside one EFI loader-data descriptor and pass the live WB
/// cache-policy check before it is appended to the boot-map plan.
///
/// # Safety
/// context must point to an aligned, readable BootMapContext. Its memory-map,
/// cache-policy and paging records, plan record, and range array must remain
/// valid and stable for the duration of the call.
#[no_mangle]
pub unsafe extern "sysv64" fn boot_map_emit_kernel_section(
    context: u64,
    start: u64,
    end: u64,
    map_flags: u32,
    owner_id: u32,
) -> u32 {
    if context == 0 || context & 7 != 0 {
        return BOOT_MAP_ERROR_INPUT;
    }
    if end <= start {
        return BOOT_MAP_ERROR_KERNEL_LAYOUT;
    }

    let aligned_start = start & !(PAGE_SIZE - 1);
    let Some(rounded_end) = end.checked_add(PAGE_SIZE - 1) else {
        return BOOT_MAP_ERROR_OVERFLOW;
    };
    let aligned_end = rounded_end & !(PAGE_SIZE - 1);
    if aligned_end <= aligned_start {
        return BOOT_MAP_ERROR_KERNEL_LAYOUT;
    }
    let length = aligned_end - aligned_start;

    // SAFETY: The caller guarantees a readable, aligned BootMapContext.
    let context_ref = unsafe { &*(context as *const BootMapContext) };
    // SAFETY: The caller keeps the memory-map inventory readable and stable.
    let descriptor = unsafe {
        boot_map_descriptor_find(
            context_ref.memory_map_info,
            aligned_start,
            length,
            EFI_LOADER_DATA_TYPE,
        )
    };
    if descriptor == 0 {
        return BOOT_MAP_ERROR_DESCRIPTOR;
    }

    // SAFETY: The caller guarantees the cache-policy snapshot remains stable.
    let cache_status = unsafe {
        boot_map_require_wb(context_ref.cache_policy_info, aligned_start, length)
    };
    if cache_status != 0 {
        return BOOT_MAP_ERROR_CACHE;
    }

    // SAFETY: The context and all referenced plan storage remain valid.
    unsafe { boot_map_emit_range(context, aligned_start, length, map_flags, owner_id) }
}


/// Emit the optional low-memory AP SIPI trampoline page as executable loader data.
///
/// When BootInfo declares the page, it must be one aligned 4-KiB page in the
/// permitted low-memory window, fully contained by an EFI loader-data
/// descriptor and covered by the captured WB policy. An absent reservation is
/// accepted only when both its base and size are zero.
///
/// # Safety
/// context must point to an aligned BootMapContext and its BootInfo,
/// memory-map, cache-policy and output records must remain valid and stable.
#[no_mangle]
pub unsafe extern "sysv64" fn boot_map_emit_ap_trampoline(context: u64) -> u32 {
    if context == 0 || context & 7 != 0 {
        return BOOT_MAP_ERROR_INPUT;
    }

    // SAFETY: The caller guarantees a readable, aligned context record.
    let context_ref = unsafe { &*(context as *const BootMapContext) };
    let boot_info = context_ref.boot_info;
    if boot_info == 0 || boot_info & 7 != 0 || boot_info.checked_add(176).is_none() {
        return BOOT_MAP_ERROR_CONTEXT;
    }

    // SAFETY: The planner validates the complete 176-byte BootInfo block
    // before calling this helper. Its ABI stores the flags/base/size at these
    // naturally aligned offsets.
    let boot_bytes = boot_info as *const u8;
    let flags = unsafe { boot_bytes.add(16).cast::<u64>().read() };
    let base = unsafe { boot_bytes.add(160).cast::<u64>().read() };
    let length = unsafe { boot_bytes.add(168).cast::<u64>().read() };

    if flags & (1 << 2) == 0 {
        return if base == 0 && length == 0 {
            0
        } else {
            BOOT_MAP_ERROR_DESCRIPTOR
        };
    }

    if length != PAGE_SIZE
        || base < 0x1000
        || base > 0xFF000
        || base & (PAGE_SIZE - 1) != 0
    {
        return BOOT_MAP_ERROR_DESCRIPTOR;
    }

    // SAFETY: The caller keeps the complete memory-map inventory stable.
    let descriptor = unsafe {
        boot_map_descriptor_find(
            context_ref.memory_map_info,
            base,
            PAGE_SIZE,
            EFI_LOADER_DATA_TYPE,
        )
    };
    if descriptor == 0 {
        return BOOT_MAP_ERROR_DESCRIPTOR;
    }

    // SAFETY: The cache-policy snapshot remains valid for this call.
    if unsafe { boot_map_require_wb(context_ref.cache_policy_info, base, PAGE_SIZE) } != 0 {
        return BOOT_MAP_ERROR_CACHE;
    }

    // The SIPI page must remain executable; only WRITE is set, not NX.
    // SAFETY: The caller's output plan and range array remain writable.
    unsafe {
        boot_map_emit_range(
            context,
            base,
            PAGE_SIZE,
            PAGING_MAP_FLAG_WRITE,
            BOOT_MAP_OWNER_LOADER_DATA,
        )
    }
}


/// Emit every valid ACPI Reclaim or ACPI NVS range as a read-only/NX WB mapping.
///
/// The physical inventory must be a complete, bounded snapshot. ACPI
/// descriptors are mapped only when their extents are nonempty, page-aligned,
/// non-overflowing, and accepted by the captured WB cache-policy gate.
///
/// # Safety
/// context must point to an aligned, readable BootMapContext. The referenced
/// memory map, cache-policy snapshot and range output storage must remain
/// resident and stable for the duration of the call.
#[no_mangle]
pub unsafe extern "sysv64" fn boot_map_emit_acpi_ranges(context: u64) -> u32 {
    if context == 0 || context & 7 != 0 {
        return BOOT_MAP_ERROR_INPUT;
    }

    // SAFETY: The caller guarantees a readable, aligned context record.
    let context_ref = unsafe { &*(context as *const BootMapContext) };
    let memory_map = context_ref.memory_map_info;
    if memory_map == 0 || memory_map & 7 != 0 {
        return BOOT_MAP_ERROR_MEMORY_MAP;
    }

    // SAFETY: The caller guarantees the aligned memory-map header remains readable.
    let info = unsafe { &*(memory_map as *const MemoryMapInfo) };
    if info.flags == 0
        || info.flags & MEMORY_MAP_FLAG_VALID == 0
        || info.flags & INVALID_MAP_FLAGS != 0
    {
        return BOOT_MAP_ERROR_MEMORY_MAP;
    }

    let count = info.stored_count;
    if count != info.descriptor_count
        || count > info.ranges_capacity
        || count > MEMORY_MAP_MAX_RANGES
    {
        return BOOT_MAP_ERROR_MEMORY_MAP;
    }

    let ranges_address = info.ranges_pointer;
    if ranges_address == 0 || ranges_address & 7 != 0 {
        return BOOT_MAP_ERROR_MEMORY_MAP;
    }
    let Some(ranges_bytes) = u64::from(count).checked_mul(size_of::<MemoryRange>() as u64) else {
        return BOOT_MAP_ERROR_OVERFLOW;
    };
    if ranges_address.checked_add(ranges_bytes).is_none() {
        return BOOT_MAP_ERROR_OVERFLOW;
    }

    let ranges = ranges_address as *const MemoryRange;
    let mut index = 0u32;
    while index < count {
        // SAFETY: index is below the validated stored_count and the caller
        // keeps the complete descriptor prefix readable and stable.
        let row = unsafe { ranges.add(index as usize).read() };
        index += 1;

        if row.flags & MEMORY_RANGE_FLAG_VALID == 0
            || (row.kind != EFI_ACPI_RECLAIM_MEMORY_TYPE && row.kind != EFI_ACPI_MEMORY_NVS_TYPE)
        {
            continue;
        }

        if row.length == 0
            || row.base & (PAGE_SIZE - 1) != 0
            || row.length & (PAGE_SIZE - 1) != 0
        {
            return BOOT_MAP_ERROR_DESCRIPTOR;
        }
        if row.base.checked_add(row.length).is_none() {
            return BOOT_MAP_ERROR_OVERFLOW;
        }

        // SAFETY: The context's captured cache-policy snapshot remains stable.
        if unsafe { boot_map_require_wb(context_ref.cache_policy_info, row.base, row.length) } != 0 {
            return BOOT_MAP_ERROR_CACHE;
        }

        // SAFETY: The caller guarantees the output plan and range array remain
        // writable and resident throughout planning.
        let status = unsafe {
            boot_map_emit_range(
                context,
                row.base,
                row.length,
                PAGING_MAP_FLAG_NX,
                BOOT_MAP_OWNER_ACPI,
            )
        };
        if status != 0 {
            return status;
        }
    }

    0
}


/// Emit the GOP framebuffer as the only UC identity-mapped device interval.
///
/// A matching EFI_MEMORY_MAPPED_IO descriptor is accepted. An undescribed GOP
/// interval is accepted only when no valid inventory descriptor overlaps any
/// part of its rounded physical extent. PAT index one must be WC.
///
/// # Safety
/// context and undescribed_out must point to aligned, readable/writable
/// records. BootInfo, memory-map, cache-policy and range-output storage must
/// remain resident and stable for the duration of the call.
#[no_mangle]
pub unsafe extern "sysv64" fn boot_map_emit_framebuffer(
    context: u64,
    undescribed_out: u64,
) -> u32 {
    if context == 0 || context & 7 != 0
        || undescribed_out == 0 || undescribed_out & 3 != 0
    {
        return BOOT_MAP_ERROR_CONTEXT;
    }

    // SAFETY: The caller guarantees a readable, aligned BootMapContext.
    let context_ref = unsafe { &*(context as *const BootMapContext) };
    let boot_info = context_ref.boot_info;
    if boot_info == 0 || boot_info & 7 != 0 || boot_info.checked_add(176).is_none() {
        return BOOT_MAP_ERROR_CONTEXT;
    }

    // SAFETY: The planner validates the complete 176-byte BootInfo block
    // before this call. Framebuffer base and size are naturally aligned fields.
    let boot_bytes = boot_info as *const u8;
    let framebuffer_base = unsafe { boot_bytes.add(56).cast::<u64>().read() };
    let framebuffer_size = unsafe { boot_bytes.add(64).cast::<u64>().read() };
    if framebuffer_base == 0 || framebuffer_size == 0 {
        return BOOT_MAP_ERROR_DESCRIPTOR;
    }

    let Some(raw_end) = framebuffer_base.checked_add(framebuffer_size) else {
        return BOOT_MAP_ERROR_OVERFLOW;
    };
    let aligned_start = framebuffer_base & !(PAGE_SIZE - 1);
    let Some(rounded_end) = raw_end.checked_add(PAGE_SIZE - 1) else {
        return BOOT_MAP_ERROR_OVERFLOW;
    };
    let aligned_end = rounded_end & !(PAGE_SIZE - 1);
    if aligned_end <= aligned_start {
        return BOOT_MAP_ERROR_OVERFLOW;
    }
    let aligned_length = aligned_end - aligned_start;

    let memory_map = context_ref.memory_map_info;
    if memory_map == 0 || memory_map & 7 != 0 {
        return BOOT_MAP_ERROR_MEMORY_MAP;
    }
    // SAFETY: The caller keeps the aligned memory-map header readable/stable.
    let inventory = unsafe { &*(memory_map as *const MemoryMapInfo) };
    if inventory.flags == 0
        || inventory.flags & MEMORY_MAP_FLAG_VALID == 0
        || inventory.flags & INVALID_MAP_FLAGS != 0
    {
        return BOOT_MAP_ERROR_MEMORY_MAP;
    }
    if inventory.stored_count != inventory.descriptor_count
        || inventory.stored_count > inventory.ranges_capacity
        || inventory.stored_count > MEMORY_MAP_MAX_RANGES
    {
        return BOOT_MAP_ERROR_MEMORY_MAP;
    }
    if inventory.ranges_pointer == 0 || inventory.ranges_pointer & 7 != 0 {
        return BOOT_MAP_ERROR_MEMORY_MAP;
    }

    // SAFETY: The descriptor inventory is complete and remains stable.
    let descriptor = unsafe {
        boot_map_descriptor_find(
            memory_map,
            aligned_start,
            aligned_length,
            EFI_MEMORY_MAPPED_IO,
        )
    };
    let undescribed = if descriptor != 0 {
        0
    } else if diagnostic_overlap_count() == 0 {
        1
    } else {
        return BOOT_MAP_ERROR_DESCRIPTOR;
    };

    let cache_address = context_ref.cache_policy_info;
    if cache_address == 0 || cache_address & 7 != 0 {
        return BOOT_MAP_ERROR_CACHE;
    }
    // SAFETY: The caller guarantees the aligned cache-policy snapshot is readable.
    let cache_policy = unsafe { &*(cache_address as *const CachePolicyInfo) };
    if cache_policy.flags & CACHE_POLICY_FLAGS_REQUIRED != CACHE_POLICY_FLAGS_REQUIRED
        || ((cache_policy.pat_msr >> 8) & 0xFF) as u32 != BOOT_MAP_CACHE_TYPE_WC
    {
        return BOOT_MAP_ERROR_CACHE;
    }

    // PWT selects PAT index one, which the captured policy proves is WC.
    // SAFETY: The caller guarantees its plan and range storage remain writable.
    let status = unsafe {
        boot_map_emit_range(
            context,
            aligned_start,
            aligned_length,
            PAGING_MAP_FLAG_WRITE | PAGING_MAP_FLAG_NX | PAGING_MAP_FLAG_PWT,
            BOOT_MAP_OWNER_FRAMEBUFFER,
        )
    };
    if status != 0 {
        return status;
    }

    // SAFETY: The caller guarantees an aligned, writable u32 output cell.
    unsafe { (undescribed_out as *mut u32).write_volatile(undescribed) };
    0
}

const CACHE_POLICY_ERROR_NOT_WB: u32 = 9;
const CACHE_POLICY_FLAG_VALID: u32 = 1 << 0;
const CACHE_POLICY_FLAG_MTRR_ENABLED: u32 = 1 << 1;
const CACHE_POLICY_FLAG_PAT0_WB: u32 = 1 << 3;
const CACHE_POLICY_FLAGS_REQUIRED: u32 =
    CACHE_POLICY_FLAG_VALID | CACHE_POLICY_FLAG_MTRR_ENABLED | CACHE_POLICY_FLAG_PAT0_WB;

#[cfg(test)]
static TEST_CACHE_WB_STATUS: core::sync::atomic::AtomicU32 =
    core::sync::atomic::AtomicU32::new(0);

/// Require an aligned RAM range with a captured WB-capable cache-policy snapshot.
///
/// # Safety
/// info must point to an aligned, readable CachePolicyInfo. Its MTRR table and
/// the live cache-control state must remain valid for the duration of the call.
#[no_mangle]
pub unsafe extern "sysv64" fn boot_map_require_wb(
    info: u64,
    base: u64,
    length: u64,
) -> u32 {
    if info == 0 || info & 7 != 0 {
        return CACHE_POLICY_ERROR_NOT_WB;
    }

    // SAFETY: The caller guarantees the aligned cache-policy header is readable.
    let policy = unsafe { &*(info as *const CachePolicyInfo) };
    if policy.flags == 0 || policy.flags & CACHE_POLICY_FLAGS_REQUIRED != CACHE_POLICY_FLAGS_REQUIRED {
        return CACHE_POLICY_ERROR_NOT_WB;
    }

    #[cfg(test)]
    {
        let _ = (base, length);
        TEST_CACHE_WB_STATUS.load(core::sync::atomic::Ordering::Relaxed)
    }
    #[cfg(not(test))]
    {
        // SAFETY: The caller keeps the policy snapshot and MTRR table stable;
        // the production cache-policy routine verifies live PAT/MTRR state.
        unsafe {
            crate::cache_policy::cache_policy_range_is_wb(
                info as *const CachePolicyInfo,
                base,
                length,
            )
        }
    }
}

/// Check two half-open intervals for overlap.
///
/// Returns zero when disjoint, one when overlapping, and two when either
/// exclusive end overflows the address space.
#[no_mangle]
pub extern "sysv64" fn boot_map_ranges_overlap(
    first_start: u64,
    first_length: u64,
    second_start: u64,
    second_length: u64,
) -> u32 {
    let Some(first_end) = first_start.checked_add(first_length) else {
        return 2;
    };
    let Some(second_end) = second_start.checked_add(second_length) else {
        return 2;
    };

    if first_start >= second_end || second_start >= first_end {
        0
    } else {
        1
    }
}
const INVALID_MAP_FLAGS: u32 =
    (1 << 1) | (1 << 2) | (1 << 3) | (1 << 4) | (1 << 5);

#[cfg(test)]
static mut TEST_BOOT_MAP_DIAG_REQUESTED_BASE: u64 = 0;
#[cfg(test)]
static mut TEST_BOOT_MAP_DIAG_REQUESTED_LENGTH: u64 = 0;
#[cfg(test)]
static mut TEST_BOOT_MAP_DIAG_REQUESTED_TYPE: u32 = 0;
#[cfg(test)]
static mut TEST_BOOT_MAP_DIAG_OVERLAP_COUNT: u32 = 0;
#[cfg(test)]
static mut TEST_BOOT_MAP_DIAG_TYPE: u32 = 0;
#[cfg(test)]
static mut TEST_BOOT_MAP_DIAG_BASE: u64 = 0;
#[cfg(test)]
static mut TEST_BOOT_MAP_DIAG_LENGTH: u64 = 0;
#[cfg(test)]
static mut TEST_BOOT_MAP_DIAG_FLAGS: u32 = 0;

#[cfg(not(test))]
core::arch::global_asm!(
    r#"
    .intel_syntax noprefix
    .section .text,"ax",@progbits
    .global boot_map_descriptor_diag_reset
    .type boot_map_descriptor_diag_reset,@function
boot_map_descriptor_diag_reset:
    mov qword ptr [rip + boot_map_descriptor_diag_requested_base], rdi
    mov qword ptr [rip + boot_map_descriptor_diag_requested_length], rsi
    mov dword ptr [rip + boot_map_descriptor_diag_requested_type], edx
    mov dword ptr [rip + boot_map_descriptor_diag_overlap_count], 0
    mov dword ptr [rip + boot_map_descriptor_diag_type], 0
    mov qword ptr [rip + boot_map_descriptor_diag_base], 0
    mov qword ptr [rip + boot_map_descriptor_diag_length], 0
    mov dword ptr [rip + boot_map_descriptor_diag_flags], 0
    ret
    .size boot_map_descriptor_diag_reset, .-boot_map_descriptor_diag_reset

    .global boot_map_descriptor_diag_record
    .type boot_map_descriptor_diag_record,@function
boot_map_descriptor_diag_record:
    mov dword ptr [rip + boot_map_descriptor_diag_overlap_count], esi
    mov eax, dword ptr [rdi]
    mov dword ptr [rip + boot_map_descriptor_diag_type], eax
    mov eax, dword ptr [rdi + 4]
    mov dword ptr [rip + boot_map_descriptor_diag_flags], eax
    mov rax, qword ptr [rdi + 8]
    mov qword ptr [rip + boot_map_descriptor_diag_base], rax
    mov rax, qword ptr [rdi + 16]
    mov qword ptr [rip + boot_map_descriptor_diag_length], rax
    ret
    .size boot_map_descriptor_diag_record, .-boot_map_descriptor_diag_record

    .global boot_map_descriptor_diag_get_overlap_count
    .type boot_map_descriptor_diag_get_overlap_count,@function
boot_map_descriptor_diag_get_overlap_count:
    mov eax, dword ptr [rip + boot_map_descriptor_diag_overlap_count]
    ret
    .size boot_map_descriptor_diag_get_overlap_count, .-boot_map_descriptor_diag_get_overlap_count

    .global boot_map_read_linker_bounds
    .type boot_map_read_linker_bounds,@function
boot_map_read_linker_bounds:
    lea rax, [rip + __image_start]
    mov qword ptr [rdi], rax
    lea rax, [rip + __kernel_header_start]
    mov qword ptr [rdi + 8], rax
    lea rax, [rip + __kernel_header_end]
    mov qword ptr [rdi + 16], rax
    lea rax, [rip + __kernel_text_start]
    mov qword ptr [rdi + 24], rax
    lea rax, [rip + __kernel_text_end]
    mov qword ptr [rdi + 32], rax
    lea rax, [rip + __kernel_rodata_start]
    mov qword ptr [rdi + 40], rax
    lea rax, [rip + __kernel_rodata_end]
    mov qword ptr [rdi + 48], rax
    lea rax, [rip + __kernel_data_start]
    mov qword ptr [rdi + 56], rax
    lea rax, [rip + __kernel_memory_end]
    mov qword ptr [rdi + 64], rax
    ret
    .size boot_map_read_linker_bounds, .-boot_map_read_linker_bounds

    .global boot_map_plan_diag_reset
    .type boot_map_plan_diag_reset,@function
boot_map_plan_diag_reset:
    mov dword ptr [rip + boot_map_plan_failure_stage], 0
    mov dword ptr [rip + boot_map_plan_paging_detail], 0
    mov dword ptr [rip + boot_map_plan_helper_status], 0
    mov dword ptr [rip + boot_map_plan_ranges_diag], 0
    mov qword ptr [rip + boot_map_plan_pages_diag], 0
    mov qword ptr [rip + boot_map_plan_tables_diag], 0
    ret
    .size boot_map_plan_diag_reset, .-boot_map_plan_diag_reset

    .global boot_map_plan_diag_set_stage
    .type boot_map_plan_diag_set_stage,@function
boot_map_plan_diag_set_stage:
    mov dword ptr [rip + boot_map_plan_failure_stage], edi
    ret
    .size boot_map_plan_diag_set_stage, .-boot_map_plan_diag_set_stage

    .global boot_map_plan_diag_set_paging
    .type boot_map_plan_diag_set_paging,@function
boot_map_plan_diag_set_paging:
    mov dword ptr [rip + boot_map_plan_paging_detail], edi
    ret
    .size boot_map_plan_diag_set_paging, .-boot_map_plan_diag_set_paging

    .global boot_map_plan_diag_set_helper
    .type boot_map_plan_diag_set_helper,@function
boot_map_plan_diag_set_helper:
    mov dword ptr [rip + boot_map_plan_helper_status], edi
    ret
    .size boot_map_plan_diag_set_helper, .-boot_map_plan_diag_set_helper

    .global boot_map_plan_diag_set_counts
    .type boot_map_plan_diag_set_counts,@function
boot_map_plan_diag_set_counts:
    mov qword ptr [rip + boot_map_plan_pages_diag], rdi
    mov dword ptr [rip + boot_map_plan_ranges_diag], esi
    mov qword ptr [rip + boot_map_plan_tables_diag], rdx
    ret
    .size boot_map_plan_diag_set_counts, .-boot_map_plan_diag_set_counts

"#
);

#[cfg(not(test))]
#[no_mangle]
pub static mut boot_map_descriptor_diag_requested_base: u64 = 0;
#[cfg(not(test))]
#[no_mangle]
pub static mut boot_map_descriptor_diag_requested_length: u64 = 0;
#[cfg(not(test))]
#[no_mangle]
pub static mut boot_map_descriptor_diag_requested_type: u32 = 0;
#[cfg(not(test))]
#[no_mangle]
pub static mut boot_map_descriptor_diag_overlap_count: u32 = 0;
#[cfg(not(test))]
#[no_mangle]
pub static mut boot_map_descriptor_diag_type: u32 = 0;
#[cfg(not(test))]
#[no_mangle]
pub static mut boot_map_descriptor_diag_flags: u32 = 0;
#[cfg(not(test))]
#[no_mangle]
pub static mut boot_map_descriptor_diag_base: u64 = 0;
#[cfg(not(test))]
#[no_mangle]
pub static mut boot_map_descriptor_diag_length: u64 = 0;

#[cfg(not(test))]
#[no_mangle]
pub static mut boot_map_plan_failure_stage: u32 = 0;
#[cfg(not(test))]
#[no_mangle]
pub static mut boot_map_plan_paging_detail: u32 = 0;
#[cfg(not(test))]
#[no_mangle]
pub static mut boot_map_plan_helper_status: u32 = 0;
#[cfg(not(test))]
#[no_mangle]
pub static mut boot_map_plan_ranges_diag: u32 = 0;
#[cfg(not(test))]
#[no_mangle]
pub static mut boot_map_plan_pages_diag: u64 = 0;
#[cfg(not(test))]
#[no_mangle]
pub static mut boot_map_plan_tables_diag: u64 = 0;

#[cfg(not(test))]
unsafe extern "sysv64" {
    fn boot_map_descriptor_diag_reset(requested_base: u64, requested_length: u64, requested_type: u32);
    fn boot_map_descriptor_diag_record(range: *const MemoryRange, overlap_count: u32);
    fn boot_map_descriptor_diag_get_overlap_count() -> u32;
    fn boot_map_read_linker_bounds(out: *mut BootMapLinkerBounds);
    fn boot_map_plan_diag_reset();
    fn boot_map_plan_diag_set_stage(stage: u32);
    fn boot_map_plan_diag_set_paging(detail: u32);
    fn boot_map_plan_diag_set_helper(status: u32);
    fn boot_map_plan_diag_set_counts(pages: u64, ranges: u32, tables: u64);
}

#[cfg(test)]
fn reset_diagnostics(requested_base: u64, requested_length: u64, requested_type: u32) {
    // SAFETY: Unit tests serialize all access to the diagnostic snapshot.
    unsafe {
        core::ptr::addr_of_mut!(TEST_BOOT_MAP_DIAG_REQUESTED_BASE)
            .write_volatile(requested_base);
        core::ptr::addr_of_mut!(TEST_BOOT_MAP_DIAG_REQUESTED_LENGTH)
            .write_volatile(requested_length);
        core::ptr::addr_of_mut!(TEST_BOOT_MAP_DIAG_REQUESTED_TYPE)
            .write_volatile(requested_type);
        core::ptr::addr_of_mut!(TEST_BOOT_MAP_DIAG_OVERLAP_COUNT).write_volatile(0);
        core::ptr::addr_of_mut!(TEST_BOOT_MAP_DIAG_TYPE).write_volatile(0);
        core::ptr::addr_of_mut!(TEST_BOOT_MAP_DIAG_BASE).write_volatile(0);
        core::ptr::addr_of_mut!(TEST_BOOT_MAP_DIAG_LENGTH).write_volatile(0);
        core::ptr::addr_of_mut!(TEST_BOOT_MAP_DIAG_FLAGS).write_volatile(0);
    }
}

#[cfg(not(test))]
fn reset_diagnostics(requested_base: u64, requested_length: u64, requested_type: u32) {
    // SAFETY: Calls are serialized and the global-assembly routine owns the diagnostic cells.
    unsafe { boot_map_descriptor_diag_reset(requested_base, requested_length, requested_type) };
}

#[cfg(test)]
static mut TEST_BOOT_MAP_PLAN_FAILURE_STAGE: u32 = 0;
#[cfg(test)]
static mut TEST_BOOT_MAP_PLAN_PAGING_DETAIL: u32 = 0;
#[cfg(test)]
static mut TEST_BOOT_MAP_PLAN_HELPER_STATUS: u32 = 0;
#[cfg(test)]
static mut TEST_BOOT_MAP_PLAN_RANGES_DIAG: u32 = 0;
#[cfg(test)]
static mut TEST_BOOT_MAP_PLAN_PAGES_DIAG: u64 = 0;
#[cfg(test)]
static mut TEST_BOOT_MAP_PLAN_TABLES_DIAG: u64 = 0;

#[cfg(test)]
fn boot_map_linker_bounds() -> BootMapLinkerBounds {
    BootMapLinkerBounds::default()
}

#[cfg(not(test))]
fn boot_map_linker_bounds() -> BootMapLinkerBounds {
    let mut bounds = BootMapLinkerBounds::default();
    // SAFETY: The assembly routine fills a caller-provided record using
    // RIP-relative LEA operations against the final linker symbols.
    unsafe { boot_map_read_linker_bounds(&mut bounds) };
    bounds
}

#[cfg(test)]
fn plan_diag_reset() {
    unsafe {
        core::ptr::addr_of_mut!(TEST_BOOT_MAP_PLAN_FAILURE_STAGE).write_volatile(0);
        core::ptr::addr_of_mut!(TEST_BOOT_MAP_PLAN_PAGING_DETAIL).write_volatile(0);
        core::ptr::addr_of_mut!(TEST_BOOT_MAP_PLAN_HELPER_STATUS).write_volatile(0);
        core::ptr::addr_of_mut!(TEST_BOOT_MAP_PLAN_RANGES_DIAG).write_volatile(0);
        core::ptr::addr_of_mut!(TEST_BOOT_MAP_PLAN_PAGES_DIAG).write_volatile(0);
        core::ptr::addr_of_mut!(TEST_BOOT_MAP_PLAN_TABLES_DIAG).write_volatile(0);
    }
}

#[cfg(not(test))]
fn plan_diag_reset() {
    // SAFETY: The global-assembly routine clears the diagnostic cells.
    unsafe { boot_map_plan_diag_reset() };
}

#[cfg(test)]
fn plan_diag_set_stage(stage: u32) {
    unsafe { core::ptr::addr_of_mut!(TEST_BOOT_MAP_PLAN_FAILURE_STAGE).write_volatile(stage) };
}

#[cfg(not(test))]
fn plan_diag_set_stage(stage: u32) {
    unsafe { boot_map_plan_diag_set_stage(stage) };
}

#[cfg(test)]
fn plan_diag_set_paging(detail: u32) {
    unsafe { core::ptr::addr_of_mut!(TEST_BOOT_MAP_PLAN_PAGING_DETAIL).write_volatile(detail) };
}

#[cfg(not(test))]
fn plan_diag_set_paging(detail: u32) {
    unsafe { boot_map_plan_diag_set_paging(detail) };
}

#[cfg(test)]
fn plan_diag_set_helper(status: u32) {
    unsafe { core::ptr::addr_of_mut!(TEST_BOOT_MAP_PLAN_HELPER_STATUS).write_volatile(status) };
}

#[cfg(not(test))]
fn plan_diag_set_helper(status: u32) {
    unsafe { boot_map_plan_diag_set_helper(status) };
}

#[cfg(test)]
fn plan_diag_set_counts(pages: u64, ranges: u32, tables: u64) {
    unsafe {
        core::ptr::addr_of_mut!(TEST_BOOT_MAP_PLAN_PAGES_DIAG).write_volatile(pages);
        core::ptr::addr_of_mut!(TEST_BOOT_MAP_PLAN_RANGES_DIAG).write_volatile(ranges);
        core::ptr::addr_of_mut!(TEST_BOOT_MAP_PLAN_TABLES_DIAG).write_volatile(tables);
    }
}

#[cfg(not(test))]
fn plan_diag_set_counts(pages: u64, ranges: u32, tables: u64) {
    unsafe { boot_map_plan_diag_set_counts(pages, ranges, tables) };
}

#[cfg(test)]
fn diagnostic_overlap_count() -> u32 {
    // SAFETY: The caller holds TEST_BOOT_MAP_LOCK across lookup and read.
    unsafe { core::ptr::addr_of!(TEST_BOOT_MAP_DIAG_OVERLAP_COUNT).read_volatile() }
}

#[cfg(not(test))]
fn diagnostic_overlap_count() -> u32 {
    // SAFETY: The RIP-relative global-assembly accessor reads the diagnostic cell.
    unsafe { boot_map_descriptor_diag_get_overlap_count() }
}

#[cfg(test)]
fn record_overlap(range: MemoryRange, count: u32) {
    // SAFETY: Unit tests serialize all access to the diagnostic snapshot.
    unsafe {
        core::ptr::addr_of_mut!(TEST_BOOT_MAP_DIAG_OVERLAP_COUNT).write_volatile(count);
        core::ptr::addr_of_mut!(TEST_BOOT_MAP_DIAG_TYPE).write_volatile(range.kind);
        core::ptr::addr_of_mut!(TEST_BOOT_MAP_DIAG_BASE).write_volatile(range.base);
        core::ptr::addr_of_mut!(TEST_BOOT_MAP_DIAG_LENGTH).write_volatile(range.length);
        core::ptr::addr_of_mut!(TEST_BOOT_MAP_DIAG_FLAGS).write_volatile(range.flags);
    }
}

#[cfg(not(test))]
fn record_overlap(range: MemoryRange, count: u32) {
    // SAFETY: The stack copy remains readable for the synchronous NASM store.
    unsafe { boot_map_descriptor_diag_record(&range, count) };
}

/// Find a complete, valid UEFI memory descriptor containing a page-aligned range.
///
/// The return value is the address of the matching MemoryRange, or zero.
/// Overlap diagnostics retain the most recent overlapping valid descriptor,
/// including descriptors whose type or extent does not satisfy the request.
///
/// # Safety
/// memory_map must point to an aligned, readable MemoryMapInfo. When its
/// fields describe a complete inventory, ranges_pointer must point to
/// stored_count readable, aligned MemoryRange records. The records must
/// remain stable during the call. Calls must be serialized because the
/// diagnostic symbols are shared with NASM.
#[no_mangle]
pub unsafe extern "sysv64" fn boot_map_descriptor_find(
    memory_map: u64,
    requested_base: u64,
    requested_length: u64,
    required_type: u32,
) -> u64 {
    if memory_map == 0
        || memory_map & 7 != 0
        || requested_base & (PAGE_SIZE - 1) != 0
        || requested_length == 0
    {
        return 0;
    }

    // SAFETY: The caller guarantees that the aligned header remains readable.
    let info = unsafe { &*(memory_map as *const MemoryMapInfo) };
    reset_diagnostics(requested_base, requested_length, required_type);

    let Some(requested_end) = requested_base.checked_add(requested_length) else {
        return 0;
    };

    if info.flags == 0
        || info.flags & MEMORY_MAP_FLAG_VALID == 0
        || info.flags & INVALID_MAP_FLAGS != 0
    {
        return 0;
    }

    let count = info.stored_count;
    if count != info.descriptor_count
        || count > info.ranges_capacity
        || count > MEMORY_MAP_MAX_RANGES
    {
        return 0;
    }

    let ranges_address = info.ranges_pointer;
    if ranges_address == 0 || ranges_address & 7 != 0 {
        return 0;
    }

    let byte_length = u64::from(count) * size_of::<MemoryRange>() as u64;
    if ranges_address.checked_add(byte_length).is_none() {
        return 0;
    }

    let ranges = ranges_address as *const MemoryRange;
    let mut overlap_count = 0u32;
    for index in 0..count {
        // SAFETY: The caller guarantees a stable readable prefix of count
        // records, and the count and pointer extent were checked above.
        let row = unsafe { ranges.add(index as usize).read() };
        if row.flags & MEMORY_RANGE_FLAG_VALID == 0 || row.length == 0 {
            continue;
        }
        let Some(descriptor_end) = row.base.checked_add(row.length) else {
            continue;
        };

        if requested_base >= descriptor_end || requested_end <= row.base {
            continue;
        }

        overlap_count += 1;
        record_overlap(row, overlap_count);

        if row.kind != required_type
            || row.base & (PAGE_SIZE - 1) != 0
            || requested_base < row.base
            || requested_end > descriptor_end
        {
            continue;
        }

        // SAFETY: index is within the validated readable record prefix.
        return unsafe { ranges.add(index as usize) as u64 };
    }

    0
}


#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct BootMapRange {
    pub(crate) base: u64,
    pub(crate) length: u64,
    pub(crate) map_flags: u32,
    pub(crate) owner_id: u32,
}

const _: () = assert!(size_of::<BootMapRange>() == 24);

const BOOT_MAP_OWNER_FRAMEBUFFER: u32 = 0x4652_4246;
const PAGING_MAP_FLAG_WRITE: u32 = 1 << 0;
const PAGING_MAP_FLAG_NX: u32 = 1 << 2;
const PAGING_MAP_FLAG_PWT: u32 = 1 << 4;
const PAGING_MAP_FLAG_PCD: u32 = 1 << 5;
const PAGING_MAP_FLAG_CACHE_MASK: u32 = PAGING_MAP_FLAG_PWT | PAGING_MAP_FLAG_PCD;

/// Validate that one requested identity-map page belongs to its approved range.
///
/// The framebuffer is the only accepted WC mapping and must use exactly
/// WRITE|NX|PWT. Other boot-continuity ranges use PAT index zero and may
/// carry only WRITE and NX.
///
/// # Safety
/// If nonzero and aligned, range must point to a readable, stable
/// BootMapRange record for the duration of the call.
#[no_mangle]
pub unsafe extern "sysv64" fn boot_map_target_validate(
    physical_page: u64,
    owner: u32,
    map_flags: u32,
    range: u64,
) -> u32 {
    if range == 0 || range & 7 != 0 {
        return 0;
    }

    // SAFETY: The caller guarantees that an aligned range record remains readable.
    let row = unsafe { (range as *const BootMapRange).read() };
    if owner != row.owner_id || map_flags != row.map_flags {
        return 0;
    }

    if owner == BOOT_MAP_OWNER_FRAMEBUFFER {
        let framebuffer_flags = PAGING_MAP_FLAG_WRITE
            | PAGING_MAP_FLAG_NX
            | PAGING_MAP_FLAG_PWT;
        if map_flags != framebuffer_flags {
            return 0;
        }
    } else if map_flags & PAGING_MAP_FLAG_CACHE_MASK != 0
        || map_flags & !(PAGING_MAP_FLAG_WRITE | PAGING_MAP_FLAG_NX) != 0
    {
        return 0;
    }

    if row.base & (PAGE_SIZE - 1) != 0 || row.length == 0
        || physical_page & (PAGE_SIZE - 1) != 0
    {
        return 0;
    }
    let Some(range_end) = row.base.checked_add(row.length) else {
        return 0;
    };
    if physical_page < row.base {
        return 0;
    }
    let Some(page_end) = physical_page.checked_add(PAGE_SIZE) else {
        return 0;
    };
    if page_end > range_end {
        return 0;
    }

    1
}


#[derive(Clone, Copy)]
struct BootMapValidatedInputs {
    boot_info: u64,
    memory_map_info: u64,
    cache_policy_info: u64,
    plan_info: u64,
    ranges_pointer: u64,
    raw_memory_map: u64,
    raw_memory_map_size: u64,
}

unsafe fn boot_info_u32(boot_info: u64, offset: usize) -> u32 {
    // SAFETY: Callers prove that the complete BootInfo record is readable and
    // that this fixed offset lies within its 176-byte ABI extent.
    unsafe { (boot_info as *const u8).add(offset).cast::<u32>().read() }
}

unsafe fn boot_info_u64(boot_info: u64, offset: usize) -> u64 {
    // SAFETY: Callers prove that the complete BootInfo record is readable and
    // that this fixed offset lies within its 176-byte ABI extent.
    unsafe { (boot_info as *const u8).add(offset).cast::<u64>().read() }
}

fn plan_extents_overlap(
    first_base: u64,
    first_length: u64,
    second_base: u64,
    second_length: u64,
) -> bool {
    boot_map_ranges_overlap(first_base, first_length, second_base, second_length) != 0
}

unsafe fn boot_map_plan_validate_inputs(
    context_address: u64,
) -> Result<BootMapValidatedInputs, u32> {
    if context_address == 0 || context_address & 7 != 0 {
        return Err(BOOT_MAP_ERROR_INPUT);
    }
    let context_length = size_of::<BootMapContext>() as u64;
    let Some(_context_end) = context_address.checked_add(context_length) else {
        return Err(BOOT_MAP_ERROR_CONTEXT);
    };

    // SAFETY: The caller supplies an aligned, readable context record.
    let context = unsafe { &*(context_address as *const BootMapContext) };
    if context.flags != BOOT_MAP_CONTEXT_VALID || context.reserved != 0 {
        return Err(BOOT_MAP_ERROR_CONTEXT);
    }

    let boot_info = context.boot_info;
    let memory_map_info = context.memory_map_info;
    let cache_policy_info = context.cache_policy_info;
    let target_paging_info = context.target_paging_info;
    let plan_info = context.plan_info;
    let ranges_pointer = context.ranges_pointer;
    if boot_info == 0 || memory_map_info == 0 || cache_policy_info == 0
        || target_paging_info == 0 || plan_info == 0 || ranges_pointer == 0
        || boot_info & 7 != 0 || memory_map_info & 7 != 0
        || cache_policy_info & 7 != 0 || target_paging_info & 7 != 0
        || plan_info & 7 != 0 || ranges_pointer & 7 != 0
    {
        return Err(BOOT_MAP_ERROR_CONTEXT);
    }

    if context.ranges_capacity < BOOT_MAP_MAX_RANGES {
        return Err(BOOT_MAP_ERROR_CAPACITY);
    }

    let plan_length = size_of::<BootMapPlanInfo>() as u64;
    let boot_info_length = BOOT_MAP_BOOTINFO_SIZE;
    let memory_map_length = size_of::<MemoryMapInfo>() as u64;
    let cache_policy_length = size_of::<CachePolicyInfo>() as u64;
    let target_paging_length = size_of::<PagingInfo>() as u64;

    let Some(plan_end) = plan_info.checked_add(plan_length) else {
        return Err(BOOT_MAP_ERROR_CONTEXT);
    };
    let Some(_boot_info_end) = boot_info.checked_add(boot_info_length) else {
        return Err(BOOT_MAP_ERROR_CONTEXT);
    };
    let Some(_memory_map_end) = memory_map_info.checked_add(memory_map_length) else {
        return Err(BOOT_MAP_ERROR_CONTEXT);
    };
    let Some(_cache_policy_end) = cache_policy_info.checked_add(cache_policy_length) else {
        return Err(BOOT_MAP_ERROR_CONTEXT);
    };
    let Some(_target_paging_end) = target_paging_info.checked_add(target_paging_length) else {
        return Err(BOOT_MAP_ERROR_CONTEXT);
    };

    let Some(ranges_bytes) = u64::from(context.ranges_capacity)
        .checked_mul(size_of::<BootMapRange>() as u64)
    else {
        return Err(BOOT_MAP_ERROR_OVERFLOW);
    };
    let Some(_ranges_end) = ranges_pointer.checked_add(ranges_bytes) else {
        return Err(BOOT_MAP_ERROR_OVERFLOW);
    };

    if plan_extents_overlap(context_address, context_length, plan_info, plan_length)
        || plan_extents_overlap(context_address, context_length, ranges_pointer, ranges_bytes)
        || plan_extents_overlap(plan_info, plan_length, ranges_pointer, ranges_bytes)
    {
        return Err(BOOT_MAP_ERROR_CONTEXT);
    }

    if plan_extents_overlap(plan_info, plan_length, boot_info, boot_info_length)
        || plan_extents_overlap(plan_info, plan_length, memory_map_info, memory_map_length)
        || plan_extents_overlap(plan_info, plan_length, cache_policy_info, cache_policy_length)
        || plan_extents_overlap(plan_info, plan_length, target_paging_info, target_paging_length)
        || plan_extents_overlap(ranges_pointer, ranges_bytes, boot_info, boot_info_length)
        || plan_extents_overlap(ranges_pointer, ranges_bytes, memory_map_info, memory_map_length)
        || plan_extents_overlap(ranges_pointer, ranges_bytes, cache_policy_info, cache_policy_length)
        || plan_extents_overlap(ranges_pointer, ranges_bytes, target_paging_info, target_paging_length)
    {
        return Err(BOOT_MAP_ERROR_CONTEXT);
    }

    if unsafe { boot_info_u64(boot_info, 0) } != BOOT_MAP_BOOTINFO_MAGIC
        || unsafe { boot_info_u32(boot_info, 8) } != BOOT_MAP_BOOTINFO_VERSION
        || unsafe { boot_info_u32(boot_info, 12) } != BOOT_MAP_BOOTINFO_SIZE as u32
        || unsafe { boot_info_u32(boot_info, 156) } != 0
    {
        return Err(BOOT_MAP_ERROR_INPUT);
    }
    if unsafe { boot_info_u32(boot_info, 48) } != BOOT_MAP_DESCRIPTOR_VERSION {
        return Err(BOOT_MAP_ERROR_DESCRIPTOR);
    }

    let descriptor_size = unsafe { boot_info_u64(boot_info, 40) };
    if !(BOOT_MAP_DESCRIPTOR_MIN_SIZE..=BOOT_MAP_DESCRIPTOR_MAX_SIZE).contains(&descriptor_size) {
        return Err(BOOT_MAP_ERROR_DESCRIPTOR);
    }
    let raw_memory_map = unsafe { boot_info_u64(boot_info, 24) };
    let raw_memory_map_size = unsafe { boot_info_u64(boot_info, 32) };
    if raw_memory_map == 0 || raw_memory_map_size == 0
        || raw_memory_map_size > BOOT_MAP_MEMORY_BUFFER_CAPACITY
    {
        return Err(BOOT_MAP_ERROR_DESCRIPTOR);
    }
    let Some(raw_memory_map_end) = raw_memory_map.checked_add(raw_memory_map_size) else {
        return Err(BOOT_MAP_ERROR_OVERFLOW);
    };
    if raw_memory_map_size % descriptor_size != 0 {
        return Err(BOOT_MAP_ERROR_DESCRIPTOR);
    }

    // SAFETY: The caller guarantees the aligned memory-map inventory header
    // remains readable and stable for the complete planning operation.
    let memory_map = unsafe { &*(memory_map_info as *const MemoryMapInfo) };
    if memory_map.flags == 0
        || memory_map.flags & MEMORY_MAP_FLAG_VALID == 0
        || memory_map.flags & INVALID_MAP_FLAGS != 0
    {
        return Err(BOOT_MAP_ERROR_MEMORY_MAP);
    }

    let stored_count = memory_map.stored_count;
    if stored_count != memory_map.descriptor_count
        || stored_count > memory_map.ranges_capacity
        || stored_count > MEMORY_MAP_MAX_RANGES
        || u64::from(memory_map.descriptor_count) != raw_memory_map_size / descriptor_size
    {
        return Err(BOOT_MAP_ERROR_MEMORY_MAP);
    }

    let descriptor_array = memory_map.ranges_pointer;
    if descriptor_array == 0 || descriptor_array & 7 != 0 {
        return Err(BOOT_MAP_ERROR_MEMORY_MAP);
    }
    let Some(descriptor_bytes) = u64::from(stored_count)
        .checked_mul(size_of::<MemoryRange>() as u64)
    else {
        return Err(BOOT_MAP_ERROR_OVERFLOW);
    };
    let Some(_descriptor_array_end) = descriptor_array.checked_add(descriptor_bytes) else {
        return Err(BOOT_MAP_ERROR_OVERFLOW);
    };

    if plan_extents_overlap(plan_info, plan_length, descriptor_array, descriptor_bytes)
        || plan_extents_overlap(ranges_pointer, ranges_bytes, descriptor_array, descriptor_bytes)
    {
        return Err(BOOT_MAP_ERROR_CONTEXT);
    }

    let raw_memory_map_length = raw_memory_map_end - raw_memory_map;
    if plan_extents_overlap(plan_info, plan_length, raw_memory_map, raw_memory_map_length)
        || plan_extents_overlap(ranges_pointer, ranges_bytes, raw_memory_map, raw_memory_map_length)
        || plan_extents_overlap(context_address, context_length, raw_memory_map, raw_memory_map_length)
        || plan_extents_overlap(boot_info, boot_info_length, raw_memory_map, raw_memory_map_length)
        || plan_extents_overlap(memory_map_info, memory_map_length, raw_memory_map, raw_memory_map_length)
        || plan_extents_overlap(cache_policy_info, cache_policy_length, raw_memory_map, raw_memory_map_length)
        || plan_extents_overlap(target_paging_info, target_paging_length, raw_memory_map, raw_memory_map_length)
    {
        return Err(BOOT_MAP_ERROR_CONTEXT);
    }

    Ok(BootMapValidatedInputs {
        boot_info,
        memory_map_info,
        cache_policy_info,
        plan_info,
        ranges_pointer,
        raw_memory_map,
        raw_memory_map_size,
    })
}

unsafe fn boot_map_plan_mark_failed(inputs: BootMapValidatedInputs, status: u32) -> u32 {
    // SAFETY: validate_plan_inputs proves this plan record writable and
    // disjoint from all input snapshots and the output range array.
    let plan = unsafe { &mut *(inputs.plan_info as *mut BootMapPlanInfo) };
    plan.last_error = status;
    plan.flags = BOOT_MAP_FLAG_VALID | BOOT_MAP_FLAG_FAILED;
    status
}

/// Build and seal the inactive-root boot-continuity identity-map plan.
///
/// This function validates all input/output extents before clearing any output,
/// then emits the kernel image, immutable boot records, AP trampoline, ACPI RAM,
/// and framebuffer ranges. It never writes page tables or activates a root.
///
/// # Safety
/// context must point to a readable, aligned BootMapContext. Every pointed-to
/// record and backing range must remain resident and stable for the duration
/// of the call; output ranges must be writable for ranges_capacity records.
#[no_mangle]
pub unsafe extern "sysv64" fn boot_map_plan_build(context_address: u64) -> u32 {
    plan_diag_reset();
    plan_diag_set_stage(0);

    // SAFETY: The caller promises the context and all references remain stable.
    let inputs = match unsafe { boot_map_plan_validate_inputs(context_address) } {
        Ok(inputs) => inputs,
        Err(status) => return status,
    };

    let mut level_count = 0u32;
    let mut paging_detail = 0u32;
    // SAFETY: Input validation proved the context and paging/cache snapshots.
    let paging_status = unsafe {
        boot_map_plan_validate_target(
            context_address,
            &mut level_count as *mut u32 as u64,
            &mut paging_detail as *mut u32 as u64,
        )
    };
    plan_diag_set_paging(paging_detail);
    if paging_status != 0 {
        return unsafe { boot_map_plan_mark_failed(inputs, paging_status) };
    }

    let linker = boot_map_linker_bounds();
    let kernel_base = unsafe { boot_info_u64(inputs.boot_info, 96) };
    let kernel_size = unsafe { boot_info_u64(inputs.boot_info, 104) };
    let Some(kernel_end) = kernel_base.checked_add(kernel_size) else {
        return unsafe { boot_map_plan_mark_failed(inputs, BOOT_MAP_ERROR_KERNEL_LAYOUT) };
    };
    if linker.image_start != kernel_base || kernel_end != linker.kernel_memory_end {
        return unsafe { boot_map_plan_mark_failed(inputs, BOOT_MAP_ERROR_KERNEL_LAYOUT) };
    }

    // SAFETY: Input validation proved the plan, context and range array disjoint.
    let clear_status = unsafe { boot_map_plan_clear_outputs(context_address, level_count) };
    if clear_status != 0 {
        return unsafe { boot_map_plan_mark_failed(inputs, clear_status) };
    }

    plan_diag_set_stage(1);
    let emit_status = unsafe {
        boot_map_emit_kernel_section(
            context_address,
            linker.kernel_header_start,
            linker.kernel_header_end,
            PAGING_MAP_FLAG_NX,
            BOOT_MAP_OWNER_KERNEL_HEADER,
        )
    };
    if emit_status != 0 {
        return unsafe { boot_map_plan_mark_failed(inputs, emit_status) };
    }

    plan_diag_set_stage(2);
    let emit_status = unsafe {
        boot_map_emit_kernel_section(
            context_address,
            linker.kernel_text_start,
            linker.kernel_text_end,
            0,
            BOOT_MAP_OWNER_KERNEL_TEXT,
        )
    };
    if emit_status != 0 {
        return unsafe { boot_map_plan_mark_failed(inputs, emit_status) };
    }

    plan_diag_set_stage(3);
    let emit_status = unsafe {
        boot_map_emit_kernel_section(
            context_address,
            linker.kernel_rodata_start,
            linker.kernel_rodata_end,
            PAGING_MAP_FLAG_NX,
            BOOT_MAP_OWNER_KERNEL_RODATA,
        )
    };
    if emit_status != 0 {
        return unsafe { boot_map_plan_mark_failed(inputs, emit_status) };
    }

    plan_diag_set_stage(4);
    let emit_status = unsafe {
        boot_map_emit_kernel_section(
            context_address,
            linker.kernel_data_start,
            linker.kernel_memory_end,
            PAGING_MAP_FLAG_WRITE | PAGING_MAP_FLAG_NX,
            BOOT_MAP_OWNER_KERNEL_DATA,
        )
    };
    if emit_status != 0 {
        return unsafe { boot_map_plan_mark_failed(inputs, emit_status) };
    }

    plan_diag_set_stage(5);
    if inputs.boot_info & (PAGE_SIZE - 1) != 0 {
        return unsafe { boot_map_plan_mark_failed(inputs, BOOT_MAP_ERROR_DESCRIPTOR) };
    }
    // SAFETY: The validated complete memory map and cache-policy snapshot
    // remain readable and stable during descriptor and cache checks.
    if unsafe {
        boot_map_descriptor_find(
            inputs.memory_map_info,
            inputs.boot_info,
            PAGE_SIZE,
            EFI_LOADER_DATA_TYPE,
        )
    } == 0
    {
        return unsafe { boot_map_plan_mark_failed(inputs, BOOT_MAP_ERROR_DESCRIPTOR) };
    }
    if unsafe {
        boot_map_require_wb(inputs.cache_policy_info, inputs.boot_info, PAGE_SIZE)
    } != 0
    {
        return unsafe { boot_map_plan_mark_failed(inputs, BOOT_MAP_ERROR_CACHE) };
    }
    let status = unsafe {
        boot_map_emit_range(
            context_address,
            inputs.boot_info,
            PAGE_SIZE,
            PAGING_MAP_FLAG_NX,
            BOOT_MAP_OWNER_LOADER_DATA,
        )
    };
    if status != 0 {
        return unsafe { boot_map_plan_mark_failed(inputs, status) };
    }

    plan_diag_set_stage(6);
    let Some(raw_end) = inputs.raw_memory_map.checked_add(inputs.raw_memory_map_size) else {
        return unsafe { boot_map_plan_mark_failed(inputs, BOOT_MAP_ERROR_OVERFLOW) };
    };
    let raw_aligned_start = inputs.raw_memory_map & !(PAGE_SIZE - 1);
    let Some(raw_rounded_end) = raw_end.checked_add(PAGE_SIZE - 1) else {
        return unsafe { boot_map_plan_mark_failed(inputs, BOOT_MAP_ERROR_OVERFLOW) };
    };
    let raw_aligned_end = raw_rounded_end & !(PAGE_SIZE - 1);
    if raw_aligned_end <= raw_aligned_start {
        return unsafe { boot_map_plan_mark_failed(inputs, BOOT_MAP_ERROR_OVERFLOW) };
    }
    let raw_aligned_length = raw_aligned_end - raw_aligned_start;

    if unsafe {
        boot_map_descriptor_find(
            inputs.memory_map_info,
            raw_aligned_start,
            raw_aligned_length,
            EFI_LOADER_DATA_TYPE,
        )
    } == 0
    {
        return unsafe { boot_map_plan_mark_failed(inputs, BOOT_MAP_ERROR_DESCRIPTOR) };
    }
    if unsafe {
        boot_map_require_wb(
            inputs.cache_policy_info,
            raw_aligned_start,
            raw_aligned_length,
        )
    } != 0
    {
        return unsafe { boot_map_plan_mark_failed(inputs, BOOT_MAP_ERROR_CACHE) };
    }
    let status = unsafe {
        boot_map_emit_range(
            context_address,
            raw_aligned_start,
            raw_aligned_length,
            PAGING_MAP_FLAG_NX,
            BOOT_MAP_OWNER_LOADER_DATA,
        )
    };
    if status != 0 {
        return unsafe { boot_map_plan_mark_failed(inputs, status) };
    }

    plan_diag_set_stage(16);
    let status = unsafe { boot_map_emit_ap_trampoline(context_address) };
    if status != 0 {
        return unsafe { boot_map_plan_mark_failed(inputs, status) };
    }

    plan_diag_set_stage(7);
    let status = unsafe { boot_map_emit_acpi_ranges(context_address) };
    if status != 0 {
        return unsafe { boot_map_plan_mark_failed(inputs, status) };
    }

    plan_diag_set_stage(8);
    let mut framebuffer_undescribed = 0u32;
    let status = unsafe {
        boot_map_emit_framebuffer(
            context_address,
            &mut framebuffer_undescribed as *mut u32 as u64,
        )
    };
    if status != 0 {
        return unsafe { boot_map_plan_mark_failed(inputs, status) };
    }

    plan_diag_set_stage(9);
    plan_diag_set_stage(10);
    let normalize_status = unsafe {
        boot_map_normalize_ranges(inputs.plan_info, inputs.ranges_pointer)
    };
    if normalize_status != 0 {
        plan_diag_set_helper(normalize_status);
        return unsafe { boot_map_plan_mark_failed(inputs, normalize_status) };
    }

    plan_diag_set_stage(11);
    let estimate_status = unsafe {
        boot_map_estimate_tables(inputs.plan_info, inputs.ranges_pointer)
    };
    if estimate_status != 0 {
        plan_diag_set_helper(estimate_status);
        return unsafe { boot_map_plan_mark_failed(inputs, estimate_status) };
    }

    // SAFETY: Validation proved the writable plan record disjoint from all
    // source snapshots and the output range array.
    let plan = unsafe { &mut *(inputs.plan_info as *mut BootMapPlanInfo) };
    plan_diag_set_counts(plan.total_pages, plan.range_count, plan.table_pages);
    if plan.total_pages == 0 {
        plan_diag_set_stage(12);
        return unsafe { boot_map_plan_mark_failed(inputs, BOOT_MAP_ERROR_PLAN) };
    }

    plan.flags = BOOT_MAP_FLAG_VALID | BOOT_MAP_FLAG_PLAN_ONLY;
    if framebuffer_undescribed != 0 {
        plan.flags |= BOOT_MAP_FLAG_GOP_FB_UNDESCRIBED;
    }
    plan.last_error = 0;
    0
}


#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct BootMapInstallInfo {
    pub(crate) flags: u32,
    pub(crate) last_error: u32,
    pub(crate) root_physical: u64,
    pub(crate) expected_pages: u64,
    pub(crate) committed_pages: u64,
    pub(crate) committed_bytes: u64,
    pub(crate) estimated_table_pages: u64,
    pub(crate) failed_physical: u64,
    pub(crate) current_range: u32,
    pub(crate) plan_error: u32,
    pub(crate) allocator_generation: u64,
}

const _: () = {
    assert!(size_of::<BootMapInstallInfo>() == 72);
    assert!(core::mem::offset_of!(BootMapInstallInfo, current_range) == 56);
};

#[cfg(not(test))]
unsafe extern "sysv64" {
    fn paging_plan_map_4k(
        edit_context: u64,
        virtual_address: u64,
        physical_address: u64,
        map_flags: u32,
        out_plan: *mut PagingEditPlan,
    ) -> u32;
    fn paging_commit_map_full(
        commit_context: u64,
        plan: *const PagingEditPlan,
        table_alloc_context: u64,
    ) -> u32;
    fn paging_walk_virtual(
        paging_info: u64,
        virtual_address: u64,
        table_resolver: u64,
        resolver_cookie: u64,
        out_result: *mut PagingResult,
    ) -> u32;
}

trait BootMapInstallPlatform {
    fn interrupts_enabled(&self) -> bool;
    fn plan_map_4k(
        &mut self,
        edit_context: u64,
        virtual_address: u64,
        physical_address: u64,
        map_flags: u32,
        out_plan: &mut PagingEditPlan,
    ) -> u32;
    fn commit_full(
        &mut self,
        commit_context: u64,
        plan: &PagingEditPlan,
        table_alloc_context: u64,
    ) -> u32;
    fn walk(
        &mut self,
        paging_info: u64,
        virtual_address: u64,
        table_resolver: u64,
        resolver_cookie: u64,
        out_result: &mut PagingResult,
    ) -> u32;
}

#[cfg(not(test))]
struct NativeBootMapInstallPlatform;

#[cfg(not(test))]
impl BootMapInstallPlatform for NativeBootMapInstallPlatform {
    fn interrupts_enabled(&self) -> bool {
        let rflags: u64;
        // SAFETY: PUSHFQ/POP reads the current flags without changing them.
        unsafe {
            core::arch::asm!(
                "pushfq",
                "pop {}",
                out(reg) rflags,
                options(nomem, nostack, preserves_flags),
            );
        }
        rflags & (1 << 9) != 0
    }

    fn plan_map_4k(
        &mut self,
        edit_context: u64,
        virtual_address: u64,
        physical_address: u64,
        map_flags: u32,
        out_plan: &mut PagingEditPlan,
    ) -> u32 {
        // SAFETY: The installer validates the callback context and output plan.
        unsafe {
            paging_plan_map_4k(
                edit_context,
                virtual_address,
                physical_address,
                map_flags,
                out_plan as *mut PagingEditPlan,
            )
        }
    }

    fn commit_full(
        &mut self,
        commit_context: u64,
        plan: &PagingEditPlan,
        table_alloc_context: u64,
    ) -> u32 {
        // SAFETY: The commit context and allocation context are validated
        // before entry; the plan is a live stack record for the call.
        unsafe {
            paging_commit_map_full(
                commit_context,
                plan as *const PagingEditPlan,
                table_alloc_context,
            )
        }
    }

    fn walk(
        &mut self,
        paging_info: u64,
        virtual_address: u64,
        table_resolver: u64,
        resolver_cookie: u64,
        out_result: &mut PagingResult,
    ) -> u32 {
        // SAFETY: The paging and resolver records remain live for the call.
        unsafe {
            paging_walk_virtual(
                paging_info,
                virtual_address,
                table_resolver,
                resolver_cookie,
                out_result as *mut PagingResult,
            )
        }
    }
}

fn boot_map_record_valid(address: u64, length: usize) -> bool {
    address != 0
        && address & 7 == 0
        && address.checked_add(length as u64).is_some()
}

fn boot_map_install_ranges_overlap(
    a: u64,
    a_length: u64,
    b: u64,
    b_length: u64,
) -> bool {
    boot_map_ranges_overlap(a, a_length, b, b_length) != 0
}

fn boot_map_install_write_early_error(address: u64, error: u32) {
    // SAFETY: Callers invoke this only after validating the complete aligned
    // 72-byte install-info record and proving it does not overlap other inputs.
    unsafe {
        let info = &mut *(address as *mut BootMapInstallInfo);
        *info = BootMapInstallInfo {
            flags: BOOT_MAP_INSTALL_INFO_VALID | BOOT_MAP_INSTALL_INFO_FAILED,
            last_error: error,
            ..BootMapInstallInfo::default()
        };
    }
}

fn boot_map_install_early_error(context_address: u64, error: u32) -> u32 {
    if context_address == 0
        || context_address & 7 != 0
        || context_address.checked_add(size_of::<BootMapContext>() as u64).is_none()
    {
        return error;
    }
    // SAFETY: The assembly ABI requires the caller to provide a readable
    // context record before any nested install-info output can be considered.
    let context = unsafe { &*(context_address as *const BootMapContext) };
    if context.flags != BOOT_MAP_CONTEXT_VALID || context.reserved != 0 {
        return error;
    }
    let install_address = context.install_info;
    if !boot_map_record_valid(install_address, size_of::<BootMapInstallInfo>())
        || boot_map_install_ranges_overlap(
            context_address,
            size_of::<BootMapContext>() as u64,
            install_address,
            size_of::<BootMapInstallInfo>() as u64,
        )
    {
        return error;
    }
    boot_map_install_write_early_error(install_address, error);
    error
}

#[cfg(test)]
static mut TEST_BOOT_MAP_INSTALL_STAGE: u32 = 0;

#[cfg(test)]
fn boot_map_install_test_mark(stage: u32) {
    // SAFETY: Boot-map installer tests serialize this diagnostic cell with
    // TEST_BOOT_MAP_LOCK.
    unsafe {
        core::ptr::addr_of_mut!(TEST_BOOT_MAP_INSTALL_STAGE).write_volatile(stage);
    }
}

#[cfg(test)]
fn boot_map_install_test_stage() -> u32 {
    // SAFETY: Callers hold TEST_BOOT_MAP_LOCK while reading this diagnostic.
    unsafe { core::ptr::addr_of!(TEST_BOOT_MAP_INSTALL_STAGE).read_volatile() }
}

unsafe fn boot_map_install_inner<P: BootMapInstallPlatform>(
    platform: &mut P,
    context_address: u64,
) -> u32 {
#[cfg(test)]
    boot_map_install_test_mark(0);

        if context_address == 0 || context_address & 7 != 0 {
        return boot_map_install_early_error(context_address, BOOT_MAP_ERROR_INPUT);
    }
    if context_address.checked_add(size_of::<BootMapContext>() as u64).is_none() {
        return boot_map_install_early_error(context_address, BOOT_MAP_ERROR_CONTEXT);
    }

    // SAFETY: The caller guarantees a readable context record when aligned.
    let context = unsafe { &*(context_address as *const BootMapContext) };
    if context.flags != BOOT_MAP_CONTEXT_VALID || context.reserved != 0 {
        return boot_map_install_early_error(context_address, BOOT_MAP_ERROR_CONTEXT);
    }

    let plan_address = context.plan_info;
    let install_address = context.install_info;
    let ranges_address = context.ranges_pointer;
    let paging_address = context.target_paging_info;
    let direct_install_address = context.direct_map_install_info;
    let edit_address = context.edit_context;
    let commit_address = context.commit_context;
    let table_alloc_address = context.table_alloc_context;
    let allocator_address = context.page_allocator_info;
    let cache_address = context.cache_policy_info;
    let lock_address = context.install_lock;

    #[cfg(test)]
    boot_map_install_test_mark(101);
    if !boot_map_record_valid(plan_address, size_of::<BootMapPlanInfo>()) {
        return boot_map_install_early_error(context_address, BOOT_MAP_ERROR_CONTEXT);
    }
    #[cfg(test)]
    boot_map_install_test_mark(102);
    if !boot_map_record_valid(install_address, size_of::<BootMapInstallInfo>()) {
        return boot_map_install_early_error(context_address, BOOT_MAP_ERROR_CONTEXT);
    }
    #[cfg(test)]
    boot_map_install_test_mark(103);
    if !boot_map_record_valid(ranges_address, 24) {
        return boot_map_install_early_error(context_address, BOOT_MAP_ERROR_CONTEXT);
    }
    #[cfg(test)]
    boot_map_install_test_mark(104);
    if !boot_map_record_valid(paging_address, size_of::<PagingInfo>()) {
        return boot_map_install_early_error(context_address, BOOT_MAP_ERROR_CONTEXT);
    }
    #[cfg(test)]
    boot_map_install_test_mark(105);
    if !boot_map_record_valid(direct_install_address, size_of::<DirectMapInstallInfo>()) {
        return boot_map_install_early_error(context_address, BOOT_MAP_ERROR_CONTEXT);
    }
    #[cfg(test)]
    boot_map_install_test_mark(106);
    if !boot_map_record_valid(edit_address, size_of::<PagingEditContext>()) {
        return boot_map_install_early_error(context_address, BOOT_MAP_ERROR_CONTEXT);
    }
    #[cfg(test)]
    boot_map_install_test_mark(107);
    if !boot_map_record_valid(commit_address, size_of::<PagingCommitContext>()) {
        return boot_map_install_early_error(context_address, BOOT_MAP_ERROR_CONTEXT);
    }
    #[cfg(test)]
    boot_map_install_test_mark(108);
    if !boot_map_record_valid(table_alloc_address, size_of::<crate::mm::full::TableAllocContext>()) {
        return boot_map_install_early_error(context_address, BOOT_MAP_ERROR_CONTEXT);
    }
    #[cfg(test)]
    boot_map_install_test_mark(109);
    if !boot_map_record_valid(allocator_address, size_of::<PageAllocatorInfo>()) {
        return boot_map_install_early_error(context_address, BOOT_MAP_ERROR_CONTEXT);
    }
    #[cfg(test)]
    boot_map_install_test_mark(110);
    if !boot_map_record_valid(cache_address, size_of::<CachePolicyInfo>()) {
        return boot_map_install_early_error(context_address, BOOT_MAP_ERROR_CONTEXT);
    }
    #[cfg(test)]
    boot_map_install_test_mark(111);
    if !boot_map_record_valid(lock_address, size_of::<AtomicU64>()) {
        return boot_map_install_early_error(context_address, BOOT_MAP_ERROR_CONTEXT);
    }

#[cfg(test)]
    boot_map_install_test_mark(1);

        // SAFETY: All input records passed alignment and end-overflow checks above.
    let plan = unsafe { &*(plan_address as *const BootMapPlanInfo) };
    let range_count = plan.range_count;
    let range_capacity = context.ranges_capacity;
    if range_count == 0
        || range_count > BOOT_MAP_MAX_RANGES
        || range_count > plan.range_capacity
        || range_count > range_capacity
    {
        return boot_map_install_early_error(context_address, BOOT_MAP_ERROR_PLAN);
    }
    let plan_flags = plan.flags;
    if (plan_flags & !BOOT_MAP_FLAG_GOP_FB_UNDESCRIBED)
        != (BOOT_MAP_FLAG_VALID | BOOT_MAP_FLAG_PLAN_ONLY)
        || plan_flags & !(BOOT_MAP_FLAG_VALID | BOOT_MAP_FLAG_PLAN_ONLY | BOOT_MAP_FLAG_GOP_FB_UNDESCRIBED) != 0
        || plan.reserved != 0
        || plan.ranges_pointer != ranges_address
    {
        return boot_map_install_early_error(context_address, BOOT_MAP_ERROR_PLAN);
    }

    let Some(ranges_bytes) = u64::from(range_capacity)
        .checked_mul(size_of::<BootMapRange>() as u64)
    else {
        return boot_map_install_early_error(context_address, BOOT_MAP_ERROR_OVERFLOW);
    };
    let Some(ranges_end) = ranges_address.checked_add(ranges_bytes) else {
        return boot_map_install_early_error(context_address, BOOT_MAP_ERROR_CONTEXT);
    };
    let context_length = size_of::<BootMapContext>() as u64;

    if boot_map_install_ranges_overlap(context_address, context_length, plan_address, size_of::<BootMapPlanInfo>() as u64)
        || boot_map_install_ranges_overlap(context_address, context_length, install_address, size_of::<BootMapInstallInfo>() as u64)
        || boot_map_install_ranges_overlap(context_address, context_length, ranges_address, ranges_bytes)
        || boot_map_install_ranges_overlap(plan_address, size_of::<BootMapPlanInfo>() as u64, install_address, size_of::<BootMapInstallInfo>() as u64)
        || boot_map_install_ranges_overlap(plan_address, size_of::<BootMapPlanInfo>() as u64, ranges_address, ranges_bytes)
        || boot_map_install_ranges_overlap(install_address, size_of::<BootMapInstallInfo>() as u64, ranges_address, ranges_bytes)
    {
        return boot_map_install_early_error(context_address, BOOT_MAP_ERROR_CONTEXT);
    }

#[cfg(test)]
    boot_map_install_test_mark(2);

    #[cfg(test)]
    boot_map_install_test_mark(2);

    #[cfg(test)]
    boot_map_install_test_mark(2);

    #[cfg(test)]
    boot_map_install_test_mark(2);

    #[cfg(test)]
    boot_map_install_test_mark(2);

    #[cfg(test)]
    boot_map_install_test_mark(2);

        // SAFETY: The validated ranges pointer contains at least range_count records.
#[cfg(test)]
    boot_map_install_test_mark(3);

        let direct_install = unsafe { &*(direct_install_address as *const DirectMapInstallInfo) };
    if direct_install.flags != INFO_VALID | INFO_BUILT_INACTIVE
        || direct_install.root_physical
            != unsafe { (*(paging_address as *const PagingInfo)).root_physical }
    {
        return boot_map_install_early_error(context_address, BOOT_MAP_ERROR_DIRECT_MAP);
    }

    // SAFETY: Every input record below is aligned and fully extent-checked.
#[cfg(test)]
    boot_map_install_test_mark(4);

        let paging = unsafe { &*(paging_address as *const PagingInfo) };
    if paging.flags == 0 || paging.flags & PAGING_FLAG_VALID == 0 {
        return boot_map_install_early_error(context_address, BOOT_MAP_ERROR_CONTEXT);
    }
    let edit = unsafe { &*(edit_address as *const PagingEditContext) };
    if edit.flags != PAGING_EDIT_CONTEXT_VALID
        || edit.reserved != 0
        || edit.paging_info != paging_address
        || edit.table_resolver == 0
        || edit.resolver_cookie == 0
    {
        return boot_map_install_early_error(context_address, BOOT_MAP_ERROR_CONTEXT);
    }
    let saved_validator = edit.target_validator;
    let saved_cookie = edit.target_cookie;
    let saved_owner = edit.target_owner_id;
    let table_resolver = edit.table_resolver;
    let resolver_cookie = edit.resolver_cookie;

#[cfg(test)]
    boot_map_install_test_mark(5);

        let commit = unsafe { &*(commit_address as *const PagingCommitContext) };
    if commit.flags != PAGING_COMMIT_CONTEXT_VALID
        || commit.reserved != 0
        || commit.reserved2 != 0
        || commit.mmio_registry == 0
        || commit.mmio_registry & 7 != 0
        || commit.mmio_handle != 0
        || commit.cache_policy != cache_address
        || commit.edit_context != edit_address
        || commit.table_owner_id != PAGE_OWNER_PAGE_TABLE
        || commit.active_paging_info == 0
        || commit.table_owner_validator == 0
        || commit.writable_alias_resolver == 0
    {
        return boot_map_install_early_error(context_address, BOOT_MAP_ERROR_CONTEXT);
    }

#[cfg(test)]
    boot_map_install_test_mark(6);

        let table_alloc = unsafe {
        &*(table_alloc_address as *const crate::mm::full::TableAllocContext)
    };
    if table_alloc.flags != PAGING_TABLE_ALLOC_CONTEXT_VALID
        || table_alloc.allocate_page == 0
        || table_alloc.release_page == 0
    {
        return boot_map_install_early_error(context_address, BOOT_MAP_ERROR_CONTEXT);
    }

#[cfg(test)]
    boot_map_install_test_mark(7);

        let allocator = unsafe { &*(allocator_address as *const PageAllocatorInfo) };
    if allocator.flags != PAGE_ALLOCATOR_FLAG_VALID || allocator.owner_count > allocator.owner_capacity {
        return boot_map_install_early_error(context_address, BOOT_MAP_ERROR_CONTEXT);
    }
    let available_owners = allocator.owner_capacity - allocator.owner_count;
#[cfg(test)]
    boot_map_install_test_mark(8);

        if u64::from(available_owners) < plan.table_pages || allocator.free_pages < plan.table_pages {
        return boot_map_install_early_error(context_address, BOOT_MAP_ERROR_CAPACITY);
    }

#[cfg(test)]
    boot_map_install_test_mark(9);

        if platform.interrupts_enabled() {
        return boot_map_install_early_error(context_address, BOOT_MAP_ERROR_IF_ENABLED);
    }

    // SAFETY: The caller provides a separate aligned atomic lock word.
    let lock = unsafe { &*(lock_address as *const AtomicU64) };
    if lock
        .compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        return boot_map_install_early_error(context_address, BOOT_MAP_ERROR_LOCKED);
    }

#[cfg(test)]
    boot_map_install_test_mark(10);

        // The edit callback policy and lock must be restored on every outcome.
    let mut install_info = unsafe { &mut *(install_address as *mut BootMapInstallInfo) };
    *install_info = BootMapInstallInfo {
        flags: BOOT_MAP_INSTALL_INFO_VALID | BOOT_MAP_INSTALL_INFO_BUILDING,
        root_physical: paging.root_physical,
        expected_pages: plan.total_pages,
        estimated_table_pages: plan.table_pages,
        allocator_generation: allocator.generation,
        ..BootMapInstallInfo::default()
    };

    let result = (|| -> Result<(), u32> {
        let edit_mut = unsafe { &mut *(edit_address as *mut PagingEditContext) };
        edit_mut.target_validator =
            boot_map_target_validate as *const () as usize as u64;

        let mut committed_pages = 0u64;
        let mut committed_bytes = 0u64;
        let mut range_index = 0u32;

        while range_index < range_count {
            install_info.current_range = range_index;
            let offset = u64::from(range_index) * size_of::<BootMapRange>() as u64;
            let Some(range_address) = ranges_address.checked_add(offset) else {
                return Err(BOOT_MAP_ERROR_OVERFLOW);
            };
            if range_address.checked_add(size_of::<BootMapRange>() as u64).is_none() {
                return Err(BOOT_MAP_ERROR_OVERFLOW);
            }
            let row = unsafe { (range_address as *const BootMapRange).read() };
            let Some(end) = row.base.checked_add(row.length) else {
                install_info.failed_physical = row.base;
                return Err(BOOT_MAP_ERROR_OVERFLOW);
            };
            if row.length == 0 || row.base & (PAGE_SIZE - 1) != 0
                || row.length & (PAGE_SIZE - 1) != 0
            {
                install_info.failed_physical = row.base;
                return Err(BOOT_MAP_ERROR_PLAN);
            }

            edit_mut.target_cookie = range_address;
            edit_mut.target_owner_id = row.owner_id;
            let mut physical = row.base;
            while physical < end {
                install_info.current_range = range_index;
                let mut edit_plan = PagingEditPlan::default();
                let plan_status = platform.plan_map_4k(
                    edit_address,
                    physical,
                    physical,
                    row.map_flags,
                    &mut edit_plan,
                );
                if plan_status != 0 {
                    install_info.plan_error = plan_status;
                    install_info.failed_physical = physical;
                    return Err(BOOT_MAP_ERROR_PLAN);
                }

                let commit_status =
                    platform.commit_full(commit_address, &edit_plan, table_alloc_address);
                if commit_status != 0 {
                    install_info.failed_physical = physical;
                    return Err(BOOT_MAP_ERROR_COMMIT);
                }

                let Some(next_pages) = committed_pages.checked_add(1) else {
                    install_info.failed_physical = physical;
                    return Err(BOOT_MAP_ERROR_OVERFLOW);
                };
                let Some(next_bytes) = committed_bytes.checked_add(PAGE_SIZE) else {
                    install_info.failed_physical = physical;
                    return Err(BOOT_MAP_ERROR_OVERFLOW);
                };
                committed_pages = next_pages;
                committed_bytes = next_bytes;
                install_info.committed_pages = committed_pages;
                install_info.committed_bytes = committed_bytes;
                install_info.allocator_generation =
                    unsafe { (*(allocator_address as *const PageAllocatorInfo)).generation };

                let mut walk = PagingResult::default();
                let walk_status = platform.walk(
                    paging_address,
                    physical,
                    table_resolver,
                    resolver_cookie,
                    &mut walk,
                );
                if walk_status != 0
                    || walk.physical_address != physical
                    || walk.page_size != PAGE_SIZE
                    || walk.effective_flags & PAGING_RESULT_PRESENT == 0
                    || walk.effective_flags & PAGING_RESULT_USER != 0
                    || ((row.map_flags & PAGING_MAP_FLAG_WRITE != 0)
                        != (walk.effective_flags & PAGING_RESULT_WRITABLE != 0))
                    || ((row.map_flags & PAGING_MAP_FLAG_NX != 0)
                        != (walk.effective_flags & PAGING_RESULT_NO_EXECUTE != 0))
                    || walk.leaf_entry & ((1 << 7) | (1 << 8)) != 0
                    || ((row.map_flags & PAGING_MAP_FLAG_PWT != 0)
                        != (walk.leaf_entry & (1 << 3) != 0))
                    || ((row.map_flags & PAGING_MAP_FLAG_PCD != 0)
                        != (walk.leaf_entry & (1 << 4) != 0))
                {
                    install_info.failed_physical = physical;
                    return Err(BOOT_MAP_ERROR_VERIFY);
                }

                let Some(next_physical) = physical.checked_add(PAGE_SIZE) else {
                    install_info.failed_physical = physical;
                    return Err(BOOT_MAP_ERROR_OVERFLOW);
                };
                physical = next_physical;
            }
            range_index += 1;
        }

        if committed_pages != plan.total_pages || committed_bytes != plan.total_bytes {
            return Err(BOOT_MAP_ERROR_VERIFY);
        }
        Ok(())
    })();

    // Restore callback policy and release lock before publishing final status.
    let edit_mut = unsafe { &mut *(edit_address as *mut PagingEditContext) };
    edit_mut.target_validator = saved_validator;
    edit_mut.target_cookie = saved_cookie;
    edit_mut.target_owner_id = saved_owner;
    lock.store(0, Ordering::Release);

    match result {
        Ok(()) => {
            install_info.flags = BOOT_MAP_INSTALL_INFO_VALID | BOOT_MAP_INSTALL_INFO_BUILT_INACTIVE;
            install_info.last_error = 0;
            0
        }
        Err(error) => {
            install_info.last_error = error;
            if install_info.committed_pages != 0 {
                install_info.flags = BOOT_MAP_INSTALL_INFO_VALID
                    | BOOT_MAP_INSTALL_INFO_PARTIAL
                    | BOOT_MAP_INSTALL_INFO_FAILED;
                BOOT_MAP_ERROR_PARTIAL
            } else {
                install_info.flags = BOOT_MAP_INSTALL_INFO_VALID | BOOT_MAP_INSTALL_INFO_FAILED;
                error
            }
        }
    }
}

/// Install the boot-continuity identity ranges into an already-built inactive root.
///
/// # Safety
/// All context records and callback targets must remain valid for the entire
/// call. The root must remain exclusively owned by this installer until it
/// returns; no CPU may activate or mutate it concurrently.
#[no_mangle]
pub unsafe extern "sysv64" fn boot_map_install(context: u64) -> u32 {
    #[cfg(not(test))]
    {
        let mut platform = NativeBootMapInstallPlatform;
        // SAFETY: Forwarded caller contract.
        unsafe { boot_map_install_inner(&mut platform, context) }
    }
    #[cfg(test)]
    {
        let _ = context;
        BOOT_MAP_ERROR_CONTEXT
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory_info::{
        MemoryMapInfo, MemoryRange, MEMORY_MAP_FLAG_PARTIAL, MEMORY_RANGE_FLAG_VALID,
    };

    unsafe fn read_diagnostic<T: Copy>(address: *const T) -> T {
        // SAFETY: This test is the only caller of the exported lookup and
        // serializes all reads and writes of its diagnostic cells.
        unsafe { address.read_volatile() }
    }

    fn normalize_for_test(rows: &mut [BootMapRange]) -> (BootMapPlanInfo, u32) {
        let mut plan = BootMapPlanInfo {
            range_count: rows.len() as u32,
            ..BootMapPlanInfo::default()
        };
        let status = unsafe {
            boot_map_normalize_ranges(
                &mut plan as *mut BootMapPlanInfo as u64,
                rows.as_mut_ptr() as u64,
            )
        };
        (plan, status)
    }

    fn estimate_for_test(rows: &[BootMapRange], levels: u32) -> (BootMapPlanInfo, u32) {
        let mut plan = BootMapPlanInfo {
            range_count: rows.len() as u32,
            level_count: levels,
            table_pages: 0xFFFF,
            ..BootMapPlanInfo::default()
        };
        let status = unsafe {
            boot_map_estimate_tables(
                &mut plan as *mut BootMapPlanInfo as u64,
                rows.as_ptr() as u64,
            )
        };
        (plan, status)
    }

    #[test]
    fn bucket_delta_counts_unique_half_open_buckets() {
        let first = boot_map_bucket_delta(0x1F_F000, 0x20_1000, 21, 0, 0);
        assert_eq!(first, BucketDelta { count: 2, last_bucket: 1 });
        let repeated = boot_map_bucket_delta(0x20_1000, 0x20_2000, 21, first.last_bucket, 1);
        assert_eq!(repeated, BucketDelta { count: 0, last_bucket: 1 });
        let next = boot_map_bucket_delta(0x40_0000, 0x40_1000, 21, repeated.last_bucket, 1);
        assert_eq!(next, BucketDelta { count: 1, last_bucket: 2 });
        assert_eq!(boot_map_bucket_delta(0x1001, 0x2000, 21, 0, 0).count, u64::MAX);
        assert_eq!(boot_map_bucket_delta(0x2000, 0x2000, 21, 0, 0).count, u64::MAX);
    }

    #[test]
    fn table_estimator_counts_each_page_table_level_once() {
        let rows = [
            BootMapRange { base: 0x1000, length: PAGE_SIZE, map_flags: 0, owner_id: BOOT_MAP_OWNER_ACPI },
            BootMapRange { base: 0x40_0000, length: PAGE_SIZE, map_flags: 0, owner_id: BOOT_MAP_OWNER_ACPI },
        ];
        let (four_level, status) = estimate_for_test(&rows, 4);
        assert_eq!(status, 0);
        assert_eq!(four_level.table_pages, 4);

        let (five_level, status) = estimate_for_test(&rows, 5);
        assert_eq!(status, 0);
        assert_eq!(five_level.table_pages, 5);
    }

    #[test]
    fn table_estimator_preserves_output_on_overflow_and_rejects_bad_inputs() {
        let overflowing = [
            BootMapRange {
                base: 0x1000,
                length: u64::MAX - 0x0FFF,
                map_flags: 0,
                owner_id: BOOT_MAP_OWNER_ACPI,
            },
        ];
        let (plan, status) = estimate_for_test(&overflowing, 4);
        assert_eq!(status, BOOT_MAP_ERROR_OVERFLOW);
        assert_eq!(plan.table_pages, 0xFFFF);

        let too_many = std::vec![BootMapRange::default(); (BOOT_MAP_MAX_RANGES + 1) as usize];
        let (_, status) = estimate_for_test(&too_many, 4);
        assert_eq!(status, BOOT_MAP_ERROR_CAPACITY);
    }

    #[test]
    fn normalization_sorts_merges_and_recounts_by_owner() {
        let nx = PAGING_MAP_FLAG_NX;
        let mut rows = [
            BootMapRange { base: 0x5000, length: PAGE_SIZE, map_flags: nx, owner_id: BOOT_MAP_OWNER_KERNEL_TEXT },
            BootMapRange { base: 0x3000, length: PAGE_SIZE, map_flags: nx, owner_id: BOOT_MAP_OWNER_ACPI },
            BootMapRange { base: 0x1000, length: 2 * PAGE_SIZE, map_flags: nx, owner_id: BOOT_MAP_OWNER_ACPI },
            BootMapRange { base: 0x4000, length: PAGE_SIZE, map_flags: nx, owner_id: BOOT_MAP_OWNER_LOADER_DATA },
        ];
        let (plan, status) = normalize_for_test(&mut rows);
        assert_eq!(status, 0);
        assert_eq!(plan.range_count, 3);
        assert_eq!(rows[0].base, 0x1000);
        assert_eq!(rows[0].length, 3 * PAGE_SIZE);
        assert_eq!(rows[0].owner_id, BOOT_MAP_OWNER_ACPI);
        assert_eq!(rows[1].base, 0x4000);
        assert_eq!(rows[1].owner_id, BOOT_MAP_OWNER_LOADER_DATA);
        assert_eq!(rows[2].base, 0x5000);
        assert_eq!(rows[2].owner_id, BOOT_MAP_OWNER_KERNEL_TEXT);
        assert_eq!(plan.total_pages, 5);
        assert_eq!(plan.total_bytes, 5 * PAGE_SIZE);
        assert_eq!(plan.kernel_pages, 1);
        assert_eq!(plan.loader_pages, 1);
        assert_eq!(plan.acpi_pages, 3);
        assert_eq!(plan.framebuffer_pages, 0);
    }

    #[test]
    fn normalization_rejects_conflicting_overlap_and_preserves_holes() {
        let mut conflict = [
            BootMapRange { base: 0x1000, length: 2 * PAGE_SIZE, map_flags: 0, owner_id: BOOT_MAP_OWNER_ACPI },
            BootMapRange { base: 0x2000, length: PAGE_SIZE, map_flags: PAGING_MAP_FLAG_WRITE, owner_id: BOOT_MAP_OWNER_ACPI },
        ];
        let (_, status) = normalize_for_test(&mut conflict);
        assert_eq!(status, BOOT_MAP_ERROR_OVERLAP);

        let mut holes = [
            BootMapRange { base: 0x5000, length: PAGE_SIZE, map_flags: 0, owner_id: BOOT_MAP_OWNER_ACPI },
            BootMapRange { base: 0x1000, length: PAGE_SIZE, map_flags: 0, owner_id: BOOT_MAP_OWNER_ACPI },
        ];
        let (plan, status) = normalize_for_test(&mut holes);
        assert_eq!(status, 0);
        assert_eq!(plan.range_count, 2);
        assert_eq!(holes[0].base, 0x1000);
        assert_eq!(holes[1].base, 0x5000);
    }

    #[test]
    fn normalization_reports_overflow_invalid_ranges_unknown_owners_and_capacity() {
        let mut overflowing = [
            BootMapRange { base: 0x1000, length: PAGE_SIZE, map_flags: 0, owner_id: BOOT_MAP_OWNER_ACPI },
            BootMapRange { base: u64::MAX - 0xFFF, length: 2 * PAGE_SIZE, map_flags: 0, owner_id: BOOT_MAP_OWNER_ACPI },
        ];
        let (_, status) = normalize_for_test(&mut overflowing);
        assert_eq!(status, BOOT_MAP_ERROR_OVERFLOW);

        let mut invalid = [
            BootMapRange { base: 0x1000, length: PAGE_SIZE + 1, map_flags: 0, owner_id: BOOT_MAP_OWNER_ACPI },
        ];
        let (_, status) = normalize_for_test(&mut invalid);
        assert_eq!(status, BOOT_MAP_ERROR_PLAN);

        let mut unknown_owner = [
            BootMapRange { base: 0x1000, length: PAGE_SIZE, map_flags: 0, owner_id: 0xBAD0 },
        ];
        let (_, status) = normalize_for_test(&mut unknown_owner);
        assert_eq!(status, BOOT_MAP_ERROR_PLAN);

        let mut too_many = std::vec![BootMapRange {
            base: 0x1000,
            length: PAGE_SIZE,
            map_flags: 0,
            owner_id: BOOT_MAP_OWNER_ACPI,
        }; (BOOT_MAP_MAX_RANGES + 1) as usize];
        let (_, status) = normalize_for_test(&mut too_many);
        assert_eq!(status, BOOT_MAP_ERROR_CAPACITY);
    }

    #[test]
    fn emit_range_validates_address_width_policy_and_capacity() {
        let mut paging = PagingInfo {
            physical_address_bits: 48,
            virtual_address_bits: 48,
            ..PagingInfo::default()
        };
        let mut plan = BootMapPlanInfo::default();
        let mut ranges = [BootMapRange::default(); 2];
        let mut context = BootMapContext {
            target_paging_info: &paging as *const PagingInfo as u64,
            plan_info: &mut plan as *mut BootMapPlanInfo as u64,
            ranges_pointer: ranges.as_mut_ptr() as u64,
            ranges_capacity: ranges.len() as u32,
            ..BootMapContext::default()
        };
        let context_ptr = &mut context as *mut BootMapContext as u64;
        let flags = PAGING_MAP_FLAG_WRITE | PAGING_MAP_FLAG_NX;
        assert_eq!(
            unsafe { boot_map_emit_range(context_ptr, 0x2000, PAGE_SIZE, flags, 0x4B54_4558) },
            0
        );
        assert_eq!(plan.range_count, 1);
        assert_eq!(
            ranges[0],
            BootMapRange {
                base: 0x2000,
                length: PAGE_SIZE,
                map_flags: flags,
                owner_id: 0x4B54_4558,
            }
        );

        assert_eq!(
            unsafe { boot_map_emit_range(context_ptr, 0x2001, PAGE_SIZE, flags, 1) },
            BOOT_MAP_ERROR_INPUT
        );
        assert_eq!(
            unsafe { boot_map_emit_range(context_ptr, 0x3000, 0, flags, 1) },
            BOOT_MAP_ERROR_INPUT
        );
        assert_eq!(
            unsafe { boot_map_emit_range(context_ptr, 0x1000, PAGE_SIZE, flags, 0) },
            BOOT_MAP_ERROR_INPUT
        );
        assert_eq!(
            unsafe { boot_map_emit_range(context_ptr, u64::MAX - 0xFFF, 2 * PAGE_SIZE, flags, 1) },
            BOOT_MAP_ERROR_OVERFLOW
        );
        assert_eq!(
            unsafe { boot_map_emit_range(context_ptr, 0x4000, PAGE_SIZE, flags | (1 << 1), 1) },
            BOOT_MAP_ERROR_INPUT
        );
        assert_eq!(
            unsafe { boot_map_emit_range(context_ptr, 0x4000, PAGE_SIZE, flags | PAGING_MAP_FLAG_PWT, 1) },
            BOOT_MAP_ERROR_INPUT
        );
        assert_eq!(
            unsafe { boot_map_emit_range(context_ptr, 1 << 48, PAGE_SIZE, flags, 1) },
            BOOT_MAP_ERROR_CONTEXT
        );

        paging.physical_address_bits = 52;
        assert_eq!(
            unsafe { boot_map_emit_range(context_ptr, 1 << 48, PAGE_SIZE, flags, 1) },
            BOOT_MAP_ERROR_CANONICAL
        );
        paging.virtual_address_bits = 46;
        assert_eq!(
            unsafe { boot_map_emit_range(context_ptr, 0x4000, PAGE_SIZE, flags, 1) },
            BOOT_MAP_ERROR_CONTEXT
        );
        paging.physical_address_bits = 48;
        paging.virtual_address_bits = 48;
        plan.range_count = ranges.len() as u32;
        assert_eq!(
            unsafe { boot_map_emit_range(context_ptr, 0x4000, PAGE_SIZE, flags, 1) },
            BOOT_MAP_ERROR_CAPACITY
        );
    }

    static TEST_BOOT_MAP_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[derive(Default)]
    struct FakeBootMapInstallPlatform {
        interrupts: bool,
        plan_status: u32,
        commit_fail_at: u64,
        commit_count: u64,
        walk_status: u32,
        last_plan: PagingEditPlan,
    }

    impl BootMapInstallPlatform for FakeBootMapInstallPlatform {
        fn interrupts_enabled(&self) -> bool {
            self.interrupts
        }

        fn plan_map_4k(
            &mut self,
            _edit_context: u64,
            virtual_address: u64,
            physical_address: u64,
            map_flags: u32,
            out_plan: &mut PagingEditPlan,
        ) -> u32 {
            if self.plan_status != 0 {
                return self.plan_status;
            }
            *out_plan = PagingEditPlan {
                virtual_address,
                physical_address,
                map_flags,
                owner_id: BOOT_MAP_OWNER_ACPI,
                ..PagingEditPlan::default()
            };
            self.last_plan = *out_plan;
            0
        }

        fn commit_full(
            &mut self,
            _commit_context: u64,
            _plan: &PagingEditPlan,
            _table_alloc_context: u64,
        ) -> u32 {
            self.commit_count += 1;
            if self.commit_fail_at != 0 && self.commit_count == self.commit_fail_at {
                0x55
            } else {
                0
            }
        }

        fn walk(
            &mut self,
            _paging_info: u64,
            virtual_address: u64,
            _table_resolver: u64,
            _resolver_cookie: u64,
            out_result: &mut PagingResult,
        ) -> u32 {
            if self.walk_status != 0 {
                return self.walk_status;
            }
            let flags = self.last_plan.map_flags;
            let mut effective = PAGING_RESULT_PRESENT;
            let mut leaf = 1u64;
            if flags & PAGING_MAP_FLAG_WRITE != 0 {
                effective |= PAGING_RESULT_WRITABLE;
                leaf |= 1 << 1;
            }
            if flags & PAGING_MAP_FLAG_NX != 0 {
                effective |= PAGING_RESULT_NO_EXECUTE;
                leaf |= 1u64 << 63;
            }
            if flags & PAGING_MAP_FLAG_PWT != 0 {
                leaf |= 1 << 3;
            }
            if flags & PAGING_MAP_FLAG_PCD != 0 {
                leaf |= 1 << 4;
            }
            *out_result = PagingResult {
                physical_address: virtual_address,
                page_size: PAGE_SIZE,
                leaf_entry: leaf,
                effective_flags: effective,
            };
            0
        }
    }

    #[test]
    fn boot_map_install_commits_and_verifies_each_page_then_restores_policy() {
        let _guard = TEST_BOOT_MAP_LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let paging = PagingInfo {
            flags: PAGING_FLAG_VALID,
            root_physical: 0x1000,
            physical_address_bits: 48,
            virtual_address_bits: 48,
            level_count: 4,
            ..PagingInfo::default()
        };
        let direct_info = DirectMapInstallInfo {
            flags: INFO_VALID | INFO_BUILT_INACTIVE,
            root_physical: paging.root_physical,
            ..DirectMapInstallInfo::default()
        };
        let mut edit = PagingEditContext {
            paging_info: &paging as *const PagingInfo as u64,
            table_resolver: 0x1000,
            resolver_cookie: 0x2000,
            target_validator: 0xDEAD_1000,
            target_cookie: 0xDEAD_2000,
            target_owner_id: 0xDEAD,
            flags: PAGING_EDIT_CONTEXT_VALID,
            ..PagingEditContext::default()
        };
        let cache_policy = CachePolicyInfo::default();
        let mmio_registry = [0u64; 4];
        let mut commit = PagingCommitContext {
            edit_context: &edit as *const PagingEditContext as u64,
            active_paging_info: &paging as *const PagingInfo as u64,
            table_owner_validator: 0x3000,
            table_owner_cookie: 0x4000,
            writable_alias_resolver: 0x5000,
            writable_cookie: 0x6000,
            flags: PAGING_COMMIT_CONTEXT_VALID,
            table_owner_id: PAGE_OWNER_PAGE_TABLE,
            mmio_registry: mmio_registry.as_ptr() as u64,
            cache_policy: &cache_policy as *const CachePolicyInfo as u64,
            ..PagingCommitContext::default()
        };
        let table_alloc = crate::mm::full::TableAllocContext {
            allocate_page: 0x7000,
            release_page: 0x8000,
            flags: PAGING_TABLE_ALLOC_CONTEXT_VALID,
            ..crate::mm::full::TableAllocContext::default()
        };
        let allocator = PageAllocatorInfo {
            flags: PAGE_ALLOCATOR_FLAG_VALID,
            owner_capacity: 16,
            free_pages: 32,
            generation: 7,
            ..PageAllocatorInfo::default()
        };
        let mut plan = BootMapPlanInfo {
            flags: BOOT_MAP_FLAG_VALID | BOOT_MAP_FLAG_PLAN_ONLY,
            range_count: 1,
            range_capacity: 1,
            level_count: 4,
            ranges_pointer: 0,
            total_pages: 2,
            total_bytes: 2 * PAGE_SIZE,
            table_pages: 1,
            ..BootMapPlanInfo::default()
        };
        let mut ranges = [BootMapRange {
            base: 0x4000,
            length: 2 * PAGE_SIZE,
            map_flags: PAGING_MAP_FLAG_WRITE | PAGING_MAP_FLAG_NX,
            owner_id: BOOT_MAP_OWNER_ACPI,
        }];
        plan.ranges_pointer = ranges.as_mut_ptr() as u64;
        let mut install_info = BootMapInstallInfo::default();
        let lock = AtomicU64::new(0);
        let mut context = BootMapContext {
            target_paging_info: &paging as *const PagingInfo as u64,
            cache_policy_info: &cache_policy as *const CachePolicyInfo as u64,
            direct_map_install_info: &direct_info as *const DirectMapInstallInfo as u64,
            edit_context: &mut edit as *mut PagingEditContext as u64,
            commit_context: &commit as *const PagingCommitContext as u64,
            table_alloc_context: &table_alloc as *const crate::mm::full::TableAllocContext as u64,
            page_allocator_info: &allocator as *const PageAllocatorInfo as u64,
            plan_info: &mut plan as *mut BootMapPlanInfo as u64,
            install_info: &mut install_info as *mut BootMapInstallInfo as u64,
            install_lock: &lock as *const AtomicU64 as u64,
            ranges_pointer: ranges.as_mut_ptr() as u64,
            ranges_capacity: ranges.len() as u32,
            flags: BOOT_MAP_CONTEXT_VALID,
            ..BootMapContext::default()
        };
        let context_address = &mut context as *mut BootMapContext as u64;
        let mut platform = FakeBootMapInstallPlatform::default();

        let install_status = unsafe { boot_map_install_inner(&mut platform, context_address) };
        assert_eq!(
            install_status,
            0,
            "installer preflight stage={} install_info={:?}",
            boot_map_install_test_stage(),
            install_info
        );
        assert_eq!(platform.commit_count, 2);
        assert_eq!(install_info.flags, BOOT_MAP_INSTALL_INFO_VALID | BOOT_MAP_INSTALL_INFO_BUILT_INACTIVE);
        assert_eq!(install_info.last_error, 0);
        assert_eq!(install_info.committed_pages, 2);
        assert_eq!(install_info.committed_bytes, 2 * PAGE_SIZE);
        assert_eq!(install_info.expected_pages, 2);
        assert_eq!(install_info.root_physical, paging.root_physical);
        assert_eq!(install_info.allocator_generation, allocator.generation);
        assert_eq!(edit.target_validator, 0xDEAD_1000);
        assert_eq!(edit.target_cookie, 0xDEAD_2000);
        assert_eq!(edit.target_owner_id, 0xDEAD);
        assert_eq!(lock.load(Ordering::Acquire), 0);

        platform.commit_count = 0;
        platform.commit_fail_at = 2;
        assert_eq!(
            unsafe { boot_map_install_inner(&mut platform, context_address) },
            BOOT_MAP_ERROR_PARTIAL
        );
        assert_eq!(platform.commit_count, 2);
        assert_eq!(
            install_info.flags,
            BOOT_MAP_INSTALL_INFO_VALID | BOOT_MAP_INSTALL_INFO_PARTIAL | BOOT_MAP_INSTALL_INFO_FAILED
        );
        assert_eq!(install_info.last_error, BOOT_MAP_ERROR_COMMIT);
        assert_eq!(install_info.committed_pages, 1);
        assert_eq!(install_info.committed_bytes, PAGE_SIZE);
        assert_eq!(install_info.failed_physical, 0x5000);
        assert_eq!(edit.target_validator, 0xDEAD_1000);
        assert_eq!(edit.target_cookie, 0xDEAD_2000);
        assert_eq!(edit.target_owner_id, 0xDEAD);
        assert_eq!(lock.load(Ordering::Acquire), 0);

        platform.interrupts = true;
        let commits_before_interrupt_rejection = platform.commit_count;
        assert_eq!(
            unsafe { boot_map_install_inner(&mut platform, context_address) },
            BOOT_MAP_ERROR_IF_ENABLED
        );
        assert_eq!(platform.commit_count, commits_before_interrupt_rejection);
        assert_eq!(
            install_info.flags,
            BOOT_MAP_INSTALL_INFO_VALID | BOOT_MAP_INSTALL_INFO_FAILED
        );
        assert_eq!(install_info.last_error, BOOT_MAP_ERROR_IF_ENABLED);
        assert_eq!(lock.load(Ordering::Acquire), 0);

        platform.interrupts = false;
        commit.mmio_registry = 0;
        assert_eq!(
            unsafe { boot_map_install_inner(&mut platform, context_address) },
            BOOT_MAP_ERROR_CONTEXT
        );
        assert_eq!(install_info.last_error, BOOT_MAP_ERROR_CONTEXT);
        assert_eq!(install_info.committed_pages, 0);

        commit.mmio_registry = mmio_registry.as_ptr() as u64;
        commit.mmio_handle = 1;
        assert_eq!(
            unsafe { boot_map_install_inner(&mut platform, context_address) },
            BOOT_MAP_ERROR_CONTEXT
        );
        assert_eq!(install_info.last_error, BOOT_MAP_ERROR_CONTEXT);

        commit.mmio_handle = 0;
        commit.cache_policy = 0;
        assert_eq!(
            unsafe { boot_map_install_inner(&mut platform, context_address) },
            BOOT_MAP_ERROR_CONTEXT
        );
        assert_eq!(install_info.last_error, BOOT_MAP_ERROR_CONTEXT);
    }

    #[test]
    fn boot_map_install_rejects_incomplete_context_and_records_preflight_error() {
        let _guard = TEST_BOOT_MAP_LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut install_info = BootMapInstallInfo::default();
        let mut context = BootMapContext {
            install_info: &mut install_info as *mut BootMapInstallInfo as u64,
            flags: BOOT_MAP_CONTEXT_VALID,
            ..BootMapContext::default()
        };
        let mut platform = FakeBootMapInstallPlatform::default();
        let status = unsafe {
            boot_map_install_inner(
                &mut platform,
                &mut context as *mut BootMapContext as u64,
            )
        };
        assert_eq!(status, BOOT_MAP_ERROR_CONTEXT);
        assert_eq!(
            install_info.flags,
            BOOT_MAP_INSTALL_INFO_VALID | BOOT_MAP_INSTALL_INFO_FAILED
        );
        assert_eq!(install_info.last_error, BOOT_MAP_ERROR_CONTEXT);
        assert_eq!(install_info.expected_pages, 0);
        assert_eq!(install_info.committed_pages, 0);
    }



    #[test]
    fn target_policy_validation_preserves_paging_detail_codes() {
        let valid_policy = CachePolicyInfo {
            flags: CACHE_POLICY_FLAGS_REQUIRED,
            cr0_snapshot: 0,
            ..CachePolicyInfo::default()
        };
        let valid_paging = PagingInfo {
            flags: BOOT_MAP_PAGING_FLAG_VALID,
            physical_address_bits: 48,
            virtual_address_bits: 48,
            level_count: 4,
            ..PagingInfo::default()
        };
        assert_eq!(
            validate_target_policy(&valid_paging, &valid_policy, 0),
            (0, 0, 4)
        );

        let five_level = PagingInfo {
            flags: BOOT_MAP_PAGING_FLAG_VALID | BOOT_MAP_PAGING_FLAG_LA57,
            virtual_address_bits: 57,
            level_count: 5,
            ..valid_paging
        };
        assert_eq!(
            validate_target_policy(&five_level, &valid_policy, 0),
            (0, 0, 5)
        );

        let mut bad = valid_paging;
        bad.flags = 0;
        assert_eq!(validate_target_policy(&bad, &valid_policy, 0), (BOOT_MAP_ERROR_PAGING, 1, 0));
        bad.flags = BOOT_MAP_PAGING_FLAG_NXE;
        assert_eq!(validate_target_policy(&bad, &valid_policy, 0), (BOOT_MAP_ERROR_PAGING, 2, 0));
        bad.flags = BOOT_MAP_PAGING_FLAG_VALID | (1 << 8);
        assert_eq!(validate_target_policy(&bad, &valid_policy, 0), (BOOT_MAP_ERROR_PAGING, 3, 0));
        bad.flags = BOOT_MAP_PAGING_FLAG_VALID;
        bad.level_count = 3;
        assert_eq!(validate_target_policy(&bad, &valid_policy, 0), (BOOT_MAP_ERROR_PAGING, 4, 0));
        bad.level_count = 5;
        assert_eq!(validate_target_policy(&bad, &valid_policy, 0), (BOOT_MAP_ERROR_PAGING, 5, 0));
        bad.virtual_address_bits = 57;
        assert_eq!(validate_target_policy(&bad, &valid_policy, 0), (BOOT_MAP_ERROR_PAGING, 6, 0));
        bad.level_count = 4;
        bad.virtual_address_bits = 57;
        assert_eq!(validate_target_policy(&bad, &valid_policy, 0), (BOOT_MAP_ERROR_PAGING, 7, 0));
        bad.virtual_address_bits = 48;
        bad.flags |= BOOT_MAP_PAGING_FLAG_LA57;
        assert_eq!(validate_target_policy(&bad, &valid_policy, 0), (BOOT_MAP_ERROR_PAGING, 8, 0));
        bad.flags &= !BOOT_MAP_PAGING_FLAG_LA57;
        bad.physical_address_bits = 31;
        assert_eq!(validate_target_policy(&bad, &valid_policy, 0), (BOOT_MAP_ERROR_PAGING, 9, 0));
        bad.physical_address_bits = 53;
        assert_eq!(validate_target_policy(&bad, &valid_policy, 0), (BOOT_MAP_ERROR_PAGING, 10, 0));
    }

    #[test]
    fn target_policy_validation_rechecks_wb_pat_and_live_cr0() {
        let paging = PagingInfo {
            flags: BOOT_MAP_PAGING_FLAG_VALID,
            physical_address_bits: 48,
            virtual_address_bits: 48,
            level_count: 4,
            ..PagingInfo::default()
        };
        let policy = CachePolicyInfo {
            flags: CACHE_POLICY_FLAGS_REQUIRED,
            cr0_snapshot: 0,
            ..CachePolicyInfo::default()
        };
        assert_eq!(validate_target_policy(&paging, &policy, 0), (0, 0, 4));

        let mut bad_policy = policy;
        bad_policy.flags = CACHE_POLICY_FLAG_VALID | CACHE_POLICY_FLAG_PAT0_WB;
        assert_eq!(
            validate_target_policy(&paging, &bad_policy, 0),
            (BOOT_MAP_ERROR_CACHE, 0, 0)
        );
        bad_policy = policy;
        bad_policy.pat_msr = 6u64 << 24;
        assert_eq!(
            validate_target_policy(&paging, &bad_policy, 0),
            (BOOT_MAP_ERROR_CACHE, 0, 0)
        );
        bad_policy = policy;
        bad_policy.cr0_snapshot = 1 << 4;
        assert_eq!(
            validate_target_policy(&paging, &bad_policy, 0),
            (BOOT_MAP_ERROR_CACHE, 0, 0)
        );
        assert_eq!(
            validate_target_policy(&paging, &policy, BOOT_MAP_CR0_CACHE_DISABLE),
            (BOOT_MAP_ERROR_CACHE, 0, 0)
        );
        assert_eq!(
            validate_target_policy(&paging, &policy, BOOT_MAP_CR0_NOT_WRITE_THROUGH),
            (BOOT_MAP_ERROR_CACHE, 0, 0)
        );
    }

    #[test]
    fn framebuffer_emission_enforces_mmio_overlap_pat_and_undocumented_provenance() {
        let _guard = TEST_BOOT_MAP_LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut boot_info = [0u64; 22];
        boot_info[7] = 0xE000_1234;
        boot_info[8] = 0x2000;
        let mut memory_ranges = [MemoryRange {
            kind: EFI_MEMORY_MAPPED_IO,
            flags: MEMORY_RANGE_FLAG_VALID,
            base: 0xE000_0000,
            length: 0x20_0000,
            ..MemoryRange::default()
        }];
        let memory_map = MemoryMapInfo {
            flags: MEMORY_MAP_FLAG_VALID,
            descriptor_count: 1,
            stored_count: 1,
            ranges_pointer: memory_ranges.as_mut_ptr() as u64,
            ranges_capacity: 1,
            ..MemoryMapInfo::default()
        };
        let mut cache_policy = CachePolicyInfo {
            flags: CACHE_POLICY_FLAGS_REQUIRED,
            pat_msr: 1 << 8,
            ..CachePolicyInfo::default()
        };
        let paging = PagingInfo {
            physical_address_bits: 48,
            virtual_address_bits: 48,
            ..PagingInfo::default()
        };
        let mut plan = BootMapPlanInfo::default();
        let mut output = [BootMapRange::default(); 3];
        let mut context = BootMapContext {
            boot_info: boot_info.as_mut_ptr() as u64,
            memory_map_info: &memory_map as *const MemoryMapInfo as u64,
            cache_policy_info: &cache_policy as *const CachePolicyInfo as u64,
            target_paging_info: &paging as *const PagingInfo as u64,
            plan_info: &mut plan as *mut BootMapPlanInfo as u64,
            ranges_pointer: output.as_mut_ptr() as u64,
            ranges_capacity: output.len() as u32,
            ..BootMapContext::default()
        };
        let context_address = &mut context as *mut BootMapContext as u64;
        let mut undocumented = u32::MAX;

        assert_eq!(
            unsafe {
                boot_map_emit_framebuffer(
                    context_address,
                    &mut undocumented as *mut u32 as u64,
                )
            },
            0
        );
        assert_eq!(undocumented, 0);
        assert_eq!(plan.range_count, 1);
        assert_eq!(output[0].base, 0xE000_1000);
        assert_eq!(output[0].length, 0x3000);
        assert_eq!(
            output[0].map_flags,
            PAGING_MAP_FLAG_WRITE | PAGING_MAP_FLAG_NX | PAGING_MAP_FLAG_PWT
        );
        assert_eq!(output[0].owner_id, BOOT_MAP_OWNER_FRAMEBUFFER);

        plan.range_count = 0;
        memory_ranges[0].kind = EFI_LOADER_DATA_TYPE;
        undocumented = u32::MAX;
        assert_eq!(
            unsafe {
                boot_map_emit_framebuffer(
                    context_address,
                    &mut undocumented as *mut u32 as u64,
                )
            },
            BOOT_MAP_ERROR_DESCRIPTOR
        );
        assert_eq!(plan.range_count, 0);
        assert_eq!(undocumented, u32::MAX);

        memory_ranges[0] = MemoryRange {
            kind: EFI_LOADER_DATA_TYPE,
            flags: MEMORY_RANGE_FLAG_VALID,
            base: 0xD000_0000,
            length: 0x20_0000,
            ..MemoryRange::default()
        };
        assert_eq!(
            unsafe {
                boot_map_emit_framebuffer(
                    context_address,
                    &mut undocumented as *mut u32 as u64,
                )
            },
            0
        );
        assert_eq!(undocumented, 1);
        assert_eq!(plan.range_count, 1);
        assert_eq!(output[0].owner_id, BOOT_MAP_OWNER_FRAMEBUFFER);

        plan.range_count = 0;
        memory_ranges[0].base = 0xE000_2000;
        memory_ranges[0].length = PAGE_SIZE;
        assert_eq!(
            unsafe {
                boot_map_emit_framebuffer(
                    context_address,
                    &mut undocumented as *mut u32 as u64,
                )
            },
            BOOT_MAP_ERROR_DESCRIPTOR
        );
        assert_eq!(plan.range_count, 0);

        memory_ranges[0] = MemoryRange {
            kind: EFI_MEMORY_MAPPED_IO,
            flags: MEMORY_RANGE_FLAG_VALID,
            base: 0xE000_0000,
            length: 0x20_0000,
            ..MemoryRange::default()
        };
        boot_info[7] = u64::MAX - 0x7FF;
        assert_eq!(
            unsafe {
                boot_map_emit_framebuffer(
                    context_address,
                    &mut undocumented as *mut u32 as u64,
                )
            },
            BOOT_MAP_ERROR_OVERFLOW
        );

        boot_info[7] = 0xE000_1234;
        cache_policy.pat_msr = 4 << 8;
        assert_eq!(
            unsafe {
                boot_map_emit_framebuffer(
                    context_address,
                    &mut undocumented as *mut u32 as u64,
                )
            },
            BOOT_MAP_ERROR_CACHE
        );
    }

    #[test]
    fn acpi_range_emission_maps_only_valid_reclaim_and_nvs_descriptors() {
        let _guard = TEST_BOOT_MAP_LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut memory_ranges = [
            MemoryRange {
                kind: EFI_ACPI_RECLAIM_MEMORY_TYPE,
                flags: MEMORY_RANGE_FLAG_VALID,
                base: 0xA000,
                length: 2 * PAGE_SIZE,
                ..MemoryRange::default()
            },
            MemoryRange {
                kind: EFI_MEMORY_MAPPED_IO,
                flags: MEMORY_RANGE_FLAG_VALID,
                base: 0xD000,
                length: PAGE_SIZE,
                ..MemoryRange::default()
            },
            MemoryRange {
                kind: EFI_ACPI_MEMORY_NVS_TYPE,
                flags: MEMORY_RANGE_FLAG_VALID,
                base: 0xC000,
                length: PAGE_SIZE,
                ..MemoryRange::default()
            },
            MemoryRange {
                kind: EFI_ACPI_RECLAIM_MEMORY_TYPE,
                flags: 0,
                base: 0xE000,
                length: PAGE_SIZE,
                ..MemoryRange::default()
            },
        ];
        let mut memory_map = MemoryMapInfo {
            flags: MEMORY_MAP_FLAG_VALID,
            descriptor_count: memory_ranges.len() as u32,
            stored_count: memory_ranges.len() as u32,
            ranges_pointer: memory_ranges.as_mut_ptr() as u64,
            ranges_capacity: memory_ranges.len() as u32,
            ..MemoryMapInfo::default()
        };
        let cache_policy = CachePolicyInfo {
            flags: CACHE_POLICY_FLAGS_REQUIRED,
            ..CachePolicyInfo::default()
        };
        let paging = PagingInfo {
            physical_address_bits: 48,
            virtual_address_bits: 48,
            ..PagingInfo::default()
        };
        let mut plan = BootMapPlanInfo::default();
        let mut output = [BootMapRange::default(); 4];
        let mut context = BootMapContext {
            memory_map_info: &memory_map as *const MemoryMapInfo as u64,
            cache_policy_info: &cache_policy as *const CachePolicyInfo as u64,
            target_paging_info: &paging as *const PagingInfo as u64,
            plan_info: &mut plan as *mut BootMapPlanInfo as u64,
            ranges_pointer: output.as_mut_ptr() as u64,
            ranges_capacity: output.len() as u32,
            ..BootMapContext::default()
        };
        let context_address = &mut context as *mut BootMapContext as u64;

        TEST_CACHE_WB_STATUS.store(0, core::sync::atomic::Ordering::Relaxed);
        assert_eq!(unsafe { boot_map_emit_acpi_ranges(context_address) }, 0);
        assert_eq!(plan.range_count, 2);
        assert_eq!(output[0].base, 0xA000);
        assert_eq!(output[0].length, 2 * PAGE_SIZE);
        assert_eq!(output[1].base, 0xC000);
        assert_eq!(output[1].length, PAGE_SIZE);
        for row in &output[..2] {
            assert_eq!(row.map_flags, PAGING_MAP_FLAG_NX);
            assert_eq!(row.owner_id, BOOT_MAP_OWNER_ACPI);
        }

        plan.range_count = 0;
        memory_ranges[0].base += 1;
        assert_eq!(
            unsafe { boot_map_emit_acpi_ranges(context_address) },
            BOOT_MAP_ERROR_DESCRIPTOR
        );
        assert_eq!(plan.range_count, 0);
        memory_ranges[0].base -= 1;

        TEST_CACHE_WB_STATUS.store(CACHE_POLICY_ERROR_NOT_WB, core::sync::atomic::Ordering::Relaxed);
        assert_eq!(
            unsafe { boot_map_emit_acpi_ranges(context_address) },
            BOOT_MAP_ERROR_CACHE
        );
        TEST_CACHE_WB_STATUS.store(0, core::sync::atomic::Ordering::Relaxed);

        plan.range_count = 0;
        memory_ranges[0].base = u64::MAX - 0x0FFF;
        memory_ranges[0].length = 2 * PAGE_SIZE;
        assert_eq!(
            unsafe { boot_map_emit_acpi_ranges(context_address) },
            BOOT_MAP_ERROR_OVERFLOW
        );

        plan.range_count = 0;
        memory_map.flags |= MEMORY_MAP_FLAG_PARTIAL;
        assert_eq!(
            unsafe { boot_map_emit_acpi_ranges(context_address) },
            BOOT_MAP_ERROR_MEMORY_MAP
        );
        assert_eq!(plan.range_count, 0);
    }

    #[test]
    fn ap_trampoline_emission_checks_presence_bounds_descriptor_and_cache() {
        let _guard = TEST_BOOT_MAP_LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut boot_info = [0u64; 22];
        boot_info[2] = 1 << 2;
        boot_info[20] = 0x3000;
        boot_info[21] = PAGE_SIZE;
        let mut memory_ranges = [MemoryRange {
            kind: EFI_LOADER_DATA_TYPE,
            flags: MEMORY_RANGE_FLAG_VALID,
            base: 0x1000,
            length: 0x5000,
            ..MemoryRange::default()
        }];
        let memory_map = MemoryMapInfo {
            flags: MEMORY_MAP_FLAG_VALID,
            descriptor_count: 1,
            stored_count: 1,
            ranges_pointer: memory_ranges.as_mut_ptr() as u64,
            ranges_capacity: 1,
            ..MemoryMapInfo::default()
        };
        let cache_policy = CachePolicyInfo {
            flags: CACHE_POLICY_FLAGS_REQUIRED,
            ..CachePolicyInfo::default()
        };
        let paging = PagingInfo {
            physical_address_bits: 48,
            virtual_address_bits: 48,
            ..PagingInfo::default()
        };
        let mut plan = BootMapPlanInfo::default();
        let mut output = [BootMapRange::default(); 2];
        let mut context = BootMapContext {
            boot_info: boot_info.as_mut_ptr() as u64,
            memory_map_info: &memory_map as *const MemoryMapInfo as u64,
            cache_policy_info: &cache_policy as *const CachePolicyInfo as u64,
            target_paging_info: &paging as *const PagingInfo as u64,
            plan_info: &mut plan as *mut BootMapPlanInfo as u64,
            ranges_pointer: output.as_mut_ptr() as u64,
            ranges_capacity: output.len() as u32,
            ..BootMapContext::default()
        };
        let context_address = &mut context as *mut BootMapContext as u64;

        TEST_CACHE_WB_STATUS.store(0, core::sync::atomic::Ordering::Relaxed);
        assert_eq!(unsafe { boot_map_emit_ap_trampoline(context_address) }, 0);
        assert_eq!(plan.range_count, 1);
        assert_eq!(output[0].base, 0x3000);
        assert_eq!(output[0].length, PAGE_SIZE);
        assert_eq!(output[0].map_flags, PAGING_MAP_FLAG_WRITE);
        assert_eq!(output[0].owner_id, BOOT_MAP_OWNER_LOADER_DATA);

        plan.range_count = 0;
        TEST_CACHE_WB_STATUS.store(CACHE_POLICY_ERROR_NOT_WB, core::sync::atomic::Ordering::Relaxed);
        assert_eq!(
            unsafe { boot_map_emit_ap_trampoline(context_address) },
            BOOT_MAP_ERROR_CACHE
        );
        TEST_CACHE_WB_STATUS.store(0, core::sync::atomic::Ordering::Relaxed);

        memory_ranges[0].kind = EFI_MEMORY_MAPPED_IO;
        assert_eq!(
            unsafe { boot_map_emit_ap_trampoline(context_address) },
            BOOT_MAP_ERROR_DESCRIPTOR
        );
        memory_ranges[0].kind = EFI_LOADER_DATA_TYPE;

        boot_info[21] = PAGE_SIZE + 1;
        assert_eq!(
            unsafe { boot_map_emit_ap_trampoline(context_address) },
            BOOT_MAP_ERROR_DESCRIPTOR
        );
        boot_info[21] = PAGE_SIZE;

        boot_info[2] = 0;
        boot_info[20] = 0;
        boot_info[21] = 0;
        assert_eq!(unsafe { boot_map_emit_ap_trampoline(context_address) }, 0);
        assert_eq!(plan.range_count, 0);

        boot_info[20] = 0x3000;
        assert_eq!(
            unsafe { boot_map_emit_ap_trampoline(context_address) },
            BOOT_MAP_ERROR_DESCRIPTOR
        );
    }

    #[test]
    fn plan_output_clear_resets_all_records_and_restores_plan_metadata() {
        let mut plan = BootMapPlanInfo {
            flags: u32::MAX,
            last_error: u32::MAX,
            range_count: 7,
            range_capacity: 7,
            level_count: 4,
            reserved: u32::MAX,
            ranges_pointer: 0x1111,
            total_pages: u64::MAX,
            total_bytes: u64::MAX,
            table_pages: u64::MAX,
            kernel_pages: u64::MAX,
            loader_pages: u64::MAX,
            acpi_pages: u64::MAX,
            framebuffer_pages: u64::MAX,
        };
        let mut ranges = std::vec![
            BootMapRange {
                base: 0x1000,
                length: PAGE_SIZE,
                map_flags: PAGING_MAP_FLAG_WRITE,
                owner_id: BOOT_MAP_OWNER_ACPI,
            };
            BOOT_MAP_MAX_RANGES as usize
        ];
        let mut context = BootMapContext {
            plan_info: &mut plan as *mut BootMapPlanInfo as u64,
            ranges_pointer: ranges.as_mut_ptr() as u64,
            ranges_capacity: ranges.len() as u32,
            ..BootMapContext::default()
        };
        let context_address = &mut context as *mut BootMapContext as u64;
        let ranges_address = ranges.as_mut_ptr() as u64;

        assert_eq!(unsafe { boot_map_plan_clear_outputs(context_address, 5) }, 0);
        assert_eq!(plan.flags, 0);
        assert_eq!(plan.last_error, 0);
        assert_eq!(plan.range_count, 0);
        assert_eq!(plan.range_capacity, BOOT_MAP_MAX_RANGES);
        assert_eq!(plan.level_count, 5);
        assert_eq!(plan.reserved, 0);
        assert_eq!(plan.ranges_pointer, ranges_address);
        assert_eq!(plan.total_pages, 0);
        assert_eq!(plan.total_bytes, 0);
        assert_eq!(plan.table_pages, 0);
        assert_eq!(plan.kernel_pages, 0);
        assert_eq!(plan.loader_pages, 0);
        assert_eq!(plan.acpi_pages, 0);
        assert_eq!(plan.framebuffer_pages, 0);
        assert!(ranges.iter().all(|row| *row == BootMapRange::default()));
    }

    #[test]
    fn plan_output_clear_rejects_bad_capacity_and_overlapping_outputs() {
        let mut plan = BootMapPlanInfo {
            flags: 0xA5A5_5A5A,
            ..BootMapPlanInfo::default()
        };
        let mut ranges = std::vec![BootMapRange {
            base: 0x4000,
            length: PAGE_SIZE,
            map_flags: 0,
            owner_id: BOOT_MAP_OWNER_ACPI,
        }; BOOT_MAP_MAX_RANGES as usize];
        let mut context = BootMapContext {
            plan_info: &mut plan as *mut BootMapPlanInfo as u64,
            ranges_pointer: ranges.as_mut_ptr() as u64,
            ranges_capacity: BOOT_MAP_MAX_RANGES - 1,
            ..BootMapContext::default()
        };
        let context_address = &mut context as *mut BootMapContext as u64;
        assert_eq!(
            unsafe { boot_map_plan_clear_outputs(context_address, 4) },
            BOOT_MAP_ERROR_CAPACITY
        );
        assert_eq!(plan.flags, 0xA5A5_5A5A);
        assert_eq!(ranges[0].base, 0x4000);

        context.ranges_capacity = BOOT_MAP_MAX_RANGES;
        context.ranges_pointer = &mut plan as *mut BootMapPlanInfo as u64;
        assert_eq!(
            unsafe { boot_map_plan_clear_outputs(context_address, 4) },
            BOOT_MAP_ERROR_CONTEXT
        );
        assert_eq!(plan.flags, 0xA5A5_5A5A);
        assert_eq!(
            unsafe { boot_map_plan_clear_outputs(context_address + 1, 4) },
            BOOT_MAP_ERROR_INPUT
        );
    }

    #[test]
    fn kernel_section_emission_rounds_and_checks_descriptor_and_wb_policy() {
        let _guard = TEST_BOOT_MAP_LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut memory_ranges = [MemoryRange {
            kind: EFI_LOADER_DATA_TYPE,
            flags: MEMORY_RANGE_FLAG_VALID,
            base: 0x1000,
            length: 0x5000,
            ..MemoryRange::default()
        }];
        let memory_map = MemoryMapInfo {
            flags: MEMORY_MAP_FLAG_VALID,
            descriptor_count: 1,
            stored_count: 1,
            ranges_pointer: memory_ranges.as_mut_ptr() as u64,
            ranges_capacity: 1,
            ..MemoryMapInfo::default()
        };
        let cache_policy = CachePolicyInfo {
            flags: CACHE_POLICY_FLAGS_REQUIRED,
            ..CachePolicyInfo::default()
        };
        let paging = PagingInfo {
            physical_address_bits: 48,
            virtual_address_bits: 48,
            ..PagingInfo::default()
        };
        let mut plan = BootMapPlanInfo::default();
        let mut output = [BootMapRange::default(); 2];
        let mut context = BootMapContext {
            memory_map_info: &memory_map as *const MemoryMapInfo as u64,
            cache_policy_info: &cache_policy as *const CachePolicyInfo as u64,
            target_paging_info: &paging as *const PagingInfo as u64,
            plan_info: &mut plan as *mut BootMapPlanInfo as u64,
            ranges_pointer: output.as_mut_ptr() as u64,
            ranges_capacity: output.len() as u32,
            ..BootMapContext::default()
        };
        let context_address = &mut context as *mut BootMapContext as u64;
        let map_flags = PAGING_MAP_FLAG_WRITE | PAGING_MAP_FLAG_NX;

        TEST_CACHE_WB_STATUS.store(0, core::sync::atomic::Ordering::Relaxed);
        assert_eq!(
            unsafe {
                boot_map_emit_kernel_section(
                    context_address,
                    0x2345,
                    0x4567,
                    map_flags,
                    BOOT_MAP_OWNER_KERNEL_TEXT,
                )
            },
            0
        );
        assert_eq!(plan.range_count, 1);
        assert_eq!(output[0].base, 0x2000);
        assert_eq!(output[0].length, 0x3000);
        assert_eq!(output[0].map_flags, map_flags);
        assert_eq!(output[0].owner_id, BOOT_MAP_OWNER_KERNEL_TEXT);

        TEST_CACHE_WB_STATUS.store(CACHE_POLICY_ERROR_NOT_WB, core::sync::atomic::Ordering::Relaxed);
        assert_eq!(
            unsafe {
                boot_map_emit_kernel_section(
                    context_address,
                    0x3000,
                    0x4000,
                    map_flags,
                    BOOT_MAP_OWNER_KERNEL_TEXT,
                )
            },
            BOOT_MAP_ERROR_CACHE
        );
        TEST_CACHE_WB_STATUS.store(0, core::sync::atomic::Ordering::Relaxed);

        let mut rejected_ranges = [MemoryRange {
            kind: EFI_MEMORY_MAPPED_IO,
            flags: MEMORY_RANGE_FLAG_VALID,
            base: 0x1000,
            length: 0x5000,
            ..MemoryRange::default()
        }];
        let rejected_map = MemoryMapInfo {
            flags: MEMORY_MAP_FLAG_VALID,
            descriptor_count: 1,
            stored_count: 1,
            ranges_pointer: rejected_ranges.as_mut_ptr() as u64,
            ranges_capacity: 1,
            ..MemoryMapInfo::default()
        };
        context.memory_map_info = &rejected_map as *const MemoryMapInfo as u64;
        assert_eq!(
            unsafe {
                boot_map_emit_kernel_section(
                    context_address,
                    0x3000,
                    0x4000,
                    map_flags,
                    BOOT_MAP_OWNER_KERNEL_TEXT,
                )
            },
            BOOT_MAP_ERROR_DESCRIPTOR
        );

        assert_eq!(
            unsafe {
                boot_map_emit_kernel_section(
                    context_address,
                    0x3000,
                    0x3000,
                    map_flags,
                    BOOT_MAP_OWNER_KERNEL_TEXT,
                )
            },
            BOOT_MAP_ERROR_KERNEL_LAYOUT
        );
        assert_eq!(
            unsafe {
                boot_map_emit_kernel_section(
                    context_address,
                    0x1000,
                    u64::MAX,
                    map_flags,
                    BOOT_MAP_OWNER_KERNEL_TEXT,
                )
            },
            BOOT_MAP_ERROR_OVERFLOW
        );
        assert_eq!(
            unsafe {
                boot_map_emit_kernel_section(
                    context_address + 1,
                    0x3000,
                    0x4000,
                    map_flags,
                    BOOT_MAP_OWNER_KERNEL_TEXT,
                )
            },
            BOOT_MAP_ERROR_INPUT
        );
    }

    #[test]
    fn wb_gate_requires_snapshot_flags_and_propagates_range_status() {
        let _guard = TEST_BOOT_MAP_LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut policy = CachePolicyInfo {
            flags: CACHE_POLICY_FLAGS_REQUIRED,
            ..CachePolicyInfo::default()
        };
        let address = &mut policy as *mut CachePolicyInfo as u64;

        assert_eq!(unsafe { boot_map_require_wb(0, 0x1000, 0x1000) }, CACHE_POLICY_ERROR_NOT_WB);
        assert_eq!(unsafe { boot_map_require_wb(address + 1, 0x1000, 0x1000) }, CACHE_POLICY_ERROR_NOT_WB);

        policy.flags = CACHE_POLICY_FLAG_VALID | CACHE_POLICY_FLAG_PAT0_WB;
        assert_eq!(unsafe { boot_map_require_wb(address, 0x1000, 0x1000) }, CACHE_POLICY_ERROR_NOT_WB);

        policy.flags = CACHE_POLICY_FLAGS_REQUIRED;
        TEST_CACHE_WB_STATUS.store(0, core::sync::atomic::Ordering::Relaxed);
        assert_eq!(unsafe { boot_map_require_wb(address, 0x1000, 0x1000) }, 0);
        TEST_CACHE_WB_STATUS.store(CACHE_POLICY_ERROR_NOT_WB, core::sync::atomic::Ordering::Relaxed);
        assert_eq!(unsafe { boot_map_require_wb(address, 0x2000, 0x1000) }, CACHE_POLICY_ERROR_NOT_WB);
        TEST_CACHE_WB_STATUS.store(0, core::sync::atomic::Ordering::Relaxed);
    }

    #[test]
    fn plan_builder_rejects_null_and_unaligned_context_without_dereferencing() {
        let _guard = TEST_BOOT_MAP_LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        assert_eq!(unsafe { boot_map_plan_build(0) }, BOOT_MAP_ERROR_INPUT);
        assert_eq!(unsafe { boot_map_plan_build(1) }, BOOT_MAP_ERROR_INPUT);
    }

    #[test]
    fn range_overlap_uses_half_open_intervals_and_reports_overflow() {
        assert_eq!(boot_map_ranges_overlap(0x1000, 0x1000, 0x2000, 0x1000), 0);
        assert_eq!(boot_map_ranges_overlap(0x1000, 0x2000, 0x2fff, 0x1000), 1);
        assert_eq!(boot_map_ranges_overlap(0x2000, 0x1000, 0x1000, 0x1000), 0);
        assert_eq!(boot_map_ranges_overlap(u64::MAX - 0xfff, 0x1000, 0, 1), 2);
        assert_eq!(boot_map_ranges_overlap(0, 1, u64::MAX - 0xfff, 0x1000), 2);
    }

    #[test]
    fn target_validation_enforces_page_ownership_and_cache_policy() {
        let normal = BootMapRange {
            base: 0x1000,
            length: 0x3000,
            map_flags: PAGING_MAP_FLAG_WRITE | PAGING_MAP_FLAG_NX,
            owner_id: 0x4B54_4558,
        };
        let normal_ptr = &normal as *const BootMapRange as u64;
        let allowed = unsafe {
            boot_map_target_validate(
                0x2000, normal.owner_id, normal.map_flags, normal_ptr,
            )
        };
        assert_eq!(allowed, 1);

        let wrong_owner = unsafe {
            boot_map_target_validate(0x2000, 0x4B52_4F44, normal.map_flags, normal_ptr)
        };
        let wrong_flags = unsafe {
            boot_map_target_validate(0x2000, normal.owner_id, PAGING_MAP_FLAG_WRITE, normal_ptr)
        };
        let user_range = BootMapRange {
            map_flags: normal.map_flags | (1 << 1),
            ..normal
        };
        let user_mapping = unsafe {
            boot_map_target_validate(
                0x2000,
                user_range.owner_id,
                user_range.map_flags,
                &user_range as *const BootMapRange as u64,
            )
        };
        let unaligned_page = unsafe {
            boot_map_target_validate(0x2001, normal.owner_id, normal.map_flags, normal_ptr)
        };
        let beyond_range = unsafe {
            boot_map_target_validate(0x4000, normal.owner_id, normal.map_flags, normal_ptr)
        };
        assert_eq!(wrong_owner, 0);
        assert_eq!(wrong_flags, 0);
        assert_eq!(user_mapping, 0);
        assert_eq!(unaligned_page, 0);
        assert_eq!(beyond_range, 0);
        assert_eq!(unsafe { boot_map_target_validate(0x2000, normal.owner_id, normal.map_flags, 0) }, 0);
        assert_eq!(unsafe { boot_map_target_validate(0x2000, normal.owner_id, normal.map_flags, normal_ptr + 1) }, 0);

        let framebuffer_flags = PAGING_MAP_FLAG_WRITE
            | PAGING_MAP_FLAG_NX
            | PAGING_MAP_FLAG_PWT;
        let framebuffer = BootMapRange {
            base: 0xE000_0000,
            length: 0x20_0000,
            map_flags: framebuffer_flags,
            owner_id: BOOT_MAP_OWNER_FRAMEBUFFER,
        };
        let framebuffer_ptr = &framebuffer as *const BootMapRange as u64;
        assert_eq!(
            unsafe {
                boot_map_target_validate(
                    0xE000_1000,
                    framebuffer.owner_id,
                    framebuffer.map_flags,
                    framebuffer_ptr,
                )
            },
            1
        );
        let bad_framebuffer = BootMapRange {
            map_flags: framebuffer_flags | PAGING_MAP_FLAG_PCD,
            ..framebuffer
        };
        assert_eq!(
            unsafe {
                boot_map_target_validate(
                    0xE000_1000,
                    bad_framebuffer.owner_id,
                    bad_framebuffer.map_flags,
                    &bad_framebuffer as *const BootMapRange as u64,
                )
            },
            0
        );

        let empty = BootMapRange { length: 0, ..normal };
        assert_eq!(
            unsafe {
                boot_map_target_validate(
                    0x2000,
                    empty.owner_id,
                    empty.map_flags,
                    &empty as *const BootMapRange as u64,
                )
            },
            0
        );
        let overflowing = BootMapRange {
            base: u64::MAX - PAGE_SIZE + 1,
            length: PAGE_SIZE,
            ..normal
        };
        assert_eq!(
            unsafe {
                boot_map_target_validate(
                    overflowing.base,
                    overflowing.owner_id,
                    overflowing.map_flags,
                    &overflowing as *const BootMapRange as u64,
                )
            },
            0
        );
    }

    #[test]
    fn lookup_requires_complete_inventory_and_tracks_overlapping_descriptors() {
        let _guard = TEST_BOOT_MAP_LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut ranges = [
            MemoryRange {
                kind: 2,
                flags: 0,
                base: 0x2000,
                length: 0x1000,
                ..MemoryRange::default()
            },
            MemoryRange {
                kind: 2,
                flags: MEMORY_RANGE_FLAG_VALID,
                base: 0x1000,
                length: u64::MAX - 0x0fff,
                ..MemoryRange::default()
            },
            MemoryRange {
                kind: 7,
                flags: MEMORY_RANGE_FLAG_VALID,
                base: 0x1000,
                length: 0x3000,
                ..MemoryRange::default()
            },
            MemoryRange {
                kind: 2,
                flags: MEMORY_RANGE_FLAG_VALID,
                base: 0x2000,
                length: 0x2000,
                ..MemoryRange::default()
            },
        ];
        let mut info = MemoryMapInfo {
            flags: MEMORY_MAP_FLAG_VALID,
            descriptor_count: ranges.len() as u32,
            stored_count: ranges.len() as u32,
            ranges_pointer: ranges.as_mut_ptr() as u64,
            ranges_capacity: ranges.len() as u32,
            ..MemoryMapInfo::default()
        };

        // SAFETY: info and its range array remain readable and stable for
        // the call; this test serializes access to the global diagnostic cells.
        let found = unsafe {
            boot_map_descriptor_find(
                &mut info as *mut MemoryMapInfo as u64,
                0x2000,
                0x1000,
                2,
            )
        };
        assert_eq!(found, &ranges[3] as *const MemoryRange as u64);

        // SAFETY: The test owns and serializes all diagnostic-cell accesses.
        unsafe {
            assert_eq!(
                read_diagnostic(core::ptr::addr_of!(TEST_BOOT_MAP_DIAG_REQUESTED_BASE)),
                0x2000
            );
            assert_eq!(
                read_diagnostic(core::ptr::addr_of!(TEST_BOOT_MAP_DIAG_REQUESTED_LENGTH)),
                0x1000
            );
            assert_eq!(
                read_diagnostic(core::ptr::addr_of!(TEST_BOOT_MAP_DIAG_REQUESTED_TYPE)),
                2
            );
            assert_eq!(
                read_diagnostic(core::ptr::addr_of!(TEST_BOOT_MAP_DIAG_OVERLAP_COUNT)),
                2
            );
            assert_eq!(
                read_diagnostic(core::ptr::addr_of!(TEST_BOOT_MAP_DIAG_TYPE)),
                2
            );
            assert_eq!(
                read_diagnostic(core::ptr::addr_of!(TEST_BOOT_MAP_DIAG_BASE)),
                0x2000
            );
            assert_eq!(
                read_diagnostic(core::ptr::addr_of!(TEST_BOOT_MAP_DIAG_LENGTH)),
                0x2000
            );
            assert_eq!(
                read_diagnostic(core::ptr::addr_of!(TEST_BOOT_MAP_DIAG_FLAGS)),
                MEMORY_RANGE_FLAG_VALID
            );
        }

        info.flags |= MEMORY_MAP_FLAG_PARTIAL;
        // SAFETY: The same stable fixtures and serialized diagnostics are used.
        let rejected = unsafe {
            boot_map_descriptor_find(
                &mut info as *mut MemoryMapInfo as u64,
                0x2000,
                0x1000,
                2,
            )
        };
        assert_eq!(rejected, 0);

        // SAFETY: The test owns and serializes all diagnostic-cell accesses.
        unsafe {
            assert_eq!(
                read_diagnostic(core::ptr::addr_of!(TEST_BOOT_MAP_DIAG_OVERLAP_COUNT)),
                0
            );
            assert_eq!(
                read_diagnostic(core::ptr::addr_of!(TEST_BOOT_MAP_DIAG_TYPE)),
                0
            );
            assert_eq!(
                read_diagnostic(core::ptr::addr_of!(TEST_BOOT_MAP_DIAG_REQUESTED_TYPE)),
                2
            );
        }

        // Invalid input returns before touching the diagnostic snapshot.
        // SAFETY: The address is valid, but the unaligned requested base is rejected
        // before the function reads the map header.
        let invalid = unsafe {
            boot_map_descriptor_find(
                &mut info as *mut MemoryMapInfo as u64,
                0x2001,
                0x1000,
                9,
            )
        };
        assert_eq!(invalid, 0);
        // SAFETY: The test owns and serializes the diagnostic-cell read.
        unsafe {
            assert_eq!(
                read_diagnostic(core::ptr::addr_of!(TEST_BOOT_MAP_DIAG_REQUESTED_TYPE)),
                2
            );
        }
    }
}
