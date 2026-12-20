//! UEFI descriptor membership checks for boot-continuity mappings.
//!
//! This is a leaf of kernel/mm/boot_map.asm: the planner still lives in
//! NASM, but descriptor lookup and its diagnostic ABI are implemented here.

use core::mem::size_of;

use crate::cache_policy::CachePolicyInfo;
use crate::memory_info::{
    MemoryMapInfo, MemoryRange, MEMORY_MAP_FLAG_VALID, MEMORY_MAP_MAX_RANGES,
    MEMORY_RANGE_FLAG_VALID,
};

const PAGE_SIZE: u64 = 4096;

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

#[no_mangle]
pub static mut boot_map_descriptor_diag_requested_base: u64 = 0;
#[no_mangle]
pub static mut boot_map_descriptor_diag_requested_length: u64 = 0;
#[no_mangle]
pub static mut boot_map_descriptor_diag_requested_type: u32 = 0;
#[no_mangle]
pub static mut boot_map_descriptor_diag_overlap_count: u32 = 0;
#[no_mangle]
pub static mut boot_map_descriptor_diag_type: u32 = 0;
#[no_mangle]
pub static mut boot_map_descriptor_diag_base: u64 = 0;
#[no_mangle]
pub static mut boot_map_descriptor_diag_length: u64 = 0;
#[no_mangle]
pub static mut boot_map_descriptor_diag_flags: u32 = 0;

fn reset_diagnostics(requested_base: u64, requested_length: u64, requested_type: u32) {
    // SAFETY: The exported ABI requires callers to serialize lookups. The
    // diagnostic cells are aligned writable globals shared with the NASM caller.
    unsafe {
        core::ptr::addr_of_mut!(boot_map_descriptor_diag_requested_base)
            .write_volatile(requested_base);
        core::ptr::addr_of_mut!(boot_map_descriptor_diag_requested_length)
            .write_volatile(requested_length);
        core::ptr::addr_of_mut!(boot_map_descriptor_diag_requested_type)
            .write_volatile(requested_type);
        core::ptr::addr_of_mut!(boot_map_descriptor_diag_overlap_count).write_volatile(0);
        core::ptr::addr_of_mut!(boot_map_descriptor_diag_type).write_volatile(0);
        core::ptr::addr_of_mut!(boot_map_descriptor_diag_base).write_volatile(0);
        core::ptr::addr_of_mut!(boot_map_descriptor_diag_length).write_volatile(0);
        core::ptr::addr_of_mut!(boot_map_descriptor_diag_flags).write_volatile(0);
    }
}

fn record_overlap(range: MemoryRange, count: u32) {
    // SAFETY: The exported ABI requires callers to serialize lookups. These
    // diagnostic cells are aligned writable globals shared with the NASM caller.
    unsafe {
        core::ptr::addr_of_mut!(boot_map_descriptor_diag_overlap_count).write_volatile(count);
        core::ptr::addr_of_mut!(boot_map_descriptor_diag_type).write_volatile(range.kind);
        core::ptr::addr_of_mut!(boot_map_descriptor_diag_base).write_volatile(range.base);
        core::ptr::addr_of_mut!(boot_map_descriptor_diag_length).write_volatile(range.length);
        core::ptr::addr_of_mut!(boot_map_descriptor_diag_flags).write_volatile(range.flags);
    }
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
#[derive(Clone, Copy, Default)]
struct BootMapRange {
    base: u64,
    length: u64,
    map_flags: u32,
    owner_id: u32,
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
/// The framebuffer is the only accepted UC mapping and must use exactly
/// WRITE|NX|PWT|PCD. Other boot-continuity ranges use PAT index zero and may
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
            | PAGING_MAP_FLAG_PWT
            | PAGING_MAP_FLAG_PCD;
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

    #[test]
    fn wb_gate_requires_snapshot_flags_and_propagates_range_status() {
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
    fn range_overlap_uses_half_open_intervals_and_reports_overflow() {
        assert_eq!(boot_map_ranges_overlap(0x1000, 0x1000, 0x2000, 0x1000), 0);
        assert_eq!(boot_map_ranges_overlap(0x1000, 0x2000, 0x2fff, 0x1000), 1);
        assert_eq!(boot_map_ranges_overlap(0x2000, 0, 0x1000, 0x3000), 0);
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
        let user_mapping = unsafe {
            boot_map_target_validate(
                0x2000, normal.owner_id, normal.map_flags | (1 << 1), normal_ptr,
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
            | PAGING_MAP_FLAG_PWT
            | PAGING_MAP_FLAG_PCD;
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
        assert_eq!(
            unsafe {
                boot_map_target_validate(
                    0xE000_1000,
                    framebuffer.owner_id,
                    framebuffer_flags & !PAGING_MAP_FLAG_PCD,
                    framebuffer_ptr,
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
                read_diagnostic(core::ptr::addr_of!(boot_map_descriptor_diag_requested_base)),
                0x2000
            );
            assert_eq!(
                read_diagnostic(core::ptr::addr_of!(boot_map_descriptor_diag_requested_length)),
                0x1000
            );
            assert_eq!(
                read_diagnostic(core::ptr::addr_of!(boot_map_descriptor_diag_requested_type)),
                2
            );
            assert_eq!(
                read_diagnostic(core::ptr::addr_of!(boot_map_descriptor_diag_overlap_count)),
                2
            );
            assert_eq!(
                read_diagnostic(core::ptr::addr_of!(boot_map_descriptor_diag_type)),
                2
            );
            assert_eq!(
                read_diagnostic(core::ptr::addr_of!(boot_map_descriptor_diag_base)),
                0x2000
            );
            assert_eq!(
                read_diagnostic(core::ptr::addr_of!(boot_map_descriptor_diag_length)),
                0x2000
            );
            assert_eq!(
                read_diagnostic(core::ptr::addr_of!(boot_map_descriptor_diag_flags)),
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
                read_diagnostic(core::ptr::addr_of!(boot_map_descriptor_diag_overlap_count)),
                0
            );
            assert_eq!(
                read_diagnostic(core::ptr::addr_of!(boot_map_descriptor_diag_type)),
                0
            );
            assert_eq!(
                read_diagnostic(core::ptr::addr_of!(boot_map_descriptor_diag_requested_type)),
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
                read_diagnostic(core::ptr::addr_of!(boot_map_descriptor_diag_requested_type)),
                2
            );
        }
    }
}
