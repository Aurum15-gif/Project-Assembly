//! UEFI descriptor membership checks for boot-continuity mappings.
//!
//! This is a leaf of kernel/mm/boot_map.asm: the planner still lives in
//! NASM, but descriptor lookup and its diagnostic ABI are implemented here.

use core::mem::size_of;

use crate::memory_info::{
    MemoryMapInfo, MemoryRange, MEMORY_MAP_FLAG_VALID, MEMORY_MAP_MAX_RANGES,
    MEMORY_RANGE_FLAG_VALID,
};

const PAGE_SIZE: u64 = 4096;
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
