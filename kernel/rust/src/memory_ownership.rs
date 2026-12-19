//! Shared fail-closed checks that a physical MMIO window is exclusively owned
//! according to a complete UEFI memory inventory (used by the ECAM and Local
//! APIC ownership preflights).

use crate::memory_info::*;
use core::mem::size_of;

/// Half-open byte interval `[start, end)` in the kernel's address space.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Extent {
    pub start: usize,
    pub end: usize,
}

impl Extent {
    pub fn new(start: usize, bytes: usize) -> Option<Self> {
        Some(Self { start, end: start.checked_add(bytes)? })
    }

    pub fn disjoint(self, other: Self) -> bool {
        self.start >= other.end || other.start >= self.end
    }
}

/// The extent of a fixed-size record, if the pointer is non-null, 8-byte
/// aligned and the record does not wrap the address space.
pub fn aligned_record<T>(pointer: *const T) -> Option<Extent> {
    let address = pointer as usize;
    if address == 0 || address % 8 != 0 {
        return None;
    }
    Extent::new(address, size_of::<T>())
}

/// The stored range count of a complete memory map whose counters agree and
/// fit both the fixed limit and the caller's capacity, with all five boot
/// reservations present.
pub fn complete_memory_map(map: &MemoryMapInfo) -> Option<u32> {
    let count = map.descriptor_count;
    let complete = map.flags == MEMORY_MAP_FLAG_VALID
        && count != 0
        && count == map.valid_count
        && count == map.stored_count
        && map.rejected_count == 0
        && map.truncated_count == 0
        && map.reserved0 == 0
        && count <= MEMORY_MAP_MAX_RANGES
        && count <= map.ranges_capacity
        && map.ranges_capacity <= MEMORY_MAP_MAX_RANGES
        && map.reservations_capacity == MEMORY_MAP_MAX_RESERVATIONS
        && map.reservation_count == MEMORY_MAP_MAX_RESERVATIONS;
    complete.then_some(count)
}

/// The range and reservation arrays of a complete memory map, provided both
/// are non-null, 8-byte aligned, non-wrapping and do not alias each other
/// or any of `controls` (the fixed control records the caller holds).
///
/// # Safety
/// The arrays named by a complete map must be readable at their stated
/// lengths for the returned lifetime.
pub unsafe fn inventory_arrays<'a>(
    map: &'a MemoryMapInfo,
    controls: &[Extent],
) -> Option<(&'a [MemoryRange], &'a [MemoryReservation])> {
    let count = complete_memory_map(map)? as usize;
    let ranges_address = usize::try_from(map.ranges_pointer).ok()?;
    let reservations_address = usize::try_from(map.reservations_pointer).ok()?;
    if ranges_address == 0 || ranges_address % 8 != 0 {
        return None;
    }
    if reservations_address == 0 || reservations_address % 8 != 0 {
        return None;
    }
    let reservation_count = MEMORY_MAP_MAX_RESERVATIONS as usize;
    let ranges = Extent::new(ranges_address, count * size_of::<MemoryRange>())?;
    let reservations = Extent::new(reservations_address, reservation_count * size_of::<MemoryReservation>())?;
    if !ranges.disjoint(reservations) {
        return None;
    }
    if controls.iter().any(|&control| !ranges.disjoint(control) || !reservations.disjoint(control)) {
        return None;
    }
    // SAFETY: both arrays are non-null, aligned and non-wrapping, and the
    // caller guarantees they are readable at these lengths.
    unsafe {
        Some((
            core::slice::from_raw_parts(ranges_address as *const MemoryRange, count),
            core::slice::from_raw_parts(reservations_address as *const MemoryReservation, reservation_count),
        ))
    }
}

/// How many descriptors intersect `[base, end)`, or `None` if any stored
/// descriptor is malformed or an intersecting one is not a reserved,
/// map-ineligible EFI_MEMORY_MAPPED_IO descriptor that contains the whole
/// window with UC as its only cacheability attribute. Counting stops (and
/// `None` is returned) at a second intersecting descriptor.
pub fn mmio_owner_count(ranges: &[MemoryRange], base: u64, end: u64) -> Option<u32> {
    let mut owners = 0u32;
    for range in ranges {
        if range.flags & MEMORY_RANGE_FLAG_VALID == 0 || range.flags & !MEMORY_RANGE_KNOWN_FLAGS != 0 {
            return None;
        }
        if range.kind > EFI_UNACCEPTED_MEMORY {
            return None;
        }
        if range.length == 0 || range.base & 0xFFF != 0 || range.length & 0xFFF != 0 {
            return None;
        }
        let range_end = range.base.checked_add(range.length)?;
        if range.base >= end || range_end <= base {
            continue;
        }
        let flags = range.flags;
        let classified = range.kind == EFI_MEMORY_MAPPED_IO
            && flags & MEMORY_RANGE_FLAG_MMIO != 0
            && flags & MEMORY_RANGE_FLAG_RESERVED != 0
            && flags & MEMORY_RANGE_FLAG_CONVENTIONAL == 0
            && flags & MEMORY_RANGE_FLAG_MAP_INELIGIBLE != 0
            && flags
                & (MEMORY_RANGE_FLAG_UNUSABLE
                    | MEMORY_RANGE_FLAG_ACPI
                    | MEMORY_RANGE_FLAG_PERSISTENT
                    | MEMORY_RANGE_FLAG_UNACCEPTED)
                == 0;
        let contains = range.base <= base && range_end >= end;
        let uc_only = range.attributes & EFI_MEMORY_CACHE_TYPES == EFI_MEMORY_UC;
        if !classified || !contains || !uc_only {
            return None;
        }
        owners += 1;
        if owners > 1 {
            return None;
        }
    }
    Some(owners)
}

/// All five boot reservations (kernel, boot info, memory map, framebuffer,
/// AP trampoline, in that kind order) must be valid, nonempty, non-wrapping
/// and disjoint from `[base, end)`.
pub fn reservations_clear(reservations: &[MemoryReservation], base: u64, end: u64) -> bool {
    reservations.iter().zip(1u32..).all(|(reservation, kind)| {
        if reservation.flags != MEMORY_RESERVATION_FLAG_VALID || reservation.kind != kind {
            return false;
        }
        if reservation.base == 0 || reservation.length == 0 {
            return false;
        }
        match reservation.base.checked_add(reservation.length) {
            Some(reservation_end) => reservation.base >= end || reservation_end <= base,
            None => false,
        }
    })
}
