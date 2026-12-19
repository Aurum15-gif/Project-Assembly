//! Fail-closed ownership check for one ECAM physical aperture.
//!
//! Replaces kernel/bus/pcie_ecam_ownership.asm (M639). Both inventories
//! must be complete. Nothing is mapped, reserved or dereferenced in ECAM;
//! no page table or PCI state is touched.

use crate::mcfg_info::{
    McfgInfo, MCFG_FLAG_HAS_ALLOCATIONS, MCFG_FLAG_TABLE_VALID, MCFG_MAX_ALLOCATIONS,
};
use crate::memory_info::*;
use core::mem::size_of;

/// Half-open byte interval `[start, end)` in the kernel's address space.
#[derive(Clone, Copy)]
struct Extent {
    start: usize,
    end: usize,
}

impl Extent {
    fn new(start: usize, bytes: usize) -> Option<Self> {
        Some(Self { start, end: start.checked_add(bytes)? })
    }

    fn disjoint(self, other: Self) -> bool {
        self.start >= other.end || other.start >= self.end
    }
}

fn aligned_record<T>(pointer: *const T) -> Option<Extent> {
    let address = pointer as usize;
    if address == 0 || address % 8 != 0 {
        return None;
    }
    Extent::new(address, size_of::<T>())
}

/// The ECAM window `[base, end)` of allocation `index` of a complete MCFG
/// inventory, or `None` if the inventory or the record is not usable.
fn complete_mcfg_window(mcfg: &McfgInfo, index: u32) -> Option<(u64, u64)> {
    if mcfg.flags != MCFG_FLAG_TABLE_VALID | MCFG_FLAG_HAS_ALLOCATIONS {
        return None;
    }
    let count = mcfg.entry_count;
    if count == 0 || count as usize > MCFG_MAX_ALLOCATIONS {
        return None;
    }
    if count != mcfg.source_count || mcfg.rejected_count != 0 || index >= count {
        return None;
    }
    let allocation = mcfg.allocations.get(index as usize)?;
    let base = allocation.base_address;
    if base == 0 || base & 0xF_FFFF != 0 {
        return None;
    }
    if allocation.start_bus > allocation.end_bus || allocation.reserved != 0 {
        return None;
    }
    let length = (u64::from(allocation.end_bus - allocation.start_bus) + 1) << 20;
    Some((base, base.checked_add(length)?))
}

/// Whether the inventory counters describe a complete map whose stored
/// range count fits both the fixed limit and the caller's capacity.
fn complete_memory_map(map: &MemoryMapInfo) -> Option<u32> {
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

/// Exactly one stored descriptor may intersect `[base, end)`: a single
/// valid EFI_MEMORY_MAPPED_IO descriptor that contains the whole window,
/// is classified as reserved, map-ineligible MMIO and carries the UC
/// cacheability attribute alone. Every descriptor must also be well formed.
fn single_mmio_owner(ranges: &[MemoryRange], base: u64, end: u64) -> bool {
    let mut owners = 0u32;
    for range in ranges {
        if range.flags & MEMORY_RANGE_FLAG_VALID == 0 || range.flags & !MEMORY_RANGE_KNOWN_FLAGS != 0 {
            return false;
        }
        if range.kind > EFI_UNACCEPTED_MEMORY {
            return false;
        }
        if range.length == 0 || range.base & 0xFFF != 0 || range.length & 0xFFF != 0 {
            return false;
        }
        let Some(range_end) = range.base.checked_add(range.length) else { return false };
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
            return false;
        }
        owners += 1;
        if owners > 1 {
            return false;
        }
    }
    owners == 1
}

/// All five boot reservations (kernel, boot info, memory map, framebuffer,
/// AP trampoline, in that kind order) must be valid, nonempty, non-wrapping
/// and disjoint from `[base, end)`.
fn reservations_clear(reservations: &[MemoryReservation], base: u64, end: u64) -> bool {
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

/// The ownership check behind the kernel ABI.
///
/// # Safety
/// Each non-null, 8-byte-aligned, non-wrapping record pointer (including
/// the array pointers inside a complete memory map) must reference readable
/// memory of its type and stated length.
pub unsafe fn validate_resource_ownership(
    mcfg: *const McfgInfo,
    map: *const MemoryMapInfo,
    index: u32,
) -> bool {
    let (Some(mcfg_extent), Some(map_extent)) = (aligned_record(mcfg), aligned_record(map)) else {
        return false;
    };
    if !mcfg_extent.disjoint(map_extent) {
        return false;
    }
    // SAFETY: both records are non-null, aligned, non-wrapping and readable
    // per the caller's contract.
    let (mcfg, map) = unsafe { (&*mcfg, &*map) };

    let Some((base, end)) = complete_mcfg_window(mcfg, index) else { return false };
    let Some(count) = complete_memory_map(map) else { return false };

    let ranges_pointer = map.ranges_pointer as usize as *const MemoryRange;
    let reservations_pointer = map.reservations_pointer as usize as *const MemoryReservation;
    let ranges_address = ranges_pointer as usize;
    let reservations_address = reservations_pointer as usize;
    if ranges_address == 0 || ranges_address % 8 != 0 {
        return false;
    }
    if reservations_address == 0 || reservations_address % 8 != 0 {
        return false;
    }
    let reservation_bytes = MEMORY_MAP_MAX_RESERVATIONS as usize * size_of::<MemoryReservation>();
    let (Some(ranges_extent), Some(reservations_extent)) = (
        Extent::new(ranges_address, count as usize * size_of::<MemoryRange>()),
        Extent::new(reservations_address, reservation_bytes),
    ) else {
        return false;
    };
    // The two ledgers and the two control records must not alias each other.
    if !ranges_extent.disjoint(reservations_extent)
        || !ranges_extent.disjoint(mcfg_extent)
        || !ranges_extent.disjoint(map_extent)
        || !reservations_extent.disjoint(mcfg_extent)
        || !reservations_extent.disjoint(map_extent)
    {
        return false;
    }
    // SAFETY: both arrays are non-null, aligned and non-wrapping, and the
    // caller guarantees the memory map's arrays are readable at these lengths.
    let (ranges, reservations) = unsafe {
        (
            core::slice::from_raw_parts(ranges_pointer, count as usize),
            core::slice::from_raw_parts(reservations_pointer, MEMORY_MAP_MAX_RESERVATIONS as usize),
        )
    };
    single_mmio_owner(ranges, base, end) && reservations_clear(reservations, base, end)
}

/// Kernel ABI (unchanged from the NASM routine):
/// RDI = validated `MCFG_INFO*`, RSI = complete `MEMORY_MAP_INFO*` from
/// `memory_map_inventory`, EDX = zero-based MCFG allocation index;
/// returns RAX = 1 only when exactly one EFI_MEMORY_MAPPED_IO descriptor
/// wholly owns the aperture, no other descriptor aliases it and no boot
/// reservation intersects it; otherwise 0.
///
/// # Safety
/// See [`validate_resource_ownership`].
#[no_mangle]
pub unsafe extern "sysv64" fn pcie_ecam_validate_resource_ownership(
    mcfg: *const McfgInfo,
    map: *const MemoryMapInfo,
    index: u32,
) -> u64 {
    // SAFETY: forwarded caller contract.
    u64::from(unsafe { validate_resource_ownership(mcfg, map, index) })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mcfg_info::{McfgAllocation, MCFG_FLAG_PARTIAL};

    const ECAM: u64 = 0xE000_0000;
    const OWNER_FLAGS: u32 = MEMORY_RANGE_FLAG_VALID
        | MEMORY_RANGE_FLAG_RESERVED
        | MEMORY_RANGE_FLAG_MMIO
        | MEMORY_RANGE_FLAG_MAP_INELIGIBLE;

    struct Fixture {
        mcfg: McfgInfo,
        map: MemoryMapInfo,
        ranges: Vec<MemoryRange>,
        reservations: [MemoryReservation; 5],
    }

    impl Fixture {
        fn new() -> Self {
            let mut mcfg = McfgInfo {
                flags: MCFG_FLAG_TABLE_VALID | MCFG_FLAG_HAS_ALLOCATIONS,
                entry_count: 1,
                source_count: 1,
                ..McfgInfo::default()
            };
            mcfg.allocations[0] = McfgAllocation {
                base_address: ECAM, segment_group: 0, start_bus: 0, end_bus: 0xFF, reserved: 0,
            };
            let ranges = vec![
                MemoryRange { kind: 7, flags: MEMORY_RANGE_FLAG_VALID | MEMORY_RANGE_FLAG_CONVENTIONAL,
                              base: 0x10_0000, length: 0x7FF0_0000, attributes: EFI_MEMORY_WB },
                MemoryRange { kind: EFI_MEMORY_MAPPED_IO, flags: OWNER_FLAGS,
                              base: ECAM, length: 0x1000_0000, attributes: EFI_MEMORY_UC | (1 << 63) },
            ];
            let mut reservations = [MemoryReservation::default(); 5];
            for (i, r) in reservations.iter_mut().enumerate() {
                *r = MemoryReservation { kind: i as u32 + 1, flags: MEMORY_RESERVATION_FLAG_VALID,
                                         base: 0x20_0000 + (i as u64) * 0x10_0000, length: 0x1000 };
            }
            Self { mcfg, map: MemoryMapInfo::default(), ranges, reservations }
        }

        fn check(&mut self) -> bool {
            let count = self.ranges.len() as u32;
            self.map = MemoryMapInfo {
                flags: MEMORY_MAP_FLAG_VALID,
                descriptor_count: count, valid_count: count, stored_count: count,
                ranges_capacity: 512, reservation_count: 5, reservations_capacity: 5,
                ranges_pointer: self.ranges.as_ptr() as u64,
                reservations_pointer: self.reservations.as_ptr() as u64,
                ..MemoryMapInfo::default()
            };
            self.check_map()
        }

        fn check_map(&self) -> bool {
            // SAFETY: every pointer references live fixture memory.
            unsafe { validate_resource_ownership(&self.mcfg, &self.map, 0) }
        }
    }

    #[test]
    fn single_uc_mmio_owner_is_accepted() {
        assert!(Fixture::new().check());
    }

    #[test]
    fn incomplete_mcfg_or_bad_index_is_rejected() {
        let mut f = Fixture::new();
        f.mcfg.flags |= MCFG_FLAG_PARTIAL;
        assert!(!f.check());
        let mut f = Fixture::new();
        f.mcfg.source_count = 2;
        assert!(!f.check());
        let f = Fixture::new();
        // SAFETY: live fixture memory.
        assert!(!unsafe { validate_resource_ownership(&f.mcfg, &f.map, 1) });
    }

    #[test]
    fn incomplete_memory_map_is_rejected() {
        let mut f = Fixture::new();
        assert!(f.check());
        let mutations: [fn(&mut MemoryMapInfo); 12] = [
            |m: &mut MemoryMapInfo| m.flags |= 1 << 1,
            |m: &mut MemoryMapInfo| m.valid_count += 1,
            |m: &mut MemoryMapInfo| m.rejected_count = 1,
            |m: &mut MemoryMapInfo| m.truncated_count = 1,
            |m: &mut MemoryMapInfo| m.reserved0 = 1,
            |m: &mut MemoryMapInfo| m.ranges_capacity = 1,
            |m: &mut MemoryMapInfo| m.ranges_capacity = 513,
            |m: &mut MemoryMapInfo| m.reservation_count = 4,
            |m: &mut MemoryMapInfo| m.ranges_pointer = 0,
            |m: &mut MemoryMapInfo| m.ranges_pointer += 4,
            |m: &mut MemoryMapInfo| m.reservations_pointer = 0,
            |m: &mut MemoryMapInfo| m.reservations_pointer = m.ranges_pointer,
        ];
        for mutate in mutations {
            let saved = f.map;
            mutate(&mut f.map);
            assert!(!f.check_map());
            f.map = saved;
        }
    }

    #[test]
    fn owner_must_be_uc_only_reserved_mmio_containing_the_window() {
        type Mutation = fn(&mut MemoryRange);
        let mutations: [Mutation; 8] = [
            |r| r.kind = 0,
            |r| r.flags &= !MEMORY_RANGE_FLAG_MMIO,
            |r| r.flags &= !MEMORY_RANGE_FLAG_MAP_INELIGIBLE,
            |r| r.flags |= MEMORY_RANGE_FLAG_ACPI,
            |r| r.attributes |= EFI_MEMORY_WB,
            |r| r.attributes = 0,
            |r| r.base += 0x10_0000,
            |r| r.length -= 0x1000,
        ];
        for mutate in mutations {
            let mut f = Fixture::new();
            mutate(&mut f.ranges[1]);
            assert!(!f.check());
        }
    }

    #[test]
    fn second_intersecting_descriptor_or_malformed_descriptor_is_rejected() {
        let mut f = Fixture::new();
        f.ranges.push(f.ranges[1]);
        assert!(!f.check());
        let mut f = Fixture::new();
        f.ranges[0].flags |= 1 << 10;
        assert!(!f.check());
        let mut f = Fixture::new();
        f.ranges[0].base |= 0x800;
        assert!(!f.check());
        let mut f = Fixture::new();
        f.ranges[0].kind = 16;
        assert!(!f.check());
    }

    #[test]
    fn reservations_must_be_complete_ordered_and_clear() {
        let mut f = Fixture::new();
        f.reservations.swap(0, 1);
        assert!(!f.check());
        let mut f = Fixture::new();
        f.reservations[3] = MemoryReservation { base: ECAM + 0x1000, ..f.reservations[3] };
        assert!(!f.check());
        let mut f = Fixture::new();
        f.reservations[4].length = 0;
        assert!(!f.check());
        let mut f = Fixture::new();
        f.reservations[2].flags = 0;
        assert!(!f.check());
    }

    #[test]
    fn aliasing_control_records_are_rejected() {
        let f = Fixture::new();
        // SAFETY: null and misaligned pointers are rejected before any read.
        unsafe {
            assert!(!validate_resource_ownership(core::ptr::null(), &f.map, 0));
            assert!(!validate_resource_ownership(&f.mcfg, 4 as *const MemoryMapInfo, 0));
            assert!(!validate_resource_ownership(&f.mcfg, (&f.mcfg as *const McfgInfo).cast(), 0));
        }
    }
}
