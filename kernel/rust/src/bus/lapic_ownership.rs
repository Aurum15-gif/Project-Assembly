//! Fail-closed BSP Local APIC MMIO ownership preflight and mapping-target
//! callback.
//!
//! Replaces kernel/bus/lapic_ownership.asm (M640). Metadata only: no registry
//! claim, mapping, APIC register access or APIC mode change.

use crate::address_space::{MappingOwnerContext, ADDRESS_SPACE_MAPPING_OWNER_CONTEXT_VALID};
use crate::madt_info::*;
use crate::memory_info::MemoryMapInfo;
use crate::memory_ownership::{aligned_record, inventory_arrays, mmio_owner_count, reservations_clear};
use crate::paging_flags::*;

const PAGE: u64 = 4096;
/// Stable "LAPI" lifecycle owner ID of the LAPIC register page.
pub const LAPIC_OWNER_ID: u32 = 0x4C41_5049;
/// The only mapping flags accepted for the LAPIC page: RW, NX, PAT index 3 (UC).
pub const LAPIC_MAP_FLAGS: u32 =
    PAGING_MAP_FLAG_WRITE | PAGING_MAP_FLAG_NX | PAGING_MAP_FLAG_PWT | PAGING_MAP_FLAG_PCD;

/// The page-aligned LAPIC register page `[base, base + 4096)` of a complete,
/// recognized MADT summary.
fn madt_lapic_page(madt: &MadtInfo) -> Option<(u64, u64)> {
    let flags = madt.flags;
    if flags & MADT_FLAG_VALID == 0 || flags & MADT_FLAG_TRUNCATED != 0 || flags & !MADT_KNOWN_FLAGS != 0 {
        return None;
    }
    if madt.reserved != 0 {
        return None;
    }
    if madt.entry_count == 0 || madt.entry_count > MADT_MAX_ENTRIES {
        return None;
    }
    if madt.processor_count == 0 || madt.processor_count > MADT_MAX_PROCESSORS {
        return None;
    }
    let base = madt.local_apic_address;
    if base == 0 || base & (PAGE - 1) != 0 {
        return None;
    }
    Some((base, base.checked_add(PAGE)?))
}

/// Whether the LAPIC page named by a complete MADT is owned by at most one
/// UC EFI_MEMORY_MAPPED_IO descriptor (firmware such as OVMF commonly omits
/// the page from the map, which is accepted) and no boot reservation
/// aliases it. Both inventories must be complete and every record and array
/// distinct, as in the ECAM ownership check.
///
/// # Safety
/// Each non-null, 8-byte-aligned, non-wrapping record pointer (including
/// the array pointers inside a complete memory map) must reference readable
/// memory of its type and stated length.
pub unsafe fn validate_resource_ownership(madt: *const MadtInfo, map: *const MemoryMapInfo) -> bool {
    let (Some(madt_extent), Some(map_extent)) = (aligned_record(madt), aligned_record(map)) else {
        return false;
    };
    if !madt_extent.disjoint(map_extent) {
        return false;
    }
    // SAFETY: both records are non-null, aligned, non-wrapping and readable
    // per the caller's contract.
    let (madt, map) = unsafe { (&*madt, &*map) };
    let Some((base, end)) = madt_lapic_page(madt) else { return false };
    // SAFETY: forwarded caller contract for the map's arrays.
    let Some((ranges, reservations)) = (unsafe { inventory_arrays(map, &[madt_extent, map_extent]) }) else {
        return false;
    };
    matches!(mmio_owner_count(ranges, base, end), Some(0 | 1)) && reservations_clear(reservations, base, end)
}

/// Kernel ABI (unchanged): RDI = `MADT_INFO*`, RSI = `MEMORY_MAP_INFO*`;
/// returns RAX = 1 when the LAPIC page is exclusively owned, otherwise 0.
///
/// # Safety
/// See [`validate_resource_ownership`].
#[no_mangle]
pub unsafe extern "sysv64" fn lapic_validate_resource_ownership(
    madt: *const MadtInfo,
    map: *const MemoryMapInfo,
) -> u64 {
    // SAFETY: forwarded caller contract.
    u64::from(unsafe { validate_resource_ownership(madt, map) })
}

/// Whether the planner may map `physical` for `owner` with `flags`: it must
/// be exactly the claimed LAPIC page, owned by "LAPI", requested RW/NX/UC,
/// with a valid owner context. The generic commit policy separately checks
/// the live MMIO handle and effective UC cache policy before publishing.
pub fn mapping_target_valid(
    physical: u64,
    owner: u32,
    flags: u32,
    context: Option<&MappingOwnerContext>,
) -> bool {
    if physical & (PAGE - 1) != 0 || owner != LAPIC_OWNER_ID || flags != LAPIC_MAP_FLAGS {
        return false;
    }
    let Some(context) = context else { return false };
    context.flags == ADDRESS_SPACE_MAPPING_OWNER_CONTEXT_VALID
        && context.reserved == 0
        && context.lapic_physical_base != 0
        && physical == context.lapic_physical_base
}

/// Planner target callback ABI (unchanged): RDI = physical page,
/// ESI = owner ID, EDX = complete map flags,
/// RCX = `ADDRESS_SPACE_MAPPING_OWNER_CONTEXT*`; returns RAX = 1 to allow.
///
/// # Safety
/// A non-null, 8-byte-aligned `context` must point to a readable record.
#[no_mangle]
pub unsafe extern "sysv64" fn lapic_mapping_target_validate(
    physical: u64,
    owner: u32,
    flags: u32,
    context: *const MappingOwnerContext,
) -> u64 {
    let address = context as usize;
    let context = if address == 0 || address % 8 != 0 {
        None
    } else {
        // SAFETY: non-null and aligned; the caller guarantees it is readable.
        Some(unsafe { &*context })
    };
    u64::from(mapping_target_valid(physical, owner, flags, context))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory_info::*;

    const LAPIC: u64 = 0xFEE0_0000;

    struct Fixture {
        madt: MadtInfo,
        map: MemoryMapInfo,
        ranges: Vec<MemoryRange>,
        reservations: [MemoryReservation; 5],
    }

    impl Fixture {
        fn new() -> Self {
            let madt = MadtInfo {
                flags: MADT_FLAG_VALID | MADT_FLAG_PCAT_COMPAT,
                entry_count: 6,
                processor_count: 4,
                local_apic_address: LAPIC,
                ..MadtInfo::default()
            };
            let ranges = vec![MemoryRange {
                kind: 7,
                flags: MEMORY_RANGE_FLAG_VALID | MEMORY_RANGE_FLAG_CONVENTIONAL,
                base: 0x10_0000,
                length: 0x7FF0_0000,
                attributes: EFI_MEMORY_WB,
            }];
            let mut reservations = [MemoryReservation::default(); 5];
            for (i, r) in reservations.iter_mut().enumerate() {
                *r = MemoryReservation {
                    kind: i as u32 + 1,
                    flags: MEMORY_RESERVATION_FLAG_VALID,
                    base: 0x20_0000 + (i as u64) * 0x10_0000,
                    length: 0x1000,
                };
            }
            Self { madt, map: MemoryMapInfo::default(), ranges, reservations }
        }

        fn mmio_owner(base: u64, length: u64) -> MemoryRange {
            MemoryRange {
                kind: EFI_MEMORY_MAPPED_IO,
                flags: MEMORY_RANGE_FLAG_VALID
                    | MEMORY_RANGE_FLAG_RESERVED
                    | MEMORY_RANGE_FLAG_MMIO
                    | MEMORY_RANGE_FLAG_MAP_INELIGIBLE,
                base,
                length,
                attributes: EFI_MEMORY_UC,
            }
        }

        fn check(&mut self) -> bool {
            let count = self.ranges.len() as u32;
            self.map = MemoryMapInfo {
                flags: MEMORY_MAP_FLAG_VALID,
                descriptor_count: count,
                valid_count: count,
                stored_count: count,
                ranges_capacity: 512,
                reservation_count: 5,
                reservations_capacity: 5,
                ranges_pointer: self.ranges.as_ptr() as u64,
                reservations_pointer: self.reservations.as_ptr() as u64,
                ..MemoryMapInfo::default()
            };
            // SAFETY: every pointer references live fixture memory.
            unsafe { validate_resource_ownership(&self.madt, &self.map) }
        }
    }

    #[test]
    fn unlisted_lapic_page_is_accepted() {
        assert!(Fixture::new().check());
    }

    #[test]
    fn one_containing_uc_mmio_owner_is_accepted_but_not_two() {
        let mut f = Fixture::new();
        f.ranges.push(Fixture::mmio_owner(0xFEC0_0000, 0x40_0000));
        assert!(f.check());
        f.ranges.push(Fixture::mmio_owner(LAPIC, 0x1000));
        assert!(!f.check());
    }

    #[test]
    fn ram_or_ambiguous_owner_is_rejected() {
        let mut f = Fixture::new();
        f.ranges.push(MemoryRange { kind: 7, flags: MEMORY_RANGE_FLAG_VALID | MEMORY_RANGE_FLAG_CONVENTIONAL,
                                    base: LAPIC, length: 0x1000, attributes: EFI_MEMORY_WB });
        assert!(!f.check());
        let mut f = Fixture::new();
        let mut owner = Fixture::mmio_owner(LAPIC, 0x1000);
        owner.attributes |= EFI_MEMORY_WC;
        f.ranges.push(owner);
        assert!(!f.check());
        let mut f = Fixture::new();
        f.ranges.push(Fixture::mmio_owner(LAPIC + 0x1000, 0x1000));
        assert!(f.check(), "an adjacent descriptor does not intersect");
    }

    #[test]
    fn incomplete_or_unrecognized_madt_is_rejected() {
        type Mutation = fn(&mut MadtInfo);
        let mutations: [Mutation; 9] = [
            |m| m.flags = 0,
            |m| m.flags |= MADT_FLAG_TRUNCATED,
            |m| m.flags |= 1 << 4,
            |m| m.reserved = 1,
            |m| m.entry_count = 0,
            |m| m.entry_count = 4097,
            |m| m.processor_count = 65,
            |m| m.local_apic_address = 0,
            |m| m.local_apic_address += 0x800,
        ];
        for mutate in mutations {
            let mut f = Fixture::new();
            mutate(&mut f.madt);
            assert!(!f.check());
        }
    }

    #[test]
    fn reservation_overlapping_lapic_page_is_rejected() {
        let mut f = Fixture::new();
        f.reservations[3].base = LAPIC;
        assert!(!f.check());
    }

    #[test]
    fn aliasing_records_are_rejected() {
        let mut f = Fixture::new();
        assert!(f.check());
        f.map.reservations_pointer = &f.madt as *const MadtInfo as u64;
        // SAFETY: live fixture memory; the alias is rejected before any read.
        assert!(!unsafe { validate_resource_ownership(&f.madt, &f.map) });
        // SAFETY: null pointers are rejected before any read.
        assert!(!unsafe { validate_resource_ownership(core::ptr::null(), &f.map) });
    }

    #[test]
    fn mapping_target_requires_exact_lapic_page_owner_flags_and_context() {
        let context = MappingOwnerContext {
            lapic_physical_base: LAPIC,
            flags: ADDRESS_SPACE_MAPPING_OWNER_CONTEXT_VALID,
            ..MappingOwnerContext::default()
        };
        let call = |physical, owner, flags, context: *const MappingOwnerContext| {
            // SAFETY: `context` is null, misaligned (rejected unread) or live.
            unsafe { lapic_mapping_target_validate(physical, owner, flags, context) }
        };
        assert_eq!(call(LAPIC, LAPIC_OWNER_ID, LAPIC_MAP_FLAGS, &context), 1);
        assert_eq!(call(LAPIC + 0x1000, LAPIC_OWNER_ID, LAPIC_MAP_FLAGS, &context), 0);
        assert_eq!(call(LAPIC + 8, LAPIC_OWNER_ID, LAPIC_MAP_FLAGS, &context), 0);
        assert_eq!(call(LAPIC, LAPIC_OWNER_ID + 1, LAPIC_MAP_FLAGS, &context), 0);
        assert_eq!(call(LAPIC, LAPIC_OWNER_ID, LAPIC_MAP_FLAGS & !PAGING_MAP_FLAG_PCD, &context), 0);
        assert_eq!(call(LAPIC, LAPIC_OWNER_ID, LAPIC_MAP_FLAGS, core::ptr::null()), 0);
        assert_eq!(call(LAPIC, LAPIC_OWNER_ID, LAPIC_MAP_FLAGS, 4 as *const MappingOwnerContext), 0);
        for bad in [
            MappingOwnerContext { flags: 0, ..context },
            MappingOwnerContext { flags: 3, ..context },
            MappingOwnerContext { reserved: 1, ..context },
            MappingOwnerContext { lapic_physical_base: 0, ..context },
        ] {
            assert_eq!(call(LAPIC, LAPIC_OWNER_ID, LAPIC_MAP_FLAGS, &bad), 0);
        }
        assert_eq!(call(0, LAPIC_OWNER_ID, LAPIC_MAP_FLAGS, &MappingOwnerContext { lapic_physical_base: 0, ..context }), 0);
    }
}
