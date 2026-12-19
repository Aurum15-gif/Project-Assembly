//! Read-only UC mapping-policy preflight for one MCFG ECAM window.
//!
//! Replaces kernel/bus/pcie_ecam_uc.asm (M638). It installs no mapping,
//! walks or changes no page tables, reserves no resource and never touches
//! ECAM or PCI configuration space. A mapping transaction still needs
//! resource-ownership validation and a verified resulting page-table entry.

use crate::bus::pcie_ecam_width::address_fits_physical_width;
use crate::cache_policy::CachePolicyInfo;
use crate::cpu_info::CpuInfo;
use crate::mcfg_info::{
    McfgInfo, MCFG_FLAG_HAS_ALLOCATIONS, MCFG_FLAG_MALFORMED, MCFG_FLAG_PARTIAL,
    MCFG_FLAG_TABLE_VALID, MCFG_FLAG_TRUNCATED, MCFG_MAX_ALLOCATIONS,
};

const MCFG_KNOWN_FLAGS: u32 = MCFG_FLAG_TABLE_VALID
    | MCFG_FLAG_PARTIAL
    | MCFG_FLAG_TRUNCATED
    | MCFG_FLAG_HAS_ALLOCATIONS
    | MCFG_FLAG_MALFORMED;

/// Whether allocation `index` of `mcfg` is a well-formed ECAM window that
/// lies entirely below MAXPHYADDR and that `range_is_uc(base, length)`
/// proves UC. A partial or truncated inventory still yields its retained
/// records; a malformed one or unknown flags do not. The CPU record and the
/// cache-policy snapshot must report the same physical width.
pub fn validate_uc_aperture(
    mcfg: &McfgInfo,
    cpu: &CpuInfo,
    cache: &CachePolicyInfo,
    index: u32,
    range_is_uc: impl FnOnce(u64, u64) -> bool,
) -> bool {
    let flags = mcfg.flags;
    if flags & MCFG_FLAG_TABLE_VALID == 0
        || flags & MCFG_FLAG_HAS_ALLOCATIONS == 0
        || flags & MCFG_FLAG_MALFORMED != 0
        || flags & !MCFG_KNOWN_FLAGS != 0
    {
        return false;
    }
    let count = mcfg.entry_count;
    if count == 0 || count as usize > MCFG_MAX_ALLOCATIONS || index >= count {
        return false;
    }

    let Some(allocation) = mcfg.allocations.get(index as usize) else {
        return false;
    };
    let base = allocation.base_address;
    if base == 0 || base & 0xF_FFFF != 0 {
        return false;
    }
    if allocation.start_bus > allocation.end_bus || allocation.reserved != 0 {
        return false;
    }
    let length = (u64::from(allocation.end_bus - allocation.start_bus) + 1) << 20;
    let Some(last) = base.checked_add(length).map(|end| end - 1) else {
        return false;
    };

    if u32::from(cpu.physical_address_bits) != cache.physical_address_bits {
        return false;
    }
    if !address_fits_physical_width(Some(cpu), base) || !address_fits_physical_width(Some(cpu), last) {
        return false;
    }
    range_is_uc(base, length)
}

/// Whether `pointer` is non-null, 8-byte aligned and `size` bytes past it
/// do not wrap; the NASM routine rejected anything else before reading.
fn usable_record<T>(pointer: *const T) -> bool {
    let address = pointer as usize;
    address != 0 && address % 8 == 0 && address.checked_add(core::mem::size_of::<T>()).is_some()
}

/// Kernel ABI (unchanged from the NASM routine):
/// RDI = validated `MCFG_INFO*`, RSI = `CPU_INFO*` from `cpu_detect`,
/// RDX = `CACHE_POLICY_INFO*` from `cache_policy_capture`,
/// ECX = zero-based MCFG allocation index;
/// returns RAX = 1 only when the whole allocation fits MAXPHYADDR and PAT
/// entry 3 is proven UC by `cache_policy_range_is_uc`, otherwise 0.
///
/// # Safety
/// Each non-null, 8-byte-aligned, non-wrapping pointer must reference a
/// readable record of its type.
#[cfg(not(test))]
#[no_mangle]
pub unsafe extern "sysv64" fn pcie_ecam_validate_uc_aperture(
    mcfg: *const McfgInfo,
    cpu: *const CpuInfo,
    cache: *const CachePolicyInfo,
    index: u32,
) -> u64 {
    if !usable_record(mcfg) || !usable_record(cpu) || !usable_record(cache) {
        return 0;
    }
    // SAFETY: each pointer is non-null, aligned and non-wrapping; the caller
    // guarantees the records are readable.
    let (mcfg_ref, cpu_ref, cache_ref) = unsafe { (&*mcfg, &*cpu, &*cache) };
    let proven = validate_uc_aperture(mcfg_ref, cpu_ref, cache_ref, index, |base, length| {
        // SAFETY: `cache` is a valid CACHE_POLICY_INFO record (checked above);
        // the routine only reads it and the live PAT/CR0 state. It returns
        // EAX = 0 on proof; only the low 32 bits of RAX are defined.
        let status = unsafe {
            crate::nasm::nasm_call!(crate::cache_policy::cache_policy_range_is_uc, cache, base, length)
        };
        status as u32 == 0
    });
    u64::from(proven)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cpu_info::MAXPHYADDR_LEAF;
    use crate::mcfg_info::McfgAllocation;
    use core::cell::Cell;

    fn mcfg(flags: u32, allocations: &[McfgAllocation]) -> McfgInfo {
        let mut info = McfgInfo {
            flags,
            entry_count: allocations.len() as u32,
            source_count: allocations.len() as u32,
            ..McfgInfo::default()
        };
        info.allocations[..allocations.len()].copy_from_slice(allocations);
        info
    }

    fn window(base: u64, start: u8, end: u8) -> McfgAllocation {
        McfgAllocation { base_address: base, segment_group: 0, start_bus: start, end_bus: end, reserved: 0 }
    }

    fn cpu(width: u8) -> CpuInfo {
        CpuInfo { max_extended_leaf: MAXPHYADDR_LEAF, physical_address_bits: width, ..CpuInfo::default() }
    }

    fn cache(width: u32) -> CachePolicyInfo {
        CachePolicyInfo { physical_address_bits: width, ..CachePolicyInfo::default() }
    }

    const VALID: u32 = MCFG_FLAG_TABLE_VALID | MCFG_FLAG_HAS_ALLOCATIONS;

    /// Run the preflight with a UC oracle that records its arguments.
    fn run(m: &McfgInfo, c: &CpuInfo, p: &CachePolicyInfo, index: u32, uc: bool) -> (bool, Option<(u64, u64)>) {
        let seen = Cell::new(None);
        let result = validate_uc_aperture(m, c, p, index, |base, length| {
            seen.set(Some((base, length)));
            uc
        });
        (result, seen.get())
    }

    #[test]
    fn full_aperture_is_passed_to_the_uc_proof() {
        let m = mcfg(VALID, &[window(0xE000_0000, 0, 0xFF)]);
        assert_eq!(run(&m, &cpu(48), &cache(48), 0, true), (true, Some((0xE000_0000, 256 << 20))));
        assert_eq!(run(&m, &cpu(48), &cache(48), 0, false), (false, Some((0xE000_0000, 256 << 20))));
    }

    #[test]
    fn partial_or_truncated_inventory_keeps_retained_records() {
        for extra in [MCFG_FLAG_PARTIAL, MCFG_FLAG_TRUNCATED] {
            let m = mcfg(VALID | extra, &[window(0xE000_0000, 0, 0)]);
            assert!(run(&m, &cpu(48), &cache(48), 0, true).0);
        }
    }

    #[test]
    fn incomplete_malformed_or_unknown_flags_are_rejected() {
        for flags in [0, MCFG_FLAG_TABLE_VALID, MCFG_FLAG_HAS_ALLOCATIONS, VALID | MCFG_FLAG_MALFORMED, VALID | (1 << 5)] {
            let m = mcfg(flags, &[window(0xE000_0000, 0, 0)]);
            assert_eq!(run(&m, &cpu(48), &cache(48), 0, true), (false, None), "{flags:#x}");
        }
    }

    #[test]
    fn index_and_count_bounds() {
        let m = mcfg(VALID, &[window(0xE000_0000, 0, 0), window(0xD000_0000, 0, 0)]);
        assert!(run(&m, &cpu(48), &cache(48), 1, true).0);
        assert_eq!(run(&m, &cpu(48), &cache(48), 2, true), (false, None));
        let mut over = m;
        over.entry_count = 33;
        assert_eq!(run(&over, &cpu(48), &cache(48), 0, true), (false, None));
        let mut empty = m;
        empty.entry_count = 0;
        assert_eq!(run(&empty, &cpu(48), &cache(48), 0, true), (false, None));
    }

    #[test]
    fn damaged_records_are_rejected() {
        for record in [
            window(0, 0, 0),
            window(0xE008_0000, 0, 0),
            window(0xE000_0000, 2, 1),
            McfgAllocation { reserved: 7, ..window(0xE000_0000, 0, 0) },
            window(0xFFFF_FFFF_FFF0_0000, 0, 1),
        ] {
            assert_eq!(run(&mcfg(VALID, &[record]), &cpu(52), &cache(52), 0, true), (false, None), "{record:?}");
        }
    }

    #[test]
    fn widths_must_agree_and_cover_the_whole_window() {
        let m = mcfg(VALID, &[window(0xE000_0000, 0, 0)]);
        assert_eq!(run(&m, &cpu(48), &cache(46), 0, true), (false, None));
        // Last byte exactly at the MAXPHYADDR limit is allowed.
        let top = mcfg(VALID, &[window((1 << 36) - (1 << 20), 0, 0)]);
        assert!(run(&top, &cpu(36), &cache(36), 0, true).0);
        // A window crossing the limit is rejected.
        let crossing = mcfg(VALID, &[window((1 << 36) - (1 << 20), 0, 1)]);
        assert_eq!(run(&crossing, &cpu(36), &cache(36), 0, true), (false, None));
        // A CPU record without leaf 0x80000008 cannot establish the width.
        let mut old = cpu(48);
        old.max_extended_leaf = 0x8000_0007;
        assert_eq!(run(&m, &old, &cache(48), 0, true), (false, None));
        assert_eq!(run(&m, &cpu(53), &cache(53), 0, true), (false, None));
    }

    #[test]
    fn unusable_record_pointers_are_detected() {
        assert!(!usable_record(core::ptr::null::<McfgInfo>()));
        assert!(!usable_record(4 as *const McfgInfo));
        assert!(!usable_record((usize::MAX & !7) as *const CachePolicyInfo));
        assert!(usable_record(&mcfg(VALID, &[]) as *const McfgInfo));
    }
}
