//! Validate a page-walk result before authorizing the complete ECAM leaf.
//! The caller must still check the registry and live UC policy for that range.

const PRESENT: u64 = 1;
const WRITABLE: u64 = 1 << 1;
const USER: u64 = 1 << 2;
const NO_EXECUTE: u64 = 1 << 3;
const REQUIRED: u64 = PRESENT | WRITABLE | NO_EXECUTE;

// Raw x86 leaf bits, distinct from the normalized walk flags above.
const PWT: u64 = 1 << 3;
const PCD: u64 = 1 << 4;
const PAT_4K: u64 = 1 << 7;
const PAT_2M: u64 = 1 << 12;

#[repr(C)]
#[derive(Debug, PartialEq, Eq)]
pub struct LeafResult {
    status: u64,
    base: u64,
}

impl LeafResult {
    fn error(status: u64) -> Self {
        Self { status, base: 0 }
    }
}

/// Returns the ECAM status in RAX and the complete physical leaf base in RDX.
#[no_mangle]
pub extern "sysv64" fn pcie_ecam_check_leaf(
    expected: u64,
    translated: u64,
    flags: u64,
    size: u64,
    entry: u64,
) -> LeafResult {
    if translated != expected || flags & (REQUIRED | USER) != REQUIRED {
        return LeafResult::error(6); // MAPPING
    }
    let pat = match size {
        4096 => PAT_4K,
        2_097_152 => PAT_2M,
        _ => return LeafResult::error(8), // LEAF
    };
    if entry & (PWT | PCD | pat) != (PWT | PCD) {
        return LeafResult::error(7); // CACHE
    }
    LeafResult { status: 0, base: translated & !(size - 1) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_selector_for_both_leaf_sizes() {
        let address = 0xe01f_fffc;
        for (size, pat, other, base) in [
            (4096, PAT_4K, PAT_2M, 0xe01f_f000),
            (2_097_152, PAT_2M, PAT_4K, 0xe000_0000),
        ] {
            for selector in 0..8 {
                // Bit 12 can be address data on a small page. Bit 7 is PS
                // on a large page. Neither should affect the PAT index.
                let entry = other | ((selector & 3) << 3)
                    | if selector & 4 != 0 { pat } else { 0 };
                let result = pcie_ecam_check_leaf(address, address, REQUIRED | 0x70, size, entry);
                if selector == 3 {
                    assert_eq!(result, LeafResult { status: 0, base });
                } else {
                    assert_eq!(result, LeafResult::error(7));
                }
            }
        }
    }

    #[test]
    fn mapping_errors_precede_size_and_cache_errors() {
        for flags in 0..16 {
            if flags != REQUIRED {
                assert_eq!(pcie_ecam_check_leaf(4, 4, flags, 0, 0), LeafResult::error(6));
            }
        }
        assert_eq!(pcie_ecam_check_leaf(4, 8, REQUIRED, 4096, 24), LeafResult::error(6));
        for size in [0, 1, 8192, 1 << 30, u64::MAX] {
            assert_eq!(pcie_ecam_check_leaf(4, 4, REQUIRED, size, 0), LeafResult::error(8));
        }
    }
}

/// PAGING_RESULT returned by the live root walk.
#[repr(C)]
#[derive(Default)]
pub struct Walk {
    physical: u64,
    size: u64,
    entry: u64,
    flags: u64,
}

const _: () = {
    assert!(core::mem::size_of::<Walk>() == 32);
    assert!(core::mem::offset_of!(Walk, flags) == 24);
};

/// Dword reader result in EAX/EDX. Every failure clears the payload.
#[repr(C)]
#[derive(Debug, PartialEq, Eq)]
pub struct ReadResult {
    status: u64,
    value: u64,
}

#[cfg(not(test))]
impl ReadResult {
    pub(super) fn error(status: u64) -> Self {
        Self { status, value: 0 }
    }
}

fn finish(
    walk: &Walk,
    expected: u64,
    authorize: impl FnOnce(u64, u64) -> bool,
    uncached: impl FnOnce(u64, u64) -> bool,
    load: impl FnOnce() -> u32,
) -> ReadResult {
    let leaf = pcie_ecam_check_leaf(expected, walk.physical, walk.flags, walk.size, walk.entry);
    let status = if leaf.status != 0 {
        leaf.status
    } else if !authorize(leaf.base, walk.size) {
        5 // HANDLE
    } else if !uncached(leaf.base, walk.size) {
        7 // CACHE
    } else {
        return ReadResult { status: 0, value: load().into() };
    };
    ReadResult { status, value: 0 }
}

#[cfg(not(test))]
extern "sysv64" {
    fn mmio_registry_authorize_mapping(
        registry: u64, handle: u64, base: u64, len: u64, flags: u32, cache: u64,
    ) -> u32;
}

/// # Safety
/// Registry, handle and cache must be live and stable under the paging lock.
#[cfg(not(test))]
pub(super) unsafe fn authorize_mapping(
    registry: u64, handle: u64, base: u64, len: u64, cache: u64,
) -> bool {
    use crate::paging_flags::*;
    const FLAGS: u32 = PAGING_MAP_FLAG_WRITE | PAGING_MAP_FLAG_NX
        | PAGING_MAP_FLAG_PWT | PAGING_MAP_FLAG_PCD;
    // SAFETY: the caller maintains the live claim and cache snapshot.
    unsafe { crate::nasm::nasm_call!(mmio_registry_authorize_mapping, registry,
                                    handle, base, len, FLAGS, cache) as u32 == 0 }
}

/// # Safety
/// The caller holds the paging lock with interrupts disabled and keeps the
/// exact ECAM claim and registry, handle and cache records live. The supplied
/// walk must describe the aligned virtual dword in the current address space.
/// After all checks succeed that address must support a non-trapping MMIO read.
#[cfg(not(test))]
#[no_mangle]
pub unsafe extern "sysv64" fn pcie_ecam_finish_read(
    walk: *const Walk, expected: u64, address: u64, registry: u64, handle: u64, cache: u64,
) -> ReadResult {
    use crate::cache_policy::cache_policy_range_is_uc;
    use crate::nasm::nasm_call;
    if address == 0 || address & 3 != 0 || crate::memory_ownership::aligned_record(walk).is_none() {
        return ReadResult { status: 1, value: 0 };
    }
    // SAFETY: the checked pointer is the caller's initialized walk result.
    let walk = unsafe { &*walk };
    finish(
        walk,
        expected,
        |base, len| {
            // SAFETY: the live registry and token remain stable under the lock.
            unsafe { authorize_mapping(registry, handle, base, len, cache) }
        },
        |base, len| {
            // SAFETY: the cache snapshot is resident for this entire call.
            unsafe { nasm_call!(cache_policy_range_is_uc, cache, base, len) as u32 == 0 }
        },
        || {
            // SAFETY: aligned device dword, exact translation, supervisor RW/NX,
            // complete leaf claim and live UC policy checked under the lock.
            unsafe { core::ptr::read_volatile(address as *const u32) }
        },
    )
}

#[cfg(test)]
mod read_tests {
    use super::*;
    use core::cell::Cell;

    #[test]
    fn complete_leaf_checks_precede_one_dword_read() {
        let walk = Walk { physical: 0xe01f_fffc, size: 1 << 21, flags: REQUIRED, entry: PWT | PCD };
        for (expected, claimed, uc, status, calls) in [
            (0xe01f_fff8, true, true, 6, 0),
            (walk.physical, false, true, 5, 1),
            (walk.physical, true, false, 7, 2),
            (walk.physical, true, true, 0, 3),
        ] {
            let stage = Cell::new(0);
            let result = finish(
                &walk,
                expected,
                |base, len| {
                    assert_eq!(stage.replace(1), 0);
                    assert_eq!((base, len), (0xe000_0000, 1 << 21));
                    claimed
                },
                |base, len| {
                    assert_eq!(stage.replace(2), 1);
                    assert_eq!((base, len), (0xe000_0000, 1 << 21));
                    uc
                },
                || {
                    assert_eq!(stage.replace(3), 2);
                    0xffff_1234
                },
            );
            assert_eq!(stage.get(), calls);
            assert_eq!(result.status, status);
            assert_eq!(result.value, if status == 0 { 0xffff_1234 } else { 0 });
        }
    }
}
