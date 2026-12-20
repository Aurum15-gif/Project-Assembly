//! Active-root alias-page evidence checks for AP resource initialization.
//!
//! The assembly initializer still performs the paging walk and WB cache query.
//! This module owns the policy applied to each returned PTE/page-walk record.

use crate::mm::records::{
    PagingResult, PAGING_RESULT_PRESENT, PAGING_RESULT_USER, PAGING_RESULT_WRITABLE,
};

const PAGE_SIZE: u64 = 4096;
const LARGE_PAGE_2M: u64 = 2 * 1024 * 1024;
const LARGE_PAGE_1G: u64 = 1024 * 1024 * 1024;

const PTE_WRITE_THROUGH: u64 = 1 << 3;
const PTE_CACHE_DISABLE: u64 = 1 << 4;
const PTE_LARGE_PAGE_OR_PAT_4K: u64 = 1 << 7;
const PTE_PAT_LARGE_PAGE: u64 = 1 << 12;

/// Check one active-root alias translation before cache-policy admission.
///
/// The alias is allowed to be executable because it is inherited from the
/// active firmware root. It must nevertheless be present, writable, supervisor,
/// exact-physical, and PAT index zero. The separate WB query checks effective
/// MTRR/PAT policy after this PTE-level test.
///
/// The page walk returns the translated address at the requested virtual page,
/// not merely the physical base encoded in a possibly-large leaf.
pub fn active_alias_page_evidence_valid(
    expected_physical: u64,
    result: &PagingResult,
) -> bool {
    if expected_physical == 0
        || expected_physical & (PAGE_SIZE - 1) != 0
        || result.physical_address != expected_physical
        || (result.page_size != PAGE_SIZE
            && result.page_size != LARGE_PAGE_2M
            && result.page_size != LARGE_PAGE_1G)
    {
        return false;
    }

    let required = PAGING_RESULT_PRESENT | PAGING_RESULT_WRITABLE;
    if result.effective_flags & required != required
        || result.effective_flags & PAGING_RESULT_USER != 0
    {
        return false;
    }

    if result.leaf_entry & (PTE_WRITE_THROUGH | PTE_CACHE_DISABLE) != 0 {
        return false;
    }
    let pat_bit = if result.page_size == PAGE_SIZE {
        PTE_LARGE_PAGE_OR_PAT_4K
    } else {
        PTE_PAT_LARGE_PAGE
    };
    result.leaf_entry & pat_bit == 0
}

/// SysV64 adapter used by the NASM per-page active-root walk.
///
/// # Safety
/// result_address must reference a resident, readable PagingResult record.
#[no_mangle]
pub unsafe extern "sysv64" fn ap_trampoline_resources_init_verify_active_alias_page(
    expected_physical: u64,
    result_address: u64,
) -> u32 {
    if result_address == 0
        || result_address & 7 != 0
        || result_address.checked_add(core::mem::size_of::<PagingResult>() as u64).is_none()
    {
        return 0;
    }

    // SAFETY: the caller supplies the live walk-result scratch record; the
    // adapter validates alignment and its complete 32-byte extent above.
    let result = unsafe { core::ptr::read_volatile(result_address as *const PagingResult) };
    u32::from(active_alias_page_evidence_valid(expected_physical, &result))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn page_result(
        physical_address: u64,
        page_size: u64,
        leaf_entry: u64,
        effective_flags: u64,
    ) -> PagingResult {
        PagingResult {
            physical_address,
            page_size,
            leaf_entry,
            effective_flags,
        }
    }

    #[test]
    fn active_alias_page_evidence_accepts_exact_writable_supervisor_pat_zero_pages() {
        let flags = PAGING_RESULT_PRESENT | PAGING_RESULT_WRITABLE;
        let four_k = page_result(0x8000, PAGE_SIZE, 0x8000 | 0x3, flags);
        assert!(active_alias_page_evidence_valid(0x8000, &four_k));

        let two_m = page_result(
            0x20_0000,
            LARGE_PAGE_2M,
            0x20_0000 | 0x83,
            flags,
        );
        assert!(active_alias_page_evidence_valid(0x20_0000, &two_m));

        let one_g = page_result(
            0x4000_0000,
            LARGE_PAGE_1G,
            0x4000_0000 | 0x83,
            flags,
        );
        assert!(active_alias_page_evidence_valid(0x4000_0000, &one_g));
    }

    #[test]
    fn active_alias_page_evidence_rejects_wrong_physical_permissions_and_pat_bits() {
        let good = page_result(
            0x8000,
            PAGE_SIZE,
            0x8000 | 0x3,
            PAGING_RESULT_PRESENT | PAGING_RESULT_WRITABLE,
        );
        assert!(!active_alias_page_evidence_valid(0x9000, &good));
        assert!(!active_alias_page_evidence_valid(0, &good));

        for flags in [
            PAGING_RESULT_WRITABLE,
            PAGING_RESULT_PRESENT,
            PAGING_RESULT_PRESENT | PAGING_RESULT_WRITABLE | PAGING_RESULT_USER,
        ] {
            let bad = page_result(0x8000, PAGE_SIZE, 0x8000 | 0x3, flags);
            assert!(!active_alias_page_evidence_valid(0x8000, &bad));
        }

        for leaf in [
            0x8000 | 0x3 | PTE_WRITE_THROUGH,
            0x8000 | 0x3 | PTE_CACHE_DISABLE,
            0x8000 | 0x3 | PTE_LARGE_PAGE_OR_PAT_4K,
        ] {
            let bad = page_result(
                0x8000,
                PAGE_SIZE,
                leaf,
                PAGING_RESULT_PRESENT | PAGING_RESULT_WRITABLE,
            );
            assert!(!active_alias_page_evidence_valid(0x8000, &bad));
        }

        let large_pat = page_result(
            0x20_0000,
            LARGE_PAGE_2M,
            0x20_0000 | 0x83 | PTE_PAT_LARGE_PAGE,
            PAGING_RESULT_PRESENT | PAGING_RESULT_WRITABLE,
        );
        assert!(!active_alias_page_evidence_valid(0x20_0000, &large_pat));
    }

    #[test]
    fn active_alias_page_evidence_rejects_unsupported_leaf_sizes_and_unaligned_bases() {
        for page_size in [0, 8192, (1 << 30) | 4096] {
            let bad = page_result(
                0x8000,
                page_size,
                0x8000 | 0x3,
                PAGING_RESULT_PRESENT | PAGING_RESULT_WRITABLE,
            );
            assert!(!active_alias_page_evidence_valid(0x8000, &bad));
        }
        let bad = page_result(
            0x8001,
            PAGE_SIZE,
            0x8000 | 0x3,
            PAGING_RESULT_PRESENT | PAGING_RESULT_WRITABLE,
        );
        assert!(!active_alias_page_evidence_valid(0x8000, &bad));
    }
}
