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


const REGISTRY_ROW_INVALID: u32 = 0;
const REGISTRY_ROW_DISJOINT: u32 = 1;
const REGISTRY_ROW_EXACT: u32 = 2;
const PAGE_ACCESS_RANGE_SIZE: u64 = 32;
const PAGE_ACCESS_RANGE_FLAGS_REQUIRED: u32 = 0x1F;

fn ranges_overlap(a_start: u64, a_end: u64, b_start: u64, b_end: u64) -> bool {
    a_start < b_end && b_start < a_end
}

/// Classify one existing registry row against one candidate AP alias.
///
/// Returns INVALID for malformed rows or conflicting virtual/physical
/// overlap, DISJOINT when neither address interval overlaps, and EXACT only
/// when both intervals, page count, owner and required flags are identical.
pub fn classify_existing_registry_row(
    candidate_virtual_base: u64,
    candidate_physical_base: u64,
    candidate_pages: u64,
    candidate_owner: u32,
    row_virtual_base: u64,
    row_physical_base: u64,
    row_pages: u64,
    row_owner: u32,
    row_flags: u32,
) -> u32 {
    if candidate_pages == 0
        || row_pages == 0
        || candidate_virtual_base & (PAGE_SIZE - 1) != 0
        || candidate_physical_base & (PAGE_SIZE - 1) != 0
        || row_virtual_base & (PAGE_SIZE - 1) != 0
        || row_physical_base & (PAGE_SIZE - 1) != 0
        || candidate_owner == 0
        || row_owner == 0
        || row_flags != PAGE_ACCESS_RANGE_FLAGS_REQUIRED
    {
        return REGISTRY_ROW_INVALID;
    }

    let Some(candidate_bytes) = candidate_pages.checked_mul(PAGE_SIZE) else {
        return REGISTRY_ROW_INVALID;
    };
    let Some(row_bytes) = row_pages.checked_mul(PAGE_SIZE) else {
        return REGISTRY_ROW_INVALID;
    };
    let Some(candidate_virtual_end) = candidate_virtual_base.checked_add(candidate_bytes) else {
        return REGISTRY_ROW_INVALID;
    };
    let Some(candidate_physical_end) = candidate_physical_base.checked_add(candidate_bytes) else {
        return REGISTRY_ROW_INVALID;
    };
    let Some(row_virtual_end) = row_virtual_base.checked_add(row_bytes) else {
        return REGISTRY_ROW_INVALID;
    };
    let Some(row_physical_end) = row_physical_base.checked_add(row_bytes) else {
        return REGISTRY_ROW_INVALID;
    };

    let virtual_overlap = ranges_overlap(
        candidate_virtual_base,
        candidate_virtual_end,
        row_virtual_base,
        row_virtual_end,
    );
    let physical_overlap = ranges_overlap(
        candidate_physical_base,
        candidate_physical_end,
        row_physical_base,
        row_physical_end,
    );
    if !virtual_overlap && !physical_overlap {
        return REGISTRY_ROW_DISJOINT;
    }

    if candidate_virtual_base == row_virtual_base
        && candidate_physical_base == row_physical_base
        && candidate_pages == row_pages
        && candidate_owner == row_owner
    {
        REGISTRY_ROW_EXACT
    } else {
        REGISTRY_ROW_INVALID
    }
}

/// SysV64 adapter for one PAGE_ACCESS_RANGE row and one candidate alias.
///
/// # Safety
/// row_address must reference a live, readable, aligned 32-byte registry row.
#[no_mangle]
pub unsafe extern "sysv64" fn ap_trampoline_resources_init_classify_registry_row(
    row_address: u64,
    candidate_virtual_base: u64,
    candidate_physical_base: u64,
    candidate_pages: u64,
    candidate_owner: u32,
) -> u32 {
    if row_address == 0
        || row_address & 7 != 0
        || row_address.checked_add(PAGE_ACCESS_RANGE_SIZE).is_none()
    {
        return REGISTRY_ROW_INVALID;
    }

    // SAFETY: the caller supplies a live row in the previously bounded
    // registry array; this adapter checks its complete extent before reads.
    let row_virtual_base = unsafe { core::ptr::read_volatile(row_address as *const u64) };
    let row_physical_base = unsafe {
        core::ptr::read_volatile((row_address + 8) as *const u64)
    };
    let row_pages = unsafe {
        core::ptr::read_volatile((row_address + 16) as *const u64)
    };
    let row_owner = unsafe {
        core::ptr::read_volatile((row_address + 24) as *const u32)
    };
    let row_flags = unsafe {
        core::ptr::read_volatile((row_address + 28) as *const u32)
    };

    classify_existing_registry_row(
        candidate_virtual_base,
        candidate_physical_base,
        candidate_pages,
        candidate_owner,
        row_virtual_base,
        row_physical_base,
        row_pages,
        row_owner,
        row_flags,
    )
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




/// Check whether the two candidate aliases fit the access-registry capacity.
///
/// Existing exact rows are reused; only missing stack/local rows consume
/// capacity. The caller passes zero rows when the allocator generation is
/// stale because page_access_register_verified rebuilds that registry epoch.
pub fn registry_rows_fit(
    mapping_count: u32,
    mapping_capacity: u32,
    stack_existing: u32,
    local_existing: u32,
) -> bool {
    if mapping_count > mapping_capacity
        || stack_existing > 1
        || local_existing > 1
    {
        return false;
    }
    let missing = 2 - stack_existing - local_existing;
    match mapping_count.checked_add(missing) {
        Some(required) => required <= mapping_capacity,
        None => false,
    }
}

/// SysV64 adapter for the existing-row-aware capacity admission decision.
#[no_mangle]
pub extern "sysv64" fn ap_trampoline_resources_init_registry_rows_fit(
    mapping_count: u32,
    mapping_capacity: u32,
    stack_existing: u32,
    local_existing: u32,
) -> u32 {
    u32::from(registry_rows_fit(
        mapping_count,
        mapping_capacity,
        stack_existing,
        local_existing,
    ))
}


    #[test]
    fn registry_capacity_accounts_for_reused_stack_and_local_rows() {
        assert!(registry_rows_fit(3, 5, 0, 0));
        assert!(registry_rows_fit(4, 5, 1, 0));
        assert!(registry_rows_fit(5, 5, 1, 1));
        assert!(!registry_rows_fit(4, 5, 0, 0));
        assert!(!registry_rows_fit(5, 5, 1, 0));
    }

    #[test]
    fn registry_capacity_rejects_corrupt_counts_and_existing_row_flags() {
        assert!(!registry_rows_fit(6, 5, 1, 1));
        assert!(!registry_rows_fit(5, 5, 2, 0));
        assert!(!registry_rows_fit(5, 5, 0, 2));
        assert!(!registry_rows_fit(u32::MAX, u32::MAX, 1, 0));
        assert!(registry_rows_fit(u32::MAX, u32::MAX, 1, 1));
    }

    #[test]
    fn registry_row_classifier_distinguishes_disjoint_exact_and_conflicting_ranges() {
        assert_eq!(
            classify_existing_registry_row(
                0xFFFF_9000_0000_0000, 0x300000, 2, 6,
                0xFFFF_9000_0010_0000, 0x500000, 1, 7,
                PAGE_ACCESS_RANGE_FLAGS_REQUIRED,
            ),
            REGISTRY_ROW_DISJOINT
        );
        assert_eq!(
            classify_existing_registry_row(
                0xFFFF_9000_0000_0000, 0x300000, 2, 6,
                0xFFFF_9000_0000_0000, 0x300000, 2, 6,
                PAGE_ACCESS_RANGE_FLAGS_REQUIRED,
            ),
            REGISTRY_ROW_EXACT
        );
        assert_eq!(
            classify_existing_registry_row(
                0xFFFF_9000_0000_0000, 0x300000, 2, 6,
                0xFFFF_9000_0000_1000, 0x800000, 1, 6,
                PAGE_ACCESS_RANGE_FLAGS_REQUIRED,
            ),
            REGISTRY_ROW_INVALID
        );
        assert_eq!(
            classify_existing_registry_row(
                0xFFFF_9000_0000_0000, 0x300000, 2, 6,
                0xFFFF_A000_0000_0000, 0x301000, 1, 6,
                PAGE_ACCESS_RANGE_FLAGS_REQUIRED,
            ),
            REGISTRY_ROW_INVALID
        );
    }

    #[test]
    fn registry_row_classifier_requires_exact_owner_and_valid_row_metadata() {
        assert_eq!(
            classify_existing_registry_row(
                0xFFFF_9000_0000_0000, 0x300000, 2, 6,
                0xFFFF_9000_0000_0000, 0x300000, 2, 7,
                PAGE_ACCESS_RANGE_FLAGS_REQUIRED,
            ),
            REGISTRY_ROW_INVALID
        );
        assert_eq!(
            classify_existing_registry_row(
                0xFFFF_9000_0000_0000, 0x300000, 2, 6,
                0xFFFF_9000_0000_0000, 0x300000, 2, 6,
                0,
            ),
            REGISTRY_ROW_INVALID
        );
        for (va, pa, pages) in [
            (0xFFFF_9000_0000_0001, 0x300000, 2),
            (0xFFFF_9000_0000_0000, 0x300001, 2),
            (0xFFFF_9000_0000_0000, 0x300000, 0),
            (u64::MAX - 0xFFF, 0x300000, 2),
            (0xFFFF_9000_0000_0000, u64::MAX - 0xFFF, 2),
        ] {
            assert_eq!(
                classify_existing_registry_row(
                    va, pa, pages, 6,
                    0xFFFF_A000_0000_0000, 0x500000, 1, 7,
                    PAGE_ACCESS_RANGE_FLAGS_REQUIRED,
                ),
                REGISTRY_ROW_INVALID
            );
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
