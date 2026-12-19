//! Guard-reservation checks against the inactive address-space mapping ledger.
//!
//! The assembly guard registry calls this predicate only after the space
//! header and ledger have been validated and while the shared mutation lock
//! is held. A malformed range or table fails closed.

use core::mem::size_of;

const PAGE_SIZE: u64 = 4096;
const MAX_MAPPINGS: u32 = 256;

#[repr(C)]
#[derive(Clone, Copy)]
struct PagingSpaceInfo {
    flags: u32,
    last_error: u32,
    root_physical: u64,
    generation: u64,
    mapping_count: u32,
    mapping_capacity: u32,
    mappings_pointer: u64,
    pcid: u32,
    level_count: u32,
    activation_generation: u64,
    table_page_release_failures: u32,
    physical_address_bits: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct PagingSpaceMapping {
    virtual_base: u64,
    physical_base: u64,
    page_count: u64,
    owner_id: u32,
    map_flags: u32,
    flags: u32,
    reserved: u32,
}

const _: () = {
    assert!(size_of::<PagingSpaceInfo>() == 64);
    assert!(size_of::<PagingSpaceMapping>() == 40);
};

/// RDI = PAGING_SPACE_INFO *, RSI = virtual base, RDX = byte length.
/// EAX = 1 when the interval is absent from every mapping; otherwise EAX = 0.
///
/// # Safety
/// When `space_info` is nonzero, it must point to a readable
/// `PAGING_SPACE_INFO`. If its mapping count is nonzero, the initialized
/// mapping prefix must be readable and stable for the duration of this call.
/// Callers serialize mutations with the global page-table lock.
#[no_mangle]
pub unsafe extern "sysv64" fn paging_guard_ledger_range_absent(
    space_info: u64,
    virtual_base: u64,
    byte_length: u64,
) -> u32 {
    if space_info == 0 || space_info & 7 != 0 || byte_length == 0 {
        return 0;
    }
    let Some(range_end) = virtual_base.checked_add(byte_length) else {
        return 0;
    };

    // SAFETY: the ABI contract requires a readable space header.
    let space = unsafe { &*(space_info as *const PagingSpaceInfo) };
    let count = space.mapping_count;
    if count > space.mapping_capacity || space.mapping_capacity > MAX_MAPPINGS {
        return 0;
    }
    if count == 0 {
        return 1;
    }

    let mappings_address = space.mappings_pointer;
    if mappings_address == 0 || mappings_address & 7 != 0 {
        return 0;
    }
    let Some(table_bytes) = u64::from(count).checked_mul(size_of::<PagingSpaceMapping>() as u64) else {
        return 0;
    };
    if mappings_address.checked_add(table_bytes).is_none() {
        return 0;
    }

    let mappings = mappings_address as *const PagingSpaceMapping;
    for index in 0..count {
        // SAFETY: the caller guarantees a stable initialized prefix; count,
        // alignment, element size and address arithmetic were bounded above.
        let mapping = unsafe { mappings.add(index as usize).read() };
        if mapping.page_count == 0 || mapping.virtual_base & (PAGE_SIZE - 1) != 0 {
            return 0;
        }
        let Some(row_bytes) = mapping.page_count.checked_mul(PAGE_SIZE) else {
            return 0;
        };
        let Some(row_end) = mapping.virtual_base.checked_add(row_bytes) else {
            return 0;
        };

        if mapping.virtual_base < range_end && virtual_base < row_end {
            return 0;
        }
    }
    1
}

#[cfg(test)]
mod tests {
    use super::{paging_guard_ledger_range_absent, PagingSpaceInfo, PagingSpaceMapping};

    fn check(rows: &[PagingSpaceMapping], base: u64, length: u64, expected: u32) {
        let info = PagingSpaceInfo {
            flags: 1,
            last_error: 0,
            root_physical: 0x1000,
            generation: 1,
            mapping_count: rows.len() as u32,
            mapping_capacity: rows.len().max(1) as u32,
            mappings_pointer: if rows.is_empty() { 0 } else { rows.as_ptr() as u64 },
            pcid: 0,
            level_count: 4,
            activation_generation: 0,
            table_page_release_failures: 0,
            physical_address_bits: 48,
        };
        // SAFETY: the stack-owned header and immutable mapping prefix stay
        // alive and readable throughout this call.
        let actual = unsafe {
            paging_guard_ledger_range_absent(&info as *const _ as u64, base, length)
        };
        assert_eq!(actual, expected);
    }

    fn row(virtual_base: u64, page_count: u64) -> PagingSpaceMapping {
        PagingSpaceMapping {
            virtual_base,
            physical_base: 0x8000,
            page_count,
            owner_id: 2,
            map_flags: 0x1f,
            flags: 1,
            reserved: 0,
        }
    }

    #[test]
    fn detects_overlap_and_accepts_adjacent_ranges() {
        let rows = [row(0x4000, 2)];
        check(&rows, 0x5000, 0x1000, 0);
        check(&rows, 0x3000, 0x1000, 1);
        check(&rows, 0x6000, 0x1000, 1);
    }

    #[test]
    fn accepts_an_empty_ledger_and_rejects_invalid_queries() {
        check(&[], 0x4000, 0x1000, 1);
        check(&[], 0x4000, 0, 0);
        check(&[], u64::MAX - 0x7ff, 0x1000, 0);
    }

    #[test]
    fn malformed_mapping_rows_fail_closed() {
        check(&[row(0x4000, 0)], 0x8000, 0x1000, 0);
        check(&[row(0xffff_ffff_ffff_f000, 1)], 0x8000, 0x1000, 0);
        check(&[row(0x4000, u64::MAX / 4096 + 1)], 0x8000, 0x1000, 0);
    }
}
