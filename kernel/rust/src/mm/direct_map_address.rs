//! Physical-to-direct-map address translation against a prospective plan
//! (ported from `direct_map_plan_address` in `kernel/mm/direct_map.asm`).
//!
//! Before translating, the whole bounded extent ledger is revalidated: plan
//! flags and shape, the 4/5-level direct-map base, width limits, every range
//! (valid, page-aligned, nonempty, strictly increasing, VA = base + PA) and
//! the page, byte and highest-end totals. The interval must lie inside
//! exactly one range. The result is prospective, not dereferenceable.

use core::mem::size_of;

use super::direct_map_resolver::{DirectMapInfo, DirectMapRange, FLAG_CACHE_WB_VERIFIED, FLAG_VALID, MAX_RANGES};

pub const ERROR_NONE: u32 = 0;
pub const ERROR_INPUT: u32 = 1;
pub const ERROR_OVERFLOW: u32 = 5;
pub const ERROR_ALIAS: u32 = 7;
pub const ERROR_NOT_COVERED: u32 = 8;
pub const ERROR_LEDGER: u32 = 9;
pub const ERROR_ADDRESS_WIDTH: u32 = 10;

pub const FLAG_PLAN_ONLY: u32 = 1 << 1;
pub const FLAG_LA57: u32 = 1 << 2;
pub const RANGE_FLAG_VALID: u32 = 1;

fn disjoint(a: (u64, u64), b: (u64, u64)) -> bool {
    a.0 >= b.1 || b.0 >= a.1
}

/// Translate `[physical, physical + length)` through the plan at `info`.
/// Returns the direct-map virtual address or a `DIRECT_MAP_ERROR_*` code.
///
/// # Safety
/// `info` must be a readable `DIRECT_MAP_INFO` whose ranges pointer, once
/// validated, names readable rows for its capacity.
pub unsafe fn plan_address(info: u64, physical: u64, length: u64, out: u64) -> Result<u64, u32> {
    if info == 0 || info & 7 != 0 || out == 0 || out & 7 != 0 {
        return Err(ERROR_INPUT);
    }
    let info_extent = (info, info.checked_add(size_of::<DirectMapInfo>() as u64).ok_or(ERROR_OVERFLOW)?);
    let out_extent = (out, out.checked_add(8).ok_or(ERROR_OVERFLOW)?);
    // SAFETY: an aligned plan record (caller contract).
    let plan: DirectMapInfo = unsafe { core::ptr::read(info as *const DirectMapInfo) };
    let required = FLAG_VALID | FLAG_PLAN_ONLY;
    if plan.flags & required != required
        || plan.flags & !(required | FLAG_LA57 | FLAG_CACHE_WB_VERIFIED) != 0
        || plan.reserved != 0
        || plan.range_count == 0
        || plan.range_count > plan.range_capacity
        || plan.range_capacity > MAX_RANGES
    {
        return Err(ERROR_LEDGER);
    }
    let rows = plan.ranges_pointer;
    if rows == 0 || rows & 7 != 0 {
        return Err(ERROR_LEDGER);
    }
    let rows_end = (u64::from(plan.range_capacity) * size_of::<DirectMapRange>() as u64)
        .checked_add(rows)
        .ok_or(ERROR_OVERFLOW)?;
    let rows_extent = (rows, rows_end);
    if !disjoint(info_extent, rows_extent) || !disjoint(info_extent, out_extent) || !disjoint(rows_extent, out_extent) {
        return Err(ERROR_ALIAS);
    }
    if !(32..=52).contains(&plan.physical_address_bits) {
        return Err(ERROR_LEDGER);
    }
    let physical_limit = 1u64 << plan.physical_address_bits;
    let la57 = plan.flags & FLAG_LA57 != 0;
    // The direct map starts at the bottom of the upper canonical half and
    // can cover at most the lower half's size.
    let canonical_limit = match (plan.virtual_address_bits, plan.level_count, la57, plan.virtual_base) {
        (48, 4, false, 0xFFFF_8000_0000_0000) => 1u64 << 47,
        (57, 5, true, 0xFF00_0000_0000_0000) => 1u64 << 56,
        _ => return Err(ERROR_LEDGER),
    };
    if plan.total_pages >> 52 != 0
        || plan.total_pages << 12 != plan.total_bytes
        || plan.highest_physical_end > physical_limit
        || plan.highest_physical_end > canonical_limit
    {
        return Err(ERROR_LEDGER);
    }
    if length == 0 {
        return Err(ERROR_INPUT);
    }
    let end = physical.checked_add(length).ok_or(ERROR_OVERFLOW)?;
    if end > physical_limit || end > canonical_limit {
        return Err(ERROR_ADDRESS_WIDTH);
    }
    let (mut pages, mut bytes, mut previous_end, mut matches, mut alias) = (0u64, 0u64, 0u64, 0u64, 0u64);
    for n in 0..u64::from(plan.range_count) {
        // SAFETY: n < range_count <= range_capacity rows, validated above.
        let row: DirectMapRange = unsafe { core::ptr::read((rows + n * 32) as *const DirectMapRange) };
        if row.flags != RANGE_FLAG_VALID || row.reserved != 0 || row.page_count == 0 || row.physical_base & 0xFFF != 0 || row.page_count >> 52 != 0 {
            return Err(ERROR_LEDGER);
        }
        let row_end = row.physical_base.checked_add(row.page_count << 12).ok_or(ERROR_OVERFLOW)?;
        if row_end > physical_limit || row_end > canonical_limit || (n != 0 && row.physical_base <= previous_end) {
            return Err(ERROR_LEDGER);
        }
        if plan.virtual_base.checked_add(row.physical_base).ok_or(ERROR_OVERFLOW)? != row.virtual_base {
            return Err(ERROR_LEDGER);
        }
        if physical >= row.physical_base && end <= row_end {
            matches += 1;
            alias = plan.virtual_base.checked_add(physical).ok_or(ERROR_OVERFLOW)?;
        }
        previous_end = row_end;
        pages = pages.checked_add(row.page_count).ok_or(ERROR_OVERFLOW)?;
        bytes = bytes.checked_add(row.page_count << 12).ok_or(ERROR_OVERFLOW)?;
    }
    if pages != plan.total_pages || bytes != plan.total_bytes || previous_end != plan.highest_physical_end {
        return Err(ERROR_LEDGER);
    }
    if matches != 1 {
        return Err(ERROR_NOT_COVERED);
    }
    if alias == 0 {
        return Err(ERROR_LEDGER);
    }
    plan.virtual_base.checked_add(end - 1).ok_or(ERROR_OVERFLOW)?;
    Ok(alias)
}

#[cfg(not(test))]
mod kernel {
    /// Kernel ABI (unchanged): RDI = `DIRECT_MAP_INFO*`, RSI = physical
    /// start, RDX = byte length, RCX = `u64*` output; EAX =
    /// `DIRECT_MAP_ERROR_*`, with the alias stored only on success.
    ///
    /// # Safety
    /// As for [`super::plan_address`]; `out` must be writable.
    #[no_mangle]
    pub unsafe extern "sysv64" fn direct_map_plan_address(info: u64, physical: u64, length: u64, out: *mut u64) -> u32 {
        // SAFETY: forwarded caller contract.
        match unsafe { super::plan_address(info, physical, length, out as u64) } {
            Ok(alias) => {
                // SAFETY: a validated, aligned output slot.
                unsafe { out.write(alias) };
                super::ERROR_NONE
            }
            Err(status) => status,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: u64 = 0xFFFF_8000_0000_0000;

    fn row(physical: u64, pages: u64) -> DirectMapRange {
        DirectMapRange { physical_base: physical, virtual_base: BASE + physical, page_count: pages, flags: RANGE_FLAG_VALID, reserved: 0 }
    }

    fn plan(rows: &[DirectMapRange]) -> DirectMapInfo {
        let pages: u64 = rows.iter().map(|r| r.page_count).sum();
        let last = rows.last().unwrap();
        DirectMapInfo {
            flags: FLAG_VALID | FLAG_PLAN_ONLY | FLAG_CACHE_WB_VERIFIED,
            range_count: rows.len() as u32,
            range_capacity: rows.len() as u32,
            ranges_pointer: rows.as_ptr() as u64,
            virtual_base: BASE,
            total_pages: pages,
            total_bytes: pages << 12,
            highest_physical_end: last.physical_base + (last.page_count << 12),
            physical_address_bits: 39,
            virtual_address_bits: 48,
            level_count: 4,
            ..Default::default()
        }
    }

    fn run(info: &DirectMapInfo, physical: u64, length: u64) -> Result<u64, u32> {
        let out = Box::new(0u64);
        // SAFETY: test records.
        unsafe { plan_address(info as *const _ as u64, physical, length, &*out as *const u64 as u64) }
    }

    #[test]
    fn translates_intervals_inside_one_range() {
        let rows = [row(0x1000, 0x9F), row(0x10_0000, 0x100)];
        let p = plan(&rows);
        assert_eq!(run(&p, 0x10_0800, 0x1000), Ok(BASE + 0x10_0800));
        assert_eq!(run(&p, 0x1000, 0x9F000), Ok(BASE + 0x1000));
        assert_eq!(run(&p, 0x9F000, 0x2000), Err(ERROR_NOT_COVERED), "straddles a gap");
        assert_eq!(run(&p, 0x10_0000, 0), Err(ERROR_INPUT));
        assert_eq!(run(&p, 0x80_0000_0000, 1), Err(ERROR_ADDRESS_WIDTH));
    }

    #[test]
    fn revalidates_the_whole_ledger() {
        let rows = [row(0x1000, 0x9F), row(0x10_0000, 0x100)];
        let mut p = plan(&rows);
        p.total_pages += 1;
        assert_eq!(run(&p, 0x1000, 1), Err(ERROR_LEDGER));
        let bad = [row(0x10_0000, 0x10), row(0x1000, 1)];
        let p = plan(&bad);
        assert_eq!(run(&p, 0x1000, 1), Err(ERROR_LEDGER), "unsorted rows");
        let mut shifted = [row(0x1000, 1)];
        shifted[0].virtual_base += 0x1000;
        assert_eq!(run(&plan(&shifted), 0x1000, 1), Err(ERROR_LEDGER));
        let mut p = plan(&rows);
        p.virtual_base = 0xFFFF_8800_0000_0000;
        assert_eq!(run(&p, 0x1000, 1), Err(ERROR_LEDGER));
        let mut p = plan(&rows);
        p.flags &= !FLAG_PLAN_ONLY;
        assert_eq!(run(&p, 0x1000, 1), Err(ERROR_LEDGER));
    }

    #[test]
    fn output_may_not_alias_the_plan() {
        let rows = [row(0x1000, 1)];
        let p = plan(&rows);
        let address = &p as *const _ as u64;
        // SAFETY: rejected before any write.
        assert_eq!(unsafe { plan_address(address, 0x1000, 1, address + 8) }, Err(ERROR_ALIAS));
        // SAFETY: rejected before any read.
        assert_eq!(unsafe { plan_address(0, 0x1000, 1, 8) }, Err(ERROR_INPUT));
    }
}
