//! Write-back cache validation of a prospective direct-map plan (ported from
//! `direct_map_validate_cache` in `kernel/mm/direct_map.asm`).
//!
//! The plan, its extent ledger, the cache-policy snapshot and its variable
//! MTRR table must be four pairwise-disjoint records. Every planned range is
//! revalidated (valid, page-aligned, nonempty, strictly increasing, VA =
//! base + PA), translated back through the plan, and proven write-back by the
//! cache-policy snapshot. On success the plan gains `CACHE_WB_VERIFIED`; on a
//! failure after the records are known to be disjoint, the flag is cleared and
//! `last_error` records the reason. Nothing is mapped or dereferenced beyond
//! the four records.

use core::mem::size_of;

use super::direct_map_address::{
    ERROR_ALIAS, ERROR_INPUT, ERROR_LEDGER, ERROR_NONE, ERROR_OVERFLOW, FLAG_LA57, FLAG_PLAN_ONLY, RANGE_FLAG_VALID,
};
use super::direct_map_resolver::{DirectMapInfo, DirectMapRange, FLAG_CACHE_WB_VERIFIED, FLAG_VALID, MAX_RANGES};
use crate::cache_policy::CachePolicyInfo;

pub const ERROR_CACHE_POLICY: u32 = 11;

const POLICY_VALID: u32 = 1 << 0;
const POLICY_MTRR_ENABLED: u32 = 1 << 1;
const POLICY_FIXED_ENABLED: u32 = 1 << 2;
const POLICY_PAT0_WB: u32 = 1 << 3;
const POLICY_WC_SUPPORTED: u32 = 1 << 4;
const POLICY_REQUIRED: u32 = POLICY_VALID | POLICY_MTRR_ENABLED | POLICY_PAT0_WB;
const POLICY_KNOWN: u32 = POLICY_REQUIRED | POLICY_FIXED_ENABLED | POLICY_WC_SUPPORTED;
const MAX_VARIABLE_MTRRS: u32 = 32;
const MTRR_RANGE_SIZE: u64 = 24;
const PAGE_SHIFT: u32 = 12;

/// The two services the validator calls back into.
pub trait CacheServices {
    /// `direct_map_plan_address`: the plan's alias for a physical interval.
    fn plan_address(&mut self, info: u64, physical: u64, length: u64) -> Result<u64, u32>;
    /// `cache_policy_range_is_wb`: zero when the interval is write-back.
    fn range_is_wb(&mut self, policy: u64, physical: u64, length: u64) -> u32;
}

/// Boot diagnostics published through the exported globals.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Diagnostics {
    pub stage: u32,
    pub inner_error: u32,
}

fn disjoint(a: (u64, u64), b: (u64, u64)) -> bool {
    a.0 >= b.1 || b.0 >= a.1
}

/// Whether the plan record may be updated on failure.
enum Failure {
    Untouched(u32),
    Recorded(u32),
}

/// Validate `info` against `policy`; returns a `DIRECT_MAP_ERROR_*` code.
///
/// # Safety
/// Non-null, aligned `info` and `policy` must be readable records whose
/// table pointers, once validated, name readable rows for their capacities;
/// `info` must be writable.
pub unsafe fn validate(info: u64, policy: u64, services: &mut impl CacheServices, diag: &mut Diagnostics) -> u32 {
    diag.stage = 1;
    diag.inner_error = 0;
    // SAFETY: forwarded caller contract.
    match unsafe { check(info, policy, services, diag) } {
        Ok(()) => {
            let record = info as *mut DirectMapInfo;
            // SAFETY: a validated, disjoint, writable plan record.
            unsafe {
                (*record).flags |= FLAG_CACHE_WB_VERIFIED;
                (*record).last_error = ERROR_NONE;
            }
            ERROR_NONE
        }
        Err(Failure::Untouched(status)) => status,
        Err(Failure::Recorded(status)) => {
            let record = info as *mut DirectMapInfo;
            // SAFETY: the records were proven disjoint before this kind of failure.
            unsafe {
                (*record).flags &= !FLAG_CACHE_WB_VERIFIED;
                (*record).last_error = status;
            }
            status
        }
    }
}

unsafe fn check(
    info: u64, policy: u64, services: &mut impl CacheServices, diag: &mut Diagnostics,
) -> Result<(), Failure> {
    use Failure::{Recorded, Untouched};
    if info == 0 || info & 7 != 0 || policy == 0 || policy & 7 != 0 {
        return Err(Untouched(ERROR_INPUT));
    }
    // SAFETY: aligned, readable records (caller contract).
    let plan: DirectMapInfo = unsafe { core::ptr::read(info as *const DirectMapInfo) };
    let required = FLAG_VALID | FLAG_PLAN_ONLY;
    if plan.flags & required != required
        || plan.flags & !(required | FLAG_LA57 | FLAG_CACHE_WB_VERIFIED) != 0
        || plan.reserved != 0
    {
        return Err(Untouched(ERROR_LEDGER));
    }
    // SAFETY: as above.
    let cache: CachePolicyInfo = unsafe { core::ptr::read(policy as *const CachePolicyInfo) };
    if cache.flags & POLICY_REQUIRED != POLICY_REQUIRED
        || cache.flags & !POLICY_KNOWN != 0
        || cache.physical_address_bits != plan.physical_address_bits
    {
        return Err(Untouched(ERROR_CACHE_POLICY));
    }
    let policy_extent =
        (policy, policy.checked_add(size_of::<CachePolicyInfo>() as u64).ok_or(Untouched(ERROR_OVERFLOW))?);
    let mtrrs = cache.ranges_pointer;
    if mtrrs == 0 || mtrrs & 7 != 0 || cache.variable_capacity > MAX_VARIABLE_MTRRS {
        return Err(Untouched(ERROR_CACHE_POLICY));
    }
    let mtrr_extent = (
        mtrrs,
        (u64::from(cache.variable_capacity) * MTRR_RANGE_SIZE)
            .checked_add(mtrrs)
            .ok_or(Untouched(ERROR_OVERFLOW))?,
    );
    if plan.range_capacity > MAX_RANGES || plan.range_count > plan.range_capacity {
        return Err(Untouched(ERROR_LEDGER));
    }
    let rows = plan.ranges_pointer;
    if rows == 0 || rows & 7 != 0 {
        return Err(Untouched(ERROR_LEDGER));
    }
    let rows_extent = (
        rows,
        (u64::from(plan.range_capacity) * size_of::<DirectMapRange>() as u64)
            .checked_add(rows)
            .ok_or(Untouched(ERROR_OVERFLOW))?,
    );
    let info_extent = (info, info.checked_add(size_of::<DirectMapInfo>() as u64).ok_or(Untouched(ERROR_OVERFLOW))?);
    let outputs = [info_extent, rows_extent];
    if !disjoint(info_extent, rows_extent)
        || outputs.iter().any(|&o| !disjoint(o, policy_extent) || !disjoint(o, mtrr_extent))
    {
        return Err(Untouched(ERROR_ALIAS));
    }

    diag.stage = 2;
    let mut pages = 0u64;
    let mut bytes = 0u64;
    let mut highest = 0u64;
    for index in 0..u64::from(plan.range_count) {
        diag.stage = 3;
        // SAFETY: index < count <= capacity; the row table is readable.
        let row: DirectMapRange = unsafe { core::ptr::read((rows + index * 32) as *const DirectMapRange) };
        if row.flags != RANGE_FLAG_VALID
            || row.reserved != 0
            || row.page_count == 0
            || row.physical_base & ((1 << PAGE_SHIFT) - 1) != 0
        {
            return Err(Recorded(ERROR_LEDGER));
        }
        if row.page_count >> 52 != 0 {
            return Err(Recorded(ERROR_OVERFLOW));
        }
        let length = row.page_count << PAGE_SHIFT;
        let end = row.physical_base.checked_add(length).ok_or(Recorded(ERROR_OVERFLOW))?;
        if index != 0 && row.physical_base <= highest {
            return Err(Recorded(ERROR_LEDGER));
        }
        highest = end;
        if plan.virtual_base.checked_add(row.physical_base).ok_or(Recorded(ERROR_OVERFLOW))? != row.virtual_base {
            return Err(Recorded(ERROR_LEDGER));
        }
        diag.stage = 4;
        let alias = services.plan_address(info, row.physical_base, length).map_err(|status| {
            diag.inner_error = status;
            Recorded(ERROR_LEDGER)
        })?;
        diag.stage = 5;
        if alias != row.virtual_base {
            return Err(Recorded(ERROR_LEDGER));
        }
        diag.stage = 6;
        let status = services.range_is_wb(policy, row.physical_base, length);
        if status != 0 {
            diag.inner_error = status;
            return Err(Recorded(ERROR_CACHE_POLICY));
        }
        diag.stage = 7;
        pages = pages.checked_add(row.page_count).ok_or(Recorded(ERROR_OVERFLOW))?;
        bytes = bytes.checked_add(length).ok_or(Recorded(ERROR_OVERFLOW))?;
    }
    diag.stage = 8;
    if pages != plan.total_pages || bytes != plan.total_bytes || highest != plan.highest_physical_end {
        return Err(Recorded(ERROR_LEDGER));
    }
    Ok(())
}

#[cfg(not(test))]
mod kernel {
    use core::ptr;

    use super::{CacheServices, Diagnostics};

    #[no_mangle]
    static mut direct_map_cache_failure_stage: u32 = 0;
    #[no_mangle]
    static mut direct_map_cache_inner_error: u32 = 0;

    struct Kernel;

    impl CacheServices for Kernel {
        fn plan_address(&mut self, info: u64, physical: u64, length: u64) -> Result<u64, u32> {
            let out = 0u64;
            // SAFETY: the plan was validated by the caller; `out` is a
            // private aligned stack slot disjoint from the plan records.
            unsafe {
                crate::mm::direct_map_address::plan_address(info, physical, length, &out as *const u64 as u64)
            }
        }

        fn range_is_wb(&mut self, policy: u64, physical: u64, length: u64) -> u32 {
            // SAFETY: the snapshot was validated and stays stable during boot.
            unsafe { crate::cache_policy::cache_policy_range_is_wb(policy as *const _, physical, length) }
        }
    }

    /// Kernel ABI (unchanged): RDI = `DIRECT_MAP_INFO*`, RSI =
    /// `CACHE_POLICY_INFO*`; EAX = `DIRECT_MAP_ERROR_*`.
    ///
    /// # Safety
    /// As for [`super::validate`]; boot-time, BSP only.
    #[no_mangle]
    pub unsafe extern "sysv64" fn direct_map_validate_cache(info: u64, policy: u64) -> u32 {
        let mut diag = Diagnostics::default();
        // SAFETY: forwarded caller contract.
        let status = unsafe { super::validate(info, policy, &mut Kernel, &mut diag) };
        // Exported statics are addressed RIP-relatively: a plain access to a
        // `#[no_mangle]` static compiles to a GOT load, which the flat kernel
        // image does not allow.
        macro_rules! store {
            ($symbol:ident, $value:expr) => {{
                let address: *mut u32;
                // SAFETY: computes a RIP-relative address; no memory access.
                unsafe {
                    core::arch::asm!("lea {}, [rip + {}]", out(reg) address, sym $symbol,
                        options(nomem, nostack, preserves_flags));
                }
                // SAFETY: BSP-only boot diagnostics, read only by the failure path.
                unsafe { ptr::write_volatile(address, $value) };
            }};
        }
        store!(direct_map_cache_failure_stage, diag.stage);
        store!(direct_map_cache_inner_error, diag.inner_error);
        status
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: u64 = 0xFFFF_8000_0000_0000;

    #[derive(Default)]
    struct Fake {
        not_wb_at: Option<u64>,
        alias_shift: u64,
        calls: Vec<(u64, u64)>,
    }

    impl CacheServices for Fake {
        fn plan_address(&mut self, _info: u64, physical: u64, _length: u64) -> Result<u64, u32> {
            Ok(BASE + physical + self.alias_shift)
        }
        fn range_is_wb(&mut self, _policy: u64, physical: u64, length: u64) -> u32 {
            self.calls.push((physical, length));
            if self.not_wb_at == Some(physical) { 9 } else { 0 }
        }
    }

    fn row(physical: u64, pages: u64) -> DirectMapRange {
        DirectMapRange { physical_base: physical, virtual_base: BASE + physical, page_count: pages, flags: RANGE_FLAG_VALID, reserved: 0 }
    }

    fn plan(rows: &[DirectMapRange]) -> Box<DirectMapInfo> {
        let pages: u64 = rows.iter().map(|r| r.page_count).sum();
        let last = rows.last().unwrap();
        Box::new(DirectMapInfo {
            flags: FLAG_VALID | FLAG_PLAN_ONLY,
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
        })
    }

    fn policy(mtrrs: &[u64]) -> Box<CachePolicyInfo> {
        let mut p: Box<CachePolicyInfo> = Box::new(unsafe { core::mem::zeroed() });
        p.flags = POLICY_REQUIRED;
        p.physical_address_bits = 39;
        p.variable_capacity = 1;
        p.ranges_pointer = mtrrs.as_ptr() as u64;
        p
    }

    fn run(info: &mut DirectMapInfo, cache: &CachePolicyInfo, fake: &mut Fake) -> (u32, Diagnostics) {
        let mut diag = Diagnostics::default();
        // SAFETY: test records.
        let status = unsafe {
            validate(info as *mut _ as u64, cache as *const _ as u64, fake, &mut diag)
        };
        (status, diag)
    }

    #[test]
    fn verifies_every_range_and_sets_the_flag() {
        let rows = [row(0x1000, 0x9F), row(0x10_0000, 0x100)];
        let mtrrs = [0u64; 3];
        let mut info = plan(&rows);
        info.last_error = 9;
        let mut fake = Fake::default();
        let (status, diag) = run(&mut info, &policy(&mtrrs), &mut fake);
        assert_eq!(status, ERROR_NONE);
        assert_eq!(diag, Diagnostics { stage: 8, inner_error: 0 });
        assert_ne!(info.flags & FLAG_CACHE_WB_VERIFIED, 0);
        assert_eq!(info.last_error, ERROR_NONE);
        assert_eq!(fake.calls, vec![(0x1000, 0x9F000), (0x10_0000, 0x10_0000)]);
    }

    #[test]
    fn a_non_wb_range_clears_the_flag_and_records_the_reason() {
        let rows = [row(0x1000, 1), row(0x10_0000, 1)];
        let mtrrs = [0u64; 3];
        let mut info = plan(&rows);
        info.flags |= FLAG_CACHE_WB_VERIFIED;
        let mut fake = Fake { not_wb_at: Some(0x10_0000), ..Default::default() };
        let (status, diag) = run(&mut info, &policy(&mtrrs), &mut fake);
        assert_eq!(status, ERROR_CACHE_POLICY);
        assert_eq!(diag, Diagnostics { stage: 6, inner_error: 9 });
        assert_eq!(info.flags & FLAG_CACHE_WB_VERIFIED, 0);
        assert_eq!(info.last_error, ERROR_CACHE_POLICY);
    }

    #[test]
    fn ledger_mismatches_are_recorded() {
        let rows = [row(0x1000, 1)];
        let mtrrs = [0u64; 3];
        let mut info = plan(&rows);
        info.total_pages += 1;
        let (status, diag) = run(&mut info, &policy(&mtrrs), &mut Fake::default());
        assert_eq!((status, diag.stage, info.last_error), (ERROR_LEDGER, 8, ERROR_LEDGER));

        let mut info = plan(&rows);
        let (status, diag) = run(&mut info, &policy(&mtrrs), &mut Fake { alias_shift: 0x1000, ..Default::default() });
        assert_eq!((status, diag.stage), (ERROR_LEDGER, 5));

        let unsorted = [row(0x10_0000, 1), row(0x1000, 1)];
        let mut info = plan(&unsorted);
        assert_eq!(run(&mut info, &policy(&mtrrs), &mut Fake::default()).0, ERROR_LEDGER);
    }

    #[test]
    fn bad_inputs_leave_the_plan_untouched() {
        let rows = [row(0x1000, 1)];
        let mtrrs = [0u64; 3];
        let mut info = plan(&rows);
        let mut cache = policy(&mtrrs);
        cache.physical_address_bits = 40;
        assert_eq!(run(&mut info, &cache, &mut Fake::default()).0, ERROR_CACHE_POLICY);
        assert_eq!(info.last_error, 0);

        let mut cache = policy(&mtrrs);
        cache.flags &= !POLICY_PAT0_WB;
        assert_eq!(run(&mut info, &cache, &mut Fake::default()).0, ERROR_CACHE_POLICY);

        info.reserved = 1;
        assert_eq!(run(&mut info, &policy(&mtrrs), &mut Fake::default()).0, ERROR_LEDGER);
        assert_eq!(info.last_error, 0);

        let mut diag = Diagnostics::default();
        // SAFETY: rejected before any access.
        assert_eq!(unsafe { validate(0, 8, &mut Fake::default(), &mut diag) }, ERROR_INPUT);
        assert_eq!(diag.stage, 1);
    }

    #[test]
    fn the_policy_may_not_overlap_the_plan() {
        let rows = [row(0x1000, 1)];
        let mut info = plan(&rows);
        let mut cache = policy(&[0u64; 3]);
        // MTRR table pointing into the plan record.
        cache.ranges_pointer = &*info as *const DirectMapInfo as u64;
        assert_eq!(run(&mut info, &cache, &mut Fake::default()).0, ERROR_ALIAS);
        assert_eq!(info.last_error, 0);
    }
}
