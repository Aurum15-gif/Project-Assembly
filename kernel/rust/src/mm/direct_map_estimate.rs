//! Direct-map installation budget and target validation (ported from
//! `direct_map_install_estimate` and `direct_map_install_target_validate` in
//! `kernel/mm/direct_map_install.asm`).
//!
//! The estimate splits every planned extent into 4-KiB prefix and suffix
//! leaves around 2-MiB interiors, and counts the translation-table pages an
//! empty target root needs, deduplicating tables shared by sorted extents.

use super::bucket_delta::bucket_delta;
use super::direct_map_address::{FLAG_PLAN_ONLY, RANGE_FLAG_VALID};
use super::direct_map_resolver::{DirectMapInfo, DirectMapRange, FLAG_CACHE_WB_VERIFIED, FLAG_VALID, MAX_RANGES};

pub const INSTALL_ERROR_INPUT: u32 = 1;
pub const INSTALL_ERROR_PLAN: u32 = 5;
pub const INSTALL_ERROR_OVERFLOW: u32 = 12;

pub const OWNER_RAM: u32 = 0x444D_4150; // "DMAP"
pub const MAP_FLAG_WRITE: u32 = 1 << 0;
pub const MAP_FLAG_NX: u32 = 1 << 2;
pub const MAP_FLAG_LARGE_2M: u32 = 1 << 3;

const PAGE_SHIFT: u32 = 12;
const LARGE_MASK: u64 = 0x1F_FFFF;
const LARGE_PAGES: u64 = 512;

/// The estimate's three published counts.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Estimate {
    pub leaves_4k: u64,
    pub leaves_2m: u64,
    pub table_pages: u64,
}

fn canonical(address: u64, bits: u32) -> bool {
    let unused = 64 - bits;
    (((address << unused) as i64) >> unused) as u64 == address
}

/// Per-level bucket tracker: the last bucket touched, once any.
#[derive(Default)]
struct Level {
    previous: Option<u64>,
    tables: u64,
}

impl Level {
    fn add(&mut self, start: u64, end: u64, shift: u32) -> Result<(), u32> {
        let (count, last) = bucket_delta(start, end, shift, self.previous).ok_or(INSTALL_ERROR_PLAN)?;
        self.tables = self.tables.checked_add(count).ok_or(INSTALL_ERROR_OVERFLOW)?;
        self.previous = Some(last);
        Ok(())
    }
}

/// Estimate the leaves and table pages needed to install the plan at `info`.
///
/// # Safety
/// A non-null, aligned `info` must be a readable `DIRECT_MAP_INFO` whose
/// ranges pointer, once validated, names readable rows for its count.
pub unsafe fn estimate(info: u64) -> Result<Estimate, u32> {
    if info == 0 || info & 7 != 0 {
        return Err(INSTALL_ERROR_INPUT);
    }
    // SAFETY: aligned, readable plan record (caller contract).
    let plan: DirectMapInfo = unsafe { core::ptr::read(info as *const DirectMapInfo) };
    let required = FLAG_VALID | FLAG_PLAN_ONLY | FLAG_CACHE_WB_VERIFIED;
    let rows = plan.ranges_pointer;
    if plan.flags & required != required
        || plan.reserved != 0
        || plan.range_count == 0
        || plan.range_count > MAX_RANGES
        || plan.range_count > plan.range_capacity
        || rows == 0
        || rows & 7 != 0
    {
        return Err(INSTALL_ERROR_PLAN);
    }
    let mut leaves_4k = 0u64;
    let mut leaves_2m = 0u64;
    let (mut pd, mut pdpt, mut pml4, mut pt) = (Level::default(), Level::default(), Level::default(), Level::default());
    let mut previous_end: Option<u64> = None;
    for index in 0..u64::from(plan.range_count) {
        // SAFETY: index < count <= capacity readable rows.
        let row: DirectMapRange = unsafe { core::ptr::read((rows + index * 32) as *const DirectMapRange) };
        let base = row.physical_base;
        let pages = row.page_count;
        if pages == 0 || base & 0xFFF != 0 || row.flags != RANGE_FLAG_VALID || row.reserved != 0 {
            return Err(INSTALL_ERROR_PLAN);
        }
        if previous_end.is_some_and(|end| base < end) {
            return Err(INSTALL_ERROR_PLAN);
        }
        if pages >> 52 != 0 {
            return Err(INSTALL_ERROR_OVERFLOW);
        }
        let length = pages << PAGE_SHIFT;
        let end = base.checked_add(length).ok_or(INSTALL_ERROR_OVERFLOW)?;
        if !(32..=52).contains(&plan.physical_address_bits) || (end - 1) >> plan.physical_address_bits != 0 {
            return Err(INSTALL_ERROR_PLAN);
        }
        let va_start = plan.virtual_base.checked_add(base).ok_or(INSTALL_ERROR_OVERFLOW)?;
        let va_end = va_start.checked_add(length).ok_or(INSTALL_ERROR_OVERFLOW)?;
        if !matches!(plan.virtual_address_bits, 48 | 57)
            || !canonical(va_start, plan.virtual_address_bits)
            || !canonical(va_end - 1, plan.virtual_address_bits)
        {
            return Err(INSTALL_ERROR_PLAN);
        }
        previous_end = Some(end);

        let offset = base & LARGE_MASK;
        let prefix = if offset == 0 { 0 } else { ((LARGE_MASK + 1 - offset) >> PAGE_SHIFT).min(pages) };
        let rest = pages - prefix;
        let interior = rest / LARGE_PAGES;
        let suffix = rest % LARGE_PAGES;
        leaves_4k = leaves_4k.checked_add(prefix + suffix).ok_or(INSTALL_ERROR_OVERFLOW)?;
        leaves_2m = leaves_2m.checked_add(interior).ok_or(INSTALL_ERROR_OVERFLOW)?;

        pd.add(va_start, va_end, 30)?;
        pdpt.add(va_start, va_end, 39)?;
        if plan.level_count == 5 {
            pml4.add(va_start, va_end, 48)?;
        }
        if prefix != 0 {
            pt.add(va_start, va_start + (prefix << PAGE_SHIFT), 21)?;
        }
        if suffix != 0 {
            pt.add(va_end - (suffix << PAGE_SHIFT), va_end, 21)?;
        }
    }
    let total_pages = leaves_2m
        .checked_mul(LARGE_PAGES)
        .and_then(|p| p.checked_add(leaves_4k))
        .ok_or(INSTALL_ERROR_OVERFLOW)?;
    if total_pages != plan.total_pages {
        return Err(INSTALL_ERROR_PLAN);
    }
    if total_pages >> 52 != 0 {
        return Err(INSTALL_ERROR_OVERFLOW);
    }
    if total_pages << PAGE_SHIFT != plan.total_bytes {
        return Err(INSTALL_ERROR_PLAN);
    }
    let table_pages = pd
        .tables
        .checked_add(pdpt.tables)
        .and_then(|t| t.checked_add(pml4.tables))
        .and_then(|t| t.checked_add(pt.tables))
        .ok_or(INSTALL_ERROR_OVERFLOW)?;
    Ok(Estimate { leaves_4k, leaves_2m, table_pages })
}

/// Whether `physical` may be mapped as one direct-map leaf of the kind named
/// by `map_flags`, owned by `owner`, at exactly its planned alias.
///
/// # Safety
/// `info` is null or a readable direct-map plan record.
pub unsafe fn target_valid(
    physical: u64, owner: u32, map_flags: u32, info: u64, translate: impl FnOnce(u64, u64, u64) -> Result<u64, u32>,
) -> bool {
    if info == 0 {
        return false;
    }
    // SAFETY: readable plan record (caller contract).
    let plan: DirectMapInfo = unsafe { core::ptr::read_unaligned(info as *const DirectMapInfo) };
    let required = FLAG_VALID | FLAG_PLAN_ONLY | FLAG_CACHE_WB_VERIFIED;
    if plan.flags & required != required || owner != OWNER_RAM {
        return false;
    }
    let size = match map_flags {
        f if f == MAP_FLAG_WRITE | MAP_FLAG_NX => 0x1000,
        f if f == MAP_FLAG_WRITE | MAP_FLAG_NX | MAP_FLAG_LARGE_2M => 0x20_0000,
        _ => return false,
    };
    match (translate(info, physical, size), plan.virtual_base.checked_add(physical)) {
        (Ok(alias), Some(expected)) => alias == expected,
        _ => false,
    }
}

#[cfg(not(test))]
mod kernel {
    /// Kernel ABI (unchanged): RDI = `DIRECT_MAP_INFO*`, RSI =
    /// `DIRECT_MAP_INSTALL_INFO*`; EAX = `DIRECT_MAP_INSTALL_ERROR_*`. Only
    /// the three estimate fields of the install record are written.
    ///
    /// # Safety
    /// As for [`super::estimate`]; `install` must name a writable record.
    #[no_mangle]
    pub unsafe extern "sysv64" fn direct_map_install_estimate(info: u64, install: u64) -> u32 {
        if install == 0 || install & 7 != 0 {
            return super::INSTALL_ERROR_INPUT;
        }
        // SAFETY: forwarded caller contract.
        match unsafe { super::estimate(info) } {
            Ok(e) => {
                let out = install as *mut u64;
                // SAFETY: expected_4k_leaves, expected_2m_leaves and
                // estimated_table_pages sit at byte offsets 16, 24 and 32.
                unsafe {
                    out.add(2).write(e.leaves_4k);
                    out.add(3).write(e.leaves_2m);
                    out.add(4).write(e.table_pages);
                }
                0
            }
            Err(status) => status,
        }
    }

    /// Kernel target-validator callback (unchanged): RDI = physical base,
    /// ESI = owner, EDX = map flags, RCX = `DIRECT_MAP_INFO*` cookie; RAX =
    /// 1 when the leaf is allowed, else 0.
    ///
    /// # Safety
    /// `info` is null or a readable direct-map plan record.
    #[no_mangle]
    pub unsafe extern "sysv64" fn direct_map_install_target_validate(physical: u64, owner: u32, map_flags: u32, info: u64) -> u64 {
        let translate = |info: u64, physical: u64, length: u64| {
            let out = 0u64;
            // SAFETY: a private aligned stack slot disjoint from the plan.
            unsafe { crate::mm::direct_map_address::plan_address(info, physical, length, &out as *const u64 as u64) }
        };
        // SAFETY: forwarded caller contract.
        u64::from(unsafe { super::target_valid(physical, owner, map_flags, info, translate) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE4: u64 = 0xFFFF_8000_0000_0000;
    const BASE5: u64 = 0xFF00_0000_0000_0000;

    fn row(physical: u64, pages: u64, base: u64) -> DirectMapRange {
        DirectMapRange { physical_base: physical, virtual_base: base + physical, page_count: pages, flags: RANGE_FLAG_VALID, reserved: 0 }
    }

    fn plan(rows: &[DirectMapRange], levels: u32) -> Box<DirectMapInfo> {
        let pages: u64 = rows.iter().map(|r| r.page_count).sum();
        Box::new(DirectMapInfo {
            flags: FLAG_VALID | FLAG_PLAN_ONLY | FLAG_CACHE_WB_VERIFIED,
            range_count: rows.len() as u32,
            range_capacity: rows.len() as u32,
            ranges_pointer: rows.as_ptr() as u64,
            virtual_base: if levels == 5 { BASE5 } else { BASE4 },
            total_pages: pages,
            total_bytes: pages << 12,
            physical_address_bits: 46,
            virtual_address_bits: if levels == 5 { 57 } else { 48 },
            level_count: levels,
            ..Default::default()
        })
    }

    fn run(info: &DirectMapInfo) -> Result<Estimate, u32> {
        // SAFETY: test records.
        unsafe { estimate(info as *const _ as u64) }
    }

    #[test]
    fn splits_extents_and_counts_tables() {
        // 1 MiB prefix, two 2-MiB interiors and a 512-KiB suffix.
        let rows = [row(0x10_0000, 0x580, BASE4)];
        let e = run(&plan(&rows, 4)).unwrap();
        assert_eq!((e.leaves_4k, e.leaves_2m), (0x100 + 0x80, 2));
        // One PD, one PDPT, a PT for the prefix and one for the suffix.
        assert_eq!(e.table_pages, 4);
    }

    #[test]
    fn shares_tables_between_sorted_extents() {
        let rows = [row(0x1000, 0x9F, BASE4), row(0x10_0000, 0x100, BASE4)];
        let e = run(&plan(&rows, 4)).unwrap();
        assert_eq!((e.leaves_4k, e.leaves_2m), (0x19F, 0));
        assert_eq!(e.table_pages, 3, "one PD, PDPT and PT serve both extents");
        let five = [row(0x1000, 1, BASE5)];
        assert_eq!(run(&plan(&five, 5)).unwrap().table_pages, 4);
    }

    #[test]
    fn rejects_corrupt_plans() {
        let rows = [row(0x1000, 1, BASE4)];
        let mut p = plan(&rows, 4);
        p.flags &= !FLAG_CACHE_WB_VERIFIED;
        assert_eq!(run(&p), Err(INSTALL_ERROR_PLAN));
        let mut p = plan(&rows, 4);
        p.total_bytes += 1;
        assert_eq!(run(&p), Err(INSTALL_ERROR_PLAN));
        let overlapping = [row(0x1000, 2, BASE4), row(0x2000, 1, BASE4)];
        assert_eq!(run(&plan(&overlapping, 4)), Err(INSTALL_ERROR_PLAN));
        let wide = [row(1 << 46, 1, BASE4)];
        assert_eq!(run(&plan(&wide, 4)), Err(INSTALL_ERROR_PLAN));
        // SAFETY: rejected before any access.
        assert_eq!(unsafe { estimate(4) }, Err(INSTALL_ERROR_INPUT));
    }

    #[test]
    fn target_validator_requires_owner_kind_and_exact_alias() {
        let rows = [row(0x20_0000, 0x200, BASE4)];
        let p = plan(&rows, 4);
        let info = &*p as *const _ as u64;
        let exact = |_: u64, physical: u64, _: u64| Ok(BASE4 + physical);
        let leaf = MAP_FLAG_WRITE | MAP_FLAG_NX;
        // SAFETY: test record.
        assert!(unsafe { target_valid(0x20_0000, OWNER_RAM, leaf, info, exact) });
        // SAFETY: test record.
        assert!(unsafe { target_valid(0x20_0000, OWNER_RAM, leaf | MAP_FLAG_LARGE_2M, info, exact) });
        // SAFETY: test record.
        assert!(unsafe { !target_valid(0x20_0000, OWNER_RAM + 1, leaf, info, exact) });
        // SAFETY: test record.
        assert!(unsafe { !target_valid(0x20_0000, OWNER_RAM, MAP_FLAG_WRITE, info, exact) });
        // SAFETY: test record.
        assert!(unsafe { !target_valid(0x20_0000, OWNER_RAM, leaf, info, |_, p, _| Ok(BASE4 + p + 0x1000)) });
        // SAFETY: test record.
        assert!(unsafe { !target_valid(0x20_0000, OWNER_RAM, leaf, info, |_, _, _| Err(8)) });
        // SAFETY: test record.
        assert!(unsafe { !target_valid(0x20_0000, OWNER_RAM, leaf, 0, exact) });
    }
}
