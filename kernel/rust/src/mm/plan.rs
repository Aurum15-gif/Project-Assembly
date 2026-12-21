//! Read-only preflight for mapping one 4-KiB or 2-MiB page (ported from
//! `paging_plan_map` / `paging_plan_map_4k` in `kernel/mm/paging.asm`).
//!
//! The planner validates the edit context and request, checks the guard and
//! aperture registries, asks the target validator about the exact page, then
//! walks the target root to find the first missing table or the empty leaf
//! slot, aggregating ancestor RW/US/NX rights. It never allocates, writes a
//! table entry, changes CR* or touches the TLB; a plan is only a snapshot the
//! commit backends revalidate under the lock.

use core::ptr;

use super::records::{PagingEditContext, PagingEditPlan, PagingInfo, PAGING_FLAG_VALID};
use super::walk::{ERROR_ALIGNMENT, ERROR_INPUT, ERROR_NONCANONICAL, ERROR_NONE, ERROR_RESERVED, ERROR_RESOLVER,
    ERROR_UNSUPPORTED, FLAG_LA57, FLAG_NXE};

pub const ERROR_MAP_CONFLICT: u32 = 11;
pub const ERROR_MAP_PERMISSION: u32 = 12;
pub const ERROR_MAP_TARGET: u32 = 13;
pub const ERROR_MAP_CONTEXT: u32 = 14;
const APERTURE_ERROR_RESERVED: u32 = 53;

pub const MAP_FLAG_WRITE: u32 = 1 << 0;
pub const MAP_FLAG_USER: u32 = 1 << 1;
pub const MAP_FLAG_NX: u32 = 1 << 2;
pub const MAP_FLAG_LARGE_2M: u32 = 1 << 3;
pub const MAP_FLAG_PWT: u32 = 1 << 4;
pub const MAP_FLAG_PCD: u32 = 1 << 5;
const MAP_FLAG_CACHE_MASK: u32 = MAP_FLAG_PWT | MAP_FLAG_PCD;
const MAP_FLAG_MASK: u32 = 0x3F;
pub(crate) const PLAN_FLAG_VALID: u32 = 1 << 0;
pub(crate) const PLAN_FLAG_MISSING: u32 = 1 << 1;
pub(crate) const EDIT_CONTEXT_VALID: u32 = 1 << 0;
const ENTRY_ADDRESS: u64 = 0x000F_FFFF_FFFF_F000;

/// The services the planner calls; tests supply fakes.
pub trait PlanPlatform {
    fn guard_check(&mut self, root: u64, virtual_address: u64, length: u64) -> u32;
    fn aperture_check(&mut self, root: u64, virtual_address: u64, length: u64) -> u32;
    fn aperture_authorize(&mut self, edit: u64, virtual_address: u64, physical: u64, flags: u32, length: u64) -> u32;
    /// `target_validator(physical, owner, flags, cookie) == 1`.
    fn target_valid(&mut self, validator: u64, physical: u64, owner: u32, flags: u32, cookie: u64) -> bool;
    /// `table_resolver(table, cookie)`.
    fn resolve(&mut self, resolver: u64, table: u64, cookie: u64) -> u64;
}

fn canonical(address: u64, bits: u32) -> bool {
    let shift = 64 - bits;
    (((address << shift) as i64) >> shift) as u64 == address
}

fn record(address: u64, bytes: usize) -> bool {
    address != 0 && address % 8 == 0 && address.checked_add(bytes as u64).is_some()
}

/// Plan mapping `virtual_address` to `physical` with `flags` through the
/// edit context at `edit`, writing the plan to `out`. Returns 0 or a
/// `PAGING_ERROR_*` code, recorded in the context's `PAGING_INFO.last_error`
/// once that record is validated.
///
/// # Safety
/// `edit` must name a readable edit context and `out` a writable plan; the
/// records they name must be valid once validated.
pub unsafe fn plan<P: PlanPlatform>(p: &mut P, edit: u64, virtual_address: u64, physical: u64, flags: u32, out: &mut PagingEditPlan) -> u32 {
    *out = PagingEditPlan::default();
    let mut info_address = 0;
    // SAFETY: forwarded caller contract.
    let status = match unsafe { run(p, edit, virtual_address, physical, flags, out, &mut info_address) } {
        Ok(()) => ERROR_NONE,
        Err(status) => status,
    };
    if info_address != 0 {
        // SAFETY: a validated PAGING_INFO record.
        unsafe { (*(info_address as *mut PagingInfo)).last_error = status };
    }
    status
}

#[allow(clippy::too_many_arguments)]
unsafe fn run<P: PlanPlatform>(
    p: &mut P,
    edit_address: u64,
    va: u64,
    pa: u64,
    flags: u32,
    out: &mut PagingEditPlan,
    info_address: &mut u64,
) -> Result<(), u32> {
    // SAFETY (whole body): the edit context is readable per the caller;
    // its PAGING_INFO is read only after its record check.
    unsafe {
        let edit: PagingEditContext = ptr::read(edit_address as *const PagingEditContext);
        if edit.flags != EDIT_CONTEXT_VALID || !record(edit.paging_info, core::mem::size_of::<PagingInfo>()) {
            return Err(ERROR_MAP_CONTEXT);
        }
        *info_address = edit.paging_info;
        let info: PagingInfo = ptr::read(edit.paging_info as *const PagingInfo);
        if info.flags & PAGING_FLAG_VALID == 0 || edit.table_resolver == 0 || edit.target_validator == 0 || edit.target_owner_id == 0 {
            return Err(ERROR_MAP_CONTEXT);
        }
        // Only W/U/NX, a 2-MiB leaf, and PAT index 0 (WB) or 3 (UC).
        let cache = flags & MAP_FLAG_CACHE_MASK;
        if flags & !MAP_FLAG_MASK != 0 || (cache != 0 && cache != MAP_FLAG_CACHE_MASK) {
            return Err(ERROR_INPUT);
        }
        let large = flags & MAP_FLAG_LARGE_2M != 0;
        let (leaf_level, size) = if large { (2u32, 0x20_0000u64) } else { (1, 4096) };
        if va & (size - 1) != 0 || pa & (size - 1) != 0 {
            return Err(ERROR_ALIGNMENT);
        }
        let la57 = info.flags & FLAG_LA57 != 0;
        match (info.level_count, info.virtual_address_bits, la57) {
            (4, 48, false) | (5, 57, true) => {}
            _ => return Err(ERROR_MAP_CONTEXT),
        }
        let bits = info.physical_address_bits;
        if !(32..=52).contains(&bits) {
            return Err(ERROR_MAP_CONTEXT);
        }
        let root = info.root_physical;
        if root & 0xFFF != 0 {
            return Err(ERROR_ALIGNMENT);
        }
        let limit = (1u64 << bits) - 1;
        // The raw CR3 must agree with the captured root and fit MAXPHYADDR.
        if root > limit || info.reserved != 0 || info.cr3_raw & !limit & !0xFFF != 0 || info.cr3_raw & !0xFFF != root {
            return Err(ERROR_MAP_CONTEXT);
        }
        if !canonical(va, info.virtual_address_bits) {
            return Err(ERROR_NONCANONICAL);
        }
        if pa >> bits != 0 || (flags & MAP_FLAG_NX != 0 && info.flags & FLAG_NXE == 0) {
            return Err(ERROR_MAP_CONTEXT);
        }
        // Guarded ranges and root-scoped aperture reservations.
        check(p.guard_check(root, va, size))?;
        match p.aperture_check(root, va, size) {
            0 if edit.reserved != 0 => return Err(ERROR_MAP_CONTEXT),
            0 => {}
            APERTURE_ERROR_RESERVED => check(p.aperture_authorize(edit_address, va, pa, flags, size))?,
            status => return Err(status),
        }
        if !p.target_valid(edit.target_validator, pa, edit.target_owner_id, flags, edit.target_cookie) {
            return Err(ERROR_MAP_TARGET);
        }
        // The snapshot: the leaf uses only supported policy bits.
        let mut leaf = pa | 1;
        for (flag, bit) in [
            (MAP_FLAG_LARGE_2M, 0x80),
            (MAP_FLAG_WRITE, 2),
            (MAP_FLAG_USER, 4),
            (MAP_FLAG_PWT, 1 << 3),
            (MAP_FLAG_PCD, 1 << 4),
            (MAP_FLAG_NX, 1 << 63),
        ] {
            if flags & flag != 0 {
                leaf |= bit;
            }
        }
        *out = PagingEditPlan {
            virtual_address: va,
            physical_address: pa,
            leaf_entry: leaf,
            level_count: info.level_count,
            map_flags: flags,
            owner_id: edit.target_owner_id,
            root_physical: root,
            cr3_raw: info.cr3_raw,
            ..Default::default()
        };
        let levels = info.level_count as usize;
        for (ordinal, slot) in out.indices.iter_mut().take(levels).enumerate() {
            *slot = (va >> ((levels - 1 - ordinal) * 9 + 12)) & 0x1FF;
        }
        // Walk to the first empty slot; present ancestors only remove rights.
        let (mut writable, mut user, mut no_execute) = (true, true, false);
        let mut table = root;
        let mut level = info.level_count;
        loop {
            let index = (va >> ((level - 1) * 9 + 12)) & 0x1FF;
            let alias = p.resolve(edit.table_resolver, table, edit.resolver_cookie);
            let last = alias.checked_add(4095);
            if alias == 0
                || alias & 0xFFF != 0
                || !canonical(alias, info.virtual_address_bits)
                || !last.is_some_and(|last| canonical(last, info.virtual_address_bits))
            {
                return Err(ERROR_RESOLVER);
            }
            let entry = ptr::read_volatile((alias + index * 8) as *const u64);
            if entry & 1 == 0 {
                // A non-present slot must be clean (no software metadata).
                if entry != 0 {
                    return Err(ERROR_RESERVED);
                }
                out.parent_table_physical = table;
                if level != leaf_level {
                    out.missing_level = level;
                } else if large {
                    // A 2-MiB leaf goes through the full commit with no new table.
                    out.missing_level = 2;
                }
                break;
            }
            if entry >> 63 != 0 {
                if info.flags & FLAG_NXE == 0 {
                    return Err(ERROR_RESERVED);
                }
                no_execute = true;
            }
            if entry & 0x7FF0_0000_0000_0000 != 0 || entry & ENTRY_ADDRESS & !(limit & ENTRY_ADDRESS) != 0 {
                return Err(ERROR_RESERVED);
            }
            if level == leaf_level {
                return Err(ERROR_MAP_CONFLICT);
            }
            // Dirty and Global are reserved in non-leaf entries.
            if entry & ((1 << 6) | (1 << 8)) != 0 {
                return Err(ERROR_RESERVED);
            }
            if entry & 0x80 != 0 {
                // Existing large pages are never demoted.
                return Err(if level == 2 || level == 3 { ERROR_UNSUPPORTED } else { ERROR_RESERVED });
            }
            writable &= entry & 2 != 0;
            user &= entry & 4 != 0;
            table = entry & ENTRY_ADDRESS;
            level -= 1;
            if level == 0 {
                return Err(ERROR_MAP_CONTEXT);
            }
        }
        if (flags & MAP_FLAG_WRITE != 0 && !writable)
            || (flags & MAP_FLAG_USER != 0 && !user)
            || (flags & MAP_FLAG_NX == 0 && no_execute)
        {
            return Err(ERROR_MAP_PERMISSION);
        }
        out.plan_flags = PLAN_FLAG_VALID | if out.missing_level != 0 { PLAN_FLAG_MISSING } else { 0 };
        Ok(())
    }
}

fn check(status: u32) -> Result<(), u32> {
    if status == 0 { Ok(()) } else { Err(status) }
}

#[cfg(target_os = "none")]
pub(crate) use kernel::paging_plan_map_4k;

#[cfg(not(test))]
mod kernel {
    use super::*;

    extern "sysv64" {
        fn paging_guard_check_range(root: u64, virtual_address: u64, length: u64) -> u32;
        fn paging_aperture_check_range(root: u64, virtual_address: u64, length: u64) -> u32;
        fn paging_aperture_authorize_plan(edit: u64, virtual_address: u64, physical: u64, flags: u32, length: u64) -> u32;
    }

    type Validator = unsafe extern "sysv64" fn(u64, u32, u32, u64) -> u32;
    type Resolver = unsafe extern "sysv64" fn(u64, u64) -> u64;

    struct Kernel;

    impl PlanPlatform for Kernel {
        fn guard_check(&mut self, root: u64, virtual_address: u64, length: u64) -> u32 {
            // SAFETY: read-only registry check.
            unsafe { paging_guard_check_range(root, virtual_address, length) }
        }
        fn aperture_check(&mut self, root: u64, virtual_address: u64, length: u64) -> u32 {
            // SAFETY: read-only registry check.
            unsafe { paging_aperture_check_range(root, virtual_address, length) }
        }
        fn aperture_authorize(&mut self, edit: u64, virtual_address: u64, physical: u64, flags: u32, length: u64) -> u32 {
            // SAFETY: capability check over the validated edit context.
            unsafe { paging_aperture_authorize_plan(edit, virtual_address, physical, flags, length) }
        }
        fn target_valid(&mut self, validator: u64, physical: u64, owner: u32, flags: u32, cookie: u64) -> bool {
            // SAFETY: a nonzero validator with the documented ABI.
            unsafe { core::mem::transmute::<u64, Validator>(validator)(physical, owner, flags, cookie) == 1 }
        }
        fn resolve(&mut self, resolver: u64, table: u64, cookie: u64) -> u64 {
            // SAFETY: a nonzero resolver with the documented ABI.
            unsafe { core::mem::transmute::<u64, Resolver>(resolver)(table, cookie) }
        }
    }

    /// Kernel ABI (unchanged): RDI = `PAGING_EDIT_CONTEXT*`, RSI = virtual
    /// page, RDX = physical page, ECX = `PAGING_MAP_FLAG_*`, R8 =
    /// `PAGING_EDIT_PLAN*`; EAX = `PAGING_ERROR_*`.
    ///
    /// # Safety
    /// As for [`plan`].
    #[no_mangle]
    pub unsafe extern "sysv64" fn paging_plan_map_4k(edit: u64, virtual_address: u64, physical: u64, flags: u32, out: *mut PagingEditPlan) -> u32 {
        let size = core::mem::size_of::<PagingEditContext>() as u64;
        if edit == 0 || edit % 8 != 0 || edit.checked_add(size).is_none() || out.is_null() || out as usize % 8 != 0 {
            return ERROR_INPUT;
        }
        if (out as u64).checked_add(core::mem::size_of::<PagingEditPlan>() as u64).is_none() {
            return ERROR_INPUT;
        }
        // SAFETY: validated caller records.
        unsafe { plan(&mut Kernel, edit, virtual_address, physical, flags, &mut *out) }
    }

    /// The same planner under its size-neutral name.
    ///
    /// # Safety
    /// As for [`plan`].
    #[no_mangle]
    pub unsafe extern "sysv64" fn paging_plan_map(edit: u64, virtual_address: u64, physical: u64, flags: u32, out: *mut PagingEditPlan) -> u32 {
        // SAFETY: forwarded caller contract.
        unsafe { paging_plan_map_4k(edit, virtual_address, physical, flags, out) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[repr(C, align(4096))]
    struct Table([u64; 512]);

    struct Fake {
        guard: u32,
        aperture: u32,
        authorize: u32,
        target_ok: bool,
    }

    impl PlanPlatform for Fake {
        fn guard_check(&mut self, _: u64, _: u64, _: u64) -> u32 {
            self.guard
        }
        fn aperture_check(&mut self, _: u64, _: u64, _: u64) -> u32 {
            self.aperture
        }
        fn aperture_authorize(&mut self, _: u64, _: u64, _: u64, _: u32, length: u64) -> u32 {
            assert_eq!(length, 4096);
            self.authorize
        }
        fn target_valid(&mut self, _: u64, _: u64, owner: u32, _: u32, _: u64) -> bool {
            assert_eq!(owner, 5);
            self.target_ok
        }
        fn resolve(&mut self, _: u64, table: u64, _: u64) -> u64 {
            table
        }
    }

    const VA: u64 = 0x0000_7F12_3440_0000; // 2-MiB aligned

    fn idx(level: u32) -> usize {
        ((VA >> ((level - 1) * 9 + 12)) & 0x1FF) as usize
    }

    struct World {
        tables: Vec<Box<Table>>,
        info: Box<PagingInfo>,
        edit: Box<PagingEditContext>,
    }

    fn a<T>(t: &T) -> u64 {
        t as *const T as u64
    }

    /// Root and L3 present; L2 slot empty.
    fn world() -> World {
        let mut tables: Vec<Box<Table>> = (0..4).map(|_| Box::new(Table([0; 512]))).collect();
        let l3 = a(&*tables[1]);
        tables[0].0[idx(4)] = l3 | 7;
        let root = a(&*tables[0]);
        let info = Box::new(PagingInfo {
            flags: PAGING_FLAG_VALID | FLAG_NXE,
            level_count: 4,
            virtual_address_bits: 48,
            physical_address_bits: 52,
            root_physical: root,
            cr3_raw: root | 0x18,
            ..Default::default()
        });
        let edit = Box::new(PagingEditContext {
            paging_info: a(&*info),
            table_resolver: 1,
            target_validator: 1,
            target_owner_id: 5,
            flags: EDIT_CONTEXT_VALID,
            ..Default::default()
        });
        World { tables, info, edit }
    }

    fn fake() -> Fake {
        Fake { guard: 0, aperture: 0, authorize: 0, target_ok: true }
    }

    fn run(w: &World, f: &mut Fake, pa: u64, flags: u32) -> (u32, PagingEditPlan) {
        let mut out = PagingEditPlan::default();
        // SAFETY: the test world holds every record and table.
        let status = unsafe { plan(f, a(&*w.edit), VA, pa, flags, &mut out) };
        (status, out)
    }

    #[test]
    fn first_mapping_in_empty_root_reports_the_root_level() {
        let mut w = world();
        w.tables[0].0[idx(4)] = 0;
        let (status, p) = run(&w, &mut fake(), 0x55_5000, MAP_FLAG_WRITE | MAP_FLAG_NX);
        assert_eq!(status, 0);
        assert_eq!(p.plan_flags, PLAN_FLAG_VALID | PLAN_FLAG_MISSING);
        assert_eq!(p.missing_level, w.info.level_count);
        assert_eq!(p.parent_table_physical, w.info.root_physical);
    }

    #[test]
    fn plans_a_missing_path_with_all_indices() {
        let w = world();
        let (status, p) = run(&w, &mut fake(), 0x55_5000, MAP_FLAG_WRITE | MAP_FLAG_NX);
        assert_eq!(status, 0);
        assert_eq!((p.missing_level, p.parent_table_physical), (3, a(&*w.tables[1])));
        assert_eq!(p.plan_flags, PLAN_FLAG_VALID | PLAN_FLAG_MISSING);
        assert_eq!(p.leaf_entry, 0x55_5000 | 3 | (1 << 63));
        assert_eq!(&p.indices[..4], &[idx(4) as u64, idx(3) as u64, idx(2) as u64, idx(1) as u64]);
        assert_eq!((p.root_physical, p.cr3_raw, p.owner_id), (w.info.root_physical, w.info.cr3_raw, 5));
        assert_eq!(w.info.last_error, 0);
    }

    #[test]
    fn existing_path_and_2m_leaves() {
        let mut w = world();
        let (l2, l1) = (a(&*w.tables[2]), a(&*w.tables[3]));
        w.tables[1].0[idx(3)] = l2 | 7;
        let (status, p) = run(&w, &mut fake(), 0x20_0000, MAP_FLAG_LARGE_2M);
        assert_eq!((status, p.missing_level, p.parent_table_physical), (0, 2, l2));
        assert_eq!(p.leaf_entry, 0x20_0000 | 0x81);
        w.tables[2].0[idx(2)] = l1 | 7;
        let (status, p) = run(&w, &mut fake(), 0x55_5000, MAP_FLAG_USER | MAP_FLAG_PWT | MAP_FLAG_PCD);
        assert_eq!((status, p.missing_level, p.plan_flags, p.parent_table_physical), (0, 0, PLAN_FLAG_VALID, l1));
        assert_eq!(p.leaf_entry, 0x55_5000 | 1 | 4 | 8 | 16);
        assert_eq!(run(&w, &mut fake(), 0x20_0000, MAP_FLAG_LARGE_2M).0, ERROR_MAP_CONFLICT, "PT pointer is never replaced");
        w.tables[3].0[idx(1)] = 0x1003;
        assert_eq!(run(&w, &mut fake(), 0x55_5000, 0).0, ERROR_MAP_CONFLICT);
    }

    #[test]
    fn ancestor_rights_and_huge_pages_limit_the_plan() {
        let mut w = world();
        w.tables[0].0[idx(4)] &= !4; // supervisor-only ancestor
        assert_eq!(run(&w, &mut fake(), 0x55_5000, MAP_FLAG_USER).0, ERROR_MAP_PERMISSION);
        assert_eq!(w.info.last_error, ERROR_MAP_PERMISSION);
        w.tables[0].0[idx(4)] |= 1 << 63; // NX ancestor
        assert_eq!(run(&w, &mut fake(), 0x55_5000, 0).0, ERROR_MAP_PERMISSION);
        assert_eq!(run(&w, &mut fake(), 0x55_5000, MAP_FLAG_NX).0, 0);
        let mut w = world();
        w.tables[1].0[idx(3)] = 0x4000_0000 | 0x83;
        assert_eq!(run(&w, &mut fake(), 0x55_5000, 0).0, ERROR_UNSUPPORTED);
        w.tables[1].0[idx(3)] = 0x40; // nonzero non-present slot
        assert_eq!(run(&w, &mut fake(), 0x55_5000, 0).0, ERROR_RESERVED);
    }

    #[test]
    fn rejects_bad_requests_and_reports_registry_errors() {
        let mut w = world();
        assert_eq!(run(&w, &mut fake(), 0x55_5000, 0x40).0, ERROR_INPUT);
        assert_eq!(run(&w, &mut fake(), 0x55_5000, MAP_FLAG_PWT).0, ERROR_INPUT);
        assert_eq!(run(&w, &mut fake(), 0x55_5800, 0).0, ERROR_ALIGNMENT);
        assert_eq!(run(&w, &mut fake(), 0x10_0000, MAP_FLAG_LARGE_2M).0, ERROR_ALIGNMENT);
        let mut f = fake();
        f.target_ok = false;
        assert_eq!(run(&w, &mut f, 0x55_5000, 0).0, ERROR_MAP_TARGET);
        let mut f = fake();
        f.guard = 27;
        assert_eq!(run(&w, &mut f, 0x55_5000, 0).0, 27);
        let mut f = fake();
        f.aperture = APERTURE_ERROR_RESERVED;
        assert_eq!(run(&w, &mut f, 0x55_5000, 0).0, 0, "an authorized aperture slot");
        f.authorize = 54;
        assert_eq!(run(&w, &mut f, 0x55_5000, 0).0, 54);
        w.edit.reserved = 1;
        assert_eq!(run(&w, &mut fake(), 0x55_5000, 0).0, ERROR_MAP_CONTEXT, "aperture context without a reservation");
        w.edit.reserved = 0;
        w.info.flags &= !FLAG_NXE;
        assert_eq!(run(&w, &mut fake(), 0x55_5000, MAP_FLAG_NX).0, ERROR_MAP_CONTEXT);
        w.info.flags |= FLAG_NXE;
        w.info.cr3_raw += 0x1000;
        assert_eq!(run(&w, &mut fake(), 0x55_5000, 0).0, ERROR_MAP_CONTEXT);
        w.edit.flags = 0;
        assert_eq!(run(&w, &mut fake(), 0x55_5000, 0).0, ERROR_MAP_CONTEXT);
    }
}
