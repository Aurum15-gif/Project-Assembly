//! The direct-map page-table resolver (ported from `direct_map_resolve_table`
//! in `kernel/mm/direct_map.asm`).
//!
//! Same ABI as the UEFI identity resolver, for walking the kernel root after
//! the CR3 handoff. It refuses unless the context is valid, the install
//! record is VALID|BUILT_INACTIVE without FAILED or PARTIAL, the plan is
//! VALID and WB-verified, and the live CR3 root (PCID and bit 63 masked) is
//! the install root, so the direct map is the live translation. The page
//! must lie wholly inside one planned range. Read-only.

use core::ptr;

pub const RESOLVER_CONTEXT_VALID: u32 = 1;
pub const INSTALL_FLAG_VALID: u32 = 1 << 0;
pub const INSTALL_FLAG_BUILT_INACTIVE: u32 = 1 << 3;
pub const INSTALL_FLAG_FAILED: u32 = 1 << 4;
pub const INSTALL_FLAG_PARTIAL: u32 = 1 << 5;
pub const FLAG_VALID: u32 = 1 << 0;
pub const FLAG_CACHE_WB_VERIFIED: u32 = 1 << 3;
pub const MAX_RANGES: u32 = 1024;

/// `DIRECT_MAP_RESOLVER_CONTEXT` (24 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct ResolverContext {
    pub plan_info: u64,
    pub install_info: u64,
    pub flags: u32,
    pub reserved: u32,
}

/// The leading fields of `DIRECT_MAP_INSTALL_INFO` the resolver reads.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct InstallHead {
    pub flags: u32,
    pub last_error: u32,
    pub root_physical: u64,
}

/// `DIRECT_MAP_INFO` (72 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct DirectMapInfo {
    pub flags: u32,
    pub last_error: u32,
    pub range_count: u32,
    pub range_capacity: u32,
    pub ranges_pointer: u64,
    pub virtual_base: u64,
    pub total_pages: u64,
    pub total_bytes: u64,
    pub highest_physical_end: u64,
    pub physical_address_bits: u32,
    pub virtual_address_bits: u32,
    pub level_count: u32,
    pub reserved: u32,
}

/// `DIRECT_MAP_RANGE` (32 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct DirectMapRange {
    pub physical_base: u64,
    pub virtual_base: u64,
    pub page_count: u64,
    pub flags: u32,
    pub reserved: u32,
}

const _: () = {
    assert!(core::mem::size_of::<ResolverContext>() == 24);
    assert!(core::mem::size_of::<DirectMapInfo>() == 72);
    assert!(core::mem::size_of::<DirectMapRange>() == 32);
};

fn aligned(address: u64) -> bool {
    address != 0 && address & 7 == 0
}

/// Resolve `page` to its direct-map alias, or zero. `cr3` is the live CR3.
///
/// # Safety
/// A non-null, aligned context must name readable records, and the range
/// array they describe must be readable once validated.
pub unsafe fn resolve(page: u64, context: u64, cr3: u64) -> u64 {
    // SAFETY: forwarded caller contract.
    unsafe { lookup(page, context, cr3) }.unwrap_or(0)
}

unsafe fn lookup(page: u64, context: u64, cr3: u64) -> Option<u64> {
    if page & 0xFFF != 0 || !aligned(context) {
        return None;
    }
    // SAFETY (whole body): each record is read only after its pointer check.
    unsafe {
        let c: ResolverContext = ptr::read(context as *const ResolverContext);
        if c.flags != RESOLVER_CONTEXT_VALID || c.reserved != 0 || !aligned(c.install_info) {
            return None;
        }
        let install: InstallHead = ptr::read(c.install_info as *const InstallHead);
        if install.flags & INSTALL_FLAG_VALID == 0
            || install.flags & INSTALL_FLAG_BUILT_INACTIVE == 0
            || install.flags & (INSTALL_FLAG_FAILED | INSTALL_FLAG_PARTIAL) != 0
            || !aligned(c.plan_info)
        {
            return None;
        }
        let plan: DirectMapInfo = ptr::read(c.plan_info as *const DirectMapInfo);
        if plan.flags & FLAG_VALID == 0 || plan.flags & FLAG_CACHE_WB_VERIFIED == 0 {
            return None;
        }
        let bits = plan.physical_address_bits;
        if !(32..=52).contains(&bits) {
            return None;
        }
        // The live root must be the root the direct map was installed into.
        let mask = ((1u64 << bits) - 1) & !0xFFF;
        if cr3 & mask != install.root_physical || page > mask {
            return None;
        }
        let count = plan.range_count;
        if count > plan.range_capacity || count > MAX_RANGES || !aligned(plan.ranges_pointer) {
            return None;
        }
        for n in 0..u64::from(count) {
            let range: DirectMapRange = ptr::read((plan.ranges_pointer + n * 32) as *const DirectMapRange);
            if page < range.physical_base {
                continue;
            }
            if range.page_count >> 52 != 0 {
                return None;
            }
            let end = (range.page_count << 12).checked_add(range.physical_base)?;
            if page >= end {
                continue;
            }
            // The whole 4-KiB page must lie inside the planned extent.
            if page.checked_add(4096)? > end {
                return None;
            }
            let alias = range.virtual_base.checked_add(page - range.physical_base)?;
            return (alias != 0).then_some(alias);
        }
        None
    }
}

#[cfg(target_os = "none")]
pub(crate) use kernel::direct_map_resolve_table;

#[cfg(not(test))]
mod kernel {
    /// Kernel ABI (unchanged): RDI = physical table page, RSI =
    /// `DIRECT_MAP_RESOLVER_CONTEXT*`; RAX = direct-map alias or zero.
    ///
    /// # Safety
    /// As for [`super::resolve`].
    #[no_mangle]
    pub unsafe extern "sysv64" fn direct_map_resolve_table(page: u64, context: u64) -> u64 {
        let cr3: u64;
        // SAFETY: CPL0 read of CR3.
        unsafe { core::arch::asm!("mov {}, cr3", out(reg) cr3, options(nomem, nostack, preserves_flags)) };
        // SAFETY: forwarded caller contract.
        unsafe { super::resolve(page, context, cr3) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROOT: u64 = 0x10_0000;
    const BASE: u64 = 0xFFFF_8800_0000_0000;

    struct World {
        ctx: Box<ResolverContext>,
        install: Box<InstallHead>,
        plan: Box<DirectMapInfo>,
        ranges: Vec<DirectMapRange>,
    }

    fn world() -> World {
        let ranges = vec![
            DirectMapRange { physical_base: 0x1000, virtual_base: BASE + 0x1000, page_count: 0x9F, ..Default::default() },
            DirectMapRange { physical_base: 0x10_0000, virtual_base: BASE + 0x10_0000, page_count: 0x100, ..Default::default() },
        ];
        let install = Box::new(InstallHead { flags: INSTALL_FLAG_VALID | INSTALL_FLAG_BUILT_INACTIVE, root_physical: ROOT, ..Default::default() });
        let plan = Box::new(DirectMapInfo {
            flags: FLAG_VALID | FLAG_CACHE_WB_VERIFIED,
            range_count: 2,
            range_capacity: 4,
            ranges_pointer: ranges.as_ptr() as u64,
            physical_address_bits: 39,
            ..Default::default()
        });
        let ctx = Box::new(ResolverContext {
            plan_info: &*plan as *const _ as u64,
            install_info: &*install as *const _ as u64,
            flags: RESOLVER_CONTEXT_VALID,
            reserved: 0,
        });
        World { ctx, install, plan, ranges }
    }

    fn run(w: &World, page: u64, cr3: u64) -> u64 {
        // SAFETY: the test world holds every record.
        unsafe { resolve(page, &*w.ctx as *const _ as u64, cr3) }
    }

    #[test]
    fn resolves_pages_inside_planned_ranges_when_the_root_is_live() {
        let w = world();
        assert_eq!(run(&w, 0x10_F000, ROOT | 0x18 | (1 << 63)), BASE + 0x10_F000);
        assert_eq!(run(&w, 0x9F000, ROOT), BASE + 0x9F000);
        assert_eq!(run(&w, 0xA0000, ROOT), 0, "a gap between ranges");
        assert_eq!(run(&w, 0x10_F000, 0x20_0000), 0, "another root is live");
        assert_eq!(run(&w, 0x10_F800, ROOT), 0, "unaligned page");
        assert_eq!(w.ranges.len(), 2);
    }

    #[test]
    fn refuses_unready_records() {
        let mut w = world();
        w.install.flags |= INSTALL_FLAG_PARTIAL;
        assert_eq!(run(&w, 0x10_0000, ROOT), 0);
        let mut w = world();
        w.plan.flags &= !FLAG_CACHE_WB_VERIFIED;
        assert_eq!(run(&w, 0x10_0000, ROOT), 0);
        let mut w = world();
        w.plan.range_count = 5;
        assert_eq!(run(&w, 0x10_0000, ROOT), 0);
        let mut w = world();
        w.ctx.reserved = 1;
        assert_eq!(run(&w, 0x10_0000, ROOT), 0);
        let mut w = world();
        w.plan.physical_address_bits = 20;
        assert_eq!(run(&w, 0x10_0000, ROOT), 0);
        // SAFETY: a null context is refused before any read.
        assert_eq!(unsafe { resolve(0x1000, 0, ROOT) }, 0);
    }
}
