//! Transactional construction of 4-KiB and 2-MiB mappings in an inactive
//! root (ported from `kernel/mm/paging_commit_full.asm`).
//!
//! Every missing intermediate table is allocated, owner-checked, given a
//! verified writable alias and zeroed before any link is stored. All
//! callbacks, alias walks, re-plans and slot checks finish before the first
//! store; after it there is no callback or failure path. On failure every
//! allocated page is released in reverse order, and a failed release turns
//! the result into `COMMIT_ROLLBACK` (the page stays owned, never reused).
//!
//! An existing-path 4-KiB plan is delegated to the simple commit. The guarded
//! entry may borrow the global lock only through an exact alias-guard BEGIN
//! for the physical page and keeps that borrowed lock after publishing, so
//! the caller can refresh the root manifest before ending the guard.

use core::mem::size_of;

use super::commit::{self, CommitPlatform, Control, COMMIT_ACTIVE_ROOT, COMMIT_ALIAS, COMMIT_CONTEXT, COMMIT_IF_ENABLED,
    COMMIT_LOCKED, COMMIT_OWNER, COMMIT_STALE, COMMIT_UNSUPPORTED, PAGING_ERROR_INPUT, PAGING_ERROR_NONE, PLAN_FLAG_COMMITTED};
use super::records::{
    PagingCommitContext, PagingEditContext, PagingEditPlan, PagingInfo, PagingResult, PagingSpaceInfo,
    PAGING_COMMIT_CONTEXT_VALID, PAGING_FLAG_VALID, PAGING_RESULT_PRESENT, PAGING_RESULT_USER, PAGING_RESULT_WRITABLE,
};

pub const COMMIT_ALLOC: u32 = 23;
pub const COMMIT_ROLLBACK: u32 = 24;
pub const COMMIT_TABLE: u32 = 25;

const PAGE_OWNER_PAGE_TABLE: u32 = 2;
const PLAN_FLAG_VALID: u32 = 1 << 0;
const PLAN_FLAG_MISSING: u32 = 1 << 1;
const MAP_FLAG_LARGE_2M: u32 = 1 << 3;
const EDIT_CONTEXT_VALID: u32 = 1 << 0;
const TABLE_ALLOC_CONTEXT_VALID: u32 = 1 << 0;
const PAGING_FLAG_LA57: u32 = 1 << 2;
/// Non-leaf links stay permissive (P, RW, US; NX clear) so each leaf decides.
const LINK_FLAGS: u64 = 1 | 2 | 4;
const MAX_TABLES: usize = 4;

/// `PAGING_TABLE_ALLOC_CONTEXT` (40 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TableAllocContext {
    pub allocate_page: u64,
    pub allocate_cookie: u64,
    pub release_page: u64,
    pub release_cookie: u64,
    pub flags: u32,
    pub reserved: u32,
}

const _: () = assert!(size_of::<TableAllocContext>() == 40);

/// What the full commit needs beyond the simple commit's services.
pub trait FullPlatform: CommitPlatform {
    /// `paging_global_lock_is_owned() == 1`.
    fn lock_owned(&mut self) -> bool;
    /// `allocate_page(owner, cookie)`: `Some(page)` when EAX = 1.
    fn allocate(&mut self, allocate: u64, owner: u32, cookie: u64) -> Option<u64>;
    /// `release_page(page, owner, cookie) == 1`.
    fn release_page(&mut self, release: u64, page: u64, owner: u32, cookie: u64) -> bool;
}

fn record(address: u64, bytes: usize) -> bool {
    address != 0 && address % 8 == 0 && address.checked_add(bytes as u64).is_some()
}

/// # Safety
/// `address` must name a readable `T`.
unsafe fn load<T: Copy>(address: u64) -> T {
    // SAFETY: caller contract.
    unsafe { core::ptr::read(address as *const T) }
}

/// # Safety
/// `table` is a verified writable alias of a table page and `index < 512`.
unsafe fn slot(table: u64, index: u64) -> *mut u64 {
    (table + index * 8) as *mut u64
}

fn canonical(address: u64, bits: u32) -> bool {
    let shift = 64 - bits;
    (((address << shift) as i64) >> shift) as u64 == address
}

/// Live control registers must still match the active root snapshot.
fn check_active_snapshot<P: CommitPlatform>(p: &P, info: &PagingInfo) -> Result<(), u32> {
    if info.flags & PAGING_FLAG_VALID == 0 || info.reserved != 0 {
        return Err(COMMIT_CONTEXT);
    }
    let la57 = info.flags & PAGING_FLAG_LA57 != 0;
    match (info.level_count, info.virtual_address_bits, la57) {
        (4, 48, false) | (5, 57, true) => {}
        _ => return Err(COMMIT_CONTEXT),
    }
    let live: Control = p.control();
    if live.cr0 != info.cr0 || live.cr4 != info.cr4 || live.efer != info.efer || live.cr3 != info.cr3_raw {
        return Err(COMMIT_STALE);
    }
    if !(32..=52).contains(&info.physical_address_bits) {
        return Err(COMMIT_CONTEXT);
    }
    let mask = ((1u64 << info.physical_address_bits) - 1) & !0xFFF;
    if live.cr3 & mask != info.root_physical {
        return Err(COMMIT_STALE);
    }
    Ok(())
}

/// `alias` must be a canonical page that the active root maps to `table` as
/// present, writable and supervisor-only.
fn verify_writable_alias<P: CommitPlatform>(p: &mut P, table: u64, alias: u64, edit: &PagingEditContext, active: u64) -> Result<(), u32> {
    // SAFETY: the active PAGING_INFO record was validated by the caller.
    let info: PagingInfo = unsafe { load(active) };
    let end = alias.checked_add(4095);
    let bits = info.virtual_address_bits;
    let ok = alias & 0xFFF == 0
        && (bits == 48 || bits == 57)
        && end.is_some_and(|end| canonical(alias, bits) && canonical(end, bits))
        && edit.table_resolver != 0;
    if !ok {
        return Err(COMMIT_ALIAS);
    }
    let mut walk = PagingResult::default();
    if p.walk(active, alias, edit.table_resolver, edit.resolver_cookie, &mut walk) != 0
        || walk.physical_address != table
        || walk.effective_flags & PAGING_RESULT_PRESENT == 0
        || walk.effective_flags & PAGING_RESULT_WRITABLE == 0
        || walk.effective_flags & PAGING_RESULT_USER != 0
    {
        return Err(COMMIT_ALIAS);
    }
    Ok(())
}

/// `paging_commit_map_full`: commit any planned 4-KiB or 2-MiB leaf.
///
/// # Safety
/// The records must be valid as the ABI describes; IF=0.
pub unsafe fn commit_full<P: FullPlatform>(p: &mut P, context: u64, plan: u64, alloc: u64) -> u32 {
    if !record(context, size_of::<PagingCommitContext>())
        || !record(plan, size_of::<PagingEditPlan>())
        || !record(alloc, size_of::<TableAllocContext>())
    {
        return PAGING_ERROR_INPUT;
    }
    // SAFETY: a validated plan record.
    let snapshot: PagingEditPlan = unsafe { load(plan) };
    if snapshot.plan_flags == PLAN_FLAG_VALID && snapshot.missing_level == 0 && snapshot.map_flags & MAP_FLAG_LARGE_2M == 0 {
        // SAFETY: forwarded caller contract.
        return unsafe { commit::commit(p, context, plan) };
    }
    if snapshot.plan_flags != PLAN_FLAG_VALID | PLAN_FLAG_MISSING {
        return COMMIT_UNSUPPORTED;
    }
    let mut tx = Transaction { held: false, edit: 0, pages: [0; MAX_TABLES], aliases: [0; MAX_TABLES], allocated: 0 };
    // SAFETY: forwarded caller contract.
    let result = unsafe { tx.run(p, context, plan, alloc) };
    let mut status = match result {
        Ok(()) => PAGING_ERROR_NONE,
        Err(status) => status,
    };
    if status != PAGING_ERROR_NONE {
        // Nothing was linked: release every allocation, newest first.
        // SAFETY: a validated allocation context.
        let a: TableAllocContext = unsafe { load(alloc) };
        let mut failed = false;
        for &page in tx.pages.get(..tx.allocated).unwrap_or(&[]).iter().rev() {
            failed |= !p.release_page(a.release_page, page, PAGE_OWNER_PAGE_TABLE, a.release_cookie);
        }
        if failed {
            status = COMMIT_ROLLBACK;
        }
    }
    if tx.held {
        p.release();
    }
    if tx.edit != 0 {
        // SAFETY: a validated edit context naming a validated PAGING_INFO.
        unsafe {
            let info = load::<PagingEditContext>(tx.edit).paging_info;
            if info != 0 {
                (*(info as *mut PagingInfo)).last_error = status;
            }
        }
    }
    status
}

struct Transaction {
    held: bool,
    edit: u64,
    pages: [u64; MAX_TABLES],
    aliases: [u64; MAX_TABLES],
    allocated: usize,
}

impl Transaction {
    unsafe fn run<P: FullPlatform>(&mut self, p: &mut P, context: u64, plan: u64, alloc: u64) -> Result<(), u32> {
        // SAFETY (whole body): records are validated before use; tables are
        // written only through verified writable aliases.
        unsafe {
            let a: TableAllocContext = load(alloc);
            if a.flags != TABLE_ALLOC_CONTEXT_VALID || a.reserved != 0 || a.allocate_page == 0 || a.release_page == 0 {
                return Err(COMMIT_CONTEXT);
            }
            let c: PagingCommitContext = load(context);
            if c.flags != PAGING_COMMIT_CONTEXT_VALID || c.table_owner_id != PAGE_OWNER_PAGE_TABLE {
                return Err(COMMIT_CONTEXT);
            }
            if !record(c.edit_context, size_of::<PagingEditContext>()) {
                return Err(COMMIT_CONTEXT);
            }
            self.edit = c.edit_context;
            let e: PagingEditContext = load(c.edit_context);
            if e.flags != EDIT_CONTEXT_VALID {
                return Err(COMMIT_CONTEXT);
            }
            if e.reserved != 0 {
                if !record(c.reserved, size_of::<PagingSpaceInfo>()) {
                    return Err(COMMIT_CONTEXT);
                }
            } else if c.reserved != 0 {
                return Err(COMMIT_CONTEXT);
            }
            if !record(e.paging_info, size_of::<PagingInfo>())
                || !record(c.active_paging_info, size_of::<PagingInfo>())
                || c.table_owner_validator == 0
                || c.writable_alias_resolver == 0
                || c.serialization_lock == 0
                || c.serialization_lock % 8 != 0
                || c.serialization_lock != p.lock_address()
            {
                return Err(COMMIT_CONTEXT);
            }
            let active = c.active_paging_info;
            // Plan shape: how many child tables are missing, and where.
            let s: PagingEditPlan = load(plan);
            if s.reserved != 0 || !(4..=5).contains(&s.level_count) {
                return Err(COMMIT_CONTEXT);
            }
            let large = s.map_flags & MAP_FLAG_LARGE_2M != 0;
            let leaf_level = if large { 2 } else { 1 };
            if s.missing_level < leaf_level || s.missing_level > s.level_count {
                return Err(COMMIT_CONTEXT);
            }
            let tables = (s.missing_level - leaf_level) as usize;
            let start = (s.level_count - s.missing_level) as usize;
            let leaf_position = (s.level_count - leaf_level) as usize;
            if tables > MAX_TABLES || s.owner_id == 0 || e.target_owner_id != s.owner_id {
                return Err(COMMIT_CONTEXT);
            }
            if s.root_physical & 0xFFF != 0 || s.parent_table_physical & 0xFFF != 0 {
                return Err(COMMIT_CONTEXT);
            }
            let leaf_ok = if large {
                s.physical_address & 0x1F_FFFF == 0 && s.leaf_entry & 0x81 == 0x81
            } else {
                s.physical_address & 0xFFF == 0 && s.leaf_entry & 0x80 == 0 && s.leaf_entry & 1 != 0
            };
            let indices = s.indices.get(..s.level_count as usize).ok_or(COMMIT_CONTEXT)?;
            if !leaf_ok || indices.iter().any(|&i| i > 511) {
                return Err(COMMIT_CONTEXT);
            }
            // The target root must not be the active root (ignoring PCID).
            let info: PagingInfo = load(active);
            check_active_snapshot(p, &info)?;
            let mask = ((1u64 << info.physical_address_bits) - 1) & !0xFFF;
            if p.control().cr3 & mask == s.root_physical {
                return Err(COMMIT_ACTIVE_ROOT);
            }
            if p.interrupts_enabled() {
                return Err(COMMIT_IF_ENABLED);
            }
            // Take the writer lock, or borrow it through an exact guard.
            if p.try_acquire() {
                self.held = true;
            } else if !p.lock_owned() || !p.alias_guard_held(s.physical_address, 4096) {
                return Err(COMMIT_LOCKED);
            }
            let replan_matches = |p: &mut P| {
                let mut fresh = PagingEditPlan::default();
                p.plan_map_4k(c.edit_context, s.virtual_address, s.physical_address, s.map_flags, &mut fresh) == 0
                    && load::<PagingEditPlan>(plan) == fresh
            };
            if !replan_matches(p) {
                return Err(COMMIT_STALE);
            }
            let parent = s.parent_table_physical;
            let owner_ok = |p: &mut P, table: u64| p.owner_valid(c.table_owner_validator, table, PAGE_OWNER_PAGE_TABLE, c.table_owner_cookie);
            if !owner_ok(p, s.root_physical) || !owner_ok(p, parent) {
                return Err(COMMIT_OWNER);
            }
            let parent_alias = p.resolve_alias(c.writable_alias_resolver, parent, c.writable_cookie);
            if parent_alias == 0 {
                return Err(COMMIT_ALIAS);
            }
            verify_writable_alias(p, parent, parent_alias, &load(c.edit_context), active)?;
            // Allocate, verify and zero every missing table before any link.
            for n in 0..tables {
                let page = p.allocate(a.allocate_page, PAGE_OWNER_PAGE_TABLE, a.allocate_cookie).ok_or(COMMIT_ALLOC)?;
                let earlier = self.pages.get(..self.allocated).ok_or(COMMIT_CONTEXT)?;
                if page == s.root_physical || page == parent || page == s.physical_address || earlier.contains(&page) {
                    return Err(COMMIT_TABLE); // not ours to release
                }
                *self.pages.get_mut(n).ok_or(COMMIT_CONTEXT)? = page;
                self.allocated += 1;
                if page & 0xFFF != 0 || page >> info.physical_address_bits != 0 {
                    return Err(COMMIT_ALLOC);
                }
                if !owner_ok(p, page) {
                    return Err(COMMIT_OWNER);
                }
                let alias = p.resolve_alias(c.writable_alias_resolver, page, c.writable_cookie);
                if alias == 0 {
                    return Err(COMMIT_ALIAS);
                }
                *self.aliases.get_mut(n).ok_or(COMMIT_CONTEXT)? = alias;
                verify_writable_alias(p, page, alias, &load(c.edit_context), active)?;
                for i in 0..512 {
                    core::ptr::write_volatile(slot(alias, i), 0);
                }
            }
            // Recheck everything after the allocator and resolver callbacks.
            check_active_snapshot(p, &load(active)).map_err(|_| COMMIT_STALE)?;
            if !replan_matches(p) {
                return Err(COMMIT_STALE);
            }
            if !owner_ok(p, s.root_physical) || !owner_ok(p, parent) {
                return Err(COMMIT_OWNER);
            }
            verify_writable_alias(p, parent, parent_alias, &load(c.edit_context), active)?;
            for n in 0..tables {
                let (page, alias) = (self.pages[n % MAX_TABLES], self.aliases[n % MAX_TABLES]);
                if !owner_ok(p, page) {
                    return Err(COMMIT_OWNER);
                }
                verify_writable_alias(p, page, alias, &load(c.edit_context), active)?;
            }
            check_active_snapshot(p, &load(active)).map_err(|_| COMMIT_STALE)?;
            // Every link slot and the leaf slot must still be empty.
            let holder = |n: usize| if n == 0 { parent_alias } else { self.aliases[(n - 1) % MAX_TABLES] };
            for n in 0..tables {
                let index = *indices.get(start + n).ok_or(COMMIT_CONTEXT)?;
                if core::ptr::read_volatile(slot(holder(n), index)) != 0 {
                    return Err(COMMIT_STALE);
                }
            }
            let leaf_index = *indices.get(leaf_position).ok_or(COMMIT_CONTEXT)?;
            let leaf_table = holder(tables);
            if core::ptr::read_volatile(slot(leaf_table, leaf_index)) != 0 {
                return Err(COMMIT_STALE);
            }
            for status in [p.policy(context, plan), p.aperture(context, plan)] {
                if status != 0 {
                    return Err(status);
                }
            }
            // Commit point: only aligned stores remain.
            fence();
            for n in 0..tables {
                let index = *indices.get(start + n).ok_or(COMMIT_CONTEXT)?;
                core::ptr::write_volatile(slot(holder(n), index), self.pages[n % MAX_TABLES] | LINK_FLAGS);
            }
            core::ptr::write_volatile(slot(leaf_table, leaf_index), s.leaf_entry);
            fence();
            let out = plan as *mut PagingEditPlan;
            if tables > 0 {
                (*out).parent_table_physical = self.pages[(tables - 1) % MAX_TABLES];
            }
            (*out).missing_level = 0;
            (*out).plan_flags = PLAN_FLAG_VALID | PLAN_FLAG_COMMITTED;
            // The published tables are no longer rollback candidates.
            self.allocated = 0;
            Ok(())
        }
    }
}

fn fence() {
    core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
}

/// `paging_commit_map_4k_guarded`: one 4-KiB leaf, existing or missing path,
/// only under an exact alias-guard BEGIN for its physical page.
///
/// # Safety
/// As for [`commit_full`].
pub unsafe fn commit_guarded<P: FullPlatform>(p: &mut P, context: u64, plan: u64, alloc: u64) -> u32 {
    if context == 0 || plan == 0 || alloc == 0 || (context | plan | alloc) % 8 != 0 {
        return PAGING_ERROR_INPUT;
    }
    // SAFETY: an aligned plan record (caller contract).
    let s: PagingEditPlan = unsafe { load(plan) };
    if s.plan_flags != PLAN_FLAG_VALID && s.plan_flags != PLAN_FLAG_VALID | PLAN_FLAG_MISSING {
        return COMMIT_UNSUPPORTED;
    }
    if s.map_flags & MAP_FLAG_LARGE_2M != 0 {
        return COMMIT_UNSUPPORTED;
    }
    if !p.alias_guard_held(s.physical_address, 4096) {
        return COMMIT_LOCKED;
    }
    // SAFETY: forwarded caller contract.
    unsafe { commit_full(p, context, plan, alloc) }
}

#[cfg(target_os = "none")]
pub(crate) use kernel::paging_commit_map_full;

#[cfg(not(test))]
mod kernel {
    use super::*;
    use crate::mm::commit::kernel::Kernel;

    extern "sysv64" {
        fn paging_global_lock_is_owned() -> u32;
    }

    #[repr(C)]
    struct Allocation {
        status: u64,
        page: u64,
    }

    type Allocate = unsafe extern "sysv64" fn(u32, u64) -> Allocation;
    type Release = unsafe extern "sysv64" fn(u64, u32, u64) -> u32;

    impl FullPlatform for Kernel {
        fn lock_owned(&mut self) -> bool {
            // SAFETY: read-only owner query.
            unsafe { paging_global_lock_is_owned() == 1 }
        }

        fn allocate(&mut self, allocate: u64, owner: u32, cookie: u64) -> Option<u64> {
            // SAFETY: the validated allocation callback (EAX status, RDX page).
            let result = unsafe { core::mem::transmute::<u64, Allocate>(allocate)(owner, cookie) };
            (result.status as u32 == 1).then_some(result.page)
        }

        fn release_page(&mut self, release: u64, page: u64, owner: u32, cookie: u64) -> bool {
            // SAFETY: the validated release callback.
            unsafe { core::mem::transmute::<u64, Release>(release)(page, owner, cookie) == 1 }
        }
    }

    /// Kernel ABI (unchanged): RDI = `PAGING_COMMIT_CONTEXT*`, RSI =
    /// `PAGING_EDIT_PLAN*`, RDX = `PAGING_TABLE_ALLOC_CONTEXT*`; EAX =
    /// `PAGING_ERROR_*`.
    ///
    /// # Safety
    /// As for [`commit_full`].
    #[no_mangle]
    pub unsafe extern "sysv64" fn paging_commit_map_full(context: u64, plan: u64, alloc: u64) -> u32 {
        // SAFETY: forwarded caller contract.
        unsafe { commit_full(&mut Kernel, context, plan, alloc) }
    }

    /// The same entry under its 4-KiB-era name.
    ///
    /// # Safety
    /// As for [`commit_full`].
    #[no_mangle]
    pub unsafe extern "sysv64" fn paging_commit_map_4k_full(context: u64, plan: u64, alloc: u64) -> u32 {
        // SAFETY: forwarded caller contract.
        unsafe { commit_full(&mut Kernel, context, plan, alloc) }
    }

    /// Kernel ABI (unchanged): as `paging_commit_map_full`, for one 4-KiB
    /// leaf under an exact alias-guard BEGIN.
    ///
    /// # Safety
    /// As for [`commit_full`].
    #[no_mangle]
    pub unsafe extern "sysv64" fn paging_commit_map_4k_guarded(context: u64, plan: u64, alloc: u64) -> u32 {
        // SAFETY: forwarded caller contract.
        unsafe { commit_guarded(&mut Kernel, context, plan, alloc) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[repr(C, align(4096))]
    struct Table([u64; 512]);

    const LOCK: u64 = 0x7000;
    const OWNER: u32 = 9;
    const ROOT: u64 = 0x10_0000;
    const DATA: u64 = 0x5_5000;

    struct World {
        ctx: PagingCommitContext,
        edit: PagingEditContext,
        info: PagingInfo,
        active: PagingInfo,
        alloc: TableAllocContext,
        plan: PagingEditPlan,
        parent: Box<Table>,
        spare: Vec<Box<Table>>,
    }

    struct Fake {
        control: Control,
        lock_free: bool,
        owned: bool,
        guard: bool,
        held: bool,
        expected: PagingEditPlan,
        next: usize,
        pool: Vec<u64>,
        fail_alloc_at: Option<usize>,
        release_ok: bool,
        released: Vec<u64>,
    }

    impl CommitPlatform for Fake {
        fn lock_address(&self) -> u64 {
            LOCK
        }
        fn control(&self) -> Control {
            self.control
        }
        fn interrupts_enabled(&self) -> bool {
            false
        }
        fn try_acquire(&mut self) -> bool {
            self.held = self.lock_free;
            self.lock_free
        }
        fn release(&mut self) {
            assert!(self.held);
            self.held = false;
        }
        fn alias_guard_held(&mut self, physical: u64, length: u64) -> bool {
            assert_eq!((physical, length), (self.expected.physical_address, 4096));
            self.guard
        }
        fn plan_map_4k(&mut self, _: u64, _: u64, _: u64, _: u32, out: *mut PagingEditPlan) -> u32 {
            // SAFETY: a local plan.
            unsafe { *out = self.expected };
            0
        }
        fn owner_valid(&mut self, _: u64, _: u64, owner: u32, _: u64) -> bool {
            owner == PAGE_OWNER_PAGE_TABLE
        }
        fn resolve_alias(&mut self, _: u64, physical: u64, _: u64) -> u64 {
            physical // identity aliases
        }
        fn walk(&mut self, _: u64, va: u64, _: u64, _: u64, out: *mut PagingResult) -> u32 {
            // SAFETY: a local result.
            unsafe { *out = PagingResult { physical_address: va, page_size: 4096, effective_flags: 3, ..Default::default() } };
            0
        }
        fn policy(&mut self, _: u64, _: u64) -> u32 {
            0
        }
        fn aperture(&mut self, _: u64, _: u64) -> u32 {
            0
        }
    }

    impl FullPlatform for Fake {
        fn lock_owned(&mut self) -> bool {
            self.owned
        }
        fn allocate(&mut self, _: u64, owner: u32, _: u64) -> Option<u64> {
            assert_eq!(owner, PAGE_OWNER_PAGE_TABLE);
            if self.fail_alloc_at == Some(self.next) {
                return None;
            }
            let page = *self.pool.get(self.next)?;
            self.next += 1;
            Some(page)
        }
        fn release_page(&mut self, _: u64, page: u64, _: u32, _: u64) -> bool {
            self.released.push(page);
            self.release_ok
        }
    }

    fn a<T>(r: &T) -> u64 {
        r as *const T as u64
    }

    /// A 4-level plan for one 4-KiB page whose path is missing below `missing_level`.
    fn world(missing_level: u32) -> (Box<World>, Fake) {
        let mut w = Box::new(World {
            ctx: PagingCommitContext {
                table_owner_validator: 1,
                writable_alias_resolver: 1,
                serialization_lock: LOCK,
                flags: PAGING_COMMIT_CONTEXT_VALID,
                table_owner_id: PAGE_OWNER_PAGE_TABLE,
                ..Default::default()
            },
            edit: PagingEditContext { table_resolver: 1, target_owner_id: OWNER, flags: EDIT_CONTEXT_VALID, ..Default::default() },
            info: PagingInfo { last_error: 99, ..Default::default() },
            active: PagingInfo {
                flags: PAGING_FLAG_VALID,
                cr3_raw: ROOT,
                root_physical: ROOT,
                physical_address_bits: 52,
                virtual_address_bits: 48,
                level_count: 4,
                ..Default::default()
            },
            alloc: TableAllocContext { allocate_page: 1, release_page: 1, flags: TABLE_ALLOC_CONTEXT_VALID, ..Default::default() },
            plan: PagingEditPlan {
                virtual_address: 0x40_3000,
                physical_address: DATA,
                leaf_entry: DATA | 3,
                indices: [0, 1, 2, 3, 0],
                level_count: 4,
                missing_level,
                owner_id: OWNER,
                plan_flags: PLAN_FLAG_VALID | PLAN_FLAG_MISSING,
                root_physical: 0x20_0000,
                ..Default::default()
            },
            parent: Box::new(Table([0; 512])),
            spare: (0..4).map(|_| Box::new(Table([0x5A; 512]))).collect(),
        });
        w.plan.parent_table_physical = a(&*w.parent);
        w.ctx.edit_context = a(&w.edit);
        w.ctx.active_paging_info = a(&w.active);
        w.edit.paging_info = a(&w.info);
        let fake = Fake {
            control: Control { cr0: 0, cr4: 0, efer: 0, cr3: ROOT },
            lock_free: true,
            owned: false,
            guard: false,
            held: false,
            expected: w.plan,
            next: 0,
            pool: w.spare.iter().map(|t| a(&**t)).collect(),
            fail_alloc_at: None,
            release_ok: true,
            released: Vec::new(),
        };
        (w, fake)
    }

    fn run(w: &mut World, f: &mut Fake) -> u32 {
        // SAFETY: test records.
        let status = unsafe { commit_full(f, a(&w.ctx), &mut w.plan as *mut _ as u64, a(&w.alloc)) };
        assert!(!f.held, "lock leaked");
        status
    }

    #[test]
    fn missing_path_is_allocated_zeroed_and_linked_before_the_leaf() {
        // Parent is the PDPT: allocate a PD and a PT.
        let (mut w, mut f) = world(3);
        assert_eq!(run(&mut w, &mut f), 0);
        let (pd, pt) = (a(&*w.spare[0]), a(&*w.spare[1]));
        assert_eq!(w.parent.0[1], pd | LINK_FLAGS);
        assert_eq!(w.spare[0].0[2], pt | LINK_FLAGS);
        assert_eq!(w.spare[1].0[3], DATA | 3);
        assert_eq!(w.spare[1].0.iter().filter(|&&e| e != 0).count(), 1, "new tables are zeroed");
        assert_eq!((w.plan.parent_table_physical, w.plan.missing_level, w.plan.plan_flags), (pt, 0, PLAN_FLAG_VALID | PLAN_FLAG_COMMITTED));
        assert_eq!(w.info.last_error, 0);
        assert!(f.released.is_empty());
    }

    #[test]
    fn allocation_failure_rolls_back_in_reverse_and_links_nothing() {
        let (mut w, mut f) = world(4);
        f.fail_alloc_at = Some(2);
        assert_eq!(run(&mut w, &mut f), COMMIT_ALLOC);
        assert_eq!(f.released, [a(&*w.spare[1]), a(&*w.spare[0])]);
        assert!(w.parent.0.iter().all(|&e| e == 0));
        assert_eq!(w.info.last_error, COMMIT_ALLOC);
        let (mut w, mut f) = world(4);
        f.fail_alloc_at = Some(1);
        f.release_ok = false;
        assert_eq!(run(&mut w, &mut f), COMMIT_ROLLBACK);
    }

    #[test]
    fn allocator_returning_a_tree_page_is_refused_without_releasing_it() {
        let (mut w, mut f) = world(3);
        f.pool = vec![a(&*w.spare[0]), w.plan.parent_table_physical];
        assert_eq!(run(&mut w, &mut f), COMMIT_TABLE);
        assert_eq!(f.released, [a(&*w.spare[0])]);
    }

    #[test]
    fn an_occupied_link_slot_is_stale_and_rolled_back() {
        let (mut w, mut f) = world(3);
        w.parent.0[1] = 0x1003;
        assert_eq!(run(&mut w, &mut f), COMMIT_STALE);
        assert_eq!(f.released.len(), 2);
        assert_eq!(w.parent.0[1], 0x1003);
    }

    #[test]
    fn guarded_entry_needs_the_exact_guard_and_keeps_a_borrowed_lock() {
        let (mut w, mut f) = world(2);
        // SAFETY: test records.
        let guarded = |w: &mut World, f: &mut Fake| unsafe { commit_guarded(f, a(&w.ctx), &mut w.plan as *mut _ as u64, a(&w.alloc)) };
        assert_eq!(guarded(&mut w, &mut f), COMMIT_LOCKED);
        f.guard = true;
        f.lock_free = false;
        assert_eq!(guarded(&mut w, &mut f), COMMIT_LOCKED, "a guard alone is not lock ownership");
        f.owned = true;
        assert_eq!(guarded(&mut w, &mut f), 0);
        assert!(!f.held);
        let (mut w, mut f) = world(2);
        w.plan.map_flags = MAP_FLAG_LARGE_2M;
        f.guard = true;
        assert_eq!(guarded(&mut w, &mut f), COMMIT_UNSUPPORTED);
    }

    #[test]
    fn large_leaves_and_bad_shapes_are_checked() {
        let (mut w, mut f) = world(2);
        w.plan.map_flags = MAP_FLAG_LARGE_2M;
        w.plan.physical_address = 0x20_0000;
        w.plan.leaf_entry = 0x20_0000 | 0x81;
        f.expected = w.plan;
        // A 2-MiB leaf at a present PD needs no new table.
        assert_eq!(run(&mut w, &mut f), 0);
        assert_eq!(w.parent.0[2], 0x20_0081);
        assert_eq!(w.plan.parent_table_physical, a(&*w.parent));
        let (mut w, mut f) = world(5);
        assert_eq!(run(&mut w, &mut f), COMMIT_CONTEXT);
        let (mut w, mut f) = world(2);
        w.edit.target_owner_id = OWNER + 1;
        assert_eq!(run(&mut w, &mut f), COMMIT_CONTEXT);
        let (mut w, mut f) = world(2);
        w.plan.plan_flags = PLAN_FLAG_MISSING;
        assert_eq!(run(&mut w, &mut f), COMMIT_UNSUPPORTED);
        let (mut w, mut f) = world(2);
        w.plan.root_physical = ROOT;
        f.expected = w.plan;
        assert_eq!(run(&mut w, &mut f), COMMIT_ACTIVE_ROOT);
    }
}
