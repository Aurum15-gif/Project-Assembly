//! Publishes one already-planned 4-KiB leaf into an existing page-table path
//! of an inactive root (ported from `kernel/mm/paging_commit.asm`).
//!
//! The caller passes a commit context and its own snapshot of the plan. The
//! commit refuses the active root and IF=1, takes the global mutation lock
//! (or borrows it from an alias-guard holder for exactly the target page),
//! re-plans under the lock and requires a byte-identical plan, revalidates
//! table ownership, proves the writable parent alias through a supervisor RW
//! walk of the active root, rechecks control registers, runs the mapping
//! policy and aperture gates, and only then stores the leaf into an empty
//! slot. It never allocates tables, replaces a present entry or flushes TLBs.

use core::mem::size_of;
use core::ptr;

use super::records::{
    PagingCommitContext, PagingEditContext, PagingEditPlan, PagingInfo, PagingSpaceInfo,
    PAGING_COMMIT_CONTEXT_VALID, PAGING_ERROR_COMMIT_CONTEXT, PAGING_FLAG_VALID,
};

pub const PAGING_ERROR_NONE: u32 = 0;
pub const PAGING_ERROR_INPUT: u32 = 1;
pub const COMMIT_ACTIVE_ROOT: u32 = 15;
pub const COMMIT_IF_ENABLED: u32 = 16;
pub const COMMIT_LOCKED: u32 = 17;
pub const COMMIT_STALE: u32 = 18;
pub const COMMIT_OWNER: u32 = 19;
pub const COMMIT_ALIAS: u32 = 20;
pub const COMMIT_UNSUPPORTED: u32 = 21;
pub const COMMIT_CONTEXT: u32 = PAGING_ERROR_COMMIT_CONTEXT;

const PAGE_OWNER_PAGE_TABLE: u32 = 2;
const PLAN_FLAG_VALID: u32 = 1 << 0;
const PLAN_FLAG_MISSING: u32 = 1 << 1;
pub const PLAN_FLAG_COMMITTED: u32 = 1 << 2;
const MAP_FLAG_LARGE_2M: u32 = 1 << 3;
const RESULT_PRESENT: u64 = 1 << 0;
const RESULT_WRITABLE: u64 = 1 << 1;
const RESULT_USER: u64 = 1 << 2;

/// `PAGING_RESULT` (32 bytes), filled by `paging_walk_virtual`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PagingResult {
    pub physical_address: u64,
    pub page_size: u64,
    pub leaf_entry: u64,
    pub effective_flags: u64,
}

const _: () = assert!(size_of::<PagingResult>() == 32);

/// Live paging control state.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Control {
    pub cr0: u64,
    pub cr4: u64,
    pub efer: u64,
    pub cr3: u64,
}

/// The kernel services the commit calls; tests supply fakes.
pub trait CommitPlatform {
    fn lock_address(&self) -> u64;
    fn control(&self) -> Control;
    fn interrupts_enabled(&self) -> bool;
    fn try_acquire(&mut self) -> bool;
    fn release(&mut self);
    /// `paging_alias_guard_held_for_range(physical, length) == 1`.
    fn alias_guard_held(&mut self, physical: u64, length: u64) -> bool;
    fn plan_map_4k(&mut self, edit: u64, virtual_address: u64, physical: u64, flags: u32, out: *mut PagingEditPlan) -> u32;
    /// `table_owner_validator(physical, owner, cookie) == 1`.
    fn owner_valid(&mut self, validator: u64, physical: u64, owner: u32, cookie: u64) -> bool;
    /// `writable_alias_resolver(physical, cookie)`.
    fn resolve_alias(&mut self, resolver: u64, physical: u64, cookie: u64) -> u64;
    fn walk(&mut self, info: u64, virtual_address: u64, resolver: u64, cookie: u64, out: *mut PagingResult) -> u32;
    fn policy(&mut self, context: u64, plan: u64) -> u32;
    fn aperture(&mut self, context: u64, plan: u64) -> u32;
}

fn record(address: u64, bytes: usize) -> bool {
    address != 0 && address % 8 == 0 && address.checked_add(bytes as u64).is_some()
}

/// # Safety
/// `address` must name a readable `T`.
unsafe fn load<T: Copy>(address: u64) -> T {
    // SAFETY: caller contract.
    unsafe { ptr::read(address as *const T) }
}

struct State {
    held: bool,
    edit: u64,
    edit_valid: bool,
}

/// Commit the plan at `plan` through `context`. Returns 0 or a
/// `PAGING_ERROR_*` code. After a fresh plan was produced under the lock, a
/// failure is also recorded in the edit context's `PAGING_INFO.last_error`.
///
/// # Safety
/// Both records must be readable (the plan writable); every pointer the
/// context names must be valid as its validated shape says.
pub unsafe fn commit<P: CommitPlatform>(platform: &mut P, context: u64, plan: u64) -> u32 {
    if !record(context, size_of::<PagingCommitContext>()) || !record(plan, size_of::<PagingEditPlan>()) {
        return PAGING_ERROR_INPUT;
    }
    let mut state = State { held: false, edit: 0, edit_valid: false };
    // SAFETY: forwarded caller contract.
    let result = unsafe { run(platform, &mut state, context, plan) };
    if state.held {
        platform.release();
    }
    let status = match result {
        Ok(()) => PAGING_ERROR_NONE,
        Err(error) => error,
    };
    if status == PAGING_ERROR_NONE || state.edit_valid {
        // SAFETY: the edit context was validated before it was recorded.
        let info = unsafe { load::<PagingEditContext>(state.edit) }.paging_info;
        if info != 0 {
            // SAFETY: the edit context names a writable PAGING_INFO.
            unsafe { (*(info as *mut PagingInfo)).last_error = status };
        }
    }
    status
}

fn stale(live: Control, info: &PagingInfo) -> bool {
    live.cr0 != info.cr0 || live.cr4 != info.cr4 || live.efer != info.efer || live.cr3 != info.cr3_raw
}

unsafe fn run<P: CommitPlatform>(p: &mut P, state: &mut State, context: u64, plan: u64) -> Result<(), u32> {
    // SAFETY (whole body): `commit` checked both records; each pointer read
    // from them is validated below before it is dereferenced.
    unsafe {
        let c: PagingCommitContext = load(context);
        if c.flags != PAGING_COMMIT_CONTEXT_VALID || c.table_owner_id != PAGE_OWNER_PAGE_TABLE {
            return Err(COMMIT_CONTEXT);
        }
        if !record(c.edit_context, size_of::<PagingEditContext>()) {
            return Err(COMMIT_CONTEXT);
        }
        let e: PagingEditContext = load(c.edit_context);
        // An aperture-checked edit context requires its address-space record.
        if e.reserved != 0 {
            if !record(c.reserved, size_of::<PagingSpaceInfo>()) {
                return Err(COMMIT_CONTEXT);
            }
        } else if c.reserved != 0 {
            return Err(COMMIT_CONTEXT);
        }
        if !record(c.active_paging_info, size_of::<PagingInfo>()) {
            return Err(COMMIT_CONTEXT);
        }
        let active: PagingInfo = load(c.active_paging_info);
        if active.flags & PAGING_FLAG_VALID == 0
            || c.table_owner_validator == 0
            || c.writable_alias_resolver == 0
            || c.serialization_lock == 0
            || c.serialization_lock % 8 != 0
            || c.serialization_lock != p.lock_address()
        {
            return Err(COMMIT_CONTEXT);
        }
        // Only an existing-path, 4-KiB, unpublished plan is accepted.
        let snapshot: PagingEditPlan = load(plan);
        if snapshot.plan_flags & PLAN_FLAG_MISSING != 0 || snapshot.plan_flags != PLAN_FLAG_VALID {
            return Err(COMMIT_UNSUPPORTED);
        }
        if snapshot.reserved != 0 {
            return Err(COMMIT_CONTEXT);
        }
        if snapshot.missing_level != 0 || snapshot.map_flags & MAP_FLAG_LARGE_2M != 0 {
            return Err(COMMIT_UNSUPPORTED);
        }
        if !(4..=5).contains(&snapshot.level_count) || snapshot.parent_table_physical & 0xFFF != 0 {
            return Err(COMMIT_CONTEXT);
        }
        let parent = snapshot.parent_table_physical;
        if active.reserved != 0 {
            return Err(COMMIT_CONTEXT);
        }
        let live = p.control();
        if stale(live, &active) {
            return Err(COMMIT_STALE);
        }
        if !(32..=52).contains(&active.physical_address_bits) {
            return Err(COMMIT_CONTEXT);
        }
        let mask = ((1u64 << active.physical_address_bits) - 1) & !0xFFF;
        let root = live.cr3 & mask;
        if root != active.root_physical {
            return Err(COMMIT_STALE);
        }
        if root == snapshot.root_physical {
            return Err(COMMIT_ACTIVE_ROOT);
        }
        if p.interrupts_enabled() {
            return Err(COMMIT_IF_ENABLED);
        }
        // Take the writer lock, or borrow it from an alias-guard holder
        // whose guard covers exactly this page.
        if p.try_acquire() {
            state.held = true;
        } else if !p.alias_guard_held(snapshot.physical_address, 4096) {
            return Err(COMMIT_LOCKED);
        }
        // Re-plan under the lock; the snapshot must match it byte for byte.
        let mut fresh = PagingEditPlan::default();
        if p.plan_map_4k(c.edit_context, snapshot.virtual_address, snapshot.physical_address, snapshot.map_flags, &mut fresh) != 0 {
            return Err(COMMIT_STALE);
        }
        state.edit = c.edit_context;
        state.edit_valid = true;
        let current: PagingEditPlan = load(plan);
        if current != fresh {
            return Err(COMMIT_STALE);
        }
        // Both the inactive root and the parent table must be page tables.
        for table in [current.root_physical, parent] {
            if !p.owner_valid(c.table_owner_validator, table, c.table_owner_id, c.table_owner_cookie) {
                return Err(COMMIT_OWNER);
            }
        }
        // The writable alias must translate to the parent as supervisor RW
        // in the active root.
        let alias = p.resolve_alias(c.writable_alias_resolver, parent, c.writable_cookie);
        if alias == 0 || alias & 0xFFF != 0 {
            return Err(COMMIT_ALIAS);
        }
        let e: PagingEditContext = load(c.edit_context);
        if e.table_resolver == 0 {
            return Err(COMMIT_CONTEXT);
        }
        let mut walk = PagingResult::default();
        if p.walk(c.active_paging_info, alias, e.table_resolver, e.resolver_cookie, &mut walk) != 0
            || walk.physical_address != parent
            || walk.effective_flags & RESULT_PRESENT == 0
            || walk.effective_flags & RESULT_WRITABLE == 0
            || walk.effective_flags & RESULT_USER != 0
        {
            return Err(COMMIT_ALIAS);
        }
        if stale(p.control(), &load::<PagingInfo>(c.active_paging_info)) {
            return Err(COMMIT_STALE);
        }
        let status = p.policy(context, plan);
        if status != 0 {
            return Err(status);
        }
        let current: PagingEditPlan = load(plan);
        let leaf_level = (current.level_count as usize).checked_sub(1).ok_or(COMMIT_CONTEXT)?;
        let index = *current.indices.get(leaf_level).ok_or(COMMIT_CONTEXT)?;
        if index > 511 {
            return Err(COMMIT_CONTEXT);
        }
        let slot = alias.wrapping_add(index * 8) as *mut u64;
        if ptr::read_volatile(slot) != 0 {
            return Err(COMMIT_STALE);
        }
        if current.leaf_entry & 1 == 0 {
            return Err(COMMIT_CONTEXT);
        }
        let status = p.aperture(context, plan);
        if status != 0 {
            return Err(status);
        }
        ptr::write_volatile(slot, current.leaf_entry);
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
        (*(plan as *mut PagingEditPlan)).plan_flags |= PLAN_FLAG_COMMITTED;
        Ok(())
    }
}

#[cfg(not(test))]
mod kernel {
    use super::*;

    extern "sysv64" {
        static paging_global_mutation_lock: u64;
        fn paging_global_lock_try_acquire() -> u32;
        fn paging_global_lock_release();
        fn paging_alias_guard_held_for_range(physical: u64, length: u64) -> u32;
        fn paging_plan_map_4k(edit: u64, virtual_address: u64, physical: u64, flags: u32, out: *mut PagingEditPlan) -> u32;
        fn paging_walk_virtual(info: u64, virtual_address: u64, resolver: u64, cookie: u64, out: *mut PagingResult) -> u32;
        fn paging_mapping_policy_validate(context: u64, plan: u64) -> u32;
        fn paging_aperture_authorize_commit(context: u64, plan: u64) -> u32;
    }

    type Validator = unsafe extern "sysv64" fn(u64, u32, u64) -> u32;
    type Resolver = unsafe extern "sysv64" fn(u64, u64) -> u64;

    struct Kernel;

    impl CommitPlatform for Kernel {
        fn lock_address(&self) -> u64 {
            let address: u64;
            // SAFETY: computes a RIP-relative address; no memory access.
            unsafe {
                core::arch::asm!("lea {}, [rip + {}]", out(reg) address, sym paging_global_mutation_lock,
                    options(nomem, nostack, preserves_flags));
            }
            address
        }

        fn control(&self) -> Control {
            let (cr0, cr4, cr3, low, high): (u64, u64, u64, u32, u32);
            // SAFETY: CPL0 reads of control registers and IA32_EFER.
            unsafe {
                core::arch::asm!("mov {}, cr0", out(reg) cr0, options(nomem, nostack, preserves_flags));
                core::arch::asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack, preserves_flags));
                core::arch::asm!("rdmsr", in("ecx") 0xC000_0080u32, out("eax") low, out("edx") high,
                    options(nomem, nostack, preserves_flags));
                core::arch::asm!("mov {}, cr3", out(reg) cr3, options(nomem, nostack, preserves_flags));
            }
            Control { cr0, cr4, efer: u64::from(high) << 32 | u64::from(low), cr3 }
        }

        fn interrupts_enabled(&self) -> bool {
            let flags: u64;
            // SAFETY: reads RFLAGS.
            unsafe { core::arch::asm!("pushfq", "pop {}", out(reg) flags, options(preserves_flags)) };
            flags & 0x200 != 0
        }

        fn try_acquire(&mut self) -> bool {
            // SAFETY: the owner-recording global lock helper.
            unsafe { paging_global_lock_try_acquire() != 0 }
        }

        fn release(&mut self) {
            // SAFETY: called only while this commit holds the lock.
            unsafe { paging_global_lock_release() }
        }

        fn alias_guard_held(&mut self, physical: u64, length: u64) -> bool {
            // SAFETY: read-only guard query.
            unsafe { paging_alias_guard_held_for_range(physical, length) == 1 }
        }

        fn plan_map_4k(&mut self, edit: u64, virtual_address: u64, physical: u64, flags: u32, out: *mut PagingEditPlan) -> u32 {
            // SAFETY: the edit context was validated; `out` is a local plan.
            unsafe { paging_plan_map_4k(edit, virtual_address, physical, flags, out) }
        }

        fn owner_valid(&mut self, validator: u64, physical: u64, owner: u32, cookie: u64) -> bool {
            // SAFETY: the caller-supplied validator follows its ABI.
            unsafe { core::mem::transmute::<u64, Validator>(validator)(physical, owner, cookie) == 1 }
        }

        fn resolve_alias(&mut self, resolver: u64, physical: u64, cookie: u64) -> u64 {
            // SAFETY: the caller-supplied resolver follows its ABI.
            unsafe { core::mem::transmute::<u64, Resolver>(resolver)(physical, cookie) }
        }

        fn walk(&mut self, info: u64, virtual_address: u64, resolver: u64, cookie: u64, out: *mut PagingResult) -> u32 {
            // SAFETY: read-only walk into a local result.
            unsafe { paging_walk_virtual(info, virtual_address, resolver, cookie, out) }
        }

        fn policy(&mut self, context: u64, plan: u64) -> u32 {
            // SAFETY: lock held (or borrowed) with IF=0.
            unsafe { paging_mapping_policy_validate(context, plan) }
        }

        fn aperture(&mut self, context: u64, plan: u64) -> u32 {
            // SAFETY: lock held (or borrowed) with IF=0.
            unsafe { paging_aperture_authorize_commit(context, plan) }
        }
    }

    /// Kernel ABI (unchanged): RDI = `PAGING_COMMIT_CONTEXT*`, RSI = the
    /// caller's `PAGING_EDIT_PLAN*`; EAX = 0 or a `PAGING_ERROR_*` code.
    ///
    /// # Safety
    /// As for [`commit`].
    #[no_mangle]
    pub unsafe extern "sysv64" fn paging_commit_map_4k(context: u64, plan: u64) -> u32 {
        // SAFETY: forwarded caller contract.
        unsafe { commit(&mut Kernel, context, plan) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOCK: u64 = 0x8000;
    const ROOT_ACTIVE: u64 = 0x10_0000;
    const ROOT_TARGET: u64 = 0x20_0000;
    const PARENT: u64 = 0x30_0000;

    #[repr(C, align(4096))]
    struct Table([u64; 512]);

    struct World {
        ctx: PagingCommitContext,
        edit: PagingEditContext,
        info: PagingInfo,
        active: PagingInfo,
        plan: PagingEditPlan,
        table: Box<Table>,
    }

    struct Fake {
        control: Control,
        lock_free: bool,
        guard: bool,
        held: bool,
        interrupts: bool,
        owners_ok: bool,
        walk_flags: u64,
        policy: u32,
        aperture: u32,
        expected: PagingEditPlan,
        alias: u64,
        calls: Vec<&'static str>,
    }

    impl CommitPlatform for Fake {
        fn lock_address(&self) -> u64 {
            LOCK
        }
        fn control(&self) -> Control {
            self.control
        }
        fn interrupts_enabled(&self) -> bool {
            self.interrupts
        }
        fn try_acquire(&mut self) -> bool {
            self.held = self.lock_free;
            self.lock_free
        }
        fn release(&mut self) {
            assert!(self.held);
            self.held = false;
            self.calls.push("release");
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
            assert_eq!(owner, PAGE_OWNER_PAGE_TABLE);
            self.owners_ok
        }
        fn resolve_alias(&mut self, _: u64, physical: u64, _: u64) -> u64 {
            assert_eq!(physical, PARENT);
            self.alias
        }
        fn walk(&mut self, _: u64, va: u64, _: u64, _: u64, out: *mut PagingResult) -> u32 {
            assert_eq!(va, self.alias);
            // SAFETY: a local result.
            unsafe { *out = PagingResult { physical_address: PARENT, effective_flags: self.walk_flags, ..Default::default() } };
            0
        }
        fn policy(&mut self, _: u64, _: u64) -> u32 {
            self.calls.push("policy");
            self.policy
        }
        fn aperture(&mut self, _: u64, _: u64) -> u32 {
            self.calls.push("aperture");
            self.aperture
        }
    }

    fn world() -> (Box<World>, Fake) {
        let mut w = Box::new(World {
            ctx: PagingCommitContext {
                active_paging_info: 0,
                table_owner_validator: 1,
                writable_alias_resolver: 1,
                serialization_lock: LOCK,
                flags: PAGING_COMMIT_CONTEXT_VALID,
                table_owner_id: PAGE_OWNER_PAGE_TABLE,
                ..Default::default()
            },
            edit: PagingEditContext { table_resolver: 1, ..Default::default() },
            info: PagingInfo { last_error: 99, ..Default::default() },
            active: PagingInfo {
                flags: PAGING_FLAG_VALID,
                cr0: 0x8000_0011,
                cr3_raw: ROOT_ACTIVE | 0x18,
                root_physical: ROOT_ACTIVE,
                cr4: 0x20,
                efer: 0xD00,
                physical_address_bits: 39,
                ..Default::default()
            },
            plan: PagingEditPlan {
                virtual_address: 0x40_3000,
                physical_address: 0x55_5000,
                leaf_entry: 0x55_5003,
                parent_table_physical: PARENT,
                indices: [3, 2, 1, 0, 0],
                level_count: 4,
                plan_flags: PLAN_FLAG_VALID,
                root_physical: ROOT_TARGET,
                ..Default::default()
            },
            table: Box::new(Table([0; 512])),
        });
        w.ctx.edit_context = &w.edit as *const _ as u64;
        w.ctx.active_paging_info = &w.active as *const _ as u64;
        w.edit.paging_info = &w.info as *const _ as u64;
        let fake = Fake {
            control: Control { cr0: w.active.cr0, cr4: w.active.cr4, efer: w.active.efer, cr3: w.active.cr3_raw },
            lock_free: true,
            guard: false,
            held: false,
            interrupts: false,
            owners_ok: true,
            walk_flags: RESULT_PRESENT | RESULT_WRITABLE,
            policy: 0,
            aperture: 0,
            expected: w.plan,
            alias: w.table.0.as_ptr() as u64,
            calls: Vec::new(),
        };
        (w, fake)
    }

    fn run(w: &mut World, f: &mut Fake) -> u32 {
        // SAFETY: test records.
        let status = unsafe { commit(f, &w.ctx as *const _ as u64, &mut w.plan as *mut _ as u64) };
        assert!(!f.held, "lock leaked");
        status
    }

    #[test]
    fn publishes_the_leaf_into_the_empty_slot() {
        let (mut w, mut f) = world();
        assert_eq!(run(&mut w, &mut f), 0);
        assert_eq!(w.table.0[0], 0x55_5003);
        assert_eq!(w.plan.plan_flags, PLAN_FLAG_VALID | PLAN_FLAG_COMMITTED);
        assert_eq!(w.info.last_error, 0);
        assert_eq!(f.calls, ["policy", "aperture", "release"]);
    }

    #[test]
    fn borrows_the_lock_only_from_a_matching_alias_guard() {
        let (mut w, mut f) = world();
        f.lock_free = false;
        assert_eq!(run(&mut w, &mut f), COMMIT_LOCKED);
        assert_eq!(w.info.last_error, 99, "no record before a fresh plan");
        f.guard = true;
        assert_eq!(run(&mut w, &mut f), 0);
        assert!(!f.calls.contains(&"release"));
    }

    #[test]
    fn refuses_active_root_interrupts_and_stale_control_state() {
        let (mut w, mut f) = world();
        w.plan.root_physical = ROOT_ACTIVE;
        assert_eq!(run(&mut w, &mut f), COMMIT_ACTIVE_ROOT);
        let (mut w, mut f) = world();
        f.interrupts = true;
        assert_eq!(run(&mut w, &mut f), COMMIT_IF_ENABLED);
        let (mut w, mut f) = world();
        f.control.cr4 ^= 1;
        assert_eq!(run(&mut w, &mut f), COMMIT_STALE);
        let (mut w, mut f) = world();
        f.control.cr3 = ROOT_TARGET;
        assert_eq!(run(&mut w, &mut f), COMMIT_STALE);
    }

    #[test]
    fn rejects_changed_plans_and_records_the_error() {
        let (mut w, mut f) = world();
        f.expected.leaf_entry ^= 0x1000;
        assert_eq!(run(&mut w, &mut f), COMMIT_STALE);
        assert_eq!(w.info.last_error, COMMIT_STALE);
        assert_eq!(f.calls, ["release"]);
        assert_eq!(w.table.0[0], 0);
    }

    #[test]
    fn owner_alias_policy_and_aperture_failures_leave_the_table_untouched() {
        let (mut w, mut f) = world();
        f.owners_ok = false;
        assert_eq!(run(&mut w, &mut f), COMMIT_OWNER);
        let (mut w, mut f) = world();
        f.walk_flags |= RESULT_USER;
        assert_eq!(run(&mut w, &mut f), COMMIT_ALIAS);
        let (mut w, mut f) = world();
        f.alias |= 0x800;
        assert_eq!(run(&mut w, &mut f), COMMIT_ALIAS);
        let (mut w, mut f) = world();
        f.policy = 26;
        assert_eq!(run(&mut w, &mut f), 26);
        assert_eq!(w.info.last_error, 26);
        let (mut w, mut f) = world();
        f.aperture = 30;
        assert_eq!(run(&mut w, &mut f), 30);
        assert_eq!(w.table.0[0], 0);
    }

    #[test]
    fn never_replaces_a_present_entry() {
        let (mut w, mut f) = world();
        w.table.0[0] = 7;
        assert_eq!(run(&mut w, &mut f), COMMIT_STALE);
        assert_eq!(w.table.0[0], 7);
    }

    #[test]
    fn rejects_unsupported_and_malformed_inputs() {
        let (mut w, mut f) = world();
        // SAFETY: null records are rejected first.
        assert_eq!(unsafe { commit(&mut f, 0, 8) }, PAGING_ERROR_INPUT);
        w.plan.plan_flags |= PLAN_FLAG_MISSING;
        f.expected = w.plan;
        assert_eq!(run(&mut w, &mut f), COMMIT_UNSUPPORTED);
        let (mut w, mut f) = world();
        w.plan.map_flags = MAP_FLAG_LARGE_2M;
        assert_eq!(run(&mut w, &mut f), COMMIT_UNSUPPORTED);
        let (mut w, mut f) = world();
        w.plan.level_count = 3;
        assert_eq!(run(&mut w, &mut f), COMMIT_CONTEXT);
        let (mut w, mut f) = world();
        w.ctx.serialization_lock = LOCK + 8;
        assert_eq!(run(&mut w, &mut f), COMMIT_CONTEXT);
        let (mut w, mut f) = world();
        w.edit.reserved = 1;
        assert_eq!(run(&mut w, &mut f), COMMIT_CONTEXT);
        assert!(f.calls.is_empty());
    }
}
