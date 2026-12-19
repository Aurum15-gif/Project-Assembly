//! Final release of a retired, empty inactive root (ported from
//! `paging_root_set_finalize_retired` in `kernel/mm/paging_root_set.asm`).
//!
//! A finalization gate, not a recursive tree destroyer: the root must be
//! retiring, inactive on every CPU, have no mappings, no aperture reservation,
//! no leaked child tables and an all-zero top-level table. The root stays in
//! the inventory until its release callback succeeds, so a failed callback
//! leaves a retryable, owned root. On success the descriptor is removed, the
//! mapping ledger cleared and the paging space marked DESTROYED.

use core::mem::size_of;

use super::records::{
    PagingInfo, PagingRootDescriptor, PagingRootSetFinalizeContext, PagingRootSetInfo, PagingSpaceContext,
    PagingSpaceInfo, PagingSpaceMapping, PAGING_ROOT_SET_FINALIZE_CONTEXT_VALID, PAGING_ROOT_SET_STATUS_LEAKED,
    PAGING_ROOT_SET_STATUS_NOT_EMPTY, PAGING_SPACE_FLAG_RETIRING, PAGING_SPACE_FLAG_TLB_FLUSH_REQUIRED,
    PAGING_SPACE_FLAG_VALID,
};
use super::root_set_init::{PAGE_OWNER_PAGE_TABLE, STATUS_INVALID, STATUS_LOCKED, STATUS_OK, STATUS_STATE};
use super::root_set_lifecycle::{descriptor_address, load, LifecyclePlatform, STATUS_ACTIVE, STATUS_GENERATION, STATUS_NOT_FOUND};
use super::root_set_validate::{cr3_mask, INACTIVE_RETIRING};

pub const STATUS_OWNER: u32 = 9;
pub const STATUS_RECLAIM: u32 = 14;
pub const STATUS_METADATA: u32 = 15;

const SPACE_FLAG_DESTROYED: u32 = 1 << 5;
const SPACE_RETIRING: u32 = PAGING_SPACE_FLAG_VALID | PAGING_SPACE_FLAG_TLB_FLUSH_REQUIRED | PAGING_SPACE_FLAG_RETIRING;
const CONTEXT_SIZE: u64 = size_of::<PagingRootSetFinalizeContext>() as u64;
const SET_SIZE: u64 = size_of::<PagingRootSetInfo>() as u64;
const SPACE_INFO_SIZE: u64 = size_of::<PagingSpaceInfo>() as u64;
const SPACE_CONTEXT_SIZE: u64 = size_of::<PagingSpaceContext>() as u64;
const INFO_SIZE: u64 = size_of::<PagingInfo>() as u64;
const DESCRIPTOR_SIZE: u64 = size_of::<PagingRootDescriptor>() as u64;
const MAPPING_SIZE: u64 = size_of::<PagingSpaceMapping>() as u64;

/// Services the finalization calls back into.
pub trait FinalizePlatform: LifecyclePlatform {
    /// `paging_space_checked_table_resolver(root, space context)`: the
    /// writable alias of the root table, or zero.
    fn resolve_table(&mut self, root: u64, space_context: u64) -> u64;
    /// `paging_smp_root_quiescent`: no online CPU advertises `root`.
    fn root_quiescent(&mut self, root: u64) -> bool;
    /// `paging_guard_forget_root`.
    fn forget_root(&mut self, root: u64) -> bool;
    /// `release_root_page(root, PAGE_OWNER_PAGE_TABLE, cookie) == 1`.
    fn release_root(&mut self, callback: u64, root: u64, owner: u32, cookie: u64) -> bool;
}

/// `paging_space_ranges_disjoint` over byte extents.
fn disjoint(a: (u64, u64), b: (u64, u64)) -> bool {
    if a.1 == 0 || b.1 == 0 {
        return false;
    }
    match (a.0.checked_add(a.1), b.0.checked_add(b.1)) {
        (Some(a_end), Some(b_end)) => a.0 >= b_end || b.0 >= a_end,
        _ => false,
    }
}

fn pairwise_disjoint(extents: &[(u64, u64)]) -> bool {
    extents.iter().enumerate().all(|(i, a)| extents.iter().skip(i + 1).all(|b| disjoint(*a, *b)))
}

/// Release the retired root described by the context at `context`. Returns a
/// `PAGING_ROOT_SET_STATUS_*`.
///
/// # Safety
/// A non-null, aligned `context` names a readable finalization context whose
/// records, once validated, are live; the resolved root-table alias is
/// readable for 4 KiB.
pub unsafe fn finalize_retired(p: &mut impl FinalizePlatform, context: u64) -> u32 {
    if context == 0 || context & 7 != 0 {
        return STATUS_INVALID;
    }
    // SAFETY: aligned context (caller contract).
    let c: PagingRootSetFinalizeContext = unsafe { load(context) };
    let aligned = |a: u64| a != 0 && a & 7 == 0;
    if c.flags != PAGING_ROOT_SET_FINALIZE_CONTEXT_VALID
        || c.reserved != 0
        || !aligned(c.root_set)
        || !aligned(c.space_info)
        || !aligned(c.space_context)
        || c.root_physical == 0
        || c.root_physical & 0xFFF != 0
        || c.release_root_page == 0
        || c.root_set.checked_add(SET_SIZE).is_none()
        || c.space_info.checked_add(SPACE_INFO_SIZE).is_none()
        || c.space_context.checked_add(SPACE_CONTEXT_SIZE).is_none()
        || context.checked_add(CONTEXT_SIZE).is_none()
    {
        return STATUS_INVALID;
    }
    // SAFETY: the aligned space context.
    let sctx: PagingSpaceContext = unsafe { load(c.space_context) };
    let (target, active) = (sctx.target_paging_info, sctx.active_paging_info);
    let record_ok = |a: u64| aligned(a) && a.checked_add(INFO_SIZE).is_some();
    let fixed = [
        (context, CONTEXT_SIZE),
        (c.root_set, SET_SIZE),
        (c.space_info, SPACE_INFO_SIZE),
        (c.space_context, SPACE_CONTEXT_SIZE),
        (target, INFO_SIZE),
        (active, INFO_SIZE),
    ];
    if !record_ok(target) || !record_ok(active) || !pairwise_disjoint(&fixed) {
        return STATUS_METADATA;
    }
    if p.interrupts_enabled() || !p.lock_try_acquire() {
        return STATUS_LOCKED;
    }
    // SAFETY: forwarded caller contract; the lock is held.
    let status = match unsafe { locked(p, &c, &fixed) } {
        Ok(()) => STATUS_OK,
        Err(status) => status,
    };
    p.lock_release();
    status
}

/// The paging-space pair and its mapping ledger validate.
fn space_ok(p: &mut impl FinalizePlatform, c: &PagingRootSetFinalizeContext) -> Result<(), u32> {
    if p.validate_space_pair(c.space_info, c.space_context) != 0 || p.validate_space_ledger(c.space_info, c.space_context) != 0 {
        return Err(STATUS_METADATA);
    }
    Ok(())
}

unsafe fn locked(p: &mut impl FinalizePlatform, c: &PagingRootSetFinalizeContext, fixed: &[(u64, u64); 6]) -> Result<(), u32> {
    let root = c.root_physical;
    if !p.validate_set(c.root_set) {
        return Err(STATUS_STATE);
    }
    // SAFETY: the validated set and the aligned space record.
    let (header, space): (PagingRootSetInfo, PagingSpaceInfo) = unsafe { (load(c.root_set), load(c.space_info)) };
    let array_len = u64::from(header.capacity) * DESCRIPTOR_SIZE;
    let mappings_len = u64::from(space.mapping_capacity) * MAPPING_SIZE;
    if header.roots_pointer.checked_add(array_len).is_none() || space.mappings_pointer.checked_add(mappings_len).is_none() {
        return Err(STATUS_METADATA);
    }
    let array = (header.roots_pointer, array_len);
    let mappings = (space.mappings_pointer, mappings_len);
    let [own, set, info, sctx, target, active] = *fixed;
    let array_private = [own, info, sctx, target, active, mappings].iter().all(|e| disjoint(array, *e));
    let mappings_private = [set, own, info, sctx, target, active].iter().all(|e| disjoint(*e, mappings));
    if !array_private || !mappings_private {
        return Err(STATUS_METADATA);
    }
    space_ok(p, c)?;
    if p.root_has_reservation(root) {
        return Err(PAGING_ROOT_SET_STATUS_NOT_EMPTY);
    }
    let space_state = |s: &PagingSpaceInfo| -> Result<(), u32> {
        if s.flags != SPACE_RETIRING {
            Err(STATUS_STATE)
        } else if s.mapping_count != 0 {
            Err(PAGING_ROOT_SET_STATUS_NOT_EMPTY)
        } else if s.table_page_release_failures != 0 {
            Err(PAGING_ROOT_SET_STATUS_LEAKED)
        } else {
            Ok(())
        }
    };
    space_state(&space)?;
    if space.generation == u64::MAX || header.generation == u64::MAX {
        return Err(STATUS_GENERATION);
    }
    // SAFETY: the validated target and active paging records.
    let (target_info, active_info): (PagingInfo, PagingInfo) = unsafe { (load(target.0), load(active.0)) };
    let bits = active_info.physical_address_bits;
    if space.root_physical != root || target_info.root_physical != root || !(32..=52).contains(&bits) {
        return Err(STATUS_METADATA);
    }
    if p.cr3() & cr3_mask(bits) == root {
        return Err(STATUS_ACTIVE);
    }
    let roots = header.roots_pointer;
    let mut found = None;
    for index in 0..header.count {
        // SAFETY: index < count validated descriptors.
        let d: PagingRootDescriptor = unsafe { load(descriptor_address(roots, index)) };
        if d.paging_info == target.0 {
            found = Some((index, d));
            break;
        }
        // SAFETY: a validated descriptor's paging record.
        if unsafe { load::<PagingInfo>(d.paging_info) }.root_physical == root {
            return Err(STATUS_METADATA);
        }
    }
    let Some((index, d)) = found else { return Err(STATUS_NOT_FOUND) };
    if d.flags != INACTIVE_RETIRING {
        return Err(STATUS_STATE);
    }
    // SAFETY: the aligned space context.
    let s: PagingSpaceContext = unsafe { load(c.space_context) };
    if d.table_resolver != s.table_resolver
        || d.resolver_cookie != s.resolver_cookie
        || d.table_owner_validator != s.table_owner_validator
        || d.owner_cookie != s.table_owner_cookie
    {
        return Err(STATUS_METADATA);
    }
    let alias = p.resolve_table(root, c.space_context);
    if alias == 0 {
        return Err(STATUS_OWNER);
    }
    if alias & 0xFFF != 0 {
        return Err(STATUS_METADATA);
    }
    for slot in 0..512u64 {
        // SAFETY: the resolver returned a readable, aligned table alias.
        if unsafe { core::ptr::read_volatile((alias + slot * 8) as *const u64) } != 0 {
            return Err(PAGING_ROOT_SET_STATUS_NOT_EMPTY);
        }
    }
    if !p.validate_set(c.root_set) {
        return Err(STATUS_STATE);
    }
    space_ok(p, c)?;
    // SAFETY: as above.
    space_state(&unsafe { load::<PagingSpaceInfo>(c.space_info) })?;
    if !p.root_quiescent(root) {
        return Err(STATUS_ACTIVE);
    }
    if !p.forget_root(root) {
        return Err(STATUS_METADATA);
    }
    if !p.release_root(c.release_root_page, root, PAGE_OWNER_PAGE_TABLE, c.release_cookie) {
        return Err(STATUS_RECLAIM);
    }
    // SAFETY: the validated set (re-read for the current count), its private
    // descriptor array, the private mapping ledger and the space record.
    unsafe {
        let h = c.root_set as *mut PagingRootSetInfo;
        let count = (*h).count;
        for slot in index + 1..count {
            let moved: PagingRootDescriptor = load(descriptor_address(roots, slot));
            (descriptor_address(roots, slot - 1) as *mut PagingRootDescriptor).write(moved);
        }
        (*h).count = count - 1;
        (*h).generation += 1;
        (descriptor_address(roots, count - 1) as *mut PagingRootDescriptor).write(PagingRootDescriptor::default());
        let space = c.space_info as *mut PagingSpaceInfo;
        let rows = (*space).mappings_pointer as *mut PagingSpaceMapping;
        for row in 0..(*space).mapping_capacity as usize {
            rows.add(row).write(PagingSpaceMapping::default());
        }
        (*space).flags = SPACE_FLAG_DESTROYED;
        (*space).last_error = 0;
        (*space).root_physical = 0;
        (*space).mapping_count = 0;
        (*space).pcid = 0;
        (*space).generation += 1;
    }
    Ok(())
}

#[cfg(not(test))]
mod kernel {
    use super::FinalizePlatform;
    use crate::mm::root_set_lifecycle::LifecyclePlatform;

    extern "sysv64" {
        fn paging_global_lock_try_acquire() -> u32;
        fn paging_global_lock_release();
        fn paging_aperture_root_has_reservation(root: u64) -> u32;
        fn paging_space_validate_pair(info: u64, space: u64) -> u32;
        fn paging_space_validate_ledger(info: u64, space: u64) -> u32;
        fn paging_space_checked_table_resolver(table: u64, space: u64) -> u64;
        /// RSI = root; RDI is unused.
        fn paging_smp_root_quiescent(unused: u64, root: u64) -> u32;
        fn paging_guard_forget_root(root: u64) -> u32;
    }

    type Release = unsafe extern "sysv64" fn(u64, u32, u64) -> u32;

    struct Kernel;

    impl LifecyclePlatform for Kernel {
        fn interrupts_enabled(&self) -> bool {
            let flags: u64;
            // SAFETY: reads RFLAGS only.
            unsafe { core::arch::asm!("pushfq", "pop {}", out(reg) flags, options(preserves_flags)) };
            flags & (1 << 9) != 0
        }
        fn lock_try_acquire(&mut self) -> bool {
            // SAFETY: the global paging lock's ABI.
            unsafe { paging_global_lock_try_acquire() != 0 }
        }
        fn lock_release(&mut self) {
            // SAFETY: releases the lock acquired by this operation.
            unsafe { paging_global_lock_release() }
        }
        fn validate_set(&mut self, set: u64) -> bool {
            // SAFETY: the lock is held; the set pointer is aligned.
            unsafe { crate::mm::root_set_validate::validate(&crate::mm::root_set_validate::kernel::Kernel, set) }
        }
        fn mutations_allowed(&mut self) -> bool {
            // Finalization is gated by `root_quiescent` instead.
            true
        }
        fn cr3(&self) -> u64 {
            let cr3: u64;
            // SAFETY: CPL0 read of CR3.
            unsafe { core::arch::asm!("mov {}, cr3", out(reg) cr3, options(nomem, nostack, preserves_flags)) };
            cr3
        }
        fn root_has_reservation(&mut self, root: u64) -> bool {
            // SAFETY: queries the aperture ledger under the held lock.
            unsafe { paging_aperture_root_has_reservation(root) != 0 }
        }
        fn validate_space_pair(&mut self, info: u64, space: u64) -> u32 {
            // SAFETY: aligned, disjoint paging-space records.
            unsafe { paging_space_validate_pair(info, space) }
        }
        fn validate_space_ledger(&mut self, info: u64, space: u64) -> u32 {
            // SAFETY: as above.
            unsafe { paging_space_validate_ledger(info, space) }
        }
    }

    impl FinalizePlatform for Kernel {
        fn resolve_table(&mut self, root: u64, space_context: u64) -> u64 {
            // SAFETY: the validated space context's resolver.
            unsafe { paging_space_checked_table_resolver(root, space_context) }
        }
        fn root_quiescent(&mut self, root: u64) -> bool {
            // SAFETY: read-only SMP inventory query under the held lock.
            unsafe { paging_smp_root_quiescent(0, root) != 0 }
        }
        fn forget_root(&mut self, root: u64) -> bool {
            // SAFETY: drops the alias guard's record of a quiescent root.
            unsafe { paging_guard_forget_root(root) != 0 }
        }
        fn release_root(&mut self, callback: u64, root: u64, owner: u32, cookie: u64) -> bool {
            // SAFETY: a nonzero release callback with the documented ABI.
            unsafe { core::mem::transmute::<u64, Release>(callback)(root, owner, cookie) == 1 }
        }
    }

    /// Kernel ABI (unchanged): RDI = `PAGING_ROOT_SET_FINALIZE_CONTEXT*`; EAX
    /// = `PAGING_ROOT_SET_STATUS_*`.
    ///
    /// # Safety
    /// As for [`super::finalize_retired`].
    #[no_mangle]
    pub unsafe extern "sysv64" fn paging_root_set_finalize_retired(context: u64) -> u32 {
        // SAFETY: forwarded caller contract.
        unsafe { super::finalize_retired(&mut Kernel, context) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mm::records::PAGING_FLAG_VALID;
    use crate::mm::root_set_validate::{ACTIVE_FIRMWARE, INACTIVE};

    #[repr(C, align(4096))]
    struct Page([u64; 512]);

    struct Fake {
        table: Box<Page>,
        held: bool,
        busy_cpu: bool,
        release_ok: bool,
        released: Vec<u64>,
    }

    impl Default for Fake {
        fn default() -> Self {
            Fake { table: Box::new(Page([0; 512])), held: false, busy_cpu: false, release_ok: true, released: Vec::new() }
        }
    }

    impl LifecyclePlatform for Fake {
        fn interrupts_enabled(&self) -> bool {
            false
        }
        fn lock_try_acquire(&mut self) -> bool {
            self.held = true;
            true
        }
        fn lock_release(&mut self) {
            assert!(self.held);
            self.held = false;
        }
        fn validate_set(&mut self, _: u64) -> bool {
            true
        }
        fn mutations_allowed(&mut self) -> bool {
            true
        }
        fn cr3(&self) -> u64 {
            0x1000
        }
        fn root_has_reservation(&mut self, _: u64) -> bool {
            false
        }
        fn validate_space_pair(&mut self, _: u64, _: u64) -> u32 {
            0
        }
        fn validate_space_ledger(&mut self, _: u64, _: u64) -> u32 {
            0
        }
    }

    impl FinalizePlatform for Fake {
        fn resolve_table(&mut self, _: u64, _: u64) -> u64 {
            &*self.table as *const Page as u64
        }
        fn root_quiescent(&mut self, _: u64) -> bool {
            !self.busy_cpu
        }
        fn forget_root(&mut self, _: u64) -> bool {
            true
        }
        fn release_root(&mut self, callback: u64, root: u64, owner: u32, _: u64) -> bool {
            assert_eq!((callback, owner), (0x77, PAGE_OWNER_PAGE_TABLE));
            self.released.push(root);
            self.release_ok
        }
    }

    fn info(root: u64) -> Box<PagingInfo> {
        Box::new(PagingInfo { flags: PAGING_FLAG_VALID, root_physical: root, cr3_raw: root, physical_address_bits: 39, ..Default::default() })
    }

    #[allow(dead_code)]
    struct World {
        infos: Vec<Box<PagingInfo>>,
        roots: Vec<PagingRootDescriptor>,
        set: Box<PagingRootSetInfo>,
        mappings: Vec<PagingSpaceMapping>,
        space: Box<PagingSpaceInfo>,
        sctx: Box<PagingSpaceContext>,
        context: Box<PagingRootSetFinalizeContext>,
    }

    impl World {
        fn new() -> Self {
            let infos = vec![info(0x1000), info(0x9000), info(0xA000)];
            let flags = [ACTIVE_FIRMWARE, INACTIVE_RETIRING, INACTIVE];
            let mut roots = vec![PagingRootDescriptor::default(); 4];
            for (slot, (i, f)) in infos.iter().zip(flags).enumerate() {
                roots[slot] = PagingRootDescriptor {
                    paging_info: &**i as *const _ as u64,
                    table_resolver: 1,
                    resolver_cookie: 2,
                    table_owner_validator: 3,
                    owner_cookie: 4,
                    flags: f,
                    reserved: 0,
                };
            }
            let set = Box::new(PagingRootSetInfo { flags: 0b111, count: 3, capacity: 4, generation: 5, roots_pointer: roots.as_ptr() as u64, ..Default::default() });
            let mut mappings = vec![PagingSpaceMapping::default(); 2];
            mappings[1].owner_id = 9;
            let space = Box::new(PagingSpaceInfo {
                flags: SPACE_RETIRING,
                root_physical: 0x9000,
                generation: 2,
                mapping_capacity: 2,
                mappings_pointer: mappings.as_ptr() as u64,
                ..Default::default()
            });
            let sctx = Box::new(PagingSpaceContext {
                target_paging_info: &*infos[1] as *const _ as u64,
                active_paging_info: &*infos[0] as *const _ as u64,
                table_resolver: 1,
                resolver_cookie: 2,
                table_owner_validator: 3,
                table_owner_cookie: 4,
                ..Default::default()
            });
            let context = Box::new(PagingRootSetFinalizeContext {
                root_set: &*set as *const _ as u64,
                root_physical: 0x9000,
                space_info: &*space as *const _ as u64,
                space_context: &*sctx as *const _ as u64,
                release_root_page: 0x77,
                release_cookie: 0,
                flags: PAGING_ROOT_SET_FINALIZE_CONTEXT_VALID,
                reserved: 0,
            });
            World { infos, roots, set, mappings, space, sctx, context }
        }

        fn run(&self, p: &mut Fake) -> u32 {
            // SAFETY: test records.
            unsafe { finalize_retired(p, &*self.context as *const _ as u64) }
        }
    }

    #[test]
    fn releases_an_empty_retired_root_and_destroys_its_space() {
        let w = World::new();
        let mut p = Fake::default();
        assert_eq!(w.run(&mut p), STATUS_OK);
        assert_eq!(p.released, vec![0x9000]);
        assert_eq!((w.set.count, w.set.generation), (2, 6));
        // SAFETY: the shifted descriptor's record.
        assert_eq!(unsafe { load::<PagingInfo>(w.roots[1].paging_info) }.root_physical, 0xA000);
        assert_eq!(w.roots[2], PagingRootDescriptor::default());
        assert_eq!((w.space.flags, w.space.root_physical, w.space.generation), (SPACE_FLAG_DESTROYED, 0, 3));
        assert_eq!(w.mappings[1], PagingSpaceMapping::default());
        assert!(!p.held);
    }

    #[test]
    fn keeps_the_root_when_anything_remains() {
        let w = World::new();
        let mut p = Fake::default();
        p.table.0[7] = 1;
        assert_eq!(w.run(&mut p), PAGING_ROOT_SET_STATUS_NOT_EMPTY);
        assert_eq!(w.run(&mut Fake { busy_cpu: true, ..Default::default() }), STATUS_ACTIVE);
        assert_eq!(w.run(&mut Fake { release_ok: false, ..Default::default() }), STATUS_RECLAIM);
        assert_eq!(w.set.count, 3, "a failed release keeps the root registered");

        let mut w = World::new();
        w.space.table_page_release_failures = 1;
        assert_eq!(w.run(&mut Fake::default()), PAGING_ROOT_SET_STATUS_LEAKED);
        let mut w = World::new();
        w.roots[1].flags = INACTIVE;
        assert_eq!(w.run(&mut Fake::default()), STATUS_STATE);
        let mut w = World::new();
        w.roots[1].owner_cookie = 5;
        assert_eq!(w.run(&mut Fake::default()), STATUS_METADATA);
        let mut w = World::new();
        w.sctx.active_paging_info = w.sctx.target_paging_info;
        assert_eq!(w.run(&mut Fake::default()), STATUS_METADATA);
        let mut w = World::new();
        w.context.root_physical = 0x9001;
        assert_eq!(w.run(&mut Fake::default()), STATUS_INVALID);
    }
}
