//! Inactive-root registration, retirement and removal in the sealed root
//! inventory (ported from `paging_root_set_register_inactive`,
//! `paging_root_set_retire_inactive` and `paging_root_set_unregister_inactive`
//! in `kernel/mm/paging_root_set.asm`).
//!
//! Every operation runs with interrupts disabled under the global paging
//! lock, on a set that passes the locked structural validation, and only
//! while the SMP coordinator allows page-table mutations. Each successful
//! change advances the set generation.

use core::mem::size_of;

use super::records::{
    PagingInfo, PagingRootDescriptor, PagingRootSetInfo, PagingSpaceContext, PagingSpaceInfo, PAGING_SPACE_FLAG_RETIRING,
    PAGING_SPACE_FLAG_TLB_FLUSH_REQUIRED, PAGING_SPACE_FLAG_VALID,
};
use super::root_set_init::{STATUS_INVALID, STATUS_LOCKED, STATUS_OK, STATUS_STATE};
use super::root_set_validate::{cr3_mask, mode_valid, same_mode, INACTIVE, ROOT_FLAG_RETIRING};

pub const STATUS_CAPACITY: u32 = 4;
pub const STATUS_DUPLICATE: u32 = 5;
pub const STATUS_NOT_FOUND: u32 = 6;
pub const STATUS_ACTIVE: u32 = 7;
pub const STATUS_GENERATION: u32 = 8;
pub const STATUS_RETIRE: u32 = 10;
pub const STATUS_SPACE: u32 = 11;
pub const STATUS_NOT_EMPTY: u32 = 12;

const SPACE_FLAG_SEALED: u32 = 1 << 1;
const SPACE_FLAG_EVER_ACTIVATED: u32 = 1 << 2;
const SET_SIZE: u64 = size_of::<PagingRootSetInfo>() as u64;
const DESCRIPTOR_SIZE: u64 = size_of::<PagingRootDescriptor>() as u64;
const INFO_SIZE: u64 = size_of::<PagingInfo>() as u64;
const SPACE_INFO_SIZE: u64 = size_of::<PagingSpaceInfo>() as u64;
const SPACE_CONTEXT_SIZE: u64 = size_of::<PagingSpaceContext>() as u64;

/// Services the lifecycle operations need from the running kernel.
pub trait LifecyclePlatform {
    fn interrupts_enabled(&self) -> bool;
    fn lock_try_acquire(&mut self) -> bool;
    fn lock_release(&mut self);
    /// `paging_root_set_validate_locked`.
    fn validate_set(&mut self, set: u64) -> bool;
    /// `paging_smp_mutations_allowed`.
    fn mutations_allowed(&mut self) -> bool;
    fn cr3(&self) -> u64;
    /// `paging_aperture_root_has_reservation`.
    fn root_has_reservation(&mut self, root: u64) -> bool;
    /// `paging_space_validate_pair`: zero when valid.
    fn validate_space_pair(&mut self, info: u64, space: u64) -> u32;
    /// `paging_space_validate_ledger`: zero when valid.
    fn validate_space_ledger(&mut self, info: u64, space: u64) -> u32;
}

/// `paging_space_ranges_disjoint`: empty or overflowing extents never count
/// as disjoint.
fn disjoint(a: u64, a_len: u64, b: u64, b_len: u64) -> bool {
    if a_len == 0 || b_len == 0 {
        return false;
    }
    match (a.checked_add(a_len), b.checked_add(b_len)) {
        (Some(a_end), Some(b_end)) => a >= b_end || b >= a_end,
        _ => false,
    }
}

/// Two-sided overlap of `[a, a + a_len)` and `[b, b + b_len)`; `None` when an
/// end overflows.
fn overlap(a: u64, a_len: u64, b: u64, b_len: u64) -> Option<bool> {
    Some(a < b.checked_add(b_len)? && b < a.checked_add(a_len)?)
}

/// # Safety
/// `address` names a readable, aligned `T`.
pub(super) unsafe fn load<T: Copy>(address: u64) -> T {
    // SAFETY: caller contract.
    unsafe { core::ptr::read(address as *const T) }
}

/// Run `body` with interrupts off under the global lock, on a valid set
/// while mutations are allowed; `state` is the status for an invalid set.
pub(super) fn locked<P: LifecyclePlatform>(p: &mut P, set: u64, state: u32, body: impl FnOnce(&mut P) -> Result<(), u32>) -> u32 {
    if p.interrupts_enabled() || !p.lock_try_acquire() {
        return STATUS_LOCKED;
    }
    let status = if !p.validate_set(set) || !p.mutations_allowed() {
        state
    } else {
        match body(p) {
            Ok(()) => STATUS_OK,
            Err(status) => status,
        }
    };
    p.lock_release();
    status
}

pub(super) fn descriptor_address(roots: u64, index: u32) -> u64 {
    roots + u64::from(index) * DESCRIPTOR_SIZE
}

/// Register the inactive root described at `source` as the next descriptor.
/// Returns a `PAGING_ROOT_SET_STATUS_*`.
///
/// # Safety
/// `set` names a sealed root set; `source` a readable descriptor whose paging
/// record, once validated, is readable.
pub unsafe fn register_inactive(p: &mut impl LifecyclePlatform, set: u64, source: u64) -> u32 {
    if set == 0 || source == 0 || set & 7 != 0 || source & 7 != 0 || source.checked_add(DESCRIPTOR_SIZE).is_none() {
        return STATUS_INVALID;
    }
    locked(p, set, STATUS_STATE, |_| {
        // SAFETY: the validated set and caller-supplied descriptor.
        let (header, d): (PagingRootSetInfo, PagingRootDescriptor) = unsafe { (load(set), load(source)) };
        let info_address = d.paging_info;
        if d.flags != INACTIVE
            || d.reserved != 0
            || info_address == 0
            || info_address & 7 != 0
            || d.table_resolver == 0
            || d.table_owner_validator == 0
            || d.resolver_cookie == 0
            || d.owner_cookie == 0
        {
            return Err(STATUS_INVALID);
        }
        // SAFETY: an aligned paging record.
        let info: PagingInfo = unsafe { load(info_address) };
        let bits = info.physical_address_bits;
        let root = info.root_physical;
        if !(32..=52).contains(&bits)
            || !mode_valid(&info)
            || root & 0xFFF != 0
            || root >= 1u64 << bits
            || info.cr3_raw & cr3_mask(bits) != root
        {
            return Err(STATUS_INVALID);
        }
        let roots = header.roots_pointer;
        // SAFETY: slot 0 of the validated set holds the live firmware root.
        let first: PagingInfo = unsafe { load(load::<PagingRootDescriptor>(roots).paging_info) };
        if !same_mode(&info, &first) {
            return Err(STATUS_INVALID);
        }
        let array_len = u64::from(header.capacity) * DESCRIPTOR_SIZE;
        let private = [
            overlap(source, DESCRIPTOR_SIZE, set, SET_SIZE),
            overlap(source, DESCRIPTOR_SIZE, roots, array_len),
            overlap(source, DESCRIPTOR_SIZE, info_address, INFO_SIZE),
            overlap(info_address, INFO_SIZE, set, SET_SIZE),
            overlap(info_address, INFO_SIZE, roots, array_len),
        ];
        if private.iter().any(|o| *o != Some(false)) {
            return Err(STATUS_INVALID);
        }
        for index in 0..header.count {
            // SAFETY: index < count validated descriptors.
            let other = unsafe { load::<PagingRootDescriptor>(descriptor_address(roots, index)) }.paging_info;
            if other == info_address {
                return Err(STATUS_DUPLICATE);
            }
            if overlap(source, DESCRIPTOR_SIZE, other, INFO_SIZE) != Some(false)
                || overlap(info_address, INFO_SIZE, other, INFO_SIZE) != Some(false)
            {
                return Err(STATUS_INVALID);
            }
            // SAFETY: a validated descriptor's paging record.
            if unsafe { load::<PagingInfo>(other) }.root_physical == root {
                return Err(STATUS_DUPLICATE);
            }
        }
        if header.count >= header.capacity {
            return Err(STATUS_CAPACITY);
        }
        if header.generation == u64::MAX {
            return Err(STATUS_GENERATION);
        }
        // SAFETY: slot `count` < capacity of the validated, private array.
        unsafe {
            (descriptor_address(roots, header.count) as *mut PagingRootDescriptor).write(d);
            let header = set as *mut PagingRootSetInfo;
            (*header).count += 1;
            (*header).generation += 1;
        }
        Ok(())
    })
}

/// Remove the inactive, unreserved, non-live root `root` from the set.
///
/// # Safety
/// `set` names a sealed root set.
pub unsafe fn unregister_inactive(p: &mut impl LifecyclePlatform, set: u64, root: u64) -> u32 {
    if set == 0 || root == 0 || set & 7 != 0 || root & 0xFFF != 0 {
        return STATUS_INVALID;
    }
    locked(p, set, STATUS_STATE, |p| {
        // SAFETY: the validated set.
        let header: PagingRootSetInfo = unsafe { load(set) };
        let roots = header.roots_pointer;
        let descriptor = |index: u32| -> PagingRootDescriptor {
            // SAFETY: index < count validated descriptors.
            unsafe { load(descriptor_address(roots, index)) }
        };
        // SAFETY: validated descriptors name readable paging records.
        let root_of = |index: u32| unsafe { load::<PagingInfo>(descriptor(index).paging_info) };
        let Some(index) = (0..header.count).find(|&i| root_of(i).root_physical == root) else {
            return Err(STATUS_NOT_FOUND);
        };
        if descriptor(index).flags != INACTIVE {
            return Err(STATUS_ACTIVE);
        }
        if p.root_has_reservation(root) {
            return Err(STATUS_NOT_EMPTY);
        }
        if header.generation == u64::MAX {
            return Err(STATUS_GENERATION);
        }
        if p.cr3() & cr3_mask(root_of(0).physical_address_bits) == root {
            return Err(STATUS_ACTIVE);
        }
        for slot in index + 1..header.count {
            let moved = descriptor(slot);
            // SAFETY: slot - 1 < count rows of the private array.
            unsafe { (descriptor_address(roots, slot - 1) as *mut PagingRootDescriptor).write(moved) };
        }
        let count = header.count - 1;
        // SAFETY: the validated header and the vacated last row.
        unsafe {
            let h = set as *mut PagingRootSetInfo;
            (*h).count = count;
            (*h).generation += 1;
            (descriptor_address(roots, count) as *mut PagingRootDescriptor).write(PagingRootDescriptor::default());
        }
        Ok(())
    })
}

/// Mark the registered inactive root `root`, owned by the paging space at
/// `space_info`/`space_context`, as retiring in both the set and the space.
///
/// # Safety
/// `set` names a sealed root set; `space_info` and `space_context` name a
/// paging-space pair whose records, once validated, are readable.
pub unsafe fn retire_inactive(p: &mut impl LifecyclePlatform, set: u64, root: u64, space_info: u64, space_context: u64) -> u32 {
    if set == 0
        || root == 0
        || space_info == 0
        || space_context == 0
        || set & 7 != 0
        || space_info & 7 != 0
        || space_context & 7 != 0
        || set.checked_add(SET_SIZE).is_none()
        || space_info.checked_add(SPACE_INFO_SIZE).is_none()
        || space_context.checked_add(SPACE_CONTEXT_SIZE).is_none()
    {
        return STATUS_INVALID;
    }
    locked(p, set, STATUS_RETIRE, |p| {
        // SAFETY: the validated set.
        let header: PagingRootSetInfo = unsafe { load(set) };
        let roots = header.roots_pointer;
        let array_len = u64::from(header.capacity) * DESCRIPTOR_SIZE;
        if !disjoint(set, SET_SIZE, space_info, SPACE_INFO_SIZE)
            || !disjoint(set, SET_SIZE, space_context, SPACE_CONTEXT_SIZE)
            || !disjoint(roots, array_len, space_info, SPACE_INFO_SIZE)
            || !disjoint(roots, array_len, space_context, SPACE_CONTEXT_SIZE)
            || !disjoint(space_info, SPACE_INFO_SIZE, space_context, SPACE_CONTEXT_SIZE)
        {
            return Err(STATUS_SPACE);
        }
        if p.validate_space_pair(space_info, space_context) != 0 || p.validate_space_ledger(space_info, space_context) != 0 {
            return Err(STATUS_SPACE);
        }
        // SAFETY: the validated, disjoint paging-space pair.
        let (space, context): (PagingSpaceInfo, PagingSpaceContext) = unsafe { (load(space_info), load(space_context)) };
        if space.flags & PAGING_SPACE_FLAG_VALID == 0 {
            return Err(STATUS_SPACE);
        }
        if space.flags & (SPACE_FLAG_SEALED | SPACE_FLAG_EVER_ACTIVATED | PAGING_SPACE_FLAG_RETIRING) != 0 {
            return Err(STATUS_RETIRE);
        }
        if space.flags & PAGING_SPACE_FLAG_TLB_FLUSH_REQUIRED == 0
            || space.pcid != 0
            || space.generation == u64::MAX
            || header.generation == u64::MAX
        {
            return Err(STATUS_SPACE);
        }
        let (target, active) = (context.target_paging_info, context.active_paging_info);
        let record_ok = |a: u64| a != 0 && a & 7 == 0 && a.checked_add(INFO_SIZE).is_some();
        if !record_ok(target)
            || !record_ok(active)
            || !disjoint(space_info, SPACE_INFO_SIZE, target, INFO_SIZE)
            || !disjoint(space_context, SPACE_CONTEXT_SIZE, target, INFO_SIZE)
            || !disjoint(space_info, SPACE_INFO_SIZE, active, INFO_SIZE)
            || !disjoint(space_context, SPACE_CONTEXT_SIZE, active, INFO_SIZE)
            || !disjoint(target, INFO_SIZE, active, INFO_SIZE)
        {
            return Err(STATUS_SPACE);
        }
        // SAFETY: the validated target paging record.
        let target_info: PagingInfo = unsafe { load(target) };
        let bits = target_info.physical_address_bits;
        if target_info.root_physical != root || space.root_physical != root || !(32..=52).contains(&bits) {
            return Err(STATUS_SPACE);
        }
        if p.cr3() & cr3_mask(bits) == root {
            return Err(STATUS_RETIRE);
        }
        for index in 0..header.count {
            let address = descriptor_address(roots, index);
            // SAFETY: index < count validated descriptors.
            let d: PagingRootDescriptor = unsafe { load(address) };
            if d.paging_info == target {
                if d.flags != INACTIVE {
                    return Err(STATUS_RETIRE);
                }
                // SAFETY: the validated descriptor, space record and header.
                unsafe {
                    (*(address as *mut PagingRootDescriptor)).flags |= ROOT_FLAG_RETIRING;
                    let s = space_info as *mut PagingSpaceInfo;
                    (*s).flags |= PAGING_SPACE_FLAG_RETIRING;
                    (*s).generation += 1;
                    (*(set as *mut PagingRootSetInfo)).generation += 1;
                    (*s).last_error = 0;
                }
                return Ok(());
            }
            // SAFETY: a validated descriptor's paging record.
            if unsafe { load::<PagingInfo>(d.paging_info) }.root_physical == root {
                return Err(STATUS_SPACE);
            }
        }
        Err(STATUS_SPACE)
    })
}

#[cfg(not(test))]
mod kernel {
    use super::LifecyclePlatform;

    extern "sysv64" {
        fn paging_global_lock_try_acquire() -> u32;
        fn paging_global_lock_release();
        fn paging_smp_mutations_allowed() -> u32;
        fn paging_aperture_root_has_reservation(root: u64) -> u32;
        fn paging_space_validate_pair(info: u64, space: u64) -> u32;
        fn paging_space_validate_ledger(info: u64, space: u64) -> u32;
    }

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
            unsafe { super::super::root_set_validate::validate(&super::super::root_set_validate::kernel::Kernel, set) }
        }
        fn mutations_allowed(&mut self) -> bool {
            // SAFETY: queries the SMP coordinator.
            unsafe { paging_smp_mutations_allowed() != 0 }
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

    /// Kernel ABI (unchanged): RDI = root set, RSI = root descriptor; EAX =
    /// `PAGING_ROOT_SET_STATUS_*`.
    ///
    /// # Safety
    /// As for [`super::register_inactive`].
    #[no_mangle]
    pub unsafe extern "sysv64" fn paging_root_set_register_inactive(set: u64, source: u64) -> u32 {
        // SAFETY: forwarded caller contract.
        unsafe { super::register_inactive(&mut Kernel, set, source) }
    }

    /// Kernel ABI (unchanged): RDI = root set, RSI = root physical; EAX =
    /// `PAGING_ROOT_SET_STATUS_*`.
    ///
    /// # Safety
    /// As for [`super::unregister_inactive`].
    #[no_mangle]
    pub unsafe extern "sysv64" fn paging_root_set_unregister_inactive(set: u64, root: u64) -> u32 {
        // SAFETY: forwarded caller contract.
        unsafe { super::unregister_inactive(&mut Kernel, set, root) }
    }

    /// Kernel ABI (unchanged): RDI = root set, RSI = root physical, RDX =
    /// `PAGING_SPACE_INFO*`, RCX = `PAGING_SPACE_CONTEXT*`; EAX =
    /// `PAGING_ROOT_SET_STATUS_*`.
    ///
    /// # Safety
    /// As for [`super::retire_inactive`].
    #[no_mangle]
    pub unsafe extern "sysv64" fn paging_root_set_retire_inactive(set: u64, root: u64, space_info: u64, space_context: u64) -> u32 {
        // SAFETY: forwarded caller contract.
        unsafe { super::retire_inactive(&mut Kernel, set, root, space_info, space_context) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mm::records::PAGING_FLAG_VALID;
    use crate::mm::root_set_validate::ACTIVE_FIRMWARE;

    #[derive(Default)]
    struct Fake {
        interrupts: bool,
        busy: bool,
        held: bool,
        invalid_set: bool,
        frozen: bool,
        cr3: u64,
        reserved: bool,
        bad_space: bool,
    }

    impl LifecyclePlatform for Fake {
        fn interrupts_enabled(&self) -> bool {
            self.interrupts
        }
        fn lock_try_acquire(&mut self) -> bool {
            self.held = !self.busy;
            self.held
        }
        fn lock_release(&mut self) {
            assert!(self.held);
            self.held = false;
        }
        fn validate_set(&mut self, _: u64) -> bool {
            !self.invalid_set
        }
        fn mutations_allowed(&mut self) -> bool {
            !self.frozen
        }
        fn cr3(&self) -> u64 {
            self.cr3
        }
        fn root_has_reservation(&mut self, _: u64) -> bool {
            self.reserved
        }
        fn validate_space_pair(&mut self, _: u64, _: u64) -> u32 {
            u32::from(self.bad_space)
        }
        fn validate_space_ledger(&mut self, _: u64, _: u64) -> u32 {
            0
        }
    }

    fn fake() -> Fake {
        Fake { cr3: 0x1000, ..Default::default() }
    }

    fn mode(root: u64) -> Box<PagingInfo> {
        Box::new(PagingInfo {
            flags: PAGING_FLAG_VALID,
            cr0: 0x8000_0033,
            cr3_raw: root,
            root_physical: root,
            physical_address_bits: 39,
            virtual_address_bits: 48,
            level_count: 4,
            ..Default::default()
        })
    }

    fn descriptor(info: &PagingInfo, flags: u32) -> PagingRootDescriptor {
        PagingRootDescriptor {
            paging_info: info as *const _ as u64,
            table_resolver: 1,
            resolver_cookie: 1,
            table_owner_validator: 1,
            owner_cookie: 1,
            flags,
            reserved: 0,
        }
    }

    struct World {
        infos: Vec<Box<PagingInfo>>,
        roots: Vec<PagingRootDescriptor>,
        set: Box<PagingRootSetInfo>,
    }

    impl World {
        fn new(capacity: usize) -> Self {
            let infos = vec![mode(0x1000)];
            let mut roots = vec![PagingRootDescriptor::default(); capacity];
            roots[0] = descriptor(&infos[0], ACTIVE_FIRMWARE);
            let set = Box::new(PagingRootSetInfo {
                flags: 0b111,
                count: 1,
                capacity: capacity as u32,
                generation: 1,
                roots_pointer: roots.as_ptr() as u64,
                ..Default::default()
            });
            World { infos, roots, set }
        }

        fn set(&self) -> u64 {
            &*self.set as *const _ as u64
        }

        fn register(&mut self, p: &mut Fake, root: u64) -> u32 {
            self.infos.push(mode(root));
            let source = Box::new(descriptor(self.infos.last().unwrap(), INACTIVE));
            // SAFETY: test records.
            unsafe { register_inactive(p, self.set(), &*source as *const _ as u64) }
        }
    }

    #[test]
    fn registers_and_unregisters_inactive_roots() {
        let mut w = World::new(4);
        let mut p = fake();
        assert_eq!(w.register(&mut p, 0x9000), STATUS_OK);
        assert_eq!(w.register(&mut p, 0xA000), STATUS_OK);
        assert_eq!((w.set.count, w.set.generation), (3, 3));
        assert_eq!(w.register(&mut p, 0x9000), STATUS_DUPLICATE);
        assert_eq!(w.register(&mut p, 0xB000), STATUS_OK);
        assert_eq!(w.register(&mut p, 0xC000), STATUS_CAPACITY);
        assert!(!p.held);

        // SAFETY: test records.
        let unregister = |w: &World, p: &mut Fake, root| unsafe { unregister_inactive(p, w.set(), root) };
        assert_eq!(unregister(&w, &mut p, 0xA000), STATUS_OK);
        assert_eq!((w.set.count, w.set.generation), (3, 5));
        // SAFETY: the shifted descriptor's record.
        assert_eq!(unsafe { load::<PagingInfo>(w.roots[2].paging_info) }.root_physical, 0xB000);
        assert_eq!(w.roots[3], PagingRootDescriptor::default());
        assert_eq!(unregister(&w, &mut p, 0xA000), STATUS_NOT_FOUND);
        assert_eq!(unregister(&w, &mut p, 0x1000), STATUS_ACTIVE);
        assert_eq!(unregister(&w, &mut Fake { reserved: true, ..fake() }, 0x9000), STATUS_NOT_EMPTY);
        assert_eq!(unregister(&w, &mut Fake { cr3: 0x9000, ..fake() }, 0x9000), STATUS_ACTIVE);
        assert_eq!(unregister(&w, &mut p, 0x9001), STATUS_INVALID);
    }

    #[test]
    fn registration_requires_a_consistent_private_record() {
        let mut w = World::new(4);
        let mut p = fake();
        assert_eq!(w.register(&mut Fake { interrupts: true, ..fake() }, 0x9000), STATUS_LOCKED);
        assert_eq!(w.register(&mut Fake { busy: true, ..fake() }, 0x9000), STATUS_LOCKED);
        assert_eq!(w.register(&mut Fake { frozen: true, ..fake() }, 0x9000), STATUS_STATE);
        assert_eq!(w.register(&mut Fake { invalid_set: true, ..fake() }, 0x9000), STATUS_STATE);
        w.infos.push(mode(0x9000));
        w.infos.last_mut().unwrap().cr0 |= 1 << 16;
        let source = Box::new(descriptor(w.infos.last().unwrap(), INACTIVE));
        // SAFETY: test records.
        assert_eq!(unsafe { register_inactive(&mut p, w.set(), &*source as *const _ as u64) }, STATUS_INVALID);
        let first = Box::new(descriptor(&w.infos[0], INACTIVE));
        // SAFETY: test records.
        assert_eq!(unsafe { register_inactive(&mut p, w.set(), &*first as *const _ as u64) }, STATUS_DUPLICATE);
        assert_eq!(w.set.count, 1);
    }

    #[test]
    fn retirement_marks_the_root_and_its_space() {
        let mut w = World::new(4);
        let mut p = fake();
        assert_eq!(w.register(&mut p, 0x9000), STATUS_OK);
        let target = w.roots[1].paging_info;
        let active = Box::new(PagingInfo::default());
        let space = Box::new(PagingSpaceInfo {
            flags: PAGING_SPACE_FLAG_VALID | PAGING_SPACE_FLAG_TLB_FLUSH_REQUIRED,
            last_error: 9,
            root_physical: 0x9000,
            generation: 4,
            ..Default::default()
        });
        let context = Box::new(PagingSpaceContext {
            target_paging_info: target,
            active_paging_info: &*active as *const _ as u64,
            ..Default::default()
        });
        let (s, c) = (&*space as *const _ as u64, &*context as *const _ as u64);
        // SAFETY: test records.
        let retire = |w: &World, p: &mut Fake, root| unsafe { retire_inactive(p, w.set(), root, s, c) };
        assert_eq!(retire(&w, &mut Fake { bad_space: true, ..fake() }, 0x9000), STATUS_SPACE);
        assert_eq!(retire(&w, &mut Fake { cr3: 0x9000, ..fake() }, 0x9000), STATUS_RETIRE);
        assert_eq!(retire(&w, &mut p, 0xA000), STATUS_SPACE);
        assert_eq!(retire(&w, &mut p, 0x9000), STATUS_OK);
        assert_eq!(w.roots[1].flags, INACTIVE | ROOT_FLAG_RETIRING);
        assert_eq!((space.flags & PAGING_SPACE_FLAG_RETIRING, space.generation, space.last_error), (PAGING_SPACE_FLAG_RETIRING, 5, 0));
        assert_eq!(w.set.generation, 3);
        assert_eq!(retire(&w, &mut p, 0x9000), STATUS_RETIRE, "already retiring");
        // SAFETY: rejected before any access.
        assert_eq!(unsafe { retire_inactive(&mut p, 8, 0x9000, 0, 16) }, STATUS_INVALID);
    }
}
