//! Live page-table root handoffs (ported from
//! `paging_root_set_prepare_kernel_activation`,
//! `paging_root_set_activate_kernel_root` and
//! `paging_root_set_switch_active_root` in `kernel/mm/paging_root_set.asm`).
//!
//! These are BSP-only: CR3 is reloaded only between registered, sealed,
//! kernel-covered roots, with a single online CPU, interrupts disabled and the
//! global paging lock held. A CR3 load flushes non-global translations; when
//! global pages are enabled CR4.PGE is toggled to flush those too. The root
//! inventory and paging-space records are updated only after CR3 is read back
//! as the new root.

use super::records::{PagingInfo, PagingRootDescriptor, PagingRootSetInfo, PagingSpaceInfo, PAGING_FLAG_VALID, PAGING_SPACE_FLAG_TLB_FLUSH_REQUIRED, PAGING_SPACE_FLAG_VALID};
use super::root_set_init::{PAGING_FLAG_UEFI_IDENTITY_VALIDATED, STATUS_INVALID, STATUS_OK, STATUS_STATE};
use super::root_set_lifecycle::{
    descriptor_address, load, locked, LifecyclePlatform, STATUS_ACTIVE, STATUS_GENERATION, STATUS_SPACE,
};
use super::root_set_validate::{cr3_mask, ACTIVE_FIRMWARE, ACTIVE_KERNEL, INACTIVE};

pub const STATUS_OWNER: u32 = 9;

const PAGING_FLAG_PCID: u32 = 1 << 3;
const SPACE_FLAG_SEALED: u32 = 1 << 1;
const SPACE_FLAG_EVER_ACTIVATED: u32 = 1 << 2;
/// A sealed space that has never been live since its last flush.
const SPACE_READY: u32 = PAGING_SPACE_FLAG_VALID | SPACE_FLAG_SEALED | PAGING_SPACE_FLAG_TLB_FLUSH_REQUIRED;
/// A sealed space that is (or was just) live.
const SPACE_LIVE: u32 = PAGING_SPACE_FLAG_VALID | SPACE_FLAG_SEALED | SPACE_FLAG_EVER_ACTIVATED;

/// CPU and SMP services for root handoffs.
pub trait ActivationPlatform: LifecyclePlatform {
    /// Address of `paging_validate_uefi_table_owner`.
    fn uefi_owner_validator(&self) -> u64;
    /// `mfence`, load CR3 with `root`, then flush global translations.
    fn load_cr3(&mut self, root: u64);
    /// `PAGING_SMP_INFO.online_count` of the kernel's coordinator.
    fn online_count(&self) -> u32;
    /// `paging_smp_bsp_root_handoff(info, current APIC ID, root, generation)`.
    fn bsp_root_handoff(&mut self, root: u64, generation: u64) -> u32;
}

/// # Safety
/// `index` < count of the validated set at `roots`.
unsafe fn descriptor(roots: u64, index: u32) -> PagingRootDescriptor {
    // SAFETY: caller contract.
    unsafe { load(descriptor_address(roots, index)) }
}

/// # Safety
/// `address` names a validated descriptor.
unsafe fn set_flags(address: u64, flags: u32) {
    // SAFETY: caller contract.
    unsafe { (*(address as *mut PagingRootDescriptor)).flags = flags };
}

/// The single registered inactive descriptor for `root`, as
/// `(count, last address, its paging record)`.
///
/// # Safety
/// The set at `header` was validated under the held lock.
unsafe fn inactive_matches(header: &PagingRootSetInfo, root: u64) -> (u32, u64, u64) {
    let mut found = (0u32, 0u64, 0u64);
    for index in 0..header.count {
        // SAFETY: index < count; validated descriptors name readable records.
        let d = unsafe { descriptor(header.roots_pointer, index) };
        if d.flags == INACTIVE && unsafe { load::<PagingInfo>(d.paging_info) }.root_physical == root {
            found = (found.0 + 1, descriptor_address(header.roots_pointer, index), d.paging_info);
        }
    }
    found
}

/// Read-only preflight for the firmware-to-kernel root handoff: the set is
/// unchanged at `generation`, the firmware root is live in slot 0, and `root`
/// is exactly one registered, kernel-owned inactive root.
///
/// # Safety
/// `set` names a sealed root set.
pub unsafe fn prepare_kernel_activation(p: &mut impl ActivationPlatform, set: u64, root: u64, generation: u64) -> u32 {
    if set == 0 || set & 7 != 0 || root == 0 || root & 0xFFF != 0 || generation == 0 {
        return STATUS_INVALID;
    }
    let validator = p.uefi_owner_validator();
    locked(p, set, STATUS_STATE, |_| {
        // SAFETY: the validated set.
        let header: PagingRootSetInfo = unsafe { load(set) };
        if header.generation != generation || header.generation == u64::MAX {
            return Err(STATUS_GENERATION);
        }
        // SAFETY: slot 0 of the validated set.
        let first = unsafe { descriptor(header.roots_pointer, 0) };
        // SAFETY: its paging record.
        if first.flags != ACTIVE_FIRMWARE || unsafe { load::<PagingInfo>(first.paging_info) }.root_physical == root {
            return Err(STATUS_ACTIVE);
        }
        // SAFETY: the validated set.
        let (matches, address, info_address) = unsafe { inactive_matches(&header, root) };
        if matches != 1 {
            return Err(STATUS_SPACE);
        }
        // SAFETY: the matching descriptor and its record.
        let (d, info): (PagingRootDescriptor, PagingInfo) = unsafe { (load(address), load(info_address)) };
        if d.table_resolver == 0
            || d.resolver_cookie == 0
            || d.table_owner_validator == 0
            || d.owner_cookie == 0
            || d.table_owner_validator == validator
        {
            return Err(STATUS_OWNER);
        }
        if info.flags & PAGING_FLAG_VALID == 0 {
            return Err(STATUS_SPACE);
        }
        if info.flags & PAGING_FLAG_UEFI_IDENTITY_VALIDATED != 0 {
            return Err(STATUS_OWNER);
        }
        let bits = info.physical_address_bits;
        if info.reserved != 0
            || !(32..=52).contains(&bits)
            || info.root_physical != root
            || info.cr3_raw & cr3_mask(bits) != root
            || (info.flags & PAGING_FLAG_PCID != 0 && info.cr3_raw & 0xFFF != 0)
        {
            return Err(STATUS_SPACE);
        }
        Ok(())
    })
}

/// Hand the BSP from the firmware root to the prepared kernel root `root`.
///
/// # Safety
/// As for [`prepare_kernel_activation`]; `space` names the root's sealed
/// paging-space record; the kernel image, stack and these records are
/// mapped identically in both roots.
pub unsafe fn activate_kernel_root(p: &mut impl ActivationPlatform, set: u64, root: u64, generation: u64, space: u64) -> u32 {
    if set == 0 || set & 7 != 0 || root == 0 || root & 0xFFF != 0 || generation == 0 || space == 0 || space & 7 != 0 {
        return STATUS_INVALID;
    }
    // SAFETY: forwarded caller contract.
    let status = unsafe { prepare_kernel_activation(p, set, root, generation) };
    if status != STATUS_OK {
        return status;
    }
    locked(p, set, STATUS_STATE, |p| {
        // SAFETY: the validated set and the caller's space record.
        let (header, s): (PagingRootSetInfo, PagingSpaceInfo) = unsafe { (load(set), load(space)) };
        if header.generation != generation || header.generation == u64::MAX {
            return Err(STATUS_GENERATION);
        }
        if s.flags != SPACE_READY || s.pcid != 0 || s.root_physical != root || s.activation_generation == u64::MAX {
            return Err(STATUS_SPACE);
        }
        let roots = header.roots_pointer;
        // SAFETY: slot 0 of the validated set.
        if unsafe { descriptor(roots, 0) }.flags != ACTIVE_FIRMWARE {
            return Err(STATUS_ACTIVE);
        }
        // SAFETY: the validated set.
        let (matches, target, info_address) = unsafe { inactive_matches(&header, root) };
        if matches != 1 {
            return Err(STATUS_SPACE);
        }
        p.load_cr3(root);
        let cr3 = p.cr3();
        // SAFETY: the target's paging record.
        let bits = unsafe { load::<PagingInfo>(info_address) }.physical_address_bits;
        if cr3 & 0xFFF != 0 || cr3 >> 63 != 0 || cr3 & cr3_mask(bits) != root {
            return Err(STATUS_STATE);
        }
        // SAFETY: validated descriptors, header and space record.
        unsafe {
            set_flags(roots, INACTIVE);
            set_flags(target, ACTIVE_KERNEL);
            (*(set as *mut PagingRootSetInfo)).generation += 1;
            let s = space as *mut PagingSpaceInfo;
            (*s).flags = SPACE_LIVE;
            (*s).activation_generation += 1;
        }
        if !p.validate_set(set) {
            return Err(STATUS_STATE);
        }
        Ok(())
    })
}

/// Switch the BSP from the live kernel root (owned by `current_space`) to
/// the registered inactive kernel root `root` (owned by `target_space`).
///
/// # Safety
/// `set` names a sealed root set; the two space records are distinct; the
/// kernel image, stack and these records are mapped identically in both
/// roots.
pub unsafe fn switch_active_root(
    p: &mut impl ActivationPlatform, set: u64, root: u64, generation: u64, target_space: u64, current_space: u64,
) -> u32 {
    if set == 0
        || root == 0
        || root & 0xFFF != 0
        || generation == 0
        || target_space == 0
        || current_space == 0
        || set & 7 != 0
        || target_space & 7 != 0
        || current_space & 7 != 0
        || target_space == current_space
    {
        return STATUS_INVALID;
    }
    locked(p, set, STATUS_STATE, |p| {
        // SAFETY: the validated set.
        let header: PagingRootSetInfo = unsafe { load(set) };
        if header.generation != generation || header.generation == u64::MAX {
            return Err(STATUS_GENERATION);
        }
        if p.online_count() != 1 {
            return Err(STATUS_STATE);
        }
        let roots = header.roots_pointer;
        let (mut live, mut next): (Option<(u64, u64)>, Option<(u64, u64)>) = (None, None);
        for index in 0..header.count {
            // SAFETY: index < count validated descriptors.
            let d = unsafe { descriptor(roots, index) };
            let entry = Some((descriptor_address(roots, index), d.paging_info));
            if d.flags == ACTIVE_KERNEL {
                if live.is_some() {
                    return Err(STATUS_STATE);
                }
                live = entry;
            } else if d.flags == INACTIVE && unsafe { load::<PagingInfo>(d.paging_info) }.root_physical == root {
                if next.is_some() {
                    return Err(STATUS_STATE);
                }
                next = entry;
            }
        }
        let (Some((live_address, live_info)), Some((next_address, next_info))) = (live, next) else {
            return Err(STATUS_STATE);
        };
        // SAFETY: validated paging records and the caller's space records.
        let (from, to, current, target): (PagingInfo, PagingInfo, PagingSpaceInfo, PagingSpaceInfo) =
            unsafe { (load(live_info), load(next_info), load(current_space), load(target_space)) };
        if from.root_physical == root {
            return Err(STATUS_STATE);
        }
        if from.root_physical != current.root_physical
            || to.root_physical != target.root_physical
            || to.flags & PAGING_FLAG_UEFI_IDENTITY_VALIDATED != 0
            || current.flags != SPACE_LIVE
            || current.pcid != 0
            || current.activation_generation == 0
            || target.flags != SPACE_READY
            || target.pcid != 0
            || target.activation_generation == 0
        {
            return Err(STATUS_SPACE);
        }
        if target.activation_generation == u64::MAX {
            return Err(STATUS_GENERATION);
        }
        if p.cr3() & !0xFFF != current.root_physical {
            return Err(STATUS_STATE);
        }
        p.load_cr3(root);
        if p.cr3() & !0xFFF != root {
            return Err(STATUS_STATE);
        }
        // SAFETY: validated descriptors, header and the two space records.
        let generation = unsafe {
            set_flags(live_address, INACTIVE);
            set_flags(next_address, ACTIVE_KERNEL);
            (*(current_space as *mut PagingSpaceInfo)).flags = SPACE_READY;
            let t = target_space as *mut PagingSpaceInfo;
            (*t).flags = SPACE_LIVE;
            (*t).activation_generation += 1;
            let h = set as *mut PagingRootSetInfo;
            (*h).generation += 1;
            (*h).generation
        };
        if p.bsp_root_handoff(root, generation) != 0 || !p.validate_set(set) {
            return Err(STATUS_STATE);
        }
        Ok(())
    })
}

#[cfg(not(test))]
mod kernel {
    use super::ActivationPlatform;
    use crate::mm::root_set_lifecycle::LifecyclePlatform;

    extern "sysv64" {
        static paging_smp_info_record: [u32; 4];
        fn paging_validate_uefi_table_owner(table: u64, owner: u32, map: u64) -> u32;
        fn paging_smp_current_apic_id() -> u32;
        fn paging_smp_bsp_root_handoff(info: u64, apic_id: u32, root: u64, generation: u64) -> u32;
        fn paging_global_lock_try_acquire() -> u32;
        fn paging_global_lock_release();
        fn paging_smp_mutations_allowed() -> u32;
    }

    macro_rules! address_of {
        ($symbol:ident) => {{
            let address: u64;
            // SAFETY: computes a RIP-relative address; no memory access.
            unsafe {
                core::arch::asm!("lea {}, [rip + {}]", out(reg) address, sym $symbol,
                    options(nomem, nostack, preserves_flags));
            }
            address
        }};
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
            unsafe { crate::mm::root_set_validate::validate(&crate::mm::root_set_validate::kernel::Kernel, set) }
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
        // Root handoffs never reach the removal and retirement checks below;
        // they fail closed if they ever do.
        fn root_has_reservation(&mut self, _: u64) -> bool {
            true
        }
        fn validate_space_pair(&mut self, _: u64, _: u64) -> u32 {
            1
        }
        fn validate_space_ledger(&mut self, _: u64, _: u64) -> u32 {
            1
        }
    }

    impl ActivationPlatform for Kernel {
        fn uefi_owner_validator(&self) -> u64 {
            address_of!(paging_validate_uefi_table_owner)
        }

        fn load_cr3(&mut self, root: u64) {
            // SAFETY: BSP-only handoff between registered, sealed roots that
            // map the kernel identically; the memory clobber orders every
            // earlier store before the switch.
            unsafe {
                core::arch::asm!(
                    "mfence",
                    "mov cr3, {root}",
                    "mov {cr4}, cr4",
                    "test {cr4}, 0x80",
                    "jz 2f",
                    "mov {tmp}, {cr4}",
                    "xor {tmp}, 0x80",
                    "mov cr4, {tmp}",
                    "mov cr4, {cr4}",
                    "2:",
                    root = in(reg) root,
                    cr4 = out(reg) _,
                    tmp = out(reg) _,
                    options(nostack),
                );
            }
        }

        fn online_count(&self) -> u32 {
            let info = address_of!(paging_smp_info_record) as *const u32;
            // SAFETY: PAGING_SMP_INFO.online_count is the fourth dword.
            unsafe { core::ptr::read_volatile(info.add(3)) }
        }

        fn bsp_root_handoff(&mut self, root: u64, generation: u64) -> u32 {
            let info = address_of!(paging_smp_info_record);
            // SAFETY: BSP-only coordinator calls with the lock held.
            unsafe { paging_smp_bsp_root_handoff(info, paging_smp_current_apic_id(), root, generation) }
        }
    }

    /// Kernel ABI (unchanged): RDI = root set, RSI = kernel root PA, RDX =
    /// expected generation; EAX = `PAGING_ROOT_SET_STATUS_*`.
    ///
    /// # Safety
    /// As for [`super::prepare_kernel_activation`].
    #[no_mangle]
    pub unsafe extern "sysv64" fn paging_root_set_prepare_kernel_activation(set: u64, root: u64, generation: u64) -> u32 {
        // SAFETY: forwarded caller contract.
        unsafe { super::prepare_kernel_activation(&mut Kernel, set, root, generation) }
    }

    /// Kernel ABI (unchanged): RDI = root set, RSI = kernel root PA, RDX =
    /// expected generation, RCX = `PAGING_SPACE_INFO*`; EAX =
    /// `PAGING_ROOT_SET_STATUS_*`.
    ///
    /// # Safety
    /// As for [`super::activate_kernel_root`].
    #[no_mangle]
    pub unsafe extern "sysv64" fn paging_root_set_activate_kernel_root(set: u64, root: u64, generation: u64, space: u64) -> u32 {
        // SAFETY: forwarded caller contract.
        unsafe { super::activate_kernel_root(&mut Kernel, set, root, generation, space) }
    }

    /// Kernel ABI (unchanged): RDI = root set, RSI = target root PA, RDX =
    /// expected generation, RCX = target `PAGING_SPACE_INFO*`, R8 = current
    /// `PAGING_SPACE_INFO*`; EAX = `PAGING_ROOT_SET_STATUS_*`.
    ///
    /// # Safety
    /// As for [`super::switch_active_root`].
    #[no_mangle]
    pub unsafe extern "sysv64" fn paging_root_set_switch_active_root(
        set: u64, root: u64, generation: u64, target_space: u64, current_space: u64,
    ) -> u32 {
        // SAFETY: forwarded caller contract.
        unsafe { super::switch_active_root(&mut Kernel, set, root, generation, target_space, current_space) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const UEFI_VALIDATOR: u64 = 0x5555;

    struct Fake {
        cr3: u64,
        online: u32,
        held: bool,
        handoff_bad: bool,
        handoffs: Vec<(u64, u64)>,
    }

    impl Default for Fake {
        fn default() -> Self {
            Fake { cr3: 0x1000, online: 1, held: false, handoff_bad: false, handoffs: Vec::new() }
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
            self.cr3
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

    impl ActivationPlatform for Fake {
        fn uefi_owner_validator(&self) -> u64 {
            UEFI_VALIDATOR
        }
        fn load_cr3(&mut self, root: u64) {
            self.cr3 = root;
        }
        fn online_count(&self) -> u32 {
            self.online
        }
        fn bsp_root_handoff(&mut self, root: u64, generation: u64) -> u32 {
            self.handoffs.push((root, generation));
            u32::from(self.handoff_bad)
        }
    }

    fn info(root: u64, uefi: bool) -> Box<PagingInfo> {
        Box::new(PagingInfo {
            flags: PAGING_FLAG_VALID | if uefi { PAGING_FLAG_UEFI_IDENTITY_VALIDATED } else { 0 },
            cr3_raw: root,
            root_physical: root,
            physical_address_bits: 39,
            ..Default::default()
        })
    }

    struct World {
        infos: Vec<Box<PagingInfo>>,
        roots: Vec<PagingRootDescriptor>,
        set: Box<PagingRootSetInfo>,
    }

    impl World {
        fn new() -> Self {
            let infos = vec![info(0x1000, true), info(0x9000, false), info(0xA000, false)];
            let flags = [ACTIVE_FIRMWARE, INACTIVE, INACTIVE];
            let roots: Vec<PagingRootDescriptor> = infos
                .iter()
                .zip(flags)
                .map(|(i, flags)| PagingRootDescriptor {
                    paging_info: &**i as *const _ as u64,
                    table_resolver: 1,
                    resolver_cookie: 1,
                    table_owner_validator: if flags == ACTIVE_FIRMWARE { UEFI_VALIDATOR } else { 2 },
                    owner_cookie: 1,
                    flags,
                    reserved: 0,
                })
                .collect();
            let set = Box::new(PagingRootSetInfo {
                flags: 0b111,
                count: 3,
                capacity: 3,
                generation: 7,
                roots_pointer: roots.as_ptr() as u64,
                ..Default::default()
            });
            World { infos, roots, set }
        }

        fn set(&self) -> u64 {
            &*self.set as *const _ as u64
        }
    }

    fn space(root: u64, flags: u32, activations: u64) -> Box<PagingSpaceInfo> {
        Box::new(PagingSpaceInfo { flags, root_physical: root, activation_generation: activations, ..Default::default() })
    }

    #[test]
    fn prepares_only_a_unique_kernel_owned_inactive_root() {
        let mut w = World::new();
        let mut p = Fake::default();
        // SAFETY: test records.
        let prepare = |w: &World, p: &mut Fake, root, generation| unsafe { prepare_kernel_activation(p, w.set(), root, generation) };
        assert_eq!(prepare(&w, &mut p, 0x9000, 7), STATUS_OK);
        assert_eq!(prepare(&w, &mut p, 0x9000, 6), STATUS_GENERATION);
        assert_eq!(prepare(&w, &mut p, 0x1000, 7), STATUS_ACTIVE);
        assert_eq!(prepare(&w, &mut p, 0xB000, 7), STATUS_SPACE);
        w.roots[2].table_owner_validator = UEFI_VALIDATOR;
        assert_eq!(prepare(&w, &mut p, 0xA000, 7), STATUS_OWNER);
        w.infos[1].flags |= PAGING_FLAG_PCID;
        w.infos[1].cr3_raw |= 1;
        assert_eq!(prepare(&w, &mut p, 0x9000, 7), STATUS_SPACE);
        assert!(!p.held);
    }

    #[test]
    fn activation_switches_cr3_and_publishes_the_kernel_root() {
        let w = World::new();
        let s = space(0x9000, SPACE_READY, 0);
        let mut p = Fake::default();
        // SAFETY: test records.
        let status = unsafe { activate_kernel_root(&mut p, w.set(), 0x9000, 7, &*s as *const _ as u64) };
        assert_eq!(status, STATUS_OK);
        assert_eq!(p.cr3, 0x9000);
        assert_eq!((w.roots[0].flags, w.roots[1].flags), (INACTIVE, ACTIVE_KERNEL));
        assert_eq!((w.set.generation, s.flags, s.activation_generation), (8, SPACE_LIVE, 1));

        let w = World::new();
        let s = space(0xA000, SPACE_READY, 0);
        let mut p = Fake::default();
        // SAFETY: test records.
        assert_eq!(unsafe { activate_kernel_root(&mut p, w.set(), 0x9000, 7, &*s as *const _ as u64) }, STATUS_SPACE);
        assert_eq!(p.cr3, 0x1000, "no switch on a mismatched space");
    }

    #[test]
    fn switch_moves_between_kernel_roots() {
        let w = World::new();
        let (s9, sa) = (space(0x9000, SPACE_READY, 0), space(0xA000, SPACE_READY, 1));
        let mut p = Fake::default();
        // SAFETY: test records.
        assert_eq!(unsafe { activate_kernel_root(&mut p, w.set(), 0x9000, 7, &*s9 as *const _ as u64) }, STATUS_OK);
        let (a, n) = (&*sa as *const _ as u64, &*s9 as *const _ as u64);
        // SAFETY: test records.
        let switch = |w: &World, p: &mut Fake, root, generation| unsafe { switch_active_root(p, w.set(), root, generation, a, n) };
        assert_eq!(switch(&w, &mut Fake { online: 2, cr3: 0x9000, ..Default::default() }, 0xA000, 8), STATUS_STATE);
        assert_eq!(switch(&w, &mut p, 0xA000, 7), STATUS_GENERATION);
        assert_eq!(switch(&w, &mut p, 0xA000, 8), STATUS_OK);
        assert_eq!(p.cr3, 0xA000);
        assert_eq!((w.roots[1].flags, w.roots[2].flags), (INACTIVE, ACTIVE_KERNEL));
        assert_eq!((s9.flags, sa.flags, sa.activation_generation), (SPACE_READY, SPACE_LIVE, 2));
        assert_eq!(p.handoffs, vec![(0xA000, 9)]);
        // SAFETY: rejected before any access.
        assert_eq!(unsafe { switch_active_root(&mut p, w.set(), 0xA000, 9, a, a) }, STATUS_INVALID);
    }
}
