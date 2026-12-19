//! CPU membership and root transitions in the SMP paging inventory.

use super::records::{PagingInfo, PagingRootDescriptor, PagingRootSetInfo};
use super::smp_lookup::paging_smp_find_cpu;
use super::smp_lookup::Info;
use core::sync::atomic::Ordering;

const STATE: u32 = 2;
const BUSY: u32 = 3;
const NOT_FOUND: u32 = 6;
const GENERATION: u32 = 8;
const PENDING: u32 = 10;
const OWNER: u32 = 13;
const BSP: u32 = 4;
const ONLINE: u32 = 8;

#[repr(C, align(128))]
#[derive(Default)]
pub(super) struct Cpu {
    pub(super) apic_id: u32,
    pub(super) flags: u32,
    pub(super) active_root: u64,
    pub(super) active_generation: u64,
    pub(super) request: u64,
    pub(super) acknowledgement: u64,
    pub(super) request_root: u64,
    pub(super) address: u64,
    pub(super) request_root_generation: u64,
    pub(super) scope: u32,
    pub(super) last_error: u32,
    pub(super) virtual_bits: u32,
    pub(super) levels: u32,
    pub(super) paging_flags: u32,
    pub(super) reserved: u32,
}

const _: [(); 128] = [(); core::mem::size_of::<Cpu>()];

trait Platform {
    fn interrupts_enabled(&self) -> bool;
    fn current_id(&self) -> u32;
    fn acquire(&self) -> bool;
    fn release(&self);
    fn published(&self) -> u64;
    fn idle(&self) -> bool;
    fn cr3(&self) -> u64;
    fn owned(&self) -> bool;
    fn root_info(&self, info: u64, root: u64, epoch: u64) -> Option<PagingInfo>;
}

const INVALID: u32 = 1;
const ROOT: u32 = 7;
const PRESENT: u32 = 2;
const READY: u32 = 3;
const HAS_IPI: u32 = 16;

#[derive(Clone, Copy, PartialEq)]
enum Change {
    Admit,
    SetRoot,
    Handoff,
}

// Admission takes the lock itself. The other two operations are part of a
// larger CR3 transition and must leave the caller's lock held.
unsafe fn change(
    p: &impl Platform, op: Change, info: u64, id: u32, root: u64, epoch: u64,
) -> u32 {
    if (op != Change::SetRoot && info == 0) || (op == Change::Handoff && info & 7 != 0) {
        return INVALID;
    }
    if p.interrupts_enabled() {
        return BUSY;
    }
    if p.current_id() != id {
        return OWNER;
    }
    if p.cr3() & !0xfff != root {
        return ROOT;
    }
    let acquired = op == Change::Admit;
    let locked = if acquired { p.acquire() } else { p.owned() };
    if !locked {
        return BUSY;
    }
    // SAFETY: the lock protects the singleton, root inventory and CPU records.
    let result = unsafe { change_locked(p, op, info, id, root, epoch) };
    if acquired {
        p.release();
    }
    result
}

fn empty_handoff(header: &Info) -> bool {
    header.flags.load(Ordering::Acquire) == READY
        && header.online_count == 1
        && header.send_ipi == 0
        && header.send_cookie == 0
        && header.pending_generation == 0
        && header.pending_root_physical == 0
        && header.pending_root_generation == 0
        && header.pending_virtual_address == 0
        && header.pending_target_mask == 0
        && header.pending_ack_mask == 0
        && header.pending_scope == 0
        && header.pending_count == 0
}

unsafe fn change_locked(
    p: &impl Platform, op: Change, info: u64, id: u32, root: u64, epoch: u64,
) -> u32 {
    if info == 0 || p.published() != info {
        return STATE;
    }
    // SAFETY: the resident singleton is stable under the lock.
    let header = unsafe { &*(info as *const Info) };
    if op == Change::Handoff {
        // Only the BSP is online. Its old root is now inactive, so the normal
        // idle check would reject the transition that repairs this record.
        if !empty_handoff(header) {
            return STATE;
        }
        if header.generation == u64::MAX {
            return GENERATION;
        }
    } else if !p.idle() || header.flags.load(Ordering::Acquire) != (READY | HAS_IPI)
        || header.send_ipi == 0
    {
        return STATE;
    }

    let Some(mode) = p.root_info(info, root, epoch) else { return ROOT };
    // SAFETY: the published header owns the resident, bounded CPU array.
    let row = unsafe { paging_smp_find_cpu(info, id) } as *mut Cpu;
    if row.is_null() {
        return NOT_FOUND;
    }
    // SAFETY: the lookup returns a 128-byte-aligned CPU. The calling CPU is
    // the only writer, with IF clear and no request in flight.
    let cpu = unsafe { &mut *row };
    let valid = match op {
        Change::Admit => cpu.flags & (PRESENT | ONLINE | BSP) == PRESENT,
        Change::SetRoot => cpu.flags & ONLINE != 0,
        Change::Handoff => cpu.flags == 15 && cpu.reserved == 0,
    };
    if !valid {
        return STATE;
    }
    let Some(next) = header.generation.checked_add(1) else { return GENERATION };
    let online = header.online_count;
    if op == Change::Admit && online >= header.cpu_count {
        return STATE;
    }

    cpu.active_root = root;
    cpu.active_generation = epoch;
    cpu.virtual_bits = mode.virtual_address_bits;
    cpu.levels = mode.level_count;
    cpu.paging_flags = mode.flags;
    if op == Change::Admit {
        cpu.request = 0;
        cpu.acknowledgement = 0;
        cpu.flags |= ONLINE;
        // SAFETY: online is bounded by the checked CPU count, under the lock.
        unsafe { (*(info as *mut Info)).online_count = online + 1 };
    }
    // SAFETY: all validation completed before the first store. The owner
    // publishes one generation change per successful transaction.
    unsafe { (*(info as *mut Info)).generation = next };
    0
}

// Only the target CPU may remove itself, with scheduling already stopped.
unsafe fn offline(p: &impl Platform, info: u64, id: u32) -> u32 {
    if p.interrupts_enabled() {
        return BUSY;
    }
    if p.current_id() != id {
        return OWNER;
    }
    if !p.acquire() {
        return BUSY;
    }
    // SAFETY: the lock protects the published singleton and its inventory.
    let result = unsafe { remove_locked(p, info, id) };
    p.release();
    result
}

unsafe fn remove_locked(p: &impl Platform, info: u64, id: u32) -> u32 {
    if info == 0 || p.published() != info || !p.idle() {
        return STATE;
    }
    let header = info as *mut Info;
    // SAFETY: the idle gate validated this permanent header under the lock.
    let flags = unsafe { (*header).flags.load(Ordering::Acquire) };
    if flags & 3 != 3 {
        return STATE;
    }
    if flags & 4 != 0 {
        return PENDING;
    }
    // SAFETY: the checked CPU array remains resident under the lock.
    let row = unsafe { paging_smp_find_cpu(info, id) } as *mut Cpu;
    if row.is_null() {
        return NOT_FOUND;
    }
    // SAFETY: lookup requires 128-byte alignment and returns a live row.
    let cpu = unsafe { &mut *row };
    if cpu.flags & (BSP | ONLINE) != ONLINE {
        return STATE;
    }
    // SAFETY: the idle gate validated the root set and its nonempty descriptor
    // array. Slot zero names the permanent firmware root, even after a handoff.
    let firmware_root = unsafe {
        let set = (*header).root_set as *const PagingRootSetInfo;
        let first = (*set).roots_pointer as *const PagingRootDescriptor;
        (*((*first).paging_info as *const PagingInfo)).root_physical
    };
    if cpu.active_root != firmware_root || p.cr3() & !0xfff != firmware_root {
        return STATE;
    }
    if cpu.request != cpu.acknowledgement {
        return PENDING;
    }
    // SAFETY: the mutation lock protects both counters until release.
    let (generation, online) = unsafe { ((*header).generation, (*header).online_count) };
    let Some(next) = generation.checked_add(1) else { return GENERATION };
    if online < 2 {
        return STATE;
    }

    cpu.flags &= !ONLINE;
    cpu.active_root = 0;
    cpu.active_generation = 0;
    cpu.virtual_bits = 0;
    cpu.levels = 0;
    cpu.paging_flags = 0;
    // SAFETY: the caller still owns the lock and all fallible checks are done.
    unsafe {
        (*header).online_count = online - 1;
        (*header).generation = next;
    }
    0
}

#[cfg(target_os = "none")]
mod kernel {
    use super::*;

    extern "sysv64" {
        fn paging_global_lock_is_owned() -> u32;
        fn paging_smp_find_root_info_locked(info: u64, root: u64, epoch: u64) -> u64;
        fn paging_global_lock_try_acquire() -> u32;
        fn paging_global_lock_release();
        fn paging_smp_current_apic_id() -> u32;
        fn paging_smp_reclamation_allowed() -> u32;
    }

    struct Kernel;

    impl Platform for Kernel {
        fn owned(&self) -> bool {
            // SAFETY: read-only owner check with IF clear.
            unsafe { paging_global_lock_is_owned() != 0 }
        }

        fn root_info(&self, info: u64, root: u64, epoch: u64) -> Option<PagingInfo> {
            // SAFETY: the caller owns the lock and verified singleton identity.
            let address = unsafe { paging_smp_find_root_info_locked(info, root, epoch) };
            if address == 0 {
                return None;
            }
            // SAFETY: the active paging record is validated and protected by the lock.
            Some(unsafe { (address as *const PagingInfo).read() })
        }

        fn interrupts_enabled(&self) -> bool {
            let flags: u64;
            // SAFETY: PUSHFQ and POP balance the stack without changing IF.
            unsafe { core::arch::asm!("pushfq", "pop {}", out(reg) flags, options(preserves_flags)) };
            flags & (1 << 9) != 0
        }

        fn current_id(&self) -> u32 {
            // SAFETY: read-only CPUID query.
            unsafe { paging_smp_current_apic_id() }
        }

        fn acquire(&self) -> bool {
            // SAFETY: a successful try-lock is paired with release in offline.
            unsafe { paging_global_lock_try_acquire() != 0 }
        }

        fn release(&self) {
            // SAFETY: called by the acquiring CPU with interrupts still disabled.
            unsafe { paging_global_lock_release() }
        }

        fn published(&self) -> u64 {
            crate::mm::smp_lookup::published()
        }

        fn idle(&self) -> bool {
            // SAFETY: this CPU holds the mutation lock during validation.
            unsafe { paging_smp_reclamation_allowed() != 0 }
        }

        fn cr3(&self) -> u64 {
            let root: u64;
            // SAFETY: read the executing AP's current root at CPL0.
            unsafe { core::arch::asm!("mov {}, cr3", out(reg) root, options(nostack, preserves_flags)) };
            root
        }
    }

    /// # Safety
    /// The AP must be ready to service TLB IPIs before admission.
    #[no_mangle]
    pub unsafe extern "sysv64" fn paging_smp_cpu_online(
        info: u64, id: u32, root: u64, epoch: u64,
    ) -> u32 {
        // SAFETY: kernel startup provides resident inventory and root records.
        unsafe { change(&Kernel, Change::Admit, info, id, root, epoch) }
    }

    /// # Safety
    /// The caller must serialize the CR3 change under the mutation lock.
    #[no_mangle]
    pub unsafe extern "sysv64" fn paging_smp_cpu_set_root(
        info: u64, id: u32, root: u64, epoch: u64,
    ) -> u32 {
        // SAFETY: kernel startup provides resident inventory and root records.
        unsafe { change(&Kernel, Change::SetRoot, info, id, root, epoch) }
    }

    /// # Safety
    /// The BSP must hold the lock through activation and this metadata handoff.
    #[no_mangle]
    pub unsafe extern "sysv64" fn paging_smp_bsp_root_handoff(
        info: u64, id: u32, root: u64, epoch: u64,
    ) -> u32 {
        // SAFETY: kernel startup provides resident inventory and root records.
        unsafe { change(&Kernel, Change::Handoff, info, id, root, epoch) }
    }

    /// # Safety
    /// Scheduling must already have stopped on the calling AP.
    #[no_mangle]
    pub unsafe extern "sysv64" fn paging_smp_cpu_offline(info: u64, id: u32) -> u32 {
        // SAFETY: the kernel supplies the permanent inventory and serialized gate.
        unsafe { offline(&Kernel, info, id) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::cell::Cell;
    use core::sync::atomic::AtomicU32;

    struct Fake {
        address: u64,
        id: u32,
        interrupts: bool,
        available: bool,
        idle: bool,
        cr3: u64,
        held: Cell<bool>,
        releases: Cell<u32>,
    }

    impl Platform for Fake {
        fn interrupts_enabled(&self) -> bool { self.interrupts }
        fn current_id(&self) -> u32 { self.id }
        fn acquire(&self) -> bool {
            assert!(!self.held.replace(self.available));
            self.available
        }
        fn release(&self) {
            assert!(self.held.replace(false));
            self.releases.set(self.releases.get() + 1);
        }
        fn published(&self) -> u64 { self.address }
        fn idle(&self) -> bool {
            assert!(self.held.get());
            self.idle
        }
        fn cr3(&self) -> u64 { self.cr3 }
        fn owned(&self) -> bool { self.held.get() }
        fn root_info(&self, info: u64, root: u64, epoch: u64) -> Option<PagingInfo> {
            assert!(self.held.get());
            assert_eq!(info, self.address);
            (root == 0x1000 && epoch == 5).then_some(PagingInfo {
                root_physical: root, level_count: 4, virtual_address_bits: 48,
                flags: 0x21, ..Default::default()
            })
        }
    }

    fn platform() -> Fake {
        Fake {
            address: 0,
            id: 0x1234,
            interrupts: false,
            available: true,
            idle: true,
            cr3: 0x1018,
            held: Cell::new(false),
            releases: Cell::new(0),
        }
    }

    fn transition(p: &mut Fake, info: &mut Info, rows: &mut [Cpu], op: Change, epoch: u64) -> u32 {
        info.cpus_pointer = rows.as_mut_ptr() as u64;
        info.capacity = rows.len() as u32;
        info.cpu_count = info.capacity;
        p.address = info as *mut Info as u64;
        // SAFETY: the fixture keeps the header and CPU rows live for the call.
        unsafe { change(p, op, p.address, p.id, 0x1000, epoch) }
    }

    #[test]
    fn admission_fails_closed_before_writing_an_untrusted_record() {
        let mut p = platform();
        // SAFETY: invalid and non-singleton addresses must fail before access.
        unsafe {
            assert_eq!(change(&p, Change::Admit, 0, p.id, 0x1000, 5), INVALID);
            assert_eq!(change(&p, Change::Handoff, 7, p.id, 0x1000, 5), INVALID);
            p.interrupts = true;
            assert_eq!(change(&p, Change::Admit, 8, p.id, 0x1000, 5), BUSY);
            p.interrupts = false;
            assert_eq!(change(&p, Change::Admit, 8, 0, 0x1000, 5), OWNER);
            assert_eq!(change(&p, Change::Admit, 8, p.id, 0x2000, 5), ROOT);
            assert_eq!(p.releases.get(), 0);
            assert_eq!(change(&p, Change::Admit, 8, p.id, 0x1000, 5), STATE);
            assert_eq!(p.releases.get(), 1);
            p.held.set(true);
            assert_eq!(change(&p, Change::SetRoot, 8, p.id, 0x1000, 5), STATE);
            assert!(p.held.get());
        }
    }

    #[test]
    fn admission_resets_mailboxes_and_root_updates_retain_the_callers_lock() {
        let mut p = platform();
        let mut info = Info {
            flags: AtomicU32::new(READY | HAS_IPI), online_count: 1, send_ipi: 1,
            generation: 7, ..Info::default()
        };
        let mut rows = [
            Cpu { flags: 15, ..Cpu::default() },
            Cpu { apic_id: p.id, flags: 3, request: 9, acknowledgement: 9, ..Cpu::default() },
        ];
        assert_eq!(transition(&mut p, &mut info, &mut rows, Change::Admit, 4), ROOT);
        assert_eq!(rows[1].request, 9);
        assert_eq!(transition(&mut p, &mut info, &mut rows, Change::Admit, 5), 0);
        assert_eq!((info.online_count, info.generation), (2, 8));
        let cpu = &rows[1];
        assert_eq!((cpu.flags, cpu.request, cpu.acknowledgement), (11, 0, 0));
        assert_eq!((cpu.active_root, cpu.active_generation), (0x1000, 5));
        assert_eq!((cpu.levels, cpu.virtual_bits, cpu.paging_flags), (4, 48, 0x21));
        assert_eq!(transition(&mut p, &mut info, &mut rows, Change::Admit, 5), STATE);
        assert_eq!(p.releases.get(), 3);
        assert_eq!(transition(&mut p, &mut info, &mut rows, Change::SetRoot, 5), BUSY);
        p.held.set(true);
        rows[1].request = 10;
        rows[1].acknowledgement = 10;
        assert_eq!(transition(&mut p, &mut info, &mut rows, Change::SetRoot, 5), 0);
        assert!(p.held.get());
        assert_eq!(p.releases.get(), 3);
        assert_eq!((info.online_count, info.generation, rows[1].request), (2, 9, 10));
    }

    #[test]
    fn handoff_requires_a_single_bsp_before_transport_and_skips_idle_validation() {
        let mut p = platform();
        p.held.set(true);
        p.idle = false;
        let mut info = Info {
            flags: AtomicU32::new(READY), online_count: 2, generation: 3, ..Info::default()
        };
        let mut rows = [Cpu { flags: 15, apic_id: p.id, active_root: 0x2000, ..Cpu::default() }];
        let mut handoff = |header: &mut Info, cpus: &mut [Cpu]| {
            transition(&mut p, header, cpus, Change::Handoff, 5)
        };
        assert_eq!(handoff(&mut info, &mut rows), STATE);
        info.online_count = 1;
        info.send_cookie = 1;
        assert_eq!(handoff(&mut info, &mut rows), STATE);
        info.send_cookie = 0;
        info.pending_ack_mask = 1;
        assert_eq!(handoff(&mut info, &mut rows), STATE);
        info.pending_ack_mask = 0;
        rows[0].reserved = 1;
        assert_eq!(handoff(&mut info, &mut rows), STATE);
        rows[0].reserved = 0;
        info.generation = u64::MAX;
        assert_eq!(handoff(&mut info, &mut rows), GENERATION);
        assert_eq!(rows[0].active_root, 0x2000);
        info.generation = 3;
        assert_eq!(handoff(&mut info, &mut rows), 0);
        assert_eq!((rows[0].active_root, info.generation), (0x1000, 4));
        assert!(p.held.get());
        assert_eq!(p.releases.get(), 0);
    }

    #[test]
    fn ownership_and_lock_failure_do_not_release_another_cpu_lock() {
        let mut p = platform();
        // SAFETY: all preflight rejections occur before any pointer access.
        unsafe {
            p.interrupts = true;
            assert_eq!(offline(&p, 0, 0), BUSY);
            p.interrupts = false;
            assert_eq!(offline(&p, 0, 0), OWNER);
            p.available = false;
            assert_eq!(offline(&p, 0, p.id), BUSY);
        }
        assert_eq!(p.releases.get(), 0);
        assert!(!p.held.get());
    }

    #[test]
    fn only_an_idle_ap_on_the_firmware_root_can_leave() {
        let mut p = platform();
        let firmware = PagingInfo { root_physical: 0x1000, ..Default::default() };
        let descriptor = PagingRootDescriptor {
            paging_info: &firmware as *const _ as u64,
            ..Default::default()
        };
        let set = PagingRootSetInfo {
            roots_pointer: &descriptor as *const _ as u64,
            count: 1,
            capacity: 1,
            ..Default::default()
        };
        let mut rows = [
            Cpu { apic_id: 0, flags: 15, active_root: 0x1000, ..Default::default() },
            Cpu {
                apic_id: p.id, flags: 11, active_root: 0x1000, active_generation: 5,
                request: 6, acknowledgement: 6, virtual_bits: 48, levels: 4,
                paging_flags: 7, ..Default::default()
            },
        ];
        let mut info = Info {
            flags: AtomicU32::new(19),
            cpu_count: 2, capacity: 2, online_count: 2, generation: 9,
            root_set: &set as *const _ as u64,
            ..Default::default()
        };
        let run = |p: &mut Fake, info: &mut Info, rows: &mut [Cpu; 2], expected| {
            info.cpus_pointer = rows.as_mut_ptr() as u64;
            p.address = info as *mut Info as u64;
            let before = p.releases.get();
            // SAFETY: all pointed-to records stay resident for the fixture.
            assert_eq!(unsafe { offline(p, p.address, p.id) }, expected);
            assert!(!p.held.get());
            assert_eq!(p.releases.get(), before + 1);
            if expected != 0 {
                assert_eq!(info.online_count, 2);
                assert_eq!(rows[1].flags, 11);
                assert_eq!(rows[1].active_generation, 5);
            }
        };
        // SAFETY: the forged address must fail identity checking before access.
        assert_eq!(unsafe { offline(&p, 8, p.id) }, STATE);
        assert_eq!(p.releases.get(), 1);
        p.idle = false;
        run(&mut p, &mut info, &mut rows, STATE);
        p.idle = true;
        info.flags.store(23, Ordering::Release);
        run(&mut p, &mut info, &mut rows, PENDING);
        info.flags.store(19, Ordering::Release);
        p.id = 0;
        run(&mut p, &mut info, &mut rows, STATE);
        p.id = 55;
        run(&mut p, &mut info, &mut rows, NOT_FOUND);
        p.id = rows[1].apic_id;
        p.cr3 = 0x2000;
        run(&mut p, &mut info, &mut rows, STATE);
        p.cr3 = 0x1018;
        rows[1].active_root = 0x2000;
        run(&mut p, &mut info, &mut rows, STATE);
        rows[1].active_root = 0x1000;
        rows[1].request = 7;
        run(&mut p, &mut info, &mut rows, PENDING);
        rows[1].request = 6;
        info.generation = u64::MAX;
        run(&mut p, &mut info, &mut rows, GENERATION);
        info.generation = 9;
        run(&mut p, &mut info, &mut rows, 0);
        assert_eq!((info.online_count, info.generation), (1, 10));
        assert_eq!(rows[0].flags, 15);
        let ap = &rows[1];
        assert_eq!((ap.flags, ap.active_root, ap.active_generation), (3, 0, 0));
        assert_eq!((ap.virtual_bits, ap.levels, ap.paging_flags), (0, 0, 0));
        assert_eq!((ap.request, ap.acknowledgement), (6, 6));
    }
}
