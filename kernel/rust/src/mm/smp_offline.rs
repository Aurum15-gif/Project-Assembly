//! Remove an application processor from the SMP paging inventory.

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
struct Cpu {
    apic_id: u32,
    flags: u32,
    active_root: u64,
    active_generation: u64,
    request: u64,
    acknowledgement: u64,
    request_root: u64,
    address: u64,
    request_root_generation: u64,
    scope: u32,
    last_error: u32,
    virtual_bits: u32,
    levels: u32,
    paging_flags: u32,
    reserved: u32,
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
        fn paging_global_lock_try_acquire() -> u32;
        fn paging_global_lock_release();
        fn paging_smp_current_apic_id() -> u32;
        fn paging_smp_reclamation_allowed() -> u32;
    }

    struct Kernel;

    impl Platform for Kernel {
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
