//! Write-once publication of the TLB IPI transport before AP admission.

use core::sync::atomic::Ordering;
use super::smp_lookup::{paging_smp_find_cpu, Info};

const INVALID: u32 = 1;
const STATE: u32 = 2;
const BUSY: u32 = 3;
const GENERATION: u32 = 8;
const VALID_READY: u32 = 3;
const HAS_IPI: u32 = 1 << 4;
const ONLINE_BSP: u32 = (1 << 2) | (1 << 3);

trait Platform {
    fn published(&self) -> u64;
    fn owns_lock(&self) -> bool;
    fn apic_id(&self) -> u32;
    fn idle(&self) -> bool;
}

// The platform supplies the resident singleton and its stable CPU array.
// Keep raw field accesses separate from calls that inspect the same records.
unsafe fn install(p: &impl Platform, info: u64, sender: u64, cookie: u64) -> u32 {
    if info == 0 || sender == 0 {
        return INVALID;
    }
    if info != p.published() || info & 7 != 0 {
        return STATE;
    }
    if !p.owns_lock() {
        return BUSY;
    }
    let header = info as *mut Info;
    // SAFETY: the published record is resident and protected by the owner lock.
    let ready = unsafe {
        (*header).flags.load(Ordering::Acquire) == VALID_READY
            && (*header).online_count == 1
            && (*header).send_ipi == 0
            && (*header).send_cookie == 0
    };
    if !ready {
        return STATE;
    }
    // SAFETY: the locked singleton owns the bounded, resident CPU array.
    let cpu = unsafe { paging_smp_find_cpu(info, p.apic_id()) };
    if cpu == 0 {
        return STATE;
    }
    // SAFETY: the lookup returned an aligned descriptor. Flags follow APIC ID.
    let flags = unsafe { ((cpu + 4) as *const u32).read() };
    if flags & ONLINE_BSP != ONLINE_BSP || !p.idle() {
        return STATE;
    }
    // SAFETY: the same mutation lock protects the generation and publication.
    let current = unsafe { (*header).generation };
    let Some(next) = current.checked_add(1) else { return GENERATION };
    // SAFETY: only the BSP is online. Publish the pair before setting HAS_IPI.
    unsafe {
        (*header).send_ipi = sender;
        (*header).send_cookie = cookie;
        (*header).flags.store(VALID_READY | HAS_IPI, Ordering::Release);
        (*header).generation = next;
    }
    0
}

#[cfg(target_os = "none")]
mod kernel {
    use super::*;

    extern "sysv64" {
        fn paging_global_lock_is_owned() -> u32;
        fn paging_smp_current_apic_id() -> u32;
        fn paging_smp_reclamation_allowed() -> u32;
    }

    struct Kernel;

    impl Platform for Kernel {
        fn published(&self) -> u64 {
            crate::mm::smp_lookup::published()
        }
        fn owns_lock(&self) -> bool {
            // SAFETY: this read-only query checks both IF=0 and local ownership.
            unsafe { paging_global_lock_is_owned() != 0 }
        }
        fn apic_id(&self) -> u32 {
            // SAFETY: read-only discovery on the executing CPU.
            unsafe { paging_smp_current_apic_id() }
        }
        fn idle(&self) -> bool {
            // SAFETY: the caller owns the lock and the gate only reads inventory.
            unsafe { paging_smp_reclamation_allowed() != 0 }
        }
    }

    /// # Safety
    /// The callback and cookie must remain valid for all subsequent shootdowns.
    #[no_mangle]
    pub unsafe extern "sysv64" fn paging_smp_set_ipi_sender(info: u64, sender: u64, cookie: u64) -> u32 {
        // SAFETY: the kernel publishes its permanent inventory during SMP init.
        unsafe { install(&Kernel, info, sender, cookie) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::sync::atomic::AtomicU32;

    #[repr(C, align(128))]
    struct Cpu {
        id: u32,
        flags: u32,
    }

    struct Fake {
        address: u64,
        owned: bool,
        id: u32,
        idle: bool,
    }

    impl Platform for Fake {
        fn published(&self) -> u64 { self.address }
        fn owns_lock(&self) -> bool { self.owned }
        fn apic_id(&self) -> u32 { self.id }
        fn idle(&self) -> bool { self.idle }
    }

    fn fixture(cpu: &Cpu) -> (Box<Info>, Fake) {
        let mut header = Box::new(Info {
            flags: AtomicU32::new(VALID_READY),
            cpu_count: 1,
            capacity: 1,
            online_count: 1,
            cpus_pointer: cpu as *const Cpu as u64,
            generation: 7,
            ..Info::default()
        });
        let address = &mut *header as *mut Info as u64;
        (header, Fake { address, owned: true, id: cpu.id, idle: true })
    }

    #[test]
    fn only_the_online_bsp_can_publish_once() {
        let cpu = Cpu { id: 0x1234_5678, flags: 15 };
        let (info, mut p) = fixture(&cpu);
        // SAFETY: both records stay live and only the test accesses them.
        unsafe {
            assert_eq!(install(&p, 0, 1, 2), INVALID);
            assert_eq!(install(&p, p.address, 0, 2), INVALID);
            assert_eq!(install(&p, p.address + 8, 1, 2), STATE);
            p.owned = false;
            assert_eq!(install(&p, p.address, 1, 2), BUSY);
            p.owned = true;
            p.id = 0x78;
            assert_eq!(install(&p, p.address, 1, 2), STATE);
            p.id = cpu.id;
            p.idle = false;
            assert_eq!(install(&p, p.address, 1, 2), STATE);
            p.idle = true;
            assert_eq!(install(&p, p.address, 11, 22), 0);
            assert_eq!(install(&p, p.address, 33, 44), STATE);
        }
        assert_eq!((info.send_ipi, info.send_cookie, info.generation), (11, 22, 8));
        assert_eq!(info.flags.load(Ordering::Acquire), VALID_READY | HAS_IPI);
    }

    #[test]
    fn failed_preflight_leaves_publication_fields_untouched() {
        for (flags, online, sender, cookie, generation, expected) in [
            (11, 1, 0, 0, 7, STATE),
            (7, 1, 0, 0, 7, STATE),
            (15, 2, 0, 0, 7, STATE),
            (15, 1, 9, 0, 7, STATE),
            (15, 1, 0, 9, 7, STATE),
            (15, 1, 0, 0, u64::MAX, GENERATION),
        ] {
            let cpu = Cpu { id: 1, flags };
            let (mut info, mut p) = fixture(&cpu);
            info.online_count = online;
            info.send_ipi = sender;
            info.send_cookie = cookie;
            info.generation = generation;
            p.address = &mut *info as *mut Info as u64;
            // SAFETY: the test owns both records throughout this call.
            assert_eq!(unsafe { install(&p, p.address, 1, 2) }, expected);
            assert_eq!((info.send_ipi, info.send_cookie, info.generation), (sender, cookie, generation));
            assert_eq!(info.flags.load(Ordering::Acquire), VALID_READY);
        }
    }
}
