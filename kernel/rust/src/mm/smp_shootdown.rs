//! Initiate a bounded TLB shootdown after the caller changes page tables.

use super::records::PagingInfo;
use super::smp_lookup::{paging_smp_is_canonical, Info};
use super::smp_membership::Cpu;
use super::smp_poll::{finish, Targets};
use core::sync::atomic::{fence, Ordering};

const INVALID: u32 = 1;
const STATE: u32 = 2;
const BUSY: u32 = 3;
const ROOT: u32 = 7;
const GENERATION: u32 = 8;
const TRANSPORT: u32 = 9;
const PENDING: u32 = 10;
const TIMEOUT: u32 = 11;
const GLOBAL: u32 = 3;

#[derive(Clone, Copy)]
struct Request {
    root: u64,
    epoch: u64,
    address: u64,
    scope: u32,
    budget: u32,
}

trait Platform {
    fn owned(&self) -> bool;
    fn published(&self) -> u64;
    fn idle(&self) -> bool;
    fn mode(&self, info: u64, request: Request) -> Option<PagingInfo>;
    fn current(&self) -> u32;
    fn local(&self, row: u64) -> u32;
    fn send(&self, callback: u64, id: u32, generation: u64, row: u64, cookie: u64) -> u32;
}

// The platform owns the published header, bounded array and permanent transport.
unsafe fn initiate(p: &impl Platform, info: u64, r: Request) -> u32 {
    if !p.owned() { return BUSY; }
    if info == 0 { return INVALID; }
    if p.published() != info { return STATE; }
    let header = info as *mut Info;
    // SAFETY: singleton identity and lock ownership establish a resident header.
    let flags = unsafe { (*header).flags.load(Ordering::Acquire) };
    if flags & 3 != 3 { return STATE; }
    if flags & 12 != 0 { return PENDING; }
    if !p.idle() { return STATE; }
    if r.root == 0 || r.root & 0xfff != 0 || r.epoch == 0
        || !(1..=GLOBAL).contains(&r.scope) || !(1..=10_000_000).contains(&r.budget)
    {
        return INVALID;
    }
    let Some(mode) = p.mode(info, r) else { return ROOT };
    if (r.scope == 1 && paging_smp_is_canonical(r.address, mode.virtual_address_bits) == 0)
        || (r.scope != GLOBAL && mode.flags & (1 << 5) != 0)
    {
        return INVALID;
    }

    // SAFETY: the idle gate checked the inventory and callback consistency.
    let (base, count, previous, callback, cookie) = unsafe {
        ((*header).cpus_pointer, (*header).cpu_count, (*header).next_shootdown_generation,
         (*header).send_ipi, (*header).send_cookie)
    };
    if base == 0 || base & 127 != 0 || !(1..=64).contains(&count)
        || base.checked_add(u64::from(count) * 128).is_none()
    {
        return STATE;
    }
    let Some(generation) = previous.checked_add(1) else { return GENERATION };
    let local = p.current();
    let mut targets = Targets { base, count, generation, mask: 0 };
    // SAFETY: only the initiating CPU writes the idle request record.
    unsafe {
        (*header).next_shootdown_generation = generation;
        (*header).pending_generation = generation;
        (*header).pending_root_physical = r.root;
        (*header).pending_root_generation = r.epoch;
        (*header).pending_virtual_address = r.address;
        (*header).pending_scope = r.scope;
        (*header).flags.fetch_or(4, Ordering::Release);
    }
    let mut failed = false;
    for index in 0..count {
        let row = base + u64::from(index) * 128;
        // SAFETY: the validated array has count aligned, resident records.
        // No IPI is sent before the initiating CPU finishes publication.
        let cpu = unsafe { &mut *(row as *mut Cpu) };
        if cpu.flags & 8 == 0 || (r.scope != GLOBAL && cpu.active_root != r.root) {
            continue;
        }
        targets.mask |= 1u64.wrapping_shl(index);
        // SAFETY: pending mask and count are exclusively owned by the sender.
        unsafe {
            (*header).pending_target_mask = targets.mask;
            (*header).pending_count = targets.mask.count_ones();
        }
        cpu.request_root = r.root;
        cpu.request_root_generation = r.epoch;
        cpu.address = r.address;
        cpu.scope = r.scope;
        cpu.last_error = 0;
        cpu.request = generation;
        if cpu.apic_id == local && p.local(row) != 0 {
            failed = true;
        }
    }
    fence(Ordering::SeqCst);
    for (_, row) in targets.missing(0) {
        // SAFETY: APIC IDs are immutable after initialization.
        let id = unsafe { (row as *const u32).read() };
        if id != local && (callback == 0 || p.send(callback, id, generation, row, cookie) != 1) {
            failed = true;
        }
    }
    let mut acknowledged = 0;
    for _ in 0..r.budget {
        // SAFETY: the lock pins the inventory and all request records.
        acknowledged = unsafe { targets.collect(acknowledged) };
        if acknowledged == targets.mask {
            // SAFETY: all targets completed, including the empty set.
            unsafe { finish(header) };
            return 0;
        }
    }
    // SAFETY: retain the barrier and partial progress for a subsequent poll.
    unsafe { (*header).pending_ack_mask = acknowledged };
    if failed { TRANSPORT } else { TIMEOUT }
}

#[cfg(target_os = "none")]
mod kernel {
    use super::*;

    extern "sysv64" {
        fn paging_global_lock_is_owned() -> u32;
        fn paging_smp_current_apic_id() -> u32;
        fn paging_smp_reclamation_allowed() -> u32;
        fn paging_smp_find_root_info_locked(info: u64, root: u64, epoch: u64) -> u64;
        fn paging_smp_handle_tlb_ipi(cpu: u64) -> u32;
    }

    struct Kernel;
    impl Platform for Kernel {
        fn owned(&self) -> bool {
            // SAFETY: the lock query checks both IF and owner identity.
            unsafe { paging_global_lock_is_owned() != 0 }
        }
        fn published(&self) -> u64 { crate::mm::smp_lookup::published() }
        fn idle(&self) -> bool {
            // SAFETY: ownership has already been checked.
            unsafe { paging_smp_reclamation_allowed() != 0 }
        }
        fn mode(&self, info: u64, r: Request) -> Option<PagingInfo> {
            // SAFETY: the singleton and root set remain locked during lookup.
            let address = unsafe { paging_smp_find_root_info_locked(info, r.root, r.epoch) };
            if address == 0 { return None; }
            // SAFETY: successful lookup validated this live paging record.
            Some(unsafe { (address as *const PagingInfo).read() })
        }
        fn current(&self) -> u32 {
            // SAFETY: read-only processor discovery.
            unsafe { paging_smp_current_apic_id() }
        }
        fn local(&self, row: u64) -> u32 {
            // SAFETY: this is the executing CPU's freshly published mailbox.
            unsafe { paging_smp_handle_tlb_ipi(row) }
        }
        fn send(&self, callback: u64, id: u32, generation: u64, row: u64, cookie: u64) -> u32 {
            // SAFETY: the installed transport and remote descriptor are pinned.
            unsafe { super::super::smp_poll::dispatch(callback, id, generation, row, cookie) }
        }
    }

    /// # Safety
    /// The caller holds the mutation lock through the page-table edit and
    /// keeps all storage live until every target has acknowledged the request.
    #[no_mangle]
    pub unsafe extern "sysv64" fn paging_smp_tlb_shootdown(
        info: u64, root: u64, epoch: u64, address: u64, scope: u32, budget: u32,
    ) -> u32 {
        // SAFETY: forwarded locked inventory and lifetime contract.
        unsafe { initiate(&Kernel, info, Request { root, epoch, address, scope, budget }) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::cell::Cell;
    use core::sync::atomic::AtomicU32;

    struct Fake {
        info: u64,
        owned: bool,
        idle: bool,
        mode_flags: u32,
        response: u32,
        acknowledge: bool,
        sent: Cell<u32>,
    }

    impl Platform for Fake {
        fn owned(&self) -> bool { self.owned }
        fn published(&self) -> u64 { self.info }
        fn idle(&self) -> bool { self.idle }
        fn current(&self) -> u32 { 0 }
        fn mode(&self, info: u64, r: Request) -> Option<PagingInfo> {
            assert_eq!(info, self.info);
            (r.root == 0x1000 && r.epoch == 2).then_some(PagingInfo {
                virtual_address_bits: 48, flags: self.mode_flags, ..Default::default()
            })
        }
        fn local(&self, row: u64) -> u32 {
            // SAFETY: synchronous servicing of the fixture's published row.
            unsafe { (*(row as *mut Cpu)).acknowledgement = (*(row as *const Cpu)).request };
            0
        }
        fn send(&self, callback: u64, id: u32, generation: u64, row: u64, cookie: u64) -> u32 {
            assert_eq!((callback, id, generation, cookie), (77, 0x1234, 6, 88));
            // SAFETY: the fixture's records are live and dispatch is synchronous.
            unsafe {
                let header = &*(self.info as *const Info);
                assert_eq!(header.pending_target_mask, 3);
                assert_eq!(header.pending_count, 2);
                assert_eq!(header.pending_generation, 6);
                let cpu = &mut *(row as *mut Cpu);
                assert_eq!((cpu.request, cpu.request_root, cpu.request_root_generation), (6, 0x1000, 2));
                assert_eq!(cpu.address, 0x4000);
                assert_eq!(cpu.scope, header.pending_scope);
                if self.acknowledge {
                    cpu.acknowledgement = generation;
                }
            }
            self.sent.set(self.sent.get() + 1);
            self.response
        }
    }

    struct World {
        p: Fake,
        rows: [Cpu; 3],
        header: Info,
        request: Request,
    }

    impl World {
        fn new() -> Self {
            Self {
                p: Fake {
                    info: 0, owned: true, idle: true, mode_flags: 0, response: 1,
                    acknowledge: true, sent: Cell::new(0),
                },
                rows: [
                    Cpu { flags: 15, active_root: 0x1000, ..Default::default() },
                    Cpu { flags: 11, active_root: 0x1000, apic_id: 0x1234, ..Default::default() },
                    Cpu { flags: 3, apic_id: 2, ..Default::default() },
                ],
                header: Info {
                    flags: AtomicU32::new(19), cpu_count: 3, capacity: 3, online_count: 2,
                    send_ipi: 77, send_cookie: 88, next_shootdown_generation: 5,
                    ..Default::default()
                },
                request: Request { root: 0x1000, epoch: 2, address: 0x4000, scope: 1, budget: 2 },
            }
        }

        fn run(&mut self) -> u32 {
            self.header.cpus_pointer = self.rows.as_mut_ptr() as u64;
            self.p.info = &mut self.header as *mut Info as u64;
            // SAFETY: all fixture records stay live across synchronous callbacks.
            unsafe { initiate(&self.p, self.p.info, self.request) }
        }
    }

    #[test]
    fn sends_after_publication_and_finishes_only_on_acknowledgement() {
        for scope in [1, 2, GLOBAL] {
            let mut w = World::new();
            w.request.scope = scope;
            if scope == GLOBAL {
                w.rows[1].active_root = 0x2000;
            }
            assert_eq!(w.run(), 0);
            assert_eq!(w.p.sent.get(), 1);
            assert_eq!(w.rows[0].acknowledgement, 6);
            assert_eq!(w.rows[1].acknowledgement, 6);
            assert_eq!(w.rows[2].request, 0);
            assert_eq!(w.header.next_shootdown_generation, 6);
            assert_eq!(w.header.pending_generation, 0);
            assert_eq!(w.header.flags.load(Ordering::Acquire), 19);
        }
    }

    #[test]
    fn failures_keep_the_partial_barrier_until_poll() {
        for (response, status) in [(0, TRANSPORT), (2, TRANSPORT), (1, TIMEOUT)] {
            let mut w = World::new();
            w.p.acknowledge = false;
            w.p.response = response;
            assert_eq!(w.run(), status);
            assert_eq!((w.header.pending_ack_mask, w.header.pending_target_mask), (1, 3));
            assert_eq!(w.header.pending_generation, 6);
            assert_eq!(w.run(), PENDING);
            assert_eq!(w.p.sent.get(), 1);
        }
    }

    #[test]
    fn preflight_rejects_invalid_scope_root_and_generation_without_publication() {
        let mut w = World::new();
        // SAFETY: reject a non-singleton address before any dereference.
        assert_eq!(unsafe { initiate(&w.p, 8, w.request) }, STATE);
        w.p.owned = false;
        assert_eq!(w.run(), BUSY);
        w.p.owned = true;
        w.p.idle = false;
        assert_eq!(w.run(), STATE);
        w.p.idle = true;
        w.request.epoch = 1;
        assert_eq!(w.run(), ROOT);
        w.request.epoch = 2;
        w.request.address = 1 << 47;
        assert_eq!(w.run(), INVALID);
        w.request.scope = 2;
        w.p.mode_flags = 1 << 5;
        assert_eq!(w.run(), INVALID);
        w.request.scope = GLOBAL;
        w.header.next_shootdown_generation = u64::MAX;
        assert_eq!(w.run(), GENERATION);
        assert_eq!(w.header.pending_generation, 0);
        assert_eq!(w.rows[0].request, 0);
        assert_eq!(w.p.sent.get(), 0);
    }
}
