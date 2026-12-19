//! Lock-free TLB IPI handling. The sender owns the mutation lock, so the
//! interrupting processor may only inspect the published request, flush,
//! and acknowledge or report an error.

use super::records::PagingRootSetInfo;
use super::smp_lookup::{paging_smp_find_cpu, paging_smp_is_canonical, Info};
use super::smp_membership::Cpu;
use core::sync::atomic::{fence, AtomicU32, AtomicU64, Ordering};

const INVALID: u32 = 1;
const STATE: u32 = 2;
const ROOT: u32 = 7;
const OWNER: u32 = 13;
const PENDING: u32 = 4;
const POISONED: u32 = 8;
const GLOBAL_PAGES: u32 = 1 << 5;
const PAGE_SCOPE: u32 = 1;
const ROOT_SCOPE: u32 = 2;
const GLOBAL_SCOPE: u32 = 3;

trait Local {
    fn interrupts_enabled(&self) -> bool;
    fn id(&self) -> u32;
    fn published(&self) -> u64;
    fn cr3(&self) -> u64;
    fn invalidate(&self, scope: u32, address: u64) -> u32;
}

// Only the addressed processor writes last_error. A wrong-CPU interrupt
// returns OWNER without writing into another processor's mailbox.
unsafe fn error(row: u64, code: u32, poison: Option<&AtomicU32>) -> u32 {
    if let Some(flags) = poison {
        flags.fetch_or(POISONED, Ordering::SeqCst);
        fence(Ordering::SeqCst);
    }
    // SAFETY: the caller supplies a resident descriptor. The ABI permits the
    // initial check to accept 64-byte alignment before membership is proven.
    unsafe { ((row + 68) as *mut u32).write_volatile(code) };
    code
}

unsafe fn handle(local: &impl Local, row: u64) -> u32 {
    if row == 0 || row & 63 != 0 || row.checked_add(128).is_none() {
        return INVALID;
    }
    // SAFETY: the caller guarantees a resident descriptor for this interrupt.
    let fail = |code, poison| unsafe { error(row, code, poison) };
    // SAFETY: these aligned dwords precede the mailbox and remain resident.
    let flags = unsafe { ((row + 4) as *const u32).read() };
    if local.interrupts_enabled() || !matches!(flags, 11 | 15) {
        return fail(STATE, None);
    }
    // SAFETY: the APIC ID is immutable after inventory initialization.
    let id = unsafe { (row as *const u32).read() };
    if id != local.id() {
        return OWNER;
    }
    let info = local.published();
    if info == 0 || info & 7 != 0 {
        return fail(STATE, None);
    }
    // SAFETY: publication guarantees a permanent SMP header and CPU array.
    let header = info as *const Info;
    // SAFETY: borrow only the shared atomic, never the sender-owned ACK mask.
    let state = unsafe { &(*header).flags };
    // SAFETY: the lookup validates array bounds and requires 128-byte alignment.
    if unsafe { paging_smp_find_cpu(info, id) } != row {
        return fail(OWNER, Some(state));
    }
    if state.load(Ordering::Acquire) & (PENDING | POISONED) != PENDING {
        return fail(STATE, None);
    }
    // SAFETY: the coordinator owns these request fields and keeps them
    // published until all target acknowledgements arrive.
    let (pending, physical, generation, va, kind, base, mask, set) = unsafe {
        ((*header).pending_generation, (*header).pending_root_physical,
         (*header).pending_root_generation, (*header).pending_virtual_address,
         (*header).pending_scope, (*header).cpus_pointer, (*header).pending_target_mask,
         (*header).root_set)
    };
    let cpu = row as *const Cpu;
    // SAFETY: membership establishes the descriptor layout. The sender keeps
    // the request live until the target publishes its acknowledgement.
    let request = unsafe { (*cpu).request };
    // SAFETY: the acknowledgement is an aligned qword, shared with the sender.
    let ack = unsafe { &*core::ptr::addr_of!((*cpu).acknowledgement).cast::<AtomicU64>() };
    if request == 0 || request == ack.load(Ordering::Acquire) || request != pending {
        return fail(STATE, None);
    }
    // SAFETY: the validated, outstanding request is stable until acknowledgement.
    let (root, epoch, address, scope) = unsafe {
        ((*cpu).request_root, (*cpu).request_root_generation, (*cpu).address, (*cpu).scope)
    };
    if root != physical || epoch != generation {
        return fail(ROOT, Some(state));
    }
    if address != va || scope != kind {
        return fail(STATE, None);
    }
    // The exact lookup above proves membership in the bounded 64-slot array.
    let Some(offset) = row.checked_sub(base) else { return fail(OWNER, Some(state)) };
    let index = offset / 128;
    if index >= 64 || offset & 127 != 0 {
        return fail(OWNER, Some(state));
    }
    if mask & 1u64.wrapping_shl(index as u32) == 0 {
        return fail(STATE, None);
    }
    if set == 0 || set & 7 != 0 {
        return fail(ROOT, Some(state));
    }
    // SAFETY: the sender pins the root set even for an all-context flush.
    if unsafe { (*(set as *const PagingRootSetInfo)).generation } != epoch {
        return fail(ROOT, Some(state));
    }
    // SAFETY: CPU membership and mode cannot change during a pending shootdown.
    let (active, bits, mode) = unsafe { ((*cpu).active_root, (*cpu).virtual_bits, (*cpu).paging_flags) };
    if scope != GLOBAL_SCOPE && (active != root || local.cr3() & !0xfff != root) {
        return fail(ROOT, Some(state));
    }
    if (scope == PAGE_SCOPE && paging_smp_is_canonical(address, bits) == 0)
        || (matches!(scope, PAGE_SCOPE | ROOT_SCOPE) && mode & GLOBAL_PAGES != 0)
    {
        return fail(INVALID, Some(state));
    }
    let status = local.invalidate(scope, address);
    if status != 0 {
        return fail(status, Some(state));
    }
    fence(Ordering::SeqCst);
    ack.store(request, Ordering::Release);
    fence(Ordering::SeqCst);
    0
}

#[cfg(target_os = "none")]
mod kernel {
    use super::*;

    extern "sysv64" {
        fn paging_smp_current_apic_id() -> u32;
        fn paging_smp_invalidate_local(scope: u32, address: u64) -> u32;
    }

    struct Kernel;
    impl Local for Kernel {
        fn interrupts_enabled(&self) -> bool {
            let flags: u64;
            // SAFETY: a balanced PUSHFQ/POP pair reads IF without changing it.
            unsafe { core::arch::asm!("pushfq", "pop {}", out(reg) flags, options(preserves_flags)) };
            flags & 0x200 != 0
        }
        fn id(&self) -> u32 {
            // SAFETY: read-only CPUID query.
            unsafe { paging_smp_current_apic_id() }
        }
        fn published(&self) -> u64 { crate::mm::smp_lookup::published() }
        fn cr3(&self) -> u64 {
            let root: u64;
            // SAFETY: the handler runs at CPL0.
            unsafe { core::arch::asm!("mov {}, cr3", out(reg) root, options(nostack, preserves_flags)) };
            root
        }
        fn invalidate(&self, scope: u32, address: u64) -> u32 {
            // SAFETY: IF, root, request and page address have been checked.
            unsafe { paging_smp_invalidate_local(scope, address) }
        }
    }

    /// # Safety
    /// A non-null, aligned descriptor must be resident and writable throughout
    /// interrupt handling or synchronous dispatch by the initiating CPU.
    #[no_mangle]
    pub unsafe extern "sysv64" fn paging_smp_handle_tlb_ipi(row: u64) -> u32 {
        // SAFETY: forwarded descriptor contract and permanent kernel inventory.
        unsafe { handle(&Kernel, row) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::cell::Cell;

    struct Fake {
        header: u64,
        apic: u32,
        enabled: bool,
        root: u64,
        result: u32,
        flushed: Cell<Option<(u32, u64)>>,
    }

    impl Local for Fake {
        fn interrupts_enabled(&self) -> bool { self.enabled }
        fn id(&self) -> u32 { self.apic }
        fn published(&self) -> u64 { self.header }
        fn cr3(&self) -> u64 { self.root }
        fn invalidate(&self, scope: u32, address: u64) -> u32 {
            self.flushed.set(Some((scope, address)));
            self.result
        }
    }

    struct Fixture {
        local: Fake,
        set: PagingRootSetInfo,
        header: Info,
        cpu: Cpu,
    }

    impl Fixture {
        fn new(scope: u32) -> Self {
            Self {
                local: Fake {
                    header: 0, apic: 0x1234, enabled: false, root: 0x1018,
                    result: 0, flushed: Cell::new(None),
                },
                set: PagingRootSetInfo { generation: 4, ..Default::default() },
                header: Info {
                    flags: AtomicU32::new(23), cpu_count: 1, capacity: 1,
                    pending_generation: 7, pending_target_mask: 1,
                    pending_root_generation: 4, pending_root_physical: 0x1000,
                    pending_scope: scope, pending_virtual_address: 0x4000,
                    ..Default::default()
                },
                cpu: Cpu {
                    apic_id: 0x1234, flags: 11, active_root: 0x1000,
                    request_root: 0x1000, request_root_generation: 4,
                    scope, address: 0x4000, request: 7, acknowledgement: 6,
                    virtual_bits: 48, ..Default::default()
                },
            }
        }

        fn run(&mut self) -> u32 {
            self.header.root_set = &self.set as *const _ as u64;
            let row = &mut self.cpu as *mut _ as u64;
            self.header.cpus_pointer = row;
            self.local.header = &self.header as *const _ as u64;
            // SAFETY: the fixture owns every record for the duration of the call.
            unsafe { handle(&self.local, row) }
        }
    }

    #[test]
    fn only_the_owner_acknowledges_a_fresh_request() {
        let mut f = Fixture::new(PAGE_SCOPE);
        f.local.apic = 0x34;
        assert_eq!(f.run(), OWNER);
        assert_eq!(f.cpu.last_error, 0);
        f.local.apic = f.cpu.apic_id;
        f.local.enabled = true;
        assert_eq!(f.run(), STATE);
        f.local.enabled = false;
        f.header.pending_target_mask = 0;
        assert_eq!(f.run(), STATE);
        assert_eq!(f.cpu.acknowledgement, 6);
        assert_eq!(f.local.flushed.get(), None);
        assert_eq!(f.header.flags.load(Ordering::Acquire), 23);
        f.header.pending_target_mask = 1;
        assert_eq!(f.run(), 0);
        assert_eq!(f.local.flushed.take(), Some((PAGE_SCOPE, 0x4000)));
        assert_eq!(f.cpu.acknowledgement, 7);
        assert_eq!(f.run(), STATE);
        assert_eq!(f.local.flushed.get(), None);
    }

    #[test]
    fn foreign_descriptor_with_matching_id_poisons_without_flushing() {
        let mut f = Fixture::new(ROOT_SCOPE);
        let real = Cpu { apic_id: f.cpu.apic_id, flags: 11, ..Default::default() };
        f.header.cpus_pointer = &real as *const Cpu as u64;
        f.local.header = &f.header as *const Info as u64;
        // SAFETY: both descriptors and the published header remain live.
        assert_eq!(unsafe { handle(&f.local, &mut f.cpu as *mut Cpu as u64) }, OWNER);
        assert_eq!(f.cpu.last_error, OWNER);
        assert_eq!(f.header.flags.load(Ordering::Acquire), 23 | POISONED);
        assert_eq!(f.local.flushed.get(), None);
    }

    #[test]
    fn global_flush_ignores_the_current_root_but_checks_the_epoch() {
        let mut f = Fixture::new(GLOBAL_SCOPE);
        f.local.root = 0x3000;
        f.cpu.active_root = 0x3000;
        assert_eq!(f.run(), 0);
        let mut stale = Fixture::new(GLOBAL_SCOPE);
        stale.set.generation = 5;
        assert_eq!(stale.run(), ROOT);
        assert_eq!(stale.cpu.last_error, ROOT);
        assert_eq!(stale.cpu.acknowledgement, 6);
        assert_eq!(stale.header.flags.load(Ordering::Acquire), 23 | POISONED);
        assert_eq!(stale.local.flushed.get(), None);
    }

    #[test]
    fn unsafe_partial_flushes_poison_without_acknowledgement() {
        for scope in [PAGE_SCOPE, ROOT_SCOPE] {
            let mut f = Fixture::new(scope);
            f.cpu.paging_flags = GLOBAL_PAGES;
            assert_eq!(f.run(), INVALID);
            assert_eq!(f.cpu.acknowledgement, 6);
            assert_eq!(f.header.flags.load(Ordering::Acquire), 23 | POISONED);
            assert_eq!(f.local.flushed.get(), None);
        }
        let mut page = Fixture::new(PAGE_SCOPE);
        page.cpu.address = 1 << 47;
        page.header.pending_virtual_address = page.cpu.address;
        assert_eq!(page.run(), INVALID);
        assert_eq!(page.local.flushed.get(), None);
        let mut root = Fixture::new(ROOT_SCOPE);
        root.local.root = 0x3000;
        assert_eq!(root.run(), ROOT);
        assert_eq!(root.cpu.acknowledgement, 6);
    }

    #[test]
    fn invalidation_error_is_preserved_and_poisoned() {
        let mut f = Fixture::new(GLOBAL_SCOPE);
        f.local.result = 14;
        assert_eq!(f.run(), 14);
        assert_eq!(f.cpu.last_error, 14);
        assert_eq!(f.cpu.acknowledgement, 6);
        assert_eq!(f.header.flags.load(Ordering::Acquire), 23 | POISONED);
    }
}
