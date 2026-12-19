//! Retry an incomplete TLB shootdown while holding the global mutation lock.

use super::smp_lookup::Info;
use core::sync::atomic::{fence, AtomicU64, Ordering};

const INVALID: u32 = 1;
const STATE: u32 = 2;
const BUSY: u32 = 3;
const GENERATION: u32 = 8;
const TRANSPORT: u32 = 9;
const TIMEOUT: u32 = 11;
const PENDING: u32 = 4;
const POISONED: u32 = 8;
const HAS_IPI: u32 = 16;
const ONLINE_PRESENT_VALID: u32 = 11;
const CPU_BYTES: u64 = 128;

pub(super) struct Targets {
    pub(super) base: u64,
    pub(super) count: u32,
    pub(super) generation: u64,
    pub(super) mask: u64,
}

impl Targets {
    pub(super) fn missing(&self, acknowledged: u64) -> impl Iterator<Item = (u64, u64)> + '_ {
        let missing = self.mask & !acknowledged;
        (0..self.count).filter_map(move |index| {
            let bit = 1u64.wrapping_shl(index);
            (missing & bit != 0).then_some((bit, self.base + u64::from(index) * CPU_BYTES))
        })
    }

    // The sender owns the mask. Each target publishes its own acknowledgement.
    pub(super) unsafe fn collect(&self, mut acknowledged: u64) -> u64 {
        fence(Ordering::SeqCst);
        for (bit, row) in self.missing(acknowledged) {
            // SAFETY: the bounded, resident CPU rows remain stable under the
            // mutation lock. Only the aligned acknowledgement changes remotely.
            let matches = unsafe {
                ((row + 4) as *const u32).read() & ONLINE_PRESENT_VALID == ONLINE_PRESENT_VALID
                    && ((row + 24) as *const u64).read() == self.generation
                    && (*((row + 32) as *const AtomicU64)).load(Ordering::Acquire) == self.generation
            };
            if matches {
                acknowledged |= bit;
            }
        }
        acknowledged
    }
}

pub(super) unsafe fn finish(header: *mut Info) {
    // SAFETY: only the lock holder clears the request. Atomic AND
    // preserves a poison bit concurrently set by an IPI handler.
    unsafe {
        (*header).flags.fetch_and(!PENDING, Ordering::SeqCst);
        (*header).pending_generation = 0;
        (*header).pending_root_physical = 0;
        (*header).pending_root_generation = 0;
        (*header).pending_virtual_address = 0;
        (*header).pending_target_mask = 0;
        (*header).pending_ack_mask = 0;
        (*header).pending_scope = 0;
        (*header).pending_count = 0;
    }
}

#[cfg(target_os = "none")]
pub(super) unsafe fn dispatch(address: u64, id: u32, epoch: u64, row: u64, cookie: u64) -> u32 {
    type Sender = unsafe extern "sysv64" fn(u64, u64, u64, u64, u64) -> u32;
    // SAFETY: the BSP installed this permanent callback with the documented
    // SysV ABI before any remote processor came online.
    unsafe {
        let callback: Sender = core::mem::transmute(address);
        callback(u64::from(id), 0xf1, epoch, row, cookie)
    }
}

// The caller holds the lock. A nonzero published header and its CPU array
// remain resident for the entire retry, including across transport calls.
unsafe fn retry(
    info: u64, generation: u64, budget: u32, published: u64, owner: bool,
    current_id: impl FnOnce() -> u32,
    mut send: impl FnMut(u64, u32, u64, u64, u64) -> u32,
) -> u32 {
    if !owner { return BUSY; }
    if info == 0 || info & 7 != 0 { return INVALID; }
    if info != published { return STATE; }
    let header = info as *mut Info;
    // SAFETY: only the owner changes these fields. Flags can also be poisoned
    // by a remote handler and must be accessed atomically.
    let (flags, pending, targets, capacity, mut ack, sender, cookie) = unsafe {
        ((*header).flags.load(Ordering::Acquire), (*header).pending_generation,
         Targets {
             base: (*header).cpus_pointer, count: (*header).cpu_count,
             generation, mask: (*header).pending_target_mask,
         },
         (*header).capacity, (*header).pending_ack_mask,
         (*header).send_ipi, (*header).send_cookie)
    };
    if flags & (3 | PENDING | POISONED) != (3 | PENDING) { return STATE; }
    if generation == 0 || generation != pending { return GENERATION; }
    if targets.base == 0 || targets.base & 63 != 0
        || targets.count == 0 || targets.count > capacity || capacity > 64
        || targets.base.checked_add(u64::from(targets.count) * CPU_BYTES).is_none()
        || targets.mask == 0 || ack & !targets.mask != 0
    {
        return STATE;
    }
    if !(1..=10_000_000).contains(&budget) { return INVALID; }
    if flags & HAS_IPI == 0 || sender == 0 { return TRANSPORT; }

    let local = current_id();
    // SAFETY: the validated target range and lock stay live during the retry.
    ack = unsafe { targets.collect(ack) };
    // SAFETY: the sender exclusively owns this mask, including on send failure.
    unsafe { (*header).pending_ack_mask = ack };
    for (_, row) in targets.missing(ack) {
        // SAFETY: each aligned descriptor starts with its immutable APIC ID.
        let id = unsafe { (row as *const u32).read() };
        if id != local && send(sender, id, generation, row, cookie) != 1 {
            return TRANSPORT;
        }
    }
    for _ in 0..budget {
        // SAFETY: CPU membership cannot change while this barrier is pending.
        ack = unsafe { targets.collect(ack) };
        if ack == targets.mask {
            // SAFETY: the locked target mask is fully acknowledged.
            unsafe { finish(header) };
            return 0;
        }
    }
    // SAFETY: preserve partial progress for the next locked poll.
    unsafe { (*header).pending_ack_mask = ack };
    TIMEOUT
}

#[cfg(target_os = "none")]
mod kernel {
    use super::*;

    extern "sysv64" {
        fn paging_global_lock_is_owned() -> u32;
        fn paging_smp_current_apic_id() -> u32;
    }

    /// # Safety
    /// The published inventory, mailbox storage and installed transport
    /// must remain valid until the pending operation completes.
    #[no_mangle]
    pub unsafe extern "sysv64" fn paging_smp_tlb_shootdown_poll(
        info: u64, generation: u64, budget: u32,
    ) -> u32 {
        // SAFETY: the owner query also requires IF=0.
        let owned = unsafe { paging_global_lock_is_owned() != 0 };
        // SAFETY: read-only CPUID query on the polling processor.
        let current = || unsafe { paging_smp_current_apic_id() };
        let send = |address: u64, id: u32, epoch: u64, row: u64, cookie: u64| {
            // SAFETY: the installed transport and descriptor remain pinned.
            unsafe { dispatch(address, id, epoch, row, cookie) }
        };
        // SAFETY: retry checks ownership and singleton identity before access.
        unsafe {
            retry(info, generation, budget, crate::mm::smp_lookup::published(), owned, current, send)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::sync::atomic::AtomicU32;

    #[repr(C, align(128))]
    struct Row {
        id: u32,
        flags: u32,
        roots: [u64; 2],
        request: u64,
        ack: AtomicU64,
    }

    fn row(id: u32, ack: u64) -> Row {
        Row {
            id, flags: 11, roots: [0; 2], request: 5, ack: AtomicU64::new(ack),
        }
    }

    fn fixture(rows: &[Row]) -> Info {
        Info {
            flags: AtomicU32::new(3 | PENDING | HAS_IPI),
            cpu_count: rows.len() as u32, capacity: rows.len() as u32,
            cpus_pointer: rows.as_ptr() as u64,
            pending_generation: 5, pending_root_physical: 0x1000,
            pending_root_generation: 3, pending_virtual_address: 0x2000,
            pending_target_mask: 3, pending_count: 2, pending_scope: 1,
            send_ipi: 77, send_cookie: 88,
            ..Info::default()
        }
    }

    #[test]
    fn late_ack_skips_resend_and_completion_preserves_poison() {
        let rows = [row(7, 5), row(0x1234, 4)];
        let mut info = fixture(&rows);
        let address = &mut info as *mut Info as u64;
        let mut calls = 0;
        let send = |sender, id, epoch, cpu, cookie| {
            calls += 1;
            assert_eq!((sender, id, epoch, cookie), (77, 0x1234, 5, 88));
            assert_eq!(cpu, &rows[1] as *const Row as u64);
            rows[1].ack.store(5, Ordering::Release);
            // SAFETY: simulate a concurrent poison publication on the live header.
            unsafe { (*(address as *const Info)).flags.fetch_or(POISONED, Ordering::Release) };
            1
        };
        // SAFETY: the fixture keeps the header and both rows resident.
        assert_eq!(unsafe { retry(address, 5, 1, address, true, || 99, send) }, 0);
        assert_eq!(calls, 1);
        assert_eq!(info.flags.load(Ordering::Acquire), 3 | HAS_IPI | POISONED);
        assert_eq!((info.pending_generation, info.pending_ack_mask, info.pending_target_mask), (0, 0, 0));
        assert_eq!((info.pending_root_physical, info.pending_root_generation, info.pending_virtual_address), (0, 0, 0));
        assert_eq!((info.pending_scope, info.pending_count), (0, 0));
    }

    #[test]
    fn transport_failure_and_timeout_retain_the_barrier() {
        let rows = [row(7, 5), row(8, 0)];
        let mut info = fixture(&rows);
        for (result, status) in [(2, TRANSPORT), (0, TRANSPORT), (1, TIMEOUT)] {
            let address = &mut info as *mut Info as u64;
            // SAFETY: fixture pointers remain valid through the bounded retry.
            let got = unsafe { retry(address, 5, 2, address, true, || 7, |_, _, _, _, _| result) };
            assert_eq!(got, status);
            assert_eq!((info.pending_ack_mask, info.pending_generation), (1, 5));
            assert_ne!(info.flags.load(Ordering::Acquire) & PENDING, 0);
        }
        rows[1].ack.store(5, Ordering::Release);
        let address = &mut info as *mut Info as u64;
        // SAFETY: same resident records, now fully acknowledged.
        let result = unsafe { retry(address, 5, 1, address, true, || 7, |_, _, _, _, _| panic!()) };
        assert_eq!(result, 0);
    }

    #[test]
    fn stale_or_offline_rows_and_local_targets_cannot_fake_completion() {
        let mut rows = [row(7, 5), row(8, 5)];
        rows[0].request = 4;
        rows[1].flags = 3;
        let mut info = fixture(&rows);
        let address = &mut info as *mut Info as u64;
        let mut sent = Vec::new();
        // SAFETY: both test rows are resident, including the stale request.
        let result = unsafe {
            retry(address, 5, 1, address, true, || 7, |_, id, _, _, _| { sent.push(id); 1 })
        };
        assert_eq!(result, TIMEOUT);
        assert_eq!(sent, [8]);
        assert_eq!(info.pending_ack_mask, 0);
    }

    #[test]
    fn last_slot_uses_the_high_mask_bit() {
        let rows: [Row; 64] = core::array::from_fn(|index| row(index as u32, 5));
        let mut info = fixture(&rows);
        info.pending_target_mask = 1 << 63;
        info.pending_count = 1;
        let address = &mut info as *mut Info as u64;
        // SAFETY: all 64 aligned descriptors are resident.
        let result = unsafe { retry(address, 5, 1, address, true, || 0, |_, _, _, _, _| panic!()) };
        assert_eq!(result, 0);
        assert_eq!(info.pending_target_mask, 0);
    }

    #[test]
    fn invalid_retries_never_dispatch() {
        let rows = [row(7, 0), row(8, 0)];
        let mut info = fixture(&rows);
        let check = |info: &mut Info, owner, generation, budget, same| {
            let address = info as *mut Info as u64;
            let published = if same { address } else { 0 };
            // SAFETY: only the fixture can pass the singleton comparison.
            unsafe { retry(address, generation, budget, published, owner, || panic!(), |_, _, _, _, _| panic!()) }
        };
        assert_eq!(check(&mut info, false, 5, 1, true), BUSY);
        assert_eq!(check(&mut info, true, 5, 1, false), STATE);
        assert_eq!(check(&mut info, true, 4, 1, true), GENERATION);
        assert_eq!(check(&mut info, true, 5, 0, true), INVALID);
        assert_eq!(check(&mut info, true, 5, 10_000_001, true), INVALID);
        info.pending_ack_mask = 4;
        assert_eq!(check(&mut info, true, 5, 1, true), STATE);
        info.pending_ack_mask = 0;
        info.cpus_pointer = u64::MAX - 127;
        assert_eq!(check(&mut info, true, 5, 1, true), STATE);
        info.cpus_pointer = rows.as_ptr() as u64;
        info.capacity = 65;
        assert_eq!(check(&mut info, true, 5, 1, true), STATE);
    }
}
