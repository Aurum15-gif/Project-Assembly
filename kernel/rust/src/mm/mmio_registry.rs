//! Exclusive physical MMIO claims. Only the ledger is accessed here, never
//! the device. The paging caller separately proves the effective memory type.

use crate::cache_policy::CachePolicyInfo;
use crate::paging_flags::*;
use core::mem::size_of;
use core::sync::atomic::{AtomicU32, Ordering};

const OK: u32 = 0;
const INVALID: u32 = 1;
const CONFLICT: u32 = 2;
const CAPACITY: u32 = 3;
const CORRUPT: u32 = 4;
const GENERATION: u32 = 5;
const STALE: u32 = 6;
const POLICY: u32 = 7;
const GUARD: u32 = 8;
const LOCK: u32 = 9;

#[repr(C)]
#[derive(Default)]
struct Registry {
    flags: u32,
    capacity: u32,
    active: u32,
    lock: AtomicU32,
    entries: u64,
    next: u64,
    reserved: u64,
}

#[repr(C)]
#[derive(Default, Clone, Copy, PartialEq)]
struct Entry {
    base: u64,
    length: u64,
    owner: u64,
    generation: u64,
    kind: u32,
    flags: u32,
    reserved: u64,
}

#[repr(C)]
#[derive(Default, Clone, Copy, Debug, PartialEq)]
struct Handle {
    slot: u32,
    reserved: u32,
    generation: u64,
    owner: u64,
}

const _: () = {
    assert!(size_of::<Registry>() == 40);
    assert!(size_of::<Entry>() == 48);
    assert!(size_of::<Handle>() == 24);
};

#[derive(Clone, Copy)]
struct Span(u64, u64);

impl Span {
    fn new(base: u64, len: u64, mask: u64) -> Option<Self> {
        if base == 0 || len == 0 || (base | len) & mask != 0 {
            return None;
        }
        Some(Self(base, base.checked_add(len)?))
    }

    fn record<T>(addr: u64) -> Option<Self> {
        Self::new(addr, size_of::<T>() as u64, 7)
    }

    fn overlaps(self, other: Self) -> bool {
        self.0 < other.1 && other.0 < self.1
    }
}

fn storage(header: Span, entries: u64, capacity: u32) -> Option<Span> {
    if !(1..=64).contains(&capacity) {
        return None;
    }
    let table = Span::new(entries, u64::from(capacity) * size_of::<Entry>() as u64, 7)?;
    (!table.overlaps(header)).then_some(table)
}

/// # Safety
/// The caller supplies writable, unpublished header and table storage.
#[no_mangle]
pub unsafe extern "sysv64" fn mmio_registry_init(addr: u64, entries: u64, capacity: u32) -> u32 {
    if Span::record::<Registry>(addr).and_then(|h| storage(h, entries, capacity)).is_none() {
        return INVALID;
    }
    // SAFETY: checked alignment, capacity and disjointness of caller-owned buffers.
    unsafe {
        (entries as *mut Entry).write_bytes(0, capacity as usize);
        (addr as *mut Registry).write(Registry {
            flags: 1, capacity, entries, next: 1, ..Registry::default()
        });
    }
    OK
}

impl Entry {
    fn span(&self) -> Option<Span> {
        Span::new(self.base, self.length, 4095)
    }
}

fn valid(entries: &[Entry], active: u32, next: u64) -> bool {
    if next == 0 || active as usize > entries.len() {
        return false;
    }
    let mut count = 0;
    for (i, e) in entries.iter().enumerate() {
        if e.flags == 0 {
            if *e != Entry::default() {
                return false;
            }
            continue;
        }
        let Some(range) = e.span() else { return false };
        if e.flags != 1 || e.owner == 0 || e.generation == 0 || e.generation >= next
            || !(1..=6).contains(&e.kind) || e.reserved != 0
        {
            return false;
        }
        for prior in entries.iter().take(i).filter(|p| p.flags != 0) {
            if prior.generation == e.generation || prior.span().is_some_and(|p| p.overlaps(range)) {
                return false;
            }
        }
        count += 1;
    }
    count == active
}

#[cfg(not(test))]
mod paging {
    extern "sysv64" {
        fn paging_global_lock_is_owned() -> u32;
    }

    pub fn owned() -> bool {
        let flags: u64;
        // SAFETY: reads RFLAGS, restoring the stack before leaving the block.
        unsafe { core::arch::asm!("pushfq", "pop {}", out(reg) flags, options(preserves_flags)) };
        // SAFETY: only query ownership with interrupts disabled.
        flags & 0x200 == 0 && unsafe { paging_global_lock_is_owned() != 0 }
    }

    pub fn guarded(base: u64, length: u64) -> bool {
        // SAFETY: only called with the global mutation lock and a checked interval.
        unsafe { crate::mm::alias_guard::paging_alias_guard_held_for_range(base, length) == 1 }
    }
}

// The layout is immutable after publication. Never borrow the whole header
// exclusively: another CPU can be checking the layout or spinning on lock.
unsafe fn locked(
    addr: u64, handle: u64, cache: u64, require_owner: bool,
    op: impl FnOnce(&mut [Entry], &mut u32, &mut u64) -> u32,
) -> u32 {
    let Some(header) = Span::record::<Registry>(addr) else { return INVALID };
    let ptr = addr as *mut Registry;
    // SAFETY: published header is resident and these fields never change.
    let (flags, reserved, entries, capacity) = unsafe {
        ((*ptr).flags, (*ptr).reserved, (*ptr).entries, (*ptr).capacity)
    };
    if flags != 1 || reserved != 0 {
        return INVALID;
    }
    let Some(table) = storage(header, entries, capacity) else { return INVALID };
    let separate = |r: Span| !header.overlaps(r) && !table.overlaps(r);
    let token = Span::record::<Handle>(handle);
    if handle != 0 && !token.is_some_and(separate) {
        return INVALID;
    }
    if cache != 0 {
        let Some(policy) = Span::record::<CachePolicyInfo>(cache) else { return INVALID };
        if !separate(policy) || token.is_some_and(|h| h.overlaps(policy)) {
            return INVALID;
        }
    }
    if require_owner && !paging::owned() {
        return LOCK;
    }
    // SAFETY: the aligned header lock is accessed atomically throughout its lifetime.
    let lock = unsafe { &(*ptr).lock };
    loop {
        match lock.compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed) {
            Ok(_) => break,
            Err(1) => core::hint::spin_loop(),
            Err(_) => return CORRUPT,
        }
    }
    // SAFETY: lock exclusively protects the counters and disjoint resident table.
    let (slots, active, next) = unsafe {
        (core::slice::from_raw_parts_mut(entries as *mut Entry, capacity as usize),
         &mut (*ptr).active, &mut (*ptr).next)
    };
    let status = if valid(slots, *active, *next) {
        op(slots, active, next)
    } else {
        CORRUPT
    };
    lock.store(0, Ordering::Release);
    status
}

/// # Safety
/// The initialized registry and its backing table must remain resident.
#[no_mangle]
pub unsafe extern "sysv64" fn mmio_registry_validate(addr: u64) -> u32 {
    // SAFETY: caller keeps registry storage live. No external records used.
    u32::from(unsafe { locked(addr, 0, 0, false, |_, _, _| OK) } == OK)
}

/// # Safety
/// Caller keeps registry storage resident and supplies a writable output handle.
#[no_mangle]
pub unsafe extern "sysv64" fn mmio_registry_claim(
    addr: u64, base: u64, length: u64, owner: u64, kind: u32, out: u64,
) -> u32 {
    let Some(range) = Span::new(base, length, 4095) else { return INVALID };
    if owner == 0 || !(1..=6).contains(&kind) || out == 0 {
        return INVALID;
    }
    let claim = |slots: &mut [Entry], active: &mut u32, next: &mut u64| {
        if !paging::guarded(base, length) {
            return GUARD;
        }
        if slots.iter().any(|e| e.span().is_some_and(|s| s.overlaps(range))) {
            return CONFLICT;
        }
        let Some((slot, entry)) = slots.iter_mut().enumerate().find(|(_, e)| e.flags == 0)
            else { return CAPACITY };
        let Some(successor) = next.checked_add(1) else { return GENERATION };
        let generation = *next;
        *entry = Entry { base, length, owner, generation, kind, flags: 1, reserved: 0 };
        *next = successor;
        *active += 1;
        // SAFETY: locked checked the writable output for alignment and overlap.
        unsafe { (out as *mut Handle).write(Handle { slot: slot as u32, reserved: 0, generation, owner }) };
        OK
    };
    // SAFETY: caller supplies live registry and output storage.
    unsafe { locked(addr, out, 0, true, claim) }
}

fn matches(entry: &Entry, h: Handle) -> bool {
    h.reserved == 0 && entry.flags == 1 && entry.generation == h.generation && entry.owner == h.owner
}

/// # Safety
/// Caller keeps registry storage resident and supplies a readable, writable handle.
#[no_mangle]
pub unsafe extern "sysv64" fn mmio_registry_release(addr: u64, handle: u64) -> u32 {
    if handle == 0 {
        return INVALID;
    }
    let release = |slots: &mut [Entry], active: &mut u32, _: &mut u64| {
        // SAFETY: locked checked the caller's handle before invoking this operation.
        let h = unsafe { (handle as *const Handle).read() };
        let Some(e) = slots.get_mut(h.slot as usize).filter(|e| matches(e, h))
            else { return STALE };
        if !paging::guarded(e.base, e.length) {
            return GUARD;
        }
        *e = Entry::default();
        *active -= 1;
        // SAFETY: the matched handle is writable and disjoint from the table.
        unsafe { (handle as *mut Handle).write(Handle::default()) };
        OK
    };
    // SAFETY: caller keeps all storage live through release.
    unsafe { locked(addr, handle, 0, true, release) }
}

/// # Safety
/// Caller keeps registry storage and any supplied handle resident and stable.
#[no_mangle]
pub unsafe extern "sysv64" fn mmio_registry_authorize_mapping(
    addr: u64, handle: u64, base: u64, length: u64, flags: u32, cache: u64,
) -> u32 {
    let Some(range) = Span::new(base, length, 4095) else { return INVALID };
    if Span::record::<Registry>(addr).is_none() {
        return INVALID;
    }
    const MASK: u32 = PAGING_MAP_FLAG_WRITE | PAGING_MAP_FLAG_USER | PAGING_MAP_FLAG_NX
        | PAGING_MAP_FLAG_LARGE_2M | PAGING_MAP_FLAG_CACHE_MASK;
    let mode = flags & PAGING_MAP_FLAG_CACHE_MASK;
    if flags & !MASK != 0 || cache == 0 {
        return POLICY;
    }
    // Without a handle, only the frame buffer has a mode: write combining.
    let allowed = mode == PAGING_MAP_FLAG_CACHE_MASK || handle == 0 && mode == PAGING_MAP_FLAG_PWT;
    if (handle != 0 || mode != 0) && (!allowed
        || flags & PAGING_MAP_FLAG_USER != 0 || flags & PAGING_MAP_FLAG_NX == 0)
    {
        return POLICY;
    }
    let authorize = |slots: &mut [Entry], _: &mut u32, _: &mut u64| {
        if handle == 0 {
            return if slots.iter().any(|e| e.span().is_some_and(|s| s.overlaps(range))) {
                CONFLICT
            } else {
                OK
            };
        }
        // SAFETY: the live handle passed all layout checks before locking.
        let h = unsafe { (handle as *const Handle).read() };
        let Some(e) = slots.get(h.slot as usize).filter(|e| matches(e, h))
            else { return STALE };
        // Validation already proved all other entries disjoint from this one.
        if e.span().is_some_and(|s| s.0 <= range.0 && range.1 <= s.1) { OK } else { CONFLICT }
    };
    // SAFETY: caller keeps the registry and optional handle live for this call.
    unsafe { locked(addr, handle, cache, true, authorize) }
}

#[cfg(test)]
mod paging {
    use std::cell::Cell;
    std::thread_local! {
        pub static OWNER: Cell<bool> = const { Cell::new(true) };
        pub static RANGE: Cell<(u64, u64)> = const { Cell::new((4096, 4096)) };
    }
    pub fn owned() -> bool { OWNER.get() }
    pub fn guarded(base: u64, length: u64) -> bool { RANGE.get() == (base, length) }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn address<T>(value: &mut T) -> u64 { value as *mut T as u64 }

    #[test]
    fn same_kind_reuse_never_revives_a_handle() {
        let mut header = Registry::default();
        let mut entry = Entry::default();
        let mut token = Handle::default();
        let r = address(&mut header);
        let h = address(&mut token);
        // SAFETY: all three records are live and disjoint for the entire transaction.
        unsafe {
            assert_eq!(mmio_registry_init(r, address(&mut entry), 1), OK);
            for generation in 1..=8 {
                assert_eq!(mmio_registry_claim(r, 4096, 4096, 42, 1, h), OK);
                assert_eq!(token.generation, generation);
                assert_eq!(mmio_registry_validate(r), 1);
                let mut stale = token;
                if generation > 1 {
                    stale.generation -= 1;
                    assert_eq!(mmio_registry_release(r, address(&mut stale)), STALE);
                }
                assert_eq!(mmio_registry_release(r, h), OK);
                assert_eq!(token, Handle::default());
                assert!(entry == Entry::default());
            }
            header.next = u64::MAX;
            assert_eq!(mmio_registry_claim(r, 4096, 4096, 42, 1, h), GENERATION);
            assert_eq!(header.active, 0);
            assert_eq!(token, Handle::default());
        }
    }

    #[test]
    fn lock_and_range_failures_leave_the_claim_intact() {
        let mut header = Registry::default();
        let mut entry = Entry::default();
        let mut token = Handle::default();
        let r = address(&mut header);
        let h = address(&mut token);
        // SAFETY: the fixture owns the header, entry and handle throughout.
        unsafe {
            assert_eq!(mmio_registry_init(r, address(&mut entry), 1), OK);
            paging::OWNER.set(false);
            header.lock.store(2, Ordering::Relaxed);
            assert_eq!(mmio_registry_claim(r, 4096, 4096, 1, 2, h), LOCK);
            paging::OWNER.set(true);
            assert_eq!(mmio_registry_claim(r, 4096, 4096, 1, 2, h), CORRUPT);
            header.lock.store(0, Ordering::Relaxed);
            assert_eq!(mmio_registry_claim(r, 4096, 8192, 1, 2, h), GUARD);
            assert_eq!(mmio_registry_claim(r, 4096, 4096, 1, 2, h), OK);
            let saved = token;
            paging::RANGE.set((8192, 4096));
            assert_eq!(mmio_registry_release(r, h), GUARD);
            assert_eq!(mmio_registry_claim(r, 8192, 4096, 1, 2, h), CAPACITY);
            paging::OWNER.set(false);
            assert_eq!(mmio_registry_release(r, h), LOCK);
            assert_eq!(token, saved);
            assert_eq!(mmio_registry_validate(r), 1);
            assert_eq!(header.active, 1);
        }
    }

    #[test]
    fn mapping_requires_live_containment_or_no_overlap() {
        let mut header = Registry::default();
        let mut entry = Entry::default();
        let mut token = Handle::default();
        let mut policy = CachePolicyInfo::default();
        let r = address(&mut header);
        let h = address(&mut token);
        let c = address(&mut policy);
        let uc = PAGING_MAP_FLAG_NX | PAGING_MAP_FLAG_CACHE_MASK;
        // SAFETY: all records remain allocated, including rejected alias cases.
        unsafe {
            assert_eq!(mmio_registry_init(r, address(&mut entry), 1), OK);
            assert_eq!(mmio_registry_claim(r, 4096, 4096, 42, 3, h), OK);
            let map = |handle, base, flags, cache| {
                mmio_registry_authorize_mapping(r, handle, base, 4096, flags, cache)
            };
            assert_eq!(map(h, 4096, uc, c), OK);
            assert_eq!(map(h, 4096, uc, h), INVALID);
            assert_eq!(map(h, 4096, uc, 0), POLICY);
            assert_eq!(map(h, 8192, uc, c), CONFLICT);
            assert_eq!(map(0, 4096, 0, c), CONFLICT);
            assert_eq!(map(0, 8192, 0, c), OK);
            assert_eq!(map(0, 8192, uc, c), OK);
            let wc = PAGING_MAP_FLAG_NX | PAGING_MAP_FLAG_PWT;
            assert_eq!((map(0, 8192, wc, c), map(0, 8192, PAGING_MAP_FLAG_PWT, c)), (OK, POLICY));
            assert_eq!((map(h, 4096, wc, c), map(0, 4096, wc, c)), (POLICY, CONFLICT));
            for flags in [0, uc | PAGING_MAP_FLAG_USER, PAGING_MAP_FLAG_CACHE_MASK, uc | 64] {
                assert_eq!(map(h, 4096, flags, c), POLICY);
            }
            paging::OWNER.set(false);
            assert_eq!(map(h, 4096, uc, c), LOCK);
            paging::OWNER.set(true);
            token.owner = 7;
            assert_eq!(map(h, 4096, uc, c), STALE);
            header.active = 0;
            assert_eq!(map(h, 4096, uc, c), CORRUPT);
            assert_eq!(mmio_registry_validate(r), 0);
        }
    }

    #[test]
    fn reject_duplicate_generations_overlaps_and_dirty_free_slots() {
        let first = Entry { base: 4096, length: 4096, owner: 1, generation: 1,
                            kind: 3, flags: 1, reserved: 0 };
        let mut second = Entry { base: 8192, generation: 2, ..first };
        assert!(valid(&[first, second], 2, 3));
        second.generation = 1;
        assert!(!valid(&[first, second], 2, 3));
        second.generation = 2;
        second.base = 4096;
        assert!(!valid(&[first, second], 2, 3));
        second.flags = 0;
        assert!(!valid(&[first, second], 1, 3));
    }
}
