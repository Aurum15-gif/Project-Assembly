//! Read and finish the transaction established by paging_alias_guard_callback.
//! The begin path stores these contiguous fields starting at paging_alias_guard_active.

use super::records::PagingRootSetInfo;
use core::mem::{offset_of, size_of};

#[repr(C)]
#[derive(Default, Debug, PartialEq, Clone, Copy)]
struct Transaction {
    active: u64,
    base: u64,
    end: u64,
    cache: u64,
    context: u64,
    root_set: u64,
    generation: u64,
    roots: u64,
    count: u32,
    capacity: u32,
}

#[repr(C)]
#[derive(Default)]
struct Context {
    root_set: u64,
    visit_limit: u32,
    flags: u32,
    last_error: u32,
    last_root_index: u32,
    tables_scanned: u64,
    reserved: u64,
}

const _: () = {
    assert!(size_of::<Transaction>() == 72);
    assert!(offset_of!(Transaction, count) == 64);
    assert!(size_of::<Context>() == 40);
    assert!(offset_of!(Context, flags) == 12);
    assert!(offset_of!(Context, reserved) == 32);
};

fn interval(base: u64, length: u64) -> Option<u64> {
    if base == 0 || length == 0 {
        return None;
    }
    base.checked_add(length)
}

impl Transaction {
    fn covers(&self, base: u64, end: u64) -> bool {
        self.active == 1 && self.base == base && self.end == end
    }

    // On any mismatch retain both the transaction and the lock for recovery.
    unsafe fn finish(&mut self, base: u64, end: u64, cache: u64, context: u64) -> bool {
        if !self.covers(base, end) || cache != self.cache || context == 0
            || context != self.context || context & 7 != 0
        {
            return false;
        }
        // SAFETY: matched the exact resident context recorded by BEGIN.
        let ctx = unsafe { &*(context as *const Context) };
        if ctx.flags != 1 || ctx.reserved != 0 || ctx.root_set != self.root_set
            || self.root_set == 0 || self.root_set & 7 != 0
        {
            return false;
        }
        // SAFETY: root_set is still the resident root inventory from BEGIN.
        let set = unsafe { &*(self.root_set as *const PagingRootSetInfo) };
        if set.flags != 7 || set.reserved0 != 0 || set.reserved1 != 0
            || set.count != self.count || set.capacity != self.capacity
            || set.roots_pointer != self.roots || set.generation == 0
            || set.generation != self.generation
        {
            return false;
        }
        *self = Self::default();
        true
    }
}

#[cfg(not(test))]
fn owned_transaction() -> Option<*mut Transaction> {
    extern "sysv64" {
        fn paging_global_lock_is_owned() -> u32;
        static mut paging_alias_guard_active: Transaction;
    }
    let flags: u64;
    // SAFETY: read RFLAGS with balanced stack operations.
    unsafe { core::arch::asm!("pushfq", "pop {}", out(reg) flags, options(preserves_flags)) };
    // SAFETY: read the current processor's ownership while interrupts are disabled.
    if flags & 0x200 != 0 || unsafe { paging_global_lock_is_owned() } == 0 {
        return None;
    }
    let address: *mut Transaction;
    // SAFETY: compute the RIP-relative BSS address without dereferencing it.
    unsafe {
        core::arch::asm!("lea {}, [rip + {}]", out(reg) address, sym paging_alias_guard_active,
                         options(nomem, nostack, preserves_flags));
    }
    Some(address)
}

fn aligned_interval(base: u64, length: u64) -> Option<u64> {
    if (base | length) & 4095 != 0 {
        return None;
    }
    interval(base, length)
}

/// # Safety
/// Call on a processor with initialized paging lock state.
#[cfg(not(test))]
#[no_mangle]
pub unsafe extern "sysv64" fn paging_alias_guard_held_for_range(base: u64, length: u64) -> u32 {
    let Some(end) = aligned_interval(base, length) else { return 0 };
    let Some(tx) = owned_transaction() else { return 0 };
    // SAFETY: the current processor exclusively owns the transaction.
    u32::from(unsafe { (*tx).covers(base, end) })
}

/// # Safety
/// Entered by the guard callback for END. The BEGIN context and root inventory
/// must remain resident until the transaction has been successfully released.
#[cfg(not(test))]
#[no_mangle]
pub unsafe extern "sysv64" fn paging_alias_guard_end(
    _operation: u64, base: u64, length: u64, cache: u64, context: u64,
) -> u32 {
    extern "sysv64" {
        fn paging_global_lock_release();
    }
    let Some(end) = interval(base, length) else { return 0 };
    let Some(tx) = owned_transaction() else { return 0 };
    // SAFETY: ownership was just checked and the caller keeps BEGIN records live.
    if !unsafe { (*tx).finish(base, end, cache, context) } {
        return 0;
    }
    // SAFETY: still the lock owner. All transaction fields were cleared.
    unsafe { paging_global_lock_release() };
    1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn queries_require_complete_aligned_nonwrapping_ranges() {
        let tx = Transaction { active: 1, base: 4096, end: 12288, ..Transaction::default() };
        let held = |base, length| aligned_interval(base, length).is_some_and(|end| tx.covers(base, end));
        assert!(held(4096, 8192));
        assert!(!held(4096, 4096));
        assert!(!held(8192, 4096));
        for (base, length) in [(0, 4096), (4096, 0), (1, 4096), (4096, 1), (u64::MAX - 4095, 4096)] {
            assert_eq!(aligned_interval(base, length), None);
        }
    }

    #[test]
    fn only_exact_end_clears_the_transaction() {
        let set = PagingRootSetInfo { flags: 7, count: 2, capacity: 4, generation: 42,
                                     roots_pointer: 0x9000, ..PagingRootSetInfo::default() };
        let root_set = &set as *const _ as u64;
        let ctx = Context { root_set, flags: 1, ..Context::default() };
        let context = &ctx as *const _ as u64;
        let tx = Transaction { active: 1, base: 4096, end: 8192, cache: 8, context, root_set,
                               generation: 42, roots: 0x9000, count: 2, capacity: 4 };
        for mut changed in [
            Transaction { active: 0, ..tx }, Transaction { base: 0, ..tx },
            Transaction { end: 8193, ..tx }, Transaction { cache: 9, ..tx },
            Transaction { context: 0, ..tx }, Transaction { root_set: 0, ..tx },
            Transaction { generation: 43, ..tx }, Transaction { roots: 0, ..tx },
            Transaction { count: 1, ..tx }, Transaction { capacity: 5, ..tx },
        ] {
            let before = changed;
            // SAFETY: fixture retains the original context and root inventory.
            assert!(!unsafe { changed.finish(4096, 8192, 8, context) });
            assert_eq!(changed, before);
        }
        let mut current = tx;
        // SAFETY: the fixture owns both stable records.
        assert!(unsafe { current.finish(4096, 8192, 8, context) });
        assert_eq!(current, Transaction::default());
    }
}
