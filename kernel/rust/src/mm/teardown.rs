//! Bounded teardown of a retired, never-activated address space (ported from
//! `kernel/mm/paging_teardown.asm`).
//!
//! Each step removes at most `page_budget` ledger-backed 4-KiB leaves by
//! calling `paging_space_unmap_page` for the first ledger row, then invokes
//! `paging_root_set_finalize_retired` once the ledger is empty. The global
//! mutation lock is held only while validating and snapshotting the next row;
//! every child call takes the lock itself. The controller never walks the
//! tree, splits huge leaves, frees data pages or releases caller metadata:
//! any residual root entry makes the finalizer refuse, the root stays
//! registered and allocated, and the step reports RESIDUAL.

use core::mem::size_of;
use core::ptr;

use super::records::{
    PagingInfo, PagingRootDescriptor, PagingRootSetFinalizeContext, PagingRootSetInfo, PagingSpaceContext,
    PagingSpaceInfo, PagingSpaceMapping, PagingSpaceUnmapContext, PAGING_ROOT_SET_FINALIZE_CONTEXT_VALID,
    PAGING_ROOT_SET_MAX_ROOTS, PAGING_ROOT_SET_STATUS_LEAKED, PAGING_ROOT_SET_STATUS_NOT_EMPTY,
    PAGING_SPACE_ERROR_UNMAP_POLICY, PAGING_SPACE_ERROR_UNMAP_TABLE, PAGING_SPACE_FLAG_RETIRING,
    PAGING_SPACE_FLAG_TLB_FLUSH_REQUIRED, PAGING_SPACE_FLAG_VALID, PAGING_SPACE_UNMAP_CONTEXT_VALID,
};

pub const CONTEXT_VALID: u32 = 1;
pub const MAX_PAGES_PER_STEP: u32 = 256;

pub const STATUS_COMPLETE: u32 = 0;
pub const STATUS_IN_PROGRESS: u32 = 1;
pub const STATUS_INVALID: u32 = 2;
pub const STATUS_STATE: u32 = 3;
pub const STATUS_LOCKED: u32 = 4;
pub const STATUS_UNMAP: u32 = 5;
pub const STATUS_LEAKED: u32 = 6;
pub const STATUS_RESIDUAL: u32 = 7;
pub const STATUS_FINALIZE: u32 = 8;
pub const STATUS_OVERFLOW: u32 = 9;
pub const STATUS_METADATA: u32 = 10;
pub const STATUS_UNSUPPORTED: u32 = 11;

pub const STATE_READY: u32 = 0;
pub const STATE_IN_PROGRESS: u32 = 1;
pub const STATE_BLOCKED: u32 = 2;
pub const STATE_COMPLETE: u32 = 3;

/// `PAGING_SPACE_TEARDOWN_CONTEXT` (72 bytes, include/paging_teardown.inc).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TeardownContext {
    pub space_info: u64,
    pub space_context: u64,
    pub unmap_context: u64,
    pub finalize_context: u64,
    pub page_budget: u32,
    pub flags: u32,
    pub pages_unmapped: u64,
    pub tables_reclaimed: u64,
    pub last_status: u32,
    pub last_detail: u32,
    pub state: u32,
    pub reserved: u32,
}

const _: () = assert!(size_of::<TeardownContext>() == 72);

const CONTEXT_BYTES: u32 = size_of::<TeardownContext>() as u32;
const INFO_BYTES: u32 = size_of::<PagingSpaceInfo>() as u32;
const SPACE_BYTES: u32 = size_of::<PagingSpaceContext>() as u32;
const UNMAP_BYTES: u32 = size_of::<PagingSpaceUnmapContext>() as u32;
const FINALIZE_BYTES: u32 = size_of::<PagingRootSetFinalizeContext>() as u32;
const PAGING_INFO_BYTES: u32 = size_of::<PagingInfo>() as u32;
const ROOT_SET_BYTES: u32 = size_of::<PagingRootSetInfo>() as u32;
const MAPPING_BYTES: u64 = size_of::<PagingSpaceMapping>() as u64;
const DESCRIPTOR_BYTES: u64 = size_of::<PagingRootDescriptor>() as u64;
const RETIRED_FLAGS: u32 = PAGING_SPACE_FLAG_VALID | PAGING_SPACE_FLAG_TLB_FLUSH_REQUIRED | PAGING_SPACE_FLAG_RETIRING;

/// The kernel services the controller calls; tests supply fakes.
pub trait TeardownPlatform {
    fn lock_address(&self) -> u64;
    fn interrupts_enabled(&self) -> bool;
    fn try_acquire(&mut self) -> bool;
    fn release(&mut self);
    /// `paging_space_ranges_disjoint` (lengths zero-extended from 32 bits,
    /// as the NASM passed them).
    fn disjoint(&mut self, a: u64, a_len: u64, b: u64, b_len: u64) -> bool;
    fn validate_pair(&mut self, info: u64, space: u64) -> u32;
    fn validate_ledger(&mut self, info: u64, space: u64) -> u32;
    fn root_set_valid(&mut self, root_set: u64) -> bool;
    fn unmap_page(&mut self, info: u64, unmap: u64, virtual_address: u64, owner: u32) -> u32;
    fn finalize(&mut self, finalize: u64) -> u32;
}

/// A record pointer: nonzero, 8-byte aligned, end inside the address space.
fn record(address: u64, bytes: u32) -> bool {
    address != 0 && address % 8 == 0 && address.checked_add(u64::from(bytes)).is_some()
}

fn aligned(address: u64) -> bool {
    address != 0 && address % 8 == 0
}

/// # Safety
/// `address` must name a readable `T`.
unsafe fn load<T: Copy>(address: u64) -> T {
    // SAFETY: caller contract.
    unsafe { ptr::read(address as *const T) }
}

struct Step {
    ctx: *mut TeardownContext,
    held: bool,
}

impl Step {
    /// # Safety
    /// `ctx` was validated as a writable context.
    unsafe fn record(&mut self, status: u32, detail: Option<u32>, state: u32) {
        // SAFETY: the validated context record.
        unsafe {
            (*self.ctx).last_status = status;
            if let Some(detail) = detail {
                (*self.ctx).last_detail = detail;
            }
            (*self.ctx).state = state;
        }
    }

    fn unlock<P: TeardownPlatform>(&mut self, platform: &mut P) {
        if self.held {
            platform.release();
            self.held = false;
        }
    }

    /// `.unlock_error`: status and detail both carry `status`; BLOCKED.
    unsafe fn fail<P: TeardownPlatform>(&mut self, platform: &mut P, status: u32) -> u32 {
        // SAFETY: forwarded context contract.
        unsafe { self.record(status, Some(status), STATE_BLOCKED) };
        self.unlock(platform);
        status
    }

    unsafe fn leaked<P: TeardownPlatform>(&mut self, platform: &mut P) -> u32 {
        // SAFETY: forwarded context contract.
        unsafe { self.record(STATUS_LEAKED, Some(PAGING_SPACE_ERROR_UNMAP_TABLE), STATE_BLOCKED) };
        self.unlock(platform);
        STATUS_LEAKED
    }
}

/// Run one bounded teardown step for `context` (`PAGING_SPACE_TEARDOWN_CONTEXT*`).
///
/// # Safety
/// Requires IF=0 and the BSP-only global mutation-lock model; every record
/// the context names must be readable and the context writable.
pub unsafe fn step<P: TeardownPlatform>(platform: &mut P, context: u64) -> u32 {
    if !record(context, CONTEXT_BYTES) {
        return STATUS_INVALID;
    }
    // SAFETY: a validated context address (caller contract).
    let c: TeardownContext = unsafe { load(context) };
    if c.flags != CONTEXT_VALID || c.reserved != 0 {
        return STATUS_INVALID;
    }
    match c.state {
        STATE_COMPLETE => return STATUS_COMPLETE,
        STATE_READY | STATE_IN_PROGRESS | STATE_BLOCKED => {}
        _ => return STATUS_INVALID,
    }
    if c.page_budget == 0 || c.page_budget > MAX_PAGES_PER_STEP {
        return STATUS_INVALID;
    }
    let (info, space, unmap, fin) = (c.space_info, c.space_context, c.unmap_context, c.finalize_context);
    if !record(info, INFO_BYTES) || !record(space, SPACE_BYTES) || !record(unmap, UNMAP_BYTES) || !record(fin, FINALIZE_BYTES) {
        return STATUS_INVALID;
    }
    let mut s = Step { ctx: context as *mut TeardownContext, held: false };
    // SAFETY: validated record addresses (caller contract).
    unsafe { run(platform, &mut s, context, info, space, unmap, fin, c.page_budget) }
}

#[allow(clippy::too_many_arguments)]
unsafe fn run<P: TeardownPlatform>(
    platform: &mut P,
    s: &mut Step,
    context: u64,
    info: u64,
    space: u64,
    unmap: u64,
    fin: u64,
    budget: u32,
) -> u32 {
    // SAFETY (whole body): every address was validated as a readable record
    // of its type by `step`, or is read from such a record after its own
    // validation below; the context is writable.
    unsafe {
        // Child contexts must describe the same retired address space and root.
        let u: PagingSpaceUnmapContext = load(unmap);
        let f: PagingRootSetFinalizeContext = load(fin);
        let i: PagingSpaceInfo = load(info);
        let sc: PagingSpaceContext = load(space);
        if u.space_context != space
            || u.flags != PAGING_SPACE_UNMAP_CONTEXT_VALID
            || u.reserved != 0
            || u.writable_alias_resolver == 0
            || u.release_table_page == 0
            || f.flags != PAGING_ROOT_SET_FINALIZE_CONTEXT_VALID
            || f.reserved != 0
            || f.space_info != info
            || f.space_context != space
            || i.root_physical != f.root_physical
            || f.release_root_page == 0
            || !aligned(f.root_set)
            || !aligned(sc.target_paging_info)
            || !aligned(sc.active_paging_info)
        {
            return s.fail(platform, STATUS_METADATA);
        }
        let root_set = f.root_set;
        // Caller control data must be disjoint.
        let pairs = [
            (context, CONTEXT_BYTES, info, INFO_BYTES),
            (context, CONTEXT_BYTES, space, SPACE_BYTES),
            (context, CONTEXT_BYTES, unmap, UNMAP_BYTES),
            (context, CONTEXT_BYTES, fin, FINALIZE_BYTES),
            (context, CONTEXT_BYTES, sc.target_paging_info, PAGING_INFO_BYTES),
            (context, CONTEXT_BYTES, sc.active_paging_info, PAGING_INFO_BYTES),
            (context, CONTEXT_BYTES, root_set, ROOT_SET_BYTES),
            (context, CONTEXT_BYTES, platform.lock_address(), 8),
            (unmap, UNMAP_BYTES, fin, FINALIZE_BYTES),
        ];
        for (a, a_len, b, b_len) in pairs {
            if !platform.disjoint(a, u64::from(a_len), b, u64::from(b_len)) {
                return s.fail(platform, STATUS_METADATA);
            }
        }
        // BSP-only: all child operations share the lock and need IF=0.
        if platform.interrupts_enabled() || !platform.try_acquire() {
            return STATUS_LOCKED;
        }
        s.held = true;
        // Validate the retired pair, ledger, sealed root set and arrays.
        if platform.validate_pair(info, space) != 0 {
            return s.fail(platform, STATUS_STATE);
        }
        let i: PagingSpaceInfo = load(info);
        if i.flags != RETIRED_FLAGS {
            return s.fail(platform, STATUS_STATE);
        }
        if i.table_page_release_failures != 0 {
            return s.leaked(platform);
        }
        if platform.validate_ledger(info, space) != 0 || !platform.root_set_valid(root_set) {
            return s.fail(platform, STATUS_METADATA);
        }
        let i: PagingSpaceInfo = load(info);
        let mappings = i.mappings_pointer;
        let map_bytes = u64::from(i.mapping_capacity) * MAPPING_BYTES;
        if mappings.checked_add(map_bytes).is_none() {
            return s.fail(platform, STATUS_METADATA);
        }
        let set: PagingRootSetInfo = load(root_set);
        let roots = set.roots_pointer;
        if !aligned(roots) || set.capacity > PAGING_ROOT_SET_MAX_ROOTS {
            return s.fail(platform, STATUS_METADATA);
        }
        let root_bytes = u64::from(set.capacity) * DESCRIPTOR_BYTES;
        if roots.checked_add(root_bytes).is_none() {
            return s.fail(platform, STATUS_METADATA);
        }
        // The progress record must not alias either mutable array or any
        // structure the children may compact (32-bit lengths, as before).
        let (map_len, root_len) = (map_bytes as u32, root_bytes as u32);
        let arrays = [
            (context, CONTEXT_BYTES, mappings, map_len),
            (context, CONTEXT_BYTES, roots, root_len),
            (mappings, map_len, roots, root_len),
            (roots, root_len, unmap, UNMAP_BYTES),
        ];
        for (a, a_len, b, b_len) in arrays {
            if !platform.disjoint(a, u64::from(a_len), b, u64::from(b_len)) {
                return s.fail(platform, STATUS_METADATA);
            }
        }
        let mut steps: u32 = 0;
        let mut first = true;
        loop {
            if !first {
                // Re-enter validation and snapshot for the next first row.
                if !platform.try_acquire() {
                    s.record(STATUS_LOCKED, Some(0), STATE_IN_PROGRESS);
                    return STATUS_LOCKED;
                }
                s.held = true;
                if platform.validate_pair(info, space) != 0 {
                    return s.fail(platform, STATUS_STATE);
                }
                if platform.validate_ledger(info, space) != 0 || !platform.root_set_valid(root_set) {
                    return s.fail(platform, STATUS_METADATA);
                }
                if load::<PagingSpaceInfo>(info).table_page_release_failures != 0 {
                    return s.leaked(platform);
                }
            }
            let i: PagingSpaceInfo = load(info);
            if i.mapping_count == 0 {
                // The finalizer checks all root entries, so untracked leaves
                // (the 2-MiB direct map) refuse false success.
                s.unlock(platform);
                let status = platform.finalize(fin);
                if status == 0 {
                    s.record(STATUS_COMPLETE, Some(0), STATE_COMPLETE);
                    return STATUS_COMPLETE;
                }
                (*s.ctx).last_detail = status;
                return match status {
                    PAGING_ROOT_SET_STATUS_NOT_EMPTY => {
                        s.record(STATUS_RESIDUAL, None, STATE_BLOCKED);
                        STATUS_RESIDUAL
                    }
                    PAGING_ROOT_SET_STATUS_LEAKED => s.leaked(platform),
                    _ => {
                        s.record(STATUS_FINALIZE, None, STATE_BLOCKED);
                        STATUS_FINALIZE
                    }
                };
            }
            // Snapshot the first row; the child revalidates it under the lock.
            let row: PagingSpaceMapping = load(if first { mappings } else { i.mappings_pointer });
            if row.virtual_base & 0xFFF != 0 || row.owner_id == 0 {
                return s.fail(platform, STATUS_METADATA);
            }
            let c: TeardownContext = load(context);
            if c.pages_unmapped == u64::MAX || c.tables_reclaimed > u64::MAX - 4 {
                return s.fail(platform, STATUS_OVERFLOW);
            }
            s.unlock(platform);
            let status = platform.unmap_page(info, unmap, row.virtual_base, row.owner_id);
            if status != 0 {
                (*s.ctx).last_detail = status;
                let result = if status == PAGING_SPACE_ERROR_UNMAP_POLICY { STATUS_UNSUPPORTED } else { STATUS_UNMAP };
                s.record(result, None, STATE_BLOCKED);
                return result;
            }
            (*s.ctx).pages_unmapped = (*s.ctx).pages_unmapped.wrapping_add(1);
            let u: PagingSpaceUnmapContext = load(unmap);
            if u.reclaimed_count > 4 {
                // At most four non-root tables in 5-level paging.
                s.record(STATUS_METADATA, None, STATE_BLOCKED);
                return STATUS_METADATA;
            }
            match (*s.ctx).tables_reclaimed.checked_add(u64::from(u.reclaimed_count)) {
                Some(total) => (*s.ctx).tables_reclaimed = total,
                None => {
                    s.record(STATUS_OVERFLOW, None, STATE_BLOCKED);
                    return STATUS_OVERFLOW;
                }
            }
            if u.leaked_count != 0 || load::<PagingSpaceInfo>(info).table_page_release_failures != 0 {
                return s.leaked(platform);
            }
            steps += 1;
            if steps >= budget {
                s.record(STATUS_IN_PROGRESS, Some(0), STATE_IN_PROGRESS);
                return STATUS_IN_PROGRESS;
            }
            first = false;
        }
    }
}

#[cfg(not(test))]
mod kernel {
    use super::*;

    extern "sysv64" {
        static paging_global_mutation_lock: u64;
        fn paging_global_lock_try_acquire() -> u32;
        fn paging_global_lock_release();
        fn paging_space_ranges_disjoint(a: u64, a_len: u64, b: u64, b_len: u64) -> u32;
        fn paging_space_validate_pair(info: u64, space: u64) -> u32;
        fn paging_space_validate_ledger(info: u64, space: u64) -> u32;
        fn paging_root_set_validate_locked(info: *const PagingRootSetInfo) -> u32;
        fn paging_space_unmap_page(info: u64, unmap: u64, virtual_address: u64, owner: u32) -> u32;
        fn paging_root_set_finalize_retired(finalize: u64) -> u32;
    }

    struct Kernel;

    impl TeardownPlatform for Kernel {
        fn lock_address(&self) -> u64 {
            let address: u64;
            // SAFETY: computes a RIP-relative address; no memory access.
            unsafe {
                core::arch::asm!("lea {}, [rip + {}]", out(reg) address, sym paging_global_mutation_lock,
                    options(nomem, nostack, preserves_flags));
            }
            address
        }

        fn interrupts_enabled(&self) -> bool {
            let flags: u64;
            // SAFETY: reads RFLAGS.
            unsafe { core::arch::asm!("pushfq", "pop {}", out(reg) flags, options(preserves_flags)) };
            flags & 0x200 != 0
        }

        fn try_acquire(&mut self) -> bool {
            // SAFETY: the owner-recording global lock helper.
            unsafe { paging_global_lock_try_acquire() != 0 }
        }

        fn release(&mut self) {
            // SAFETY: called only while this step holds the lock.
            unsafe { paging_global_lock_release() }
        }

        fn disjoint(&mut self, a: u64, a_len: u64, b: u64, b_len: u64) -> bool {
            // SAFETY: pure range arithmetic.
            unsafe { paging_space_ranges_disjoint(a, a_len, b, b_len) != 0 }
        }

        fn validate_pair(&mut self, info: u64, space: u64) -> u32 {
            // SAFETY: read-only validation under the lock.
            unsafe { paging_space_validate_pair(info, space) }
        }

        fn validate_ledger(&mut self, info: u64, space: u64) -> u32 {
            // SAFETY: read-only validation under the lock.
            unsafe { paging_space_validate_ledger(info, space) }
        }

        fn root_set_valid(&mut self, root_set: u64) -> bool {
            // SAFETY: read-only validation under the lock.
            unsafe { paging_root_set_validate_locked(root_set as *const PagingRootSetInfo) != 0 }
        }

        fn unmap_page(&mut self, info: u64, unmap: u64, virtual_address: u64, owner: u32) -> u32 {
            // SAFETY: the child takes the lock and revalidates the row itself.
            unsafe { paging_space_unmap_page(info, unmap, virtual_address, owner) }
        }

        fn finalize(&mut self, finalize: u64) -> u32 {
            // SAFETY: the finalizer takes the lock and checks every root entry.
            unsafe { paging_root_set_finalize_retired(finalize) }
        }
    }

    /// Kernel ABI (unchanged): RDI = `PAGING_SPACE_TEARDOWN_CONTEXT*`;
    /// EAX = PAGING_TEARDOWN_STATUS_*.
    ///
    /// # Safety
    /// As for [`step`].
    #[no_mangle]
    pub unsafe extern "sysv64" fn paging_space_teardown_step(context: u64) -> u32 {
        // SAFETY: forwarded caller contract.
        unsafe { step(&mut Kernel, context) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct World {
        ctx: TeardownContext,
        info: PagingSpaceInfo,
        space: PagingSpaceContext,
        unmap: PagingSpaceUnmapContext,
        fin: PagingRootSetFinalizeContext,
        target: PagingInfo,
        active: PagingInfo,
        set: PagingRootSetInfo,
        roots: [PagingRootDescriptor; 2],
        rows: [PagingSpaceMapping; 8],
        lock: u64,
    }

    struct Fake {
        world: *mut World,
        held: bool,
        lock_busy_after: Option<usize>,
        acquires: usize,
        residual: bool,
        unmap_status: u32,
        leak_on: Option<u64>,
        calls: Vec<String>,
    }

    fn a<T>(r: &T) -> u64 {
        r as *const T as u64
    }

    impl TeardownPlatform for Fake {
        fn lock_address(&self) -> u64 {
            // SAFETY: the test world outlives the fake.
            unsafe { a(&(*self.world).lock) }
        }
        fn interrupts_enabled(&self) -> bool {
            false
        }
        fn try_acquire(&mut self) -> bool {
            assert!(!self.held);
            self.acquires += 1;
            if self.lock_busy_after.is_some_and(|n| self.acquires > n) {
                return false;
            }
            self.held = true;
            true
        }
        fn release(&mut self) {
            assert!(self.held);
            self.held = false;
        }
        fn disjoint(&mut self, x: u64, xl: u64, y: u64, yl: u64) -> bool {
            x + xl <= y || y + yl <= x
        }
        fn validate_pair(&mut self, _: u64, _: u64) -> u32 {
            assert!(self.held);
            0
        }
        fn validate_ledger(&mut self, _: u64, _: u64) -> u32 {
            0
        }
        fn root_set_valid(&mut self, _: u64) -> bool {
            true
        }
        fn unmap_page(&mut self, _: u64, _: u64, va: u64, owner: u32) -> u32 {
            assert!(!self.held);
            self.calls.push(format!("unmap {va:#x} {owner}"));
            if self.unmap_status != 0 {
                return self.unmap_status;
            }
            // SAFETY: the test world outlives the fake.
            let w = unsafe { &mut *self.world };
            let n = w.info.mapping_count as usize;
            w.rows.copy_within(1..n, 0);
            w.info.mapping_count -= 1;
            w.unmap.reclaimed_count = 1;
            w.unmap.leaked_count = u32::from(self.leak_on == Some(va));
            0
        }
        fn finalize(&mut self, _: u64) -> u32 {
            assert!(!self.held);
            self.calls.push("finalize".into());
            if self.residual { PAGING_ROOT_SET_STATUS_NOT_EMPTY } else { 0 }
        }
    }

    fn world(rows: usize) -> Box<World> {
        let mut w = Box::new(World {
            ctx: TeardownContext { page_budget: 2, flags: CONTEXT_VALID, ..Default::default() },
            info: PagingSpaceInfo { flags: RETIRED_FLAGS, root_physical: 0x5000, mapping_count: rows as u32, mapping_capacity: 8, ..Default::default() },
            space: PagingSpaceContext::default(),
            unmap: PagingSpaceUnmapContext { flags: PAGING_SPACE_UNMAP_CONTEXT_VALID, writable_alias_resolver: 1, release_table_page: 1, ..Default::default() },
            fin: PagingRootSetFinalizeContext { flags: PAGING_ROOT_SET_FINALIZE_CONTEXT_VALID, root_physical: 0x5000, release_root_page: 1, ..Default::default() },
            target: PagingInfo::default(),
            active: PagingInfo::default(),
            set: PagingRootSetInfo { capacity: 2, ..Default::default() },
            roots: [PagingRootDescriptor::default(); 2],
            rows: [PagingSpaceMapping::default(); 8],
            lock: 0,
        });
        for (n, row) in w.rows.iter_mut().enumerate().take(rows) {
            *row = PagingSpaceMapping { virtual_base: 0x40_0000 + n as u64 * 0x1000, page_count: 1, owner_id: 7, ..Default::default() };
        }
        w.ctx.space_info = a(&w.info);
        w.ctx.space_context = a(&w.space);
        w.ctx.unmap_context = a(&w.unmap);
        w.ctx.finalize_context = a(&w.fin);
        w.unmap.space_context = a(&w.space);
        w.fin.space_info = a(&w.info);
        w.fin.space_context = a(&w.space);
        w.fin.root_set = a(&w.set);
        w.space.target_paging_info = a(&w.target);
        w.space.active_paging_info = a(&w.active);
        w.info.mappings_pointer = a(&w.rows);
        w.set.roots_pointer = a(&w.roots);
        w
    }

    fn fake(w: &mut World) -> Fake {
        Fake { world: w, held: false, lock_busy_after: None, acquires: 0, residual: false, unmap_status: 0, leak_on: None, calls: Vec::new() }
    }

    fn run(w: &mut World, f: &mut Fake) -> u32 {
        // SAFETY: the test world holds every record.
        let status = unsafe { step(f, a(&w.ctx)) };
        assert!(!f.held, "lock leaked");
        status
    }

    #[test]
    fn steps_are_bounded_then_finalize() {
        let mut w = world(3);
        let mut f = fake(&mut w);
        assert_eq!(run(&mut w, &mut f), STATUS_IN_PROGRESS);
        assert_eq!((w.ctx.state, w.ctx.pages_unmapped, w.ctx.tables_reclaimed), (STATE_IN_PROGRESS, 2, 2));
        assert_eq!(run(&mut w, &mut f), STATUS_COMPLETE);
        assert_eq!((w.ctx.state, w.ctx.last_status, w.ctx.pages_unmapped), (STATE_COMPLETE, STATUS_COMPLETE, 3));
        assert_eq!(f.calls, ["unmap 0x400000 7", "unmap 0x401000 7", "unmap 0x402000 7", "finalize"]);
        assert_eq!(run(&mut w, &mut f), STATUS_COMPLETE);
    }

    #[test]
    fn residual_root_entries_block_completion() {
        let mut w = world(0);
        let mut f = fake(&mut w);
        f.residual = true;
        assert_eq!(run(&mut w, &mut f), STATUS_RESIDUAL);
        assert_eq!((w.ctx.state, w.ctx.last_detail), (STATE_BLOCKED, PAGING_ROOT_SET_STATUS_NOT_EMPTY));
    }

    #[test]
    fn unmap_failures_leaks_and_busy_locks_are_reported() {
        let mut w = world(2);
        let mut f = fake(&mut w);
        f.unmap_status = PAGING_SPACE_ERROR_UNMAP_POLICY;
        assert_eq!(run(&mut w, &mut f), STATUS_UNSUPPORTED);
        assert_eq!((w.ctx.state, w.ctx.last_detail), (STATE_BLOCKED, PAGING_SPACE_ERROR_UNMAP_POLICY));

        let mut w = world(2);
        let mut f = fake(&mut w);
        f.leak_on = Some(0x40_0000);
        assert_eq!(run(&mut w, &mut f), STATUS_LEAKED);
        assert_eq!(w.ctx.last_detail, PAGING_SPACE_ERROR_UNMAP_TABLE);

        let mut w = world(3);
        let mut f = fake(&mut w);
        f.lock_busy_after = Some(1);
        assert_eq!(run(&mut w, &mut f), STATUS_LOCKED);
        assert_eq!((w.ctx.state, w.ctx.pages_unmapped), (STATE_IN_PROGRESS, 1));
    }

    #[test]
    fn rejects_bad_contexts_metadata_and_overflow() {
        let mut w = world(1);
        let mut f = fake(&mut w);
        w.ctx.page_budget = 257;
        assert_eq!(run(&mut w, &mut f), STATUS_INVALID);
        w.ctx.page_budget = 1;
        w.fin.root_physical = 0x6000;
        assert_eq!(run(&mut w, &mut f), STATUS_METADATA);
        assert_eq!((w.ctx.state, w.ctx.last_detail), (STATE_BLOCKED, STATUS_METADATA));
        w.fin.root_physical = 0x5000;
        w.ctx.pages_unmapped = u64::MAX;
        assert_eq!(run(&mut w, &mut f), STATUS_OVERFLOW);
        w.ctx.pages_unmapped = 0;
        w.info.flags = PAGING_SPACE_FLAG_VALID;
        assert_eq!(run(&mut w, &mut f), STATUS_STATE);
        assert!(f.calls.is_empty());
        // SAFETY: a null context is rejected before any access.
        assert_eq!(unsafe { step(&mut f, 0) }, STATUS_INVALID);
    }
}
