//! Root inventory checks shared by the alias guard operations.

use super::records::{PagingInfo, PagingRootDescriptor, PagingRootSetInfo};
use crate::cache_policy::CachePolicyInfo;
use core::mem::{offset_of, size_of};

const ROOT_SET: u32 = 3;
const ROOT: u32 = 4;
const ACTIVE_ROOT: u32 = 5;
const MANIFEST_ERROR: u32 = 12;
const READY: u32 = 1;
const SEALED: u32 = 7;
const FIRMWARE: u32 = 1 | 2 | 8;
const KERNEL: u32 = 1 | 2 | 32;
const INACTIVE: u32 = 1 | 4;
const RETIRING: u32 = INACTIVE | 16;

#[derive(Clone, Copy, PartialEq)]
enum Operation { Begin, Seal, Verify, Refresh }

impl Operation {
    fn decode(code: u64, base: u64, len: u64) -> Option<Self> {
        match code {
            1 => Some(Self::Begin),
            3 if base == 0 && len == 0 => Some(Self::Seal),
            4 if base == 0 && len == 0 => Some(Self::Verify),
            5 if base != 0 && len != 0 => Some(Self::Refresh),
            _ => None,
        }
    }

    fn rebuild(self) -> bool {
        matches!(self, Self::Seal | Self::Refresh)
    }

    fn manifest_mode(self) -> u64 {
        match self {
            Self::Begin => 0,
            Self::Seal | Self::Refresh => 1,
            Self::Verify => 2,
        }
    }
}

#[derive(Clone, Copy)]
struct Region(u64, u64);

impl Region {
    fn array<T>(start: u64, count: u32) -> Option<Self> {
        if start == 0 || start & 7 != 0 {
            return None;
        }
        let end = start.checked_add(u64::from(count) * size_of::<T>() as u64)?;
        Some(Self(start, end))
    }

    fn overlaps(self, other: Self) -> bool {
        self.0 < other.1 && other.0 < self.1
    }
}

fn inventory(
    op: Operation, set: &PagingRootSetInfo, header: Region, ctx: Region, cache: Region,
) -> Result<[Region; 4], u32> {
    let flags = if op == Operation::Seal { READY } else { SEALED };
    if set.flags != flags || set.reserved0 != 0 || set.reserved1 != 0
        || set.count == 0 || set.count > set.capacity || set.capacity > 64 || set.generation == 0
    {
        return Err(ROOT_SET);
    }
    let table = Region::array::<PagingRootDescriptor>(set.roots_pointer, set.capacity).ok_or(ROOT_SET)?;
    let regions = [header, ctx, cache, table];
    for (i, region) in regions.iter().enumerate() {
        if regions.iter().take(i).any(|&other| region.overlaps(other)) {
            return Err(ROOT_SET);
        }
    }
    // The assembly ABI checks the entire table capacity for storage aliases,
    // but only the populated prefix when validating each PAGING_INFO.
    let used = Region::array::<PagingRootDescriptor>(set.roots_pointer, set.count).ok_or(ROOT_SET)?;
    Ok([header, ctx, cache, used])
}

fn valid_snapshot(info: &PagingInfo, bits: u32, cr0: u64, cr4: u64, efer: u64) -> bool {
    if info.flags & 1 == 0 || info.flags & !0xff != 0 || info.reserved != 0
        || info.cr0 != cr0 || info.cr4 != cr4 || info.efer != efer
        || info.physical_address_bits != bits || !(32..=52).contains(&bits)
    {
        return false;
    }
    let mask = ((1u64 << bits) - 1) & !4095;
    if info.root_physical != info.cr3_raw & mask || cr4 & (1 << 5) == 0
        || efer & (1 << 10) == 0 || (info.flags & 2 != 0) != (efer & (1 << 11) != 0)
    {
        return false;
    }
    let la57 = cr4 & (1 << 12) != 0;
    (info.flags & 4 != 0) == la57 && matches!(
        (la57, info.level_count, info.virtual_address_bits), (true, 5, 57) | (false, 4, 48)
    )
}

fn descriptor(
    row: &PagingRootDescriptor, regions: &[Region; 4], earlier: &[PagingRootDescriptor],
) -> Result<bool, u32> {
    if row.reserved != 0 || row.table_resolver == 0 || row.table_owner_validator == 0 {
        return Err(ROOT);
    }
    let active = match row.flags {
        FIRMWARE | KERNEL => true,
        INACTIVE | RETIRING => false,
        _ => return Err(ROOT),
    };
    let record = Region::array::<PagingInfo>(row.paging_info, 1).ok_or(ROOT)?;
    if regions.iter().any(|&region| record.overlaps(region)) {
        return Err(ROOT);
    }
    for prev in earlier {
        let other = Region::array::<PagingInfo>(prev.paging_info, 1).ok_or(ROOT)?;
        if record.overlaps(other) {
            return Err(ROOT);
        }
    }
    Ok(active)
}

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
pub(super) struct Context {
    pub(super) root_set: u64,
    pub(super) visit_limit: u32,
    pub(super) flags: u32,
    pub(super) last_error: u32,
    pub(super) last_root_index: u32,
    pub(super) tables_scanned: u64,
    pub(super) reserved: u64,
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


// The root loop is shared by the kernel and host fixtures. The backend owns
// privileged reads, the page-table resolver and publication of the manifest.
trait Backend {
    fn current(&self, info: &PagingInfo, bits: u32) -> bool;
    fn active(&self, info: &PagingInfo) -> bool;
    fn uncached(&self, cache: &CachePolicyInfo, base: u64, length: u64) -> bool;
    fn walk(&self, info: &PagingInfo, row: &PagingRootDescriptor, request: &Request,
            tolerate: bool) -> Result<u32, u32>;
}

struct Request {
    op: Operation,
    base: u64,
    end: u64,
    limit: u32,
}

fn scan_error(status: u32) -> u32 {
    match status {
        1 => 9, // alias
        3 => 10, // visit limit
        4 => 6, // owner
        5 => 7, // resolver
        6 => MANIFEST_ERROR,
        _ => 8, // malformed page table
    }
}

unsafe fn walk_inventory(
    req: &Request, regions: &[Region; 4], rows: &[PagingRootDescriptor],
    ctx: &mut Context, cache: &CachePolicyInfo, backend: &impl Backend,
) -> Result<(), u32> {
    ctx.last_error = 0;
    ctx.last_root_index = u32::MAX;
    ctx.tables_scanned = 0;
    let mut active_count = 0;
    for (index, row) in rows.iter().enumerate() {
        let previous = rows.get(..index).ok_or(ROOT)?;
        let validate = || -> Result<_, u32> {
            let active = descriptor(row, regions, previous)?;
            // SAFETY: the checked descriptor refers to resident paging metadata.
            let info = unsafe { &*(row.paging_info as *const PagingInfo) };
            if !backend.current(info, cache.physical_address_bits) {
                return Err(ROOT);
            }
            for prev in previous {
                // SAFETY: earlier descriptors were validated in the same locked scan.
                let other = unsafe { &*(prev.paging_info as *const PagingInfo) };
                if other.root_physical == info.root_physical {
                    return Err(ROOT);
                }
            }
            Ok((info, active))
        };
        let (info, active) = validate().inspect_err(|_| ctx.last_root_index = index as u32)?;
        if active {
            active_count += 1;
            if !backend.active(info) {
                return Err(ACTIVE_ROOT);
            }
        }
        let tolerate = row.flags == FIRMWARE && req.op == Operation::Begin
            && backend.uncached(cache, req.base, req.end - req.base);
        let visited = backend.walk(info, row, req, tolerate).map_err(|status| {
            ctx.last_root_index = index as u32;
            scan_error(status)
        })?;
        ctx.tables_scanned = ctx.tables_scanned.checked_add(u64::from(visited)).ok_or(ROOT)?;
    }
    if active_count != 1 {
        return Err(ACTIVE_ROOT);
    }
    Ok(())
}

#[cfg(not(test))]
struct Kernel;

#[cfg(not(test))]
impl Backend for Kernel {
    fn current(&self, info: &PagingInfo, bits: u32) -> bool {
        let cr0: u64;
        let cr4: u64;
        let (lo, hi): (u32, u32);
        // SAFETY: read CR0, CR4 and IA32_EFER at CPL0 on the target processor.
        unsafe {
            core::arch::asm!("mov {}, cr0", "mov {}, cr4", "rdmsr",
                out(reg) cr0, out(reg) cr4, in("ecx") 0xc0000080u32,
                out("eax") lo, out("edx") hi, options(nostack, preserves_flags));
        }
        valid_snapshot(info, bits, cr0, cr4, u64::from(lo) | (u64::from(hi) << 32))
    }

    fn active(&self, info: &PagingInfo) -> bool {
        extern "sysv64" {
            fn paging_space_check_active_snapshot(active: u64) -> u32;
        }
        // SAFETY: the locked descriptor has a live checked snapshot.
        unsafe { paging_space_check_active_snapshot(info as *const _ as u64) == 0 }
    }

    fn uncached(&self, cache: &CachePolicyInfo, base: u64, length: u64) -> bool {
        // SAFETY: caller keeps the policy and its backing ranges resident.
        unsafe { crate::cache_policy::cache_policy_range_is_mtrr_uc(cache, base, length) == 0 }
    }

    fn walk(&self, info: &PagingInfo, row: &PagingRootDescriptor, req: &Request,
            tolerate: bool) -> Result<u32, u32> {
        // SAFETY: locked inventory provides stable records and trusted callbacks.
        unsafe { super::alias_scan::walk_root(info, row, req.base, req.end, req.limit,
                                               req.op.manifest_mode(), tolerate) }
    }
}

#[cfg(not(test))]
use super::manifest;

#[cfg(not(test))]
#[repr(C, align(64))]
struct LockWord(u64);

#[cfg(not(test))]
#[no_mangle]
static mut paging_global_mutation_lock: LockWord = LockWord(0);

#[cfg(not(test))]
#[no_mangle]
static mut paging_alias_guard_active: Transaction = Transaction {
    active: 0, base: 0, end: 0, cache: 0, context: 0, root_set: 0,
    generation: 0, roots: 0, count: 0, capacity: 0,
};

#[cfg(not(test))]
extern "sysv64" {
    fn paging_global_lock_is_owned() -> u32;
    fn paging_global_lock_try_acquire() -> u32;
    fn paging_global_lock_release();
}

#[cfg(not(test))]
fn interrupts_disabled() -> bool {
    let flags: u64;
    // SAFETY: balanced stack operations only read RFLAGS.
    unsafe { core::arch::asm!("pushfq", "pop {}", out(reg) flags, options(preserves_flags)) };
    flags & 0x200 == 0
}

#[cfg(not(test))]
fn owned_transaction() -> Option<*mut Transaction> {
    // SAFETY: check this CPU's lock ownership with interrupts disabled.
    if interrupts_disabled() && unsafe { paging_global_lock_is_owned() } != 0 {
        Some(transaction_ptr())
    } else {
        None
    }
}

fn transaction(req: &Request, cache: u64, context: u64, root_set: u64, set: &PagingRootSetInfo) -> Transaction {
    Transaction {
        active: 1, base: req.base, end: req.end, cache, context, root_set,
        generation: set.generation, roots: set.roots_pointer, count: set.count, capacity: set.capacity,
    }
}

#[cfg(not(test))]
fn transaction_ptr() -> *mut Transaction {
    let ptr: *mut Transaction;
    // SAFETY: compute the address of permanent kernel storage without a GOT entry.
    unsafe {
        core::arch::asm!("lea {}, [rip + {}]", out(reg) ptr, sym paging_alias_guard_active,
            options(nomem, nostack, preserves_flags));
    }
    ptr
}

#[cfg(not(test))]
unsafe fn locked_walk(
    req: &Request, cache: Region, context: Region, header: Region,
) -> Result<(), u32> {
    let ptr = header.0 as *mut PagingRootSetInfo;
    // SAFETY: the caller holds the mutation lock and keeps the header resident.
    let set = unsafe { ptr.read() };
    // SAFETY: this CPU owns the global mutation lock.
    let saved = unsafe { transaction_ptr().read() };
    if req.op == Operation::Refresh {
        if saved.active != 1 || saved.base != req.base || saved.end != req.end
            || saved.cache != cache.0 || saved.context != context.0 || saved.root_set != header.0
            || saved.generation != set.generation || saved.roots != set.roots_pointer
            || saved.count != set.count || saved.capacity != set.capacity
        {
            return Err(ROOT_SET);
        }
    } else if saved.active != 0 {
        return Err(ROOT_SET);
    }
    let regions = inventory(req.op, &set, header, context, cache)?;
    if req.op.rebuild() {
        // SAFETY: rebuilding unpublished storage under the mutation lock.
        unsafe { manifest::reset() };
    }
    // SAFETY: storage regions are live, aligned, bounded and pairwise disjoint.
    let (rows, ctx, policy) = unsafe {
        (core::slice::from_raw_parts(set.roots_pointer as *const PagingRootDescriptor, set.count as usize),
         &mut *(context.0 as *mut Context), &*(cache.0 as *const CachePolicyInfo))
    };
    let scan = Request {
        op: req.op, limit: req.limit,
        base: if req.op == Operation::Begin { req.base } else { 0 },
        end: if req.op == Operation::Begin { req.end } else { 0 },
    };
    // SAFETY: caller supplies trusted callbacks and resident metadata for the locked walk.
    unsafe { walk_inventory(&scan, &regions, rows, ctx, policy, &Kernel)? };
    // SAFETY: re-read the live header after all callback invocations.
    let after = unsafe { ptr.read_volatile() };
    if after.generation != set.generation || after.flags != set.flags {
        return Err(ROOT_SET);
    }
    match req.op {
        Operation::Begin => {
            let tx = transaction(req, cache.0, context.0, header.0, &after);
            // SAFETY: this CPU will retain the lock until matching END.
            unsafe { transaction_ptr().write(tx) };
        }
        Operation::Seal => {
            manifest::set_generation(after.generation);
            manifest::publish();
            // SAFETY: the locked, previously unsealed root set is writable.
            unsafe { (*ptr).flags = SEALED };
        }
        Operation::Refresh | Operation::Verify => {
            if req.op == Operation::Refresh {
                manifest::set_generation(after.generation);
            }
            // SAFETY: both paths own or borrow the mutation lock.
            if manifest::generation() != after.generation
                || unsafe { manifest::paging_alias_manifest_validate() }.success != 1
            {
                if req.op == Operation::Refresh {
                    manifest::invalidate();
                }
                return Err(MANIFEST_ERROR);
            }
            if req.op == Operation::Refresh {
                manifest::publish();
            }
        }
    }
    Ok(())
}

#[cfg(not(test))]
unsafe fn begin(op: Operation, base: u64, end: u64, cache: Region, context: Region) -> Result<(), u32> {
    // SAFETY: checked addresses denote initialized records. Copy only the fields
    // needed for the preflight before checking for overlap under the lock.
    let (flags, reserved, bits, cr0, pat, ctx_flags, ctx_reserved, limit, root_set) = unsafe {
        let p = cache.0 as *const CachePolicyInfo;
        let c = context.0 as *const Context;
        ((*p).flags, (*p).reserved0, (*p).physical_address_bits, (*p).cr0_snapshot,
         (*p).pat_msr, (*c).flags, (*c).reserved, (*c).visit_limit, (*c).root_set)
    };
    if flags & 11 != 11 || reserved != 0 || !(32..=52).contains(&bits) || end > 1u64 << bits
        || cr0 != crate::cache_policy::live_cr0() || pat != crate::cache_policy::live_pat()
        || ctx_flags != 1 || ctx_reserved != 0 || !(1..=262144).contains(&limit)
        || !interrupts_disabled()
    {
        return Err(1);
    }
    let header = Region::array::<PagingRootSetInfo>(root_set, 1).ok_or(1u32)?;
    let request = Request { op, base, end, limit };
    // SAFETY: check the current CPU with interrupts disabled.
    let borrowed = matches!(op, Operation::Verify | Operation::Refresh)
        && unsafe { paging_global_lock_is_owned() } == 1;
    if !borrowed {
        if op == Operation::Refresh {
            return Err(1);
        }
        // SAFETY: no nested acquisition. The helper fails if the lock is taken.
        if unsafe { paging_global_lock_try_acquire() } == 0 {
            return Err(2);
        }
    }
    // SAFETY: the mutation lock protects the root set and manifest.
    let result = unsafe { locked_walk(&request, cache, context, header) };
    if !borrowed && (result.is_err() || op != Operation::Begin) {
        // SAFETY: this call acquired the lock and did not open a transaction.
        unsafe { paging_global_lock_release() };
    }
    result
}

/// # Safety
/// Caller supplies resident records and trusted root callbacks, exclusively owns
/// the context and serializes startup and rebuilds. BEGIN retains the lock on
/// success. END must receive the original records and physical interval.
#[cfg(not(test))]
#[no_mangle]
pub unsafe extern "sysv64" fn paging_alias_guard_callback(
    operation: u64, base: u64, len: u64, cache: u64, context: u64,
) -> u32 {
    if operation == 2 {
        // SAFETY: caller keeps BEGIN metadata resident through END.
        return unsafe { paging_alias_guard_end(operation, base, len, cache, context) };
    }
    let Some(op) = Operation::decode(operation, base, len) else { return 0 };
    if op.rebuild() {
        manifest::invalidate();
    }
    let end = match op {
        Operation::Begin | Operation::Refresh => {
            let Some(end) = aligned_interval(base, len) else { return 0 };
            end
        }
        _ => 0,
    };
    if cache == 0 || cache & 7 != 0 {
        return 0;
    }
    let Some(ctx) = Region::array::<Context>(context, 1) else { return 0 };
    let result = Region::array::<CachePolicyInfo>(cache, 1).ok_or(1u32).and_then(|policy| {
        // SAFETY: caller keeps both records resident and supplies the kernel callbacks.
        unsafe { begin(op, base, end, policy, ctx) }
    });
    // SAFETY: the caller supplies an exclusive writable context through return.
    unsafe { (*(context as *mut Context)).last_error = result.err().unwrap_or(0) };
    u32::from(result.is_ok())
}

/// # Safety
/// Same contract as the callback. Refresh requires a matching, held BEGIN.
#[cfg(not(test))]
#[no_mangle]
pub unsafe extern "sysv64" fn paging_alias_guard_refresh_locked(
    operation: u64, base: u64, len: u64, cache: u64, context: u64,
) -> u32 {
    // SAFETY: forward the same validated caller contract.
    unsafe { paging_alias_guard_callback(operation, base, len, cache, context) }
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

#[cfg(test)]
mod inventory_tests {
    use super::*;

    struct Fixture {
        status: u32,
        visits: std::cell::Cell<u32>,
    }

    impl Backend for Fixture {
        fn current(&self, p: &PagingInfo, bits: u32) -> bool {
            valid_snapshot(p, bits, 0, 32, 1024)
        }
        fn active(&self, _: &PagingInfo) -> bool { true }
        fn uncached(&self, _: &CachePolicyInfo, _: u64, _: u64) -> bool { true }
        fn walk(&self, _: &PagingInfo, row: &PagingRootDescriptor, req: &Request,
                tolerate: bool) -> Result<u32, u32> {
            assert_eq!(tolerate, row.flags == FIRMWARE && req.op == Operation::Begin);
            self.visits.set(self.visits.get() + 1);
            if self.status == 0 { Ok(2) } else { Err(self.status) }
        }
    }

    fn info(page: u64) -> PagingInfo {
        PagingInfo { flags: 1, cr4: 32, efer: 1024, level_count: 4, virtual_address_bits: 48,
                     physical_address_bits: 36, cr3_raw: page, root_physical: page,
                     ..PagingInfo::default() }
    }

    #[test]
    fn inventory_visits_retiring_roots_and_rejects_duplicate_frames() {
        let first = info(4096);
        let other = info(8192);
        let duplicate = info(4096);
        let mut rows = [
            PagingRootDescriptor { flags: FIRMWARE, paging_info: &first as *const _ as u64,
                table_resolver: 1, table_owner_validator: 1, ..PagingRootDescriptor::default() },
            PagingRootDescriptor { flags: RETIRING, paging_info: &other as *const _ as u64,
                table_resolver: 1, table_owner_validator: 1, ..PagingRootDescriptor::default() },
        ];
        let req = Request { op: Operation::Begin, base: 4096, end: 8192, limit: 32 };
        let mut ctx = Context::default();
        let cache = CachePolicyInfo { physical_address_bits: 36, ..CachePolicyInfo::default() };
        let mut backend = Fixture { status: 0, visits: std::cell::Cell::new(0) };
        let regions = [Region(0, 0); 4];
        // SAFETY: descriptors point to live snapshots and the fixture supplies
        // simulated ownership, cache and resolver operations.
        unsafe {
            walk_inventory(&req, &regions, &rows, &mut ctx, &cache, &backend).unwrap();
            assert_eq!((backend.visits.get(), ctx.tables_scanned), (2, 4));
            rows[1].paging_info = &duplicate as *const _ as u64;
            assert_eq!(walk_inventory(&req, &regions, &rows, &mut ctx, &cache, &backend), Err(ROOT));
            assert_eq!(ctx.last_root_index, 1);
            for (status, error) in [(1, 9), (2, 8), (3, 10), (4, 6), (5, 7), (6, 12)] {
                backend.status = status;
                assert_eq!(walk_inventory(&req, &regions, &rows, &mut ctx, &cache, &backend), Err(error));
                assert_eq!(ctx.last_root_index, 0);
            }
        }
    }

    #[test]
    fn validate_mode_and_root_storage_before_scanning() {
        let mut set = PagingRootSetInfo { flags: READY, count: 1, capacity: 2, generation: 1,
                                         roots_pointer: 0x3000, ..PagingRootSetInfo::default() };
        let check = |op, set: &PagingRootSetInfo| {
            inventory(op, set, Region(0x1000, 0x1028), Region(0x2000, 0x2028), Region(0x3058, 0x30f0))
        };
        assert!(check(Operation::Seal, &set).is_err()); // spare slot overlaps cache
        set.capacity = 1;
        assert!(check(Operation::Seal, &set).is_ok());
        assert!(check(Operation::Refresh, &set).is_err());
        set.flags = SEALED;
        assert!(check(Operation::Verify, &set).is_ok());
        set.generation = 0;
        assert!(check(Operation::Begin, &set).is_err());
        assert!(Operation::decode(3, 4096, 0).is_none());
        assert!(Operation::decode(4, 0, 4096).is_none());
        assert!(Operation::decode(5, 0, 0).is_none());
        assert!(Operation::Refresh.rebuild());
        assert_eq!(Operation::Refresh.manifest_mode(), 1);
        assert_eq!(Operation::Verify.manifest_mode(), 2);
    }

    #[test]
    fn five_level_and_nx_flags_must_match_live_state() {
        let mut p = info(4096);
        assert!(valid_snapshot(&p, 36, 0, 32, 1024));
        p.level_count = 5;
        p.virtual_address_bits = 57;
        assert!(!valid_snapshot(&p, 36, 0, 32, 1024));
        p.flags |= 4;
        p.cr4 |= 1 << 12;
        assert!(valid_snapshot(&p, 36, 0, p.cr4, 1024));
        p.efer |= 1 << 11;
        assert!(!valid_snapshot(&p, 36, 0, p.cr4, p.efer));
        p.flags |= 2;
        assert!(valid_snapshot(&p, 36, 0, p.cr4, p.efer));
        p.cr3_raw = 8192;
        assert!(!valid_snapshot(&p, 36, 0, p.cr4, p.efer));
    }
}
