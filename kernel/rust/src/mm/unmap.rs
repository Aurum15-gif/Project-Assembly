//! One-page unmap for a private, never-activated address space (ported from
//! `kernel/mm/paging_unmap.asm`).
//!
//! The target root must be inactive, exclusive, unsealed and never activated.
//! The routine clears one verified 4-KiB PTE, prunes only empty intermediate
//! tables (never the root) and trims, removes or splits the address-space
//! ledger row. PCID 0 is reserved and the root was never loaded, so no target
//! TLB entries can exist and no INVLPG is issued. Global leaves and huge
//! leaves are refused. Data-page ownership is retained.
//!
//! Every callback and every possible failure completes before the first PTE
//! store; after it only stores, ledger updates, fences and best-effort table
//! releases remain. A failed release is counted as a leak: the detached page
//! stays owned and is never reused silently.

use core::mem::size_of;
use core::ptr;

use super::records::{
    PagingInfo, PagingResult, PagingSpaceContext, PagingSpaceInfo, PagingSpaceMapping, PagingSpaceUnmapContext,
    PAGING_RESULT_NO_EXECUTE, PAGING_RESULT_PRESENT, PAGING_RESULT_USER, PAGING_RESULT_WRITABLE,
    PAGING_SPACE_ERROR_UNMAP_POLICY, PAGING_SPACE_ERROR_UNMAP_TABLE, PAGING_SPACE_UNMAP_CONTEXT_VALID,
};

pub const ERROR_NONE: u32 = 0;
pub const ERROR_INPUT: u32 = 26;
pub const ERROR_IF_ENABLED: u32 = 29;
pub const ERROR_LOCKED: u32 = 30;
pub const ERROR_STALE: u32 = 31;
pub const ERROR_OWNER: u32 = 32;
pub const ERROR_MAPPING: u32 = 33;
pub const ERROR_CAPACITY: u32 = 35;
pub const ERROR_OVERFLOW: u32 = 36;
pub const ERROR_SEALED: u32 = 37;
pub const ERROR_LEDGER: u32 = 38;
pub const ERROR_UNMAP_CONTEXT: u32 = 39;
pub const ERROR_UNMAP_ALIAS: u32 = 40;
pub const ERROR_UNMAP_TABLE: u32 = PAGING_SPACE_ERROR_UNMAP_TABLE;
pub const ERROR_UNMAP_POLICY: u32 = PAGING_SPACE_ERROR_UNMAP_POLICY;

const SPACE_FLAG_SEALED: u32 = 1 << 1;
const SPACE_FLAG_EVER_ACTIVATED: u32 = 1 << 2;
const SPACE_MAP_FLAG_VALID: u32 = 1 << 0;
const MAP_FLAG_WRITE: u32 = 1 << 0;
const MAP_FLAG_USER: u32 = 1 << 1;
const MAP_FLAG_NX: u32 = 1 << 2;
const PAGE_OWNER_PAGE_TABLE: u32 = 2;
const PAGE: u64 = 4096;
const PTE_PRESENT: u64 = 1 << 0;
const PTE_HUGE: u64 = 1 << 7;
const PTE_GLOBAL: u64 = 1 << 8;
const MAX_LEVELS: usize = 5;

const INFO_BYTES: u64 = size_of::<PagingSpaceInfo>() as u64;
const SPACE_BYTES: u64 = size_of::<PagingSpaceContext>() as u64;
const UNMAP_BYTES: u64 = size_of::<PagingSpaceUnmapContext>() as u64;
const PAGING_INFO_BYTES: u64 = size_of::<PagingInfo>() as u64;
const ROW_BYTES: u64 = size_of::<PagingSpaceMapping>() as u64;

/// The kernel services the unmap calls; tests supply fakes.
pub trait UnmapPlatform {
    fn lock_address(&self) -> u64;
    /// Address of `paging_space_checked_table_resolver`, the read-only
    /// resolver used for walks of the target root.
    fn checked_resolver_address(&self) -> u64;
    fn interrupts_enabled(&self) -> bool;
    fn try_acquire(&mut self) -> bool;
    fn release(&mut self);
    fn disjoint(&mut self, a: u64, a_len: u64, b: u64, b_len: u64) -> bool;
    fn validate_pair(&mut self, info: u64, space: u64) -> u32;
    fn validate_ledger(&mut self, info: u64, space: u64) -> u32;
    fn check_active_snapshot(&mut self, active: u64) -> u32;
    /// `paging_space_checked_table_resolver(table, space)`: a read-only alias
    /// of an owner-checked table page, or zero.
    fn checked_table(&mut self, table: u64, space: u64) -> u64;
    fn walk(&mut self, info: u64, virtual_address: u64, resolver: u64, cookie: u64, out: *mut PagingResult) -> u32;
    /// `target_validator(physical, owner, map_flags, cookie) == 1`.
    fn target_valid(&mut self, validator: u64, physical: u64, owner: u32, map_flags: u32, cookie: u64) -> bool;
    /// `writable_alias_resolver(table, cookie)`.
    fn writable_alias(&mut self, resolver: u64, table: u64, cookie: u64) -> u64;
    /// `release_table_page(table, owner, cookie) == 1`.
    fn release_table(&mut self, release: u64, table: u64, owner: u32, cookie: u64) -> bool;
}

fn record(address: u64, bytes: u64) -> bool {
    address != 0 && address % 8 == 0 && address.checked_add(bytes).is_some()
}

/// # Safety
/// `address` must name a readable `T`.
unsafe fn load<T: Copy>(address: u64) -> T {
    // SAFETY: caller contract.
    unsafe { ptr::read(address as *const T) }
}

/// # Safety
/// `table` must be a readable 4-KiB table alias.
unsafe fn entry(table: u64, index: u64) -> u64 {
    // SAFETY: index < 512 within the table page.
    unsafe { ptr::read_volatile((table + index * 8) as *const u64) }
}

/// The table walked at each level of the target root.
#[derive(Clone, Copy, Default)]
struct Level {
    physical: u64,
    read_only: u64,
    writable: u64,
    index: u64,
    entry: u64,
    prune: bool,
}

/// Prove that `alias` translates to `table` as a present, supervisor-RW page
/// (any supported leaf size) through the active root.
fn verify_writable_alias<P: UnmapPlatform>(p: &mut P, space: &PagingSpaceContext, table: u64, alias: u64) -> Result<(), u32> {
    if table & 0xFFF != 0 || alias & 0xFFF != 0 || space.active_paging_info == 0 || space.table_resolver == 0 {
        return Err(ERROR_UNMAP_ALIAS);
    }
    let mut walk = PagingResult::default();
    if p.walk(space.active_paging_info, alias, space.table_resolver, space.resolver_cookie, &mut walk) != 0
        || walk.physical_address != table
        || ![PAGE, 0x20_0000, 0x4000_0000].contains(&walk.page_size)
        || walk.effective_flags & PAGING_RESULT_PRESENT == 0
        || walk.effective_flags & PAGING_RESULT_WRITABLE == 0
        || walk.effective_flags & PAGING_RESULT_USER != 0
    {
        return Err(ERROR_UNMAP_ALIAS);
    }
    Ok(())
}

/// Unmap the 4-KiB page at `virtual_address`, owned by `owner`, from the
/// address space `info` using `unmap` (`PAGING_SPACE_UNMAP_CONTEXT*`).
/// Returns 0 or a `PAGING_SPACE_ERROR_*` code; once the lock is held a
/// failure is also recorded in `info.last_error`.
///
/// # Safety
/// The records must be valid as the ABI describes; IF=0 and the global
/// mutation-lock model apply.
pub unsafe fn unmap_page<P: UnmapPlatform>(p: &mut P, info: u64, unmap: u64, virtual_address: u64, owner: u32) -> u32 {
    if !record(info, INFO_BYTES) || !record(unmap, UNMAP_BYTES) || virtual_address == 0 || virtual_address & 0xFFF != 0 || owner == 0 {
        return ERROR_INPUT;
    }
    let mut held = false;
    // SAFETY: forwarded caller contract.
    let result = unsafe { run(p, &mut held, info, unmap, virtual_address, owner) };
    let status = match result {
        Ok(()) => ERROR_NONE,
        Err(status) => {
            if held {
                // SAFETY: the validated, writable space record.
                unsafe { (*(info as *mut PagingSpaceInfo)).last_error = status };
            }
            status
        }
    };
    if held {
        p.release();
    }
    status
}

unsafe fn run<P: UnmapPlatform>(p: &mut P, held: &mut bool, info: u64, unmap: u64, va: u64, owner: u32) -> Result<(), u32> {
    // SAFETY (whole body): records are validated before use; table aliases
    // come from the owner-checking resolver and verified writable aliases.
    unsafe {
        let u: PagingSpaceUnmapContext = load(unmap);
        if u.flags != PAGING_SPACE_UNMAP_CONTEXT_VALID || u.reserved != 0 || !record(u.space_context, SPACE_BYTES) {
            return Err(ERROR_UNMAP_CONTEXT);
        }
        if u.writable_alias_resolver == 0 || u.release_table_page == 0 {
            return Err(ERROR_UNMAP_CONTEXT);
        }
        let space_address = u.space_context;
        check(p.validate_pair(info, space_address))?;
        let sealed = |address: u64| load::<PagingSpaceInfo>(address).flags & (SPACE_FLAG_SEALED | SPACE_FLAG_EVER_ACTIVATED) != 0;
        if sealed(info) {
            return Err(ERROR_SEALED);
        }
        // The unmap context is mutable output and must alias nothing read.
        let space: PagingSpaceContext = load(space_address);
        for (a, len) in [
            (info, INFO_BYTES),
            (space_address, SPACE_BYTES),
            (space.target_paging_info, PAGING_INFO_BYTES),
            (space.active_paging_info, PAGING_INFO_BYTES),
        ] {
            if !p.disjoint(a, len, unmap, UNMAP_BYTES) {
                return Err(ERROR_UNMAP_CONTEXT);
            }
        }
        if space.serialization_lock == 0 || !p.disjoint(space.serialization_lock, 8, unmap, UNMAP_BYTES) {
            return Err(ERROR_UNMAP_CONTEXT);
        }
        if p.interrupts_enabled() {
            return Err(ERROR_IF_ENABLED);
        }
        let lock = space.serialization_lock;
        if lock == 0 || lock % 8 != 0 || lock != p.lock_address() {
            return Err(ERROR_UNMAP_CONTEXT);
        }
        if !p.try_acquire() {
            return Err(ERROR_LOCKED);
        }
        *held = true;
        let out = unmap as *mut PagingSpaceUnmapContext;
        (*out).reclaimed_count = 0;
        (*out).leaked_count = 0;
        // Revalidate the pair and the complete sorted ledger while serialized.
        check(p.validate_pair(info, space_address))?;
        if sealed(info) {
            return Err(ERROR_SEALED);
        }
        check(p.validate_ledger(info, space_address))?;
        let space: PagingSpaceContext = load(space_address);
        let (target, active) = (space.target_paging_info, space.active_paging_info);
        let i: PagingSpaceInfo = load(info);
        if i.generation == u64::MAX {
            return Err(ERROR_OVERFLOW);
        }
        let generation = i.generation;
        let rows = i.mappings_pointer;
        if !p.disjoint(rows, u64::from(i.mapping_capacity) * ROW_BYTES, unmap, UNMAP_BYTES) {
            return Err(ERROR_UNMAP_CONTEXT);
        }
        // Locate the one ledger extent containing the page.
        let mut found = None;
        for n in 0..u64::from(i.mapping_count) {
            let row_address = rows + n * ROW_BYTES;
            let row: PagingSpaceMapping = load(row_address);
            let end = (row.page_count << 12).checked_add(row.virtual_base).ok_or(ERROR_LEDGER)?;
            if va >= row.virtual_base && va < end {
                if row.owner_id != owner {
                    return Err(ERROR_OWNER);
                }
                found = Some((n, row_address, row));
                break;
            }
        }
        let (row_index, row_address, row) = found.ok_or(ERROR_MAPPING)?;
        let offset_bytes = va - row.virtual_base;
        if offset_bytes & 0xFFF != 0 {
            return Err(ERROR_INPUT);
        }
        let offset = offset_bytes >> 12;
        if offset >= row.page_count {
            return Err(ERROR_LEDGER);
        }
        let physical = (offset << 12).checked_add(row.physical_base).ok_or(ERROR_OVERFLOW)?;
        // Data ownership, then an exact present 4-KiB translation that
        // matches the recorded policy.
        if !p.target_valid(space.target_validator, physical, owner, row.map_flags, space.target_cookie) {
            return Err(ERROR_OWNER);
        }
        let checked = p.checked_resolver_address();
        let mut walk = PagingResult::default();
        if p.walk(target, va, checked, space_address, &mut walk) != 0
            || walk.page_size != PAGE
            || walk.physical_address != physical
        {
            return Err(ERROR_MAPPING);
        }
        if walk.leaf_entry & PTE_GLOBAL != 0 {
            return Err(ERROR_UNMAP_POLICY);
        }
        let flags = walk.effective_flags;
        let wants = |bit: u32| row.map_flags & bit != 0;
        if flags & PAGING_RESULT_PRESENT == 0
            || wants(MAP_FLAG_WRITE) != (flags & PAGING_RESULT_WRITABLE != 0)
            || wants(MAP_FLAG_USER) != (flags & PAGING_RESULT_USER != 0)
            || wants(MAP_FLAG_NX) != (flags & PAGING_RESULT_NO_EXECUTE != 0)
        {
            return Err(ERROR_MAPPING);
        }
        // Walk root to PT, recording each table, both aliases, the index
        // and the exact entry observed.
        let t: PagingInfo = load(target);
        if !(4..=5).contains(&t.level_count) || !(32..=52).contains(&t.physical_address_bits) {
            return Err(ERROR_UNMAP_CONTEXT);
        }
        let levels = t.level_count as usize;
        let mask = ((1u64 << t.physical_address_bits) - 1) & !0xFFF;
        let mut path = [Level::default(); MAX_LEVELS];
        let mut current = t.root_physical;
        for depth in 0..levels {
            let read_only = p.checked_table(current, space_address);
            if read_only == 0 || read_only & 0xFFF != 0 {
                return Err(ERROR_UNMAP_TABLE);
            }
            let writable = p.writable_alias(u.writable_alias_resolver, current, u.writable_cookie);
            if writable == 0 {
                return Err(ERROR_UNMAP_ALIAS);
            }
            verify_writable_alias(p, &load(space_address), current, writable)?;
            let shift = (levels - depth - 1) * 9 + 12;
            let index = (va >> shift) & 0x1FF;
            let value = entry(read_only, index);
            let level = path.get_mut(depth).ok_or(ERROR_UNMAP_CONTEXT)?;
            *level = Level { physical: current, read_only, writable, index, entry: value, prune: false };
            if depth + 1 == levels {
                if value != walk.leaf_entry || value & PTE_PRESENT == 0 {
                    return Err(ERROR_UNMAP_TABLE);
                }
                if value & PTE_GLOBAL != 0 {
                    return Err(ERROR_UNMAP_POLICY);
                }
                break;
            }
            if value & PTE_PRESENT == 0 {
                return Err(ERROR_UNMAP_TABLE);
            }
            if value & PTE_HUGE != 0 {
                return Err(ERROR_UNMAP_POLICY); // never split huge leaves
            }
            let next = value & mask;
            // A table already on the path makes the tree cyclic.
            if next == 0 || path.get(..=depth).ok_or(ERROR_UNMAP_CONTEXT)?.iter().any(|l| l.physical == next) {
                return Err(ERROR_UNMAP_TABLE);
            }
            current = next;
        }
        // Mark tables that become empty, from the PT upward; never the root.
        for depth in (1..levels).rev() {
            let level = path.get_mut(depth).ok_or(ERROR_UNMAP_CONTEXT)?;
            if (0..512).any(|n| n != level.index && entry(level.read_only, n) != 0) {
                break;
            }
            level.prune = true;
        }
        // An interior removal needs one spare ledger row.
        let interior = offset != 0 && offset < row.page_count - 1;
        let i: PagingSpaceInfo = load(info);
        if interior && i.mapping_count >= i.mapping_capacity {
            return Err(ERROR_CAPACITY);
        }
        if i.generation == u64::MAX {
            return Err(ERROR_OVERFLOW);
        }
        // Recheck every stateful precondition and the captured path.
        check(p.validate_pair(info, space_address))?;
        check(p.check_active_snapshot(active))?;
        if sealed(info) {
            return Err(ERROR_SEALED);
        }
        if load::<PagingSpaceInfo>(info).generation != generation {
            return Err(ERROR_STALE);
        }
        check(p.validate_ledger(info, space_address))?;
        if load::<PagingSpaceInfo>(info).mappings_pointer + row_index * ROW_BYTES != row_address {
            return Err(ERROR_LEDGER);
        }
        let now: PagingSpaceMapping = load(row_address);
        if (now.virtual_base, now.physical_base, now.page_count, now.owner_id, now.map_flags)
            != (row.virtual_base, row.physical_base, row.page_count, row.owner_id, row.map_flags)
        {
            return Err(ERROR_STALE);
        }
        if !p.target_valid(space.target_validator, physical, owner, row.map_flags, space.target_cookie) {
            return Err(ERROR_OWNER);
        }
        for level in path.get(..levels).ok_or(ERROR_UNMAP_CONTEXT)? {
            let read_only = p.checked_table(level.physical, space_address);
            if read_only == 0 {
                return Err(ERROR_UNMAP_TABLE);
            }
            if read_only != level.read_only || entry(read_only, level.index) != level.entry {
                return Err(ERROR_STALE);
            }
            let writable = p.writable_alias(u.writable_alias_resolver, level.physical, u.writable_cookie);
            if writable == 0 {
                return Err(ERROR_UNMAP_ALIAS);
            }
            if writable != level.writable {
                return Err(ERROR_STALE);
            }
            verify_writable_alias(p, &load(space_address), level.physical, writable)?;
        }
        let mut again = PagingResult::default();
        check(p.walk(target, va, checked, space_address, &mut again))?;
        if again.physical_address != physical || again.leaf_entry != walk.leaf_entry || again.page_size != PAGE {
            return Err(ERROR_STALE);
        }
        check(p.check_active_snapshot(active))?;

        // No failure is possible from here on.
        let path = path.get(..levels).ok_or(ERROR_UNMAP_CONTEXT)?;
        let (leaf, tables) = path.split_last().ok_or(ERROR_UNMAP_CONTEXT)?;
        fence();
        ptr::write_volatile((leaf.writable + leaf.index * 8) as *mut u64, 0);
        // Unlink each now-empty child table from its parent, PT upward.
        let mut child = leaf;
        for parent in tables.iter().rev() {
            if !child.prune {
                break;
            }
            ptr::write_volatile((parent.writable + parent.index * 8) as *mut u64, 0);
            child = parent;
        }
        fence();
        update_ledger(info, row_index, row_address, &row, offset, va, physical);
        let space_info = info as *mut PagingSpaceInfo;
        (*space_info).generation += 1;
        (*space_info).last_error = ERROR_NONE;
        // Release only detached tables; a failure is a counted, owned leak.
        let (mut reclaimed, mut leaked) = (0u32, 0u32);
        for level in path.iter().skip(1).rev() {
            if !level.prune {
                continue;
            }
            if p.release_table(u.release_table_page, level.physical, PAGE_OWNER_PAGE_TABLE, u.release_cookie) {
                reclaimed += 1;
            } else {
                let failures = &mut (*space_info).table_page_release_failures;
                *failures = failures.saturating_add(1);
                leaked += 1;
            }
        }
        (*out).reclaimed_count = reclaimed;
        (*out).leaked_count = leaked;
        Ok(())
    }
}

fn check(status: u32) -> Result<(), u32> {
    if status == 0 { Ok(()) } else { Err(status) }
}

fn fence() {
    core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
}

/// Trim the first or last page in place, delete a one-page row, or split an
/// interior removal into two rows (shifting the sorted tail right by one).
///
/// # Safety
/// The ledger was validated under the lock, with a spare row for a split.
unsafe fn update_ledger(info: u64, index: u64, row_address: u64, row: &PagingSpaceMapping, offset: u64, va: u64, physical: u64) {
    let space = info as *mut PagingSpaceInfo;
    let target = row_address as *mut PagingSpaceMapping;
    // SAFETY: rows inside the validated ledger capacity.
    unsafe {
        let count = u64::from((*space).mapping_count);
        let tail = count.saturating_sub(index + 1) as usize;
        if offset == 0 && row.page_count == 1 {
            ptr::copy(target.add(1), target, tail);
            (*space).mapping_count -= 1;
        } else if offset == 0 {
            (*target).virtual_base += PAGE;
            (*target).physical_base += PAGE;
            (*target).page_count -= 1;
        } else if offset == row.page_count - 1 {
            (*target).page_count -= 1;
        } else {
            ptr::copy(target.add(1), target.add(2), tail);
            (*target).page_count = offset;
            *target.add(1) = PagingSpaceMapping {
                virtual_base: va + PAGE,
                physical_base: physical + PAGE,
                page_count: row.page_count - offset - 1,
                owner_id: row.owner_id,
                map_flags: row.map_flags,
                flags: SPACE_MAP_FLAG_VALID,
                reserved: 0,
            };
            (*space).mapping_count += 1;
        }
    }
}

#[cfg(target_os = "none")]
pub(crate) use kernel::paging_space_unmap_page;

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
        fn paging_space_check_active_snapshot(active: u64) -> u32;
        fn paging_space_checked_table_resolver(table: u64, space: u64) -> u64;
        fn paging_walk_virtual(info: u64, virtual_address: u64, resolver: u64, cookie: u64, out: *mut PagingResult) -> u32;
    }

    type TargetValidator = unsafe extern "sysv64" fn(u64, u32, u32, u64) -> u32;
    type AliasResolver = unsafe extern "sysv64" fn(u64, u64) -> u64;
    type Release = unsafe extern "sysv64" fn(u64, u32, u64) -> u32;

    struct Kernel;

    impl UnmapPlatform for Kernel {
        fn lock_address(&self) -> u64 {
            let address: u64;
            // SAFETY: computes a RIP-relative address; no memory access.
            unsafe {
                core::arch::asm!("lea {}, [rip + {}]", out(reg) address, sym paging_global_mutation_lock,
                    options(nomem, nostack, preserves_flags));
            }
            address
        }

        fn checked_resolver_address(&self) -> u64 {
            let address: u64;
            // SAFETY: computes a RIP-relative address; no memory access.
            unsafe {
                core::arch::asm!("lea {}, [rip + {}]", out(reg) address, sym paging_space_checked_table_resolver,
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
            // SAFETY: called only while this unmap holds the lock.
            unsafe { paging_global_lock_release() }
        }

        fn disjoint(&mut self, a: u64, a_len: u64, b: u64, b_len: u64) -> bool {
            // SAFETY: pure range arithmetic.
            unsafe { paging_space_ranges_disjoint(a, a_len, b, b_len) != 0 }
        }

        fn validate_pair(&mut self, info: u64, space: u64) -> u32 {
            // SAFETY: read-only validation.
            unsafe { paging_space_validate_pair(info, space) }
        }

        fn validate_ledger(&mut self, info: u64, space: u64) -> u32 {
            // SAFETY: read-only validation under the lock.
            unsafe { paging_space_validate_ledger(info, space) }
        }

        fn check_active_snapshot(&mut self, active: u64) -> u32 {
            // SAFETY: read-only control-register comparison.
            unsafe { paging_space_check_active_snapshot(active) }
        }

        fn checked_table(&mut self, table: u64, space: u64) -> u64 {
            // SAFETY: owner-checking read-only resolver.
            unsafe { paging_space_checked_table_resolver(table, space) }
        }

        fn walk(&mut self, info: u64, virtual_address: u64, resolver: u64, cookie: u64, out: *mut PagingResult) -> u32 {
            // SAFETY: read-only walk into a local result.
            unsafe { paging_walk_virtual(info, virtual_address, resolver, cookie, out) }
        }

        fn target_valid(&mut self, validator: u64, physical: u64, owner: u32, map_flags: u32, cookie: u64) -> bool {
            // SAFETY: the context's validator follows its ABI (validated by
            // paging_space_validate_pair).
            unsafe { core::mem::transmute::<u64, TargetValidator>(validator)(physical, owner, map_flags, cookie) == 1 }
        }

        fn writable_alias(&mut self, resolver: u64, table: u64, cookie: u64) -> u64 {
            // SAFETY: nonzero resolver checked on entry.
            unsafe { core::mem::transmute::<u64, AliasResolver>(resolver)(table, cookie) }
        }

        fn release_table(&mut self, release: u64, table: u64, owner: u32, cookie: u64) -> bool {
            // SAFETY: nonzero release callback checked on entry.
            unsafe { core::mem::transmute::<u64, Release>(release)(table, owner, cookie) == 1 }
        }
    }

    /// Kernel ABI (unchanged): RDI = `PAGING_SPACE_INFO*`, RSI =
    /// `PAGING_SPACE_UNMAP_CONTEXT*`, RDX = 4-KiB-aligned virtual address,
    /// ECX = expected owner; EAX = `PAGING_SPACE_ERROR_*`.
    ///
    /// # Safety
    /// As for [`unmap_page`].
    #[no_mangle]
    pub unsafe extern "sysv64" fn paging_space_unmap_page(info: u64, unmap: u64, virtual_address: u64, owner: u32) -> u32 {
        // SAFETY: forwarded caller contract.
        unsafe { unmap_page(&mut Kernel, info, unmap, virtual_address, owner) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[repr(C, align(4096))]
    struct Table([u64; 512]);

    const LOCK: u64 = 0x9000;
    const CHECKED: u64 = 0xC0DE;
    const OWNER: u32 = 7;
    const BASE: u64 = 0x40_0000;
    const DATA: u64 = 0x80_0000;

    struct World {
        info: PagingSpaceInfo,
        space: PagingSpaceContext,
        unmap: PagingSpaceUnmapContext,
        target: PagingInfo,
        active: PagingInfo,
        rows: [PagingSpaceMapping; 4],
        tables: Vec<Box<Table>>, // root, L3, L2, PT
    }

    struct Fake {
        world: *mut World,
        held: bool,
        interrupts: bool,
        owner_ok: bool,
        release_ok: bool,
        released: Vec<u64>,
    }

    fn a<T>(r: &T) -> u64 {
        r as *const T as u64
    }

    impl Fake {
        fn w(&self) -> &mut World {
            // SAFETY: the test world outlives the fake.
            unsafe { &mut *self.world }
        }
    }

    impl UnmapPlatform for Fake {
        fn lock_address(&self) -> u64 {
            LOCK
        }
        fn checked_resolver_address(&self) -> u64 {
            CHECKED
        }
        fn interrupts_enabled(&self) -> bool {
            self.interrupts
        }
        fn try_acquire(&mut self) -> bool {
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
            0
        }
        fn validate_ledger(&mut self, _: u64, _: u64) -> u32 {
            0
        }
        fn check_active_snapshot(&mut self, _: u64) -> u32 {
            0
        }
        fn checked_table(&mut self, table: u64, _: u64) -> u64 {
            table // identity aliases in the test
        }
        fn walk(&mut self, info: u64, va: u64, resolver: u64, _: u64, out: *mut PagingResult) -> u32 {
            let w = self.w();
            let result = if info == a(&w.active) {
                PagingResult { physical_address: va, page_size: PAGE, effective_flags: 3, ..Default::default() }
            } else {
                assert_eq!(resolver, CHECKED);
                // Walk the fake tree.
                let mut table = a(&*w.tables[0]);
                let mut value = 0;
                for level in 0..4 {
                    // SAFETY: the fake tables.
                    value = unsafe { entry(table, (va >> (39 - 9 * level)) & 0x1FF) };
                    if value & 1 == 0 {
                        return ERROR_MAPPING;
                    }
                    table = value & !0xFFF & ((1 << 52) - 1);
                }
                PagingResult { physical_address: value & !0xFFF & ((1 << 52) - 1), page_size: PAGE, leaf_entry: value, effective_flags: 3 | 8 }
            };
            // SAFETY: a local result.
            unsafe { *out = result };
            0
        }
        fn target_valid(&mut self, _: u64, _: u64, owner: u32, _: u32, _: u64) -> bool {
            owner == OWNER && self.owner_ok
        }
        fn writable_alias(&mut self, _: u64, table: u64, _: u64) -> u64 {
            table
        }
        fn release_table(&mut self, _: u64, table: u64, owner: u32, _: u64) -> bool {
            assert_eq!(owner, PAGE_OWNER_PAGE_TABLE);
            self.released.push(table);
            self.release_ok
        }
    }

    /// A 4-level tree mapping `pages` writable NX pages at BASE -> DATA.
    fn world(pages: u64) -> (Box<World>, Fake) {
        let mut w = Box::new(World {
            info: PagingSpaceInfo { mapping_count: 1, mapping_capacity: 4, generation: 5, ..Default::default() },
            space: PagingSpaceContext { serialization_lock: LOCK, table_resolver: 1, ..Default::default() },
            unmap: PagingSpaceUnmapContext {
                writable_alias_resolver: 1,
                release_table_page: 1,
                flags: PAGING_SPACE_UNMAP_CONTEXT_VALID,
                reclaimed_count: 9,
                ..Default::default()
            },
            target: PagingInfo { level_count: 4, physical_address_bits: 52, ..Default::default() },
            active: PagingInfo::default(),
            rows: [PagingSpaceMapping::default(); 4],
            tables: (0..4).map(|_| Box::new(Table([0; 512]))).collect(),
        });
        for level in 0..3 {
            let next = a(&*w.tables[level + 1]);
            w.tables[level].0[((BASE >> (39 - 9 * level)) & 0x1FF) as usize] = next | 3;
        }
        for n in 0..pages {
            w.tables[3].0[((BASE >> 12) & 0x1FF) as usize + n as usize] = (DATA + n * PAGE) | 3 | (1 << 63);
        }
        w.rows[0] = PagingSpaceMapping {
            virtual_base: BASE,
            physical_base: DATA,
            page_count: pages,
            owner_id: OWNER,
            map_flags: MAP_FLAG_WRITE | MAP_FLAG_NX,
            flags: SPACE_MAP_FLAG_VALID,
            reserved: 0,
        };
        w.target.root_physical = a(&*w.tables[0]);
        w.info.mappings_pointer = a(&w.rows);
        w.space.target_paging_info = a(&w.target);
        w.space.active_paging_info = a(&w.active);
        w.unmap.space_context = a(&w.space);
        let fake = Fake { world: &mut *w, held: false, interrupts: false, owner_ok: true, release_ok: true, released: Vec::new() };
        (w, fake)
    }

    fn run(w: &mut World, f: &mut Fake, va: u64) -> u32 {
        // SAFETY: the test world holds every record.
        let status = unsafe { unmap_page(f, a(&w.info), a(&w.unmap), va, OWNER) };
        assert!(!f.held, "lock leaked");
        status
    }

    #[test]
    fn interior_page_splits_the_row_and_keeps_tables() {
        let (mut w, mut f) = world(3);
        assert_eq!(run(&mut w, &mut f, BASE + PAGE), 0);
        assert_eq!(w.tables[3].0[((BASE >> 12) & 0x1FF) as usize + 1], 0);
        assert_eq!(w.info.mapping_count, 2);
        assert_eq!((w.rows[0].virtual_base, w.rows[0].page_count), (BASE, 1));
        assert_eq!((w.rows[1].virtual_base, w.rows[1].physical_base, w.rows[1].page_count), (BASE + 2 * PAGE, DATA + 2 * PAGE, 1));
        assert_eq!((w.info.generation, w.unmap.reclaimed_count, w.unmap.leaked_count), (6, 0, 0));
        assert!(f.released.is_empty());
    }

    #[test]
    fn first_and_last_pages_trim_in_place() {
        let (mut w, mut f) = world(3);
        assert_eq!(run(&mut w, &mut f, BASE), 0);
        assert_eq!((w.rows[0].virtual_base, w.rows[0].physical_base, w.rows[0].page_count), (BASE + PAGE, DATA + PAGE, 2));
        assert_eq!(run(&mut w, &mut f, BASE + 2 * PAGE), 0);
        assert_eq!((w.rows[0].virtual_base, w.rows[0].page_count, w.info.mapping_count), (BASE + PAGE, 1, 1));
    }

    #[test]
    fn last_page_prunes_and_releases_every_empty_table_but_the_root() {
        let (mut w, mut f) = world(1);
        assert_eq!(run(&mut w, &mut f, BASE), 0);
        assert_eq!(w.info.mapping_count, 0);
        assert!(w.tables[0].0.iter().all(|&e| e == 0));
        let expected: Vec<u64> = (1..4).rev().map(|n| a(&*w.tables[n])).collect();
        assert_eq!(f.released, expected);
        assert_eq!((w.unmap.reclaimed_count, w.unmap.leaked_count), (3, 0));
    }

    #[test]
    fn failed_releases_are_counted_leaks() {
        let (mut w, mut f) = world(1);
        f.release_ok = false;
        assert_eq!(run(&mut w, &mut f, BASE), 0);
        assert_eq!((w.unmap.reclaimed_count, w.unmap.leaked_count, w.info.table_page_release_failures), (0, 3, 3));
    }

    #[test]
    fn refusals_leave_tables_and_ledger_untouched() {
        let (mut w, mut f) = world(2);
        let index = ((BASE >> 12) & 0x1FF) as usize;
        w.tables[3].0[index] |= PTE_GLOBAL;
        assert_eq!(run(&mut w, &mut f, BASE), ERROR_UNMAP_POLICY);
        assert_eq!(w.info.last_error, ERROR_UNMAP_POLICY);
        let (mut w, mut f) = world(2);
        f.owner_ok = false;
        assert_eq!(run(&mut w, &mut f, BASE), ERROR_OWNER);
        let (mut w, mut f) = world(2);
        assert_eq!(run(&mut w, &mut f, BASE + 5 * PAGE), ERROR_MAPPING);
        let (mut w, mut f) = world(3);
        w.info.mapping_capacity = 1;
        assert_eq!(run(&mut w, &mut f, BASE + PAGE), ERROR_CAPACITY);
        assert_eq!(w.tables[3].0[index + 1] & 1, 1);
        assert_eq!(w.rows[0].page_count, 3);
        let (mut w, mut f) = world(2);
        w.rows[0].map_flags = MAP_FLAG_WRITE;
        assert_eq!(run(&mut w, &mut f, BASE), ERROR_MAPPING, "NX policy must match");
    }

    #[test]
    fn huge_or_cyclic_paths_and_unlocked_states_are_refused() {
        let (mut w, mut f) = world(1);
        let l2 = ((BASE >> 21) & 0x1FF) as usize;
        w.tables[2].0[l2] |= PTE_HUGE;
        // The fake walk follows the PDE as a table, so the huge bit is only
        // seen by the controller's own path walk.
        assert_eq!(run(&mut w, &mut f, BASE), ERROR_UNMAP_POLICY);
        let (mut w, mut f) = world(1);
        f.interrupts = true;
        assert_eq!(run(&mut w, &mut f, BASE), ERROR_IF_ENABLED);
        assert_eq!(w.info.last_error, 0, "no record without the lock");
        let (mut w, mut f) = world(1);
        w.space.serialization_lock = LOCK + 8;
        assert_eq!(run(&mut w, &mut f, BASE), ERROR_UNMAP_CONTEXT);
        let (mut w, mut f) = world(1);
        w.info.flags = SPACE_FLAG_SEALED;
        assert_eq!(run(&mut w, &mut f, BASE), ERROR_SEALED);
        // SAFETY: rejected before any access.
        assert_eq!(unsafe { unmap_page(&mut f, a(&w.info), a(&w.unmap), BASE + 1, OWNER) }, ERROR_INPUT);
    }
}
