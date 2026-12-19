//! Direct-map installation into an exclusive, kernel-owned INACTIVE paging
//! root (ported from `kernel/mm/direct_map_install.asm`).
//!
//! The installer maps allocator-managed, WB-verified RAM only: 2-MiB leaves
//! for aligned interiors and 4-KiB leaves for partial 2-MiB boundaries, all
//! WRITE|NX, supervisor-only and PAT index zero. It never activates the target
//! root, changes control registers, edits the firmware root or invalidates
//! TLBs. Each leaf is an independent transactional full commit followed by an
//! independent translation walk; a failure after the first leaf leaves the
//! root PARTIAL, permanently ineligible for activation.

use core::mem::size_of;
use core::sync::atomic::{AtomicU64, Ordering};

use super::direct_map_address::{plan_address, FLAG_PLAN_ONLY};
use super::direct_map_estimate::{MAP_FLAG_LARGE_2M, MAP_FLAG_NX, MAP_FLAG_WRITE, OWNER_RAM};
use super::direct_map_resolver::{DirectMapInfo, DirectMapRange, FLAG_CACHE_WB_VERIFIED, FLAG_VALID, MAX_RANGES};
use super::records::{
    PagingCommitContext, PagingEditContext, PagingEditPlan, PagingInfo, PagingResult, PAGING_COMMIT_CONTEXT_VALID,
    PAGING_FLAG_VALID, PAGING_RESULT_NO_EXECUTE, PAGING_RESULT_PRESENT, PAGING_RESULT_WRITABLE,
};
use crate::cache_policy::CachePolicyInfo;

pub const ERROR_NONE: u32 = 0;
pub const ERROR_INPUT: u32 = 1;
pub const ERROR_CONTEXT: u32 = 2;
pub const ERROR_PAGING: u32 = 3;
pub const ERROR_CACHE: u32 = 4;
pub const ERROR_PLAN: u32 = 5;
pub const ERROR_IF_ENABLED: u32 = 6;
pub const ERROR_LOCKED: u32 = 7;
pub const ERROR_CAPACITY: u32 = 8;
pub const ERROR_COMMIT: u32 = 9;
pub const ERROR_VERIFY: u32 = 10;
pub const ERROR_PARTIAL: u32 = 11;
pub const ERROR_OVERFLOW: u32 = 12;
pub const ERROR_STALE: u32 = 13;
pub const ERROR_OWNER: u32 = 14;

pub const CONTEXT_VALID: u32 = 1 << 0;
pub const INFO_VALID: u32 = 1 << 0;
pub const INFO_PREFLIGHT: u32 = 1 << 1;
pub const INFO_BUILDING: u32 = 1 << 2;
pub const INFO_BUILT_INACTIVE: u32 = 1 << 3;
pub const INFO_FAILED: u32 = 1 << 4;
pub const INFO_PARTIAL: u32 = 1 << 5;

const PAGING_FLAG_LA57: u32 = 1 << 2;
/// NXE, LA57, PCID, WRITE_PROTECT, GLOBAL_PAGES and PAGE_1G must match.
const PAGING_MODE_FLAGS: u32 = 0x7E;
const PAGING_EDIT_CONTEXT_VALID: u32 = 1 << 0;
const TABLE_ALLOC_CONTEXT_VALID: u32 = 1 << 0;
const PAGE_ALLOCATOR_FLAG_VALID: u32 = 1 << 0;
const PAGE_ALLOCATOR_MAX_FREE_RANGES: u32 = 1024;
const PAGE_ALLOCATOR_MAX_OWNERS: u32 = 256;
const PAGE_OWNER_PAGE_TABLE: u32 = 2;
const TABLE_COOKIE_VALID: u32 = 1 << 0;
const MAPPING_MAX_TABLES: u32 = PAGE_ALLOCATOR_MAX_OWNERS;
/// PAGE_ACCESS_MAX_MAPPINGS - (1 + PAGE_ALLOCATOR_MAPPING_SMOKE_DATA_PAGES).
const TABLE_MAPPING_BUDGET: u64 = 256 - (1 + 4);
const MAX_VARIABLE_MTRRS: u32 = 32;
const PAGE_4K: u64 = 0x1000;
const PAGE_2M: u64 = 0x20_0000;

/// `DIRECT_MAP_INSTALL_CONTEXT` (88 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct InstallContext {
    pub direct_map_info: u64,
    pub cache_policy_info: u64,
    pub target_paging_info: u64,
    pub edit_context: u64,
    pub commit_context: u64,
    pub table_alloc_context: u64,
    pub page_allocator_info: u64,
    pub plan_scratch: u64,
    pub install_info: u64,
    pub install_lock: u64,
    pub flags: u32,
    pub reserved: u32,
}

/// `DIRECT_MAP_INSTALL_INFO` (88 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct InstallInfo {
    pub flags: u32,
    pub last_error: u32,
    pub root_physical: u64,
    pub expected_4k_leaves: u64,
    pub expected_2m_leaves: u64,
    pub estimated_table_pages: u64,
    pub committed_4k_leaves: u64,
    pub committed_2m_leaves: u64,
    pub committed_bytes: u64,
    pub failed_physical: u64,
    pub current_range: u32,
    pub reserved: u32,
    pub allocator_generation: u64,
}

/// `PAGE_ALLOCATOR_INFO` (72 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct PageAllocatorInfo {
    pub flags: u32,
    pub last_error: u32,
    pub free_range_count: u32,
    pub free_range_capacity: u32,
    pub owner_count: u32,
    pub owner_capacity: u32,
    pub total_pages: u64,
    pub free_pages: u64,
    pub owned_pages: u64,
    pub free_ranges_pointer: u64,
    pub owners_pointer: u64,
    pub generation: u64,
}

/// `PAGING_TABLE_ALLOC_CONTEXT` (40 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct TableAllocContext {
    pub allocate_page: u64,
    pub allocate_cookie: u64,
    pub release_page: u64,
    pub release_cookie: u64,
    pub flags: u32,
    pub reserved: u32,
}

/// `PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE` (32 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct TableAllocCookie {
    pub allocator_info: u64,
    pub table_pages_pointer: u64,
    pub table_capacity: u32,
    pub table_count: u32,
    pub flags: u32,
    pub reserved: u32,
}

const _: () = {
    assert!(size_of::<InstallContext>() == 88);
    assert!(size_of::<InstallInfo>() == 88);
    assert!(core::mem::offset_of!(InstallInfo, current_range) == 72);
    assert!(size_of::<PageAllocatorInfo>() == 72);
    assert!(size_of::<TableAllocContext>() == 40);
    assert!(size_of::<TableAllocCookie>() == 32);
};

const FREE_RANGE_SIZE: u64 = 16;
const OWNER_RANGE_SIZE: u64 = 24;
const MTRR_RANGE_SIZE: u64 = 24;

/// Services the installer calls back into.
pub trait InstallPlatform {
    fn validate_cache(&mut self, info: u64, policy: u64) -> u32;
    fn interrupts_enabled(&self) -> bool;
    fn lock_try_acquire(&mut self) -> bool;
    fn lock_release(&mut self);
    /// `table_owner_validator(physical, owner, cookie) == 1`.
    fn owner_valid(&mut self, validator: u64, physical: u64, owner: u32, cookie: u64) -> bool;
    /// Address of `direct_map_install_target_validate`.
    fn target_validator(&self) -> u64;
    fn plan_map_4k(&mut self, edit: u64, virtual_address: u64, physical: u64, flags: u32, plan: u64) -> u32;
    fn commit_full(&mut self, commit: u64, plan: u64, alloc: u64) -> u32;
    fn walk(&mut self, info: u64, virtual_address: u64, resolver: u64, cookie: u64, out: &mut PagingResult) -> u32;
}

/// `direct_map_install_ranges_overlap`: whether two byte extents overlap,
/// counting an extent whose end overflows as overlapping.
fn overlaps(a: (u64, u64), b: (u64, u64)) -> bool {
    match (a.0.checked_add(a.1), b.0.checked_add(b.1)) {
        (Some(a_end), Some(b_end)) => a.0 < b_end && b.0 < a_end,
        _ => true,
    }
}

/// # Safety
/// `address` is a readable, aligned record of type `T`.
unsafe fn load<T: Copy>(address: u64) -> T {
    // SAFETY: caller contract.
    unsafe { core::ptr::read(address as *const T) }
}

/// Field writes to the install record once it is known to be private.
struct Record(*mut InstallInfo);

impl Record {
    fn update(&self, change: impl FnOnce(&mut InstallInfo)) {
        // SAFETY: a validated, aligned install record disjoint from every
        // other installer input.
        unsafe { change(&mut *self.0) }
    }

    fn get(&self) -> InstallInfo {
        // SAFETY: as above.
        unsafe { core::ptr::read(self.0) }
    }

    fn stage(&self, stage: u32) {
        self.update(|i| i.current_range = stage);
    }
}

/// Validate every installer input and compute the table budget, holding the
/// global paging lock for the duration. Returns a `DIRECT_MAP_INSTALL_ERROR_*`.
///
/// # Safety
/// A non-null, aligned `context` names an `InstallContext` whose pointers,
/// once validated, name live records of their documented types.
pub unsafe fn preflight(p: &mut impl InstallPlatform, context: u64) -> u32 {
    if context == 0 || context & 7 != 0 || context.checked_add(size_of::<InstallContext>() as u64).is_none() {
        return ERROR_INPUT;
    }
    let mut record: Option<Record> = None;
    let mut acquired = false;
    // SAFETY: forwarded caller contract.
    let status = match unsafe { checks(p, context, &mut record, &mut acquired) } {
        Ok(()) => ERROR_NONE,
        Err(status) => {
            if let Some(info) = &record {
                info.update(|i| {
                    i.last_error = status;
                    i.flags = INFO_VALID | INFO_FAILED;
                });
            }
            status
        }
    };
    if acquired {
        p.lock_release();
    }
    status
}

unsafe fn checks(p: &mut impl InstallPlatform, context: u64, record: &mut Option<Record>, acquired: &mut bool) -> Result<(), u32> {
    let aligned = |a: u64| a != 0 && a & 7 == 0;
    // SAFETY: aligned context (caller contract).
    let c: InstallContext = unsafe { load(context) };
    if c.flags != CONTEXT_VALID || c.reserved != 0 {
        return Err(ERROR_CONTEXT);
    }
    let pointers = [
        c.direct_map_info, c.cache_policy_info, c.target_paging_info, c.edit_context, c.commit_context,
        c.table_alloc_context, c.page_allocator_info, c.plan_scratch, c.install_info, c.install_lock,
    ];
    if !pointers.iter().all(|&a| aligned(a)) {
        return Err(ERROR_CONTEXT);
    }
    // SAFETY: aligned plan record.
    let dm: DirectMapInfo = unsafe { load(c.direct_map_info) };
    if dm.range_capacity == 0
        || dm.range_capacity > MAX_RANGES
        || dm.range_capacity < dm.range_count
        || dm.range_count == 0
        || !aligned(dm.ranges_pointer)
    {
        return Err(ERROR_CONTEXT);
    }
    let ranges = (dm.ranges_pointer, u64::from(dm.range_capacity) * size_of::<DirectMapRange>() as u64);
    // SAFETY: aligned cache-policy record.
    let cache: CachePolicyInfo = unsafe { load(c.cache_policy_info) };
    if cache.variable_capacity > MAX_VARIABLE_MTRRS || !aligned(cache.ranges_pointer) {
        return Err(ERROR_CONTEXT);
    }
    let mtrrs = (cache.ranges_pointer, u64::from(cache.variable_capacity) * MTRR_RANGE_SIZE);
    // SAFETY: aligned allocator record.
    let allocator: PageAllocatorInfo = unsafe { load(c.page_allocator_info) };
    if allocator.flags != PAGE_ALLOCATOR_FLAG_VALID
        || allocator.free_range_capacity == 0
        || allocator.free_range_capacity > PAGE_ALLOCATOR_MAX_FREE_RANGES
        || allocator.free_range_count > allocator.free_range_capacity
        || !aligned(allocator.free_ranges_pointer)
        || allocator.owner_capacity > PAGE_ALLOCATOR_MAX_OWNERS
        || allocator.owner_count > allocator.owner_capacity
        || !aligned(allocator.owners_pointer)
    {
        return Err(ERROR_CONTEXT);
    }
    let owner_slots = u64::from(allocator.owner_capacity - allocator.owner_count);
    let free = (allocator.free_ranges_pointer, u64::from(allocator.free_range_capacity) * FREE_RANGE_SIZE);
    let owners = (allocator.owners_pointer, u64::from(allocator.owner_capacity) * OWNER_RANGE_SIZE);

    // The install record, edit-plan scratch, context and install lock are
    // written; each must be disjoint from every other record. The read-only
    // inputs may share storage with one another.
    let info_extent = (c.install_info, size_of::<InstallInfo>() as u64);
    let plan_extent = (c.plan_scratch, size_of::<PagingEditPlan>() as u64);
    let context_extent = (context, size_of::<InstallContext>() as u64);
    let lock_extent = (c.install_lock, 8);
    let records = [
        info_extent,
        plan_extent,
        context_extent,
        lock_extent,
        (c.direct_map_info, size_of::<DirectMapInfo>() as u64),
        (c.cache_policy_info, size_of::<CachePolicyInfo>() as u64),
        (c.target_paging_info, size_of::<PagingInfo>() as u64),
        (c.edit_context, size_of::<PagingEditContext>() as u64),
        (c.commit_context, size_of::<PagingCommitContext>() as u64),
        (c.table_alloc_context, size_of::<TableAllocContext>() as u64),
        (c.page_allocator_info, size_of::<PageAllocatorInfo>() as u64),
        ranges,
        mtrrs,
        free,
        owners,
    ];
    for (i, written) in records.iter().take(4).enumerate() {
        if records.iter().enumerate().any(|(j, other)| i != j && overlaps(*written, *other)) {
            return Err(ERROR_INPUT);
        }
    }
    let info = Record(c.install_info as *mut InstallInfo);
    // SAFETY: aligned target paging record.
    let target: PagingInfo = unsafe { load(c.target_paging_info) };
    let previous = info.get();
    *record = Some(Record(c.install_info as *mut InstallInfo));
    if previous.flags != 0
        && (previous.flags != INFO_VALID | INFO_PREFLIGHT || previous.root_physical != target.root_physical)
    {
        return Err(ERROR_STALE);
    }
    info.update(|i| *i = InstallInfo { root_physical: target.root_physical, current_range: 0x100, ..Default::default() });

    if p.validate_cache(c.direct_map_info, c.cache_policy_info) != 0 {
        return Err(ERROR_CACHE);
    }
    // SAFETY: as above; the validator only updates flags and last_error.
    let dm: DirectMapInfo = unsafe { load(c.direct_map_info) };
    let required = FLAG_VALID | FLAG_PLAN_ONLY | FLAG_CACHE_WB_VERIFIED;
    if dm.flags & required != required {
        return Err(ERROR_CACHE);
    }
    info.stage(0x101);
    let la57 = target.flags & PAGING_FLAG_LA57 != 0;
    if target.flags & PAGING_FLAG_VALID == 0
        || target.reserved != 0
        || !matches!((target.level_count, target.virtual_address_bits, la57), (4, 48, false) | (5, 57, true))
    {
        return Err(ERROR_PAGING);
    }
    info.stage(0x102);
    if target.root_physical & 0xFFF != 0 {
        return Err(ERROR_PAGING);
    }
    info.stage(0x103);
    // SAFETY: aligned commit context.
    let commit: PagingCommitContext = unsafe { load(c.commit_context) };
    if commit.active_paging_info == 0 {
        return Err(ERROR_CONTEXT);
    }
    // SAFETY: the commit context's active paging record.
    let active: PagingInfo = unsafe { load(commit.active_paging_info) };
    if active.flags & PAGING_FLAG_VALID == 0 || active.root_physical == target.root_physical {
        return Err(ERROR_PAGING);
    }
    info.stage(0x104);
    // SAFETY: aligned edit context.
    let edit: PagingEditContext = unsafe { load(c.edit_context) };
    if edit.paging_info != c.target_paging_info
        || edit.flags != PAGING_EDIT_CONTEXT_VALID
        || edit.reserved != 0
        || edit.table_resolver == 0
        || edit.target_validator != p.target_validator()
        || edit.target_cookie != c.direct_map_info
        || edit.target_owner_id != OWNER_RAM
    {
        return Err(ERROR_CONTEXT);
    }
    info.stage(0x105);
    if commit.edit_context != c.edit_context
        || commit.table_owner_validator == 0
        || commit.writable_alias_resolver == 0
        || commit.serialization_lock == 0
        || commit.flags != PAGING_COMMIT_CONTEXT_VALID
        || commit.table_owner_id != PAGE_OWNER_PAGE_TABLE
        || commit.reserved != 0
        || commit.reserved2 != 0
        || !aligned(commit.mmio_registry)
        || commit.mmio_handle != 0
        || commit.cache_policy != c.cache_policy_info
    {
        return Err(ERROR_CONTEXT);
    }
    info.stage(0x106);
    // SAFETY: aligned table-allocation context.
    let alloc: TableAllocContext = unsafe { load(c.table_alloc_context) };
    if alloc.flags != TABLE_ALLOC_CONTEXT_VALID || alloc.reserved != 0 || alloc.allocate_page == 0 || alloc.release_page == 0 {
        return Err(ERROR_CONTEXT);
    }
    info.stage(0x107);
    if dm.level_count != target.level_count
        || dm.virtual_address_bits != target.virtual_address_bits
        || dm.physical_address_bits != target.physical_address_bits
    {
        return Err(ERROR_PAGING);
    }
    if dm.physical_address_bits != cache.physical_address_bits {
        return Err(ERROR_CACHE);
    }
    info.stage(0x108);
    if !matches!((active.level_count, active.virtual_address_bits), (4, 48) | (5, 57)) {
        return Err(ERROR_PAGING);
    }
    info.stage(0x109);
    if target.level_count != active.level_count
        || target.virtual_address_bits != active.virtual_address_bits
        || target.cr0 != active.cr0
        || target.cr4 != active.cr4
        || target.efer != active.efer
        || target.flags & PAGING_MODE_FLAGS != active.flags & PAGING_MODE_FLAGS
        || target.cr3_raw & 0xFFF != active.cr3_raw & 0xFFF
    {
        return Err(ERROR_PAGING);
    }
    info.stage(0x10A);
    if p.interrupts_enabled() {
        return Err(ERROR_IF_ENABLED);
    }
    if !p.lock_try_acquire() {
        return Err(ERROR_LOCKED);
    }
    *acquired = true;
    if p.interrupts_enabled() {
        return Err(ERROR_IF_ENABLED);
    }
    if !p.owner_valid(commit.table_owner_validator, target.root_physical, PAGE_OWNER_PAGE_TABLE, commit.table_owner_cookie) {
        return Err(ERROR_OWNER);
    }
    // SAFETY: the validated plan record.
    let estimate = unsafe { super::direct_map_estimate::estimate(c.direct_map_info) }.map_err(|_| ERROR_PLAN)?;
    info.update(|i| {
        i.expected_4k_leaves = estimate.leaves_4k;
        i.expected_2m_leaves = estimate.leaves_2m;
        i.estimated_table_pages = estimate.table_pages;
    });
    let tables = estimate.table_pages;
    // SAFETY: as above.
    let allocator: PageAllocatorInfo = unsafe { load(c.page_allocator_info) };
    if tables > allocator.free_pages || tables > owner_slots || tables > TABLE_MAPPING_BUDGET {
        return Err(ERROR_CAPACITY);
    }
    // SAFETY: as above.
    let alloc: TableAllocContext = unsafe { load(c.table_alloc_context) };
    if alloc.flags != TABLE_ALLOC_CONTEXT_VALID || alloc.reserved != 0 || !aligned(alloc.allocate_cookie) {
        return Err(ERROR_CONTEXT);
    }
    // SAFETY: the allocator's aligned table cookie.
    let cookie: TableAllocCookie = unsafe { load(alloc.allocate_cookie) };
    if cookie.flags != TABLE_COOKIE_VALID
        || cookie.reserved != 0
        || cookie.allocator_info != c.page_allocator_info
        || cookie.table_count > cookie.table_capacity
    {
        return Err(ERROR_CONTEXT);
    }
    if cookie.table_capacity == 0 {
        return Err(ERROR_CAPACITY);
    }
    if cookie.table_capacity > MAPPING_MAX_TABLES {
        return Err(ERROR_CONTEXT);
    }
    let needed = tables.checked_add(u64::from(cookie.table_count)).ok_or(ERROR_CAPACITY)?;
    if needed > u64::from(cookie.table_capacity) || needed > TABLE_MAPPING_BUDGET {
        return Err(ERROR_CAPACITY);
    }
    if !aligned(cookie.table_pages_pointer) {
        return Err(ERROR_CONTEXT);
    }
    info.update(|i| {
        i.allocator_generation = allocator.generation;
        i.current_range = 0;
        i.flags = INFO_VALID | INFO_PREFLIGHT;
        i.last_error = ERROR_NONE;
    });
    Ok(())
}

/// Commit one leaf and verify it by an independent walk.
fn commit_leaf(p: &mut impl InstallPlatform, c: &InstallContext, info: &Record, physical: u64, size: u64, flags: u32) -> u32 {
    let slot = 0u64;
    // SAFETY: the preflighted plan record; a private aligned output slot.
    let Ok(alias) = (unsafe { plan_address(c.direct_map_info, physical, size, &slot as *const u64 as u64) }) else {
        return ERROR_PLAN;
    };
    if p.plan_map_4k(c.edit_context, alias, physical, flags, c.plan_scratch) != 0 {
        return ERROR_PLAN;
    }
    if p.commit_full(c.commit_context, c.plan_scratch, c.table_alloc_context) != 0 {
        return ERROR_COMMIT;
    }
    let large = size == PAGE_2M;
    let mut wrapped = false;
    info.update(|i| {
        if large {
            i.committed_2m_leaves = i.committed_2m_leaves.wrapping_add(1);
        } else {
            i.committed_4k_leaves = i.committed_4k_leaves.wrapping_add(1);
        }
        let (bytes, carry) = i.committed_bytes.overflowing_add(size);
        i.committed_bytes = bytes;
        wrapped = carry;
    });
    if wrapped {
        return ERROR_VERIFY;
    }
    // SAFETY: preflighted allocator and edit records.
    let generation = unsafe { load::<PageAllocatorInfo>(c.page_allocator_info) }.generation;
    info.update(|i| i.allocator_generation = generation);
    // SAFETY: as above.
    let edit: PagingEditContext = unsafe { load(c.edit_context) };
    let mut walk = PagingResult::default();
    if p.walk(c.target_paging_info, alias, edit.table_resolver, edit.resolver_cookie, &mut walk) != 0 {
        return ERROR_VERIFY;
    }
    let required = PAGING_RESULT_PRESENT | PAGING_RESULT_WRITABLE | PAGING_RESULT_NO_EXECUTE;
    let entry = walk.leaf_entry;
    // PWT, PCD and global must be clear; a 2-MiB leaf has PS set and its PAT
    // bit (12) clear, a 4-KiB leaf has PAT bit 7 clear.
    let kind_ok = if large { entry & (1 << 12) == 0 && entry & (1 << 7) != 0 } else { entry & (1 << 7) == 0 };
    if walk.physical_address != physical
        || walk.page_size != size
        || walk.effective_flags & 0xFFFF_FFFF != required
        || entry & ((1 << 3) | (1 << 4) | (1 << 8)) != 0
        || !kind_ok
    {
        return ERROR_VERIFY;
    }
    ERROR_NONE
}

/// Preflight, then install every planned leaf. Returns a
/// `DIRECT_MAP_INSTALL_ERROR_*`; `PARTIAL` when leaves were committed before
/// a failure.
///
/// # Safety
/// As for [`preflight`]; nothing else edits or activates the target root
/// while this runs.
pub unsafe fn install(p: &mut impl InstallPlatform, context: u64) -> u32 {
    if context == 0 || context & 7 != 0 {
        return ERROR_INPUT;
    }
    // SAFETY: an aligned context (caller contract).
    let lock_address = unsafe { load::<InstallContext>(context) }.install_lock;
    if lock_address == 0 || lock_address & 7 != 0 {
        return ERROR_CONTEXT;
    }
    // SAFETY: an aligned, live lock word shared only through atomics.
    let lock = unsafe { AtomicU64::from_ptr(lock_address as *mut u64) };
    if lock.compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire).is_err() {
        return ERROR_LOCKED;
    }
    // SAFETY: forwarded caller contract.
    let status = unsafe { preflight(p, context) };
    if status != ERROR_NONE {
        lock.store(0, Ordering::Release);
        return status;
    }
    // SAFETY: the preflighted context and records.
    let c: InstallContext = unsafe { load(context) };
    let info = Record(c.install_info as *mut InstallInfo);
    info.update(|i| i.flags = INFO_VALID | INFO_BUILDING);
    // SAFETY: as above.
    let status = match unsafe { build(p, &c, &info) } {
        Ok(()) => {
            info.update(|i| {
                i.flags = INFO_VALID | INFO_BUILT_INACTIVE;
                i.last_error = ERROR_NONE;
            });
            ERROR_NONE
        }
        Err(error) => {
            let state = info.get();
            info.update(|i| i.last_error = error);
            if state.committed_4k_leaves.wrapping_add(state.committed_2m_leaves) != 0 {
                info.update(|i| i.flags = INFO_VALID | INFO_PARTIAL | INFO_FAILED);
                ERROR_PARTIAL
            } else {
                info.update(|i| i.flags = INFO_VALID | INFO_FAILED);
                error
            }
        }
    };
    lock.store(0, Ordering::Release);
    status
}

unsafe fn build(p: &mut impl InstallPlatform, c: &InstallContext, info: &Record) -> Result<(), u32> {
    let small = MAP_FLAG_WRITE | MAP_FLAG_NX;
    let large = small | MAP_FLAG_LARGE_2M;
    let mut index = 0u32;
    loop {
        // SAFETY: the preflighted plan record.
        let dm: DirectMapInfo = unsafe { load(c.direct_map_info) };
        if index >= dm.range_count {
            let state = info.get();
            if state.committed_4k_leaves != state.expected_4k_leaves
                || state.committed_2m_leaves != state.expected_2m_leaves
                || state.committed_bytes != dm.total_bytes
            {
                return Err(ERROR_VERIFY);
            }
            return Ok(());
        }
        // SAFETY: index < count <= capacity preflighted rows.
        let row: DirectMapRange = unsafe { load(dm.ranges_pointer + u64::from(index) * 32) };
        // The NASM installer recorded the row's page count here; kept as is.
        info.update(|i| i.current_range = row.page_count as u32);
        let offset = row.physical_base & (PAGE_2M - 1);
        let prefix = if offset == 0 { 0 } else { ((PAGE_2M - offset) >> 12).min(row.page_count) };
        let rest = row.page_count - prefix;
        let mut physical = row.physical_base;
        for (count, size, flags) in [(prefix, PAGE_4K, small), (rest >> 9, PAGE_2M, large), (rest & 0x1FF, PAGE_4K, small)] {
            for _ in 0..count {
                let status = commit_leaf(p, c, info, physical, size, flags);
                if status != ERROR_NONE {
                    info.update(|i| i.failed_physical = physical);
                    return Err(status);
                }
                let (next, carry) = physical.overflowing_add(size);
                physical = next;
                if carry {
                    info.update(|i| i.failed_physical = physical);
                    return Err(ERROR_OVERFLOW);
                }
            }
        }
        index += 1;
    }
}

#[cfg(not(test))]
mod kernel {
    use super::{InstallPlatform, PagingEditPlan, PagingResult};

    extern "sysv64" {
        fn paging_global_lock_try_acquire() -> u32;
        fn paging_global_lock_release();
        fn direct_map_validate_cache(info: u64, policy: u64) -> u32;
        fn direct_map_install_target_validate(physical: u64, owner: u32, map_flags: u32, info: u64) -> u64;
        fn paging_plan_map_4k(edit: u64, virtual_address: u64, physical: u64, flags: u32, out: *mut PagingEditPlan) -> u32;
        fn paging_commit_map_full(context: u64, plan: u64, alloc: u64) -> u32;
        fn paging_walk_virtual(info: u64, virtual_address: u64, resolver: u64, cookie: u64, out: *mut PagingResult) -> u32;
    }

    type Validator = unsafe extern "sysv64" fn(u64, u32, u64) -> u32;

    struct Kernel;

    impl InstallPlatform for Kernel {
        fn validate_cache(&mut self, info: u64, policy: u64) -> u32 {
            // SAFETY: preflighted, disjoint plan and policy records.
            unsafe { direct_map_validate_cache(info, policy) }
        }

        fn interrupts_enabled(&self) -> bool {
            let flags: u64;
            // SAFETY: reads RFLAGS only.
            unsafe { core::arch::asm!("pushfq", "pop {}", out(reg) flags, options(preserves_flags)) };
            flags & (1 << 9) != 0
        }

        fn lock_try_acquire(&mut self) -> bool {
            // SAFETY: the global paging lock's ABI.
            unsafe { paging_global_lock_try_acquire() != 0 }
        }

        fn lock_release(&mut self) {
            // SAFETY: releases the lock this preflight acquired.
            unsafe { paging_global_lock_release() }
        }

        fn owner_valid(&mut self, validator: u64, physical: u64, owner: u32, cookie: u64) -> bool {
            // SAFETY: a nonzero validator with the documented ABI.
            unsafe { core::mem::transmute::<u64, Validator>(validator)(physical, owner, cookie) == 1 }
        }

        fn target_validator(&self) -> u64 {
            let address: u64;
            // SAFETY: computes a RIP-relative address; no memory access.
            unsafe {
                core::arch::asm!("lea {}, [rip + {}]", out(reg) address, sym direct_map_install_target_validate,
                    options(nomem, nostack, preserves_flags));
            }
            address
        }

        fn plan_map_4k(&mut self, edit: u64, virtual_address: u64, physical: u64, flags: u32, plan: u64) -> u32 {
            // SAFETY: preflighted edit context and private plan scratch.
            unsafe { paging_plan_map_4k(edit, virtual_address, physical, flags, plan as *mut PagingEditPlan) }
        }

        fn commit_full(&mut self, commit: u64, plan: u64, alloc: u64) -> u32 {
            // SAFETY: preflighted commit, plan and allocation records.
            unsafe { paging_commit_map_full(commit, plan, alloc) }
        }

        fn walk(&mut self, info: u64, virtual_address: u64, resolver: u64, cookie: u64, out: &mut PagingResult) -> u32 {
            // SAFETY: preflighted target paging record and resolver.
            unsafe { paging_walk_virtual(info, virtual_address, resolver, cookie, out) }
        }
    }

    /// Kernel ABI (unchanged): RDI = `DIRECT_MAP_INSTALL_CONTEXT*`; EAX =
    /// `DIRECT_MAP_INSTALL_ERROR_*`.
    ///
    /// # Safety
    /// As for [`super::preflight`].
    #[no_mangle]
    pub unsafe extern "sysv64" fn direct_map_install_preflight(context: u64) -> u32 {
        // SAFETY: forwarded caller contract.
        unsafe { super::preflight(&mut Kernel, context) }
    }

    /// Kernel ABI (unchanged): RDI = `DIRECT_MAP_INSTALL_CONTEXT*`; EAX =
    /// `DIRECT_MAP_INSTALL_ERROR_*`.
    ///
    /// # Safety
    /// As for [`super::install`].
    #[no_mangle]
    pub unsafe extern "sysv64" fn direct_map_install(context: u64) -> u32 {
        // SAFETY: forwarded caller contract.
        unsafe { super::install(&mut Kernel, context) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mm::direct_map_address::RANGE_FLAG_VALID;

    const BASE: u64 = 0xFFFF_8000_0000_0000;
    const VALIDATOR: u64 = 0xDEAD_0000;

    #[derive(Default)]
    struct Fake {
        interrupts: bool,
        locked: bool,
        lock_held: bool,
        owner_bad: bool,
        fail_commit_at: Option<usize>,
        bad_walk: bool,
        pending: (u64, u64, u32),
        committed: Vec<(u64, u64, u32)>,
    }

    impl InstallPlatform for Fake {
        fn validate_cache(&mut self, _: u64, _: u64) -> u32 {
            0
        }
        fn interrupts_enabled(&self) -> bool {
            self.interrupts
        }
        fn lock_try_acquire(&mut self) -> bool {
            if self.locked {
                return false;
            }
            self.lock_held = true;
            true
        }
        fn lock_release(&mut self) {
            assert!(self.lock_held);
            self.lock_held = false;
        }
        fn owner_valid(&mut self, _: u64, _: u64, owner: u32, _: u64) -> bool {
            assert_eq!(owner, PAGE_OWNER_PAGE_TABLE);
            !self.owner_bad
        }
        fn target_validator(&self) -> u64 {
            VALIDATOR
        }
        fn plan_map_4k(&mut self, _: u64, va: u64, pa: u64, flags: u32, _: u64) -> u32 {
            self.pending = (va, pa, flags);
            0
        }
        fn commit_full(&mut self, _: u64, _: u64, _: u64) -> u32 {
            if self.fail_commit_at == Some(self.committed.len()) {
                return 1;
            }
            self.committed.push(self.pending);
            0
        }
        fn walk(&mut self, _: u64, va: u64, _: u64, _: u64, out: &mut PagingResult) -> u32 {
            let Some(&(_, pa, flags)) = self.committed.iter().find(|c| c.0 == va) else { return 1 };
            let large = flags & MAP_FLAG_LARGE_2M != 0;
            *out = PagingResult {
                physical_address: pa,
                page_size: if large { PAGE_2M } else { PAGE_4K },
                leaf_entry: pa | 0x3 | (1 << 63) | if large { 1 << 7 } else { 0 } | if self.bad_walk { 1 << 4 } else { 0 },
                effective_flags: PAGING_RESULT_PRESENT | PAGING_RESULT_WRITABLE | PAGING_RESULT_NO_EXECUTE,
            };
            0
        }
    }

    /// Every record the installer reads, each in its own allocation.
    #[allow(dead_code)]
    struct World {
        rows: Vec<DirectMapRange>,
        dm: Box<DirectMapInfo>,
        mtrrs: Vec<u64>,
        cache: Box<CachePolicyInfo>,
        target: Box<PagingInfo>,
        active: Box<PagingInfo>,
        edit: Box<PagingEditContext>,
        commit: Box<PagingCommitContext>,
        alloc: Box<TableAllocContext>,
        cookie: Box<TableAllocCookie>,
        tables: Vec<u64>,
        allocator: Box<PageAllocatorInfo>,
        free: Vec<u64>,
        owners: Vec<u64>,
        plan: Box<PagingEditPlan>,
        info: Box<InstallInfo>,
        lock: Box<u64>,
        context: Box<InstallContext>,
    }

    impl World {
        fn new(extents: &[(u64, u64)]) -> Self {
            let rows: Vec<DirectMapRange> = extents
                .iter()
                .map(|&(pa, pages)| DirectMapRange { physical_base: pa, virtual_base: BASE + pa, page_count: pages, flags: RANGE_FLAG_VALID, reserved: 0 })
                .collect();
            let pages: u64 = extents.iter().map(|e| e.1).sum();
            let last = rows.last().unwrap();
            let dm = Box::new(DirectMapInfo {
                flags: FLAG_VALID | FLAG_PLAN_ONLY | FLAG_CACHE_WB_VERIFIED,
                range_count: rows.len() as u32,
                range_capacity: rows.len() as u32,
                ranges_pointer: rows.as_ptr() as u64,
                virtual_base: BASE,
                total_pages: pages,
                total_bytes: pages << 12,
                highest_physical_end: last.physical_base + (last.page_count << 12),
                physical_address_bits: 39,
                virtual_address_bits: 48,
                level_count: 4,
                ..Default::default()
            });
            let mtrrs = vec![0u64; 3];
            // SAFETY: plain-data record.
            let mut cache: Box<CachePolicyInfo> = Box::new(unsafe { core::mem::zeroed() });
            cache.physical_address_bits = 39;
            cache.variable_capacity = 1;
            cache.ranges_pointer = mtrrs.as_ptr() as u64;
            let mode = PagingInfo {
                flags: PAGING_FLAG_VALID | (1 << 1),
                cr3_raw: 0x5000,
                root_physical: 0x5000,
                physical_address_bits: 39,
                virtual_address_bits: 48,
                level_count: 4,
                ..Default::default()
            };
            let target = Box::new(PagingInfo { root_physical: 0x9000, ..mode });
            let active = Box::new(mode);
            let mut world = World {
                rows,
                dm,
                mtrrs,
                cache,
                target,
                active,
                edit: Box::default(),
                commit: Box::default(),
                alloc: Box::default(),
                cookie: Box::default(),
                tables: vec![0; 64],
                allocator: Box::default(),
                free: vec![0; 2],
                owners: vec![0; 3 * 16],
                plan: Box::default(),
                info: Box::default(),
                lock: Box::new(0),
                context: Box::default(),
            };
            world.link();
            world
        }

        fn link(&mut self) {
            fn a<T>(r: &T) -> u64 {
                r as *const T as u64
            }
            *self.edit = PagingEditContext {
                paging_info: a(&*self.target),
                table_resolver: 1,
                target_validator: VALIDATOR,
                target_cookie: a(&*self.dm),
                target_owner_id: OWNER_RAM,
                flags: PAGING_EDIT_CONTEXT_VALID,
                ..Default::default()
            };
            *self.commit = PagingCommitContext {
                edit_context: a(&*self.edit),
                active_paging_info: a(&*self.active),
                table_owner_validator: 1,
                writable_alias_resolver: 1,
                serialization_lock: 1,
                flags: PAGING_COMMIT_CONTEXT_VALID,
                table_owner_id: PAGE_OWNER_PAGE_TABLE,
                mmio_registry: 8,
                cache_policy: a(&*self.cache),
                ..Default::default()
            };
            *self.allocator = PageAllocatorInfo {
                flags: PAGE_ALLOCATOR_FLAG_VALID,
                free_range_count: 1,
                free_range_capacity: 1,
                owner_capacity: 16,
                free_pages: 1000,
                free_ranges_pointer: self.free.as_ptr() as u64,
                owners_pointer: self.owners.as_ptr() as u64,
                generation: 42,
                ..Default::default()
            };
            *self.cookie = TableAllocCookie {
                allocator_info: a(&*self.allocator),
                table_pages_pointer: self.tables.as_ptr() as u64,
                table_capacity: 64,
                flags: TABLE_COOKIE_VALID,
                ..Default::default()
            };
            *self.alloc = TableAllocContext {
                allocate_page: 1,
                allocate_cookie: a(&*self.cookie),
                release_page: 1,
                flags: TABLE_ALLOC_CONTEXT_VALID,
                ..Default::default()
            };
            *self.context = InstallContext {
                direct_map_info: a(&*self.dm),
                cache_policy_info: a(&*self.cache),
                target_paging_info: a(&*self.target),
                edit_context: a(&*self.edit),
                commit_context: a(&*self.commit),
                table_alloc_context: a(&*self.alloc),
                page_allocator_info: a(&*self.allocator),
                plan_scratch: a(&*self.plan),
                install_info: a(&*self.info),
                install_lock: a(&*self.lock),
                flags: CONTEXT_VALID,
                reserved: 0,
            };
        }

        fn context(&self) -> u64 {
            &*self.context as *const InstallContext as u64
        }
    }

    #[test]
    fn installs_every_leaf_and_marks_the_root_built() {
        // 1 MiB + 2 MiB + 4 KiB: 256 + 1 prefix/suffix 4-KiB leaves and one 2-MiB leaf.
        let w = World::new(&[(0x10_0000, 0x301)]);
        let mut p = Fake::default();
        // SAFETY: test records.
        assert_eq!(unsafe { install(&mut p, w.context()) }, ERROR_NONE);
        assert_eq!(w.info.flags, INFO_VALID | INFO_BUILT_INACTIVE);
        assert_eq!((w.info.committed_4k_leaves, w.info.committed_2m_leaves), (0x101, 1));
        assert_eq!(w.info.committed_bytes, 0x301 << 12);
        assert_eq!(w.info.root_physical, 0x9000);
        assert_eq!(w.info.allocator_generation, 42);
        assert_eq!(*w.lock, 0);
        assert!(!p.lock_held);
        assert_eq!(p.committed[0x100], (BASE + 0x20_0000, 0x20_0000, MAP_FLAG_WRITE | MAP_FLAG_NX | MAP_FLAG_LARGE_2M));
    }

    #[test]
    fn a_failure_after_the_first_leaf_is_partial() {
        let w = World::new(&[(0x10_0000, 4)]);
        let mut p = Fake { fail_commit_at: Some(2), ..Default::default() };
        // SAFETY: test records.
        assert_eq!(unsafe { install(&mut p, w.context()) }, ERROR_PARTIAL);
        assert_eq!(w.info.flags, INFO_VALID | INFO_PARTIAL | INFO_FAILED);
        assert_eq!((w.info.last_error, w.info.failed_physical), (ERROR_COMMIT, 0x10_2000));
        assert_eq!(*w.lock, 0);

        let w = World::new(&[(0x10_0000, 4)]);
        let mut p = Fake { bad_walk: true, ..Default::default() };
        // SAFETY: test records.
        assert_eq!(unsafe { install(&mut p, w.context()) }, ERROR_PARTIAL, "the first leaf was committed");
        assert_eq!(w.info.last_error, ERROR_VERIFY);

        let w = World::new(&[(0x10_0000, 4)]);
        let mut p = Fake { fail_commit_at: Some(0), ..Default::default() };
        // SAFETY: test records.
        assert_eq!(unsafe { install(&mut p, w.context()) }, ERROR_COMMIT);
        assert_eq!(w.info.flags, INFO_VALID | INFO_FAILED);
    }

    #[test]
    fn preflight_records_its_estimate_and_releases_the_lock() {
        let w = World::new(&[(0x10_0000, 0x301)]);
        let mut p = Fake::default();
        // SAFETY: test records.
        assert_eq!(unsafe { preflight(&mut p, w.context()) }, ERROR_NONE);
        assert_eq!(w.info.flags, INFO_VALID | INFO_PREFLIGHT);
        assert_eq!((w.info.expected_4k_leaves, w.info.expected_2m_leaves), (0x101, 1));
        assert_eq!(w.info.estimated_table_pages, 4);
        assert!(!p.lock_held);
        // A repeated preflight of the same root is allowed; a different root is stale.
        // SAFETY: test records.
        assert_eq!(unsafe { preflight(&mut p, w.context()) }, ERROR_NONE);
        let mut w2 = World::new(&[(0x10_0000, 1)]);
        w2.info.flags = INFO_VALID | INFO_PREFLIGHT;
        w2.info.root_physical = 0x7000;
        // SAFETY: test records.
        assert_eq!(unsafe { preflight(&mut p, w2.context()) }, ERROR_STALE);
        assert_eq!(w2.info.flags, INFO_VALID | INFO_FAILED);
    }

    #[test]
    fn preflight_rejects_unsafe_states() {
        // SAFETY: test records.
        let run = |w: &World, p: &mut Fake| unsafe { preflight(p, w.context()) };
        let w = World::new(&[(0x10_0000, 1)]);
        assert_eq!(run(&w, &mut Fake { interrupts: true, ..Default::default() }), ERROR_IF_ENABLED);
        assert_eq!(w.info.last_error, ERROR_IF_ENABLED);
        assert_eq!(w.info.current_range, 0x10A);
        assert_eq!(run(&w, &mut Fake::default()), ERROR_STALE, "a failed record is never reused");
        let w = World::new(&[(0x10_0000, 1)]);
        assert_eq!(run(&w, &mut Fake { locked: true, ..Default::default() }), ERROR_LOCKED);
        let w = World::new(&[(0x10_0000, 1)]);
        assert_eq!(run(&w, &mut Fake { owner_bad: true, ..Default::default() }), ERROR_OWNER);

        let mut w = World::new(&[(0x10_0000, 1)]);
        w.target.root_physical = w.active.root_physical;
        assert_eq!(run(&w, &mut Fake::default()), ERROR_PAGING, "the target root must be inactive");

        let mut w = World::new(&[(0x10_0000, 1)]);
        w.edit.target_validator = 7;
        assert_eq!(run(&w, &mut Fake::default()), ERROR_CONTEXT);

        let mut w = World::new(&[(0x10_0000, 1)]);
        w.allocator.free_pages = 1;
        assert_eq!(run(&w, &mut Fake::default()), ERROR_CAPACITY);

        let mut w = World::new(&[(0x10_0000, 1)]);
        w.context.plan_scratch = w.context.install_info;
        assert_eq!(run(&w, &mut Fake::default()), ERROR_INPUT, "scratch overlaps the install record");
        assert_eq!(w.info.flags, 0, "an aliased record is never written");
        assert_eq!(run(&w, &mut Fake::default()), ERROR_INPUT);
        // SAFETY: rejected before any access.
        assert_eq!(unsafe { preflight(&mut Fake::default(), 12) }, ERROR_INPUT);
    }

    #[test]
    fn a_held_install_lock_is_reported() {
        let mut w = World::new(&[(0x10_0000, 1)]);
        *w.lock = 1;
        // SAFETY: test records.
        assert_eq!(unsafe { install(&mut Fake::default(), w.context()) }, ERROR_LOCKED);
        assert_eq!(*w.lock, 1);
        w.context.install_lock = 0;
        // SAFETY: test records.
        assert_eq!(unsafe { install(&mut Fake::default(), w.context()) }, ERROR_CONTEXT);
    }

    #[test]
    fn overlap_counts_overflow_as_overlap() {
        assert!(!overlaps((0, 8), (8, 8)));
        assert!(overlaps((0, 9), (8, 8)));
        assert!(overlaps((u64::MAX, 2), (0, 1)));
    }
}
