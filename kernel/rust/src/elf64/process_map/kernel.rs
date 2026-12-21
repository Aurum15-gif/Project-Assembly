//! BSP-only adapter to the paging and allocator ABIs. The root inventory and
//! the later activation path keep pointers into the static workspace. Never
//! put the ledger or a callback cookie on the stack.

use super::*;
use crate::elf64::initial_stack::kernel_elf64_initial_stack_rsp;
use crate::mm::{
    allocator_claim::page_allocator_allocate,
    allocator_mapping::{page_allocator_mapping_resolve_direct_alias, page_allocator_mapping_resolve_direct_alias_one},
    allocator_owner_validation::{page_allocator_validate_mapping_owner_claim, page_allocator_validate_table_owner_claim},
    allocator_tables::Allocation,
    direct_map_install::{PageAllocatorInfo, TableAllocContext, TableAllocCookie},
    full::paging_commit_map_full,
    unmap::paging_space_unmap_page,
    page_access::{page_access_init, page_access_register_verified},
    root_set_init::{PAGE_OWNER_PAGE_TABLE, PAGING_FLAG_UEFI_IDENTITY_VALIDATED},
    space_checks::SPACE_CONTEXT_VALID,
    space_ledger::MAX_MAPPINGS,
    walk::paging_walk_virtual,
};
use core::arch::asm;
use core::mem::size_of;
use core::ptr::{addr_of, addr_of_mut};
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

const MAX_TABLES: usize = 256;
const ACCESS_CAPACITY: u32 = 256;
const DESTROYED: u32 = 1 << 5;

extern "sysv64" {
    static paging_global_mutation_lock: u64;
    fn paging_global_lock_try_acquire() -> u32;
    fn paging_global_lock_release();
    fn direct_map_resolve_table(page: u64, context: u64) -> u64;
    fn page_allocator_mapping_table_allocate(owner: u32, cookie: u64) -> Allocation;
    fn page_allocator_mapping_table_release(page: u64, owner: u32, cookie: u64) -> u32;
    fn page_allocator_process_root_release(root: u64, owner: u32, info: u64) -> u32;
    fn paging_root_set_register_inactive(set: u64, source: u64) -> u32;
    fn paging_space_init(info: u64, rows: u64, capacity: u32, context: u64) -> u32;
    fn paging_plan_map_4k(edit: u64, va: u64, pa: u64, flags: u32, out: *mut PagingEditPlan) -> u32;
    fn paging_space_register_verified(info: u64, context: u64, request: u64) -> u32;
    fn paging_root_set_retire_inactive(set: u64, root: u64, info: u64, context: u64) -> u32;
    fn paging_root_set_finalize_retired(context: u64) -> u32;
    fn kernel_elf64_build_process_kernel_mappings(
        paging: u64, space: u64, context: u64, descriptor: u64, tables: u64,
    ) -> u32;
}

// Keep callback and external data addresses PC-relative in the flat image.
macro_rules! address {
    ($symbol:path) => {{
        let ptr: u64;
        // SAFETY: LEA only computes a resident symbol's address.
        unsafe { asm!("lea {}, [rip + {}]", out(reg) ptr, sym $symbol, options(nomem, nostack, preserves_flags)) };
        ptr
    }};
}

#[repr(C, align(16))]
struct Workspace {
    paging: PagingInfo,
    descriptor: PagingRootDescriptor,
    space: PagingSpaceInfo,
    context: PagingSpaceContext,
    rows: [PagingSpaceMapping; MAX_MAPPINGS as usize],
    edit: PagingEditContext,
    commit: PagingCommitContext,
    tables: TableAllocContext,
    cookie: TableAllocCookie,
    journal: [u64; MAX_TABLES],
    unmap: PagingSpaceUnmapContext,
}

#[repr(C, align(16))]
pub struct Aligned<T>(T);

// SAFETY: all fields in these three ABI records are integers or integer arrays.
static mut WORK: Workspace = unsafe { core::mem::zeroed() };
// SAFETY: the initially unpublished process state consists of integer fields.
#[no_mangle]
pub static mut kernel_elf64_process_state: Aligned<ProcessState> = unsafe { core::mem::zeroed() };
// SAFETY: the BSP fills every integer field before calling the mapper.
#[no_mangle]
pub static mut kernel_elf64_process_map_context: Aligned<ProcessMapContext> = unsafe { core::mem::zeroed() };

#[no_mangle]
pub static kernel_elf64_process_map_diag_stage: AtomicU32 = AtomicU32::new(0);
#[no_mangle]
pub static kernel_elf64_process_map_diag_segment: AtomicU32 = AtomicU32::new(0);
#[no_mangle]
pub static kernel_elf64_process_map_diag_page: AtomicU32 = AtomicU32::new(0);
#[no_mangle]
pub static kernel_elf64_process_map_diag_error: AtomicU32 = AtomicU32::new(0);
#[no_mangle]
pub static kernel_elf64_process_map_diag_space_error: AtomicU32 = AtomicU32::new(0);
#[no_mangle]
pub static kernel_elf64_process_map_diag_reclaimed: AtomicU32 = AtomicU32::new(0);
#[no_mangle]
pub static kernel_elf64_process_map_diag_leaked: AtomicU32 = AtomicU32::new(0);
#[no_mangle]
pub static kernel_elf64_process_map_diag_tables: AtomicU32 = AtomicU32::new(0);
#[no_mangle]
pub static kernel_elf64_process_map_diag_va: AtomicU64 = AtomicU64::new(0);
#[no_mangle]
pub static kernel_elf64_process_map_diag_pa: AtomicU64 = AtomicU64::new(0);

// A direct Rust reference to a globally visible static can go through the
// GOT. Use the same RIP-relative address as the stack publisher.
macro_rules! word {
    ($name:path, $ty:ty) => {{
        let ptr = address!($name);
        // SAFETY: each invocation names a resident atomic of this width.
        unsafe { &*(ptr as *const $ty) }
    }};
}

pub(super) fn state_ptr() -> *mut ProcessState {
    address!(kernel_elf64_process_state) as *mut ProcessState
}

fn stage(value: u32) {
    word!(kernel_elf64_process_map_diag_stage, AtomicU32).store(value, Ordering::Relaxed);
}

fn error(value: u32) {
    word!(kernel_elf64_process_map_diag_error, AtomicU32).store(value, Ordering::Relaxed);
}

fn reset() {
    stage(1);
    // SAFETY: BSP entry exclusively owns the unpublished process record.
    unsafe { state_ptr().write(ProcessState::default()) };
    word!(kernel_elf64_process_map_diag_segment, AtomicU32).store(0, Ordering::Relaxed);
    word!(kernel_elf64_process_map_diag_page, AtomicU32).store(0, Ordering::Relaxed);
    word!(kernel_elf64_process_map_diag_va, AtomicU64).store(0, Ordering::Relaxed);
    word!(kernel_elf64_process_map_diag_pa, AtomicU64).store(0, Ordering::Relaxed);
    word!(kernel_elf64_process_map_diag_space_error, AtomicU32).store(0, Ordering::Relaxed);
    word!(kernel_elf64_process_map_diag_reclaimed, AtomicU32).store(0, Ordering::Relaxed);
    word!(kernel_elf64_process_map_diag_leaked, AtomicU32).store(0, Ordering::Relaxed);
    word!(kernel_elf64_process_map_diag_tables, AtomicU32).store(0, Ordering::Relaxed);
    error(0);
}

/// All nonzero context pointers name live kernel records. The caller owns
/// the workspace exclusively and has detached any earlier bootstrap root.
struct Mapper {
    ctx: ProcessMapContext,
    work: *mut Workspace,
    resolver: u64,
}

impl Mapper {
    fn active(&self) -> PagingInfo {
        // SAFETY: the active record is pinned throughout this BSP transaction.
        unsafe { (self.ctx.active_paging_info as *const PagingInfo).read() }
    }

    fn root_generation(&self) -> u64 {
        // SAFETY: the root set remains resident while its inventory changes.
        unsafe { (*(self.ctx.root_set as *const PagingRootSetInfo)).generation }
    }

    fn active_root_matches(&self) -> bool {
        let cr3: u64;
        // SAFETY: read-only access to the BSP control register at CPL0.
        unsafe { asm!("mov {}, cr3", out(reg) cr3, options(nostack, preserves_flags)) };
        active_unchanged(&self.active(), cr3)
    }

    fn allocate_root(&self) -> Result<u64, u32> {
        let mut root = 0u64;
        let flags: u64;
        // SAFETY: save the caller's IF, hold the global lock only around the
        // allocator mutation and restore the flags on both failure paths.
        let allocated = unsafe {
            asm!("pushfq", "pop {}", "cli", out(reg) flags);
            let locked = paging_global_lock_try_acquire() != 0;
            let success = locked && page_allocator_allocate(
                self.ctx.allocator_info, 1, 1, PAGE_OWNER_PAGE_TABLE, addr_of_mut!(root) as u64,
            ) == 1;
            if locked {
                paging_global_lock_release();
            }
            asm!("push {}", "popfq", in(reg) flags);
            success
        };
        if !allocated || root == 0 {
            return Err(ALLOC);
        }
        // SAFETY: this is a newly allocated private page and a live direct-map context.
        let alias = unsafe { page_allocator_mapping_resolve_direct_alias_one(root, self.ctx.direct_alias_context) };
        if alias == 0 {
            return Err(ALIAS);
        }
        // SAFETY: the one-page resolver just verified this writable alias.
        unsafe { (alias as *mut u8).write_bytes(0, PAGE_SIZE as usize) };
        Ok(root)
    }

    fn initialize(&self, root: u64) -> Result<(), u32> {
        let c = &self.ctx;
        let w = self.work;
        let active = self.active();
        let lock = address!(paging_global_mutation_lock);
        let table_owner = address!(page_allocator_validate_table_owner_claim);
        let image_owner = address!(page_allocator_validate_mapping_owner_claim);
        let writable = address!(page_allocator_mapping_resolve_direct_alias_one);
        let allocate = address!(page_allocator_mapping_table_allocate);
        let release = address!(page_allocator_mapping_table_release);

        // SAFETY: all records live in distinct static storage. Only raw
        // addresses cross the ABI, including the addresses retained by the
        // inventory and the supervisor build after this function returns.
        unsafe {
            let target = addr_of_mut!((*w).paging) as u64;
            (*w).paging = PagingInfo {
                root_physical: root,
                cr3_raw: root | (active.cr3_raw & PAGE_MASK),
                flags: active.flags & !PAGING_FLAG_UEFI_IDENTITY_VALIDATED,
                reserved: 0, last_error: 0, ..active
            };
            (*w).descriptor = PagingRootDescriptor {
                paging_info: target, table_resolver: self.resolver, resolver_cookie: c.direct_map_context,
                table_owner_validator: table_owner, owner_cookie: c.allocator_info, flags: INACTIVE, reserved: 0,
            };
            if paging_root_set_register_inactive(c.root_set, addr_of!((*w).descriptor) as u64) != 0 {
                return Err(ROOT);
            }

            (*w).context = PagingSpaceContext {
                active_paging_info: c.active_paging_info, target_paging_info: target,
                table_resolver: self.resolver, resolver_cookie: c.direct_map_context,
                table_owner_validator: table_owner, table_owner_cookie: c.allocator_info,
                target_validator: image_owner, target_cookie: c.allocator_info,
                serialization_lock: lock, flags: SPACE_CONTEXT_VALID, reserved: 0,
            };
            if paging_space_init(
                addr_of_mut!((*w).space) as u64, addr_of_mut!((*w).rows) as u64,
                MAX_MAPPINGS, addr_of!((*w).context) as u64,
            ) != 0 {
                return Err(SPACE);
            }
            stage(3);
            (*w).edit = PagingEditContext {
                paging_info: target, table_resolver: self.resolver, resolver_cookie: c.direct_map_context,
                target_validator: image_owner, target_cookie: c.allocator_info,
                target_owner_id: USER_IMAGE, flags: VALID, reserved: 0,
            };
            (*w).commit = PagingCommitContext {
                edit_context: addr_of_mut!((*w).edit) as u64, active_paging_info: c.active_paging_info,
                table_owner_validator: table_owner, table_owner_cookie: c.allocator_info,
                writable_alias_resolver: writable, writable_cookie: c.direct_alias_context,
                serialization_lock: lock, flags: PAGING_COMMIT_CONTEXT_VALID,
                table_owner_id: PAGE_OWNER_PAGE_TABLE, mmio_registry: c.mmio_registry,
                cache_policy: c.cache_policy, ..PagingCommitContext::default()
            };
            (*w).journal = [0; MAX_TABLES];
            (*w).cookie = TableAllocCookie {
                allocator_info: c.allocator_info, table_pages_pointer: addr_of_mut!((*w).journal) as u64,
                table_capacity: MAX_TABLES as u32, table_count: 0, flags: VALID, reserved: 0,
            };
            let cookie = addr_of_mut!((*w).cookie) as u64;
            (*w).tables = TableAllocContext {
                allocate_page: allocate, allocate_cookie: cookie, release_page: release,
                release_cookie: cookie, flags: VALID, reserved: 0,
            };
        }
        Ok(())
    }

    fn map(&self, image: &Image<'_>) -> Result<(), u32> {
        let w = self.work;
        stage(4);
        for (i, (page, back)) in image.pairs().enumerate() {
            word!(kernel_elf64_process_map_diag_segment, AtomicU32).store(i as u32, Ordering::Relaxed);
            let req = request(page, back).map_err(|failed| {
                stage(failed);
                PLAN
            })?;
            for (index, (va, pa)) in addresses(&req).enumerate() {
                word!(kernel_elf64_process_map_diag_va, AtomicU64).store(va, Ordering::Relaxed);
                word!(kernel_elf64_process_map_diag_pa, AtomicU64).store(pa, Ordering::Relaxed);
                word!(kernel_elf64_process_map_diag_page, AtomicU32).store(index as u32, Ordering::Relaxed);
                stage(6);
                let mut plan = PagingEditPlan::default();
                // SAFETY: the target is registered and inactive. The commit
                // consumes this plan synchronously under the paging lock.
                unsafe {
                    let status = paging_plan_map_4k(addr_of!((*w).edit) as u64, va, pa, req.map_flags, &mut plan);
                    error(status);
                    if status != 0 {
                        return Err(PLAN);
                    }
                    stage(7);
                    if paging_commit_map_full(
                        addr_of!((*w).commit) as u64, addr_of_mut!(plan) as u64, addr_of!((*w).tables) as u64,
                    ) != 0 {
                        return Err(COMMIT);
                    }
                }
            }
            // SAFETY: register precisely one completed extent in our ledger.
            let status = unsafe {
                paging_space_register_verified(
                    addr_of_mut!((*w).space) as u64, addr_of!((*w).context) as u64, addr_of!(req) as u64,
                )
            };
            if status != 0 {
                return Err(LEDGER);
            }
        }
        Ok(())
    }

    fn walk(&self, paging: *mut PagingInfo, va: u64) -> Result<PagingResult, u32> {
        let mut result = PagingResult::default();
        // SAFETY: this mapper uses only the private and active paging records,
        // with the verified direct-map resolver and its resident cookie.
        let status = unsafe {
            paging_walk_virtual(paging, va, self.resolver, self.ctx.direct_map_context, &mut result)
        };
        if status == 0 { Ok(result) } else { Err(status) }
    }

    fn unmap_diagnostics(&self) {
        let w = self.work;
        // SAFETY: snapshot the results of the last synchronous unmap call.
        let (last, reclaimed, leaked, tables) = unsafe {
            ((*w).space.last_error, (*w).unmap.reclaimed_count, (*w).unmap.leaked_count, (*w).cookie.table_count)
        };
        word!(kernel_elf64_process_map_diag_space_error, AtomicU32).store(last, Ordering::Relaxed);
        word!(kernel_elf64_process_map_diag_reclaimed, AtomicU32).store(reclaimed, Ordering::Relaxed);
        word!(kernel_elf64_process_map_diag_leaked, AtomicU32).store(leaked, Ordering::Relaxed);
        word!(kernel_elf64_process_map_diag_tables, AtomicU32).store(tables, Ordering::Relaxed);
    }

    fn teardown(&self, image: &Image<'_>, root: u64) -> Result<(), u32> {
        let w = self.work;
        let c = &self.ctx;
        // SAFETY: the registered space and its context outlive retirement.
        let (space, context, target) = unsafe {
            (addr_of_mut!((*w).space) as u64, addr_of_mut!((*w).context) as u64, addr_of_mut!((*w).paging))
        };
        stage(0x81);
        // SAFETY: this root is inactive and still in the caller's inventory.
        let status = unsafe { paging_root_set_retire_inactive(c.root_set, root, space, context) };
        error(status);
        if status != 0 {
            return Err(FINALIZE);
        }
        stage(0x82);
        // SAFETY: reuse the same writable alias and LIFO journal as the commits.
        unsafe {
            (*w).unmap = PagingSpaceUnmapContext {
                space_context: context, writable_alias_resolver: (*w).commit.writable_alias_resolver,
                writable_cookie: c.direct_alias_context, release_table_page: (*w).tables.release_page,
                release_cookie: (*w).tables.release_cookie, flags: PAGING_SPACE_UNMAP_CONTEXT_VALID,
                ..PagingSpaceUnmapContext::default()
            };
        }
        stage(0x83);
        image.unmap(|va| {
            stage(0x84);
            // SAFETY: retirement prevents new users and each VA is removed once.
            let status = unsafe { paging_space_unmap_page(space, addr_of_mut!((*w).unmap) as u64, va, USER_IMAGE) };
            error(status);
            self.unmap_diagnostics();
            if status == 0 { Ok(()) } else { Err(UNMAP) }
        })?;
        // SAFETY: the ledger and table journal remain ours until finalization.
        let remaining = unsafe {
            [(*w).space.mapping_count, (*w).space.table_page_release_failures,
                (*w).unmap.leaked_count, (*w).cookie.table_count]
        };
        for (i, count) in remaining.into_iter().enumerate() {
            stage(0x87 + i as u32);
            if count != 0 {
                return Err(UNMAP);
            }
        }
        stage(0x8b);
        image.check_absent(
            |va| self.walk(target, va),
            // SAFETY: the allocator remains live and only table pages have been released.
            |pa| unsafe { page_allocator_validate_mapping_owner_claim(pa, USER_IMAGE, PAGING_MAP_FLAG_USER, c.allocator_info) == 1 },
            UNMAP,
        )?;

        let finalize = PagingRootSetFinalizeContext {
            root_set: c.root_set, root_physical: root, space_info: space, space_context: context,
            release_root_page: address!(page_allocator_process_root_release), release_cookie: c.allocator_info,
            flags: PAGING_ROOT_SET_FINALIZE_CONTEXT_VALID, reserved: 0,
        };
        // SAFETY: only the empty inactive root itself remains to be reclaimed.
        let destroyed = unsafe {
            paging_root_set_finalize_retired(addr_of!(finalize) as u64) == 0
                && (*w).space.flags == DESTROYED && (*w).space.root_physical == 0
        };
        if !destroyed || !self.active_root_matches() {
            return Err(FINALIZE);
        }
        image.check_absent(|va| self.walk(c.active_paging_info as *mut PagingInfo, va), |_| true, WALK)
    }

    fn keep(&self, root: u64) -> Result<(), u32> {
        let w = self.work;
        stage(0x90);
        // SAFETY: the supervisor builder appends to the existing inactive
        // space using the same table allocator. It fills both kernel fields
        // of the unpublished process record.
        let status = unsafe {
            kernel_elf64_build_process_kernel_mappings(
                addr_of_mut!((*w).paging) as u64, addr_of_mut!((*w).space) as u64,
                addr_of_mut!((*w).context) as u64, addr_of_mut!((*w).descriptor) as u64,
                addr_of_mut!((*w).tables) as u64,
            )
        };
        if status != 0 {
            error(status);
            return Err(KERNEL_MAP);
        }
        stage(0x91);
        // SAFETY: the builder returned and cannot change these records again.
        let valid = unsafe {
            retained(
                root, self.ctx.active_paging_info, addr_of!((*w).paging) as u64, self.root_generation(),
                &(*w).descriptor, &(*w).paging, &(*w).space, &(*w).context,
            )
        };
        if valid { Ok(()) } else { Err(FINALIZE) }
    }

    fn refresh_access(&self, image: &Image<'_>) -> Result<(), u32> {
        let c = &self.ctx;
        let info = c.page_access_info;
        let allocator = c.allocator_info;
        let width = self.active().virtual_address_bits;
        // SAFETY: the caller provides full-capacity writable access storage
        // distinct from the pinned allocator. Each new registration uses an
        // independently verified direct-map alias for just the image extent.
        unsafe {
            if page_access_init(info, c.page_access_ranges, ACCESS_CAPACITY, allocator, width) != 1 {
                return Err(ACCESS);
            }
            for back in image.backing {
                let pa = back.physical_base;
                let count = back.page_count;
                let alias = page_allocator_mapping_resolve_direct_alias(pa, count, c.direct_alias_context);
                if alias == 0 || page_access_register_verified(info, allocator, alias, pa, count, USER_IMAGE) != 1 {
                    return Err(ACCESS);
                }
            }
            // PAGE_ACCESS_INFO.mapping_count and .allocator_generation.
            if ((info + 8) as *const u32).read() as usize != image.backing.len()
                || ((info + 24) as *const u64).read() != (*(allocator as *const PageAllocatorInfo)).generation
            {
                return Err(ACCESS);
            }
        }
        Ok(())
    }

    fn publish(&self, entry: u64, stack: (u64, u64)) -> Result<(), u32> {
        let w = self.work;
        let initial_rsp = word!(kernel_elf64_initial_stack_rsp, AtomicU64).load(Ordering::Acquire);
        // SAFETY: only the BSP publishes this retained record. Preserve the
        // kernel identity and supervisor build pointer supplied by keep().
        unsafe {
            let state = state_ptr();
            let next = ProcessState {
                root_physical: (*w).space.root_physical, root_set_generation: self.root_generation(),
                entry_point: entry, initial_rsp, stack_base: stack.0, stack_top: stack.1,
                paging_info: addr_of_mut!((*w).paging) as u64, root_set: self.ctx.root_set,
                space_info: addr_of_mut!((*w).space) as u64, space_context: addr_of_mut!((*w).context) as u64,
                kernel_root_physical: (*state).kernel_root_physical,
                kernel_build_context: (*state).kernel_build_context,
                ..ProcessState::default()
            };
            let flags = publication_flags(&next)?;
            state.write(next);
            core::sync::atomic::fence(Ordering::SeqCst);
            addr_of_mut!((*state).flags).write_volatile(flags);
        }
        Ok(())
    }

    fn run(&self, pages: &PagePlan, backing: &BackingPlan) -> Result<(), u32> {
        let image = Image::new(pages, backing, self.ctx.stack_segment_index)?;
        if !self.ctx.valid() {
            return Err(INPUT);
        }
        // SAFETY: the caller pins the aligned allocator and active context.
        let allocator_flags = unsafe { (*(self.ctx.allocator_info as *const PageAllocatorInfo)).flags };
        if allocator_flags != VALID || self.active().flags & PAGING_FLAG_VALID == 0 {
            return Err(INPUT);
        }
        let root = self.allocate_root()?;
        self.initialize(root)?;
        self.map(&image)?;
        let w = self.work;
        // SAFETY: the ledger stays immutable during verification. Walks
        // update only the distinct target paging record's error field.
        let stack = unsafe {
            let target = addr_of_mut!((*w).paging);
            image.verify(&(*w).space, &(*w).rows, |va| self.walk(target, va))?
        };
        if !self.active_root_matches() {
            return Err(WALK);
        }
        let keep = self.ctx.flags & KEEP_ROOT != 0;
        if keep {
            self.keep(root)?;
        } else {
            self.teardown(&image, root)?;
        }
        self.refresh_access(&image)?;
        if keep {
            self.publish(pages.entry_point, stack)?;
        }
        Ok(())
    }
}

fn outside<T>(ptr: *const T, work: u64) -> bool {
    let base = ptr as u64;
    !ptr.is_null() && ptr.is_aligned()
        && base.checked_add(size_of::<T>() as u64)
            .is_some_and(|end| end <= work || base >= work + size_of::<Workspace>() as u64)
}

/// RDI = page plan, RSI = backing plan, RDX = process-map context.
/// Never changes CR3. After a partial failure the caller must halt, without
/// reusing any of the private root's allocator claims.
///
/// # Safety
/// The BSP supplies immutable plans, pinned context records and exclusive
/// process workspace, alias registry and diagnostics. The retained path uses
/// the exported context also consumed by the supervisor mapping builder.
#[no_mangle]
pub unsafe extern "sysv64" fn kernel_elf64_map_backing_smoke(
    pages: *const PagePlan, backing: *const BackingPlan, context: *const ProcessMapContext,
) -> u32 {
    let work = addr_of_mut!(WORK);
    if !outside(pages, work as u64) || !outside(backing, work as u64) || !outside(context, work as u64) {
        return INPUT;
    }
    reset();
    // SAFETY: checked alignment and separation from the mutable workspace.
    let ctx = unsafe { context.read() };
    let mapper = Mapper { ctx, work, resolver: address!(direct_map_resolve_table) };
    // SAFETY: plans are immutable for the duration of this transaction.
    match unsafe { mapper.run(&*pages, &*backing) } {
        Ok(()) => 0,
        Err(status) => {
            if status == PLAN {
                // SAFETY: the private paging record is always initialized.
                error(unsafe { (*work).paging.last_error });
            } else if status == UNMAP {
                mapper.unmap_diagnostics();
            }
            status
        }
    }
}
