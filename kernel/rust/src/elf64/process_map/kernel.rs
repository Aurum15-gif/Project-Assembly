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
    direct_map_install::{
        InstallContext as DirectMapInstallContext, InstallInfo as DirectMapInstallInfo,
        PageAllocatorInfo, TableAllocContext, TableAllocCookie,
    },
    direct_map_resolver::ResolverContext,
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
use core::ptr::{self, addr_of, addr_of_mut};
use crate::address_space::MappingOwnerContext;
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
    fn paging_space_validate_pair(info: u64, context: u64) -> u32;
    fn paging_space_validate_ledger(info: u64, context: u64) -> u32;
}

extern "C" {
    static mut direct_map_edit_context: PagingEditContext;
    static mut direct_map_commit_context: PagingCommitContext;
    static mut direct_map_install_context: DirectMapInstallContext;
    static mut boot_map_edit_context: PagingEditContext;
    static mut boot_map_commit_context: PagingCommitContext;
    static mut boot_map_context_record: ProcessBootMapContext;
    static mut address_space_mapping_owner_context_record: MappingOwnerContext;
    static mut kernel_process_direct_map_install_info: DirectMapInstallInfo;
    static mut kernel_process_address_space_build_info: KernelMapBuildInfo;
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


#[repr(C)]
#[derive(Clone, Copy, Default)]
struct ProcessBootMapContext {
    boot_info: u64,
    memory_map_info: u64,
    cache_policy_info: u64,
    target_paging_info: u64,
    direct_map_install_info: u64,
    edit_context: u64,
    commit_context: u64,
    table_alloc_context: u64,
    page_allocator_info: u64,
    plan_info: u64,
    install_info: u64,
    install_lock: u64,
    ranges_pointer: u64,
    ranges_capacity: u32,
    flags: u32,
    reserved: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct ProcessAddressSpaceBuildContext {
    direct_map_context: u64,
    boot_map_context: u64,
    build_info: u64,
    flags: u32,
    reserved: u32,
    paging_space_info: u64,
    paging_space_context: u64,
    activation_report: u64,
    root_set: u64,
    root_descriptor: u64,
    mapping_owner_context: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct ProcessActivationReport {
    flags: u32,
    last_error: u32,
    root_physical: u64,
    space_generation: u64,
    allocator_generation: u64,
    activation_generation: u64,
    required_cr3_flush: u32,
    pcid: u32,
}

const _: () = {
    assert!(size_of::<ProcessBootMapContext>() == 120);
    assert!(size_of::<ProcessAddressSpaceBuildContext>() == 80);
    assert!(size_of::<ProcessActivationReport>() == 48);
};

#[repr(C, align(16))]
struct ProcessKernelMapWorkspace {
    direct_edit: PagingEditContext,
    direct_commit: PagingCommitContext,
    direct_install: DirectMapInstallContext,
    direct_install_info: DirectMapInstallInfo,
    direct_plan_scratch: PagingEditPlan,
    direct_install_lock: u64,
    boot_edit: PagingEditContext,
    boot_commit: PagingCommitContext,
    boot_context: ProcessBootMapContext,
    boot_install_info: KernelMapBootInstallInfo,
    boot_install_lock: u64,
    mapping_owner: MappingOwnerContext,
    build_context: ProcessAddressSpaceBuildContext,
    build_info: KernelMapBuildInfo,
    activation_report: ProcessActivationReport,
}

// SAFETY: every field is a C-layout record of integer fields. The BSP owns this
// one retained workspace and does not reuse it after process-root publication.
static mut PROCESS_KERNEL_MAP_WORKSPACE: ProcessKernelMapWorkspace =
    unsafe { core::mem::zeroed() };

struct InterruptFlagsGuard {
    saved: u64,
}

impl InterruptFlagsGuard {
    unsafe fn disable() -> Self {
        let saved: u64;
        // SAFETY: this BSP-only transaction saves and restores the caller's
        // flags while preventing interrupt-side paging state mutation.
        unsafe {
            asm!("pushfq", "pop {}", "cli", out(reg) saved);
        }
        Self { saved }
    }
}

impl Drop for InterruptFlagsGuard {
    fn drop(&mut self) {
        // SAFETY: restore the exact flags captured by disable().
        unsafe {
            asm!("push {}", "popfq", in(reg) self.saved);
        }
    }
}

fn process_map_extent_valid(address: u64, length: usize) -> bool {
    address != 0
        && address & 7 == 0
        && address.checked_add(length as u64).is_some()
}

fn process_map_active_root_matches(root: u64, physical_bits: u32) -> bool {
    if !(32..=52).contains(&physical_bits) {
        return false;
    }
    let cr3: u64;
    // SAFETY: the function is called only on the BSP at CPL0.
    unsafe {
        asm!("mov {}, cr3", out(reg) cr3, options(nomem, nostack, preserves_flags));
    }
    let mask = ((1u64 << physical_bits) - 1) & !PAGE_MASK;
    cr3 & mask == root
}

/// Add supervisor kernel mappings to the already populated inactive process root.
///
/// The function leaves the live CR3 unchanged. It clones the current kernel
/// installer contexts into a private, persistent workspace, installs the
/// allocator direct map and boot-continuity map, independently verifies both,
/// and publishes the build context only after all result and ledger checks pass.
///
/// # Safety
/// The BSP supplies the pinned process paging records, allocator table context,
/// active-root context and descriptor storage produced by the process mapper.
/// Every pointer remains resident and exclusively owned for this transaction.
#[no_mangle]
pub unsafe extern "sysv64" fn kernel_elf64_build_process_kernel_mappings(
    paging: u64,
    space: u64,
    context: u64,
    descriptor: u64,
    tables: u64,
) -> u32 {
    if !process_map_extent_valid(paging, size_of::<PagingInfo>())
        || !process_map_extent_valid(space, size_of::<PagingSpaceInfo>())
        || !process_map_extent_valid(context, size_of::<PagingSpaceContext>())
        || !process_map_extent_valid(descriptor, size_of::<PagingRootDescriptor>())
        || !process_map_extent_valid(tables, size_of::<TableAllocContext>())
    {
        return INPUT;
    }

    // SAFETY: this routine is serialized by the BSP process loader.
    let _interrupts = unsafe { InterruptFlagsGuard::disable() };
    // SAFETY: keep the x86 string-operation direction flag clear throughout the
    // Rust transaction, matching the original assembly entry contract.
    unsafe { asm!("cld", options(nomem, nostack)) };
    error(0);

    let process_context_address = address!(kernel_elf64_process_map_context);
    // SAFETY: the process-map context is a pinned static record initialized
    // immediately before the call by the process mapper.
    let process_context = unsafe {
        ptr::read(process_context_address as *const ProcessMapContext)
    };
    if !process_context.valid() || process_context.flags != (VALID | KEEP_ROOT) {
        return INPUT;
    }

    let active_address = process_context.active_paging_info;
    if !process_map_extent_valid(active_address, size_of::<PagingInfo>())
        || !process_map_extent_valid(
            process_context.direct_map_context,
            size_of::<ResolverContext>(),
        )
    {
        return INPUT;
    }
    // SAFETY: all input extents and the active-root pointer were checked above.
    let (active, target, space_info, space_context, root_descriptor, resolver) = unsafe {
        (
            ptr::read(active_address as *const PagingInfo),
            ptr::read(paging as *const PagingInfo),
            ptr::read(space as *const PagingSpaceInfo),
            ptr::read(context as *const PagingSpaceContext),
            ptr::read(descriptor as *const PagingRootDescriptor),
            ptr::read(process_context.direct_map_context as *const ResolverContext),
        )
    };
    if active.flags & PAGING_FLAG_VALID == 0
        || target.flags & PAGING_FLAG_VALID == 0
        || target.reserved != 0
        || target.root_physical & PAGE_MASK != 0
        || target.root_physical == active.root_physical
        || space_info.flags
            != (PAGING_SPACE_FLAG_VALID | PAGING_SPACE_FLAG_TLB_FLUSH_REQUIRED)
        || space_info.pcid != 0
        || space_info.root_physical != target.root_physical
        || space_context.flags != SPACE_CONTEXT_VALID
        || space_context.reserved != 0
        || space_context.target_paging_info != paging
        || space_context.active_paging_info != active_address
        || root_descriptor.flags != INACTIVE
        || root_descriptor.paging_info != paging
        || resolver.flags != 1
        || resolver.reserved != 0
        || resolver.plan_info == 0
        || resolver.plan_info & 7 != 0
    {
        return INPUT;
    }

    // SAFETY: the checked paging-space records and their callbacks remain
    // resident for the full inactive-root transaction.
    if unsafe { paging_space_validate_pair(space, context) } != 0
        || unsafe { paging_space_validate_ledger(space, context) } != 0
    {
        return INPUT;
    }

    let mapping_count = space_info.mapping_count;
    let Some(mapping_bytes) = (mapping_count as u64)
        .checked_mul(size_of::<PagingSpaceMapping>() as u64)
    else {
        return INPUT;
    };
    if mapping_count == 0
        || mapping_count > space_info.mapping_capacity
        || space_info.generation == 0
        || space_info.mappings_pointer == 0
        || space_info.mappings_pointer & 7 != 0
        || space_info.mappings_pointer.checked_add(mapping_bytes).is_none()
    {
        return INPUT;
    }
    // SAFETY: the paging-space validator checked the ledger and the complete
    // row extent was checked above.
    let rows = unsafe {
        core::slice::from_raw_parts(
            space_info.mappings_pointer as *const PagingSpaceMapping,
            mapping_count as usize,
        )
    };
    for row in rows {
        if row.owner_id != USER_IMAGE
            || row.flags != MAP_FLAG_VALID
            || row.reserved != 0
            || row.map_flags & PAGING_MAP_FLAG_USER == 0
            || row.map_flags & !(PAGING_MAP_FLAG_USER | PAGING_MAP_FLAG_WRITE | PAGING_MAP_FLAG_NX) != 0
        {
            return INPUT;
        }
    }

    if !process_map_active_root_matches(active.root_physical, active.physical_address_bits) {
        return INPUT;
    }
    let previous_mapping_count = mapping_count;
    let previous_generation = space_info.generation;

    let workspace_address = address!(PROCESS_KERNEL_MAP_WORKSPACE);
    let workspace = workspace_address as *mut ProcessKernelMapWorkspace;
    // SAFETY: a single BSP transaction owns this static scratch and retained
    // workspace. Reset all nested installer records before copying templates.
    unsafe {
        ptr::write_bytes(
            workspace.cast::<u8>(),
            0,
            size_of::<ProcessKernelMapWorkspace>(),
        );
    }

    let direct_edit_address = unsafe { addr_of_mut!((*workspace).direct_edit) as u64 };
    let direct_commit_address = unsafe { addr_of_mut!((*workspace).direct_commit) as u64 };
    let direct_install_address = unsafe { addr_of_mut!((*workspace).direct_install) as u64 };
    let direct_info_address = unsafe { addr_of_mut!((*workspace).direct_install_info) as u64 };
    let direct_plan_address = unsafe { addr_of_mut!((*workspace).direct_plan_scratch) as u64 };
    let direct_lock_address = unsafe { addr_of_mut!((*workspace).direct_install_lock) as u64 };
    let boot_edit_address = unsafe { addr_of_mut!((*workspace).boot_edit) as u64 };
    let boot_commit_address = unsafe { addr_of_mut!((*workspace).boot_commit) as u64 };
    let boot_context_address = unsafe { addr_of_mut!((*workspace).boot_context) as u64 };
    let boot_info_address = unsafe { addr_of_mut!((*workspace).boot_install_info) as u64 };
    let boot_lock_address = unsafe { addr_of_mut!((*workspace).boot_install_lock) as u64 };
    let owner_address = unsafe { addr_of_mut!((*workspace).mapping_owner) as u64 };
    let build_context_address = unsafe { addr_of_mut!((*workspace).build_context) as u64 };
    let build_info_address = unsafe { addr_of_mut!((*workspace).build_info) as u64 };
    let activation_report_address = unsafe { addr_of_mut!((*workspace).activation_report) as u64 };

    // Clone and retarget the direct-map installer. The original active-root
    // installer and its lock/resolver state remain untouched.
    let mut direct_edit = unsafe {
        ptr::read(address!(direct_map_edit_context) as *const PagingEditContext)
    };
    direct_edit.target_cookie = resolver.plan_info;
    direct_edit.paging_info = paging;
    direct_edit.table_resolver = address!(direct_map_resolve_table);
    direct_edit.resolver_cookie = process_context.direct_map_context;
    unsafe { ptr::write(direct_edit_address as *mut PagingEditContext, direct_edit) };

    let mut direct_commit = unsafe {
        ptr::read(address!(direct_map_commit_context) as *const PagingCommitContext)
    };
    direct_commit.edit_context = direct_edit_address;
    direct_commit.active_paging_info = active_address;
    direct_commit.writable_alias_resolver =
        address!(page_allocator_mapping_resolve_direct_alias_one);
    direct_commit.writable_cookie = process_context.direct_alias_context;
    direct_commit.serialization_lock = address!(paging_global_mutation_lock);
    unsafe { ptr::write(direct_commit_address as *mut PagingCommitContext, direct_commit) };

    let mut direct_install = unsafe {
        ptr::read(address!(direct_map_install_context) as *const DirectMapInstallContext)
    };
    direct_install.target_paging_info = paging;
    direct_install.edit_context = direct_edit_address;
    direct_install.commit_context = direct_commit_address;
    direct_install.table_alloc_context = tables;
    direct_install.plan_scratch = direct_plan_address;
    direct_install.install_info = direct_info_address;
    direct_install.install_lock = direct_lock_address;
    unsafe { ptr::write(direct_install_address as *mut DirectMapInstallContext, direct_install) };

    // Clone and retarget the boot-continuity installer to the same root and
    // table-allocation journal used by the direct-map transaction.
    let mut boot_edit = unsafe {
        ptr::read(address!(boot_map_edit_context) as *const PagingEditContext)
    };
    boot_edit.paging_info = paging;
    boot_edit.table_resolver = address!(direct_map_resolve_table);
    boot_edit.resolver_cookie = process_context.direct_map_context;
    unsafe { ptr::write(boot_edit_address as *mut PagingEditContext, boot_edit) };

    let mut boot_commit = unsafe {
        ptr::read(address!(boot_map_commit_context) as *const PagingCommitContext)
    };
    boot_commit.edit_context = boot_edit_address;
    boot_commit.active_paging_info = active_address;
    boot_commit.writable_alias_resolver =
        address!(page_allocator_mapping_resolve_direct_alias_one);
    boot_commit.writable_cookie = process_context.direct_alias_context;
    boot_commit.serialization_lock = address!(paging_global_mutation_lock);
    unsafe { ptr::write(boot_commit_address as *mut PagingCommitContext, boot_commit) };

    let mut boot_map = unsafe {
        ptr::read(address!(boot_map_context_record) as *const ProcessBootMapContext)
    };
    boot_map.target_paging_info = paging;
    boot_map.direct_map_install_info = direct_info_address;
    boot_map.edit_context = boot_edit_address;
    boot_map.commit_context = boot_commit_address;
    boot_map.table_alloc_context = tables;
    boot_map.install_info = boot_info_address;
    boot_map.install_lock = boot_lock_address;
    unsafe { ptr::write(boot_context_address as *mut ProcessBootMapContext, boot_map) };

    let mut mapping_owner = unsafe {
        ptr::read(address!(address_space_mapping_owner_context_record) as *const MappingOwnerContext)
    };
    mapping_owner.boot_map_context = boot_context_address;
    unsafe { ptr::write(owner_address as *mut MappingOwnerContext, mapping_owner) };

    let build_context = ProcessAddressSpaceBuildContext {
        direct_map_context: direct_install_address,
        boot_map_context: boot_context_address,
        build_info: build_info_address,
        flags: 1,
        reserved: 0,
        paging_space_info: space,
        paging_space_context: context,
        activation_report: activation_report_address,
        root_set: process_context.root_set,
        root_descriptor: descriptor,
        mapping_owner_context: owner_address,
    };
    unsafe {
        ptr::write(
            build_context_address as *mut ProcessAddressSpaceBuildContext,
            build_context,
        );
    }

    // The ordered builder installs direct-map RAM, then boot-continuity
    // identity mappings and registers the latter in the paging-space ledger.
    let build_status = unsafe {
        crate::address_space_build::address_space_build_inactive(build_context_address)
    };
    // Preserve the fields consumed by the existing serial failure diagnostics.
    // SAFETY: the output records are retained in the workspace for the BSP.
    let (build_snapshot, direct_snapshot) = unsafe {
        (
            ptr::read(build_info_address as *const KernelMapBuildInfo),
            ptr::read(direct_info_address as *const DirectMapInstallInfo),
        )
    };
    unsafe {
        ptr::write(
            address!(kernel_process_address_space_build_info) as *mut KernelMapBuildInfo,
            build_snapshot,
        );
        ptr::write(
            address!(kernel_process_direct_map_install_info) as *mut DirectMapInstallInfo,
            direct_snapshot,
        );
    }
    error(build_status);
    if build_status != 0 {
        return INPUT;
    }

    // Independently rewalk both mapping classes after the installer returns.
    let boot_verify = unsafe {
        crate::address_space_build::address_space_build_verify_boot_mappings(build_context_address)
    };
    if boot_verify != 0 {
        error(boot_verify);
        return INPUT;
    }
    let direct_verify = unsafe {
        crate::address_space_build::address_space_build_verify_direct_mappings(build_context_address)
    };
    if direct_verify != 0 {
        error(direct_verify);
        return INPUT;
    }

    // SAFETY: the builder returned synchronously and owns the records in this
    // workspace; the process-space ledger is still pinned by the caller.
    let (build_info, direct_info, boot_info, final_space) = unsafe {
        (
            ptr::read(build_info_address as *const KernelMapBuildInfo),
            ptr::read(direct_info_address as *const DirectMapInstallInfo),
            ptr::read(boot_info_address as *const KernelMapBootInstallInfo),
            ptr::read(space as *const PagingSpaceInfo),
        )
    };
    if !kernel_mapping_installations_complete(
        target.root_physical,
        previous_mapping_count,
        previous_generation,
        &build_info,
        &direct_info,
        &boot_info,
        &final_space,
    ) || !process_map_active_root_matches(active.root_physical, active.physical_address_bits)
    {
        return INPUT;
    }

    // Publish the retained kernel-root identity and the exact context that
    // keeps its installer/owner records resident for activation and exit.
    let state = state_ptr();
    unsafe {
        (*state).kernel_root_physical = active.root_physical;
        (*state).kernel_build_context = build_context_address;
    }
    error(0);
    0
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
