//! Active-root alias-page evidence checks for AP resource initialization.
//!
//! The assembly initializer still performs the paging walk and WB cache query.
//! This module owns the policy applied to each returned PTE/page-walk record.

use crate::cache_policy::CachePolicyInfo;
use crate::cpu_info::CpuInfo;
use crate::mm::records::{
    PagingInfo, PagingResult, PagingSpaceContext, PagingSpaceInfo, PagingSpaceMapping,
    PAGING_FLAG_VALID, PAGING_RESULT_PRESENT, PAGING_RESULT_USER, PAGING_RESULT_WRITABLE,
    PAGING_SPACE_FLAG_EVER_ACTIVATED, PAGING_SPACE_FLAG_RETIRING,
    PAGING_SPACE_FLAG_SEALED, PAGING_SPACE_FLAG_VALID,
};

const PAGE_SIZE: u64 = 4096;
const LARGE_PAGE_2M: u64 = 2 * 1024 * 1024;
const LARGE_PAGE_1G: u64 = 1024 * 1024 * 1024;

const PTE_WRITE_THROUGH: u64 = 1 << 3;
const PTE_CACHE_DISABLE: u64 = 1 << 4;
const PTE_LARGE_PAGE_OR_PAT_4K: u64 = 1 << 7;
const PTE_PAT_LARGE_PAGE: u64 = 1 << 12;

/// Check one active-root alias translation before cache-policy admission.
///
/// The alias is allowed to be executable because it is inherited from the
/// active firmware root. It must nevertheless be present, writable, supervisor,
/// exact-physical, and PAT index zero. The separate WB query checks effective
/// MTRR/PAT policy after this PTE-level test.
///
/// The page walk returns the translated address at the requested virtual page,
/// not merely the physical base encoded in a possibly-large leaf.
pub fn active_alias_page_evidence_valid(
    expected_physical: u64,
    result: &PagingResult,
) -> bool {
    if expected_physical == 0
        || expected_physical & (PAGE_SIZE - 1) != 0
        || result.physical_address != expected_physical
        || (result.page_size != PAGE_SIZE
            && result.page_size != LARGE_PAGE_2M
            && result.page_size != LARGE_PAGE_1G)
    {
        return false;
    }

    let required = PAGING_RESULT_PRESENT | PAGING_RESULT_WRITABLE;
    if result.effective_flags & required != required
        || result.effective_flags & PAGING_RESULT_USER != 0
    {
        return false;
    }

    if result.leaf_entry & (PTE_WRITE_THROUGH | PTE_CACHE_DISABLE) != 0 {
        return false;
    }
    let pat_bit = if result.page_size == PAGE_SIZE {
        PTE_LARGE_PAGE_OR_PAT_4K
    } else {
        PTE_PAT_LARGE_PAGE
    };
    result.leaf_entry & pat_bit == 0
}

const INIT_CONTEXT_SIZE: u64 = 88;
const INIT_PAGING_INFO_SIZE: u64 = 64;
const INIT_CACHE_POLICY_INFO_SIZE: u64 = 152;
const INIT_CONTEXT_FLAGS: u64 = 64;
const INIT_CONTEXT_RESERVED: u64 = 68;
const INIT_CONTEXT_VALID: u32 = 1;
const MAX_ALIAS_EXTENT_PAGES: u64 = MAX_STACK_BYTES / PAGE_SIZE;

/// Platform boundary for the per-page active-root mapping and WB proof.
pub trait ActiveAliasExtentPlatform {
    fn walk_virtual(
        &mut self,
        active_info: u64,
        virtual_address: u64,
        resolver: u64,
        resolver_cookie: u64,
        result: &mut PagingResult,
    ) -> u32;
    /// Returns zero only when the complete 4-KiB physical page is effective WB.
    fn cache_range_is_wb(&mut self, cache_info: u64, physical: u64, length: u64) -> u32;
    fn set_debug_stage(&mut self, stage: u32);
    fn record_walk_result(&mut self, result: &PagingResult);
}

/// Walk and validate every 4-KiB alias page before the initializer publishes
/// either access-registry row or zeroes any resource bytes.
///
/// The debug-stage offsets match the former NASM loop: base, base+1 (PTE
/// available), base+5 (checking WB), and base+6 (page done).
pub fn verify_active_alias_extent(
    platform: &mut impl ActiveAliasExtentPlatform,
    active_info: u64,
    cache_info: u64,
    resolver: u64,
    resolver_cookie: u64,
    physical_base: u64,
    virtual_base: u64,
    page_count: u64,
    debug_stage: u32,
) -> u32 {
    if !valid_extent(active_info, INIT_PAGING_INFO_SIZE, 8)
        || !valid_extent(cache_info, INIT_CACHE_POLICY_INFO_SIZE, 8)
        || resolver == 0
        || !ranges_disjoint(active_info, INIT_PAGING_INFO_SIZE, cache_info, INIT_CACHE_POLICY_INFO_SIZE)
        || physical_base == 0
        || virtual_base == 0
        || physical_base & (PAGE_SIZE - 1) != 0
        || virtual_base & (PAGE_SIZE - 1) != 0
        || page_count == 0
        || page_count > MAX_ALIAS_EXTENT_PAGES
        || debug_stage.checked_add(6).is_none()
    {
        return STATUS_INVALID;
    }

    let Some(extent_bytes) = page_count.checked_mul(PAGE_SIZE) else {
        return STATUS_INVALID;
    };
    if physical_base.checked_add(extent_bytes).is_none()
        || virtual_base.checked_add(extent_bytes).is_none()
    {
        return STATUS_INVALID;
    }

    let mut index = 0u64;
    while index < page_count {
        let Some(offset) = index.checked_mul(PAGE_SIZE) else {
            return STATUS_INVALID;
        };
        let Some(expected_physical) = physical_base.checked_add(offset) else {
            return STATUS_INVALID;
        };
        let Some(virtual_address) = virtual_base.checked_add(offset) else {
            return STATUS_INVALID;
        };

        platform.set_debug_stage(debug_stage);
        let mut result = PagingResult::default();
        if platform.walk_virtual(
            active_info,
            virtual_address,
            resolver,
            resolver_cookie,
            &mut result,
        ) != 0
        {
            return STATUS_STATE;
        }

        platform.record_walk_result(&result);
        platform.set_debug_stage(debug_stage + 1);
        if !active_alias_page_evidence_valid(expected_physical, &result) {
            return STATUS_STATE;
        }

        platform.set_debug_stage(debug_stage + 5);
        if platform.cache_range_is_wb(cache_info, expected_physical, PAGE_SIZE) != 0 {
            return STATUS_STATE;
        }
        platform.set_debug_stage(debug_stage + 6);
        index += 1;
    }

    STATUS_OK
}

#[cfg(not(test))]
unsafe extern "sysv64" {
    fn paging_capture_context(info: *mut PagingInfo, cpu: *const CpuInfo) -> u32;
    fn paging_global_lock_is_owned() -> u32;
    fn paging_smp_reclamation_allowed() -> u32;
    fn page_access_register_verified(
        access_info: u64,
        allocator: u64,
        virtual_base: u64,
        physical_base: u64,
        page_count: u64,
        owner: u32,
    ) -> u32;
    fn page_access_zero_owned(
        access_info: u64,
        allocator: u64,
        physical_base: u64,
        page_count: u64,
        owner: u32,
    ) -> u32;
    fn page_access_owner_contains(
        allocator: u64,
        physical_start: u64,
        physical_end: u64,
        owner: u32,
    ) -> u32;
    fn paging_space_validate_pair(info: u64, context: u64) -> u32;
    fn paging_space_validate_ledger(info: u64, context: u64) -> u32;
    fn paging_walk_virtual(
        info: *mut PagingInfo,
        address: u64,
        resolver: u64,
        cookie: u64,
        out: *mut PagingResult,
    ) -> u32;
    static mut ap_trampoline_resources_init_debug_stage: u32;
    static mut ap_trampoline_resources_init_debug_effective_flags: u32;
    static mut ap_trampoline_resources_init_debug_page_size: u64;
    static mut ap_trampoline_resources_init_debug_leaf_entry: u64;
    static mut ap_trampoline_resources_init_debug_owner_check: u32;
}

#[cfg(not(test))]
struct NativeActiveAliasExtentPlatform;

#[cfg(not(test))]
impl ActiveAliasExtentPlatform for NativeActiveAliasExtentPlatform {
    fn walk_virtual(
        &mut self,
        active_info: u64,
        virtual_address: u64,
        resolver: u64,
        resolver_cookie: u64,
        result: &mut PagingResult,
    ) -> u32 {
        // SAFETY: the init-context gate validates the active PagingInfo and
        // resolver; the stack result is aligned, writable and exactly 32 bytes.
        unsafe {
            paging_walk_virtual(
                active_info as *mut PagingInfo,
                virtual_address,
                resolver,
                resolver_cookie,
                result as *mut PagingResult,
            )
        }
    }

    fn cache_range_is_wb(&mut self, cache_info: u64, physical: u64, length: u64) -> u32 {
        // SAFETY: the init-context gate validates this stable CachePolicyInfo.
        unsafe {
            crate::cache_policy::cache_policy_range_is_wb(
                cache_info as *const CachePolicyInfo,
                physical,
                length,
            )
        }
    }

    fn set_debug_stage(&mut self, stage: u32) {
        // Keep the NASM-owned diagnostic cell RIP-relative to avoid a
        // writable-data GOT relocation in the kernel image.
        unsafe {
            core::arch::asm!(
                "mov dword ptr [rip + {cell}], {value:e}",
                cell = sym ap_trampoline_resources_init_debug_stage,
                value = in(reg) stage,
                options(nostack, preserves_flags),
            );
        }
    }

    fn record_walk_result(&mut self, result: &PagingResult) {
        let effective_flags = result.effective_flags as u32;
        let page_size = result.page_size;
        let leaf_entry = result.leaf_entry;
        // SAFETY: the initializer serializes these NASM-owned debug cells.
        // Explicit RIP-relative stores avoid GOTPCREL references to writable data.
        unsafe {
            core::arch::asm!(
                "mov dword ptr [rip + {flags_cell}], {flags:e}",
                "mov qword ptr [rip + {size_cell}], {size}",
                "mov qword ptr [rip + {leaf_cell}], {leaf}",
                flags_cell = sym ap_trampoline_resources_init_debug_effective_flags,
                size_cell = sym ap_trampoline_resources_init_debug_page_size,
                leaf_cell = sym ap_trampoline_resources_init_debug_leaf_entry,
                flags = in(reg) effective_flags,
                size = in(reg) page_size,
                leaf = in(reg) leaf_entry,
                options(nostack, preserves_flags),
            );
        }
    }
}

/// SysV64 adapter for the initializer's complete per-page active-root proof.
///
/// # Safety
/// The context and its active paging/cache records must remain live and stable
/// throughout the walk. The resolver obeys the paging walker contract.
#[cfg(not(test))]
#[no_mangle]
pub unsafe extern "sysv64" fn ap_trampoline_resources_init_verify_alias_extent(
    init_context: u64,
    physical_base: u64,
    virtual_base: u64,
    page_count: u64,
    debug_stage: u32,
) -> u32 {
    if !valid_extent(init_context, INIT_CONTEXT_SIZE, 16) {
        return STATUS_INVALID;
    }

    // SAFETY: the complete, aligned 88-byte init context was validated above.
    unsafe {
        if read_u32(init_context + INIT_CONTEXT_FLAGS) != INIT_CONTEXT_VALID
            || read_u32(init_context + INIT_CONTEXT_RESERVED) != 0
        {
            return STATUS_INVALID;
        }
        let active_info = read_u64(init_context);
        let resolver = read_u64(init_context + 16);
        let resolver_cookie = read_u64(init_context + 24);
        let cache_info = read_u64(init_context + 32);

        if !valid_extent(active_info, INIT_PAGING_INFO_SIZE, 8)
            || !valid_extent(cache_info, INIT_CACHE_POLICY_INFO_SIZE, 8)
            || !ranges_disjoint(init_context, INIT_CONTEXT_SIZE, active_info, INIT_PAGING_INFO_SIZE)
            || !ranges_disjoint(init_context, INIT_CONTEXT_SIZE, cache_info, INIT_CACHE_POLICY_INFO_SIZE)
            || !ranges_disjoint(active_info, INIT_PAGING_INFO_SIZE, cache_info, INIT_CACHE_POLICY_INFO_SIZE)
            || resolver == 0
        {
            return STATUS_INVALID;
        }

        let mut platform = NativeActiveAliasExtentPlatform;
        verify_active_alias_extent(
            &mut platform,
            active_info,
            cache_info,
            resolver,
            resolver_cookie,
            physical_base,
            virtual_base,
            page_count,
            debug_stage,
        )
    }
}





const PAGING_FLAG_NXE: u32 = 1 << 1;
const PAGING_FLAG_WRITE_PROTECT: u32 = 1 << 4;
const PAGING_SPACE_CONTEXT_VALID: u32 = 1;
const PAGING_SPACE_FLAG_DESTROYED: u32 = 1 << 5;

const ACTIVE_ROOT_STATUS_OK: u32 = 0;
const ACTIVE_ROOT_STATUS_ALIAS: u32 = 1;
const ACTIVE_ROOT_STATUS_GENERATION: u32 = 2;
const ACTIVE_ROOT_STATUS_STATE: u32 = 3;
const ACTIVE_ROOT_STATUS_INVALID: u32 = 4;

#[derive(Clone, Copy)]
struct ActiveRootSnapshotValidation {
    active: PagingInfo,
    original_active: PagingInfo,
    target: PagingInfo,
    space: PagingSpaceInfo,
    space_context: PagingSpaceContext,
    active_info_address: u64,
    original_active_address: u64,
    target_info_address: u64,
    resolver: u64,
    resolver_cookie: u64,
    cache_physical_address_bits: u32,
    access_virtual_address_bits: u32,
}

/// Preserve the initializer's historical failure classes while validating
/// the fresh active-root snapshot against its original identity and target.
///
/// Return values map to the existing NASM status labels: alias (1),
/// generation changed (2), target-space state (3), malformed context (4).
fn validate_active_root_snapshot(input: &ActiveRootSnapshotValidation) -> u32 {
    if input.active_info_address == 0
        || input.original_active_address == 0
        || input.target_info_address == 0
        || input.resolver == 0
        || input.space_context.flags != PAGING_SPACE_CONTEXT_VALID
        || input.space_context.reserved != 0
        || input.space_context.active_paging_info != input.original_active_address
        || input.space_context.target_paging_info != input.target_info_address
        || input.space_context.table_resolver != input.resolver
        || input.space_context.resolver_cookie != input.resolver_cookie
    {
        return ACTIVE_ROOT_STATUS_INVALID;
    }

    if input.active.root_physical != input.original_active.root_physical
        || input.active.cr3_raw != input.original_active.cr3_raw
    {
        return ACTIVE_ROOT_STATUS_GENERATION;
    }

    let forbidden_space_flags = PAGING_SPACE_FLAG_SEALED
        | PAGING_SPACE_FLAG_EVER_ACTIVATED
        | PAGING_SPACE_FLAG_RETIRING
        | PAGING_SPACE_FLAG_DESTROYED;
    if input.space.flags & PAGING_SPACE_FLAG_VALID == 0
        || input.space.flags & forbidden_space_flags != 0
        || input.space.root_physical == 0
        || input.space.root_physical != input.target.root_physical
        || input.space.root_physical == input.active.root_physical
    {
        return ACTIVE_ROOT_STATUS_STATE;
    }

    let required_active_flags = PAGING_FLAG_VALID | PAGING_FLAG_NXE | PAGING_FLAG_WRITE_PROTECT;
    if (input.active.virtual_address_bits != 48 && input.active.virtual_address_bits != 57)
        || input.active.flags & required_active_flags != required_active_flags
        || input.active.physical_address_bits == 0
        || input.active.physical_address_bits != input.cache_physical_address_bits
        || input.active.virtual_address_bits != input.access_virtual_address_bits
    {
        return ACTIVE_ROOT_STATUS_ALIAS;
    }

    ACTIVE_ROOT_STATUS_OK
}

/// Capture and validate the active paging state used to authorize the two
/// caller-supplied aliases. The original active-root pointer is kept separate
/// from the fresh output snapshot so a CR3/root change cannot be adopted.
///
/// # Safety
/// The initializer holds the BSP paging mutation lock with interrupts
/// disabled. The context, frame and all pointed-to records remain resident and
/// stable for this bounded capture and validation.
#[cfg(not(test))]
#[no_mangle]
pub unsafe extern "sysv64" fn ap_trampoline_resources_init_validate_active_root(
    frame: u64,
    init_context: u64,
) -> u32 {
    if !valid_extent(frame, ALIAS_INIT_FRAME_SIZE, 16)
        || !valid_extent(init_context, INIT_CONTEXT_SIZE, 16)
    {
        return ACTIVE_ROOT_STATUS_INVALID;
    }

    // SAFETY: both top-level records have complete, aligned extents above.
    let (
        context_active_info,
        context_cpu_info,
        resolver,
        resolver_cookie,
        context_cache_info,
        context_access_info,
        context_flags,
        context_reserved,
    ) = unsafe {
        (
            read_u64(init_context),
            read_u64(init_context + 8),
            read_u64(init_context + 16),
            read_u64(init_context + 24),
            read_u64(init_context + 32),
            read_u64(init_context + 40),
            read_u32(init_context + INIT_CONTEXT_FLAGS),
            read_u32(init_context + INIT_CONTEXT_RESERVED),
        )
    };

    // SAFETY: the frame is a validated 448-byte initializer scratch record.
    let (
        active_info,
        cpu_info,
        cache_info,
        access_info,
        space_info,
        space_context,
        target_info,
        original_active_info,
    ) = unsafe {
        (
            read_u64(frame + alias_frame::ACTIVE_INFO),
            read_u64(frame + alias_frame::CPU_INFO),
            read_u64(frame + alias_frame::CACHE_INFO),
            read_u64(frame + alias_frame::ACCESS_INFO),
            read_u64(frame + alias_frame::SPACE_INFO),
            read_u64(frame + alias_frame::SPACE_CONTEXT),
            read_u64(frame + alias_frame::TARGET_INFO),
            read_u64(frame + alias_frame::ORIGINAL_ACTIVE),
        )
    };

    if context_flags != INIT_CONTEXT_VALID
        || context_reserved != 0
        || context_active_info != active_info
        || context_cpu_info != cpu_info
        || context_cache_info != cache_info
        || context_access_info != access_info
        || !valid_extent(active_info, INIT_PAGING_INFO_SIZE, 8)
        || !valid_extent(cpu_info, ALIAS_CPU_INFO_SIZE, 8)
        || !valid_extent(cache_info, INIT_CACHE_POLICY_INFO_SIZE, 8)
        || !valid_extent(access_info, ALIAS_PAGE_ACCESS_INFO_SIZE, 8)
        || !valid_extent(space_info, ALIAS_SPACE_INFO_SIZE, 8)
        || !valid_extent(space_context, ALIAS_SPACE_CONTEXT_SIZE, 8)
        || !valid_extent(target_info, INIT_PAGING_INFO_SIZE, 8)
        || !valid_extent(original_active_info, INIT_PAGING_INFO_SIZE, 8)
    {
        return ACTIVE_ROOT_STATUS_INVALID;
    }

    // SAFETY: the active PagingInfo and CPU_INFO records are complete, aligned
    // and remain stable under the caller-held global paging mutation lock.
    let capture_status = unsafe {
        paging_capture_context(
            active_info as *mut PagingInfo,
            cpu_info as *const CpuInfo,
        )
    };
    if capture_status != 0 {
        return ACTIVE_ROOT_STATUS_ALIAS;
    }

    // SAFETY: all six typed records passed complete size/alignment validation.
    let (active, original_active, target, space, space_context_snapshot) = unsafe {
        (
            core::ptr::read_volatile(active_info as *const PagingInfo),
            core::ptr::read_volatile(original_active_info as *const PagingInfo),
            core::ptr::read_volatile(target_info as *const PagingInfo),
            core::ptr::read_volatile(space_info as *const PagingSpaceInfo),
            core::ptr::read_volatile(space_context as *const PagingSpaceContext),
        )
    };
    // SAFETY: both policy records were validated as complete, aligned extents.
    let cache_physical_address_bits = unsafe { read_u32(cache_info + 8) };
    let access_virtual_address_bits = unsafe { read_u32(access_info + 32) };

    let status = validate_active_root_snapshot(&ActiveRootSnapshotValidation {
        active,
        original_active,
        target,
        space,
        space_context: space_context_snapshot,
        active_info_address: active_info,
        original_active_address: original_active_info,
        target_info_address: target_info,
        resolver,
        resolver_cookie,
        cache_physical_address_bits,
        access_virtual_address_bits,
    });
    if status == ACTIVE_ROOT_STATUS_OK {
        // Keep the NASM-owned diagnostic stage store RIP-relative.
        unsafe {
            core::arch::asm!(
                "mov dword ptr [rip + {cell}], {value:e}",
                cell = sym ap_trampoline_resources_init_debug_stage,
                value = in(reg) 50u32,
                options(nostack, preserves_flags),
            );
        }
    }
    status
}

const PAGE_ALLOCATOR_INFO_FLAGS: u64 = 0;
const PAGE_ALLOCATOR_INFO_GENERATION: u64 = 8;
const PAGE_ALLOCATOR_FLAG_VALID: u32 = 1;

const ALLOCATOR_CONTEXT_STATUS_OK: u32 = 0;
const ALLOCATOR_CONTEXT_STATUS_INVALID: u32 = 1;
const ALLOCATOR_CONTEXT_STATUS_GENERATION: u32 = 2;

fn validate_allocator_snapshot(
    flags: u32,
    generation: u64,
    claimed_generation: u64,
) -> u32 {
    if flags != PAGE_ALLOCATOR_FLAG_VALID {
        return ALLOCATOR_CONTEXT_STATUS_INVALID;
    }
    if generation == 0 || generation < claimed_generation {
        return ALLOCATOR_CONTEXT_STATUS_GENERATION;
    }
    ALLOCATOR_CONTEXT_STATUS_OK
}

/// Validate allocator metadata identity, generation and separation from all
/// active AP initializer control storage before any ledger array is inspected.
///
/// # Safety
/// All records, the local frame and the declared caller stack must be resident
/// and stable throughout this bounded read-only validation.
#[cfg(not(test))]
#[no_mangle]
pub unsafe extern "sysv64" fn ap_trampoline_resources_init_validate_allocator_context(
    frame: u64,
    record: u64,
    request: u64,
    transaction: u64,
    context: u64,
) -> u32 {
    if !valid_extent(frame, ALIAS_INIT_FRAME_SIZE, 16)
        || !valid_extent(record, ALIAS_RESOURCE_RECORD_SIZE, 16)
        || !valid_extent(request, ALIAS_REQUEST_SIZE, 16)
        || !valid_extent(transaction, ALIAS_MAP_TRANSACTION_SIZE, 16)
        || !valid_extent(context, INIT_CONTEXT_SIZE, 16)
        || !extents_disjoint(record, ALIAS_RESOURCE_RECORD_SIZE, request, ALIAS_REQUEST_SIZE)
        || !extents_disjoint(record, ALIAS_RESOURCE_RECORD_SIZE, transaction, ALIAS_MAP_TRANSACTION_SIZE)
        || !extents_disjoint(record, ALIAS_RESOURCE_RECORD_SIZE, context, INIT_CONTEXT_SIZE)
        || !extents_disjoint(request, ALIAS_REQUEST_SIZE, transaction, ALIAS_MAP_TRANSACTION_SIZE)
        || !extents_disjoint(request, ALIAS_REQUEST_SIZE, context, INIT_CONTEXT_SIZE)
        || !extents_disjoint(transaction, ALIAS_MAP_TRANSACTION_SIZE, context, INIT_CONTEXT_SIZE)
    {
        ap_trampoline_resources_init_debug_set_stage(21);
        return ALLOCATOR_CONTEXT_STATUS_INVALID;
    }

    // SAFETY: the complete resource record and initializer frame are validated.
    let (allocator, claimed_generation, caller_stack_base, caller_stack_bytes) = unsafe {
        (
            read_u64(record + 24),
            read_u64(record + 32),
            read_u64(frame + alias_frame::CALL_STACK_BASE),
            read_u64(frame + alias_frame::CALL_STACK_BYTES),
        )
    };
    if !valid_extent(allocator, ALIAS_PAGE_ALLOCATOR_INFO_SIZE, 8) {
        ap_trampoline_resources_init_debug_set_stage(22);
        return ALLOCATOR_CONTEXT_STATUS_INVALID;
    }
    if !valid_extent(caller_stack_base, caller_stack_bytes, 16) {
        ap_trampoline_resources_init_debug_set_stage(23);
        return ALLOCATOR_CONTEXT_STATUS_INVALID;
    }
    if !extents_disjoint(allocator, ALIAS_PAGE_ALLOCATOR_INFO_SIZE, record, ALIAS_RESOURCE_RECORD_SIZE)
        || !extents_disjoint(allocator, ALIAS_PAGE_ALLOCATOR_INFO_SIZE, request, ALIAS_REQUEST_SIZE)
        || !extents_disjoint(allocator, ALIAS_PAGE_ALLOCATOR_INFO_SIZE, transaction, ALIAS_MAP_TRANSACTION_SIZE)
        || !extents_disjoint(allocator, ALIAS_PAGE_ALLOCATOR_INFO_SIZE, context, INIT_CONTEXT_SIZE)
        || !extents_disjoint(allocator, ALIAS_PAGE_ALLOCATOR_INFO_SIZE, frame, ALIAS_INIT_FRAME_SIZE)
    {
        ap_trampoline_resources_init_debug_set_stage(24);
        return ALLOCATOR_CONTEXT_STATUS_INVALID;
    }
    if !extents_disjoint(allocator, ALIAS_PAGE_ALLOCATOR_INFO_SIZE, caller_stack_base, caller_stack_bytes) {
        ap_trampoline_resources_init_debug_set_stage(25);
        return ALLOCATOR_CONTEXT_STATUS_INVALID;
    }

    // SAFETY: allocator points to a complete 72-byte aligned PAGE_ALLOCATOR_INFO.
    let (flags, generation) = unsafe {
        (
            read_u32(allocator + PAGE_ALLOCATOR_INFO_FLAGS),
            read_u64(allocator + PAGE_ALLOCATOR_INFO_GENERATION),
        )
    };
    let status = validate_allocator_snapshot(flags, generation, claimed_generation);
    if status == ALLOCATOR_CONTEXT_STATUS_INVALID {
        ap_trampoline_resources_init_debug_set_stage(26);
    } else if status == ALLOCATOR_CONTEXT_STATUS_GENERATION {
        ap_trampoline_resources_init_debug_set_stage(27);
    }
    status
}

const RESOURCE_STATE_READY: u32 = 2;
const RESOURCE_FLAG_VALID: u32 = 1;
const MAP_TRANSACTION_STATE_LEDGERED: u32 = 7;
const MAP_TRANSACTION_FLAG_VALID: u32 = 1;
const MAP_TRANSACTION_PENDING_NONE: u32 = 0;

const READY_BUNDLE_STATUS_OK: u32 = 0;
const READY_BUNDLE_STATUS_INVALID: u32 = 1;
const READY_BUNDLE_STATUS_STATE: u32 = 2;
const READY_BUNDLE_STATUS_GENERATION: u32 = 3;

const RESOURCE_LAST_ERROR: u64 = 12;
const RESOURCE_LAUNCH_GENERATION: u64 = 16;
const RESOURCE_ROLLBACK_ERROR: u64 = 88;
const RESOURCE_RESERVED: u64 = 92;
const REQUEST_LAUNCH_GENERATION: u64 = 64;
const MAP_LAST_ERROR: u64 = 8;
const MAP_ROLLBACK_ERROR: u64 = 12;
const MAP_RESOURCE_RECORD: u64 = 16;
const MAP_PENDING_VIRTUAL: u64 = 104;
const MAP_PENDING_PHYSICAL: u64 = 112;
const MAP_GENERATION: u64 = 120;
const MAP_PENDING_KIND: u64 = 128;
const MAP_RESERVED: u64 = 132;

#[derive(Clone, Copy)]
struct ReadyResourceStateSnapshot {
    record_address: u64,
    resource_state: u32,
    resource_flags: u32,
    resource_last_error: u32,
    resource_rollback_error: u32,
    resource_reserved: u32,
    resource_generation: u64,
    request_generation: u64,
    transaction_state: u32,
    transaction_flags: u32,
    transaction_last_error: u32,
    transaction_rollback_error: u32,
    transaction_record: u64,
    pending_virtual: u64,
    pending_physical: u64,
    transaction_generation: u64,
    pending_kind: u32,
    transaction_reserved: u32,
}

/// Require the exact READY allocation and fully LEDGERED map transaction
/// before active-root aliases can be used to mutate either resource extent.
fn validate_ready_resource_state(snapshot: &ReadyResourceStateSnapshot) -> u32 {
    if snapshot.resource_state != RESOURCE_STATE_READY
        || snapshot.transaction_state != MAP_TRANSACTION_STATE_LEDGERED
        || snapshot.resource_last_error != 0
        || snapshot.resource_rollback_error != 0
        || snapshot.transaction_last_error != 0
        || snapshot.transaction_rollback_error != 0
        || snapshot.pending_kind != MAP_TRANSACTION_PENDING_NONE
        || snapshot.pending_virtual != 0
        || snapshot.pending_physical != 0
    {
        return READY_BUNDLE_STATUS_STATE;
    }

    if snapshot.resource_flags != RESOURCE_FLAG_VALID
        || snapshot.resource_reserved != 0
        || snapshot.transaction_flags != MAP_TRANSACTION_FLAG_VALID
        || snapshot.transaction_reserved != 0
        || snapshot.transaction_record != snapshot.record_address
    {
        return READY_BUNDLE_STATUS_INVALID;
    }

    if snapshot.resource_generation == 0 {
        return READY_BUNDLE_STATUS_INVALID;
    }
    if snapshot.resource_generation != snapshot.request_generation
        || snapshot.resource_generation != snapshot.transaction_generation
    {
        return READY_BUNDLE_STATUS_GENERATION;
    }

    READY_BUNDLE_STATUS_OK
}

/// Validate the READY resource record, request generation and complete map
/// transaction before trusting resource physical extents or active-root aliases.
///
/// # Safety
/// The three records must be resident and stable for the duration of the
/// bounded read-only snapshot. Their complete extents must not overlap.
#[cfg(not(test))]
#[no_mangle]
pub unsafe extern "sysv64" fn ap_trampoline_resources_init_validate_ready_state(
    record: u64,
    request: u64,
    transaction: u64,
) -> u32 {
    if !valid_extent(record, RECORD_SIZE, 16)
        || !valid_extent(request, REQUEST_SIZE, 16)
        || !valid_extent(transaction, MAP_TRANSACTION_SIZE, 16)
        || !extents_disjoint(record, RECORD_SIZE, request, REQUEST_SIZE)
        || !extents_disjoint(record, RECORD_SIZE, transaction, MAP_TRANSACTION_SIZE)
        || !extents_disjoint(request, REQUEST_SIZE, transaction, MAP_TRANSACTION_SIZE)
    {
        return READY_BUNDLE_STATUS_INVALID;
    }

    // SAFETY: each pointer has a complete aligned extent and the three records
    // are pairwise disjoint, so these fixed-offset volatile reads are in-bounds.
    let snapshot = unsafe {
        ReadyResourceStateSnapshot {
            record_address: record,
            resource_state: read_u32(record),
            resource_flags: read_u32(record + 4),
            resource_last_error: read_u32(record + RESOURCE_LAST_ERROR),
            resource_rollback_error: read_u32(record + RESOURCE_ROLLBACK_ERROR),
            resource_reserved: read_u32(record + RESOURCE_RESERVED),
            resource_generation: read_u64(record + RESOURCE_LAUNCH_GENERATION),
            request_generation: read_u64(request + REQUEST_LAUNCH_GENERATION),
            transaction_state: read_u32(transaction),
            transaction_flags: read_u32(transaction + 4),
            transaction_last_error: read_u32(transaction + MAP_LAST_ERROR),
            transaction_rollback_error: read_u32(transaction + MAP_ROLLBACK_ERROR),
            transaction_record: read_u64(transaction + MAP_RESOURCE_RECORD),
            pending_virtual: read_u64(transaction + MAP_PENDING_VIRTUAL),
            pending_physical: read_u64(transaction + MAP_PENDING_PHYSICAL),
            transaction_generation: read_u64(transaction + MAP_GENERATION),
            pending_kind: read_u32(transaction + MAP_PENDING_KIND),
            transaction_reserved: read_u32(transaction + MAP_RESERVED),
        }
    };
    validate_ready_resource_state(&snapshot)
}

const INIT_BUNDLE_RESOURCE_RECORD_SIZE: u64 = 96;
const INIT_BUNDLE_REQUEST_SIZE: u64 = 128;
const INIT_BUNDLE_MAP_TRANSACTION_SIZE: u64 = 136;
const INIT_BUNDLE_CONTEXT_SIZE: u64 = 88;
const INIT_BUNDLE_CONTEXT_VALID: u32 = 1;

#[derive(Clone, Copy)]
struct InitInputBundle {
    record: u64,
    request: u64,
    transaction: u64,
    context: u64,
    frame_address: u64,
    context_flags: u32,
    context_reserved: u32,
    active_info: u64,
    cpu_info: u64,
    resolver: u64,
    resolver_cookie: u64,
    cache_info: u64,
    access_info: u64,
    stack_alias: u64,
    local_alias: u64,
    caller_stack_base: u64,
    caller_stack_bytes: u64,
}

/// Classify the earliest failed input-bundle invariant for startup diagnostics.
/// Zero means the complete control bundle is safe to snapshot.
fn init_input_bundle_failure_stage(bundle: &InitInputBundle) -> u32 {
    let Some(frame_reserved_start) = bundle.frame_address.checked_sub(PAGE_SIZE) else {
        return 11;
    };
    let Some(frame_end) = bundle.frame_address.checked_add(ALIAS_INIT_FRAME_SIZE + 56) else {
        return 11;
    };
    let Some(caller_stack_end) = bundle.caller_stack_base.checked_add(bundle.caller_stack_bytes) else {
        return 11;
    };
    if frame_reserved_start < bundle.caller_stack_base || frame_end > caller_stack_end {
        return 12;
    }

    if !valid_extent(bundle.record, INIT_BUNDLE_RESOURCE_RECORD_SIZE, 16)
        || !valid_extent(bundle.request, INIT_BUNDLE_REQUEST_SIZE, 16)
        || !valid_extent(bundle.transaction, INIT_BUNDLE_MAP_TRANSACTION_SIZE, 16)
        || !valid_extent(bundle.context, INIT_BUNDLE_CONTEXT_SIZE, 16)
        || !extents_disjoint(bundle.record, INIT_BUNDLE_RESOURCE_RECORD_SIZE, bundle.request, INIT_BUNDLE_REQUEST_SIZE)
        || !extents_disjoint(bundle.record, INIT_BUNDLE_RESOURCE_RECORD_SIZE, bundle.transaction, INIT_BUNDLE_MAP_TRANSACTION_SIZE)
        || !extents_disjoint(bundle.record, INIT_BUNDLE_RESOURCE_RECORD_SIZE, bundle.context, INIT_BUNDLE_CONTEXT_SIZE)
        || !extents_disjoint(bundle.request, INIT_BUNDLE_REQUEST_SIZE, bundle.transaction, INIT_BUNDLE_MAP_TRANSACTION_SIZE)
        || !extents_disjoint(bundle.request, INIT_BUNDLE_REQUEST_SIZE, bundle.context, INIT_BUNDLE_CONTEXT_SIZE)
        || !extents_disjoint(bundle.transaction, INIT_BUNDLE_MAP_TRANSACTION_SIZE, bundle.context, INIT_BUNDLE_CONTEXT_SIZE)
    {
        return 13;
    }

    if bundle.context_flags != INIT_BUNDLE_CONTEXT_VALID || bundle.context_reserved != 0 {
        return 14;
    }
    if !valid_extent(bundle.active_info, INIT_PAGING_INFO_SIZE, 8)
        || !valid_extent(bundle.cpu_info, ALIAS_CPU_INFO_SIZE, 8)
        || !valid_extent(bundle.cache_info, INIT_CACHE_POLICY_INFO_SIZE, 8)
        || !valid_extent(bundle.access_info, ALIAS_PAGE_ACCESS_INFO_SIZE, 8)
        || bundle.resolver == 0
    {
        return 15;
    }
    if bundle.stack_alias == 0
        || bundle.stack_alias & (PAGE_SIZE - 1) != 0
        || bundle.local_alias == 0
        || bundle.local_alias & (PAGE_SIZE - 1) != 0
    {
        return 16;
    }
    if bundle.caller_stack_base == 0
        || bundle.caller_stack_base & 15 != 0
        || bundle.caller_stack_bytes < 4 * PAGE_SIZE
        || bundle.caller_stack_bytes > u64::from(u32::MAX)
        || bundle.caller_stack_bytes & 15 != 0
    {
        return 17;
    }
    if !extents_disjoint(
        bundle.context,
        INIT_BUNDLE_CONTEXT_SIZE,
        bundle.caller_stack_base,
        bundle.caller_stack_bytes,
    ) {
        return 18;
    }
    0
}

/// Validate the main control bundle and copy its trusted pointer values only
/// after all fixed extents, alignments, overflow and pairwise ranges pass.
fn init_input_bundle_is_valid(bundle: &InitInputBundle) -> bool {
    init_input_bundle_failure_stage(bundle) == 0
}

/// Validate and snapshot the initializer's four primary control pointers and
/// eight caller-supplied context fields into the bounded scratch frame.
///
/// # Safety
/// frame and all four input objects must be resident. The caller owns the
/// initializer lock with interrupts disabled for the duration of the copy.
#[cfg(not(test))]
#[no_mangle]
pub unsafe extern "sysv64" fn ap_trampoline_resources_init_capture_input_bundle(
    frame: u64,
    record: u64,
    request: u64,
    transaction: u64,
    context: u64,
) -> u32 {
    if !valid_extent(frame, ALIAS_INIT_FRAME_SIZE, 16)
        || !valid_extent(context, INIT_BUNDLE_CONTEXT_SIZE, 16)
    {
        ap_trampoline_resources_init_debug_set_stage(9);
        return STATUS_INVALID;
    }

    // SAFETY: the initialization context has a complete aligned extent.
    let bundle = unsafe {
        InitInputBundle {
            record,
            request,
            transaction,
            context,
            frame_address: frame,
            context_flags: read_u32(context + INIT_CONTEXT_FLAGS),
            context_reserved: read_u32(context + INIT_CONTEXT_RESERVED),
            active_info: read_u64(context),
            cpu_info: read_u64(context + 8),
            resolver: read_u64(context + 16),
            resolver_cookie: read_u64(context + 24),
            cache_info: read_u64(context + 32),
            access_info: read_u64(context + 40),
            stack_alias: read_u64(context + 48),
            local_alias: read_u64(context + 56),
            caller_stack_base: read_u64(context + 72),
            caller_stack_bytes: read_u64(context + 80),
        }
    };
    let diagnostic_stage = init_input_bundle_failure_stage(&bundle);
    if diagnostic_stage != 0 {
        ap_trampoline_resources_init_debug_set_stage(diagnostic_stage);
        return STATUS_INVALID;
    }

    // SAFETY: the frame has a validated writable 448-byte extent, and every
    // pointer copied here was checked for nonzero, alignment and full extent.
    unsafe {
        write_u64(frame + alias_frame::ACTIVE_INFO, bundle.active_info);
        write_u64(frame + alias_frame::CPU_INFO, bundle.cpu_info);
        write_u64(frame + alias_frame::CACHE_INFO, bundle.cache_info);
        write_u64(frame + alias_frame::ACCESS_INFO, bundle.access_info);
        write_u64(frame + 136, bundle.resolver);
        write_u64(frame + 144, bundle.resolver_cookie);
        write_u64(frame + registry_frame::STACK_ALIAS, bundle.stack_alias);
        write_u64(frame + registry_frame::LOCAL_ALIAS, bundle.local_alias);
        write_u64(frame + alias_frame::CALL_STACK_BASE, bundle.caller_stack_base);
        write_u64(frame + alias_frame::CALL_STACK_BYTES, bundle.caller_stack_bytes);
        write_u64(
            frame + 360,
            bundle.caller_stack_base + bundle.caller_stack_bytes,
        );
    }
    ap_trampoline_resources_init_debug_set_stage(10);
    STATUS_OK
}

/// Check x86-64 48-/57-bit canonicality without a shift or mask panic.
fn canonical_address_is_valid(address: u64, virtual_bits: u32) -> bool {
    if virtual_bits != 48 && virtual_bits != 57 {
        return false;
    }
    let Some(sign_shift) = virtual_bits.checked_sub(1) else {
        return false;
    };
    let Some(limit) = 1u64.checked_shl(virtual_bits) else {
        return false;
    };
    let Some(sign_mask) = 1u64.checked_shl(sign_shift) else {
        return false;
    };
    let high_mask = !(limit - 1);
    if address & sign_mask == 0 {
        address & high_mask == 0
    } else {
        address & high_mask == high_mask
    }
}

/// Require the entire caller stack to stay in one canonical half, including
/// the final byte of the declared half-open range.
fn caller_stack_range_is_canonical(base: u64, bytes: u64, virtual_bits: u32) -> bool {
    if bytes == 0 {
        return false;
    }
    let Some(end) = base.checked_add(bytes) else {
        return false;
    };
    let Some(last) = end.checked_sub(1) else {
        return false;
    };
    canonical_address_is_valid(base, virtual_bits)
        && canonical_address_is_valid(last, virtual_bits)
        && ((base >> (virtual_bits - 1)) & 1) == ((last >> (virtual_bits - 1)) & 1)
}

const SPACE_INIT_STATUS_OK: u32 = 0;
const SPACE_INIT_STATUS_INVALID: u32 = 1;
const SPACE_INIT_STATUS_STATE: u32 = 2;
const SPACE_INIT_CONTEXT_VALID: u32 = 1;
const SPACE_INIT_FLAG_DESTROYED: u32 = 1 << 5;
const SPACE_INIT_MAPPING_MAX: u32 = 256;
const SPACE_INIT_MAPPING_ROW_BYTES: u64 =
    core::mem::size_of::<PagingSpaceMapping>() as u64;

const SPACE_INFO_SIZE: u64 = 64;
const SPACE_CONTEXT_SIZE: u64 = 80;
const SPACE_MAPPING_COUNT: u64 = 24;
const SPACE_MAPPING_CAPACITY: u64 = 28;
const SPACE_MAPPINGS_POINTER: u64 = 32;
const SPACE_CONTEXT_TARGET_INFO: u64 = 0;
const SPACE_CONTEXT_ACTIVE_INFO: u64 = 8;
const SPACE_CONTEXT_RESOLVER: u64 = 16;
const SPACE_CONTEXT_COOKIE: u64 = 24;
const REQUEST_ROOT_PHYSICAL: u64 = 32;

#[derive(Clone, Copy)]
struct SpaceContextSnapshotValidation {
    space: PagingSpaceInfo,
    context: PagingSpaceContext,
    target: PagingInfo,
    active_info_address: u64,
    target_info_address: u64,
    resolver: u64,
    resolver_cookie: u64,
    request_root: u64,
}

/// Require one exact inactive target root and the resolver identity captured
/// in its paging-space context. The allocator and ledger validators run only
/// after the fixed-record and mapping-array extents have been checked.
fn validate_space_context_snapshot(input: &SpaceContextSnapshotValidation) -> u32 {
    if input.context.flags != SPACE_INIT_CONTEXT_VALID
        || input.context.reserved != 0
        || input.context.target_paging_info != input.target_info_address
        || input.context.active_paging_info != input.active_info_address
        || input.context.table_resolver != input.resolver
        || input.context.resolver_cookie != input.resolver_cookie
        || input.resolver == 0
        || input.request_root == 0
        || input.request_root & (PAGE_SIZE - 1) != 0
        || input.space.flags & PAGING_SPACE_FLAG_VALID == 0
        || input.space.root_physical == 0
        || input.space.root_physical & (PAGE_SIZE - 1) != 0
        || input.target.root_physical == 0
        || input.target.root_physical & (PAGE_SIZE - 1) != 0
    {
        return SPACE_INIT_STATUS_INVALID;
    }

    let terminal = PAGING_SPACE_FLAG_SEALED
        | PAGING_SPACE_FLAG_EVER_ACTIVATED
        | PAGING_SPACE_FLAG_RETIRING
        | SPACE_INIT_FLAG_DESTROYED;
    if input.space.flags & terminal != 0 {
        return SPACE_INIT_STATUS_STATE;
    }

    if input.space.root_physical != input.request_root
        || input.target.root_physical != input.request_root
        || input.active_info_address == 0
        || input.active_info_address == input.target_info_address
    {
        return SPACE_INIT_STATUS_INVALID;
    }
    SPACE_INIT_STATUS_OK
}

/// Validate target-space records, resolver identity and the full mapping-ledger
/// backing-array extent before allowing later initializer code to inspect rows.
///
/// # Safety
/// The records and scratch frame remain resident and stable throughout this
/// bounded operation. The caller holds the global paging mutation lock and
/// interrupts are disabled.
#[cfg(not(test))]
#[no_mangle]
pub unsafe extern "sysv64" fn ap_trampoline_resources_init_validate_space_context(
    frame: u64,
    record: u64,
    request: u64,
    transaction: u64,
    init_context: u64,
) -> u32 {
    if !valid_extent(frame, ALIAS_INIT_FRAME_SIZE, 16)
        || !valid_extent(record, ALIAS_RESOURCE_RECORD_SIZE, 16)
        || !valid_extent(request, ALIAS_REQUEST_SIZE, 16)
        || !valid_extent(transaction, ALIAS_MAP_TRANSACTION_SIZE, 16)
        || !valid_extent(init_context, INIT_CONTEXT_SIZE, 16)
    {
        return SPACE_INIT_STATUS_INVALID;
    }

    // SAFETY: the top-level records have complete aligned extents.
    let (
        space_info,
        space_context,
        active_info,
        cpu_info,
        cache_info,
        access_info,
        allocator,
        resolver,
        resolver_cookie,
        caller_stack,
        caller_stack_bytes,
    ) = unsafe {
        (
            read_u64(transaction + 24),
            read_u64(transaction + 32),
            read_u64(frame + alias_frame::ACTIVE_INFO),
            read_u64(frame + alias_frame::CPU_INFO),
            read_u64(frame + alias_frame::CACHE_INFO),
            read_u64(frame + alias_frame::ACCESS_INFO),
            read_u64(record + 24),
            read_u64(frame + 136),
            read_u64(frame + 144),
            read_u64(frame + alias_frame::CALL_STACK_BASE),
            read_u64(frame + alias_frame::CALL_STACK_BYTES),
        )
    };
    if !valid_extent(space_info, SPACE_INFO_SIZE, 8)
        || !valid_extent(space_context, SPACE_CONTEXT_SIZE, 8)
        || !valid_extent(allocator, ALIAS_PAGE_ALLOCATOR_INFO_SIZE, 8)
        || !valid_extent(caller_stack, caller_stack_bytes, 16)
    {
        return SPACE_INIT_STATUS_INVALID;
    }
    if !extents_disjoint(space_info, SPACE_INFO_SIZE, space_context, SPACE_CONTEXT_SIZE)
        || !extents_disjoint(space_info, SPACE_INFO_SIZE, record, ALIAS_RESOURCE_RECORD_SIZE)
        || !extents_disjoint(space_info, SPACE_INFO_SIZE, request, ALIAS_REQUEST_SIZE)
        || !extents_disjoint(space_info, SPACE_INFO_SIZE, transaction, ALIAS_MAP_TRANSACTION_SIZE)
        || !extents_disjoint(space_info, SPACE_INFO_SIZE, init_context, INIT_CONTEXT_SIZE)
        || !extents_disjoint(space_info, SPACE_INFO_SIZE, frame, ALIAS_INIT_FRAME_SIZE)
        || !extents_disjoint(space_info, SPACE_INFO_SIZE, allocator, ALIAS_PAGE_ALLOCATOR_INFO_SIZE)
        || !extents_disjoint(space_info, SPACE_INFO_SIZE, caller_stack, caller_stack_bytes)
        || !extents_disjoint(space_context, SPACE_CONTEXT_SIZE, record, ALIAS_RESOURCE_RECORD_SIZE)
        || !extents_disjoint(space_context, SPACE_CONTEXT_SIZE, request, ALIAS_REQUEST_SIZE)
        || !extents_disjoint(space_context, SPACE_CONTEXT_SIZE, transaction, ALIAS_MAP_TRANSACTION_SIZE)
        || !extents_disjoint(space_context, SPACE_CONTEXT_SIZE, init_context, INIT_CONTEXT_SIZE)
        || !extents_disjoint(space_context, SPACE_CONTEXT_SIZE, frame, ALIAS_INIT_FRAME_SIZE)
        || !extents_disjoint(space_context, SPACE_CONTEXT_SIZE, allocator, ALIAS_PAGE_ALLOCATOR_INFO_SIZE)
        || !extents_disjoint(space_context, SPACE_CONTEXT_SIZE, caller_stack, caller_stack_bytes)
    {
        return SPACE_INIT_STATUS_INVALID;
    }
    ap_trampoline_resources_init_debug_set_stage(31);

    // SAFETY: the validated complete paging-space context now supplies two
    // independently checked paging-info pointers.
    let (target_info, original_active_info) = unsafe {
        (
            read_u64(space_context + SPACE_CONTEXT_TARGET_INFO),
            read_u64(space_context + SPACE_CONTEXT_ACTIVE_INFO),
        )
    };
    if !valid_extent(target_info, INIT_PAGING_INFO_SIZE, 8)
        || !valid_extent(original_active_info, INIT_PAGING_INFO_SIZE, 8)
        || !valid_extent(active_info, INIT_PAGING_INFO_SIZE, 8)
        || !valid_extent(cpu_info, ALIAS_CPU_INFO_SIZE, 8)
        || !valid_extent(cache_info, INIT_CACHE_POLICY_INFO_SIZE, 8)
        || !valid_extent(access_info, ALIAS_PAGE_ACCESS_INFO_SIZE, 8)
    {
        return SPACE_INIT_STATUS_INVALID;
    }
    ap_trampoline_resources_init_debug_set_stage(33);

    // The scratch frame is intentionally inside the caller's BSP stack. It
    // remains in the control-record overlap set, but not in this stack-exclusion
    // list. All other objects must be separate from that declared stack.
    let controls = [
        (record, ALIAS_RESOURCE_RECORD_SIZE),
        (request, ALIAS_REQUEST_SIZE),
        (transaction, ALIAS_MAP_TRANSACTION_SIZE),
        (init_context, INIT_CONTEXT_SIZE),
        (frame, ALIAS_INIT_FRAME_SIZE),
        (active_info, INIT_PAGING_INFO_SIZE),
        (cpu_info, ALIAS_CPU_INFO_SIZE),
        (cache_info, INIT_CACHE_POLICY_INFO_SIZE),
        (access_info, ALIAS_PAGE_ACCESS_INFO_SIZE),
        (target_info, INIT_PAGING_INFO_SIZE),
        (original_active_info, INIT_PAGING_INFO_SIZE),
        (allocator, ALIAS_PAGE_ALLOCATOR_INFO_SIZE),
    ];
    for (left_index, (left_base, left_length)) in controls.iter().enumerate() {
        if !extents_disjoint(*left_base, *left_length, space_info, SPACE_INFO_SIZE)
            || !extents_disjoint(*left_base, *left_length, space_context, SPACE_CONTEXT_SIZE)
        {
            return SPACE_INIT_STATUS_INVALID;
        }
        for (right_base, right_length) in controls.iter().skip(left_index + 1) {
            if !extents_disjoint(*left_base, *left_length, *right_base, *right_length) {
                return SPACE_INIT_STATUS_INVALID;
            }
        }
    }

    let stack_controls = [
        (record, ALIAS_RESOURCE_RECORD_SIZE),
        (request, ALIAS_REQUEST_SIZE),
        (transaction, ALIAS_MAP_TRANSACTION_SIZE),
        (init_context, INIT_CONTEXT_SIZE),
        (active_info, INIT_PAGING_INFO_SIZE),
        (cpu_info, ALIAS_CPU_INFO_SIZE),
        (cache_info, INIT_CACHE_POLICY_INFO_SIZE),
        (access_info, ALIAS_PAGE_ACCESS_INFO_SIZE),
        (target_info, INIT_PAGING_INFO_SIZE),
        (original_active_info, INIT_PAGING_INFO_SIZE),
        (allocator, ALIAS_PAGE_ALLOCATOR_INFO_SIZE),
    ];
    for (base, length) in stack_controls.iter() {
        if !extents_disjoint(*base, *length, caller_stack, caller_stack_bytes) {
            return SPACE_INIT_STATUS_INVALID;
        }
    }
    ap_trampoline_resources_init_debug_set_stage(34);

    // SAFETY: complete fixed records are validated and disjoint.
    let (space, context, target, original_active, request_root, mapping_count, mapping_capacity, mappings_pointer) =
        unsafe {
            (
                core::ptr::read_volatile(space_info as *const PagingSpaceInfo),
                core::ptr::read_volatile(space_context as *const PagingSpaceContext),
                core::ptr::read_volatile(target_info as *const PagingInfo),
                core::ptr::read_volatile(original_active_info as *const PagingInfo),
                read_u64(request + REQUEST_ROOT_PHYSICAL),
                read_u32(space_info + SPACE_MAPPING_COUNT),
                read_u32(space_info + SPACE_MAPPING_CAPACITY),
                read_u64(space_info + SPACE_MAPPINGS_POINTER),
            )
        };
    let Some(mapping_bytes) = backing_array_bytes(
        mapping_count,
        mapping_capacity,
        mappings_pointer,
        SPACE_INIT_MAPPING_MAX,
        SPACE_INIT_MAPPING_ROW_BYTES,
        false,
    ) else {
        return SPACE_INIT_STATUS_INVALID;
    };

    for (base, length) in controls.iter() {
        if !extents_disjoint(*base, *length, mappings_pointer, mapping_bytes) {
            return SPACE_INIT_STATUS_INVALID;
        }
    }
    if !extents_disjoint(space_info, SPACE_INFO_SIZE, mappings_pointer, mapping_bytes)
        || !extents_disjoint(space_context, SPACE_CONTEXT_SIZE, mappings_pointer, mapping_bytes)
        || !extents_disjoint(caller_stack, caller_stack_bytes, mappings_pointer, mapping_bytes)
    {
        return SPACE_INIT_STATUS_INVALID;
    }
    ap_trampoline_resources_init_debug_set_stage(35);

    // SAFETY: pair and ledger validators receive checked, aligned and
    // disjoint fixed records and a non-wrapping mapping-array extent.
    if unsafe { paging_space_validate_pair(space_info, space_context) } != 0
        || unsafe { paging_space_validate_ledger(space_info, space_context) } != 0
    {
        return SPACE_INIT_STATUS_INVALID;
    }

    if !caller_stack_range_is_canonical(
        caller_stack,
        caller_stack_bytes,
        u32::from(original_active.virtual_address_bits),
    ) {
        return SPACE_INIT_STATUS_INVALID;
    }

    let status = validate_space_context_snapshot(&SpaceContextSnapshotValidation {
        space,
        context,
        target,
        active_info_address: original_active_info,
        target_info_address: target_info,
        resolver,
        resolver_cookie,
        request_root,
    });
    if status == SPACE_INIT_STATUS_STATE {
        return SPACE_INIT_STATUS_STATE;
    }
    if status != SPACE_INIT_STATUS_OK {
        return SPACE_INIT_STATUS_INVALID;
    }
    ap_trampoline_resources_init_debug_set_stage(39);

    // SAFETY: the writable frame is a complete aligned scratch record and
    // all published pointers and array extents have been validated above.
    unsafe {
        write_u64(frame + alias_frame::SPACE_INFO, space_info);
        write_u64(frame + alias_frame::SPACE_CONTEXT, space_context);
        write_u64(frame + alias_frame::TARGET_INFO, target_info);
        write_u64(frame + alias_frame::ORIGINAL_ACTIVE, original_active_info);
        write_u64(frame + alias_frame::SPACE_MAPPINGS, mappings_pointer);
        write_u64(frame + alias_frame::SPACE_MAP_BYTES, mapping_bytes);
    }
    ap_trampoline_resources_init_debug_set_stage(40);
    SPACE_INIT_STATUS_OK
}

const RFLAGS_INTERRUPT_ENABLE: u64 = 1 << 9;

/// The initializer may proceed only on the BSP with interrupts disabled,
/// while the caller still owns the page-table lock and reclamation is clear.
fn initializer_lock_gate_is_valid(
    rflags: u64,
    lock_owned: u32,
    reclamation_allowed: u32,
) -> bool {
    rflags & RFLAGS_INTERRUPT_ENABLE == 0
        && lock_owned != 0
        && reclamation_allowed != 0
}

/// Read the live interrupt flag and query the existing lock/reclamation gates.
///
/// # Safety
/// The kernel is executing at CPL0. The caller is expected to hold the global
/// mutation lock already; this function only observes the current state.
#[cfg(not(test))]
#[no_mangle]
pub extern "sysv64" fn ap_trampoline_resources_init_validate_lock() -> u32 {
    let rflags: u64;
    // SAFETY: PUSHFQ/POP reads RFLAGS on the kernel stack and does not alter
    // the saved flags or control state.
    unsafe {
        core::arch::asm!(
            "pushfq",
            "pop {}",
            out(reg) rflags,
            options(preserves_flags),
        );
    }

    // SAFETY: both helpers are existing, read-only kernel lock/barrier queries.
    let lock_owned = unsafe { paging_global_lock_is_owned() };
    // SAFETY: the query reports whether SMP reclamation is currently safe.
    let reclamation_allowed = unsafe { paging_smp_reclamation_allowed() };
    u32::from(!initializer_lock_gate_is_valid(
        rflags,
        lock_owned,
        reclamation_allowed,
    ))
}

const STATUS_OK: u32 = 0;
const STATUS_INVALID: u32 = 1;
const STATUS_STATE: u32 = 2;

/// Validate the caller-provided BSP stack interval and the initializer's
/// complete live frame against the active paging mode.
///
/// Returns the original initializer diagnostic stage for each failing gate:
/// geometry/frame containment (59), base canonicality (60), end canonicality
/// (61), or canonical-half mismatch (62).
pub fn validate_caller_stack_extent(
    stack_base: u64,
    stack_bytes: u64,
    current_rsp: u64,
    frame_bytes: u64,
    virtual_address_bits: u32,
) -> (u32, u32) {
    if stack_base == 0
        || stack_base & 15 != 0
        || stack_bytes < 4 * PAGE_SIZE
        || stack_bytes > u64::from(u32::MAX)
        || stack_bytes & 15 != 0
        || frame_bytes == 0
        || (virtual_address_bits != 48 && virtual_address_bits != 57)
    {
        return (STATUS_INVALID, 59);
    }

    let Some(stack_end) = stack_base.checked_add(stack_bytes) else {
        return (STATUS_INVALID, 59);
    };
    let Some(frame_start) = current_rsp.checked_sub(PAGE_SIZE) else {
        return (STATUS_INVALID, 59);
    };
    let Some(frame_end) = current_rsp.checked_add(frame_bytes) else {
        return (STATUS_INVALID, 59);
    };
    if stack_end <= stack_base || frame_start < stack_base || frame_end > stack_end {
        return (STATUS_INVALID, 59);
    }

    let end_last = stack_end - 1;
    if !canonical_stack_address(stack_base, virtual_address_bits) {
        return (STATUS_INVALID, 60);
    }
    if !canonical_stack_address(end_last, virtual_address_bits) {
        return (STATUS_INVALID, 61);
    }

    let sign_shift = virtual_address_bits - 1;
    if ((stack_base >> sign_shift) & 1) != ((end_last >> sign_shift) & 1) {
        return (STATUS_INVALID, 62);
    }

    (STATUS_OK, 62)
}

fn canonical_stack_address(address: u64, bits: u32) -> bool {
    if bits != 48 && bits != 57 {
        return false;
    }
    let sign = (address >> (bits - 1)) & 1;
    let high = address >> bits;
    if sign == 0 {
        high == 0
    } else {
        high == (u64::MAX >> bits)
    }
}

#[cfg(not(test))]
#[no_mangle]
pub extern "sysv64" fn ap_trampoline_resources_init_validate_caller_stack(
    stack_base: u64,
    stack_bytes: u64,
    current_rsp: u64,
    frame_bytes: u64,
    virtual_address_bits: u32,
) -> u32 {
    let (status, diagnostic_stage) = validate_caller_stack_extent(
        stack_base,
        stack_bytes,
        current_rsp,
        frame_bytes,
        virtual_address_bits,
    );
    // Preserve the assembly initializer's stage-specific failure diagnostics
    // without creating a writable-data GOT relocation for NASM-owned storage.
    unsafe {
        core::arch::asm!(
            "mov dword ptr [rip + {cell}], {value:e}",
            cell = sym ap_trampoline_resources_init_debug_stage,
            value = in(reg) diagnostic_stage,
            options(nostack, preserves_flags),
        );
    }
    status
}

const MIN_STACK_BYTES: u64 = 4096;
const MAX_STACK_BYTES: u64 = 65536;
const MAX_CPU_LOCAL_BYTES: u64 = 16384;
const MAX_CPU_LOCAL_PAGES: u64 = 5;

const RECORD_SIZE: u64 = 96;
const REQUEST_SIZE: u64 = 128;
const MAP_TRANSACTION_SIZE: u64 = 136;
const DERIVED_EXTENTS_SIZE: u64 = 32;

mod extent_record {
    pub const STACK_PAGE_COUNT: u64 = 48;
    pub const CPU_LOCAL_PAGE_COUNT: u64 = 64;
    pub const STACK_BYTES: u64 = 72;
    pub const CPU_LOCAL_BYTES: u64 = 80;
}

mod extent_request {
    pub const STACK_TOP: u64 = 40;
    pub const CPU_LOCAL: u64 = 56;
    pub const FLAGS: u64 = 108;
    pub const RESERVED: u64 = 112;
    pub const RESERVED2: u64 = 120;
}

mod extent_transaction {
    pub const STACK_VIRTUAL_BASE: u64 = 40;
    pub const CPU_LOCAL_VIRTUAL_BASE: u64 = 48;
    pub const STACK_PAGE_COUNT: u64 = 56;
    pub const CPU_LOCAL_PAGE_COUNT: u64 = 64;
    pub const STACK_MAPPED_COUNT: u64 = 72;
    pub const CPU_LOCAL_MAPPED_COUNT: u64 = 80;
    pub const STACK_LEDGERED_COUNT: u64 = 88;
    pub const CPU_LOCAL_LEDGERED_COUNT: u64 = 96;
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ResourceExtentInputs {
    pub stack_bytes: u64,
    pub record_stack_pages: u64,
    pub transaction_stack_pages: u64,
    pub stack_top: u64,
    pub transaction_stack_virtual_base: u64,
    pub cpu_local_bytes: u64,
    pub record_cpu_local_pages: u64,
    pub transaction_cpu_local_pages: u64,
    pub cpu_local_address: u64,
    pub transaction_cpu_local_virtual_base: u64,
    pub stack_mapped_pages: u64,
    pub stack_ledgered_pages: u64,
    pub cpu_local_mapped_pages: u64,
    pub cpu_local_ledgered_pages: u64,
    pub request_flags: u32,
    pub request_reserved: u64,
    pub request_reserved2: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DerivedResourceExtents {
    pub stack_pages: u64,
    pub cpu_local_pages: u64,
    pub stack_bytes: u64,
    pub cpu_local_bytes: u64,
}

const _: () = {
    assert!(core::mem::size_of::<DerivedResourceExtents>() == DERIVED_EXTENTS_SIZE as usize);
};

/// Return a stable startup diagnostic for the first rejected extent invariant.
/// Values 31-38 identify the same ordered checks performed by
/// derive_resource_extents; zero means the input is valid.
fn derive_resource_extents_failure_stage(input: &ResourceExtentInputs) -> u32 {
    if input.request_flags != 0
        || input.request_reserved != 0
        || input.request_reserved2 != 0
    {
        return 31;
    }
    if input.stack_bytes < MIN_STACK_BYTES
        || input.stack_bytes > MAX_STACK_BYTES
        || input.stack_bytes & (PAGE_SIZE - 1) != 0
        || input.stack_top == 0
        || input.stack_top & (PAGE_SIZE - 1) != 0
        || input.stack_top < input.stack_bytes
    {
        return 32;
    }
    let stack_pages = input.stack_bytes / PAGE_SIZE;
    if stack_pages == 0
        || stack_pages != input.record_stack_pages
        || stack_pages != input.transaction_stack_pages
        || input.stack_top - input.stack_bytes != input.transaction_stack_virtual_base
    {
        return 33;
    }
    if input.cpu_local_bytes == 0
        || input.cpu_local_bytes > MAX_CPU_LOCAL_BYTES
        || input.cpu_local_address == 0
    {
        return 34;
    }
    let local_offset = input.cpu_local_address & (PAGE_SIZE - 1);
    let Some(local_with_offset) = input.cpu_local_bytes.checked_add(local_offset) else {
        return 35;
    };
    let Some(local_rounded) = local_with_offset.checked_add(PAGE_SIZE - 1) else {
        return 36;
    };
    let cpu_local_pages = local_rounded / PAGE_SIZE;
    if cpu_local_pages == 0 || cpu_local_pages > MAX_CPU_LOCAL_PAGES {
        return 371;
    }
    if cpu_local_pages != input.record_cpu_local_pages {
        return 372;
    }
    if cpu_local_pages != input.transaction_cpu_local_pages {
        return 373;
    }
    if (input.cpu_local_address & !(PAGE_SIZE - 1))
        != input.transaction_cpu_local_virtual_base
    {
        return 374;
    }
    if input.stack_mapped_pages != stack_pages
        || input.stack_ledgered_pages != stack_pages
        || input.cpu_local_mapped_pages != cpu_local_pages
        || input.cpu_local_ledgered_pages != cpu_local_pages
    {
        return 38;
    }
    0
}

/// Derive stack and CPU-local page counts from the original resource request.
///
/// This is the authoritative page-count calculation used before checking the
/// AP mapping journal. Invalid request geometry returns STATUS_INVALID;
/// inconsistent mapped/ledgered counts return STATUS_STATE.
pub fn derive_resource_extents(
    input: ResourceExtentInputs,
) -> Result<DerivedResourceExtents, u32> {
    if input.request_flags != 0
        || input.request_reserved != 0
        || input.request_reserved2 != 0
    {
        return Err(STATUS_INVALID);
    }

    if input.stack_bytes < MIN_STACK_BYTES
        || input.stack_bytes > MAX_STACK_BYTES
        || input.stack_bytes & (PAGE_SIZE - 1) != 0
        || input.stack_top == 0
        || input.stack_top & (PAGE_SIZE - 1) != 0
        || input.stack_top < input.stack_bytes
    {
        return Err(STATUS_INVALID);
    }

    let stack_pages = input.stack_bytes / PAGE_SIZE;
    if stack_pages == 0
        || stack_pages != input.record_stack_pages
        || stack_pages != input.transaction_stack_pages
        || input.stack_top - input.stack_bytes != input.transaction_stack_virtual_base
    {
        return Err(STATUS_INVALID);
    }

    if input.cpu_local_bytes == 0
        || input.cpu_local_bytes > MAX_CPU_LOCAL_BYTES
        || input.cpu_local_address == 0
    {
        return Err(STATUS_INVALID);
    }
    let local_offset = input.cpu_local_address & (PAGE_SIZE - 1);
    let Some(local_with_offset) = input.cpu_local_bytes.checked_add(local_offset) else {
        return Err(STATUS_INVALID);
    };
    let Some(local_rounded) = local_with_offset.checked_add(PAGE_SIZE - 1) else {
        return Err(STATUS_INVALID);
    };
    let cpu_local_pages = local_rounded / PAGE_SIZE;
    if cpu_local_pages == 0
        || cpu_local_pages > MAX_CPU_LOCAL_PAGES
        || cpu_local_pages != input.record_cpu_local_pages
        || cpu_local_pages != input.transaction_cpu_local_pages
        || (input.cpu_local_address & !(PAGE_SIZE - 1))
            != input.transaction_cpu_local_virtual_base
    {
        return Err(STATUS_INVALID);
    }

    if input.stack_mapped_pages != stack_pages
        || input.stack_ledgered_pages != stack_pages
        || input.cpu_local_mapped_pages != cpu_local_pages
        || input.cpu_local_ledgered_pages != cpu_local_pages
    {
        return Err(STATUS_STATE);
    }

    Ok(DerivedResourceExtents {
        stack_pages,
        cpu_local_pages,
        stack_bytes: input.stack_bytes,
        cpu_local_bytes: input.cpu_local_bytes,
    })
}

unsafe fn read_u32(address: u64) -> u32 {
    // SAFETY: callers validate the complete aligned containing record first.
    unsafe { core::ptr::read_volatile(address as *const u32) }
}

unsafe fn read_u64(address: u64) -> u64 {
    // SAFETY: callers validate the complete aligned containing record first.
    unsafe { core::ptr::read_volatile(address as *const u64) }
}

unsafe fn write_u32(address: u64, value: u32) {
    // SAFETY: callers validate the writable containing record first.
    unsafe { core::ptr::write_volatile(address as *mut u32, value) }
}

unsafe fn write_u64(address: u64, value: u64) {
    // SAFETY: callers validate the writable containing record first.
    unsafe { core::ptr::write_volatile(address as *mut u64, value) }
}

fn valid_extent(address: u64, size: u64, alignment: u64) -> bool {
    address != 0
        && alignment.is_power_of_two()
        && address & (alignment - 1) == 0
        && address.checked_add(size).is_some()
}

fn extents_disjoint(
    first: u64,
    first_size: u64,
    second: u64,
    second_size: u64,
) -> bool {
    let Some(first_end) = first.checked_add(first_size) else {
        return false;
    };
    let Some(second_end) = second.checked_add(second_size) else {
        return false;
    };
    !ranges_overlap(first, first_end, second, second_end)
}

/// Validate the resource/request/map-transaction bundle and publish derived counts.
///
/// # Safety
/// All three input records must be live and readable; output must be live and
/// writable for the duration of the call. The records may not overlap.
#[no_mangle]
pub unsafe extern "sysv64" fn ap_trampoline_resources_init_derive_resource_extents(
    record: u64,
    request: u64,
    transaction: u64,
    output: u64,
) -> u32 {
    if !valid_extent(record, RECORD_SIZE, 16)
        || !valid_extent(request, REQUEST_SIZE, 16)
        || !valid_extent(transaction, MAP_TRANSACTION_SIZE, 16)
        || !valid_extent(output, DERIVED_EXTENTS_SIZE, 8)
    {
        #[cfg(not(test))]
        ap_trampoline_resources_init_debug_set_stage(41);
        return STATUS_INVALID;
    }
    if !extents_disjoint(record, RECORD_SIZE, request, REQUEST_SIZE)
        || !extents_disjoint(record, RECORD_SIZE, transaction, MAP_TRANSACTION_SIZE)
        || !extents_disjoint(record, RECORD_SIZE, output, DERIVED_EXTENTS_SIZE)
        || !extents_disjoint(request, REQUEST_SIZE, transaction, MAP_TRANSACTION_SIZE)
        || !extents_disjoint(request, REQUEST_SIZE, output, DERIVED_EXTENTS_SIZE)
        || !extents_disjoint(transaction, MAP_TRANSACTION_SIZE, output, DERIVED_EXTENTS_SIZE)
    {
        #[cfg(not(test))]
        ap_trampoline_resources_init_debug_set_stage(42);
        return STATUS_INVALID;
    }

    // SAFETY: every record passed complete-extent, alignment and separation checks.
    let input = unsafe {
        ResourceExtentInputs {
            stack_bytes: read_u64(record + extent_record::STACK_BYTES),
            record_stack_pages: read_u64(record + extent_record::STACK_PAGE_COUNT),
            transaction_stack_pages: read_u64(transaction + extent_transaction::STACK_PAGE_COUNT),
            stack_top: read_u64(request + extent_request::STACK_TOP),
            transaction_stack_virtual_base: read_u64(
                transaction + extent_transaction::STACK_VIRTUAL_BASE,
            ),
            cpu_local_bytes: read_u64(record + extent_record::CPU_LOCAL_BYTES),
            record_cpu_local_pages: read_u64(record + extent_record::CPU_LOCAL_PAGE_COUNT),
            transaction_cpu_local_pages: read_u64(
                transaction + extent_transaction::CPU_LOCAL_PAGE_COUNT,
            ),
            cpu_local_address: read_u64(request + extent_request::CPU_LOCAL),
            transaction_cpu_local_virtual_base: read_u64(
                transaction + extent_transaction::CPU_LOCAL_VIRTUAL_BASE,
            ),
            stack_mapped_pages: read_u64(
                transaction + extent_transaction::STACK_MAPPED_COUNT,
            ),
            stack_ledgered_pages: read_u64(
                transaction + extent_transaction::STACK_LEDGERED_COUNT,
            ),
            cpu_local_mapped_pages: read_u64(
                transaction + extent_transaction::CPU_LOCAL_MAPPED_COUNT,
            ),
            cpu_local_ledgered_pages: read_u64(
                transaction + extent_transaction::CPU_LOCAL_LEDGERED_COUNT,
            ),
            request_flags: read_u32(request + extent_request::FLAGS),
            request_reserved: read_u64(request + extent_request::RESERVED),
            request_reserved2: read_u64(request + extent_request::RESERVED2),
        }
    };

    let derived = match derive_resource_extents(input) {
        Ok(derived) => derived,
        Err(status) => {
            #[cfg(not(test))]
            ap_trampoline_resources_init_debug_set_stage(derive_resource_extents_failure_stage(&input));
            return status;
        }
    };

    // SAFETY: output is a validated, writable, disjoint 32-byte result record.
    unsafe {
        core::ptr::write_volatile(output as *mut DerivedResourceExtents, derived);
    }
    0
}



const ALIAS_INIT_FRAME_SIZE: u64 = 448;
const ALIAS_RESOURCE_RECORD_SIZE: u64 = 96;
const ALIAS_REQUEST_SIZE: u64 = 128;
const ALIAS_MAP_TRANSACTION_SIZE: u64 = 136;
const ALIAS_INIT_CONTEXT_SIZE: u64 = 88;
const ALIAS_PAGING_INFO_SIZE: u64 = 64;
const ALIAS_CPU_INFO_SIZE: u64 = 64;
const ALIAS_CACHE_INFO_SIZE: u64 = 152;
const ALIAS_PAGE_ACCESS_INFO_SIZE: u64 = 40;
const ALIAS_SPACE_INFO_SIZE: u64 = 64;
const ALIAS_SPACE_CONTEXT_SIZE: u64 = 80;
const ALIAS_PAGE_ALLOCATOR_INFO_SIZE: u64 = 72;

mod alias_frame {
    pub const ACTIVE_INFO: u64 = 80;
    pub const CPU_INFO: u64 = 88;
    pub const CACHE_INFO: u64 = 104;
    pub const ACCESS_INFO: u64 = 112;
    pub const SPACE_INFO: u64 = 120;
    pub const SPACE_CONTEXT: u64 = 128;
    pub const ACCESS_RANGES: u64 = 224;
    pub const ACCESS_BYTES: u64 = 232;
    pub const ORIGINAL_ACTIVE: u64 = 256;
    pub const STACK_EXISTING: u64 = 208;
    pub const LOCAL_EXISTING: u64 = 212;
    pub const REGISTRY_COUNT: u64 = 220;
    pub const INDEX: u64 = 152;
    pub const CACHE_RANGES: u64 = 280;
    pub const CACHE_BYTES: u64 = 288;
    pub const FREE_RANGES: u64 = 296;
    pub const FREE_BYTES: u64 = 304;
    pub const OWNERS: u64 = 312;
    pub const OWNER_BYTES: u64 = 320;
    pub const SPACE_MAPPINGS: u64 = 328;
    pub const SPACE_MAP_BYTES: u64 = 336;
    pub const CALL_STACK_BASE: u64 = 344;
    pub const CALL_STACK_BYTES: u64 = 352;
    pub const TARGET_INFO: u64 = 376;
}

const PAGE_ALLOCATOR_FREE_RANGE_BYTES: u64 = 16;
const PAGE_ALLOCATOR_OWNER_RANGE_BYTES: u64 = 24;
const PAGE_ALLOCATOR_MAX_FREE_RANGES: u32 = 1024;
const PAGE_ALLOCATOR_MAX_OWNERS: u32 = 256;
const PAGE_ALLOCATOR_FREE_RANGE_COUNT: u64 = 8;
const PAGE_ALLOCATOR_FREE_RANGE_CAPACITY: u64 = 12;
const PAGE_ALLOCATOR_OWNER_COUNT: u64 = 16;
const PAGE_ALLOCATOR_OWNER_CAPACITY: u64 = 20;
const PAGE_ALLOCATOR_FREE_RANGES_POINTER: u64 = 48;
const PAGE_ALLOCATOR_OWNERS_POINTER: u64 = 56;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct AllocatorArraySpans {
    free_ranges: u64,
    free_bytes: u64,
    owners: u64,
    owner_bytes: u64,
}

/// Validate both allocator ledger arrays before the assembly disjointness
/// macros or any ledger reader dereference their rows.
fn allocator_array_spans(
    free_count: u32,
    free_capacity: u32,
    free_ranges: u64,
    owner_count: u32,
    owner_capacity: u32,
    owners: u64,
) -> Option<AllocatorArraySpans> {
    let free_bytes = backing_array_bytes(
        free_count,
        free_capacity,
        free_ranges,
        PAGE_ALLOCATOR_MAX_FREE_RANGES,
        PAGE_ALLOCATOR_FREE_RANGE_BYTES,
        false,
    )?;
    let owner_bytes = backing_array_bytes(
        owner_count,
        owner_capacity,
        owners,
        PAGE_ALLOCATOR_MAX_OWNERS,
        PAGE_ALLOCATOR_OWNER_RANGE_BYTES,
        false,
    )?;
    Some(AllocatorArraySpans {
        free_ranges,
        free_bytes,
        owners,
        owner_bytes,
    })
}

/// Read allocator ledger-array descriptors and publish checked spans into the
/// initializer frame. The later disjointness pass uses these validated spans.
///
/// # Safety
/// frame and allocator must remain live, writable/readable records for the call.
#[cfg(not(test))]
#[no_mangle]
pub unsafe extern "sysv64" fn ap_trampoline_resources_init_validate_allocator_arrays(
    frame: u64,
    allocator: u64,
) -> u32 {
    if !valid_extent(frame, ALIAS_INIT_FRAME_SIZE, 16)
        || !valid_extent(allocator, ALIAS_PAGE_ALLOCATOR_INFO_SIZE, 8)
    {
        return STATUS_INVALID;
    }

    // SAFETY: both records have complete aligned extents and all fields below
    // lie within the 72-byte allocator descriptor or 448-byte local frame.
    let spans = unsafe {
        allocator_array_spans(
            read_u32(allocator + PAGE_ALLOCATOR_FREE_RANGE_COUNT),
            read_u32(allocator + PAGE_ALLOCATOR_FREE_RANGE_CAPACITY),
            read_u64(allocator + PAGE_ALLOCATOR_FREE_RANGES_POINTER),
            read_u32(allocator + PAGE_ALLOCATOR_OWNER_COUNT),
            read_u32(allocator + PAGE_ALLOCATOR_OWNER_CAPACITY),
            read_u64(allocator + PAGE_ALLOCATOR_OWNERS_POINTER),
        )
    };
    let Some(spans) = spans else {
        return STATUS_INVALID;
    };

    // SAFETY: frame fields are writable and all span ends were checked.
    unsafe {
        write_u64(frame + alias_frame::FREE_RANGES, spans.free_ranges);
        write_u64(frame + alias_frame::FREE_BYTES, spans.free_bytes);
        write_u64(frame + alias_frame::OWNERS, spans.owners);
        write_u64(frame + alias_frame::OWNER_BYTES, spans.owner_bytes);
    }
    STATUS_OK
}

const CACHE_MTRR_RANGE_BYTES: u64 = 24;
const MAX_CACHE_MTRR_RANGES: u32 = 32;
const PAGE_ACCESS_RANGE_BYTES: u64 = 32;
const MAX_PAGE_ACCESS_RANGES: u32 = 256;
const PAGE_ACCESS_INFO_FLAGS: u64 = 0;
const PAGE_ACCESS_INFO_MAPPING_COUNT: u64 = 8;
const PAGE_ACCESS_INFO_MAPPING_CAPACITY: u64 = 12;
const PAGE_ACCESS_INFO_MAPPINGS_POINTER: u64 = 16;
const PAGE_ACCESS_INFO_RESERVED: u64 = 36;
const CACHE_POLICY_INFO_VARIABLE_COUNT: u64 = 12;
const CACHE_POLICY_INFO_VARIABLE_CAPACITY: u64 = 16;
const CACHE_POLICY_INFO_RANGES_POINTER: u64 = 24;

/// Validate a backing-array descriptor before any row is dereferenced.
fn backing_array_bytes(
    count: u32,
    capacity: u32,
    base: u64,
    maximum_capacity: u32,
    row_bytes: u64,
    allow_empty: bool,
) -> Option<u64> {
    if count > capacity
        || capacity > maximum_capacity
        || (!allow_empty && capacity == 0)
        || base == 0
        || base & 7 != 0
    {
        return None;
    }
    let bytes = u64::from(capacity).checked_mul(row_bytes)?;
    base.checked_add(bytes)?;
    Some(bytes)
}

/// Validate both metadata backing arrays before the initializer scans or
/// mutates either registry. The access registry must have usable capacity;
/// an empty cache-MTRR array remains valid but still requires an aligned base.
///
/// Returns 1 on success, 2 when the access registry has no capacity, and 0
/// for malformed descriptors or overlapping backing storage.
///
/// # Safety
/// The frame, control records, allocator, metadata records and backing arrays
/// must remain resident and stable for this synchronous read-only validation.
#[no_mangle]
pub unsafe extern "sysv64" fn ap_trampoline_resources_init_validate_backing_arrays(
    frame: u64,
    record: u64,
    request: u64,
    transaction: u64,
    context: u64,
    allocator: u64,
) -> u32 {
    if !valid_extent(frame, ALIAS_INIT_FRAME_SIZE, 16) {
        return 0;
    }

    // SAFETY: the complete scratch frame is validated above; these pointers
    // are fixed fields within that frame and name the metadata objects checked below.
    let (cache_info, access_info) = unsafe {
        (
            read_u64(frame + alias_frame::CACHE_INFO),
            read_u64(frame + alias_frame::ACCESS_INFO),
        )
    };
    if !valid_extent(cache_info, ALIAS_CACHE_INFO_SIZE, 8)
        || !valid_extent(access_info, ALIAS_PAGE_ACCESS_INFO_SIZE, 8)
    {
        return 0;
    }

    // SAFETY: both metadata records have checked, aligned complete extents.
    let (
        cache_count,
        cache_capacity,
        cache_ranges,
        access_flags,
        access_count,
        access_capacity,
        access_ranges,
        access_reserved,
        active_info,
        cpu_info,
        space_info,
        space_context,
        target_info,
        original_active,
        space_mappings,
        space_map_bytes,
        free_ranges,
        free_bytes,
        owners,
        owner_bytes,
        call_stack,
        call_stack_bytes,
    ) = unsafe {
        (
            read_u32(cache_info + CACHE_POLICY_INFO_VARIABLE_COUNT),
            read_u32(cache_info + CACHE_POLICY_INFO_VARIABLE_CAPACITY),
            read_u64(cache_info + CACHE_POLICY_INFO_RANGES_POINTER),
            read_u32(access_info + PAGE_ACCESS_INFO_FLAGS),
            read_u32(access_info + PAGE_ACCESS_INFO_MAPPING_COUNT),
            read_u32(access_info + PAGE_ACCESS_INFO_MAPPING_CAPACITY),
            read_u64(access_info + PAGE_ACCESS_INFO_MAPPINGS_POINTER),
            read_u32(access_info + PAGE_ACCESS_INFO_RESERVED),
            read_u64(frame + alias_frame::ACTIVE_INFO),
            read_u64(frame + alias_frame::CPU_INFO),
            read_u64(frame + alias_frame::SPACE_INFO),
            read_u64(frame + alias_frame::SPACE_CONTEXT),
            read_u64(frame + alias_frame::TARGET_INFO),
            read_u64(frame + alias_frame::ORIGINAL_ACTIVE),
            read_u64(frame + alias_frame::SPACE_MAPPINGS),
            read_u64(frame + alias_frame::SPACE_MAP_BYTES),
            read_u64(frame + alias_frame::FREE_RANGES),
            read_u64(frame + alias_frame::FREE_BYTES),
            read_u64(frame + alias_frame::OWNERS),
            read_u64(frame + alias_frame::OWNER_BYTES),
            read_u64(frame + alias_frame::CALL_STACK_BASE),
            read_u64(frame + alias_frame::CALL_STACK_BYTES),
        )
    };

    // The target-space and allocator preflights have populated every backing
    // span by this point. Validate metadata/control/stack separation and the
    // pairwise mutable-array relationship before touching either registry.
    let metadata_buffers = [
        (active_info, INIT_PAGING_INFO_SIZE),
        (cpu_info, ALIAS_CPU_INFO_SIZE),
        (cache_info, INIT_CACHE_POLICY_INFO_SIZE),
        (access_info, ALIAS_PAGE_ACCESS_INFO_SIZE),
    ];
    let protected_metadata = [
        (record, ALIAS_RESOURCE_RECORD_SIZE),
        (request, ALIAS_REQUEST_SIZE),
        (transaction, ALIAS_MAP_TRANSACTION_SIZE),
        (context, INIT_CONTEXT_SIZE),
        (allocator, ALIAS_PAGE_ALLOCATOR_INFO_SIZE),
        (space_info, SPACE_INFO_SIZE),
        (space_context, SPACE_CONTEXT_SIZE),
        (target_info, INIT_PAGING_INFO_SIZE),
        (original_active, INIT_PAGING_INFO_SIZE),
        (call_stack, call_stack_bytes),
        (frame, ALIAS_INIT_FRAME_SIZE),
    ];
    let existing_arrays = [
        (free_ranges, free_bytes),
        (owners, owner_bytes),
        (space_mappings, space_map_bytes),
    ];
    if !metadata_ranges_are_disjoint(
        &metadata_buffers,
        &protected_metadata,
        &existing_arrays,
    ) {
        return 0;
    }
    if !ranges_disjoint(free_ranges, free_bytes, owners, owner_bytes)
        || !ranges_disjoint(
            free_ranges,
            free_bytes,
            space_mappings,
            space_map_bytes,
        )
        || !ranges_disjoint(
            owners,
            owner_bytes,
            space_mappings,
            space_map_bytes,
        )
    {
        return 0;
    }

    let Some(cache_bytes) = backing_array_bytes(
        cache_count,
        cache_capacity,
        cache_ranges,
        MAX_CACHE_MTRR_RANGES,
        CACHE_MTRR_RANGE_BYTES,
        true,
    ) else {
        return 0;
    };

    if access_flags != 1 || access_reserved != 0 {
        return 0;
    }
    if access_capacity == 0 {
        return 2;
    }
    let Some(access_bytes) = backing_array_bytes(
        access_count,
        access_capacity,
        access_ranges,
        MAX_PAGE_ACCESS_RANGES,
        PAGE_ACCESS_RANGE_BYTES,
        false,
    ) else {
        return 0;
    };

    // The existing Rust range validator includes every control/metadata object,
    // allocator ledger, paging-space mapping table, caller stack and scratch frame.
    if cache_bytes != 0
        && unsafe {
            ap_trampoline_resources_init_validate_array_disjoint(
                cache_ranges,
                cache_bytes,
                frame,
                record,
                request,
                transaction,
                context,
                allocator,
            )
        } == 0
    {
        return 0;
    }
    if unsafe {
        ap_trampoline_resources_init_validate_array_disjoint(
            access_ranges,
            access_bytes,
            frame,
            record,
            request,
            transaction,
            context,
            allocator,
        )
    } == 0
    {
        return 0;
    }
    if cache_bytes != 0
        && !ranges_disjoint(access_ranges, access_bytes, cache_ranges, cache_bytes)
    {
        return 0;
    }

    // SAFETY: the output slots are within the validated writable frame.
    unsafe {
        write_u64(frame + alias_frame::CACHE_RANGES, cache_ranges);
        write_u64(frame + alias_frame::CACHE_BYTES, cache_bytes);
        write_u64(frame + alias_frame::ACCESS_RANGES, access_ranges);
        write_u64(frame + alias_frame::ACCESS_BYTES, access_bytes);
    }
    1
}

/// Validate four metadata buffers against controls and backing arrays, and
/// against each other. Fixed-size slices avoid allocation and heap use.
fn metadata_ranges_are_disjoint(
    metadata: &[(u64, u64)],
    protected: &[(u64, u64)],
    backing_arrays: &[(u64, u64)],
) -> bool {
    for (index, &(base, bytes)) in metadata.iter().enumerate() {
        if !alias_range_disjoint_from_protected(base, bytes, protected) {
            return false;
        }
        for &(array_base, array_bytes) in backing_arrays.iter() {
            if !ranges_disjoint(base, bytes, array_base, array_bytes) {
                return false;
            }
        }
        for &(other_base, other_bytes) in metadata.iter().skip(index + 1) {
            if !ranges_disjoint(base, bytes, other_base, other_bytes) {
                return false;
            }
        }
    }
    true
}

/// Return true only for nonempty, non-wrapping, half-open disjoint ranges.
/// Require the stack and CPU-local virtual aliases to be nonempty,
/// non-wrapping and mutually disjoint before either alias is checked against
/// the protected metadata inventory.
fn alias_pair_ranges_are_disjoint(
    stack_base: u64,
    stack_bytes: u64,
    local_base: u64,
    local_bytes: u64,
) -> bool {
    ranges_disjoint(stack_base, stack_bytes, local_base, local_bytes)
}

fn ranges_disjoint(a: u64, a_bytes: u64, b: u64, b_bytes: u64) -> bool {
    if a_bytes == 0 || b_bytes == 0 {
        return false;
    }
    let Some(a_end) = a.checked_add(a_bytes) else {
        return false;
    };
    let Some(b_end) = b.checked_add(b_bytes) else {
        return false;
    };
    a_end <= b || b_end <= a
}

/// Check one candidate alias against every protected initializer object.
///
/// The iterator form is deliberately read-only and non-indexing so malformed
/// frame metadata cannot introduce a Rust bounds-check panic.
pub fn alias_range_disjoint_from_protected(
    candidate_base: u64,
    candidate_bytes: u64,
    protected: &[(u64, u64)],
) -> bool {
    if candidate_bytes == 0 || candidate_base.checked_add(candidate_bytes).is_none() {
        return false;
    }
    for &(base, bytes) in protected.iter() {
        if !ranges_disjoint(candidate_base, candidate_bytes, base, bytes) {
            return false;
        }
    }
    true
}





/// Validate one initializer backing array against control blocks and metadata.
///
/// The three allocator/space arrays must also remain separate from the local
/// scratch frame because their rows are read while that frame is live.
pub fn array_range_disjoint_from_protected(
    candidate_base: u64,
    candidate_bytes: u64,
    protected: &[(u64, u64)],
    backing_arrays: &[(u64, u64)],
    frame: u64,
    frame_bytes: u64,
) -> bool {
    if !alias_range_disjoint_from_protected(candidate_base, candidate_bytes, protected) {
        return false;
    }
    for &(base, bytes) in backing_arrays.iter() {
        if !ranges_disjoint(base, bytes, frame, frame_bytes) {
            return false;
        }
    }
    true
}

/// SysV64 adapter for backing-array/control-block and frame separation.
///
/// # Safety
/// frame and its referenced metadata records must remain live throughout the check.
#[no_mangle]
pub unsafe extern "sysv64" fn ap_trampoline_resources_init_validate_array_disjoint(
    candidate_base: u64,
    candidate_bytes: u64,
    frame: u64,
    record: u64,
    request: u64,
    transaction: u64,
    context: u64,
    allocator: u64,
) -> u32 {
    if !valid_extent(frame, ALIAS_INIT_FRAME_SIZE, 16) {
        return 0;
    }

    // SAFETY: the live scratch frame has a checked 448-byte extent.
    let (active_info, cpu_info, cache_info, access_info, space_info,
         space_context, target_info, original_active, space_mappings,
         free_ranges, owners, call_stack, free_bytes, owner_bytes,
         space_map_bytes, call_stack_bytes) = unsafe {
        (
            read_u64(frame + alias_frame::ACTIVE_INFO),
            read_u64(frame + alias_frame::CPU_INFO),
            read_u64(frame + alias_frame::CACHE_INFO),
            read_u64(frame + alias_frame::ACCESS_INFO),
            read_u64(frame + alias_frame::SPACE_INFO),
            read_u64(frame + alias_frame::SPACE_CONTEXT),
            read_u64(frame + alias_frame::TARGET_INFO),
            read_u64(frame + alias_frame::ORIGINAL_ACTIVE),
            read_u64(frame + alias_frame::SPACE_MAPPINGS),
            read_u64(frame + alias_frame::FREE_RANGES),
            read_u64(frame + alias_frame::OWNERS),
            read_u64(frame + alias_frame::CALL_STACK_BASE),
            read_u64(frame + alias_frame::FREE_BYTES),
            read_u64(frame + alias_frame::OWNER_BYTES),
            read_u64(frame + alias_frame::SPACE_MAP_BYTES),
            read_u64(frame + alias_frame::CALL_STACK_BYTES),
        )
    };

    let protected = [
        (record, ALIAS_RESOURCE_RECORD_SIZE),
        (request, ALIAS_REQUEST_SIZE),
        (transaction, ALIAS_MAP_TRANSACTION_SIZE),
        (context, ALIAS_INIT_CONTEXT_SIZE),
        (active_info, ALIAS_PAGING_INFO_SIZE),
        (cpu_info, ALIAS_CPU_INFO_SIZE),
        (cache_info, ALIAS_CACHE_INFO_SIZE),
        (access_info, ALIAS_PAGE_ACCESS_INFO_SIZE),
        (space_info, ALIAS_SPACE_INFO_SIZE),
        (space_context, ALIAS_SPACE_CONTEXT_SIZE),
        (target_info, ALIAS_PAGING_INFO_SIZE),
        (original_active, ALIAS_PAGING_INFO_SIZE),
        (space_mappings, space_map_bytes),
        (allocator, ALIAS_PAGE_ALLOCATOR_INFO_SIZE),
        (free_ranges, free_bytes),
        (owners, owner_bytes),
        (call_stack, call_stack_bytes),
        (frame, ALIAS_INIT_FRAME_SIZE),
    ];
    let backing_arrays = [
        (free_ranges, free_bytes),
        (owners, owner_bytes),
        (space_mappings, space_map_bytes),
    ];
    u32::from(array_range_disjoint_from_protected(
        candidate_base,
        candidate_bytes,
        &protected,
        &backing_arrays,
        frame,
        ALIAS_INIT_FRAME_SIZE,
    ))
}

/// Validate a metadata buffer against the four control records, caller stack
/// and initializer scratch frame. Empty and overflowing ranges are rejected.
pub fn buffer_range_disjoint_from_protected(
    candidate_base: u64,
    candidate_bytes: u64,
    protected: &[(u64, u64)],
) -> bool {
    alias_range_disjoint_from_protected(candidate_base, candidate_bytes, protected)
}

/// SysV64 adapter for the initializer's fixed metadata-buffer disjointness set.
///
/// # Safety
/// frame and every referenced input record must remain live for this check.
#[no_mangle]
pub unsafe extern "sysv64" fn ap_trampoline_resources_init_validate_buffer_disjoint(
    candidate_base: u64,
    candidate_bytes: u64,
    frame: u64,
    record: u64,
    request: u64,
    transaction: u64,
    context: u64,
) -> u32 {
    if !valid_extent(frame, ALIAS_INIT_FRAME_SIZE, 16) {
        return 0;
    }

    // SAFETY: frame is a live, aligned 448-byte initializer scratch record.
    let protected = unsafe {
        [
            (record, ALIAS_RESOURCE_RECORD_SIZE),
            (request, ALIAS_REQUEST_SIZE),
            (transaction, ALIAS_MAP_TRANSACTION_SIZE),
            (context, ALIAS_INIT_CONTEXT_SIZE),
            (
                read_u64(frame + alias_frame::CALL_STACK_BASE),
                read_u64(frame + alias_frame::CALL_STACK_BYTES),
            ),
            (frame, ALIAS_INIT_FRAME_SIZE),
        ]
    };
    u32::from(buffer_range_disjoint_from_protected(
        candidate_base,
        candidate_bytes,
        &protected,
    ))
}

/// Validate one candidate alias against the initializer's complete protected
/// object set, including the caller's declared stack and local scratch frame.
///
/// # Safety
/// frame must point to the live initializer scratch frame. All pointer values
/// and lengths stored there must remain stable for this synchronous check.
/// Validate both candidate aliases as one operation. The debug stages retain
/// the former assembly distinction: 71 before stack admission, 72 after the
/// stack alias passes, and 73 after the CPU-local alias also passes.
///
/// # Safety
/// The frame and all referenced metadata/backing arrays remain live and stable
/// under the caller-held paging mutation lock with interrupts disabled.
#[cfg(not(test))]
#[no_mangle]
pub unsafe extern "sysv64" fn ap_trampoline_resources_init_validate_alias_pair(
    frame: u64,
    record: u64,
    request: u64,
    transaction: u64,
    context: u64,
    allocator: u64,
) -> u32 {
    if !valid_extent(frame, ALIAS_INIT_FRAME_SIZE, 16) {
        return 0;
    }

    // SAFETY: the complete writable frame was validated above; fixed fields
    // below are filled by the Rust input, extent and paging-space gates.
    let (stack_alias, local_alias, stack_pages, local_pages) = unsafe {
        (
            read_u64(frame + registry_frame::STACK_ALIAS),
            read_u64(frame + registry_frame::LOCAL_ALIAS),
            read_u64(frame + registry_frame::STACK_COUNT),
            read_u64(frame + registry_frame::LOCAL_COUNT),
        )
    };
    if stack_alias == 0
        || local_alias == 0
        || stack_alias & (PAGE_SIZE - 1) != 0
        || local_alias & (PAGE_SIZE - 1) != 0
        || stack_pages == 0
        || stack_pages > MAX_ALIAS_EXTENT_PAGES
        || local_pages == 0
        || local_pages > MAX_CPU_LOCAL_PAGES
    {
        return 0;
    }
    let Some(stack_bytes) = stack_pages.checked_mul(PAGE_SIZE) else {
        return 0;
    };
    let Some(local_bytes) = local_pages.checked_mul(PAGE_SIZE) else {
        return 0;
    };
    if !alias_pair_ranges_are_disjoint(stack_alias, stack_bytes, local_alias, local_bytes) {
        return 0;
    }

    // SAFETY: this wrapper validates the same frame and forwards the exact
    // complete candidate interval and protected-record pointer bundle.
    if unsafe {
        ap_trampoline_resources_init_validate_alias_disjoint(
            stack_alias,
            stack_bytes,
            frame,
            record,
            request,
            transaction,
            context,
            allocator,
        )
    } != 1
    {
        return 0;
    }
    ap_trampoline_resources_init_debug_set_stage(72);

    // SAFETY: same live, stable frame/control bundle; local extent is checked.
    if unsafe {
        ap_trampoline_resources_init_validate_alias_disjoint(
            local_alias,
            local_bytes,
            frame,
            record,
            request,
            transaction,
            context,
            allocator,
        )
    } != 1
    {
        return 0;
    }
    ap_trampoline_resources_init_debug_set_stage(73);
    1
}

#[no_mangle]
pub unsafe extern "sysv64" fn ap_trampoline_resources_init_validate_alias_disjoint(
    candidate_base: u64,
    candidate_bytes: u64,
    frame: u64,
    record: u64,
    request: u64,
    transaction: u64,
    context: u64,
    allocator: u64,
) -> u32 {
    if !valid_extent(frame, ALIAS_INIT_FRAME_SIZE, 16) {
        return 0;
    }

    // SAFETY: the caller passed the live aligned frame; these volatile reads
    // address fixed slots within the 448-byte frame validated above.
    let protected = unsafe {
        [
            (record, ALIAS_RESOURCE_RECORD_SIZE),
            (request, ALIAS_REQUEST_SIZE),
            (transaction, ALIAS_MAP_TRANSACTION_SIZE),
            (context, ALIAS_INIT_CONTEXT_SIZE),
            (read_u64(frame + alias_frame::ACTIVE_INFO), ALIAS_PAGING_INFO_SIZE),
            (read_u64(frame + alias_frame::CPU_INFO), ALIAS_CPU_INFO_SIZE),
            (read_u64(frame + alias_frame::CACHE_INFO), ALIAS_CACHE_INFO_SIZE),
            (read_u64(frame + alias_frame::ACCESS_INFO), ALIAS_PAGE_ACCESS_INFO_SIZE),
            (read_u64(frame + alias_frame::SPACE_INFO), ALIAS_SPACE_INFO_SIZE),
            (read_u64(frame + alias_frame::SPACE_CONTEXT), ALIAS_SPACE_CONTEXT_SIZE),
            (read_u64(frame + alias_frame::TARGET_INFO), ALIAS_PAGING_INFO_SIZE),
            (read_u64(frame + alias_frame::ORIGINAL_ACTIVE), ALIAS_PAGING_INFO_SIZE),
            (allocator, ALIAS_PAGE_ALLOCATOR_INFO_SIZE),
            (
                read_u64(frame + alias_frame::FREE_RANGES),
                read_u64(frame + alias_frame::FREE_BYTES),
            ),
            (
                read_u64(frame + alias_frame::OWNERS),
                read_u64(frame + alias_frame::OWNER_BYTES),
            ),
            (
                read_u64(frame + alias_frame::SPACE_MAPPINGS),
                read_u64(frame + alias_frame::SPACE_MAP_BYTES),
            ),
            (
                read_u64(frame + alias_frame::CALL_STACK_BASE),
                read_u64(frame + alias_frame::CALL_STACK_BYTES),
            ),
            (
                read_u64(frame + alias_frame::ACCESS_RANGES),
                read_u64(frame + alias_frame::ACCESS_BYTES),
            ),
            (frame, ALIAS_INIT_FRAME_SIZE),
        ]
    };
    if !alias_range_disjoint_from_protected(candidate_base, candidate_bytes, &protected) {
        return 0;
    }

    // The cache registry is optional only when its declared byte extent is zero.
    let (cache_ranges, cache_bytes) = unsafe {
        (
            read_u64(frame + alias_frame::CACHE_RANGES),
            read_u64(frame + alias_frame::CACHE_BYTES),
        )
    };
    if cache_bytes != 0 && !ranges_disjoint(candidate_base, candidate_bytes, cache_ranges, cache_bytes) {
        return 0;
    }
    1
}

const REGISTRY_ROW_INVALID: u32 = 0;
const REGISTRY_ROW_DISJOINT: u32 = 1;
const REGISTRY_ROW_EXACT: u32 = 2;
const PAGE_ACCESS_RANGE_SIZE: u64 = 32;
const PAGE_ACCESS_RANGE_FLAGS_REQUIRED: u32 = 0x1F;

fn ranges_overlap(a_start: u64, a_end: u64, b_start: u64, b_end: u64) -> bool {
    a_start < b_end && b_start < a_end
}

/// Classify one existing registry row against one candidate AP alias.
///
/// Returns INVALID for malformed rows or conflicting virtual/physical
/// overlap, DISJOINT when neither address interval overlaps, and EXACT only
/// when both intervals, page count, owner and required flags are identical.
pub fn classify_existing_registry_row(
    candidate_virtual_base: u64,
    candidate_physical_base: u64,
    candidate_pages: u64,
    candidate_owner: u32,
    row_virtual_base: u64,
    row_physical_base: u64,
    row_pages: u64,
    row_owner: u32,
    row_flags: u32,
) -> u32 {
    if candidate_pages == 0
        || row_pages == 0
        || candidate_virtual_base & (PAGE_SIZE - 1) != 0
        || candidate_physical_base & (PAGE_SIZE - 1) != 0
        || row_virtual_base & (PAGE_SIZE - 1) != 0
        || row_physical_base & (PAGE_SIZE - 1) != 0
        || candidate_owner == 0
        || row_owner == 0
        || row_flags != PAGE_ACCESS_RANGE_FLAGS_REQUIRED
    {
        return REGISTRY_ROW_INVALID;
    }

    let Some(candidate_bytes) = candidate_pages.checked_mul(PAGE_SIZE) else {
        return REGISTRY_ROW_INVALID;
    };
    let Some(row_bytes) = row_pages.checked_mul(PAGE_SIZE) else {
        return REGISTRY_ROW_INVALID;
    };
    let Some(candidate_virtual_end) = candidate_virtual_base.checked_add(candidate_bytes) else {
        return REGISTRY_ROW_INVALID;
    };
    let Some(candidate_physical_end) = candidate_physical_base.checked_add(candidate_bytes) else {
        return REGISTRY_ROW_INVALID;
    };
    let Some(row_virtual_end) = row_virtual_base.checked_add(row_bytes) else {
        return REGISTRY_ROW_INVALID;
    };
    let Some(row_physical_end) = row_physical_base.checked_add(row_bytes) else {
        return REGISTRY_ROW_INVALID;
    };

    let virtual_overlap = ranges_overlap(
        candidate_virtual_base,
        candidate_virtual_end,
        row_virtual_base,
        row_virtual_end,
    );
    let physical_overlap = ranges_overlap(
        candidate_physical_base,
        candidate_physical_end,
        row_physical_base,
        row_physical_end,
    );
    if !virtual_overlap && !physical_overlap {
        return REGISTRY_ROW_DISJOINT;
    }

    if candidate_virtual_base == row_virtual_base
        && candidate_physical_base == row_physical_base
        && candidate_pages == row_pages
        && candidate_owner == row_owner
    {
        REGISTRY_ROW_EXACT
    } else {
        REGISTRY_ROW_INVALID
    }
}



const REGISTRY_MAX_ROWS: u32 = 256;

mod registry_frame {
    pub const STACK_COUNT: u64 = 32;
    pub const LOCAL_COUNT: u64 = 40;
    pub const STACK_ALIAS: u64 = 64;
    pub const LOCAL_ALIAS: u64 = 72;
    pub const STACK_EXISTING: u64 = 208;
    pub const LOCAL_EXISTING: u64 = 212;
    pub const REGISTRY_COUNT: u64 = 220;
    pub const ACCESS_RANGES: u64 = 224;
    pub const ACCESS_BYTES: u64 = 232;
    pub const INDEX: u64 = 152;
}

mod registry_record {
    pub const STACK_BASE: u64 = 40;
    pub const CPU_LOCAL_BASE: u64 = 56;
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct ExistingRegistryRows {
    stack: bool,
    cpu_local: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct RegistryCandidate {
    virtual_base: u64,
    physical_base: u64,
    pages: u64,
    owner: u32,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct RegistryRowSnapshot {
    virtual_base: u64,
    physical_base: u64,
    pages: u64,
    owner: u32,
    flags: u32,
}

/// Add one existing row to the exact-idempotent stack/local registry summary.
/// A conflicting virtual or physical overlap rejects the entire scan.
pub fn accumulate_registry_row_matches(
    stack: RegistryCandidate,
    cpu_local: RegistryCandidate,
    row: RegistryRowSnapshot,
    existing: ExistingRegistryRows,
) -> Option<ExistingRegistryRows> {
    let stack_match = classify_existing_registry_row(
        stack.virtual_base,
        stack.physical_base,
        stack.pages,
        stack.owner,
        row.virtual_base,
        row.physical_base,
        row.pages,
        row.owner,
        row.flags,
    );
    if stack_match == REGISTRY_ROW_INVALID {
        return None;
    }

    let local_match = classify_existing_registry_row(
        cpu_local.virtual_base,
        cpu_local.physical_base,
        cpu_local.pages,
        cpu_local.owner,
        row.virtual_base,
        row.physical_base,
        row.pages,
        row.owner,
        row.flags,
    );
    if local_match == REGISTRY_ROW_INVALID {
        return None;
    }

    Some(ExistingRegistryRows {
        stack: existing.stack || stack_match == REGISTRY_ROW_EXACT,
        cpu_local: existing.cpu_local || local_match == REGISTRY_ROW_EXACT,
    })
}

#[cfg(not(test))]
unsafe extern "sysv64" {
    static mut ap_trampoline_resources_init_debug_row_index: u32;
    static mut ap_trampoline_resources_init_debug_row_address: u64;
    static mut ap_trampoline_resources_init_debug_row_virtual: u64;
    static mut ap_trampoline_resources_init_debug_row_physical: u64;
    static mut ap_trampoline_resources_init_debug_row_pages: u64;
    static mut ap_trampoline_resources_init_debug_row_owner: u32;
    static mut ap_trampoline_resources_init_debug_row_flags: u32;
}

/// Publish a bounded initializer diagnostic stage using the NASM-owned cell.
///
/// # Safety
/// The global initializer diagnostics are only written while the BSP holds
/// the initializer's serialization lock.
#[cfg(not(test))]
#[no_mangle]
pub extern "sysv64" fn ap_trampoline_resources_init_debug_set_stage(stage: u32) {
    unsafe {
        core::arch::asm!(
            "mov dword ptr [rip + {cell}], {value:e}",
            cell = sym ap_trampoline_resources_init_debug_stage,
            value = in(reg) stage,
            options(nostack, preserves_flags),
        );
    }
}

/// Snapshot one registry row into the existing startup diagnostic cells.
///
/// # Safety
/// The caller is the serialized registry scan and the cells are writable.
#[cfg(not(test))]
#[no_mangle]
pub extern "sysv64" fn ap_trampoline_resources_init_debug_record_registry_row(
    index: u32,
    row_address: u64,
    virtual_base: u64,
    physical_base: u64,
    pages: u64,
    owner: u32,
    flags: u32,
) {
    unsafe {
        core::arch::asm!(
            "mov dword ptr [rip + {index_cell}], {index:e}",
            "mov qword ptr [rip + {address_cell}], {address}",
            "mov qword ptr [rip + {virtual_cell}], {virtual_base}",
            "mov qword ptr [rip + {physical_cell}], {physical_base}",
            "mov qword ptr [rip + {pages_cell}], {pages}",
            "mov dword ptr [rip + {owner_cell}], {owner:e}",
            "mov dword ptr [rip + {flags_cell}], {flags:e}",
            "mov eax, {index:e}",
            "add eax, 0x100",
            "mov dword ptr [rip + {stage_cell}], eax",
            index_cell = sym ap_trampoline_resources_init_debug_row_index,
            address_cell = sym ap_trampoline_resources_init_debug_row_address,
            virtual_cell = sym ap_trampoline_resources_init_debug_row_virtual,
            physical_cell = sym ap_trampoline_resources_init_debug_row_physical,
            pages_cell = sym ap_trampoline_resources_init_debug_row_pages,
            owner_cell = sym ap_trampoline_resources_init_debug_row_owner,
            flags_cell = sym ap_trampoline_resources_init_debug_row_flags,
            stage_cell = sym ap_trampoline_resources_init_debug_stage,
            index = in(reg) index,
            address = in(reg) row_address,
            virtual_base = in(reg) virtual_base,
            physical_base = in(reg) physical_base,
            pages = in(reg) pages,
            owner = in(reg) owner,
            flags = in(reg) flags,
            lateout("eax") _,
            options(nostack, preserves_flags),
        );
    }
}

/// Scan all currently published registry rows for exact stack/local reuse or
/// any conflicting virtual/physical overlap. Outputs two 0/1 flags in frame.
///
/// # Safety
/// frame and record must be live; the access registry and rows must remain
/// stable until this read-only scan returns.
#[no_mangle]
pub unsafe extern "sysv64" fn ap_trampoline_resources_init_scan_registry_rows(
    frame: u64,
    record: u64,
) -> u32 {
    if !valid_extent(frame, ALIAS_INIT_FRAME_SIZE, 16)
        || !valid_extent(record, ALIAS_RESOURCE_RECORD_SIZE, 16)
    {
        return 0;
    }

    // SAFETY: both top-level records passed complete extent/alignment checks.
    let (row_count, rows, row_bytes, stack_candidate, local_candidate) = unsafe {
        let row_count = read_u32(frame + registry_frame::REGISTRY_COUNT);
        let rows = read_u64(frame + registry_frame::ACCESS_RANGES);
        let row_bytes = read_u64(frame + registry_frame::ACCESS_BYTES);
        let stack_candidate = RegistryCandidate {
            virtual_base: read_u64(frame + registry_frame::STACK_ALIAS),
            physical_base: read_u64(record + registry_record::STACK_BASE),
            pages: read_u64(frame + registry_frame::STACK_COUNT),
            owner: 6,
        };
        let local_candidate = RegistryCandidate {
            virtual_base: read_u64(frame + registry_frame::LOCAL_ALIAS),
            physical_base: read_u64(record + registry_record::CPU_LOCAL_BASE),
            pages: read_u64(frame + registry_frame::LOCAL_COUNT),
            owner: 7,
        };
        (row_count, rows, row_bytes, stack_candidate, local_candidate)
    };
    let Some(used_bytes) = u64::from(row_count).checked_mul(PAGE_ACCESS_RANGE_SIZE) else {
        return 0;
    };
    if row_count > REGISTRY_MAX_ROWS
        || used_bytes > row_bytes
        || !valid_extent(rows, row_bytes, 8)
        || !ranges_disjoint(rows, row_bytes, frame, ALIAS_INIT_FRAME_SIZE)
        || !ranges_disjoint(rows, row_bytes, record, ALIAS_RESOURCE_RECORD_SIZE)
        || stack_candidate.pages == 0
        || local_candidate.pages == 0
    {
        return 0;
    }

    // Initialize outputs before processing any row; a rejected scan never
    // leaves stale exact-row indicators for capacity admission.
    unsafe {
        write_u32(frame + registry_frame::STACK_EXISTING, 0);
        write_u32(frame + registry_frame::LOCAL_EXISTING, 0);
    }
    let mut existing = ExistingRegistryRows::default();
    let mut index = 0u64;
    while index < u64::from(row_count) {
        let Some(offset) = index.checked_mul(PAGE_ACCESS_RANGE_SIZE) else {
            return 0;
        };
        let Some(row_address) = rows.checked_add(offset) else {
            return 0;
        };

        // SAFETY: the full-capacity registry extent was validated and the
        // bounded index selects one complete 32-byte row within it.
        let row = unsafe {
            RegistryRowSnapshot {
                virtual_base: read_u64(row_address),
                physical_base: read_u64(row_address + 8),
                pages: read_u64(row_address + 16),
                owner: read_u32(row_address + 24),
                flags: read_u32(row_address + 28),
            }
        };

        #[cfg(not(test))]
        unsafe {
            ap_trampoline_resources_init_debug_record_registry_row(
                index as u32,
                row_address,
                row.virtual_base,
                row.physical_base,
                row.pages,
                row.owner,
                row.flags,
            );
            ap_trampoline_resources_init_debug_set_stage(82);
        }

        let Some(updated) = accumulate_registry_row_matches(
            stack_candidate,
            local_candidate,
            row,
            existing,
        ) else {
            return 0;
        };
        existing = updated;

        #[cfg(not(test))]
        unsafe {
            ap_trampoline_resources_init_debug_set_stage(84);
        }

        index += 1;
    }

    unsafe {
        write_u32(frame + registry_frame::STACK_EXISTING, u32::from(existing.stack));
        write_u32(frame + registry_frame::LOCAL_EXISTING, u32::from(existing.cpu_local));
        write_u64(frame + registry_frame::INDEX, index);
    }
    1
}

/// Check whether the two candidate aliases fit the access-registry capacity.
///
/// Existing exact rows are reused; only missing stack/local rows consume
/// capacity. The caller passes zero rows when the allocator generation is
/// stale because page_access_register_verified rebuilds that registry epoch.
pub fn registry_rows_fit(
    mapping_count: u32,
    mapping_capacity: u32,
    stack_existing: u32,
    local_existing: u32,
) -> bool {
    if mapping_count > mapping_capacity
        || stack_existing > 1
        || local_existing > 1
    {
        return false;
    }
    let missing = 2 - stack_existing - local_existing;
    match mapping_count.checked_add(missing) {
        Some(required) => required <= mapping_capacity,
        None => false,
    }
}

/// SysV64 adapter for the existing-row-aware capacity admission decision.
#[no_mangle]
pub extern "sysv64" fn ap_trampoline_resources_init_registry_rows_fit(
    mapping_count: u32,
    mapping_capacity: u32,
    stack_existing: u32,
    local_existing: u32,
) -> u32 {
    u32::from(registry_rows_fit(
        mapping_count,
        mapping_capacity,
        stack_existing,
        local_existing,
    ))
}

const PAGE_ACCESS_ERROR_CAPACITY: u32 = 2;
const PAGE_OWNER_AP_STACK: u32 = 6;
const PAGE_OWNER_AP_CPU_LOCAL: u32 = 7;

const REGISTRY_PUBLISH_STATUS_OK: u32 = 0;
const REGISTRY_PUBLISH_STATUS_ZERO: u32 = 1;
const REGISTRY_PUBLISH_STATUS_CAPACITY: u32 = 2;
const REGISTRY_PUBLISH_STATUS_INVALID: u32 = 3;

/// Narrow interface for the final verified-registry publication and zeroing
/// phase. Tests use a deterministic backend; production calls page_access.
/// Check both complete physical AP extents against the allocator's exact owner
/// ledger before either active-root alias is admitted to the access registry.
pub fn validate_resource_owner_extents(
    platform: &mut impl AliasRegistryPlatform,
    stack_physical: u64,
    stack_pages: u64,
    local_physical: u64,
    local_pages: u64,
) -> u32 {
    if stack_physical == 0
        || local_physical == 0
        || stack_pages == 0
        || stack_pages > MAX_ALIAS_EXTENT_PAGES
        || local_pages == 0
        || local_pages > MAX_CPU_LOCAL_PAGES
        || stack_physical & (PAGE_SIZE - 1) != 0
        || local_physical & (PAGE_SIZE - 1) != 0
    {
        return STATUS_INVALID;
    }

    let Some(stack_bytes) = stack_pages.checked_mul(PAGE_SIZE) else {
        return STATUS_INVALID;
    };
    let Some(local_bytes) = local_pages.checked_mul(PAGE_SIZE) else {
        return STATUS_INVALID;
    };
    let Some(stack_end) = stack_physical.checked_add(stack_bytes) else {
        return STATUS_INVALID;
    };
    let Some(local_end) = local_physical.checked_add(local_bytes) else {
        return STATUS_INVALID;
    };
    if !ranges_disjoint(stack_physical, stack_bytes, local_physical, local_bytes) {
        return STATUS_INVALID;
    }

    if platform.owner_contains(stack_physical, stack_end, PAGE_OWNER_AP_STACK) != 0
        || platform.owner_contains(local_physical, local_end, PAGE_OWNER_AP_CPU_LOCAL) != 0
    {
        return STATUS_INVALID;
    }
    STATUS_OK
}

#[cfg(not(test))]
#[no_mangle]
pub unsafe extern "sysv64" fn ap_trampoline_resources_init_validate_resource_owners(
    frame: u64,
    record: u64,
    allocator: u64,
) -> u32 {
    if !valid_extent(frame, ALIAS_INIT_FRAME_SIZE, 16)
        || !valid_extent(record, ALIAS_RESOURCE_RECORD_SIZE, 16)
        || !valid_extent(allocator, ALIAS_PAGE_ALLOCATOR_INFO_SIZE, 8)
    {
        return STATUS_INVALID;
    }

    // SAFETY: both records have complete validated extents and contain only
    // fixed-offset pointers/counts for this synchronous owner-ledger check.
    let (stack_physical, local_physical, stack_pages, local_pages) = unsafe {
        (
            read_u64(record + registry_record::STACK_BASE),
            read_u64(record + registry_record::CPU_LOCAL_BASE),
            read_u64(frame + registry_frame::STACK_COUNT),
            read_u64(frame + registry_frame::LOCAL_COUNT),
        )
    };
    let mut platform = NativeAliasRegistryPlatform {
        access_info: 0,
        allocator,
    };
    validate_resource_owner_extents(
        &mut platform,
        stack_physical,
        stack_pages,
        local_physical,
        local_pages,
    )
}

pub trait AliasRegistryPlatform {
    /// Return 1 for success, 2 for capacity, and 0 for any other failure.
    fn register_verified(
        &mut self,
        virtual_base: u64,
        physical_base: u64,
        pages: u64,
        owner: u32,
    ) -> u32;
    fn zero_owned(&mut self, physical_base: u64, pages: u64, owner: u32) -> u32;
    fn owner_contains(&mut self, start: u64, end: u64, owner: u32) -> u32;
    fn set_debug_stage(&mut self, stage: u32);
    fn record_owner_check(&mut self, result: u32);
}

/// Publish both rows before zeroing either extent. All page-table, WB, owner,
/// overlap, registry-capacity and lock proofs must have succeeded beforehand.
///
/// Invalid geometry has no registry side effect. A registration failure retains
/// the old capacity-versus-zero error distinction; a zero failure is fatal.
pub fn publish_and_zero_aliases(
    platform: &mut impl AliasRegistryPlatform,
    stack_virtual: u64,
    stack_physical: u64,
    stack_pages: u64,
    local_virtual: u64,
    local_physical: u64,
    local_pages: u64,
) -> u32 {
    if stack_virtual == 0
        || stack_physical == 0
        || stack_pages == 0
        || stack_pages > MAX_ALIAS_EXTENT_PAGES
        || local_virtual == 0
        || local_physical == 0
        || local_pages == 0
        || local_pages > MAX_CPU_LOCAL_PAGES
        || stack_virtual & (PAGE_SIZE - 1) != 0
        || stack_physical & (PAGE_SIZE - 1) != 0
        || local_virtual & (PAGE_SIZE - 1) != 0
        || local_physical & (PAGE_SIZE - 1) != 0
    {
        return REGISTRY_PUBLISH_STATUS_INVALID;
    }

    let Some(stack_bytes) = stack_pages.checked_mul(PAGE_SIZE) else {
        return REGISTRY_PUBLISH_STATUS_INVALID;
    };
    let Some(local_bytes) = local_pages.checked_mul(PAGE_SIZE) else {
        return REGISTRY_PUBLISH_STATUS_INVALID;
    };
    let Some(local_end) = local_physical.checked_add(local_bytes) else {
        return REGISTRY_PUBLISH_STATUS_INVALID;
    };
    if stack_physical.checked_add(stack_bytes).is_none()
        || stack_virtual.checked_add(stack_bytes).is_none()
        || local_virtual.checked_add(local_bytes).is_none()
        || !ranges_disjoint(stack_virtual, stack_bytes, local_virtual, local_bytes)
        || !ranges_disjoint(stack_physical, stack_bytes, local_physical, local_bytes)
    {
        return REGISTRY_PUBLISH_STATUS_INVALID;
    }

    let stack_registration = platform.register_verified(
        stack_virtual,
        stack_physical,
        stack_pages,
        PAGE_OWNER_AP_STACK,
    );
    if stack_registration != 1 {
        return if stack_registration == 2 {
            REGISTRY_PUBLISH_STATUS_CAPACITY
        } else {
            REGISTRY_PUBLISH_STATUS_ZERO
        };
    }

    let local_registration = platform.register_verified(
        local_virtual,
        local_physical,
        local_pages,
        PAGE_OWNER_AP_CPU_LOCAL,
    );
    if local_registration != 1 {
        return if local_registration == 2 {
            REGISTRY_PUBLISH_STATUS_CAPACITY
        } else {
            REGISTRY_PUBLISH_STATUS_ZERO
        };
    }

    platform.set_debug_stage(100);
    if platform.zero_owned(stack_physical, stack_pages, PAGE_OWNER_AP_STACK) == 0 {
        return REGISTRY_PUBLISH_STATUS_ZERO;
    }

    platform.set_debug_stage(110);
    let owner_check = platform.owner_contains(
        local_physical,
        local_end,
        PAGE_OWNER_AP_CPU_LOCAL,
    );
    platform.record_owner_check(owner_check);
    if platform.zero_owned(local_physical, local_pages, PAGE_OWNER_AP_CPU_LOCAL) == 0 {
        return REGISTRY_PUBLISH_STATUS_ZERO;
    }

    platform.set_debug_stage(120);
    REGISTRY_PUBLISH_STATUS_OK
}

#[cfg(not(test))]
struct NativeAliasRegistryPlatform {
    access_info: u64,
    allocator: u64,
}

#[cfg(not(test))]
impl AliasRegistryPlatform for NativeAliasRegistryPlatform {
    fn register_verified(
        &mut self,
        virtual_base: u64,
        physical_base: u64,
        pages: u64,
        owner: u32,
    ) -> u32 {
        // SAFETY: the initializer completed page-table, cache, ownership,
        // overlap and capacity preflight while holding the global mutation lock.
        let result = unsafe {
            page_access_register_verified(
                self.access_info,
                self.allocator,
                virtual_base,
                physical_base,
                pages,
                owner,
            )
        };
        if result != 0 {
            1
        } else if unsafe { read_u32(self.access_info + 4) } == PAGE_ACCESS_ERROR_CAPACITY {
            2
        } else {
            0
        }
    }

    fn zero_owned(&mut self, physical_base: u64, pages: u64, owner: u32) -> u32 {
        // SAFETY: both exact registry rows were published only after full
        // active-root PTE and effective-WB validation of the corresponding pages.
        unsafe {
            page_access_zero_owned(
                self.access_info,
                self.allocator,
                physical_base,
                pages,
                owner,
            )
        }
    }

    fn owner_contains(&mut self, start: u64, end: u64, owner: u32) -> u32 {
        // SAFETY: allocator metadata and its owner ledger were validated and
        // remain stable while the initializer owns the global mutation lock.
        unsafe { page_access_owner_contains(self.allocator, start, end, owner) }
    }

    fn set_debug_stage(&mut self, stage: u32) {
        ap_trampoline_resources_init_debug_set_stage(stage);
    }

    fn record_owner_check(&mut self, result: u32) {
        // The diagnostic cell is NASM-owned; use a RIP-relative store so the
        // flat kernel image does not acquire a writable-data GOT relocation.
        unsafe {
            core::arch::asm!(
                "mov dword ptr [rip + {cell}], {value:e}",
                cell = sym ap_trampoline_resources_init_debug_owner_check,
                value = in(reg) result,
                options(nostack, preserves_flags),
            );
        }
    }
}

/// SysV64 entry for verified registry publication and AP resource zeroing.
///
/// # Safety
/// The caller owns the global paging/allocator mutation lock with interrupts
/// disabled. The frame, resource record, allocator, access registry and every
/// backing array remain resident and stable for this synchronous operation.
#[cfg(not(test))]
#[no_mangle]
pub unsafe extern "sysv64" fn ap_trampoline_resources_init_publish_zero_aliases(
    frame: u64,
    record: u64,
    allocator: u64,
) -> u32 {
    if !valid_extent(frame, ALIAS_INIT_FRAME_SIZE, 16)
        || !valid_extent(record, ALIAS_RESOURCE_RECORD_SIZE, 16)
        || !valid_extent(allocator, ALIAS_PAGE_ALLOCATOR_INFO_SIZE, 8)
    {
        return REGISTRY_PUBLISH_STATUS_INVALID;
    }

    // SAFETY: frame and resource-record extents are checked above.
    let (access_info, stack_virtual, local_virtual, stack_pages, local_pages,
         stack_physical, local_physical) = unsafe {
        (
            read_u64(frame + alias_frame::ACCESS_INFO),
            read_u64(frame + registry_frame::STACK_ALIAS),
            read_u64(frame + registry_frame::LOCAL_ALIAS),
            read_u64(frame + registry_frame::STACK_COUNT),
            read_u64(frame + registry_frame::LOCAL_COUNT),
            read_u64(record + registry_record::STACK_BASE),
            read_u64(record + registry_record::CPU_LOCAL_BASE),
        )
    };
    if !valid_extent(access_info, ALIAS_PAGE_ACCESS_INFO_SIZE, 8) {
        return REGISTRY_PUBLISH_STATUS_INVALID;
    }

    let mut platform = NativeAliasRegistryPlatform {
        access_info,
        allocator,
    };
    publish_and_zero_aliases(
        &mut platform,
        stack_virtual,
        stack_physical,
        stack_pages,
        local_virtual,
        local_physical,
        local_pages,
    )
}




const PAGE_ACCESS_ALLOCATOR_GENERATION: u64 = 24;

/// Reconcile the exact existing stack/local rows against registry generation
/// before calculating how many missing rows must fit in the access table.
fn registry_capacity_preflight(
    allocator_generation: u64,
    registry_generation: u64,
    mapping_count: u32,
    mapping_capacity: u32,
    stack_existing: u32,
    local_existing: u32,
) -> bool {
    if allocator_generation != registry_generation {
        registry_rows_fit(0, mapping_capacity, 0, 0)
    } else {
        registry_rows_fit(
            mapping_count,
            mapping_capacity,
            stack_existing,
            local_existing,
        )
    }
}

/// Perform the existing-row scan and capacity admission as one bounded Rust
/// operation. A stale allocator epoch rebuilds the registry from two fresh
/// rows; a current epoch reuses only exact rows found by the Rust scan.
///
/// # Safety
/// The initializer frame, access registry, resource record and allocator remain
/// stable while the BSP owns the global paging/allocator mutation lock.
#[cfg(not(test))]
#[no_mangle]
pub unsafe extern "sysv64" fn ap_trampoline_resources_init_validate_registry_capacity(
    frame: u64,
    record: u64,
    allocator: u64,
) -> u32 {
    if !valid_extent(frame, ALIAS_INIT_FRAME_SIZE, 16)
        || !valid_extent(record, ALIAS_RESOURCE_RECORD_SIZE, 16)
        || !valid_extent(allocator, ALIAS_PAGE_ALLOCATOR_INFO_SIZE, 8)
    {
        return 0;
    }

    // SAFETY: the access and allocator records are fully validated by the
    // preceding backing-array and allocator preflight gates.
    let (access_info, allocator_generation) = unsafe {
        (
            read_u64(frame + alias_frame::ACCESS_INFO),
            read_u64(allocator + PAGE_ALLOCATOR_INFO_GENERATION),
        )
    };
    if !valid_extent(access_info, ALIAS_PAGE_ACCESS_INFO_SIZE, 8) {
        return 0;
    }

    // SAFETY: fixed fields are inside the validated access-info record.
    let (registry_generation, mapping_count, mapping_capacity) = unsafe {
        (
            read_u64(access_info + PAGE_ACCESS_ALLOCATOR_GENERATION),
            read_u32(access_info + PAGE_ACCESS_INFO_MAPPING_COUNT),
            read_u32(access_info + PAGE_ACCESS_INFO_MAPPING_CAPACITY),
        )
    };

    // SAFETY: these four output fields are within the writable, validated
    // initializer frame and are only consumed under this same lock.
    unsafe {
        write_u32(frame + alias_frame::STACK_EXISTING, 0);
        write_u32(frame + alias_frame::LOCAL_EXISTING, 0);
    }

    if allocator_generation != registry_generation {
        return u32::from(registry_capacity_preflight(
            allocator_generation,
            registry_generation,
            mapping_count,
            mapping_capacity,
            0,
            0,
        ));
    }

    // Reset the bounded scanner cursor and capture the exact current-row count.
    unsafe {
        write_u32(frame + alias_frame::REGISTRY_COUNT, mapping_count);
        write_u64(frame + alias_frame::INDEX, 0);
    }
    ap_trampoline_resources_init_debug_set_stage(81);

    // SAFETY: the scanner validates each descriptor and row against the
    // stable resource record and previously checked access-array extent.
    if unsafe { ap_trampoline_resources_init_scan_registry_rows(frame, record) } == 0 {
        return 0;
    }

    // SAFETY: the scan populated these counters in the checked frame.
    let (stack_existing, local_existing) = unsafe {
        (
            read_u32(frame + alias_frame::STACK_EXISTING),
            read_u32(frame + alias_frame::LOCAL_EXISTING),
        )
    };
    let fits = registry_capacity_preflight(
        allocator_generation,
        registry_generation,
        mapping_count,
        mapping_capacity,
        stack_existing,
        local_existing,
    );
    if fits {
        ap_trampoline_resources_init_debug_set_stage(85);
    }
    u32::from(fits)
}



// AP resource initializer orchestration is Rust-owned. These operation codes
// let the same fail-closed sequence run against deterministic unit-test
// adapters while the native adapter calls the already-audited Rust helpers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(usize)]
enum InitializerOperation {
    CaptureInputBundle = 0,
    ValidateReadyState = 1,
    ValidateAllocatorContext = 2,
    DeriveResourceExtents = 3,
    ValidateSpaceContext = 4,
    ValidateCallerStack = 5,
    ValidateLock = 6,
    ValidateActiveRoot = 7,
    ValidateResourceOwners = 8,
    ValidateAllocatorArrays = 9,
    ValidateBackingArrays = 10,
    ValidateAliasPair = 11,
    VerifyStackAlias = 12,
    VerifyLocalAlias = 13,
    ValidateRegistryCapacity = 14,
    PublishZeroAliases = 15,
}

const AP_INIT_STATUS_OK: u32 = 0;
const AP_INIT_STATUS_INVALID: u32 = 1;
const AP_INIT_STATUS_STATE: u32 = 2;
const AP_INIT_STATUS_LOCK: u32 = 3;
const AP_INIT_STATUS_CAPACITY: u32 = 4;
const AP_INIT_STATUS_GENERATION: u32 = 7;
const AP_INIT_STATUS_ALIAS: u32 = 13;
const AP_INIT_STATUS_ZERO: u32 = 14;

#[repr(C, align(16))]
struct InitializerScratchFrame([u8; ALIAS_INIT_FRAME_SIZE as usize]);

trait InitializerPlatform {
    /// # Safety
    /// Each operation receives the same validated, stable records and the
    /// operation-specific arguments documented by its native adapter.
    unsafe fn invoke(&mut self, operation: InitializerOperation, args: [u64; 6]) -> u32;
    fn set_debug_stage(&mut self, stage: u32);
}

/// Run the AP initializer's ordered preflight, alias proof, registry
/// publication and zeroing sequence. No resource byte is written until both
/// complete active-root alias extents and registry capacity have passed.
///
/// # Safety
/// The caller serializes access with the BSP paging mutation lock and passes
/// resident, stable control records. The platform enforces each helper's own
/// pointer and backing-array contract before dereferencing them.
unsafe fn initialize_with_platform(
    platform: &mut impl InitializerPlatform,
    record: u64,
    request: u64,
    transaction: u64,
    context: u64,
    frame: u64,
) -> u32 {
    platform.set_debug_stage(0);
    if !valid_extent(frame, ALIAS_INIT_FRAME_SIZE, 16)
        || !valid_extent(record, INIT_BUNDLE_RESOURCE_RECORD_SIZE, 16)
        || !valid_extent(request, INIT_BUNDLE_REQUEST_SIZE, 16)
        || !valid_extent(transaction, INIT_BUNDLE_MAP_TRANSACTION_SIZE, 16)
        || !valid_extent(context, INIT_BUNDLE_CONTEXT_SIZE, 16)
    {
        platform.set_debug_stage(8);
        return AP_INIT_STATUS_INVALID;
    }

    // SAFETY: each helper validates its complete top-level records before
    // reading nested pointers; the scratch frame is local and 16-byte aligned.
    if unsafe {
        platform.invoke(
            InitializerOperation::CaptureInputBundle,
            [frame, record, request, transaction, context, 0],
        )
    } != STATUS_OK
    {
        return AP_INIT_STATUS_INVALID;
    }

    let ready_status = unsafe {
        platform.invoke(
            InitializerOperation::ValidateReadyState,
            [record, request, transaction, 0, 0, 0],
        )
    };
    if ready_status == READY_BUNDLE_STATUS_STATE {
        return AP_INIT_STATUS_STATE;
    }
    if ready_status == READY_BUNDLE_STATUS_GENERATION {
        return AP_INIT_STATUS_GENERATION;
    }
    if ready_status != READY_BUNDLE_STATUS_OK {
        return AP_INIT_STATUS_INVALID;
    }
    platform.set_debug_stage(20);

    let allocator_status = unsafe {
        platform.invoke(
            InitializerOperation::ValidateAllocatorContext,
            [frame, record, request, transaction, context, 0],
        )
    };
    if allocator_status == ALLOCATOR_CONTEXT_STATUS_GENERATION {
        return AP_INIT_STATUS_GENERATION;
    }
    if allocator_status != ALLOCATOR_CONTEXT_STATUS_OK {
        return AP_INIT_STATUS_INVALID;
    }

    // SAFETY: the READY-state and allocator-context gates validated the full
    // record and allocator pointer before this fixed-offset read.
    let allocator = unsafe { read_u64(record + 24) };

    let Some(derived_output) = frame.checked_add(registry_frame::STACK_COUNT) else {
        platform.set_debug_stage(29);
        return AP_INIT_STATUS_INVALID;
    };
    platform.set_debug_stage(29);
    let derive_status = unsafe {
        platform.invoke(
            InitializerOperation::DeriveResourceExtents,
            [record, request, transaction, derived_output, 0, 0],
        )
    };
    if derive_status == STATUS_STATE {
        return AP_INIT_STATUS_STATE;
    }
    if derive_status != STATUS_OK {
        return AP_INIT_STATUS_INVALID;
    }

    // The local extent byte count is retained in the scratch-frame slot used
    // by Rust's pairwise alias/backing-storage preflight.
    let local_pages = unsafe { read_u64(frame + registry_frame::LOCAL_COUNT) };
    let Some(local_extent_bytes) = local_pages.checked_mul(PAGE_SIZE) else {
        return AP_INIT_STATUS_INVALID;
    };
    // SAFETY: frame is a complete writable 448-byte local scratch record.
    unsafe { write_u64(frame + 368, local_extent_bytes) };
    platform.set_debug_stage(30);

    let space_status = unsafe {
        platform.invoke(
            InitializerOperation::ValidateSpaceContext,
            [frame, record, request, transaction, context, 0],
        )
    };
    if space_status == SPACE_INIT_STATUS_STATE {
        return AP_INIT_STATUS_STATE;
    }
    if space_status != SPACE_INIT_STATUS_OK {
        return AP_INIT_STATUS_INVALID;
    }

    // SAFETY: the space-context helper populated ORIGINAL_ACTIVE only after
    // validating the complete active paging record and its containing space.
    let (caller_stack_base, caller_stack_bytes, original_active) = unsafe {
        (
            read_u64(frame + alias_frame::CALL_STACK_BASE),
            read_u64(frame + alias_frame::CALL_STACK_BYTES),
            read_u64(frame + alias_frame::ORIGINAL_ACTIVE),
        )
    };
    if !valid_extent(original_active, INIT_PAGING_INFO_SIZE, 8) {
        return AP_INIT_STATUS_INVALID;
    }
    // SAFETY: the active PagingInfo has a validated complete extent and stable
    // storage for the synchronous initializer operation.
    let active_info = unsafe { core::ptr::read_volatile(original_active as *const PagingInfo) };
    let stack_status = unsafe {
        platform.invoke(
            InitializerOperation::ValidateCallerStack,
            [
                caller_stack_base,
                caller_stack_bytes,
                frame,
                ALIAS_INIT_FRAME_SIZE + 56,
                u64::from(active_info.virtual_address_bits),
                0,
            ],
        )
    };
    if stack_status != STATUS_OK {
        return AP_INIT_STATUS_INVALID;
    }
    platform.set_debug_stage(40);

    if unsafe {
        platform.invoke(
            InitializerOperation::ValidateLock,
            [0, 0, 0, 0, 0, 0],
        )
    } != STATUS_OK
    {
        return AP_INIT_STATUS_LOCK;
    }

    let active_root_status = unsafe {
        platform.invoke(
            InitializerOperation::ValidateActiveRoot,
            [frame, context, 0, 0, 0, 0],
        )
    };
    if active_root_status == ACTIVE_ROOT_STATUS_GENERATION {
        return AP_INIT_STATUS_GENERATION;
    }
    if active_root_status == ACTIVE_ROOT_STATUS_STATE {
        return AP_INIT_STATUS_STATE;
    }
    if active_root_status == ACTIVE_ROOT_STATUS_INVALID {
        return AP_INIT_STATUS_INVALID;
    }
    if active_root_status != ACTIVE_ROOT_STATUS_OK {
        return AP_INIT_STATUS_ALIAS;
    }

    if unsafe {
        platform.invoke(
            InitializerOperation::ValidateResourceOwners,
            [frame, record, allocator, 0, 0, 0],
        )
    } != STATUS_OK
    {
        return AP_INIT_STATUS_INVALID;
    }
    platform.set_debug_stage(60);

    if unsafe {
        platform.invoke(
            InitializerOperation::ValidateAllocatorArrays,
            [frame, allocator, 0, 0, 0, 0],
        )
    } != STATUS_OK
    {
        return AP_INIT_STATUS_INVALID;
    }

    let backing_status = unsafe {
        platform.invoke(
            InitializerOperation::ValidateBackingArrays,
            [frame, record, request, transaction, context, allocator],
        )
    };
    if backing_status == 2 {
        return AP_INIT_STATUS_CAPACITY;
    }
    if backing_status != 1 {
        return AP_INIT_STATUS_INVALID;
    }
    platform.set_debug_stage(70);

    if unsafe {
        platform.invoke(
            InitializerOperation::ValidateAliasPair,
            [frame, record, request, transaction, context, allocator],
        )
    } == 0
    {
        return AP_INIT_STATUS_ALIAS;
    }

    // SAFETY: owner, alias interval, active-root metadata and backing arrays
    // have all passed preflight. Read the physical bases only after those gates.
    let (stack_physical, local_physical) = unsafe {
        (
            read_u64(record + registry_record::STACK_BASE),
            read_u64(record + registry_record::CPU_LOCAL_BASE),
        )
    };
    let (stack_alias, stack_pages, local_alias, local_pages) = unsafe {
        (
            read_u64(frame + registry_frame::STACK_ALIAS),
            read_u64(frame + registry_frame::STACK_COUNT),
            read_u64(frame + registry_frame::LOCAL_ALIAS),
            read_u64(frame + registry_frame::LOCAL_COUNT),
        )
    };

    if unsafe {
        platform.invoke(
            InitializerOperation::VerifyStackAlias,
            [context, stack_physical, stack_alias, stack_pages, 100, 0],
        )
    } != STATUS_OK
    {
        return AP_INIT_STATUS_ALIAS;
    }
    platform.set_debug_stage(180);

    if unsafe {
        platform.invoke(
            InitializerOperation::VerifyLocalAlias,
            [context, local_physical, local_alias, local_pages, 200, 0],
        )
    } != STATUS_OK
    {
        return AP_INIT_STATUS_ALIAS;
    }
    platform.set_debug_stage(280);
    platform.set_debug_stage(80);

    if unsafe {
        platform.invoke(
            InitializerOperation::ValidateRegistryCapacity,
            [frame, record, allocator, 0, 0, 0],
        )
    } == 0
    {
        return AP_INIT_STATUS_CAPACITY;
    }
    platform.set_debug_stage(90);

    match unsafe {
        platform.invoke(
            InitializerOperation::PublishZeroAliases,
            [frame, record, allocator, 0, 0, 0],
        )
    } {
        REGISTRY_PUBLISH_STATUS_OK => AP_INIT_STATUS_OK,
        REGISTRY_PUBLISH_STATUS_CAPACITY => AP_INIT_STATUS_CAPACITY,
        REGISTRY_PUBLISH_STATUS_INVALID => AP_INIT_STATUS_INVALID,
        _ => AP_INIT_STATUS_ZERO,
    }
}

#[cfg(not(test))]
struct NativeInitializerPlatform;

#[cfg(not(test))]
impl InitializerPlatform for NativeInitializerPlatform {
    unsafe fn invoke(&mut self, operation: InitializerOperation, args: [u64; 6]) -> u32 {
        match operation {
            InitializerOperation::CaptureInputBundle => unsafe {
                ap_trampoline_resources_init_capture_input_bundle(
                    args[0], args[1], args[2], args[3], args[4],
                )
            },
            InitializerOperation::ValidateReadyState => unsafe {
                ap_trampoline_resources_init_validate_ready_state(
                    args[0], args[1], args[2],
                )
            },
            InitializerOperation::ValidateAllocatorContext => unsafe {
                ap_trampoline_resources_init_validate_allocator_context(
                    args[0], args[1], args[2], args[3], args[4],
                )
            },
            InitializerOperation::DeriveResourceExtents => unsafe {
                ap_trampoline_resources_init_derive_resource_extents(
                    args[0], args[1], args[2], args[3],
                )
            },
            InitializerOperation::ValidateSpaceContext => unsafe {
                ap_trampoline_resources_init_validate_space_context(
                    args[0], args[1], args[2], args[3], args[4],
                )
            },
            InitializerOperation::ValidateCallerStack => {
                ap_trampoline_resources_init_validate_caller_stack(
                    args[0], args[1], args[2], args[3], args[4] as u32,
                )
            }
            InitializerOperation::ValidateLock => {
                ap_trampoline_resources_init_validate_lock()
            }
            InitializerOperation::ValidateActiveRoot => unsafe {
                ap_trampoline_resources_init_validate_active_root(args[0], args[1])
            },
            InitializerOperation::ValidateResourceOwners => unsafe {
                ap_trampoline_resources_init_validate_resource_owners(
                    args[0], args[1], args[2],
                )
            },
            InitializerOperation::ValidateAllocatorArrays => unsafe {
                ap_trampoline_resources_init_validate_allocator_arrays(args[0], args[1])
            },
            InitializerOperation::ValidateBackingArrays => unsafe {
                ap_trampoline_resources_init_validate_backing_arrays(
                    args[0], args[1], args[2], args[3], args[4], args[5],
                )
            },
            InitializerOperation::ValidateAliasPair => unsafe {
                ap_trampoline_resources_init_validate_alias_pair(
                    args[0], args[1], args[2], args[3], args[4], args[5],
                )
            },
            InitializerOperation::VerifyStackAlias
            | InitializerOperation::VerifyLocalAlias => unsafe {
                ap_trampoline_resources_init_verify_alias_extent(
                    args[0], args[1], args[2], args[3], args[4] as u32,
                )
            },
            InitializerOperation::ValidateRegistryCapacity => unsafe {
                ap_trampoline_resources_init_validate_registry_capacity(
                    args[0], args[1], args[2],
                )
            },
            InitializerOperation::PublishZeroAliases => unsafe {
                ap_trampoline_resources_init_publish_zero_aliases(
                    args[0], args[1], args[2],
                )
            },
        }
    }

    fn set_debug_stage(&mut self, stage: u32) {
        ap_trampoline_resources_init_debug_set_stage(stage);
    }
}

/// Native SysV64 entry for the complete BSP AP-resource initialization flow.
#[cfg(not(test))]
#[no_mangle]
pub unsafe extern "sysv64" fn ap_trampoline_resources_initialize(
    record: u64,
    request: u64,
    transaction: u64,
    context: u64,
) -> u32 {
    let mut scratch = InitializerScratchFrame([0; ALIAS_INIT_FRAME_SIZE as usize]);
    let frame = scratch.0.as_mut_ptr() as u64;
    let mut platform = NativeInitializerPlatform;
    // SAFETY: the caller owns the BSP mutation lock and provides the control
    // pointers; the staged Rust helpers validate each complete record first.
    unsafe {
        initialize_with_platform(
            &mut platform,
            record,
            request,
            transaction,
            context,
            frame,
        )
    }
}

#[cfg(test)]
mod initializer_orchestration_tests {
    use super::*;

    #[repr(align(16))]
    struct AlignedWords<const N: usize>([u64; N]);

    struct TestMemory {
        frame: InitializerScratchFrame,
        record: AlignedWords<12>,
        request: AlignedWords<16>,
        transaction: AlignedWords<17>,
        context: AlignedWords<11>,
        allocator: AlignedWords<9>,
        active: PagingInfo,
    }

    impl TestMemory {
        fn new() -> Self {
            let mut active = PagingInfo::default();
            active.virtual_address_bits = 48;
            Self {
                frame: InitializerScratchFrame([0; ALIAS_INIT_FRAME_SIZE as usize]),
                record: AlignedWords([0; 12]),
                request: AlignedWords([0; 16]),
                transaction: AlignedWords([0; 17]),
                context: AlignedWords([0; 11]),
                allocator: AlignedWords([0; 9]),
                active,
            }
        }

        fn run(&mut self, platform: &mut FakeInitializerPlatform) -> u32 {
            self.record.0[3] = self.allocator.0.as_mut_ptr() as u64;
            self.record.0[5] = 0x20_0000;
            self.record.0[7] = 0x30_0000;
            self.context.0[0] = &self.active as *const PagingInfo as u64;
            self.context.0[6] = 0xffff_8000_0020_0000;
            self.context.0[7] = 0xffff_8000_0030_0000;
            self.context.0[9] = 0xffff_9000_0000_0000;
            self.context.0[10] = 4 * PAGE_SIZE;
            // SAFETY: all five records are live aligned objects of the exact
            // sizes checked by initialize_with_platform.
            unsafe {
                initialize_with_platform(
                    platform,
                    self.record.0.as_mut_ptr() as u64,
                    self.request.0.as_mut_ptr() as u64,
                    self.transaction.0.as_mut_ptr() as u64,
                    self.context.0.as_mut_ptr() as u64,
                    self.frame.0.as_mut_ptr() as u64,
                )
            }
        }
    }

    struct FakeInitializerPlatform {
        outcomes: [u32; 16],
        calls: [u32; 32],
        call_count: usize,
        stages: [u32; 32],
        stage_count: usize,
    }

    impl FakeInitializerPlatform {
        fn new() -> Self {
            let mut outcomes = [0; 16];
            outcomes[InitializerOperation::ValidateBackingArrays as usize] = 1;
            outcomes[InitializerOperation::ValidateAliasPair as usize] = 1;
            outcomes[InitializerOperation::ValidateRegistryCapacity as usize] = 1;
            Self {
                outcomes,
                calls: [u32::MAX; 32],
                call_count: 0,
                stages: [u32::MAX; 32],
                stage_count: 0,
            }
        }
    }

    impl InitializerPlatform for FakeInitializerPlatform {
        unsafe fn invoke(
            &mut self,
            operation: InitializerOperation,
            args: [u64; 6],
        ) -> u32 {
            if self.call_count < self.calls.len() {
                self.calls[self.call_count] = operation as u32;
                self.call_count += 1;
            }

            match operation {
                InitializerOperation::CaptureInputBundle => {
                    let frame = args[0];
                    let context = args[4];
                    // SAFETY: TestMemory supplies exact aligned frame/context objects.
                    unsafe {
                        write_u64(frame + alias_frame::ACTIVE_INFO, read_u64(context));
                        write_u64(frame + registry_frame::STACK_ALIAS, read_u64(context + 48));
                        write_u64(frame + registry_frame::LOCAL_ALIAS, read_u64(context + 56));
                        write_u64(frame + alias_frame::CALL_STACK_BASE, read_u64(context + 72));
                        write_u64(frame + alias_frame::CALL_STACK_BYTES, read_u64(context + 80));
                    }
                }
                InitializerOperation::DeriveResourceExtents => {
                    // SAFETY: the output pointer is the stack/local count pair
                    // inside TestMemory's complete scratch frame.
                    unsafe {
                        write_u64(args[3], 1);
                        write_u64(args[3] + 8, 2);
                    }
                }
                InitializerOperation::ValidateSpaceContext => {
                    // SAFETY: ValidateSpaceContext owns this checked frame slot.
                    unsafe {
                        write_u64(
                            args[0] + alias_frame::ORIGINAL_ACTIVE,
                            read_u64(args[4]),
                        );
                    }
                }
                _ => {}
            }

            self.outcomes[operation as usize]
        }

        fn set_debug_stage(&mut self, stage: u32) {
            if self.stage_count < self.stages.len() {
                self.stages[self.stage_count] = stage;
                self.stage_count += 1;
            }
        }
    }

    #[test]
    fn initializer_orchestration_runs_all_preflights_before_publication() {
        let mut memory = TestMemory::new();
        let mut platform = FakeInitializerPlatform::new();
        assert_eq!(memory.run(&mut platform), AP_INIT_STATUS_OK);
        let expected = [
            InitializerOperation::CaptureInputBundle as u32,
            InitializerOperation::ValidateReadyState as u32,
            InitializerOperation::ValidateAllocatorContext as u32,
            InitializerOperation::DeriveResourceExtents as u32,
            InitializerOperation::ValidateSpaceContext as u32,
            InitializerOperation::ValidateCallerStack as u32,
            InitializerOperation::ValidateLock as u32,
            InitializerOperation::ValidateActiveRoot as u32,
            InitializerOperation::ValidateResourceOwners as u32,
            InitializerOperation::ValidateAllocatorArrays as u32,
            InitializerOperation::ValidateBackingArrays as u32,
            InitializerOperation::ValidateAliasPair as u32,
            InitializerOperation::VerifyStackAlias as u32,
            InitializerOperation::VerifyLocalAlias as u32,
            InitializerOperation::ValidateRegistryCapacity as u32,
            InitializerOperation::PublishZeroAliases as u32,
        ];
        assert_eq!(platform.call_count, expected.len());
        assert_eq!(&platform.calls[..platform.call_count], &expected);
        assert!(platform.stages[..platform.stage_count].contains(&180));
        assert!(platform.stages[..platform.stage_count].contains(&280));
        assert!(platform.stages[..platform.stage_count].contains(&90));
    }

    #[test]
    fn initializer_orchestration_stops_on_ready_state_failure() {
        let mut memory = TestMemory::new();
        let mut platform = FakeInitializerPlatform::new();
        platform.outcomes[InitializerOperation::ValidateReadyState as usize] =
            READY_BUNDLE_STATUS_STATE;
        assert_eq!(memory.run(&mut platform), AP_INIT_STATUS_STATE);
        assert_eq!(platform.call_count, 2);
        assert_eq!(
            &platform.calls[..platform.call_count],
            &[
                InitializerOperation::CaptureInputBundle as u32,
                InitializerOperation::ValidateReadyState as u32,
            ],
        );
    }

    #[test]
    fn initializer_orchestration_checks_both_aliases_before_registry_mutation() {
        let mut memory = TestMemory::new();
        let mut platform = FakeInitializerPlatform::new();
        platform.outcomes[InitializerOperation::VerifyLocalAlias as usize] = STATUS_STATE;
        assert_eq!(memory.run(&mut platform), AP_INIT_STATUS_ALIAS);
        assert_eq!(platform.call_count, 14);
        assert_eq!(
            platform.calls[platform.call_count - 1],
            InitializerOperation::VerifyLocalAlias as u32,
        );
        assert!(!platform.calls[..platform.call_count]
            .contains(&(InitializerOperation::PublishZeroAliases as u32)));
    }

    #[test]
    fn initializer_orchestration_maps_publication_capacity_failures() {
        let mut memory = TestMemory::new();
        let mut platform = FakeInitializerPlatform::new();
        platform.outcomes[InitializerOperation::PublishZeroAliases as usize] =
            REGISTRY_PUBLISH_STATUS_CAPACITY;
        assert_eq!(memory.run(&mut platform), AP_INIT_STATUS_CAPACITY);
        assert_eq!(
            platform.calls[platform.call_count - 1],
            InitializerOperation::PublishZeroAliases as u32,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn active_root_validation_fixture() -> ActiveRootSnapshotValidation {
        let active = PagingInfo {
            flags: PAGING_FLAG_VALID | PAGING_FLAG_NXE | PAGING_FLAG_WRITE_PROTECT,
            cr3_raw: 0x1003,
            root_physical: 0x1000,
            physical_address_bits: 52,
            virtual_address_bits: 48,
            level_count: 4,
            ..PagingInfo::default()
        };
        let target = PagingInfo {
            flags: PAGING_FLAG_VALID,
            root_physical: 0x2000,
            physical_address_bits: 52,
            virtual_address_bits: 48,
            level_count: 4,
            ..PagingInfo::default()
        };
        ActiveRootSnapshotValidation {
            active,
            original_active: active,
            target,
            space: PagingSpaceInfo {
                flags: PAGING_SPACE_FLAG_VALID,
                root_physical: target.root_physical,
                ..PagingSpaceInfo::default()
            },
            space_context: PagingSpaceContext {
                target_paging_info: 0x5000,
                active_paging_info: 0x6000,
                table_resolver: 0x7000,
                resolver_cookie: 0x8000,
                flags: PAGING_SPACE_CONTEXT_VALID,
                ..PagingSpaceContext::default()
            },
            active_info_address: 0x9000,
            original_active_address: 0x6000,
            target_info_address: 0x5000,
            resolver: 0x7000,
            resolver_cookie: 0x8000,
            cache_physical_address_bits: 52,
            access_virtual_address_bits: 48,
        }
    }

    #[test]
    fn initializer_lock_gate_requires_disabled_interrupts_owned_lock_and_clear_reclamation() {
        assert!(initializer_lock_gate_is_valid(0, 1, 1));
        assert!(initializer_lock_gate_is_valid(0x002, 7, 3));

        assert!(!initializer_lock_gate_is_valid(RFLAGS_INTERRUPT_ENABLE, 1, 1));
        assert!(!initializer_lock_gate_is_valid(0, 0, 1));
        assert!(!initializer_lock_gate_is_valid(0, 1, 0));
        assert!(!initializer_lock_gate_is_valid(RFLAGS_INTERRUPT_ENABLE, 0, 0));
    }

    #[test]
    fn active_root_snapshot_accepts_matching_48_and_57_bit_contexts() {
        let mut input = active_root_validation_fixture();
        assert_eq!(
            validate_active_root_snapshot(&input),
            ACTIVE_ROOT_STATUS_OK
        );
        input.active.virtual_address_bits = 57;
        input.active.level_count = 5;
        input.target.virtual_address_bits = 57;
        input.target.level_count = 5;
        input.space_context.table_owner_cookie = 0x99;
        input.access_virtual_address_bits = 57;
        assert_eq!(
            validate_active_root_snapshot(&input),
            ACTIVE_ROOT_STATUS_OK
        );
    }

    #[test]
    fn active_root_snapshot_rejects_root_or_cr3_generation_changes() {
        let mut changed_root = active_root_validation_fixture();
        changed_root.active.root_physical = 0x3000;
        assert_eq!(
            validate_active_root_snapshot(&changed_root),
            ACTIVE_ROOT_STATUS_GENERATION
        );

        let mut changed_cr3 = active_root_validation_fixture();
        changed_cr3.active.cr3_raw = 0x1007;
        assert_eq!(
            validate_active_root_snapshot(&changed_cr3),
            ACTIVE_ROOT_STATUS_GENERATION
        );
    }

    #[test]
    fn active_root_snapshot_rejects_active_target_and_terminal_space_states() {
        let mut same_root = active_root_validation_fixture();
        same_root.target.root_physical = same_root.active.root_physical;
        same_root.space.root_physical = same_root.target.root_physical;
        assert_eq!(
            validate_active_root_snapshot(&same_root),
            ACTIVE_ROOT_STATUS_STATE
        );

        for flags in [
            PAGING_SPACE_FLAG_SEALED,
            PAGING_SPACE_FLAG_EVER_ACTIVATED,
            PAGING_SPACE_FLAG_RETIRING,
            PAGING_SPACE_FLAG_DESTROYED,
        ] {
            let mut invalid_space = active_root_validation_fixture();
            invalid_space.space.flags |= flags;
            assert_eq!(
                validate_active_root_snapshot(&invalid_space),
                ACTIVE_ROOT_STATUS_STATE
            );
        }
    }

    #[test]
    fn active_root_snapshot_rejects_unsupported_or_mismatched_paging_capabilities() {
        let mut invalid_width = active_root_validation_fixture();
        invalid_width.active.virtual_address_bits = 56;
        assert_eq!(
            validate_active_root_snapshot(&invalid_width),
            ACTIVE_ROOT_STATUS_ALIAS
        );

        for missing in [PAGING_FLAG_VALID, PAGING_FLAG_NXE, PAGING_FLAG_WRITE_PROTECT] {
            let mut invalid_flags = active_root_validation_fixture();
            invalid_flags.active.flags &= !missing;
            assert_eq!(
                validate_active_root_snapshot(&invalid_flags),
                ACTIVE_ROOT_STATUS_ALIAS
            );
        }

        let mut wrong_cache_width = active_root_validation_fixture();
        wrong_cache_width.cache_physical_address_bits = 48;
        assert_eq!(
            validate_active_root_snapshot(&wrong_cache_width),
            ACTIVE_ROOT_STATUS_ALIAS
        );

        let mut wrong_access_width = active_root_validation_fixture();
        wrong_access_width.access_virtual_address_bits = 57;
        assert_eq!(
            validate_active_root_snapshot(&wrong_access_width),
            ACTIVE_ROOT_STATUS_ALIAS
        );
    }

    #[test]
    fn active_root_snapshot_rejects_wrong_space_binding_and_resolver_identity() {
        let mut wrong_active_pointer = active_root_validation_fixture();
        wrong_active_pointer.space_context.active_paging_info = 0xA000;
        assert_eq!(
            validate_active_root_snapshot(&wrong_active_pointer),
            ACTIVE_ROOT_STATUS_INVALID
        );

        let mut wrong_target_pointer = active_root_validation_fixture();
        wrong_target_pointer.space_context.target_paging_info = 0xA000;
        assert_eq!(
            validate_active_root_snapshot(&wrong_target_pointer),
            ACTIVE_ROOT_STATUS_INVALID
        );

        let mut wrong_resolver = active_root_validation_fixture();
        wrong_resolver.space_context.table_resolver = 0xA001;
        assert_eq!(
            validate_active_root_snapshot(&wrong_resolver),
            ACTIVE_ROOT_STATUS_INVALID
        );

        let mut wrong_cookie = active_root_validation_fixture();
        wrong_cookie.space_context.resolver_cookie = 0xA002;
        assert_eq!(
            validate_active_root_snapshot(&wrong_cookie),
            ACTIVE_ROOT_STATUS_INVALID
        );
    }

    struct FakeAliasRegistryPlatform {
        registrations: [u32; 2],
        zero_results: [u32; 2],
        register_count: usize,
        zero_count: usize,
        owner_count: usize,
        owner_result: u32,
        recorded_owner_result: u32,
        stages: [u32; 4],
        stage_count: usize,
        registered_rows: [(u64, u64, u64, u32); 2],
        zeroed_rows: [(u64, u64, u32); 2],
    }

    impl FakeAliasRegistryPlatform {
        fn new() -> Self {
            Self {
                registrations: [1, 1],
                zero_results: [1, 1],
                register_count: 0,
                zero_count: 0,
                owner_count: 0,
                owner_result: 0,
                recorded_owner_result: u32::MAX,
                stages: [0; 4],
                stage_count: 0,
                registered_rows: [(0, 0, 0, 0); 2],
                zeroed_rows: [(0, 0, 0); 2],
            }
        }
    }

    impl AliasRegistryPlatform for FakeAliasRegistryPlatform {
        fn register_verified(
            &mut self,
            virtual_base: u64,
            physical_base: u64,
            pages: u64,
            owner: u32,
        ) -> u32 {
            let index = self.register_count;
            self.register_count += 1;
            if let Some(row) = self.registered_rows.get_mut(index) {
                *row = (virtual_base, physical_base, pages, owner);
            }
            self.registrations.get(index).copied().unwrap_or(0)
        }

        fn zero_owned(&mut self, physical_base: u64, pages: u64, owner: u32) -> u32 {
            let index = self.zero_count;
            self.zero_count += 1;
            if let Some(row) = self.zeroed_rows.get_mut(index) {
                *row = (physical_base, pages, owner);
            }
            self.zero_results.get(index).copied().unwrap_or(0)
        }

        fn owner_contains(&mut self, _start: u64, _end: u64, _owner: u32) -> u32 {
            self.owner_count += 1;
            self.owner_result
        }

        fn set_debug_stage(&mut self, stage: u32) {
            if let Some(slot) = self.stages.get_mut(self.stage_count) {
                *slot = stage;
                self.stage_count += 1;
            }
        }

        fn record_owner_check(&mut self, result: u32) {
            self.recorded_owner_result = result;
        }
    }

    const STACK_ALIAS: u64 = 0xFFFF_8000_0000_0000;
    const LOCAL_ALIAS: u64 = 0xFFFF_8000_0000_4000;
    const STACK_PHYSICAL: u64 = 0x8000;
    const LOCAL_PHYSICAL: u64 = 0xC000;

    struct FakeResourceOwnerPlatform {
        results: [u32; 2],
        calls: [(u64, u64, u32); 2],
        count: usize,
    }

    impl AliasRegistryPlatform for FakeResourceOwnerPlatform {
        fn register_verified(&mut self, _v: u64, _p: u64, _n: u64, _o: u32) -> u32 {
            0
        }

        fn zero_owned(&mut self, _p: u64, _n: u64, _o: u32) -> u32 {
            0
        }

        fn owner_contains(&mut self, start: u64, end: u64, owner: u32) -> u32 {
            let index = self.count;
            self.count += 1;
            if let Some(call) = self.calls.get_mut(index) {
                *call = (start, end, owner);
            }
            self.results.get(index).copied().unwrap_or(1)
        }

        fn set_debug_stage(&mut self, _stage: u32) {}

        fn record_owner_check(&mut self, _result: u32) {}
    }

    #[test]
    fn resource_owner_validation_checks_both_exclusive_physical_extents() {
        let mut platform = FakeResourceOwnerPlatform {
            results: [0, 0],
            calls: [(0, 0, 0); 2],
            count: 0,
        };
        assert_eq!(
            validate_resource_owner_extents(
                &mut platform,
                0x8000,
                2,
                0xC000,
                1,
            ),
            STATUS_OK
        );
        assert_eq!(platform.count, 2);
        assert_eq!(platform.calls[0], (0x8000, 0xA000, PAGE_OWNER_AP_STACK));
        assert_eq!(platform.calls[1], (0xC000, 0xD000, PAGE_OWNER_AP_CPU_LOCAL));
    }

    #[test]
    fn resource_owner_validation_rejects_mismatched_owner_ranges_and_bad_geometry() {
        let mut wrong_stack = FakeResourceOwnerPlatform {
            results: [8, 0],
            calls: [(0, 0, 0); 2],
            count: 0,
        };
        assert_eq!(
            validate_resource_owner_extents(&mut wrong_stack, 0x8000, 2, 0xC000, 1),
            STATUS_INVALID
        );
        assert_eq!(wrong_stack.count, 1);

        let mut wrong_local = FakeResourceOwnerPlatform {
            results: [0, 9],
            calls: [(0, 0, 0); 2],
            count: 0,
        };
        assert_eq!(
            validate_resource_owner_extents(&mut wrong_local, 0x8000, 2, 0xC000, 1),
            STATUS_INVALID
        );
        assert_eq!(wrong_local.count, 2);

        for (stack, stack_pages, local, local_pages) in [
            (0, 2, 0xC000, 1),
            (0x8000, 0, 0xC000, 1),
            (0x8001, 2, 0xC000, 1),
            (0x8000, 2, 0x9000, 1),
            (u64::MAX - PAGE_SIZE + 1, 2, 0xC000, 1),
            (0x8000, 2, 0xC000, MAX_CPU_LOCAL_PAGES + 1),
        ] {
            let mut platform = FakeResourceOwnerPlatform {
                results: [0, 0],
                calls: [(0, 0, 0); 2],
                count: 0,
            };
            assert_eq!(
                validate_resource_owner_extents(&mut platform, stack, stack_pages, local, local_pages),
                STATUS_INVALID
            );
            assert_eq!(platform.count, 0);
        }
    }

    #[test]
    fn registry_publication_and_zeroing_register_both_extents_before_mutation() {
        let mut platform = FakeAliasRegistryPlatform::new();
        platform.owner_result = 7;
        assert_eq!(
            publish_and_zero_aliases(
                &mut platform,
                STACK_ALIAS,
                STACK_PHYSICAL,
                2,
                LOCAL_ALIAS,
                LOCAL_PHYSICAL,
                1,
            ),
            REGISTRY_PUBLISH_STATUS_OK
        );
        assert_eq!(platform.register_count, 2);
        assert_eq!(platform.registered_rows[0], (STACK_ALIAS, STACK_PHYSICAL, 2, PAGE_OWNER_AP_STACK));
        assert_eq!(platform.registered_rows[1], (LOCAL_ALIAS, LOCAL_PHYSICAL, 1, PAGE_OWNER_AP_CPU_LOCAL));
        assert_eq!(platform.zero_count, 2);
        assert_eq!(platform.zeroed_rows[0], (STACK_PHYSICAL, 2, PAGE_OWNER_AP_STACK));
        assert_eq!(platform.zeroed_rows[1], (LOCAL_PHYSICAL, 1, PAGE_OWNER_AP_CPU_LOCAL));
        assert_eq!(platform.owner_count, 1);
        assert_eq!(platform.recorded_owner_result, 7);
        assert_eq!(&platform.stages[..platform.stage_count], &[100, 110, 120]);
    }

    #[test]
    fn registry_publication_preserves_capacity_and_partial_registration_failures() {
        let mut stack_failure = FakeAliasRegistryPlatform::new();
        stack_failure.registrations[0] = 0;
        assert_eq!(
            publish_and_zero_aliases(
                &mut stack_failure,
                STACK_ALIAS,
                STACK_PHYSICAL,
                2,
                LOCAL_ALIAS,
                LOCAL_PHYSICAL,
                1,
            ),
            REGISTRY_PUBLISH_STATUS_ZERO
        );
        assert_eq!(stack_failure.register_count, 1);
        assert_eq!(stack_failure.zero_count, 0);

        let mut capacity_failure = FakeAliasRegistryPlatform::new();
        capacity_failure.registrations[1] = 2;
        assert_eq!(
            publish_and_zero_aliases(
                &mut capacity_failure,
                STACK_ALIAS,
                STACK_PHYSICAL,
                2,
                LOCAL_ALIAS,
                LOCAL_PHYSICAL,
                1,
            ),
            REGISTRY_PUBLISH_STATUS_CAPACITY
        );
        assert_eq!(capacity_failure.register_count, 2);
        assert_eq!(capacity_failure.zero_count, 0);
    }

    #[test]
    fn registry_zeroing_stops_after_stack_or_cpu_local_failure() {
        let mut stack_zero_failure = FakeAliasRegistryPlatform::new();
        stack_zero_failure.zero_results[0] = 0;
        assert_eq!(
            publish_and_zero_aliases(
                &mut stack_zero_failure,
                STACK_ALIAS,
                STACK_PHYSICAL,
                2,
                LOCAL_ALIAS,
                LOCAL_PHYSICAL,
                1,
            ),
            REGISTRY_PUBLISH_STATUS_ZERO
        );
        assert_eq!(stack_zero_failure.register_count, 2);
        assert_eq!(stack_zero_failure.zero_count, 1);
        assert_eq!(stack_zero_failure.owner_count, 0);

        let mut local_zero_failure = FakeAliasRegistryPlatform::new();
        local_zero_failure.zero_results[1] = 0;
        assert_eq!(
            publish_and_zero_aliases(
                &mut local_zero_failure,
                STACK_ALIAS,
                STACK_PHYSICAL,
                2,
                LOCAL_ALIAS,
                LOCAL_PHYSICAL,
                1,
            ),
            REGISTRY_PUBLISH_STATUS_ZERO
        );
        assert_eq!(local_zero_failure.zero_count, 2);
        assert_eq!(local_zero_failure.owner_count, 1);
        assert_eq!(local_zero_failure.recorded_owner_result, 0);
    }

    #[test]
    fn registry_publication_rejects_overflowing_and_overlapping_extents_before_calls() {
        for (stack_virtual, stack_physical, stack_pages, local_virtual, local_physical, local_pages) in [
            (STACK_ALIAS, STACK_PHYSICAL, 0, LOCAL_ALIAS, LOCAL_PHYSICAL, 1),
            (STACK_ALIAS, STACK_PHYSICAL, 2, STACK_ALIAS + PAGE_SIZE, LOCAL_PHYSICAL, 1),
            (STACK_ALIAS, u64::MAX - PAGE_SIZE + 1, 2, LOCAL_ALIAS, LOCAL_PHYSICAL, 1),
            (STACK_ALIAS, STACK_PHYSICAL, 2, LOCAL_ALIAS, STACK_PHYSICAL + PAGE_SIZE, 1),
            (STACK_ALIAS, STACK_PHYSICAL, MAX_ALIAS_EXTENT_PAGES + 1, LOCAL_ALIAS, LOCAL_PHYSICAL, 1),
            (STACK_ALIAS, STACK_PHYSICAL, 2, LOCAL_ALIAS, LOCAL_PHYSICAL, MAX_CPU_LOCAL_PAGES + 1),
        ] {
            let mut platform = FakeAliasRegistryPlatform::new();
            assert_eq!(
                publish_and_zero_aliases(
                    &mut platform,
                    stack_virtual,
                    stack_physical,
                    stack_pages,
                    local_virtual,
                    local_physical,
                    local_pages,
                ),
                REGISTRY_PUBLISH_STATUS_INVALID
            );
            assert_eq!(platform.register_count, 0);
            assert_eq!(platform.zero_count, 0);
            assert_eq!(platform.owner_count, 0);
        }
    }

    fn ready_resource_state_fixture() -> ReadyResourceStateSnapshot {
        ReadyResourceStateSnapshot {
            record_address: 0x1000,
            resource_state: RESOURCE_STATE_READY,
            resource_flags: RESOURCE_FLAG_VALID,
            resource_last_error: 0,
            resource_rollback_error: 0,
            resource_reserved: 0,
            resource_generation: 7,
            request_generation: 7,
            transaction_state: MAP_TRANSACTION_STATE_LEDGERED,
            transaction_flags: MAP_TRANSACTION_FLAG_VALID,
            transaction_last_error: 0,
            transaction_rollback_error: 0,
            transaction_record: 0x1000,
            pending_virtual: 0,
            pending_physical: 0,
            transaction_generation: 7,
            pending_kind: MAP_TRANSACTION_PENDING_NONE,
            transaction_reserved: 0,
        }
    }

    #[test]
    fn allocator_snapshot_accepts_current_and_later_epochs_with_valid_flags() {
        assert_eq!(
            validate_allocator_snapshot(PAGE_ALLOCATOR_FLAG_VALID, 7, 7),
            ALLOCATOR_CONTEXT_STATUS_OK
        );
        assert_eq!(
            validate_allocator_snapshot(PAGE_ALLOCATOR_FLAG_VALID, 9, 7),
            ALLOCATOR_CONTEXT_STATUS_OK
        );
    }

    #[test]
    fn allocator_snapshot_rejects_bad_flags_zero_generation_and_epoch_regression() {
        assert_eq!(
            validate_allocator_snapshot(0, 7, 7),
            ALLOCATOR_CONTEXT_STATUS_INVALID
        );
        assert_eq!(
            validate_allocator_snapshot(PAGE_ALLOCATOR_FLAG_VALID, 0, 0),
            ALLOCATOR_CONTEXT_STATUS_GENERATION
        );
        assert_eq!(
            validate_allocator_snapshot(PAGE_ALLOCATOR_FLAG_VALID, 6, 7),
            ALLOCATOR_CONTEXT_STATUS_GENERATION
        );
    }

    fn valid_input_bundle_fixture() -> InitInputBundle {
        InitInputBundle {
            record: 0x1000,
            request: 0x2000,
            transaction: 0x3000,
            context: 0x4000,
            frame_address: 0xFFFF_9000_0000_2000,
            context_flags: INIT_BUNDLE_CONTEXT_VALID,
            context_reserved: 0,
            active_info: 0x5000,
            cpu_info: 0x6000,
            resolver: 0x7000,
            resolver_cookie: 0xA000,
            cache_info: 0x8000,
            access_info: 0x9000,
            stack_alias: 0xFFFF_8000_0000_0000,
            local_alias: 0xFFFF_8000_0000_4000,
            caller_stack_base: 0xFFFF_9000_0000_0000,
            caller_stack_bytes: 0x4000,
        }
    }

    #[test]
    fn input_bundle_requires_the_complete_initializer_frame_inside_the_caller_stack() {
        let mut below = valid_input_bundle_fixture();
        below.frame_address = below.caller_stack_base + PAGE_SIZE - 16;
        assert!(!init_input_bundle_is_valid(&below));

        let mut above = valid_input_bundle_fixture();
        above.frame_address = above.caller_stack_base + 0x4000 - ALIAS_INIT_FRAME_SIZE - 32;
        assert!(!init_input_bundle_is_valid(&above));

        let mut wrapping = valid_input_bundle_fixture();
        wrapping.frame_address = u64::MAX - 0x100;
        assert!(!init_input_bundle_is_valid(&wrapping));
    }

    #[test]
    fn canonical_address_policy_accepts_both_halves_of_48_and_57_bit_modes() {
        assert!(canonical_address_is_valid(0x0000_7FFF_FFFF_FFFF, 48));
        assert!(canonical_address_is_valid(0xFFFF_8000_0000_0000, 48));
        assert!(canonical_address_is_valid(0x00FF_FFFF_FFFF_FFFF, 57));
        assert!(canonical_address_is_valid(0xFF00_0000_0000_0000, 57));
        assert!(!canonical_address_is_valid(0x0000_8000_0000_0000, 48));
        assert!(!canonical_address_is_valid(0x0100_0000_0000_0000, 57));
        assert!(!canonical_address_is_valid(0x1000, 56));
    }

    #[test]
    fn caller_stack_range_must_be_canonical_nonwrapping_and_within_one_half() {
        assert!(caller_stack_range_is_canonical(0x0000_7FFF_FFFF_0000, 0x1000, 48));
        assert!(caller_stack_range_is_canonical(0xFFFF_8000_0000_1000, 0x2000, 48));
        assert!(caller_stack_range_is_canonical(0x00FF_FFFF_FFFF_0000, 0x1000, 57));
        assert!(caller_stack_range_is_canonical(0xFF00_0000_0000_1000, 0x2000, 57));
        assert!(!caller_stack_range_is_canonical(0x0000_7FFF_FFFF_F000, 0x2000, 48));
        assert!(!caller_stack_range_is_canonical(u64::MAX - 0xFFF, 0x2000, 48));
        assert!(!caller_stack_range_is_canonical(0x1000, 0, 48));
    }

    #[test]
    fn init_input_bundle_accepts_valid_disjoint_control_and_context_records() {
        assert!(init_input_bundle_is_valid(&valid_input_bundle_fixture()));
    }

    #[test]
    fn init_input_bundle_rejects_control_aliases_bad_context_and_pointer_geometry() {
        let mut overlap = valid_input_bundle_fixture();
        overlap.transaction = overlap.request + 64;
        assert!(!init_input_bundle_is_valid(&overlap));

        let mut invalid_context = valid_input_bundle_fixture();
        invalid_context.context_flags = 0;
        assert!(!init_input_bundle_is_valid(&invalid_context));

        let mut misaligned_paging = valid_input_bundle_fixture();
        misaligned_paging.active_info += 1;
        assert!(!init_input_bundle_is_valid(&misaligned_paging));

        let mut missing_cpu = valid_input_bundle_fixture();
        missing_cpu.cpu_info = 0;
        assert!(!init_input_bundle_is_valid(&missing_cpu));

        let mut missing_resolver = valid_input_bundle_fixture();
        missing_resolver.resolver = 0;
        assert!(!init_input_bundle_is_valid(&missing_resolver));

        let mut unaligned_alias = valid_input_bundle_fixture();
        unaligned_alias.local_alias += 1;
        assert!(!init_input_bundle_is_valid(&unaligned_alias));

        let mut too_small_stack = valid_input_bundle_fixture();
        too_small_stack.caller_stack_bytes = PAGE_SIZE;
        assert!(!init_input_bundle_is_valid(&too_small_stack));

        let mut unaligned_stack = valid_input_bundle_fixture();
        unaligned_stack.caller_stack_base += 8;
        assert!(!init_input_bundle_is_valid(&unaligned_stack));

        let mut wrapping_stack = valid_input_bundle_fixture();
        wrapping_stack.caller_stack_base = u64::MAX - 0xFFF;
        assert!(!init_input_bundle_is_valid(&wrapping_stack));

        let mut overlapping_context_stack = valid_input_bundle_fixture();
        overlapping_context_stack.caller_stack_base = overlapping_context_stack.context;
        assert!(!init_input_bundle_is_valid(&overlapping_context_stack));
    }

    #[test]
    fn ready_resource_state_accepts_only_a_clean_ledgered_generation() {
        assert_eq!(
            validate_ready_resource_state(&ready_resource_state_fixture()),
            READY_BUNDLE_STATUS_OK
        );
    }

    #[test]
    fn ready_resource_state_distinguishes_recoverable_state_from_bad_identity() {
        let mut not_ready = ready_resource_state_fixture();
        not_ready.resource_state = 3;
        assert_eq!(
            validate_ready_resource_state(&not_ready),
            READY_BUNDLE_STATUS_STATE
        );

        let mut transaction_pending = ready_resource_state_fixture();
        transaction_pending.pending_kind = 1;
        assert_eq!(
            validate_ready_resource_state(&transaction_pending),
            READY_BUNDLE_STATUS_STATE
        );

        let mut pending_virtual = ready_resource_state_fixture();
        pending_virtual.pending_virtual = 0xFFFF_8000_0000_1000;
        assert_eq!(
            validate_ready_resource_state(&pending_virtual),
            READY_BUNDLE_STATUS_STATE
        );

        let mut bad_resource_flags = ready_resource_state_fixture();
        bad_resource_flags.resource_flags = 0;
        assert_eq!(
            validate_ready_resource_state(&bad_resource_flags),
            READY_BUNDLE_STATUS_INVALID
        );

        let mut bad_transaction_record = ready_resource_state_fixture();
        bad_transaction_record.transaction_record = 0x2000;
        assert_eq!(
            validate_ready_resource_state(&bad_transaction_record),
            READY_BUNDLE_STATUS_INVALID
        );

        let mut dirty_rollback = ready_resource_state_fixture();
        dirty_rollback.transaction_rollback_error = 1;
        assert_eq!(
            validate_ready_resource_state(&dirty_rollback),
            READY_BUNDLE_STATUS_STATE
        );
    }

    #[test]
    fn ready_resource_state_rejects_zero_or_mismatched_generations() {
        let mut zero_generation = ready_resource_state_fixture();
        zero_generation.resource_generation = 0;
        assert_eq!(
            validate_ready_resource_state(&zero_generation),
            READY_BUNDLE_STATUS_INVALID
        );

        let mut request_generation = ready_resource_state_fixture();
        request_generation.request_generation = 8;
        assert_eq!(
            validate_ready_resource_state(&request_generation),
            READY_BUNDLE_STATUS_GENERATION
        );

        let mut map_generation = ready_resource_state_fixture();
        map_generation.transaction_generation = 6;
        assert_eq!(
            validate_ready_resource_state(&map_generation),
            READY_BUNDLE_STATUS_GENERATION
        );
    }

    #[test]
    fn allocator_array_spans_accept_valid_descriptors_and_exact_byte_lengths() {
        assert_eq!(
            allocator_array_spans(3, 4, 0x3000, 2, 3, 0x4000),
            Some(AllocatorArraySpans {
                free_ranges: 0x3000,
                free_bytes: 64,
                owners: 0x4000,
                owner_bytes: 72,
            })
        );
    }

    #[test]
    fn allocator_array_spans_reject_bad_counts_capacity_alignment_and_overflow() {
        for (free_count, free_capacity, free_pointer, owner_count, owner_capacity, owner_pointer) in [
            (5, 4, 0x3000, 2, 3, 0x4000),
            (0, 0, 0x3000, 2, 3, 0x4000),
            (0, PAGE_ALLOCATOR_MAX_FREE_RANGES + 1, 0x3000, 2, 3, 0x4000),
            (0, 4, 0x3004, 2, 3, 0x4000),
            (0, 4, u64::MAX - 7, 2, 3, 0x4000),
            (3, 4, 0x3000, 4, 3, 0x4000),
            (3, 4, 0x3000, 0, 0, 0x4000),
            (3, 4, 0x3000, 0, PAGE_ALLOCATOR_MAX_OWNERS + 1, 0x4000),
            (3, 4, 0x3000, 0, 3, 0x4004),
            (3, 4, 0x3000, 0, 3, u64::MAX - 7),
        ] {
            assert_eq!(
                allocator_array_spans(
                    free_count,
                    free_capacity,
                    free_pointer,
                    owner_count,
                    owner_capacity,
                    owner_pointer,
                ),
                None
            );
        }
    }

    fn space_context_validation_fixture() -> SpaceContextSnapshotValidation {
        let target = PagingInfo {
            root_physical: 0x2000,
            ..PagingInfo::default()
        };
        SpaceContextSnapshotValidation {
            space: PagingSpaceInfo {
                flags: PAGING_SPACE_FLAG_VALID,
                root_physical: 0x2000,
                ..PagingSpaceInfo::default()
            },
            context: PagingSpaceContext {
                target_paging_info: 0x5000,
                active_paging_info: 0x6000,
                table_resolver: 0x7000,
                resolver_cookie: 0x8000,
                flags: SPACE_INIT_CONTEXT_VALID,
                ..PagingSpaceContext::default()
            },
            target,
            active_info_address: 0x6000,
            target_info_address: 0x5000,
            resolver: 0x7000,
            resolver_cookie: 0x8000,
            request_root: 0x2000,
        }
    }

    #[test]
    fn space_context_snapshot_accepts_matching_inactive_root_and_resolver() {
        assert_eq!(
            validate_space_context_snapshot(&space_context_validation_fixture()),
            SPACE_INIT_STATUS_OK
        );
    }

    #[test]
    fn space_context_snapshot_rejects_invalid_terminal_or_active_target_roots() {
        let mut bad_flags = space_context_validation_fixture();
        bad_flags.space.flags = 0;
        assert_eq!(
            validate_space_context_snapshot(&bad_flags),
            SPACE_INIT_STATUS_INVALID
        );

        for flag in [
            PAGING_SPACE_FLAG_SEALED,
            PAGING_SPACE_FLAG_EVER_ACTIVATED,
            PAGING_SPACE_FLAG_RETIRING,
            SPACE_INIT_FLAG_DESTROYED,
        ] {
            let mut terminal = space_context_validation_fixture();
            terminal.space.flags |= flag;
            assert_eq!(
                validate_space_context_snapshot(&terminal),
                SPACE_INIT_STATUS_STATE
            );
        }

        let mut active_target = space_context_validation_fixture();
        active_target.active_info_address = 0x5000;
        active_target.context.active_paging_info = 0x5000;
        assert_eq!(
            validate_space_context_snapshot(&active_target),
            SPACE_INIT_STATUS_INVALID
        );
    }

    #[test]
    fn space_context_snapshot_rejects_root_or_resolver_mismatches() {
        let mut request_mismatch = space_context_validation_fixture();
        request_mismatch.request_root = 0x3000;
        assert_eq!(
            validate_space_context_snapshot(&request_mismatch),
            SPACE_INIT_STATUS_INVALID
        );

        let mut target_mismatch = space_context_validation_fixture();
        target_mismatch.target.root_physical = 0x3000;
        assert_eq!(
            validate_space_context_snapshot(&target_mismatch),
            SPACE_INIT_STATUS_INVALID
        );

        let mut resolver_mismatch = space_context_validation_fixture();
        resolver_mismatch.context.table_resolver = 0x9000;
        assert_eq!(
            validate_space_context_snapshot(&resolver_mismatch),
            SPACE_INIT_STATUS_INVALID
        );

        let mut cookie_mismatch = space_context_validation_fixture();
        cookie_mismatch.context.resolver_cookie = 0x9000;
        assert_eq!(
            validate_space_context_snapshot(&cookie_mismatch),
            SPACE_INIT_STATUS_INVALID
        );

        let mut target_pointer_mismatch = space_context_validation_fixture();
        target_pointer_mismatch.context.target_paging_info = 0xA000;
        assert_eq!(
            validate_space_context_snapshot(&target_pointer_mismatch),
            SPACE_INIT_STATUS_INVALID
        );
    }

    #[test]
    fn alias_pair_ranges_accept_disjoint_nonwrapping_intervals() {
        assert!(alias_pair_ranges_are_disjoint(0x1000, 0x4000, 0x6000, 0x1000));
        assert!(alias_pair_ranges_are_disjoint(0x1000, 0x1000, 0x2000, 0x1000));
    }

    #[test]
    fn alias_pair_ranges_reject_empty_overlapping_and_wrapping_intervals() {
        assert!(!alias_pair_ranges_are_disjoint(0x1000, 0, 0x2000, 0x1000));
        assert!(!alias_pair_ranges_are_disjoint(0x1000, 0x2000, 0x2000, 0x1000));
        assert!(!alias_pair_ranges_are_disjoint(0x1000, 0x2000, 0x2800, 0x1000));
        assert!(!alias_pair_ranges_are_disjoint(u64::MAX - 0xFFF, 0x2000, 0x4000, 0x1000));
    }

    #[test]
    fn metadata_range_validation_accepts_disjoint_buffers_and_controls() {
        let metadata = [
            (0x1000, 64),
            (0x2000, 64),
            (0x3000, 152),
            (0x4000, 40),
        ];
        let protected = [
            (0x5000, 96),
            (0x6000, 128),
            (0x7000, 136),
            (0x8000, 88),
            (0x9000, 448),
        ];
        let backing = [
            (0xA000, 64),
            (0xB000, 96),
            (0xC000, 128),
        ];
        assert!(metadata_ranges_are_disjoint(&metadata, &protected, &backing));
    }

    #[test]
    fn metadata_range_validation_rejects_control_stack_and_pairwise_overlaps() {
        let metadata = [
            (0x1000, 64),
            (0x2000, 64),
            (0x3000, 152),
            (0x4000, 40),
        ];
        let protected = [(0x5000, 96), (0x6000, 4096)];
        let backing = [(0x7000, 64)];

        let mut duplicate_metadata = metadata;
        duplicate_metadata[2] = (0x2000 + 32, 152);
        assert!(!metadata_ranges_are_disjoint(&duplicate_metadata, &protected, &backing));

        let mut overlaps_control = metadata;
        overlaps_control[1] = (0x5000 + 16, 64);
        assert!(!metadata_ranges_are_disjoint(&overlaps_control, &protected, &backing));

        let mut overlaps_stack = metadata;
        overlaps_stack[3] = (0x6000 + 8, 40);
        assert!(!metadata_ranges_are_disjoint(&overlaps_stack, &protected, &backing));

        let mut overlaps_backing = metadata;
        overlaps_backing[0] = (0x7000 + 8, 64);
        assert!(!metadata_ranges_are_disjoint(&overlaps_backing, &protected, &backing));

        let mut wraps = metadata;
        wraps[0] = (u64::MAX - 15, 64);
        assert!(!metadata_ranges_are_disjoint(&wraps, &protected, &backing));
    }

    #[test]
    fn backing_array_disjointness_rejects_aliasing_free_owner_and_space_ledgers() {
        let free = (0x1000, 64);
        let owners = (0x2000, 96);
        let mappings = (0x3000, 120);
        assert!(ranges_disjoint(free.0, free.1, owners.0, owners.1));
        assert!(ranges_disjoint(free.0, free.1, mappings.0, mappings.1));
        assert!(ranges_disjoint(owners.0, owners.1, mappings.0, mappings.1));
        assert!(!ranges_disjoint(free.0, free.1, (0x1030), 64));
        assert!(!ranges_disjoint(owners.0, owners.1, owners.0 + 8, 24));
        assert!(!ranges_disjoint(mappings.0, mappings.1, 0x3000, 0));
        assert!(!ranges_disjoint(u64::MAX - 15, 64, mappings.0, mappings.1));
    }

    #[test]
    fn registry_capacity_preflight_rebuilds_stale_epochs_with_two_rows() {
        assert!(registry_capacity_preflight(8, 7, 12, 12, 12, 12));
        assert!(!registry_capacity_preflight(8, 7, 0, 1, 0, 0));
    }

    #[test]
    fn registry_capacity_preflight_reuses_only_the_missing_exact_rows() {
        assert!(registry_capacity_preflight(8, 8, 4, 6, 1, 1));
        assert!(registry_capacity_preflight(8, 8, 6, 6, 1, 1));
        assert!(!registry_capacity_preflight(8, 8, 6, 6, 0, 0));
        assert!(!registry_capacity_preflight(8, 8, 7, 6, 1, 1));
    }

    #[test]
    fn backing_array_descriptors_validate_counts_capacity_alignment_and_overflow() {
        assert_eq!(
            backing_array_bytes(2, 2, 0x3000, MAX_CACHE_MTRR_RANGES, CACHE_MTRR_RANGE_BYTES, true),
            Some(48)
        );
        assert_eq!(
            backing_array_bytes(0, 0, 0x3000, MAX_CACHE_MTRR_RANGES, CACHE_MTRR_RANGE_BYTES, true),
            Some(0)
        );
        assert_eq!(
            backing_array_bytes(1, 0, 0x3000, MAX_CACHE_MTRR_RANGES, CACHE_MTRR_RANGE_BYTES, true),
            None
        );
        assert_eq!(
            backing_array_bytes(0, 1, 0x4000, MAX_PAGE_ACCESS_RANGES, PAGE_ACCESS_RANGE_BYTES, false),
            Some(32)
        );
        assert_eq!(
            backing_array_bytes(0, 0, 0x4000, MAX_PAGE_ACCESS_RANGES, PAGE_ACCESS_RANGE_BYTES, false),
            None
        );
        assert_eq!(
            backing_array_bytes(1, 2, 0x5000, 1, CACHE_MTRR_RANGE_BYTES, true),
            None
        );
        assert_eq!(
            backing_array_bytes(0, 33, 0x5000, MAX_CACHE_MTRR_RANGES, CACHE_MTRR_RANGE_BYTES, true),
            None
        );
        assert_eq!(
            backing_array_bytes(0, 1, 0, MAX_PAGE_ACCESS_RANGES, PAGE_ACCESS_RANGE_BYTES, false),
            None
        );
        assert_eq!(
            backing_array_bytes(0, 1, 0x4004, MAX_PAGE_ACCESS_RANGES, PAGE_ACCESS_RANGE_BYTES, false),
            None
        );
        assert_eq!(
            backing_array_bytes(0, 1, u64::MAX - 7, MAX_PAGE_ACCESS_RANGES, PAGE_ACCESS_RANGE_BYTES, false),
            None
        );
    }

    #[test]
    fn alias_range_disjointness_accepts_only_nonempty_nonwrapping_separated_ranges() {
        let protected = [
            (0x1000, 0x100),
            (0x2000, 0x200),
            (0x4000, 0x1000),
        ];
        assert!(alias_range_disjoint_from_protected(0x1100, 0x100, &protected));
        assert!(alias_range_disjoint_from_protected(0x0F00, 0x100, &protected));
        assert!(!alias_range_disjoint_from_protected(0x1080, 0x100, &protected));
        assert!(!alias_range_disjoint_from_protected(0x2100, 0x200, &protected));
        assert!(!alias_range_disjoint_from_protected(0x4F00, 0x100, &protected));
        assert!(!alias_range_disjoint_from_protected(0x8000, 0, &protected));
        assert!(!alias_range_disjoint_from_protected(u64::MAX - 7, 16, &protected));
    }

    #[test]
    fn alias_range_disjointness_rejects_empty_and_overflowing_protected_extents() {
        let empty = [(0x1000, 0), (0x2000, 0x100)];
        assert!(!alias_range_disjoint_from_protected(0x3000, 0x100, &empty));

        let overflowing = [(u64::MAX - 7, 16)];
        assert!(!alias_range_disjoint_from_protected(0x3000, 0x100, &overflowing));
    }

    #[test]
    fn buffer_range_disjointness_rejects_control_record_stack_and_frame_aliases() {
        let protected = [
            (0x1000, ALIAS_RESOURCE_RECORD_SIZE),
            (0x2000, ALIAS_REQUEST_SIZE),
            (0x3000, ALIAS_MAP_TRANSACTION_SIZE),
            (0x4000, ALIAS_INIT_CONTEXT_SIZE),
            (0x5000, 0x1000),
            (0x7000, ALIAS_INIT_FRAME_SIZE),
        ];
        assert!(buffer_range_disjoint_from_protected(0x9000, 0x100, &protected));
        assert!(!buffer_range_disjoint_from_protected(0x1040, 0x100, &protected));
        assert!(!buffer_range_disjoint_from_protected(0x2040, 0x100, &protected));
        assert!(!buffer_range_disjoint_from_protected(0x3040, 0x100, &protected));
        assert!(!buffer_range_disjoint_from_protected(0x4020, 0x100, &protected));
        assert!(!buffer_range_disjoint_from_protected(0x5F00, 0x200, &protected));
        assert!(!buffer_range_disjoint_from_protected(0x7080, 0x100, &protected));
    }

    #[test]
    fn buffer_range_disjointness_rejects_empty_and_wrapping_candidates() {
        let protected = [(0x1000, 0x100)];
        assert!(!buffer_range_disjoint_from_protected(0x3000, 0, &protected));
        assert!(!buffer_range_disjoint_from_protected(u64::MAX - 7, 16, &protected));
        assert!(!buffer_range_disjoint_from_protected(0x3000, 0x100, &[(0x2000, 0)]));
    }

    #[test]
    fn array_range_disjointness_checks_candidate_and_backing_arrays_against_frame() {
        let protected = [
            (0x1000, 0x100),
            (0x2000, 0x100),
        ];
        let backing_arrays = [
            (0x3000, 0x200),
            (0x4000, 0x200),
            (0x5000, 0x400),
        ];
        assert!(array_range_disjoint_from_protected(
            0x7000, 0x100, &protected, &backing_arrays, 0x9000, 0x1000
        ));
        assert!(!array_range_disjoint_from_protected(
            0x1080, 0x100, &protected, &backing_arrays, 0x9000, 0x1000
        ));
        assert!(!array_range_disjoint_from_protected(
            0x7000, 0x100, &protected, &[(0x9800, 0x100)], 0x9000, 0x1000
        ));
        assert!(!array_range_disjoint_from_protected(
            0x7000, 0x100, &protected, &backing_arrays, 0x9000, 0
        ));
    }

    #[test]
    fn array_range_disjointness_rejects_empty_and_overflowing_candidates_or_rows() {
        let protected = [(0x1000, 0x100)];
        assert!(!array_range_disjoint_from_protected(
            0x3000, 0, &protected, &[], 0x5000, 0x100
        ));
        assert!(!array_range_disjoint_from_protected(
            u64::MAX - 7, 16, &protected, &[], 0x5000, 0x100
        ));
        assert!(!array_range_disjoint_from_protected(
            0x3000, 0x100, &[(u64::MAX - 7, 16)], &[], 0x5000, 0x100
        ));
    }

    #[test]
    fn registry_row_scan_collects_exact_stack_and_cpu_local_reuse() {
        let stack = RegistryCandidate {
            virtual_base: 0xFFFF_9000_0000_0000,
            physical_base: 0x300000,
            pages: 2,
            owner: 6,
        };
        let local = RegistryCandidate {
            virtual_base: 0xFFFF_A000_0000_0000,
            physical_base: 0x500000,
            pages: 2,
            owner: 7,
        };
        let unrelated = RegistryRowSnapshot {
            virtual_base: 0xFFFF_B000_0000_0000,
            physical_base: 0x700000,
            pages: 1,
            owner: 9,
            flags: PAGE_ACCESS_RANGE_FLAGS_REQUIRED,
        };
        let stack_row = RegistryRowSnapshot {
            virtual_base: stack.virtual_base,
            physical_base: stack.physical_base,
            pages: stack.pages,
            owner: stack.owner,
            flags: PAGE_ACCESS_RANGE_FLAGS_REQUIRED,
        };
        let local_row = RegistryRowSnapshot {
            virtual_base: local.virtual_base,
            physical_base: local.physical_base,
            pages: local.pages,
            owner: local.owner,
            flags: PAGE_ACCESS_RANGE_FLAGS_REQUIRED,
        };

        let initial = ExistingRegistryRows::default();
        let after_unrelated =
            accumulate_registry_row_matches(stack, local, unrelated, initial).unwrap();
        assert_eq!(after_unrelated, initial);
        let after_stack =
            accumulate_registry_row_matches(stack, local, stack_row, after_unrelated).unwrap();
        assert_eq!(after_stack, ExistingRegistryRows { stack: true, cpu_local: false });
        let after_local =
            accumulate_registry_row_matches(stack, local, local_row, after_stack).unwrap();
        assert_eq!(after_local, ExistingRegistryRows { stack: true, cpu_local: true });
    }

    #[test]
    fn registry_row_scan_rejects_partial_virtual_or_physical_overlap() {
        let stack = RegistryCandidate {
            virtual_base: 0xFFFF_9000_0000_0000,
            physical_base: 0x300000,
            pages: 2,
            owner: 6,
        };
        let local = RegistryCandidate {
            virtual_base: 0xFFFF_A000_0000_0000,
            physical_base: 0x500000,
            pages: 2,
            owner: 7,
        };
        let initial = ExistingRegistryRows::default();
        let virtual_conflict = RegistryRowSnapshot {
            virtual_base: stack.virtual_base + PAGE_SIZE,
            physical_base: 0x900000,
            pages: 1,
            owner: 6,
            flags: PAGE_ACCESS_RANGE_FLAGS_REQUIRED,
        };
        assert!(accumulate_registry_row_matches(stack, local, virtual_conflict, initial).is_none());

        let physical_conflict = RegistryRowSnapshot {
            virtual_base: 0xFFFF_B000_0000_0000,
            physical_base: local.physical_base + PAGE_SIZE,
            pages: 1,
            owner: 7,
            flags: PAGE_ACCESS_RANGE_FLAGS_REQUIRED,
        };
        assert!(accumulate_registry_row_matches(stack, local, physical_conflict, initial).is_none());
    }

    fn valid_extent_inputs() -> ResourceExtentInputs {
        ResourceExtentInputs {
            stack_bytes: 8192,
            record_stack_pages: 2,
            transaction_stack_pages: 2,
            stack_top: 0xFFFF_9000_0000_4000,
            transaction_stack_virtual_base: 0xFFFF_9000_0000_2000,
            cpu_local_bytes: 4096,
            record_cpu_local_pages: 2,
            transaction_cpu_local_pages: 2,
            cpu_local_address: 0xFFFF_A000_0000_0F00,
            transaction_cpu_local_virtual_base: 0xFFFF_A000_0000_0000,
            stack_mapped_pages: 2,
            stack_ledgered_pages: 2,
            cpu_local_mapped_pages: 2,
            cpu_local_ledgered_pages: 2,
            request_flags: 0,
            request_reserved: 0,
            request_reserved2: 0,
        }
    }

    #[test]
    fn map_transaction_offsets_match_the_136_byte_assembly_abi() {
        assert_eq!(extent_transaction::STACK_VIRTUAL_BASE, 40);
        assert_eq!(extent_transaction::CPU_LOCAL_VIRTUAL_BASE, 48);
        assert_eq!(extent_transaction::STACK_PAGE_COUNT, 56);
        assert_eq!(extent_transaction::CPU_LOCAL_PAGE_COUNT, 64);
        assert_eq!(extent_transaction::STACK_MAPPED_COUNT, 72);
        assert_eq!(extent_transaction::CPU_LOCAL_MAPPED_COUNT, 80);
        assert_eq!(extent_transaction::STACK_LEDGERED_COUNT, 88);
        assert_eq!(extent_transaction::CPU_LOCAL_LEDGERED_COUNT, 96);
    }

    #[test]
    fn derived_extent_policy_accepts_stack_and_offset_rounded_cpu_local_geometry() {
        let derived = derive_resource_extents(valid_extent_inputs()).unwrap();
        assert_eq!(
            derived,
            DerivedResourceExtents {
                stack_pages: 2,
                cpu_local_pages: 2,
                stack_bytes: 8192,
                cpu_local_bytes: 4096,
            }
        );

        let mut one_page = valid_extent_inputs();
        one_page.cpu_local_address = 0xFFFF_A000_0000_1000;
        one_page.transaction_cpu_local_virtual_base = one_page.cpu_local_address;
        one_page.record_cpu_local_pages = 1;
        one_page.transaction_cpu_local_pages = 1;
        one_page.cpu_local_mapped_pages = 1;
        one_page.cpu_local_ledgered_pages = 1;
        assert_eq!(derive_resource_extents(one_page).unwrap().cpu_local_pages, 1);
    }

    #[test]
    fn derived_extent_policy_rejects_bad_stack_and_cpu_local_geometry() {
        let mut bad = valid_extent_inputs();
        bad.stack_bytes = MIN_STACK_BYTES - 1;
        assert_eq!(derive_resource_extents(bad), Err(STATUS_INVALID));

        let mut bad = valid_extent_inputs();
        bad.stack_bytes = MAX_STACK_BYTES + PAGE_SIZE;
        assert_eq!(derive_resource_extents(bad), Err(STATUS_INVALID));

        let mut bad = valid_extent_inputs();
        bad.stack_top += 1;
        assert_eq!(derive_resource_extents(bad), Err(STATUS_INVALID));

        let mut bad = valid_extent_inputs();
        bad.stack_top = bad.stack_bytes - PAGE_SIZE;
        assert_eq!(derive_resource_extents(bad), Err(STATUS_INVALID));

        let mut bad = valid_extent_inputs();
        bad.transaction_stack_virtual_base += PAGE_SIZE;
        assert_eq!(derive_resource_extents(bad), Err(STATUS_INVALID));

        let mut bad = valid_extent_inputs();
        bad.cpu_local_bytes = 0;
        assert_eq!(derive_resource_extents(bad), Err(STATUS_INVALID));

        let mut bad = valid_extent_inputs();
        bad.cpu_local_bytes = MAX_CPU_LOCAL_BYTES + 1;
        assert_eq!(derive_resource_extents(bad), Err(STATUS_INVALID));

        let mut bad = valid_extent_inputs();
        bad.cpu_local_address = 0;
        assert_eq!(derive_resource_extents(bad), Err(STATUS_INVALID));

        let mut bad = valid_extent_inputs();
        bad.cpu_local_address = u64::MAX - 0x100;
        bad.cpu_local_bytes = 0x200;
        assert_eq!(derive_resource_extents(bad), Err(STATUS_INVALID));
    }

    #[test]
    fn derived_extent_policy_rejects_page_count_and_virtual_base_mismatches() {
        let mut bad = valid_extent_inputs();
        bad.record_stack_pages = 1;
        assert_eq!(derive_resource_extents(bad), Err(STATUS_INVALID));

        let mut bad = valid_extent_inputs();
        bad.transaction_stack_pages = 3;
        assert_eq!(derive_resource_extents(bad), Err(STATUS_INVALID));

        let mut bad = valid_extent_inputs();
        bad.record_cpu_local_pages = 1;
        assert_eq!(derive_resource_extents(bad), Err(STATUS_INVALID));

        let mut bad = valid_extent_inputs();
        bad.transaction_cpu_local_pages = 3;
        assert_eq!(derive_resource_extents(bad), Err(STATUS_INVALID));

        let mut bad = valid_extent_inputs();
        bad.transaction_cpu_local_virtual_base += PAGE_SIZE;
        assert_eq!(derive_resource_extents(bad), Err(STATUS_INVALID));
    }

    #[test]
    fn derived_extent_policy_rejects_mapping_or_ledger_progress_mismatch_as_state() {
        let mut bad = valid_extent_inputs();
        bad.stack_mapped_pages = 1;
        assert_eq!(derive_resource_extents(bad), Err(STATUS_STATE));

        let mut bad = valid_extent_inputs();
        bad.stack_ledgered_pages = 1;
        assert_eq!(derive_resource_extents(bad), Err(STATUS_STATE));

        let mut bad = valid_extent_inputs();
        bad.cpu_local_mapped_pages = 1;
        assert_eq!(derive_resource_extents(bad), Err(STATUS_STATE));

        let mut bad = valid_extent_inputs();
        bad.cpu_local_ledgered_pages = 1;
        assert_eq!(derive_resource_extents(bad), Err(STATUS_STATE));
    }

    #[test]
    fn derived_extent_policy_rejects_request_reserved_fields() {
        let mut bad = valid_extent_inputs();
        bad.request_flags = 1;
        assert_eq!(derive_resource_extents(bad), Err(STATUS_INVALID));

        let mut bad = valid_extent_inputs();
        bad.request_reserved = 1;
        assert_eq!(derive_resource_extents(bad), Err(STATUS_INVALID));

        let mut bad = valid_extent_inputs();
        bad.request_reserved2 = 1;
        assert_eq!(derive_resource_extents(bad), Err(STATUS_INVALID));
    }


    fn page_result(
        physical_address: u64,
        page_size: u64,
        leaf_entry: u64,
        effective_flags: u64,
    ) -> PagingResult {
        PagingResult {
            physical_address,
            page_size,
            leaf_entry,
            effective_flags,
        }
    }




    #[test]
    fn registry_capacity_accounts_for_reused_stack_and_local_rows() {
        assert!(registry_rows_fit(3, 5, 0, 0));
        assert!(registry_rows_fit(4, 5, 1, 0));
        assert!(registry_rows_fit(5, 5, 1, 1));
        assert!(!registry_rows_fit(4, 5, 0, 0));
        assert!(!registry_rows_fit(5, 5, 1, 0));
    }

    #[test]
    fn registry_capacity_rejects_corrupt_counts_and_existing_row_flags() {
        assert!(!registry_rows_fit(6, 5, 1, 1));
        assert!(!registry_rows_fit(5, 5, 2, 0));
        assert!(!registry_rows_fit(5, 5, 0, 2));
        assert!(!registry_rows_fit(u32::MAX, u32::MAX, 1, 0));
        assert!(registry_rows_fit(u32::MAX, u32::MAX, 1, 1));
    }

    #[test]
    fn registry_row_classifier_distinguishes_disjoint_exact_and_conflicting_ranges() {
        assert_eq!(
            classify_existing_registry_row(
                0xFFFF_9000_0000_0000, 0x300000, 2, 6,
                0xFFFF_9000_0010_0000, 0x500000, 1, 7,
                PAGE_ACCESS_RANGE_FLAGS_REQUIRED,
            ),
            REGISTRY_ROW_DISJOINT
        );
        assert_eq!(
            classify_existing_registry_row(
                0xFFFF_9000_0000_0000, 0x300000, 2, 6,
                0xFFFF_9000_0000_0000, 0x300000, 2, 6,
                PAGE_ACCESS_RANGE_FLAGS_REQUIRED,
            ),
            REGISTRY_ROW_EXACT
        );
        assert_eq!(
            classify_existing_registry_row(
                0xFFFF_9000_0000_0000, 0x300000, 2, 6,
                0xFFFF_9000_0000_1000, 0x800000, 1, 6,
                PAGE_ACCESS_RANGE_FLAGS_REQUIRED,
            ),
            REGISTRY_ROW_INVALID
        );
        assert_eq!(
            classify_existing_registry_row(
                0xFFFF_9000_0000_0000, 0x300000, 2, 6,
                0xFFFF_A000_0000_0000, 0x301000, 1, 6,
                PAGE_ACCESS_RANGE_FLAGS_REQUIRED,
            ),
            REGISTRY_ROW_INVALID
        );
    }

    #[test]
    fn registry_row_classifier_requires_exact_owner_and_valid_row_metadata() {
        assert_eq!(
            classify_existing_registry_row(
                0xFFFF_9000_0000_0000, 0x300000, 2, 6,
                0xFFFF_9000_0000_0000, 0x300000, 2, 7,
                PAGE_ACCESS_RANGE_FLAGS_REQUIRED,
            ),
            REGISTRY_ROW_INVALID
        );
        assert_eq!(
            classify_existing_registry_row(
                0xFFFF_9000_0000_0000, 0x300000, 2, 6,
                0xFFFF_9000_0000_0000, 0x300000, 2, 6,
                0,
            ),
            REGISTRY_ROW_INVALID
        );
        for (va, pa, pages) in [
            (0xFFFF_9000_0000_0001, 0x300000, 2),
            (0xFFFF_9000_0000_0000, 0x300001, 2),
            (0xFFFF_9000_0000_0000, 0x300000, 0),
            (u64::MAX - 0xFFF, 0x300000, 2),
            (0xFFFF_9000_0000_0000, u64::MAX - 0xFFF, 2),
        ] {
            assert_eq!(
                classify_existing_registry_row(
                    va, pa, pages, 6,
                    0xFFFF_A000_0000_0000, 0x500000, 1, 7,
                    PAGE_ACCESS_RANGE_FLAGS_REQUIRED,
                ),
                REGISTRY_ROW_INVALID
            );
        }
    }

    #[test]
    fn active_alias_page_evidence_accepts_exact_writable_supervisor_pat_zero_pages() {
        let flags = PAGING_RESULT_PRESENT | PAGING_RESULT_WRITABLE;
        let four_k = page_result(0x8000, PAGE_SIZE, 0x8000 | 0x3, flags);
        assert!(active_alias_page_evidence_valid(0x8000, &four_k));

        let two_m = page_result(
            0x20_0000,
            LARGE_PAGE_2M,
            0x20_0000 | 0x83,
            flags,
        );
        assert!(active_alias_page_evidence_valid(0x20_0000, &two_m));

        let one_g = page_result(
            0x4000_0000,
            LARGE_PAGE_1G,
            0x4000_0000 | 0x83,
            flags,
        );
        assert!(active_alias_page_evidence_valid(0x4000_0000, &one_g));
    }

    #[test]
    fn active_alias_page_evidence_rejects_wrong_physical_permissions_and_pat_bits() {
        let good = page_result(
            0x8000,
            PAGE_SIZE,
            0x8000 | 0x3,
            PAGING_RESULT_PRESENT | PAGING_RESULT_WRITABLE,
        );
        assert!(!active_alias_page_evidence_valid(0x9000, &good));
        assert!(!active_alias_page_evidence_valid(0, &good));

        for flags in [
            PAGING_RESULT_WRITABLE,
            PAGING_RESULT_PRESENT,
            PAGING_RESULT_PRESENT | PAGING_RESULT_WRITABLE | PAGING_RESULT_USER,
        ] {
            let bad = page_result(0x8000, PAGE_SIZE, 0x8000 | 0x3, flags);
            assert!(!active_alias_page_evidence_valid(0x8000, &bad));
        }

        for leaf in [
            0x8000 | 0x3 | PTE_WRITE_THROUGH,
            0x8000 | 0x3 | PTE_CACHE_DISABLE,
            0x8000 | 0x3 | PTE_LARGE_PAGE_OR_PAT_4K,
        ] {
            let bad = page_result(
                0x8000,
                PAGE_SIZE,
                leaf,
                PAGING_RESULT_PRESENT | PAGING_RESULT_WRITABLE,
            );
            assert!(!active_alias_page_evidence_valid(0x8000, &bad));
        }

        let large_pat = page_result(
            0x20_0000,
            LARGE_PAGE_2M,
            0x20_0000 | 0x83 | PTE_PAT_LARGE_PAGE,
            PAGING_RESULT_PRESENT | PAGING_RESULT_WRITABLE,
        );
        assert!(!active_alias_page_evidence_valid(0x20_0000, &large_pat));
    }

    #[test]
    fn active_alias_page_evidence_rejects_unsupported_leaf_sizes_and_unaligned_bases() {
        for page_size in [0, 8192, (1 << 30) | 4096] {
            let bad = page_result(
                0x8000,
                page_size,
                0x8000 | 0x3,
                PAGING_RESULT_PRESENT | PAGING_RESULT_WRITABLE,
            );
            assert!(!active_alias_page_evidence_valid(0x8000, &bad));
        }
        let bad = page_result(
            0x8001,
            PAGE_SIZE,
            0x8000 | 0x3,
            PAGING_RESULT_PRESENT | PAGING_RESULT_WRITABLE,
        );
        assert!(!active_alias_page_evidence_valid(0x8000, &bad));
    }

    #[derive(Clone, Copy, Default)]
    struct AliasPageFixture {
        walk_status: u32,
        result: PagingResult,
        cache_status: u32,
    }

    struct FakeActiveAliasPlatform {
        pages: [AliasPageFixture; 16],
        walk_addresses: [u64; 16],
        cache_bases: [u64; 16],
        cache_lengths: [u64; 16],
        stages: [u32; 64],
        walk_count: usize,
        cache_count: usize,
        stage_count: usize,
        last_effective_flags: u32,
        last_page_size: u64,
        last_leaf_entry: u64,
    }

    impl FakeActiveAliasPlatform {
        fn new() -> Self {
            Self {
                pages: [AliasPageFixture::default(); 16],
                walk_addresses: [0; 16],
                cache_bases: [0; 16],
                cache_lengths: [0; 16],
                stages: [0; 64],
                walk_count: 0,
                cache_count: 0,
                stage_count: 0,
                last_effective_flags: 0,
                last_page_size: 0,
                last_leaf_entry: 0,
            }
        }

        fn fill_good_pages(&mut self, physical_base: u64, page_count: usize) {
            for index in 0..page_count {
                let physical = physical_base + index as u64 * PAGE_SIZE;
                self.pages[index].result = PagingResult {
                    physical_address: physical,
                    page_size: PAGE_SIZE,
                    leaf_entry: physical | 0x3,
                    effective_flags: PAGING_RESULT_PRESENT | PAGING_RESULT_WRITABLE,
                };
            }
        }
    }

    impl ActiveAliasExtentPlatform for FakeActiveAliasPlatform {
        fn walk_virtual(
            &mut self,
            _active_info: u64,
            virtual_address: u64,
            _resolver: u64,
            _resolver_cookie: u64,
            result: &mut PagingResult,
        ) -> u32 {
            let index = self.walk_count;
            if index >= self.pages.len() {
                return STATUS_STATE;
            }
            self.walk_addresses[index] = virtual_address;
            self.walk_count += 1;
            *result = self.pages[index].result;
            self.pages[index].walk_status
        }

        fn cache_range_is_wb(&mut self, _cache_info: u64, physical: u64, length: u64) -> u32 {
            let index = self.cache_count;
            if index >= self.pages.len() {
                return STATUS_STATE;
            }
            self.cache_bases[index] = physical;
            self.cache_lengths[index] = length;
            self.cache_count += 1;
            self.pages[index].cache_status
        }

        fn set_debug_stage(&mut self, stage: u32) {
            if self.stage_count < self.stages.len() {
                self.stages[self.stage_count] = stage;
                self.stage_count += 1;
            }
        }

        fn record_walk_result(&mut self, result: &PagingResult) {
            self.last_effective_flags = result.effective_flags as u32;
            self.last_page_size = result.page_size;
            self.last_leaf_entry = result.leaf_entry;
        }
    }


    #[test]
    fn caller_stack_extent_accepts_canonical_lower_and_upper_half_ranges() {
        let lower = validate_caller_stack_extent(
            0x0000_1000_0000_0000,
            0x4000,
            0x0000_1000_0000_3000,
            0x500,
            48,
        );
        assert_eq!(lower, (STATUS_OK, 62));

        let upper = validate_caller_stack_extent(
            0xFFFF_9000_0000_0000,
            0x4000,
            0xFFFF_9000_0000_3000,
            0x500,
            48,
        );
        assert_eq!(upper, (STATUS_OK, 62));

        let five_level = validate_caller_stack_extent(
            0xFF00_0000_0000_0000,
            0x4000,
            0xFF00_0000_0000_3000,
            0x500,
            57,
        );
        assert_eq!(five_level, (STATUS_OK, 62));
    }

    #[test]
    fn caller_stack_extent_rejects_bad_geometry_and_frame_containment() {
        let valid_base = 0xFFFF_9000_0000_0000;
        let valid_rsp = valid_base + 0x3000;
        for (base, bytes, rsp, frame, bits) in [
            (0, 0x4000, valid_rsp, 0x500, 48),
            (valid_base + 1, 0x4000, valid_rsp, 0x500, 48),
            (valid_base, 3 * PAGE_SIZE, valid_rsp, 0x500, 48),
            (valid_base, u64::from(u32::MAX) + 1, valid_rsp, 0x500, 48),
            (valid_base, 0x4001, valid_rsp, 0x500, 48),
            (u64::MAX - 0x1FFF, 0x4000, valid_rsp, 0x500, 48),
            (valid_base, 0x4000, 0, 0x500, 48),
            (valid_base, 0x4000, valid_base + 0x800, 0x500, 48),
            (valid_base, 0x4000, valid_rsp, 0x2000, 48),
            (valid_base, 0x4000, valid_rsp, 0, 48),
            (valid_base, 0x4000, valid_rsp, 0x500, 56),
        ] {
            assert_eq!(
                validate_caller_stack_extent(base, bytes, rsp, frame, bits).0,
                STATUS_INVALID
            );
        }
    }

    #[test]
    fn caller_stack_extent_reports_noncanonical_start_and_end_stages() {
        assert_eq!(
            validate_caller_stack_extent(
                0x0000_8000_0000_0000,
                0x4000,
                0x0000_8000_0000_3000,
                0x500,
                48,
            ),
            (STATUS_INVALID, 60)
        );
        assert_eq!(
            validate_caller_stack_extent(
                0x0000_7FFF_FFFF_F000,
                0x4000,
                0x0000_8000_0000_0000,
                0x100,
                48,
            ),
            (STATUS_INVALID, 61)
        );
    }

    #[test]
    fn active_alias_extent_walks_each_page_then_checks_one_wb_page_per_translation() {
        let mut platform = FakeActiveAliasPlatform::new();
        platform.fill_good_pages(0x8000, 3);
        let status = verify_active_alias_extent(
            &mut platform,
            0x1000,
            0x2000,
            0x3000,
            0x4000,
            0x8000,
            0xFFFF_8000_0000_1000,
            3,
            100,
        );
        assert_eq!(status, STATUS_OK);
        assert_eq!(platform.walk_count, 3);
        assert_eq!(platform.cache_count, 3);
        assert_eq!(
            &platform.walk_addresses[..3],
            &[
                0xFFFF_8000_0000_1000,
                0xFFFF_8000_0000_2000,
                0xFFFF_8000_0000_3000,
            ]
        );
        assert_eq!(&platform.cache_bases[..3], &[0x8000, 0x9000, 0xA000]);
        assert_eq!(&platform.cache_lengths[..3], &[PAGE_SIZE; 3]);
        assert_eq!(
            &platform.stages[..12],
            &[100, 101, 105, 106, 100, 101, 105, 106, 100, 101, 105, 106]
        );
        assert_eq!(
            platform.last_effective_flags,
            PAGING_RESULT_PRESENT as u32 | PAGING_RESULT_WRITABLE as u32
        );
        assert_eq!(platform.last_page_size, PAGE_SIZE);
        assert_eq!(platform.last_leaf_entry, 0xA000 | 0x3);
    }

    #[test]
    fn active_alias_extent_rejects_bad_pte_walk_failures_and_non_wb_pages() {
        let mut bad_pte = FakeActiveAliasPlatform::new();
        bad_pte.fill_good_pages(0x8000, 1);
        bad_pte.pages[0].result.physical_address = 0x9000;
        assert_eq!(
            verify_active_alias_extent(
                &mut bad_pte, 0x1000, 0x2000, 0x3000, 0x4000,
                0x8000, 0xFFFF_8000_0000_1000, 1, 100,
            ),
            STATUS_STATE
        );
        assert_eq!(bad_pte.walk_count, 1);
        assert_eq!(bad_pte.cache_count, 0);

        let mut walk_failure = FakeActiveAliasPlatform::new();
        walk_failure.fill_good_pages(0x8000, 1);
        walk_failure.pages[0].walk_status = 17;
        assert_eq!(
            verify_active_alias_extent(
                &mut walk_failure, 0x1000, 0x2000, 0x3000, 0x4000,
                0x8000, 0xFFFF_8000_0000_1000, 1, 100,
            ),
            STATUS_STATE
        );
        assert_eq!(walk_failure.cache_count, 0);

        let mut cache_failure = FakeActiveAliasPlatform::new();
        cache_failure.fill_good_pages(0x8000, 1);
        cache_failure.pages[0].cache_status = 1;
        assert_eq!(
            verify_active_alias_extent(
                &mut cache_failure, 0x1000, 0x2000, 0x3000, 0x4000,
                0x8000, 0xFFFF_8000_0000_1000, 1, 100,
            ),
            STATUS_STATE
        );
        assert_eq!(cache_failure.walk_count, 1);
        assert_eq!(cache_failure.cache_count, 1);
    }

    #[test]
    fn active_alias_extent_rejects_invalid_extents_before_any_walk() {
        for (physical, virtual_address, pages, stage) in [
            (0x8001, 0xFFFF_8000_0000_1000, 1, 100),
            (0x8000, 0xFFFF_8000_0000_1001, 1, 100),
            (0x8000, 0xFFFF_8000_0000_1000, 0, 100),
            (0x8000, 0xFFFF_8000_0000_1000, 17, 100),
            (u64::MAX - 0xFFF, 0xFFFF_8000_0000_1000, 2, 100),
            (0x8000, u64::MAX - 0xFFF, 2, 100),
            (0x8000, 0xFFFF_8000_0000_1000, 1, u32::MAX - 2),
        ] {
            let mut platform = FakeActiveAliasPlatform::new();
            assert_eq!(
                verify_active_alias_extent(
                    &mut platform, 0x1000, 0x2000, 0x3000, 0x4000,
                    physical, virtual_address, pages, stage,
                ),
                STATUS_INVALID
            );
            assert_eq!(platform.walk_count, 0);
            assert_eq!(platform.cache_count, 0);
        }
        let mut bad_records = FakeActiveAliasPlatform::new();
        assert_eq!(
            verify_active_alias_extent(
                &mut bad_records,
                0x1000,
                0x1000,
                0x3000,
                0x4000,
                0x8000,
                0xFFFF_8000_0000_1000,
                1,
                100,
            ),
            STATUS_INVALID
        );
    }


}
