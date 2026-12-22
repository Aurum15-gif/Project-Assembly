//! Transition-critical address-range verification for inactive roots.
//!
//! The verifier retains the legacy internal R10 cache-policy argument through
//! a small global_asm ABI shim, then performs range policy and page validation
//! in Rust. It never changes the target page tables.

use crate::cache_policy::CachePolicyInfo;
use crate::address_space::{MappingOwnerContext, ADDRESS_SPACE_MAPPING_OWNER_CONTEXT_VALID};
use crate::mm::space_ledger::MAP_MASK;
use crate::mm::space_ledger::MAX_PAGES_PER_MAP;
use crate::mm::space_ops::MapRequest;
use crate::memory_info::MEMORY_MAP_MAX_RANGES;
use crate::mm::direct_map_address::{
    FLAG_PLAN_ONLY as DIRECT_MAP_FLAG_PLAN_ONLY,
    RANGE_FLAG_VALID as DIRECT_MAP_RANGE_FLAG_VALID,
};
use crate::mm::direct_map_install::{
    InstallContext as DirectMapInstallContext,
    InstallInfo as DirectMapInstallInfo,
    PageAllocatorInfo, TableAllocContext, TableAllocCookie,
    INFO_BUILT_INACTIVE as DIRECT_MAP_INSTALL_INFO_BUILT_INACTIVE,
    INFO_VALID as DIRECT_MAP_INSTALL_INFO_VALID,
};
use crate::mm::direct_map_resolver::{
    DirectMapInfo, DirectMapRange, FLAG_CACHE_WB_VERIFIED as DIRECT_MAP_FLAG_CACHE_WB_VERIFIED,
    FLAG_VALID as DIRECT_MAP_FLAG_VALID, MAX_RANGES as DIRECT_MAP_MAX_RANGES,
};
use crate::paging_flags::{
    PAGING_MAP_FLAG_LARGE_2M, PAGING_MAP_FLAG_MASK, PAGING_MAP_FLAG_NX,
    PAGING_MAP_FLAG_PCD, PAGING_MAP_FLAG_PWT, PAGING_MAP_FLAG_USER,
    PAGING_MAP_FLAG_WRITE,
};
use crate::mm::records::{
    PagingInfo, PagingResult, PagingRootDescriptor, PagingRootSetInfo,
    PagingSpaceContext, PagingSpaceInfo, PAGING_FLAG_VALID,
    PAGING_ROOT_SET_MAX_ROOTS, PAGING_SPACE_FLAG_EVER_ACTIVATED,
    PAGING_SPACE_FLAG_SEALED, PAGING_SPACE_FLAG_VALID,
    PAGING_SPACE_FLAG_TLB_FLUSH_REQUIRED, PAGING_SPACE_FLAG_RETIRING, PAGING_RESULT_NO_EXECUTE,
    PAGING_RESULT_PRESENT, PAGING_RESULT_USER, PAGING_RESULT_WRITABLE,
};

const PAGE_SIZE: u64 = 4096;
const PAGING_FLAG_NXE: u32 = 1 << 1;
const PAGING_FLAG_LA57: u32 = 1 << 2;
const PAGING_FLAG_PCID: u32 = 1 << 3;
const PAGING_FLAG_WRITE_PROTECT: u32 = 1 << 4;
const PAGING_FLAG_GLOBAL_PAGES: u32 = 1 << 5;
const PAGING_FLAG_PAGE_1G: u32 = 1 << 6;
const LARGE_PAGE_SIZE_2M: u64 = 2 * 1024 * 1024;
const LARGE_PAGE_SIZE_1G: u64 = 1024 * 1024 * 1024;

const ADDRESS_SPACE_BUILD_ERROR_INPUT: u32 = 1;
const ADDRESS_SPACE_BUILD_ERROR_DIRECT: u32 = 3;
const ADDRESS_SPACE_BUILD_ERROR_BOOT: u32 = 4;
const ADDRESS_SPACE_BUILD_ERROR_PARTIAL: u32 = 5;
const ADDRESS_SPACE_BUILD_ERROR_MAPPING_OWNER: u32 = 21;
const ADDRESS_SPACE_BUILD_FLAG_FAILED: u32 = 1 << 4;
const BOOT_MAP_ERROR_CAPACITY: u32 = 9;
const BOOT_MAP_ERROR_PAGING: u32 = 11;
const ADDRESS_SPACE_BUILD_ERROR_ROOT: u32 = 2;
const ADDRESS_SPACE_BUILD_ERROR_NONE: u32 = 0;
const ADDRESS_SPACE_BUILD_ERROR_LEDGER: u32 = 8;
const ADDRESS_SPACE_BUILD_ERROR_VERIFY: u32 = 9;
const ADDRESS_SPACE_BUILD_ERROR_ACTIVATION: u32 = 10;
const ADDRESS_SPACE_LEDGER_OWNER_CONTEXT_ERROR: u32 = 0xFFFF_FFFD;
const ADDRESS_SPACE_BUILD_ERROR_ALLOCATOR: u32 = 11;
const ADDRESS_SPACE_BUILD_ERROR_GENERATION: u32 = 7;
const ADDRESS_SPACE_BUILD_ERROR_STALE: u32 = 14;
const ADDRESS_SPACE_BUILD_ERROR_ROOT_REGISTRY: u32 = 15;
const ADDRESS_SPACE_BUILD_ERROR_CPU_MODE: u32 = 16;
const ADDRESS_SPACE_BUILD_ERROR_TRANSITION_LOCK: u32 = 17;
const ADDRESS_SPACE_BUILD_ERROR_TRANSITION_REGISTRY: u32 = 18;
const ADDRESS_SPACE_BUILD_ERROR_TRANSITION_STALE: u32 = 19;
const ADDRESS_SPACE_BUILD_ERROR_TRANSITION_CACHE: u32 = 20;

const ADDRESS_SPACE_TRANSITION_MAP_WRITE: u32 = 1 << 0;
const ADDRESS_SPACE_TRANSITION_MAP_NX: u32 = 1 << 1;
const ADDRESS_SPACE_TRANSITION_MAP_EXEC: u32 = 1 << 2;
const ADDRESS_SPACE_TRANSITION_MAP_READ_ONLY: u32 = 1 << 3;
const ADDRESS_SPACE_TRANSITION_MAP_ALLOW_LARGE: u32 = 1 << 4;
const ADDRESS_SPACE_TRANSITION_MAP_KNOWN: u32 =
    ADDRESS_SPACE_TRANSITION_MAP_WRITE
        | ADDRESS_SPACE_TRANSITION_MAP_NX
        | ADDRESS_SPACE_TRANSITION_MAP_EXEC
        | ADDRESS_SPACE_TRANSITION_MAP_READ_ONLY
        | ADDRESS_SPACE_TRANSITION_MAP_ALLOW_LARGE;

const LEAF_FORBIDDEN_4K: u64 = (1 << 3) | (1 << 4) | (1 << 7) | (1 << 8);
const LEAF_FORBIDDEN_LARGE: u64 = (1 << 3) | (1 << 4) | (1 << 8) | (1 << 12);

#[derive(Clone, Copy)]
struct TransitionRangeRequest {
    paging_info: u64,
    table_resolver: u64,
    resolver_cookie: u64,
    virtual_base: u64,
    length: u64,
    policy_flags: u32,
    cache_policy: u64,
}

trait TransitionRangePlatform {
    fn interrupts_enabled(&self) -> bool;
    fn verify_live_cache_snapshot(&mut self, cache_policy: u64) -> u32;
    fn walk(
        &mut self,
        paging_info: u64,
        virtual_address: u64,
        table_resolver: u64,
        resolver_cookie: u64,
        out_result: &mut PagingResult,
    ) -> u32;
    fn range_is_wb(&mut self, cache_policy: u64, base: u64, length: u64) -> u32;
}

trait DirectMapRewalkPlatform: TransitionRangePlatform {
    fn direct_range_is_wb(
        &mut self,
        cache_policy: u64,
        physical_base: u64,
        length: u64,
    ) -> u32;
}

#[cfg(not(test))]
use crate::cache_policy::{
    cache_policy_range_is_wb, cache_policy_verify_live_snapshot,
};
#[cfg(not(test))]
use crate::mm::walk::paging_walk_virtual;

#[cfg(not(test))]
struct NativeTransitionRangePlatform;

#[cfg(not(test))]
impl TransitionRangePlatform for NativeTransitionRangePlatform {
    fn interrupts_enabled(&self) -> bool {
        let rflags: u64;
        // SAFETY: PUSHFQ/POP reads the live flags and restores the stack.
        unsafe {
            core::arch::asm!(
                "pushfq",
                "pop {}",
                out(reg) rflags,
                options(nomem, nostack, preserves_flags),
            );
        }
        rflags & (1 << 9) != 0
    }

    fn verify_live_cache_snapshot(&mut self, cache_policy: u64) -> u32 {
        // SAFETY: The assembly caller supplies a stable, aligned cache-policy
        // snapshot that remains resident for the complete verification.
        unsafe {
            cache_policy_verify_live_snapshot(
                cache_policy as *const crate::cache_policy::CachePolicyInfo,
            )
        }
    }

    fn walk(
        &mut self,
        paging_info: u64,
        virtual_address: u64,
        table_resolver: u64,
        resolver_cookie: u64,
        out_result: &mut PagingResult,
    ) -> u32 {
        // SAFETY: The caller provides stable paging and resolver records, and
        // the output record remains writable throughout the walk.
        unsafe {
            paging_walk_virtual(
                paging_info as *mut PagingInfo,
                virtual_address,
                table_resolver,
                resolver_cookie,
                out_result as *mut PagingResult,
            )
        }
    }

    fn range_is_wb(&mut self, cache_policy: u64, base: u64, length: u64) -> u32 {
        // SAFETY: The cache-policy snapshot and normalized MTRR table remain
        // resident and stable for each page check.
        unsafe {
            cache_policy_range_is_wb(
                cache_policy as *const crate::cache_policy::CachePolicyInfo,
                base,
                length,
            )
        }
    }
}

#[cfg(not(test))]
impl DirectMapRewalkPlatform for NativeTransitionRangePlatform {
    fn direct_range_is_wb(
        &mut self,
        cache_policy: u64,
        physical_base: u64,
        length: u64,
    ) -> u32 {
        // SAFETY: The direct-map verifier validates the cache-policy record
        // extent and the physical interval before invoking this policy check.
        unsafe {
            cache_policy_range_is_wb(
                cache_policy as *const CachePolicyInfo,
                physical_base,
                length,
            )
        }
    }
}

#[cfg(not(test))]
core::arch::global_asm!(
    ".intel_syntax noprefix",
    ".section .text,\"ax\",@progbits",
    "# Preserve the internal R10 cache-policy argument used by existing assembly callers.",
    ".global address_space_transition_verify_range",
    ".type address_space_transition_verify_range,@function",
    "address_space_transition_verify_range:",
    "sub rsp, 24",
    "mov qword ptr [rsp], r10",
    "call address_space_transition_verify_range_rust",
    "add rsp, 24",
    "ret",
    ".size address_space_transition_verify_range, .-address_space_transition_verify_range",
    ".global address_space_build_range_set_stage",
    ".type address_space_build_range_set_stage,@function",
    "address_space_build_range_set_stage:",
    "mov dword ptr [rip + address_space_activation_stage_record], edi",
    "ret",
    ".size address_space_build_range_set_stage, .-address_space_build_range_set_stage",
);

#[cfg(not(test))]
unsafe extern "sysv64" {
    fn address_space_build_range_set_stage(stage: u32);
    fn paging_space_validate_pair(info: u64, context: u64) -> u32;
    fn paging_space_validate_ledger(info: u64, context: u64) -> u32;
    fn paging_global_lock_try_acquire() -> u32;
    fn paging_global_lock_release();
    fn paging_root_set_validate_locked(set: u64) -> u32;
    fn paging_root_set_register_inactive(set: u64, source: u64) -> u32;
    fn arch_capture_transition_state(out_state: u64) -> u32;
    fn paging_space_seal_for_activation(info: u64, context: u64, generation: u64) -> u32;
}


trait InactiveBuildPreflightPlatform {
    fn stage(&mut self, value: u32);
    fn validate_space_pair(&mut self, info: u64, context: u64) -> u32;
    fn validate_ledger(&mut self, info: u64, context: u64) -> u32;
}

#[cfg(not(test))]
struct NativeInactiveBuildPreflightPlatform;

#[cfg(not(test))]
impl InactiveBuildPreflightPlatform for NativeInactiveBuildPreflightPlatform {
    fn stage(&mut self, value: u32) {
        // SAFETY: the single BSP inactive-build transaction owns this progress word.
        unsafe {
            core::arch::asm!(
                "mov dword ptr [rip + {cell}], {value:e}",
                cell = sym address_space_build_stage,
                value = in(reg) value,
                options(nostack, preserves_flags),
            );
        }
    }

    fn validate_space_pair(&mut self, info: u64, context: u64) -> u32 {
        // SAFETY: both records passed aligned extent checks and remain stable.
        unsafe { paging_space_validate_pair(info, context) }
    }

    fn validate_ledger(&mut self, info: u64, context: u64) -> u32 {
        // SAFETY: the pair check succeeded; the ledger validator bounds every row.
        unsafe { paging_space_validate_ledger(info, context) }
    }
}

/// Validate every cross-context invariant required before either installer
/// mutates the inactive root.
///
/// # Safety
/// The build context and all nested records must remain resident and stable.
/// The referenced build-info record must also be writable.
unsafe fn inactive_build_preflight_inner<P: InactiveBuildPreflightPlatform>(
    platform: &mut P,
    context_address: u64,
) -> u32 {
    if !transition_record_valid(
        context_address,
        core::mem::size_of::<AddressSpaceBuildContext>(),
    ) {
        return ADDRESS_SPACE_BUILD_ERROR_INPUT;
    }
    platform.stage(0x101);

    // SAFETY: the context passed alignment and complete-extent validation.
    let context = unsafe {
        core::ptr::read(context_address as *const AddressSpaceBuildContext)
    };
    if context.flags != ADDRESS_SPACE_BUILD_CONTEXT_VALID || context.reserved != 0 {
        return ADDRESS_SPACE_BUILD_ERROR_INPUT;
    }
    platform.stage(0x102);

    if !transition_record_valid(
        context.direct_map_context,
        core::mem::size_of::<DirectMapInstallContext>(),
    ) {
        return ADDRESS_SPACE_BUILD_ERROR_INPUT;
    }
    platform.stage(0x103);
    if !transition_record_valid(
        context.boot_map_context,
        core::mem::size_of::<BootMapContextView>(),
    ) {
        return ADDRESS_SPACE_BUILD_ERROR_INPUT;
    }
    platform.stage(0x104);
    if !transition_record_valid(
        context.build_info,
        core::mem::size_of::<AddressSpaceBuildInfo>(),
    ) {
        return ADDRESS_SPACE_BUILD_ERROR_INPUT;
    }
    platform.stage(0x105);

    // SAFETY: the direct-map and boot-map contexts have validated extents.
    let direct_context = unsafe {
        core::ptr::read(context.direct_map_context as *const DirectMapInstallContext)
    };
    let boot_context = unsafe {
        core::ptr::read(context.boot_map_context as *const BootMapContextView)
    };
    if !transition_record_valid(
        direct_context.target_paging_info,
        core::mem::size_of::<PagingInfo>(),
    ) || direct_context.target_paging_info != boot_context.target_paging_info
    {
        return ADDRESS_SPACE_BUILD_ERROR_ROOT;
    }
    platform.stage(0x106);

    platform.stage(0x107);
    if !transition_record_valid(
        context.mapping_owner_context,
        core::mem::size_of::<MappingOwnerContext>(),
    ) {
        return ADDRESS_SPACE_BUILD_ERROR_INPUT;
    }
    // SAFETY: the mapping-owner context passed its complete aligned extent check.
    let owner_context = unsafe {
        core::ptr::read(context.mapping_owner_context as *const MappingOwnerContext)
    };
    if owner_context.flags != ADDRESS_SPACE_MAPPING_OWNER_CONTEXT_VALID
        || owner_context.reserved != 0
    {
        return ADDRESS_SPACE_BUILD_ERROR_INPUT;
    }
    platform.stage(0x108);

    if direct_context.page_allocator_info != owner_context.allocator_info {
        return ADDRESS_SPACE_BUILD_ERROR_INPUT;
    }
    platform.stage(0x109);
    if context.boot_map_context != owner_context.boot_map_context {
        return ADDRESS_SPACE_BUILD_ERROR_INPUT;
    }
    platform.stage(0x10A);

    if !transition_record_valid(
        context.paging_space_info,
        core::mem::size_of::<PagingSpaceInfo>(),
    ) {
        return ADDRESS_SPACE_BUILD_ERROR_INPUT;
    }
    platform.stage(0x10B);
    if !transition_record_valid(
        context.paging_space_context,
        core::mem::size_of::<PagingSpaceContext>(),
    ) {
        return ADDRESS_SPACE_BUILD_ERROR_INPUT;
    }
    platform.stage(0x10C);

    // SAFETY: target paging, space-info and space-context records are bounded.
    let target_paging = unsafe {
        core::ptr::read(direct_context.target_paging_info as *const PagingInfo)
    };
    let space_info = unsafe {
        core::ptr::read(context.paging_space_info as *const PagingSpaceInfo)
    };
    let space_context = unsafe {
        core::ptr::read(context.paging_space_context as *const PagingSpaceContext)
    };
    if space_context.target_paging_info != direct_context.target_paging_info
        || space_info.flags & PAGING_SPACE_FLAG_VALID == 0
        || target_paging.root_physical != space_info.root_physical
    {
        return ADDRESS_SPACE_BUILD_ERROR_INPUT;
    }
    platform.stage(0x10D);

    if platform.validate_space_pair(context.paging_space_info, context.paging_space_context) != 0 {
        return ADDRESS_SPACE_BUILD_ERROR_INPUT;
    }
    platform.stage(0x10E);
    if platform.validate_ledger(context.paging_space_info, context.paging_space_context) != 0 {
        return ADDRESS_SPACE_BUILD_ERROR_INPUT;
    }
    platform.stage(0x10F);

    // Preserve sealed_generation while initializing a fresh inactive build.
    let mut build_info = unsafe {
        core::ptr::read(context.build_info as *const AddressSpaceBuildInfo)
    };
    build_info.root_physical = target_paging.root_physical;
    build_info.flags = ADDRESS_SPACE_BUILD_FLAG_VALID | ADDRESS_SPACE_BUILD_FLAG_STARTED;
    build_info.last_error = ADDRESS_SPACE_BUILD_ERROR_NONE;
    build_info.direct_error = 0;
    build_info.boot_error = 0;
    // SAFETY: build-info was validated as a writable caller-owned record.
    unsafe {
        core::ptr::write(context.build_info as *mut AddressSpaceBuildInfo, build_info);
    }
    0
}

/// SysV64 preflight adapter for the remaining NASM inactive-build orchestrator.
///
/// # Safety
/// The context must reference a writable aligned build context whose nested
/// records remain resident and stable throughout this synchronous call.
#[cfg(not(test))]
#[no_mangle]
pub unsafe extern "sysv64" fn address_space_build_preflight(context: u64) -> u32 {
    let mut platform = NativeInactiveBuildPreflightPlatform;
    // SAFETY: forwarded caller contract; the inner routine validates each extent.
    unsafe { inactive_build_preflight_inner(&mut platform, context) }
}

#[derive(Clone, Copy, Default)]
struct TransitionControlRegisters {
    cr0: u64,
    cr3: u64,
    cr4: u64,
    efer: u64,
}

trait TransitionCpuPlatform: TransitionRangePlatform {
    fn validate_space_pair(&mut self, info: u64, context: u64) -> u32;
    fn read_rflags(&mut self) -> u64;
    fn read_control_registers(&mut self) -> TransitionControlRegisters;
    fn read_msr(&mut self, index: u32) -> u64;
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct LiveDescriptorRegisters {
    gdtr_limit: u16,
    gdtr_base: u64,
    idtr_limit: u16,
    idtr_base: u64,
    tr_selector: u16,
    cs_selector: u16,
    ss_selector: u16,
    ds_selector: u16,
    es_selector: u16,
    fs_selector: u16,
    gs_selector: u16,
}

trait TransitionDescriptorPlatform: TransitionCpuPlatform {
    fn read_descriptor_registers(&mut self) -> LiveDescriptorRegisters;
}
trait TransitionPreconditionsPlatform: TransitionDescriptorPlatform {
    fn lock_try_acquire(&mut self) -> bool;
    fn lock_release(&mut self);
    fn validate_root_set_locked(&mut self, root_set: u64) -> u32;
    fn verify_fault_path(&mut self, context: u64, state: u64) -> u32;
}

/// Validate a fresh PCID-0 candidate root and publish its inactive-root report bits.
///
/// The candidate must be unsealed, never activated, non-retiring, and explicitly
/// require a PCID-0 CR3 flush. Its root must match both the build and space records.
///
/// # Safety
/// The build, paging-space, paging and activation-report records must remain
/// resident and stable for the duration of validation.
unsafe fn prepare_activation_candidate_root_inner(context_address: u64) -> u32 {
    if !transition_record_valid(
        context_address,
        core::mem::size_of::<AddressSpaceBuildContext>(),
    ) {
        return ADDRESS_SPACE_BUILD_ERROR_INPUT;
    }
    // SAFETY: the aligned build context passed a complete-extent check.
    let context = unsafe {
        precondition_read::<AddressSpaceBuildContext>(context_address)
    };
    if context.flags != ADDRESS_SPACE_BUILD_CONTEXT_VALID || context.reserved != 0
        || !transition_record_valid(context.build_info, core::mem::size_of::<AddressSpaceBuildInfo>())
        || !transition_record_valid(context.activation_report, core::mem::size_of::<ActivationReportView>())
        || !transition_record_valid(context.paging_space_info, core::mem::size_of::<PagingSpaceInfo>())
        || !transition_record_valid(context.paging_space_context, core::mem::size_of::<PagingSpaceContext>())
    {
        return ADDRESS_SPACE_BUILD_ERROR_INPUT;
    }

    // SAFETY: all four nested records passed aligned extent validation.
    let build_info = unsafe {
        precondition_read::<AddressSpaceBuildInfo>(context.build_info)
    };
    let mut report = unsafe {
        precondition_read::<ActivationReportView>(context.activation_report)
    };
    let space_info = unsafe {
        precondition_read::<PagingSpaceInfo>(context.paging_space_info)
    };
    let space_context = unsafe {
        precondition_read::<PagingSpaceContext>(context.paging_space_context)
    };
    if build_info.flags != ADDRESS_SPACE_BUILD_FLAGS_COMPLETE {
        return ADDRESS_SPACE_BUILD_ERROR_INCOMPLETE;
    }
    if space_info.flags & PAGING_SPACE_FLAG_VALID == 0 {
        return ADDRESS_SPACE_BUILD_ERROR_INCOMPLETE;
    }
    if space_info.flags & (PAGING_SPACE_FLAG_SEALED | PAGING_SPACE_FLAG_EVER_ACTIVATED | PAGING_SPACE_FLAG_RETIRING) != 0 {
        return ADDRESS_SPACE_BUILD_ERROR_ACTIVE_ROOT;
    }
    if space_info.flags & PAGING_SPACE_FLAG_TLB_FLUSH_REQUIRED == 0 || space_info.pcid != 0 {
        return ADDRESS_SPACE_BUILD_ERROR_TLB_POLICY;
    }
    let prepared_report_flags = ACTIVATION_REPORT_VALID
        | ACTIVATION_REPORT_ROOT_INACTIVE
        | ACTIVATION_REPORT_TLB_FLUSH_REQUIRED;
    if (report.flags != ACTIVATION_REPORT_VALID
        && report.flags != prepared_report_flags)
        || space_context.flags != PAGING_SPACE_CONTEXT_VALID
        || space_context.reserved != 0
        || !transition_record_valid(space_context.target_paging_info, core::mem::size_of::<PagingInfo>())
        || !transition_record_valid(space_context.active_paging_info, core::mem::size_of::<PagingInfo>())
    {
        return ADDRESS_SPACE_BUILD_ERROR_INPUT;
    }
    if space_context.target_paging_info == space_context.active_paging_info {
        return ADDRESS_SPACE_BUILD_ERROR_ACTIVE_ROOT;
    }
    // SAFETY: both paging records passed alignment and full-extent validation.
    let target = unsafe {
        precondition_read::<PagingInfo>(space_context.target_paging_info)
    };
    let active = unsafe {
        precondition_read::<PagingInfo>(space_context.active_paging_info)
    };
    if target.flags & PAGING_FLAG_VALID == 0 || active.flags & PAGING_FLAG_VALID == 0 {
        return ADDRESS_SPACE_BUILD_ERROR_INPUT;
    }
    if target.root_physical == active.root_physical {
        return ADDRESS_SPACE_BUILD_ERROR_ACTIVE_ROOT;
    }
    if target.root_physical != space_info.root_physical
        || target.root_physical != build_info.root_physical
    {
        return ADDRESS_SPACE_BUILD_ERROR_INCOMPLETE;
    }

    report.root_physical = target.root_physical;
    report.flags |= ACTIVATION_REPORT_ROOT_INACTIVE | ACTIVATION_REPORT_TLB_FLUSH_REQUIRED;
    // SAFETY: the activation-report record passed writable extent validation.
    unsafe {
        core::ptr::write(context.activation_report as *mut ActivationReportView, report);
    }
    0
}

/// SysV64 candidate-root preflight used by activation orchestration.
#[cfg(not(test))]
#[no_mangle]
pub unsafe extern "sysv64" fn address_space_activation_prepare_candidate_root(
    context: u64,
) -> u32 {
    // SAFETY: inner routine validates the context and every referenced record.
    unsafe { prepare_activation_candidate_root_inner(context) }
}

/// Validate the allocator and both inactive installers immediately before the
/// final mapping rewalk. Preserve the allocator generation in the report for
/// the post-seal stability check.
///
/// # Safety
/// The build, activation report, allocator and both installer records must
/// remain resident and stable throughout this read-only validation.
unsafe fn prepare_activation_installer_accounting_inner(context_address: u64) -> u32 {
    if !transition_record_valid(
        context_address,
        core::mem::size_of::<AddressSpaceBuildContext>(),
    ) {
        return ADDRESS_SPACE_BUILD_ERROR_INPUT;
    }
    // SAFETY: the aligned build context passed a complete-extent check.
    let context = unsafe {
        precondition_read::<AddressSpaceBuildContext>(context_address)
    };
    if context.flags != ADDRESS_SPACE_BUILD_CONTEXT_VALID
        || context.reserved != 0
        || !transition_record_valid(
            context.build_info,
            core::mem::size_of::<AddressSpaceBuildInfo>(),
        )
        || !transition_record_valid(
            context.activation_report,
            core::mem::size_of::<ActivationReportView>(),
        )
        || !transition_record_valid(
            context.direct_map_context,
            core::mem::size_of::<DirectMapInstallContext>(),
        )
        || !transition_record_valid(
            context.boot_map_context,
            core::mem::size_of::<BootMapContextView>(),
        )
    {
        return ADDRESS_SPACE_BUILD_ERROR_INPUT;
    }

    // SAFETY: all nested context and report records have validated extents.
    let build_info = unsafe {
        precondition_read::<AddressSpaceBuildInfo>(context.build_info)
    };
    let mut report = unsafe {
        precondition_read::<ActivationReportView>(context.activation_report)
    };
    let direct_context = unsafe {
        precondition_read::<DirectMapInstallContext>(context.direct_map_context)
    };
    let boot_context = unsafe {
        precondition_read::<BootMapContextView>(context.boot_map_context)
    };

    if build_info.flags != ADDRESS_SPACE_BUILD_FLAGS_COMPLETE {
        return ADDRESS_SPACE_BUILD_ERROR_INCOMPLETE;
    }
    let prepared_report_flags = ACTIVATION_REPORT_VALID
        | ACTIVATION_REPORT_ROOT_INACTIVE
        | ACTIVATION_REPORT_TLB_FLUSH_REQUIRED;
    if report.flags != prepared_report_flags
        && report.flags != (prepared_report_flags | ACTIVATION_REPORT_ALLOCATOR_STABLE)
    {
        return ADDRESS_SPACE_BUILD_ERROR_INPUT;
    }
    if direct_context.flags != TRANSITION_DIRECT_CONTEXT_VALID
        || direct_context.reserved != 0
        || boot_context.flags != TRANSITION_BOOT_CONTEXT_VALID
        || boot_context.reserved != 0
    {
        return ADDRESS_SPACE_BUILD_ERROR_INPUT;
    }

    if direct_context.page_allocator_info == 0
        || direct_context.page_allocator_info != boot_context.page_allocator_info
        || !transition_record_valid(
            direct_context.page_allocator_info,
            core::mem::size_of::<PageAllocatorInfo>(),
        )
    {
        return ADDRESS_SPACE_BUILD_ERROR_ALLOCATOR;
    }

    // SAFETY: the shared allocator record passed aligned-extent validation.
    let allocator = unsafe {
        precondition_read::<PageAllocatorInfo>(direct_context.page_allocator_info)
    };
    if allocator.flags != TRANSITION_ALLOCATOR_VALID
        || allocator.free_range_count > allocator.free_range_capacity
        || allocator.owner_count > allocator.owner_capacity
        || allocator.free_range_capacity == 0
        || allocator.owner_capacity == 0
        || allocator.free_ranges_pointer == 0
        || allocator.free_ranges_pointer & 7 != 0
        || allocator.owners_pointer == 0
        || allocator.owners_pointer & 7 != 0
    {
        return ADDRESS_SPACE_BUILD_ERROR_ALLOCATOR;
    }
    let Some(accounted_pages) = allocator.free_pages.checked_add(allocator.owned_pages) else {
        return ADDRESS_SPACE_BUILD_ERROR_ALLOCATOR;
    };
    if accounted_pages != allocator.total_pages || allocator.generation == 0 {
        return ADDRESS_SPACE_BUILD_ERROR_ALLOCATOR;
    }
    if report.flags & ACTIVATION_REPORT_ALLOCATOR_STABLE != 0
        && report.allocator_generation != allocator.generation
    {
        return ADDRESS_SPACE_BUILD_ERROR_ALLOCATOR;
    }

    if !transition_record_valid(
        direct_context.install_info,
        core::mem::size_of::<DirectMapInstallInfo>(),
    ) || !transition_record_valid(
        boot_context.install_info,
        core::mem::size_of::<BootMapInstallInfoView>(),
    ) {
        return ADDRESS_SPACE_BUILD_ERROR_ALLOCATOR;
    }
    // SAFETY: both installer records passed their aligned extent checks.
    let direct_install = unsafe {
        precondition_read::<DirectMapInstallInfo>(direct_context.install_info)
    };
    let boot_install = unsafe {
        precondition_read::<BootMapInstallInfoView>(boot_context.install_info)
    };

    if direct_install.flags
        != (DIRECT_MAP_INSTALL_INFO_VALID | DIRECT_MAP_INSTALL_INFO_BUILT_INACTIVE)
        || direct_install.last_error != 0
        || direct_install.reserved != 0
    {
        return ADDRESS_SPACE_BUILD_ERROR_ALLOCATOR;
    }
    if direct_install.root_physical != report.root_physical
        || direct_install.expected_4k_leaves != direct_install.committed_4k_leaves
        || direct_install.expected_2m_leaves != direct_install.committed_2m_leaves
        || direct_install.committed_bytes == 0
    {
        return ADDRESS_SPACE_BUILD_ERROR_INCOMPLETE;
    }
    if direct_install.allocator_generation == 0
        || direct_install.allocator_generation > allocator.generation
    {
        return ADDRESS_SPACE_BUILD_ERROR_ALLOCATOR;
    }

    if boot_install.flags
        != (TRANSITION_BOOT_INSTALL_VALID | TRANSITION_BOOT_INSTALL_BUILT_INACTIVE)
        || boot_install.last_error != 0
    {
        return ADDRESS_SPACE_BUILD_ERROR_ALLOCATOR;
    }
    if boot_install.plan_error != 0
        || boot_install.root_physical != report.root_physical
        || boot_install.expected_pages != boot_install.committed_pages
        || boot_install.committed_bytes == 0
    {
        return ADDRESS_SPACE_BUILD_ERROR_INCOMPLETE;
    }
    if boot_install.allocator_generation > allocator.generation
        || build_info.sealed_generation != allocator.generation
    {
        return ADDRESS_SPACE_BUILD_ERROR_ALLOCATOR;
    }

    report.allocator_generation = allocator.generation;
    report.flags |= ACTIVATION_REPORT_ALLOCATOR_STABLE;
    // SAFETY: the activation report passed writable aligned-extent validation.
    unsafe {
        core::ptr::write(
            context.activation_report as *mut ActivationReportView,
            report,
        );
    }
    0
}

/// SysV64 adapter for final inactive-installer and allocator accounting.
#[cfg(not(test))]
#[no_mangle]
pub unsafe extern "sysv64" fn address_space_activation_validate_installer_accounting(
    context: u64,
) -> u32 {
    // SAFETY: inner validation checks every nested record before reading it.
    unsafe { prepare_activation_installer_accounting_inner(context) }
}


/// Commit the READY report only after the paging-space seal and allocator
/// generation have both been re-read at the final activation boundary.
///
/// # Safety
/// The build context, activation report, paging-space record and allocator
/// records must remain resident and stable through this synchronous check.
unsafe fn publish_activation_ready_inner(context_address: u64) -> u32 {
    if !transition_record_valid(
        context_address,
        core::mem::size_of::<AddressSpaceBuildContext>(),
    ) {
        return ADDRESS_SPACE_BUILD_ERROR_INPUT;
    }
    // SAFETY: the aligned build context passed its complete-extent check.
    let context = unsafe {
        precondition_read::<AddressSpaceBuildContext>(context_address)
    };
    if context.flags != ADDRESS_SPACE_BUILD_CONTEXT_VALID
        || context.reserved != 0
        || !transition_record_valid(
            context.activation_report,
            core::mem::size_of::<ActivationReportView>(),
        )
        || !transition_record_valid(
            context.build_info,
            core::mem::size_of::<AddressSpaceBuildInfo>(),
        )
        || !transition_record_valid(
            context.paging_space_info,
            core::mem::size_of::<PagingSpaceInfo>(),
        )
        || !transition_record_valid(
            context.direct_map_context,
            core::mem::size_of::<DirectMapInstallContext>(),
        )
        || !transition_record_valid(
            context.boot_map_context,
            core::mem::size_of::<BootMapContextView>(),
        )
    {
        return ADDRESS_SPACE_BUILD_ERROR_INPUT;
    }

    // SAFETY: all context and report records passed aligned extent validation.
    let mut report = unsafe {
        precondition_read::<ActivationReportView>(context.activation_report)
    };
    let space_info = unsafe {
        precondition_read::<PagingSpaceInfo>(context.paging_space_info)
    };
    let direct = unsafe {
        precondition_read::<DirectMapInstallContext>(context.direct_map_context)
    };
    let boot = unsafe {
        precondition_read::<BootMapContextView>(context.boot_map_context)
    };
    if direct.flags != TRANSITION_DIRECT_CONTEXT_VALID
        || direct.reserved != 0
        || boot.flags != TRANSITION_BOOT_CONTEXT_VALID
        || boot.reserved != 0
        || direct.page_allocator_info == 0
        || direct.page_allocator_info != boot.page_allocator_info
        || !transition_record_valid(
            direct.page_allocator_info,
            core::mem::size_of::<PageAllocatorInfo>(),
        )
    {
        return ADDRESS_SPACE_BUILD_ERROR_STALE;
    }

    if space_info.flags
        != (PAGING_SPACE_FLAG_VALID
            | PAGING_SPACE_FLAG_SEALED
            | PAGING_SPACE_FLAG_TLB_FLUSH_REQUIRED)
    {
        return ADDRESS_SPACE_BUILD_ERROR_STALE;
    }
    if space_info.pcid != 0 {
        return ADDRESS_SPACE_BUILD_ERROR_TLB_POLICY;
    }

    // SAFETY: the common allocator record passed its aligned-extent check.
    let allocator = unsafe {
        precondition_read::<PageAllocatorInfo>(direct.page_allocator_info)
    };
    if allocator.flags != TRANSITION_ALLOCATOR_VALID
        || allocator.generation == 0
        || allocator.generation != report.allocator_generation
        || report.allocator_generation == 0
        || space_info.root_physical != report.root_physical
    {
        return ADDRESS_SPACE_BUILD_ERROR_STALE;
    }
    if report.flags
        & (ACTIVATION_REPORT_VALID
            | ACTIVATION_REPORT_ALLOCATOR_STABLE
            | ACTIVATION_REPORT_ROOT_INACTIVE
            | ACTIVATION_REPORT_TLB_FLUSH_REQUIRED
            | ACTIVATION_REPORT_BOOT_VERIFIED)
        != (ACTIVATION_REPORT_VALID
            | ACTIVATION_REPORT_ALLOCATOR_STABLE
            | ACTIVATION_REPORT_ROOT_INACTIVE
            | ACTIVATION_REPORT_TLB_FLUSH_REQUIRED
            | ACTIVATION_REPORT_BOOT_VERIFIED)
    {
        return ADDRESS_SPACE_BUILD_ERROR_STALE;
    }

    report.space_generation = space_info.generation;
    report.activation_generation = space_info.activation_generation;
    report.required_cr3_flush = 1;
    report.pcid = 0;
    report.flags |= ACTIVATION_REPORT_LEDGER_SEALED | ACTIVATION_REPORT_READY;
    report.last_error = ADDRESS_SPACE_BUILD_ERROR_NONE;

    // SAFETY: both records were validated as aligned, writable caller-owned
    // storage and have remained stable through the generation check.
    unsafe {
        core::ptr::write(
            context.activation_report as *mut ActivationReportView,
            report,
        );
        let build_info =
            &mut *(context.build_info as *mut AddressSpaceBuildInfo);
        build_info.last_error = ADDRESS_SPACE_BUILD_ERROR_NONE;
    }
    0
}

/// SysV64 adapter for the post-seal READY-report publication check.
#[cfg(not(test))]
#[no_mangle]
pub unsafe extern "sysv64" fn address_space_activation_publish_ready(
    context: u64,
) -> u32 {
    // SAFETY: the inner helper validates every nested record before reading it.
    unsafe { publish_activation_ready_inner(context) }
}


trait ActivationFinishPlatform {
    fn stage(&mut self, stage: u32);
    fn verify_direct_mappings(&mut self, context: u64) -> u32;
    fn verify_boot_mappings(&mut self, context: u64) -> u32;
    fn capture_transition_state(&mut self, state: u64) -> u32;
    fn verify_transition_preconditions(&mut self, context: u64, state: u64) -> u32;
    fn seal_paging_space(&mut self, info: u64, context: u64, generation: u64) -> u32;
}

trait ActivationEntryPlatform: ActivationFinishPlatform {
    fn prepare_report(&mut self, report: u64) -> u32;
    fn prepare_candidate_root(&mut self, context: u64) -> u32;
    fn validate_installer_accounting(&mut self, context: u64) -> u32;
    fn revalidate_ready_report(&mut self, context: u64) -> u32;
    fn complete_activation(&mut self, context: u64) -> u32;
}

#[cfg(not(test))]
struct NativeActivationFinishPlatform;

#[cfg(not(test))]
impl ActivationFinishPlatform for NativeActivationFinishPlatform {
    fn stage(&mut self, stage: u32) {
        // SAFETY: the BSP activation transaction owns this progress diagnostic.
        unsafe { address_space_build_range_set_stage(stage) };
    }

    fn verify_direct_mappings(&mut self, context: u64) -> u32 {
        // SAFETY: the activation caller keeps both direct-map records and the
        // candidate root stable through this independent read-only rewalk.
        unsafe { address_space_build_verify_direct_mappings(context) }
    }

    fn verify_boot_mappings(&mut self, context: u64) -> u32 {
        // SAFETY: the activation caller keeps boot-map records and the candidate
        // root stable through this independent read-only rewalk.
        unsafe { address_space_build_verify_boot_mappings(context) }
    }

    fn capture_transition_state(&mut self, state: u64) -> u32 {
        // SAFETY: state is a writable, 8-byte-aligned 144-byte local record.
        unsafe { arch_capture_transition_state(state) }
    }

    fn verify_transition_preconditions(&mut self, context: u64, state: u64) -> u32 {
        // SAFETY: the build context and captured state stay resident until the
        // generation-sealed precondition audit completes.
        unsafe { address_space_build_verify_transition_preconditions(context, state) }
    }

    fn seal_paging_space(&mut self, info: u64, context: u64, generation: u64) -> u32 {
        // SAFETY: the paging-space API rechecks both metadata records under its
        // global mutation lock before atomically publishing the sealed state.
        unsafe { paging_space_seal_for_activation(info, context, generation) }
    }
}

#[cfg(not(test))]
impl ActivationEntryPlatform for NativeActivationFinishPlatform {
    fn prepare_report(&mut self, report: u64) -> u32 {
        // SAFETY: the public entry checks the report's aligned extent first.
        unsafe { prepare_activation_report_inner(report) }
    }

    fn prepare_candidate_root(&mut self, context: u64) -> u32 {
        // SAFETY: the candidate helper validates all nested records before reading.
        unsafe { prepare_activation_candidate_root_inner(context) }
    }

    fn validate_installer_accounting(&mut self, context: u64) -> u32 {
        // SAFETY: the accounting helper validates all nested installer records.
        unsafe { prepare_activation_installer_accounting_inner(context) }
    }

    fn revalidate_ready_report(&mut self, context: u64) -> u32 {
        // SAFETY: the idempotent verifier validates the context and generation records.
        unsafe { address_space_activation_report_revalidate(context) }
    }

    fn complete_activation(&mut self, context: u64) -> u32 {
        // SAFETY: the finalizer retains the build context and nested records
        // throughout rewalk, fresh-state capture, seal and READY publication.
        unsafe { finish_activation_inner(self, context) }
    }
}


/// Complete the final inactive-root audit and publish activation readiness.
///
/// Mapping rewalks, continuation capture, transition preconditions and the
/// paging-space seal are deliberately ordered here so no caller can publish
/// READY after only a subset has completed.
///
/// # Safety
/// The build context and all referenced paging, allocator, installer and
/// activation-report records must remain resident and stable throughout the
/// operation. The target root must remain inactive.
unsafe fn finish_activation_inner<P: ActivationFinishPlatform>(
    platform: &mut P,
    context_address: u64,
) -> u32 {
    if !transition_record_valid(
        context_address,
        core::mem::size_of::<AddressSpaceBuildContext>(),
    ) {
        return ADDRESS_SPACE_BUILD_ERROR_INPUT;
    }
    // SAFETY: the caller context passed aligned extent and overflow checks.
    let context = unsafe {
        precondition_read::<AddressSpaceBuildContext>(context_address)
    };
    if context.flags != ADDRESS_SPACE_BUILD_CONTEXT_VALID
        || context.reserved != 0
        || !transition_record_valid(
            context.activation_report,
            core::mem::size_of::<ActivationReportView>(),
        )
        || !transition_record_valid(
            context.paging_space_info,
            core::mem::size_of::<PagingSpaceInfo>(),
        )
        || !transition_record_valid(
            context.paging_space_context,
            core::mem::size_of::<PagingSpaceContext>(),
        )
    {
        return ADDRESS_SPACE_BUILD_ERROR_INPUT;
    }

    if platform.verify_direct_mappings(context_address) != 0
        || platform.verify_boot_mappings(context_address) != 0
    {
        return ADDRESS_SPACE_BUILD_ERROR_VERIFY;
    }

    // SAFETY: the activation-report pointer passed aligned-extent validation.
    let mut report = unsafe {
        precondition_read::<ActivationReportView>(context.activation_report)
    };
    report.flags |= ACTIVATION_REPORT_BOOT_VERIFIED;
    // SAFETY: this is caller-owned writable report storage retained by context.
    unsafe {
        core::ptr::write(
            context.activation_report as *mut ActivationReportView,
            report,
        );
    }
    platform.stage(3);

    let mut transition_state = AlignedBspTransitionState(BspTransitionState::default());
    let transition_state_address =
        &mut transition_state.0 as *mut BspTransitionState as u64;
    if transition_state_address & 7 != 0
        || platform.capture_transition_state(transition_state_address) != 0
    {
        return ADDRESS_SPACE_BUILD_ERROR_INPUT;
    }
    platform.stage(4);

    let precondition_status = platform.verify_transition_preconditions(
        context_address,
        transition_state_address,
    );
    if precondition_status != 0 {
        return precondition_status;
    }
    platform.stage(5);

    // SAFETY: both paging-space records passed aligned-extent validation.
    let space_info = unsafe {
        precondition_read::<PagingSpaceInfo>(context.paging_space_info)
    };
    if space_info.flags & PAGING_SPACE_FLAG_VALID == 0 {
        return ADDRESS_SPACE_BUILD_ERROR_STALE;
    }
    let seal_status = platform.seal_paging_space(
        context.paging_space_info,
        context.paging_space_context,
        space_info.generation,
    );
    if seal_status != 0 {
        return ADDRESS_SPACE_BUILD_ERROR_ACTIVATION;
    }
    platform.stage(6);

    let publish_status = unsafe {
        publish_activation_ready_inner(context_address)
    };
    if publish_status != 0 {
        return publish_status;
    }
    platform.stage(7);
    0
}

/// SysV64 activation-finalization adapter called after candidate and installer checks.
#[cfg(not(test))]
#[no_mangle]
pub unsafe extern "sysv64" fn address_space_activation_finish(
    context: u64,
) -> u32 {
    let mut platform = NativeActivationFinishPlatform;
    // SAFETY: the inner routine validates its context; nested records are
    // required to remain stable for this complete activation audit.
    unsafe { finish_activation_inner(&mut platform, context) }
}


/// Record a post-reset activation failure in both caller-owned status records.
///
/// # Safety
/// The report and build-info pointers must have passed complete aligned-extent
/// checks and remain writable for this synchronous error publication.
unsafe fn record_activation_failure_inner(
    report_address: u64,
    build_info_address: u64,
    status: u32,
) {
    // SAFETY: both records were validated by the public activation entry.
    let mut report = unsafe {
        core::ptr::read(report_address as *const ActivationReportView)
    };
    report.flags &= !ACTIVATION_REPORT_READY;
    report.last_error = status;
    unsafe {
        core::ptr::write(report_address as *mut ActivationReportView, report);
    }

    // SAFETY: build-info is validated and retained by the same caller.
    let mut build_info = unsafe {
        core::ptr::read(build_info_address as *const AddressSpaceBuildInfo)
    };
    build_info.last_error = status;
    unsafe {
        core::ptr::write(
            build_info_address as *mut AddressSpaceBuildInfo,
            build_info,
        );
    }
}

/// Coordinate report reset/idempotence, candidate eligibility, installer
/// accounting and the final rewalk/precondition/seal sequence.
///
/// # Safety
/// The aligned build context, build-info and activation report records must
/// remain resident and stable throughout the synchronous transaction.
unsafe fn prepare_activation_inner<P: ActivationEntryPlatform>(
    platform: &mut P,
    context_address: u64,
) -> u32 {
    if !transition_record_valid(
        context_address,
        core::mem::size_of::<AddressSpaceBuildContext>(),
    ) {
        return ADDRESS_SPACE_BUILD_ERROR_INPUT;
    }

    // SAFETY: the context passed alignment and complete-extent validation.
    let context = unsafe {
        core::ptr::read(context_address as *const AddressSpaceBuildContext)
    };
    if context.flags != ADDRESS_SPACE_BUILD_CONTEXT_VALID
        || context.reserved != 0
        || !transition_record_valid(
            context.build_info,
            core::mem::size_of::<AddressSpaceBuildInfo>(),
        )
        || !transition_record_valid(
            context.activation_report,
            core::mem::size_of::<ActivationReportView>(),
        )
    {
        return ADDRESS_SPACE_BUILD_ERROR_INPUT;
    }

    let report_status = platform.prepare_report(context.activation_report);
    if report_status == 1 {
        // An exact READY record is idempotent only while its live generation
        // and inactive-root identity remain unchanged.
        if platform.revalidate_ready_report(context_address) != 0 {
            // SAFETY: both status records were validated before report preparation.
            unsafe {
                record_activation_failure_inner(
                    context.activation_report,
                    context.build_info,
                    ADDRESS_SPACE_BUILD_ERROR_STALE,
                );
            }
            return ADDRESS_SPACE_BUILD_ERROR_STALE;
        }
        return 0;
    }
    if report_status != 0 {
        return ADDRESS_SPACE_BUILD_ERROR_INPUT;
    }

    platform.stage(1);

    let candidate_status = platform.prepare_candidate_root(context_address);
    if candidate_status != 0 {
        let status = match candidate_status {
            ADDRESS_SPACE_BUILD_ERROR_INCOMPLETE => ADDRESS_SPACE_BUILD_ERROR_INCOMPLETE,
            ADDRESS_SPACE_BUILD_ERROR_ACTIVE_ROOT => ADDRESS_SPACE_BUILD_ERROR_ACTIVE_ROOT,
            ADDRESS_SPACE_BUILD_ERROR_TLB_POLICY => ADDRESS_SPACE_BUILD_ERROR_TLB_POLICY,
            _ => ADDRESS_SPACE_BUILD_ERROR_INPUT,
        };
        // SAFETY: both status records were validated before report preparation.
        unsafe {
            record_activation_failure_inner(
                context.activation_report,
                context.build_info,
                status,
            );
        }
        return status;
    }

    let accounting_status = platform.validate_installer_accounting(context_address);
    if accounting_status != 0 {
        let status = match accounting_status {
            ADDRESS_SPACE_BUILD_ERROR_INCOMPLETE => ADDRESS_SPACE_BUILD_ERROR_INCOMPLETE,
            ADDRESS_SPACE_BUILD_ERROR_ALLOCATOR => ADDRESS_SPACE_BUILD_ERROR_ALLOCATOR,
            _ => ADDRESS_SPACE_BUILD_ERROR_INPUT,
        };
        // SAFETY: both status records were validated before report preparation.
        unsafe {
            record_activation_failure_inner(
                context.activation_report,
                context.build_info,
                status,
            );
        }
        return status;
    }

    let status = platform.complete_activation(context_address);
    if status != 0 {
        // Preserve the finalizer's established public status code.
        // SAFETY: both status records were validated before report preparation.
        unsafe {
            record_activation_failure_inner(
                context.activation_report,
                context.build_info,
                status,
            );
        }
        return status;
    }
    0
}

/// SysV64 public activation entry for the inactive-root readiness gate.
///
/// # Safety
/// The caller must retain the build context, report, build-info and every
/// referenced paging record until the activation-readiness transaction returns.
#[cfg(not(test))]
#[no_mangle]
pub unsafe extern "sysv64" fn address_space_build_prepare_activation(
    context: u64,
) -> u32 {
    let mut platform = NativeActivationFinishPlatform;
    // SAFETY: the coordinator validates the context before reading nested records.
    unsafe { prepare_activation_inner(&mut platform, context) }
}

trait ActivationReportCurrentPlatform {
    fn validate_space_pair(&mut self, info: u64, context: u64) -> u32;
}

#[cfg(not(test))]
struct NativeActivationReportCurrentPlatform;

#[cfg(not(test))]
impl ActivationReportCurrentPlatform for NativeActivationReportCurrentPlatform {
    fn validate_space_pair(&mut self, info: u64, context: u64) -> u32 {
        // SAFETY: the caller validates both paging-space record extents.
        unsafe { paging_space_validate_pair(info, context) }
    }
}

/// Revalidate an exact READY report against live paging, allocator and root state.
///
/// # Safety
/// The context and all paging-space, paging-info, allocator and report records
/// must remain resident and stable during validation.
unsafe fn verify_activation_report_current_inner<P: ActivationReportCurrentPlatform>(
    platform: &mut P,
    context_address: u64,
) -> u32 {
    if !transition_record_valid(
        context_address,
        core::mem::size_of::<AddressSpaceBuildContext>(),
    ) {
        return ADDRESS_SPACE_BUILD_ERROR_STALE;
    }
    // SAFETY: the build context passed its aligned extent and overflow checks.
    let context = unsafe {
        precondition_read::<AddressSpaceBuildContext>(context_address)
    };
    if context.flags != ADDRESS_SPACE_BUILD_CONTEXT_VALID
        || context.reserved != 0
        || !transition_record_valid(context.activation_report, core::mem::size_of::<ActivationReportView>())
        || !transition_record_valid(context.paging_space_info, core::mem::size_of::<PagingSpaceInfo>())
        || !transition_record_valid(context.paging_space_context, core::mem::size_of::<PagingSpaceContext>())
        || !transition_record_valid(context.direct_map_context, core::mem::size_of::<DirectMapInstallContext>())
        || !transition_record_valid(context.boot_map_context, core::mem::size_of::<BootMapContextView>())
    {
        return ADDRESS_SPACE_BUILD_ERROR_STALE;
    }

    if platform.validate_space_pair(context.paging_space_info, context.paging_space_context) != 0 {
        return ADDRESS_SPACE_BUILD_ERROR_STALE;
    }

    // SAFETY: the pair validator accepted these aligned, bounded records.
    let report = unsafe {
        precondition_read::<ActivationReportView>(context.activation_report)
    };
    let space_info = unsafe {
        precondition_read::<PagingSpaceInfo>(context.paging_space_info)
    };
    let space_context = unsafe {
        precondition_read::<PagingSpaceContext>(context.paging_space_context)
    };
    let direct = unsafe {
        precondition_read::<DirectMapInstallContext>(context.direct_map_context)
    };
    let boot = unsafe {
        precondition_read::<BootMapContextView>(context.boot_map_context)
    };

    if !transition_record_valid(direct.page_allocator_info, core::mem::size_of::<PageAllocatorInfo>())
        || direct.page_allocator_info != boot.page_allocator_info
        || direct.flags != TRANSITION_DIRECT_CONTEXT_VALID
        || direct.reserved != 0
        || boot.flags != TRANSITION_BOOT_CONTEXT_VALID
        || boot.reserved != 0
        || space_context.flags != PAGING_SPACE_CONTEXT_VALID
        || space_context.reserved != 0
        || report.flags != ACTIVATION_REPORT_READY_FLAGS
        || report.required_cr3_flush != 1
        || report.pcid != 0
        || space_info.flags != (PAGING_SPACE_FLAG_VALID | PAGING_SPACE_FLAG_SEALED | PAGING_SPACE_FLAG_TLB_FLUSH_REQUIRED)
        || space_info.pcid != 0
        || space_info.generation != report.space_generation
        || space_info.activation_generation != report.activation_generation
        || space_info.root_physical != report.root_physical
    {
        return ADDRESS_SPACE_BUILD_ERROR_STALE;
    }

    // SAFETY: direct/boot context equality and the allocator extent were checked.
    let allocator = unsafe {
        precondition_read::<PageAllocatorInfo>(direct.page_allocator_info)
    };
    if allocator.flags != TRANSITION_ALLOCATOR_VALID
        || allocator.generation != report.allocator_generation
        || allocator.generation == 0
        || !transition_record_valid(space_context.target_paging_info, core::mem::size_of::<PagingInfo>())
        || !transition_record_valid(space_context.active_paging_info, core::mem::size_of::<PagingInfo>())
        || space_context.target_paging_info == space_context.active_paging_info
    {
        return ADDRESS_SPACE_BUILD_ERROR_STALE;
    }
    // SAFETY: both paging records passed aligned-extent validation.
    let target = unsafe {
        precondition_read::<PagingInfo>(space_context.target_paging_info)
    };
    let active = unsafe {
        precondition_read::<PagingInfo>(space_context.active_paging_info)
    };
    if target.flags & PAGING_FLAG_VALID == 0
        || active.flags & PAGING_FLAG_VALID == 0
        || target.root_physical != space_info.root_physical
        || target.root_physical == active.root_physical
    {
        return ADDRESS_SPACE_BUILD_ERROR_STALE;
    }
    0
}

/// SysV64 wrapper for idempotent activation-report revalidation.
#[cfg(not(test))]
#[no_mangle]
pub unsafe extern "sysv64" fn address_space_activation_report_revalidate(
    context: u64,
) -> u32 {
    let mut platform = NativeActivationReportCurrentPlatform;
    // SAFETY: the caller retains every context and backing record until return.
    unsafe { verify_activation_report_current_inner(&mut platform, context) }
}
trait AddressSpaceSealPlatform: DirectMapRewalkPlatform {
    fn verify_boot_mappings(&mut self, context: u64) -> u32;
    fn verify_direct_mappings(&mut self, context: u64) -> u32;
    fn register_inactive_root(&mut self, root_set: u64, descriptor: u64) -> u32;
}

#[cfg(not(test))]
impl TransitionCpuPlatform for NativeTransitionRangePlatform {
    fn validate_space_pair(&mut self, info: u64, context: u64) -> u32 {
        // SAFETY: The verifier validates both record pointers and keeps the
        // paging-space metadata stable until the pair validator returns.
        unsafe { paging_space_validate_pair(info, context) }
    }

    fn read_rflags(&mut self) -> u64 {
        let rflags: u64;
        // SAFETY: PUSHFQ/POP reads the live flags without modifying them.
        unsafe {
            core::arch::asm!(
                "pushfq",
                "pop {}",
                out(reg) rflags,
                options(nomem, nostack, preserves_flags),
            );
        }
        rflags
    }

    fn read_control_registers(&mut self) -> TransitionControlRegisters {
        let (cr0, cr3, cr4, efer_low, efer_high): (u64, u64, u64, u32, u32);
        // SAFETY: This kernel-only verifier runs at CPL0; these operations
        // read control registers and IA32_EFER without changing CPU state.
        unsafe {
            core::arch::asm!("mov {}, cr0", out(reg) cr0, options(nomem, nostack, preserves_flags));
            core::arch::asm!("mov {}, cr3", out(reg) cr3, options(nomem, nostack, preserves_flags));
            core::arch::asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack, preserves_flags));
            core::arch::asm!(
                "rdmsr",
                in("ecx") 0xC000_0080u32,
                out("eax") efer_low,
                out("edx") efer_high,
                options(nomem, nostack, preserves_flags),
            );
        }
        TransitionControlRegisters {
            cr0,
            cr3,
            cr4,
            efer: (u64::from(efer_high) << 32) | u64::from(efer_low),
        }
    }

    fn read_msr(&mut self, index: u32) -> u64 {
        let (low, high): (u32, u32);
        // SAFETY: The caller requests one of the fixed segment-base MSRs
        // validated by this kernel's BSP transition-state ABI.
        unsafe {
            core::arch::asm!(
                "rdmsr",
                in("ecx") index,
                out("eax") low,
                out("edx") high,
                options(nomem, nostack, preserves_flags),
            );
        }
        (u64::from(high) << 32) | u64::from(low)
    }
}

#[cfg(not(test))]
impl TransitionDescriptorPlatform for NativeTransitionRangePlatform {
    fn read_descriptor_registers(&mut self) -> LiveDescriptorRegisters {
        let mut gdtr = [0u8; 10];
        let mut idtr = [0u8; 10];
        let (tr_selector, cs_selector, ss_selector, ds_selector, es_selector, fs_selector, gs_selector):
            (u16, u16, u16, u16, u16, u16, u16);
        // SAFETY: SGDT/SIDT store ten-byte descriptor-register images in
        // these local buffers. STR and segment moves only read selectors.
        unsafe {
            core::arch::asm!("sgdt [{}]", in(reg) gdtr.as_mut_ptr(), options(nostack, preserves_flags));
            core::arch::asm!("sidt [{}]", in(reg) idtr.as_mut_ptr(), options(nostack, preserves_flags));
            core::arch::asm!("str {0:x}", out(reg) tr_selector, options(nomem, nostack, preserves_flags));
            core::arch::asm!("mov {0:x}, cs", out(reg) cs_selector, options(nomem, nostack, preserves_flags));
            core::arch::asm!("mov {0:x}, ss", out(reg) ss_selector, options(nomem, nostack, preserves_flags));
            core::arch::asm!("mov {0:x}, ds", out(reg) ds_selector, options(nomem, nostack, preserves_flags));
            core::arch::asm!("mov {0:x}, es", out(reg) es_selector, options(nomem, nostack, preserves_flags));
            core::arch::asm!("mov {0:x}, fs", out(reg) fs_selector, options(nomem, nostack, preserves_flags));
            core::arch::asm!("mov {0:x}, gs", out(reg) gs_selector, options(nomem, nostack, preserves_flags));
        }
        // SAFETY: The buffers contain packed ten-byte SGDT/SIDT images;
        // unaligned reads match the architectural encoding.
        let gdtr_limit = unsafe { core::ptr::read_unaligned(gdtr.as_ptr().cast::<u16>()) };
        let gdtr_base = unsafe { core::ptr::read_unaligned(gdtr.as_ptr().add(2).cast::<u64>()) };
        let idtr_limit = unsafe { core::ptr::read_unaligned(idtr.as_ptr().cast::<u16>()) };
        let idtr_base = unsafe { core::ptr::read_unaligned(idtr.as_ptr().add(2).cast::<u64>()) };
        LiveDescriptorRegisters {
            gdtr_limit, gdtr_base, idtr_limit, idtr_base, tr_selector,
            cs_selector, ss_selector, ds_selector, es_selector, fs_selector, gs_selector,
        }
    }
}

#[cfg(not(test))]
impl TransitionPreconditionsPlatform for NativeTransitionRangePlatform {
    fn lock_try_acquire(&mut self) -> bool {
        // SAFETY: IF is checked by the caller before acquiring the mutation lock.
        unsafe { paging_global_lock_try_acquire() == 1 }
    }

    fn lock_release(&mut self) {
        // SAFETY: The caller releases only a lock it acquired.
        unsafe { paging_global_lock_release() };
    }

    fn validate_root_set_locked(&mut self, root_set: u64) -> u32 {
        // SAFETY: The root-set record stays resident while the mutation lock is held.
        unsafe { paging_root_set_validate_locked(root_set) }
    }

    fn verify_fault_path(&mut self, context: u64, state: u64) -> u32 {
        // SAFETY: Forwarded contract; the fault-path verifier independently
        // validates the captured transition state and all referenced records.
        unsafe { address_space_build_verify_fault_path(context, state) }
    }
}

#[cfg(not(test))]
impl AddressSpaceSealPlatform for NativeTransitionRangePlatform {
    fn verify_boot_mappings(&mut self, context: u64) -> u32 {
        // SAFETY: The seal caller keeps all boot-map, paging and range records
        // resident for the duration of the independent rewalk.
        unsafe { address_space_build_verify_boot_mappings(context) }
    }

    fn verify_direct_mappings(&mut self, context: u64) -> u32 {
        // SAFETY: The seal caller keeps all direct-map, paging and range records
        // resident for the duration of the independent rewalk.
        unsafe { address_space_build_verify_direct_mappings(context) }
    }

    fn register_inactive_root(&mut self, root_set: u64, descriptor: u64) -> u32 {
        // SAFETY: The root-set and source descriptor remain resident until the
        // existing registration API has copied the descriptor into the set.
        unsafe { paging_root_set_register_inactive(root_set, descriptor) }
    }
}

#[cfg(test)]
static mut TEST_TRANSITION_RANGE_STAGE: u32 = 0;

fn set_transition_stage(stage: u32) {
    #[cfg(not(test))]
    {
        // SAFETY: The caller runs with IF=0, serializing this diagnostic update
        // with the single-CPU transition continuity audit.
        unsafe { address_space_build_range_set_stage(stage) };
    }
    #[cfg(test)]
    {
        // SAFETY: Unit tests serialize calls with TEST_TRANSITION_RANGE_LOCK.
        unsafe {
            core::ptr::addr_of_mut!(TEST_TRANSITION_RANGE_STAGE).write_volatile(stage);
        }
    }
}

fn verify_range<P: TransitionRangePlatform>(
    platform: &mut P,
    request: TransitionRangeRequest,
) -> u32 {
    set_transition_stage(80);

    if platform.interrupts_enabled()
        || request.cache_policy == 0
        || request.cache_policy & 7 != 0
        || request.paging_info == 0
        || request.paging_info & 7 != 0
        || request.table_resolver == 0
        || request.length == 0
        || request.policy_flags & !ADDRESS_SPACE_TRANSITION_MAP_KNOWN != 0
        || request.policy_flags
            & (ADDRESS_SPACE_TRANSITION_MAP_WRITE | ADDRESS_SPACE_TRANSITION_MAP_READ_ONLY)
            == (ADDRESS_SPACE_TRANSITION_MAP_WRITE | ADDRESS_SPACE_TRANSITION_MAP_READ_ONLY)
        || request.policy_flags
            & (ADDRESS_SPACE_TRANSITION_MAP_NX | ADDRESS_SPACE_TRANSITION_MAP_EXEC)
            == (ADDRESS_SPACE_TRANSITION_MAP_NX | ADDRESS_SPACE_TRANSITION_MAP_EXEC)
    {
        return ADDRESS_SPACE_BUILD_ERROR_INPUT;
    }

    set_transition_stage(81);
    let Some(raw_end) = request.virtual_base.checked_add(request.length) else {
        return ADDRESS_SPACE_BUILD_ERROR_VERIFY;
    };
    let aligned_start = request.virtual_base & !(PAGE_SIZE - 1);
    let Some(rounded_end) = raw_end.checked_add(PAGE_SIZE - 1) else {
        return ADDRESS_SPACE_BUILD_ERROR_VERIFY;
    };
    let aligned_end = rounded_end & !(PAGE_SIZE - 1);
    if aligned_end <= aligned_start {
        return ADDRESS_SPACE_BUILD_ERROR_VERIFY;
    }

    // Re-read PAT and MTRR state once for this independently requested range.
    if platform.verify_live_cache_snapshot(request.cache_policy) != 0 {
        return ADDRESS_SPACE_BUILD_ERROR_VERIFY;
    }

    set_transition_stage(82);
    let mut page = aligned_start;
    while page < aligned_end {
        let mut result = PagingResult::default();
        if platform.walk(
            request.paging_info,
            page,
            request.table_resolver,
            request.resolver_cookie,
            &mut result,
        ) != 0
        {
            return ADDRESS_SPACE_BUILD_ERROR_VERIFY;
        }

        set_transition_stage(83);
        let effective_flags = result.effective_flags;
        if effective_flags & PAGING_RESULT_PRESENT == 0
            || effective_flags & PAGING_RESULT_USER != 0
        {
            return ADDRESS_SPACE_BUILD_ERROR_VERIFY;
        }

        set_transition_stage(84);
        if result.physical_address != page {
            return ADDRESS_SPACE_BUILD_ERROR_VERIFY;
        }

        set_transition_stage(85);
        let leaf_forbidden = if result.page_size == PAGE_SIZE {
            LEAF_FORBIDDEN_4K
        } else if request.policy_flags & ADDRESS_SPACE_TRANSITION_MAP_ALLOW_LARGE != 0
            && (result.page_size == LARGE_PAGE_SIZE_2M
                || result.page_size == LARGE_PAGE_SIZE_1G)
        {
            LEAF_FORBIDDEN_LARGE
        } else {
            return ADDRESS_SPACE_BUILD_ERROR_VERIFY;
        };
        if result.leaf_entry & leaf_forbidden != 0 {
            return ADDRESS_SPACE_BUILD_ERROR_VERIFY;
        }

        set_transition_stage(86);
        if request.policy_flags & ADDRESS_SPACE_TRANSITION_MAP_WRITE != 0
            && effective_flags & PAGING_RESULT_WRITABLE == 0
        {
            return ADDRESS_SPACE_BUILD_ERROR_VERIFY;
        }
        if request.policy_flags & ADDRESS_SPACE_TRANSITION_MAP_READ_ONLY != 0
            && effective_flags & PAGING_RESULT_WRITABLE != 0
        {
            return ADDRESS_SPACE_BUILD_ERROR_VERIFY;
        }
        if request.policy_flags & ADDRESS_SPACE_TRANSITION_MAP_NX != 0
            && effective_flags & PAGING_RESULT_NO_EXECUTE == 0
        {
            return ADDRESS_SPACE_BUILD_ERROR_VERIFY;
        }
        if request.policy_flags & ADDRESS_SPACE_TRANSITION_MAP_EXEC != 0
            && effective_flags & PAGING_RESULT_NO_EXECUTE != 0
        {
            return ADDRESS_SPACE_BUILD_ERROR_VERIFY;
        }

        set_transition_stage(87);
        if platform.range_is_wb(request.cache_policy, page, PAGE_SIZE) != 0 {
            return ADDRESS_SPACE_BUILD_ERROR_VERIFY;
        }

        set_transition_stage(88);
        let Some(next_page) = page.checked_add(PAGE_SIZE) else {
            return ADDRESS_SPACE_BUILD_ERROR_VERIFY;
        };
        page = next_page;
    }

    0
}

/// Verify every page touched by a transition-critical range in an inactive root.
///
/// # Safety
/// The paging record, table resolver/cookie, cache-policy snapshot and backing
/// records must remain valid and stable for the duration of the call. The
/// caller must disable maskable interrupts and retain exclusive use of the
/// inactive root while verification runs.
#[no_mangle]
pub unsafe extern "sysv64" fn address_space_transition_verify_range_rust(
    paging_info: u64,
    table_resolver: u64,
    resolver_cookie: u64,
    virtual_base: u64,
    length: u64,
    policy_flags: u32,
    cache_policy: u64,
) -> u32 {
    #[cfg(not(test))]
    {
        let mut platform = NativeTransitionRangePlatform;
        let request = TransitionRangeRequest {
            paging_info,
            table_resolver,
            resolver_cookie,
            virtual_base,
            length,
            policy_flags,
            cache_policy,
        };
        verify_range(&mut platform, request)
    }
    #[cfg(test)]
    {
        let _ = (
            paging_info,
            table_resolver,
            resolver_cookie,
            virtual_base,
            length,
            policy_flags,
            cache_policy,
        );
        ADDRESS_SPACE_BUILD_ERROR_INPUT
    }
}


const ADDRESS_SPACE_BUILD_CONTEXT_VALID: u32 = 1;
const ADDRESS_SPACE_BUILD_FLAG_VALID: u32 = 1 << 0;
const ADDRESS_SPACE_BUILD_FLAG_STARTED: u32 = 1 << 1;
const ADDRESS_SPACE_BUILD_FLAG_DIRECT_OK: u32 = 1 << 2;
const ADDRESS_SPACE_BUILD_FLAG_BOOT_OK: u32 = 1 << 3;
const ADDRESS_SPACE_BUILD_FLAG_SEALED: u32 = 1 << 5;
const ADDRESS_SPACE_BUILD_FLAG_LEDGER_OK: u32 = 1 << 6;
const ADDRESS_SPACE_BUILD_FLAGS_COMPLETE: u32 =
    ADDRESS_SPACE_BUILD_FLAG_VALID
        | ADDRESS_SPACE_BUILD_FLAG_STARTED
        | ADDRESS_SPACE_BUILD_FLAG_DIRECT_OK
        | ADDRESS_SPACE_BUILD_FLAG_BOOT_OK
        | ADDRESS_SPACE_BUILD_FLAG_SEALED
        | ADDRESS_SPACE_BUILD_FLAG_LEDGER_OK;
const ADDRESS_SPACE_BUILD_ERROR_INCOMPLETE: u32 = 6;
const ADDRESS_SPACE_BUILD_ERROR_ACTIVE_ROOT: u32 = 12;
const ADDRESS_SPACE_BUILD_ERROR_TLB_POLICY: u32 = 13;
const ACTIVATION_REPORT_VALID: u32 = 1 << 0;
const ACTIVATION_REPORT_READY: u32 = 1 << 1;
const ACTIVATION_REPORT_LEDGER_SEALED: u32 = 1 << 2;
const ACTIVATION_REPORT_ALLOCATOR_STABLE: u32 = 1 << 3;
const ACTIVATION_REPORT_ROOT_INACTIVE: u32 = 1 << 4;
const ACTIVATION_REPORT_TLB_FLUSH_REQUIRED: u32 = 1 << 5;
const ACTIVATION_REPORT_BOOT_VERIFIED: u32 = 1 << 6;
const ACTIVATION_REPORT_READY_FLAGS: u32 = ACTIVATION_REPORT_VALID
    | ACTIVATION_REPORT_READY
    | ACTIVATION_REPORT_LEDGER_SEALED
    | ACTIVATION_REPORT_ALLOCATOR_STABLE
    | ACTIVATION_REPORT_ROOT_INACTIVE
    | ACTIVATION_REPORT_TLB_FLUSH_REQUIRED
    | ACTIVATION_REPORT_BOOT_VERIFIED;
const ACTIVATION_REPORT_PREPARE_ERROR: u32 = u32::MAX;
const BSP_TRANSITION_STATE_FLAG_VALID: u32 = 1;
const BSP_GDT_BYTE_SIZE: u64 = 56;
const BSP_IDT_BYTE_SIZE: u64 = 4096;
const PAGING_SPACE_CONTEXT_VALID: u32 = 1;
const BSP_KERNEL_CS_SELECTOR: u16 = 0x08;
const BSP_KERNEL_DS_SELECTOR: u16 = 0x10;
const BSP_TSS_SELECTOR: u16 = 0x28;
const BSP_GDT_TSS_DESCRIPTOR_OFFSET: u64 = 40;
const BSP_GDT_CODE_DESCRIPTOR: u64 = 0x00AF_9B00_0000_FFFF;
const BSP_GDT_DATA_DESCRIPTOR: u64 = 0x00CF_9300_0000_FFFF;
const BSP_GDT_USER_DATA_DESCRIPTOR: u64 = 0x00CF_F300_0000_FFFF;
const BSP_GDT_USER_CODE_DESCRIPTOR: u64 = 0x00AF_FB00_0000_FFFF;
const BSP_GDT_TSS_ACCESS_BUSY: u8 = 0x8B;
const BSP_IDT_ENTRY_COUNT: u64 = 256;
const BSP_IDT_GATE_BYTES: u64 = 16;
const BSP_IDT_INTERRUPT_GATE_ATTR: u8 = 0x8E;
const BSP_IDT_USER_GATE_ATTR: u8 = 0xEE;
const BSP_USER_SYSCALL_VECTOR: u64 = 0x80;
const BSP_TSS_SIZE: u64 = 104;
const BSP_TSS_LIMIT: u16 = 103;
const BSP_TSS_STACK_BYTES: u64 = 16 * 1024;

#[repr(C)]
#[derive(Clone, Copy, Default)]
#[allow(dead_code)]
pub(crate) struct AddressSpaceBuildInfo {
    pub(crate) flags: u32,
    pub(crate) last_error: u32,
    pub(crate) root_physical: u64,
    pub(crate) direct_error: u32,
    pub(crate) boot_error: u32,
    pub(crate) sealed_generation: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct ActivationReportView {
    pub(crate) flags: u32,
    pub(crate) last_error: u32,
    pub(crate) root_physical: u64,
    pub(crate) space_generation: u64,
    pub(crate) allocator_generation: u64,
    pub(crate) activation_generation: u64,
    pub(crate) required_cr3_flush: u32,
    pub(crate) pcid: u32,
}

const _: () = {
    assert!(core::mem::size_of::<ActivationReportView>() == 48);
};
#[repr(C)]
#[derive(Clone, Copy, Default)]
#[allow(dead_code)]
pub(crate) struct AddressSpaceBuildContext {
    pub(crate) direct_map_context: u64,
    pub(crate) boot_map_context: u64,
    pub(crate) build_info: u64,
    pub(crate) flags: u32,
    pub(crate) reserved: u32,
    pub(crate) paging_space_info: u64,
    pub(crate) paging_space_context: u64,
    pub(crate) activation_report: u64,
    pub(crate) root_set: u64,
    pub(crate) root_descriptor: u64,
    pub(crate) mapping_owner_context: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct BootMapPlanView {
    flags: u32,
    last_error: u32,
    range_count: u32,
    range_capacity: u32,
    level_count: u32,
    reserved: u32,
    ranges_pointer: u64,
    total_pages: u64,
    total_bytes: u64,
    table_pages: u64,
    kernel_pages: u64,
    loader_pages: u64,
    acpi_pages: u64,
    framebuffer_pages: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct BootMapRangeView {
    base: u64,
    length: u64,
    map_flags: u32,
    owner_id: u32,
}

const BOOT_MAP_FLAG_VALID: u32 = 1;
const BOOT_MAP_MAX_RANGES: u32 = MEMORY_MAP_MAX_RANGES + 8;
const BOOT_TABLE_COOKIE_VALID: u32 = 1;
const BOOT_TABLE_MAX_TRACKED: u32 = 256;
const BOOT_ACCESS_REGISTRY_MAX: u64 = 256;
const BOOT_ACCESS_RESERVED_MAPPINGS: u64 = 5;
const BOOT_PREFLIGHT_MODE_MISMATCH: u32 = 0xFFFF_FFFE;
const BOOT_MAP_RANGE_BYTES: u64 = 24;

const _: () = {
    assert!(core::mem::size_of::<BootMapPlanView>() == 88);
    assert!(core::mem::size_of::<BootMapRangeView>() == 24);
};

#[repr(C)]
#[derive(Clone, Copy, Default)]
#[allow(dead_code)]
struct BootMapContextView {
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

/// Packed two-byte alignment matches the ten-byte SGDT/SIDT images in the
/// existing 144-byte transition-state ABI.
#[repr(C, packed(2))]
#[derive(Clone, Copy, Default)]
#[allow(dead_code)]
struct BspTransitionState {
    flags: u32,
    reserved: u32,
    rip: u64,
    rsp: u64,
    rflags: u64,
    gdtr_limit: u16,
    gdtr_base: u64,
    gdtr_reserved: [u8; 6],
    idtr_limit: u16,
    idtr_base: u64,
    idtr_reserved: [u8; 6],
    tr_selector: u16,
    tr_reserved: [u8; 6],
    cs_selector: u16,
    ss_selector: u16,
    ds_selector: u16,
    es_selector: u16,
    fs_selector: u16,
    gs_selector: u16,
    tail_reserved: u32,
    cr0: u64,
    cr3: u64,
    cr4: u64,
    efer: u64,
    fs_base: u64,
    gs_base: u64,
    kernel_gs_base: u64,
}

#[repr(align(8))]
struct AlignedBspTransitionState(BspTransitionState);

const _: () = {
    assert!(core::mem::size_of::<AddressSpaceBuildInfo>() == 32);
    assert!(core::mem::size_of::<AddressSpaceBuildContext>() == 80);
    assert!(core::mem::size_of::<BootMapContextView>() == 120);
    assert!(core::mem::size_of::<BspTransitionState>() == 144);
    assert!(core::mem::offset_of!(BspTransitionState, gdtr_limit) == 32);
    assert!(core::mem::offset_of!(BspTransitionState, gdtr_base) == 34);
    assert!(core::mem::offset_of!(BspTransitionState, idtr_limit) == 48);
    assert!(core::mem::offset_of!(BspTransitionState, idtr_base) == 50);
    assert!(core::mem::offset_of!(BspTransitionState, tr_selector) == 64);
    assert!(core::mem::offset_of!(BspTransitionState, cr0) == 88);
    assert!(core::mem::offset_of!(BspTransitionState, kernel_gs_base) == 136);
};

fn transition_record_valid(address: u64, length: usize) -> bool {
    address != 0
        && address & 7 == 0
        && address.checked_add(length as u64).is_some()
}


/// Validate that the conservative boot-map page-table bound fits both the
/// shared allocation journal and the final active-root access registry.
///
/// Returns BOOT_PREFLIGHT_MODE_MISMATCH when plan depth disagrees with the
/// inactive root; all malformed allocator/capacity records use the existing
/// address-space allocator error.
///
/// # Safety
/// The build, boot-map, direct-map, paging and allocation-cookie records must
/// remain resident and stable for the duration of the validation.
unsafe fn validate_boot_table_capacity_inner(build_address: u64) -> u32 {
    if !transition_record_valid(
        build_address,
        core::mem::size_of::<AddressSpaceBuildContext>(),
    ) {
        return ADDRESS_SPACE_BUILD_ERROR_ALLOCATOR;
    }
    // SAFETY: the build context passed aligned-pointer and complete-extent checks.
    let build = unsafe {
        precondition_read::<AddressSpaceBuildContext>(build_address)
    };
    if build.flags != ADDRESS_SPACE_BUILD_CONTEXT_VALID || build.reserved != 0
        || !transition_record_valid(
            build.boot_map_context,
            core::mem::size_of::<BootMapContextView>(),
        )
        || !transition_record_valid(
            build.direct_map_context,
            core::mem::size_of::<DirectMapInstallContext>(),
        )
    {
        return ADDRESS_SPACE_BUILD_ERROR_ALLOCATOR;
    }

    // SAFETY: both install contexts passed their aligned extent checks.
    let boot = unsafe {
        precondition_read::<BootMapContextView>(build.boot_map_context)
    };
    let direct = unsafe {
        precondition_read::<DirectMapInstallContext>(build.direct_map_context)
    };
    if boot.flags != TRANSITION_BOOT_CONTEXT_VALID
        || boot.reserved != 0
        || direct.flags != TRANSITION_DIRECT_CONTEXT_VALID
        || direct.reserved != 0
        || boot.target_paging_info == 0
        || boot.target_paging_info != direct.target_paging_info
        || !transition_record_valid(
            boot.target_paging_info,
            core::mem::size_of::<PagingInfo>(),
        )
        || !transition_record_valid(
            boot.plan_info,
            core::mem::size_of::<BootMapPlanView>(),
        )
        || !transition_record_valid(
            direct.table_alloc_context,
            core::mem::size_of::<TableAllocContext>(),
        )
    {
        return ADDRESS_SPACE_BUILD_ERROR_ALLOCATOR;
    }

    // SAFETY: each record passed pointer-alignment and extent validation.
    let paging = unsafe {
        precondition_read::<PagingInfo>(boot.target_paging_info)
    };
    let plan = unsafe {
        precondition_read::<BootMapPlanView>(boot.plan_info)
    };
    let table_alloc = unsafe {
        precondition_read::<TableAllocContext>(direct.table_alloc_context)
    };
    if plan.flags & BOOT_MAP_FLAG_VALID == 0
        || plan.last_error != 0
        || plan.reserved != 0
    {
        return ADDRESS_SPACE_BUILD_ERROR_ALLOCATOR;
    }
    if plan.level_count != paging.level_count {
        return BOOT_PREFLIGHT_MODE_MISMATCH;
    }
    if table_alloc.reserved != 0
        || !transition_record_valid(
            table_alloc.allocate_cookie,
            core::mem::size_of::<TableAllocCookie>(),
        )
    {
        return ADDRESS_SPACE_BUILD_ERROR_ALLOCATOR;
    }

    // SAFETY: the table-allocation cookie passed its aligned extent check.
    let cookie = unsafe {
        precondition_read::<TableAllocCookie>(table_alloc.allocate_cookie)
    };
    if cookie.flags != BOOT_TABLE_COOKIE_VALID
        || cookie.reserved != 0
        || cookie.table_capacity == 0
        || cookie.table_capacity > BOOT_TABLE_MAX_TRACKED
        || cookie.table_count > cookie.table_capacity
    {
        return ADDRESS_SPACE_BUILD_ERROR_ALLOCATOR;
    }

    let Some(required_tables) =
        plan.table_pages.checked_add(u64::from(cookie.table_count))
    else {
        return ADDRESS_SPACE_BUILD_ERROR_ALLOCATOR;
    };
    if required_tables > u64::from(cookie.table_capacity)
        || required_tables > BOOT_ACCESS_REGISTRY_MAX - BOOT_ACCESS_RESERVED_MAPPINGS
    {
        return ADDRESS_SPACE_BUILD_ERROR_ALLOCATOR;
    }
    0
}

/// SysV64 entry used by the remaining NASM inactive-root builder.
///
/// # Safety
/// The build context and all records it references must remain resident and
/// stable until the read-only preflight completes.
#[cfg(not(test))]
#[no_mangle]
pub unsafe extern "sysv64" fn address_space_build_validate_boot_table_capacity(
    build_context: u64,
) -> u32 {
    // SAFETY: the inner routine validates every referenced record before reading it.
    unsafe { validate_boot_table_capacity_inner(build_context) }
}

/// Reset a stale activation report or identify an exact previously-ready report.
///
/// # Safety
/// The report pointer must name a writable 48-byte kernel record and remain
/// stable for the duration of the call.
unsafe fn prepare_activation_report_inner(report_address: u64) -> u32 {
    if !transition_record_valid(
        report_address,
        core::mem::size_of::<ActivationReportView>(),
    ) {
        return ACTIVATION_REPORT_PREPARE_ERROR;
    }
    // SAFETY: the complete aligned report extent passed validation above.
    let report = unsafe { precondition_read::<ActivationReportView>(report_address) };
    if report.flags == ACTIVATION_REPORT_READY_FLAGS {
        return 1;
    }
    // SAFETY: caller contract guarantees the validated report is writable.
    unsafe {
        core::ptr::write(
            report_address as *mut ActivationReportView,
            ActivationReportView {
                flags: ACTIVATION_REPORT_VALID,
                ..ActivationReportView::default()
            },
        );
    }
    0
}

/// SysV64 report-preparation helper used by activation orchestration.
///
/// # Safety
/// `report` must point to a writable activation-report record.
#[cfg(not(test))]
#[no_mangle]
pub unsafe extern "sysv64" fn address_space_activation_report_prepare(report: u64) -> u32 {
    // SAFETY: inner routine validates the pointer and complete extent.
    unsafe { prepare_activation_report_inner(report) }
}
fn transition_bytes_are_zero(bytes: [u8; 6]) -> bool {
    bytes.iter().all(|byte| *byte == 0)
}

fn transition_selector_valid(selector: u16, limit: u16, required: bool) -> bool {
    if selector == 0 {
        return !required;
    }
    if selector & 7 != 0 {
        return false;
    }
    let base = u64::from(selector & !7);
    base.checked_add(7)
        .map(|last| last <= u64::from(limit))
        .unwrap_or(false)
}

fn transition_tss_selector_valid(selector: u16, limit: u16) -> bool {
    if selector == 0 || selector & 7 != 0 {
        return false;
    }
    let base = u64::from(selector & !7);
    base.checked_add(15)
        .map(|last| last <= u64::from(limit))
        .unwrap_or(false)
}

unsafe fn verify_transition_state_inner<P: TransitionRangePlatform>(
    platform: &mut P,
    context_address: u64,
    state_address: u64,
) -> u32 {
    if context_address == 0
        || context_address & 7 != 0
        || state_address == 0
        || state_address & 7 != 0
        || context_address.checked_add(core::mem::size_of::<AddressSpaceBuildContext>() as u64).is_none()
        || state_address.checked_add(core::mem::size_of::<BspTransitionState>() as u64).is_none()
    {
        return ADDRESS_SPACE_BUILD_ERROR_INPUT;
    }

    set_transition_stage(50);
    // SAFETY: The caller keeps both aligned records readable for the duration
    // of the transition-state verification call.
    let context = unsafe { core::ptr::read(context_address as *const AddressSpaceBuildContext) };
    let state = unsafe { core::ptr::read_unaligned(state_address as *const BspTransitionState) };

    let state_flags = state.flags;
    let state_reserved = state.reserved;
    let state_tail_reserved = state.tail_reserved;
    let state_gdtr_reserved = state.gdtr_reserved;
    let state_idtr_reserved = state.idtr_reserved;
    let state_tr_reserved = state.tr_reserved;
    let state_rflags = state.rflags;
    let state_rip = state.rip;
    let state_rsp = state.rsp;
    let state_gdtr_limit = state.gdtr_limit;
    let state_idtr_limit = state.idtr_limit;
    let state_gdtr_base = state.gdtr_base;
    let state_idtr_base = state.idtr_base;
    let state_tr_selector = state.tr_selector;
    let state_cs_selector = state.cs_selector;
    let state_ss_selector = state.ss_selector;
    let state_ds_selector = state.ds_selector;
    let state_es_selector = state.es_selector;
    let state_fs_selector = state.fs_selector;
    let state_gs_selector = state.gs_selector;

    if state_flags != BSP_TRANSITION_STATE_FLAG_VALID
        || state_reserved != 0
        || state_tail_reserved != 0
        || !transition_bytes_are_zero(state_gdtr_reserved)
        || !transition_bytes_are_zero(state_idtr_reserved)
        || !transition_bytes_are_zero(state_tr_reserved)
        || state_rflags & (1 << 9) != 0
        || state_rip == 0
        || state_rsp == 0
    {
        return ADDRESS_SPACE_BUILD_ERROR_INPUT;
    }

    set_transition_stage(51);
    if state_gdtr_limit < (BSP_GDT_BYTE_SIZE - 1) as u16 {
        return ADDRESS_SPACE_BUILD_ERROR_INPUT;
    }
    set_transition_stage(71);
    if u64::from(state_idtr_limit) + 1 != BSP_IDT_BYTE_SIZE {
        return ADDRESS_SPACE_BUILD_ERROR_INPUT;
    }
    set_transition_stage(72);
    if state_gdtr_base == 0 {
        return ADDRESS_SPACE_BUILD_ERROR_INPUT;
    }
    set_transition_stage(73);
    if state_idtr_base == 0 {
        return ADDRESS_SPACE_BUILD_ERROR_INPUT;
    }
    set_transition_stage(74);
    set_transition_stage(61);

    if !transition_tss_selector_valid(state_tr_selector, state_gdtr_limit) {
        return ADDRESS_SPACE_BUILD_ERROR_INPUT;
    }
    set_transition_stage(62);
    set_transition_stage(63);
    if !transition_selector_valid(state_cs_selector, state_gdtr_limit, true) {
        return ADDRESS_SPACE_BUILD_ERROR_INPUT;
    }
    set_transition_stage(64);
    if !transition_selector_valid(state_ss_selector, state_gdtr_limit, true) {
        return ADDRESS_SPACE_BUILD_ERROR_INPUT;
    }
    set_transition_stage(65);
    if !transition_selector_valid(state_ds_selector, state_gdtr_limit, false) {
        return ADDRESS_SPACE_BUILD_ERROR_INPUT;
    }
    set_transition_stage(66);
    if !transition_selector_valid(state_es_selector, state_gdtr_limit, false) {
        return ADDRESS_SPACE_BUILD_ERROR_INPUT;
    }
    set_transition_stage(67);
    if !transition_selector_valid(state_fs_selector, state_gdtr_limit, false) {
        return ADDRESS_SPACE_BUILD_ERROR_INPUT;
    }
    set_transition_stage(68);
    if !transition_selector_valid(state_gs_selector, state_gdtr_limit, false) {
        return ADDRESS_SPACE_BUILD_ERROR_INPUT;
    }
    set_transition_stage(52);

    if context.flags != ADDRESS_SPACE_BUILD_CONTEXT_VALID || context.reserved != 0 {
        return ADDRESS_SPACE_BUILD_ERROR_INPUT;
    }
    if !transition_record_valid(
        context.build_info,
        core::mem::size_of::<AddressSpaceBuildInfo>(),
    ) {
        return ADDRESS_SPACE_BUILD_ERROR_INPUT;
    }
    // SAFETY: The build-info record passed alignment and end-overflow checks.
    let build_info = unsafe {
        core::ptr::read(context.build_info as *const AddressSpaceBuildInfo)
    };
    if build_info.flags != ADDRESS_SPACE_BUILD_FLAGS_COMPLETE {
        return ADDRESS_SPACE_BUILD_ERROR_INCOMPLETE;
    }
    set_transition_stage(53);

    if !transition_record_valid(
        context.paging_space_context,
        core::mem::size_of::<PagingSpaceContext>(),
    ) {
        return ADDRESS_SPACE_BUILD_ERROR_INPUT;
    }
    // SAFETY: The paging-space context is aligned and has a checked extent.
    let space_context = unsafe {
        core::ptr::read(context.paging_space_context as *const PagingSpaceContext)
    };
    if space_context.flags != PAGING_SPACE_CONTEXT_VALID
        || space_context.reserved != 0
        || !transition_record_valid(space_context.target_paging_info, core::mem::size_of::<PagingInfo>())
        || !transition_record_valid(space_context.active_paging_info, core::mem::size_of::<PagingInfo>())
    {
        return ADDRESS_SPACE_BUILD_ERROR_INPUT;
    }
    // SAFETY: Both paging records passed alignment and extent checks.
    let target_paging = unsafe {
        core::ptr::read(space_context.target_paging_info as *const PagingInfo)
    };
    let active_paging = unsafe {
        core::ptr::read(space_context.active_paging_info as *const PagingInfo)
    };
    if target_paging.flags & PAGING_FLAG_VALID == 0
        || active_paging.flags & PAGING_FLAG_VALID == 0
    {
        return ADDRESS_SPACE_BUILD_ERROR_INPUT;
    }
    if space_context.target_paging_info == space_context.active_paging_info
        || target_paging.root_physical == active_paging.root_physical
    {
        return ADDRESS_SPACE_BUILD_ERROR_ACTIVE_ROOT;
    }
    set_transition_stage(54);

    if !transition_record_valid(
        context.direct_map_context,
        core::mem::size_of::<DirectMapInstallContext>(),
    ) {
        return ADDRESS_SPACE_BUILD_ERROR_INPUT;
    }
    // SAFETY: The direct-map install context passed its extent checks.
    let direct_map = unsafe {
        core::ptr::read(context.direct_map_context as *const DirectMapInstallContext)
    };
    if direct_map.target_paging_info != space_context.target_paging_info
        || !transition_record_valid(
            direct_map.cache_policy_info,
            core::mem::size_of::<CachePolicyInfo>(),
        )
    {
        return ADDRESS_SPACE_BUILD_ERROR_INPUT;
    }
    let cache_policy = direct_map.cache_policy_info;
    if platform.verify_live_cache_snapshot(cache_policy) != 0 {
        return ADDRESS_SPACE_BUILD_ERROR_VERIFY;
    }

    if !transition_record_valid(context.boot_map_context, core::mem::size_of::<BootMapContextView>()) {
        return ADDRESS_SPACE_BUILD_ERROR_INPUT;
    }
    // SAFETY: The boot-map context has a checked, aligned 120-byte extent.
    let boot_map = unsafe {
        core::ptr::read(context.boot_map_context as *const BootMapContextView)
    };
    if boot_map.flags != 1
        || boot_map.reserved != 0
        || boot_map.target_paging_info != space_context.target_paging_info
    {
        return ADDRESS_SPACE_BUILD_ERROR_INPUT;
    }
    set_transition_stage(55);

    if target_paging.root_physical != build_info.root_physical {
        return ADDRESS_SPACE_BUILD_ERROR_INCOMPLETE;
    }
    if space_context.table_resolver == 0 {
        return ADDRESS_SPACE_BUILD_ERROR_INPUT;
    }
    set_transition_stage(56);

    let requests = [
        (state_rip, 1, ADDRESS_SPACE_TRANSITION_MAP_READ_ONLY | ADDRESS_SPACE_TRANSITION_MAP_EXEC),
        (state_rsp, 8, ADDRESS_SPACE_TRANSITION_MAP_WRITE | ADDRESS_SPACE_TRANSITION_MAP_NX),
        (
            state_gdtr_base,
            u64::from(state_gdtr_limit) + 1,
            ADDRESS_SPACE_TRANSITION_MAP_WRITE | ADDRESS_SPACE_TRANSITION_MAP_NX,
        ),
        (
            state_idtr_base,
            BSP_IDT_BYTE_SIZE,
            ADDRESS_SPACE_TRANSITION_MAP_WRITE | ADDRESS_SPACE_TRANSITION_MAP_NX,
        ),
    ];
    for (index, (base, length, policy_flags)) in requests.into_iter().enumerate() {
        let result = verify_range(
            platform,
            TransitionRangeRequest {
                paging_info: space_context.target_paging_info,
                table_resolver: space_context.table_resolver,
                resolver_cookie: space_context.resolver_cookie,
                virtual_base: base,
                length,
                policy_flags,
                cache_policy,
            },
        );
        if result != 0 {
            return ADDRESS_SPACE_BUILD_ERROR_VERIFY;
        }
        set_transition_stage(57 + index as u32);
    }
    0
}

/// Verify the captured BSP continuation and descriptor-table storage in the
/// prepared inactive root without changing active paging or descriptor state.
///
/// # Safety
/// The context and state records, and every referenced backing record, must
/// remain readable and stable for the duration of the call.
#[cfg(not(test))]
#[no_mangle]
pub unsafe extern "sysv64" fn address_space_build_verify_transition_state(
    context: u64,
    state: u64,
) -> u32 {
    let mut platform = NativeTransitionRangePlatform;
    // SAFETY: Forwarded caller contract. The native adapter runs only in the
    // kernel and uses the existing paging/cache-policy record interfaces.
    unsafe { verify_transition_state_inner(&mut platform, context, state) }
}


/// Reconcile the captured CPU paging mode and segment-base MSRs with the live
/// active root, then prove each non-null FS/GS base is mapped in the candidate.
///
/// # Safety
/// Both pointers and all records referenced by the build and paging-space
/// contexts must remain readable and stable for the duration of the call.
unsafe fn verify_cpu_state_inner<P: TransitionCpuPlatform>(
    platform: &mut P,
    context_address: u64,
    state_address: u64,
) -> u32 {
    if context_address == 0
        || context_address & 7 != 0
        || state_address == 0
        || state_address & 7 != 0
        || context_address.checked_add(core::mem::size_of::<AddressSpaceBuildContext>() as u64).is_none()
        || state_address.checked_add(core::mem::size_of::<BspTransitionState>() as u64).is_none()
    {
        return ADDRESS_SPACE_BUILD_ERROR_INPUT;
    }

    // SAFETY: The caller keeps the aligned context and transition-state image
    // readable for this verification call.
    let context = unsafe { core::ptr::read(context_address as *const AddressSpaceBuildContext) };
    let state = unsafe { core::ptr::read_unaligned(state_address as *const BspTransitionState) };
    let state_flags = state.flags;
    let state_reserved = state.reserved;
    let state_tail_reserved = state.tail_reserved;
    let state_rflags = state.rflags;
    let state_cr0 = state.cr0;
    let state_cr3 = state.cr3;
    let state_cr4 = state.cr4;
    let state_efer = state.efer;
    let fs_base = state.fs_base;
    let gs_base = state.gs_base;
    let kernel_gs_base = state.kernel_gs_base;

    if state_flags != BSP_TRANSITION_STATE_FLAG_VALID
        || state_reserved != 0
        || state_tail_reserved != 0
    {
        return ADDRESS_SPACE_BUILD_ERROR_INPUT;
    }
    if context.flags != ADDRESS_SPACE_BUILD_CONTEXT_VALID || context.reserved != 0 {
        return ADDRESS_SPACE_BUILD_ERROR_INPUT;
    }
    if !transition_record_valid(
        context.build_info,
        core::mem::size_of::<AddressSpaceBuildInfo>(),
    )
    {
        return ADDRESS_SPACE_BUILD_ERROR_INPUT;
    }

    // SAFETY: Build-info passed pointer alignment and extent validation.
    let build_info = unsafe {
        core::ptr::read(context.build_info as *const AddressSpaceBuildInfo)
    };
    if build_info.flags != ADDRESS_SPACE_BUILD_FLAGS_COMPLETE {
        return ADDRESS_SPACE_BUILD_ERROR_INCOMPLETE;
    }

    if !transition_record_valid(
        context.paging_space_context,
        core::mem::size_of::<PagingSpaceContext>(),
    ) || !transition_record_valid(
        context.paging_space_info,
        core::mem::size_of::<PagingSpaceInfo>(),
    )
    {
        return ADDRESS_SPACE_BUILD_ERROR_INPUT;
    }

    let pair_status = platform.validate_space_pair(
        context.paging_space_info,
        context.paging_space_context,
    );
    if pair_status != 0 {
        return ADDRESS_SPACE_BUILD_ERROR_STALE;
    }

    // SAFETY: The pair validator accepted both records and their paging
    // pointers; the caller keeps those records stable for this operation.
    let space_context = unsafe {
        core::ptr::read(context.paging_space_context as *const PagingSpaceContext)
    };
    let space_info = unsafe {
        core::ptr::read(context.paging_space_info as *const PagingSpaceInfo)
    };
    if space_context.flags != 1
        || space_context.reserved != 0
        || space_context.table_resolver == 0
        || !transition_record_valid(
            space_context.target_paging_info,
            core::mem::size_of::<PagingInfo>(),
        )
        || !transition_record_valid(
            space_context.active_paging_info,
            core::mem::size_of::<PagingInfo>(),
        )
        || space_info.flags & PAGING_SPACE_FLAG_VALID == 0
        || space_info.pcid != 0
    {
        return ADDRESS_SPACE_BUILD_ERROR_INPUT;
    }

    // SAFETY: The paging records passed alignment and extent checks above.
    let target_paging = unsafe {
        core::ptr::read(space_context.target_paging_info as *const PagingInfo)
    };
    let active_paging = unsafe {
        core::ptr::read(space_context.active_paging_info as *const PagingInfo)
    };

    if !transition_record_valid(
        context.direct_map_context,
        core::mem::size_of::<DirectMapInstallContext>(),
    ) {
        return ADDRESS_SPACE_BUILD_ERROR_INPUT;
    }
    // SAFETY: The direct-map install context passed its aligned extent check.
    let direct_map = unsafe {
        core::ptr::read(context.direct_map_context as *const DirectMapInstallContext)
    };
    if direct_map.target_paging_info != space_context.target_paging_info
        || !transition_record_valid(
            direct_map.cache_policy_info,
            core::mem::size_of::<CachePolicyInfo>(),
        )
    {
        return ADDRESS_SPACE_BUILD_ERROR_INPUT;
    }
    let cache_policy = direct_map.cache_policy_info;
    if platform.verify_live_cache_snapshot(cache_policy) != 0 {
        return ADDRESS_SPACE_BUILD_ERROR_STALE;
    }

    if !transition_record_valid(
        context.boot_map_context,
        core::mem::size_of::<BootMapContextView>(),
    ) {
        return ADDRESS_SPACE_BUILD_ERROR_INPUT;
    }
    // SAFETY: The boot-map context view has a validated 120-byte extent.
    let boot_map = unsafe {
        core::ptr::read(context.boot_map_context as *const BootMapContextView)
    };
    if boot_map.flags != 1
        || boot_map.reserved != 0
        || boot_map.target_paging_info != space_context.target_paging_info
    {
        return ADDRESS_SPACE_BUILD_ERROR_INPUT;
    }

    if target_paging.root_physical != build_info.root_physical {
        return ADDRESS_SPACE_BUILD_ERROR_INCOMPLETE;
    }

    // The pair validator re-reads live CR0/CR3/CR4/EFER and verifies the
    // active snapshot. The capture must still agree with that same snapshot.
    if platform.read_rflags() & (1 << 9) != 0 {
        return ADDRESS_SPACE_BUILD_ERROR_CPU_MODE;
    }
    if state_rflags & (1 << 9) != 0 {
        return ADDRESS_SPACE_BUILD_ERROR_INPUT;
    }
    let live_controls = platform.read_control_registers();
    if state_cr0 != active_paging.cr0
        || state_cr3 != active_paging.cr3_raw
        || state_cr4 != active_paging.cr4
        || state_efer != active_paging.efer
        || live_controls.cr0 != state_cr0
        || live_controls.cr3 != state_cr3
        || live_controls.cr4 != state_cr4
        || live_controls.efer != state_efer
    {
        return ADDRESS_SPACE_BUILD_ERROR_STALE;
    }

    const CR0_PE: u64 = 1 << 0;
    const CR0_WP: u64 = 1 << 16;
    const CR0_PG: u64 = 1 << 31;
    const CR4_PAE: u64 = 1 << 5;
    const CR4_PGE: u64 = 1 << 7;
    const CR4_LA57: u64 = 1 << 12;
    const CR4_PCIDE: u64 = 1 << 17;
    const EFER_LME: u64 = 1 << 8;
    const EFER_LMA: u64 = 1 << 10;
    const EFER_NXE: u64 = 1 << 11;

    let required_cr0 = CR0_PE | CR0_WP | CR0_PG;
    if state_cr0 & required_cr0 != required_cr0
        || state_cr4 & CR4_PAE == 0
        || state_efer & (EFER_LME | EFER_LMA | EFER_NXE)
            != (EFER_LME | EFER_LMA | EFER_NXE)
        || active_paging.flags & (PAGING_FLAG_WRITE_PROTECT | PAGING_FLAG_NXE)
            != (PAGING_FLAG_WRITE_PROTECT | PAGING_FLAG_NXE)
    {
        return ADDRESS_SPACE_BUILD_ERROR_CPU_MODE;
    }

    match target_paging.level_count {
        4 if state_cr4 & CR4_LA57 == 0
            && target_paging.flags & PAGING_FLAG_LA57 == 0 => {}
        5 if state_cr4 & CR4_LA57 != 0
            && target_paging.flags & PAGING_FLAG_LA57 != 0 => {}
        _ => return ADDRESS_SPACE_BUILD_ERROR_CPU_MODE,
    }

    let pge = state_cr4 & CR4_PGE != 0;
    if pge != (target_paging.flags & PAGING_FLAG_GLOBAL_PAGES != 0) {
        return ADDRESS_SPACE_BUILD_ERROR_CPU_MODE;
    }

    let physical_bits = active_paging.physical_address_bits;
    if !(32..=52).contains(&physical_bits) {
        return ADDRESS_SPACE_BUILD_ERROR_CPU_MODE;
    }
    let physical_mask = ((1u64 << physical_bits) - 1) & !(PAGE_SIZE - 1);
    if state_cr3 & physical_mask != active_paging.root_physical {
        return ADDRESS_SPACE_BUILD_ERROR_STALE;
    }
    if state_cr3 >> physical_bits != 0 {
        return ADDRESS_SPACE_BUILD_ERROR_CPU_MODE;
    }

    let pcide = state_cr4 & CR4_PCIDE != 0;
    if pcide != (target_paging.flags & PAGING_FLAG_PCID != 0)
        || state_cr3 & (1 << 63) != 0
        || state_cr3 & 0x7 != 0
        || (target_paging.flags & PAGING_FLAG_PCID != 0 && state_cr3 & 0xFFF != 0)
        || (target_paging.flags & PAGING_FLAG_PCID == 0 && state_cr3 & 0xFE0 != 0)
    {
        return ADDRESS_SPACE_BUILD_ERROR_CPU_MODE;
    }

    let mode_flags = PAGING_FLAG_NXE
        | PAGING_FLAG_LA57
        | PAGING_FLAG_PCID
        | PAGING_FLAG_WRITE_PROTECT
        | PAGING_FLAG_GLOBAL_PAGES
        | PAGING_FLAG_PAGE_1G;
    if (target_paging.flags ^ active_paging.flags) & mode_flags != 0 {
        return ADDRESS_SPACE_BUILD_ERROR_CPU_MODE;
    }

    if platform.read_msr(0xC000_0100) != fs_base
        || platform.read_msr(0xC000_0101) != gs_base
        || platform.read_msr(0xC000_0102) != kernel_gs_base
    {
        return ADDRESS_SPACE_BUILD_ERROR_STALE;
    }

    for base in [fs_base, gs_base, kernel_gs_base] {
        if base == 0 {
            continue;
        }
        let status = verify_range(
            platform,
            TransitionRangeRequest {
                paging_info: space_context.target_paging_info,
                table_resolver: space_context.table_resolver,
                resolver_cookie: space_context.resolver_cookie,
                virtual_base: base,
                length: 1,
                policy_flags: ADDRESS_SPACE_TRANSITION_MAP_NX
                    | ADDRESS_SPACE_TRANSITION_MAP_ALLOW_LARGE,
                cache_policy,
            },
        );
        if status != 0 {
            return ADDRESS_SPACE_BUILD_ERROR_VERIFY;
        }
    }

    0
}

/// Verify live CPU mode and segment-base state against the captured BSP image.
///
/// # Safety
/// The context, transition-state, paging-space, install and cache-policy
/// records must remain readable and stable for the duration of the call.
#[cfg(not(test))]
#[no_mangle]
pub unsafe extern "sysv64" fn address_space_build_verify_cpu_state(
    context: u64,
    state: u64,
) -> u32 {
    let mut platform = NativeTransitionRangePlatform;
    // SAFETY: The caller keeps the inactive root and every referenced snapshot
    // stable, with maskable interrupts disabled.
    unsafe { verify_cpu_state_inner(&mut platform, context, state) }
}


unsafe fn descriptor_read_u8(base: u64, offset: u64) -> Option<u8> {
    let address = base.checked_add(offset)?;
    // SAFETY: The caller has validated the containing descriptor extent and
    // candidate-root mapping before reading these CPU-owned bytes.
    Some(unsafe { core::ptr::read(address as *const u8) })
}

unsafe fn descriptor_read_u16(base: u64, offset: u64) -> Option<u16> {
    let address = base.checked_add(offset)?;
    // SAFETY: The containing extent has been validated; x86 descriptor fields
    // are byte-packed and therefore read without alignment assumptions.
    Some(unsafe { core::ptr::read_unaligned(address as *const u16) })
}

unsafe fn descriptor_read_u32(base: u64, offset: u64) -> Option<u32> {
    let address = base.checked_add(offset)?;
    // SAFETY: The caller has validated the containing descriptor extent.
    Some(unsafe { core::ptr::read_unaligned(address as *const u32) })
}

unsafe fn descriptor_read_u64(base: u64, offset: u64) -> Option<u64> {
    let address = base.checked_add(offset)?;
    // SAFETY: The caller has validated the containing descriptor extent.
    Some(unsafe { core::ptr::read_unaligned(address as *const u64) })
}

fn descriptor_ranges_overlap(a: u64, a_len: u64, b: u64, b_len: u64) -> bool {
    let Some(a_end) = a.checked_add(a_len) else {
        return true;
    };
    let Some(b_end) = b.checked_add(b_len) else {
        return true;
    };
    a < b_end && b < a_end
}


unsafe fn verify_descriptor_state_inner<P: TransitionDescriptorPlatform>(
    platform: &mut P,
    context_address: u64,
    state_address: u64,
) -> u32 {
    if context_address == 0
        || context_address & 7 != 0
        || state_address == 0
        || state_address & 7 != 0
        || context_address.checked_add(core::mem::size_of::<AddressSpaceBuildContext>() as u64).is_none()
        || state_address.checked_add(core::mem::size_of::<BspTransitionState>() as u64).is_none()
    {
        return ADDRESS_SPACE_BUILD_ERROR_INPUT;
    }

    if platform.read_rflags() & (1 << 9) != 0 {
        return ADDRESS_SPACE_BUILD_ERROR_CPU_MODE;
    }

    // SAFETY: The caller keeps both aligned records readable during the audit.
    let context = unsafe {
        core::ptr::read(context_address as *const AddressSpaceBuildContext)
    };
    let state = unsafe {
        core::ptr::read_unaligned(state_address as *const BspTransitionState)
    };
    let gdtr_limit = state.gdtr_limit;
    let gdtr_base = state.gdtr_base;
    let idtr_limit = state.idtr_limit;
    let idtr_base = state.idtr_base;
    let tr_selector = state.tr_selector;
    let cs_selector = state.cs_selector;
    let ss_selector = state.ss_selector;
    let ds_selector = state.ds_selector;
    let es_selector = state.es_selector;
    let fs_selector = state.fs_selector;
    let gs_selector = state.gs_selector;

    let live = platform.read_descriptor_registers();
    if live.gdtr_limit != gdtr_limit
        || live.gdtr_base != gdtr_base
        || live.idtr_limit != idtr_limit
        || live.idtr_base != idtr_base
        || live.tr_selector != tr_selector
        || live.cs_selector != cs_selector
        || live.ss_selector != ss_selector
        || live.ds_selector != ds_selector
        || live.es_selector != es_selector
        || live.fs_selector != fs_selector
        || live.gs_selector != gs_selector
    {
        return ADDRESS_SPACE_BUILD_ERROR_VERIFY;
    }

    let transition_status = unsafe {
        verify_transition_state_inner(platform, context_address, state_address)
    };
    if transition_status != 0 {
        return transition_status;
    }

    let cpu_status = unsafe {
        verify_cpu_state_inner(platform, context_address, state_address)
    };
    if cpu_status != 0 {
        return cpu_status;
    }

    if !transition_record_valid(
        context.direct_map_context,
        core::mem::size_of::<DirectMapInstallContext>(),
    ) {
        return ADDRESS_SPACE_BUILD_ERROR_INPUT;
    }
    // SAFETY: The direct-map context passed its aligned extent check.
    let direct_map = unsafe {
        core::ptr::read(context.direct_map_context as *const DirectMapInstallContext)
    };
    let cache_policy = direct_map.cache_policy_info;
    if !transition_record_valid(cache_policy, core::mem::size_of::<CachePolicyInfo>()) {
        return ADDRESS_SPACE_BUILD_ERROR_INPUT;
    }
    if platform.verify_live_cache_snapshot(cache_policy) != 0 {
        return ADDRESS_SPACE_BUILD_ERROR_STALE;
    }

    if gdtr_limit != (BSP_GDT_BYTE_SIZE - 1) as u16
        || idtr_limit != (BSP_IDT_BYTE_SIZE - 1) as u16
        || gdtr_base == 0
        || idtr_base == 0
        || cs_selector != BSP_KERNEL_CS_SELECTOR
        || ss_selector != BSP_KERNEL_DS_SELECTOR
        || ds_selector != BSP_KERNEL_DS_SELECTOR
        || es_selector != BSP_KERNEL_DS_SELECTOR
        || tr_selector != BSP_TSS_SELECTOR
        || (fs_selector != 0 && fs_selector != BSP_KERNEL_DS_SELECTOR)
        || (gs_selector != 0 && gs_selector != BSP_KERNEL_DS_SELECTOR)
    {
        return ADDRESS_SPACE_BUILD_ERROR_VERIFY;
    }

    // SAFETY: verify_transition_state_inner checked the GDT extent and proved
    // that every page is mapped in the candidate with the expected permissions.
    if unsafe { descriptor_read_u64(gdtr_base, 0) } != Some(0)
        || unsafe { descriptor_read_u64(gdtr_base, 8) } != Some(BSP_GDT_CODE_DESCRIPTOR)
        || unsafe { descriptor_read_u64(gdtr_base, 16) } != Some(BSP_GDT_DATA_DESCRIPTOR)
        || unsafe { descriptor_read_u64(gdtr_base, 24) } != Some(BSP_GDT_USER_DATA_DESCRIPTOR)
        || unsafe { descriptor_read_u64(gdtr_base, 32) } != Some(BSP_GDT_USER_CODE_DESCRIPTOR)
    {
        return ADDRESS_SPACE_BUILD_ERROR_VERIFY;
    }

    let Some(tss_descriptor) = gdtr_base.checked_add(BSP_GDT_TSS_DESCRIPTOR_OFFSET) else {
        return ADDRESS_SPACE_BUILD_ERROR_VERIFY;
    };
    let Some(tss_limit) = (unsafe { descriptor_read_u16(tss_descriptor, 0) }) else {
        return ADDRESS_SPACE_BUILD_ERROR_VERIFY;
    };
    let Some(tss_base_low) = (unsafe { descriptor_read_u16(tss_descriptor, 2) }) else {
        return ADDRESS_SPACE_BUILD_ERROR_VERIFY;
    };
    let Some(tss_base_middle) = (unsafe { descriptor_read_u8(tss_descriptor, 4) }) else {
        return ADDRESS_SPACE_BUILD_ERROR_VERIFY;
    };
    let Some(tss_access) = (unsafe { descriptor_read_u8(tss_descriptor, 5) }) else {
        return ADDRESS_SPACE_BUILD_ERROR_VERIFY;
    };
    let Some(tss_flags) = (unsafe { descriptor_read_u8(tss_descriptor, 6) }) else {
        return ADDRESS_SPACE_BUILD_ERROR_VERIFY;
    };
    let Some(tss_base_high) = (unsafe { descriptor_read_u8(tss_descriptor, 7) }) else {
        return ADDRESS_SPACE_BUILD_ERROR_VERIFY;
    };
    let Some(tss_base_upper) = (unsafe { descriptor_read_u32(tss_descriptor, 8) }) else {
        return ADDRESS_SPACE_BUILD_ERROR_VERIFY;
    };
    let Some(tss_reserved) = (unsafe { descriptor_read_u32(tss_descriptor, 12) }) else {
        return ADDRESS_SPACE_BUILD_ERROR_VERIFY;
    };
    if tss_limit != BSP_TSS_LIMIT
        || tss_access != BSP_GDT_TSS_ACCESS_BUSY
        || tss_flags != 0
        || tss_reserved != 0
    {
        return ADDRESS_SPACE_BUILD_ERROR_VERIFY;
    }
    let tss_base = u64::from(tss_base_low)
        | (u64::from(tss_base_middle) << 16)
        | (u64::from(tss_base_high) << 24)
        | (u64::from(tss_base_upper) << 32);
    if tss_base == 0
        || tss_base & 0xF != 0
        || tss_base.checked_add(BSP_TSS_SIZE).is_none()
    {
        return ADDRESS_SPACE_BUILD_ERROR_VERIFY;
    }

    let space_context = unsafe {
        core::ptr::read(context.paging_space_context as *const PagingSpaceContext)
    };
    let target_paging = space_context.target_paging_info;
    let table_resolver = space_context.table_resolver;
    let resolver_cookie = space_context.resolver_cookie;
    let tss_status = verify_range(
        platform,
        TransitionRangeRequest {
            paging_info: target_paging,
            table_resolver,
            resolver_cookie,
            virtual_base: tss_base,
            length: BSP_TSS_SIZE,
            policy_flags: ADDRESS_SPACE_TRANSITION_MAP_WRITE | ADDRESS_SPACE_TRANSITION_MAP_NX,
            cache_policy,
        },
    );
    if tss_status != 0 {
        return ADDRESS_SPACE_BUILD_ERROR_VERIFY;
    }

    let Some(tss_rsp0) = (unsafe { descriptor_read_u64(tss_base, 4) }) else {
        return ADDRESS_SPACE_BUILD_ERROR_VERIFY;
    };
    for offset in [12u64, 20, 28, 60, 68, 76, 84, 92] {
        if unsafe { descriptor_read_u64(tss_base, offset) } != Some(0) {
            return ADDRESS_SPACE_BUILD_ERROR_VERIFY;
        }
    }
    if unsafe { descriptor_read_u32(tss_base, 0) } != Some(0)
        || unsafe { descriptor_read_u16(tss_base, 100) } != Some(0)
        || unsafe { descriptor_read_u16(tss_base, 102) } != Some(BSP_TSS_SIZE as u16)
    {
        return ADDRESS_SPACE_BUILD_ERROR_VERIFY;
    }

    let Some(tss_ist1) = (unsafe { descriptor_read_u64(tss_base, 36) }) else {
        return ADDRESS_SPACE_BUILD_ERROR_VERIFY;
    };
    let Some(tss_ist2) = (unsafe { descriptor_read_u64(tss_base, 44) }) else {
        return ADDRESS_SPACE_BUILD_ERROR_VERIFY;
    };
    let Some(tss_ist3) = (unsafe { descriptor_read_u64(tss_base, 52) }) else {
        return ADDRESS_SPACE_BUILD_ERROR_VERIFY;
    };

    let stack_tops = [tss_rsp0, tss_ist1, tss_ist2, tss_ist3];
    let mut stack_bases = [0u64; 4];
    let mut stack_index = 0usize;
    while stack_index < stack_tops.len() {
        let Some(top) = stack_tops.get(stack_index).copied() else {
            return ADDRESS_SPACE_BUILD_ERROR_VERIFY;
        };
        if top == 0 || top & (PAGE_SIZE - 1) != 0 {
            return ADDRESS_SPACE_BUILD_ERROR_VERIFY;
        }
        let Some(base) = top.checked_sub(BSP_TSS_STACK_BYTES) else {
            return ADDRESS_SPACE_BUILD_ERROR_VERIFY;
        };
        let Some(slot) = stack_bases.get_mut(stack_index) else {
            return ADDRESS_SPACE_BUILD_ERROR_VERIFY;
        };
        *slot = base;
        stack_index += 1;
    }

    let mut first = 0usize;
    while first < stack_bases.len() {
        let mut second = first + 1;
        while second < stack_bases.len() {
            let Some(first_base) = stack_bases.get(first).copied() else {
                return ADDRESS_SPACE_BUILD_ERROR_VERIFY;
            };
            let Some(second_base) = stack_bases.get(second).copied() else {
                return ADDRESS_SPACE_BUILD_ERROR_VERIFY;
            };
            if descriptor_ranges_overlap(
                first_base,
                BSP_TSS_STACK_BYTES,
                second_base,
                BSP_TSS_STACK_BYTES,
            ) {
                return ADDRESS_SPACE_BUILD_ERROR_VERIFY;
            }
            second += 1;
        }
        first += 1;
    }

    stack_index = 0;
    while stack_index < stack_bases.len() {
        let Some(base) = stack_bases.get(stack_index).copied() else {
            return ADDRESS_SPACE_BUILD_ERROR_VERIFY;
        };
        let status = verify_range(
            platform,
            TransitionRangeRequest {
                paging_info: target_paging,
                table_resolver,
                resolver_cookie,
                virtual_base: base,
                length: BSP_TSS_STACK_BYTES,
                policy_flags: ADDRESS_SPACE_TRANSITION_MAP_WRITE | ADDRESS_SPACE_TRANSITION_MAP_NX,
                cache_policy,
            },
        );
        if status != 0 {
            return ADDRESS_SPACE_BUILD_ERROR_VERIFY;
        }
        stack_index += 1;
    }

    let mut vector = 0u64;
    while vector < BSP_IDT_ENTRY_COUNT {
        let Some(gate_offset) = vector.checked_mul(BSP_IDT_GATE_BYTES) else {
            return ADDRESS_SPACE_BUILD_ERROR_VERIFY;
        };
        let Some(gate_address) = idtr_base.checked_add(gate_offset) else {
            return ADDRESS_SPACE_BUILD_ERROR_VERIFY;
        };
        let Some(gate_selector) = (unsafe { descriptor_read_u16(gate_address, 2) }) else {
            return ADDRESS_SPACE_BUILD_ERROR_VERIFY;
        };
        let Some(ist) = (unsafe { descriptor_read_u8(gate_address, 4) }) else {
            return ADDRESS_SPACE_BUILD_ERROR_VERIFY;
        };
        let Some(attributes) = (unsafe { descriptor_read_u8(gate_address, 5) }) else {
            return ADDRESS_SPACE_BUILD_ERROR_VERIFY;
        };
        let Some(offset_low) = (unsafe { descriptor_read_u16(gate_address, 0) }) else {
            return ADDRESS_SPACE_BUILD_ERROR_VERIFY;
        };
        let Some(offset_middle) = (unsafe { descriptor_read_u16(gate_address, 6) }) else {
            return ADDRESS_SPACE_BUILD_ERROR_VERIFY;
        };
        let Some(offset_high) = (unsafe { descriptor_read_u32(gate_address, 8) }) else {
            return ADDRESS_SPACE_BUILD_ERROR_VERIFY;
        };
        let Some(reserved) = (unsafe { descriptor_read_u32(gate_address, 12) }) else {
            return ADDRESS_SPACE_BUILD_ERROR_VERIFY;
        };
        let expected_attributes = if vector == BSP_USER_SYSCALL_VECTOR {
            BSP_IDT_USER_GATE_ATTR
        } else {
            BSP_IDT_INTERRUPT_GATE_ATTR
        };
        let expected_ist = match vector {
            2 => 2,
            8 => 1,
            18 => 3,
            _ => 0,
        };
        if gate_selector != BSP_KERNEL_CS_SELECTOR
            || attributes != expected_attributes
            || ist & 7 != expected_ist
            || ist & !7 != 0
            || reserved != 0
        {
            return ADDRESS_SPACE_BUILD_ERROR_VERIFY;
        }

        let handler = u64::from(offset_low)
            | (u64::from(offset_middle) << 16)
            | (u64::from(offset_high) << 32);
        if handler == 0 {
            return ADDRESS_SPACE_BUILD_ERROR_VERIFY;
        }
        let status = verify_range(
            platform,
            TransitionRangeRequest {
                paging_info: target_paging,
                table_resolver,
                resolver_cookie,
                virtual_base: handler,
                length: 1,
                policy_flags: ADDRESS_SPACE_TRANSITION_MAP_READ_ONLY | ADDRESS_SPACE_TRANSITION_MAP_EXEC,
                cache_policy,
            },
        );
        if status != 0 {
            return ADDRESS_SPACE_BUILD_ERROR_VERIFY;
        }
        vector += 1;
    }

    0
}

/// Verify the live GDT, TSS/IST stacks and every IDT gate in the inactive root.
///
/// # Safety
/// The build context, transition snapshot, descriptor tables, TSS and stack
/// backing must remain resident and stable for the complete audit.
#[cfg(not(test))]
#[no_mangle]
pub unsafe extern "sysv64" fn address_space_build_verify_descriptor_state(
    context: u64,
    state: u64,
) -> u32 {
    let mut platform = NativeTransitionRangePlatform;
    // SAFETY: Forwarded caller contract; the platform adapter only reads CPU
    // descriptor registers, page-table translations and cache-policy state.
    unsafe { verify_descriptor_state_inner(&mut platform, context, state) }
}


#[repr(C)]
#[derive(Clone, Copy, Default)]
struct FaultPathBounds {
    isr_common: u64,
    isr_common_end: u64,
    kernel_exception_dispatch: u64,
    kernel_exception_dispatch_end: u64,
    arch_serial_write: u64,
    arch_serial_write_end: u64,
    exception_halt_message: u64,
    exception_halt_message_end: u64,
    exception_cs_diagnostic: u64,
    exception_cs_diagnostic_end: u64,
    nmi_exception_message: u64,
    nmi_exception_message_end: u64,
    mce_exception_message: u64,
    mce_exception_message_end: u64,
    double_fault_exception_message: u64,
    double_fault_exception_message_end: u64,
    double_fault_test_trigger: u64,
    double_fault_test_trigger_end: u64,
    fault_diagnostics_start: u64,
    fault_diagnostics_end: u64,
    serial_ready: u64,
    serial_ready_end: u64,
}

#[cfg(not(test))]
core::arch::global_asm!(
    r#"
    .intel_syntax noprefix
    .section .text,"ax",@progbits
    .global address_space_read_fault_path_bounds
    .type address_space_read_fault_path_bounds,@function
address_space_read_fault_path_bounds:
    lea rax, [rip + isr_common]
    mov [rdi], rax
    lea rax, [rip + isr_common_end]
    mov [rdi + 8], rax
    lea rax, [rip + kernel_exception_dispatch]
    mov [rdi + 16], rax
    lea rax, [rip + kernel_exception_dispatch_end]
    mov [rdi + 24], rax
    lea rax, [rip + arch_serial_write]
    mov [rdi + 32], rax
    lea rax, [rip + arch_serial_write_end]
    mov [rdi + 40], rax
    lea rax, [rip + exception_halt_message]
    mov [rdi + 48], rax
    lea rax, [rip + exception_halt_message_end]
    mov [rdi + 56], rax
    lea rax, [rip + exception_cs_diagnostic]
    mov [rdi + 64], rax
    lea rax, [rip + exception_cs_diagnostic_end]
    mov [rdi + 72], rax
    lea rax, [rip + nmi_exception_message]
    mov [rdi + 80], rax
    lea rax, [rip + nmi_exception_message_end]
    mov [rdi + 88], rax
    lea rax, [rip + mce_exception_message]
    mov [rdi + 96], rax
    lea rax, [rip + mce_exception_message_end]
    mov [rdi + 104], rax
    lea rax, [rip + double_fault_exception_message]
    mov [rdi + 112], rax
    lea rax, [rip + double_fault_exception_message_end]
    mov [rdi + 120], rax
    lea rax, [rip + double_fault_test_trigger]
    mov [rdi + 128], rax
    lea rax, [rip + double_fault_test_trigger_end]
    mov [rdi + 136], rax
    lea rax, [rip + fault_diagnostics_start]
    mov [rdi + 144], rax
    lea rax, [rip + fault_diagnostics_end]
    mov [rdi + 152], rax
    lea rax, [rip + serial_ready]
    mov [rdi + 160], rax
    lea rax, [rip + serial_ready_end]
    mov [rdi + 168], rax
    ret
    .size address_space_read_fault_path_bounds, .-address_space_read_fault_path_bounds
"#
);

#[cfg(not(test))]
unsafe extern "sysv64" {
    fn address_space_read_fault_path_bounds(out: *mut FaultPathBounds);
}

fn fault_path_range_length(start: u64, end: u64) -> Option<u64> {
    let length = end.checked_sub(start)?;
    if start == 0 || length == 0 {
        return None;
    }
    Some(length)
}


unsafe fn verify_fault_path_inner<P: TransitionDescriptorPlatform>(
    platform: &mut P,
    context_address: u64,
    state_address: u64,
    bounds: FaultPathBounds,
) -> u32 {
    if context_address == 0
        || context_address & 7 != 0
        || state_address == 0
        || state_address & 7 != 0
        || context_address.checked_add(core::mem::size_of::<AddressSpaceBuildContext>() as u64).is_none()
        || state_address.checked_add(core::mem::size_of::<BspTransitionState>() as u64).is_none()
    {
        return ADDRESS_SPACE_BUILD_ERROR_INPUT;
    }
    if platform.read_rflags() & (1 << 9) != 0 {
        return ADDRESS_SPACE_BUILD_ERROR_CPU_MODE;
    }

    set_transition_stage(30);
    let descriptor_status = unsafe {
        verify_descriptor_state_inner(platform, context_address, state_address)
    };
    if descriptor_status != 0 {
        return descriptor_status;
    }
    set_transition_stage(31);

    // SAFETY: The descriptor verifier proved the referenced build, paging-space
    // and direct-map records valid and stable for this call.
    let context = unsafe {
        core::ptr::read(context_address as *const AddressSpaceBuildContext)
    };
    if !transition_record_valid(
        context.paging_space_context,
        core::mem::size_of::<PagingSpaceContext>(),
    ) || !transition_record_valid(
        context.direct_map_context,
        core::mem::size_of::<DirectMapInstallContext>(),
    ) {
        return ADDRESS_SPACE_BUILD_ERROR_INPUT;
    }
    let space_context = unsafe {
        core::ptr::read(context.paging_space_context as *const PagingSpaceContext)
    };
    let direct_map = unsafe {
        core::ptr::read(context.direct_map_context as *const DirectMapInstallContext)
    };
    if space_context.flags != PAGING_SPACE_CONTEXT_VALID
        || space_context.reserved != 0
        || space_context.table_resolver == 0
        || direct_map.target_paging_info != space_context.target_paging_info
        || !transition_record_valid(
            direct_map.cache_policy_info,
            core::mem::size_of::<CachePolicyInfo>(),
        )
    {
        return ADDRESS_SPACE_BUILD_ERROR_INPUT;
    }

    let cache_policy = direct_map.cache_policy_info;
    let requests = [
        (bounds.isr_common, bounds.isr_common_end,
            ADDRESS_SPACE_TRANSITION_MAP_READ_ONLY | ADDRESS_SPACE_TRANSITION_MAP_EXEC),
        (bounds.kernel_exception_dispatch, bounds.kernel_exception_dispatch_end,
            ADDRESS_SPACE_TRANSITION_MAP_READ_ONLY | ADDRESS_SPACE_TRANSITION_MAP_EXEC),
        (bounds.arch_serial_write, bounds.arch_serial_write_end,
            ADDRESS_SPACE_TRANSITION_MAP_READ_ONLY | ADDRESS_SPACE_TRANSITION_MAP_EXEC),
        (bounds.exception_halt_message, bounds.exception_halt_message_end,
            ADDRESS_SPACE_TRANSITION_MAP_READ_ONLY | ADDRESS_SPACE_TRANSITION_MAP_NX),
        (bounds.exception_cs_diagnostic, bounds.exception_cs_diagnostic_end,
            ADDRESS_SPACE_TRANSITION_MAP_READ_ONLY | ADDRESS_SPACE_TRANSITION_MAP_NX),
        (bounds.nmi_exception_message, bounds.nmi_exception_message_end,
            ADDRESS_SPACE_TRANSITION_MAP_READ_ONLY | ADDRESS_SPACE_TRANSITION_MAP_NX),
        (bounds.mce_exception_message, bounds.mce_exception_message_end,
            ADDRESS_SPACE_TRANSITION_MAP_READ_ONLY | ADDRESS_SPACE_TRANSITION_MAP_NX),
        (bounds.double_fault_exception_message, bounds.double_fault_exception_message_end,
            ADDRESS_SPACE_TRANSITION_MAP_READ_ONLY | ADDRESS_SPACE_TRANSITION_MAP_NX),
        (bounds.double_fault_test_trigger, bounds.double_fault_test_trigger_end,
            ADDRESS_SPACE_TRANSITION_MAP_READ_ONLY | ADDRESS_SPACE_TRANSITION_MAP_EXEC),
        (bounds.fault_diagnostics_start, bounds.fault_diagnostics_end,
            ADDRESS_SPACE_TRANSITION_MAP_WRITE | ADDRESS_SPACE_TRANSITION_MAP_NX),
        (bounds.serial_ready, bounds.serial_ready_end,
            ADDRESS_SPACE_TRANSITION_MAP_WRITE | ADDRESS_SPACE_TRANSITION_MAP_NX),
    ];

    set_transition_stage(32);
    for (start, end, policy_flags) in requests {
        let Some(length) = fault_path_range_length(start, end) else {
            return ADDRESS_SPACE_BUILD_ERROR_INPUT;
        };
        let status = verify_range(
            platform,
            TransitionRangeRequest {
                paging_info: space_context.target_paging_info,
                table_resolver: space_context.table_resolver,
                resolver_cookie: space_context.resolver_cookie,
                virtual_base: start,
                length,
                policy_flags,
                cache_policy,
            },
        );
        if status != 0 {
            return ADDRESS_SPACE_BUILD_ERROR_VERIFY;
        }
    }

    set_transition_stage(33);
    0
}

/// Verify fatal exception dependencies and diagnostic storage in the candidate.
///
/// # Safety
/// The build context, captured transition state and linker-backed code/data
/// ranges must remain resident and stable for the duration of the audit.
#[cfg(not(test))]
#[no_mangle]
pub unsafe extern "sysv64" fn address_space_build_verify_fault_path(
    context: u64,
    state: u64,
) -> u32 {
    let mut platform = NativeTransitionRangePlatform;
    let mut bounds = FaultPathBounds::default();
    // SAFETY: The global-assembly accessor fills all 22 bound cells using
    // RIP-relative LEA operations against linker-visible symbols.
    unsafe { address_space_read_fault_path_bounds(&mut bounds) };
    // SAFETY: Forwarded caller contract and stable linker-backed extents.
    unsafe { verify_fault_path_inner(&mut platform, context, state, bounds) }
}


unsafe fn verify_boot_mappings_inner<P: TransitionRangePlatform>(
    platform: &mut P,
    context_address: u64,
) -> u32 {
    if context_address == 0
        || context_address & 7 != 0
        || context_address.checked_add(core::mem::size_of::<AddressSpaceBuildContext>() as u64).is_none()
    {
        return ADDRESS_SPACE_BUILD_ERROR_INPUT;
    }

    // SAFETY: The caller provides a readable aligned address-space build context.
    let context = unsafe {
        core::ptr::read(context_address as *const AddressSpaceBuildContext)
    };
    if context.flags != ADDRESS_SPACE_BUILD_CONTEXT_VALID || context.reserved != 0
        || !transition_record_valid(
            context.boot_map_context,
            core::mem::size_of::<BootMapContextView>(),
        )
        || !transition_record_valid(
            context.paging_space_context,
            core::mem::size_of::<PagingSpaceContext>(),
        )
    {
        return ADDRESS_SPACE_BUILD_ERROR_INPUT;
    }

    // SAFETY: Both nested records passed pointer alignment and extent validation.
    let boot_map = unsafe {
        core::ptr::read(context.boot_map_context as *const BootMapContextView)
    };
    let space_context = unsafe {
        core::ptr::read(context.paging_space_context as *const PagingSpaceContext)
    };
    if boot_map.flags != 1
        || boot_map.reserved != 0
        || space_context.flags != PAGING_SPACE_CONTEXT_VALID
        || space_context.reserved != 0
        || space_context.table_resolver == 0
        || boot_map.target_paging_info == 0
        || boot_map.target_paging_info & 7 != 0
        || boot_map.target_paging_info != space_context.target_paging_info
        || !transition_record_valid(
            boot_map.target_paging_info,
            core::mem::size_of::<PagingInfo>(),
        )
        || !transition_record_valid(
            boot_map.plan_info,
            core::mem::size_of::<BootMapPlanView>(),
        )
    {
        return ADDRESS_SPACE_BUILD_ERROR_INPUT;
    }

    // SAFETY: The plan record is aligned and fully inside its checked extent.
    let plan = unsafe {
        core::ptr::read(boot_map.plan_info as *const BootMapPlanView)
    };
    let range_count = plan.range_count;
    if plan.flags & BOOT_MAP_FLAG_VALID == 0
        || range_count == 0
        || range_count > BOOT_MAP_MAX_RANGES
        || range_count > plan.range_capacity
        || range_count > boot_map.ranges_capacity
        || plan.ranges_pointer == 0
        || plan.ranges_pointer & 7 != 0
        || plan.ranges_pointer != boot_map.ranges_pointer
    {
        return ADDRESS_SPACE_BUILD_ERROR_INPUT;
    }

    let Some(ranges_bytes) = u64::from(range_count).checked_mul(BOOT_MAP_RANGE_BYTES) else {
        return ADDRESS_SPACE_BUILD_ERROR_INPUT;
    };
    if plan.ranges_pointer.checked_add(ranges_bytes).is_none() {
        return ADDRESS_SPACE_BUILD_ERROR_INPUT;
    }

    let mut range_index = 0u32;
    while range_index < range_count {
        let Some(offset) = u64::from(range_index).checked_mul(BOOT_MAP_RANGE_BYTES) else {
            return ADDRESS_SPACE_BUILD_ERROR_INPUT;
        };
        let Some(range_address) = plan.ranges_pointer.checked_add(offset) else {
            return ADDRESS_SPACE_BUILD_ERROR_INPUT;
        };
        if range_address.checked_add(BOOT_MAP_RANGE_BYTES).is_none() {
            return ADDRESS_SPACE_BUILD_ERROR_INPUT;
        }
        // SAFETY: The range array extent was checked and range_index is bounded
        // by range_count, which is no greater than both declared capacities.
        let range = unsafe {
            core::ptr::read(range_address as *const BootMapRangeView)
        };
        let Some(end) = range.base.checked_add(range.length) else {
            return ADDRESS_SPACE_BUILD_ERROR_INPUT;
        };
        if range.length == 0
            || range.base & (PAGE_SIZE - 1) != 0
            || range.length & (PAGE_SIZE - 1) != 0
            || range.map_flags & !PAGING_MAP_FLAG_MASK != 0
            || range.map_flags & (PAGING_MAP_FLAG_USER | PAGING_MAP_FLAG_LARGE_2M) != 0
        {
            return ADDRESS_SPACE_BUILD_ERROR_INPUT;
        }

        let mut virtual_page = range.base;
        let mut physical_page = range.base;
        while physical_page < end {
            let mut result = PagingResult::default();
            if platform.walk(
                boot_map.target_paging_info,
                virtual_page,
                space_context.table_resolver,
                space_context.resolver_cookie,
                &mut result,
            ) != 0
            {
                return ADDRESS_SPACE_BUILD_ERROR_VERIFY;
            }

            let effective_flags = result.effective_flags;
            if result.physical_address != physical_page
                || result.page_size != PAGE_SIZE
                || effective_flags & PAGING_RESULT_PRESENT == 0
                || effective_flags & PAGING_RESULT_USER != 0
                || ((range.map_flags & PAGING_MAP_FLAG_WRITE != 0)
                    != (effective_flags & PAGING_RESULT_WRITABLE != 0))
                || ((range.map_flags & PAGING_MAP_FLAG_NX != 0)
                    != (effective_flags & PAGING_RESULT_NO_EXECUTE != 0))
            {
                return ADDRESS_SPACE_BUILD_ERROR_VERIFY;
            }

            let expected_cache_bits =
                (u64::from(range.map_flags & PAGING_MAP_FLAG_PWT != 0) << 3)
                    | (u64::from(range.map_flags & PAGING_MAP_FLAG_PCD != 0) << 4);
            if result.leaf_entry & 0x18 != expected_cache_bits
                || result.leaf_entry & ((1 << 7) | (1 << 8)) != 0
            {
                return ADDRESS_SPACE_BUILD_ERROR_VERIFY;
            }

            let Some(next_virtual) = virtual_page.checked_add(PAGE_SIZE) else {
                return ADDRESS_SPACE_BUILD_ERROR_VERIFY;
            };
            let Some(next_physical) = physical_page.checked_add(PAGE_SIZE) else {
                return ADDRESS_SPACE_BUILD_ERROR_VERIFY;
            };
            virtual_page = next_virtual;
            physical_page = next_physical;
        }

        range_index += 1;
    }

    0
}

/// Rewalk every boot-continuity identity range in the inactive candidate root.
///
/// # Safety
/// The build and nested boot-map/paging-space records, range array, page-table
/// resolver and candidate root must remain resident and stable during the call.
#[cfg(not(test))]
#[no_mangle]
pub unsafe extern "sysv64" fn address_space_build_verify_boot_mappings(
    context_address: u64,
) -> u32 {
    let mut platform = NativeTransitionRangePlatform;
    // SAFETY: Forwarded caller contract; this verifier only walks mappings and
    // does not edit or activate the candidate root.
    unsafe { verify_boot_mappings_inner(&mut platform, context_address) }
}


const DIRECT_MAP_PAGE_SIZE_2M: u64 = 2 * 1024 * 1024;
const DIRECT_MAP_PAGES_PER_2M: u64 = DIRECT_MAP_PAGE_SIZE_2M / PAGE_SIZE;

/// Verify one installed direct-map leaf against the expected physical page.
///
/// The leaf must be identity-equivalent to the planned high-half mapping,
/// supervisor RW/NX, WB PAT index zero, and use exactly the expected leaf size.
fn verify_direct_leaf<P: DirectMapRewalkPlatform>(
    platform: &mut P,
    paging_info: u64,
    table_resolver: u64,
    resolver_cookie: u64,
    virtual_address: u64,
    physical_address: u64,
    page_size: u64,
) -> u32 {
    if paging_info == 0
        || paging_info & 7 != 0
        || table_resolver == 0
        || (page_size != PAGE_SIZE && page_size != DIRECT_MAP_PAGE_SIZE_2M)
        || physical_address & (page_size - 1) != 0
        || virtual_address & (page_size - 1) != 0
        || physical_address.checked_add(page_size).is_none()
        || virtual_address.checked_add(page_size).is_none()
    {
        return ADDRESS_SPACE_BUILD_ERROR_INPUT;
    }

    let mut result = PagingResult::default();
    if platform.walk(
        paging_info,
        virtual_address,
        table_resolver,
        resolver_cookie,
        &mut result,
    ) != 0
    {
        return ADDRESS_SPACE_BUILD_ERROR_VERIFY;
    }

    let required_flags =
        PAGING_RESULT_PRESENT | PAGING_RESULT_WRITABLE | PAGING_RESULT_NO_EXECUTE;
    let checked_flags =
        PAGING_RESULT_PRESENT | PAGING_RESULT_WRITABLE | PAGING_RESULT_NO_EXECUTE;
    if result.physical_address != physical_address
        || result.page_size != page_size
        || result.effective_flags & checked_flags != required_flags
        || result.effective_flags & PAGING_RESULT_USER != 0
    {
        return ADDRESS_SPACE_BUILD_ERROR_VERIFY;
    }

    let leaf = result.leaf_entry;
    if leaf & ((1 << 3) | (1 << 4) | (1 << 8)) != 0 {
        return ADDRESS_SPACE_BUILD_ERROR_VERIFY;
    }
    if page_size == PAGE_SIZE {
        if leaf & (1 << 7) != 0 {
            return ADDRESS_SPACE_BUILD_ERROR_VERIFY;
        }
    } else if leaf & (1 << 7) == 0 || leaf & (1 << 12) != 0 {
        return ADDRESS_SPACE_BUILD_ERROR_VERIFY;
    }

    0
}

/// Independently rewalk every installed allocator-RAM direct-map range.
///
/// # Safety
/// The build context, direct-map context, install record, paging records,
/// cache-policy snapshot and range array must remain readable and stable for
/// the duration of the call. The page-table resolver must remain valid.
unsafe fn verify_direct_mappings_inner<P: DirectMapRewalkPlatform>(
    platform: &mut P,
    context_address: u64,
) -> u32 {
    if context_address == 0
        || context_address & 7 != 0
        || context_address
            .checked_add(core::mem::size_of::<AddressSpaceBuildContext>() as u64)
            .is_none()
    {
        return ADDRESS_SPACE_BUILD_ERROR_INPUT;
    }

    // SAFETY: The caller provides a readable, aligned build-context record.
    let context = unsafe {
        core::ptr::read(context_address as *const AddressSpaceBuildContext)
    };
    if context.flags != ADDRESS_SPACE_BUILD_CONTEXT_VALID || context.reserved != 0
        || !transition_record_valid(
            context.direct_map_context,
            core::mem::size_of::<DirectMapInstallContext>(),
        )
        || !transition_record_valid(
            context.paging_space_context,
            core::mem::size_of::<PagingSpaceContext>(),
        )
    {
        return ADDRESS_SPACE_BUILD_ERROR_INPUT;
    }

    // SAFETY: Both nested records passed their pointer alignment and extent checks.
    let direct_context = unsafe {
        core::ptr::read(context.direct_map_context as *const DirectMapInstallContext)
    };
    let space_context = unsafe {
        core::ptr::read(context.paging_space_context as *const PagingSpaceContext)
    };
    if direct_context.reserved != 0
        || space_context.flags != PAGING_SPACE_CONTEXT_VALID
        || space_context.reserved != 0
        || space_context.table_resolver == 0
        || direct_context.target_paging_info != space_context.target_paging_info
        || !transition_record_valid(
            direct_context.direct_map_info,
            core::mem::size_of::<DirectMapInfo>(),
        )
        || !transition_record_valid(
            direct_context.install_info,
            core::mem::size_of::<DirectMapInstallInfo>(),
        )
        || !transition_record_valid(
            direct_context.target_paging_info,
            core::mem::size_of::<PagingInfo>(),
        )
        || !transition_record_valid(
            direct_context.cache_policy_info,
            core::mem::size_of::<CachePolicyInfo>(),
        )
    {
        return ADDRESS_SPACE_BUILD_ERROR_INPUT;
    }

    // SAFETY: All four records were validated for alignment and full extent.
    let direct_map = unsafe {
        core::ptr::read(direct_context.direct_map_info as *const DirectMapInfo)
    };
    let install_info = unsafe {
        core::ptr::read(direct_context.install_info as *const DirectMapInstallInfo)
    };
    let target_paging = unsafe {
        core::ptr::read(direct_context.target_paging_info as *const PagingInfo)
    };

    if install_info.flags
        != (DIRECT_MAP_INSTALL_INFO_VALID | DIRECT_MAP_INSTALL_INFO_BUILT_INACTIVE)
        || install_info.last_error != 0
        || install_info.reserved != 0
    {
        return ADDRESS_SPACE_BUILD_ERROR_INPUT;
    }
    if install_info.expected_4k_leaves != install_info.committed_4k_leaves
        || install_info.expected_2m_leaves != install_info.committed_2m_leaves
        || install_info.committed_bytes != direct_map.total_bytes
        || install_info.root_physical != target_paging.root_physical
    {
        return ADDRESS_SPACE_BUILD_ERROR_INCOMPLETE;
    }

    let required_map_flags = DIRECT_MAP_FLAG_VALID
        | DIRECT_MAP_FLAG_PLAN_ONLY
        | DIRECT_MAP_FLAG_CACHE_WB_VERIFIED;
    if direct_map.flags & required_map_flags != required_map_flags
        || direct_map.reserved != 0
        || direct_map.range_count == 0
        || direct_map.range_count > DIRECT_MAP_MAX_RANGES
        || direct_map.range_count > direct_map.range_capacity
        || direct_map.range_capacity > DIRECT_MAP_MAX_RANGES
        || direct_map.ranges_pointer == 0
        || direct_map.ranges_pointer & 7 != 0
        || target_paging.flags & PAGING_FLAG_VALID == 0
    {
        return ADDRESS_SPACE_BUILD_ERROR_INPUT;
    }

    let Some(ranges_bytes) = u64::from(direct_map.range_capacity)
        .checked_mul(core::mem::size_of::<DirectMapRange>() as u64)
    else {
        return ADDRESS_SPACE_BUILD_ERROR_INPUT;
    };
    if direct_map.ranges_pointer.checked_add(ranges_bytes).is_none() {
        return ADDRESS_SPACE_BUILD_ERROR_INPUT;
    }

    let mut range_index = 0u32;
    let mut previous_physical_end = 0u64;
    let mut total_pages = 0u64;
    while range_index < direct_map.range_count {
        let Some(offset) = u64::from(range_index)
            .checked_mul(core::mem::size_of::<DirectMapRange>() as u64)
        else {
            return ADDRESS_SPACE_BUILD_ERROR_INPUT;
        };
        let Some(range_address) = direct_map.ranges_pointer.checked_add(offset) else {
            return ADDRESS_SPACE_BUILD_ERROR_INPUT;
        };
        if range_address
            .checked_add(core::mem::size_of::<DirectMapRange>() as u64)
            .is_none()
        {
            return ADDRESS_SPACE_BUILD_ERROR_INPUT;
        }
        // SAFETY: The complete array extent was checked and range_index is
        // bounded by the validated range_count/capacity values.
        let range = unsafe {
            core::ptr::read(range_address as *const DirectMapRange)
        };

        if range.physical_base & (PAGE_SIZE - 1) != 0
            || range.physical_base < previous_physical_end
            || range.page_count == 0
            || range.page_count >> 52 != 0
            || range.flags != DIRECT_MAP_RANGE_FLAG_VALID
            || range.reserved != 0
        {
            return ADDRESS_SPACE_BUILD_ERROR_INPUT;
        }
        let Some(length) = range.page_count.checked_mul(PAGE_SIZE) else {
            return ADDRESS_SPACE_BUILD_ERROR_INPUT;
        };
        let Some(physical_end) = range.physical_base.checked_add(length) else {
            return ADDRESS_SPACE_BUILD_ERROR_INPUT;
        };
        let Some(expected_virtual) = direct_map.virtual_base.checked_add(range.physical_base) else {
            return ADDRESS_SPACE_BUILD_ERROR_INPUT;
        };
        if range.virtual_base != expected_virtual
            || range.virtual_base.checked_add(length).is_none()
        {
            return ADDRESS_SPACE_BUILD_ERROR_INPUT;
        }
        let Some(next_total_pages) = total_pages.checked_add(range.page_count) else {
            return ADDRESS_SPACE_BUILD_ERROR_INPUT;
        };
        total_pages = next_total_pages;
        previous_physical_end = physical_end;

        if platform.direct_range_is_wb(
            direct_context.cache_policy_info,
            range.physical_base,
            length,
        ) != 0
        {
            return ADDRESS_SPACE_BUILD_ERROR_VERIFY;
        }

        let offset_in_2m = range.physical_base & (DIRECT_MAP_PAGE_SIZE_2M - 1);
        let prefix_pages = if offset_in_2m == 0 {
            0
        } else {
            let to_boundary = (DIRECT_MAP_PAGE_SIZE_2M - offset_in_2m) / PAGE_SIZE;
            core::cmp::min(to_boundary, range.page_count)
        };
        let Some(after_prefix) = range.page_count.checked_sub(prefix_pages) else {
            return ADDRESS_SPACE_BUILD_ERROR_VERIFY;
        };
        let large_pages = after_prefix / DIRECT_MAP_PAGES_PER_2M;
        let suffix_pages = after_prefix % DIRECT_MAP_PAGES_PER_2M;

        let mut physical_page = range.physical_base;
        let mut virtual_page = range.virtual_base;
        let mut leaf_index = 0u64;
        while leaf_index < prefix_pages {
            let status = verify_direct_leaf(
                platform,
                direct_context.target_paging_info,
                space_context.table_resolver,
                space_context.resolver_cookie,
                virtual_page,
                physical_page,
                PAGE_SIZE,
            );
            if status != 0 {
                return ADDRESS_SPACE_BUILD_ERROR_VERIFY;
            }
            let Some(next_physical) = physical_page.checked_add(PAGE_SIZE) else {
                return ADDRESS_SPACE_BUILD_ERROR_VERIFY;
            };
            let Some(next_virtual) = virtual_page.checked_add(PAGE_SIZE) else {
                return ADDRESS_SPACE_BUILD_ERROR_VERIFY;
            };
            physical_page = next_physical;
            virtual_page = next_virtual;
            leaf_index += 1;
        }

        leaf_index = 0;
        while leaf_index < large_pages {
            let status = verify_direct_leaf(
                platform,
                direct_context.target_paging_info,
                space_context.table_resolver,
                space_context.resolver_cookie,
                virtual_page,
                physical_page,
                DIRECT_MAP_PAGE_SIZE_2M,
            );
            if status != 0 {
                return ADDRESS_SPACE_BUILD_ERROR_VERIFY;
            }
            let Some(next_physical) = physical_page.checked_add(DIRECT_MAP_PAGE_SIZE_2M) else {
                return ADDRESS_SPACE_BUILD_ERROR_VERIFY;
            };
            let Some(next_virtual) = virtual_page.checked_add(DIRECT_MAP_PAGE_SIZE_2M) else {
                return ADDRESS_SPACE_BUILD_ERROR_VERIFY;
            };
            physical_page = next_physical;
            virtual_page = next_virtual;
            leaf_index += 1;
        }

        leaf_index = 0;
        while leaf_index < suffix_pages {
            let status = verify_direct_leaf(
                platform,
                direct_context.target_paging_info,
                space_context.table_resolver,
                space_context.resolver_cookie,
                virtual_page,
                physical_page,
                PAGE_SIZE,
            );
            if status != 0 {
                return ADDRESS_SPACE_BUILD_ERROR_VERIFY;
            }
            let Some(next_physical) = physical_page.checked_add(PAGE_SIZE) else {
                return ADDRESS_SPACE_BUILD_ERROR_VERIFY;
            };
            let Some(next_virtual) = virtual_page.checked_add(PAGE_SIZE) else {
                return ADDRESS_SPACE_BUILD_ERROR_VERIFY;
            };
            physical_page = next_physical;
            virtual_page = next_virtual;
            leaf_index += 1;
        }

        if physical_page != physical_end {
            return ADDRESS_SPACE_BUILD_ERROR_VERIFY;
        }
        range_index += 1;
    }

    if total_pages != direct_map.total_pages
        || total_pages >> 52 != 0
        || total_pages.checked_mul(PAGE_SIZE) != Some(direct_map.total_bytes)
    {
        return ADDRESS_SPACE_BUILD_ERROR_VERIFY;
    }

    0
}

/// Verify the committed allocator-RAM direct map at every leaf boundary.
///
/// # Safety
/// The address-space build context and every referenced direct-map, paging,
/// cache-policy, install and range record must remain stable and readable.
#[cfg(not(test))]
#[no_mangle]
pub unsafe extern "sysv64" fn address_space_build_verify_direct_mappings(
    context_address: u64,
) -> u32 {
    let mut platform = NativeTransitionRangePlatform;
    // SAFETY: The caller holds the candidate root stable; the verifier only
    // reads records and walks translations without changing paging state.
    unsafe { verify_direct_mappings_inner(&mut platform, context_address) }
}


const TRANSITION_BUILD_CONTEXT_VALID: u32 = 1;
const TRANSITION_DIRECT_CONTEXT_VALID: u32 = 1;
const TRANSITION_BOOT_CONTEXT_VALID: u32 = 1;
const TRANSITION_ALLOCATOR_VALID: u32 = 1;
const TRANSITION_BOOT_INSTALL_VALID: u32 = 1;
const TRANSITION_BOOT_INSTALL_BUILT_INACTIVE: u32 = 1 << 3;
const TRANSITION_ROOT_SET_FLAGS: u32 = 0b111;
const TRANSITION_ROOT_FLAG_VALID: u32 = 1 << 0;
const TRANSITION_ROOT_FLAG_INACTIVE: u32 = 1 << 2;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct BootMapInstallInfoView {
    flags: u32,
    last_error: u32,
    root_physical: u64,
    expected_pages: u64,
    committed_pages: u64,
    committed_bytes: u64,
    estimated_table_pages: u64,
    failed_physical: u64,
    current_range: u32,
    plan_error: u32,
    allocator_generation: u64,
}

const _: () = {
    assert!(core::mem::size_of::<BootMapInstallInfoView>() == 72);
    assert!(core::mem::offset_of!(BootMapInstallInfoView, allocator_generation) == 64);
};

#[derive(Clone, Copy)]
struct TransitionPreconditionSnapshot {
    context: AddressSpaceBuildContext,
    build_info: AddressSpaceBuildInfo,
    space_info: PagingSpaceInfo,
    space_context: PagingSpaceContext,
    target: PagingInfo,
    active: PagingInfo,
    direct_context: DirectMapInstallContext,
    boot_context: BootMapContextView,
    allocator: PageAllocatorInfo,
    direct_install: DirectMapInstallInfo,
    boot_install: BootMapInstallInfoView,
    root_set: PagingRootSetInfo,
}

unsafe fn precondition_read<T: Copy>(address: u64) -> T {
    // SAFETY: Callers validate the complete aligned record extent.
    unsafe { core::ptr::read(address as *const T) }
}

fn precondition_candidate_valid(set: &PagingRootSetInfo, target: u64, root: u64) -> bool {
    if set.flags != TRANSITION_ROOT_SET_FLAGS
        || set.reserved0 != 0
        || set.reserved1 != 0
        || set.generation == 0
        || set.count == 0
        || set.count > set.capacity
        || set.capacity > PAGING_ROOT_SET_MAX_ROOTS
        || set.roots_pointer == 0
        || set.roots_pointer & 7 != 0
    {
        return false;
    }
    let Some(bytes) = u64::from(set.capacity)
        .checked_mul(core::mem::size_of::<PagingRootDescriptor>() as u64)
    else {
        return false;
    };
    if set.roots_pointer.checked_add(bytes).is_none() {
        return false;
    }
    let mut index = 0u32;
    let mut matches = 0u32;
    while index < set.count {
        let Some(offset) = u64::from(index)
            .checked_mul(core::mem::size_of::<PagingRootDescriptor>() as u64)
        else { return false };
        let Some(address) = set.roots_pointer.checked_add(offset) else { return false };
        // SAFETY: The record lies within the validated descriptor array.
        let entry = unsafe { core::ptr::read(address as *const PagingRootDescriptor) };
        if entry.paging_info == target {
            matches += 1;
            if entry.flags != (TRANSITION_ROOT_FLAG_VALID | TRANSITION_ROOT_FLAG_INACTIVE)
                || entry.reserved != 0
                || !transition_record_valid(entry.paging_info, core::mem::size_of::<PagingInfo>())
            {
                return false;
            }
            // SAFETY: The paging record passed alignment and extent validation.
            let paging = unsafe { precondition_read::<PagingInfo>(entry.paging_info) };
            if paging.root_physical != root {
                return false;
            }
        }
        index += 1;
    }
    matches == 1
}

fn precondition_allocator_matches(a: &PageAllocatorInfo, b: &PageAllocatorInfo) -> bool {
    a.flags == b.flags
        && a.last_error == b.last_error
        && a.total_pages == b.total_pages
        && a.free_pages == b.free_pages
        && a.owned_pages == b.owned_pages
        && a.free_ranges_pointer == b.free_ranges_pointer
        && a.owners_pointer == b.owners_pointer
        && a.free_range_count == b.free_range_count
        && a.free_range_capacity == b.free_range_capacity
        && a.owner_count == b.owner_count
        && a.owner_capacity == b.owner_capacity
        && a.generation == b.generation
}

fn precondition_contexts_match(
    direct: &DirectMapInstallContext,
    direct_old: &DirectMapInstallContext,
    boot: &BootMapContextView,
    boot_old: &BootMapContextView,
) -> bool {
    direct.direct_map_info == direct_old.direct_map_info
        && direct.cache_policy_info == direct_old.cache_policy_info
        && direct.target_paging_info == direct_old.target_paging_info
        && direct.edit_context == direct_old.edit_context
        && direct.commit_context == direct_old.commit_context
        && direct.table_alloc_context == direct_old.table_alloc_context
        && direct.page_allocator_info == direct_old.page_allocator_info
        && direct.plan_scratch == direct_old.plan_scratch
        && direct.install_info == direct_old.install_info
        && direct.install_lock == direct_old.install_lock
        && direct.flags == direct_old.flags
        && direct.reserved == direct_old.reserved
        && boot.boot_info == boot_old.boot_info
        && boot.memory_map_info == boot_old.memory_map_info
        && boot.cache_policy_info == boot_old.cache_policy_info
        && boot.target_paging_info == boot_old.target_paging_info
        && boot.direct_map_install_info == boot_old.direct_map_install_info
        && boot.edit_context == boot_old.edit_context
        && boot.commit_context == boot_old.commit_context
        && boot.table_alloc_context == boot_old.table_alloc_context
        && boot.page_allocator_info == boot_old.page_allocator_info
        && boot.plan_info == boot_old.plan_info
        && boot.install_info == boot_old.install_info
        && boot.install_lock == boot_old.install_lock
        && boot.ranges_pointer == boot_old.ranges_pointer
        && boot.ranges_capacity == boot_old.ranges_capacity
        && boot.flags == boot_old.flags
        && boot.reserved == boot_old.reserved
}

unsafe fn capture_transition_preconditions<P: TransitionPreconditionsPlatform>(
    platform: &mut P,
    context: AddressSpaceBuildContext,
) -> Result<TransitionPreconditionSnapshot, u32> {
    if context.flags != TRANSITION_BUILD_CONTEXT_VALID || context.reserved != 0
        || !transition_record_valid(context.build_info, core::mem::size_of::<AddressSpaceBuildInfo>())
        || !transition_record_valid(context.paging_space_info, core::mem::size_of::<PagingSpaceInfo>())
        || !transition_record_valid(context.paging_space_context, core::mem::size_of::<PagingSpaceContext>())
        || !transition_record_valid(context.direct_map_context, core::mem::size_of::<DirectMapInstallContext>())
        || !transition_record_valid(context.boot_map_context, core::mem::size_of::<BootMapContextView>())
    {
        return Err(ADDRESS_SPACE_BUILD_ERROR_INPUT);
    }
    // SAFETY: All nested pointers passed their aligned extent checks.
    let build = unsafe { precondition_read::<AddressSpaceBuildInfo>(context.build_info) };
    if build.flags != ADDRESS_SPACE_BUILD_FLAGS_COMPLETE {
        return Err(ADDRESS_SPACE_BUILD_ERROR_INCOMPLETE);
    }
    if build.root_physical & (PAGE_SIZE - 1) != 0 || build.sealed_generation == 0 {
        return Err(ADDRESS_SPACE_BUILD_ERROR_INPUT);
    }

    let space = unsafe { precondition_read::<PagingSpaceInfo>(context.paging_space_info) };
    let space_context = unsafe { precondition_read::<PagingSpaceContext>(context.paging_space_context) };
    if space.flags != (PAGING_SPACE_FLAG_VALID | PAGING_SPACE_FLAG_TLB_FLUSH_REQUIRED)
        || space.generation == 0
        || space.activation_generation != 0
    {
        return Err(ADDRESS_SPACE_BUILD_ERROR_STALE);
    }
    if space.pcid != 0 {
        return Err(ADDRESS_SPACE_BUILD_ERROR_CPU_MODE);
    }
    if space.root_physical != build.root_physical {
        return Err(ADDRESS_SPACE_BUILD_ERROR_INCOMPLETE);
    }
    if space_context.flags != PAGING_SPACE_CONTEXT_VALID
        || space_context.reserved != 0
        || space_context.table_resolver == 0
        || space_context.resolver_cookie == 0
        || space_context.table_owner_validator == 0
        || space_context.table_owner_cookie == 0
        || space_context.target_validator == 0
        || space_context.target_cookie == 0
        || space_context.serialization_lock == 0
    {
        return Err(ADDRESS_SPACE_BUILD_ERROR_INPUT);
    }

    let target_address = space_context.target_paging_info;
    let active_address = space_context.active_paging_info;
    if !transition_record_valid(target_address, core::mem::size_of::<PagingInfo>())
        || !transition_record_valid(active_address, core::mem::size_of::<PagingInfo>())
    {
        return Err(ADDRESS_SPACE_BUILD_ERROR_INPUT);
    }
    if target_address == active_address {
        return Err(ADDRESS_SPACE_BUILD_ERROR_ACTIVE_ROOT);
    }
    let target = unsafe { precondition_read::<PagingInfo>(target_address) };
    let active = unsafe { precondition_read::<PagingInfo>(active_address) };
    if target.flags & PAGING_FLAG_VALID == 0 || active.flags & PAGING_FLAG_VALID == 0 {
        return Err(ADDRESS_SPACE_BUILD_ERROR_INPUT);
    }
    if target.root_physical != build.root_physical {
        return Err(ADDRESS_SPACE_BUILD_ERROR_INCOMPLETE);
    }
    if active.root_physical == build.root_physical {
        return Err(ADDRESS_SPACE_BUILD_ERROR_ACTIVE_ROOT);
    }

    let direct_context = unsafe {
        precondition_read::<DirectMapInstallContext>(context.direct_map_context)
    };
    let boot_context = unsafe {
        precondition_read::<BootMapContextView>(context.boot_map_context)
    };
    if direct_context.flags != TRANSITION_DIRECT_CONTEXT_VALID
        || direct_context.reserved != 0
        || boot_context.flags != TRANSITION_BOOT_CONTEXT_VALID
        || boot_context.reserved != 0
        || direct_context.target_paging_info != target_address
        || boot_context.target_paging_info != target_address
    {
        return Err(ADDRESS_SPACE_BUILD_ERROR_INPUT);
    }
    if direct_context.page_allocator_info != boot_context.page_allocator_info
        || !transition_record_valid(
            direct_context.page_allocator_info,
            core::mem::size_of::<PageAllocatorInfo>(),
        )
    {
        return Err(ADDRESS_SPACE_BUILD_ERROR_ALLOCATOR);
    }
    if !transition_record_valid(
        direct_context.cache_policy_info,
        core::mem::size_of::<CachePolicyInfo>(),
    ) {
        return Err(ADDRESS_SPACE_BUILD_ERROR_TRANSITION_CACHE);
    }
    if !transition_record_valid(
        direct_context.install_info,
        core::mem::size_of::<DirectMapInstallInfo>(),
    ) || !transition_record_valid(
        boot_context.install_info,
        core::mem::size_of::<BootMapInstallInfoView>(),
    )
    {
        return Err(ADDRESS_SPACE_BUILD_ERROR_INPUT);
    }

    let allocator = unsafe {
        precondition_read::<PageAllocatorInfo>(direct_context.page_allocator_info)
    };
    let direct_install = unsafe {
        precondition_read::<DirectMapInstallInfo>(direct_context.install_info)
    };
    let boot_install = unsafe {
        precondition_read::<BootMapInstallInfoView>(boot_context.install_info)
    };
    if allocator.flags != TRANSITION_ALLOCATOR_VALID
        || allocator.last_error != 0
        || allocator.generation == 0
        || allocator.generation != build.sealed_generation
    {
        return Err(ADDRESS_SPACE_BUILD_ERROR_ALLOCATOR);
    }
    if direct_install.flags != (DIRECT_MAP_INSTALL_INFO_VALID | DIRECT_MAP_INSTALL_INFO_BUILT_INACTIVE)
        || direct_install.last_error != 0
        || direct_install.reserved != 0
        || direct_install.root_physical != build.root_physical
    {
        return Err(ADDRESS_SPACE_BUILD_ERROR_INCOMPLETE);
    }
    if direct_install.allocator_generation == 0
        || direct_install.allocator_generation > allocator.generation
    {
        return Err(ADDRESS_SPACE_BUILD_ERROR_ALLOCATOR);
    }
    if boot_install.flags != (TRANSITION_BOOT_INSTALL_VALID | TRANSITION_BOOT_INSTALL_BUILT_INACTIVE)
        || boot_install.last_error != 0
        || boot_install.root_physical != build.root_physical
        || boot_install.allocator_generation > allocator.generation
    {
        return Err(ADDRESS_SPACE_BUILD_ERROR_INCOMPLETE);
    }

    if !transition_record_valid(context.root_set, core::mem::size_of::<PagingRootSetInfo>()) {
        return Err(ADDRESS_SPACE_BUILD_ERROR_TRANSITION_REGISTRY);
    }
    let root_set = unsafe { precondition_read::<PagingRootSetInfo>(context.root_set) };
    if platform.validate_root_set_locked(context.root_set) != 1
        || !precondition_candidate_valid(&root_set, target_address, build.root_physical)
    {
        return Err(ADDRESS_SPACE_BUILD_ERROR_TRANSITION_REGISTRY);
    }
    if platform.verify_live_cache_snapshot(direct_context.cache_policy_info) != 0 {
        return Err(ADDRESS_SPACE_BUILD_ERROR_STALE);
    }
    set_transition_stage(16);
    Ok(TransitionPreconditionSnapshot {
        context, build_info: build, space_info: space, space_context,
        target, active, direct_context, boot_context, allocator,
        direct_install, boot_install, root_set,
    })
}

unsafe fn revalidate_transition_preconditions<P: TransitionPreconditionsPlatform>(
    platform: &mut P,
    context_address: u64,
    old: &TransitionPreconditionSnapshot,
) -> Result<(), u32> {
    let context = unsafe { precondition_read::<AddressSpaceBuildContext>(context_address) };
    if context.flags != TRANSITION_BUILD_CONTEXT_VALID || context.reserved != 0
        || context.build_info != old.context.build_info
        || context.paging_space_info != old.context.paging_space_info
        || context.paging_space_context != old.context.paging_space_context
        || context.direct_map_context != old.context.direct_map_context
        || context.boot_map_context != old.context.boot_map_context
        || context.root_set != old.context.root_set
    {
        return Err(ADDRESS_SPACE_BUILD_ERROR_TRANSITION_STALE);
    }
    let build = unsafe { precondition_read::<AddressSpaceBuildInfo>(context.build_info) };
    let space = unsafe { precondition_read::<PagingSpaceInfo>(context.paging_space_info) };
    let space_context = unsafe { precondition_read::<PagingSpaceContext>(context.paging_space_context) };
    let target = unsafe { precondition_read::<PagingInfo>(old.space_context.target_paging_info) };
    let active = unsafe { precondition_read::<PagingInfo>(old.space_context.active_paging_info) };
    let direct_context = unsafe { precondition_read::<DirectMapInstallContext>(context.direct_map_context) };
    let boot_context = unsafe { precondition_read::<BootMapContextView>(context.boot_map_context) };
    let allocator = unsafe { precondition_read::<PageAllocatorInfo>(old.direct_context.page_allocator_info) };
    let direct_install = unsafe { precondition_read::<DirectMapInstallInfo>(old.direct_context.install_info) };
    let boot_install = unsafe { precondition_read::<BootMapInstallInfoView>(old.boot_context.install_info) };
    let root_set = unsafe { precondition_read::<PagingRootSetInfo>(context.root_set) };

    if build.flags != old.build_info.flags
        || build.root_physical != old.build_info.root_physical
        || build.sealed_generation != old.build_info.sealed_generation
        || space != old.space_info
        || space_context != old.space_context
        || target != old.target
        || active != old.active
        || !precondition_allocator_matches(&allocator, &old.allocator)
        || !precondition_contexts_match(&direct_context, &old.direct_context, &boot_context, &old.boot_context)
        || direct_install != old.direct_install
        || boot_install != old.boot_install
    {
        return Err(ADDRESS_SPACE_BUILD_ERROR_TRANSITION_STALE);
    }
    if allocator.last_error != 0 {
        return Err(ADDRESS_SPACE_BUILD_ERROR_ALLOCATOR);
    }
    if root_set != old.root_set
        || platform.validate_root_set_locked(context.root_set) != 1
        || !precondition_candidate_valid(
            &root_set,
            old.space_context.target_paging_info,
            old.build_info.root_physical,
        )
    {
        return Err(ADDRESS_SPACE_BUILD_ERROR_TRANSITION_REGISTRY);
    }
    Ok(())
}

#[cfg(not(test))]
#[no_mangle]
pub unsafe extern "sysv64" fn address_space_build_verify_transition_preconditions(
    context: u64,
    state: u64,
) -> u32 {
    let mut platform = NativeTransitionRangePlatform;
    // SAFETY: The caller disables maskable interrupts and retains the candidate
    // root and metadata records for the duration of the verification.
    unsafe { verify_transition_preconditions_inner(&mut platform, context, state) }
}

unsafe fn verify_transition_preconditions_inner<P: TransitionPreconditionsPlatform>(
    platform: &mut P,
    context_address: u64,
    state_address: u64,
) -> u32 {
    if !transition_record_valid(context_address, core::mem::size_of::<AddressSpaceBuildContext>())
        || !transition_record_valid(state_address, core::mem::size_of::<BspTransitionState>())
    {
        return ADDRESS_SPACE_BUILD_ERROR_INPUT;
    }
    if platform.read_rflags() & (1 << 9) != 0 {
        return ADDRESS_SPACE_BUILD_ERROR_CPU_MODE;
    }
    let context = unsafe { precondition_read::<AddressSpaceBuildContext>(context_address) };
    if context.flags != TRANSITION_BUILD_CONTEXT_VALID || context.reserved != 0
        || !transition_record_valid(context.paging_space_info, core::mem::size_of::<PagingSpaceInfo>())
        || !transition_record_valid(context.paging_space_context, core::mem::size_of::<PagingSpaceContext>())
    {
        return ADDRESS_SPACE_BUILD_ERROR_INPUT;
    }
    if platform.validate_space_pair(context.paging_space_info, context.paging_space_context) != 0 {
        return ADDRESS_SPACE_BUILD_ERROR_STALE;
    }
    set_transition_stage(11);
    if platform.read_rflags() & (1 << 9) != 0 {
        return ADDRESS_SPACE_BUILD_ERROR_CPU_MODE;
    }
    if !platform.lock_try_acquire() {
        return ADDRESS_SPACE_BUILD_ERROR_TRANSITION_LOCK;
    }
    set_transition_stage(12);
    let first = unsafe { capture_transition_preconditions(platform, context) };
    platform.lock_release();
    let snapshot = match first {
        Ok(value) => value,
        Err(status) => return status,
    };

    set_transition_stage(17);
    let fault_status = platform.verify_fault_path(context_address, state_address);
    if fault_status != 0 {
        return fault_status;
    }
    set_transition_stage(18);
    if platform.validate_space_pair(
        snapshot.context.paging_space_info,
        snapshot.context.paging_space_context,
    ) != 0 || platform.verify_live_cache_snapshot(snapshot.direct_context.cache_policy_info) != 0 {
        return ADDRESS_SPACE_BUILD_ERROR_STALE;
    }
    set_transition_stage(19);

    if platform.read_rflags() & (1 << 9) != 0 {
        return ADDRESS_SPACE_BUILD_ERROR_CPU_MODE;
    }
    if !platform.lock_try_acquire() {
        return ADDRESS_SPACE_BUILD_ERROR_TRANSITION_LOCK;
    }
    set_transition_stage(20);
    let second = unsafe { revalidate_transition_preconditions(platform, context_address, &snapshot) };
    platform.lock_release();
    if let Err(status) = second {
        return status;
    }

    if platform.validate_space_pair(
        snapshot.context.paging_space_info,
        snapshot.context.paging_space_context,
    ) != 0 || platform.verify_live_cache_snapshot(snapshot.direct_context.cache_policy_info) != 0 {
        return ADDRESS_SPACE_BUILD_ERROR_STALE;
    }
    set_transition_stage(24);
    0
}


fn seal_address_space_error(build_info_address: u64, status: u32) -> u32 {
    if transition_record_valid(
        build_info_address,
        core::mem::size_of::<AddressSpaceBuildInfo>(),
    ) {
        // SAFETY: Every caller that publishes a seal error has already validated
        // the writable build-info record and its complete extent.
        unsafe {
            let build_info = &mut *(build_info_address as *mut AddressSpaceBuildInfo);
            build_info.last_error = status;
        }
    }
    status
}

fn seal_ranges_disjoint(
    first: u64,
    first_length: u64,
    second: u64,
    second_length: u64,
) -> bool {
    let Some(first_end) = first.checked_add(first_length) else {
        return false;
    };
    let Some(second_end) = second.checked_add(second_length) else {
        return false;
    };
    first_end <= second || second_end <= first
}

/// Validate the final installers and ledger, rewalk both mapping sets, enroll
/// the inactive root in the global inventory, and publish its generation seal.
///
/// # Safety
/// The build context and all records it references must remain resident and
/// stable. The candidate root must remain inactive until this function returns.
unsafe fn seal_address_space_inner<P: AddressSpaceSealPlatform>(
    platform: &mut P,
    context_address: u64,
) -> u32 {
    if !transition_record_valid(
        context_address,
        core::mem::size_of::<AddressSpaceBuildContext>(),
    ) {
        return ADDRESS_SPACE_BUILD_ERROR_INPUT;
    }

    // SAFETY: The caller's context pointer has passed alignment and extent checks.
    let context = unsafe {
        precondition_read::<AddressSpaceBuildContext>(context_address)
    };
    if context.flags != TRANSITION_BUILD_CONTEXT_VALID || context.reserved != 0 {
        return ADDRESS_SPACE_BUILD_ERROR_INPUT;
    }
    if !transition_record_valid(
        context.direct_map_context,
        core::mem::size_of::<DirectMapInstallContext>(),
    ) || !transition_record_valid(
        context.boot_map_context,
        core::mem::size_of::<BootMapContextView>(),
    ) || !transition_record_valid(
        context.build_info,
        core::mem::size_of::<AddressSpaceBuildInfo>(),
    ) {
        return ADDRESS_SPACE_BUILD_ERROR_INPUT;
    }

    // SAFETY: Each context and record pointer is aligned with a checked extent.
    let direct_context = unsafe {
        precondition_read::<DirectMapInstallContext>(context.direct_map_context)
    };
    let boot_context = unsafe {
        precondition_read::<BootMapContextView>(context.boot_map_context)
    };
    let build_info = unsafe {
        precondition_read::<AddressSpaceBuildInfo>(context.build_info)
    };
    let ready_flags = ADDRESS_SPACE_BUILD_FLAG_VALID
        | ADDRESS_SPACE_BUILD_FLAG_STARTED
        | ADDRESS_SPACE_BUILD_FLAG_DIRECT_OK
        | ADDRESS_SPACE_BUILD_FLAG_BOOT_OK
        | ADDRESS_SPACE_BUILD_FLAG_LEDGER_OK;
    if build_info.flags != ready_flags {
        return seal_address_space_error(context.build_info, ADDRESS_SPACE_BUILD_ERROR_INCOMPLETE);
    }

    if !transition_record_valid(
        direct_context.install_info,
        core::mem::size_of::<DirectMapInstallInfo>(),
    ) {
        return seal_address_space_error(context.build_info, ADDRESS_SPACE_BUILD_ERROR_INCOMPLETE);
    }
    // SAFETY: The direct-map install-info pointer passed aligned extent checks.
    let direct_install = unsafe {
        precondition_read::<DirectMapInstallInfo>(direct_context.install_info)
    };
    if direct_install.flags != (DIRECT_MAP_INSTALL_INFO_VALID | DIRECT_MAP_INSTALL_INFO_BUILT_INACTIVE)
        || direct_install.last_error != 0
        || direct_install.reserved != 0
        || direct_install.expected_4k_leaves != direct_install.committed_4k_leaves
        || direct_install.expected_2m_leaves != direct_install.committed_2m_leaves
        || direct_install.committed_bytes == 0
    {
        return seal_address_space_error(context.build_info, ADDRESS_SPACE_BUILD_ERROR_INCOMPLETE);
    }
    if direct_install.allocator_generation == 0 {
        return seal_address_space_error(context.build_info, ADDRESS_SPACE_BUILD_ERROR_GENERATION);
    }

    if !transition_record_valid(
        boot_context.install_info,
        core::mem::size_of::<BootMapInstallInfoView>(),
    ) {
        return seal_address_space_error(context.build_info, ADDRESS_SPACE_BUILD_ERROR_INCOMPLETE);
    }
    // SAFETY: The boot-map install-info view passed aligned extent checks.
    let boot_install = unsafe {
        precondition_read::<BootMapInstallInfoView>(boot_context.install_info)
    };
    if boot_install.flags != (TRANSITION_BOOT_INSTALL_VALID | TRANSITION_BOOT_INSTALL_BUILT_INACTIVE)
        || boot_install.last_error != 0
        || boot_install.plan_error != 0
        || boot_install.expected_pages != boot_install.committed_pages
        || boot_install.committed_bytes == 0
    {
        return seal_address_space_error(context.build_info, ADDRESS_SPACE_BUILD_ERROR_INCOMPLETE);
    }
    if boot_install.allocator_generation == 0
        || boot_install.allocator_generation < direct_install.allocator_generation
    {
        return seal_address_space_error(context.build_info, ADDRESS_SPACE_BUILD_ERROR_GENERATION);
    }
    let root_physical = direct_install.root_physical;
    if boot_install.root_physical != root_physical {
        return seal_address_space_error(context.build_info, ADDRESS_SPACE_BUILD_ERROR_INCOMPLETE);
    }

    if !transition_record_valid(
        boot_context.target_paging_info,
        core::mem::size_of::<PagingInfo>(),
    ) || direct_context.target_paging_info != boot_context.target_paging_info
    {
        return seal_address_space_error(context.build_info, ADDRESS_SPACE_BUILD_ERROR_INCOMPLETE);
    }
    // SAFETY: The target paging record passed aligned extent validation.
    let target_paging = unsafe {
        precondition_read::<PagingInfo>(boot_context.target_paging_info)
    };
    if target_paging.root_physical != root_physical
        || !transition_record_valid(
            context.paging_space_info,
            core::mem::size_of::<PagingSpaceInfo>(),
        )
    {
        return seal_address_space_error(context.build_info, ADDRESS_SPACE_BUILD_ERROR_INCOMPLETE);
    }
    // SAFETY: The paging-space record passed aligned extent validation.
    let space_info = unsafe {
        precondition_read::<PagingSpaceInfo>(context.paging_space_info)
    };
    if space_info.flags & PAGING_SPACE_FLAG_VALID == 0
        || space_info.root_physical != root_physical
        || space_info.mapping_count == 0
        || build_info.root_physical != root_physical
    {
        return seal_address_space_error(context.build_info, ADDRESS_SPACE_BUILD_ERROR_INCOMPLETE);
    }

    if !transition_record_valid(
        direct_context.page_allocator_info,
        core::mem::size_of::<PageAllocatorInfo>(),
    ) || direct_context.page_allocator_info != boot_context.page_allocator_info
    {
        return seal_address_space_error(context.build_info, ADDRESS_SPACE_BUILD_ERROR_GENERATION);
    }
    // SAFETY: The matching allocator record passed aligned extent validation.
    let allocator = unsafe {
        precondition_read::<PageAllocatorInfo>(direct_context.page_allocator_info)
    };
    if allocator.generation == 0 || allocator.generation < boot_install.allocator_generation {
        return seal_address_space_error(context.build_info, ADDRESS_SPACE_BUILD_ERROR_GENERATION);
    }

    // Keep the same order as the assembly contract: boot-map translations
    // first, then every allocator-RAM direct-map leaf.
    let boot_status = platform.verify_boot_mappings(context_address);
    if boot_status != 0 {
        return seal_address_space_error(context.build_info, boot_status);
    }
    let direct_status = platform.verify_direct_mappings(context_address);
    if direct_status != 0 {
        return seal_address_space_error(context.build_info, direct_status);
    }

    if !transition_record_valid(
        context.root_set,
        core::mem::size_of::<PagingRootSetInfo>(),
    ) || !transition_record_valid(
        context.root_descriptor,
        core::mem::size_of::<PagingRootDescriptor>(),
    ) || !transition_record_valid(
        context.paging_space_context,
        core::mem::size_of::<PagingSpaceContext>(),
    ) {
        return seal_address_space_error(context.build_info, ADDRESS_SPACE_BUILD_ERROR_ROOT_REGISTRY);
    }

    let descriptor_address = context.root_descriptor;
    // SAFETY: The paging-space context has a checked aligned extent.
    let space_context = unsafe {
        precondition_read::<PagingSpaceContext>(context.paging_space_context)
    };
    if !seal_ranges_disjoint(
        descriptor_address,
        core::mem::size_of::<PagingRootDescriptor>() as u64,
        context_address,
        core::mem::size_of::<AddressSpaceBuildContext>() as u64,
    ) || !seal_ranges_disjoint(
        descriptor_address,
        core::mem::size_of::<PagingRootDescriptor>() as u64,
        context.paging_space_context,
        core::mem::size_of::<PagingSpaceContext>() as u64,
    ) {
        return seal_address_space_error(context.build_info, ADDRESS_SPACE_BUILD_ERROR_ROOT_REGISTRY);
    }

    // SAFETY: The scratch descriptor is writable, aligned and disjoint from
    // both caller-owned contexts. It is copied before this routine returns.
    unsafe {
        core::ptr::write(
            descriptor_address as *mut PagingRootDescriptor,
            PagingRootDescriptor {
                paging_info: space_context.target_paging_info,
                table_resolver: space_context.table_resolver,
                resolver_cookie: space_context.resolver_cookie,
                table_owner_validator: space_context.table_owner_validator,
                owner_cookie: space_context.table_owner_cookie,
                flags: TRANSITION_ROOT_FLAG_VALID | TRANSITION_ROOT_FLAG_INACTIVE,
                reserved: 0,
            },
        );
    }

    // SAFETY: The root-set record has a validated extent; its descriptor array
    // is checked for alignment, capacity and overflow before individual reads.
    let root_set = unsafe {
        precondition_read::<PagingRootSetInfo>(context.root_set)
    };
    if root_set.flags != TRANSITION_ROOT_SET_FLAGS
        || root_set.reserved0 != 0
        || root_set.reserved1 != 0
        || root_set.generation == 0
        || root_set.count > root_set.capacity
        || root_set.capacity > PAGING_ROOT_SET_MAX_ROOTS
        || root_set.count > PAGING_ROOT_SET_MAX_ROOTS
        || root_set.roots_pointer == 0
        || root_set.roots_pointer & 7 != 0
    {
        return seal_address_space_error(context.build_info, ADDRESS_SPACE_BUILD_ERROR_ROOT_REGISTRY);
    }
    let Some(array_bytes) = u64::from(root_set.capacity)
        .checked_mul(core::mem::size_of::<PagingRootDescriptor>() as u64)
    else {
        return seal_address_space_error(context.build_info, ADDRESS_SPACE_BUILD_ERROR_ROOT_REGISTRY);
    };
    if root_set.roots_pointer.checked_add(array_bytes).is_none() {
        return seal_address_space_error(context.build_info, ADDRESS_SPACE_BUILD_ERROR_ROOT_REGISTRY);
    }

    let target_address = space_context.target_paging_info;
    let mut index = 0u32;
    let mut already_registered = false;
    while index < root_set.count {
        let Some(offset) = u64::from(index)
            .checked_mul(core::mem::size_of::<PagingRootDescriptor>() as u64)
        else {
            return seal_address_space_error(context.build_info, ADDRESS_SPACE_BUILD_ERROR_ROOT_REGISTRY);
        };
        let Some(entry_address) = root_set.roots_pointer.checked_add(offset) else {
            return seal_address_space_error(context.build_info, ADDRESS_SPACE_BUILD_ERROR_ROOT_REGISTRY);
        };
        let Some(entry_end) = entry_address.checked_add(core::mem::size_of::<PagingRootDescriptor>() as u64) else {
            return seal_address_space_error(context.build_info, ADDRESS_SPACE_BUILD_ERROR_ROOT_REGISTRY);
        };
        let array_end = root_set.roots_pointer + array_bytes;
        if entry_end > array_end {
            return seal_address_space_error(context.build_info, ADDRESS_SPACE_BUILD_ERROR_ROOT_REGISTRY);
        }
        // SAFETY: The entry address is inside the checked root descriptor array.
        let entry = unsafe {
            precondition_read::<PagingRootDescriptor>(entry_address)
        };
        if !transition_record_valid(
            entry.paging_info,
            core::mem::size_of::<PagingInfo>(),
        ) {
            return seal_address_space_error(context.build_info, ADDRESS_SPACE_BUILD_ERROR_ROOT_REGISTRY);
        }

        if entry.paging_info == target_address {
            if entry.table_resolver != space_context.table_resolver
                || entry.resolver_cookie != space_context.resolver_cookie
                || entry.table_owner_validator != space_context.table_owner_validator
                || entry.owner_cookie != space_context.table_owner_cookie
                || entry.flags != (TRANSITION_ROOT_FLAG_VALID | TRANSITION_ROOT_FLAG_INACTIVE)
                || entry.reserved != 0
            {
                return seal_address_space_error(context.build_info, ADDRESS_SPACE_BUILD_ERROR_ROOT_REGISTRY);
            }
            already_registered = true;
        } else {
            // SAFETY: This entry's paging_info passed alignment and extent checks.
            let other_paging = unsafe {
                precondition_read::<PagingInfo>(entry.paging_info)
            };
            if other_paging.root_physical == root_physical {
                return seal_address_space_error(context.build_info, ADDRESS_SPACE_BUILD_ERROR_ROOT_REGISTRY);
            }
        }
        index += 1;
    }

    if !already_registered
        && platform.register_inactive_root(context.root_set, descriptor_address) != 0
    {
        return seal_address_space_error(context.build_info, ADDRESS_SPACE_BUILD_ERROR_ROOT_REGISTRY);
    }

    // The allocator's current generation is the seal. The boot/direct installer
    // generations are lower bounds because ledger registration can allocate
    // additional page-table pages after either installer commits.
    // SAFETY: The build-info record is caller-owned, writable and was validated.
    unsafe {
        let info = &mut *(context.build_info as *mut AddressSpaceBuildInfo);
        info.sealed_generation = allocator.generation;
        info.flags |= ADDRESS_SPACE_BUILD_FLAG_SEALED;
    }
    0
}

/// Finalize a verified inactive root, enroll it in the global inventory, and
/// publish the final allocator generation without activating CR3.
///
/// # Safety
/// All build, installer, paging-space, allocator and root-set records must
/// remain resident and stable until this routine returns.
#[cfg(not(test))]
#[no_mangle]
pub unsafe extern "sysv64" fn address_space_build_seal(context: u64) -> u32 {
    let mut platform = NativeTransitionRangePlatform;
    // SAFETY: Forwarded caller contract; only the caller-owned root descriptor
    // scratch and final build-info seal fields are mutated.
    unsafe { seal_address_space_inner(&mut platform, context) }
}


trait LedgerChunkPlatform {
    fn expected_validator(&self) -> u64;
    fn set_stage(&mut self, stage: u32);
    fn record_range_index(&mut self, index: u32);
    fn record_request(&mut self, context: &PagingSpaceContext, request: &MapRequest);
    fn register_verified(&mut self, info: u64, context: u64, request: u64) -> u32;
    fn set_ledger_error(&mut self, status: u32);
}

#[cfg(not(test))]
unsafe extern "sysv64" {
    fn address_space_build_validate_mapping_owner(
        page: u64, owner: u32, flags: u32, context: u64,
    ) -> u32;
    fn paging_space_register_verified(info: u64, context: u64, request: u64) -> u32;
    static mut address_space_build_stage: u32;
    static mut address_space_build_ledger_range: u32;
    static mut address_space_build_ledger_error: u32;
    static mut address_space_ledger_validator_seen: u64;
    static mut address_space_ledger_cookie_seen: u64;
    static mut address_space_ledger_pa_seen: u64;
    static mut address_space_ledger_owner_seen: u32;
    static mut address_space_ledger_flags_seen: u32;
    static mut address_space_ledger_return_seen: u32;
}

#[cfg(not(test))]
struct NativeLedgerChunkPlatform;

#[cfg(not(test))]
impl LedgerChunkPlatform for NativeLedgerChunkPlatform {
    fn expected_validator(&self) -> u64 {
        address_space_build_validate_mapping_owner as usize as u64
    }

    fn set_stage(&mut self, stage: u32) {
        // SAFETY: the builder owns this serialized startup diagnostic.
        unsafe {
            core::arch::asm!(
                "mov dword ptr [rip + {cell}], {value:e}",
                cell = sym address_space_build_stage,
                value = in(reg) stage,
                options(nostack, preserves_flags),
            );
        }
    }

    fn record_range_index(&mut self, index: u32) {
        // SAFETY: the builder owns this serialized per-range diagnostic.
        unsafe {
            core::arch::asm!(
                "mov dword ptr [rip + {cell}], {value:e}",
                cell = sym address_space_build_ledger_range,
                value = in(reg) index,
                options(nostack, preserves_flags),
            );
        }
    }

    fn record_request(&mut self, context: &PagingSpaceContext, request: &MapRequest) {
        // SAFETY: these diagnostics are serialized by the inactive-root builder.
        // Use explicit RIP-relative stores to avoid writable-data GOT relocations.
        unsafe {
            core::arch::asm!(
                "mov qword ptr [rip + {validator}], {validator_value}",
                "mov qword ptr [rip + {cookie}], {cookie_value}",
                "mov qword ptr [rip + {physical}], {physical_value}",
                "mov dword ptr [rip + {owner}], {owner_value:e}",
                "mov dword ptr [rip + {flags}], {flags_value:e}",
                "mov dword ptr [rip + {result}], {result_value:e}",
                validator = sym address_space_ledger_validator_seen,
                cookie = sym address_space_ledger_cookie_seen,
                physical = sym address_space_ledger_pa_seen,
                owner = sym address_space_ledger_owner_seen,
                flags = sym address_space_ledger_flags_seen,
                result = sym address_space_ledger_return_seen,
                validator_value = in(reg) context.target_validator,
                cookie_value = in(reg) context.target_cookie,
                physical_value = in(reg) request.physical_base,
                owner_value = in(reg) request.owner_id,
                flags_value = in(reg) request.map_flags,
                result_value = in(reg) u32::MAX,
                options(nostack, preserves_flags),
            );
        }
    }

    fn register_verified(&mut self, info: u64, context: u64, request: u64) -> u32 {
        // SAFETY: the inner routine validates and retains all three records.
        unsafe { paging_space_register_verified(info, context, request) }
    }

    fn set_ledger_error(&mut self, status: u32) {
        // SAFETY: the builder owns this serialized error diagnostic.
        unsafe {
            core::arch::asm!(
                "mov dword ptr [rip + {cell}], {value:e}",
                cell = sym address_space_build_ledger_error,
                value = in(reg) status,
                options(nostack, preserves_flags),
            );
        }
    }
}

unsafe fn register_ledger_chunks_inner<P: LedgerChunkPlatform>(
    platform: &mut P,
    info_address: u64,
    context_address: u64,
    request_address: u64,
    owner_context: u64,
) -> u32 {
    if !transition_record_valid(info_address, core::mem::size_of::<PagingSpaceInfo>())
        || !transition_record_valid(context_address, core::mem::size_of::<PagingSpaceContext>())
        || !transition_record_valid(request_address, core::mem::size_of::<MapRequest>())
        || owner_context == 0
        || owner_context & 7 != 0
    {
        return ADDRESS_SPACE_BUILD_ERROR_INPUT;
    }

    // SAFETY: each record passed aligned-pointer and complete-extent checks.
    let info = unsafe { precondition_read::<PagingSpaceInfo>(info_address) };
    let space_context = unsafe {
        precondition_read::<PagingSpaceContext>(context_address)
    };
    let mut request = unsafe { precondition_read::<MapRequest>(request_address) };

    if info.flags & PAGING_SPACE_FLAG_VALID == 0
        || space_context.flags != 1
        || space_context.reserved != 0
    {
        return ADDRESS_SPACE_BUILD_ERROR_INPUT;
    }
    if space_context.target_validator != platform.expected_validator()
        || space_context.target_cookie != owner_context
    {
        platform.set_ledger_error(ADDRESS_SPACE_LEDGER_OWNER_CONTEXT_ERROR);
        return ADDRESS_SPACE_LEDGER_OWNER_CONTEXT_ERROR;
    }
    if request.page_count == 0
        || request.owner_id == 0
        || request.map_flags & !0x7 != 0
        || request.virtual_base & (PAGE_SIZE - 1) != 0
        || request.physical_base & (PAGE_SIZE - 1) != 0
    {
        return ADDRESS_SPACE_BUILD_ERROR_INPUT;
    }

    let Some(total_bytes) = request.page_count.checked_mul(PAGE_SIZE) else {
        return ADDRESS_SPACE_BUILD_ERROR_INPUT;
    };
    if request.virtual_base.checked_add(total_bytes).is_none()
        || request.physical_base.checked_add(total_bytes).is_none()
    {
        return ADDRESS_SPACE_BUILD_ERROR_INPUT;
    }

    let mut remaining = request.page_count;
    while remaining != 0 {
        let chunk_pages = core::cmp::min(remaining, MAX_PAGES_PER_MAP);
        let Some(chunk_bytes) = chunk_pages.checked_mul(PAGE_SIZE) else {
            return ADDRESS_SPACE_BUILD_ERROR_INPUT;
        };
        let Some(next_virtual) = request.virtual_base.checked_add(chunk_bytes) else {
            return ADDRESS_SPACE_BUILD_ERROR_INPUT;
        };
        let Some(next_physical) = request.physical_base.checked_add(chunk_bytes) else {
            return ADDRESS_SPACE_BUILD_ERROR_INPUT;
        };

        request.page_count = chunk_pages;
        // SAFETY: request_address passed alignment and full-extent validation.
        unsafe { core::ptr::write(request_address as *mut MapRequest, request) };
        platform.set_stage(8);
        platform.record_request(&space_context, &request);
        let status = platform.register_verified(info_address, context_address, request_address);
        if status != 0 {
            platform.set_ledger_error(status);
            return status;
        }

        remaining -= chunk_pages;
        request.virtual_base = next_virtual;
        request.physical_base = next_physical;
        request.page_count = remaining;
    }

    // Preserve the former helper's final request advancement.
    unsafe { core::ptr::write(request_address as *mut MapRequest, request) };
    0
}




fn reject_boot_ledger_range<P: LedgerChunkPlatform>(platform: &mut P) -> u32 {
    platform.set_ledger_error(u32::MAX);
    ADDRESS_SPACE_BUILD_ERROR_LEDGER
}

/// Register every boot-map identity extent into the paging-space lifecycle
/// ledger, delegating each bounded request to the verified chunk registrar.
///
/// # Safety
/// The build context, paging-space records, owner cookie, boot-map plan and
/// range array must remain resident and stable for the full operation.
unsafe fn register_boot_ledger_ranges_inner<P: LedgerChunkPlatform>(
    platform: &mut P,
    build_address: u64,
) -> u32 {
    if !transition_record_valid(
        build_address,
        core::mem::size_of::<AddressSpaceBuildContext>(),
    ) {
        return reject_boot_ledger_range(platform);
    }
    // SAFETY: the build context passed alignment and full-extent validation.
    let build = unsafe {
        core::ptr::read(build_address as *const AddressSpaceBuildContext)
    };
    if build.flags != ADDRESS_SPACE_BUILD_CONTEXT_VALID
        || build.reserved != 0
        || !transition_record_valid(
            build.boot_map_context,
            core::mem::size_of::<BootMapContextView>(),
        )
        || !transition_record_valid(
            build.paging_space_info,
            core::mem::size_of::<PagingSpaceInfo>(),
        )
        || !transition_record_valid(
            build.paging_space_context,
            core::mem::size_of::<PagingSpaceContext>(),
        )
        || !transition_record_valid(
            build.mapping_owner_context,
            core::mem::size_of::<MappingOwnerContext>(),
        )
    {
        return reject_boot_ledger_range(platform);
    }

    // SAFETY: all records have passed aligned extent validation.
    let boot = unsafe {
        core::ptr::read(build.boot_map_context as *const BootMapContextView)
    };
    if boot.flags != TRANSITION_BOOT_CONTEXT_VALID
        || boot.reserved != 0
        || !transition_record_valid(
            build.mapping_owner_context,
            core::mem::size_of::<MappingOwnerContext>(),
        )
    {
        return reject_boot_ledger_range(platform);
    }
    // SAFETY: the mapping-owner context passed aligned extent validation.
    let owner = unsafe {
        core::ptr::read(build.mapping_owner_context as *const MappingOwnerContext)
    };
    if owner.flags != ADDRESS_SPACE_MAPPING_OWNER_CONTEXT_VALID
        || owner.reserved != 0
        || owner.allocator_info == 0
        || owner.allocator_info != boot.page_allocator_info
        || owner.boot_map_context != build.boot_map_context
    {
        return reject_boot_ledger_range(platform);
    }
    if !transition_record_valid(
        boot.plan_info,
        core::mem::size_of::<BootMapPlanView>(),
    ) {
        return reject_boot_ledger_range(platform);
    }
    // SAFETY: the plan pointer passed its aligned extent check.
    let plan = unsafe {
        core::ptr::read(boot.plan_info as *const BootMapPlanView)
    };
    if plan.flags & BOOT_MAP_FLAG_VALID == 0
        || plan.last_error != 0
        || plan.reserved != 0
        || plan.range_count > plan.range_capacity
        || plan.range_count > boot.ranges_capacity
        || plan.range_capacity > BOOT_MAP_MAX_RANGES
        || plan.range_count > BOOT_MAP_MAX_RANGES
        || plan.ranges_pointer == 0
        || plan.ranges_pointer & 7 != 0
        || plan.ranges_pointer != boot.ranges_pointer
    {
        return reject_boot_ledger_range(platform);
    }

    let Some(range_bytes) = u64::from(plan.range_count)
        .checked_mul(core::mem::size_of::<BootMapRangeView>() as u64)
    else {
        return reject_boot_ledger_range(platform);
    };
    if plan.ranges_pointer.checked_add(range_bytes).is_none() {
        return reject_boot_ledger_range(platform);
    }

    let mut index = 0u32;
    while index < plan.range_count {
        platform.record_range_index(index);
        let Some(offset) = u64::from(index)
            .checked_mul(core::mem::size_of::<BootMapRangeView>() as u64)
        else {
            return reject_boot_ledger_range(platform);
        };
        let Some(range_address) = plan.ranges_pointer.checked_add(offset) else {
            return reject_boot_ledger_range(platform);
        };
        if range_address
            .checked_add(core::mem::size_of::<BootMapRangeView>() as u64)
            .is_none()
        {
            return reject_boot_ledger_range(platform);
        }
        // SAFETY: the row lies within the checked boot-map range array.
        let range = unsafe {
            core::ptr::read(range_address as *const BootMapRangeView)
        };
        if range.base & (PAGE_SIZE - 1) != 0
            || range.length == 0
            || range.length & (PAGE_SIZE - 1) != 0
            || range.owner_id == 0
        {
            return reject_boot_ledger_range(platform);
        }

        let mut request = MapRequest {
            virtual_base: range.base,
            physical_base: range.base,
            page_count: range.length / PAGE_SIZE,
            owner_id: range.owner_id,
            map_flags: range.map_flags & MAP_MASK,
        };
        // SAFETY: the stack-local MapRequest is naturally 8-byte aligned and
        // remains writable until the synchronous chunk registration returns.
        let status = unsafe {
            register_ledger_chunks_inner(
                platform,
                build.paging_space_info,
                build.paging_space_context,
                &mut request as *mut MapRequest as u64,
                build.mapping_owner_context,
            )
        };
        if status != 0 {
            return status;
        }
        index += 1;
    }
    0
}

/// Register all boot-map ranges without retaining a NASM request frame.
///
/// # Safety
/// All build, paging-space, owner and boot-map records must remain stable for
/// the duration of this synchronous operation.
#[cfg(not(test))]
#[no_mangle]
pub unsafe extern "sysv64" fn address_space_build_register_boot_ledger_ranges(
    build_context: u64,
) -> u32 {
    let mut platform = NativeLedgerChunkPlatform;
    // SAFETY: the inner function validates the nested records and range array.
    unsafe { register_boot_ledger_ranges_inner(&mut platform, build_context) }
}

const ADDRESS_SPACE_LEDGER_OWNER_PROBE_ERROR: u32 = 0xFFFF_FFFC;

trait LedgerOwnerProbePlatform {
    fn expected_validator(&self) -> u64;
    fn validate_owner(&mut self, page: u64, owner: u32, flags: u32, context: u64) -> u32;
    fn record_status(&mut self, status: u32);
}

#[cfg(not(test))]
unsafe extern "sysv64" {
    static mut address_space_build_owner_probe_status: u32;
}

#[cfg(not(test))]
struct NativeLedgerOwnerProbePlatform;

#[cfg(not(test))]
impl LedgerOwnerProbePlatform for NativeLedgerOwnerProbePlatform {
    fn expected_validator(&self) -> u64 {
        address_space_build_validate_mapping_owner as usize as u64
    }

    fn validate_owner(&mut self, page: u64, owner: u32, flags: u32, context: u64) -> u32 {
        // SAFETY: the caller pins the owner context and the immutable first range.
        unsafe { address_space_build_validate_mapping_owner(page, owner, flags, context) }
    }

    fn record_status(&mut self, status: u32) {
        // Use an explicit RIP-relative store: a direct Rust reference to this
        // writable NASM-owned diagnostic cell emits a GOTPCREL relocation,
        // which is not permitted in the relocatable kernel image.
        unsafe {
            core::arch::asm!(
                "mov dword ptr [rip + {cell}], {value:e}",
                cell = sym address_space_build_owner_probe_status,
                value = in(reg) status,
                options(nostack, preserves_flags),
            );
        }
    }
}

unsafe fn probe_boot_ledger_owners_inner<P: LedgerOwnerProbePlatform>(
    platform: &mut P,
    build_address: u64,
) -> u32 {
    if !transition_record_valid(
        build_address,
        core::mem::size_of::<AddressSpaceBuildContext>(),
    ) {
        return ADDRESS_SPACE_LEDGER_OWNER_CONTEXT_ERROR;
    }
    // SAFETY: the caller's build context passed aligned extent validation.
    let build = unsafe {
        precondition_read::<AddressSpaceBuildContext>(build_address)
    };
    if build.flags != 1
        || build.reserved != 0
        || !transition_record_valid(
            build.direct_map_context,
            core::mem::size_of::<DirectMapInstallContext>(),
        )
        || !transition_record_valid(
            build.boot_map_context,
            core::mem::size_of::<BootMapContextView>(),
        )
        || !transition_record_valid(
            build.paging_space_context,
            core::mem::size_of::<PagingSpaceContext>(),
        )
        || !transition_record_valid(
            build.mapping_owner_context,
            core::mem::size_of::<MappingOwnerContext>(),
        )
    {
        return ADDRESS_SPACE_LEDGER_OWNER_CONTEXT_ERROR;
    }

    // SAFETY: all four nested records passed aligned extent validation.
    let direct = unsafe {
        precondition_read::<DirectMapInstallContext>(build.direct_map_context)
    };
    let boot = unsafe {
        precondition_read::<BootMapContextView>(build.boot_map_context)
    };
    let owner = unsafe {
        precondition_read::<MappingOwnerContext>(build.mapping_owner_context)
    };
    let mut space = unsafe {
        precondition_read::<PagingSpaceContext>(build.paging_space_context)
    };

    if direct.flags != 1
        || direct.reserved != 0
        || boot.flags != 1
        || boot.reserved != 0
        || owner.flags != ADDRESS_SPACE_MAPPING_OWNER_CONTEXT_VALID
        || owner.reserved != 0
        || owner.allocator_info == 0
        || owner.allocator_info != direct.page_allocator_info
        || owner.boot_map_context != build.boot_map_context
        || direct.target_paging_info == 0
        || direct.target_paging_info != boot.target_paging_info
        || direct.target_paging_info != space.target_paging_info
    {
        return ADDRESS_SPACE_LEDGER_OWNER_CONTEXT_ERROR;
    }

    // Bind the same composite validator/cookie pair used by later ledger
    // registration and unmapping before probing immutable boot ranges.
    space.target_validator = platform.expected_validator();
    space.target_cookie = build.mapping_owner_context;
    // SAFETY: build.paging_space_context is a writable, pinned kernel record.
    unsafe {
        core::ptr::write(
            build.paging_space_context as *mut PagingSpaceContext,
            space,
        );
    }
    if space.target_validator == 0 || space.target_cookie != build.mapping_owner_context {
        return ADDRESS_SPACE_LEDGER_OWNER_CONTEXT_ERROR;
    }

    if !transition_record_valid(boot.plan_info, core::mem::size_of::<BootMapPlanView>()) {
        return ADDRESS_SPACE_LEDGER_OWNER_CONTEXT_ERROR;
    }
    // SAFETY: the boot-map plan record passed aligned extent validation.
    let plan = unsafe { precondition_read::<BootMapPlanView>(boot.plan_info) };
    if plan.flags & BOOT_MAP_FLAG_VALID == 0
        || plan.reserved != 0
        || plan.range_count == 0
        || plan.range_count > plan.range_capacity
        || plan.range_count > boot.ranges_capacity
        || plan.range_count > BOOT_MAP_MAX_RANGES
        || plan.range_capacity > BOOT_MAP_MAX_RANGES
        || plan.ranges_pointer == 0
        || plan.ranges_pointer & 7 != 0
        || plan.ranges_pointer != boot.ranges_pointer
    {
        return ADDRESS_SPACE_LEDGER_OWNER_CONTEXT_ERROR;
    }
    let Some(range_bytes) = u64::from(plan.range_count)
        .checked_mul(core::mem::size_of::<BootMapRangeView>() as u64)
    else {
        return ADDRESS_SPACE_LEDGER_OWNER_CONTEXT_ERROR;
    };
    if plan.ranges_pointer.checked_add(range_bytes).is_none() {
        return ADDRESS_SPACE_LEDGER_OWNER_CONTEXT_ERROR;
    }
    // SAFETY: the first range lies within the checked immutable range array.
    let first = unsafe {
        precondition_read::<BootMapRangeView>(plan.ranges_pointer)
    };
    if first.base & (PAGE_SIZE - 1) != 0
        || first.length < PAGE_SIZE
        || first.length & (PAGE_SIZE - 1) != 0
        || first.owner_id == 0
    {
        return ADDRESS_SPACE_LEDGER_OWNER_CONTEXT_ERROR;
    }
    let Some(end) = first.base.checked_add(first.length) else {
        return ADDRESS_SPACE_LEDGER_OWNER_CONTEXT_ERROR;
    };
    let Some(last_page) = end.checked_sub(PAGE_SIZE) else {
        return ADDRESS_SPACE_LEDGER_OWNER_CONTEXT_ERROR;
    };
    let flags = first.map_flags & MAP_MASK;

    let first_status = platform.validate_owner(
        first.base,
        first.owner_id,
        flags,
        build.mapping_owner_context,
    );
    platform.record_status(first_status);
    if first_status != 1 {
        return ADDRESS_SPACE_LEDGER_OWNER_PROBE_ERROR;
    }

    let last_status = platform.validate_owner(
        last_page,
        first.owner_id,
        flags,
        build.mapping_owner_context,
    );
    platform.record_status(last_status);
    if last_status != 1 {
        return ADDRESS_SPACE_LEDGER_OWNER_PROBE_ERROR;
    }
    0
}

/// Bind the Rust owner callback and probe both ends of the first boot range.
///
/// # Safety
/// The build context, both installer contexts, paging-space context, owner
/// context and boot-map range array must remain resident and stable.
#[cfg(not(test))]
#[no_mangle]
pub unsafe extern "sysv64" fn address_space_build_probe_boot_ledger_owners(
    build_context: u64,
) -> u32 {
    let mut platform = NativeLedgerOwnerProbePlatform;
    // SAFETY: forwarded caller contract; the inner routine validates all records.
    unsafe { probe_boot_ledger_owners_inner(&mut platform, build_context) }
}


trait InactiveBuildPlatform {
    fn stage(&mut self, stage: u32);
    fn preflight(&mut self, context: u64) -> u32;
    fn install_direct_map(&mut self, context: u64) -> u32;
    fn validate_boot_capacity(&mut self, context: u64) -> u32;
    fn install_boot_map(&mut self, context: u64) -> u32;
    fn probe_boot_ledger_owners(&mut self, context: u64) -> u32;
    fn register_boot_ledger_ranges(&mut self, context: u64) -> u32;
    fn ledger_error(&mut self) -> u32;
    fn set_ledger_error(&mut self, status: u32);
}

#[cfg(not(test))]
unsafe extern "sysv64" {
    #[link_name = "direct_map_install"]
    fn inactive_direct_map_install(context: u64) -> u32;
    #[link_name = "boot_map_install"]
    fn inactive_boot_map_install(context: u64) -> u32;
}

#[cfg(not(test))]
struct NativeInactiveBuildPlatform;

#[cfg(not(test))]
impl InactiveBuildPlatform for NativeInactiveBuildPlatform {
    fn stage(&mut self, stage: u32) {
        // SAFETY: the BSP inactive-build transaction owns this diagnostic word.
        unsafe { address_space_build_range_set_stage(stage) };
    }

    fn preflight(&mut self, context: u64) -> u32 {
        // SAFETY: the Rust preflight validates the context and every nested record.
        unsafe { address_space_build_preflight(context) }
    }

    fn install_direct_map(&mut self, context: u64) -> u32 {
        // SAFETY: the preflight establishes the shared target and installer contexts;
        // direct_map_install performs its own complete validation.
        unsafe { inactive_direct_map_install(context) }
    }

    fn validate_boot_capacity(&mut self, context: u64) -> u32 {
        // SAFETY: the capacity validator checks allocator, paging and plan records.
        unsafe { address_space_build_validate_boot_table_capacity(context) }
    }

    fn install_boot_map(&mut self, context: u64) -> u32 {
        // SAFETY: boot_map_install independently validates the map plan and target.
        unsafe { inactive_boot_map_install(context) }
    }

    fn probe_boot_ledger_owners(&mut self, context: u64) -> u32 {
        // SAFETY: the owner probe validates the build context and range array.
        unsafe { address_space_build_probe_boot_ledger_owners(context) }
    }

    fn register_boot_ledger_ranges(&mut self, context: u64) -> u32 {
        // SAFETY: the ledger registrar revalidates the owner cookie and ranges.
        unsafe { address_space_build_register_boot_ledger_ranges(context) }
    }

    fn ledger_error(&mut self) -> u32 {
        let value: u32;
        // SAFETY: the BSP startup builder serializes reads of this diagnostics cell.
        unsafe {
            core::arch::asm!(
                "mov {value:e}, dword ptr [rip + {cell}]",
                value = lateout(reg) value,
                cell = sym address_space_build_ledger_error,
                options(nostack, preserves_flags),
            );
        }
        value
    }

    fn set_ledger_error(&mut self, status: u32) {
        // SAFETY: the BSP startup builder serializes writes of this diagnostics cell.
        let mut ledger = NativeLedgerChunkPlatform;
        ledger.set_ledger_error(status);
    }
}

fn update_inactive_build_info(
    address: u64,
    last_error: Option<u32>,
    direct_error: Option<u32>,
    boot_error: Option<u32>,
    add_flags: u32,
) -> bool {
    if !transition_record_valid(
        address,
        core::mem::size_of::<AddressSpaceBuildInfo>(),
    ) {
        return false;
    }
    // SAFETY: the caller validated this writable build-info record and keeps it stable.
    let mut info = unsafe {
        core::ptr::read(address as *const AddressSpaceBuildInfo)
    };
    if let Some(value) = last_error {
        info.last_error = value;
    }
    if let Some(value) = direct_error {
        info.direct_error = value;
    }
    if let Some(value) = boot_error {
        info.boot_error = value;
    }
    info.flags |= add_flags;
    // SAFETY: the same caller-owned build-info record was validated above.
    unsafe {
        core::ptr::write(address as *mut AddressSpaceBuildInfo, info);
    }
    true
}

unsafe fn inactive_build_install_info(
    context_address: u64,
    direct: bool,
) -> Option<(u64, u64)> {
    if !transition_record_valid(
        context_address,
        core::mem::size_of::<AddressSpaceBuildContext>(),
    ) {
        return None;
    }
    // SAFETY: the build context passed its complete aligned-extent check.
    let context = unsafe {
        precondition_read::<AddressSpaceBuildContext>(context_address)
    };
    let install_context_address = if direct {
        context.direct_map_context
    } else {
        context.boot_map_context
    };
    let install_context_size = if direct {
        core::mem::size_of::<DirectMapInstallContext>()
    } else {
        core::mem::size_of::<BootMapContextView>()
    };
    if !transition_record_valid(install_context_address, install_context_size) {
        return None;
    }
    if direct {
        // SAFETY: the direct-map install context has a validated extent.
        let install_context = unsafe {
            precondition_read::<DirectMapInstallContext>(install_context_address)
        };
        if install_context.flags != TRANSITION_DIRECT_CONTEXT_VALID
            || install_context.reserved != 0
            || !transition_record_valid(
                install_context.install_info,
                core::mem::size_of::<DirectMapInstallInfo>(),
            )
        {
            return None;
        }
        // SAFETY: the installer record passed aligned extent validation.
        let info = unsafe {
            precondition_read::<DirectMapInstallInfo>(install_context.install_info)
        };
        Some((install_context.install_info, info.root_physical))
    } else {
        // SAFETY: the boot-map context has a validated extent.
        let install_context = unsafe {
            precondition_read::<BootMapContextView>(install_context_address)
        };
        if install_context.flags != TRANSITION_BOOT_CONTEXT_VALID
            || install_context.reserved != 0
            || !transition_record_valid(
                install_context.install_info,
                core::mem::size_of::<BootMapInstallInfoView>(),
            )
        {
            return None;
        }
        // SAFETY: the installer record passed aligned extent validation.
        let info = unsafe {
            precondition_read::<BootMapInstallInfoView>(install_context.install_info)
        };
        Some((install_context.install_info, info.root_physical))
    }
}

/// Run the inactive-root installation and ledger-registration transaction.
///
/// This is the former top-level assembly orchestration routine. Its callees
/// remain the native Rust installers and verifiers; error publication and
/// stage ordering are kept here so the SysV64 entry has one implementation.
///
/// # Safety
/// The caller-owned build context and every nested paging, install, allocator,
/// plan and range record must remain resident and stable until this call returns.
unsafe fn inactive_build_inner<P: InactiveBuildPlatform>(
    platform: &mut P,
    context_address: u64,
) -> u32 {
    if !transition_record_valid(
        context_address,
        core::mem::size_of::<AddressSpaceBuildContext>(),
    ) {
        return ADDRESS_SPACE_BUILD_ERROR_INPUT;
    }
    // SAFETY: the context passed aligned extent validation.
    let context = unsafe {
        precondition_read::<AddressSpaceBuildContext>(context_address)
    };
    if context.flags != ADDRESS_SPACE_BUILD_CONTEXT_VALID
        || context.reserved != 0
        || !transition_record_valid(
            context.build_info,
            core::mem::size_of::<AddressSpaceBuildInfo>(),
        )
    {
        return ADDRESS_SPACE_BUILD_ERROR_INPUT;
    }

    let preflight = platform.preflight(context_address);
    if preflight == ADDRESS_SPACE_BUILD_ERROR_ROOT {
        let _ = update_inactive_build_info(
            context.build_info,
            Some(ADDRESS_SPACE_BUILD_ERROR_ROOT),
            None,
            None,
            ADDRESS_SPACE_BUILD_FLAG_FAILED,
        );
        return ADDRESS_SPACE_BUILD_ERROR_ROOT;
    }
    if preflight != 0 {
        return ADDRESS_SPACE_BUILD_ERROR_INPUT;
    }

    platform.stage(2);
    let direct_status = platform.install_direct_map(context.direct_map_context);
    if direct_status != 0 {
        let _ = update_inactive_build_info(
            context.build_info,
            Some(ADDRESS_SPACE_BUILD_ERROR_DIRECT),
            Some(direct_status),
            None,
            ADDRESS_SPACE_BUILD_FLAG_FAILED,
        );
        return ADDRESS_SPACE_BUILD_ERROR_DIRECT;
    }

    platform.stage(3);
    if !update_inactive_build_info(
        context.build_info,
        None,
        None,
        None,
        ADDRESS_SPACE_BUILD_FLAG_DIRECT_OK,
    ) {
        return ADDRESS_SPACE_BUILD_ERROR_INPUT;
    }

    let Some((direct_install_address, direct_root)) =
        (unsafe { inactive_build_install_info(context_address, true) })
    else {
        let _ = update_inactive_build_info(
            context.build_info,
            Some(ADDRESS_SPACE_BUILD_ERROR_PARTIAL),
            None,
            None,
            ADDRESS_SPACE_BUILD_FLAG_FAILED,
        );
        return ADDRESS_SPACE_BUILD_ERROR_PARTIAL;
    };
    let direct_install = unsafe {
        precondition_read::<DirectMapInstallInfo>(direct_install_address)
    };
    let build_info = unsafe {
        precondition_read::<AddressSpaceBuildInfo>(context.build_info)
    };
    if direct_install.flags
        != (DIRECT_MAP_INSTALL_INFO_VALID | DIRECT_MAP_INSTALL_INFO_BUILT_INACTIVE)
        || direct_root != build_info.root_physical
    {
        let _ = update_inactive_build_info(
            context.build_info,
            Some(ADDRESS_SPACE_BUILD_ERROR_PARTIAL),
            None,
            None,
            ADDRESS_SPACE_BUILD_FLAG_FAILED,
        );
        return ADDRESS_SPACE_BUILD_ERROR_PARTIAL;
    }

    let capacity_status = platform.validate_boot_capacity(context_address);
    if capacity_status == BOOT_PREFLIGHT_MODE_MISMATCH {
        let _ = update_inactive_build_info(
            context.build_info,
            Some(ADDRESS_SPACE_BUILD_ERROR_BOOT),
            None,
            Some(BOOT_MAP_ERROR_PAGING),
            ADDRESS_SPACE_BUILD_FLAG_FAILED,
        );
        return ADDRESS_SPACE_BUILD_ERROR_PARTIAL;
    }
    if capacity_status != 0 {
        let _ = update_inactive_build_info(
            context.build_info,
            Some(ADDRESS_SPACE_BUILD_ERROR_ALLOCATOR),
            None,
            Some(BOOT_MAP_ERROR_CAPACITY),
            ADDRESS_SPACE_BUILD_FLAG_FAILED,
        );
        return ADDRESS_SPACE_BUILD_ERROR_ALLOCATOR;
    }

    platform.stage(4);
    let boot_status = platform.install_boot_map(context.boot_map_context);
    if boot_status != 0 {
        let _ = update_inactive_build_info(
            context.build_info,
            Some(ADDRESS_SPACE_BUILD_ERROR_BOOT),
            None,
            Some(boot_status),
            ADDRESS_SPACE_BUILD_FLAG_FAILED,
        );
        return ADDRESS_SPACE_BUILD_ERROR_PARTIAL;
    }

    platform.stage(5);
    let Some((boot_install_address, boot_root)) =
        (unsafe { inactive_build_install_info(context_address, false) })
    else {
        let _ = update_inactive_build_info(
            context.build_info,
            Some(ADDRESS_SPACE_BUILD_ERROR_PARTIAL),
            None,
            None,
            ADDRESS_SPACE_BUILD_FLAG_FAILED,
        );
        return ADDRESS_SPACE_BUILD_ERROR_PARTIAL;
    };
    let boot_install = unsafe {
        precondition_read::<BootMapInstallInfoView>(boot_install_address)
    };
    if boot_install.flags
        != (TRANSITION_BOOT_INSTALL_VALID | TRANSITION_BOOT_INSTALL_BUILT_INACTIVE)
        || boot_root != build_info.root_physical
    {
        let _ = update_inactive_build_info(
            context.build_info,
            Some(ADDRESS_SPACE_BUILD_ERROR_PARTIAL),
            None,
            None,
            ADDRESS_SPACE_BUILD_FLAG_FAILED,
        );
        return ADDRESS_SPACE_BUILD_ERROR_PARTIAL;
    }
    if !update_inactive_build_info(
        context.build_info,
        None,
        None,
        None,
        ADDRESS_SPACE_BUILD_FLAG_BOOT_OK,
    ) {
        return ADDRESS_SPACE_BUILD_ERROR_INPUT;
    }

    platform.stage(6);
    if !transition_record_valid(
        context.paging_space_info,
        core::mem::size_of::<PagingSpaceInfo>(),
    ) || !transition_record_valid(
        context.paging_space_context,
        core::mem::size_of::<PagingSpaceContext>(),
    ) {
        let _ = update_inactive_build_info(
            context.build_info,
            Some(ADDRESS_SPACE_BUILD_ERROR_LEDGER),
            None,
            None,
            ADDRESS_SPACE_BUILD_FLAG_FAILED,
        );
        return ADDRESS_SPACE_BUILD_ERROR_LEDGER;
    }
    // SAFETY: both paging-space records passed aligned-extent validation.
    let space_info = unsafe {
        precondition_read::<PagingSpaceInfo>(context.paging_space_info)
    };
    let space_context = unsafe {
        precondition_read::<PagingSpaceContext>(context.paging_space_context)
    };
    let target_address = space_context.target_paging_info;
    let direct_context = unsafe {
        precondition_read::<DirectMapInstallContext>(context.direct_map_context)
    };
    let boot_context = unsafe {
        precondition_read::<BootMapContextView>(context.boot_map_context)
    };
    if !transition_record_valid(
        target_address,
        core::mem::size_of::<PagingInfo>(),
    ) || space_context.flags != PAGING_SPACE_CONTEXT_VALID
        || space_context.target_paging_info != direct_context.target_paging_info
        || target_address != boot_context.target_paging_info
        || space_info.flags & PAGING_SPACE_FLAG_VALID == 0
    {
        let _ = update_inactive_build_info(
            context.build_info,
            Some(ADDRESS_SPACE_BUILD_ERROR_LEDGER),
            None,
            None,
            ADDRESS_SPACE_BUILD_FLAG_FAILED,
        );
        return ADDRESS_SPACE_BUILD_ERROR_LEDGER;
    }
    // SAFETY: target paging info passed aligned extent validation.
    let target_paging = unsafe {
        precondition_read::<PagingInfo>(target_address)
    };
    let current_build = unsafe {
        precondition_read::<AddressSpaceBuildInfo>(context.build_info)
    };
    if target_paging.root_physical != space_info.root_physical
        || target_paging.root_physical != current_build.root_physical
    {
        let _ = update_inactive_build_info(
            context.build_info,
            Some(ADDRESS_SPACE_BUILD_ERROR_LEDGER),
            None,
            None,
            ADDRESS_SPACE_BUILD_FLAG_FAILED,
        );
        return ADDRESS_SPACE_BUILD_ERROR_LEDGER;
    }

    let owner_probe_status = platform.probe_boot_ledger_owners(context_address);
    if owner_probe_status != 0 {
        let diagnostic = if owner_probe_status == 0xFFFF_FFFD {
            0xFFFF_FFFD
        } else {
            0xFFFF_FFFC
        };
        platform.set_ledger_error(diagnostic);
        let _ = update_inactive_build_info(
            context.build_info,
            Some(ADDRESS_SPACE_BUILD_ERROR_MAPPING_OWNER),
            None,
            None,
            ADDRESS_SPACE_BUILD_FLAG_FAILED,
        );
        return ADDRESS_SPACE_BUILD_ERROR_MAPPING_OWNER;
    }

    let ledger_status = platform.register_boot_ledger_ranges(context_address);
    if ledger_status == 0xFFFF_FFFD {
        platform.set_ledger_error(0xFFFF_FFFD);
        let _ = update_inactive_build_info(
            context.build_info,
            Some(ADDRESS_SPACE_BUILD_ERROR_MAPPING_OWNER),
            None,
            None,
            ADDRESS_SPACE_BUILD_FLAG_FAILED,
        );
        return ADDRESS_SPACE_BUILD_ERROR_MAPPING_OWNER;
    }
    if ledger_status != 0 {
        if platform.ledger_error() == 0 {
            platform.set_ledger_error(u32::MAX);
        }
        let _ = update_inactive_build_info(
            context.build_info,
            Some(ADDRESS_SPACE_BUILD_ERROR_LEDGER),
            None,
            None,
            ADDRESS_SPACE_BUILD_FLAG_FAILED,
        );
        return ADDRESS_SPACE_BUILD_ERROR_LEDGER;
    }

    platform.stage(9);
    if !update_inactive_build_info(
        context.build_info,
        Some(ADDRESS_SPACE_BUILD_ERROR_NONE),
        None,
        None,
        ADDRESS_SPACE_BUILD_FLAG_LEDGER_OK,
    ) {
        return ADDRESS_SPACE_BUILD_ERROR_INPUT;
    }
    0
}

/// SysV64 entry replacing the former assembly inactive-root builder.
///
/// # Safety
/// The caller must keep the complete build context and nested paging/installer
/// records resident and stable until this synchronous transaction returns.
#[cfg(not(test))]
#[no_mangle]
pub unsafe extern "sysv64" fn address_space_build_inactive(
    context: u64,
) -> u32 {
    let mut platform = NativeInactiveBuildPlatform;
    // SAFETY: the inner routine validates the context and all records it reads.
    unsafe { inactive_build_inner(&mut platform, context) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mm::direct_map_address::FLAG_PLAN_ONLY;
    #[derive(Default)]
    struct FakeInactiveBuildPlatform {
        calls: Vec<u32>,
        stages: Vec<u32>,
        preflight_status: u32,
        direct_status: u32,
        capacity_status: u32,
        boot_status: u32,
        probe_status: u32,
        ledger_status: u32,
        ledger_error_value: u32,
    }

    impl InactiveBuildPlatform for FakeInactiveBuildPlatform {
        fn stage(&mut self, stage: u32) { self.stages.push(stage); }
        fn preflight(&mut self, _context: u64) -> u32 {
            self.calls.push(1); self.preflight_status
        }
        fn install_direct_map(&mut self, _context: u64) -> u32 {
            self.calls.push(2); self.direct_status
        }
        fn validate_boot_capacity(&mut self, _context: u64) -> u32 {
            self.calls.push(3); self.capacity_status
        }
        fn install_boot_map(&mut self, _context: u64) -> u32 {
            self.calls.push(4); self.boot_status
        }
        fn probe_boot_ledger_owners(&mut self, _context: u64) -> u32 {
            self.calls.push(5); self.probe_status
        }
        fn register_boot_ledger_ranges(&mut self, _context: u64) -> u32 {
            self.calls.push(6); self.ledger_status
        }
        fn ledger_error(&mut self) -> u32 { self.ledger_error_value }
        fn set_ledger_error(&mut self, status: u32) { self.ledger_error_value = status; }
    }

    #[repr(align(8))]
    struct AlignedInactiveBuildTestContext(AddressSpaceBuildContext);


    #[test]
    fn inactive_build_rejects_invalid_context_before_any_installer_callback() {
        let mut platform = FakeInactiveBuildPlatform::default();
        assert_eq!(
            unsafe { inactive_build_inner(&mut platform, 0) },
            ADDRESS_SPACE_BUILD_ERROR_INPUT
        );
        assert!(platform.calls.is_empty());

        let invalid = AlignedInactiveBuildTestContext(AddressSpaceBuildContext {
            flags: 0,
            ..AddressSpaceBuildContext::default()
        });
        assert_eq!(
            unsafe {
                inactive_build_inner(
                    &mut platform,
                    &invalid.0 as *const AddressSpaceBuildContext as u64,
                )
            },
            ADDRESS_SPACE_BUILD_ERROR_INPUT
        );
        assert!(platform.calls.is_empty());

        let mut build_info = AddressSpaceBuildInfo::default();
        let root_failure = AlignedInactiveBuildTestContext(AddressSpaceBuildContext {
            build_info: &mut build_info as *mut AddressSpaceBuildInfo as u64,
            flags: ADDRESS_SPACE_BUILD_CONTEXT_VALID,
            ..AddressSpaceBuildContext::default()
        });
        platform.preflight_status = ADDRESS_SPACE_BUILD_ERROR_ROOT;
        assert_eq!(
            unsafe {
                inactive_build_inner(
                    &mut platform,
                    &root_failure.0 as *const AddressSpaceBuildContext as u64,
                )
            },
            ADDRESS_SPACE_BUILD_ERROR_ROOT
        );
        assert_eq!(platform.calls, [1]);
        assert_eq!(build_info.last_error, ADDRESS_SPACE_BUILD_ERROR_ROOT);
        assert_ne!(build_info.flags & ADDRESS_SPACE_BUILD_FLAG_FAILED, 0);

        build_info.flags = ADDRESS_SPACE_BUILD_FLAG_VALID | ADDRESS_SPACE_BUILD_FLAG_STARTED;
        build_info.last_error = 0;
        let mut generic_preflight = FakeInactiveBuildPlatform {
            preflight_status: ADDRESS_SPACE_BUILD_ERROR_INPUT,
            ..FakeInactiveBuildPlatform::default()
        };
        assert_eq!(
            unsafe {
                inactive_build_inner(
                    &mut generic_preflight,
                    &root_failure.0 as *const AddressSpaceBuildContext as u64,
                )
            },
            ADDRESS_SPACE_BUILD_ERROR_INPUT
        );
        assert_eq!(generic_preflight.calls, [1]);
        assert_eq!(build_info.last_error, 0);
        assert_eq!(
            build_info.flags,
            ADDRESS_SPACE_BUILD_FLAG_VALID | ADDRESS_SPACE_BUILD_FLAG_STARTED
        );
    }

    #[test]
    fn inactive_build_orders_installers_and_ledger_and_preserves_failure_statuses() {
        let paging = PagingInfo {
            flags: PAGING_FLAG_VALID,
            root_physical: 0x1000,
            physical_address_bits: 48,
            virtual_address_bits: 48,
            level_count: 4,
            ..PagingInfo::default()
        };
        let allocator = PageAllocatorInfo {
            flags: TRANSITION_ALLOCATOR_VALID,
            total_pages: 4,
            free_pages: 2,
            owned_pages: 2,
            generation: 1,
            ..PageAllocatorInfo::default()
        };
        let mut direct_install = DirectMapInstallInfo {
            flags: DIRECT_MAP_INSTALL_INFO_VALID | DIRECT_MAP_INSTALL_INFO_BUILT_INACTIVE,
            root_physical: paging.root_physical,
            expected_4k_leaves: 2,
            committed_4k_leaves: 2,
            expected_2m_leaves: 1,
            committed_2m_leaves: 1,
            committed_bytes: 2 * PAGE_SIZE,
            allocator_generation: 1,
            ..DirectMapInstallInfo::default()
        };
        let mut boot_install = BootMapInstallInfoView {
            flags: TRANSITION_BOOT_INSTALL_VALID | TRANSITION_BOOT_INSTALL_BUILT_INACTIVE,
            root_physical: paging.root_physical,
            expected_pages: 2,
            committed_pages: 2,
            committed_bytes: 2 * PAGE_SIZE,
            allocator_generation: 1,
            ..BootMapInstallInfoView::default()
        };
        let mut direct_context = DirectMapInstallContext {
            target_paging_info: &paging as *const PagingInfo as u64,
            page_allocator_info: &allocator as *const PageAllocatorInfo as u64,
            install_info: &mut direct_install as *mut DirectMapInstallInfo as u64,
            flags: TRANSITION_DIRECT_CONTEXT_VALID,
            ..DirectMapInstallContext::default()
        };
        let mut boot_context = BootMapContextView {
            target_paging_info: &paging as *const PagingInfo as u64,
            page_allocator_info: &allocator as *const PageAllocatorInfo as u64,
            install_info: &mut boot_install as *mut BootMapInstallInfoView as u64,
            flags: TRANSITION_BOOT_CONTEXT_VALID,
            ..BootMapContextView::default()
        };
        let mut space_info = PagingSpaceInfo {
            flags: PAGING_SPACE_FLAG_VALID,
            root_physical: paging.root_physical,
            ..PagingSpaceInfo::default()
        };
        let space_context = PagingSpaceContext {
            target_paging_info: &paging as *const PagingInfo as u64,
            flags: PAGING_SPACE_CONTEXT_VALID,
            ..PagingSpaceContext::default()
        };
        let mut build_info = AddressSpaceBuildInfo {
            flags: ADDRESS_SPACE_BUILD_FLAG_VALID | ADDRESS_SPACE_BUILD_FLAG_STARTED,
            root_physical: paging.root_physical,
            ..AddressSpaceBuildInfo::default()
        };
        let context = AlignedInactiveBuildTestContext(AddressSpaceBuildContext {
            direct_map_context: &direct_context as *const DirectMapInstallContext as u64,
            boot_map_context: &boot_context as *const BootMapContextView as u64,
            build_info: &mut build_info as *mut AddressSpaceBuildInfo as u64,
            paging_space_info: &mut space_info as *mut PagingSpaceInfo as u64,
            paging_space_context: &space_context as *const PagingSpaceContext as u64,
            flags: ADDRESS_SPACE_BUILD_CONTEXT_VALID,
            ..AddressSpaceBuildContext::default()
        });
        let context_address = &context.0 as *const AddressSpaceBuildContext as u64;
        let mut platform = FakeInactiveBuildPlatform::default();

        assert_eq!(unsafe { inactive_build_inner(&mut platform, context_address) }, 0);
        assert_eq!(platform.calls, [1, 2, 3, 4, 5, 6]);
        assert_eq!(platform.stages, [2, 3, 4, 5, 6, 9]);
        assert_eq!(
            build_info.flags,
            ADDRESS_SPACE_BUILD_FLAG_VALID
                | ADDRESS_SPACE_BUILD_FLAG_STARTED
                | ADDRESS_SPACE_BUILD_FLAG_DIRECT_OK
                | ADDRESS_SPACE_BUILD_FLAG_BOOT_OK
                | ADDRESS_SPACE_BUILD_FLAG_LEDGER_OK
        );
        assert_eq!(build_info.last_error, ADDRESS_SPACE_BUILD_ERROR_NONE);

        let reset = |info: &mut AddressSpaceBuildInfo| {
            info.flags = ADDRESS_SPACE_BUILD_FLAG_VALID | ADDRESS_SPACE_BUILD_FLAG_STARTED;
            info.last_error = 0;
            info.direct_error = 0;
            info.boot_error = 0;
        };

        reset(&mut build_info);
        platform = FakeInactiveBuildPlatform {
            direct_status: 37,
            ..FakeInactiveBuildPlatform::default()
        };
        assert_eq!(
            unsafe { inactive_build_inner(&mut platform, context_address) },
            ADDRESS_SPACE_BUILD_ERROR_DIRECT
        );
        assert_eq!(build_info.last_error, ADDRESS_SPACE_BUILD_ERROR_DIRECT);
        assert_eq!(build_info.direct_error, 37);
        assert_eq!(platform.calls, [1, 2]);
        assert_ne!(build_info.flags & ADDRESS_SPACE_BUILD_FLAG_FAILED, 0);

        reset(&mut build_info);
        direct_install.root_physical = 0x2000;
        platform = FakeInactiveBuildPlatform::default();
        assert_eq!(
            unsafe { inactive_build_inner(&mut platform, context_address) },
            ADDRESS_SPACE_BUILD_ERROR_PARTIAL
        );
        assert_eq!(platform.calls, [1, 2]);
        assert_eq!(build_info.last_error, ADDRESS_SPACE_BUILD_ERROR_PARTIAL);
        assert_ne!(build_info.flags & ADDRESS_SPACE_BUILD_FLAG_FAILED, 0);
        direct_install.root_physical = paging.root_physical;

        reset(&mut build_info);
        platform = FakeInactiveBuildPlatform {
            capacity_status: BOOT_PREFLIGHT_MODE_MISMATCH,
            ..FakeInactiveBuildPlatform::default()
        };
        assert_eq!(
            unsafe { inactive_build_inner(&mut platform, context_address) },
            ADDRESS_SPACE_BUILD_ERROR_PARTIAL
        );
        assert_eq!(build_info.boot_error, BOOT_MAP_ERROR_PAGING);
        assert_eq!(build_info.last_error, ADDRESS_SPACE_BUILD_ERROR_BOOT);
        assert_eq!(platform.calls, [1, 2, 3]);

        reset(&mut build_info);
        platform = FakeInactiveBuildPlatform {
            capacity_status: 1,
            ..FakeInactiveBuildPlatform::default()
        };
        assert_eq!(
            unsafe { inactive_build_inner(&mut platform, context_address) },
            ADDRESS_SPACE_BUILD_ERROR_ALLOCATOR
        );
        assert_eq!(build_info.boot_error, BOOT_MAP_ERROR_CAPACITY);
        assert_eq!(build_info.last_error, ADDRESS_SPACE_BUILD_ERROR_ALLOCATOR);

        reset(&mut build_info);
        platform = FakeInactiveBuildPlatform {
            boot_status: 41,
            ..FakeInactiveBuildPlatform::default()
        };
        assert_eq!(
            unsafe { inactive_build_inner(&mut platform, context_address) },
            ADDRESS_SPACE_BUILD_ERROR_PARTIAL
        );
        assert_eq!(build_info.boot_error, 41);
        assert_eq!(build_info.last_error, ADDRESS_SPACE_BUILD_ERROR_BOOT);

        reset(&mut build_info);
        boot_install.root_physical = 0x2000;
        platform = FakeInactiveBuildPlatform::default();
        assert_eq!(
            unsafe { inactive_build_inner(&mut platform, context_address) },
            ADDRESS_SPACE_BUILD_ERROR_PARTIAL
        );
        assert_eq!(platform.calls, [1, 2, 3, 4]);
        assert_ne!(build_info.flags & ADDRESS_SPACE_BUILD_FLAG_FAILED, 0);
        assert_eq!(build_info.last_error, ADDRESS_SPACE_BUILD_ERROR_PARTIAL);
        boot_install.root_physical = paging.root_physical;

        reset(&mut build_info);
        boot_context.install_info = 0;
        platform = FakeInactiveBuildPlatform::default();
        assert_eq!(
            unsafe { inactive_build_inner(&mut platform, context_address) },
            ADDRESS_SPACE_BUILD_ERROR_PARTIAL
        );
        assert_eq!(platform.calls, [1, 2, 3, 4]);
        assert_ne!(build_info.flags & ADDRESS_SPACE_BUILD_FLAG_FAILED, 0);
        boot_context.install_info = &mut boot_install as *mut BootMapInstallInfoView as u64;

        reset(&mut build_info);
        direct_install.flags = 0;
        platform = FakeInactiveBuildPlatform::default();
        assert_eq!(
            unsafe { inactive_build_inner(&mut platform, context_address) },
            ADDRESS_SPACE_BUILD_ERROR_PARTIAL
        );
        assert_ne!(build_info.flags & ADDRESS_SPACE_BUILD_FLAG_DIRECT_OK, 0);
        direct_install.flags = DIRECT_MAP_INSTALL_INFO_VALID | DIRECT_MAP_INSTALL_INFO_BUILT_INACTIVE;

        reset(&mut build_info);
        direct_context.install_info = 0;
        platform = FakeInactiveBuildPlatform::default();
        assert_eq!(
            unsafe { inactive_build_inner(&mut platform, context_address) },
            ADDRESS_SPACE_BUILD_ERROR_PARTIAL
        );
        assert_eq!(platform.calls, [1, 2]);
        assert_ne!(build_info.flags & ADDRESS_SPACE_BUILD_FLAG_FAILED, 0);
        direct_context.install_info = &mut direct_install as *mut DirectMapInstallInfo as u64;

        reset(&mut build_info);
        platform = FakeInactiveBuildPlatform {
            probe_status: 1,
            ..FakeInactiveBuildPlatform::default()
        };
        assert_eq!(
            unsafe { inactive_build_inner(&mut platform, context_address) },
            ADDRESS_SPACE_BUILD_ERROR_MAPPING_OWNER
        );
        assert_eq!(platform.ledger_error_value, 0xFFFF_FFFC);
        assert_eq!(build_info.last_error, ADDRESS_SPACE_BUILD_ERROR_MAPPING_OWNER);

        reset(&mut build_info);
        platform = FakeInactiveBuildPlatform {
            ledger_status: 52,
            ..FakeInactiveBuildPlatform::default()
        };
        assert_eq!(
            unsafe { inactive_build_inner(&mut platform, context_address) },
            ADDRESS_SPACE_BUILD_ERROR_LEDGER
        );
        assert_eq!(platform.ledger_error_value, u32::MAX);
        assert_eq!(build_info.last_error, ADDRESS_SPACE_BUILD_ERROR_LEDGER);

        reset(&mut build_info);
        platform = FakeInactiveBuildPlatform {
            ledger_status: 52,
            ledger_error_value: 19,
            ..FakeInactiveBuildPlatform::default()
        };
        assert_eq!(
            unsafe { inactive_build_inner(&mut platform, context_address) },
            ADDRESS_SPACE_BUILD_ERROR_LEDGER
        );
        assert_eq!(platform.ledger_error_value, 19);

        reset(&mut build_info);
        platform = FakeInactiveBuildPlatform {
            probe_status: 0xFFFF_FFFD,
            ..FakeInactiveBuildPlatform::default()
        };
        assert_eq!(
            unsafe { inactive_build_inner(&mut platform, context_address) },
            ADDRESS_SPACE_BUILD_ERROR_MAPPING_OWNER
        );
        assert_eq!(platform.ledger_error_value, 0xFFFF_FFFD);
        assert_eq!(build_info.last_error, ADDRESS_SPACE_BUILD_ERROR_MAPPING_OWNER);

        reset(&mut build_info);
        platform = FakeInactiveBuildPlatform {
            ledger_status: 0xFFFF_FFFD,
            ..FakeInactiveBuildPlatform::default()
        };
        assert_eq!(
            unsafe { inactive_build_inner(&mut platform, context_address) },
            ADDRESS_SPACE_BUILD_ERROR_MAPPING_OWNER
        );
        assert_eq!(platform.ledger_error_value, 0xFFFF_FFFD);
        assert_eq!(build_info.last_error, ADDRESS_SPACE_BUILD_ERROR_MAPPING_OWNER);
    }


    #[derive(Default)]
    struct FakeInactiveBuildPreflightPlatform {
        stages: Vec<u32>,
        pair_status: u32,
        ledger_status: u32,
        pair_calls: u32,
        ledger_calls: u32,
    }

    impl InactiveBuildPreflightPlatform for FakeInactiveBuildPreflightPlatform {
        fn stage(&mut self, value: u32) { self.stages.push(value); }
        fn validate_space_pair(&mut self, _info: u64, _context: u64) -> u32 {
            self.pair_calls += 1;
            self.pair_status
        }
        fn validate_ledger(&mut self, _info: u64, _context: u64) -> u32 {
            self.ledger_calls += 1;
            self.ledger_status
        }
    }

    #[repr(align(8))]
    struct AlignedInactiveBuildContext(AddressSpaceBuildContext);

    #[test]
    fn inactive_build_preflight_checks_shared_root_owner_and_ledger_before_initializing() {
        let paging = PagingInfo {
            flags: PAGING_FLAG_VALID,
            root_physical: 0x8000,
            physical_address_bits: 48,
            virtual_address_bits: 48,
            level_count: 4,
            ..PagingInfo::default()
        };
        let allocator = PageAllocatorInfo::default();
        let direct_context = DirectMapInstallContext {
            target_paging_info: &paging as *const PagingInfo as u64,
            page_allocator_info: &allocator as *const PageAllocatorInfo as u64,
            ..DirectMapInstallContext::default()
        };
        let mut boot_context = BootMapContextView {
            target_paging_info: &paging as *const PagingInfo as u64,
            ..BootMapContextView::default()
        };
        let owner_context = MappingOwnerContext {
            allocator_info: &allocator as *const PageAllocatorInfo as u64,
            boot_map_context: &mut boot_context as *mut BootMapContextView as u64,
            flags: ADDRESS_SPACE_MAPPING_OWNER_CONTEXT_VALID,
            ..MappingOwnerContext::default()
        };
        let space_info = PagingSpaceInfo {
            flags: PAGING_SPACE_FLAG_VALID,
            root_physical: paging.root_physical,
            ..PagingSpaceInfo::default()
        };
        let space_context = PagingSpaceContext {
            target_paging_info: &paging as *const PagingInfo as u64,
            flags: PAGING_SPACE_CONTEXT_VALID,
            ..PagingSpaceContext::default()
        };
        let mut build_info = AddressSpaceBuildInfo {
            sealed_generation: 0x55AA,
            ..AddressSpaceBuildInfo::default()
        };
        let context = AlignedInactiveBuildContext(AddressSpaceBuildContext {
            direct_map_context: &direct_context as *const DirectMapInstallContext as u64,
            boot_map_context: &mut boot_context as *mut BootMapContextView as u64,
            build_info: &mut build_info as *mut AddressSpaceBuildInfo as u64,
            flags: ADDRESS_SPACE_BUILD_CONTEXT_VALID,
            paging_space_info: &space_info as *const PagingSpaceInfo as u64,
            paging_space_context: &space_context as *const PagingSpaceContext as u64,
            mapping_owner_context: &owner_context as *const MappingOwnerContext as u64,
            ..AddressSpaceBuildContext::default()
        });
        let context_address = &context.0 as *const AddressSpaceBuildContext as u64;
        let mut platform = FakeInactiveBuildPreflightPlatform::default();

        assert_eq!(
            unsafe { inactive_build_preflight_inner(&mut platform, context_address) },
            0
        );
        assert_eq!(platform.pair_calls, 1);
        assert_eq!(platform.ledger_calls, 1);
        assert_eq!(platform.stages, [
            0x101, 0x102, 0x103, 0x104, 0x105, 0x106, 0x107,
            0x108, 0x109, 0x10A, 0x10B, 0x10C, 0x10D, 0x10E, 0x10F,
        ]);
        assert_eq!(build_info.root_physical, paging.root_physical);
        assert_eq!(
            build_info.flags,
            ADDRESS_SPACE_BUILD_FLAG_VALID | ADDRESS_SPACE_BUILD_FLAG_STARTED
        );
        assert_eq!(build_info.last_error, ADDRESS_SPACE_BUILD_ERROR_NONE);
        assert_eq!(build_info.direct_error, 0);
        assert_eq!(build_info.boot_error, 0);
        assert_eq!(build_info.sealed_generation, 0x55AA);

        let mut mismatched_boot = boot_context;
        mismatched_boot.target_paging_info = 0x9000;
        let mut mismatched_context = context.0;
        mismatched_context.boot_map_context = &mismatched_boot as *const BootMapContextView as u64;
        let mut untouched_info = AddressSpaceBuildInfo::default();
        mismatched_context.build_info = &mut untouched_info as *mut AddressSpaceBuildInfo as u64;
        let mismatched_context = AlignedInactiveBuildContext(mismatched_context);
        let mut mismatch_platform = FakeInactiveBuildPreflightPlatform::default();
        assert_eq!(
            unsafe {
                inactive_build_preflight_inner(
                    &mut mismatch_platform,
                    &mismatched_context.0 as *const AddressSpaceBuildContext as u64,
                )
            },
            ADDRESS_SPACE_BUILD_ERROR_ROOT
        );
        assert_eq!(mismatch_platform.pair_calls, 0);
        assert_eq!(untouched_info.flags, 0);

        let mut failed_info = AddressSpaceBuildInfo::default();
        let mut failed_context = context.0;
        failed_context.build_info = &mut failed_info as *mut AddressSpaceBuildInfo as u64;
        let failed_context = AlignedInactiveBuildContext(failed_context);
        let mut pair_failure = FakeInactiveBuildPreflightPlatform {
            pair_status: 1,
            ..FakeInactiveBuildPreflightPlatform::default()
        };
        assert_eq!(
            unsafe {
                inactive_build_preflight_inner(
                    &mut pair_failure,
                    &failed_context.0 as *const AddressSpaceBuildContext as u64,
                )
            },
            ADDRESS_SPACE_BUILD_ERROR_INPUT
        );
        assert_eq!(pair_failure.pair_calls, 1);
        assert_eq!(pair_failure.ledger_calls, 0);
        assert_eq!(failed_info.flags, 0);

        let mut ledger_failure = FakeInactiveBuildPreflightPlatform {
            ledger_status: 1,
            ..FakeInactiveBuildPreflightPlatform::default()
        };
        assert_eq!(
            unsafe {
                inactive_build_preflight_inner(
                    &mut ledger_failure,
                    &failed_context.0 as *const AddressSpaceBuildContext as u64,
                )
            },
            ADDRESS_SPACE_BUILD_ERROR_INPUT
        );
        assert_eq!(ledger_failure.pair_calls, 1);
        assert_eq!(ledger_failure.ledger_calls, 1);
        assert_eq!(failed_info.flags, 0);
    }


    use crate::mm::direct_map_install::{INFO_BUILT_INACTIVE, INFO_VALID};
    use crate::mm::direct_map_resolver::{FLAG_CACHE_WB_VERIFIED, FLAG_VALID};
    use std::sync::Mutex;

    static TEST_TRANSITION_RANGE_LOCK: Mutex<()> = Mutex::new(());
    #[derive(Clone, Copy)]
    struct FakeActivationReportCurrentPlatform {
        pair_status: u32,
        pair_calls: u32,
    }

    impl ActivationReportCurrentPlatform for FakeActivationReportCurrentPlatform {
        fn validate_space_pair(&mut self, _info: u64, _context: u64) -> u32 {
            self.pair_calls += 1;
            self.pair_status
        }
    }

    #[repr(align(8))]
    struct AlignedActivationReportContext(AddressSpaceBuildContext);

    #[repr(align(8))]
    struct AlignedActivationCandidateContext(AddressSpaceBuildContext);

    #[test]
    fn activation_candidate_preflight_checks_seal_pcid_and_active_root_policy() {
        let mut target = PagingInfo {
            flags: PAGING_FLAG_VALID,
            root_physical: 0x1000,
            ..PagingInfo::default()
        };
        let active = PagingInfo {
            flags: PAGING_FLAG_VALID,
            root_physical: 0x2000,
            ..PagingInfo::default()
        };
        let mut build_info = AddressSpaceBuildInfo {
            flags: ADDRESS_SPACE_BUILD_FLAGS_COMPLETE,
            root_physical: target.root_physical,
            ..AddressSpaceBuildInfo::default()
        };
        let mut space_info = PagingSpaceInfo {
            flags: PAGING_SPACE_FLAG_VALID | PAGING_SPACE_FLAG_TLB_FLUSH_REQUIRED,
            root_physical: target.root_physical,
            pcid: 0,
            ..PagingSpaceInfo::default()
        };
        let space_context = PagingSpaceContext {
            target_paging_info: &mut target as *mut PagingInfo as u64,
            active_paging_info: &active as *const PagingInfo as u64,
            flags: PAGING_SPACE_CONTEXT_VALID,
            ..PagingSpaceContext::default()
        };
        let mut report = ActivationReportView {
            flags: ACTIVATION_REPORT_VALID,
            ..ActivationReportView::default()
        };
        let context = AlignedActivationCandidateContext(AddressSpaceBuildContext {
            build_info: &mut build_info as *mut AddressSpaceBuildInfo as u64,
            activation_report: &mut report as *mut ActivationReportView as u64,
            paging_space_info: &mut space_info as *mut PagingSpaceInfo as u64,
            paging_space_context: &space_context as *const PagingSpaceContext as u64,
            flags: ADDRESS_SPACE_BUILD_CONTEXT_VALID,
            ..AddressSpaceBuildContext::default()
        });
        let address = &context.0 as *const AddressSpaceBuildContext as u64;

        assert_eq!(unsafe { prepare_activation_candidate_root_inner(address) }, 0);
        assert_eq!(report.root_physical, 0x1000);
        assert_eq!(
            report.flags,
            ACTIVATION_REPORT_VALID | ACTIVATION_REPORT_ROOT_INACTIVE | ACTIVATION_REPORT_TLB_FLUSH_REQUIRED
        );

        space_info.flags |= PAGING_SPACE_FLAG_SEALED;
        assert_eq!(
            unsafe { prepare_activation_candidate_root_inner(address) },
            ADDRESS_SPACE_BUILD_ERROR_ACTIVE_ROOT
        );
        space_info.flags = PAGING_SPACE_FLAG_VALID;
        assert_eq!(
            unsafe { prepare_activation_candidate_root_inner(address) },
            ADDRESS_SPACE_BUILD_ERROR_TLB_POLICY
        );
        space_info.flags = PAGING_SPACE_FLAG_VALID | PAGING_SPACE_FLAG_TLB_FLUSH_REQUIRED;
        space_info.pcid = 1;
        assert_eq!(
            unsafe { prepare_activation_candidate_root_inner(address) },
            ADDRESS_SPACE_BUILD_ERROR_TLB_POLICY
        );
        space_info.pcid = 0;
        target.root_physical = 0x3000;
        assert_eq!(
            unsafe { prepare_activation_candidate_root_inner(address) },
            ADDRESS_SPACE_BUILD_ERROR_INCOMPLETE
        );
        target.root_physical = active.root_physical;
        assert_eq!(
            unsafe { prepare_activation_candidate_root_inner(address) },
            ADDRESS_SPACE_BUILD_ERROR_ACTIVE_ROOT
        );
        build_info.flags = ADDRESS_SPACE_BUILD_FLAG_VALID;
        target.root_physical = 0x1000;
        assert_eq!(
            unsafe { prepare_activation_candidate_root_inner(address) },
            ADDRESS_SPACE_BUILD_ERROR_INCOMPLETE
        );
    }

    #[repr(align(8))]
    struct AlignedActivationAccountingContext(AddressSpaceBuildContext);

    #[test]
    fn activation_installer_accounting_checks_both_budgets_and_final_allocator_generation() {
        let mut allocator = PageAllocatorInfo {
            flags: TRANSITION_ALLOCATOR_VALID,
            free_range_count: 1,
            free_range_capacity: 1,
            owner_count: 1,
            owner_capacity: 1,
            total_pages: 2,
            free_pages: 1,
            owned_pages: 1,
            free_ranges_pointer: 0x4000,
            owners_pointer: 0x5000,
            generation: 7,
            ..PageAllocatorInfo::default()
        };
        let mut direct_install = DirectMapInstallInfo {
            flags: DIRECT_MAP_INSTALL_INFO_VALID | DIRECT_MAP_INSTALL_INFO_BUILT_INACTIVE,
            root_physical: 0x1000,
            expected_4k_leaves: 2,
            expected_2m_leaves: 1,
            committed_4k_leaves: 2,
            committed_2m_leaves: 1,
            committed_bytes: 4 * PAGE_SIZE,
            allocator_generation: 5,
            ..DirectMapInstallInfo::default()
        };
        let mut boot_install = BootMapInstallInfoView {
            flags: TRANSITION_BOOT_INSTALL_VALID | TRANSITION_BOOT_INSTALL_BUILT_INACTIVE,
            root_physical: 0x1000,
            expected_pages: 3,
            committed_pages: 3,
            committed_bytes: 3 * PAGE_SIZE,
            allocator_generation: 6,
            ..BootMapInstallInfoView::default()
        };
        let direct_context = DirectMapInstallContext {
            page_allocator_info: &mut allocator as *mut PageAllocatorInfo as u64,
            install_info: &mut direct_install as *mut DirectMapInstallInfo as u64,
            flags: TRANSITION_DIRECT_CONTEXT_VALID,
            ..DirectMapInstallContext::default()
        };
        let boot_context = BootMapContextView {
            page_allocator_info: &allocator as *const PageAllocatorInfo as u64,
            install_info: &mut boot_install as *mut BootMapInstallInfoView as u64,
            flags: TRANSITION_BOOT_CONTEXT_VALID,
            ..BootMapContextView::default()
        };
        let build_info = AddressSpaceBuildInfo {
            flags: ADDRESS_SPACE_BUILD_FLAGS_COMPLETE,
            root_physical: 0x1000,
            sealed_generation: allocator.generation,
            ..AddressSpaceBuildInfo::default()
        };
        let mut report = ActivationReportView {
            flags: ACTIVATION_REPORT_VALID
                | ACTIVATION_REPORT_ROOT_INACTIVE
                | ACTIVATION_REPORT_TLB_FLUSH_REQUIRED,
            root_physical: 0x1000,
            ..ActivationReportView::default()
        };
        let context = AlignedActivationAccountingContext(AddressSpaceBuildContext {
            direct_map_context: &direct_context as *const DirectMapInstallContext as u64,
            boot_map_context: &boot_context as *const BootMapContextView as u64,
            build_info: &build_info as *const AddressSpaceBuildInfo as u64,
            activation_report: &mut report as *mut ActivationReportView as u64,
            flags: ADDRESS_SPACE_BUILD_CONTEXT_VALID,
            ..AddressSpaceBuildContext::default()
        });
        let address = &context.0 as *const AddressSpaceBuildContext as u64;

        assert_eq!(
            unsafe { prepare_activation_installer_accounting_inner(address) },
            0
        );
        assert_eq!(report.allocator_generation, 7);
        assert_ne!(report.flags & ACTIVATION_REPORT_ALLOCATOR_STABLE, 0);

        direct_install.committed_4k_leaves = 1;
        assert_eq!(
            unsafe { prepare_activation_installer_accounting_inner(address) },
            ADDRESS_SPACE_BUILD_ERROR_INCOMPLETE
        );
        direct_install.committed_4k_leaves = 2;

        boot_install.committed_pages = 2;
        assert_eq!(
            unsafe { prepare_activation_installer_accounting_inner(address) },
            ADDRESS_SPACE_BUILD_ERROR_INCOMPLETE
        );
        boot_install.committed_pages = 3;

        boot_install.allocator_generation = 8;
        assert_eq!(
            unsafe { prepare_activation_installer_accounting_inner(address) },
            ADDRESS_SPACE_BUILD_ERROR_ALLOCATOR
        );
        boot_install.allocator_generation = 6;

        allocator.free_range_count = 2;
        assert_eq!(
            unsafe { prepare_activation_installer_accounting_inner(address) },
            ADDRESS_SPACE_BUILD_ERROR_ALLOCATOR
        );
        allocator.free_range_count = 1;

        allocator.free_pages = u64::MAX;
        assert_eq!(
            unsafe { prepare_activation_installer_accounting_inner(address) },
            ADDRESS_SPACE_BUILD_ERROR_ALLOCATOR
        );
    }


    #[repr(align(8))]
    struct AlignedActivationReadyContext(AddressSpaceBuildContext);


    #[derive(Default)]
    struct FakeActivationFinishPlatform {
        stages: Vec<u32>,
        direct_status: u32,
        boot_status: u32,
        capture_status: u32,
        precondition_status: u32,
        seal_status: u32,
        direct_calls: u32,
        boot_calls: u32,
        capture_calls: u32,
        precondition_calls: u32,
        seal_calls: u32,
        captured_aligned: bool,
        entry_candidate_status: u32,
        entry_accounting_status: u32,
        entry_revalidate_status: u32,
        entry_finish_status: u32,
        entry_prepare_calls: u32,
        entry_candidate_calls: u32,
        entry_accounting_calls: u32,
        entry_revalidate_calls: u32,
        entry_finish_calls: u32,
    }

    impl ActivationFinishPlatform for FakeActivationFinishPlatform {
        fn stage(&mut self, stage: u32) {
            self.stages.push(stage);
        }

        fn verify_direct_mappings(&mut self, _context: u64) -> u32 {
            self.direct_calls += 1;
            self.direct_status
        }

        fn verify_boot_mappings(&mut self, _context: u64) -> u32 {
            self.boot_calls += 1;
            self.boot_status
        }

        fn capture_transition_state(&mut self, state: u64) -> u32 {
            self.capture_calls += 1;
            self.captured_aligned = state & 7 == 0
                && transition_record_valid(
                    state,
                    core::mem::size_of::<BspTransitionState>(),
                );
            self.capture_status
        }

        fn verify_transition_preconditions(&mut self, _context: u64, _state: u64) -> u32 {
            self.precondition_calls += 1;
            self.precondition_status
        }

        fn seal_paging_space(&mut self, info: u64, _context: u64, generation: u64) -> u32 {
            self.seal_calls += 1;
            if self.seal_status != 0 {
                return self.seal_status;
            }
            // SAFETY: the fixture owns this paging-space record and the fake
            // seal models the locked API's successful metadata transition.
            unsafe {
                let space = &mut *(info as *mut PagingSpaceInfo);
                space.flags = PAGING_SPACE_FLAG_VALID
                    | PAGING_SPACE_FLAG_SEALED
                    | PAGING_SPACE_FLAG_TLB_FLUSH_REQUIRED;
                space.pcid = 0;
                space.generation = generation.wrapping_add(1);
                space.activation_generation = space.activation_generation.wrapping_add(1);
            }
            0
        }
    }


    impl ActivationEntryPlatform for FakeActivationFinishPlatform {
        fn prepare_report(&mut self, report_address: u64) -> u32 {
            self.entry_prepare_calls += 1;
            // SAFETY: the fixture passes an aligned writable activation report.
            unsafe { prepare_activation_report_inner(report_address) }
        }

        fn prepare_candidate_root(&mut self, _context: u64) -> u32 {
            self.entry_candidate_calls += 1;
            self.entry_candidate_status
        }

        fn validate_installer_accounting(&mut self, _context: u64) -> u32 {
            self.entry_accounting_calls += 1;
            self.entry_accounting_status
        }

        fn revalidate_ready_report(&mut self, _context: u64) -> u32 {
            self.entry_revalidate_calls += 1;
            self.entry_revalidate_status
        }

        fn complete_activation(&mut self, _context: u64) -> u32 {
            self.entry_finish_calls += 1;
            self.entry_finish_status
        }
    }


    #[repr(align(8))]
    struct AlignedActivationEntryContext(AddressSpaceBuildContext);

    #[test]
    fn activation_entry_orders_preparation_candidate_accounting_and_finish() {
        let mut build_info = AddressSpaceBuildInfo::default();
        let mut report = ActivationReportView::default();
        let context = AlignedActivationEntryContext(AddressSpaceBuildContext {
            build_info: &mut build_info as *mut AddressSpaceBuildInfo as u64,
            activation_report: &mut report as *mut ActivationReportView as u64,
            flags: ADDRESS_SPACE_BUILD_CONTEXT_VALID,
            ..AddressSpaceBuildContext::default()
        });
        let address = &context.0 as *const AddressSpaceBuildContext as u64;
        let mut platform = FakeActivationFinishPlatform::default();

        assert_eq!(unsafe { prepare_activation_inner(&mut platform, address) }, 0);
        assert_eq!(platform.entry_prepare_calls, 1);
        assert_eq!(platform.entry_candidate_calls, 1);
        assert_eq!(platform.entry_accounting_calls, 1);
        assert_eq!(platform.entry_finish_calls, 1);
        assert_eq!(platform.entry_revalidate_calls, 0);
        assert_eq!(platform.stages, [1]);
        assert_eq!(report.flags, ACTIVATION_REPORT_VALID);
        assert_eq!(report.last_error, ADDRESS_SPACE_BUILD_ERROR_NONE);
        assert_eq!(build_info.last_error, ADDRESS_SPACE_BUILD_ERROR_NONE);

        let mut candidate_info = AddressSpaceBuildInfo::default();
        let mut candidate_report = ActivationReportView::default();
        let candidate_context = AlignedActivationEntryContext(AddressSpaceBuildContext {
            build_info: &mut candidate_info as *mut AddressSpaceBuildInfo as u64,
            activation_report: &mut candidate_report as *mut ActivationReportView as u64,
            flags: ADDRESS_SPACE_BUILD_CONTEXT_VALID,
            ..AddressSpaceBuildContext::default()
        });
        let candidate_address = &candidate_context.0 as *const AddressSpaceBuildContext as u64;
        let mut candidate_failure = FakeActivationFinishPlatform {
            entry_candidate_status: ADDRESS_SPACE_BUILD_ERROR_INCOMPLETE,
            ..FakeActivationFinishPlatform::default()
        };
        assert_eq!(
            unsafe { prepare_activation_inner(&mut candidate_failure, candidate_address) },
            ADDRESS_SPACE_BUILD_ERROR_INCOMPLETE
        );
        assert_eq!(candidate_failure.entry_candidate_calls, 1);
        assert_eq!(candidate_failure.entry_accounting_calls, 0);
        assert_eq!(candidate_failure.entry_finish_calls, 0);
        assert_eq!(candidate_report.last_error, ADDRESS_SPACE_BUILD_ERROR_INCOMPLETE);
        assert_eq!(candidate_info.last_error, ADDRESS_SPACE_BUILD_ERROR_INCOMPLETE);
        assert_eq!(candidate_report.flags & ACTIVATION_REPORT_READY, 0);

        let mut accounting_info = AddressSpaceBuildInfo::default();
        let mut accounting_report = ActivationReportView::default();
        let accounting_context = AlignedActivationEntryContext(AddressSpaceBuildContext {
            build_info: &mut accounting_info as *mut AddressSpaceBuildInfo as u64,
            activation_report: &mut accounting_report as *mut ActivationReportView as u64,
            flags: ADDRESS_SPACE_BUILD_CONTEXT_VALID,
            ..AddressSpaceBuildContext::default()
        });
        let accounting_address = &accounting_context.0 as *const AddressSpaceBuildContext as u64;
        let mut accounting_failure = FakeActivationFinishPlatform {
            entry_accounting_status: ADDRESS_SPACE_BUILD_ERROR_ALLOCATOR,
            ..FakeActivationFinishPlatform::default()
        };
        assert_eq!(
            unsafe { prepare_activation_inner(&mut accounting_failure, accounting_address) },
            ADDRESS_SPACE_BUILD_ERROR_ALLOCATOR
        );
        assert_eq!(accounting_failure.entry_finish_calls, 0);
        assert_eq!(accounting_report.last_error, ADDRESS_SPACE_BUILD_ERROR_ALLOCATOR);
        assert_eq!(accounting_info.last_error, ADDRESS_SPACE_BUILD_ERROR_ALLOCATOR);

        let mut finish_info = AddressSpaceBuildInfo::default();
        let mut finish_report = ActivationReportView::default();
        let finish_context = AlignedActivationEntryContext(AddressSpaceBuildContext {
            build_info: &mut finish_info as *mut AddressSpaceBuildInfo as u64,
            activation_report: &mut finish_report as *mut ActivationReportView as u64,
            flags: ADDRESS_SPACE_BUILD_CONTEXT_VALID,
            ..AddressSpaceBuildContext::default()
        });
        let finish_address = &finish_context.0 as *const AddressSpaceBuildContext as u64;
        let mut finish_failure = FakeActivationFinishPlatform {
            entry_finish_status: ADDRESS_SPACE_BUILD_ERROR_STALE,
            ..FakeActivationFinishPlatform::default()
        };
        assert_eq!(
            unsafe { prepare_activation_inner(&mut finish_failure, finish_address) },
            ADDRESS_SPACE_BUILD_ERROR_STALE
        );
        assert_eq!(finish_report.last_error, ADDRESS_SPACE_BUILD_ERROR_STALE);
        assert_eq!(finish_info.last_error, ADDRESS_SPACE_BUILD_ERROR_STALE);

        let mut ready_info = AddressSpaceBuildInfo::default();
        let mut ready_report = ActivationReportView {
            flags: ACTIVATION_REPORT_READY_FLAGS,
            ..ActivationReportView::default()
        };
        let ready_context = AlignedActivationEntryContext(AddressSpaceBuildContext {
            build_info: &mut ready_info as *mut AddressSpaceBuildInfo as u64,
            activation_report: &mut ready_report as *mut ActivationReportView as u64,
            flags: ADDRESS_SPACE_BUILD_CONTEXT_VALID,
            ..AddressSpaceBuildContext::default()
        });
        let ready_address = &ready_context.0 as *const AddressSpaceBuildContext as u64;
        let mut idempotent_success = FakeActivationFinishPlatform::default();
        assert_eq!(
            unsafe { prepare_activation_inner(&mut idempotent_success, ready_address) },
            0
        );
        assert_eq!(idempotent_success.entry_prepare_calls, 1);
        assert_eq!(idempotent_success.entry_revalidate_calls, 1);
        assert_eq!(idempotent_success.entry_candidate_calls, 0);
        assert_eq!(idempotent_success.entry_accounting_calls, 0);
        assert_eq!(idempotent_success.entry_finish_calls, 0);
        assert_ne!(ready_report.flags & ACTIVATION_REPORT_READY, 0);

        let mut idempotent_failure = FakeActivationFinishPlatform {
            entry_revalidate_status: ADDRESS_SPACE_BUILD_ERROR_STALE,
            ..FakeActivationFinishPlatform::default()
        };
        assert_eq!(
            unsafe { prepare_activation_inner(&mut idempotent_failure, ready_address) },
            ADDRESS_SPACE_BUILD_ERROR_STALE
        );
        assert_eq!(idempotent_failure.entry_prepare_calls, 1);
        assert_eq!(idempotent_failure.entry_revalidate_calls, 1);
        assert_eq!(idempotent_failure.entry_candidate_calls, 0);
        assert_eq!(ready_report.last_error, ADDRESS_SPACE_BUILD_ERROR_STALE);
        assert_eq!(ready_report.flags & ACTIVATION_REPORT_READY, 0);
        assert_eq!(ready_info.last_error, ADDRESS_SPACE_BUILD_ERROR_STALE);

        let mut invalid_info = AddressSpaceBuildInfo::default();
        let mut invalid_report = ActivationReportView::default();
        let invalid_context = AlignedActivationEntryContext(AddressSpaceBuildContext {
            build_info: &mut invalid_info as *mut AddressSpaceBuildInfo as u64,
            activation_report: &mut invalid_report as *mut ActivationReportView as u64,
            flags: 0,
            ..AddressSpaceBuildContext::default()
        });
        let mut invalid_platform = FakeActivationFinishPlatform::default();
        assert_eq!(
            unsafe {
                prepare_activation_inner(
                    &mut invalid_platform,
                    &invalid_context.0 as *const AddressSpaceBuildContext as u64,
                )
            },
            ADDRESS_SPACE_BUILD_ERROR_INPUT
        );
        assert_eq!(invalid_platform.entry_prepare_calls, 0);
        assert_eq!(invalid_info.last_error, ADDRESS_SPACE_BUILD_ERROR_NONE);
        assert_eq!(invalid_report.last_error, ADDRESS_SPACE_BUILD_ERROR_NONE);
    }

    #[repr(align(8))]
    struct AlignedActivationFinishContext(AddressSpaceBuildContext);

    #[test]
    fn activation_finish_orders_rewalk_capture_preconditions_seal_and_ready_report() {
        let mut allocator = PageAllocatorInfo {
            flags: TRANSITION_ALLOCATOR_VALID,
            generation: 7,
            ..PageAllocatorInfo::default()
        };
        let direct_context = DirectMapInstallContext {
            page_allocator_info: &mut allocator as *mut PageAllocatorInfo as u64,
            flags: TRANSITION_DIRECT_CONTEXT_VALID,
            ..DirectMapInstallContext::default()
        };
        let boot_context = BootMapContextView {
            page_allocator_info: &allocator as *const PageAllocatorInfo as u64,
            flags: TRANSITION_BOOT_CONTEXT_VALID,
            ..BootMapContextView::default()
        };
        let mut space_info = PagingSpaceInfo {
            flags: PAGING_SPACE_FLAG_VALID | PAGING_SPACE_FLAG_TLB_FLUSH_REQUIRED,
            root_physical: 0x1000,
            generation: 9,
            activation_generation: 2,
            pcid: 0,
            ..PagingSpaceInfo::default()
        };
        let space_context = PagingSpaceContext {
            flags: PAGING_SPACE_CONTEXT_VALID,
            ..PagingSpaceContext::default()
        };
        let mut build_info = AddressSpaceBuildInfo::default();
        let mut report = ActivationReportView {
            flags: ACTIVATION_REPORT_VALID
                | ACTIVATION_REPORT_ALLOCATOR_STABLE
                | ACTIVATION_REPORT_ROOT_INACTIVE
                | ACTIVATION_REPORT_TLB_FLUSH_REQUIRED,
            root_physical: 0x1000,
            allocator_generation: 7,
            ..ActivationReportView::default()
        };
        let context = AlignedActivationFinishContext(AddressSpaceBuildContext {
            direct_map_context: &direct_context as *const DirectMapInstallContext as u64,
            boot_map_context: &boot_context as *const BootMapContextView as u64,
            build_info: &mut build_info as *mut AddressSpaceBuildInfo as u64,
            flags: ADDRESS_SPACE_BUILD_CONTEXT_VALID,
            paging_space_info: &mut space_info as *mut PagingSpaceInfo as u64,
            paging_space_context: &space_context as *const PagingSpaceContext as u64,
            activation_report: &mut report as *mut ActivationReportView as u64,
            ..AddressSpaceBuildContext::default()
        });
        let context_address = &context.0 as *const AddressSpaceBuildContext as u64;
        let mut fake = FakeActivationFinishPlatform::default();

        assert_eq!(
            unsafe { finish_activation_inner(&mut fake, context_address) },
            0
        );
        assert_eq!(fake.direct_calls, 1);
        assert_eq!(fake.boot_calls, 1);
        assert_eq!(fake.capture_calls, 1);
        assert_eq!(fake.precondition_calls, 1);
        assert_eq!(fake.seal_calls, 1);
        assert!(fake.captured_aligned);
        assert_eq!(fake.stages, [3, 4, 5, 6, 7]);
        assert_ne!(report.flags & ACTIVATION_REPORT_BOOT_VERIFIED, 0);
        assert_ne!(report.flags & ACTIVATION_REPORT_READY, 0);
        assert_ne!(report.flags & ACTIVATION_REPORT_LEDGER_SEALED, 0);
        assert_eq!(report.space_generation, 10);
        assert_eq!(report.activation_generation, 3);

        let mut direct_failure = FakeActivationFinishPlatform {
            direct_status: 8,
            ..FakeActivationFinishPlatform::default()
        };
        assert_eq!(
            unsafe { finish_activation_inner(&mut direct_failure, context_address) },
            ADDRESS_SPACE_BUILD_ERROR_VERIFY
        );
        assert_eq!(direct_failure.direct_calls, 1);
        assert_eq!(direct_failure.boot_calls, 0);
        assert_eq!(direct_failure.capture_calls, 0);

        let mut capture_failure = FakeActivationFinishPlatform {
            capture_status: 1,
            ..FakeActivationFinishPlatform::default()
        };
        assert_eq!(
            unsafe { finish_activation_inner(&mut capture_failure, context_address) },
            ADDRESS_SPACE_BUILD_ERROR_INPUT
        );
        assert_eq!(capture_failure.precondition_calls, 0);
        assert_eq!(capture_failure.seal_calls, 0);

        let mut precondition_failure = FakeActivationFinishPlatform {
            precondition_status: ADDRESS_SPACE_BUILD_ERROR_TRANSITION_STALE,
            ..FakeActivationFinishPlatform::default()
        };
        assert_eq!(
            unsafe { finish_activation_inner(&mut precondition_failure, context_address) },
            ADDRESS_SPACE_BUILD_ERROR_TRANSITION_STALE
        );
        assert_eq!(precondition_failure.seal_calls, 0);

        let mut seal_failure = FakeActivationFinishPlatform {
            seal_status: 1,
            ..FakeActivationFinishPlatform::default()
        };
        assert_eq!(
            unsafe { finish_activation_inner(&mut seal_failure, context_address) },
            ADDRESS_SPACE_BUILD_ERROR_ACTIVATION
        );
        assert_eq!(seal_failure.stages, [3, 4, 5]);
    }

    #[test]
    fn activation_ready_publication_rechecks_sealed_space_and_allocator_generation() {
        let mut allocator = PageAllocatorInfo {
            flags: TRANSITION_ALLOCATOR_VALID,
            generation: 7,
            ..PageAllocatorInfo::default()
        };
        let direct_context = DirectMapInstallContext {
            page_allocator_info: &mut allocator as *mut PageAllocatorInfo as u64,
            flags: TRANSITION_DIRECT_CONTEXT_VALID,
            ..DirectMapInstallContext::default()
        };
        let boot_context = BootMapContextView {
            page_allocator_info: &allocator as *const PageAllocatorInfo as u64,
            flags: TRANSITION_BOOT_CONTEXT_VALID,
            ..BootMapContextView::default()
        };
        let mut space_info = PagingSpaceInfo {
            flags: PAGING_SPACE_FLAG_VALID
                | PAGING_SPACE_FLAG_SEALED
                | PAGING_SPACE_FLAG_TLB_FLUSH_REQUIRED,
            root_physical: 0x1000,
            generation: 9,
            activation_generation: 4,
            pcid: 0,
            ..PagingSpaceInfo::default()
        };
        let mut build_info = AddressSpaceBuildInfo::default();
        let mut report = ActivationReportView {
            flags: ACTIVATION_REPORT_VALID
                | ACTIVATION_REPORT_ALLOCATOR_STABLE
                | ACTIVATION_REPORT_ROOT_INACTIVE
                | ACTIVATION_REPORT_TLB_FLUSH_REQUIRED
                | ACTIVATION_REPORT_BOOT_VERIFIED,
            root_physical: 0x1000,
            allocator_generation: 7,
            ..ActivationReportView::default()
        };
        let context = AlignedActivationReadyContext(AddressSpaceBuildContext {
            direct_map_context: &direct_context as *const DirectMapInstallContext as u64,
            boot_map_context: &boot_context as *const BootMapContextView as u64,
            build_info: &mut build_info as *mut AddressSpaceBuildInfo as u64,
            activation_report: &mut report as *mut ActivationReportView as u64,
            paging_space_info: &mut space_info as *mut PagingSpaceInfo as u64,
            flags: ADDRESS_SPACE_BUILD_CONTEXT_VALID,
            ..AddressSpaceBuildContext::default()
        });
        let address = &context.0 as *const AddressSpaceBuildContext as u64;

        assert_eq!(unsafe { publish_activation_ready_inner(address) }, 0);
        assert_eq!(report.space_generation, 9);
        assert_eq!(report.activation_generation, 4);
        assert_eq!(report.required_cr3_flush, 1);
        assert_eq!(report.pcid, 0);
        assert_eq!(report.last_error, ADDRESS_SPACE_BUILD_ERROR_NONE);
        assert_eq!(build_info.last_error, ADDRESS_SPACE_BUILD_ERROR_NONE);
        assert_ne!(report.flags & ACTIVATION_REPORT_LEDGER_SEALED, 0);
        assert_ne!(report.flags & ACTIVATION_REPORT_READY, 0);

        space_info.flags = PAGING_SPACE_FLAG_VALID | PAGING_SPACE_FLAG_TLB_FLUSH_REQUIRED;
        assert_eq!(
            unsafe { publish_activation_ready_inner(address) },
            ADDRESS_SPACE_BUILD_ERROR_STALE
        );
        space_info.flags = PAGING_SPACE_FLAG_VALID
            | PAGING_SPACE_FLAG_SEALED
            | PAGING_SPACE_FLAG_TLB_FLUSH_REQUIRED;
        space_info.pcid = 1;
        assert_eq!(
            unsafe { publish_activation_ready_inner(address) },
            ADDRESS_SPACE_BUILD_ERROR_TLB_POLICY
        );
        space_info.pcid = 0;

        allocator.generation = 8;
        assert_eq!(
            unsafe { publish_activation_ready_inner(address) },
            ADDRESS_SPACE_BUILD_ERROR_STALE
        );
    }

    #[test]
    fn activation_report_revalidation_checks_live_generations_and_inactive_root() {
        let target = PagingInfo {
            flags: PAGING_FLAG_VALID,
            root_physical: 0x1000,
            ..PagingInfo::default()
        };
        let active = PagingInfo {
            flags: PAGING_FLAG_VALID,
            root_physical: 0x2000,
            ..PagingInfo::default()
        };
        let mut space_info = PagingSpaceInfo {
            flags: PAGING_SPACE_FLAG_VALID | PAGING_SPACE_FLAG_SEALED | PAGING_SPACE_FLAG_TLB_FLUSH_REQUIRED,
            root_physical: target.root_physical,
            generation: 3,
            activation_generation: 4,
            pcid: 0,
            ..PagingSpaceInfo::default()
        };
        let space_context = PagingSpaceContext {
            target_paging_info: &target as *const PagingInfo as u64,
            active_paging_info: &active as *const PagingInfo as u64,
            flags: PAGING_SPACE_CONTEXT_VALID,
            ..PagingSpaceContext::default()
        };
        let mut allocator = PageAllocatorInfo {
            flags: TRANSITION_ALLOCATOR_VALID,
            generation: 9,
            ..PageAllocatorInfo::default()
        };
        let direct = DirectMapInstallContext {
            page_allocator_info: &mut allocator as *mut PageAllocatorInfo as u64,
            flags: TRANSITION_DIRECT_CONTEXT_VALID,
            ..DirectMapInstallContext::default()
        };
        let boot = BootMapContextView {
            page_allocator_info: &allocator as *const PageAllocatorInfo as u64,
            flags: TRANSITION_BOOT_CONTEXT_VALID,
            ..BootMapContextView::default()
        };
        let mut report = ActivationReportView {
            flags: ACTIVATION_REPORT_READY_FLAGS,
            root_physical: target.root_physical,
            space_generation: space_info.generation,
            allocator_generation: allocator.generation,
            activation_generation: space_info.activation_generation,
            required_cr3_flush: 1,
            pcid: 0,
            ..ActivationReportView::default()
        };
        let context = AlignedActivationReportContext(AddressSpaceBuildContext {
            flags: ADDRESS_SPACE_BUILD_CONTEXT_VALID,
            paging_space_info: &mut space_info as *mut PagingSpaceInfo as u64,
            paging_space_context: &space_context as *const PagingSpaceContext as u64,
            direct_map_context: &direct as *const DirectMapInstallContext as u64,
            boot_map_context: &boot as *const BootMapContextView as u64,
            activation_report: &mut report as *mut ActivationReportView as u64,
            ..AddressSpaceBuildContext::default()
        });
        let address = &context.0 as *const AddressSpaceBuildContext as u64;
        let mut platform = FakeActivationReportCurrentPlatform {
            pair_status: 0,
            pair_calls: 0,
        };
        assert_eq!(unsafe { verify_activation_report_current_inner(&mut platform, address) }, 0);
        assert_eq!(platform.pair_calls, 1);

        allocator.generation += 1;
        assert_eq!(
            unsafe { verify_activation_report_current_inner(&mut platform, address) },
            ADDRESS_SPACE_BUILD_ERROR_STALE
        );
        allocator.generation -= 1;

        space_info.generation += 1;
        assert_eq!(
            unsafe { verify_activation_report_current_inner(&mut platform, address) },
            ADDRESS_SPACE_BUILD_ERROR_STALE
        );
        space_info.generation -= 1;

        platform.pair_status = 1;
        assert_eq!(
            unsafe { verify_activation_report_current_inner(&mut platform, address) },
            ADDRESS_SPACE_BUILD_ERROR_STALE
        );
    }
    #[test]
    fn activation_report_preparation_resets_non_ready_state() {
        let mut report = ActivationReportView {
            flags: ACTIVATION_REPORT_VALID | ACTIVATION_REPORT_READY,
            last_error: ADDRESS_SPACE_BUILD_ERROR_STALE,
            root_physical: 0x1000,
            space_generation: 3,
            allocator_generation: 4,
            activation_generation: 5,
            required_cr3_flush: 1,
            pcid: 7,
        };
        assert_eq!(
            unsafe { prepare_activation_report_inner(&mut report as *mut ActivationReportView as u64) },
            0
        );
        assert_eq!(report, ActivationReportView {
            flags: ACTIVATION_REPORT_VALID,
            ..ActivationReportView::default()
        });
    }

    #[test]
    fn activation_report_preparation_preserves_ready_state_and_rejects_bad_extent() {
        let mut report = ActivationReportView {
            flags: ACTIVATION_REPORT_READY_FLAGS,
            last_error: 0,
            root_physical: 0x2000,
            space_generation: 6,
            allocator_generation: 7,
            activation_generation: 8,
            required_cr3_flush: 1,
            pcid: 0,
        };
        let original = report;
        assert_eq!(
            unsafe { prepare_activation_report_inner(&mut report as *mut ActivationReportView as u64) },
            1
        );
        assert_eq!(report, original);
        assert_eq!(
            unsafe { prepare_activation_report_inner((&mut report as *mut ActivationReportView as u64) + 1) },
            ACTIVATION_REPORT_PREPARE_ERROR
        );
        assert_eq!(
            unsafe { prepare_activation_report_inner(u64::MAX - 7) },
            ACTIVATION_REPORT_PREPARE_ERROR
        );
    }

    #[derive(Clone, Copy)]
    struct FakeTransitionRangePlatform {
        interrupts_enabled: bool,
        snapshot_status: u32,
        walk_status: u32,
        wb_status: u32,
        result: PagingResult,
        wrong_translation: bool,
        translation_delta: u64,
        large_page_address: Option<u64>,
        snapshot_calls: u32,
        walk_calls: u32,
        wb_calls: u32,
        last_wb_base: u64,
        read_only_exec_address: Option<u64>,
        read_only_nx_address: Option<u64>,
        space_pair_status: u32,
        live_rflags: u64,
        live_controls: TransitionControlRegisters,
        fs_base_msr: u64,
        gs_base_msr: u64,
        kernel_gs_base_msr: u64,
        space_pair_calls: u32,
        descriptor_registers: LiveDescriptorRegisters,
        precondition_lock_available: bool,
        precondition_lock_held: bool,
        precondition_lock_calls: u32,
        precondition_unlock_calls: u32,
        precondition_root_set_status: u32,
        precondition_root_set_calls: u32,
        precondition_fault_path_status: u32,
        precondition_fault_path_calls: u32,
        precondition_allocator_mutation: u64,
        seal_boot_status: u32,
        seal_direct_status: u32,
        seal_register_status: u32,
        seal_boot_calls: u32,
        seal_direct_calls: u32,
        seal_register_calls: u32,
    }

    impl FakeTransitionRangePlatform {
        fn good() -> Self {
            Self {
                interrupts_enabled: false,
                snapshot_status: 0,
                walk_status: 0,
                wb_status: 0,
                result: PagingResult {
                    physical_address: 0,
                    page_size: PAGE_SIZE,
                    leaf_entry: 1 | (1 << 1) | (1 << 63),
                    effective_flags: PAGING_RESULT_PRESENT
                        | PAGING_RESULT_WRITABLE
                        | PAGING_RESULT_NO_EXECUTE,
                },
                wrong_translation: false,
                translation_delta: 0,
                large_page_address: None,
                snapshot_calls: 0,
                walk_calls: 0,
                wb_calls: 0,
                last_wb_base: 0,
                read_only_exec_address: None,
                read_only_nx_address: None,
                space_pair_status: 0,
                live_rflags: 2,
                live_controls: TransitionControlRegisters::default(),
                fs_base_msr: 0,
                gs_base_msr: 0,
                kernel_gs_base_msr: 0,
                space_pair_calls: 0,
                descriptor_registers: LiveDescriptorRegisters::default(),
                precondition_lock_available: true,
                precondition_lock_held: false,
                precondition_lock_calls: 0,
                precondition_unlock_calls: 0,
                precondition_root_set_status: 1,
                precondition_root_set_calls: 0,
                precondition_fault_path_status: 0,
                precondition_fault_path_calls: 0,
                precondition_allocator_mutation: 0,
                seal_boot_status: 0,
                seal_direct_status: 0,
                seal_register_status: 0,
                seal_boot_calls: 0,
                seal_direct_calls: 0,
                seal_register_calls: 0,
            }
        }
    }

    impl TransitionRangePlatform for FakeTransitionRangePlatform {
        fn interrupts_enabled(&self) -> bool {
            self.interrupts_enabled
        }

        fn verify_live_cache_snapshot(&mut self, _cache_policy: u64) -> u32 {
            self.snapshot_calls += 1;
            self.snapshot_status
        }

        fn walk(
            &mut self,
            _paging_info: u64,
            virtual_address: u64,
            _table_resolver: u64,
            _resolver_cookie: u64,
            out_result: &mut PagingResult,
        ) -> u32 {
            self.walk_calls += 1;
            if self.walk_status != 0 {
                return self.walk_status;
            }
            let mut result = self.result;
            let translated = virtual_address.wrapping_add(self.translation_delta);
            result.physical_address = if self.wrong_translation {
                translated.wrapping_add(PAGE_SIZE)
            } else {
                translated
            };
            if self.large_page_address == Some(virtual_address) {
                result.page_size = 2 * 1024 * 1024;
                result.leaf_entry |= 1 << 7;
            }
            if self.read_only_exec_address == Some(virtual_address) {
                result.effective_flags = PAGING_RESULT_PRESENT;
                result.leaf_entry = 1;
            }
            if self.read_only_nx_address == Some(virtual_address) {
                result.effective_flags = PAGING_RESULT_PRESENT | PAGING_RESULT_NO_EXECUTE;
                result.leaf_entry = 1 | (1 << 63);
            }
            *out_result = result;
            0
        }

        fn range_is_wb(&mut self, _cache_policy: u64, base: u64, _length: u64) -> u32 {
            self.wb_calls += 1;
            self.last_wb_base = base;
            self.wb_status
        }
    }

    impl TransitionCpuPlatform for FakeTransitionRangePlatform {
        fn validate_space_pair(&mut self, _info: u64, _context: u64) -> u32 {
            self.space_pair_calls += 1;
            self.space_pair_status
        }

        fn read_rflags(&mut self) -> u64 {
            self.live_rflags
        }

        fn read_control_registers(&mut self) -> TransitionControlRegisters {
            self.live_controls
        }

        fn read_msr(&mut self, index: u32) -> u64 {
            match index {
                0xC000_0100 => self.fs_base_msr,
                0xC000_0101 => self.gs_base_msr,
                0xC000_0102 => self.kernel_gs_base_msr,
                _ => 0,
            }
        }
    }

    impl DirectMapRewalkPlatform for FakeTransitionRangePlatform {
        fn direct_range_is_wb(&mut self, _cache_policy: u64, _physical_base: u64, _length: u64) -> u32 {
            self.wb_calls += 1;
            self.wb_status
        }
    }

    impl TransitionDescriptorPlatform for FakeTransitionRangePlatform {
        fn read_descriptor_registers(&mut self) -> LiveDescriptorRegisters {
            self.descriptor_registers
        }
    }

    impl TransitionPreconditionsPlatform for FakeTransitionRangePlatform {
        fn lock_try_acquire(&mut self) -> bool {
            self.precondition_lock_calls += 1;
            if !self.precondition_lock_available || self.precondition_lock_held {
                return false;
            }
            self.precondition_lock_held = true;
            true
        }

        fn lock_release(&mut self) {
            self.precondition_unlock_calls += 1;
            self.precondition_lock_held = false;
        }

        fn validate_root_set_locked(&mut self, _root_set: u64) -> u32 {
            self.precondition_root_set_calls += 1;
            self.precondition_root_set_status
        }

        fn verify_fault_path(&mut self, _context: u64, _state: u64) -> u32 {
            self.precondition_fault_path_calls += 1;
            if self.precondition_allocator_mutation != 0 {
                // SAFETY: Test owns an exclusive mutable allocator fixture.
                unsafe {
                    let allocator = &mut *(self.precondition_allocator_mutation as *mut PageAllocatorInfo);
                    allocator.generation = allocator.generation.wrapping_add(1);
                }
            }
            self.precondition_fault_path_status
        }
    }

    impl AddressSpaceSealPlatform for FakeTransitionRangePlatform {
        fn verify_boot_mappings(&mut self, _context: u64) -> u32 {
            self.seal_boot_calls += 1;
            self.seal_boot_status
        }

        fn verify_direct_mappings(&mut self, _context: u64) -> u32 {
            self.seal_direct_calls += 1;
            self.seal_direct_status
        }

        fn register_inactive_root(&mut self, root_set: u64, descriptor: u64) -> u32 {
            self.seal_register_calls += 1;
            if self.seal_register_status != 0 {
                return self.seal_register_status;
            }
            // SAFETY: The seal fixture supplies a valid, exclusively held
            // root-set record and a writable descriptor array with spare capacity.
            unsafe {
                let set = &mut *(root_set as *mut PagingRootSetInfo);
                if set.count >= set.capacity {
                    return ADDRESS_SPACE_BUILD_ERROR_ROOT_REGISTRY;
                }
                let Some(byte_offset) = u64::from(set.count)
                    .checked_mul(core::mem::size_of::<PagingRootDescriptor>() as u64)
                else {
                    return ADDRESS_SPACE_BUILD_ERROR_ROOT_REGISTRY;
                };
                let Some(destination) = set.roots_pointer.checked_add(byte_offset) else {
                    return ADDRESS_SPACE_BUILD_ERROR_ROOT_REGISTRY;
                };
                core::ptr::copy_nonoverlapping(
                    descriptor as *const PagingRootDescriptor,
                    destination as *mut PagingRootDescriptor,
                    1,
                );
                set.count += 1;
                set.generation = set.generation.wrapping_add(1);
            }
            0
        }
    }

    fn request(base: u64, length: u64, policy_flags: u32) -> TransitionRangeRequest {
        TransitionRangeRequest {
            paging_info: 0x1000,
            table_resolver: 0x2000,
            resolver_cookie: 0,
            virtual_base: base,
            length,
            policy_flags,
            cache_policy: 0x3000,
        }
    }

    fn stage() -> u32 {
        // SAFETY: All unit tests hold TEST_TRANSITION_RANGE_LOCK.
        unsafe { core::ptr::addr_of!(TEST_TRANSITION_RANGE_STAGE).read_volatile() }
    }

    #[repr(C, align(8))]
    struct TestGdt([u64; 7]);

    #[repr(C, packed(4))]
    #[derive(Clone, Copy, Default)]
    struct TestTss {
        reserved0: u32,
        rsp0: u64,
        rsp1: u64,
        rsp2: u64,
        reserved1: u64,
        ist1: u64,
        ist2: u64,
        ist3: u64,
        ist4: u64,
        ist5: u64,
        ist6: u64,
        ist7: u64,
        reserved2: u64,
        reserved3: u16,
        io_map_base: u16,
    }

    #[repr(align(16))]
    struct AlignedTestTss(TestTss);

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct TestIdtGate {
        offset_low: u16,
        selector: u16,
        ist: u8,
        attributes: u8,
        offset_middle: u16,
        offset_high: u32,
        reserved: u32,
    }

    #[repr(C, align(8))]
    struct TestIdt([TestIdtGate; BSP_IDT_ENTRY_COUNT as usize]);

    #[repr(align(4096))]
    struct TestStack([u8; BSP_TSS_STACK_BYTES as usize]);

    #[repr(align(8))]
    struct AlignedBuildContext(AddressSpaceBuildContext);

    fn valid_transition_state() -> BspTransitionState {
        BspTransitionState {
            flags: BSP_TRANSITION_STATE_FLAG_VALID,
            rip: 0xA000,
            rsp: 0xB000,
            gdtr_limit: 55,
            gdtr_base: 0x8000,
            idtr_limit: 4095,
            idtr_base: 0x9000,
            tr_selector: 0x28,
            cs_selector: 0x08,
            ss_selector: 0x10,
            ..BspTransitionState::default()
        }
    }

    #[repr(align(8))]
    struct AlignedTransitionState(BspTransitionState);

    fn valid_cpu_transition_state() -> BspTransitionState {
        BspTransitionState {
            flags: BSP_TRANSITION_STATE_FLAG_VALID,
            rflags: 2,
            cr0: (1 << 0) | (1 << 16) | (1 << 31),
            cr3: 0x2000,
            cr4: (1 << 5) | (1 << 7),
            efer: (1 << 8) | (1 << 10) | (1 << 11),
            fs_base: 0xC000,
            gs_base: 0,
            kernel_gs_base: 0xD000,
            ..BspTransitionState::default()
        }
    }

    #[repr(align(8))]
    struct AlignedCpuTransitionState(BspTransitionState);

    #[repr(align(8))]
    struct AlignedPreconditionContext(AddressSpaceBuildContext);

    #[repr(align(8))]
    struct AlignedSealContext(AddressSpaceBuildContext);


    #[derive(Clone, Copy)]
    struct FakeLedgerChunkPlatform {
        expected_validator: u64,
        register_status: u32,
        calls: u32,
        requests: [MapRequest; 3],
        stage: u32,
        ledger_error: u32,
        last_validator: u64,
        last_cookie: u64,
        last_owner: u32,
        last_flags: u32,
        pending_result: u32,
        range_indexes: [u32; 3],
        range_index_calls: u32,
    }

    impl FakeLedgerChunkPlatform {
        fn good() -> Self {
            Self {
                expected_validator: 0xA000,
                register_status: 0,
                calls: 0,
                requests: [MapRequest::default(); 3],
                stage: 0,
                ledger_error: 0,
                last_validator: 0,
                last_cookie: 0,
                last_owner: 0,
                last_flags: 0,
                pending_result: 0,
                range_indexes: [u32::MAX; 3],
                range_index_calls: 0,
            }
        }
    }

    impl LedgerChunkPlatform for FakeLedgerChunkPlatform {
        fn expected_validator(&self) -> u64 { self.expected_validator }
        fn set_stage(&mut self, stage: u32) { self.stage = stage; }
        fn record_range_index(&mut self, index: u32) {
            let slot = self.range_index_calls as usize;
            if slot < self.range_indexes.len() {
                self.range_indexes[slot] = index;
            }
            self.range_index_calls += 1;
        }
        fn record_request(&mut self, context: &PagingSpaceContext, request: &MapRequest) {
            self.last_validator = context.target_validator;
            self.last_cookie = context.target_cookie;
            self.last_owner = request.owner_id;
            self.last_flags = request.map_flags;
            self.pending_result = u32::MAX;
        }
        fn register_verified(&mut self, _info: u64, _context: u64, request: u64) -> u32 {
            if (self.calls as usize) < self.requests.len() {
                // SAFETY: the helper supplies the aligned 32-byte request record.
                self.requests[self.calls as usize] =
                    unsafe { core::ptr::read(request as *const MapRequest) };
            }
            self.calls += 1;
            self.register_status
        }
        fn set_ledger_error(&mut self, status: u32) { self.ledger_error = status; }
    }


    #[derive(Clone, Copy)]
    struct FakeLedgerOwnerProbePlatform {
        expected_validator: u64,
        statuses: [u32; 2],
        pages: [u64; 2],
        owners: [u32; 2],
        flags: [u32; 2],
        contexts: [u64; 2],
        calls: u32,
        last_status: u32,
    }

    impl FakeLedgerOwnerProbePlatform {
        fn good() -> Self {
            Self {
                expected_validator: 0xA000,
                statuses: [1, 1],
                pages: [0; 2],
                owners: [0; 2],
                flags: [0; 2],
                contexts: [0; 2],
                calls: 0,
                last_status: 0,
            }
        }
    }

    impl LedgerOwnerProbePlatform for FakeLedgerOwnerProbePlatform {
        fn expected_validator(&self) -> u64 { self.expected_validator }

        fn validate_owner(&mut self, page: u64, owner: u32, flags: u32, context: u64) -> u32 {
            let index = self.calls as usize;
            if index < 2 {
                self.pages[index] = page;
                self.owners[index] = owner;
                self.flags[index] = flags;
                self.contexts[index] = context;
            }
            self.calls += 1;
            if index < 2 { self.statuses[index] } else { 0 }
        }

        fn record_status(&mut self, status: u32) {
            self.last_status = status;
        }
    }

    #[repr(align(8))]
    struct AlignedOwnerProbeBuildContext(AddressSpaceBuildContext);


    #[repr(align(8))]
    struct AlignedBootCapacityBuildContext(AddressSpaceBuildContext);

    #[test]
    fn boot_table_capacity_preflight_checks_mode_and_both_capacity_limits() {
        let paging = PagingInfo {
            flags: PAGING_FLAG_VALID,
            root_physical: 0x1000,
            level_count: 4,
            ..PagingInfo::default()
        };
        let mut plan = BootMapPlanView {
            flags: BOOT_MAP_FLAG_VALID,
            range_count: 1,
            range_capacity: 1,
            level_count: 4,
            table_pages: 250,
            ..BootMapPlanView::default()
        };
        let mut cookie = TableAllocCookie {
            table_capacity: 256,
            table_count: 1,
            flags: BOOT_TABLE_COOKIE_VALID,
            ..TableAllocCookie::default()
        };
        let table_alloc = TableAllocContext {
            allocate_cookie: &mut cookie as *mut TableAllocCookie as u64,
            ..TableAllocContext::default()
        };
        let direct = DirectMapInstallContext {
            target_paging_info: &paging as *const PagingInfo as u64,
            table_alloc_context: &table_alloc as *const TableAllocContext as u64,
            flags: TRANSITION_DIRECT_CONTEXT_VALID,
            ..DirectMapInstallContext::default()
        };
        let boot = BootMapContextView {
            target_paging_info: &paging as *const PagingInfo as u64,
            plan_info: &mut plan as *mut BootMapPlanView as u64,
            flags: TRANSITION_BOOT_CONTEXT_VALID,
            ..BootMapContextView::default()
        };
        let build = AlignedBootCapacityBuildContext(AddressSpaceBuildContext {
            direct_map_context: &direct as *const DirectMapInstallContext as u64,
            boot_map_context: &boot as *const BootMapContextView as u64,
            flags: ADDRESS_SPACE_BUILD_CONTEXT_VALID,
            ..AddressSpaceBuildContext::default()
        });
        let address = &build.0 as *const AddressSpaceBuildContext as u64;

        // 250 estimated + one already tracked table equals the 251-page
        // access-registry budget left after reserving one root and four smoke pages.
        assert_eq!(unsafe { validate_boot_table_capacity_inner(address) }, 0);

        plan.table_pages = 251;
        assert_eq!(
            unsafe { validate_boot_table_capacity_inner(address) },
            ADDRESS_SPACE_BUILD_ERROR_ALLOCATOR
        );
        plan.table_pages = 250;
        cookie.table_capacity = 250;
        assert_eq!(
            unsafe { validate_boot_table_capacity_inner(address) },
            ADDRESS_SPACE_BUILD_ERROR_ALLOCATOR
        );

        cookie.table_capacity = 256;
        plan.level_count = 5;
        assert_eq!(
            unsafe { validate_boot_table_capacity_inner(address) },
            BOOT_PREFLIGHT_MODE_MISMATCH
        );
    }

    #[test]
    fn boot_table_capacity_preflight_rejects_invalid_cookie_counts_and_overflow() {
        let paging = PagingInfo {
            flags: PAGING_FLAG_VALID,
            root_physical: 0x1000,
            level_count: 4,
            ..PagingInfo::default()
        };
        let mut plan = BootMapPlanView {
            flags: BOOT_MAP_FLAG_VALID,
            range_count: 1,
            range_capacity: 1,
            level_count: 4,
            table_pages: u64::MAX,
            ..BootMapPlanView::default()
        };
        let mut cookie = TableAllocCookie {
            table_capacity: 256,
            table_count: 1,
            flags: BOOT_TABLE_COOKIE_VALID,
            ..TableAllocCookie::default()
        };
        let table_alloc = TableAllocContext {
            allocate_cookie: &mut cookie as *mut TableAllocCookie as u64,
            ..TableAllocContext::default()
        };
        let direct = DirectMapInstallContext {
            target_paging_info: &paging as *const PagingInfo as u64,
            table_alloc_context: &table_alloc as *const TableAllocContext as u64,
            flags: TRANSITION_DIRECT_CONTEXT_VALID,
            ..DirectMapInstallContext::default()
        };
        let boot = BootMapContextView {
            target_paging_info: &paging as *const PagingInfo as u64,
            plan_info: &mut plan as *mut BootMapPlanView as u64,
            flags: TRANSITION_BOOT_CONTEXT_VALID,
            ..BootMapContextView::default()
        };
        let build = AlignedBootCapacityBuildContext(AddressSpaceBuildContext {
            direct_map_context: &direct as *const DirectMapInstallContext as u64,
            boot_map_context: &boot as *const BootMapContextView as u64,
            flags: ADDRESS_SPACE_BUILD_CONTEXT_VALID,
            ..AddressSpaceBuildContext::default()
        });
        let address = &build.0 as *const AddressSpaceBuildContext as u64;
        assert_eq!(
            unsafe { validate_boot_table_capacity_inner(address) },
            ADDRESS_SPACE_BUILD_ERROR_ALLOCATOR
        );

        plan.table_pages = 1;
        cookie.table_count = 257;
        assert_eq!(
            unsafe { validate_boot_table_capacity_inner(address) },
            ADDRESS_SPACE_BUILD_ERROR_ALLOCATOR
        );
        cookie.table_count = 0;
        cookie.flags = 0;
        assert_eq!(
            unsafe { validate_boot_table_capacity_inner(address) },
            ADDRESS_SPACE_BUILD_ERROR_ALLOCATOR
        );
    }

    #[test]
    fn boot_ledger_owner_probe_binds_callback_and_checks_first_and_last_pages() {
        let paging = PagingInfo {
            flags: PAGING_FLAG_VALID,
            root_physical: 0x1000,
            ..PagingInfo::default()
        };
        let direct = DirectMapInstallContext {
            target_paging_info: &paging as *const PagingInfo as u64,
            page_allocator_info: 0xD000,
            flags: 1,
            ..DirectMapInstallContext::default()
        };
        let mut range = BootMapRangeView {
            base: 0x2000,
            length: 0x5000,
            map_flags: 0xD,
            owner_id: 0x4B_4441_54,
        };
        let plan = BootMapPlanView {
            flags: BOOT_MAP_FLAG_VALID,
            range_count: 1,
            range_capacity: 1,
            ranges_pointer: &mut range as *mut BootMapRangeView as u64,
            ..BootMapPlanView::default()
        };
        let boot = BootMapContextView {
            target_paging_info: &paging as *const PagingInfo as u64,
            page_allocator_info: 0xD000,
            plan_info: &plan as *const BootMapPlanView as u64,
            ranges_pointer: &range as *const BootMapRangeView as u64,
            ranges_capacity: 1,
            flags: 1,
            ..BootMapContextView::default()
        };
        let owner = MappingOwnerContext {
            allocator_info: 0xD000,
            boot_map_context: &boot as *const BootMapContextView as u64,
            flags: ADDRESS_SPACE_MAPPING_OWNER_CONTEXT_VALID,
            ..MappingOwnerContext::default()
        };
        let mut space = PagingSpaceContext {
            target_paging_info: &paging as *const PagingInfo as u64,
            flags: 1,
            ..PagingSpaceContext::default()
        };
        let build = AlignedOwnerProbeBuildContext(AddressSpaceBuildContext {
            direct_map_context: &direct as *const DirectMapInstallContext as u64,
            boot_map_context: &boot as *const BootMapContextView as u64,
            paging_space_context: &mut space as *mut PagingSpaceContext as u64,
            mapping_owner_context: &owner as *const MappingOwnerContext as u64,
            flags: 1,
            ..AddressSpaceBuildContext::default()
        });
        let mut platform = FakeLedgerOwnerProbePlatform::good();
        assert_eq!(
            unsafe {
                probe_boot_ledger_owners_inner(
                    &mut platform,
                    &build.0 as *const AddressSpaceBuildContext as u64,
                )
            },
            0
        );
        assert_eq!(platform.calls, 2);
        assert_eq!(platform.pages, [0x2000, 0x6000]);
        assert_eq!(platform.owners, [0x4B_4441_54; 2]);
        assert_eq!(platform.flags, [0x5; 2]);
        assert_eq!(platform.contexts, [(&owner as *const MappingOwnerContext as u64); 2]);
        assert_eq!(platform.last_status, 1);
        assert_eq!(space.target_validator, platform.expected_validator);
        assert_eq!(space.target_cookie, &owner as *const MappingOwnerContext as u64);
    }

    #[test]
    fn boot_ledger_owner_probe_fails_closed_on_bad_extent_or_owner_result() {
        let paging = PagingInfo {
            flags: PAGING_FLAG_VALID,
            root_physical: 0x1000,
            ..PagingInfo::default()
        };
        let direct = DirectMapInstallContext {
            target_paging_info: &paging as *const PagingInfo as u64,
            page_allocator_info: 0xD000,
            flags: 1,
            ..DirectMapInstallContext::default()
        };
        let mut range = BootMapRangeView {
            base: 0x2000,
            length: 0x5000,
            map_flags: 0x5,
            owner_id: 7,
        };
        let plan = BootMapPlanView {
            flags: BOOT_MAP_FLAG_VALID,
            range_count: 1,
            range_capacity: 1,
            ranges_pointer: &mut range as *mut BootMapRangeView as u64,
            ..BootMapPlanView::default()
        };
        let boot = BootMapContextView {
            target_paging_info: &paging as *const PagingInfo as u64,
            page_allocator_info: 0xD000,
            plan_info: &plan as *const BootMapPlanView as u64,
            ranges_pointer: &range as *const BootMapRangeView as u64,
            ranges_capacity: 1,
            flags: 1,
            ..BootMapContextView::default()
        };
        let owner = MappingOwnerContext {
            allocator_info: 0xD000,
            boot_map_context: &boot as *const BootMapContextView as u64,
            flags: ADDRESS_SPACE_MAPPING_OWNER_CONTEXT_VALID,
            ..MappingOwnerContext::default()
        };
        let mut space = PagingSpaceContext {
            target_paging_info: &paging as *const PagingInfo as u64,
            flags: 1,
            ..PagingSpaceContext::default()
        };
        let build = AlignedOwnerProbeBuildContext(AddressSpaceBuildContext {
            direct_map_context: &direct as *const DirectMapInstallContext as u64,
            boot_map_context: &boot as *const BootMapContextView as u64,
            paging_space_context: &mut space as *mut PagingSpaceContext as u64,
            mapping_owner_context: &owner as *const MappingOwnerContext as u64,
            flags: 1,
            ..AddressSpaceBuildContext::default()
        });
        let mut platform = FakeLedgerOwnerProbePlatform::good();
        platform.statuses = [1, 0];
        assert_eq!(
            unsafe {
                probe_boot_ledger_owners_inner(
                    &mut platform,
                    &build.0 as *const AddressSpaceBuildContext as u64,
                )
            },
            ADDRESS_SPACE_LEDGER_OWNER_PROBE_ERROR
        );
        assert_eq!(platform.calls, 2);
        assert_eq!(platform.last_status, 0);

        range.base = u64::MAX - (PAGE_SIZE - 1);
        range.length = 2 * PAGE_SIZE;
        platform.calls = 0;
        platform.statuses = [1, 1];
        assert_eq!(
            unsafe {
                probe_boot_ledger_owners_inner(
                    &mut platform,
                    &build.0 as *const AddressSpaceBuildContext as u64,
                )
            },
            ADDRESS_SPACE_LEDGER_OWNER_CONTEXT_ERROR
        );
        assert_eq!(platform.calls, 0);
    }


    #[repr(align(8))]
    struct AlignedBootLedgerBuildContext(AddressSpaceBuildContext);

    #[test]
    fn boot_ledger_range_registration_translates_all_ranges_and_records_indices() {
        let allocator = PageAllocatorInfo::default();
        let owner = MappingOwnerContext {
            allocator_info: 0xD000,
            flags: ADDRESS_SPACE_MAPPING_OWNER_CONTEXT_VALID,
            ..MappingOwnerContext::default()
        };
        let mut ranges = [
            BootMapRangeView {
                base: 0x20_0000,
                length: 2 * PAGE_SIZE,
                map_flags: 0xD,
                owner_id: 0x41,
            },
            BootMapRangeView {
                base: 0x30_0000,
                length: PAGE_SIZE,
                map_flags: 0x2,
                owner_id: 0x42,
            },
        ];
        let plan = BootMapPlanView {
            flags: BOOT_MAP_FLAG_VALID,
            range_count: 2,
            range_capacity: 2,
            ranges_pointer: ranges.as_mut_ptr() as u64,
            ..BootMapPlanView::default()
        };
        let boot_context = BootMapContextView {
            page_allocator_info: 0xD000,
            plan_info: &plan as *const BootMapPlanView as u64,
            ranges_pointer: ranges.as_ptr() as u64,
            ranges_capacity: 2,
            flags: TRANSITION_BOOT_CONTEXT_VALID,
            ..BootMapContextView::default()
        };
        let mut owner_context = owner;
        owner_context.boot_map_context = &boot_context as *const BootMapContextView as u64;
        let space_info = PagingSpaceInfo {
            flags: PAGING_SPACE_FLAG_VALID,
            ..PagingSpaceInfo::default()
        };
        let space_context = PagingSpaceContext {
            target_validator: 0xA000,
            target_cookie: &owner_context as *const MappingOwnerContext as u64,
            flags: PAGING_SPACE_CONTEXT_VALID,
            ..PagingSpaceContext::default()
        };
        let build = AlignedBootLedgerBuildContext(AddressSpaceBuildContext {
            boot_map_context: &boot_context as *const BootMapContextView as u64,
            paging_space_info: &space_info as *const PagingSpaceInfo as u64,
            paging_space_context: &space_context as *const PagingSpaceContext as u64,
            mapping_owner_context: &owner_context as *const MappingOwnerContext as u64,
            flags: ADDRESS_SPACE_BUILD_CONTEXT_VALID,
            ..AddressSpaceBuildContext::default()
        });
        let mut fake = FakeLedgerChunkPlatform::good();
        let status = unsafe {
            register_boot_ledger_ranges_inner(
                &mut fake,
                &build.0 as *const AddressSpaceBuildContext as u64,
            )
        };
        assert_eq!(status, 0);
        assert_eq!(fake.range_indexes[..2], [0, 1]);
        assert_eq!(fake.range_index_calls, 2);
        assert_eq!(fake.calls, 2);
        assert_eq!(fake.requests[0].virtual_base, 0x20_0000);
        assert_eq!(fake.requests[0].physical_base, 0x20_0000);
        assert_eq!(fake.requests[0].page_count, 2);
        assert_eq!(fake.requests[0].owner_id, 0x41);
        assert_eq!(fake.requests[0].map_flags, 0x5);
        assert_eq!(fake.requests[1].virtual_base, 0x30_0000);
        assert_eq!(fake.requests[1].page_count, 1);
        assert_eq!(fake.requests[1].owner_id, 0x42);
        assert_eq!(fake.requests[1].map_flags, 0x2);
        assert_eq!(fake.ledger_error, 0);
    }

    #[test]
    fn boot_ledger_range_registration_rejects_malformed_ranges_before_commit() {
        let mut ranges = [BootMapRangeView {
            base: 0x20_0000,
            length: PAGE_SIZE - 1,
            map_flags: 1,
            owner_id: 0x41,
        }];
        let plan = BootMapPlanView {
            flags: BOOT_MAP_FLAG_VALID,
            range_count: 1,
            range_capacity: 1,
            ranges_pointer: ranges.as_mut_ptr() as u64,
            ..BootMapPlanView::default()
        };
        let boot_context = BootMapContextView {
            page_allocator_info: 0xD000,
            plan_info: &plan as *const BootMapPlanView as u64,
            ranges_pointer: ranges.as_ptr() as u64,
            ranges_capacity: 1,
            flags: TRANSITION_BOOT_CONTEXT_VALID,
            ..BootMapContextView::default()
        };
        let mut owner_context = MappingOwnerContext {
            allocator_info: 0xD000,
            boot_map_context: &boot_context as *const BootMapContextView as u64,
            flags: ADDRESS_SPACE_MAPPING_OWNER_CONTEXT_VALID,
            ..MappingOwnerContext::default()
        };
        let space_info = PagingSpaceInfo {
            flags: PAGING_SPACE_FLAG_VALID,
            ..PagingSpaceInfo::default()
        };
        let space_context = PagingSpaceContext {
            target_validator: 0xA000,
            target_cookie: &owner_context as *const MappingOwnerContext as u64,
            flags: PAGING_SPACE_CONTEXT_VALID,
            ..PagingSpaceContext::default()
        };
        let build = AlignedBootLedgerBuildContext(AddressSpaceBuildContext {
            boot_map_context: &boot_context as *const BootMapContextView as u64,
            paging_space_info: &space_info as *const PagingSpaceInfo as u64,
            paging_space_context: &space_context as *const PagingSpaceContext as u64,
            mapping_owner_context: &mut owner_context as *mut MappingOwnerContext as u64,
            flags: ADDRESS_SPACE_BUILD_CONTEXT_VALID,
            ..AddressSpaceBuildContext::default()
        });
        let mut mismatched_owner = owner_context;
        mismatched_owner.boot_map_context ^= 8;
        let mut mismatched_build = build.0;
        mismatched_build.mapping_owner_context =
            &mismatched_owner as *const MappingOwnerContext as u64;
        let mismatched_build = AlignedBootLedgerBuildContext(mismatched_build);
        let mut mismatch_platform = FakeLedgerChunkPlatform::good();
        assert_eq!(
            unsafe {
                register_boot_ledger_ranges_inner(
                    &mut mismatch_platform,
                    &mismatched_build.0 as *const AddressSpaceBuildContext as u64,
                )
            },
            ADDRESS_SPACE_BUILD_ERROR_LEDGER
        );
        assert_eq!(mismatch_platform.calls, 0);

        let mut fake = FakeLedgerChunkPlatform::good();
        assert_eq!(
            unsafe {
                register_boot_ledger_ranges_inner(
                    &mut fake,
                    &build.0 as *const AddressSpaceBuildContext as u64,
                )
            },
            ADDRESS_SPACE_BUILD_ERROR_LEDGER
        );
        assert_eq!(fake.calls, 0);
        assert_eq!(fake.ledger_error, u32::MAX);
        assert_eq!(fake.range_indexes[0], 0);
    }

    #[test]
    fn ledger_range_chunking_splits_at_api_limit_and_preserves_diagnostics() {
        let info = PagingSpaceInfo {
            flags: PAGING_SPACE_FLAG_VALID,
            root_physical: 0x1000,
            ..PagingSpaceInfo::default()
        };
        let context = PagingSpaceContext {
            target_validator: 0xA000,
            target_cookie: 0xB000,
            flags: 1,
            ..PagingSpaceContext::default()
        };
        let mut request = MapRequest {
            virtual_base: 0xFFFF_8000_0000_0000,
            physical_base: 0x20_0000,
            page_count: MAX_PAGES_PER_MAP * 2 + 1,
            owner_id: 0x4B_4441_54,
            map_flags: 0x5,
        };
        let mut platform = FakeLedgerChunkPlatform::good();
        assert_eq!(
            unsafe {
                register_ledger_chunks_inner(
                    &mut platform,
                    &info as *const PagingSpaceInfo as u64,
                    &context as *const PagingSpaceContext as u64,
                    &mut request as *mut MapRequest as u64,
                    0xB000,
                )
            },
            0
        );
        assert_eq!(platform.calls, 3);
        assert_eq!(platform.requests[0].page_count, MAX_PAGES_PER_MAP);
        assert_eq!(platform.requests[1].page_count, MAX_PAGES_PER_MAP);
        assert_eq!(platform.requests[2].page_count, 1);
        assert_eq!(
            platform.requests[1].virtual_base,
            0xFFFF_8000_0000_0000 + MAX_PAGES_PER_MAP * PAGE_SIZE
        );
        assert_eq!(
            platform.requests[1].physical_base,
            0x20_0000 + MAX_PAGES_PER_MAP * PAGE_SIZE
        );
        assert_eq!(request.page_count, 0);
        assert_eq!(platform.stage, 8);
        assert_eq!(platform.last_validator, 0xA000);
        assert_eq!(platform.last_cookie, 0xB000);
        assert_eq!(platform.last_owner, 0x4B_4441_54);
        assert_eq!(platform.last_flags, 0x5);
        assert_eq!(platform.pending_result, u32::MAX);
        assert_eq!(platform.ledger_error, 0);
    }

    #[test]
    fn ledger_range_chunking_rejects_owner_context_mismatch_and_overflow() {
        let info = PagingSpaceInfo {
            flags: PAGING_SPACE_FLAG_VALID,
            ..PagingSpaceInfo::default()
        };
        let mut context = PagingSpaceContext {
            target_validator: 0xA001,
            target_cookie: 0xB000,
            flags: 1,
            ..PagingSpaceContext::default()
        };
        let mut request = MapRequest {
            virtual_base: 0xFFFF_8000_0000_0000,
            physical_base: PAGE_SIZE,
            page_count: 1,
            owner_id: 7,
            map_flags: 1,
        };
        let mut platform = FakeLedgerChunkPlatform::good();
        assert_eq!(
            unsafe {
                register_ledger_chunks_inner(
                    &mut platform,
                    &info as *const PagingSpaceInfo as u64,
                    &context as *const PagingSpaceContext as u64,
                    &mut request as *mut MapRequest as u64,
                    0xB000,
                )
            },
            ADDRESS_SPACE_LEDGER_OWNER_CONTEXT_ERROR
        );
        assert_eq!(platform.calls, 0);
        assert_eq!(platform.ledger_error, ADDRESS_SPACE_LEDGER_OWNER_CONTEXT_ERROR);

        context.target_validator = platform.expected_validator;
        request.physical_base = u64::MAX - (PAGE_SIZE - 1);
        request.page_count = 2;
        assert_eq!(
            unsafe {
                register_ledger_chunks_inner(
                    &mut platform,
                    &info as *const PagingSpaceInfo as u64,
                    &context as *const PagingSpaceContext as u64,
                    &mut request as *mut MapRequest as u64,
                    0xB000,
                )
            },
            ADDRESS_SPACE_BUILD_ERROR_INPUT
        );
        assert_eq!(platform.calls, 0);
    }

    #[test]
    fn ledger_range_chunking_records_registration_failures() {
        let info = PagingSpaceInfo {
            flags: PAGING_SPACE_FLAG_VALID,
            ..PagingSpaceInfo::default()
        };
        let context = PagingSpaceContext {
            target_validator: 0xA000,
            target_cookie: 0xB000,
            flags: 1,
            ..PagingSpaceContext::default()
        };
        let mut request = MapRequest {
            virtual_base: 0xFFFF_8000_0000_0000,
            physical_base: PAGE_SIZE,
            page_count: 2,
            owner_id: 7,
            map_flags: 1,
        };
        let mut platform = FakeLedgerChunkPlatform::good();
        platform.register_status = 38;
        assert_eq!(
            unsafe {
                register_ledger_chunks_inner(
                    &mut platform,
                    &info as *const PagingSpaceInfo as u64,
                    &context as *const PagingSpaceContext as u64,
                    &mut request as *mut MapRequest as u64,
                    0xB000,
                )
            },
            38
        );
        assert_eq!(platform.calls, 1);
        assert_eq!(platform.ledger_error, 38);
    }

    #[test]
    fn address_space_seal_rewalks_both_maps_registers_root_and_publishes_generation() {
        let _guard = TEST_TRANSITION_RANGE_LOCK.lock().unwrap_or_else(|error| error.into_inner());
        let target = PagingInfo {
            flags: PAGING_FLAG_VALID,
            root_physical: 0x1000,
            physical_address_bits: 48,
            virtual_address_bits: 48,
            level_count: 4,
            ..PagingInfo::default()
        };
        let mut space_info = PagingSpaceInfo {
            flags: PAGING_SPACE_FLAG_VALID,
            root_physical: target.root_physical,
            mapping_count: 1,
            ..PagingSpaceInfo::default()
        };
        let space_context = PagingSpaceContext {
            target_paging_info: &target as *const PagingInfo as u64,
            table_resolver: 0x3000,
            resolver_cookie: 0x4000,
            table_owner_validator: 0x5000,
            table_owner_cookie: 0x6000,
            flags: PAGING_SPACE_CONTEXT_VALID,
            ..PagingSpaceContext::default()
        };
        let mut allocator = PageAllocatorInfo {
            flags: TRANSITION_ALLOCATOR_VALID,
            total_pages: 1000,
            free_pages: 500,
            owned_pages: 500,
            generation: 6,
            ..PageAllocatorInfo::default()
        };
        let mut direct_install = DirectMapInstallInfo {
            flags: DIRECT_MAP_INSTALL_INFO_VALID | DIRECT_MAP_INSTALL_INFO_BUILT_INACTIVE,
            root_physical: target.root_physical,
            expected_4k_leaves: 2,
            committed_4k_leaves: 2,
            committed_bytes: 2 * PAGE_SIZE,
            allocator_generation: 4,
            ..DirectMapInstallInfo::default()
        };
        let direct_context = DirectMapInstallContext {
            target_paging_info: &target as *const PagingInfo as u64,
            page_allocator_info: &mut allocator as *mut PageAllocatorInfo as u64,
            install_info: &mut direct_install as *mut DirectMapInstallInfo as u64,
            flags: TRANSITION_DIRECT_CONTEXT_VALID,
            ..DirectMapInstallContext::default()
        };
        let mut boot_install = BootMapInstallInfoView {
            flags: TRANSITION_BOOT_INSTALL_VALID | TRANSITION_BOOT_INSTALL_BUILT_INACTIVE,
            root_physical: target.root_physical,
            expected_pages: 2,
            committed_pages: 2,
            committed_bytes: 2 * PAGE_SIZE,
            allocator_generation: 4,
            ..BootMapInstallInfoView::default()
        };
        let boot_context = BootMapContextView {
            target_paging_info: &target as *const PagingInfo as u64,
            page_allocator_info: &allocator as *const PageAllocatorInfo as u64,
            install_info: &mut boot_install as *mut BootMapInstallInfoView as u64,
            flags: TRANSITION_BOOT_CONTEXT_VALID,
            ..BootMapContextView::default()
        };
        let mut root_entries = [PagingRootDescriptor::default(); 4];
        let mut root_set = PagingRootSetInfo {
            flags: TRANSITION_ROOT_SET_FLAGS,
            capacity: 4,
            generation: 2,
            roots_pointer: root_entries.as_mut_ptr() as u64,
            ..PagingRootSetInfo::default()
        };
        let mut descriptor_scratch = PagingRootDescriptor::default();
        let mut build_info = AddressSpaceBuildInfo {
            flags: ADDRESS_SPACE_BUILD_FLAG_VALID
                | ADDRESS_SPACE_BUILD_FLAG_STARTED
                | ADDRESS_SPACE_BUILD_FLAG_DIRECT_OK
                | ADDRESS_SPACE_BUILD_FLAG_BOOT_OK
                | ADDRESS_SPACE_BUILD_FLAG_LEDGER_OK,
            root_physical: target.root_physical,
            ..AddressSpaceBuildInfo::default()
        };
        let context = AlignedSealContext(AddressSpaceBuildContext {
            direct_map_context: &direct_context as *const DirectMapInstallContext as u64,
            boot_map_context: &boot_context as *const BootMapContextView as u64,
            build_info: &mut build_info as *mut AddressSpaceBuildInfo as u64,
            flags: TRANSITION_BUILD_CONTEXT_VALID,
            paging_space_info: &mut space_info as *mut PagingSpaceInfo as u64,
            paging_space_context: &space_context as *const PagingSpaceContext as u64,
            root_set: &mut root_set as *mut PagingRootSetInfo as u64,
            root_descriptor: &mut descriptor_scratch as *mut PagingRootDescriptor as u64,
            ..AddressSpaceBuildContext::default()
        });
        let context_address = &context.0 as *const AddressSpaceBuildContext as u64;
        let mut platform = FakeTransitionRangePlatform::good();

        assert_eq!(unsafe { seal_address_space_inner(&mut platform, context_address) }, 0);
        assert_eq!(platform.seal_boot_calls, 1);
        assert_eq!(platform.seal_direct_calls, 1);
        assert_eq!(platform.seal_register_calls, 1);
        assert_eq!(root_set.count, 1);
        assert_eq!(root_set.generation, 3);
        assert_eq!(build_info.sealed_generation, allocator.generation);
        assert_ne!(build_info.flags & ADDRESS_SPACE_BUILD_FLAG_SEALED, 0);
        assert_eq!(root_entries[0].paging_info, &target as *const PagingInfo as u64);
        assert_eq!(root_entries[0].table_resolver, space_context.table_resolver);
        assert_eq!(root_entries[0].resolver_cookie, space_context.resolver_cookie);
        assert_eq!(root_entries[0].table_owner_validator, space_context.table_owner_validator);
        assert_eq!(root_entries[0].owner_cookie, space_context.table_owner_cookie);
        assert_eq!(
            root_entries[0].flags,
            TRANSITION_ROOT_FLAG_VALID | TRANSITION_ROOT_FLAG_INACTIVE
        );

        // Existing registration is reused only when every ownership field matches.
        build_info.flags &= !ADDRESS_SPACE_BUILD_FLAG_SEALED;
        build_info.sealed_generation = 0;
        platform.seal_register_calls = 0;
        assert_eq!(unsafe { seal_address_space_inner(&mut platform, context_address) }, 0);
        assert_eq!(platform.seal_register_calls, 0);
        assert_eq!(root_set.count, 1);

        build_info.flags &= !ADDRESS_SPACE_BUILD_FLAG_SEALED;
        build_info.sealed_generation = 0;
        root_entries[0].owner_cookie ^= 1;
        assert_eq!(
            unsafe { seal_address_space_inner(&mut platform, context_address) },
            ADDRESS_SPACE_BUILD_ERROR_ROOT_REGISTRY
        );
        assert_eq!(build_info.last_error, ADDRESS_SPACE_BUILD_ERROR_ROOT_REGISTRY);

        root_entries[0].owner_cookie = space_context.table_owner_cookie;
        build_info.flags &= !ADDRESS_SPACE_BUILD_FLAG_SEALED;
        build_info.sealed_generation = 0;
        platform.seal_boot_status = ADDRESS_SPACE_BUILD_ERROR_VERIFY;
        assert_eq!(
            unsafe { seal_address_space_inner(&mut platform, context_address) },
            ADDRESS_SPACE_BUILD_ERROR_VERIFY
        );
        assert_eq!(platform.seal_direct_calls, 3);
        assert_eq!(build_info.last_error, ADDRESS_SPACE_BUILD_ERROR_VERIFY);

        platform.seal_boot_status = 0;
        build_info.flags &= !ADDRESS_SPACE_BUILD_FLAG_SEALED;
        build_info.sealed_generation = 0;
        platform.seal_direct_status = ADDRESS_SPACE_BUILD_ERROR_VERIFY;
        let prior_registers = platform.seal_register_calls;
        assert_eq!(
            unsafe { seal_address_space_inner(&mut platform, context_address) },
            ADDRESS_SPACE_BUILD_ERROR_VERIFY
        );
        assert_eq!(platform.seal_register_calls, prior_registers);
    }

    #[test]
    fn transition_preconditions_snapshot_and_revalidate_all_shared_metadata() {
        let _guard = TEST_TRANSITION_RANGE_LOCK.lock().unwrap_or_else(|error| error.into_inner());
        let target = PagingInfo {
            flags: PAGING_FLAG_VALID,
            root_physical: 0x1000,
            physical_address_bits: 48,
            virtual_address_bits: 48,
            level_count: 4,
            ..PagingInfo::default()
        };
        let active = PagingInfo {
            flags: PAGING_FLAG_VALID,
            root_physical: 0x2000,
            physical_address_bits: 48,
            virtual_address_bits: 48,
            level_count: 4,
            ..PagingInfo::default()
        };
        let mut space_info = PagingSpaceInfo {
            flags: PAGING_SPACE_FLAG_VALID | PAGING_SPACE_FLAG_TLB_FLUSH_REQUIRED,
            root_physical: target.root_physical,
            generation: 3,
            ..PagingSpaceInfo::default()
        };
        let space_context = PagingSpaceContext {
            target_paging_info: &target as *const PagingInfo as u64,
            active_paging_info: &active as *const PagingInfo as u64,
            table_resolver: 0x3000,
            resolver_cookie: 0x4000,
            table_owner_validator: 0x5000,
            table_owner_cookie: 0x6000,
            target_validator: 0x7000,
            target_cookie: 0x8000,
            serialization_lock: 0x9000,
            flags: PAGING_SPACE_CONTEXT_VALID,
            ..PagingSpaceContext::default()
        };
        let mut allocator = PageAllocatorInfo {
            flags: TRANSITION_ALLOCATOR_VALID,
            total_pages: 1024,
            free_pages: 512,
            owned_pages: 512,
            generation: 5,
            ..PageAllocatorInfo::default()
        };
        let cache = CachePolicyInfo::default();
        let mut direct_install = DirectMapInstallInfo {
            flags: DIRECT_MAP_INSTALL_INFO_VALID | DIRECT_MAP_INSTALL_INFO_BUILT_INACTIVE,
            root_physical: target.root_physical,
            allocator_generation: allocator.generation,
            ..DirectMapInstallInfo::default()
        };
        let direct_context = DirectMapInstallContext {
            cache_policy_info: &cache as *const CachePolicyInfo as u64,
            target_paging_info: &target as *const PagingInfo as u64,
            page_allocator_info: &mut allocator as *mut PageAllocatorInfo as u64,
            install_info: &mut direct_install as *mut DirectMapInstallInfo as u64,
            flags: TRANSITION_DIRECT_CONTEXT_VALID,
            ..DirectMapInstallContext::default()
        };
        let mut boot_install = BootMapInstallInfoView {
            flags: TRANSITION_BOOT_INSTALL_VALID | TRANSITION_BOOT_INSTALL_BUILT_INACTIVE,
            root_physical: target.root_physical,
            allocator_generation: allocator.generation,
            ..BootMapInstallInfoView::default()
        };
        let boot_context = BootMapContextView {
            cache_policy_info: &cache as *const CachePolicyInfo as u64,
            target_paging_info: &target as *const PagingInfo as u64,
            page_allocator_info: &allocator as *const PageAllocatorInfo as u64,
            install_info: &mut boot_install as *mut BootMapInstallInfoView as u64,
            flags: TRANSITION_BOOT_CONTEXT_VALID,
            ..BootMapContextView::default()
        };
        let mut descriptor = PagingRootDescriptor {
            paging_info: &target as *const PagingInfo as u64,
            table_resolver: 0x3000,
            resolver_cookie: 0x4000,
            table_owner_validator: 0x5000,
            owner_cookie: 0x6000,
            flags: TRANSITION_ROOT_FLAG_VALID | TRANSITION_ROOT_FLAG_INACTIVE,
            ..PagingRootDescriptor::default()
        };
        let root_set = PagingRootSetInfo {
            flags: TRANSITION_ROOT_SET_FLAGS,
            count: 1,
            capacity: 1,
            generation: 7,
            roots_pointer: &mut descriptor as *mut PagingRootDescriptor as u64,
            ..PagingRootSetInfo::default()
        };
        let mut build_info = AddressSpaceBuildInfo {
            flags: ADDRESS_SPACE_BUILD_FLAGS_COMPLETE,
            root_physical: target.root_physical,
            sealed_generation: allocator.generation,
            ..AddressSpaceBuildInfo::default()
        };
        let context = AlignedPreconditionContext(AddressSpaceBuildContext {
            direct_map_context: &direct_context as *const DirectMapInstallContext as u64,
            boot_map_context: &boot_context as *const BootMapContextView as u64,
            build_info: &mut build_info as *mut AddressSpaceBuildInfo as u64,
            flags: TRANSITION_BUILD_CONTEXT_VALID,
            paging_space_info: &mut space_info as *mut PagingSpaceInfo as u64,
            paging_space_context: &space_context as *const PagingSpaceContext as u64,
            root_set: &root_set as *const PagingRootSetInfo as u64,
            ..AddressSpaceBuildContext::default()
        });
        let state = [0u64; 18];
        let context_address = &context.0 as *const AddressSpaceBuildContext as u64;
        let state_address = state.as_ptr() as u64;
        let mut platform = FakeTransitionRangePlatform::good();

        assert_eq!(
            unsafe { verify_transition_preconditions_inner(&mut platform, context_address, state_address) },
            0
        );
        assert_eq!(platform.precondition_lock_calls, 2);
        assert_eq!(platform.precondition_unlock_calls, 2);
        assert_eq!(platform.precondition_root_set_calls, 2);
        assert_eq!(platform.precondition_fault_path_calls, 1);
        assert_eq!(platform.space_pair_calls, 3);
        assert_eq!(platform.snapshot_calls, 3);
        assert_eq!(platform.precondition_lock_held, false);
        assert_eq!(stage(), 24);

        platform.precondition_fault_path_status = ADDRESS_SPACE_BUILD_ERROR_VERIFY;
        platform.precondition_lock_calls = 0;
        platform.precondition_unlock_calls = 0;
        assert_eq!(
            unsafe { verify_transition_preconditions_inner(&mut platform, context_address, state_address) },
            ADDRESS_SPACE_BUILD_ERROR_VERIFY
        );
        assert_eq!(platform.precondition_lock_calls, 1);
        assert_eq!(platform.precondition_unlock_calls, 1);

        platform.precondition_fault_path_status = 0;
        platform.precondition_root_set_status = 0;
        platform.precondition_lock_calls = 0;
        platform.precondition_unlock_calls = 0;
        assert_eq!(
            unsafe { verify_transition_preconditions_inner(&mut platform, context_address, state_address) },
            ADDRESS_SPACE_BUILD_ERROR_TRANSITION_REGISTRY
        );
        assert_eq!(platform.precondition_lock_calls, 1);
        assert_eq!(platform.precondition_unlock_calls, 1);

        platform.precondition_root_set_status = 1;
        platform.precondition_lock_available = false;
        platform.precondition_lock_calls = 0;
        platform.precondition_unlock_calls = 0;
        assert_eq!(
            unsafe { verify_transition_preconditions_inner(&mut platform, context_address, state_address) },
            ADDRESS_SPACE_BUILD_ERROR_TRANSITION_LOCK
        );
        assert_eq!(platform.precondition_unlock_calls, 0);
        platform.precondition_lock_available = true;

        platform.precondition_allocator_mutation = &mut allocator as *mut PageAllocatorInfo as u64;
        platform.precondition_lock_calls = 0;
        platform.precondition_unlock_calls = 0;
        assert_eq!(
            unsafe { verify_transition_preconditions_inner(&mut platform, context_address, state_address) },
            ADDRESS_SPACE_BUILD_ERROR_TRANSITION_STALE
        );
        assert_eq!(platform.precondition_lock_calls, 2);
        assert_eq!(platform.precondition_unlock_calls, 2);
        assert_eq!(platform.precondition_lock_held, false);
    }

    #[test]
    fn descriptor_state_verifier_checks_gdt_tss_ist_and_every_idt_gate() {
        let _guard = TEST_TRANSITION_RANGE_LOCK.lock().unwrap_or_else(|error| error.into_inner());

        let mut stack0 = TestStack([0; BSP_TSS_STACK_BYTES as usize]);
        let mut stack1 = TestStack([0; BSP_TSS_STACK_BYTES as usize]);
        let mut stack2 = TestStack([0; BSP_TSS_STACK_BYTES as usize]);
        let mut stack3 = TestStack([0; BSP_TSS_STACK_BYTES as usize]);
        let stack_top0 = stack0.0.as_mut_ptr() as u64 + BSP_TSS_STACK_BYTES;
        let stack_top1 = stack1.0.as_mut_ptr() as u64 + BSP_TSS_STACK_BYTES;
        let stack_top2 = stack2.0.as_mut_ptr() as u64 + BSP_TSS_STACK_BYTES;
        let stack_top3 = stack3.0.as_mut_ptr() as u64 + BSP_TSS_STACK_BYTES;

        let tss = AlignedTestTss(TestTss {
            rsp0: stack_top0,
            ist1: stack_top1,
            ist2: stack_top2,
            ist3: stack_top3,
            io_map_base: BSP_TSS_SIZE as u16,
            ..TestTss::default()
        });
        let tss_base = &tss.0 as *const TestTss as u64;
        let base_low = tss_base as u16;
        let base_middle = (tss_base >> 16) as u8;
        let base_high = (tss_base >> 24) as u8;
        let base_upper = (tss_base >> 32) as u32;
        let tss_descriptor_low = u64::from(BSP_TSS_LIMIT)
            | (u64::from(base_low) << 16)
            | (u64::from(base_middle) << 32)
            | (u64::from(BSP_GDT_TSS_ACCESS_BUSY) << 40)
            | (u64::from(base_high) << 56);
        let mut gdt = TestGdt([
            0,
            BSP_GDT_CODE_DESCRIPTOR,
            BSP_GDT_DATA_DESCRIPTOR,
            BSP_GDT_USER_DATA_DESCRIPTOR,
            BSP_GDT_USER_CODE_DESCRIPTOR,
            tss_descriptor_low,
            u64::from(base_upper),
        ]);
        let mut idt = TestIdt([TestIdtGate::default(); BSP_IDT_ENTRY_COUNT as usize]);
        let mut vector = 0usize;
        while vector < BSP_IDT_ENTRY_COUNT as usize {
            let ist = match vector {
                2 => 2,
                8 => 1,
                18 => 3,
                _ => 0,
            };
            let attributes = if vector as u64 == BSP_USER_SYSCALL_VECTOR {
                BSP_IDT_USER_GATE_ATTR
            } else {
                BSP_IDT_INTERRUPT_GATE_ATTR
            };
            let gate = TestIdtGate {
                offset_low: 0xA000,
                selector: BSP_KERNEL_CS_SELECTOR,
                ist,
                attributes,
                offset_middle: 0,
                offset_high: 0,
                reserved: 0,
            };
            let Some(slot) = idt.0.get_mut(vector) else {
                panic!("IDT fixture index out of range");
            };
            *slot = gate;
            vector += 1;
        }

        let gdtr_base = gdt.0.as_mut_ptr() as u64;
        let idtr_base = idt.0.as_mut_ptr() as u64;
        let cr0 = (1 << 0) | (1 << 16) | (1 << 31);
        let cr4 = (1 << 5) | (1 << 7);
        let efer = (1 << 8) | (1 << 10) | (1 << 11);
        let active = PagingInfo {
            flags: PAGING_FLAG_VALID
                | PAGING_FLAG_NXE
                | PAGING_FLAG_WRITE_PROTECT
                | PAGING_FLAG_GLOBAL_PAGES,
            cr0,
            cr3_raw: 0x2000,
            root_physical: 0x2000,
            cr4,
            efer,
            physical_address_bits: 48,
            virtual_address_bits: 48,
            level_count: 4,
            ..PagingInfo::default()
        };
        let mut target = PagingInfo {
            cr3_raw: 0x1000,
            root_physical: 0x1000,
            ..active
        };
        let target_address = &mut target as *mut PagingInfo as u64;
        let active_address = &active as *const PagingInfo as u64;
        let space_info = PagingSpaceInfo {
            flags: PAGING_SPACE_FLAG_VALID,
            root_physical: target.root_physical,
            generation: 1,
            level_count: 4,
            physical_address_bits: 48,
            ..PagingSpaceInfo::default()
        };
        let space_context = PagingSpaceContext {
            target_paging_info: target_address,
            active_paging_info: active_address,
            table_resolver: 0xC000,
            resolver_cookie: 0xD000,
            table_owner_validator: 0xE000,
            table_owner_cookie: 0xF000,
            target_validator: 0x10000,
            target_cookie: 0x11000,
            serialization_lock: 0x12000,
            flags: PAGING_SPACE_CONTEXT_VALID,
            ..PagingSpaceContext::default()
        };
        let mut cache_policy = CachePolicyInfo::default();
        let direct_map = DirectMapInstallContext {
            cache_policy_info: &mut cache_policy as *mut CachePolicyInfo as u64,
            target_paging_info: target_address,
            ..DirectMapInstallContext::default()
        };
        let boot_map = BootMapContextView {
            target_paging_info: target_address,
            flags: 1,
            ..BootMapContextView::default()
        };
        let build_info = AddressSpaceBuildInfo {
            flags: ADDRESS_SPACE_BUILD_FLAGS_COMPLETE,
            root_physical: target.root_physical,
            ..AddressSpaceBuildInfo::default()
        };
        let context = AlignedBuildContext(AddressSpaceBuildContext {
            direct_map_context: &direct_map as *const DirectMapInstallContext as u64,
            boot_map_context: &boot_map as *const BootMapContextView as u64,
            build_info: &build_info as *const AddressSpaceBuildInfo as u64,
            flags: ADDRESS_SPACE_BUILD_CONTEXT_VALID,
            paging_space_info: &space_info as *const PagingSpaceInfo as u64,
            paging_space_context: &space_context as *const PagingSpaceContext as u64,
            ..AddressSpaceBuildContext::default()
        });
        let state = AlignedTransitionState(BspTransitionState {
            flags: BSP_TRANSITION_STATE_FLAG_VALID,
            rip: 0xA000,
            rsp: stack_top0 - 8,
            rflags: 2,
            cr0,
            cr3: 0x2000,
            cr4,
            efer,
            gdtr_limit: (BSP_GDT_BYTE_SIZE - 1) as u16,
            gdtr_base,
            idtr_limit: (BSP_IDT_BYTE_SIZE - 1) as u16,
            idtr_base,
            tr_selector: BSP_TSS_SELECTOR,
            cs_selector: BSP_KERNEL_CS_SELECTOR,
            ss_selector: BSP_KERNEL_DS_SELECTOR,
            ds_selector: BSP_KERNEL_DS_SELECTOR,
            es_selector: BSP_KERNEL_DS_SELECTOR,
            ..BspTransitionState::default()
        });
        let context_address = &context.0 as *const AddressSpaceBuildContext as u64;
        let state_address = &state.0 as *const BspTransitionState as u64;
        let mut platform = FakeTransitionRangePlatform::good();
        platform.read_only_exec_address = Some(0xA000);
        platform.live_controls = TransitionControlRegisters {
            cr0,
            cr3: 0x2000,
            cr4,
            efer,
        };
        platform.descriptor_registers = LiveDescriptorRegisters {
            gdtr_limit: (BSP_GDT_BYTE_SIZE - 1) as u16,
            gdtr_base,
            idtr_limit: (BSP_IDT_BYTE_SIZE - 1) as u16,
            idtr_base,
            tr_selector: BSP_TSS_SELECTOR,
            cs_selector: BSP_KERNEL_CS_SELECTOR,
            ss_selector: BSP_KERNEL_DS_SELECTOR,
            ds_selector: BSP_KERNEL_DS_SELECTOR,
            es_selector: BSP_KERNEL_DS_SELECTOR,
            fs_selector: 0,
            gs_selector: 0,
        };

        assert_eq!(
            unsafe {
                verify_descriptor_state_inner(
                    &mut platform,
                    context_address,
                    state_address,
                )
            },
            0
        );
        assert_eq!(platform.space_pair_calls, 1);
        assert!(platform.walk_calls >= 260);
        assert!(platform.wb_calls >= 260);

        // Exercise the aggregate fault-path verifier against the same valid
        // transition, CPU, descriptor, TSS and page-table fixture. Code ranges
        // are read-only executable, text diagnostics are read-only NX, and
        // mutable fault/serial state is writable NX.
        platform.read_only_nx_address = Some(0xB000);
        let bounds = FaultPathBounds {
            isr_common: 0xA000,
            isr_common_end: 0xA010,
            kernel_exception_dispatch: 0xA000,
            kernel_exception_dispatch_end: 0xA010,
            arch_serial_write: 0xA000,
            arch_serial_write_end: 0xA010,
            exception_halt_message: 0xB000,
            exception_halt_message_end: 0xB010,
            exception_cs_diagnostic: 0xB000,
            exception_cs_diagnostic_end: 0xB010,
            nmi_exception_message: 0xB000,
            nmi_exception_message_end: 0xB010,
            mce_exception_message: 0xB000,
            mce_exception_message_end: 0xB010,
            double_fault_exception_message: 0xB000,
            double_fault_exception_message_end: 0xB010,
            double_fault_test_trigger: 0xA000,
            double_fault_test_trigger_end: 0xA010,
            fault_diagnostics_start: 0xC000,
            fault_diagnostics_end: 0xC010,
            serial_ready: 0xC000,
            serial_ready_end: 0xC001,
        };
        let prior_walks = platform.walk_calls;
        let prior_wb_checks = platform.wb_calls;
        assert_eq!(
            unsafe {
                verify_fault_path_inner(
                    &mut platform,
                    context_address,
                    state_address,
                    bounds,
                )
            },
            0
        );
        assert_eq!(stage(), 33);
        assert!(platform.walk_calls >= prior_walks + 11);
        assert!(platform.wb_calls >= prior_wb_checks + 11);

        let invalid_bounds = FaultPathBounds {
            serial_ready_end: bounds.serial_ready,
            ..bounds
        };
        assert_eq!(
            unsafe {
                verify_fault_path_inner(
                    &mut platform,
                    context_address,
                    state_address,
                    invalid_bounds,
                )
            },
            ADDRESS_SPACE_BUILD_ERROR_INPUT
        );

        if let Some(gate) = idt.0.get_mut(3) {
            gate.attributes = BSP_IDT_USER_GATE_ATTR;
        }
        assert_eq!(
            unsafe {
                verify_descriptor_state_inner(
                    &mut platform,
                    context_address,
                    state_address,
                )
            },
            ADDRESS_SPACE_BUILD_ERROR_VERIFY
        );
        if let Some(gate) = idt.0.get_mut(3) {
            gate.attributes = BSP_IDT_INTERRUPT_GATE_ATTR;
        }

        platform.descriptor_registers.gdtr_base = gdtr_base + 8;
        assert_eq!(
            unsafe {
                verify_descriptor_state_inner(
                    &mut platform,
                    context_address,
                    state_address,
                )
            },
            ADDRESS_SPACE_BUILD_ERROR_VERIFY
        );
    }

    #[test]
    fn cpu_state_verifier_reconciles_live_mode_msr_bases_and_candidate_mappings() {
        let _guard = TEST_TRANSITION_RANGE_LOCK.lock().unwrap_or_else(|error| error.into_inner());
        let cr0 = (1 << 0) | (1 << 16) | (1 << 31);
        let cr4 = (1 << 5) | (1 << 7);
        let efer = (1 << 8) | (1 << 10) | (1 << 11);
        let active = PagingInfo {
            flags: PAGING_FLAG_VALID
                | PAGING_FLAG_NXE
                | PAGING_FLAG_WRITE_PROTECT
                | PAGING_FLAG_GLOBAL_PAGES,
            cr0,
            cr3_raw: 0x2000,
            root_physical: 0x2000,
            cr4,
            efer,
            physical_address_bits: 48,
            virtual_address_bits: 48,
            level_count: 4,
            ..PagingInfo::default()
        };
        let target = PagingInfo {
            cr3_raw: 0x1000,
            root_physical: 0x1000,
            ..active
        };
        let mut target_record = target;
        let mut active_record = active;
        let target_address = &mut target_record as *mut PagingInfo as u64;
        let active_address = &active_record as *const PagingInfo as u64;
        let space_info = PagingSpaceInfo {
            flags: PAGING_SPACE_FLAG_VALID,
            root_physical: target.root_physical,
            generation: 1,
            level_count: 4,
            physical_address_bits: 48,
            ..PagingSpaceInfo::default()
        };
        let mut space_context = PagingSpaceContext {
            target_paging_info: target_address,
            active_paging_info: active_address,
            table_resolver: 0xC000,
            resolver_cookie: 0xD000,
            table_owner_validator: 0xE000,
            table_owner_cookie: 0xF000,
            target_validator: 0x10000,
            target_cookie: 0x11000,
            serialization_lock: 0x12000,
            flags: PAGING_SPACE_CONTEXT_VALID,
            ..PagingSpaceContext::default()
        };
        let mut cache_policy = CachePolicyInfo::default();
        let direct_map = DirectMapInstallContext {
            cache_policy_info: &mut cache_policy as *mut CachePolicyInfo as u64,
            target_paging_info: target_address,
            ..DirectMapInstallContext::default()
        };
        let boot_map = BootMapContextView {
            target_paging_info: target_address,
            flags: 1,
            ..BootMapContextView::default()
        };
        let mut build_info = AddressSpaceBuildInfo {
            flags: ADDRESS_SPACE_BUILD_FLAGS_COMPLETE,
            root_physical: target.root_physical,
            ..AddressSpaceBuildInfo::default()
        };
        let mut context = AddressSpaceBuildContext {
            direct_map_context: &direct_map as *const DirectMapInstallContext as u64,
            boot_map_context: &boot_map as *const BootMapContextView as u64,
            build_info: &mut build_info as *mut AddressSpaceBuildInfo as u64,
            flags: ADDRESS_SPACE_BUILD_CONTEXT_VALID,
            paging_space_info: &space_info as *const PagingSpaceInfo as u64,
            paging_space_context: &mut space_context as *mut PagingSpaceContext as u64,
            ..AddressSpaceBuildContext::default()
        };
        let state = AlignedCpuTransitionState(valid_cpu_transition_state());
        let context_address = &mut context as *mut AddressSpaceBuildContext as u64;
        let state_address = &state.0 as *const BspTransitionState as u64;
        let mut platform = FakeTransitionRangePlatform::good();
        platform.live_controls = TransitionControlRegisters { cr0, cr3: 0x2000, cr4, efer };
        platform.fs_base_msr = state.0.fs_base;
        platform.kernel_gs_base_msr = state.0.kernel_gs_base;

        assert_eq!(
            unsafe { verify_cpu_state_inner(&mut platform, context_address, state_address) },
            0
        );
        assert_eq!(platform.space_pair_calls, 1);
        assert_eq!(platform.snapshot_calls, 3);
        assert_eq!(platform.walk_calls, 2);
        assert_eq!(platform.wb_calls, 2);
        assert_eq!(platform.last_wb_base, 0xD000);

        platform.space_pair_status = 1;
        assert_eq!(
            unsafe { verify_cpu_state_inner(&mut platform, context_address, state_address) },
            ADDRESS_SPACE_BUILD_ERROR_STALE
        );
        platform.space_pair_status = 0;

        platform.live_rflags |= 1 << 9;
        assert_eq!(
            unsafe { verify_cpu_state_inner(&mut platform, context_address, state_address) },
            ADDRESS_SPACE_BUILD_ERROR_CPU_MODE
        );
        platform.live_rflags = 2;

        platform.kernel_gs_base_msr = 0xE000;
        assert_eq!(
            unsafe { verify_cpu_state_inner(&mut platform, context_address, state_address) },
            ADDRESS_SPACE_BUILD_ERROR_STALE
        );
        platform.kernel_gs_base_msr = 0xD000;

        let bad_cr0 = state.0.cr0 & !(1 << 16);
        active_record.cr0 = bad_cr0;
        platform.live_controls.cr0 = bad_cr0;
        let bad_mode = AlignedCpuTransitionState(BspTransitionState {
            cr0: bad_cr0,
            ..state.0
        });
        assert_eq!(
            unsafe {
                verify_cpu_state_inner(
                    &mut platform,
                    context_address,
                    &bad_mode.0 as *const BspTransitionState as u64,
                )
            },
            ADDRESS_SPACE_BUILD_ERROR_CPU_MODE
        );
        active_record.cr0 = cr0;
        platform.live_controls.cr0 = cr0;

        platform.wrong_translation = true;
        assert_eq!(
            unsafe { verify_cpu_state_inner(&mut platform, context_address, state_address) },
            ADDRESS_SPACE_BUILD_ERROR_VERIFY
        );
    }

    #[test]
    fn transition_state_verifier_checks_snapshot_roots_and_four_required_ranges() {
        let _guard = TEST_TRANSITION_RANGE_LOCK.lock().unwrap_or_else(|error| error.into_inner());
        let mut target = PagingInfo {
            flags: PAGING_FLAG_VALID,
            root_physical: 0x1000,
            ..PagingInfo::default()
        };
        let active = PagingInfo {
            flags: PAGING_FLAG_VALID,
            root_physical: 0x2000,
            ..PagingInfo::default()
        };
        let target_address = &mut target as *mut PagingInfo as u64;
        let active_address = &active as *const PagingInfo as u64;
        let mut cache_policy = CachePolicyInfo::default();
        let direct_map = DirectMapInstallContext {
            cache_policy_info: &mut cache_policy as *mut CachePolicyInfo as u64,
            target_paging_info: target_address,
            ..DirectMapInstallContext::default()
        };
        let boot_map = BootMapContextView {
            target_paging_info: target_address,
            flags: 1,
            ..BootMapContextView::default()
        };
        let mut space_context = PagingSpaceContext {
            target_paging_info: target_address,
            active_paging_info: active_address,
            table_resolver: 0xC000,
            resolver_cookie: 0xD000,
            flags: PAGING_SPACE_CONTEXT_VALID,
            ..PagingSpaceContext::default()
        };
        let mut build_info = AddressSpaceBuildInfo {
            flags: ADDRESS_SPACE_BUILD_FLAGS_COMPLETE,
            root_physical: target.root_physical,
            ..AddressSpaceBuildInfo::default()
        };
        let mut context = AddressSpaceBuildContext {
            direct_map_context: &direct_map as *const DirectMapInstallContext as u64,
            boot_map_context: &boot_map as *const BootMapContextView as u64,
            build_info: &mut build_info as *mut AddressSpaceBuildInfo as u64,
            flags: ADDRESS_SPACE_BUILD_CONTEXT_VALID,
            paging_space_context: &mut space_context as *mut PagingSpaceContext as u64,
            ..AddressSpaceBuildContext::default()
        };
        let state = AlignedTransitionState(valid_transition_state());
        let context_address = &mut context as *mut AddressSpaceBuildContext as u64;
        let state_address = &state.0 as *const BspTransitionState as u64;
        let mut platform = FakeTransitionRangePlatform::good();
        platform.read_only_exec_address = Some(0xA000);

        assert_eq!(
            unsafe { verify_transition_state_inner(&mut platform, context_address, state_address) },
            0
        );
        assert_eq!(platform.snapshot_calls, 5);
        assert_eq!(platform.walk_calls, 4);
        assert_eq!(platform.wb_calls, 4);
        assert_eq!(platform.last_wb_base, 0x9000);
        assert_eq!(stage(), 60);

        let bad_state = AlignedTransitionState(BspTransitionState {
            reserved: 1,
            ..valid_transition_state()
        });
        assert_eq!(
            unsafe {
                verify_transition_state_inner(
                    &mut platform,
                    context_address,
                    &bad_state.0 as *const BspTransitionState as u64,
                )
            },
            ADDRESS_SPACE_BUILD_ERROR_INPUT
        );

        space_context.active_paging_info = target_address;
        assert_eq!(
            unsafe { verify_transition_state_inner(&mut platform, context_address, state_address) },
            ADDRESS_SPACE_BUILD_ERROR_ACTIVE_ROOT
        );
        space_context.active_paging_info = active_address;

        build_info.flags &= !ADDRESS_SPACE_BUILD_FLAG_LEDGER_OK;
        assert_eq!(
            unsafe { verify_transition_state_inner(&mut platform, context_address, state_address) },
            ADDRESS_SPACE_BUILD_ERROR_INCOMPLETE
        );
        build_info.flags = ADDRESS_SPACE_BUILD_FLAGS_COMPLETE;

        platform.snapshot_status = 1;
        assert_eq!(
            unsafe { verify_transition_state_inner(&mut platform, context_address, state_address) },
            ADDRESS_SPACE_BUILD_ERROR_VERIFY
        );
        platform.snapshot_status = 0;
        platform.wrong_translation = true;
        assert_eq!(
            unsafe { verify_transition_state_inner(&mut platform, context_address, state_address) },
            ADDRESS_SPACE_BUILD_ERROR_VERIFY
        );
    }

    #[test]
    fn fault_path_range_bounds_reject_empty_and_reversed_linker_extents() {
        assert_eq!(fault_path_range_length(0x1000, 0x1010), Some(0x10));
        assert_eq!(fault_path_range_length(0, 0x1000), None);
        assert_eq!(fault_path_range_length(0x1000, 0x1000), None);
        assert_eq!(fault_path_range_length(0x2000, 0x1000), None);
    }

    #[test]
    fn direct_map_rewalk_verifies_range_inventory_budget_wb_and_large_leafs() {
        let _guard = TEST_TRANSITION_RANGE_LOCK.lock().unwrap_or_else(|error| error.into_inner());
        let paging = PagingInfo {
            flags: PAGING_FLAG_VALID,
            root_physical: 0x1000,
            physical_address_bits: 48,
            virtual_address_bits: 48,
            level_count: 4,
            ..PagingInfo::default()
        };
        let mut range = DirectMapRange::default();
        range.flags = FLAG_VALID;
        range.physical_base = PAGE_SIZE;
        let virtual_base = 0xFFFF_8000_0000_0000u64;
        range.virtual_base = virtual_base.wrapping_add(range.physical_base);
        // A deliberately awkward extent exercises the first 4-KiB prefix,
        // one aligned 2-MiB interior leaf, and the final 4-KiB suffix.
        range.page_count = 1027;

        let mut map = DirectMapInfo::default();
        map.flags = FLAG_VALID | FLAG_PLAN_ONLY | FLAG_CACHE_WB_VERIFIED;
        map.range_count = 1;
        map.range_capacity = 1;
        map.ranges_pointer = &mut range as *mut DirectMapRange as u64;
        map.virtual_base = virtual_base;
        map.total_pages = 1027;
        map.total_bytes = 1027 * PAGE_SIZE;

        let mut install = DirectMapInstallInfo::default();
        install.flags = INFO_VALID | INFO_BUILT_INACTIVE;
        install.root_physical = paging.root_physical;
        install.expected_4k_leaves = 515;
        install.committed_4k_leaves = 515;
        install.expected_2m_leaves = 1;
        install.committed_2m_leaves = 1;
        install.committed_bytes = map.total_bytes;

        let mut cache_policy = CachePolicyInfo::default();
        let direct_context = DirectMapInstallContext {
            direct_map_info: &mut map as *mut DirectMapInfo as u64,
            install_info: &mut install as *mut DirectMapInstallInfo as u64,
            target_paging_info: &paging as *const PagingInfo as u64,
            cache_policy_info: &mut cache_policy as *mut CachePolicyInfo as u64,
            ..DirectMapInstallContext::default()
        };
        let space_context = PagingSpaceContext {
            target_paging_info: &paging as *const PagingInfo as u64,
            active_paging_info: 0x2000,
            table_resolver: 0x3000,
            resolver_cookie: 0x4000,
            flags: PAGING_SPACE_CONTEXT_VALID,
            ..PagingSpaceContext::default()
        };
        let mut context = AddressSpaceBuildContext {
            direct_map_context: &direct_context as *const DirectMapInstallContext as u64,
            paging_space_context: &space_context as *const PagingSpaceContext as u64,
            flags: ADDRESS_SPACE_BUILD_CONTEXT_VALID,
            ..AddressSpaceBuildContext::default()
        };
        let context_address = &mut context as *mut AddressSpaceBuildContext as u64;
        let expected_virtual = range.virtual_base;
        let large_leaf_virtual = expected_virtual + 511 * PAGE_SIZE;
        let mut platform = FakeTransitionRangePlatform::good();
        platform.translation_delta = range.physical_base.wrapping_sub(expected_virtual);
        platform.large_page_address = Some(large_leaf_virtual);

        assert_eq!(
            unsafe { verify_direct_mappings_inner(&mut platform, context_address) },
            0
        );
        assert_eq!(platform.walk_calls, 516);
        assert_eq!(platform.wb_calls, 1);

        range.flags = 0;
        assert_eq!(
            unsafe { verify_direct_mappings_inner(&mut platform, context_address) },
            ADDRESS_SPACE_BUILD_ERROR_INPUT
        );
        range.flags = FLAG_VALID;

        range.physical_base = u64::MAX - (PAGE_SIZE - 1);
        range.virtual_base = virtual_base.wrapping_add(range.physical_base);
        range.page_count = 2;
        assert_eq!(
            unsafe { verify_direct_mappings_inner(&mut platform, context_address) },
            ADDRESS_SPACE_BUILD_ERROR_INPUT
        );
        range.physical_base = PAGE_SIZE;
        range.virtual_base = expected_virtual;
        range.page_count = 1027;

        platform.wrong_translation = true;
        assert_eq!(
            unsafe { verify_direct_mappings_inner(&mut platform, context_address) },
            ADDRESS_SPACE_BUILD_ERROR_VERIFY
        );
        platform.wrong_translation = false;

        platform.wb_status = 1;
        assert_eq!(
            unsafe { verify_direct_mappings_inner(&mut platform, context_address) },
            ADDRESS_SPACE_BUILD_ERROR_VERIFY
        );
        platform.wb_status = 0;

        install.expected_2m_leaves = 2;
        assert_eq!(
            unsafe { verify_direct_mappings_inner(&mut platform, context_address) },
            ADDRESS_SPACE_BUILD_ERROR_INCOMPLETE
        );
    }

    #[test]
    fn direct_map_leaf_rewalk_verifies_4k_and_2m_wb_supervisor_leaves() {
        let _guard = TEST_TRANSITION_RANGE_LOCK.lock().unwrap_or_else(|error| error.into_inner());
        let mut platform = FakeTransitionRangePlatform::good();
        let physical = 0x20_0000;
        let virtual_address = 0xFFFF_8000_0000_0000u64 + physical;
        platform.translation_delta = physical.wrapping_sub(virtual_address);
        assert_eq!(
            verify_direct_leaf(
                &mut platform,
                0x1000,
                0x2000,
                0x3000,
                virtual_address,
                physical,
                PAGE_SIZE,
            ),
            0
        );
        assert_eq!(platform.walk_calls, 1);

        platform.result.page_size = 2 * 1024 * 1024;
        platform.result.leaf_entry |= 1 << 7;
        let large_virtual = 0xFFFF_8000_0000_0000u64 + (2 * 1024 * 1024);
        platform.translation_delta = (2u64 * 1024 * 1024).wrapping_sub(large_virtual);
        assert_eq!(
            verify_direct_leaf(
                &mut platform,
                0x1000,
                0x2000,
                0x3000,
                large_virtual,
                2 * 1024 * 1024,
                2 * 1024 * 1024,
            ),
            0
        );

        platform.result.page_size = PAGE_SIZE;
        platform.result.leaf_entry &= !(1 << 7);
        platform.result.effective_flags |= PAGING_RESULT_USER;
        assert_eq!(
            verify_direct_leaf(
                &mut platform,
                0x1000,
                0x2000,
                0x3000,
                virtual_address,
                physical,
                PAGE_SIZE,
            ),
            ADDRESS_SPACE_BUILD_ERROR_VERIFY
        );
        platform.result.effective_flags &= !PAGING_RESULT_USER;
        platform.result.leaf_entry |= 1 << 3;
        assert_eq!(
            verify_direct_leaf(
                &mut platform,
                0x1000,
                0x2000,
                0x3000,
                virtual_address,
                physical,
                PAGE_SIZE,
            ),
            ADDRESS_SPACE_BUILD_ERROR_VERIFY
        );
    }

    #[test]
    fn boot_mapping_rewalk_checks_identity_permissions_cache_bits_and_bounds() {
        let _guard = TEST_TRANSITION_RANGE_LOCK.lock().unwrap_or_else(|error| error.into_inner());
        let paging = PagingInfo {
            flags: PAGING_FLAG_VALID,
            root_physical: 0x1000,
            physical_address_bits: 48,
            virtual_address_bits: 48,
            level_count: 4,
            ..PagingInfo::default()
        };
        let mut ranges = [
            BootMapRangeView {
                base: 0x4000,
                length: PAGE_SIZE,
                map_flags: 0,
                owner_id: 1,
            },
            BootMapRangeView {
                base: 0x5000,
                length: PAGE_SIZE,
                map_flags: PAGING_MAP_FLAG_WRITE | PAGING_MAP_FLAG_NX,
                owner_id: 2,
            },
        ];
        let mut plan = BootMapPlanView {
            flags: BOOT_MAP_FLAG_VALID,
            range_count: ranges.len() as u32,
            range_capacity: ranges.len() as u32,
            ranges_pointer: ranges.as_mut_ptr() as u64,
            ..BootMapPlanView::default()
        };
        let mut boot_map = BootMapContextView {
            target_paging_info: &paging as *const PagingInfo as u64,
            plan_info: &mut plan as *mut BootMapPlanView as u64,
            ranges_pointer: ranges.as_mut_ptr() as u64,
            ranges_capacity: ranges.len() as u32,
            flags: 1,
            ..BootMapContextView::default()
        };
        let space_context = PagingSpaceContext {
            target_paging_info: &paging as *const PagingInfo as u64,
            active_paging_info: 0x2000,
            table_resolver: 0x3000,
            resolver_cookie: 0x4000,
            flags: PAGING_SPACE_CONTEXT_VALID,
            ..PagingSpaceContext::default()
        };
        let mut build_context = AddressSpaceBuildContext {
            boot_map_context: &mut boot_map as *mut BootMapContextView as u64,
            flags: ADDRESS_SPACE_BUILD_CONTEXT_VALID,
            paging_space_context: &space_context as *const PagingSpaceContext as u64,
            ..AddressSpaceBuildContext::default()
        };
        let context_address = &mut build_context as *mut AddressSpaceBuildContext as u64;
        let mut platform = FakeTransitionRangePlatform::good();
        platform.read_only_exec_address = Some(0x4000);

        assert_eq!(
            unsafe { verify_boot_mappings_inner(&mut platform, context_address) },
            0
        );
        assert_eq!(platform.walk_calls, 2);

        platform.walk_calls = 0;
        ranges[0].map_flags = PAGING_MAP_FLAG_USER;
        assert_eq!(
            unsafe { verify_boot_mappings_inner(&mut platform, context_address) },
            ADDRESS_SPACE_BUILD_ERROR_INPUT
        );
        assert_eq!(platform.walk_calls, 0);
        ranges[0].map_flags = 0;

        plan.ranges_pointer = 0x9000;
        assert_eq!(
            unsafe { verify_boot_mappings_inner(&mut platform, context_address) },
            ADDRESS_SPACE_BUILD_ERROR_INPUT
        );
        plan.ranges_pointer = ranges.as_mut_ptr() as u64;

        platform.walk_status = 1;
        assert_eq!(
            unsafe { verify_boot_mappings_inner(&mut platform, context_address) },
            ADDRESS_SPACE_BUILD_ERROR_VERIFY
        );
        platform.walk_status = 0;

        platform.wrong_translation = true;
        assert_eq!(
            unsafe { verify_boot_mappings_inner(&mut platform, context_address) },
            ADDRESS_SPACE_BUILD_ERROR_VERIFY
        );
        platform.wrong_translation = false;

        platform.result.page_size = LARGE_PAGE_SIZE_2M;
        assert_eq!(
            unsafe { verify_boot_mappings_inner(&mut platform, context_address) },
            ADDRESS_SPACE_BUILD_ERROR_VERIFY
        );
    }

    #[test]
    fn range_verifier_rounds_outward_and_checks_each_wb_page() {
        let _guard = TEST_TRANSITION_RANGE_LOCK.lock().unwrap_or_else(|error| error.into_inner());
        let mut platform = FakeTransitionRangePlatform::good();
        assert_eq!(
            verify_range(
                &mut platform,
                request(
                    0x4001,
                    0x1FFF,
                    ADDRESS_SPACE_TRANSITION_MAP_WRITE | ADDRESS_SPACE_TRANSITION_MAP_NX,
                ),
            ),
            0
        );
        assert_eq!(platform.snapshot_calls, 1);
        assert_eq!(platform.walk_calls, 2);
        assert_eq!(platform.wb_calls, 2);
        assert_eq!(platform.last_wb_base, 0x5000);
        assert_eq!(stage(), 88);
    }

    #[test]
    fn range_verifier_accepts_read_only_executable_and_approved_large_leaves() {
        let _guard = TEST_TRANSITION_RANGE_LOCK.lock().unwrap_or_else(|error| error.into_inner());
        let mut platform = FakeTransitionRangePlatform::good();
        platform.result.effective_flags = PAGING_RESULT_PRESENT;
        platform.result.leaf_entry = 1;
        assert_eq!(
            verify_range(
                &mut platform,
                request(
                    0x8000,
                    PAGE_SIZE,
                    ADDRESS_SPACE_TRANSITION_MAP_READ_ONLY | ADDRESS_SPACE_TRANSITION_MAP_EXEC,
                ),
            ),
            0
        );

        platform.result.page_size = LARGE_PAGE_SIZE_2M;
        platform.result.leaf_entry = 1 | (1 << 7);
        assert_eq!(
            verify_range(
                &mut platform,
                request(0xA00000, PAGE_SIZE, ADDRESS_SPACE_TRANSITION_MAP_ALLOW_LARGE),
            ),
            0
        );

        platform.result.page_size = LARGE_PAGE_SIZE_1G;
        assert_eq!(
            verify_range(
                &mut platform,
                request(0x40000000, PAGE_SIZE, ADDRESS_SPACE_TRANSITION_MAP_ALLOW_LARGE),
            ),
            0
        );
    }

    #[test]
    fn range_verifier_rejects_bad_context_and_conflicting_permission_requests() {
        let _guard = TEST_TRANSITION_RANGE_LOCK.lock().unwrap_or_else(|error| error.into_inner());
        let mut platform = FakeTransitionRangePlatform::good();
        platform.interrupts_enabled = true;
        assert_eq!(
            verify_range(&mut platform, request(0x1000, PAGE_SIZE, 0)),
            ADDRESS_SPACE_BUILD_ERROR_INPUT
        );
        platform.interrupts_enabled = false;

        let mut bad = request(0x1000, PAGE_SIZE, 0);
        bad.paging_info = 0;
        assert_eq!(verify_range(&mut platform, bad), ADDRESS_SPACE_BUILD_ERROR_INPUT);
        bad = request(0x1000, PAGE_SIZE, 0);
        bad.paging_info |= 1;
        assert_eq!(verify_range(&mut platform, bad), ADDRESS_SPACE_BUILD_ERROR_INPUT);
        bad = request(0x1000, PAGE_SIZE, 0);
        bad.table_resolver = 0;
        assert_eq!(verify_range(&mut platform, bad), ADDRESS_SPACE_BUILD_ERROR_INPUT);
        bad = request(0x1000, 0, 0);
        assert_eq!(verify_range(&mut platform, bad), ADDRESS_SPACE_BUILD_ERROR_INPUT);
        bad = request(0x1000, PAGE_SIZE, 1 << 8);
        assert_eq!(verify_range(&mut platform, bad), ADDRESS_SPACE_BUILD_ERROR_INPUT);
        bad = request(
            0x1000,
            PAGE_SIZE,
            ADDRESS_SPACE_TRANSITION_MAP_WRITE | ADDRESS_SPACE_TRANSITION_MAP_READ_ONLY,
        );
        assert_eq!(verify_range(&mut platform, bad), ADDRESS_SPACE_BUILD_ERROR_INPUT);
        bad = request(
            0x1000,
            PAGE_SIZE,
            ADDRESS_SPACE_TRANSITION_MAP_NX | ADDRESS_SPACE_TRANSITION_MAP_EXEC,
        );
        assert_eq!(verify_range(&mut platform, bad), ADDRESS_SPACE_BUILD_ERROR_INPUT);
        bad = request(0x1000, PAGE_SIZE, 0);
        bad.cache_policy = 0;
        assert_eq!(verify_range(&mut platform, bad), ADDRESS_SPACE_BUILD_ERROR_INPUT);
        bad.cache_policy = 0x3001;
        assert_eq!(verify_range(&mut platform, bad), ADDRESS_SPACE_BUILD_ERROR_INPUT);
    }

    #[test]
    fn range_verifier_rejects_overflow_walker_translation_permission_and_cache_failures() {
        let _guard = TEST_TRANSITION_RANGE_LOCK.lock().unwrap_or_else(|error| error.into_inner());
        let mut platform = FakeTransitionRangePlatform::good();
        assert_eq!(
            verify_range(&mut platform, request(u64::MAX - 0x7FF, PAGE_SIZE, 0)),
            ADDRESS_SPACE_BUILD_ERROR_VERIFY
        );

        platform.snapshot_status = 1;
        assert_eq!(
            verify_range(&mut platform, request(0x1000, PAGE_SIZE, 0)),
            ADDRESS_SPACE_BUILD_ERROR_VERIFY
        );
        assert_eq!(platform.walk_calls, 0);
        platform.snapshot_status = 0;

        platform.walk_status = 1;
        assert_eq!(
            verify_range(&mut platform, request(0x1000, PAGE_SIZE, 0)),
            ADDRESS_SPACE_BUILD_ERROR_VERIFY
        );
        platform.walk_status = 0;

        platform.wrong_translation = true;
        assert_eq!(
            verify_range(&mut platform, request(0x1000, PAGE_SIZE, 0)),
            ADDRESS_SPACE_BUILD_ERROR_VERIFY
        );
        platform.wrong_translation = false;

        platform.result.effective_flags |= PAGING_RESULT_USER;
        assert_eq!(
            verify_range(&mut platform, request(0x1000, PAGE_SIZE, 0)),
            ADDRESS_SPACE_BUILD_ERROR_VERIFY
        );
        platform.result.effective_flags &= !PAGING_RESULT_USER;

        platform.result.effective_flags = PAGING_RESULT_PRESENT;
        assert_eq!(
            verify_range(
                &mut platform,
                request(0x1000, PAGE_SIZE, ADDRESS_SPACE_TRANSITION_MAP_WRITE),
            ),
            ADDRESS_SPACE_BUILD_ERROR_VERIFY
        );
        platform.result.effective_flags =
            PAGING_RESULT_PRESENT | PAGING_RESULT_WRITABLE | PAGING_RESULT_NO_EXECUTE;

        platform.result.page_size = LARGE_PAGE_SIZE_2M;
        assert_eq!(
            verify_range(&mut platform, request(0x200000, PAGE_SIZE, 0)),
            ADDRESS_SPACE_BUILD_ERROR_VERIFY
        );
        platform.result.page_size = PAGE_SIZE;
        platform.result.leaf_entry |= 1 << 7;
        assert_eq!(
            verify_range(&mut platform, request(0x1000, PAGE_SIZE, 0)),
            ADDRESS_SPACE_BUILD_ERROR_VERIFY
        );
        platform.result.leaf_entry &= !(1 << 7);

        platform.wb_status = 1;
        assert_eq!(
            verify_range(&mut platform, request(0x1000, PAGE_SIZE, 0)),
            ADDRESS_SPACE_BUILD_ERROR_VERIFY
        );
        assert_eq!(platform.wb_calls > 0, true);
    }
}
