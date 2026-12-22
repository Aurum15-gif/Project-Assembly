//! Boot-processor driver that fills and seals the new page tables.

use super::*;
use crate::address_space::MappingOwnerContext;
use crate::address_space_build::{
    address_space_build_inactive, address_space_build_prepare_activation, address_space_build_seal,
    AddressSpaceBuildContext, AddressSpaceBuildInfo,
};
use crate::boot_map::{
    boot_map_plan_failure_stage, boot_map_plan_paging_detail, boot_map_target_validate, BootMapContext,
    BootMapInstallInfo, BootMapPlanInfo, BootMapRange,
};
use crate::cpu::apic::ApicInfo;
use crate::cpu::processors_memory::kernel_processors_memory_map;
use crate::pci_info::PciXhciInfo;
use crate::mm::allocator_mapping::{AliasContext, PageAccessInfo, PageAllocatorTableCookie};
use crate::mm::device_map::kernel_device_registers_map;
use crate::mm::direct_map_estimate::OWNER_RAM;
use crate::mm::direct_map_install::{InstallContext, PageAllocatorInfo, TableAllocContext};
use crate::mm::records::{PagingCommitContext, PagingEditContext, PagingInfo, PagingRootSetInfo};
use crate::serial::hardware::{arch_serial_write, arch_serial_write_hex64, kernel_halt};
use core::arch::asm;
use core::ffi::CStr;
use core::ptr::{addr_of, addr_of_mut};

const CONTEXT_VALID: u32 = 1;
/// `PAGE_OWNER_PAGE_TABLE`.
const OWNER_PAGE_TABLE: u32 = 2;
/// `PAGE_ALLOCATOR_MAPPING_MAX_TABLES`.
const MAX_TABLES: u32 = 256;
/// `BOOT_MAP_MAX_RANGES`.
const MAX_BOOT_RANGES: u32 = 520;
/// `ADDRESS_SPACE_BUILD_*`.
const BUILD_FAILED: u32 = 1 << 4;
const BUILD_SEALED: u32 = 1 << 5;
const ERROR_ACTIVATION: u32 = 10;
const ERROR_ACCESS_REGISTRY: u32 = 22;
/// `PAGE_ACCESS_ERROR_LEDGER`.
const ACCESS_ERROR_LEDGER: u32 = 7;
/// The build stage before the build has started.
const STAGE_BEFORE_BUILD: u32 = 0x100;

extern "sysv64" {
    static paging_info_record: u8;
    static paging_uefi_resolver_context: u8;
    static paging_global_mutation_lock: u8;
    static cache_policy_info_record: u8;
    static mmio_registry_info_record: u8;
    static page_allocator_info_record: u8;
    static page_access_info_record: u8;
    static apic_info_record: u8;
    static nvme_info_record: u64;
    static nvme_claim_status: u32;
    static xhci_info_record: PciXhciInfo;
    static xhci_claim_status: u32;
    static paging_root_set_info_record: u8;
    static inactive_root_smoke_target_info: u8;
    static inactive_root_smoke_descriptor: u8;
    static inactive_root_smoke_space_info: u8;
    static inactive_root_smoke_space_context: u8;
    static direct_map_info_record: u8;
    static direct_map_table_pages: u8;
    static direct_map_table_cookie: u8;
    static direct_map_alias_context: u8;
    static direct_map_edit_context: u8;
    static direct_map_commit_context: u8;
    static direct_map_table_alloc_context: u8;
    static direct_map_install_context: u8;
    static direct_map_install_plan_scratch: u8;
    static direct_map_install_info: u8;
    static direct_map_install_lock: u8;
    static boot_map_edit_context: u8;
    static boot_map_commit_context: u8;
    static boot_map_context_record: u8;
    static boot_map_install_info_record: u8;
    static boot_map_install_lock: u8;
    static boot_map_plan_info_record: u8;
    static boot_map_ranges: u8;
    static address_space_mapping_owner_context_record: u8;
    static address_space_build_context_record: u8;
    static address_space_build_info_record: u8;
    static address_space_activation_report_record: u8;
    static address_space_activation_stage_record: u32;
    static mut address_space_build_stage: u32;
    static address_space_build_ledger_range: u32;
    static address_space_build_ledger_error: u32;
    static address_space_build_owner_detail: u32;
    static address_space_build_owner_pa: u64;
    static address_space_build_owner_owner: u32;
    static address_space_build_owner_flags: u32;
    static address_space_build_owner_probe_status: u32;
    static address_space_build_owner_call_count: u32;
    static address_space_build_owner_callback_result: u32;
    static address_space_ledger_validator_seen: u64;
    static address_space_ledger_cookie_seen: u64;
    static address_space_ledger_pa_seen: u64;
    static address_space_ledger_owner_seen: u32;
    static address_space_ledger_flags_seen: u32;
    static address_space_ledger_return_seen: u32;
    fn paging_resolve_uefi_identity(page: u64, context: u64) -> u64;
    fn direct_map_install_target_validate(physical: u64, owner: u32, map_flags: u32, info: u64) -> u64;
    fn page_allocator_validate_table_owner_claim(physical: u64, owner: u32, info: u64) -> u32;
    fn page_allocator_mapping_resolve_writable_alias(physical: u64, context: u64) -> u64;
    fn page_allocator_mapping_table_allocate();
    fn page_allocator_mapping_table_release(page: u64, owner: u32, cookie: u64) -> u32;
    fn paging_root_set_prepare_kernel_activation(set: u64, root: u64, generation: u64) -> u32;
}

/// The address of a kernel symbol, without a load from the GOT.
macro_rules! address {
    ($symbol:path) => {{
        let value: u64;
        // SAFETY: LEA only computes a resident symbol's address.
        unsafe {
            asm!("lea {}, [rip + {}]", out(reg) value, sym $symbol,
                options(nomem, nostack, preserves_flags));
        }
        value
    }};
}

macro_rules! word {
    ($symbol:path, $kind:ty) => {{
        let word = address!($symbol) as *const $kind;
        // SAFETY: the symbol names a resident word of this width.
        unsafe { word.read_volatile() }
    }};
}

/// Change one kernel diagnostic word.
macro_rules! publish {
    ($symbol:path, $value:expr) => {{
        let (word, value): (_, u32) = (address!($symbol) as *mut u32, $value);
        // SAFETY: the symbol names a resident word that nothing borrows.
        unsafe { word.write_volatile(value) }
    }};
}

fn print(text: &'static CStr) {
    // SAFETY: the serial port is ready, and the text ends in a zero.
    unsafe { arch_serial_write(text.as_ptr().cast()) };
}

fn print_hex(value: u64) {
    // SAFETY: the serial port is ready.
    unsafe { arch_serial_write_hex64(value) };
}

/// Copy a kernel record of type `T`.
fn copy<T: Copy>(address: u64) -> T {
    // SAFETY: every caller names a resident record of this type, and only
    // this processor runs.
    unsafe { (address as *const T).read() }
}

/// Replace a kernel record of type `T`.
fn store<T>(address: u64, value: T) {
    // SAFETY: every caller names a resident record of this type that nothing
    // borrows, and only this processor runs.
    unsafe { (address as *mut T).write(value) }
}

/// Describe how to change the new page tables, for the installer that uses
/// `edit`.
fn commit_context(edit: u64) -> PagingCommitContext {
    PagingCommitContext {
        edit_context: edit,
        active_paging_info: address!(paging_info_record),
        table_owner_validator: address!(page_allocator_validate_table_owner_claim),
        table_owner_cookie: address!(page_allocator_info_record),
        writable_alias_resolver: address!(page_allocator_mapping_resolve_writable_alias),
        writable_cookie: address!(direct_map_alias_context),
        serialization_lock: address!(paging_global_mutation_lock),
        flags: CONTEXT_VALID,
        table_owner_id: OWNER_PAGE_TABLE,
        reserved: 0,
        mmio_registry: address!(mmio_registry_info_record),
        mmio_handle: 0,
        cache_policy: address!(cache_policy_info_record),
        reserved2: 0,
    }
}

/// Prepare the records for mapping all usable memory.
fn prepare_direct_map() {
    store(address!(direct_map_table_cookie), PageAllocatorTableCookie {
        allocator_info: address!(page_allocator_info_record),
        table_pages_pointer: address!(direct_map_table_pages),
        table_capacity: MAX_TABLES,
        table_count: 0,
        flags: CONTEXT_VALID,
        reserved: 0,
    });
    store(address!(direct_map_alias_context), AliasContext {
        active_paging_info: address!(paging_info_record),
        resolver_cookie: address!(paging_uefi_resolver_context),
        cache_policy_info: address!(cache_policy_info_record),
        flags: CONTEXT_VALID,
        reserved: 0,
    });
    store(address!(direct_map_edit_context), PagingEditContext {
        paging_info: address!(inactive_root_smoke_target_info),
        table_resolver: address!(paging_resolve_uefi_identity),
        resolver_cookie: address!(paging_uefi_resolver_context),
        target_validator: address!(direct_map_install_target_validate),
        target_cookie: address!(direct_map_info_record),
        target_owner_id: OWNER_RAM,
        flags: CONTEXT_VALID,
        reserved: 0,
    });
    store(address!(direct_map_commit_context), commit_context(address!(direct_map_edit_context)));
    store(address!(direct_map_table_alloc_context), TableAllocContext {
        allocate_page: address!(page_allocator_mapping_table_allocate),
        allocate_cookie: address!(direct_map_table_cookie),
        release_page: address!(page_allocator_mapping_table_release),
        release_cookie: address!(direct_map_table_cookie),
        flags: CONTEXT_VALID,
        reserved: 0,
    });
    store(address!(direct_map_install_context), InstallContext {
        direct_map_info: address!(direct_map_info_record),
        cache_policy_info: address!(cache_policy_info_record),
        target_paging_info: address!(inactive_root_smoke_target_info),
        edit_context: address!(direct_map_edit_context),
        commit_context: address!(direct_map_commit_context),
        table_alloc_context: address!(direct_map_table_alloc_context),
        page_allocator_info: address!(page_allocator_info_record),
        plan_scratch: address!(direct_map_install_plan_scratch),
        install_info: address!(direct_map_install_info),
        install_lock: address!(direct_map_install_lock),
        flags: CONTEXT_VALID,
        reserved: 0,
    });
}

/// Prepare the records for mapping what must stay reachable after the switch.
fn prepare_boot_map() {
    store(address!(boot_map_edit_context), PagingEditContext {
        paging_info: address!(inactive_root_smoke_target_info),
        table_resolver: address!(paging_resolve_uefi_identity),
        resolver_cookie: address!(paging_uefi_resolver_context),
        target_validator: address!(boot_map_target_validate),
        // The installer fills in each range and its owner.
        target_cookie: 0,
        target_owner_id: 0,
        flags: CONTEXT_VALID,
        reserved: 0,
    });
    store(address!(boot_map_commit_context), commit_context(address!(boot_map_edit_context)));
    // The planner filled in the rest.
    let context: BootMapContext = copy(address!(boot_map_context_record));
    store(address!(boot_map_context_record), BootMapContext {
        direct_map_install_info: address!(direct_map_install_info),
        target_paging_info: address!(inactive_root_smoke_target_info),
        edit_context: address!(boot_map_edit_context),
        commit_context: address!(boot_map_commit_context),
        table_alloc_context: address!(direct_map_table_alloc_context),
        page_allocator_info: address!(page_allocator_info_record),
        install_info: address!(boot_map_install_info_record),
        install_lock: address!(boot_map_install_lock),
        flags: CONTEXT_VALID,
        reserved: 0,
        ..context
    });
}

/// Prepare the records for the whole build, including who may own a mapping.
fn prepare_build() {
    let apic = address!(apic_info_record) as *const ApicInfo;
    let claimed = word!(nvme_claim_status, u32) == 1;
    let xhci = if word!(xhci_claim_status, u32) == 1 {
        // SAFETY: the record is resident and complete.
        unsafe { (address!(xhci_info_record) as *const PciXhciInfo).read() }
    } else {
        PciXhciInfo::default()
    };
    store(address!(address_space_mapping_owner_context_record), MappingOwnerContext {
        allocator_info: address!(page_allocator_info_record),
        boot_map_context: address!(boot_map_context_record),
        // SAFETY: the record is resident and complete.
        lapic_physical_base: unsafe { addr_of!((*apic).base).read() },
        flags: CONTEXT_VALID,
        reserved: 0,
        nvme_physical_base: if claimed { word!(nvme_info_record, u64) } else { 0 },
        xhci_physical_base: xhci.base,
        xhci_bytes: xhci.bytes,
    });
    store(address!(address_space_build_context_record), AddressSpaceBuildContext {
        direct_map_context: address!(direct_map_install_context),
        boot_map_context: address!(boot_map_context_record),
        build_info: address!(address_space_build_info_record),
        flags: CONTEXT_VALID,
        reserved: 0,
        paging_space_info: address!(inactive_root_smoke_space_info),
        paging_space_context: address!(inactive_root_smoke_space_context),
        activation_report: address!(address_space_activation_report_record),
        root_set: address!(paging_root_set_info_record),
        root_descriptor: address!(inactive_root_smoke_descriptor),
        mapping_owner_context: address!(address_space_mapping_owner_context_record),
    });
}

/// Record a failed build: `error`, if given, and the flag.
fn mark_failed(error: Option<u32>) {
    let info = address!(address_space_build_info_record) as *mut AddressSpaceBuildInfo;
    // SAFETY: the record is resident, and nothing borrows it.
    unsafe {
        if let Some(error) = error {
            addr_of_mut!((*info).last_error).write(error);
        }
        let flags = addr_of_mut!((*info).flags);
        flags.write(flags.read() | BUILD_FAILED);
    }
}

/// Map everything into the new page tables, then seal them. On failure,
/// return the status of the build itself.
///
/// # Safety
/// As for [`kernel_new_root_build`].
unsafe fn build() -> Result<(), u32> {
    let context = address!(address_space_build_context_record);
    publish!(address_space_build_stage, STAGE_BEFORE_BUILD);
    // SAFETY: the context and every record in it are resident and prepared.
    let status = unsafe { address_space_build_inactive(context) };
    // SAFETY: the build is over, successful or not.
    match unsafe { kernel_device_registers_map(status) } {
        0 => {}
        1 => return Err(status),
        _ => {
            // A partly updated registry must not be used.
            let access = address!(page_access_info_record) as *mut PageAccessInfo;
            // SAFETY: the record is resident, and nothing borrows it.
            unsafe {
                addr_of_mut!((*access).flags).write(0);
                addr_of_mut!((*access).last_error).write(ACCESS_ERROR_LEDGER);
            }
            mark_failed(Some(ERROR_ACCESS_REGISTRY));
            return Err(status);
        }
    }
    // SAFETY: the device registers are mapped, and the tables are not sealed.
    let sealed = unsafe {
        kernel_processors_memory_map();
        address_space_build_seal(context)
    };
    let info: AddressSpaceBuildInfo = copy(address!(address_space_build_info_record));
    if sealed != 0 || info.flags & BUILD_SEALED == 0 {
        mark_failed(None);
        return Err(status);
    }
    Ok(())
}

/// Report everything known about a failed build.
fn report_build_failure(status: u32) {
    let build: AddressSpaceBuildInfo = copy(address!(address_space_build_info_record));
    let target: PagingInfo = copy(address!(inactive_root_smoke_target_info));
    let plan: BootMapPlanInfo = copy(address!(boot_map_plan_info_record));
    let install: BootMapInstallInfo = copy(address!(boot_map_install_info_record));
    let context: BootMapContext = copy(address!(boot_map_context_record));
    let space: PagingSpaceInfo = copy(address!(inactive_root_smoke_space_info));
    let ranges = address!(boot_map_ranges);
    let range = if install.current_range < MAX_BOOT_RANGES {
        // SAFETY: the index is within the resident array.
        unsafe { (ranges as *const BootMapRange).add(install.current_range as usize).read() }
    } else {
        BootMapRange::default()
    };
    print(c"Project Assembly: inactive address-space build, ledger, access-registry, or seal failed; build status, build error, boot error, plan stage, plan error, install error, inner paging error, range, failed PA, committed, expected, range base, range length, owner, map flags, context install-info ptr, install-info address, context plan ptr, plan-info address, context ranges ptr, ranges address, plan range count, plan total pages, install flags, install root, build stage, ledger range/error, space error/count, owner validator detail/PA/owner/flags (hex): ");
    for value in [
        status.into(),
        build.last_error.into(),
        build.boot_error.into(),
        word!(boot_map_plan_failure_stage, u32).into(),
        word!(boot_map_plan_paging_detail, u32).into(),
        target.flags.into(),
        target.level_count.into(),
        target.virtual_address_bits.into(),
        target.physical_address_bits.into(),
        plan.last_error.into(),
        install.last_error.into(),
        install.plan_error.into(),
        install.current_range.into(),
        install.failed_physical,
        install.committed_pages,
        install.expected_pages,
        range.base,
        range.length,
        range.owner_id.into(),
        range.map_flags.into(),
        context.install_info,
        address!(boot_map_install_info_record),
        context.plan_info,
        address!(boot_map_plan_info_record),
        context.ranges_pointer,
        ranges,
        plan.range_count.into(),
        plan.total_pages,
        install.flags.into(),
        install.root_physical,
        word!(address_space_build_stage, u32).into(),
        word!(address_space_build_ledger_range, u32).into(),
        word!(address_space_build_ledger_error, u32).into(),
        space.last_error.into(),
        space.mapping_count.into(),
        word!(address_space_build_owner_detail, u32).into(),
        word!(address_space_build_owner_pa, u64),
        word!(address_space_build_owner_owner, u32).into(),
        word!(address_space_build_owner_flags, u32).into(),
        word!(address_space_build_owner_probe_status, u32).into(),
        word!(address_space_build_owner_call_count, u32).into(),
        word!(address_space_build_owner_callback_result, u32).into(),
        word!(address_space_ledger_validator_seen, u64),
        word!(address_space_ledger_cookie_seen, u64),
        word!(address_space_ledger_pa_seen, u64),
        word!(address_space_ledger_owner_seen, u32).into(),
        word!(address_space_ledger_flags_seen, u32).into(),
        word!(address_space_ledger_return_seen, u32).into(),
    ] {
        print_hex(value);
    }
}

/// Check that the sealed page tables may be used, or halt.
fn check_ready() {
    let report_address = address!(address_space_activation_report_record);
    let context = address!(address_space_build_context_record);
    // SAFETY: the context and every record in it are resident, and the build
    // is sealed.
    let prepared = unsafe { address_space_build_prepare_activation(context) } == 0;
    let mut report: ActivationReportView = copy(report_address);
    let target: PagingInfo = copy(address!(inactive_root_smoke_target_info));
    let space: PagingSpaceInfo = copy(address!(inactive_root_smoke_space_info));
    let allocator: PageAllocatorInfo = copy(address!(page_allocator_info_record));
    if prepared && is_ready(&report, target.root_physical, &space, allocator.generation) {
        print(c"Project Assembly: software activation-readiness preconditions passed; paging-space metadata sealed; PCID 0 flush required; candidate root remains inactive\r\n");
        return;
    }
    if prepared {
        report.last_error = ERROR_ACTIVATION;
    }
    print(c"Project Assembly: software activation-readiness gate failed; error, report flags, root, space generation, allocator generation, required CR3 flush, PCID, stage (hex): ");
    for value in [
        report.last_error.into(),
        report.flags.into(),
        report.root_physical,
        report.space_generation,
        report.allocator_generation,
        report.required_cr3_flush.into(),
        report.pcid.into(),
        word!(address_space_activation_stage_record, u32).into(),
    ] {
        print_hex(value);
    }
    // SAFETY: stops this processor for good.
    unsafe { kernel_halt() }
}

/// Check that the list of page tables allows the switch, or halt.
fn check_root_list() {
    let set = address!(paging_root_set_info_record);
    let target: PagingInfo = copy(address!(inactive_root_smoke_target_info));
    let list: PagingRootSetInfo = copy(set);
    // SAFETY: the list is resident and complete. This check changes nothing.
    let status = unsafe { paging_root_set_prepare_kernel_activation(set, target.root_physical, list.generation) };
    if status == 0 {
        print(c"Project Assembly: kernel-active root inventory handoff preflight passed; firmware root remains active\r\n");
        return;
    }
    print(c"Project Assembly: kernel-active root inventory handoff preflight failed; status and root-set generation (hex): ");
    print_hex(status.into());
    print_hex(copy::<PagingRootSetInfo>(set).generation);
    // SAFETY: stops this processor for good.
    unsafe { kernel_halt() }
}

/// Fill the new page tables, seal them, and check that they are ready. A
/// failed build is reported, and the tables stay unsealed. Halts if sealed
/// tables fail a check.
///
/// # Safety
/// Only the boot processor runs, with interrupts off, once per boot, after
/// the new page tables were created and every plan is complete.
#[no_mangle]
pub unsafe extern "sysv64" fn kernel_new_root_build() {
    prepare_direct_map();
    prepare_boot_map();
    prepare_build();
    // SAFETY: forwarded caller contract; every record is prepared.
    if let Err(status) = unsafe { build() } {
        report_build_failure(status);
        return;
    }
    print(c"Project Assembly: allocator-RAM direct map and boot-continuity mappings installed, ledger-registered, and sealed in private inactive root; page-access registry verified; root not activated\r\n");
    check_ready();
    check_root_list();
}
