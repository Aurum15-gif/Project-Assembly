//! Fixed storage for the machine itself: its processors, its memory and its
//! devices, and what start-up works with.

use super::Record;
use crate::acpi_info::AcpiInfo;
use crate::address_space::MappingOwnerContext;
use crate::cpu::ap_records;
use crate::cpu::apic::ApicInfo;
use crate::cpu::processors_launch::LocalCacheContext;
use crate::cpu_info::CpuInfo;
use crate::madt_info::MadtInfo;
use crate::memory_info::{MemoryMapInfo, MemoryRange, MemoryReservation};
use crate::mm::{
    alias_guard, allocator_init, allocator_mapping, direct_map_build, direct_map_install, direct_map_resolver, mmio_registry, records,
    smp_membership, uefi_resolver,
};
use crate::pci_info::{PciGraphics, PciInfo, PciNvmeInfo, PciRegisters};
use crate::{address_space_build, boot_map, cache_policy};
use core::mem::MaybeUninit;

const MEMORY_RANGES: usize = 512;
const RESERVATIONS: usize = 5;
const USABLE_RANGES: usize = 1024;
const DIRECT_MAP_RANGES: usize = 1024;
const VARIABLE_MTRRS: usize = 32;
const ROOTS: usize = 64;
const PROCESSORS: usize = 64;
const DEVICE_CLAIMS: usize = 64;
const FREE_RANGES: usize = 1024;
const OWNERS: usize = 256;
const ACCESS_MAPPINGS: usize = 256;
const SPACE_MAPPINGS: usize = 256;
const TABLE_PAGES: usize = 256;
/// Every memory range, plus the kernel's own few.
const BOOT_RANGES: usize = MEMORY_RANGES + 8;
/// `PAGING_SMP_INFO`, which its users read as separate words.
const SMP_INFO_WORDS: usize = 30;

/// One record per processor, each on its own cache lines.
#[repr(C, align(128))]
pub struct ProcessorRows(MaybeUninit<[smp_membership::Cpu; PROCESSORS]>);

// The processor, the firmware's page tables, and the devices.
pub static mut paging_info_record: Record<records::PagingInfo> = Record::ZERO;
pub static mut paging_uefi_resolver_context: Record<uefi_resolver::ResolverContext> = Record::ZERO;
pub static mut cpu_info_record: Record<CpuInfo> = Record::ZERO;
pub static mut acpi_info_record: Record<AcpiInfo> = Record::ZERO;
pub static mut pci_info_record: Record<PciInfo> = Record::ZERO;
pub static mut nvme_info_record: Record<PciNvmeInfo> = Record::ZERO;
pub static mut nvme_mmio_handle: Record<mmio_registry::Handle> = Record::ZERO;
pub static mut nvme_claim_status: u32 = 0;
pub static mut nvme_mapping_status: u32 = 0;
pub static mut xhci_info_record: Record<PciRegisters> = Record::ZERO;
pub static mut xhci_mmio_handle: Record<mmio_registry::Handle> = Record::ZERO;
pub static mut xhci_claim_status: u32 = 0;
pub static mut xhci_mapping_status: u32 = 0;
pub static mut graphics_info_record: Record<PciGraphics> = Record::ZERO;
pub static mut graphics_mmio_handle: Record<mmio_registry::Handle> = Record::ZERO;
pub static mut graphics_claim_status: u32 = 0;
pub static mut graphics_mapping_status: u32 = 0;

// Interrupt controllers.
pub static mut madt_info_record: Record<MadtInfo> = Record::ZERO;
pub static mut apic_info_record: Record<ApicInfo> = Record::ZERO;
pub static mut apic_init_target_id: u32 = 0;
pub static mut paging_smp_ipi_last_error: u32 = 0;
pub static mut paging_smp_ipi_smoke_count: u64 = 0;
pub static mut paging_smp_ipi_smoke_armed: u8 = 0;
pub static mut apic_probe_status: u32 = 0;
pub static mut lapic_claim_status: u32 = 0;
pub static mut lapic_mapping_policy_status: u32 = 0;
pub static mut lapic_mapping_status: u32 = 0;
pub static mut lapic_mmio_handle: Record<mmio_registry::Handle> = Record::ZERO;

// Physical memory, and how the kernel maps it.
pub static mut memory_map_info_record: Record<MemoryMapInfo> = Record::ZERO;
pub static mut memory_map_ranges: Record<[MemoryRange; MEMORY_RANGES]> = Record::ZERO;
pub static mut memory_reservations: Record<[MemoryReservation; RESERVATIONS]> = Record::ZERO;
pub static mut memory_usable_info_record: Record<crate::mm::records::MemoryUsableInfo> = Record::ZERO;
pub static mut memory_usable_ranges: Record<[direct_map_build::MemoryUsableRange; USABLE_RANGES]> = Record::ZERO;
pub static mut direct_map_info_record: Record<direct_map_resolver::DirectMapInfo> = Record::ZERO;
pub static mut direct_map_ranges: Record<[direct_map_resolver::DirectMapRange; DIRECT_MAP_RANGES]> = Record::ZERO;
pub static mut cache_policy_info_record: Record<cache_policy::CachePolicyInfo> = Record::ZERO;
pub static mut cache_mtrr_ranges: Record<[cache_policy::MtrrRange; VARIABLE_MTRRS]> = Record::ZERO;

// Page tables, processors and device claims.
pub static mut paging_root_set_info_record: Record<records::PagingRootSetInfo> = Record::ZERO;
pub static mut paging_root_descriptors: Record<[records::PagingRootDescriptor; ROOTS]> = Record::ZERO;
pub static mut paging_alias_guard_context_record: Record<alias_guard::Context> = Record::ZERO;
pub static mut paging_smp_cpu_records: ProcessorRows = ProcessorRows(MaybeUninit::zeroed());
pub static mut paging_smp_info_record: Record<[u32; SMP_INFO_WORDS]> = Record::ZERO;
pub static mut mmio_registry_info_record: Record<allocator_mapping::MmioRegistryInfo> = Record::ZERO;
pub static mut mmio_registry_entries: Record<[mmio_registry::Entry; DEVICE_CLAIMS]> = Record::ZERO;

// The page allocator.
pub static mut page_allocator_info_record: Record<crate::mm::records::PageAllocatorInfo> = Record::ZERO;
pub static mut page_allocator_free_ranges: Record<[allocator_init::PageFreeRange; FREE_RANGES]> = Record::ZERO;
pub static mut page_allocator_owners: Record<[crate::mm::records::PageOwnerRange; OWNERS]> = Record::ZERO;

// Starting the other processors, and what is reported when that fails.
pub static mut ap_startup_resource_record: Record<ap_records::ResourceRecord> = Record::ZERO;
pub static mut ap_startup_resource_request: Record<ap_records::Request> = Record::ZERO;
pub static mut ap_startup_resource_slot_count: u32 = 0;
pub static mut ap_startup_resource_records: Record<[ap_records::ResourceRecord; PROCESSORS]> = Record::ZERO;
pub static mut ap_startup_resource_requests: Record<[ap_records::Request; PROCESSORS]> = Record::ZERO;
pub static mut ap_startup_local_cache_stage: u32 = 0;
pub static mut ap_startup_mtrr_raw: Record<[u8; VARIABLE_MTRRS * 16]> = Record::ZERO;
pub static mut ap_startup_local_cache_context: Record<LocalCacheContext> = Record::ZERO;
pub static mut ap_startup_mailbox_state_first: u32 = 0;
pub static mut ap_startup_mailbox_state_second: u32 = 0;
pub static mut ap_startup_root_validate_stage: u32 = 0;
pub static mut ap_startup_page_validate_stage: u32 = 0;
pub static mut ap_startup_page_descriptor_index: u32 = 0;
pub static mut ap_startup_page_descriptor_flags: u32 = 0;
pub static mut ap_startup_page_descriptor_type: u32 = 0;
pub static mut ap_startup_page_descriptor_base: u64 = 0;
pub static mut ap_startup_page_descriptor_length: u64 = 0;
pub static mut ap_startup_page_descriptor_attributes: u64 = 0;
pub static mut ap_startup_page_walk_status: u32 = 0;
pub static mut ap_startup_page_walk_physical: u64 = 0;
pub static mut ap_startup_page_walk_size: u64 = 0;
pub static mut ap_startup_page_walk_flags: u64 = 0;
pub static mut ap_startup_code_range_stage: u32 = 0;
pub static mut ap_startup_code_physical: u64 = 0;
pub static mut ap_startup_kernel_reservation_count: u32 = 0;
pub static mut ap_startup_kernel_reservation_base: u64 = 0;
pub static mut ap_startup_kernel_reservation_length: u64 = 0;
pub static mut ap_startup_kernel_reservation_match_count: u32 = 0;
pub static mut ap_startup_owned_virtual_page: u64 = 0;
pub static mut ap_startup_owned_actual_physical: u64 = 0;
pub static mut ap_startup_owned_expected_physical: u64 = 0;
pub static mut ap_startup_owned_owner: u32 = 0;
pub static mut ap_startup_owned_owner_status: u32 = 0;
pub static mut ap_trampoline_resources_init_debug_stage: u32 = 0;
pub static mut ap_trampoline_resources_init_debug_effective_flags: u32 = 0;
pub static mut ap_trampoline_resources_init_debug_page_size: u64 = 0;
pub static mut ap_trampoline_resources_init_debug_leaf_entry: u64 = 0;
pub static mut ap_trampoline_resources_init_debug_row_index: u32 = 0;
pub static mut ap_trampoline_resources_init_debug_row_virtual: u64 = 0;
pub static mut ap_trampoline_resources_init_debug_row_physical: u64 = 0;
pub static mut ap_trampoline_resources_init_debug_row_pages: u64 = 0;
pub static mut ap_trampoline_resources_init_debug_row_owner: u32 = 0;
pub static mut ap_trampoline_resources_init_debug_row_flags: u32 = 0;
pub static mut ap_trampoline_resources_init_debug_owner_check: u32 = 0;
pub static mut ap_trampoline_resources_init_debug_zero_expected: u32 = 0;
pub static mut ap_trampoline_resources_init_debug_zero_actual: u32 = 0;
pub static mut ap_trampoline_resources_init_debug_zero_index: u32 = 0;
pub static mut ap_trampoline_resources_init_debug_row_address: u64 = 0;
pub static mut ap_trampoline_resources_init_debug_ranges_pointer: u64 = 0;

// Creating and filling the kernel's page tables.
pub static mut page_access_info_record: Record<crate::mm::records::PageAccessInfo> = Record::ZERO;
pub static mut page_access_ranges: Record<[[u64; 4]; ACCESS_MAPPINGS]> = Record::ZERO;
pub static mut page_allocator_root_smoke_context: Record<allocator_mapping::AllocatorRootSmokeContext> = Record::ZERO;
pub static mut direct_map_alias_context: Record<allocator_mapping::AliasContext> = Record::ZERO;
pub static mut direct_map_edit_context: Record<records::PagingEditContext> = Record::ZERO;
pub static mut direct_map_commit_context: Record<records::PagingCommitContext> = Record::ZERO;
pub static mut direct_map_table_alloc_context: Record<crate::mm::records::TableAllocContext> = Record::ZERO;
pub static mut direct_map_table_cookie: Record<crate::mm::records::TableAllocCookie> = Record::ZERO;
pub static mut direct_map_table_pages: Record<[u64; TABLE_PAGES]> = Record::ZERO;
pub static mut direct_map_install_context: Record<direct_map_install::InstallContext> = Record::ZERO;
pub static mut direct_map_install_info: Record<direct_map_install::InstallInfo> = Record::ZERO;
pub static mut direct_map_install_plan_scratch: Record<records::PagingEditPlan> = Record::ZERO;
pub static mut direct_map_install_lock: u64 = 0;

// What is reported when that fails.
pub static mut address_space_build_ledger_range: u32 = 0;
pub static mut address_space_build_ledger_error: u32 = 0;
pub static mut address_space_build_owner_detail: u32 = 0;
pub static mut address_space_build_owner_owner: u32 = 0;
pub static mut address_space_build_owner_flags: u32 = 0;
pub static mut address_space_build_owner_probe_status: u32 = 0;
pub static mut address_space_build_owner_call_count: u32 = 0;
pub static mut address_space_build_owner_callback_result: u32 = 0;
pub static mut address_space_ledger_validator_seen: u64 = 0;
pub static mut address_space_ledger_cookie_seen: u64 = 0;
pub static mut address_space_ledger_pa_seen: u64 = 0;
pub static mut address_space_ledger_owner_seen: u32 = 0;
pub static mut address_space_ledger_flags_seen: u32 = 0;
pub static mut address_space_ledger_return_seen: u32 = 0;
pub static mut address_space_build_owner_pa: u64 = 0;
pub static mut address_space_build_stage: u32 = 0;

// What must stay mapped after the switch to these tables.
pub static mut boot_map_edit_context: Record<records::PagingEditContext> = Record::ZERO;
pub static mut boot_map_commit_context: Record<records::PagingCommitContext> = Record::ZERO;
pub static mut address_space_build_context_record: Record<address_space_build::AddressSpaceBuildContext> =
    Record::ZERO;
pub static mut address_space_build_info_record: Record<address_space_build::AddressSpaceBuildInfo> = Record::ZERO;
pub static mut address_space_activation_report_record: Record<address_space_build::ActivationReportView> =
    Record::ZERO;
pub static mut kernel_process_direct_map_install_info: Record<direct_map_install::InstallInfo> = Record::ZERO;
pub static mut kernel_process_address_space_build_info: Record<address_space_build::AddressSpaceBuildInfo> =
    Record::ZERO;
pub static mut kernel_root_resolver_context: Record<crate::mm::records::DirectMapResolverContext> = Record::ZERO;
#[no_mangle]
pub static mut address_space_activation_stage_record: u32 = 0;
pub static mut address_space_mapping_owner_context_record: Record<MappingOwnerContext> = Record::ZERO;
pub static mut inactive_root_smoke_target_info: Record<records::PagingInfo> = Record::ZERO;
pub static mut inactive_root_smoke_descriptor: Record<records::PagingRootDescriptor> = Record::ZERO;
pub static mut inactive_root_smoke_space_info: Record<records::PagingSpaceInfo> = Record::ZERO;
pub static mut inactive_root_smoke_space_context: Record<records::PagingSpaceContext> = Record::ZERO;
pub static mut inactive_root_smoke_mappings: Record<[records::PagingSpaceMapping; SPACE_MAPPINGS]> = Record::ZERO;
#[no_mangle]
#[link_section = ".bss.boot_map_plan_info"]
pub static mut boot_map_plan_info_record: MaybeUninit<boot_map::BootMapPlanInfo> = MaybeUninit::zeroed();
pub static mut boot_map_install_info_record: Record<boot_map::BootMapInstallInfo> = Record::ZERO;
#[no_mangle]
#[link_section = ".bss.boot_map_context"]
pub static mut boot_map_context_record: MaybeUninit<boot_map::BootMapContext> = MaybeUninit::zeroed();
#[no_mangle]
#[link_section = ".bss.boot_map_ranges"]
pub static mut boot_map_ranges: MaybeUninit<[boot_map::BootMapRange; BOOT_RANGES]> = MaybeUninit::zeroed();
pub static mut boot_map_install_lock: u64 = 0;
#[no_mangle]
#[link_section = ".bss.kernel_stack"]
pub static mut kernel_stack_bottom: Record<[u8; 16384]> = Record::ZERO;
