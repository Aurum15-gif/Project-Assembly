//! The kernel's fixed storage. The entry point clears all of it before any
//! Rust runs, and other modules reach it by symbol name.
//!
//! Most records are only valid once start-up fills them in, so they are
//! reserved here as uninitialized values of the right type.
#![allow(non_upper_case_globals)]

use crate::acpi_info::AcpiInfo;
use crate::address_space::MappingOwnerContext;
use crate::cpu::ap_records;
use crate::cpu::apic::ApicInfo;
use crate::cpu::processors_launch::LocalCacheContext;
use crate::cpu_info::CpuInfo;
use crate::fs::ext4_extents::InodeReader;
use crate::fs::ext4_permissions::GROUPS_CAPACITY;
use crate::fs::ext4_times::NAMESPACE_BYTES;
use crate::madt_info::MadtInfo;
use crate::memory_info::{MemoryMapInfo, MemoryRange, MemoryReservation};
use crate::mm::{
    alias_guard, allocator_init, allocator_mapping, direct_map_build, direct_map_install, direct_map_resolver, records,
    smp_membership, uefi_resolver,
};
use crate::bus::pcie_ecam_claim;
use crate::pci_info::{PciInfo, PciNvmeInfo, PciXhciInfo};
use crate::syscall::fd_table;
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
/// Files and directories the kernel remembers at once.
const NODES: usize = crate::fs::ext4_rows::MAX_NODES as usize;
const _: () = assert!(NODES == crate::syscall::access::MAX_NODES as usize);
/// `PAGING_SMP_INFO`, which its users read as separate words.
const SMP_INFO_WORDS: usize = 30;

/// Room for a `T` that start-up fills in, on a 16-byte boundary.
#[repr(C, align(16))]
pub struct Record<T>(MaybeUninit<T>);

impl<T> Record<T> {
    const ZERO: Self = Self(MaybeUninit::zeroed());
}

/// One record per processor, each on its own cache lines.
#[repr(C, align(128))]
pub struct ProcessorRows(MaybeUninit<[smp_membership::Cpu; PROCESSORS]>);

/// One page, read and written by the disk directly.
#[repr(C, align(4096))]
pub struct Page([u8; 4096]);

// State that outlives a process: the reboot policy and the disk snapshot.
#[no_mangle]
pub static mut kernel_user_cad_enabled: u8 = 0;
#[no_mangle]
pub static mut kernel_user_snapshot_dirty: u8 = 0;
#[no_mangle]
pub static mut ext4_writeback_failed: u8 = 0;

// The running program's memory layout, set before it is entered.
#[no_mangle]
#[link_section = ".bss.process_state"]
pub static mut kernel_user_heap_base: u64 = 0;
#[no_mangle]
#[link_section = ".bss.process_state"]
pub static mut kernel_user_heap_limit: u64 = 0;
#[no_mangle]
#[link_section = ".bss.process_state"]
pub static mut kernel_user_stack_bytes: u64 = 0;
#[no_mangle]
pub static mut kernel_user_image_segments: u32 = 0;

// The files, pipes and event counters that processes may share.
#[no_mangle]
pub static mut kernel_user_pipes: Record<[u8; fd_table::PIPE_COUNT * fd_table::PIPE_SIZE]> = Record::ZERO;
#[no_mangle]
pub static mut kernel_user_eventfds: Record<[u8; fd_table::EVENTFD_COUNT * fd_table::EVENTFD_SIZE]> = Record::ZERO;
#[no_mangle]
pub static mut kernel_user_ext4_files: Record<[u8; fd_table::EXT4_FD_COUNT * fd_table::EXT4_FD_SIZE]> = Record::ZERO;

// The second byte of each descriptor of the running process, kept apart from
// the section below because both together do not fit into a page.
#[no_mangle]
pub static mut kernel_user_fd_high: Record<[u8; fd_table::NOFILE_LIMIT]> = Record::ZERO;

// The running process's own state, exchanged when another process runs. Zero
// is the default everywhere, and the whole section is cleared before a new
// first process starts (`syscall::process_reset`).
#[no_mangle]
#[link_section = ".bss.process_state"]
pub static mut kernel_user_saved_fs_base: u64 = 0;
#[no_mangle]
#[link_section = ".bss.process_state"]
pub static mut kernel_user_fs_saved: u8 = 0;
#[no_mangle]
#[link_section = ".bss.process_state"]
pub static mut kernel_user_fd_xor: Record<[u8; fd_table::NOFILE_LIMIT]> = Record::ZERO;
#[no_mangle]
#[link_section = ".bss.process_state"]
pub static mut kernel_user_cwd_node: u64 = 0;
#[no_mangle]
#[link_section = ".bss.process_state"]
pub static mut kernel_user_ioprio: u32 = 0;
#[no_mangle]
#[link_section = ".bss.process_state"]
pub static mut kernel_user_ids: [u32; 6] = [0; 6];
#[no_mangle]
#[link_section = ".bss.process_state"]
pub static mut kernel_user_group_count: u32 = 0;
#[no_mangle]
#[link_section = ".bss.process_state"]
pub static mut kernel_user_groups: [u32; GROUPS_CAPACITY] = [0; GROUPS_CAPACITY];
#[no_mangle]
#[link_section = ".bss.process_state"]
pub static mut kernel_user_fsids: [u32; 2] = [0; 2];

// The processor, the firmware's page tables, and the devices.
#[no_mangle]
pub static mut paging_info_record: Record<records::PagingInfo> = Record::ZERO;
#[no_mangle]
pub static mut paging_uefi_resolver_context: Record<uefi_resolver::ResolverContext> = Record::ZERO;
#[no_mangle]
pub static mut cpu_info_record: Record<CpuInfo> = Record::ZERO;
#[no_mangle]
pub static mut acpi_info_record: Record<AcpiInfo> = Record::ZERO;
#[no_mangle]
pub static mut pci_info_record: Record<PciInfo> = Record::ZERO;
#[no_mangle]
pub static mut nvme_info_record: Record<PciNvmeInfo> = Record::ZERO;
#[no_mangle]
pub static mut nvme_mmio_handle: Record<pcie_ecam_claim::Handle> = Record::ZERO;
#[no_mangle]
pub static mut nvme_claim_status: u32 = 0;
#[no_mangle]
pub static mut nvme_mapping_status: u32 = 0;
#[no_mangle]
pub static mut xhci_info_record: Record<PciXhciInfo> = Record::ZERO;
#[no_mangle]
pub static mut xhci_mmio_handle: Record<pcie_ecam_claim::Handle> = Record::ZERO;
#[no_mangle]
pub static mut xhci_claim_status: u32 = 0;
#[no_mangle]
pub static mut xhci_mapping_status: u32 = 0;

// The mounted disk.
#[no_mangle]
pub static mut ext4_block_size: u32 = 0;
#[no_mangle]
pub static mut ext4_checksum_type: u8 = 0;
#[no_mangle]
pub static mut ext4_block_count: u64 = 0;
#[no_mangle]
pub static mut ext4_inode_reader: Record<InodeReader> = Record::ZERO;
#[no_mangle]
pub static mut ext4_namespace: Record<[u8; NAMESPACE_BYTES]> = Record::ZERO;
#[no_mangle]
pub static mut ext4_snapshot_capacities: [u32; NODES] = [0; NODES];
#[no_mangle]
pub static mut ext4_snapshot_dirty_rows: Record<[u8; NODES]> = Record::ZERO;
#[no_mangle]
pub static mut ext4_reclaim_protected: Record<[u8; NODES]> = Record::ZERO;
#[no_mangle]
pub static mut ext4_namespace_sparse: u8 = 0;
#[no_mangle]
pub static mut ext4_inode_count: u32 = 0;
#[no_mangle]
pub static mut ext4_dirent_has_filetype: u32 = 0;
#[no_mangle]
pub static mut ext4_gdt_block: Page = Page([0; 4096]);
#[no_mangle]
pub static mut ext4_inode_block: Page = Page([0; 4096]);
#[no_mangle]
pub static mut ext4_data_block: Page = Page([0; 4096]);

// Interrupt controllers.
#[no_mangle]
pub static mut madt_info_record: Record<MadtInfo> = Record::ZERO;
#[no_mangle]
pub static mut apic_info_record: Record<ApicInfo> = Record::ZERO;
#[no_mangle]
pub static mut apic_init_target_id: u32 = 0;
#[no_mangle]
pub static mut paging_smp_ipi_last_error: u32 = 0;
#[no_mangle]
pub static mut paging_smp_ipi_smoke_count: u64 = 0;
#[no_mangle]
pub static mut paging_smp_ipi_smoke_armed: u8 = 0;
#[no_mangle]
pub static mut apic_probe_status: u32 = 0;
#[no_mangle]
pub static mut lapic_claim_status: u32 = 0;
#[no_mangle]
pub static mut lapic_mapping_policy_status: u32 = 0;
#[no_mangle]
pub static mut lapic_mapping_status: u32 = 0;
#[no_mangle]
pub static mut lapic_mmio_handle: Record<pcie_ecam_claim::Handle> = Record::ZERO;

// Physical memory, and how the kernel maps it.
#[no_mangle]
pub static mut memory_map_info_record: Record<MemoryMapInfo> = Record::ZERO;
#[no_mangle]
pub static mut memory_map_ranges: Record<[MemoryRange; MEMORY_RANGES]> = Record::ZERO;
#[no_mangle]
pub static mut memory_reservations: Record<[MemoryReservation; RESERVATIONS]> = Record::ZERO;
#[no_mangle]
pub static mut memory_usable_info_record: Record<direct_map_build::MemoryUsableInfo> = Record::ZERO;
#[no_mangle]
pub static mut memory_usable_ranges: Record<[direct_map_build::MemoryUsableRange; USABLE_RANGES]> = Record::ZERO;
#[no_mangle]
pub static mut direct_map_info_record: Record<direct_map_resolver::DirectMapInfo> = Record::ZERO;
#[no_mangle]
pub static mut direct_map_ranges: Record<[direct_map_resolver::DirectMapRange; DIRECT_MAP_RANGES]> = Record::ZERO;
#[no_mangle]
pub static mut cache_policy_info_record: Record<cache_policy::CachePolicyInfo> = Record::ZERO;
#[no_mangle]
pub static mut cache_mtrr_ranges: Record<[cache_policy::MtrrRange; VARIABLE_MTRRS]> = Record::ZERO;

// Page tables, processors and device claims.
#[no_mangle]
pub static mut paging_root_set_info_record: Record<records::PagingRootSetInfo> = Record::ZERO;
#[no_mangle]
pub static mut paging_root_descriptors: Record<[records::PagingRootDescriptor; ROOTS]> = Record::ZERO;
#[no_mangle]
pub static mut paging_alias_guard_context_record: Record<alias_guard::Context> = Record::ZERO;
#[no_mangle]
pub static mut paging_smp_cpu_records: ProcessorRows = ProcessorRows(MaybeUninit::zeroed());
#[no_mangle]
pub static mut paging_smp_info_record: Record<[u32; SMP_INFO_WORDS]> = Record::ZERO;
#[no_mangle]
pub static mut mmio_registry_info_record: Record<allocator_mapping::MmioRegistryInfo> = Record::ZERO;
#[no_mangle]
pub static mut mmio_registry_entries: Record<[pcie_ecam_claim::Entry; DEVICE_CLAIMS]> = Record::ZERO;

// The page allocator.
#[no_mangle]
pub static mut page_allocator_info_record: Record<direct_map_install::PageAllocatorInfo> = Record::ZERO;
#[no_mangle]
pub static mut page_allocator_free_ranges: Record<[allocator_init::PageFreeRange; FREE_RANGES]> = Record::ZERO;
#[no_mangle]
pub static mut page_allocator_owners: Record<[allocator_init::PageOwnerRange; OWNERS]> = Record::ZERO;

// Starting the other processors, and what is reported when that fails.
#[no_mangle]
pub static mut ap_startup_resource_record: Record<ap_records::ResourceRecord> = Record::ZERO;
#[no_mangle]
pub static mut ap_startup_resource_request: Record<ap_records::Request> = Record::ZERO;
#[no_mangle]
pub static mut ap_startup_resource_slot_count: u32 = 0;
#[no_mangle]
pub static mut ap_startup_resource_records: Record<[ap_records::ResourceRecord; PROCESSORS]> = Record::ZERO;
#[no_mangle]
pub static mut ap_startup_resource_requests: Record<[ap_records::Request; PROCESSORS]> = Record::ZERO;
#[no_mangle]
pub static mut ap_startup_local_cache_stage: u32 = 0;
#[no_mangle]
pub static mut ap_startup_mtrr_raw: Record<[u8; VARIABLE_MTRRS * 16]> = Record::ZERO;
#[no_mangle]
pub static mut ap_startup_local_cache_context: Record<LocalCacheContext> = Record::ZERO;
#[no_mangle]
pub static mut ap_startup_mailbox_state_first: u32 = 0;
#[no_mangle]
pub static mut ap_startup_mailbox_state_second: u32 = 0;
#[no_mangle]
pub static mut ap_startup_root_validate_stage: u32 = 0;
#[no_mangle]
pub static mut ap_startup_page_validate_stage: u32 = 0;
#[no_mangle]
pub static mut ap_startup_page_descriptor_index: u32 = 0;
#[no_mangle]
pub static mut ap_startup_page_descriptor_flags: u32 = 0;
#[no_mangle]
pub static mut ap_startup_page_descriptor_type: u32 = 0;
#[no_mangle]
pub static mut ap_startup_page_descriptor_base: u64 = 0;
#[no_mangle]
pub static mut ap_startup_page_descriptor_length: u64 = 0;
#[no_mangle]
pub static mut ap_startup_page_descriptor_attributes: u64 = 0;
#[no_mangle]
pub static mut ap_startup_page_walk_status: u32 = 0;
#[no_mangle]
pub static mut ap_startup_page_walk_physical: u64 = 0;
#[no_mangle]
pub static mut ap_startup_page_walk_size: u64 = 0;
#[no_mangle]
pub static mut ap_startup_page_walk_flags: u64 = 0;
#[no_mangle]
pub static mut ap_startup_code_range_stage: u32 = 0;
#[no_mangle]
pub static mut ap_startup_code_physical: u64 = 0;
#[no_mangle]
pub static mut ap_startup_kernel_reservation_count: u32 = 0;
#[no_mangle]
pub static mut ap_startup_kernel_reservation_base: u64 = 0;
#[no_mangle]
pub static mut ap_startup_kernel_reservation_length: u64 = 0;
#[no_mangle]
pub static mut ap_startup_kernel_reservation_match_count: u32 = 0;
#[no_mangle]
pub static mut ap_startup_owned_virtual_page: u64 = 0;
#[no_mangle]
pub static mut ap_startup_owned_actual_physical: u64 = 0;
#[no_mangle]
pub static mut ap_startup_owned_expected_physical: u64 = 0;
#[no_mangle]
pub static mut ap_startup_owned_owner: u32 = 0;
#[no_mangle]
pub static mut ap_startup_owned_owner_status: u32 = 0;
#[no_mangle]
pub static mut ap_trampoline_resources_init_debug_stage: u32 = 0;
#[no_mangle]
pub static mut ap_trampoline_resources_init_debug_effective_flags: u32 = 0;
#[no_mangle]
pub static mut ap_trampoline_resources_init_debug_page_size: u64 = 0;
#[no_mangle]
pub static mut ap_trampoline_resources_init_debug_leaf_entry: u64 = 0;
#[no_mangle]
pub static mut ap_trampoline_resources_init_debug_row_index: u32 = 0;
#[no_mangle]
pub static mut ap_trampoline_resources_init_debug_row_virtual: u64 = 0;
#[no_mangle]
pub static mut ap_trampoline_resources_init_debug_row_physical: u64 = 0;
#[no_mangle]
pub static mut ap_trampoline_resources_init_debug_row_pages: u64 = 0;
#[no_mangle]
pub static mut ap_trampoline_resources_init_debug_row_owner: u32 = 0;
#[no_mangle]
pub static mut ap_trampoline_resources_init_debug_row_flags: u32 = 0;
#[no_mangle]
pub static mut ap_trampoline_resources_init_debug_owner_check: u32 = 0;
#[no_mangle]
pub static mut ap_trampoline_resources_init_debug_zero_expected: u32 = 0;
#[no_mangle]
pub static mut ap_trampoline_resources_init_debug_zero_actual: u32 = 0;
#[no_mangle]
pub static mut ap_trampoline_resources_init_debug_zero_index: u32 = 0;
#[no_mangle]
pub static mut ap_trampoline_resources_init_debug_row_address: u64 = 0;
#[no_mangle]
pub static mut ap_trampoline_resources_init_debug_ranges_pointer: u64 = 0;

// Creating and filling the kernel's page tables.
#[no_mangle]
pub static mut page_access_info_record: Record<allocator_mapping::PageAccessInfo> = Record::ZERO;
#[no_mangle]
pub static mut page_access_ranges: Record<[[u64; 4]; ACCESS_MAPPINGS]> = Record::ZERO;
#[no_mangle]
pub static mut page_allocator_root_smoke_context: Record<allocator_mapping::AllocatorRootSmokeContext> = Record::ZERO;
#[no_mangle]
pub static mut direct_map_alias_context: Record<allocator_mapping::AliasContext> = Record::ZERO;
#[no_mangle]
pub static mut direct_map_edit_context: Record<records::PagingEditContext> = Record::ZERO;
#[no_mangle]
pub static mut direct_map_commit_context: Record<records::PagingCommitContext> = Record::ZERO;
#[no_mangle]
pub static mut direct_map_table_alloc_context: Record<direct_map_install::TableAllocContext> = Record::ZERO;
#[no_mangle]
pub static mut direct_map_table_cookie: Record<allocator_mapping::PageAllocatorTableCookie> = Record::ZERO;
#[no_mangle]
pub static mut direct_map_table_pages: Record<[u64; TABLE_PAGES]> = Record::ZERO;
#[no_mangle]
pub static mut direct_map_install_context: Record<direct_map_install::InstallContext> = Record::ZERO;
#[no_mangle]
pub static mut direct_map_install_info: Record<direct_map_install::InstallInfo> = Record::ZERO;
#[no_mangle]
pub static mut direct_map_install_plan_scratch: Record<records::PagingEditPlan> = Record::ZERO;
#[no_mangle]
pub static mut direct_map_install_lock: u64 = 0;

// What is reported when that fails.
#[no_mangle]
pub static mut address_space_build_ledger_range: u32 = 0;
#[no_mangle]
pub static mut address_space_build_ledger_error: u32 = 0;
#[no_mangle]
pub static mut address_space_build_owner_detail: u32 = 0;
#[no_mangle]
pub static mut address_space_build_owner_owner: u32 = 0;
#[no_mangle]
pub static mut address_space_build_owner_flags: u32 = 0;
#[no_mangle]
pub static mut address_space_build_owner_probe_status: u32 = 0;
#[no_mangle]
pub static mut address_space_build_owner_call_count: u32 = 0;
#[no_mangle]
pub static mut address_space_build_owner_callback_result: u32 = 0;
#[no_mangle]
pub static mut address_space_ledger_validator_seen: u64 = 0;
#[no_mangle]
pub static mut address_space_ledger_cookie_seen: u64 = 0;
#[no_mangle]
pub static mut address_space_ledger_pa_seen: u64 = 0;
#[no_mangle]
pub static mut address_space_ledger_owner_seen: u32 = 0;
#[no_mangle]
pub static mut address_space_ledger_flags_seen: u32 = 0;
#[no_mangle]
pub static mut address_space_ledger_return_seen: u32 = 0;
#[no_mangle]
pub static mut address_space_build_owner_pa: u64 = 0;
#[no_mangle]
pub static mut address_space_build_stage: u32 = 0;

// What must stay mapped after the switch to these tables.
#[no_mangle]
pub static mut boot_map_edit_context: Record<records::PagingEditContext> = Record::ZERO;
#[no_mangle]
pub static mut boot_map_commit_context: Record<records::PagingCommitContext> = Record::ZERO;
#[no_mangle]
pub static mut address_space_build_context_record: Record<address_space_build::AddressSpaceBuildContext> =
    Record::ZERO;
#[no_mangle]
pub static mut address_space_build_info_record: Record<address_space_build::AddressSpaceBuildInfo> = Record::ZERO;
#[no_mangle]
pub static mut address_space_activation_report_record: Record<address_space_build::ActivationReportView> =
    Record::ZERO;
#[no_mangle]
pub static mut kernel_process_direct_map_install_info: Record<direct_map_install::InstallInfo> = Record::ZERO;
#[no_mangle]
pub static mut kernel_process_address_space_build_info: Record<address_space_build::AddressSpaceBuildInfo> =
    Record::ZERO;
#[no_mangle]
pub static mut kernel_root_resolver_context: Record<direct_map_resolver::ResolverContext> = Record::ZERO;
#[no_mangle]
pub static mut address_space_activation_stage_record: u32 = 0;
#[no_mangle]
pub static mut address_space_mapping_owner_context_record: Record<MappingOwnerContext> = Record::ZERO;
#[no_mangle]
pub static mut inactive_root_smoke_target_info: Record<records::PagingInfo> = Record::ZERO;
#[no_mangle]
pub static mut inactive_root_smoke_descriptor: Record<records::PagingRootDescriptor> = Record::ZERO;
#[no_mangle]
pub static mut inactive_root_smoke_space_info: Record<records::PagingSpaceInfo> = Record::ZERO;
#[no_mangle]
pub static mut inactive_root_smoke_space_context: Record<records::PagingSpaceContext> = Record::ZERO;
#[no_mangle]
pub static mut inactive_root_smoke_mappings: Record<[records::PagingSpaceMapping; SPACE_MAPPINGS]> = Record::ZERO;
#[no_mangle]
#[link_section = ".bss.boot_map_plan_info"]
pub static mut boot_map_plan_info_record: MaybeUninit<boot_map::BootMapPlanInfo> = MaybeUninit::zeroed();
#[no_mangle]
pub static mut boot_map_install_info_record: Record<boot_map::BootMapInstallInfo> = Record::ZERO;
#[no_mangle]
#[link_section = ".bss.boot_map_context"]
pub static mut boot_map_context_record: MaybeUninit<boot_map::BootMapContext> = MaybeUninit::zeroed();
#[no_mangle]
#[link_section = ".bss.boot_map_ranges"]
pub static mut boot_map_ranges: MaybeUninit<[boot_map::BootMapRange; BOOT_RANGES]> = MaybeUninit::zeroed();
#[no_mangle]
pub static mut boot_map_install_lock: u64 = 0;
#[no_mangle]
#[link_section = ".bss.kernel_stack"]
pub static mut kernel_stack_bottom: Record<[u8; 16384]> = Record::ZERO;
