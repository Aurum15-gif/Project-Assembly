; Project Assembly - initial x86-64 kernel entry
; The bootloader jumps here with RDI = boot information block.
; This first kernel milestone is intentionally small: it validates the handoff,
; initializes a private stack, clears the UEFI framebuffer, and draws a status
; banner. A private GDT, TSS, IDT, and emergency IST stacks are installed;
; the BSP local-APIC timer is enabled after the kernel-root handoff.

bits 64
default rel

%include "bootinfo.inc"
%include "include/cpu_info.inc"
%include "include/acpi_info.inc"
%include "include/pci_info.inc"
%include "include/ext4_info.inc"
%include "include/madt_info.inc"
%include "include/memory_info.inc"
%include "include/page_allocator.inc"
%include "include/page_access.inc"
%include "include/paging.inc"
%include "include/direct_map.inc"
%include "include/direct_map_install.inc"
%include "include/cache_policy.inc"
%include "include/boot_map.inc"
%include "include/address_space_build.inc"
%include "include/paging_alias_guard.inc"
%include "include/paging_root_set.inc"
%include "include/mmio_registry.inc"
%include "include/paging_smp.inc"
%include "include/apic_info.inc"
%include "include/x86_64_descriptor.inc"
%include "include/ap_trampoline.inc"
%include "include/elf64.inc"

global kernel_entry
global page_access_info_record
global page_access_ranges
global kernel_root_resolver_context
global mmio_registry_info_record
global kernel_user_heap_base
global kernel_user_heap_limit
global kernel_user_stack_bytes
global kernel_user_ids
global kernel_user_group_count
global kernel_user_groups
global kernel_user_fsids
global kernel_user_cwd_node
global ext4_checksum_type
global nvme_mapping_status
global ext4_writeback_failed
global ext4_snapshot_capacities
global ext4_reclaim_protected
global ext4_namespace_sparse
; Linked BSS extent certificate for the boot-map allocation proof.
global boot_map_plan_info_record
global boot_map_plan_info_record_end
global boot_map_context_record
global boot_map_context_record_end
global boot_map_ranges
global boot_map_ranges_end
global kernel_stack_bottom
global kernel_stack_top
global kernel_user_image_segments
global ext4_block_count
global ext4_block_size
global ext4_inode_reader
global nvme_info_record
global ext4_gdt_block
global ext4_inode_block
global ext4_data_block
EXTERN kernel_halt
EXTERN kernel_start
global ap_startup_resource_request
global ap_startup_resource_record
global inactive_root_smoke_target_info
global direct_map_edit_context
global direct_map_commit_context
global direct_map_install_context
global boot_map_edit_context
global boot_map_commit_context
global kernel_process_direct_map_install_info
global kernel_process_address_space_build_info
global direct_map_table_alloc_context
global direct_map_install_plan_scratch
global address_space_mapping_owner_context_record
global cache_policy_info_record
global paging_uefi_resolver_context
global apic_info_record
global lapic_mapping_status
global paging_smp_info_record
global address_space_activation_report_record
global address_space_build_info_record
global address_space_build_context_record
global boot_map_install_lock
global direct_map_install_lock
global direct_map_table_pages
global inactive_root_smoke_mappings
global inactive_root_smoke_descriptor
global page_allocator_owners
global page_allocator_free_ranges
global pci_info_record
global acpi_info_record
global direct_map_ranges
global cache_mtrr_ranges
global memory_usable_ranges
global memory_usable_info_record
global memory_reservations
global memory_map_ranges
global mmio_registry_entries
global paging_smp_cpu_records
global paging_root_descriptors
global apic_probe_status
global madt_info_record
global direct_map_install_info
global apic_init_target_id
global direct_map_info_record
global boot_map_install_info_record
global direct_map_table_cookie
global direct_map_alias_context
global page_allocator_root_smoke_context
global inactive_root_smoke_space_context
global paging_alias_guard_context_record
global paging_info_record
global nvme_mmio_handle
global lapic_mmio_handle
global nvme_claim_status
global lapic_mapping_policy_status
global lapic_claim_status
global memory_map_info_record
global ap_startup_resource_slot_count
global ap_startup_resource_requests
global ap_startup_resource_records
global paging_smp_ipi_smoke_armed
global paging_smp_ipi_smoke_count
global paging_smp_ipi_last_error
global address_space_activation_stage_record
global paging_root_set_info_record
global address_space_build_stage
global address_space_build_ledger_range
global address_space_build_ledger_error
global address_space_build_owner_detail
global address_space_build_owner_pa
global address_space_build_owner_owner
global address_space_build_owner_flags
global address_space_build_owner_probe_status
global address_space_build_owner_call_count
global address_space_build_owner_callback_result
global address_space_ledger_validator_seen
global address_space_ledger_cookie_seen
global address_space_ledger_pa_seen
global address_space_ledger_owner_seen
global address_space_ledger_flags_seen
global address_space_ledger_return_seen
global ap_trampoline_resources_init_debug_stage
global ap_trampoline_resources_init_debug_effective_flags
global ap_trampoline_resources_init_debug_page_size
global ap_trampoline_resources_init_debug_leaf_entry
global ap_trampoline_resources_init_debug_row_index
global ap_trampoline_resources_init_debug_row_virtual
global ap_trampoline_resources_init_debug_row_physical
global ap_trampoline_resources_init_debug_row_pages
global ap_trampoline_resources_init_debug_row_owner
global ap_trampoline_resources_init_debug_row_flags
global ap_trampoline_resources_init_debug_owner_check
global ap_trampoline_resources_init_debug_zero_expected
global ap_trampoline_resources_init_debug_zero_actual
global ap_trampoline_resources_init_debug_zero_index
global ap_trampoline_resources_init_debug_row_address
global ap_trampoline_resources_init_debug_ranges_pointer
global ap_startup_mailbox_state_first
global ap_startup_mailbox_state_second
global ap_startup_root_validate_stage
global ap_startup_page_validate_stage
global ap_startup_page_descriptor_index
global ap_startup_page_descriptor_flags
global ap_startup_page_descriptor_type
global ap_startup_page_descriptor_base
global ap_startup_page_descriptor_length
global ap_startup_page_descriptor_attributes
global ap_startup_page_walk_status
global ap_startup_page_walk_physical
global ap_startup_page_walk_size
global ap_startup_page_walk_flags
global ap_startup_code_range_stage
global ap_startup_owned_actual_physical
global ap_startup_owned_virtual_page
global ap_startup_owned_owner
global ap_startup_owned_expected_physical
global ap_startup_owned_owner_status
global ap_startup_code_physical
global ap_startup_kernel_reservation_count
global ap_startup_kernel_reservation_base
global ap_startup_kernel_reservation_length
global ap_startup_kernel_reservation_match_count
global ap_startup_local_cache_stage
global ap_startup_local_cache_context
global ap_startup_mtrr_raw
extern __bss_start
extern __bss_end
extern __kernel_memory_size
extern direct_map_install
extern paging_validate_uefi_table_owner
extern paging_resolve_uefi_identity
extern paging_resolve_uefi_identity
extern paging_validate_uefi_table_owner

section .kernel_header progbits alloc noexec nowrite align=8
    dq KERNEL_IMAGE_MAGIC
    dd KERNEL_IMAGE_VERSION
    dd KERNEL_IMAGE_HEADER_SIZE
    dq kernel_entry
    dq __kernel_memory_size

section .text progbits alloc exec nowrite align=16

; The loader jumps here with RDI = boot information pointer.
kernel_entry:
    cli
    cld
    mov rbp, 0
    mov r12, rdi
    lea rsp, [rel kernel_stack_top]
    and rsp, -16

    ; The flat image omits NOLOAD BSS bytes. Clear the complete BSS range,
    ; including the bootstrap stack, before any code relies on it.
    lea rdi, [rel __bss_start]
    lea rax, [rel __bss_end]
    sub rax, rdi
    mov rcx, rax
    xor eax, eax
    rep stosb

    ; Rust does the rest, and never returns.
    mov rdi, r12
    call kernel_start
    jmp kernel_halt

section .bss nobits alloc noexec write align=16
alignb 8



; System-wide state that outlives a process: the console terminal, the UTS
; and time-zone settings, the reboot policy and the ext4 snapshot status.
global kernel_user_cad_enabled
kernel_user_cad_enabled:
    resb 1
global kernel_user_snapshot_dirty
kernel_user_snapshot_dirty:
    resb 1 ; 0 clean, 1 unsupported, 2 file data only
ext4_writeback_failed:
    resb 1
; M470: the running process's address-space layout, set before it is entered.
alignb 8
kernel_user_heap_base:
    resq 1
kernel_user_heap_limit:
    resq 1
kernel_user_stack_bytes:
    resq 1
kernel_user_image_segments:
    resd 1 ; leading plan segments from the executable
; Per-process BSS state uses zero to encode Linux defaults. Rust clears
; this range after releasing the process's open descriptors.
alignb 16
global kernel_user_saved_fs_base
kernel_user_saved_fs_base:
    resq 1
global kernel_user_fs_saved
kernel_user_fs_saved:
    resb 1
alignb 8
global kernel_user_fd_xor
kernel_user_fd_xor:
    resb LINUX_NOFILE_LIMIT
alignb 16
global kernel_user_pipes
kernel_user_pipes:
    resb LINUX_PIPE_COUNT * LINUX_PIPE_SIZE
global kernel_user_eventfds
kernel_user_eventfds:
    resb LINUX_EVENTFD_COUNT * LINUX_EVENTFD_SIZE
alignb 16
global kernel_user_ext4_files
kernel_user_ext4_files:
    resb LINUX_EXT4_FD_COUNT * LINUX_EXT4_FD_SIZE
kernel_user_cwd_node:
    resq 1 ; zero denotes root until first chdir
alignb 4
global kernel_user_ioprio
kernel_user_ioprio:
    resd 1
kernel_user_ids:
    resd 6
kernel_user_group_count:
    resd 1
kernel_user_groups:
    resd LINUX_GROUPS_CAPACITY
kernel_user_fsids:
    resd 2
; Keep the process-state reset range ending before /init's persistent fixtures.
; The capability words now live in Rust BSS; this padding preserves the boundary.
    resq 3
global kernel_user_process_state_end
kernel_user_process_state_end:
alignb 16
alignb 16
paging_info_record:
    resb PAGING_INFO_size
alignb 16
paging_uefi_resolver_context:
    resb PAGING_UEFI_RESOLVER_CONTEXT_size
alignb 16
alignb 16
global cpu_info_record
cpu_info_record:
    resb CPU_INFO_size
alignb 16
acpi_info_record:
    resb ACPI_INFO_size
alignb 16
alignb 16
pci_info_record:
    resb PCI_INFO_size
alignb 16
nvme_info_record:
    resb PCI_NVME_INFO_size
alignb 16
nvme_mmio_handle:
    resb MMIO_REGISTRY_HANDLE_size
nvme_claim_status:
    resd 1
nvme_mapping_status:
    resd 1
alignb 8
ext4_block_size:
    resd 1
ext4_checksum_type:
    resb 1
alignb 8
ext4_block_count:
    resq 1
ext4_inode_reader:
    resb EXT4_INODE_READER_size
alignb 8
global ext4_namespace
ext4_namespace:
    resb EXT4_NAMESPACE_size
alignb 4
ext4_snapshot_capacities:
    resd EXT4_CACHE_MAX_NODES
global ext4_snapshot_dirty_rows
ext4_snapshot_dirty_rows:
    resb EXT4_CACHE_MAX_NODES
ext4_reclaim_protected:
    resb EXT4_CACHE_MAX_NODES
alignb 8
ext4_namespace_sparse:
    resb 1
alignb 4
global ext4_inode_count
ext4_inode_count:
    resd 1
global ext4_dirent_has_filetype
ext4_dirent_has_filetype:
    resd 1
alignb 4096
ext4_gdt_block:
    resb 4096
ext4_inode_block:
    resb 4096
ext4_data_block:
    resb 4096
alignb 16
alignb 16
madt_info_record:
    resb MADT_INFO_size
alignb 16
apic_info_record:
    resb APIC_INFO_size
alignb 16
apic_init_target_id:
    resd 1
alignb 16
paging_smp_ipi_last_error:
    resd 1
alignb 8
paging_smp_ipi_smoke_count:
    resq 1
paging_smp_ipi_smoke_armed:
    resb 1
alignb 16
apic_probe_status:
    resd 1
alignb 16
lapic_claim_status:
    resd 1
lapic_mapping_policy_status:
    resd 1
lapic_mapping_status:
    resd 1
alignb 8
lapic_mmio_handle:
    resb MMIO_REGISTRY_HANDLE_size
alignb 16
alignb 16
alignb 16
memory_map_info_record:
    resb MEMORY_MAP_INFO_size
alignb 16
memory_map_ranges:
    resb MEMORY_MAP_MAX_RANGES * MEMORY_RANGE_size
alignb 16
memory_reservations:
    resb MEMORY_MAP_MAX_RESERVATIONS * MEMORY_RESERVATION_size
alignb 16
memory_usable_info_record:
    resb MEMORY_USABLE_INFO_size
alignb 16
memory_usable_ranges:
    resb MEMORY_USABLE_MAX_RANGES * MEMORY_USABLE_RANGE_size
alignb 16
direct_map_info_record:
    resb DIRECT_MAP_INFO_size
alignb 16
direct_map_ranges:
    resb DIRECT_MAP_MAX_RANGES * DIRECT_MAP_RANGE_size
alignb 16
cache_policy_info_record:
    resb CACHE_POLICY_INFO_size
alignb 16
cache_mtrr_ranges:
    resb CACHE_POLICY_MAX_VARIABLE_MTRRS * CACHE_MTRR_RANGE_size
alignb 16
alignb 16
paging_root_set_info_record:
    resb PAGING_ROOT_SET_INFO_size
alignb 16
paging_root_descriptors:
    resb PAGING_ROOT_SET_MAX_ROOTS * PAGING_ROOT_DESCRIPTOR_size
alignb 16
alignb 16
paging_alias_guard_context_record:
    resb PAGING_ALIAS_GUARD_CONTEXT_size
alignb 128
paging_smp_cpu_records:
    resb PAGING_SMP_MAX_CPUS * PAGING_SMP_CPU_size
alignb 16
paging_smp_info_record:
    resb PAGING_SMP_INFO_size
alignb 16
alignb 16
alignb 16
alignb 16
mmio_registry_info_record:
    resb MMIO_REGISTRY_INFO_size
alignb 16
mmio_registry_entries:
    resb MMIO_REGISTRY_MAX_ENTRIES * MMIO_REGISTRY_ENTRY_size
alignb 16
alignb 16
alignb 16
global page_allocator_info_record
page_allocator_info_record:
    resb PAGE_ALLOCATOR_INFO_size
alignb 16
page_allocator_free_ranges:
    resb PAGE_ALLOCATOR_MAX_FREE_RANGES * PAGE_FREE_RANGE_size
alignb 16
page_allocator_owners:
    resb PAGE_ALLOCATOR_MAX_OWNERS * PAGE_OWNER_RANGE_size
alignb 16
alignb 16
alignb 16
alignb 16
alignb 16
ap_startup_resource_record:
    resb AP_TRAMPOLINE_RESOURCE_RECORD_size
alignb 16
ap_startup_resource_request:
    resb AP_TRAMPOLINE_REQUEST_size
alignb 16
ap_startup_resource_slot_count:
    resd 1
alignb 16
ap_startup_resource_records:
    resb PAGING_SMP_MAX_CPUS * AP_TRAMPOLINE_RESOURCE_RECORD_size
alignb 16
ap_startup_resource_requests:
    resb PAGING_SMP_MAX_CPUS * AP_TRAMPOLINE_REQUEST_size
alignb 16
alignb 16
alignb 16
alignb 16
alignb 8
alignb 16
ap_startup_local_cache_stage:
    resd 1
alignb 16
ap_startup_mtrr_raw:
    resb CACHE_POLICY_MAX_VARIABLE_MTRRS * 16
alignb 16
ap_startup_local_cache_context:
    resb AP_TRAMPOLINE_LOCAL_CACHE_CONTEXT_size
alignb 16
ap_startup_mailbox_state_first:
    resd 1
ap_startup_mailbox_state_second:
    resd 1
ap_startup_root_validate_stage:
    resd 1
ap_startup_page_validate_stage:
    resd 1
ap_startup_page_descriptor_index:
    resd 1
ap_startup_page_descriptor_flags:
    resd 1
ap_startup_page_descriptor_type:
    resd 1
ap_startup_page_descriptor_base:
    resq 1
ap_startup_page_descriptor_length:
    resq 1
ap_startup_page_descriptor_attributes:
    resq 1
ap_startup_page_walk_status:
    resd 1
ap_startup_page_walk_physical:
    resq 1
ap_startup_page_walk_size:
    resq 1
ap_startup_page_walk_flags:
    resq 1
ap_startup_code_range_stage:
    resd 1
ap_startup_code_physical:
    resq 1
ap_startup_kernel_reservation_count:
    resd 1
ap_startup_kernel_reservation_base:
    resq 1
ap_startup_kernel_reservation_length:
    resq 1
ap_startup_kernel_reservation_match_count:
    resd 1
ap_startup_owned_virtual_page:
    resq 1
ap_startup_owned_actual_physical:
    resq 1
ap_startup_owned_expected_physical:
    resq 1
ap_startup_owned_owner:
    resd 1
ap_startup_owned_owner_status:
    resd 1
alignb 16
alignb 16
alignb 16
ap_trampoline_resources_init_debug_stage:
    resd 1
ap_trampoline_resources_init_debug_effective_flags:
    resd 1
ap_trampoline_resources_init_debug_page_size:
    resq 1
ap_trampoline_resources_init_debug_leaf_entry:
    resq 1
ap_trampoline_resources_init_debug_row_index:
    resd 1
ap_trampoline_resources_init_debug_row_virtual:
    resq 1
ap_trampoline_resources_init_debug_row_physical:
    resq 1
ap_trampoline_resources_init_debug_row_pages:
    resq 1
ap_trampoline_resources_init_debug_row_owner:
    resd 1
ap_trampoline_resources_init_debug_row_flags:
    resd 1
ap_trampoline_resources_init_debug_owner_check:
    resd 1
ap_trampoline_resources_init_debug_zero_expected:
    resd 1
ap_trampoline_resources_init_debug_zero_actual:
    resd 1
ap_trampoline_resources_init_debug_zero_index:
    resd 1
ap_trampoline_resources_init_debug_row_address:
    resq 1
ap_trampoline_resources_init_debug_ranges_pointer:
    resq 1
alignb 16
page_access_info_record:
    resb PAGE_ACCESS_INFO_size
alignb 16
page_access_ranges:
    resb PAGE_ACCESS_MAX_MAPPINGS * PAGE_ACCESS_RANGE_size
alignb 16
alignb 16
alignb 16
alignb 16
alignb 16
alignb 16
page_allocator_root_smoke_context:
    resb PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT_size
alignb 16
alignb 16
alignb 16
alignb 16
direct_map_alias_context:
    resb PAGE_ALLOCATOR_ALIAS_CONTEXT_size
alignb 16
direct_map_edit_context:
    resb PAGING_EDIT_CONTEXT_size
alignb 16
direct_map_commit_context:
    resb PAGING_COMMIT_CONTEXT_size
alignb 16
direct_map_table_alloc_context:
    resb PAGING_TABLE_ALLOC_CONTEXT_size
alignb 16
direct_map_table_cookie:
    resb PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE_size
alignb 16
direct_map_table_pages:
    resq PAGE_ALLOCATOR_MAPPING_MAX_TABLES
alignb 16
direct_map_install_context:
    resb DIRECT_MAP_INSTALL_CONTEXT_size
alignb 16
direct_map_install_info:
    resb DIRECT_MAP_INSTALL_INFO_size
alignb 16
direct_map_install_plan_scratch:
    resb PAGING_EDIT_PLAN_size
alignb 16
direct_map_install_lock:
    resq 1
alignb 16
alignb 16
address_space_build_ledger_range:
    resd 1
address_space_build_ledger_error:
    resd 1
alignb 16
address_space_build_owner_detail:
    resd 1
address_space_build_owner_owner:
    resd 1
address_space_build_owner_flags:
    resd 1
alignb 16
address_space_build_owner_probe_status:
    resd 1
alignb 16
address_space_build_owner_call_count:
    resd 1
alignb 16
address_space_build_owner_callback_result:
    resd 1
alignb 16
address_space_ledger_validator_seen:
    resq 1
address_space_ledger_cookie_seen:
    resq 1
address_space_ledger_pa_seen:
    resq 1
alignb 16
address_space_ledger_owner_seen:
    resd 1
address_space_ledger_flags_seen:
    resd 1
address_space_ledger_return_seen:
    resd 1
alignb 8
address_space_build_owner_pa:
    resq 1
alignb 16
address_space_build_stage:
    resd 1
alignb 16
alignb 16
alignb 16
boot_map_edit_context:
    resb PAGING_EDIT_CONTEXT_size
alignb 16
boot_map_commit_context:
    resb PAGING_COMMIT_CONTEXT_size
alignb 16
address_space_build_context_record:
    resb ADDRESS_SPACE_BUILD_CONTEXT_size
alignb 16
address_space_build_info_record:
    resb ADDRESS_SPACE_BUILD_INFO_size
alignb 16
address_space_activation_report_record:
    resb ADDRESS_SPACE_ACTIVATION_REPORT_size
alignb 16
kernel_process_direct_map_install_info:
    resb DIRECT_MAP_INSTALL_INFO_size
alignb 16
kernel_process_address_space_build_info:
    resb ADDRESS_SPACE_BUILD_INFO_size
alignb 16
alignb 8
kernel_root_resolver_context:
    resb DIRECT_MAP_RESOLVER_CONTEXT_size
alignb 8
address_space_activation_stage_record:
    resd 1
alignb 16
address_space_mapping_owner_context_record:
    resb ADDRESS_SPACE_MAPPING_OWNER_CONTEXT_size
alignb 16
inactive_root_smoke_target_info:
    resb PAGING_INFO_size
alignb 16
inactive_root_smoke_descriptor:
    resb PAGING_ROOT_DESCRIPTOR_size
alignb 16
global inactive_root_smoke_space_info
inactive_root_smoke_space_info:
    resb PAGING_SPACE_INFO_size
alignb 16
inactive_root_smoke_space_context:
    resb PAGING_SPACE_CONTEXT_size
alignb 16
inactive_root_smoke_mappings:
    resb (PAGING_SPACE_MAX_MAPPINGS * PAGING_SPACE_MAPPING_size)
alignb 16
boot_map_plan_info_record:
    resb BOOT_MAP_PLAN_INFO_size
boot_map_plan_info_record_end:
alignb 16
boot_map_install_info_record:
    resb BOOT_MAP_INSTALL_INFO_size
alignb 16
boot_map_context_record:
    resb BOOT_MAP_CONTEXT_size
boot_map_context_record_end:
alignb 16
boot_map_ranges:
    resb BOOT_MAP_MAX_RANGES * BOOT_MAP_RANGE_size
boot_map_ranges_end:
alignb 16
boot_map_install_lock:
    resq 1
alignb 16
kernel_stack_bottom:
    resb 16384
kernel_stack_top:
