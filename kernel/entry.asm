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
%include "include/fadt_info.inc"
%include "include/pci_info.inc"
%include "include/ext4_info.inc"
%include "include/madt_info.inc"
%include "include/mcfg_info.inc"
%include "include/aml_info.inc"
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
%include "include/irq_dispatch.inc"
%include "include/x86_64_descriptor.inc"
%include "include/ap_trampoline.inc"
%include "include/elf64.inc"

global kernel_entry
; Linked BSS extent certificate for the boot-map allocation proof.
global boot_map_plan_info_record
global boot_map_plan_info_record_end
global boot_map_context_record
global boot_map_context_record_end
global boot_map_ranges
global boot_map_ranges_end
global kernel_stack_bottom
global kernel_stack_top
global kernel_elf64_build_process_kernel_mappings
global kernel_user_exit_handler
EXTERN kernel_elf64_build_plan
EXTERN kernel_elf64_test_dynamic_plan
EXTERN kernel_elf64_copy_interpreter_path
EXTERN kernel_elf64_interpreter_plan_is_acceptable
EXTERN kernel_elf64_place_interpreter_plan
EXTERN ext4_map_extent_block
EXTERN ext4_read_inode_record
EXTERN ext4_read_original_range
EXTERN ext4_read_uses_disk
EXTERN ext4_directory_uses_disk
EXTERN ext4_read_cached_block
EXTERN ext4_validate_directory
EXTERN ext4_directory_stream_lookup
EXTERN ext4_namespace_build_metadata
EXTERN ext4_namespace_build_sparse_metadata
EXTERN ext4_namespace_build_demand_metadata
EXTERN ext4_discover_regular_row
EXTERN ext4_discover_directory_row
EXTERN ext4_discover_symlink_row
EXTERN ext4_reclaim_metadata_rows
EXTERN ext4_original_directory_block
EXTERN ext4_original_symlink_target
EXTERN ext4_symlink_metadata_target_valid
EXTERN ext4_original_directory_validate
EXTERN ext4_namespace_inode_referenced
EXTERN ext4_materialize_snapshot_row
EXTERN ext4_namespace_find
EXTERN ext4_canonical_entry
EXTERN ext4_original_canonical_entry
EXTERN ext4_namespace_lookup
EXTERN page_allocator_allocate
EXTERN page_allocator_release
EXTERN page_allocator_mapping_resolve_direct_alias
EXTERN kernel_elf64_build_page_plan
EXTERN kernel_elf64_combine_page_plans
EXTERN kernel_elf64_materialize_backing
EXTERN kernel_elf64_prepare_initial_stack
EXTERN kernel_elf64_append_process_reserves
EXTERN kernel_elf64_phdr_address
EXTERN kernel_elf64_prepare_linux_stack
EXTERN kernel_elf64_apply_relative_relocations
EXTERN kernel_elf64_initial_stack_rsp
EXTERN kernel_elf64_initial_stack_argv0
EXTERN kernel_elf64_initial_stack_diag_stage
EXTERN kernel_elf64_map_backing_smoke
EXTERN kernel_elf64_process_map_context
EXTERN kernel_elf64_process_state
EXTERN paging_space_seal_for_activation
EXTERN paging_root_set_switch_active_root
EXTERN paging_root_set_unregister_inactive
EXTERN kernel_elf64_process_map_diag_stage
EXTERN kernel_elf64_process_map_diag_segment
EXTERN kernel_elf64_process_map_diag_page
EXTERN kernel_elf64_process_map_diag_error
EXTERN kernel_elf64_process_map_diag_va
EXTERN kernel_elf64_process_map_diag_pa
EXTERN kernel_elf64_process_map_diag_space_error
EXTERN kernel_elf64_process_map_diag_reclaimed
EXTERN kernel_elf64_process_map_diag_leaked
EXTERN kernel_elf64_process_map_diag_tables
EXTERN kernel_elf64_test_image
EXTERN kernel_elf64_test_image_end
EXTERN page_access_owner_contains
global kernel_scheduler_report_ready
global ap_entry
global ap_startup_resource_request
global apic_info_record
global lapic_mapping_status
global paging_smp_info_record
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
global ap_startup_mtrr_raw
extern __bss_start
extern __bss_end
extern __kernel_memory_size
extern arch_init_descriptors
extern arch_init_ap_descriptors
extern arch_verify_user_descriptors
extern arch_init_syscall
extern ap_trampoline_validate_local_cache
extern arch_register_timer_irq_handler
extern arch_serial_init
extern arch_serial_write
extern arch_serial_write_bytes
extern arch_serial_write_hex64
extern kernel_breakpoint_count
extern kernel_breakpoint_test_rsp
extern kernel_breakpoint_test_rflags
extern kernel_scheduler_init
extern kernel_scheduler_ap_init
extern kernel_scheduler_ap_idle
extern kernel_scheduler_enabled
extern kernel_scheduler_tick
extern kernel_scheduler_ap_timer_tick
extern cpu_detect
extern acpi_discover
extern fadt_parse
extern pci_enumerate
extern pci_find_nvme
extern nvme_mapping_target_validate
extern pci_nvme_enable_dma
extern madt_parse
extern mcfg_parse
extern aml_inventory_system_tables
extern memory_map_inventory
extern memory_map_plan_usable
extern direct_map_plan_build
extern direct_map_validate_cache
extern direct_map_install
extern boot_map_target_validate
extern boot_map_plan_paging_detail
extern address_space_build_inactive
extern address_space_build_validate_mapping_owner
extern address_space_build_verify_boot_mappings
extern address_space_build_verify_direct_mappings
extern paging_space_validate_pair
extern paging_space_validate_ledger
extern page_allocator_mapping_resolve_direct_alias_one
extern address_space_build_seal
extern address_space_build_prepare_activation
extern direct_map_install_target_validate
extern direct_map_cache_failure_stage
extern direct_map_cache_inner_error
extern cache_policy_capture
extern boot_map_plan_build
extern boot_map_plan_failure_stage
extern boot_map_plan_helper_status
extern boot_map_plan_pages_diag
extern boot_map_plan_ranges_diag
extern boot_map_plan_tables_diag
extern boot_map_descriptor_diag_requested_base
extern boot_map_descriptor_diag_requested_length
extern boot_map_descriptor_diag_requested_type
extern boot_map_descriptor_diag_overlap_count
extern boot_map_descriptor_diag_type
extern boot_map_descriptor_diag_base
extern boot_map_descriptor_diag_length
extern boot_map_descriptor_diag_flags
extern page_allocator_init
extern page_allocator_runtime_smoke
extern page_allocator_inactive_root_smoke
extern page_allocator_inactive_mapping_smoke
extern page_allocator_validate_table_owner_claim
extern page_allocator_validate_table_owner
extern page_allocator_mapping_resolve_writable_alias
extern page_allocator_mapping_table_allocate
extern page_allocator_mapping_table_release
extern page_allocator_mapping_refresh_access
extern page_allocator_inactive_mapping_data_base
extern ap_trampoline_resources_runtime_smoke
extern ap_trampoline_resources_allocate
extern ap_trampoline_resources_map
extern ap_trampoline_resources_initialize
extern ap_trampoline_resources_bind
extern ap_trampoline_prepare
extern ap_trampoline_validate_page
extern ap_trampoline_validate_root
extern page_access_init
extern paging_space_init
extern paging_space_register_verified
extern paging_plan_map_4k
extern paging_commit_map_4k_guarded
extern paging_commit_map_full
extern paging_global_mutation_lock
extern paging_validate_uefi_table_owner
extern paging_resolve_uefi_identity
extern paging_capture_context
extern paging_walk_virtual
extern paging_guard_check_range
extern paging_resolve_uefi_identity
extern paging_uefi_resolver_diag_stage
extern paging_uefi_resolver_diag_descriptor_type
extern paging_uefi_resolver_diag_cover_found
extern paging_uefi_resolver_diag_cover_type
extern paging_uefi_resolver_diag_page
extern paging_uefi_resolver_diag_descriptor_attributes
extern paging_uefi_resolver_diag_cover_attributes
extern paging_root_set_init_active
extern paging_root_set_prepare_kernel_activation
extern paging_root_set_activate_kernel_root
extern direct_map_resolve_table
extern paging_validate_uefi_table_owner
extern paging_alias_guard_callback
extern mmio_registry_init
extern mmio_registry_claim
extern mmio_registry_authorize_mapping
extern cache_policy_range_is_uc
extern cache_policy_range_is_wb
extern paging_smp_init
extern paging_smp_set_ipi_sender
extern paging_smp_tlb_shootdown
extern paging_smp_find_cpu
extern paging_smp_bsp_root_handoff
extern paging_global_lock_try_acquire
extern paging_global_lock_release
extern apic_send_fixed_ipi
extern apic_send_tlb_ipi
extern paging_smp_init_failure_stage
extern paging_smp_init_failure_status
extern apic_probe_bsp
extern apic_prepare_startup_sequence
extern apic_send_init_sequence
extern apic_send_startup_sequence
extern lapic_validate_resource_ownership
extern lapic_mapping_target_validate

section .kernel_header progbits alloc noexec nowrite align=8
    dq KERNEL_IMAGE_MAGIC
    dd KERNEL_IMAGE_VERSION
    dd KERNEL_IMAGE_HEADER_SIZE
    dq kernel_entry
    dq __kernel_memory_size

section .text progbits alloc exec nowrite align=16

; Build supervisor mappings in a retained process root without activating it.
; RDI=target PAGING_INFO, RSI=PAGING_SPACE_INFO, RDX=PAGING_SPACE_CONTEXT,
; RCX=registered inactive descriptor, R8=shared LIFO table allocation context.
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
    mov [rel kernel_boot_info_pointer], r12

    ; Replace firmware descriptor tables before installing our own IDT.
    call arch_init_descriptors

    ; Optional COM1 diagnostics. The UART uses bounded polling and can be
    ; absent without affecting the normal boot path.
    call arch_serial_init
    lea rdi, [rel serial_kernel_start]
    call arch_serial_write
    lea rdi, [rel kernel_load_base_diagnostic]
    call arch_serial_write
    lea rdi, [rel kernel_entry]
    sub rdi, 0x1000
    call arch_serial_write_hex64

    ; Verify the exact DPL3 descriptors and the loaded BSP TSS/RSP0 stack.
    call arch_verify_user_descriptors
    test eax, eax
    jnz kernel_halt
    lea rdi, [rel serial_user_descriptors_ready]
    call arch_serial_write

    ; M227: enable the Linux x86-64 SYSCALL entry (EFER.SCE, STAR, LSTAR,
    ; SFMASK). CPL3 code now enters the kernel with the SYSCALL instruction.
    call arch_init_syscall
    lea rdi, [rel serial_syscall_ready]
    call arch_serial_write
    ; M234: measure the TSC rate against the PIT for clock_gettime.
    call time_calibrate_tsc
    ; M235: wall-clock base from the CMOS RTC (UTC, years 2000-2099).
    call time_read_rtc

    ; Read the architectural CPU capability leaves into a private kernel
    ; record. This is discovery only: no control registers are changed and no
    ; optional instruction set is enabled or executed by this routine.
    lea rdi, [rel cpu_info_record]
    call cpu_detect
    test eax, eax
    jnz kernel_halt
    lea rdi, [rel serial_cpu_discovery]
    call arch_serial_write

    ; Capture active CR0/CR3/CR4/EFER without changing them. The read-only
    ; walker is exercised below only after boot-info validation, using the
    ; constrained UEFI identity resolver for its page-table reads.
    lea rdi, [rel paging_info_record]
    lea rsi, [rel cpu_info_record]
    call paging_capture_context
    test eax, eax
    jnz .paging_context_unavailable
    lea rdi, [rel serial_paging_context_ready]
    call arch_serial_write
    jmp .paging_context_done
.paging_context_unavailable:
    lea rdi, [rel serial_paging_context_unavailable]
    call arch_serial_write
.paging_context_done:

    ; Refuse to use an unknown boot protocol version or malformed block
    ; before following any firmware-provided pointers from it.
    test r12, r12
    jz kernel_halt
    mov rax, [r12 + BI_MAGIC]
    mov rdx, BOOTINFO_MAGIC
    cmp rax, rdx
    jne kernel_halt
    cmp dword [r12 + BI_VERSION], BOOTINFO_VERSION
    jne kernel_halt
    cmp dword [r12 + BI_SIZE], BOOTINFO_SIZE
    jne kernel_halt
    cmp dword [r12 + BI_RESERVED], 0
    jne kernel_halt
    test qword [r12 + BI_FLAGS], BOOTINFO_FLAG_AP_TRAMPOLINE
    jz kernel_halt
    mov rax, [r12 + BI_AP_TRAMPOLINE_BASE]
    cmp rax, 0x1000
    jb kernel_halt
    test rax, 0xFFF
    jnz kernel_halt
    cmp rax, 0xFF000
    ja kernel_halt
    cmp qword [r12 + BI_AP_TRAMPOLINE_SIZE], AP_TRAMPOLINE_IMAGE_SIZE
    jne kernel_halt
    add rax, AP_TRAMPOLINE_IMAGE_SIZE
    jc kernel_halt
    cmp rax, 0x100000
    ja kernel_halt

    ; Construct a resolver cookie from the validated boot block and captured
    ; paging context. This relies on the inherited UEFI x64 boot-time identity
    ; mappings; this loader never calls SetVirtualAddressMap. The resolver
    ; restricts aliases to complete RAM pages passing its descriptor filters.
    mov [rel paging_uefi_resolver_context + PAGING_UEFI_RESOLVER_CONTEXT.boot_info], r12
    lea rax, [rel paging_info_record]
    mov [rel paging_uefi_resolver_context + PAGING_UEFI_RESOLVER_CONTEXT.paging_info], rax

    ; Prove the resolver can walk a known kernel BSS address. Require the
    ; returned translation to be identity, present, and supervisor-only.
    lea rdi, [rel paging_info_record]
    lea rsi, [rel paging_info_record]
    lea rdx, [rel paging_resolve_uefi_identity]
    lea rcx, [rel paging_uefi_resolver_context]
    lea r8, [rel paging_bootstrap_result_record]
    call paging_walk_virtual
    test eax, eax
    jnz .paging_resolver_walk_failed
    lea rax, [rel paging_info_record]
    cmp [rel paging_bootstrap_result_record + PAGING_RESULT.physical_address], rax
    jne .paging_resolver_translation_mismatch
    mov rax, [rel paging_bootstrap_result_record + PAGING_RESULT.effective_flags]
    test eax, PAGING_RESULT_PRESENT
    jz .paging_resolver_not_present
    test eax, PAGING_RESULT_USER
    jnz .paging_resolver_user_mapped
    or dword [rel paging_info_record + PAGING_INFO.flags], PAGING_FLAG_UEFI_IDENTITY_VALIDATED
    lea rdi, [rel serial_paging_resolver_ready]
    call arch_serial_write
    jmp .paging_resolver_done
.paging_resolver_walk_failed:
    mov eax, [rel paging_info_record + PAGING_INFO.last_error]
    cmp eax, PAGING_ERROR_RESOLVER
    je .paging_resolver_table_denied
    cmp eax, PAGING_ERROR_NOT_PRESENT
    je .paging_resolver_walk_not_present
    cmp eax, PAGING_ERROR_RESERVED
    je .paging_resolver_walk_reserved
    cmp eax, PAGING_ERROR_ALIGNMENT
    je .paging_resolver_walk_alignment
    cmp eax, PAGING_ERROR_UNSUPPORTED
    je .paging_resolver_walk_unsupported
    lea rdi, [rel serial_paging_resolver_walk_unknown]
    call arch_serial_write
    jmp .paging_resolver_done
.paging_resolver_table_denied:
    lea rdi, [rel serial_paging_resolver_table_denied]
    call arch_serial_write
    lea rdi, [rel serial_paging_resolver_diag_stage]
    call arch_serial_write
    mov edi, [rel paging_uefi_resolver_diag_stage]
    call arch_serial_write_hex64
    lea rdi, [rel serial_paging_resolver_diag_page]
    call arch_serial_write
    mov rdi, [rel paging_uefi_resolver_diag_page]
    call arch_serial_write_hex64
    lea rdi, [rel serial_paging_resolver_diag_descriptor_type]
    call arch_serial_write
    mov edi, [rel paging_uefi_resolver_diag_descriptor_type]
    call arch_serial_write_hex64
    lea rdi, [rel serial_paging_resolver_diag_descriptor_attributes]
    call arch_serial_write
    mov rdi, [rel paging_uefi_resolver_diag_descriptor_attributes]
    call arch_serial_write_hex64
    lea rdi, [rel serial_paging_resolver_diag_cover_found]
    call arch_serial_write
    mov edi, [rel paging_uefi_resolver_diag_cover_found]
    call arch_serial_write_hex64
    lea rdi, [rel serial_paging_resolver_diag_cover_type]
    call arch_serial_write
    mov edi, [rel paging_uefi_resolver_diag_cover_type]
    call arch_serial_write_hex64
    lea rdi, [rel serial_paging_resolver_diag_cover_attributes]
    call arch_serial_write
    mov rdi, [rel paging_uefi_resolver_diag_cover_attributes]
    call arch_serial_write_hex64
    jmp .paging_resolver_done
.paging_resolver_walk_not_present:
    lea rdi, [rel serial_paging_resolver_walk_not_present]
    call arch_serial_write
    jmp .paging_resolver_done
.paging_resolver_walk_reserved:
    lea rdi, [rel serial_paging_resolver_walk_reserved]
    call arch_serial_write
    jmp .paging_resolver_done
.paging_resolver_walk_alignment:
    lea rdi, [rel serial_paging_resolver_walk_alignment]
    call arch_serial_write
    jmp .paging_resolver_done
.paging_resolver_walk_unsupported:
    lea rdi, [rel serial_paging_resolver_walk_unsupported]
    call arch_serial_write
    jmp .paging_resolver_done
.paging_resolver_translation_mismatch:
    lea rdi, [rel serial_paging_resolver_translation_mismatch]
    call arch_serial_write
    jmp .paging_resolver_done
.paging_resolver_not_present:
    lea rdi, [rel serial_paging_resolver_leaf_not_present]
    call arch_serial_write
    jmp .paging_resolver_done
.paging_resolver_user_mapped:
    lea rdi, [rel serial_paging_resolver_user_accessible]
    call arch_serial_write
.paging_resolver_done:

    ; Build a bounded, read-only inventory of every valid UEFI memory range.
    ; Non-conventional types are reserved; conventional ranges are only
    ; allocator candidates. Explicit boot-owned overlays are recorded separately.
    mov rdi, r12
    lea rsi, [rel memory_map_info_record]
    lea rdx, [rel memory_map_ranges]
    mov ecx, MEMORY_MAP_MAX_RANGES
    lea r8, [rel memory_reservations]
    mov r9d, MEMORY_MAP_MAX_RESERVATIONS
    call memory_map_inventory
    test eax, eax
    jz .memory_map_unavailable
    mov rax, [rel memory_map_info_record + MEMORY_MAP_INFO.conventional_bytes]
    mov [r12 + BI_CONVENTIONAL_MEMORY_BYTES], rax
    mov eax, [rel memory_map_info_record + MEMORY_MAP_INFO.conventional_count]
    mov [r12 + BI_CONVENTIONAL_DESC_COUNT], eax
    mov dword [r12 + BI_RESERVED], 0
    test dword [rel memory_map_info_record + MEMORY_MAP_INFO.flags], MEMORY_MAP_FLAG_PARTIAL
    jnz .memory_map_partial

    lea rdi, [rel serial_memory_map_complete]
    call arch_serial_write
    ; Convert the complete typed inventory into sorted, page-aligned candidate
    ; ranges after subtracting every reserved descriptor and all boot overlays.
    ; This is a plan only; the kernel still does not hand out physical pages.
    lea rdi, [rel memory_map_info_record]
    lea rsi, [rel memory_usable_info_record]
    lea rdx, [rel memory_usable_ranges]
    mov ecx, MEMORY_USABLE_MAX_RANGES
    call memory_map_plan_usable
    test eax, eax
    jz .memory_usable_unavailable
    lea rdi, [rel serial_memory_usable_complete]
    call arch_serial_write
    ; Build a prospective high-half direct-map layout for WB-eligible,
    ; allocator-managed RAM. This records candidate VAs only: it does not
    ; install PTEs, register access windows, or authorize dereferencing them.
    lea rdi, [rel serial_direct_map_plan_start]
    call arch_serial_write
    mov edi, [rel memory_usable_info_record + MEMORY_USABLE_INFO.output_count]
    call arch_serial_write_hex64
    lea rdi, [rel paging_info_record]
    lea rsi, [rel memory_usable_info_record]
    lea rdx, [rel direct_map_info_record]
    lea rcx, [rel direct_map_ranges]
    mov r8d, DIRECT_MAP_MAX_RANGES
    call direct_map_plan_build
    test eax, eax
    jnz .direct_map_unavailable
    lea rdi, [rel serial_direct_map_planned]
    call arch_serial_write
    ; UEFI WB capability attributes are only an eligibility hint. Capture the
    ; live PAT/MTRR state read-only and prove effective WB for every planned
    ; allocator interval before a future PTE installer is allowed to proceed.
    lea rdi, [rel serial_direct_map_cache_verify_start]
    call arch_serial_write
    lea rdi, [rel cpu_info_record]
    lea rsi, [rel paging_info_record]
    lea rdx, [rel cache_policy_info_record]
    lea rcx, [rel cache_mtrr_ranges]
    mov r8d, CACHE_POLICY_MAX_VARIABLE_MTRRS
    call cache_policy_capture
    test eax, eax
    jnz .direct_map_cache_capture_unavailable
    lea rdi, [rel direct_map_info_record]
    lea rsi, [rel cache_policy_info_record]
    call direct_map_validate_cache
    test eax, eax
    jnz .direct_map_cache_validate_unavailable
    lea rdi, [rel serial_direct_map_cache_verified]
    call arch_serial_write

    ; Discover ACPI and parse the MADT before paging_smp_init consumes the
    ; processor topology. This ordering is required: the SMP coordinator must
    ; never be initialized from the still-zero BSS MADT record. Both operations
    ; are read-only and are gated by the validated firmware memory-map inventory.
    ; Parse the firmware ACPI root pointer before any device-specific driver
    ; work. The saved UEFI memory map is passed so each RSDP/root/child table
    ; range is checked against ACPI Reclaim/NVS descriptors before dereference.
    lea rdi, [rel serial_acpi_discovery_start]
    call arch_serial_write
    mov rdi, [r12 + BI_ACPI_RSDP]
    lea rsi, [rel acpi_info_record]
    mov rdx, [r12 + BI_MEMORY_MAP]
    mov rcx, [r12 + BI_MEMORY_MAP_SIZE]
    mov r8, [r12 + BI_MEMORY_DESCRIPTOR_SIZE]
    call acpi_discover
    test dword [rel acpi_info_record + ACPI_INFO.flags], (1 << ACPI_FLAG_ROOT_VALID)
    jz .acpi_unavailable
    lea rdi, [rel serial_acpi_discovery]
    call arch_serial_write
.acpi_unavailable:

    ; Parse the validated MADT into a bounded CPU / I/O APIC / IRQ-override
    ; inventory. This is discovery only; interrupt controllers remain disabled.
    mov rdi, [rel acpi_info_record + ACPI_INFO.madt_address]
    test rdi, rdi
    jz .madt_unavailable
    lea rsi, [rel madt_info_record]
    call madt_parse
    test eax, eax
    jnz .madt_invalid
    lea rdi, [rel serial_madt_discovery]
    call arch_serial_write
    jmp .madt_done
.madt_invalid:
    lea rdi, [rel serial_madt_invalid]
    call arch_serial_write
    jmp .madt_done
.madt_unavailable:
    lea rdi, [rel serial_madt_unavailable]
    call arch_serial_write
.madt_done:

    ; Inventory PCI functions using configuration mechanism #1. The scan only
    ; reads configuration space and never enables bus mastering or changes BARs.
    lea rdi, [rel pci_info_record]
    call pci_enumerate
    lea rdi, [rel serial_pci_discovery]
    call arch_serial_write

    ; Stage 5 (M218): locate the NVMe controller and report its BAR0. This
    ; is read-only discovery. M219 runs it before the MMIO registry exists so
    ; the BAR0 register pages can be claimed alongside the LAPIC page.
    lea rdi, [rel pci_info_record]
    lea rsi, [rel nvme_info_record]
    call pci_find_nvme
    test eax, eax
    jz .nvme_discovery_absent
    lea rdi, [rel serial_nvme_found]
    call arch_serial_write
    lea rdi, [rel serial_nvme_bar0]
    call arch_serial_write
    mov rdi, [rel nvme_info_record + PCI_NVME_INFO.bar0_physical]
    call arch_serial_write_hex64
    jmp .nvme_discovery_done
.nvme_discovery_absent:
    lea rdi, [rel serial_nvme_absent]
    call arch_serial_write
.nvme_discovery_done:

    ; Construct the initial closed-world page-table root inventory from the
    ; firmware-inherited CR3 root. The UEFI memory-map owner callback accepts
    ; only retained LoaderData/BootServicesData table pages; if firmware used
    ; any other provenance, initialization fails closed and MMIO stays off.
    lea rax, [rel paging_root_set_info_record]
    mov [rel paging_root_set_init_context_record + PAGING_ROOT_SET_INIT_CONTEXT.root_set], rax
    lea rax, [rel paging_root_descriptors]
    mov [rel paging_root_set_init_context_record + PAGING_ROOT_SET_INIT_CONTEXT.roots_pointer], rax
    lea rax, [rel paging_info_record]
    mov [rel paging_root_set_init_context_record + PAGING_ROOT_SET_INIT_CONTEXT.paging_info], rax
    lea rax, [rel paging_resolve_uefi_identity]
    mov [rel paging_root_set_init_context_record + PAGING_ROOT_SET_INIT_CONTEXT.table_resolver], rax
    lea rax, [rel paging_uefi_resolver_context]
    mov [rel paging_root_set_init_context_record + PAGING_ROOT_SET_INIT_CONTEXT.resolver_cookie], rax
    lea rax, [rel paging_validate_uefi_table_owner]
    mov [rel paging_root_set_init_context_record + PAGING_ROOT_SET_INIT_CONTEXT.table_owner_validator], rax
    lea rax, [rel memory_map_info_record]
    mov [rel paging_root_set_init_context_record + PAGING_ROOT_SET_INIT_CONTEXT.owner_cookie], rax
    mov dword [rel paging_root_set_init_context_record + PAGING_ROOT_SET_INIT_CONTEXT.flags], PAGING_ROOT_SET_INIT_CONTEXT_VALID
    lea rdi, [rel serial_paging_root_inventory_init_start]
    call arch_serial_write
    lea rdi, [rel paging_root_set_init_context_record]
    call paging_root_set_init_active
    mov [rel paging_root_set_init_status], eax
    test eax, eax
    jnz .paging_root_set_init_unavailable

    ; The validate-only alias-guard operation walks every present page-table
    ; structure and proves each table page's ownership before sealing the root
    ; inventory. [0,0) is used as an empty scan interval: no mapping is claimed.
    lea rax, [rel paging_root_set_info_record]
    mov [rel paging_alias_guard_context_record + PAGING_ALIAS_GUARD_CONTEXT.root_set], rax
    mov dword [rel paging_alias_guard_context_record + PAGING_ALIAS_GUARD_CONTEXT.visit_limit], PAGING_ALIAS_GUARD_MAX_TABLES
    mov dword [rel paging_alias_guard_context_record + PAGING_ALIAS_GUARD_CONTEXT.flags], PAGING_ALIAS_GUARD_CONTEXT_VALID
    lea rdi, [rel serial_paging_root_inventory_scanning]
    call arch_serial_write
    mov edi, 3
    xor esi, esi
    xor edx, edx
    lea rcx, [rel cache_policy_info_record]
    lea r8, [rel paging_alias_guard_context_record]
    call paging_alias_guard_callback
    mov [rel paging_root_set_scan_status], eax
    cmp eax, 1
    jne .paging_root_set_scan_unavailable

    ; The validated MADT and sealed root inventory seed an owner-aware CPU
    ; coordinator. Only the BSP is online; APs stay offline until a separate
    ; local-APIC/IDT bring-up path installs the TLB IPI transport.
    lea rax, [rel madt_info_record]
    mov [rel paging_smp_init_context_record + PAGING_SMP_INIT_CONTEXT.madt_info], rax
    lea rax, [rel paging_smp_info_record]
    mov [rel paging_smp_init_context_record + PAGING_SMP_INIT_CONTEXT.smp_info], rax
    lea rax, [rel paging_smp_cpu_records]
    mov [rel paging_smp_init_context_record + PAGING_SMP_INIT_CONTEXT.cpus_pointer], rax
    mov dword [rel paging_smp_init_context_record + PAGING_SMP_INIT_CONTEXT.capacity], PAGING_SMP_MAX_CPUS
    mov dword [rel paging_smp_init_context_record + PAGING_SMP_INIT_CONTEXT.flags], PAGING_SMP_INIT_CONTEXT_VALID
    lea rax, [rel paging_root_set_info_record]
    mov [rel paging_smp_init_context_record + PAGING_SMP_INIT_CONTEXT.root_set], rax
    lea rdi, [rel paging_smp_init_context_record]
    call paging_smp_init
    mov [rel paging_smp_init_status], eax
    test eax, eax
    jz .paging_smp_initialized
    lea rdi, [rel serial_paging_smp_init_failed]
    call arch_serial_write
    mov edi, [rel paging_smp_init_status]
    call arch_serial_write_hex64
    lea rdi, [rel serial_paging_smp_init_stage]
    call arch_serial_write
    mov edi, [rel paging_smp_init_failure_stage]
    call arch_serial_write_hex64
    jmp .paging_smp_unavailable
.paging_smp_initialized:

    ; Read-only BSP APIC preflight: verify CPUID APIC/MSR features, IA32_APIC_BASE,
    ; current APIC mode, the MADT local-APIC address, and exactly one enabled BSP
    ; processor record. This does not enable the APIC, map its registers, or send IPIs.
    lea rdi, [rel cpu_info_record]
    lea rsi, [rel madt_info_record]
    lea rdx, [rel apic_info_record]
    call apic_probe_bsp
    mov [rel apic_probe_status], eax
    test eax, eax
    jnz .apic_probe_unavailable
    lea rdi, [rel serial_apic_probe_ready]
    call arch_serial_write

    ; Prove that the MADT's LAPIC register page has one exclusive UC MMIO
    ; owner in the complete UEFI inventory. The validator itself is
    ; metadata-only; the later guarded transaction separately publishes the
    ; exclusive registry claim. No page-table mapping or APIC register access
    ; is performed in this startup stage.
    lea rdi, [rel madt_info_record]
    lea rsi, [rel memory_map_info_record]
    call lapic_validate_resource_ownership
    mov [rel lapic_ownership_status], eax
    test eax, eax
    jz .lapic_ownership_unavailable
    lea rdi, [rel serial_lapic_ownership_ready]
    call arch_serial_write
    jmp .apic_probe_done
.lapic_ownership_unavailable:
    lea rdi, [rel serial_lapic_ownership_unavailable]
    call arch_serial_write
    jmp .apic_probe_done
.apic_probe_unavailable:
    mov dword [rel lapic_ownership_status], 0
    lea rdi, [rel serial_apic_probe_unavailable]
    call arch_serial_write
.apic_probe_done:

    ; Only after both the complete root scan and SMP coordinator publication
    ; succeed is the MMIO ownership registry initialized. The BSP LAPIC page
    ; is claimed below under the alias guard; no ECAM/device aperture is mapped.
    lea rdi, [rel mmio_registry_info_record]
    lea rsi, [rel mmio_registry_entries]
    mov edx, MMIO_REGISTRY_MAX_ENTRIES
    call mmio_registry_init
    mov [rel mmio_registry_init_status], eax
    test eax, eax
    jnz .mmio_registry_unavailable
    lea rdi, [rel serial_paging_root_inventory_ready]
    call arch_serial_write
    lea rdi, [rel serial_mmio_registry_ready]
    call arch_serial_write

    ; Claim the BSP Local APIC page only after the metadata ownership proof
    ; and registry initialization. BEGIN scans every sealed root and retains
    ; the global mutation lock; the registry claim is published under that
    ; exact no-alias transaction, then END releases the lock.
    cmp dword [rel lapic_ownership_status], 1
    jne .lapic_claim_skipped
    cmp dword [rel apic_info_record + APIC_INFO.mode], APIC_MODE_XAPIC
    jne .lapic_claim_x2apic
    mov edi, 1
    mov rsi, [rel apic_info_record + APIC_INFO.local_apic_base]
    mov edx, 4096
    lea rcx, [rel cache_policy_info_record]
    lea r8, [rel paging_alias_guard_context_record]
    call paging_alias_guard_callback
    mov [rel lapic_alias_guard_begin_status], eax
    cmp eax, 1
    jne .lapic_claim_unavailable

    lea rdi, [rel mmio_registry_info_record]
    mov rsi, [rel apic_info_record + APIC_INFO.local_apic_base]
    mov edx, 4096
    mov ecx, 0x4C415049             ; stable BSP Local APIC owner key ("LAPI")
    mov r8d, MMIO_RESOURCE_KIND_LAPIC
    lea r9, [rel lapic_mmio_handle]
    call mmio_registry_claim
    mov [rel lapic_registry_claim_status], eax

    ; Pre-authorize the exact future 4-KiB supervisor RW/NX PAT-index-3
    ; mapping while the same guard transaction is held. The registry verifies
    ; the live handle; the cache-policy verifier independently proves PAT[3]
    ; and MTRR resolve the complete leaf to UC. No PTE is written here.
    cmp dword [rel lapic_registry_claim_status], MMIO_REGISTRY_STATUS_OK
    jne .lapic_mapping_policy_done
    lea rdi, [rel mmio_registry_info_record]
    lea rsi, [rel lapic_mmio_handle]
    mov rdx, [rel apic_info_record + APIC_INFO.local_apic_base]
    mov ecx, 4096
    mov r8d, (PAGING_MAP_FLAG_WRITE | PAGING_MAP_FLAG_NX | PAGING_MAP_FLAG_PWT | PAGING_MAP_FLAG_PCD)
    lea r9, [rel cache_policy_info_record]
    call mmio_registry_authorize_mapping
    mov [rel lapic_mapping_authorization_status], eax
    test eax, eax
    jnz .lapic_mapping_policy_done
    lea rdi, [rel cache_policy_info_record]
    mov rsi, [rel apic_info_record + APIC_INFO.local_apic_base]
    mov edx, 4096
    call cache_policy_range_is_uc
    mov [rel lapic_cache_uc_status], eax
    test eax, eax
    jnz .lapic_mapping_policy_done
    mov dword [rel lapic_mapping_policy_status], 1
.lapic_mapping_policy_done:

    ; END must match the exact BEGIN tuple even when the registry claim fails.
    mov edi, 2
    mov rsi, [rel apic_info_record + APIC_INFO.local_apic_base]
    mov edx, 4096
    lea rcx, [rel cache_policy_info_record]
    lea r8, [rel paging_alias_guard_context_record]
    call paging_alias_guard_callback
    mov [rel lapic_alias_guard_end_status], eax
    cmp eax, 1
    jne .lapic_claim_transaction_fatal
    cmp dword [rel lapic_registry_claim_status], MMIO_REGISTRY_STATUS_OK
    jne .lapic_claim_unavailable
    mov dword [rel lapic_claim_status], 1
    lea rdi, [rel serial_lapic_claim_ready]
    call arch_serial_write
    cmp dword [rel lapic_mapping_policy_status], 1
    jne .lapic_mapping_policy_unavailable
    lea rdi, [rel serial_lapic_mapping_policy_ready]
    call arch_serial_write
    jmp .paging_root_set_done

.lapic_mapping_policy_unavailable:
    lea rdi, [rel serial_lapic_mapping_policy_unavailable]
    call arch_serial_write
    jmp .paging_root_set_done

.lapic_claim_transaction_fatal:
    ; A failed END deliberately retains the global lock. Continuing could
    ; deadlock or violate the serialized page-table/registry mutation model.
    lea rdi, [rel serial_lapic_claim_fatal]
    call arch_serial_write
    cli
.lapic_claim_fatal_halt:
    hlt
    jmp .lapic_claim_fatal_halt

.lapic_claim_unavailable:
    mov dword [rel lapic_claim_status], 0
    lea rdi, [rel serial_lapic_claim_unavailable]
    call arch_serial_write
    jmp .paging_root_set_done

.lapic_claim_x2apic:
    ; x2APIC uses MSR access and must not claim or map the legacy MMIO page.
    mov dword [rel lapic_claim_status], 0
    mov dword [rel lapic_mapping_policy_status], 0
    lea rdi, [rel serial_lapic_x2apic_no_mmio]
    call arch_serial_write
    jmp .paging_root_set_done

.lapic_claim_skipped:
    mov dword [rel lapic_claim_status], 0
    lea rdi, [rel serial_lapic_claim_skipped]
    call arch_serial_write
    jmp .paging_root_set_done
.paging_root_set_init_unavailable:
    lea rdi, [rel serial_paging_root_inventory_unavailable]
    call arch_serial_write
    jmp .paging_root_set_done
.paging_root_set_scan_unavailable:
    lea rdi, [rel serial_paging_root_inventory_unavailable]
    call arch_serial_write
    jmp .paging_root_set_done
.paging_smp_unavailable:
    lea rdi, [rel serial_paging_smp_unavailable]
    call arch_serial_write
    jmp .paging_root_set_done
.mmio_registry_unavailable:
    lea rdi, [rel serial_mmio_registry_unavailable]
    call arch_serial_write
.paging_root_set_done:

    ; M219: claim the first two NVMe BAR0 pages (controller registers and the
    ; admin doorbells) as exclusive UC MMIO. Like the LAPIC claim, the registry
    ; entry is published inside an exact alias-guard transaction and the future
    ; supervisor RW/NX/UC mapping is pre-authorized. Nothing is mapped and no
    ; controller register is touched here.
    mov dword [rel nvme_claim_status], 0
    test dword [rel mmio_registry_info_record + MMIO_REGISTRY_INFO.flags], MMIO_REGISTRY_FLAG_READY
    jz .nvme_claim_skipped
    mov rax, [rel nvme_info_record + PCI_NVME_INFO.bar0_physical]
    test rax, rax
    jz .nvme_claim_skipped
    test eax, 0xFFF
    jnz .nvme_claim_unavailable_no_guard
    mov edi, 1
    mov rsi, [rel nvme_info_record + PCI_NVME_INFO.bar0_physical]
    mov edx, NVME_CLAIM_BYTES
    lea rcx, [rel cache_policy_info_record]
    lea r8, [rel paging_alias_guard_context_record]
    call paging_alias_guard_callback
    mov [rel nvme_guard_begin_status], eax
    cmp eax, 1
    jne .nvme_claim_unavailable_no_guard

    lea rdi, [rel mmio_registry_info_record]
    mov rsi, [rel nvme_info_record + PCI_NVME_INFO.bar0_physical]
    mov edx, NVME_CLAIM_BYTES
    mov ecx, 0x454D564E             ; stable NVMe controller owner key ("NVME")
    mov r8d, MMIO_RESOURCE_KIND_OTHER
    lea r9, [rel nvme_mmio_handle]
    call mmio_registry_claim
    mov [rel nvme_registry_claim_status], eax
    test eax, eax
    jnz .nvme_claim_end
    lea rdi, [rel mmio_registry_info_record]
    lea rsi, [rel nvme_mmio_handle]
    mov rdx, [rel nvme_info_record + PCI_NVME_INFO.bar0_physical]
    mov ecx, NVME_CLAIM_BYTES
    mov r8d, (PAGING_MAP_FLAG_WRITE | PAGING_MAP_FLAG_NX | PAGING_MAP_FLAG_PWT | PAGING_MAP_FLAG_PCD)
    lea r9, [rel cache_policy_info_record]
    call mmio_registry_authorize_mapping
    mov [rel nvme_mapping_authorization_status], eax
    test eax, eax
    jnz .nvme_claim_end
    lea rdi, [rel cache_policy_info_record]
    mov rsi, [rel nvme_info_record + PCI_NVME_INFO.bar0_physical]
    mov edx, NVME_CLAIM_BYTES
    call cache_policy_range_is_uc
    mov [rel nvme_mapping_authorization_status], eax
.nvme_claim_end:
    mov edi, 2
    mov rsi, [rel nvme_info_record + PCI_NVME_INFO.bar0_physical]
    mov edx, NVME_CLAIM_BYTES
    lea rcx, [rel cache_policy_info_record]
    lea r8, [rel paging_alias_guard_context_record]
    call paging_alias_guard_callback
    cmp eax, 1
    jne .lapic_claim_transaction_fatal
    cmp dword [rel nvme_registry_claim_status], MMIO_REGISTRY_STATUS_OK
    jne .nvme_claim_unavailable_no_guard
    cmp dword [rel nvme_mapping_authorization_status], MMIO_REGISTRY_STATUS_OK
    jne .nvme_claim_unavailable_no_guard
    mov dword [rel nvme_claim_status], 1
    lea rdi, [rel serial_nvme_claim_ready]
    call arch_serial_write
    jmp .nvme_claim_done
.nvme_claim_unavailable_no_guard:
    lea rdi, [rel serial_nvme_claim_unavailable]
    call arch_serial_write
    mov edi, [rel nvme_registry_claim_status]
    shl rdi, 32
    or edi, [rel nvme_guard_begin_status]
    call arch_serial_write_hex64
    jmp .nvme_claim_done
.nvme_claim_skipped:
    lea rdi, [rel serial_nvme_claim_skipped]
    call arch_serial_write
.nvme_claim_done:

    ; Construct a page-granular identity plan for everything required to keep
    ; executing after a future CR3 transition: W^X kernel sections, boot-info,
    ; the saved UEFI map, ACPI RAM, and a UC framebuffer mapping. This is still
    ; a plan only: no inactive root is yet created or installed here.
    mov [rel boot_map_context_record + BOOT_MAP_CONTEXT.boot_info], r12
    lea rax, [rel memory_map_info_record]
    mov [rel boot_map_context_record + BOOT_MAP_CONTEXT.memory_map_info], rax
    lea rax, [rel cache_policy_info_record]
    mov [rel boot_map_context_record + BOOT_MAP_CONTEXT.cache_policy_info], rax
    lea rax, [rel paging_info_record]
    mov [rel boot_map_context_record + BOOT_MAP_CONTEXT.target_paging_info], rax
    lea rax, [rel boot_map_plan_info_record]
    mov [rel boot_map_context_record + BOOT_MAP_CONTEXT.plan_info], rax
    lea rax, [rel boot_map_ranges]
    mov [rel boot_map_context_record + BOOT_MAP_CONTEXT.ranges_pointer], rax
    mov dword [rel boot_map_context_record + BOOT_MAP_CONTEXT.ranges_capacity], BOOT_MAP_MAX_RANGES
    mov dword [rel boot_map_context_record + BOOT_MAP_CONTEXT.flags], BOOT_MAP_CONTEXT_VALID
    lea rdi, [rel boot_map_context_record]
    call boot_map_plan_build
    mov [rel boot_map_plan_status], eax
    test eax, eax
    jz .boot_map_plan_ready
    lea rdi, [rel serial_boot_map_plan_status]
    call arch_serial_write
    mov edi, [rel boot_map_plan_status]
    call arch_serial_write_hex64
    lea rdi, [rel serial_boot_map_plan_stage]
    call arch_serial_write
    mov edi, [rel boot_map_plan_failure_stage]
    call arch_serial_write_hex64
    lea rdi, [rel serial_boot_map_helper_status]
    call arch_serial_write
    mov edi, [rel boot_map_plan_helper_status]
    call arch_serial_write_hex64
    lea rdi, [rel serial_boot_map_pages]
    call arch_serial_write
    mov rdi, [rel boot_map_plan_pages_diag]
    call arch_serial_write_hex64
    lea rdi, [rel serial_boot_map_ranges]
    call arch_serial_write
    mov edi, [rel boot_map_plan_ranges_diag]
    call arch_serial_write_hex64
    lea rdi, [rel serial_boot_map_table_pages]
    call arch_serial_write
    mov rdi, [rel boot_map_plan_tables_diag]
    call arch_serial_write_hex64
    cmp dword [rel boot_map_plan_failure_stage], 8
    jne .boot_map_plan_unavailable
    lea rdi, [rel serial_boot_map_framebuffer_base]
    call arch_serial_write
    mov rdi, [r12 + BI_FRAMEBUFFER_BASE]
    call arch_serial_write_hex64
    lea rdi, [rel serial_boot_map_framebuffer_size]
    call arch_serial_write
    mov rdi, [r12 + BI_FRAMEBUFFER_SIZE]
    call arch_serial_write_hex64
    lea rdi, [rel serial_boot_map_descriptor_requested_type]
    call arch_serial_write
    mov edi, [rel boot_map_descriptor_diag_requested_type]
    call arch_serial_write_hex64
    lea rdi, [rel serial_boot_map_descriptor_overlap_count]
    call arch_serial_write
    mov edi, [rel boot_map_descriptor_diag_overlap_count]
    call arch_serial_write_hex64
    lea rdi, [rel serial_boot_map_descriptor_candidate_type]
    call arch_serial_write
    mov edi, [rel boot_map_descriptor_diag_type]
    call arch_serial_write_hex64
    lea rdi, [rel serial_boot_map_descriptor_candidate_base]
    call arch_serial_write
    mov rdi, [rel boot_map_descriptor_diag_base]
    call arch_serial_write_hex64
    lea rdi, [rel serial_boot_map_descriptor_candidate_length]
    call arch_serial_write
    mov rdi, [rel boot_map_descriptor_diag_length]
    call arch_serial_write_hex64
    lea rdi, [rel serial_boot_map_descriptor_candidate_flags]
    call arch_serial_write
    mov edi, [rel boot_map_descriptor_diag_flags]
    call arch_serial_write_hex64
    jmp .boot_map_plan_unavailable
.boot_map_plan_ready:
    lea rdi, [rel serial_boot_map_planned]
    call arch_serial_write
    jmp .boot_map_plan_done
.boot_map_plan_unavailable:
    lea rdi, [rel serial_boot_map_unavailable]
    call arch_serial_write
.boot_map_plan_done:
    jmp .direct_map_done
.direct_map_cache_capture_unavailable:
    mov [rel direct_map_cache_capture_status], eax
    lea rdi, [rel serial_direct_map_cache_capture_failed]
    call arch_serial_write
    mov edi, [rel direct_map_cache_capture_status]
    call arch_serial_write_hex64
    jmp .direct_map_done
.direct_map_cache_validate_unavailable:
    lea rdi, [rel serial_direct_map_cache_validate_failed]
    call arch_serial_write
    mov edi, [rel direct_map_info_record + DIRECT_MAP_INFO.last_error]
    call arch_serial_write_hex64
    lea rdi, [rel serial_direct_map_cache_failure_stage]
    call arch_serial_write
    mov edi, [rel direct_map_cache_failure_stage]
    call arch_serial_write_hex64
    lea rdi, [rel serial_direct_map_cache_inner_error]
    call arch_serial_write
    mov edi, [rel direct_map_cache_inner_error]
    call arch_serial_write_hex64
    jmp .direct_map_done
.direct_map_unavailable:
    lea rdi, [rel serial_direct_map_unavailable]
    call arch_serial_write
    mov edi, [rel direct_map_info_record + DIRECT_MAP_INFO.last_error]
    call arch_serial_write_hex64
.direct_map_done:
    ; Initialize the bounded metadata allocator from the validated plan. This
    ; copies only numeric physical extents into kernel BSS and starts an empty
    ; owner ledger; it does not access or map any candidate physical page.
    lea rdi, [rel memory_usable_info_record]
    lea rsi, [rel page_allocator_info_record]
    lea rdx, [rel page_allocator_free_ranges]
    mov ecx, PAGE_ALLOCATOR_MAX_FREE_RANGES
    lea r8, [rel page_allocator_owners]
    mov r9d, PAGE_ALLOCATOR_MAX_OWNERS
    call page_allocator_init
    test eax, eax
    jz .page_allocator_unavailable
    lea rdi, [rel serial_page_allocator_ready]
    call arch_serial_write
    ; Exercise the assembled allocation/release API after the SMP mutation lock
    ; and root inventory are ready, but before page_access_init snapshots the
    ; allocator generation. The smoke test never touches returned page contents.
    lea rdi, [rel page_allocator_info_record]
    call page_allocator_runtime_smoke
    mov [rel page_allocator_runtime_smoke_status], eax
    test eax, eax
    jnz .page_allocator_runtime_smoke_failed
    lea rdi, [rel serial_page_allocator_runtime_smoke_ready]
    call arch_serial_write
    jmp .page_allocator_runtime_smoke_done
.page_allocator_runtime_smoke_failed:
    lea rdi, [rel serial_page_allocator_runtime_smoke_failed]
    call arch_serial_write
    mov edi, [rel page_allocator_runtime_smoke_status]
    call arch_serial_write_hex64
.page_allocator_runtime_smoke_done:
    ; Exercise the BSP AP resource reservation transaction against the same
    ; live allocator before page_access_init snapshots its final generation.
    ; This only reserves/releases numeric physical ownership; it does not map,
    ; initialize, launch, or otherwise access an AP resource.
    cmp dword [rel page_allocator_runtime_smoke_status], 0
    jne .ap_resource_runtime_smoke_prerequisite_failed
    lea rdi, [rel page_allocator_info_record]
    lea rsi, [rel ap_resource_runtime_smoke_record]
    lea rdx, [rel ap_resource_runtime_smoke_request]
    lea rcx, [rel page_access_info_record]
    lea r8, [rel page_access_ranges]
    mov r9d, [rel paging_info_record + PAGING_INFO.virtual_address_bits]
    call ap_trampoline_resources_runtime_smoke
    mov [rel ap_resource_runtime_smoke_status], eax
    test eax, eax
    jnz .ap_resource_runtime_smoke_failed
    lea rdi, [rel serial_ap_resource_runtime_smoke_ready]
    call arch_serial_write
    lea rdi, [rel serial_ap_resource_zero_gate_ready]
    call arch_serial_write
    jmp .ap_resource_runtime_smoke_done
.ap_resource_runtime_smoke_prerequisite_failed:
    mov dword [rel ap_resource_runtime_smoke_status], 0x100
    jmp .ap_resource_runtime_smoke_failed
.ap_resource_runtime_smoke_failed:
    lea rdi, [rel serial_ap_resource_runtime_smoke_failed]
    call arch_serial_write
    mov edi, [rel ap_resource_runtime_smoke_status]
    call arch_serial_write_hex64
.ap_resource_runtime_smoke_done:
    ; Reserve distinct long-lived stack and CPU-local extents for every
    ; enabled non-BSP MADT processor before page_access_init snapshots the
    ; allocator generation. These pages are not mapped or launched here.
    cmp dword [rel apic_info_record + APIC_INFO.ap_candidate_count], 0
    jne .ap_startup_resource_find
    mov dword [rel ap_startup_resource_slot_count], 0
    lea rdi, [rel serial_ap_startup_resources_skipped]
    call arch_serial_write
    lea rdi, [rel serial_ap_resource_batch_ready]
    call arch_serial_write
    xor edi, edi
    call arch_serial_write_hex64
    jmp .ap_startup_resource_gate

.ap_startup_resource_find:
    mov rbx, [rel apic_info_record + APIC_INFO.madt_info]
    test rbx, rbx
    jz .ap_startup_resource_invalid
    mov r13d, [rbx + MADT_INFO.processor_count]
    xor r14d, r14d                 ; MADT processor index
    xor r15d, r15d                 ; retained AP resource slot count
.ap_startup_resource_find_loop:
    cmp r14d, r13d
    jae .ap_startup_resource_all_reserved
    mov rax, r14
    shl rax, 4
    lea rdx, [rbx + MADT_INFO_PROCESSORS_OFFSET + rax]
    test dword [rdx + 8], 1
    jz .ap_startup_resource_find_next
    mov eax, [rdx + 4]
    cmp eax, [rel apic_info_record + APIC_INFO.bsp_apic_id]
    je .ap_startup_resource_find_next
    cmp r15d, (PAGING_SMP_MAX_CPUS - 1)
    jae .ap_startup_resource_invalid
    jmp .ap_startup_resource_found
.ap_startup_resource_find_next:
    inc r14d
    jmp .ap_startup_resource_find_loop

.ap_startup_resource_found:
    mov [rel apic_init_target_id], eax
    ; The canonical placeholder contributes a nonzero 16-byte-aligned
    ; object offset. The AP CPU-local ABI contains qword state and its
    ; scheduler initializer requires a 16-byte-aligned object base.
    mov dword [rel ap_startup_resource_record + AP_TRAMPOLINE_RESOURCE_RECORD.state], AP_TRAMPOLINE_RESOURCE_STATE_EMPTY
    mov dword [rel ap_startup_resource_record + AP_TRAMPOLINE_RESOURCE_RECORD.flags], AP_TRAMPOLINE_RESOURCE_FLAG_VALID
    mov [rel ap_startup_resource_record + AP_TRAMPOLINE_RESOURCE_RECORD.apic_id], eax
    mov dword [rel ap_startup_resource_record + AP_TRAMPOLINE_RESOURCE_RECORD.last_error], AP_TRAMPOLINE_RESOURCE_STATUS_OK
    mov eax, r15d
    inc eax
    mov [rel ap_startup_resource_record + AP_TRAMPOLINE_RESOURCE_RECORD.launch_generation], rax
    lea rax, [rel page_allocator_info_record]
    mov [rel ap_startup_resource_record + AP_TRAMPOLINE_RESOURCE_RECORD.allocator_info], rax
    mov qword [rel ap_startup_resource_record + AP_TRAMPOLINE_RESOURCE_RECORD.allocator_generation], 0
    mov qword [rel ap_startup_resource_record + AP_TRAMPOLINE_RESOURCE_RECORD.stack_base], 0
    mov qword [rel ap_startup_resource_record + AP_TRAMPOLINE_RESOURCE_RECORD.stack_page_count], 0
    mov qword [rel ap_startup_resource_record + AP_TRAMPOLINE_RESOURCE_RECORD.cpu_local_base], 0
    mov qword [rel ap_startup_resource_record + AP_TRAMPOLINE_RESOURCE_RECORD.cpu_local_page_count], 0
    ; Four existing RSP0/IST pages remain at the top; two private AP
    ; thread stacks occupy the two pages immediately below them.
    mov qword [rel ap_startup_resource_record + AP_TRAMPOLINE_RESOURCE_RECORD.stack_bytes], AP_TRAMPOLINE_SCHEDULER_STACK_BYTES
    mov qword [rel ap_startup_resource_record + AP_TRAMPOLINE_RESOURCE_RECORD.cpu_local_bytes], 336
    mov dword [rel ap_startup_resource_record + AP_TRAMPOLINE_RESOURCE_RECORD.rollback_error], 0
    mov dword [rel ap_startup_resource_record + AP_TRAMPOLINE_RESOURCE_RECORD.reserved], 0

    mov rax, 0xFFFFC00000010120
    mov [rel ap_startup_resource_request + AP_TRAMPOLINE_REQUEST.cpu_local], rax
    mov eax, r15d
    inc eax
    mov [rel ap_startup_resource_request + AP_TRAMPOLINE_REQUEST.launch_generation], rax
    mov eax, [rel paging_info_record + PAGING_INFO.virtual_address_bits]
    mov [rel ap_startup_resource_request + AP_TRAMPOLINE_REQUEST.virtual_address_bits], eax
    mov dword [rel ap_startup_resource_request + AP_TRAMPOLINE_REQUEST.flags], 0
    mov qword [rel ap_startup_resource_request + AP_TRAMPOLINE_REQUEST.reserved], 0
    mov qword [rel ap_startup_resource_request + AP_TRAMPOLINE_REQUEST.reserved2], 0

    mov eax, [rel page_allocator_info_record + PAGE_ALLOCATOR_INFO.owner_count]
    mov [rel ap_startup_resource_owner_start], eax
    call paging_global_lock_try_acquire
    test eax, eax
    jz .ap_startup_resource_lock_failed
    lea rdi, [rel ap_startup_resource_record]
    lea rsi, [rel ap_startup_resource_request]
    call ap_trampoline_resources_allocate
    mov [rel ap_startup_resource_status], eax
    call paging_global_lock_release
    cmp qword [rel paging_global_mutation_lock], 0
    jne .ap_startup_resource_invalid
    cmp dword [rel ap_startup_resource_status], AP_TRAMPOLINE_RESOURCE_STATUS_OK
    jne .ap_startup_resource_failed

    ; Independently check the complete allocation postcondition and the two
    ; appended owner rows before publishing the runtime success marker.
    cmp dword [rel ap_startup_resource_record + AP_TRAMPOLINE_RESOURCE_RECORD.state], AP_TRAMPOLINE_RESOURCE_STATE_READY
    jne .ap_startup_resource_invalid
    cmp dword [rel ap_startup_resource_record + AP_TRAMPOLINE_RESOURCE_RECORD.flags], AP_TRAMPOLINE_RESOURCE_FLAG_VALID
    jne .ap_startup_resource_invalid
    mov eax, [rel ap_startup_resource_record + AP_TRAMPOLINE_RESOURCE_RECORD.apic_id]
    cmp eax, [rel apic_init_target_id]
    jne .ap_startup_resource_invalid
    cmp qword [rel ap_startup_resource_record + AP_TRAMPOLINE_RESOURCE_RECORD.stack_page_count], 6
    jne .ap_startup_resource_invalid
    cmp qword [rel ap_startup_resource_record + AP_TRAMPOLINE_RESOURCE_RECORD.cpu_local_page_count], 1
    jne .ap_startup_resource_invalid
    mov rax, [rel page_allocator_info_record + PAGE_ALLOCATOR_INFO.generation]
    cmp rax, [rel ap_startup_resource_record + AP_TRAMPOLINE_RESOURCE_RECORD.allocator_generation]
    jne .ap_startup_resource_invalid
    mov eax, [rel ap_startup_resource_owner_start]
    add eax, 2
    jc .ap_startup_resource_invalid
    cmp eax, [rel page_allocator_info_record + PAGE_ALLOCATOR_INFO.owner_count]
    jne .ap_startup_resource_invalid
    mov eax, [rel ap_startup_resource_owner_start]
    imul rax, PAGE_OWNER_RANGE_size
    mov rdi, [rel page_allocator_info_record + PAGE_ALLOCATOR_INFO.owners_pointer]
    add rdi, rax
    jc .ap_startup_resource_invalid
    mov rax, [rel ap_startup_resource_record + AP_TRAMPOLINE_RESOURCE_RECORD.stack_base]
    cmp [rdi + PAGE_OWNER_RANGE.base], rax
    jne .ap_startup_resource_invalid
    cmp qword [rdi + PAGE_OWNER_RANGE.page_count], 6
    jne .ap_startup_resource_invalid
    cmp dword [rdi + PAGE_OWNER_RANGE.owner_id], PAGE_OWNER_AP_STACK
    jne .ap_startup_resource_invalid
    cmp dword [rdi + PAGE_OWNER_RANGE.flags], PAGE_OWNER_FLAG_VALID
    jne .ap_startup_resource_invalid
    add rdi, PAGE_OWNER_RANGE_size
    jc .ap_startup_resource_invalid
    mov rax, [rel ap_startup_resource_record + AP_TRAMPOLINE_RESOURCE_RECORD.cpu_local_base]
    cmp [rdi + PAGE_OWNER_RANGE.base], rax
    jne .ap_startup_resource_invalid
    cmp qword [rdi + PAGE_OWNER_RANGE.page_count], 1
    jne .ap_startup_resource_invalid
    cmp dword [rdi + PAGE_OWNER_RANGE.owner_id], PAGE_OWNER_AP_CPU_LOCAL
    jne .ap_startup_resource_invalid
    cmp dword [rdi + PAGE_OWNER_RANGE.flags], PAGE_OWNER_FLAG_VALID
    jne .ap_startup_resource_invalid

    lea rdi, [rel serial_ap_startup_resources_reserved]
    call arch_serial_write
    mov edi, [rel apic_init_target_id]
    call arch_serial_write_hex64
    lea rdi, [rel serial_ap_startup_resource_pages]
    call arch_serial_write
    mov rdi, [rel ap_startup_resource_record + AP_TRAMPOLINE_RESOURCE_RECORD.stack_page_count]
    call arch_serial_write_hex64
    mov rdi, [rel ap_startup_resource_record + AP_TRAMPOLINE_RESOURCE_RECORD.cpu_local_page_count]
    call arch_serial_write_hex64

    ; Preserve each AP's distinct allocation record and launch request. The
    ; singleton work records are reused only while the BSP owns startup.
    mov rax, r15
    imul rax, AP_TRAMPOLINE_RESOURCE_RECORD_size
    lea rdi, [rel ap_startup_resource_records]
    add rdi, rax
    lea rsi, [rel ap_startup_resource_record]
    mov ecx, AP_TRAMPOLINE_RESOURCE_RECORD_size / 8
    rep movsq
    mov rax, r15
    imul rax, AP_TRAMPOLINE_REQUEST_size
    lea rdi, [rel ap_startup_resource_requests]
    add rdi, rax
    lea rsi, [rel ap_startup_resource_request]
    mov ecx, AP_TRAMPOLINE_REQUEST_size / 8
    rep movsq
    inc r15d
    inc r14d
    jmp .ap_startup_resource_find_loop

.ap_startup_resource_all_reserved:
    cmp r15d, [rel apic_info_record + APIC_INFO.ap_candidate_count]
    jne .ap_startup_resource_invalid
    mov [rel ap_startup_resource_slot_count], r15d
    test r15d, r15d
    jz .ap_startup_resource_gate
    ; Restore slot zero for the existing single-AP mapping and launch stages.
    lea rsi, [rel ap_startup_resource_records]
    lea rdi, [rel ap_startup_resource_record]
    mov ecx, AP_TRAMPOLINE_RESOURCE_RECORD_size / 8
    rep movsq
    lea rsi, [rel ap_startup_resource_requests]
    lea rdi, [rel ap_startup_resource_request]
    mov ecx, AP_TRAMPOLINE_REQUEST_size / 8
    rep movsq
    mov eax, [rel ap_startup_resource_record + AP_TRAMPOLINE_RESOURCE_RECORD.apic_id]
    mov [rel apic_init_target_id], eax
    lea rdi, [rel serial_ap_resource_batch_ready]
    call arch_serial_write
    mov edi, [rel ap_startup_resource_slot_count]
    call arch_serial_write_hex64
    jmp .ap_startup_resource_gate

.ap_startup_resource_lock_failed:
    mov dword [rel ap_startup_resource_status], AP_TRAMPOLINE_RESOURCE_STATUS_LOCK
    jmp .ap_startup_resource_failed
.ap_startup_resource_invalid:
    mov dword [rel ap_startup_resource_status], AP_TRAMPOLINE_RESOURCE_STATUS_INVALID
.ap_startup_resource_failed:
    lea rdi, [rel serial_ap_startup_resources_failed]
    call arch_serial_write
    mov edi, [rel ap_startup_resource_status]
    call arch_serial_write_hex64
    lea rdi, [rel serial_ap_resource_diag]
    call arch_serial_write
    mov edi, [rel ap_startup_resource_record + AP_TRAMPOLINE_RESOURCE_RECORD.state]
    call arch_serial_write_hex64
    mov edi, [rel ap_startup_resource_record + AP_TRAMPOLINE_RESOURCE_RECORD.last_error]
    call arch_serial_write_hex64
    mov rdi, [rel ap_startup_resource_record + AP_TRAMPOLINE_RESOURCE_RECORD.stack_bytes]
    call arch_serial_write_hex64
    mov rdi, [rel ap_startup_resource_record + AP_TRAMPOLINE_RESOURCE_RECORD.cpu_local_bytes]
    call arch_serial_write_hex64
    mov rdi, [rel ap_startup_resource_record + AP_TRAMPOLINE_RESOURCE_RECORD.stack_page_count]
    call arch_serial_write_hex64
    mov rdi, [rel ap_startup_resource_record + AP_TRAMPOLINE_RESOURCE_RECORD.cpu_local_page_count]
    call arch_serial_write_hex64
    mov edi, [rel page_allocator_info_record + PAGE_ALLOCATOR_INFO.last_error]
    call arch_serial_write_hex64
    mov rdi, [rel page_allocator_info_record + PAGE_ALLOCATOR_INFO.free_pages]
    call arch_serial_write_hex64
    mov edi, [rel page_allocator_info_record + PAGE_ALLOCATOR_INFO.free_range_count]
    call arch_serial_write_hex64
    jmp kernel_halt
.ap_startup_resource_gate:
    lea rdi, [rel serial_ap_startup_resources_ready]
    call arch_serial_write

    ; Initialize an empty verified-access registry tied to the allocator epoch.
    ; The opt-in AP resource initializer may add entries only after its own
    ; active-root PTE, permissions, ownership, and WB cache-policy proof.
    ; Startup itself does not register aliases or zero AP resources.
    lea rdi, [rel page_access_info_record]
    lea rsi, [rel page_access_ranges]
    mov edx, PAGE_ACCESS_MAX_MAPPINGS
    lea rcx, [rel page_allocator_info_record]
    mov r8d, [rel paging_info_record + PAGING_INFO.virtual_address_bits]
    call page_access_init
    test eax, eax
    jz .page_access_unavailable
    lea rdi, [rel serial_page_access_ready]
    call arch_serial_write

    ; Exercise the real inactive-space initializer's active-root rejection.
    ; Both root pointers intentionally name the currently active firmware CR3.
    ; The API must refuse to publish an inactive-space ledger and leave the
    ; caller's mapping storage untouched; it performs no page-table writes.
    ; Use a distinct metadata record with the same CR3 root. The space
    ; initializer independently rejects aliasing of its two PAGING_INFO inputs
    ; before it reaches the more specific active-root identity check.
    lea rsi, [rel paging_info_record]
    lea rdi, [rel paging_space_active_root_smoke_target_info]
    mov ecx, PAGING_INFO_size / 8
    rep movsq
    lea rax, [rel paging_space_active_root_smoke_target_info]
    mov [rel paging_space_active_root_smoke_context + PAGING_SPACE_CONTEXT.target_paging_info], rax
    lea rax, [rel paging_info_record]
    mov [rel paging_space_active_root_smoke_context + PAGING_SPACE_CONTEXT.active_paging_info], rax
    lea rax, [rel paging_resolve_uefi_identity]
    mov [rel paging_space_active_root_smoke_context + PAGING_SPACE_CONTEXT.table_resolver], rax
    lea rax, [rel paging_uefi_resolver_context]
    mov [rel paging_space_active_root_smoke_context + PAGING_SPACE_CONTEXT.resolver_cookie], rax
    lea rax, [rel paging_validate_uefi_table_owner]
    mov [rel paging_space_active_root_smoke_context + PAGING_SPACE_CONTEXT.table_owner_validator], rax
    lea rax, [rel memory_map_info_record]
    mov [rel paging_space_active_root_smoke_context + PAGING_SPACE_CONTEXT.table_owner_cookie], rax
    lea rax, [rel paging_validate_uefi_table_owner]
    mov [rel paging_space_active_root_smoke_context + PAGING_SPACE_CONTEXT.target_validator], rax
    lea rax, [rel memory_map_info_record]
    mov [rel paging_space_active_root_smoke_context + PAGING_SPACE_CONTEXT.target_cookie], rax
    lea rax, [rel paging_global_mutation_lock]
    mov [rel paging_space_active_root_smoke_context + PAGING_SPACE_CONTEXT.serialization_lock], rax
    mov dword [rel paging_space_active_root_smoke_context + PAGING_SPACE_CONTEXT.flags], PAGING_SPACE_CONTEXT_VALID
    mov dword [rel paging_space_active_root_smoke_context + PAGING_SPACE_CONTEXT.reserved], 0

    mov qword [rel paging_space_active_root_smoke_mapping + PAGING_SPACE_MAPPING.virtual_base], 0x101
    mov qword [rel paging_space_active_root_smoke_mapping + PAGING_SPACE_MAPPING.physical_base], 0x202
    mov qword [rel paging_space_active_root_smoke_mapping + PAGING_SPACE_MAPPING.page_count], 0x303
    mov dword [rel paging_space_active_root_smoke_mapping + PAGING_SPACE_MAPPING.owner_id], 0x404
    mov dword [rel paging_space_active_root_smoke_mapping + PAGING_SPACE_MAPPING.map_flags], 0x505
    mov dword [rel paging_space_active_root_smoke_mapping + PAGING_SPACE_MAPPING.flags], 0x606
    mov dword [rel paging_space_active_root_smoke_mapping + PAGING_SPACE_MAPPING.reserved], 0x707

    lea rdi, [rel paging_space_active_root_smoke_info]
    lea rsi, [rel paging_space_active_root_smoke_mapping]
    mov edx, 1
    lea rcx, [rel paging_space_active_root_smoke_context]
    call paging_space_init
    mov [rel paging_space_active_root_smoke_status], eax
    cmp eax, PAGING_SPACE_ERROR_ACTIVE_ROOT
    jne .paging_space_active_root_smoke_failed
    cmp dword [rel paging_space_active_root_smoke_info + PAGING_SPACE_INFO.flags], 0
    jne .paging_space_active_root_smoke_failed
    cmp dword [rel paging_space_active_root_smoke_info + PAGING_SPACE_INFO.last_error], PAGING_SPACE_ERROR_ACTIVE_ROOT
    jne .paging_space_active_root_smoke_failed
    mov rax, [rel paging_info_record + PAGING_INFO.root_physical]
    cmp [rel paging_space_active_root_smoke_info + PAGING_SPACE_INFO.root_physical], rax
    jne .paging_space_active_root_smoke_failed
    cmp qword [rel paging_space_active_root_smoke_mapping + PAGING_SPACE_MAPPING.virtual_base], 0x101
    jne .paging_space_active_root_smoke_failed
    cmp qword [rel paging_space_active_root_smoke_mapping + PAGING_SPACE_MAPPING.physical_base], 0x202
    jne .paging_space_active_root_smoke_failed
    cmp qword [rel paging_space_active_root_smoke_mapping + PAGING_SPACE_MAPPING.page_count], 0x303
    jne .paging_space_active_root_smoke_failed
    cmp dword [rel paging_space_active_root_smoke_mapping + PAGING_SPACE_MAPPING.owner_id], 0x404
    jne .paging_space_active_root_smoke_failed
    cmp dword [rel paging_space_active_root_smoke_mapping + PAGING_SPACE_MAPPING.map_flags], 0x505
    jne .paging_space_active_root_smoke_failed
    cmp dword [rel paging_space_active_root_smoke_mapping + PAGING_SPACE_MAPPING.flags], 0x606
    jne .paging_space_active_root_smoke_failed
    cmp dword [rel paging_space_active_root_smoke_mapping + PAGING_SPACE_MAPPING.reserved], 0x707
    jne .paging_space_active_root_smoke_failed
    lea rdi, [rel serial_paging_space_active_root_rejected]
    call arch_serial_write
    jmp .paging_space_active_root_smoke_done
.paging_space_active_root_smoke_failed:
    lea rdi, [rel serial_paging_space_active_root_failed]
    call arch_serial_write
    mov edi, [rel paging_space_active_root_smoke_status]
    call arch_serial_write_hex64
.paging_space_active_root_smoke_done:
    ; Construct one empty, allocator-owned inactive root. The smoke verifies
    ; the live identity alias and WB policy, zeroes only through the verified
    ; page-access registry, registers the root in the sealed inventory, and
    ; initializes an empty mapping ledger. It installs no mappings and cannot
    ; make this root activation-ready.
    lea rax, [rel page_allocator_info_record]
    mov [rel page_allocator_root_smoke_context + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.allocator_info], rax
    lea rax, [rel page_access_info_record]
    mov [rel page_allocator_root_smoke_context + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.page_access_info], rax
    lea rax, [rel paging_info_record]
    mov [rel page_allocator_root_smoke_context + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.active_paging_info], rax
    lea rax, [rel paging_uefi_resolver_context]
    mov [rel page_allocator_root_smoke_context + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.resolver_cookie], rax
    lea rax, [rel cache_policy_info_record]
    mov [rel page_allocator_root_smoke_context + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.cache_policy_info], rax
    lea rax, [rel paging_root_set_info_record]
    mov [rel page_allocator_root_smoke_context + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.root_set], rax
    lea rax, [rel inactive_root_smoke_target_info]
    mov [rel page_allocator_root_smoke_context + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.target_paging_info], rax
    lea rax, [rel inactive_root_smoke_descriptor]
    mov [rel page_allocator_root_smoke_context + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.root_descriptor], rax
    lea rax, [rel inactive_root_smoke_space_info]
    mov [rel page_allocator_root_smoke_context + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.space_info], rax
    lea rax, [rel inactive_root_smoke_space_context]
    mov [rel page_allocator_root_smoke_context + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.space_context], rax
    lea rax, [rel inactive_root_smoke_mappings]
    mov [rel page_allocator_root_smoke_context + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.mapping_storage], rax
    mov dword [rel page_allocator_root_smoke_context + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.mapping_capacity], PAGING_SPACE_MAX_MAPPINGS
    mov dword [rel page_allocator_root_smoke_context + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.flags], PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT_VALID
    mov qword [rel page_allocator_root_smoke_context + PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.reserved], 0
    lea rdi, [rel page_allocator_root_smoke_context]
    call page_allocator_inactive_root_smoke
    mov [rel page_allocator_root_smoke_status], eax
    test eax, eax
    jnz .allocator_inactive_root_failed
    lea rdi, [rel serial_allocator_inactive_root_ready]
    call arch_serial_write
    jmp .allocator_inactive_root_done
.allocator_inactive_root_failed:
    lea rdi, [rel serial_allocator_inactive_root_failed]
    call arch_serial_write
    mov edi, [rel page_allocator_root_smoke_status]
    call arch_serial_write_hex64
.allocator_inactive_root_done:
    cmp dword [rel page_allocator_root_smoke_status], 0
    jne .memory_map_done

    ; M169: create one allocator-owned RAM mapping in the new inactive root.
    ; Intermediate tables are committed transactionally, then the target PTE
    ; and lifecycle ledger are independently verified. The root stays inactive.
    lea rax, [rel page_allocator_root_smoke_context]
    mov [rel page_allocator_mapping_smoke_context + PAGE_ALLOCATOR_MAPPING_SMOKE_CONTEXT.root_context], rax
    lea rax, [rel mmio_registry_info_record]
    mov [rel page_allocator_mapping_smoke_context + PAGE_ALLOCATOR_MAPPING_SMOKE_CONTEXT.mmio_registry], rax
    mov qword [rel page_allocator_mapping_smoke_context + PAGE_ALLOCATOR_MAPPING_SMOKE_CONTEXT.virtual_address], 0x0000000040000000
    mov dword [rel page_allocator_mapping_smoke_context + PAGE_ALLOCATOR_MAPPING_SMOKE_CONTEXT.flags], PAGE_ALLOCATOR_MAPPING_SMOKE_CONTEXT_VALID
    mov dword [rel page_allocator_mapping_smoke_context + PAGE_ALLOCATOR_MAPPING_SMOKE_CONTEXT.reserved], 0
    lea rdi, [rel page_allocator_mapping_smoke_context]
    call page_allocator_inactive_mapping_smoke
    mov [rel page_allocator_mapping_smoke_status], eax
    test eax, eax
    jnz .allocator_inactive_mapping_failed
    lea rdi, [rel serial_allocator_inactive_mapping_ready]
    call arch_serial_write
    lea rdi, [rel serial_allocator_inactive_multi_mapping_ready]
    call arch_serial_write
    lea rdi, [rel serial_allocator_inactive_unmap_ready]
    call arch_serial_write
    lea rdi, [rel serial_allocator_inactive_user_permissions_ready]
    call arch_serial_write
    jmp .allocator_inactive_mapping_done
.allocator_inactive_mapping_failed:
    lea rdi, [rel serial_allocator_inactive_mapping_failed]
    call arch_serial_write
    mov edi, [rel page_allocator_mapping_smoke_status]
    call arch_serial_write_hex64
.allocator_inactive_mapping_done:
    cmp dword [rel page_allocator_mapping_smoke_status], 0
    jne .memory_map_done

    ; M174: install the allocator-RAM direct map into the private inactive root.
    ; The root remains inactive; all leaf commits use the allocator ledger and
    ; active-root identity aliases, and the installer verifies every translation.
    lea rax, [rel page_allocator_info_record]
    mov [rel direct_map_table_cookie + PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.allocator_info], rax
    lea rax, [rel direct_map_table_pages]
    mov [rel direct_map_table_cookie + PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.table_pages_pointer], rax
    mov dword [rel direct_map_table_cookie + PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.table_capacity], PAGE_ALLOCATOR_MAPPING_MAX_TABLES
    mov dword [rel direct_map_table_cookie + PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.table_count], 0
    mov dword [rel direct_map_table_cookie + PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.flags], PAGE_ALLOCATOR_TABLE_COOKIE_VALID
    mov dword [rel direct_map_table_cookie + PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.reserved], 0

    lea rax, [rel paging_info_record]
    mov [rel direct_map_alias_context + PAGE_ALLOCATOR_ALIAS_CONTEXT.active_paging_info], rax
    lea rax, [rel paging_uefi_resolver_context]
    mov [rel direct_map_alias_context + PAGE_ALLOCATOR_ALIAS_CONTEXT.resolver_cookie], rax
    lea rax, [rel cache_policy_info_record]
    mov [rel direct_map_alias_context + PAGE_ALLOCATOR_ALIAS_CONTEXT.cache_policy_info], rax
    mov dword [rel direct_map_alias_context + PAGE_ALLOCATOR_ALIAS_CONTEXT.flags], PAGE_ALLOCATOR_ALIAS_CONTEXT_VALID
    mov dword [rel direct_map_alias_context + PAGE_ALLOCATOR_ALIAS_CONTEXT.reserved], 0

    lea rax, [rel inactive_root_smoke_target_info]
    mov [rel direct_map_edit_context + PAGING_EDIT_CONTEXT.paging_info], rax
    lea rax, [rel paging_resolve_uefi_identity]
    mov [rel direct_map_edit_context + PAGING_EDIT_CONTEXT.table_resolver], rax
    lea rax, [rel paging_uefi_resolver_context]
    mov [rel direct_map_edit_context + PAGING_EDIT_CONTEXT.resolver_cookie], rax
    lea rax, [rel direct_map_install_target_validate]
    mov [rel direct_map_edit_context + PAGING_EDIT_CONTEXT.target_validator], rax
    lea rax, [rel direct_map_info_record]
    mov [rel direct_map_edit_context + PAGING_EDIT_CONTEXT.target_cookie], rax
    mov dword [rel direct_map_edit_context + PAGING_EDIT_CONTEXT.target_owner_id], DIRECT_MAP_OWNER_RAM
    mov dword [rel direct_map_edit_context + PAGING_EDIT_CONTEXT.flags], PAGING_EDIT_CONTEXT_VALID
    mov qword [rel direct_map_edit_context + PAGING_EDIT_CONTEXT.reserved], 0

    lea rax, [rel direct_map_edit_context]
    mov [rel direct_map_commit_context + PAGING_COMMIT_CONTEXT.edit_context], rax
    lea rax, [rel paging_info_record]
    mov [rel direct_map_commit_context + PAGING_COMMIT_CONTEXT.active_paging_info], rax
    lea rax, [rel page_allocator_validate_table_owner_claim]
    mov [rel direct_map_commit_context + PAGING_COMMIT_CONTEXT.table_owner_validator], rax
    lea rax, [rel page_allocator_info_record]
    mov [rel direct_map_commit_context + PAGING_COMMIT_CONTEXT.table_owner_cookie], rax
    lea rax, [rel page_allocator_mapping_resolve_writable_alias]
    mov [rel direct_map_commit_context + PAGING_COMMIT_CONTEXT.writable_alias_resolver], rax
    lea rax, [rel direct_map_alias_context]
    mov [rel direct_map_commit_context + PAGING_COMMIT_CONTEXT.writable_cookie], rax
    lea rax, [rel paging_global_mutation_lock]
    mov [rel direct_map_commit_context + PAGING_COMMIT_CONTEXT.serialization_lock], rax
    mov dword [rel direct_map_commit_context + PAGING_COMMIT_CONTEXT.flags], PAGING_COMMIT_CONTEXT_VALID
    mov dword [rel direct_map_commit_context + PAGING_COMMIT_CONTEXT.table_owner_id], PAGE_OWNER_PAGE_TABLE
    mov qword [rel direct_map_commit_context + PAGING_COMMIT_CONTEXT.reserved], 0
    lea rax, [rel mmio_registry_info_record]
    mov [rel direct_map_commit_context + PAGING_COMMIT_CONTEXT.mmio_registry], rax
    mov qword [rel direct_map_commit_context + PAGING_COMMIT_CONTEXT.mmio_handle], 0
    lea rax, [rel cache_policy_info_record]
    mov [rel direct_map_commit_context + PAGING_COMMIT_CONTEXT.cache_policy], rax
    mov qword [rel direct_map_commit_context + PAGING_COMMIT_CONTEXT.reserved2], 0

    lea rax, [rel page_allocator_mapping_table_allocate]
    mov [rel direct_map_table_alloc_context + PAGING_TABLE_ALLOC_CONTEXT.allocate_page], rax
    lea rax, [rel direct_map_table_cookie]
    mov [rel direct_map_table_alloc_context + PAGING_TABLE_ALLOC_CONTEXT.allocate_cookie], rax
    lea rax, [rel page_allocator_mapping_table_release]
    mov [rel direct_map_table_alloc_context + PAGING_TABLE_ALLOC_CONTEXT.release_page], rax
    lea rax, [rel direct_map_table_cookie]
    mov [rel direct_map_table_alloc_context + PAGING_TABLE_ALLOC_CONTEXT.release_cookie], rax
    mov dword [rel direct_map_table_alloc_context + PAGING_TABLE_ALLOC_CONTEXT.flags], PAGING_TABLE_ALLOC_CONTEXT_VALID
    mov dword [rel direct_map_table_alloc_context + PAGING_TABLE_ALLOC_CONTEXT.reserved], 0

    lea rax, [rel direct_map_info_record]
    mov [rel direct_map_install_context + DIRECT_MAP_INSTALL_CONTEXT.direct_map_info], rax
    lea rax, [rel cache_policy_info_record]
    mov [rel direct_map_install_context + DIRECT_MAP_INSTALL_CONTEXT.cache_policy_info], rax
    lea rax, [rel inactive_root_smoke_target_info]
    mov [rel direct_map_install_context + DIRECT_MAP_INSTALL_CONTEXT.target_paging_info], rax
    lea rax, [rel direct_map_edit_context]
    mov [rel direct_map_install_context + DIRECT_MAP_INSTALL_CONTEXT.edit_context], rax
    lea rax, [rel direct_map_commit_context]
    mov [rel direct_map_install_context + DIRECT_MAP_INSTALL_CONTEXT.commit_context], rax
    lea rax, [rel direct_map_table_alloc_context]
    mov [rel direct_map_install_context + DIRECT_MAP_INSTALL_CONTEXT.table_alloc_context], rax
    lea rax, [rel page_allocator_info_record]
    mov [rel direct_map_install_context + DIRECT_MAP_INSTALL_CONTEXT.page_allocator_info], rax
    lea rax, [rel direct_map_install_plan_scratch]
    mov [rel direct_map_install_context + DIRECT_MAP_INSTALL_CONTEXT.plan_scratch], rax
    lea rax, [rel direct_map_install_info]
    mov [rel direct_map_install_context + DIRECT_MAP_INSTALL_CONTEXT.install_info], rax
    lea rax, [rel direct_map_install_lock]
    mov [rel direct_map_install_context + DIRECT_MAP_INSTALL_CONTEXT.install_lock], rax
    mov dword [rel direct_map_install_context + DIRECT_MAP_INSTALL_CONTEXT.flags], DIRECT_MAP_INSTALL_CONTEXT_VALID
    mov dword [rel direct_map_install_context + DIRECT_MAP_INSTALL_CONTEXT.reserved], 0

    ; M175: configure boot-continuity installation in the same inactive root.
    lea rax, [rel inactive_root_smoke_target_info]
    mov [rel boot_map_edit_context + PAGING_EDIT_CONTEXT.paging_info], rax
    lea rax, [rel paging_resolve_uefi_identity]
    mov [rel boot_map_edit_context + PAGING_EDIT_CONTEXT.table_resolver], rax
    lea rax, [rel paging_uefi_resolver_context]
    mov [rel boot_map_edit_context + PAGING_EDIT_CONTEXT.resolver_cookie], rax
    lea rax, [rel boot_map_target_validate]
    mov [rel boot_map_edit_context + PAGING_EDIT_CONTEXT.target_validator], rax
    mov qword [rel boot_map_edit_context + PAGING_EDIT_CONTEXT.target_cookie], 0
    mov dword [rel boot_map_edit_context + PAGING_EDIT_CONTEXT.target_owner_id], 0
    mov dword [rel boot_map_edit_context + PAGING_EDIT_CONTEXT.flags], PAGING_EDIT_CONTEXT_VALID
    mov qword [rel boot_map_edit_context + PAGING_EDIT_CONTEXT.reserved], 0

    lea rax, [rel boot_map_edit_context]
    mov [rel boot_map_commit_context + PAGING_COMMIT_CONTEXT.edit_context], rax
    lea rax, [rel paging_info_record]
    mov [rel boot_map_commit_context + PAGING_COMMIT_CONTEXT.active_paging_info], rax
    lea rax, [rel page_allocator_validate_table_owner_claim]
    mov [rel boot_map_commit_context + PAGING_COMMIT_CONTEXT.table_owner_validator], rax
    lea rax, [rel page_allocator_info_record]
    mov [rel boot_map_commit_context + PAGING_COMMIT_CONTEXT.table_owner_cookie], rax
    lea rax, [rel page_allocator_mapping_resolve_writable_alias]
    mov [rel boot_map_commit_context + PAGING_COMMIT_CONTEXT.writable_alias_resolver], rax
    lea rax, [rel direct_map_alias_context]
    mov [rel boot_map_commit_context + PAGING_COMMIT_CONTEXT.writable_cookie], rax
    lea rax, [rel paging_global_mutation_lock]
    mov [rel boot_map_commit_context + PAGING_COMMIT_CONTEXT.serialization_lock], rax
    mov dword [rel boot_map_commit_context + PAGING_COMMIT_CONTEXT.flags], PAGING_COMMIT_CONTEXT_VALID
    mov dword [rel boot_map_commit_context + PAGING_COMMIT_CONTEXT.table_owner_id], PAGE_OWNER_PAGE_TABLE
    mov qword [rel boot_map_commit_context + PAGING_COMMIT_CONTEXT.reserved], 0
    lea rax, [rel mmio_registry_info_record]
    mov [rel boot_map_commit_context + PAGING_COMMIT_CONTEXT.mmio_registry], rax
    mov qword [rel boot_map_commit_context + PAGING_COMMIT_CONTEXT.mmio_handle], 0
    lea rax, [rel cache_policy_info_record]
    mov [rel boot_map_commit_context + PAGING_COMMIT_CONTEXT.cache_policy], rax
    mov qword [rel boot_map_commit_context + PAGING_COMMIT_CONTEXT.reserved2], 0

    lea rax, [rel direct_map_install_info]
    mov [rel boot_map_context_record + BOOT_MAP_CONTEXT.direct_map_install_info], rax
    lea rax, [rel inactive_root_smoke_target_info]
    mov [rel boot_map_context_record + BOOT_MAP_CONTEXT.target_paging_info], rax
    lea rax, [rel boot_map_edit_context]
    mov [rel boot_map_context_record + BOOT_MAP_CONTEXT.edit_context], rax
    lea rax, [rel boot_map_commit_context]
    mov [rel boot_map_context_record + BOOT_MAP_CONTEXT.commit_context], rax
    lea rax, [rel direct_map_table_alloc_context]
    mov [rel boot_map_context_record + BOOT_MAP_CONTEXT.table_alloc_context], rax
    lea rax, [rel page_allocator_info_record]
    mov [rel boot_map_context_record + BOOT_MAP_CONTEXT.page_allocator_info], rax
    lea rax, [rel boot_map_install_info_record]
    mov [rel boot_map_context_record + BOOT_MAP_CONTEXT.install_info], rax
    lea rax, [rel boot_map_install_lock]
    mov [rel boot_map_context_record + BOOT_MAP_CONTEXT.install_lock], rax
    mov dword [rel boot_map_context_record + BOOT_MAP_CONTEXT.flags], BOOT_MAP_CONTEXT_VALID
    mov dword [rel boot_map_context_record + BOOT_MAP_CONTEXT.reserved], 0

    ; Composite owner context lets the inactive mapping ledger validate both
    ; allocator-owned M173 pages and custom boot-continuity owner classes.
    lea rax, [rel page_allocator_info_record]
    mov [rel address_space_mapping_owner_context_record + ADDRESS_SPACE_MAPPING_OWNER_CONTEXT.allocator_info], rax
    lea rax, [rel boot_map_context_record]
    mov [rel address_space_mapping_owner_context_record + ADDRESS_SPACE_MAPPING_OWNER_CONTEXT.boot_map_context], rax
    mov rax, [rel apic_info_record + APIC_INFO.local_apic_base]
    mov [rel address_space_mapping_owner_context_record + ADDRESS_SPACE_MAPPING_OWNER_CONTEXT.lapic_physical_base], rax
    mov dword [rel address_space_mapping_owner_context_record + ADDRESS_SPACE_MAPPING_OWNER_CONTEXT.flags], ADDRESS_SPACE_MAPPING_OWNER_CONTEXT_VALID
    mov dword [rel address_space_mapping_owner_context_record + ADDRESS_SPACE_MAPPING_OWNER_CONTEXT.reserved], 0
    ; M220: only a successfully claimed NVMe BAR0 page is a valid ledger owner.
    xor eax, eax
    cmp dword [rel nvme_claim_status], 1
    jne .nvme_owner_base_ready
    mov rax, [rel nvme_info_record + PCI_NVME_INFO.bar0_physical]
.nvme_owner_base_ready:
    mov [rel address_space_mapping_owner_context_record + ADDRESS_SPACE_MAPPING_OWNER_CONTEXT.nvme_physical_base], rax

    lea rax, [rel direct_map_install_context]
    mov [rel address_space_build_context_record + ADDRESS_SPACE_BUILD_CONTEXT.direct_map_context], rax
    lea rax, [rel boot_map_context_record]
    mov [rel address_space_build_context_record + ADDRESS_SPACE_BUILD_CONTEXT.boot_map_context], rax
    lea rax, [rel address_space_build_info_record]
    mov [rel address_space_build_context_record + ADDRESS_SPACE_BUILD_CONTEXT.build_info], rax
    mov dword [rel address_space_build_context_record + ADDRESS_SPACE_BUILD_CONTEXT.flags], ADDRESS_SPACE_BUILD_CONTEXT_VALID
    mov dword [rel address_space_build_context_record + ADDRESS_SPACE_BUILD_CONTEXT.reserved], 0
    lea rax, [rel inactive_root_smoke_space_info]
    mov [rel address_space_build_context_record + ADDRESS_SPACE_BUILD_CONTEXT.paging_space_info], rax
    lea rax, [rel inactive_root_smoke_space_context]
    mov [rel address_space_build_context_record + ADDRESS_SPACE_BUILD_CONTEXT.paging_space_context], rax
    lea rax, [rel address_space_activation_report_record]
    mov [rel address_space_build_context_record + ADDRESS_SPACE_BUILD_CONTEXT.activation_report], rax
    lea rax, [rel paging_root_set_info_record]
    mov [rel address_space_build_context_record + ADDRESS_SPACE_BUILD_CONTEXT.root_set], rax
    lea rax, [rel inactive_root_smoke_descriptor]
    mov [rel address_space_build_context_record + ADDRESS_SPACE_BUILD_CONTEXT.root_descriptor], rax
    lea rax, [rel address_space_mapping_owner_context_record]
    mov [rel address_space_build_context_record + ADDRESS_SPACE_BUILD_CONTEXT.mapping_owner_context], rax

    ; Build both maps and register the boot-continuity extents in the lifecycle
    ; ledger. The orchestration leaves the root inactive and does not seal or
    ; activate it; the final seal follows access-registry reconciliation.
    mov dword [rel address_space_build_stage], 0x100
    lea rdi, [rel address_space_build_context_record]
    call address_space_build_inactive
    mov [rel address_space_build_status], eax

    ; A claimed xAPIC page is mapped only after the private kernel root and
    ; its composite lifecycle-owner context exist. The second exact guard
    ; spans PTE publication and all-root manifest refresh. The table allocator
    ; reuses direct_map_table_cookie, preserving its persistent LIFO journal.
    cmp dword [rel address_space_build_status], 0
    jne .lapic_mapping_done
    cmp dword [rel lapic_claim_status], 1
    jne .lapic_mapping_done
    cmp dword [rel lapic_mapping_policy_status], 1
    jne .lapic_mapping_done
    cmp dword [rel apic_info_record + APIC_INFO.mode], APIC_MODE_XAPIC
    jne .lapic_mapping_done

    lea rax, [rel inactive_root_smoke_target_info]
    mov [rel lapic_mapping_edit_context + PAGING_EDIT_CONTEXT.paging_info], rax
    lea rax, [rel paging_resolve_uefi_identity]
    mov [rel lapic_mapping_edit_context + PAGING_EDIT_CONTEXT.table_resolver], rax
    lea rax, [rel paging_uefi_resolver_context]
    mov [rel lapic_mapping_edit_context + PAGING_EDIT_CONTEXT.resolver_cookie], rax
    lea rax, [rel lapic_mapping_target_validate]
    mov [rel lapic_mapping_edit_context + PAGING_EDIT_CONTEXT.target_validator], rax
    lea rax, [rel address_space_mapping_owner_context_record]
    mov [rel lapic_mapping_edit_context + PAGING_EDIT_CONTEXT.target_cookie], rax
    mov dword [rel lapic_mapping_edit_context + PAGING_EDIT_CONTEXT.target_owner_id], 0x4C415049
    mov dword [rel lapic_mapping_edit_context + PAGING_EDIT_CONTEXT.flags], PAGING_EDIT_CONTEXT_VALID
    mov qword [rel lapic_mapping_edit_context + PAGING_EDIT_CONTEXT.reserved], 0

    lea rax, [rel lapic_mapping_edit_context]
    mov [rel lapic_mapping_commit_context + PAGING_COMMIT_CONTEXT.edit_context], rax
    lea rax, [rel paging_info_record]
    mov [rel lapic_mapping_commit_context + PAGING_COMMIT_CONTEXT.active_paging_info], rax
    lea rax, [rel page_allocator_validate_table_owner_claim]
    mov [rel lapic_mapping_commit_context + PAGING_COMMIT_CONTEXT.table_owner_validator], rax
    lea rax, [rel page_allocator_info_record]
    mov [rel lapic_mapping_commit_context + PAGING_COMMIT_CONTEXT.table_owner_cookie], rax
    lea rax, [rel page_allocator_mapping_resolve_writable_alias]
    mov [rel lapic_mapping_commit_context + PAGING_COMMIT_CONTEXT.writable_alias_resolver], rax
    lea rax, [rel direct_map_alias_context]
    mov [rel lapic_mapping_commit_context + PAGING_COMMIT_CONTEXT.writable_cookie], rax
    lea rax, [rel paging_global_mutation_lock]
    mov [rel lapic_mapping_commit_context + PAGING_COMMIT_CONTEXT.serialization_lock], rax
    mov dword [rel lapic_mapping_commit_context + PAGING_COMMIT_CONTEXT.flags], PAGING_COMMIT_CONTEXT_VALID
    mov dword [rel lapic_mapping_commit_context + PAGING_COMMIT_CONTEXT.table_owner_id], PAGE_OWNER_PAGE_TABLE
    mov qword [rel lapic_mapping_commit_context + PAGING_COMMIT_CONTEXT.reserved], 0
    lea rax, [rel mmio_registry_info_record]
    mov [rel lapic_mapping_commit_context + PAGING_COMMIT_CONTEXT.mmio_registry], rax
    lea rax, [rel lapic_mmio_handle]
    mov [rel lapic_mapping_commit_context + PAGING_COMMIT_CONTEXT.mmio_handle], rax
    lea rax, [rel cache_policy_info_record]
    mov [rel lapic_mapping_commit_context + PAGING_COMMIT_CONTEXT.cache_policy], rax
    mov qword [rel lapic_mapping_commit_context + PAGING_COMMIT_CONTEXT.reserved2], 0

    ; Begin a fresh exact-page no-alias transaction. Failure here leaves the
    ; claimed resource unmapped and does not acquire the mutation lock.
    mov edi, 1
    mov rsi, [rel apic_info_record + APIC_INFO.local_apic_base]
    mov edx, 4096
    lea rcx, [rel cache_policy_info_record]
    lea r8, [rel paging_alias_guard_context_record]
    call paging_alias_guard_callback
    mov [rel lapic_mapping_begin_status], eax
    cmp eax, 1
    jne .lapic_mapping_begin_failed

    ; Plan the exact identity mapping with the xAPIC UC PAT selector.
    lea rdi, [rel lapic_mapping_edit_context]
    mov rsi, [rel apic_info_record + APIC_INFO.local_apic_base]
    mov rdx, rsi
    mov ecx, (PAGING_MAP_FLAG_WRITE | PAGING_MAP_FLAG_NX | PAGING_MAP_FLAG_PWT | PAGING_MAP_FLAG_PCD)
    lea r8, [rel lapic_mapping_plan]
    call paging_plan_map_4k
    test eax, eax
    jnz .lapic_mapping_abort_guard
    cmp dword [rel lapic_mapping_plan + PAGING_EDIT_PLAN.plan_flags], PAGING_PLAN_FLAG_VALID
    je .lapic_mapping_plan_ready
    cmp dword [rel lapic_mapping_plan + PAGING_EDIT_PLAN.plan_flags], (PAGING_PLAN_FLAG_VALID | PAGING_PLAN_FLAG_MISSING)
    jne .lapic_mapping_abort_guard
.lapic_mapping_plan_ready:
    ; Reserve all metadata capacity before the commit point. A full ledger,
    ; table journal, or access registry must fail before any LAPIC PTE is stored.
    mov eax, [rel inactive_root_smoke_space_info + PAGING_SPACE_INFO.mapping_count]
    cmp eax, [rel inactive_root_smoke_space_info + PAGING_SPACE_INFO.mapping_capacity]
    jae .lapic_mapping_abort_guard
    cmp qword [rel inactive_root_smoke_space_info + PAGING_SPACE_INFO.generation], -1
    je .lapic_mapping_abort_guard
    xor ecx, ecx
    cmp dword [rel lapic_mapping_plan + PAGING_EDIT_PLAN.plan_flags], PAGING_PLAN_FLAG_VALID
    je .lapic_mapping_capacity_tables_ready
    mov ecx, [rel lapic_mapping_plan + PAGING_EDIT_PLAN.missing_level]
    cmp ecx, 1
    jbe .lapic_mapping_abort_guard
    dec ecx
.lapic_mapping_capacity_tables_ready:
    mov eax, [rel direct_map_table_cookie + PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.table_count]
    add eax, ecx
    jc .lapic_mapping_abort_guard
    cmp eax, [rel direct_map_table_cookie + PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.table_capacity]
    ja .lapic_mapping_abort_guard
    add eax, 1
    jc .lapic_mapping_abort_guard
    add eax, PAGE_ALLOCATOR_MAPPING_SMOKE_DATA_PAGES
    jc .lapic_mapping_abort_guard
    cmp eax, [rel page_access_info_record + PAGE_ACCESS_INFO.mapping_capacity]
    ja .lapic_mapping_abort_guard

    ; Both existing-parent and missing-parent paths borrow the exact guard.
    ; Missing tables append to the same persistent startup allocation journal.
    lea rdi, [rel lapic_mapping_commit_context]
    lea rsi, [rel lapic_mapping_plan]
    lea rdx, [rel direct_map_table_alloc_context]
    call paging_commit_map_4k_guarded
    mov [rel lapic_mapping_commit_status], eax
    test eax, eax
    jnz .lapic_mapping_abort_guard

    ; Allocator generation changed when the missing table path was claimed.
    ; Rebuild the entire active-root access registry from root, retained data
    ; pages, and every page in the persistent allocation journal while the
    ; same global guard lock still prevents allocator/page-table mutation.
    lea rdi, [rel page_allocator_root_smoke_context]
    lea rsi, [rel direct_map_alias_context]
    mov rdx, [rel page_allocator_inactive_mapping_data_base]
    lea rcx, [rel direct_map_table_cookie]
    mov r9d, PAGE_ALLOCATOR_MAPPING_SMOKE_DATA_PAGES
    call page_allocator_mapping_refresh_access
    mov [rel direct_map_access_refresh_status], eax
    mov [rel lapic_mapping_access_refresh_status], eax
    cmp eax, 1
    jne .lapic_mapping_fatal_locked
    mov eax, [rel direct_map_table_cookie + PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.table_count]
    inc eax
    add eax, PAGE_ALLOCATOR_MAPPING_SMOKE_DATA_PAGES
    cmp eax, [rel page_access_info_record + PAGE_ACCESS_INFO.mapping_count]
    jne .lapic_mapping_fatal_locked
    mov rax, [rel page_allocator_info_record + PAGE_ALLOCATOR_INFO.generation]
    cmp rax, [rel page_access_info_record + PAGE_ACCESS_INFO.allocator_generation]
    jne .lapic_mapping_fatal_locked

    ; Publication invalidates the old sealed manifest. Operation 5 rebuilds
    ; it under the borrowed lock and retains the original exact range guard.
    mov edi, 5
    mov rsi, [rel apic_info_record + APIC_INFO.local_apic_base]
    mov edx, 4096
    lea rcx, [rel cache_policy_info_record]
    lea r8, [rel paging_alias_guard_context_record]
    call paging_alias_guard_callback
    mov [rel lapic_mapping_refresh_status], eax
    cmp eax, 1
    jne .lapic_mapping_fatal_locked

    ; The verified lifecycle ledger borrows the still-held exact guard lock.
    ; It intentionally stores RW/NX only; the commit policy independently
    ; checked the live MMIO handle and effective UC PAT/MTRR policy.
    mov rax, [rel apic_info_record + APIC_INFO.local_apic_base]
    mov [rel lapic_mapping_request + PAGING_SPACE_MAP_REQUEST.virtual_base], rax
    mov [rel lapic_mapping_request + PAGING_SPACE_MAP_REQUEST.physical_base], rax
    mov qword [rel lapic_mapping_request + PAGING_SPACE_MAP_REQUEST.page_count], 1
    mov dword [rel lapic_mapping_request + PAGING_SPACE_MAP_REQUEST.owner_id], 0x4C415049
    mov dword [rel lapic_mapping_request + PAGING_SPACE_MAP_REQUEST.map_flags], (PAGING_MAP_FLAG_WRITE | PAGING_MAP_FLAG_NX)
    lea rdi, [rel inactive_root_smoke_space_info]
    lea rsi, [rel inactive_root_smoke_space_context]
    lea rdx, [rel lapic_mapping_request]
    call paging_space_register_verified
    mov [rel lapic_mapping_ledger_status], eax
    test eax, eax
    jnz .lapic_mapping_fatal_locked

    ; Release the original guard only after both manifest and ledger publication.
    mov edi, 2
    mov rsi, [rel apic_info_record + APIC_INFO.local_apic_base]
    mov edx, 4096
    lea rcx, [rel cache_policy_info_record]
    lea r8, [rel paging_alias_guard_context_record]
    call paging_alias_guard_callback
    mov [rel lapic_mapping_end_status], eax
    cmp eax, 1
    jne .lapic_mapping_fatal_locked
    mov dword [rel lapic_mapping_status], 1
    lea rdi, [rel serial_lapic_mapping_installed]
    call arch_serial_write
    jmp .lapic_mapping_done

.lapic_mapping_abort_guard:
    ; Planning or pre-publication commit failure is safe to unwind: no leaf was
    ; stored. END must match the exact BEGIN tuple or startup halts with lock held.
    mov edi, 2
    mov rsi, [rel apic_info_record + APIC_INFO.local_apic_base]
    mov edx, 4096
    lea rcx, [rel cache_policy_info_record]
    lea r8, [rel paging_alias_guard_context_record]
    call paging_alias_guard_callback
    mov [rel lapic_mapping_end_status], eax
    cmp eax, 1
    jne .lapic_mapping_fatal_locked
.lapic_mapping_begin_failed:
    mov dword [rel lapic_mapping_status], 0
    lea rdi, [rel serial_lapic_mapping_unavailable]
    call arch_serial_write
    jmp .lapic_mapping_done

.lapic_mapping_fatal_locked:
    ; A committed PTE with a stale manifest, or a failed END, is unrecoverable.
    lea rdi, [rel serial_lapic_mapping_fatal_locked]
    call arch_serial_write
    cli
.lapic_mapping_halt_locked:
    hlt
    jmp .lapic_mapping_halt_locked

.lapic_mapping_done:

    ; M220: map the claimed NVMe BAR0 register page into the private kernel
    ; root with the same guarded plan/commit/refresh/ledger transaction as the
    ; xAPIC page. A successful refresh here also satisfies the registry
    ; rebuild below. No controller register is accessed before CR3 handoff.
    cmp dword [rel address_space_build_status], 0
    jne ._nvme_map_done
    cmp dword [rel nvme_claim_status], 1
    jne ._nvme_map_done
    ; M221: map both claimed pages (registers, then admin doorbells), each in
    ; its own exact one-page guarded transaction.
    mov dword [rel nvme_map_page_index], 0
._nvme_map_page:
    mov eax, [rel nvme_map_page_index]
    shl rax, 12
    add rax, [rel nvme_info_record + PCI_NVME_INFO.bar0_physical]
    mov [rel nvme_map_page_physical], rax
    lea rax, [rel inactive_root_smoke_target_info]
    mov [rel nvme_mapping_edit_context + PAGING_EDIT_CONTEXT.paging_info], rax
    lea rax, [rel paging_resolve_uefi_identity]
    mov [rel nvme_mapping_edit_context + PAGING_EDIT_CONTEXT.table_resolver], rax
    lea rax, [rel paging_uefi_resolver_context]
    mov [rel nvme_mapping_edit_context + PAGING_EDIT_CONTEXT.resolver_cookie], rax
    lea rax, [rel nvme_mapping_target_validate]
    mov [rel nvme_mapping_edit_context + PAGING_EDIT_CONTEXT.target_validator], rax
    lea rax, [rel address_space_mapping_owner_context_record]
    mov [rel nvme_mapping_edit_context + PAGING_EDIT_CONTEXT.target_cookie], rax
    mov dword [rel nvme_mapping_edit_context + PAGING_EDIT_CONTEXT.target_owner_id], 0x454D564E
    mov dword [rel nvme_mapping_edit_context + PAGING_EDIT_CONTEXT.flags], PAGING_EDIT_CONTEXT_VALID
    mov qword [rel nvme_mapping_edit_context + PAGING_EDIT_CONTEXT.reserved], 0

    lea rax, [rel nvme_mapping_edit_context]
    mov [rel nvme_mapping_commit_context + PAGING_COMMIT_CONTEXT.edit_context], rax
    lea rax, [rel paging_info_record]
    mov [rel nvme_mapping_commit_context + PAGING_COMMIT_CONTEXT.active_paging_info], rax
    lea rax, [rel page_allocator_validate_table_owner_claim]
    mov [rel nvme_mapping_commit_context + PAGING_COMMIT_CONTEXT.table_owner_validator], rax
    lea rax, [rel page_allocator_info_record]
    mov [rel nvme_mapping_commit_context + PAGING_COMMIT_CONTEXT.table_owner_cookie], rax
    lea rax, [rel page_allocator_mapping_resolve_writable_alias]
    mov [rel nvme_mapping_commit_context + PAGING_COMMIT_CONTEXT.writable_alias_resolver], rax
    lea rax, [rel direct_map_alias_context]
    mov [rel nvme_mapping_commit_context + PAGING_COMMIT_CONTEXT.writable_cookie], rax
    lea rax, [rel paging_global_mutation_lock]
    mov [rel nvme_mapping_commit_context + PAGING_COMMIT_CONTEXT.serialization_lock], rax
    mov dword [rel nvme_mapping_commit_context + PAGING_COMMIT_CONTEXT.flags], PAGING_COMMIT_CONTEXT_VALID
    mov dword [rel nvme_mapping_commit_context + PAGING_COMMIT_CONTEXT.table_owner_id], PAGE_OWNER_PAGE_TABLE
    mov qword [rel nvme_mapping_commit_context + PAGING_COMMIT_CONTEXT.reserved], 0
    lea rax, [rel mmio_registry_info_record]
    mov [rel nvme_mapping_commit_context + PAGING_COMMIT_CONTEXT.mmio_registry], rax
    lea rax, [rel nvme_mmio_handle]
    mov [rel nvme_mapping_commit_context + PAGING_COMMIT_CONTEXT.mmio_handle], rax
    lea rax, [rel cache_policy_info_record]
    mov [rel nvme_mapping_commit_context + PAGING_COMMIT_CONTEXT.cache_policy], rax
    mov qword [rel nvme_mapping_commit_context + PAGING_COMMIT_CONTEXT.reserved2], 0

    ; Begin a fresh exact-page no-alias transaction. Failure here leaves the
    ; claimed resource unmapped and does not acquire the mutation lock.
    mov edi, 1
    mov rsi, [rel nvme_map_page_physical]
    mov edx, 4096
    lea rcx, [rel cache_policy_info_record]
    lea r8, [rel paging_alias_guard_context_record]
    call paging_alias_guard_callback
    mov [rel nvme_mapping_begin_status], eax
    cmp eax, 1
    jne ._nvme_map_begin_failed

    ; Plan the exact identity mapping with the xAPIC UC PAT selector.
    lea rdi, [rel nvme_mapping_edit_context]
    mov rsi, [rel nvme_map_page_physical]
    mov rdx, rsi
    mov ecx, (PAGING_MAP_FLAG_WRITE | PAGING_MAP_FLAG_NX | PAGING_MAP_FLAG_PWT | PAGING_MAP_FLAG_PCD)
    lea r8, [rel nvme_mapping_plan]
    call paging_plan_map_4k
    test eax, eax
    jnz ._nvme_map_abort_guard
    cmp dword [rel nvme_mapping_plan + PAGING_EDIT_PLAN.plan_flags], PAGING_PLAN_FLAG_VALID
    je ._nvme_map_plan_ready
    cmp dword [rel nvme_mapping_plan + PAGING_EDIT_PLAN.plan_flags], (PAGING_PLAN_FLAG_VALID | PAGING_PLAN_FLAG_MISSING)
    jne ._nvme_map_abort_guard
._nvme_map_plan_ready:
    ; Reserve all metadata capacity before the commit point. A full ledger,
    ; table journal, or access registry must fail before any LAPIC PTE is stored.
    mov eax, [rel inactive_root_smoke_space_info + PAGING_SPACE_INFO.mapping_count]
    cmp eax, [rel inactive_root_smoke_space_info + PAGING_SPACE_INFO.mapping_capacity]
    jae ._nvme_map_abort_guard
    cmp qword [rel inactive_root_smoke_space_info + PAGING_SPACE_INFO.generation], -1
    je ._nvme_map_abort_guard
    xor ecx, ecx
    cmp dword [rel nvme_mapping_plan + PAGING_EDIT_PLAN.plan_flags], PAGING_PLAN_FLAG_VALID
    je ._nvme_map_capacity_tables_ready
    mov ecx, [rel nvme_mapping_plan + PAGING_EDIT_PLAN.missing_level]
    cmp ecx, 1
    jbe ._nvme_map_abort_guard
    dec ecx
._nvme_map_capacity_tables_ready:
    mov eax, [rel direct_map_table_cookie + PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.table_count]
    add eax, ecx
    jc ._nvme_map_abort_guard
    cmp eax, [rel direct_map_table_cookie + PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.table_capacity]
    ja ._nvme_map_abort_guard
    add eax, 1
    jc ._nvme_map_abort_guard
    add eax, PAGE_ALLOCATOR_MAPPING_SMOKE_DATA_PAGES
    jc ._nvme_map_abort_guard
    cmp eax, [rel page_access_info_record + PAGE_ACCESS_INFO.mapping_capacity]
    ja ._nvme_map_abort_guard

    ; Both existing-parent and missing-parent paths borrow the exact guard.
    ; Missing tables append to the same persistent startup allocation journal.
    lea rdi, [rel nvme_mapping_commit_context]
    lea rsi, [rel nvme_mapping_plan]
    lea rdx, [rel direct_map_table_alloc_context]
    call paging_commit_map_4k_guarded
    mov [rel nvme_mapping_commit_status], eax
    test eax, eax
    jnz ._nvme_map_abort_guard

    ; Allocator generation changed when the missing table path was claimed.
    ; Rebuild the entire active-root access registry from root, retained data
    ; pages, and every page in the persistent allocation journal while the
    ; same global guard lock still prevents allocator/page-table mutation.
    lea rdi, [rel page_allocator_root_smoke_context]
    lea rsi, [rel direct_map_alias_context]
    mov rdx, [rel page_allocator_inactive_mapping_data_base]
    lea rcx, [rel direct_map_table_cookie]
    mov r9d, PAGE_ALLOCATOR_MAPPING_SMOKE_DATA_PAGES
    call page_allocator_mapping_refresh_access
    mov [rel direct_map_access_refresh_status], eax
    mov [rel lapic_mapping_access_refresh_status], eax
    cmp eax, 1
    jne ._nvme_map_fatal_locked
    mov eax, [rel direct_map_table_cookie + PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.table_count]
    inc eax
    add eax, PAGE_ALLOCATOR_MAPPING_SMOKE_DATA_PAGES
    cmp eax, [rel page_access_info_record + PAGE_ACCESS_INFO.mapping_count]
    jne ._nvme_map_fatal_locked
    mov rax, [rel page_allocator_info_record + PAGE_ALLOCATOR_INFO.generation]
    cmp rax, [rel page_access_info_record + PAGE_ACCESS_INFO.allocator_generation]
    jne ._nvme_map_fatal_locked

    ; Publication invalidates the old sealed manifest. Operation 5 rebuilds
    ; it under the borrowed lock and retains the original exact range guard.
    mov edi, 5
    mov rsi, [rel nvme_map_page_physical]
    mov edx, 4096
    lea rcx, [rel cache_policy_info_record]
    lea r8, [rel paging_alias_guard_context_record]
    call paging_alias_guard_callback
    mov [rel nvme_mapping_refresh_status], eax
    cmp eax, 1
    jne ._nvme_map_fatal_locked

    ; The verified lifecycle ledger borrows the still-held exact guard lock.
    ; It intentionally stores RW/NX only; the commit policy independently
    ; checked the live MMIO handle and effective UC PAT/MTRR policy.
    mov rax, [rel nvme_map_page_physical]
    mov [rel nvme_mapping_request + PAGING_SPACE_MAP_REQUEST.virtual_base], rax
    mov [rel nvme_mapping_request + PAGING_SPACE_MAP_REQUEST.physical_base], rax
    mov qword [rel nvme_mapping_request + PAGING_SPACE_MAP_REQUEST.page_count], 1
    mov dword [rel nvme_mapping_request + PAGING_SPACE_MAP_REQUEST.owner_id], 0x454D564E
    mov dword [rel nvme_mapping_request + PAGING_SPACE_MAP_REQUEST.map_flags], (PAGING_MAP_FLAG_WRITE | PAGING_MAP_FLAG_NX)
    lea rdi, [rel inactive_root_smoke_space_info]
    lea rsi, [rel inactive_root_smoke_space_context]
    lea rdx, [rel nvme_mapping_request]
    call paging_space_register_verified
    mov [rel nvme_mapping_ledger_status], eax
    test eax, eax
    jnz ._nvme_map_fatal_locked

    ; Release the original guard only after both manifest and ledger publication.
    mov edi, 2
    mov rsi, [rel nvme_map_page_physical]
    mov edx, 4096
    lea rcx, [rel cache_policy_info_record]
    lea r8, [rel paging_alias_guard_context_record]
    call paging_alias_guard_callback
    mov [rel nvme_mapping_end_status], eax
    cmp eax, 1
    jne ._nvme_map_fatal_locked
    inc dword [rel nvme_map_page_index]
    cmp dword [rel nvme_map_page_index], NVME_CLAIM_BYTES / 4096
    jb ._nvme_map_page
    mov dword [rel nvme_mapping_status], 1
    lea rdi, [rel serial_nvme_mapping_installed]
    call arch_serial_write
    jmp ._nvme_map_done

._nvme_map_abort_guard:
    ; Planning or pre-publication commit failure is safe to unwind: no leaf was
    ; stored. END must match the exact BEGIN tuple or startup halts with lock held.
    mov edi, 2
    mov rsi, [rel nvme_map_page_physical]
    mov edx, 4096
    lea rcx, [rel cache_policy_info_record]
    lea r8, [rel paging_alias_guard_context_record]
    call paging_alias_guard_callback
    mov [rel nvme_mapping_end_status], eax
    cmp eax, 1
    jne ._nvme_map_fatal_locked
._nvme_map_begin_failed:
    mov dword [rel nvme_mapping_status], 0
    lea rdi, [rel serial_nvme_mapping_unavailable]
    call arch_serial_write
    jmp ._nvme_map_done

._nvme_map_fatal_locked:
    ; A committed PTE with a stale manifest, or a failed END, is unrecoverable.
    lea rdi, [rel serial_lapic_mapping_fatal_locked]
    call arch_serial_write
    cli
._nvme_map_halt_locked:
    hlt
    jmp ._nvme_map_halt_locked

._nvme_map_done:

    ; If xAPIC mapping allocated tables, its guarded transaction already
    ; rebuilt the complete registry under the global lock. Otherwise refresh
    ; here, including after a failed build/rollback that advanced allocator epoch.
    cmp dword [rel lapic_mapping_access_refresh_status], 1
    je .lapic_access_registry_ready
    lea rdi, [rel page_allocator_root_smoke_context]
    lea rsi, [rel direct_map_alias_context]
    mov rdx, [rel page_allocator_inactive_mapping_data_base]
    lea rcx, [rel direct_map_table_cookie]
    mov r9d, PAGE_ALLOCATOR_MAPPING_SMOKE_DATA_PAGES
    call page_allocator_mapping_refresh_access
    mov [rel direct_map_access_refresh_status], eax
    cmp eax, 1
    jne .address_space_access_refresh_failed
    mov eax, [rel direct_map_table_cookie + PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.table_count]
    inc eax
    add eax, PAGE_ALLOCATOR_MAPPING_SMOKE_DATA_PAGES
    cmp eax, [rel page_access_info_record + PAGE_ACCESS_INFO.mapping_count]
    jne .address_space_access_refresh_failed
    mov rax, [rel page_allocator_info_record + PAGE_ALLOCATOR_INFO.generation]
    cmp rax, [rel page_access_info_record + PAGE_ACCESS_INFO.allocator_generation]
    jne .address_space_access_refresh_failed

.lapic_access_registry_ready:
    cmp dword [rel address_space_build_status], 0
    jne .address_space_build_failed
    mov rax, [rel page_allocator_info_record + PAGE_ALLOCATOR_INFO.generation]
    cmp rax, [rel boot_map_install_info_record + BOOT_MAP_INSTALL_INFO.allocator_generation]
    jb .address_space_access_refresh_failed

    ; M204 maps and zero-initializes every retained AP stack/CPU-local extent
    ; in the private inactive kernel root. Each slot receives a disjoint stack
    ; interval and a separately selected CPU-local virtual page.
    cmp dword [rel apic_info_record + APIC_INFO.ap_candidate_count], 0
    jne .ap_startup_map_candidate
    lea rdi, [rel serial_ap_startup_resources_map_skipped]
    call arch_serial_write
    jmp .ap_startup_map_gate

.ap_startup_map_candidate:
    mov dword [rel ap_startup_slot_index], 0
.ap_startup_map_slot_loop:
    mov eax, [rel ap_startup_slot_index]
    cmp eax, [rel ap_startup_resource_slot_count]
    jae .ap_startup_map_gate
    ; Restore the retained allocation/request pair for this AP. All mapping
    ; helpers remain single-flight; each completed pair is saved back to its
    ; MADT-indexed slot before the next AP is processed.
    imul rax, AP_TRAMPOLINE_RESOURCE_RECORD_size
    lea rsi, [rel ap_startup_resource_records]
    add rsi, rax
    lea rdi, [rel ap_startup_resource_record]
    mov ecx, AP_TRAMPOLINE_RESOURCE_RECORD_size / 8
    rep movsq
    mov eax, [rel ap_startup_slot_index]
    imul rax, AP_TRAMPOLINE_REQUEST_size
    lea rsi, [rel ap_startup_resource_requests]
    add rsi, rax
    lea rdi, [rel ap_startup_resource_request]
    mov ecx, AP_TRAMPOLINE_REQUEST_size / 8
    rep movsq
    ; The validation target is per-slot, not the first AP selected by M203.
    ; Keep the shared diagnostic/transport target synchronized with the
    ; resource record just restored before validating this AP's mapping.
    mov eax, [rel ap_startup_resource_record + AP_TRAMPOLINE_RESOURCE_RECORD.apic_id]
    mov [rel apic_init_target_id], eax
    ; A fresh transaction is required for each independent AP mapping.
    lea rdi, [rel ap_startup_map_transaction]
    xor eax, eax
    mov ecx, AP_TRAMPOLINE_MAP_TRANSACTION_size / 8
    rep stosq
.ap_startup_map_candidate_loaded:
    cmp dword [rel ap_startup_resource_record + AP_TRAMPOLINE_RESOURCE_RECORD.state], AP_TRAMPOLINE_RESOURCE_STATE_READY
    jne .ap_startup_map_invalid
    mov eax, [rel ap_startup_resource_record + AP_TRAMPOLINE_RESOURCE_RECORD.apic_id]
    cmp eax, [rel apic_init_target_id]
    jne .ap_startup_map_invalid
    mov rax, [rel ap_startup_resource_record + AP_TRAMPOLINE_RESOURCE_RECORD.allocator_info]
    lea rdx, [rel page_allocator_info_record]
    cmp rax, rdx
    jne .ap_startup_map_invalid

    ; Reserve a disjoint stack/guard interval for each AP. The stride is
    ; six stack pages plus the mapper's one-page guard interval.
    mov eax, [rel ap_startup_slot_index]
    imul rax, 0x7000
    mov rdx, 0xFFFFC00000005000
    add rdx, rax
    jc .ap_startup_map_invalid
    mov [rel ap_startup_resource_request + AP_TRAMPOLINE_REQUEST.stack_top], rdx
    mov rax, [rel inactive_root_smoke_target_info + PAGING_INFO.root_physical]
    mov [rel ap_startup_resource_request + AP_TRAMPOLINE_REQUEST.root_physical], rax
    mov rax, [rel paging_root_set_info_record + PAGING_ROOT_SET_INFO.generation]
    mov [rel ap_startup_resource_request + AP_TRAMPOLINE_REQUEST.root_generation], rax
    mov eax, [rel inactive_root_smoke_target_info + PAGING_INFO.virtual_address_bits]
    mov [rel ap_startup_resource_request + AP_TRAMPOLINE_REQUEST.virtual_address_bits], eax

    ; The allocation-time CPU-local pointer supplied only its 0x120 object
    ; offset. Select a genuinely unused target-root page for the mapping: the
    ; UEFI root may already occupy individual high-half pages for runtime data.
    ; Check the target PTE, guard registry, and lifecycle ledger before choosing.
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    mov r12, 0xFFFFD00000000000
    mov r13d, 256
    lea r14, [rel inactive_root_smoke_target_info]
    mov r15, [rel inactive_root_smoke_target_info + PAGING_INFO.root_physical]
.ap_startup_cpu_local_scan:
    mov rdi, r14
    mov rsi, r12
    lea rdx, [rel paging_resolve_uefi_identity]
    lea rcx, [rel paging_uefi_resolver_context]
    lea r8, [rel ap_startup_map_result]
    call paging_walk_virtual
    cmp eax, PAGING_ERROR_NOT_PRESENT
    je .ap_startup_cpu_local_pte_absent
    test eax, eax
    jz .ap_startup_cpu_local_next
    jmp .ap_startup_cpu_local_scan_failed

.ap_startup_cpu_local_pte_absent:
    mov rdi, r15
    mov rsi, r12
    mov edx, PAGE_ALLOCATOR_PAGE_SIZE
    call paging_guard_check_range
    cmp eax, PAGING_ERROR_GUARD_RESERVED
    je .ap_startup_cpu_local_next
    test eax, eax
    jnz .ap_startup_cpu_local_scan_failed

    ; A PTE may be absent while a lifecycle row still owns the VA interval.
    ; Reject any ledger overlap before the mapper attempts publication.
    mov ecx, [rel inactive_root_smoke_space_info + PAGING_SPACE_INFO.mapping_count]
    mov rbx, [rel inactive_root_smoke_space_info + PAGING_SPACE_INFO.mappings_pointer]
    xor edx, edx
.ap_startup_cpu_local_ledger_loop:
    cmp edx, ecx
    jae .ap_startup_cpu_local_found
    mov rax, rdx
    imul rax, PAGING_SPACE_MAPPING_size
    add rax, rbx
    mov r8, [rax + PAGING_SPACE_MAPPING.virtual_base]
    mov r9, [rax + PAGING_SPACE_MAPPING.page_count]
    shl r9, PAGE_ALLOCATOR_PAGE_SHIFT
    add r9, r8
    jc .ap_startup_cpu_local_scan_failed
    mov r10, r12
    add r10, PAGE_ALLOCATOR_PAGE_SIZE
    jc .ap_startup_cpu_local_scan_failed
    cmp r8, r10
    jae .ap_startup_cpu_local_ledger_next
    cmp r12, r9
    jae .ap_startup_cpu_local_ledger_next
    jmp .ap_startup_cpu_local_next
.ap_startup_cpu_local_ledger_next:
    inc edx
    jmp .ap_startup_cpu_local_ledger_loop

.ap_startup_cpu_local_found:
    mov rax, [rel ap_startup_resource_request + AP_TRAMPOLINE_REQUEST.cpu_local]
    and eax, (PAGE_ALLOCATOR_PAGE_SIZE - 1)
    add rax, r12
    jc .ap_startup_cpu_local_scan_failed
    mov [rel ap_startup_resource_request + AP_TRAMPOLINE_REQUEST.cpu_local], rax
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    jmp .ap_startup_cpu_local_selected

.ap_startup_cpu_local_next:
    add r12, PAGE_ALLOCATOR_PAGE_SIZE
    jc .ap_startup_cpu_local_scan_failed
    dec r13d
    jnz .ap_startup_cpu_local_scan
.ap_startup_cpu_local_scan_failed:
    mov dword [rel ap_startup_map_status], AP_TRAMPOLINE_RESOURCE_STATUS_INVALID
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    jmp .ap_startup_map_failed

.ap_startup_cpu_local_selected:
    lea rax, [rel apic_info_record]
    mov [rel ap_startup_resource_request + AP_TRAMPOLINE_REQUEST.apic_info], rax

    lea rax, [rel inactive_root_smoke_target_info]
    mov [rel ap_startup_map_context + AP_TRAMPOLINE_STARTUP_MAP_CONTEXT.target_paging_info], rax
    lea rax, [rel ap_startup_resource_record]
    mov [rel ap_startup_map_context + AP_TRAMPOLINE_STARTUP_MAP_CONTEXT.resource_record], rax
    lea rax, [rel ap_startup_resource_request]
    mov [rel ap_startup_map_context + AP_TRAMPOLINE_STARTUP_MAP_CONTEXT.request], rax
    lea rax, [rel direct_map_edit_context]
    mov [rel ap_startup_map_context + AP_TRAMPOLINE_STARTUP_MAP_CONTEXT.edit_context], rax
    lea rax, [rel direct_map_commit_context]
    mov [rel ap_startup_map_context + AP_TRAMPOLINE_STARTUP_MAP_CONTEXT.commit_context], rax
    lea rax, [rel direct_map_table_alloc_context]
    mov [rel ap_startup_map_context + AP_TRAMPOLINE_STARTUP_MAP_CONTEXT.table_alloc_context], rax
    lea rax, [rel direct_map_install_plan_scratch]
    mov [rel ap_startup_map_context + AP_TRAMPOLINE_STARTUP_MAP_CONTEXT.plan_scratch], rax
    lea rax, [rel cache_policy_info_record]
    mov [rel ap_startup_map_context + AP_TRAMPOLINE_STARTUP_MAP_CONTEXT.cache_policy_info], rax
    lea rax, [rel paging_resolve_uefi_identity]
    mov [rel ap_startup_map_context + AP_TRAMPOLINE_STARTUP_MAP_CONTEXT.table_resolver], rax
    lea rax, [rel paging_uefi_resolver_context]
    mov [rel ap_startup_map_context + AP_TRAMPOLINE_STARTUP_MAP_CONTEXT.resolver_cookie], rax
    lea rax, [rel ap_startup_map_result]
    mov [rel ap_startup_map_context + AP_TRAMPOLINE_STARTUP_MAP_CONTEXT.walk_result], rax

    lea rax, [rel ap_startup_map_context]
    mov [rel ap_startup_map_adapter + AP_TRAMPOLINE_MAP_ADAPTER_CONTEXT.cookie], rax
    lea rax, [rel ap_startup_map_page]
    mov [rel ap_startup_map_adapter + AP_TRAMPOLINE_MAP_ADAPTER_CONTEXT.map_page], rax
    lea rax, [rel ap_startup_verify_page]
    mov [rel ap_startup_map_adapter + AP_TRAMPOLINE_MAP_ADAPTER_CONTEXT.verify_page], rax
    lea rax, [rel ap_startup_unmap_context]
    mov [rel ap_startup_map_adapter + AP_TRAMPOLINE_MAP_ADAPTER_CONTEXT.unmap_context], rax
    mov dword [rel ap_startup_map_adapter + AP_TRAMPOLINE_MAP_ADAPTER_CONTEXT.flags], AP_TRAMPOLINE_MAP_ADAPTER_CONTEXT_VALID
    mov dword [rel ap_startup_map_adapter + AP_TRAMPOLINE_MAP_ADAPTER_CONTEXT.reserved], 0

    lea rax, [rel inactive_root_smoke_space_context]
    mov [rel ap_startup_unmap_context + PAGING_SPACE_UNMAP_CONTEXT.space_context], rax
    lea rax, [rel page_allocator_mapping_resolve_writable_alias]
    mov [rel ap_startup_unmap_context + PAGING_SPACE_UNMAP_CONTEXT.writable_alias_resolver], rax
    lea rax, [rel direct_map_alias_context]
    mov [rel ap_startup_unmap_context + PAGING_SPACE_UNMAP_CONTEXT.writable_cookie], rax
    lea rax, [rel page_allocator_mapping_table_release]
    mov [rel ap_startup_unmap_context + PAGING_SPACE_UNMAP_CONTEXT.release_table_page], rax
    lea rax, [rel direct_map_table_cookie]
    mov [rel ap_startup_unmap_context + PAGING_SPACE_UNMAP_CONTEXT.release_cookie], rax
    mov dword [rel ap_startup_unmap_context + PAGING_SPACE_UNMAP_CONTEXT.reclaimed_count], 0
    mov dword [rel ap_startup_unmap_context + PAGING_SPACE_UNMAP_CONTEXT.leaked_count], 0
    mov dword [rel ap_startup_unmap_context + PAGING_SPACE_UNMAP_CONTEXT.flags], PAGING_SPACE_UNMAP_CONTEXT_VALID
    mov dword [rel ap_startup_unmap_context + PAGING_SPACE_UNMAP_CONTEXT.reserved], 0

    lea rdi, [rel ap_startup_map_transaction]
    lea rsi, [rel ap_startup_resource_record]
    lea rdx, [rel ap_startup_resource_request]
    lea rcx, [rel inactive_root_smoke_space_info]
    lea r8, [rel inactive_root_smoke_space_context]
    lea r9, [rel ap_startup_map_adapter]
    call ap_trampoline_resources_map
    mov [rel ap_startup_map_status], eax
    test eax, eax
    jnz .ap_startup_map_failed

    ; Publish the mapped stack top before Rust validates the resource
    ; extent transaction. AP launch still occurs only after initialization.
    mov rax, [rel ap_startup_map_transaction + AP_TRAMPOLINE_MAP_TRANSACTION.stack_virtual_base]
    add rax, [rel ap_startup_resource_record + AP_TRAMPOLINE_RESOURCE_RECORD.stack_bytes]
    jc .ap_startup_map_invalid
    mov [rel ap_startup_resource_request + AP_TRAMPOLINE_REQUEST.stack_top], rax

    ; The map API returns only after each target-root page has been
    ; committed, independently walked, and registered in the lifecycle ledger.
    ; The mapper may allocate intermediate tables. Rebuild the current-root
    ; writable-alias registry against the resulting allocator epoch before
    ; initialization is allowed to register AP resource aliases.
    lea rdi, [rel page_allocator_root_smoke_context]
    lea rsi, [rel direct_map_alias_context]
    mov rdx, [rel page_allocator_inactive_mapping_data_base]
    lea rcx, [rel direct_map_table_cookie]
    mov r9d, PAGE_ALLOCATOR_MAPPING_SMOKE_DATA_PAGES
    call page_allocator_mapping_refresh_access
    mov [rel direct_map_access_refresh_status], eax
    cmp eax, 1
    jne .ap_startup_map_refresh_failed
    ; Initialize through physical identity aliases in the still-active UEFI
    ; root. The initializer independently walks every page, proves writable
    ; supervisor NX/PAT0/effective-WB attributes, registers both aliases, and
    ; zeros the complete extents while the BSP mutation lock is held.
    lea rax, [rel ap_startup_active_paging_info]
    mov [rel ap_startup_resource_init_context + AP_TRAMPOLINE_RESOURCE_INIT_CONTEXT.active_paging_info], rax
    lea rax, [rel cpu_info_record]
    mov [rel ap_startup_resource_init_context + AP_TRAMPOLINE_RESOURCE_INIT_CONTEXT.cpu_info], rax
    lea rax, [rel paging_resolve_uefi_identity]
    mov [rel ap_startup_resource_init_context + AP_TRAMPOLINE_RESOURCE_INIT_CONTEXT.table_resolver], rax
    lea rax, [rel paging_uefi_resolver_context]
    mov [rel ap_startup_resource_init_context + AP_TRAMPOLINE_RESOURCE_INIT_CONTEXT.resolver_cookie], rax
    lea rax, [rel cache_policy_info_record]
    mov [rel ap_startup_resource_init_context + AP_TRAMPOLINE_RESOURCE_INIT_CONTEXT.cache_policy_info], rax
    lea rax, [rel page_access_info_record]
    mov [rel ap_startup_resource_init_context + AP_TRAMPOLINE_RESOURCE_INIT_CONTEXT.page_access_info], rax
    mov rax, [rel ap_startup_resource_record + AP_TRAMPOLINE_RESOURCE_RECORD.stack_base]
    mov [rel ap_startup_resource_init_context + AP_TRAMPOLINE_RESOURCE_INIT_CONTEXT.stack_alias], rax
    mov rax, [rel ap_startup_resource_record + AP_TRAMPOLINE_RESOURCE_RECORD.cpu_local_base]
    mov [rel ap_startup_resource_init_context + AP_TRAMPOLINE_RESOURCE_INIT_CONTEXT.cpu_local_alias], rax
    mov dword [rel ap_startup_resource_init_context + AP_TRAMPOLINE_RESOURCE_INIT_CONTEXT.flags], AP_TRAMPOLINE_RESOURCE_INIT_CONTEXT_VALID
    mov dword [rel ap_startup_resource_init_context + AP_TRAMPOLINE_RESOURCE_INIT_CONTEXT.reserved], 0
    lea rax, [rel kernel_stack_bottom]
    mov [rel ap_startup_resource_init_context + AP_TRAMPOLINE_RESOURCE_INIT_CONTEXT.bsp_stack_base], rax
    mov qword [rel ap_startup_resource_init_context + AP_TRAMPOLINE_RESOURCE_INIT_CONTEXT.bsp_stack_bytes], 16384

    call paging_global_lock_try_acquire
    test eax, eax
    jz .ap_startup_init_lock_failed
    lea rdi, [rel ap_startup_resource_record]
    lea rsi, [rel ap_startup_resource_request]
    lea rdx, [rel ap_startup_map_transaction]
    lea rcx, [rel ap_startup_resource_init_context]
    call ap_trampoline_resources_initialize
    mov [rel ap_startup_init_status], eax
    call paging_global_lock_release
    cmp qword [rel paging_global_mutation_lock], 0
    je .ap_startup_init_lock_released
    mov dword [rel ap_startup_init_status], AP_TRAMPOLINE_RESOURCE_STATUS_LOCK
    jmp .ap_startup_init_failed
.ap_startup_init_lock_released:
    cmp dword [rel ap_startup_init_status], 0
    jne .ap_startup_init_failed
    lea rdi, [rel serial_ap_startup_resources_mapped_initialized]
    call arch_serial_write
    mov edi, [rel ap_startup_resource_record + AP_TRAMPOLINE_RESOURCE_RECORD.apic_id]
    call arch_serial_write_hex64
    lea rdi, [rel serial_ap_startup_resource_pages]
    call arch_serial_write
    mov rdi, [rel ap_startup_resource_record + AP_TRAMPOLINE_RESOURCE_RECORD.stack_page_count]
    call arch_serial_write_hex64
    mov rdi, [rel ap_startup_resource_record + AP_TRAMPOLINE_RESOURCE_RECORD.cpu_local_page_count]
    call arch_serial_write_hex64
    ; Retain the mapped virtual addresses with this AP's allocation record.
    mov eax, [rel ap_startup_slot_index]
    imul rax, AP_TRAMPOLINE_RESOURCE_RECORD_size
    lea rdi, [rel ap_startup_resource_records]
    add rdi, rax
    lea rsi, [rel ap_startup_resource_record]
    mov ecx, AP_TRAMPOLINE_RESOURCE_RECORD_size / 8
    rep movsq
    mov eax, [rel ap_startup_slot_index]
    imul rax, AP_TRAMPOLINE_REQUEST_size
    lea rdi, [rel ap_startup_resource_requests]
    add rdi, rax
    lea rsi, [rel ap_startup_resource_request]
    mov ecx, AP_TRAMPOLINE_REQUEST_size / 8
    rep movsq
    inc dword [rel ap_startup_slot_index]
    jmp .ap_startup_map_slot_loop

.ap_startup_map_invalid:
    mov dword [rel ap_startup_map_status], AP_TRAMPOLINE_RESOURCE_STATUS_INVALID
    jmp .ap_startup_map_failed
.ap_startup_map_refresh_failed:
    mov dword [rel ap_startup_map_status], AP_TRAMPOLINE_RESOURCE_STATUS_GENERATION
.ap_startup_map_failed:
    lea rdi, [rel serial_ap_startup_resource_mapping_failed]
    call arch_serial_write
    mov edi, [rel ap_startup_map_status]
    call arch_serial_write_hex64
    lea rdi, [rel serial_ap_startup_map_transaction_state]
    call arch_serial_write
    mov edi, [rel ap_startup_map_transaction + AP_TRAMPOLINE_MAP_TRANSACTION.state]
    call arch_serial_write_hex64
    mov rdi, [rel ap_startup_map_transaction + AP_TRAMPOLINE_MAP_TRANSACTION.stack_mapped_count]
    call arch_serial_write_hex64
    mov rdi, [rel ap_startup_map_transaction + AP_TRAMPOLINE_MAP_TRANSACTION.cpu_local_mapped_count]
    call arch_serial_write_hex64
    jmp kernel_halt

.ap_startup_init_lock_failed:
    mov dword [rel ap_startup_init_status], AP_TRAMPOLINE_RESOURCE_STATUS_LOCK
    jmp .ap_startup_init_failed
.ap_startup_init_failed:
    lea rdi, [rel serial_ap_startup_resource_mapping_failed]
    call arch_serial_write
    mov edi, [rel ap_startup_init_status]
    call arch_serial_write_hex64
    lea rdi, [rel serial_ap_startup_map_transaction_state]
    call arch_serial_write
    mov edi, [rel ap_startup_map_transaction + AP_TRAMPOLINE_MAP_TRANSACTION.state]
    call arch_serial_write_hex64
    mov rdi, [rel ap_startup_map_transaction + AP_TRAMPOLINE_MAP_TRANSACTION.stack_mapped_count]
    call arch_serial_write_hex64
    mov rdi, [rel ap_startup_map_transaction + AP_TRAMPOLINE_MAP_TRANSACTION.cpu_local_mapped_count]
    call arch_serial_write_hex64
    lea rdi, [rel serial_ap_startup_init_stage]
    call arch_serial_write
    mov edi, [rel ap_trampoline_resources_init_debug_stage]
    call arch_serial_write_hex64
    lea rdi, [rel serial_ap_startup_init_ranges]
    call arch_serial_write
    mov rdi, [rel inactive_root_smoke_space_context + PAGING_SPACE_CONTEXT.active_paging_info]
    call arch_serial_write_hex64
    lea rdi, [rel kernel_stack_bottom]
    call arch_serial_write_hex64
    lea rdi, [rel kernel_stack_top]
    call arch_serial_write_hex64
    mov rdi, [rel ap_startup_resource_init_context + AP_TRAMPOLINE_RESOURCE_INIT_CONTEXT.bsp_stack_base]
    call arch_serial_write_hex64
    mov rdi, [rel ap_startup_resource_init_context + AP_TRAMPOLINE_RESOURCE_INIT_CONTEXT.bsp_stack_bytes]
    call arch_serial_write_hex64
    lea rdi, [rel serial_ap_startup_init_pte]
    call arch_serial_write
    mov edi, [rel ap_trampoline_resources_init_debug_effective_flags]
    call arch_serial_write_hex64
    mov rdi, [rel ap_trampoline_resources_init_debug_page_size]
    call arch_serial_write_hex64
    mov rdi, [rel ap_trampoline_resources_init_debug_leaf_entry]
    call arch_serial_write_hex64
    lea rdi, [rel serial_ap_startup_init_registry]
    call arch_serial_write
    mov r13, [rel ap_startup_resource_init_context + AP_TRAMPOLINE_RESOURCE_INIT_CONTEXT.page_access_info]
    mov edi, [r13 + PAGE_ACCESS_INFO.mapping_count]
    call arch_serial_write_hex64
    mov edi, [r13 + PAGE_ACCESS_INFO.mapping_capacity]
    call arch_serial_write_hex64
    mov rdi, [r13 + PAGE_ACCESS_INFO.allocator_generation]
    call arch_serial_write_hex64
    mov r12, [r13 + PAGE_ACCESS_INFO.mappings_pointer]
    mov rdi, [r12 + PAGE_ACCESS_RANGE.virtual_base]
    call arch_serial_write_hex64
    mov rdi, [r12 + PAGE_ACCESS_RANGE.physical_base]
    call arch_serial_write_hex64
    mov rdi, [r12 + PAGE_ACCESS_RANGE.page_count]
    call arch_serial_write_hex64
    mov edi, [r12 + PAGE_ACCESS_RANGE.owner_id]
    call arch_serial_write_hex64
    mov edi, [r12 + PAGE_ACCESS_RANGE.flags]
    call arch_serial_write_hex64
    mov rdi, [rel ap_startup_resource_init_context + AP_TRAMPOLINE_RESOURCE_INIT_CONTEXT.stack_alias]
    call arch_serial_write_hex64
    mov rdi, [rel ap_startup_resource_init_context + AP_TRAMPOLINE_RESOURCE_INIT_CONTEXT.cpu_local_alias]
    call arch_serial_write_hex64
    mov rdi, [rel ap_startup_resource_record + AP_TRAMPOLINE_RESOURCE_RECORD.stack_base]
    call arch_serial_write_hex64
    mov rdi, [rel ap_startup_resource_record + AP_TRAMPOLINE_RESOURCE_RECORD.cpu_local_base]
    call arch_serial_write_hex64
    lea rdi, [rel serial_ap_startup_init_last_error]
    call arch_serial_write
    mov r13, [rel ap_startup_resource_init_context + AP_TRAMPOLINE_RESOURCE_INIT_CONTEXT.page_access_info]
    mov edi, [r13 + PAGE_ACCESS_INFO.last_error]
    call arch_serial_write_hex64
    mov edi, [rel ap_trampoline_resources_init_debug_owner_check]
    call arch_serial_write_hex64
    mov edi, [rel ap_trampoline_resources_init_debug_zero_expected]
    call arch_serial_write_hex64
    mov edi, [rel ap_trampoline_resources_init_debug_zero_actual]
    call arch_serial_write_hex64
    mov edi, [rel ap_trampoline_resources_init_debug_zero_index]
    call arch_serial_write_hex64
    mov r12, [r13 + PAGE_ACCESS_INFO.mappings_pointer]
    lea rdi, [rel serial_ap_startup_init_row1]
    call arch_serial_write
    lea r14, [r12 + PAGE_ACCESS_RANGE_size]
    mov rdi, [r14 + PAGE_ACCESS_RANGE.virtual_base]
    call arch_serial_write_hex64
    mov rdi, [r14 + PAGE_ACCESS_RANGE.physical_base]
    call arch_serial_write_hex64
    mov rdi, [r14 + PAGE_ACCESS_RANGE.page_count]
    call arch_serial_write_hex64
    mov edi, [r14 + PAGE_ACCESS_RANGE.owner_id]
    call arch_serial_write_hex64
    mov edi, [r14 + PAGE_ACCESS_RANGE.flags]
    call arch_serial_write_hex64
    lea rdi, [rel serial_ap_startup_init_owner_rows]
    call arch_serial_write
    mov r13, [rel ap_startup_resource_record + AP_TRAMPOLINE_RESOURCE_RECORD.allocator_info]
    mov r12, [r13 + PAGE_ALLOCATOR_INFO.owners_pointer]
    mov r15d, [r13 + PAGE_ALLOCATOR_INFO.owner_count]
    xor ebx, ebx
.ap_init_diag_owner_loop:
    cmp ebx, r15d
    jae .ap_init_diag_owner_done
    mov r14, rbx
    imul r14, PAGE_OWNER_RANGE_size
    add r14, r12
    mov rax, [r14 + PAGE_OWNER_RANGE.base]
    mov rdx, [r14 + PAGE_OWNER_RANGE.page_count]
    shl rdx, PAGE_ALLOCATOR_PAGE_SHIFT
    add rdx, rax
    jc .ap_init_diag_owner_next
    cmp rdx, [rel ap_startup_resource_record + AP_TRAMPOLINE_RESOURCE_RECORD.cpu_local_base]
    jbe .ap_init_diag_owner_next
    mov r10, [rel ap_startup_resource_record + AP_TRAMPOLINE_RESOURCE_RECORD.cpu_local_base]
    add r10, PAGE_ALLOCATOR_PAGE_SIZE
    cmp rax, r10
    jae .ap_init_diag_owner_next
.ap_init_diag_owner_print:
    mov rdi, [r14 + PAGE_OWNER_RANGE.base]
    call arch_serial_write_hex64
    mov rdi, [r14 + PAGE_OWNER_RANGE.page_count]
    call arch_serial_write_hex64
    mov edi, [r14 + PAGE_OWNER_RANGE.owner_id]
    call arch_serial_write_hex64
    mov edi, [r14 + PAGE_OWNER_RANGE.flags]
    call arch_serial_write_hex64
.ap_init_diag_owner_next:
    inc ebx
    jmp .ap_init_diag_owner_loop
.ap_init_diag_owner_done:
    lea rdi, [rel serial_ap_startup_init_row]
    call arch_serial_write
    mov edi, [rel ap_trampoline_resources_init_debug_row_index]
    call arch_serial_write_hex64
    mov rdi, [rel ap_trampoline_resources_init_debug_row_virtual]
    call arch_serial_write_hex64
    mov rdi, [rel ap_trampoline_resources_init_debug_row_physical]
    call arch_serial_write_hex64
    mov rdi, [rel ap_trampoline_resources_init_debug_row_pages]
    call arch_serial_write_hex64
    mov edi, [rel ap_trampoline_resources_init_debug_row_owner]
    call arch_serial_write_hex64
    mov edi, [rel ap_trampoline_resources_init_debug_row_flags]
    call arch_serial_write_hex64
    mov rdi, [rel ap_trampoline_resources_init_debug_row_address]
    call arch_serial_write_hex64
    mov rdi, [rel ap_trampoline_resources_init_debug_ranges_pointer]
    call arch_serial_write_hex64
    mov rax, [rel inactive_root_smoke_space_context + PAGING_SPACE_CONTEXT.active_paging_info]
    mov edi, [rax + PAGING_INFO.flags]
    call arch_serial_write_hex64
    mov rdi, [rax + PAGING_INFO.efer]
    call arch_serial_write_hex64
    jmp kernel_halt
.ap_startup_map_gate:
    ; Restore the generic RAM mapper context after the AP-specific callbacks.
    ; The edit/commit bundle is shared with the direct-map builder but no
    ; longer carries AP-owner policy once the five AP leaves are committed.
    lea rax, [rel direct_map_install_target_validate]
    mov [rel direct_map_edit_context + PAGING_EDIT_CONTEXT.target_validator], rax
    lea rax, [rel direct_map_info_record]
    mov [rel direct_map_edit_context + PAGING_EDIT_CONTEXT.target_cookie], rax
    mov dword [rel direct_map_edit_context + PAGING_EDIT_CONTEXT.target_owner_id], DIRECT_MAP_OWNER_RAM
    lea rdi, [rel serial_ap_startup_resources_map_gate_ready]
    call arch_serial_write

    ; The root-set descriptor was enrolled by M173 with the original
    ; allocator-ledger callback. M175 used the stricter callback while building;
    ; restore the descriptor-identical callback before the seal reuses it.
    lea rax, [rel page_allocator_validate_table_owner]
    mov [rel inactive_root_smoke_space_context + PAGING_SPACE_CONTEXT.table_owner_validator], rax
    lea rax, [rel page_allocator_info_record]
    mov [rel inactive_root_smoke_space_context + PAGING_SPACE_CONTEXT.table_owner_cookie], rax

    lea rdi, [rel address_space_build_context_record]
    call address_space_build_seal
    mov [rel address_space_build_seal_status], eax
    test eax, eax
    jnz .address_space_seal_failed
    test dword [rel address_space_build_info_record + ADDRESS_SPACE_BUILD_INFO.flags], ADDRESS_SPACE_BUILD_FLAG_SEALED
    jz .address_space_seal_failed
    lea rdi, [rel serial_address_space_build_ready]
    call arch_serial_write

    ; M176: prove software activation readiness and seal the lifecycle ledger.
    ; This publishes metadata only; the inherited UEFI root remains active.
    lea rdi, [rel address_space_build_context_record]
    call address_space_build_prepare_activation
    test eax, eax
    jnz .address_space_activation_failed

    ; Independently validate every activation-report field before declaring
    ; readiness. The candidate must remain inactive and require a PCID-0 flush.
    cmp dword [rel address_space_activation_report_record + ADDRESS_SPACE_ACTIVATION_REPORT.flags], (ADDRESS_SPACE_ACTIVATION_REPORT_VALID | ADDRESS_SPACE_ACTIVATION_REPORT_READY | ADDRESS_SPACE_ACTIVATION_REPORT_LEDGER_SEALED | ADDRESS_SPACE_ACTIVATION_REPORT_ALLOCATOR_STABLE | ADDRESS_SPACE_ACTIVATION_REPORT_ROOT_INACTIVE | ADDRESS_SPACE_ACTIVATION_REPORT_TLB_FLUSH_REQUIRED | ADDRESS_SPACE_ACTIVATION_REPORT_BOOT_VERIFIED)
    jne .address_space_activation_report_invalid
    cmp dword [rel address_space_activation_report_record + ADDRESS_SPACE_ACTIVATION_REPORT.last_error], ADDRESS_SPACE_BUILD_ERROR_NONE
    jne .address_space_activation_report_invalid
    mov rax, [rel inactive_root_smoke_target_info + PAGING_INFO.root_physical]
    cmp [rel address_space_activation_report_record + ADDRESS_SPACE_ACTIVATION_REPORT.root_physical], rax
    jne .address_space_activation_report_invalid
    mov rax, [rel inactive_root_smoke_space_info + PAGING_SPACE_INFO.generation]
    cmp [rel address_space_activation_report_record + ADDRESS_SPACE_ACTIVATION_REPORT.space_generation], rax
    jne .address_space_activation_report_invalid
    mov rax, [rel page_allocator_info_record + PAGE_ALLOCATOR_INFO.generation]
    cmp [rel address_space_activation_report_record + ADDRESS_SPACE_ACTIVATION_REPORT.allocator_generation], rax
    jne .address_space_activation_report_invalid
    mov rax, [rel inactive_root_smoke_space_info + PAGING_SPACE_INFO.activation_generation]
    cmp [rel address_space_activation_report_record + ADDRESS_SPACE_ACTIVATION_REPORT.activation_generation], rax
    jne .address_space_activation_report_invalid
    cmp dword [rel address_space_activation_report_record + ADDRESS_SPACE_ACTIVATION_REPORT.required_cr3_flush], ADDRESS_SPACE_ACTIVATION_CR3_FLUSH_PCID0
    jne .address_space_activation_report_invalid
    cmp dword [rel address_space_activation_report_record + ADDRESS_SPACE_ACTIVATION_REPORT.pcid], 0
    jne .address_space_activation_report_invalid
    cmp dword [rel inactive_root_smoke_space_info + PAGING_SPACE_INFO.flags], (PAGING_SPACE_FLAG_VALID | PAGING_SPACE_FLAG_SEALED | PAGING_SPACE_FLAG_TLB_FLUSH_REQUIRED)
    jne .address_space_activation_report_invalid
    cmp dword [rel inactive_root_smoke_space_info + PAGING_SPACE_INFO.pcid], 0
    jne .address_space_activation_report_invalid

    lea rdi, [rel serial_address_space_activation_ready]
    call arch_serial_write

    ; M178: verify that the sealed candidate can become the active kernel root
    ; in the closed-world root inventory. This is a metadata-only preflight.
    lea rdi, [rel paging_root_set_info_record]
    mov rsi, [rel inactive_root_smoke_target_info + PAGING_INFO.root_physical]
    mov rdx, [rel paging_root_set_info_record + PAGING_ROOT_SET_INFO.generation]
    call paging_root_set_prepare_kernel_activation
    mov [rel kernel_root_inventory_preflight_status], eax
    test eax, eax
    jnz .kernel_root_inventory_preflight_failed
    lea rdi, [rel serial_kernel_root_inventory_preflight_ready]
    call arch_serial_write
    jmp .memory_map_done

.kernel_root_inventory_preflight_failed:
    lea rdi, [rel serial_kernel_root_inventory_preflight_failed]
    call arch_serial_write
    mov edi, [rel kernel_root_inventory_preflight_status]
    call arch_serial_write_hex64
    mov rdi, [rel paging_root_set_info_record + PAGING_ROOT_SET_INFO.generation]
    call arch_serial_write_hex64
    jmp kernel_halt

.address_space_activation_report_invalid:
    mov dword [rel address_space_activation_report_record + ADDRESS_SPACE_ACTIVATION_REPORT.last_error], ADDRESS_SPACE_BUILD_ERROR_ACTIVATION
    mov dword [rel address_space_build_info_record + ADDRESS_SPACE_BUILD_INFO.last_error], ADDRESS_SPACE_BUILD_ERROR_ACTIVATION
.address_space_activation_failed:
    ; Never continue normal startup with a failed or inconsistent readiness
    ; report. Emit the captured state for diagnosis, then halt with root inactive.
    lea rdi, [rel serial_address_space_activation_failed]
    call arch_serial_write
    mov edi, [rel address_space_activation_report_record + ADDRESS_SPACE_ACTIVATION_REPORT.last_error]
    call arch_serial_write_hex64
    mov edi, [rel address_space_activation_report_record + ADDRESS_SPACE_ACTIVATION_REPORT.flags]
    call arch_serial_write_hex64
    mov rdi, [rel address_space_activation_report_record + ADDRESS_SPACE_ACTIVATION_REPORT.root_physical]
    call arch_serial_write_hex64
    mov rdi, [rel address_space_activation_report_record + ADDRESS_SPACE_ACTIVATION_REPORT.space_generation]
    call arch_serial_write_hex64
    mov rdi, [rel address_space_activation_report_record + ADDRESS_SPACE_ACTIVATION_REPORT.allocator_generation]
    call arch_serial_write_hex64
    mov edi, [rel address_space_activation_report_record + ADDRESS_SPACE_ACTIVATION_REPORT.required_cr3_flush]
    call arch_serial_write_hex64
    mov edi, [rel address_space_activation_report_record + ADDRESS_SPACE_ACTIVATION_REPORT.pcid]
    call arch_serial_write_hex64
    mov edi, [rel address_space_activation_stage_record]
    call arch_serial_write_hex64
    jmp kernel_halt
.address_space_access_refresh_failed:
    ; A partial registry is not safe to consume; fail closed and keep the root
    ; inactive even if both installers had completed.
    mov dword [rel page_access_info_record + PAGE_ACCESS_INFO.flags], 0
    mov dword [rel page_access_info_record + PAGE_ACCESS_INFO.last_error], PAGE_ACCESS_ERROR_LEDGER
    mov dword [rel address_space_build_info_record + ADDRESS_SPACE_BUILD_INFO.last_error], ADDRESS_SPACE_BUILD_ERROR_ACCESS_REGISTRY
    or dword [rel address_space_build_info_record + ADDRESS_SPACE_BUILD_INFO.flags], ADDRESS_SPACE_BUILD_FLAG_FAILED
    jmp .address_space_build_failed
.address_space_seal_failed:
    or dword [rel address_space_build_info_record + ADDRESS_SPACE_BUILD_INFO.flags], ADDRESS_SPACE_BUILD_FLAG_FAILED
.address_space_build_failed:
    lea rdi, [rel serial_address_space_build_failed]
    call arch_serial_write
    mov edi, [rel address_space_build_status]
    call arch_serial_write_hex64
    mov edi, [rel address_space_build_info_record + ADDRESS_SPACE_BUILD_INFO.last_error]
    call arch_serial_write_hex64
    mov edi, [rel address_space_build_info_record + ADDRESS_SPACE_BUILD_INFO.boot_error]
    call arch_serial_write_hex64
    mov edi, [rel boot_map_plan_failure_stage]
    call arch_serial_write_hex64
    mov edi, [rel boot_map_plan_paging_detail]
    call arch_serial_write_hex64
    mov edi, [rel inactive_root_smoke_target_info + PAGING_INFO.flags]
    call arch_serial_write_hex64
    mov edi, [rel inactive_root_smoke_target_info + PAGING_INFO.level_count]
    call arch_serial_write_hex64
    mov edi, [rel inactive_root_smoke_target_info + PAGING_INFO.virtual_address_bits]
    call arch_serial_write_hex64
    mov edi, [rel inactive_root_smoke_target_info + PAGING_INFO.physical_address_bits]
    call arch_serial_write_hex64
    mov edi, [rel boot_map_plan_info_record + BOOT_MAP_PLAN_INFO.last_error]
    call arch_serial_write_hex64
    mov edi, [rel boot_map_install_info_record + BOOT_MAP_INSTALL_INFO.last_error]
    call arch_serial_write_hex64
    mov edi, [rel boot_map_install_info_record + BOOT_MAP_INSTALL_INFO.plan_error]
    call arch_serial_write_hex64
    mov edi, [rel boot_map_install_info_record + BOOT_MAP_INSTALL_INFO.current_range]
    call arch_serial_write_hex64
    mov rdi, [rel boot_map_install_info_record + BOOT_MAP_INSTALL_INFO.failed_physical]
    call arch_serial_write_hex64
    mov rdi, [rel boot_map_install_info_record + BOOT_MAP_INSTALL_INFO.committed_pages]
    call arch_serial_write_hex64
    mov rdi, [rel boot_map_install_info_record + BOOT_MAP_INSTALL_INFO.expected_pages]
    call arch_serial_write_hex64
    mov eax, [rel boot_map_install_info_record + BOOT_MAP_INSTALL_INFO.current_range]
    imul rax, BOOT_MAP_RANGE_size
    mov rdx, [rel boot_map_context_record + BOOT_MAP_CONTEXT.ranges_pointer]
    add rdx, rax
    mov rdi, [rdx + BOOT_MAP_RANGE.base]
    call arch_serial_write_hex64
    mov eax, [rel boot_map_install_info_record + BOOT_MAP_INSTALL_INFO.current_range]
    imul rax, BOOT_MAP_RANGE_size
    mov rdx, [rel boot_map_context_record + BOOT_MAP_CONTEXT.ranges_pointer]
    add rdx, rax
    mov rdi, [rdx + BOOT_MAP_RANGE.length]
    call arch_serial_write_hex64
    mov eax, [rel boot_map_install_info_record + BOOT_MAP_INSTALL_INFO.current_range]
    imul rax, BOOT_MAP_RANGE_size
    mov rdx, [rel boot_map_context_record + BOOT_MAP_CONTEXT.ranges_pointer]
    add rdx, rax
    mov edi, [rdx + BOOT_MAP_RANGE.owner_id]
    call arch_serial_write_hex64
    mov eax, [rel boot_map_install_info_record + BOOT_MAP_INSTALL_INFO.current_range]
    imul rax, BOOT_MAP_RANGE_size
    mov rdx, [rel boot_map_context_record + BOOT_MAP_CONTEXT.ranges_pointer]
    add rdx, rax
    mov edi, [rdx + BOOT_MAP_RANGE.map_flags]
    call arch_serial_write_hex64
    mov rdi, [rel boot_map_context_record + BOOT_MAP_CONTEXT.install_info]
    call arch_serial_write_hex64
    lea rdi, [rel boot_map_install_info_record]
    call arch_serial_write_hex64
    mov rdi, [rel boot_map_context_record + BOOT_MAP_CONTEXT.plan_info]
    call arch_serial_write_hex64
    lea rdi, [rel boot_map_plan_info_record]
    call arch_serial_write_hex64
    mov rdi, [rel boot_map_context_record + BOOT_MAP_CONTEXT.ranges_pointer]
    call arch_serial_write_hex64
    lea rdi, [rel boot_map_ranges]
    call arch_serial_write_hex64
    mov edi, [rel boot_map_plan_info_record + BOOT_MAP_PLAN_INFO.range_count]
    call arch_serial_write_hex64
    mov rdi, [rel boot_map_plan_info_record + BOOT_MAP_PLAN_INFO.total_pages]
    call arch_serial_write_hex64
    mov edi, [rel boot_map_install_info_record + BOOT_MAP_INSTALL_INFO.flags]
    call arch_serial_write_hex64
    mov rdi, [rel boot_map_install_info_record + BOOT_MAP_INSTALL_INFO.root_physical]
    call arch_serial_write_hex64
    mov edi, [rel address_space_build_stage]
    call arch_serial_write_hex64
    mov edi, [rel address_space_build_ledger_range]
    call arch_serial_write_hex64
    mov edi, [rel address_space_build_ledger_error]
    call arch_serial_write_hex64
    mov edi, [rel inactive_root_smoke_space_info + PAGING_SPACE_INFO.last_error]
    call arch_serial_write_hex64
    mov edi, [rel inactive_root_smoke_space_info + PAGING_SPACE_INFO.mapping_count]
    call arch_serial_write_hex64
    mov edi, [rel address_space_build_owner_detail]
    call arch_serial_write_hex64
    mov rdi, [rel address_space_build_owner_pa]
    call arch_serial_write_hex64
    mov edi, [rel address_space_build_owner_owner]
    call arch_serial_write_hex64
    mov edi, [rel address_space_build_owner_flags]
    call arch_serial_write_hex64
    mov edi, [rel address_space_build_owner_probe_status]
    call arch_serial_write_hex64
    mov edi, [rel address_space_build_owner_call_count]
    call arch_serial_write_hex64
    mov edi, [rel address_space_build_owner_callback_result]
    call arch_serial_write_hex64
    mov rdi, [rel address_space_ledger_validator_seen]
    call arch_serial_write_hex64
    mov rdi, [rel address_space_ledger_cookie_seen]
    call arch_serial_write_hex64
    mov rdi, [rel address_space_ledger_pa_seen]
    call arch_serial_write_hex64
    mov edi, [rel address_space_ledger_owner_seen]
    call arch_serial_write_hex64
    mov edi, [rel address_space_ledger_flags_seen]
    call arch_serial_write_hex64
    mov edi, [rel address_space_ledger_return_seen]
    call arch_serial_write_hex64
    jmp .memory_map_done
.page_access_unavailable:
    lea rdi, [rel serial_page_access_unavailable]
    call arch_serial_write
    jmp .memory_map_done
.page_allocator_unavailable:
    lea rdi, [rel serial_page_allocator_unavailable]
    call arch_serial_write
    jmp .memory_map_done
.memory_usable_unavailable:
    lea rdi, [rel serial_memory_usable_unavailable]
    call arch_serial_write
    jmp .memory_map_done
.memory_map_partial:
    lea rdi, [rel serial_memory_map_partial]
    call arch_serial_write
    jmp .memory_map_done
.memory_map_unavailable:
    mov qword [r12 + BI_CONVENTIONAL_MEMORY_BYTES], 0
    mov dword [r12 + BI_CONVENTIONAL_DESC_COUNT], 0
    mov dword [r12 + BI_RESERVED], 0
    lea rdi, [rel serial_memory_map_unavailable]
    call arch_serial_write
.memory_map_done:


    ; Inventory checksum-validated PCIe ECAM apertures from the ACPI MCFG.
    ; This is metadata-only: no aperture is mapped or accessed at this stage.
    mov rdi, [rel acpi_info_record + ACPI_INFO.mcfg_address]
    test rdi, rdi
    jz .mcfg_unavailable
    lea rsi, [rel mcfg_info_record]
    call mcfg_parse
    test eax, eax
    jnz .mcfg_invalid
    cmp dword [rel mcfg_info_record + MCFG_INFO.entry_count], 0
    je .mcfg_empty
    test dword [rel mcfg_info_record + MCFG_INFO.flags], (1 << MCFG_FLAG_PARTIAL)
    jnz .mcfg_partial
    lea rdi, [rel serial_mcfg_discovery]
    call arch_serial_write
    jmp .mcfg_done
.mcfg_partial:
    lea rdi, [rel serial_mcfg_partial]
    call arch_serial_write
    jmp .mcfg_done
.mcfg_empty:
    lea rdi, [rel serial_mcfg_empty]
    call arch_serial_write
    jmp .mcfg_done
.mcfg_invalid:
    lea rdi, [rel serial_mcfg_invalid]
    call arch_serial_write
    jmp .mcfg_done
.mcfg_unavailable:
    lea rdi, [rel serial_mcfg_unavailable]
    call arch_serial_write
.mcfg_done:

    ; Parse selected FADT power-management metadata. The FADT was range-checked
    ; during ACPI discovery; its DSDT is independently checked against the same
    ; saved map before its header or AML payload is read.
    mov rdi, [rel acpi_info_record + ACPI_INFO.fadt_address]
    test rdi, rdi
    jz .fadt_unavailable
    lea rsi, [rel fadt_info_record]
    mov rdx, [r12 + BI_MEMORY_MAP]
    mov rcx, [r12 + BI_MEMORY_MAP_SIZE]
    mov r8, [r12 + BI_MEMORY_DESCRIPTOR_SIZE]
    call fadt_parse
    test eax, eax
    jnz .fadt_invalid
    lea rdi, [rel serial_fadt_discovery]
    call arch_serial_write
    jmp .fadt_done
.fadt_invalid:
    lea rdi, [rel serial_fadt_invalid]
    call arch_serial_write
    jmp .fadt_done
.fadt_unavailable:
    lea rdi, [rel serial_fadt_unavailable]
    call arch_serial_write
.fadt_done:

    ; Inventory the validated DSDT and SSDT AML byte ranges. This pass is
    ; strictly read-only, bounded to 4 MiB total, and never evaluates AML.
    lea rdi, [rel acpi_info_record]
    lea rsi, [rel fadt_info_record]
    lea rdx, [rel aml_system_info_record]
    call aml_inventory_system_tables
    test eax, eax
    jnz .aml_unavailable
    cmp dword [rel aml_system_info_record + AML_SYSTEM_INFO.table_count], 0
    je .aml_unavailable
    test dword [rel aml_system_info_record + AML_SYSTEM_INFO.flags], (1 << AML_SYSTEM_FLAG_PARTIAL)
    jnz .aml_partial
    lea rdi, [rel serial_aml_complete]
    call arch_serial_write
    jmp .aml_done
.aml_partial:
    lea rdi, [rel serial_aml_partial]
    call arch_serial_write
    jmp .aml_done
.aml_unavailable:
    lea rdi, [rel serial_aml_unavailable]
    call arch_serial_write
.aml_done:



    ; Capture basic processor identity and feature information directly from
    ; CPUID. These fields are diagnostic hints; feature use remains gated by
    ; later architecture initialization.
    xor eax, eax
    cpuid
    mov [r12 + BI_CPU_VENDOR], ebx
    mov [r12 + BI_CPU_VENDOR + 4], edx
    mov [r12 + BI_CPU_VENDOR + 8], ecx
    mov r10d, eax                       ; highest supported basic CPUID leaf
    mov eax, 1
    xor ecx, ecx
    cpuid
    mov [r12 + BI_CPU_SIGNATURE], eax
    mov [r12 + BI_CPU_FEATURES_ECX], ecx
    mov [r12 + BI_CPU_FEATURES_EDX], edx
    shr ebx, 16
    and ebx, 0xFF
    mov [r12 + BI_CPU_LOGICAL_HINT], ebx
    cmp r10d, 7
    jb .no_leaf7
    mov eax, 7
    xor ecx, ecx
    cpuid
    mov [r12 + BI_CPU_EXT_FEATURES_EBX], ebx
    jmp .cpu_done
.no_leaf7:
    mov dword [r12 + BI_CPU_EXT_FEATURES_EBX], 0
.cpu_done:

    ; The first visual milestone requires a GOP framebuffer in one of the two
    ; standard 32-bit RGB/BGR pixel formats. Other formats remain unsupported.
    mov r13, [r12 + BI_FRAMEBUFFER_BASE]
    test r13, r13
    jz kernel_halt
    mov r14d, [r12 + BI_FRAMEBUFFER_WIDTH]
    mov r15d, [r12 + BI_FRAMEBUFFER_HEIGHT]
    mov ebx, [r12 + BI_FRAMEBUFFER_STRIDE]
    test r14d, r14d
    jz kernel_halt
    test r15d, r15d
    jz kernel_halt
    test ebx, ebx
    jz kernel_halt
    cmp ebx, r14d
    jb kernel_halt
    mov eax, ebx
    imul rax, r15
    mov rcx, 0x3FFFFFFFFFFFFFFF
    cmp rax, rcx
    ja kernel_halt
    shl rax, 2
    cmp rax, [r12 + BI_FRAMEBUFFER_SIZE]
    ja kernel_halt

    mov eax, [r12 + BI_FRAMEBUFFER_PIXEL_FORMAT]
    cmp eax, 0                           ; PixelRedGreenBlueReserved8BitPerColor
    je .rgb_format
    cmp eax, 1                           ; PixelBlueGreenRedReserved8BitPerColor
    jne kernel_halt
    mov eax, 0x000C141F                  ; B,G,R byte order for BGR format
    jmp .clear_screen
.rgb_format:
    mov eax, 0x001F140C                  ; R,G,B byte order for RGB format
.clear_screen:
    mov rdi, r13
    mov ecx, ebx
    imul rcx, r15                        ; stride * height pixels (64-bit count)
    rep stosd

    ; Text and the accent rule are only drawn when the complete fixed layout
    ; fits. The framebuffer can be smaller than the target monitor resolution.
    cmp r14d, 704
    jb kernel_idle
    cmp r15d, 147
    jb kernel_idle

    ; Draw the same RGB palette on either GOP pixel format. The packed pixel
    ; constants differ because RGB and BGR modes place red/blue in opposite
    ; byte lanes in little-endian framebuffer memory.
    cmp dword [r12 + BI_FRAMEBUFFER_PIXEL_FORMAT], 0
    jne .bgr_palette

    mov rdi, r13
    mov esi, ebx
    mov edx, 64
    mov ecx, 64
    lea r8, [rel title_text]
    mov r9d, 0x00F0D050
    call draw_text

    mov rdi, r13
    mov esi, ebx
    mov edx, 64
    mov ecx, 104
    lea r8, [rel status_text]
    mov r9d, 0x00D0E8F0
    call draw_text
    mov eax, 0x00E0B840
    jmp .draw_rule

.bgr_palette:
    mov rdi, r13
    mov esi, ebx
    mov edx, 64
    mov ecx, 64
    lea r8, [rel title_text]
    mov r9d, 0x0050D0F0
    call draw_text

    mov rdi, r13
    mov esi, ebx
    mov edx, 64
    mov ecx, 104
    lea r8, [rel status_text]
    mov r9d, 0x00F0E8D0
    call draw_text
    mov eax, 0x0040B8E0

.draw_rule:
    ; Draw an accent rule below the text.
    mov rdi, r13
    mov esi, ebx
    mov edx, 64
    mov ecx, 144
    mov r8d, 640
    mov r9d, 3
    call draw_rectangle

    ; This milestone intentionally stops here. No scheduler, external IRQ
    ; routing, device drivers, or user processes exist yet.
kernel_idle:
    ; Firmware-backed startup work (ACPI/PCI parsing, framebuffer drawing) is
    ; complete. Hand the CPU over to the sealed kernel root exactly once. After
    ; this point only kernel-root mappings (image, stacks, descriptors, fault
    ; path, allocator RAM via the high direct map) may be touched.
    cmp dword [rel kernel_root_activation_attempted], 0
    jne .idle_loop
    mov dword [rel kernel_root_activation_attempted], 1
    lea rdi, [rel paging_root_set_info_record]
    mov rsi, [rel inactive_root_smoke_target_info + PAGING_INFO.root_physical]
    mov rdx, [rel paging_root_set_info_record + PAGING_ROOT_SET_INFO.generation]
    lea rcx, [rel inactive_root_smoke_space_info]
    call paging_root_set_activate_kernel_root
    mov [rel kernel_root_activation_status], eax
    test eax, eax
    jnz .kernel_root_activation_failed

    ; Root activation changes CR3 and root-set flags. Rebase the sole online
    ; BSP's SMP descriptor under the mutation lock before enabling any IPI path.
    call paging_global_lock_try_acquire
    test eax, eax
    jz .kernel_root_activation_failed
    lea rdi, [rel paging_smp_info_record]
    mov esi, [rel apic_info_record + APIC_INFO.bsp_apic_id]
    mov rdx, [rel inactive_root_smoke_target_info + PAGING_INFO.root_physical]
    mov rcx, [rel paging_root_set_info_record + PAGING_ROOT_SET_INFO.generation]
    call paging_smp_bsp_root_handoff
    call paging_global_lock_release
    cmp qword [rel paging_global_mutation_lock], 0
    jne .kernel_root_activation_failed
    test eax, eax
    jnz .kernel_root_activation_failed

    ; The verified access rows above were identity aliases in the UEFI root.
    ; CR3 handoff invalidates that alias evidence; the AP resources themselves
    ; remain mapped at their dedicated VAs in the now-active kernel root.
    mov dword [rel page_access_info_record + PAGE_ACCESS_INFO.flags], 0
    mov dword [rel page_access_info_record + PAGE_ACCESS_INFO.mapping_count], 0
    mov qword [rel page_access_info_record + PAGE_ACCESS_INFO.allocator_generation], 0

    lea rdi, [rel serial_kernel_root_activated]
    call arch_serial_write
    lea rdi, [rel serial_kernel_root_cr3]
    call arch_serial_write
    mov rdi, cr3
    call arch_serial_write_hex64

    ; M180: walk the live kernel root from inside itself. Table pages are
    ; reached only through the high-half direct map, which the resolver
    ; accepts solely because the live CR3 is the root it was installed into.
    lea rax, [rel direct_map_info_record]
    mov [rel kernel_root_resolver_context + DIRECT_MAP_RESOLVER_CONTEXT.plan_info], rax
    lea rax, [rel direct_map_install_info]
    mov [rel kernel_root_resolver_context + DIRECT_MAP_RESOLVER_CONTEXT.install_info], rax
    mov dword [rel kernel_root_resolver_context + DIRECT_MAP_RESOLVER_CONTEXT.flags], DIRECT_MAP_RESOLVER_CONTEXT_VALID
    mov dword [rel kernel_root_resolver_context + DIRECT_MAP_RESOLVER_CONTEXT.reserved], 0
    mov dword [rel kernel_root_walk_stage], 1
    lea rsi, [rel kernel_idle]
    mov [rel kernel_root_walk_va], rsi
    lea rdi, [rel inactive_root_smoke_target_info]
    lea rdx, [rel direct_map_resolve_table]
    lea rcx, [rel kernel_root_resolver_context]
    lea r8, [rel kernel_root_walk_result]
    call paging_walk_virtual
    test eax, eax
    jnz .kernel_root_walk_failed
    test qword [rel kernel_root_walk_result + PAGING_RESULT.effective_flags], PAGING_RESULT_PRESENT
    jz .kernel_root_walk_failed
    mov rax, [rel kernel_root_walk_va]
    cmp [rel kernel_root_walk_result + PAGING_RESULT.physical_address], rax
    jne .kernel_root_walk_failed
    test qword [rel kernel_root_walk_result + PAGING_RESULT.effective_flags], PAGING_RESULT_WRITABLE
    jnz .kernel_root_walk_failed
    test qword [rel kernel_root_walk_result + PAGING_RESULT.effective_flags], PAGING_RESULT_NO_EXECUTE
    jnz .kernel_root_walk_failed
    mov dword [rel kernel_root_walk_stage], 2
    mov rsi, rsp
    and rsi, -16
    mov [rel kernel_root_walk_va], rsi
    lea rdi, [rel inactive_root_smoke_target_info]
    lea rdx, [rel direct_map_resolve_table]
    lea rcx, [rel kernel_root_resolver_context]
    lea r8, [rel kernel_root_walk_result]
    call paging_walk_virtual
    test eax, eax
    jnz .kernel_root_walk_failed
    test qword [rel kernel_root_walk_result + PAGING_RESULT.effective_flags], PAGING_RESULT_PRESENT
    jz .kernel_root_walk_failed
    mov rax, [rel kernel_root_walk_va]
    cmp [rel kernel_root_walk_result + PAGING_RESULT.physical_address], rax
    jne .kernel_root_walk_failed
    test qword [rel kernel_root_walk_result + PAGING_RESULT.effective_flags], PAGING_RESULT_WRITABLE
    jz .kernel_root_walk_failed
    test qword [rel kernel_root_walk_result + PAGING_RESULT.effective_flags], PAGING_RESULT_NO_EXECUTE
    jz .kernel_root_walk_failed
    mov dword [rel kernel_root_walk_stage], 3
    mov rdi, [rel inactive_root_smoke_target_info + PAGING_INFO.root_physical]
    lea rsi, [rel kernel_root_resolver_context]
    call direct_map_resolve_table
    test rax, rax
    jz .kernel_root_walk_failed
    bt rax, 63
    jnc .kernel_root_walk_failed
    mov dword [rel kernel_root_walk_stage], 4
    mov rsi, rax
    mov [rel kernel_root_walk_va], rsi
    lea rdi, [rel inactive_root_smoke_target_info]
    lea rdx, [rel direct_map_resolve_table]
    lea rcx, [rel kernel_root_resolver_context]
    lea r8, [rel kernel_root_walk_result]
    call paging_walk_virtual
    test eax, eax
    jnz .kernel_root_walk_failed
    test qword [rel kernel_root_walk_result + PAGING_RESULT.effective_flags], PAGING_RESULT_PRESENT
    jz .kernel_root_walk_failed
    mov rax, [rel inactive_root_smoke_target_info + PAGING_INFO.root_physical]
    cmp [rel kernel_root_walk_result + PAGING_RESULT.physical_address], rax
    jne .kernel_root_walk_failed
    test qword [rel kernel_root_walk_result + PAGING_RESULT.effective_flags], PAGING_RESULT_WRITABLE
    jz .kernel_root_walk_failed
    test qword [rel kernel_root_walk_result + PAGING_RESULT.effective_flags], PAGING_RESULT_NO_EXECUTE
    jz .kernel_root_walk_failed
    lea rdi, [rel serial_kernel_root_walk_ready]
    call arch_serial_write
    ; M181: firmware isolation. The retired firmware root page (at its former
    ; identity address) and the null page must be absent from the kernel root.
    mov dword [rel kernel_root_walk_stage], 5
    mov rsi, [rel paging_info_record + PAGING_INFO.root_physical]
    test rsi, rsi
    jz .kernel_root_walk_failed
    cmp rsi, [rel inactive_root_smoke_target_info + PAGING_INFO.root_physical]
    je .kernel_root_walk_failed
    mov [rel kernel_root_walk_va], rsi
    lea rdi, [rel inactive_root_smoke_target_info]
    lea rdx, [rel direct_map_resolve_table]
    lea rcx, [rel kernel_root_resolver_context]
    lea r8, [rel kernel_root_walk_result]
    call paging_walk_virtual
    cmp eax, PAGING_ERROR_NOT_PRESENT
    jne .kernel_root_walk_failed
    mov dword [rel kernel_root_walk_stage], 6
    xor esi, esi
    mov [rel kernel_root_walk_va], rsi
    lea rdi, [rel inactive_root_smoke_target_info]
    lea rdx, [rel direct_map_resolve_table]
    lea rcx, [rel kernel_root_resolver_context]
    lea r8, [rel kernel_root_walk_result]
    call paging_walk_virtual
    cmp eax, PAGING_ERROR_NOT_PRESENT
    jne .kernel_root_walk_failed
    lea rdi, [rel serial_kernel_root_isolation_ready]
    call arch_serial_write

    ; M220: with the kernel root live, read the NVMe controller's CAP and VS
    ; registers through the UC identity mapping. Read-only: CC is not written.
    cmp dword [rel nvme_mapping_status], 1
    jne .nvme_registers_done
    mov rbx, [rel nvme_info_record + PCI_NVME_INFO.bar0_physical]
    mov rax, [rbx + NVME_REG_CAP]
    mov [rel nvme_cap_value], rax
    mov eax, [rbx + NVME_REG_VS]
    mov [rel nvme_vs_value], eax
    lea rdi, [rel serial_nvme_cap]
    call arch_serial_write
    mov rdi, [rel nvme_cap_value]
    call arch_serial_write_hex64
    lea rdi, [rel serial_nvme_vs]
    call arch_serial_write
    mov edi, [rel nvme_vs_value]
    call arch_serial_write_hex64
    ; A real controller reports VS >= 1.0 and nonzero CAP.MQES.
    cmp dword [rel nvme_vs_value], 0x00010000
    jb .nvme_registers_done
    test word [rel nvme_cap_value], 0xFFFF
    jz .nvme_registers_done
    lea rdi, [rel serial_nvme_registers_ready]
    call arch_serial_write

    ; M221: reset the controller, publish a 16-entry admin queue pair that
    ; lives in identity-mapped kernel BSS, enable it, and issue Identify
    ; Controller by polling the completion phase bit (no interrupts yet).
    lea rdi, [rel nvme_info_record]
    call pci_nvme_enable_dma
    test eax, 0x4
    jz .nvme_admin_failed
    mov rbx, [rel nvme_info_record + PCI_NVME_INFO.bar0_physical]
    mov dword [rbx + NVME_REG_CC], 0
    mov ecx, NVME_POLL_LIMIT
.nvme_wait_disabled:
    test dword [rbx + NVME_REG_CSTS], NVME_CSTS_RDY
    jz .nvme_disabled
    pause
    dec ecx
    jnz .nvme_wait_disabled
    jmp .nvme_admin_failed
.nvme_disabled:
    lea rdi, [rel nvme_admin_sq]
    xor eax, eax
    mov ecx, (4096 * 6) / 8
    rep stosq
    mov dword [rbx + NVME_REG_AQA], ((NVME_ADMIN_ENTRIES - 1) << 16) | (NVME_ADMIN_ENTRIES - 1)
    lea rax, [rel nvme_admin_sq]
    mov [rbx + NVME_REG_ASQ], rax
    lea rax, [rel nvme_admin_cq]
    mov [rbx + NVME_REG_ACQ], rax
    mov dword [rbx + NVME_REG_CC], NVME_CC_ENABLE_VALUE
    mov ecx, NVME_POLL_LIMIT
.nvme_wait_ready:
    mov eax, [rbx + NVME_REG_CSTS]
    test eax, NVME_CSTS_CFS
    jnz .nvme_admin_failed
    test eax, NVME_CSTS_RDY
    jnz .nvme_ready
    pause
    dec ecx
    jnz .nvme_wait_ready
    jmp .nvme_admin_failed
.nvme_ready:
    lea rdi, [rel serial_nvme_enabled]
    call arch_serial_write

    ; Identify Controller: opcode 06h, CID 1, NSID 0, PRP1 = 4-KiB buffer, CNS 1.
    lea rdi, [rel nvme_admin_sq]
    mov dword [rdi + 0], (1 << 16) | NVME_ADMIN_IDENTIFY
    lea rax, [rel nvme_identify_buffer]
    mov [rdi + 24], rax
    mov dword [rdi + 40], 1
    mfence
    mov dword [rbx + 0x1000], 1                 ; SQ0 tail doorbell (CAP.DSTRD = 0)
    lea rsi, [rel nvme_admin_cq]
    mov ecx, NVME_POLL_LIMIT
.nvme_wait_completion:
    test dword [rsi + 12], (1 << 16)            ; phase tag of CQ entry 0
    jnz .nvme_completed
    pause
    dec ecx
    jnz .nvme_wait_completion
    jmp .nvme_admin_failed
.nvme_completed:
    mov eax, [rsi + 12]
    mov dword [rbx + 0x1004], 1                 ; CQ0 head doorbell
    shr eax, 17
    test eax, 0x7FFF
    jnz .nvme_admin_failed
    cmp word [rsi + 12], 1                      ; completed CID
    jne .nvme_admin_failed
    ; Report the 40-byte model number (Identify bytes 24..63).
    lea rsi, [rel nvme_identify_buffer + 24]
    lea rdi, [rel nvme_model_text]
    mov ecx, 40
    rep movsb
    mov byte [rdi], 0
    lea rdi, [rel serial_nvme_identify_ready]
    call arch_serial_write
    lea rdi, [rel nvme_model_text]
    call arch_serial_write
    lea rdi, [rel serial_crlf]
    call arch_serial_write

    ; Identify Namespace 1 (CNS=0) before issuing I/O commands. This driver
    ; uses 512-byte logical blocks and does not transfer per-LBA metadata.
    lea rdi, [rel nvme_admin_sq + 1 * 64]
    mov dword [rdi + 0], (2 << 16) | NVME_ADMIN_IDENTIFY
    mov dword [rdi + 4], 1                      ; NSID 1
    lea rax, [rel nvme_identify_buffer]
    mov [rdi + 24], rax
    mov dword [rdi + 40], 0                     ; CNS=0: Identify Namespace
    mov r8d, 2
    lea rsi, [rel nvme_admin_cq + 1 * 16]
    mov edx, 2
    mov ecx, 0x1000                             ; admin SQ0 tail doorbell
    call nvme_submit_and_poll
    test eax, eax
    jnz .nvme_admin_failed
    mov dword [rbx + 0x1004], 2                 ; consume CQ entries 0-1

    ; NSZE/NCAP must describe an active, non-empty namespace.
    mov rax, [rel nvme_identify_buffer + NVME_NS_NSZE]
    test rax, rax
    jz .nvme_admin_failed
    mov rcx, [rel nvme_identify_buffer + NVME_NS_NCAP]
    test rcx, rcx
    jz .nvme_admin_failed
    cmp rcx, rax
    ja .nvme_admin_failed
    ; Namespace utilization must never exceed its allocatable capacity.
    mov rdx, [rel nvme_identify_buffer + NVME_NS_NUSE]
    cmp rdx, rcx
    ja .nvme_admin_failed
    ; Accept the original optimization hint and OPTPERF_ALL (bits 5:4
    ; both set by QEMU 10). Neither changes the active LBA format.
    movzx edx, byte [rel nvme_identify_buffer + NVME_NS_NSFEAT]
    test edx, 0xC0
    jnz .nvme_admin_failed
    and edx, 0x30
    cmp edx, 0x20                              ; unsupported hint encoding
    je .nvme_admin_failed
    ; A smaller NCAP is legal only with THINP.
    test byte [rel nvme_identify_buffer + NVME_NS_NSFEAT], 0x01
    jnz .nvme_namespace_thin_ok
    cmp rcx, rax
    jne .nvme_admin_failed
.nvme_namespace_thin_ok:
    mov [rel nvme_namespace_lba_count], rax

    ; NVMe 1.4 FLBAS[7:5] is reserved, and bit 4 selects extended metadata.
    ; Require an active supported format with no metadata and 512-byte data.
    movzx eax, byte [rel nvme_identify_buffer + NVME_NS_NLBAF]
    cmp eax, NVME_NS_LBAF_COUNT_MAX - 1
    ja .nvme_admin_failed
    movzx ecx, byte [rel nvme_identify_buffer + NVME_NS_FLBAS]
    test ecx, 0xF0
    jnz .nvme_admin_failed
    mov edx, ecx
    and edx, 0x0F
    cmp edx, eax                               ; active index <= NLBAF
    ja .nvme_admin_failed
    shl edx, 2
    lea rsi, [rel nvme_identify_buffer + NVME_NS_LBAF]
    add rsi, rdx
    cmp word [rsi + NVME_NS_LBAF_METADATA], 0
    jne .nvme_admin_failed
    cmp byte [rsi + NVME_NS_LBAF_DATA_SIZE], 9
    jne .nvme_admin_failed

    ; M222: create I/O completion queue 1 and I/O submission queue 1.
    ; The Identify Namespace command consumed admin SQ/CQ entry 1.
    lea rdi, [rel nvme_admin_sq + 2 * 64]
    mov dword [rdi + 0], (3 << 16) | NVME_ADMIN_CREATE_IO_CQ
    lea rax, [rel nvme_io_cq]
    mov [rdi + 24], rax
    mov dword [rdi + 40], ((NVME_IO_ENTRIES - 1) << 16) | 1
    mov dword [rdi + 44], 1                     ; physically contiguous, IEN=0
    mov r8d, 3
    lea rsi, [rel nvme_admin_cq + 2 * 16]
    mov edx, 3
    mov ecx, 0x1000                             ; SQ0 tail doorbell
    call nvme_submit_and_poll
    test eax, eax
    jnz .nvme_admin_failed
    mov dword [rbx + 0x1004], 3

    lea rdi, [rel nvme_admin_sq + 3 * 64]
    mov dword [rdi + 0], (4 << 16) | NVME_ADMIN_CREATE_IO_SQ
    lea rax, [rel nvme_io_sq]
    mov [rdi + 24], rax
    mov dword [rdi + 40], ((NVME_IO_ENTRIES - 1) << 16) | 1
    mov dword [rdi + 44], (1 << 16) | 1         ; CQID 1, physically contiguous
    mov r8d, 4
    lea rsi, [rel nvme_admin_cq + 3 * 16]
    mov edx, 4
    mov ecx, 0x1000
    call nvme_submit_and_poll
    test eax, eax
    jnz .nvme_admin_failed
    mov dword [rbx + 0x1004], 4
    lea rdi, [rel serial_nvme_io_queues_ready]
    call arch_serial_write

    lea rdi, [rel nvme_io_sq]
    mov dword [rdi + 0], (4 << 16) | NVME_IO_READ
    mov dword [rdi + 4], 1                      ; NSID 1
    lea rax, [rel nvme_read_buffer]
    mov [rdi + 24], rax
    mov dword [rdi + 40], 0                     ; SLBA low
    mov dword [rdi + 44], 0                     ; SLBA high
    mov dword [rdi + 48], 0                     ; NLB - 1 = one block
    mov r8d, 1
    lea rsi, [rel nvme_io_cq]
    mov edx, 4
    mov ecx, 0x1008                             ; SQ1 tail doorbell
    call nvme_submit_and_poll
    test eax, eax
    jnz .nvme_admin_failed
    mov dword [rbx + 0x100C], 1                 ; CQ1 head doorbell
    lea rsi, [rel nvme_read_buffer]
    lea rdi, [rel nvme_model_text]
    mov ecx, 32
    rep movsb
    mov byte [rdi], 0
    lea rdi, [rel serial_nvme_lba0_read]
    call arch_serial_write
    lea rdi, [rel nvme_model_text]
    call arch_serial_write
    lea rdi, [rel serial_crlf]
    call arch_serial_write

    ; M223: write a known pattern to LBA 1, read it back into a cleared
    ; buffer, and compare. The identify page is reused as the write buffer.
    lea rdi, [rel nvme_identify_buffer]
    xor eax, eax
    mov ecx, 4096 / 8
    rep stosq
    lea rsi, [rel nvme_write_pattern]
    lea rdi, [rel nvme_identify_buffer]
    mov ecx, NVME_WRITE_PATTERN_BYTES
    rep movsb
    lea rdi, [rel nvme_io_sq + 1 * 64]
    mov dword [rdi + 0], (5 << 16) | NVME_IO_WRITE
    mov dword [rdi + 4], 1
    lea rax, [rel nvme_identify_buffer]
    mov [rdi + 24], rax
    mov dword [rdi + 40], 1                     ; SLBA 1
    mov r8d, 2
    lea rsi, [rel nvme_io_cq + 1 * 16]
    mov edx, 5
    mov ecx, 0x1008
    call nvme_submit_and_poll
    test eax, eax
    jnz .nvme_admin_failed
    mov dword [rbx + 0x100C], 2

    lea rdi, [rel nvme_read_buffer]
    xor eax, eax
    mov ecx, 4096 / 8
    rep stosq
    lea rdi, [rel nvme_io_sq + 2 * 64]
    mov dword [rdi + 0], (6 << 16) | NVME_IO_READ
    mov dword [rdi + 4], 1
    lea rax, [rel nvme_read_buffer]
    mov [rdi + 24], rax
    mov dword [rdi + 40], 1                     ; SLBA 1
    mov r8d, 3
    lea rsi, [rel nvme_io_cq + 2 * 16]
    mov edx, 6
    mov ecx, 0x1008
    call nvme_submit_and_poll
    test eax, eax
    jnz .nvme_admin_failed
    mov dword [rbx + 0x100C], 3
    lea rsi, [rel nvme_write_pattern]
    lea rdi, [rel nvme_read_buffer]
    mov ecx, NVME_WRITE_PATTERN_BYTES
    repe cmpsb
    jne .nvme_admin_failed
    lea rdi, [rel serial_nvme_write_verified]
    call arch_serial_write

    ; M224: read the ext4 superblock (byte 1024 = LBAs 2-3 with 512-byte
    ; LBAs), check its magic and block-size field, and report the label.
    lea rdi, [rel nvme_read_buffer]
    xor eax, eax
    mov ecx, 4096 / 8
    rep stosq
    lea rdi, [rel nvme_io_sq + 3 * 64]
    mov dword [rdi + 0], (7 << 16) | NVME_IO_READ
    mov dword [rdi + 4], 1
    lea rax, [rel nvme_read_buffer]
    mov [rdi + 24], rax
    mov dword [rdi + 40], EXT4_SUPERBLOCK_LBA
    mov dword [rdi + 48], 1                     ; NLB - 1: two 512-byte blocks
    mov r8d, 4
    lea rsi, [rel nvme_io_cq + 3 * 16]
    mov edx, 7
    mov ecx, 0x1008
    call nvme_submit_and_poll
    test eax, eax
    jnz .nvme_admin_failed
    mov dword [rbx + 0x100C], 4
    lea rsi, [rel nvme_read_buffer]
    cmp word [rsi + EXT4_SB_MAGIC], EXT4_SUPER_MAGIC
    jne .ext4_superblock_invalid
    mov ecx, [rsi + EXT4_SB_LOG_BLOCK_SIZE]
    cmp ecx, 6                                  ; 1 KiB .. 64 KiB blocks
    ja .ext4_superblock_invalid
    mov eax, 1024
    shl eax, cl
    mov [rel ext4_block_size], eax
    lea rsi, [rel nvme_read_buffer + EXT4_SB_VOLUME_NAME]
    lea rdi, [rel nvme_model_text]
    mov ecx, 16
    rep movsb
    mov byte [rdi], 0
    lea rdi, [rel serial_ext4_superblock_ready]
    call arch_serial_write
    lea rdi, [rel nvme_model_text]
    call arch_serial_write
    lea rdi, [rel serial_ext4_block_size]
    call arch_serial_write
    mov edi, [rel ext4_block_size]
    call arch_serial_write_hex64

    ; M225: walk the filesystem from the superblock to /hello.txt using the
    ; reusable polled I/O-queue reader. Queue 1 has consumed four entries.
    mov dword [rel nvme_io_sq_tail], 4
    mov dword [rel nvme_io_cq_head], 4
    mov dword [rel nvme_io_phase], 1
    mov dword [rel nvme_io_next_cid], 8
    call ext4_read_hello
    test eax, eax
    jnz .ext4_read_failed
    lea rdi, [rel serial_ext4_file_read]
    call arch_serial_write
    lea rdi, [rel ext4_file_text]
    call arch_serial_write
    lea rdi, [rel serial_crlf]
    call arch_serial_write

    ; M226: overwrite /hello.txt in place with same-length text. The size,
    ; extent, and inode (and so its metadata checksum) are unchanged; only the
    ; data block is rewritten. Then re-walk the filesystem from the superblock
    ; and require the new contents.
    mov eax, [rel ext4_file_size]
    cmp eax, ext4_new_text_len
    jne .ext4_write_failed
    lea rsi, [rel ext4_new_text]
    lea rdi, [rel ext4_data_block]
    mov ecx, ext4_new_text_len
    rep movsb
    lea rdi, [rel ext4_data_block]
    mov rsi, [rel ext4_file_block]
    call ext4_write_block
    test eax, eax
    jnz .ext4_write_failed
    lea rdi, [rel ext4_data_block]
    xor eax, eax
    mov ecx, 4096 / 8
    rep stosq
    call ext4_read_hello
    test eax, eax
    jnz .ext4_write_failed
    lea rsi, [rel ext4_new_text]
    lea rdi, [rel ext4_file_text]
    mov ecx, ext4_new_text_len - 1              ; newline is stripped on read
    repe cmpsb
    jne .ext4_write_failed
    lea rdi, [rel serial_ext4_file_written]
    call arch_serial_write
    lea rdi, [rel ext4_file_text]
    call arch_serial_write
    lea rdi, [rel serial_crlf]
    call arch_serial_write
    jmp .nvme_registers_done
.ext4_write_failed:
    lea rdi, [rel serial_ext4_write_failed]
    call arch_serial_write
    jmp .nvme_registers_done
.ext4_read_failed:
    sub rsp, 16
    mov [rsp], eax                         ; UART polling clobbers AL
    lea rdi, [rel serial_ext4_file_failed]
    call arch_serial_write
    mov edi, [rsp]
    add rsp, 16
    call arch_serial_write_hex64
    jmp .nvme_registers_done
.ext4_superblock_invalid:
    lea rdi, [rel serial_ext4_superblock_invalid]
    call arch_serial_write
    jmp .nvme_registers_done
.nvme_admin_failed:
    lea rdi, [rel serial_nvme_admin_failed]
    call arch_serial_write
.nvme_registers_done:

    ; M205: run the real kernel ELF64 parser against a valid static ET_EXEC
    ; fixture and a truncated copy. Seed the output as a previously published
    ; plan so the truncated-header case proves failure invalidates stale state.
    mov dword [rel kernel_elf64_test_plan + ELF64_LOAD_PLAN.flags], ELF64_PLAN_FLAG_VALID
    mov dword [rel kernel_elf64_test_plan + ELF64_LOAD_PLAN.segment_count], 1
    lea rdi, [rel kernel_elf64_test_image]
    mov esi, 0x1000
    lea rdx, [rel kernel_elf64_test_plan]
    call kernel_elf64_build_plan
    mov [rel kernel_elf64_test_status], eax
    cmp eax, ELF64_STATUS_BOUNDS
    jne .elf64_plan_failed
    cmp dword [rel kernel_elf64_test_plan + ELF64_LOAD_PLAN.flags], 0
    jne .elf64_plan_failed
    cmp dword [rel kernel_elf64_test_plan + ELF64_LOAD_PLAN.segment_count], 0
    jne .elf64_plan_failed

    lea rdi, [rel kernel_elf64_test_image]
    lea rsi, [rel kernel_elf64_test_image_end]
    lea rax, [rel kernel_elf64_test_image]
    sub rsi, rax
    lea rdx, [rel kernel_elf64_test_plan]
    call kernel_elf64_build_plan
    mov [rel kernel_elf64_test_status], eax
    test eax, eax
    jnz .elf64_plan_failed
    cmp dword [rel kernel_elf64_test_plan + ELF64_LOAD_PLAN.flags], ELF64_PLAN_FLAG_VALID
    jne .elf64_plan_failed
    lea rax, [rel kernel_elf64_test_image_end]
    lea rdx, [rel kernel_elf64_test_image]
    sub rax, rdx
    cmp [rel kernel_elf64_test_plan + ELF64_LOAD_PLAN.image_size], rax
    jne .elf64_plan_failed
    cmp qword [rel kernel_elf64_test_plan + ELF64_LOAD_PLAN.entry_point], 0x400000
    jne .elf64_plan_failed
    cmp dword [rel kernel_elf64_test_plan + ELF64_LOAD_PLAN.segment_count], ELF64_BOOTSTRAP_SEGMENT_COUNT
    jne .elf64_plan_failed
    cmp qword [rel kernel_elf64_test_plan + ELF64_LOAD_PLAN.segments + ELF64_LOAD_SEGMENT.file_offset], 0x1000
    jne .elf64_plan_failed
    cmp qword [rel kernel_elf64_test_plan + ELF64_LOAD_PLAN.segments + ELF64_LOAD_SEGMENT.virtual_address], 0x400000
    jne .elf64_plan_failed
    cmp qword [rel kernel_elf64_test_plan + ELF64_LOAD_PLAN.segments + ELF64_LOAD_SEGMENT.file_size], ELF64_BOOTSTRAP_TEST_TEXT_FILE_SIZE
    jne .elf64_plan_failed
    cmp qword [rel kernel_elf64_test_plan + ELF64_LOAD_PLAN.segments + ELF64_LOAD_SEGMENT.memory_size], ELF64_BOOTSTRAP_TEST_TEXT_FILE_SIZE
    jne .elf64_plan_failed
    cmp dword [rel kernel_elf64_test_plan + ELF64_LOAD_PLAN.segments + ELF64_LOAD_SEGMENT.flags], (ELF64_PF_R | ELF64_PF_X)
    jne .elf64_plan_failed
    cmp qword [rel kernel_elf64_test_plan + ELF64_LOAD_PLAN.segments + ELF64_LOAD_SEGMENT.alignment], 0x1000
    jne .elf64_plan_failed
    cmp qword [rel kernel_elf64_test_plan + ELF64_LOAD_PLAN.segments + ELF64_LOAD_SEGMENT_size + ELF64_LOAD_SEGMENT.file_offset], 0x1000
    jne .elf64_plan_failed
    cmp qword [rel kernel_elf64_test_plan + ELF64_LOAD_PLAN.segments + ELF64_LOAD_SEGMENT_size + ELF64_LOAD_SEGMENT.virtual_address], 0x401000
    jne .elf64_plan_failed
    cmp qword [rel kernel_elf64_test_plan + ELF64_LOAD_PLAN.segments + ELF64_LOAD_SEGMENT_size + ELF64_LOAD_SEGMENT.file_size], 0
    jne .elf64_plan_failed
    cmp qword [rel kernel_elf64_test_plan + ELF64_LOAD_PLAN.segments + ELF64_LOAD_SEGMENT_size + ELF64_LOAD_SEGMENT.memory_size], 16
    jne .elf64_plan_failed
    cmp dword [rel kernel_elf64_test_plan + ELF64_LOAD_PLAN.segments + ELF64_LOAD_SEGMENT_size + ELF64_LOAD_SEGMENT.flags], (ELF64_PF_R | ELF64_PF_W)
    jne .elf64_plan_failed
    cmp qword [rel kernel_elf64_test_plan + ELF64_LOAD_PLAN.segments + ELF64_LOAD_SEGMENT_size + ELF64_LOAD_SEGMENT.alignment], 0x1000
    jne .elf64_plan_failed
    cmp qword [rel kernel_elf64_test_plan + ELF64_LOAD_PLAN.segments + (2 * ELF64_LOAD_SEGMENT_size) + ELF64_LOAD_SEGMENT.file_offset], 0x1000
    jne .elf64_plan_failed
    cmp qword [rel kernel_elf64_test_plan + ELF64_LOAD_PLAN.segments + (2 * ELF64_LOAD_SEGMENT_size) + ELF64_LOAD_SEGMENT.virtual_address], ELF64_BOOTSTRAP_STACK_BASE
    jne .elf64_plan_failed
    cmp qword [rel kernel_elf64_test_plan + ELF64_LOAD_PLAN.segments + (2 * ELF64_LOAD_SEGMENT_size) + ELF64_LOAD_SEGMENT.file_size], 0
    jne .elf64_plan_failed
    cmp qword [rel kernel_elf64_test_plan + ELF64_LOAD_PLAN.segments + (2 * ELF64_LOAD_SEGMENT_size) + ELF64_LOAD_SEGMENT.memory_size], (ELF64_BOOTSTRAP_STACK_PAGE_COUNT * ELF64_PAGE_SIZE)
    jne .elf64_plan_failed
    cmp dword [rel kernel_elf64_test_plan + ELF64_LOAD_PLAN.segments + (2 * ELF64_LOAD_SEGMENT_size) + ELF64_LOAD_SEGMENT.flags], (ELF64_PF_R | ELF64_PF_W)
    jne .elf64_plan_failed
    cmp qword [rel kernel_elf64_test_plan + ELF64_LOAD_PLAN.segments + (2 * ELF64_LOAD_SEGMENT_size) + ELF64_LOAD_SEGMENT.alignment], ELF64_PAGE_SIZE
    jne .elf64_plan_failed
    lea rdi, [rel serial_kernel_elf64_plan_ready]
    call arch_serial_write

    ; M206: derive exact 4-KiB user mapping extents and their per-page policy.
    ; The valid fixture includes an RX segment, RW BSS, and a four-page RW+NX
    ; bootstrap stack reservation; M206 only derives descriptors and maps nothing.
    lea rdi, [rel kernel_elf64_test_plan]
    lea rsi, [rel kernel_elf64_test_page_plan]
    call kernel_elf64_build_page_plan
    mov [rel kernel_elf64_page_plan_status], eax
    test eax, eax
    jnz .elf64_page_plan_failed
    cmp dword [rel kernel_elf64_test_page_plan + ELF64_PAGE_PLAN.flags], ELF64_PAGE_PLAN_FLAG_VALID
    jne .elf64_page_plan_failed
    cmp dword [rel kernel_elf64_test_page_plan + ELF64_PAGE_PLAN.segment_count], ELF64_BOOTSTRAP_SEGMENT_COUNT
    jne .elf64_page_plan_failed
    cmp qword [rel kernel_elf64_test_page_plan + ELF64_PAGE_PLAN.total_page_count], ELF64_BOOTSTRAP_TOTAL_PAGES
    jne .elf64_page_plan_failed
    cmp qword [rel kernel_elf64_test_page_plan + ELF64_PAGE_PLAN.segments + ELF64_PAGE_SEGMENT.virtual_page_base], 0x400000
    jne .elf64_page_plan_failed
    cmp qword [rel kernel_elf64_test_page_plan + ELF64_PAGE_PLAN.segments + ELF64_PAGE_SEGMENT.page_count], 1
    jne .elf64_page_plan_failed
    cmp dword [rel kernel_elf64_test_page_plan + ELF64_PAGE_PLAN.segments + ELF64_PAGE_SEGMENT.first_page_offset], 0
    jne .elf64_page_plan_failed
    cmp dword [rel kernel_elf64_test_page_plan + ELF64_PAGE_PLAN.segments + ELF64_PAGE_SEGMENT.map_flags], ELF64_PAGE_MAP_USER
    jne .elf64_page_plan_failed
    cmp qword [rel kernel_elf64_test_page_plan + ELF64_PAGE_PLAN.segments + ELF64_PAGE_SEGMENT_size + ELF64_PAGE_SEGMENT.virtual_page_base], 0x401000
    jne .elf64_page_plan_failed
    cmp qword [rel kernel_elf64_test_page_plan + ELF64_PAGE_PLAN.segments + ELF64_PAGE_SEGMENT_size + ELF64_PAGE_SEGMENT.page_count], 1
    jne .elf64_page_plan_failed
    cmp qword [rel kernel_elf64_test_page_plan + ELF64_PAGE_PLAN.segments + ELF64_PAGE_SEGMENT_size + ELF64_PAGE_SEGMENT.file_size], 0
    jne .elf64_page_plan_failed
    cmp dword [rel kernel_elf64_test_page_plan + ELF64_PAGE_PLAN.segments + ELF64_PAGE_SEGMENT_size + ELF64_PAGE_SEGMENT.map_flags], (ELF64_PAGE_MAP_USER | ELF64_PAGE_MAP_WRITE | ELF64_PAGE_MAP_NX)
    jne .elf64_page_plan_failed

    ; The third extent is a 16-KiB initial stack. Its permissions are user,
    ; writable, and NX; the preceding guard page is intentionally omitted.
    cmp qword [rel kernel_elf64_test_page_plan + ELF64_PAGE_PLAN.segments + (2 * ELF64_PAGE_SEGMENT_size) + ELF64_PAGE_SEGMENT.virtual_page_base], ELF64_BOOTSTRAP_STACK_BASE
    jne .elf64_page_plan_failed
    cmp qword [rel kernel_elf64_test_page_plan + ELF64_PAGE_PLAN.segments + (2 * ELF64_PAGE_SEGMENT_size) + ELF64_PAGE_SEGMENT.page_count], ELF64_BOOTSTRAP_STACK_PAGE_COUNT
    jne .elf64_page_plan_failed
    cmp qword [rel kernel_elf64_test_page_plan + ELF64_PAGE_PLAN.segments + (2 * ELF64_PAGE_SEGMENT_size) + ELF64_PAGE_SEGMENT.file_size], 0
    jne .elf64_page_plan_failed
    cmp qword [rel kernel_elf64_test_page_plan + ELF64_PAGE_PLAN.segments + (2 * ELF64_PAGE_SEGMENT_size) + ELF64_PAGE_SEGMENT.memory_size], (ELF64_BOOTSTRAP_STACK_PAGE_COUNT * ELF64_PAGE_SIZE)
    jne .elf64_page_plan_failed
    cmp dword [rel kernel_elf64_test_page_plan + ELF64_PAGE_PLAN.segments + (2 * ELF64_PAGE_SEGMENT_size) + ELF64_PAGE_SEGMENT.first_page_offset], 0
    jne .elf64_page_plan_failed
    cmp dword [rel kernel_elf64_test_page_plan + ELF64_PAGE_PLAN.segments + (2 * ELF64_PAGE_SEGMENT_size) + ELF64_PAGE_SEGMENT.map_flags], (ELF64_PAGE_MAP_USER | ELF64_PAGE_MAP_WRITE | ELF64_PAGE_MAP_NX)
    jne .elf64_page_plan_failed

    ; Byte-disjoint segments can still share a page. Such a plan would need
    ; ambiguous page-level permissions, so the builder must reject it and
    ; clear a previously valid output page plan.
    lea rsi, [rel kernel_elf64_test_plan]
    lea rdi, [rel kernel_elf64_test_overlap_plan]
    mov ecx, ELF64_LOAD_PLAN_size / 8
    cld
    rep movsq
    mov qword [rel kernel_elf64_test_overlap_plan + ELF64_LOAD_PLAN.segments + ELF64_LOAD_SEGMENT_size + ELF64_LOAD_SEGMENT.virtual_address], 0x400018
    mov qword [rel kernel_elf64_test_overlap_plan + ELF64_LOAD_PLAN.segments + ELF64_LOAD_SEGMENT_size + ELF64_LOAD_SEGMENT.alignment], 1
    mov dword [rel kernel_elf64_test_page_plan + ELF64_PAGE_PLAN.flags], ELF64_PAGE_PLAN_FLAG_VALID
    mov dword [rel kernel_elf64_test_page_plan + ELF64_PAGE_PLAN.segment_count], 1
    mov qword [rel kernel_elf64_test_page_plan + ELF64_PAGE_PLAN.total_page_count], 1
    lea rdi, [rel kernel_elf64_test_overlap_plan]
    lea rsi, [rel kernel_elf64_test_page_plan]
    call kernel_elf64_build_page_plan
    mov [rel kernel_elf64_page_plan_status], eax
    cmp eax, ELF64_STATUS_INVALID
    jne .elf64_page_plan_failed
    cmp dword [rel kernel_elf64_test_page_plan + ELF64_PAGE_PLAN.flags], 0
    jne .elf64_page_plan_failed
    cmp dword [rel kernel_elf64_test_page_plan + ELF64_PAGE_PLAN.segment_count], 0
    jne .elf64_page_plan_failed
    cmp qword [rel kernel_elf64_test_page_plan + ELF64_PAGE_PLAN.total_page_count], 0
    jne .elf64_page_plan_failed

    ; The intentional overlap-negative test above clears its output plan.
    ; Rebuild the valid fixture page plan before M208 consumes it.
    lea rdi, [rel kernel_elf64_test_plan]
    lea rsi, [rel kernel_elf64_test_page_plan]
    call kernel_elf64_build_page_plan
    mov [rel kernel_elf64_page_plan_status], eax
    test eax, eax
    jnz .elf64_page_plan_failed
    cmp dword [rel kernel_elf64_test_page_plan + ELF64_PAGE_PLAN.flags], ELF64_PAGE_PLAN_FLAG_VALID
    jne .elf64_page_plan_failed
    cmp dword [rel kernel_elf64_test_page_plan + ELF64_PAGE_PLAN.segment_count], ELF64_BOOTSTRAP_SEGMENT_COUNT
    jne .elf64_page_plan_failed
    cmp qword [rel kernel_elf64_test_page_plan + ELF64_PAGE_PLAN.total_page_count], ELF64_BOOTSTRAP_TOTAL_PAGES
    jne .elf64_page_plan_failed
    cmp qword [rel kernel_elf64_test_page_plan + ELF64_PAGE_PLAN.segments + (2 * ELF64_PAGE_SEGMENT_size) + ELF64_PAGE_SEGMENT.virtual_page_base], ELF64_BOOTSTRAP_STACK_BASE
    jne .elf64_page_plan_failed
    cmp qword [rel kernel_elf64_test_page_plan + ELF64_PAGE_PLAN.segments + (2 * ELF64_PAGE_SEGMENT_size) + ELF64_PAGE_SEGMENT.page_count], ELF64_BOOTSTRAP_STACK_PAGE_COUNT
    jne .elf64_page_plan_failed
    cmp dword [rel kernel_elf64_test_page_plan + ELF64_PAGE_PLAN.segments + (2 * ELF64_PAGE_SEGMENT_size) + ELF64_PAGE_SEGMENT.map_flags], (ELF64_PAGE_MAP_USER | ELF64_PAGE_MAP_WRITE | ELF64_PAGE_MAP_NX)
    jne .elf64_page_plan_failed
    lea rdi, [rel serial_kernel_elf64_page_plan_ready]
    call arch_serial_write

    ; M208: materialize the page plan, including the four-page zero-fill stack,
    ; into allocator-owned frames. The active
    ; direct map is validated against the live CR3, WB policy and per-page
    ; permissions before page_access registers the aliases. The routine zeros
    ; every page, copies file bytes, checks BSS/padding zeroes, and returns only
    ; after the frame ownership and byte-content proofs succeed.
    lea rax, [rel page_allocator_info_record]
    mov [rel kernel_elf64_backing_context + ELF64_BACKING_CONTEXT.allocator_info], rax
    lea rax, [rel page_access_info_record]
    mov [rel kernel_elf64_backing_context + ELF64_BACKING_CONTEXT.page_access_info], rax
    lea rax, [rel page_access_ranges]
    mov [rel kernel_elf64_backing_context + ELF64_BACKING_CONTEXT.page_access_ranges], rax
    lea rax, [rel kernel_elf64_direct_alias_context]
    mov [rel kernel_elf64_backing_context + ELF64_BACKING_CONTEXT.direct_alias_context], rax
    mov dword [rel kernel_elf64_backing_context + ELF64_BACKING_CONTEXT.page_access_capacity], PAGE_ACCESS_MAX_MAPPINGS
    mov dword [rel kernel_elf64_backing_context + ELF64_BACKING_CONTEXT.flags], ELF64_BACKING_CONTEXT_VALID
    mov qword [rel kernel_elf64_backing_context + ELF64_BACKING_CONTEXT.reserved], 0

    lea rax, [rel inactive_root_smoke_target_info]
    mov [rel kernel_elf64_direct_alias_context + PAGE_ALLOCATOR_DIRECT_ALIAS_CONTEXT.active_paging_info], rax
    lea rax, [rel kernel_root_resolver_context]
    mov [rel kernel_elf64_direct_alias_context + PAGE_ALLOCATOR_DIRECT_ALIAS_CONTEXT.direct_map_context], rax
    lea rax, [rel cache_policy_info_record]
    mov [rel kernel_elf64_direct_alias_context + PAGE_ALLOCATOR_DIRECT_ALIAS_CONTEXT.cache_policy_info], rax
    mov dword [rel kernel_elf64_direct_alias_context + PAGE_ALLOCATOR_DIRECT_ALIAS_CONTEXT.flags], PAGE_ALLOCATOR_DIRECT_ALIAS_CONTEXT_VALID
    mov dword [rel kernel_elf64_direct_alias_context + PAGE_ALLOCATOR_DIRECT_ALIAS_CONTEXT.reserved], 0

    ; Snapshot the volume before allocating any user-image frames. The
    ; process inherits the supervisor direct map, never the NVMe doorbells.
    call ext4_namespace_mount
    test eax, eax
    jnz .ext4_namespace_failed
    lea rdi, [rel serial_ext4_namespace_ready]
    call arch_serial_write
    mov edi, [rel ext4_namespace + EXT4_NAMESPACE.count]
    call arch_serial_write_hex64
    lea rdi, [rel serial_ext4_directories_deferred]
    call arch_serial_write

    lea rdi, [rel kernel_elf64_test_image]
    lea rsi, [rel kernel_elf64_test_page_plan]
    lea rdx, [rel kernel_elf64_test_backing_plan]
    lea rcx, [rel kernel_elf64_backing_context]
    xor r8d, r8d
    call kernel_elf64_materialize_backing
    mov [rel kernel_elf64_backing_status], eax
    test eax, eax
    jnz .elf64_backing_failed
    cmp dword [rel kernel_elf64_test_backing_plan + ELF64_BACKING_PLAN.flags], ELF64_BACKING_PLAN_FLAG_VALID
    jne .elf64_backing_failed
    cmp dword [rel kernel_elf64_test_backing_plan + ELF64_BACKING_PLAN.segment_count], ELF64_BOOTSTRAP_SEGMENT_COUNT
    jne .elf64_backing_failed
    cmp qword [rel kernel_elf64_test_backing_plan + ELF64_BACKING_PLAN.total_page_count], ELF64_BOOTSTRAP_TOTAL_PAGES
    jne .elf64_backing_failed
    cmp dword [rel page_access_info_record + PAGE_ACCESS_INFO.flags], PAGE_ACCESS_FLAG_VALID
    jne .elf64_backing_failed
    cmp dword [rel page_access_info_record + PAGE_ACCESS_INFO.mapping_count], ELF64_BOOTSTRAP_SEGMENT_COUNT
    jne .elf64_backing_failed
    mov rax, [rel page_allocator_info_record + PAGE_ALLOCATOR_INFO.generation]
    cmp rax, [rel page_access_info_record + PAGE_ACCESS_INFO.allocator_generation]
    jne .elf64_backing_failed

    ; Check each returned frame against the authoritative owner ledger.
    mov rsi, [rel kernel_elf64_test_backing_plan + ELF64_BACKING_PLAN.segments + ELF64_BACKING_SEGMENT.physical_base]
    test rsi, (PAGE_ALLOCATOR_PAGE_SIZE - 1)
    jnz .elf64_backing_failed
    test rsi, rsi
    jz .elf64_backing_failed
    mov rdx, rsi
    add rdx, PAGE_ALLOCATOR_PAGE_SIZE
    jc .elf64_backing_failed
    lea rdi, [rel page_allocator_info_record]
    mov ecx, PAGE_OWNER_USER_IMAGE
    call page_access_owner_contains
    test eax, eax
    jnz .elf64_backing_failed
    mov rsi, [rel kernel_elf64_test_backing_plan + ELF64_BACKING_PLAN.segments + ELF64_BACKING_SEGMENT_size + ELF64_BACKING_SEGMENT.physical_base]
    test rsi, (PAGE_ALLOCATOR_PAGE_SIZE - 1)
    jnz .elf64_backing_failed
    test rsi, rsi
    jz .elf64_backing_failed
    cmp rsi, [rel kernel_elf64_test_backing_plan + ELF64_BACKING_PLAN.segments + ELF64_BACKING_SEGMENT.physical_base]
    je .elf64_backing_failed
    mov rdx, rsi
    add rdx, PAGE_ALLOCATOR_PAGE_SIZE
    jc .elf64_backing_failed
    lea rdi, [rel page_allocator_info_record]
    mov ecx, PAGE_OWNER_USER_IMAGE
    call page_access_owner_contains
    test eax, eax
    jnz .elf64_backing_failed

    ; The full four-page stack extent must have one matching image-owner row.
    mov rsi, [rel kernel_elf64_test_backing_plan + ELF64_BACKING_PLAN.segments + (2 * ELF64_BACKING_SEGMENT_size) + ELF64_BACKING_SEGMENT.physical_base]
    test rsi, (PAGE_ALLOCATOR_PAGE_SIZE - 1)
    jnz .elf64_backing_failed
    test rsi, rsi
    jz .elf64_backing_failed
    mov rdx, rsi
    add rdx, (ELF64_BOOTSTRAP_STACK_PAGE_COUNT * PAGE_ALLOCATOR_PAGE_SIZE)
    jc .elf64_backing_failed
    lea rdi, [rel page_allocator_info_record]
    mov ecx, PAGE_OWNER_USER_IMAGE
    call page_access_owner_contains
    test eax, eax
    jnz .elf64_backing_failed

    ; These prepared frames remain supervisor-only. No user PTE at the ELF
    ; entry address may appear before the later mapping/process milestones.
    lea rdi, [rel inactive_root_smoke_target_info]
    mov rsi, 0x400000
    lea rdx, [rel direct_map_resolve_table]
    lea rcx, [rel kernel_root_resolver_context]
    lea r8, [rel kernel_root_walk_result]
    call paging_walk_virtual
    cmp eax, PAGING_ERROR_NOT_PRESENT
    jne .elf64_backing_failed

    lea rdi, [rel serial_kernel_elf64_backing_ready]
    call arch_serial_write

    ; M210 builds the System V AMD64 initial process stack in the verified
    ; four-page backing extent, then checks the published user virtual frame
    ; and argv string before allowing the later mapping smoke to proceed.
    lea rdi, [rel kernel_elf64_test_page_plan]
    lea rsi, [rel kernel_elf64_test_backing_plan]
    lea rdx, [rel kernel_elf64_backing_context]
    call kernel_elf64_prepare_initial_stack
    test eax, eax
    jnz .elf64_initial_stack_failed
    cmp qword [rel kernel_elf64_initial_stack_rsp], (ELF64_BOOTSTRAP_STACK_BASE + ELF64_BOOTSTRAP_STACK_FRAME_OFFSET)
    jne .elf64_backing_failed
    cmp qword [rel kernel_elf64_initial_stack_argv0], (ELF64_BOOTSTRAP_STACK_BASE + ELF64_BOOTSTRAP_STACK_ARGV0_OFFSET)
    jne .elf64_backing_failed
    lea rdi, [rel serial_kernel_elf64_initial_stack_ready]
    call arch_serial_write

    ; M209/M210: map the ELF image and guarded stack in a distinct inactive
    ; process root. Verify exact RX/RW+NX leaves and the mapping ledger, unmap
    ; reclaim all process page tables and the empty root, then rebase
    ; PAGE_ACCESS_INFO to the allocator's new generation.
    lea rax, [rel page_allocator_info_record]
    mov [rel kernel_elf64_process_map_context + ELF64_PROCESS_MAP_CONTEXT.allocator_info], rax
    lea rax, [rel paging_root_set_info_record]
    mov [rel kernel_elf64_process_map_context + ELF64_PROCESS_MAP_CONTEXT.root_set], rax
    lea rax, [rel inactive_root_smoke_target_info]
    mov [rel kernel_elf64_process_map_context + ELF64_PROCESS_MAP_CONTEXT.active_paging_info], rax
    lea rax, [rel kernel_root_resolver_context]
    mov [rel kernel_elf64_process_map_context + ELF64_PROCESS_MAP_CONTEXT.direct_map_context], rax
    lea rax, [rel kernel_elf64_direct_alias_context]
    mov [rel kernel_elf64_process_map_context + ELF64_PROCESS_MAP_CONTEXT.direct_alias_context], rax
    lea rax, [rel mmio_registry_info_record]
    mov [rel kernel_elf64_process_map_context + ELF64_PROCESS_MAP_CONTEXT.mmio_registry], rax
    lea rax, [rel cache_policy_info_record]
    mov [rel kernel_elf64_process_map_context + ELF64_PROCESS_MAP_CONTEXT.cache_policy], rax
    lea rax, [rel page_access_info_record]
    mov [rel kernel_elf64_process_map_context + ELF64_PROCESS_MAP_CONTEXT.page_access_info], rax
    lea rax, [rel page_access_ranges]
    mov [rel kernel_elf64_process_map_context + ELF64_PROCESS_MAP_CONTEXT.page_access_ranges], rax
    mov dword [rel kernel_elf64_process_map_context + ELF64_PROCESS_MAP_CONTEXT.flags], (ELF64_PROCESS_MAP_CONTEXT_VALID | ELF64_PROCESS_MAP_CONTEXT_KEEP_ROOT)
    mov dword [rel kernel_elf64_process_map_context + ELF64_PROCESS_MAP_CONTEXT.reserved], 0
    mov dword [rel kernel_elf64_process_map_context + ELF64_PROCESS_MAP_CONTEXT.stack_segment_index], ELF64_BOOTSTRAP_STACK_SEGMENT_INDEX
    mov dword [rel kernel_elf64_process_map_context + ELF64_PROCESS_MAP_CONTEXT.reserved2], 0
    lea rdi, [rel kernel_elf64_test_page_plan]
    lea rsi, [rel kernel_elf64_test_backing_plan]
    lea rdx, [rel kernel_elf64_process_map_context]
    call kernel_elf64_map_backing_smoke
    mov [rel kernel_elf64_process_map_status], eax
    test eax, eax
    jnz .elf64_process_map_failed
    cmp dword [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.flags], ELF64_PROCESS_STATE_RETAINED_FLAGS
    jne .elf64_process_map_failed
    cmp qword [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.root_physical], 0
    je .elf64_process_map_failed
    cmp qword [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.entry_point], 0x400000
    jne .elf64_process_map_failed
    cmp qword [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.root_set_generation], 0
    je .elf64_process_map_failed
    cmp qword [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.initial_rsp], (ELF64_BOOTSTRAP_STACK_BASE + ELF64_BOOTSTRAP_STACK_FRAME_OFFSET)
    jne .elf64_process_map_failed
    cmp qword [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.stack_base], ELF64_BOOTSTRAP_STACK_BASE
    jne .elf64_process_map_failed
    cmp qword [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.stack_top], ELF64_BOOTSTRAP_STACK_TOP
    jne .elf64_process_map_failed
    cmp qword [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.paging_info], 0
    je .elf64_process_map_failed
    cmp qword [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.root_set], 0
    je .elf64_process_map_failed
    cmp qword [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.space_info], 0
    je .elf64_process_map_failed
    cmp qword [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.space_context], 0
    je .elf64_process_map_failed
    mov rax, [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.root_physical]
    test rax, (PAGE_ALLOCATOR_PAGE_SIZE - 1)
    jnz .elf64_process_map_failed
    cmp rax, [rel inactive_root_smoke_target_info + PAGING_INFO.root_physical]
    je .elf64_process_map_failed
    lea rdi, [rel serial_kernel_elf64_process_map_ready]
    call arch_serial_write
    lea rdi, [rel serial_kernel_elf64_user_stack_ready]
    call arch_serial_write

    ; M211: seal the retained process ledger only after both user and supervisor
    ; mappings were rewalked. The transition API admits only the sole online BSP.
    mov rdi, [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.space_info]
    mov rsi, [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.space_context]
    test rdi, rdi
    jz .elf64_cpl3_transition_failed
    test rsi, rsi
    jz .elf64_cpl3_transition_failed
    mov rdx, [rdi + PAGING_SPACE_INFO.generation]
    call paging_space_seal_for_activation
    test eax, eax
    jnz .elf64_cpl3_transition_failed
    cmp qword [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.space_info], 0
    je .elf64_cpl3_transition_failed
    mov rax, [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.space_info]
    cmp dword [rax + PAGING_SPACE_INFO.flags], (PAGING_SPACE_FLAG_VALID | PAGING_SPACE_FLAG_SEALED | PAGING_SPACE_FLAG_TLB_FLUSH_REQUIRED)
    jne .elf64_cpl3_transition_failed
    cmp qword [rax + PAGING_SPACE_INFO.activation_generation], 0
    je .elf64_cpl3_transition_failed

    ; M470: the smoke's syscalls use the fixture's own reserve PT_LOADs.
    mov dword [rel kernel_user_image_segments], ELF64_BOOTSTRAP_STACK_SEGMENT_INDEX
    mov qword [rel kernel_user_heap_base], ELF64_BOOTSTRAP_HEAP_BASE
    mov qword [rel kernel_user_heap_limit], ELF64_BOOTSTRAP_HEAP_LIMIT
    mov qword [rel kernel_user_mmap_base], ELF64_BOOTSTRAP_MMAP_BASE
    mov qword [rel kernel_user_mmap_limit], ELF64_BOOTSTRAP_MMAP_LIMIT
    mov qword [rel kernel_user_stack_bytes], ELF64_BOOTSTRAP_STACK_PAGE_COUNT * ELF64_PAGE_SIZE

    ; Execute the fixed ET_EXEC smoke at CPL3: one bounded hello write
    ; followed by exit status 42 through vector 0x80. Its exit handler rewrites
    ; IRETQ to a CPL0 continuation, which restores the kernel root.
    call kernel_enter_user_smoke
    push rax
    push rax
    lea rdi, [rel serial_user_exit_status]
    call arch_serial_write
    mov rdi, [rsp]
    call arch_serial_write_hex64
    pop rax
    pop rax
    cmp eax, ELF64_BOOTSTRAP_TEST_EXIT_CODE
    jne .elf64_cpl3_transition_failed
    cmp qword [rel kernel_user_exit_count], 1
    jne .elf64_cpl3_transition_failed
    cmp qword [rel kernel_user_write_count], 2
    jne .elf64_cpl3_transition_failed
    cmp dword [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.flags], ELF64_PROCESS_STATE_ROUNDTRIP_FLAGS
    jne .elf64_cpl3_transition_failed
    lea rdi, [rel serial_kernel_elf64_cpl3_roundtrip_ready]
    call arch_serial_write

    lea rdi, [rel serial_kernel_elf64_user_hello_ready]
    call arch_serial_write

    ; M470: the smoke has exited; start /init from the ext4 snapshot.
    call kernel_run_init
    cmp eax, 1
    jne .init_started
    lea rdi, [rel serial_init_absent]
    call arch_serial_write
    jmp .init_reported
.init_started:
    sub rsp, 16
    mov [rsp], rdx
    mov [rsp + 8], rax
    lea rdi, [rel serial_init_exited]
    cmp dword [rsp + 8], 0
    je .init_report_value
    lea rdi, [rel serial_init_failed]
    mov eax, [rsp + 8]
    mov [rsp], rax
.init_report_value:
    call arch_serial_write
    mov rdi, [rsp]
    call arch_serial_write_hex64
    add rsp, 16
.init_reported:

    ; Verify IRETQ restores every interrupted GPR, the exact stack pointer,
    ; and selected RFLAGS bits. Preserve startup's register state around the
    ; sentinel test; no function calls occur until the original state is back.
    push rax
    push rbx
    push rcx
    push rdx
    push rbp
    push rsi
    push rdi
    push r8
    push r9
    push r10
    push r11
    push r12
    push r13
    push r14
    push r15
    mov rax, 0x01010101
    mov rbx, 0x02020202
    mov rcx, 0x03030303
    mov rdx, 0x04040404
    mov rbp, 0x05050505
    mov rsi, 0x06060606
    mov rdi, 0x07070707
    mov r8,  0x08080808
    mov r9,  0x09090909
    mov r10, 0x10101010
    mov r11, 0x11111111
    mov r12, 0x12121212
    mov r13, 0x13131313
    mov r14, 0x14141414
    mov r15, 0x15151515
    mov [rel kernel_breakpoint_test_rsp], rsp
    std
    int3
    pushfq
    pop qword [rel kernel_breakpoint_test_rflags]
    cld
    cmp rsp, [rel kernel_breakpoint_test_rsp]
    jne .breakpoint_exception_smoke_failed
    cmp rax, 0x01010101
    jne .breakpoint_exception_smoke_failed
    cmp rbx, 0x02020202
    jne .breakpoint_exception_smoke_failed
    cmp rcx, 0x03030303
    jne .breakpoint_exception_smoke_failed
    cmp rdx, 0x04040404
    jne .breakpoint_exception_smoke_failed
    cmp rbp, 0x05050505
    jne .breakpoint_exception_smoke_failed
    cmp rsi, 0x06060606
    jne .breakpoint_exception_smoke_failed
    cmp rdi, 0x07070707
    jne .breakpoint_exception_smoke_failed
    cmp r8, 0x08080808
    jne .breakpoint_exception_smoke_failed
    cmp r9, 0x09090909
    jne .breakpoint_exception_smoke_failed
    cmp r10, 0x10101010
    jne .breakpoint_exception_smoke_failed
    cmp r11, 0x11111111
    jne .breakpoint_exception_smoke_failed
    cmp r12, 0x12121212
    jne .breakpoint_exception_smoke_failed
    cmp r13, 0x13131313
    jne .breakpoint_exception_smoke_failed
    cmp r14, 0x14141414
    jne .breakpoint_exception_smoke_failed
    cmp r15, 0x15151515
    jne .breakpoint_exception_smoke_failed
    test qword [rel kernel_breakpoint_test_rflags], 0x400
    jz .breakpoint_exception_smoke_failed
    test qword [rel kernel_breakpoint_test_rflags], 0x200
    jnz .breakpoint_exception_smoke_failed
    test qword [rel kernel_breakpoint_test_rflags], 0x2
    jz .breakpoint_exception_smoke_failed
    cmp qword [rel kernel_breakpoint_count], 1
    jne .breakpoint_exception_smoke_failed
    pop r15
    pop r14
    pop r13
    pop r12
    pop r11
    pop r10
    pop r9
    pop r8
    pop rdi
    pop rsi
    pop rbp
    pop rdx
    pop rcx
    pop rbx
    pop rax
    lea rdi, [rel serial_breakpoint_exception_ready]
    call arch_serial_write

    ; Register one vector-32 callback. The software INT below exercises the
    ; normalized frame with saved IF=0; hardware APIC timer deliveries arrive
    ; with saved IF=1 and take the EOI/counting path in the same callback.
    lea rdi, [rel kernel_irq_smoke_handler]
    call arch_register_timer_irq_handler
    test eax, eax
    jnz .irq_dispatch_smoke_failed
    ; Registration is one-shot and must not replace the first callback.
    lea rdi, [rel kernel_irq_smoke_handler]
    call arch_register_timer_irq_handler
    cmp eax, 1
    jne .irq_dispatch_smoke_failed
    int 0x20
    cmp qword [rel kernel_irq_smoke_count], 1
    jne .irq_dispatch_smoke_failed
    cmp qword [rel kernel_irq_smoke_frame_error], 0
    jne .irq_dispatch_smoke_failed
    lea rdi, [rel serial_irq_dispatch_smoke_ready]
    call arch_serial_write

    ; The xAPIC register page is usable only after its exact guarded mapping
    ; was published in the candidate root and that root became active. x2APIC
    ; uses MSR registers and deliberately has no legacy MMIO mapping.
    cmp dword [rel apic_probe_status], 0
    jne .apic_timer_failed
    cmp dword [rel apic_info_record + APIC_INFO.mode], APIC_MODE_X2APIC
    je .apic_timer_pic_mask
    cmp dword [rel lapic_mapping_status], 1
    jne .apic_timer_failed

.apic_timer_pic_mask:
    ; Mask legacy PIC lines so STI admits only the local APIC timer (plus
    ; architecturally independent NMI/fault delivery).
    mov al, 0xFF
    out 0x21, al
    out 0xA1, al

    ; Enable the local APIC, mask vector 32 while programming it, select a
    ; divide-by-16 clock, and start a periodic timer at a conservative count.
    cmp dword [rel apic_info_record + APIC_INFO.mode], APIC_MODE_X2APIC
    je .apic_timer_configure_x2
    mov rbx, [rel apic_info_record + APIC_INFO.local_apic_base]
    mov dword [rbx + 0x080], 0
    mov dword [rbx + 0x0F0], 0x1FF
    mov dword [rbx + 0x320], 0x10020
    mov dword [rbx + 0x3E0], 0x3
    mov dword [rbx + 0x380], 100000
    mov dword [rbx + 0x320], 0x20020
    jmp .apic_timer_started

.apic_timer_configure_x2:
    mov ecx, 0x808
    xor eax, eax
    xor edx, edx
    wrmsr
    mov ecx, 0x80F
    mov eax, 0x1FF
    xor edx, edx
    wrmsr
    mov ecx, 0x832
    mov eax, 0x10020
    xor edx, edx
    wrmsr
    mov ecx, 0x83E
    mov eax, 0x3
    xor edx, edx
    wrmsr
    mov ecx, 0x838
    mov eax, 100000
    xor edx, edx
    wrmsr
    mov ecx, 0x832
    mov eax, 0x20020
    xor edx, edx
    wrmsr

.apic_timer_started:
    mov qword [rel kernel_apic_timer_ticks], 0
    sti

    ; PIT channel 2 is used only as a bounded one-second reference. Its
    ; 1.193182-MHz clock counts 11,932 cycles per interval; 100 intervals
    ; provide the serial test window without relying on an assumed TSC rate.
    mov ecx, 100
.apic_timer_second_loop:
    mov dx, 0x61
    in al, dx
    and al, 0xFC
    out dx, al
    mov dx, 0x43
    mov al, 0xB0
    out dx, al
    mov dx, 0x42
    mov ax, 11932
    out dx, al
    mov al, ah
    out dx, al
    mov dx, 0x61
    in al, dx
    or al, 0x01
    out dx, al
.apic_timer_pit_wait:
    ; Fail closed if PIT channel 2 never asserts OUT2. Keep the timeout
    ; counter in R8D; the interrupt stub saves/restores it around every tick.
    mov r8d, 0x01000000
.apic_timer_pit_poll:
    in al, dx
    test al, 0x20
    jnz .apic_timer_pit_complete
    dec r8d
    jnz .apic_timer_pit_poll
    jmp .apic_timer_failed
.apic_timer_pit_complete:
    loop .apic_timer_second_loop

    cli
.apic_timer_measurement_complete:
    ; Keep periodic vector-32 delivery active as the scheduler clock.
    cmp qword [rel kernel_apic_timer_ticks], 0
    je .apic_timer_failed
    lea rdi, [rel serial_apic_timer_ready]
    call arch_serial_write
    mov rdi, [rel kernel_apic_timer_ticks]
    call arch_serial_write_hex64

    ; Select the first enabled non-BSP MADT processor and deliver the
    ; bounded INIT assert/deassert pair. The AP remains offline pending
    ; SIPI/trampoline admission in the next startup milestone.
    mov dword [rel apic_init_failure_stage], 0
    mov dword [rel apic_init_transport_status], 0
    mov rbx, [rel apic_info_record + APIC_INFO.madt_info]
    test rbx, rbx
    jnz .apic_init_have_madt
    mov dword [rel apic_init_failure_stage], 1
    jmp .apic_init_failed
.apic_init_have_madt:
    cmp dword [rel apic_info_record + APIC_INFO.ap_candidate_count], 0
    jne .apic_init_have_candidate
    lea rdi, [rel serial_ap_init_skipped]
    call arch_serial_write
    jmp .apic_init_complete
.apic_init_have_candidate:
    mov dword [rel ap_startup_slot_index], 0
.apic_init_load_slot:
    mov eax, [rel ap_startup_slot_index]
    cmp eax, [rel ap_startup_resource_slot_count]
    jae .apic_init_all_launched
    ; Load this AP's mapped resource pair. APs are launched serially while
    ; every previously started AP remains OFFLINE with IF clear.
    imul rax, AP_TRAMPOLINE_RESOURCE_RECORD_size
    lea rsi, [rel ap_startup_resource_records]
    add rsi, rax
    lea rdi, [rel ap_startup_resource_record]
    mov ecx, AP_TRAMPOLINE_RESOURCE_RECORD_size / 8
    rep movsq
    mov eax, [rel ap_startup_slot_index]
    imul rax, AP_TRAMPOLINE_REQUEST_size
    lea rsi, [rel ap_startup_resource_requests]
    add rsi, rax
    lea rdi, [rel ap_startup_resource_request]
    mov ecx, AP_TRAMPOLINE_REQUEST_size / 8
    rep movsq
    mov eax, [rel ap_startup_resource_record + AP_TRAMPOLINE_RESOURCE_RECORD.apic_id]
    mov [rel apic_init_target_id], eax
    lea rdi, [rel apic_info_record]
    mov esi, eax
    lea rdx, [rel apic_startup_sequence_record]
    call apic_prepare_startup_sequence
    test eax, eax
    jz .apic_init_template_ready
    mov [rel apic_init_transport_status], eax
    mov dword [rel apic_init_failure_stage], 4
    jmp .apic_init_failed
.apic_init_template_ready:
    call paging_global_lock_try_acquire
    test eax, eax
    jnz .apic_init_lock_ready
    mov dword [rel apic_init_transport_status], APIC_STATUS_LOCK
    mov dword [rel apic_init_failure_stage], 5
    jmp .apic_init_failed
.apic_init_lock_ready:
    lea rdi, [rel apic_info_record]
    lea rsi, [rel apic_startup_sequence_record]
    call apic_send_init_sequence
    mov [rel apic_init_transport_status], eax
    call paging_global_lock_release
    cmp qword [rel paging_global_mutation_lock], 0
    je .apic_init_lock_released
    mov dword [rel apic_init_failure_stage], 6
    jmp .apic_init_failed
.apic_init_lock_released:
    cmp dword [rel apic_init_transport_status], 0
    je .apic_init_transport_ok
    mov dword [rel apic_init_failure_stage], 7
    jmp .apic_init_failed
.apic_init_transport_ok:
    lea rdi, [rel serial_ap_init_ready]
    call arch_serial_write
    mov edi, [rel apic_init_target_id]

    call arch_serial_write_hex64

    ; M193 binds the retained stack/local extents to a real, kernel-owned AP
    ; entry and publishes a READY mailbox. M194 launches it with the bounded
    ; SIPI transport and requires a matching AP-side ARRIVED publication.
    mov rax, [rel kernel_boot_info_pointer]
    mov rax, [rax + BI_AP_TRAMPOLINE_BASE]
    mov [rel ap_startup_resource_request + AP_TRAMPOLINE_REQUEST.image_virtual], rax
    mov [rel ap_startup_resource_request + AP_TRAMPOLINE_REQUEST.image_physical], rax
    lea rax, [rel apic_info_record]
    mov [rel ap_startup_resource_request + AP_TRAMPOLINE_REQUEST.apic_info], rax
    lea rax, [rel apic_startup_sequence_record]
    mov [rel ap_startup_resource_request + AP_TRAMPOLINE_REQUEST.sequence], rax
    mov rax, [rel inactive_root_smoke_target_info + PAGING_INFO.root_physical]
    mov [rel ap_startup_resource_request + AP_TRAMPOLINE_REQUEST.root_physical], rax
    ; Mapping stored each AP's private virtual stack top and CPU-local
    ; pointer in its retained request slot. Do not reuse the last map journal.
    mov rdx, [rel ap_startup_resource_request + AP_TRAMPOLINE_REQUEST.stack_top]
    test rdx, rdx
    jz .ap_trampoline_prepare_failed
    mov rax, [rel ap_startup_resource_request + AP_TRAMPOLINE_REQUEST.cpu_local]
    test rax, rax
    jz .ap_trampoline_prepare_failed
    mov [rax + AP_TRAMPOLINE_CPU_LOCAL.stack_top], rdx
    mov dword [rax + AP_TRAMPOLINE_CPU_LOCAL.descriptor_state], AP_TRAMPOLINE_CPU_LOCAL_DESCRIPTOR_EMPTY
    mov dword [rax + AP_TRAMPOLINE_CPU_LOCAL.cache_state], AP_TRAMPOLINE_CPU_LOCAL_CACHE_EMPTY
    mov dword [rax + AP_TRAMPOLINE_CPU_LOCAL.cache_error], 0
    lea rax, [rel ap_entry]
    mov [rel ap_startup_resource_request + AP_TRAMPOLINE_REQUEST.entry], rax
    mov rax, [rel ap_startup_resource_record + AP_TRAMPOLINE_RESOURCE_RECORD.launch_generation]
    mov [rel ap_startup_resource_request + AP_TRAMPOLINE_REQUEST.launch_generation], rax
    mov rax, [rel paging_root_set_info_record + PAGING_ROOT_SET_INFO.generation]
    mov [rel ap_startup_resource_request + AP_TRAMPOLINE_REQUEST.root_generation], rax
    lea rax, [rel ap_trampoline_validate_page]
    mov [rel ap_startup_resource_request + AP_TRAMPOLINE_REQUEST.validate_page], rax
    lea rax, [rel ap_trampoline_validate_root]
    mov [rel ap_startup_resource_request + AP_TRAMPOLINE_REQUEST.validate_root], rax
    lea rax, [rel ap_startup_validate_context]
    mov [rel ap_startup_resource_request + AP_TRAMPOLINE_REQUEST.cookie], rax
    mov eax, [rel inactive_root_smoke_target_info + PAGING_INFO.virtual_address_bits]
    mov [rel ap_startup_resource_request + AP_TRAMPOLINE_REQUEST.virtual_address_bits], eax
    mov dword [rel ap_startup_resource_request + AP_TRAMPOLINE_REQUEST.flags], 0
    mov qword [rel ap_startup_resource_request + AP_TRAMPOLINE_REQUEST.reserved], 0
    mov qword [rel ap_startup_resource_request + AP_TRAMPOLINE_REQUEST.reserved2], 0

    ; Bind the image reservation, executable AP-entry extent, resource owner
    ; rows, and target-root translations independently.
    mov rax, [rel kernel_boot_info_pointer]
    mov [rel ap_startup_validate_context + AP_TRAMPOLINE_VALIDATE_CONTEXT.boot_info], rax
    lea rax, [rel memory_map_info_record]
    mov [rel ap_startup_validate_context + AP_TRAMPOLINE_VALIDATE_CONTEXT.memory_map_info], rax
    lea rax, [rel inactive_root_smoke_target_info]
    mov [rel ap_startup_validate_context + AP_TRAMPOLINE_VALIDATE_CONTEXT.target_paging_info], rax
    lea rax, [rel direct_map_resolve_table]
    mov [rel ap_startup_validate_context + AP_TRAMPOLINE_VALIDATE_CONTEXT.table_resolver], rax
    lea rax, [rel kernel_root_resolver_context]
    mov [rel ap_startup_validate_context + AP_TRAMPOLINE_VALIDATE_CONTEXT.resolver_cookie], rax
    lea rax, [rel cache_policy_info_record]
    mov [rel ap_startup_validate_context + AP_TRAMPOLINE_VALIDATE_CONTEXT.cache_policy_info], rax
    mov rax, [rel paging_root_set_info_record + PAGING_ROOT_SET_INFO.generation]
    mov [rel ap_startup_validate_context + AP_TRAMPOLINE_VALIDATE_CONTEXT.expected_root_generation], rax
    mov dword [rel ap_startup_validate_context + AP_TRAMPOLINE_VALIDATE_CONTEXT.flags], AP_TRAMPOLINE_VALIDATE_CONTEXT_VALID
    mov dword [rel ap_startup_validate_context + AP_TRAMPOLINE_VALIDATE_CONTEXT.reserved], 0
    lea rax, [rel page_allocator_info_record]
    mov [rel ap_startup_validate_context + AP_TRAMPOLINE_VALIDATE_CONTEXT.allocator_info], rax
    mov rax, [rel page_allocator_info_record + PAGE_ALLOCATOR_INFO.generation]
    mov [rel ap_startup_validate_context + AP_TRAMPOLINE_VALIDATE_CONTEXT.expected_allocator_generation], rax
    mov rax, [rel ap_startup_resource_record + AP_TRAMPOLINE_RESOURCE_RECORD.stack_bytes]
    mov [rel ap_startup_validate_context + AP_TRAMPOLINE_VALIDATE_CONTEXT.stack_size], rax
    mov rax, [rel ap_startup_resource_record + AP_TRAMPOLINE_RESOURCE_RECORD.cpu_local_bytes]
    mov [rel ap_startup_validate_context + AP_TRAMPOLINE_VALIDATE_CONTEXT.cpu_local_size], rax
    lea rax, [rel ap_entry]
    mov [rel ap_startup_validate_context + AP_TRAMPOLINE_VALIDATE_CONTEXT.entry_code_base], rax
    lea rdx, [rel ap_entry_end]
    sub rdx, rax
    mov [rel ap_startup_validate_context + AP_TRAMPOLINE_VALIDATE_CONTEXT.entry_code_size], rdx
    mov rax, [rel ap_startup_resource_record + AP_TRAMPOLINE_RESOURCE_RECORD.stack_base]
    mov [rel ap_startup_validate_context + AP_TRAMPOLINE_VALIDATE_CONTEXT.stack_physical_base], rax
    mov rax, [rel ap_startup_resource_record + AP_TRAMPOLINE_RESOURCE_RECORD.cpu_local_base]
    mov [rel ap_startup_validate_context + AP_TRAMPOLINE_VALIDATE_CONTEXT.cpu_local_physical_base], rax

    call paging_global_lock_try_acquire
    test eax, eax
    jz .ap_trampoline_prepare_lock_failed
    mov dword [rel ap_startup_root_validate_stage], 0
    mov dword [rel ap_startup_code_range_stage], 0
    mov dword [rel ap_startup_page_validate_stage], 0
    lea rdi, [rel ap_startup_resource_request]
    call ap_trampoline_validate_root
    mov [rel ap_startup_root_validate_status], eax
    cmp eax, 1
    jne .ap_trampoline_prepare_release_failed
    lea rdi, [rel ap_startup_resource_record]
    lea rsi, [rel ap_startup_resource_request]
    lea rdx, [rel ap_startup_validate_context]
    call ap_trampoline_resources_bind
    mov [rel ap_startup_bind_status], eax
    cmp eax, 1
    jne .ap_trampoline_prepare_release_failed
    mov rax, [rel kernel_boot_info_pointer]
    mov rax, [rax + BI_AP_TRAMPOLINE_BASE]
    mov eax, [rax + AP_TRAMPOLINE_MAILBOX_OFFSET + AP_TRAMPOLINE_MAILBOX.state]
    mov [rel ap_startup_mailbox_state_before], eax
    lea rdi, [rel ap_startup_resource_request]
    call ap_trampoline_prepare
    mov [rel ap_startup_prepare_status], eax
    call paging_global_lock_release
    cmp qword [rel paging_global_mutation_lock], 0
    jne .ap_trampoline_prepare_lock_failed
    cmp dword [rel ap_startup_prepare_status], AP_TRAMPOLINE_STATUS_OK
    jne .ap_trampoline_prepare_failed
    mov rax, [rel kernel_boot_info_pointer]
    mov rax, [rax + BI_AP_TRAMPOLINE_BASE]
    cmp dword [rax + AP_TRAMPOLINE_MAILBOX_OFFSET + AP_TRAMPOLINE_MAILBOX.state], AP_TRAMPOLINE_STATE_READY
    jne .ap_trampoline_prepare_failed
    mov edx, [rax + AP_TRAMPOLINE_MAILBOX_OFFSET + AP_TRAMPOLINE_MAILBOX.apic_id]
    cmp edx, [rel apic_init_target_id]
    jne .ap_trampoline_prepare_failed
    mov rdx, [rel ap_startup_resource_request + AP_TRAMPOLINE_REQUEST.entry]
    cmp [rax + AP_TRAMPOLINE_MAILBOX_OFFSET + AP_TRAMPOLINE_MAILBOX.entry], rdx
    jne .ap_trampoline_prepare_failed
    lea rdi, [rel serial_ap_trampoline_ready]
    call arch_serial_write
    mov edi, [rel apic_init_target_id]
    call arch_serial_write_hex64
    jmp .ap_trampoline_prepare_complete

.ap_trampoline_prepare_release_failed:
    call paging_global_lock_release
.ap_trampoline_prepare_lock_failed:
    mov dword [rel ap_startup_prepare_status], AP_TRAMPOLINE_STATUS_BUSY
.ap_trampoline_prepare_failed:
    lea rdi, [rel serial_ap_trampoline_failed]
    call arch_serial_write
    mov edi, [rel ap_startup_bind_status]
    call arch_serial_write_hex64
    mov edi, [rel ap_startup_prepare_status]
    call arch_serial_write_hex64
    mov edi, [rel ap_startup_root_validate_status]
    call arch_serial_write_hex64
    mov edi, [rel ap_startup_root_validate_stage]
    call arch_serial_write_hex64
    mov edi, [rel ap_startup_page_validate_stage]
    call arch_serial_write_hex64
    mov edi, [rel ap_startup_page_descriptor_index]
    call arch_serial_write_hex64
    mov edi, [rel ap_startup_page_descriptor_flags]
    call arch_serial_write_hex64
    mov edi, [rel ap_startup_page_descriptor_type]
    call arch_serial_write_hex64
    mov rdi, [rel ap_startup_page_descriptor_base]
    call arch_serial_write_hex64
    mov rdi, [rel ap_startup_page_descriptor_length]
    call arch_serial_write_hex64
    mov rdi, [rel ap_startup_page_descriptor_attributes]
    call arch_serial_write_hex64
    mov edi, [rel ap_startup_page_walk_status]
    call arch_serial_write_hex64
    mov rdi, [rel ap_startup_page_walk_physical]
    call arch_serial_write_hex64
    mov rdi, [rel ap_startup_page_walk_size]
    call arch_serial_write_hex64
    mov rdi, [rel ap_startup_page_walk_flags]
    call arch_serial_write_hex64
    mov edi, [rel ap_startup_code_range_stage]
    call arch_serial_write_hex64
    mov rdi, [rel ap_startup_code_physical]
    call arch_serial_write_hex64
    mov edi, [rel ap_startup_kernel_reservation_count]
    call arch_serial_write_hex64
    mov rdi, [rel ap_startup_kernel_reservation_base]
    call arch_serial_write_hex64
    mov rdi, [rel ap_startup_kernel_reservation_length]
    call arch_serial_write_hex64
    mov edi, [rel ap_startup_kernel_reservation_match_count]
    call arch_serial_write_hex64
    mov rdi, [rel ap_startup_owned_virtual_page]
    call arch_serial_write_hex64
    mov rdi, [rel ap_startup_owned_actual_physical]
    call arch_serial_write_hex64
    mov rdi, [rel ap_startup_owned_expected_physical]
    call arch_serial_write_hex64
    mov edi, [rel ap_startup_owned_owner]
    call arch_serial_write_hex64
    mov edi, [rel ap_startup_owned_owner_status]
    call arch_serial_write_hex64
    lea rdi, [rel serial_ap_trampoline_mailbox_state]
    call arch_serial_write
    mov edi, [rel ap_startup_mailbox_state_before]
    call arch_serial_write_hex64
    mov edi, [rel ap_startup_mailbox_state_first]
    call arch_serial_write_hex64
    mov edi, [rel ap_startup_mailbox_state_second]
    call arch_serial_write_hex64
    jmp kernel_halt

.ap_trampoline_prepare_complete:
    ; The READY mailbox and its exact request are now immutable. Send the
    ; bounded pair of SIPIs only while the BSP owns the global mutation lock
    ; with IF clear; the sender independently revalidates the full request.
    call paging_global_lock_try_acquire
    test eax, eax
    jnz .ap_trampoline_sipi_lock_ready
    mov dword [rel ap_startup_sipi_status], APIC_STATUS_LOCK
    jmp .ap_trampoline_sipi_failed
.ap_trampoline_sipi_lock_ready:
    mov dword [rel ap_startup_local_cache_stage], 0
    ; Snapshot the exact BSP variable-MTRR base/mask MSRs. The AP receives
    ; INIT-reset MTRR state, so it must install this validated snapshot before
    ; enabling caches and capturing its own local cache-policy record.
    mov r9d, [rel cache_policy_info_record + CACHE_POLICY_INFO.variable_count]
    cmp r9d, CACHE_POLICY_MAX_VARIABLE_MTRRS
    ja .ap_trampoline_cache_snapshot_failed
    xor r8d, r8d
    mov ecx, 0x200
.ap_trampoline_capture_mtrr_pair:
    cmp r8d, r9d
    jae .ap_trampoline_capture_mtrr_done
    rdmsr
    shl rdx, 32
    or rax, rdx
    mov r10, r8
    shl r10, 4
    lea r11, [rel ap_startup_mtrr_raw]
    add r11, r10
    mov [r11], rax
    inc ecx
    rdmsr
    shl rdx, 32
    or rax, rdx
    mov [r11 + 8], rax
    inc ecx
    inc r8d
    jmp .ap_trampoline_capture_mtrr_pair
.ap_trampoline_capture_mtrr_done:
    mfence
    lea rax, [rel ap_startup_resource_request]
    mov [rel ap_startup_local_cache_context + AP_TRAMPOLINE_LOCAL_CACHE_CONTEXT.request], rax
    lea rax, [rel ap_startup_local_cache_cpu_info]
    mov [rel ap_startup_local_cache_context + AP_TRAMPOLINE_LOCAL_CACHE_CONTEXT.cpu_info], rax
    lea rax, [rel ap_startup_local_cache_paging_info]
    mov [rel ap_startup_local_cache_context + AP_TRAMPOLINE_LOCAL_CACHE_CONTEXT.paging_info], rax
    lea rax, [rel ap_startup_local_cache_policy_info]
    mov [rel ap_startup_local_cache_context + AP_TRAMPOLINE_LOCAL_CACHE_CONTEXT.cache_policy_info], rax
    lea rax, [rel ap_startup_local_cache_mtrr_ranges]
    mov [rel ap_startup_local_cache_context + AP_TRAMPOLINE_LOCAL_CACHE_CONTEXT.mtrr_ranges], rax
    mov dword [rel ap_startup_local_cache_context + AP_TRAMPOLINE_LOCAL_CACHE_CONTEXT.mtrr_capacity], CACHE_POLICY_MAX_VARIABLE_MTRRS
    mov dword [rel ap_startup_local_cache_context + AP_TRAMPOLINE_LOCAL_CACHE_CONTEXT.flags], AP_TRAMPOLINE_LOCAL_CACHE_CONTEXT_VALID
    mov qword [rel ap_startup_local_cache_context + AP_TRAMPOLINE_LOCAL_CACHE_CONTEXT.reserved], 0
    mfence
    lea rdi, [rel apic_info_record]
    lea rsi, [rel apic_startup_sequence_record]
    lea rdx, [rel ap_startup_resource_request]
    call apic_send_startup_sequence
    mov [rel ap_startup_sipi_status], eax
    cmp dword [rel ap_startup_sipi_status], APIC_STATUS_OK
    jne .ap_trampoline_sipi_send_failed_locked

    ; Keep the BSP mutation lock owned while the AP captures its own CPU,
    ; paging, PAT, and MTRR state and revalidates the complete resource root.
    ; The AP's read-only gate checks this exact BSP owner before and after.
    ; Release only after the AP publishes cache-qualified ARRIVED.
    mov rbx, [rel ap_startup_resource_request + AP_TRAMPOLINE_REQUEST.cpu_local]
    mov ecx, 0x04000000
.ap_trampoline_arrival_wait:
    mfence
    cmp dword [rbx + AP_TRAMPOLINE_CPU_LOCAL.cache_state], AP_TRAMPOLINE_CPU_LOCAL_CACHE_FAILED
    je .ap_trampoline_cache_failed
    cmp dword [rbx + AP_TRAMPOLINE_CPU_LOCAL.scheduler_state], AP_TRAMPOLINE_CPU_LOCAL_SCHEDULER_FAILED
    je .ap_trampoline_scheduler_failed
    cmp dword [rbx + AP_TRAMPOLINE_CPU_LOCAL.state], AP_TRAMPOLINE_CPU_LOCAL_STATE_ARRIVED
    je .ap_trampoline_arrival_observed
    mov rax, [rel kernel_boot_info_pointer]
    mov rax, [rax + BI_AP_TRAMPOLINE_BASE]
    cmp dword [rax + AP_TRAMPOLINE_MAILBOX_OFFSET + AP_TRAMPOLINE_MAILBOX.state], AP_TRAMPOLINE_STATE_FAILED
    je .ap_trampoline_arrival_failed
    pause
    dec ecx
    jnz .ap_trampoline_arrival_wait
    mov dword [rel ap_startup_arrival_failure_stage], 1
    jmp .ap_trampoline_arrival_failed

.ap_trampoline_arrival_observed:
    ; ARRIVED is published before IRETQ. Wait for the AP's first idle-thread
    ; instruction to publish RUNNING, with a finite startup budget.
    mov ecx, 0x04000000
.ap_trampoline_scheduler_running_wait:
    mfence
    cmp dword [rbx + AP_TRAMPOLINE_CPU_LOCAL.scheduler_state], AP_TRAMPOLINE_CPU_LOCAL_SCHEDULER_FAILED
    je .ap_trampoline_scheduler_failed
    cmp dword [rbx + AP_TRAMPOLINE_CPU_LOCAL.scheduler_state], AP_TRAMPOLINE_CPU_LOCAL_SCHEDULER_RUNNING
    je .ap_trampoline_scheduler_running_observed
    pause
    dec ecx
    jnz .ap_trampoline_scheduler_running_wait
    mov dword [rel ap_startup_arrival_failure_stage], 6
    jmp .ap_trampoline_arrival_failed
.ap_trampoline_scheduler_running_observed:
    mfence
    cmp dword [rbx + AP_TRAMPOLINE_CPU_LOCAL.cache_state], AP_TRAMPOLINE_CPU_LOCAL_CACHE_READY
    jne .ap_trampoline_arrival_bad_record
    cmp dword [rbx + AP_TRAMPOLINE_CPU_LOCAL.cache_error], 0
    jne .ap_trampoline_arrival_bad_record
    cmp dword [rbx + AP_TRAMPOLINE_CPU_LOCAL.descriptor_state], AP_TRAMPOLINE_CPU_LOCAL_DESCRIPTOR_READY
    jne .ap_trampoline_arrival_bad_record
    cmp dword [rbx + AP_TRAMPOLINE_CPU_LOCAL.scheduler_state], AP_TRAMPOLINE_CPU_LOCAL_SCHEDULER_RUNNING
    jne .ap_trampoline_arrival_bad_record
    cmp dword [rbx + AP_TRAMPOLINE_CPU_LOCAL.scheduler_flags], AP_TRAMPOLINE_CPU_LOCAL_SCHEDULER_FLAG_OFFLINE
    jne .ap_trampoline_arrival_bad_record
    mov rax, [rbx + AP_TRAMPOLINE_CPU_LOCAL.stack_top]
    sub rax, AP_TRAMPOLINE_STACK_SLICE_SIZE
    cmp [rbx + AP_TRAMPOLINE_CPU_LOCAL.scheduler_current_thread], rax
    jne .ap_trampoline_arrival_bad_record
    mov rdx, rax
    cmp qword [rdx + IRQ_FRAME_RDI_OFFSET], rbx
    jne .ap_trampoline_arrival_bad_record
    lea rax, [rel kernel_scheduler_ap_idle]
    cmp [rdx + IRQ_FRAME_RIP_OFFSET], rax
    jne .ap_trampoline_arrival_bad_record
    cmp qword [rdx + IRQ_FRAME_CS_OFFSET], BSP_KERNEL_CS_SELECTOR
    jne .ap_trampoline_arrival_bad_record
    cmp qword [rdx + IRQ_FRAME_RFLAGS_OFFSET], 0x2
    jne .ap_trampoline_arrival_bad_record
    mov rax, [rbx + AP_TRAMPOLINE_CPU_LOCAL.stack_top]
    sub rax, 8
    cmp [rdx + IRQ_FRAME_RSP_OFFSET], rax
    jne .ap_trampoline_arrival_bad_record
    cmp qword [rdx + IRQ_FRAME_SS_OFFSET], BSP_KERNEL_DS_SELECTOR
    jne .ap_trampoline_arrival_bad_record
    lea rax, [rel kernel_scheduler_ap_idle]
    cmp [rbx + AP_TRAMPOLINE_CPU_LOCAL.scheduler_idle_entry], rax
    jne .ap_trampoline_arrival_bad_record
    mov rax, [rbx + AP_TRAMPOLINE_CPU_LOCAL.scheduler_idle_stack_top]
    cmp rax, [rbx + AP_TRAMPOLINE_CPU_LOCAL.stack_top]
    jne .ap_trampoline_arrival_bad_record
    cmp qword [rbx + AP_TRAMPOLINE_CPU_LOCAL.scheduler_tick_count], 0
    jne .ap_trampoline_arrival_bad_record
    cmp dword [rbx + AP_TRAMPOLINE_CPU_LOCAL.scheduler_error], 0
    jne .ap_trampoline_arrival_bad_record
    mov eax, [rbx + AP_TRAMPOLINE_CPU_LOCAL.apic_id]
    cmp eax, [rel apic_init_target_id]
    jne .ap_trampoline_arrival_bad_record
    mov rax, [rbx + AP_TRAMPOLINE_CPU_LOCAL.launch_generation]
    cmp rax, [rel ap_startup_resource_request + AP_TRAMPOLINE_REQUEST.launch_generation]
    jne .ap_trampoline_arrival_bad_record
    mov rax, [rbx + AP_TRAMPOLINE_CPU_LOCAL.root_generation]
    cmp rax, [rel ap_startup_resource_request + AP_TRAMPOLINE_REQUEST.root_generation]
    jne .ap_trampoline_arrival_bad_record
    mov rax, [rel kernel_boot_info_pointer]
    mov rax, [rax + BI_AP_TRAMPOLINE_BASE]
    cmp dword [rax + AP_TRAMPOLINE_MAILBOX_OFFSET + AP_TRAMPOLINE_MAILBOX.state], AP_TRAMPOLINE_STATE_LONG_MODE
    jne .ap_trampoline_arrival_bad_record
    cmp dword [rax + AP_TRAMPOLINE_MAILBOX_OFFSET + AP_TRAMPOLINE_MAILBOX.error], AP_TRAMPOLINE_ERROR_NONE
    jne .ap_trampoline_arrival_bad_record
    mov edx, [rax + AP_TRAMPOLINE_MAILBOX_OFFSET + AP_TRAMPOLINE_MAILBOX.apic_id]
    cmp edx, [rel apic_init_target_id]
    jne .ap_trampoline_arrival_bad_record
    cmp dword [rel paging_smp_info_record + PAGING_SMP_INFO.online_count], 1
    jne .ap_trampoline_arrival_bad_record
    ; The AP has completed the trampoline and published scheduler RUNNING.
    ; Its mailbox is no longer read, so clear it under the lock for the next
    ; serialized AP launch.
    mov dword [rax + AP_TRAMPOLINE_MAILBOX_OFFSET + AP_TRAMPOLINE_MAILBOX.state], AP_TRAMPOLINE_STATE_EMPTY
    mfence
    call paging_global_lock_release
    cmp qword [rel paging_global_mutation_lock], 0
    jne .ap_trampoline_sipi_lock_release_failed
    lea rdi, [rel serial_ap_trampoline_arrived]
    call arch_serial_write
    mov edi, [rel apic_init_target_id]
    call arch_serial_write_hex64
    lea rdi, [rel serial_ap_scheduler_ready]
    call arch_serial_write
    mov edi, [rel apic_init_target_id]
    call arch_serial_write_hex64
    lea rdi, [rel serial_ap_scheduler_idle_running]
    call arch_serial_write
    mov edi, [rel apic_init_target_id]
    call arch_serial_write_hex64
    ; Preserve the fully bound request and resource record before preparing
    ; the next AP in the validated MADT order.
    mov eax, [rel ap_startup_slot_index]
    imul rax, AP_TRAMPOLINE_RESOURCE_RECORD_size
    lea rdi, [rel ap_startup_resource_records]
    add rdi, rax
    lea rsi, [rel ap_startup_resource_record]
    mov ecx, AP_TRAMPOLINE_RESOURCE_RECORD_size / 8
    rep movsq
    mov eax, [rel ap_startup_slot_index]
    imul rax, AP_TRAMPOLINE_REQUEST_size
    lea rdi, [rel ap_startup_resource_requests]
    add rdi, rax
    lea rsi, [rel ap_startup_resource_request]
    mov ecx, AP_TRAMPOLINE_REQUEST_size / 8
    rep movsq
    inc dword [rel ap_startup_slot_index]
    mov eax, [rel ap_startup_slot_index]
    cmp eax, [rel ap_startup_resource_slot_count]
    jb .apic_init_load_slot
    jmp .apic_init_all_launched

.apic_init_all_launched:
    jmp .apic_init_complete

.ap_trampoline_sipi_send_failed_locked:
    call paging_global_lock_release
    cmp qword [rel paging_global_mutation_lock], 0
    jne .ap_trampoline_sipi_lock_release_failed
    jmp .ap_trampoline_sipi_failed

.ap_trampoline_cache_snapshot_failed:
    mov dword [rel ap_startup_arrival_failure_stage], 4
    jmp .ap_trampoline_arrival_failed

.ap_trampoline_scheduler_failed:
    mov dword [rel ap_startup_arrival_failure_stage], 5
    jmp .ap_trampoline_arrival_failed

.ap_trampoline_cache_failed:
    mov dword [rel ap_startup_arrival_failure_stage], 3
    jmp .ap_trampoline_arrival_failed

.ap_trampoline_sipi_lock_release_failed:
    mov dword [rel ap_startup_sipi_status], APIC_STATUS_LOCK
.ap_trampoline_sipi_failed:
    lea rdi, [rel serial_ap_trampoline_sipi_failed]
    call arch_serial_write
    mov edi, [rel ap_startup_sipi_status]
    call arch_serial_write_hex64
    jmp kernel_halt

.ap_trampoline_arrival_bad_record:
    mov dword [rel ap_startup_arrival_failure_stage], 2
.ap_trampoline_arrival_failed:
    call paging_global_lock_release
    cmp qword [rel paging_global_mutation_lock], 0
    jne .ap_trampoline_sipi_lock_release_failed
    lea rdi, [rel serial_ap_trampoline_arrival_failed]
    call arch_serial_write
    mov edi, [rel ap_startup_arrival_failure_stage]
    call arch_serial_write_hex64
    mov edi, [rel ap_startup_sipi_status]
    call arch_serial_write_hex64
    mov r12, [rel kernel_boot_info_pointer]
    mov r12, [r12 + BI_AP_TRAMPOLINE_BASE]
    mov edi, [r12 + AP_TRAMPOLINE_MAILBOX_OFFSET + AP_TRAMPOLINE_MAILBOX.state]
    call arch_serial_write_hex64
    mov edi, [r12 + AP_TRAMPOLINE_MAILBOX_OFFSET + AP_TRAMPOLINE_MAILBOX.error]
    call arch_serial_write_hex64
    mov rbx, [rel ap_startup_resource_request + AP_TRAMPOLINE_REQUEST.cpu_local]
    mov edi, [rbx + AP_TRAMPOLINE_CPU_LOCAL.state]
    call arch_serial_write_hex64
    mov edi, [rbx + AP_TRAMPOLINE_CPU_LOCAL.cache_state]
    call arch_serial_write_hex64
    mov edi, [rbx + AP_TRAMPOLINE_CPU_LOCAL.cache_error]
    call arch_serial_write_hex64
    mov edi, [rbx + AP_TRAMPOLINE_CPU_LOCAL.descriptor_state]
    call arch_serial_write_hex64
    mov edi, [rbx + AP_TRAMPOLINE_CPU_LOCAL.scheduler_state]
    call arch_serial_write_hex64
    mov edi, [rbx + AP_TRAMPOLINE_CPU_LOCAL.scheduler_flags]
    call arch_serial_write_hex64
    mov edi, [rbx + AP_TRAMPOLINE_CPU_LOCAL.scheduler_error]
    call arch_serial_write_hex64
    mov rdi, [rbx + AP_TRAMPOLINE_CPU_LOCAL.stack_top]
    call arch_serial_write_hex64
    mov rdi, [rbx + AP_TRAMPOLINE_CPU_LOCAL.scheduler_current_thread]
    call arch_serial_write_hex64
    mov rdi, [rbx + AP_TRAMPOLINE_CPU_LOCAL.scheduler_idle_entry]
    call arch_serial_write_hex64
    mov rdi, [rbx + AP_TRAMPOLINE_CPU_LOCAL.scheduler_thread_a_frame]
    call arch_serial_write_hex64
    mov rdi, [rbx + AP_TRAMPOLINE_CPU_LOCAL.scheduler_thread_b_frame]
    call arch_serial_write_hex64
    mov edi, [rel ap_startup_local_cache_policy_info + CACHE_POLICY_INFO.last_error]
    call arch_serial_write_hex64
    mov edi, [rel ap_startup_local_cache_policy_info + CACHE_POLICY_INFO.flags]
    call arch_serial_write_hex64
    mov rdi, [rel ap_startup_local_cache_policy_info + CACHE_POLICY_INFO.mtrr_def_type]
    call arch_serial_write_hex64
    mov rdi, [rel ap_startup_local_cache_policy_info + CACHE_POLICY_INFO.mtrr_cap]
    call arch_serial_write_hex64
    mov rdi, [rel ap_startup_local_cache_policy_info + CACHE_POLICY_INFO.pat_msr]
    call arch_serial_write_hex64
    mov edi, [rbx + AP_TRAMPOLINE_CPU_LOCAL.apic_id]
    call arch_serial_write_hex64
    mov rdi, [rbx + AP_TRAMPOLINE_CPU_LOCAL.launch_generation]
    call arch_serial_write_hex64
    mov rdi, [rbx + AP_TRAMPOLINE_CPU_LOCAL.root_generation]
    call arch_serial_write_hex64
    jmp kernel_halt

.apic_init_complete:
    cmp dword [rel apic_info_record + APIC_INFO.ap_candidate_count], 0
    jne .apic_init_online_count_check
    lea rdi, [rel serial_ap_trampoline_skipped]
    call arch_serial_write
    lea rdi, [rel serial_ap_trampoline_arrived_skipped]
    call arch_serial_write
    lea rdi, [rel serial_ap_scheduler_skipped]
    call arch_serial_write
    lea rdi, [rel serial_ap_scheduler_idle_skipped]
    call arch_serial_write
.apic_init_online_count_check:
    cmp dword [rel paging_smp_info_record + PAGING_SMP_INFO.online_count], 1
    je .apic_init_online_count_ok
    mov dword [rel apic_init_failure_stage], 8
    jmp .apic_init_failed
.apic_init_online_count_ok:
    lea rdi, [rel serial_ap_init_complete]
    call arch_serial_write

    ; Publish the bounded fixed-IPI transport only after the APIC mode, xAPIC
    ; UC mapping (when needed), and kernel-root handoff are all verified.
    ; The write-once SMP callback is installed under the owner-aware lock.
    call paging_global_lock_try_acquire
    test eax, eax
    jz .tlb_ipi_failed
    mov dword [rel paging_smp_ipi_last_error], 0
    lea rdi, [rel paging_smp_info_record]
    lea rsi, [rel apic_send_tlb_ipi]
    lea rdx, [rel apic_info_record]
    call paging_smp_set_ipi_sender
    mov [rel paging_smp_ipi_setup_status], eax
    call paging_global_lock_release
    cmp qword [rel paging_global_mutation_lock], 0
    jne .tlb_ipi_failed
    cmp dword [rel paging_smp_ipi_setup_status], PAGING_SMP_STATUS_OK
    jne .tlb_ipi_failed

    ; Deliver the reserved TLB vector to the BSP itself. The handler's armed
    ; smoke branch verifies the current APIC ID, clears the arm, and EOIs.
    ; This is a real ICR/MSR delivery test, not a software INT instruction.
    call paging_global_lock_try_acquire
    test eax, eax
    jz .tlb_ipi_failed
    mov qword [rel paging_smp_ipi_smoke_count], 0
    mov dword [rel paging_smp_ipi_last_error], 0
    mov byte [rel paging_smp_ipi_smoke_armed], 1
    lea rdi, [rel apic_info_record]
    mov esi, [rel apic_info_record + APIC_INFO.bsp_apic_id]
    mov edx, PAGING_SMP_VECTOR_TLB
    call apic_send_fixed_ipi
    mov [rel paging_smp_ipi_send_status], eax
    call paging_global_lock_release
    cmp qword [rel paging_global_mutation_lock], 0
    jne .tlb_ipi_failed
    cmp dword [rel paging_smp_ipi_send_status], APIC_STATUS_OK
    jne .tlb_ipi_failed
    sti
    mov ecx, 0x01000000
.tlb_ipi_wait:
    cmp qword [rel paging_smp_ipi_smoke_count], 1
    je .tlb_ipi_wait_complete
    pause
    dec ecx
    jnz .tlb_ipi_wait
    cli
    jmp .tlb_ipi_failed
.tlb_ipi_wait_complete:
    cli
    cmp byte [rel paging_smp_ipi_smoke_armed], 0
    jne .tlb_ipi_failed
    cmp dword [rel paging_smp_ipi_last_error], 0
    jne .tlb_ipi_failed
    lea rdi, [rel serial_tlb_ipi_ready]
    call arch_serial_write

    ; Admission is requested only after the immutable TLB-IPI transport is
    ; installed and the BSP self-delivery smoke has passed. The AP performs
    ; paging_smp_cpu_online itself with IF clear, then enables interrupts.
    cmp dword [rel apic_info_record + APIC_INFO.ap_candidate_count], 0
    je .ap_online_admission_skipped
    mov dword [rel ap_startup_slot_index], 0
.ap_online_admission_slot_loop:
    mov eax, [rel ap_startup_slot_index]
    cmp eax, [rel ap_startup_resource_slot_count]
    jae .ap_online_admission_all_observed
    imul rax, AP_TRAMPOLINE_REQUEST_size
    lea rdx, [rel ap_startup_resource_requests]
    add rdx, rax
    mov rbx, [rdx + AP_TRAMPOLINE_REQUEST.cpu_local]
    test rbx, rbx
    jz .ap_online_admission_failed
    mov dword [rbx + AP_TRAMPOLINE_CPU_LOCAL.scheduler_flags], (AP_TRAMPOLINE_CPU_LOCAL_SCHEDULER_FLAG_OFFLINE | AP_TRAMPOLINE_CPU_LOCAL_SCHEDULER_FLAG_ADMIT_REQUEST)
    mfence
    mov ecx, 0x04000000
.ap_online_admission_wait:
    cmp dword [rbx + AP_TRAMPOLINE_CPU_LOCAL.scheduler_state], AP_TRAMPOLINE_CPU_LOCAL_SCHEDULER_FAILED
    je .ap_online_admission_failed
    cmp dword [rbx + AP_TRAMPOLINE_CPU_LOCAL.scheduler_flags], (AP_TRAMPOLINE_CPU_LOCAL_SCHEDULER_FLAG_ONLINE | AP_TRAMPOLINE_CPU_LOCAL_SCHEDULER_FLAG_INTERRUPTS_ENABLED)
    je .ap_online_admission_observed
    pause
    dec ecx
    jnz .ap_online_admission_wait
    jmp .ap_online_admission_failed
.ap_online_admission_observed:
    mov eax, [rel ap_startup_slot_index]
    add eax, 2                       ; BSP plus every AP admitted so far
    cmp [rel paging_smp_info_record + PAGING_SMP_INFO.online_count], eax
    jne .ap_online_admission_failed
    mov eax, [rbx + AP_TRAMPOLINE_CPU_LOCAL.apic_id]
    mov edx, [rel ap_startup_slot_index]
    imul rdx, AP_TRAMPOLINE_RESOURCE_RECORD_size
    lea rsi, [rel ap_startup_resource_records]
    add rsi, rdx
    cmp eax, [rsi + AP_TRAMPOLINE_RESOURCE_RECORD.apic_id]
    jne .ap_online_admission_failed
    lea rdi, [rel serial_ap_online]
    call arch_serial_write
    mov edi, [rbx + AP_TRAMPOLINE_CPU_LOCAL.apic_id]
    call arch_serial_write_hex64
    inc dword [rel ap_startup_slot_index]
    jmp .ap_online_admission_slot_loop
.ap_online_admission_all_observed:
    jmp .ap_remote_tlb_shootdown
.ap_online_admission_skipped:
    cmp dword [rel paging_smp_info_record + PAGING_SMP_INFO.online_count], 1
    jne .ap_online_admission_failed
    lea rdi, [rel serial_ap_online_skipped]
    call arch_serial_write
    lea rdi, [rel serial_remote_tlb_skipped]
    call arch_serial_write
    jmp .ap_online_admission_complete
.ap_online_admission_failed:
    mov dword [rel apic_init_failure_stage], 9
    cli
    lea rdi, [rel serial_ap_online_failed]
    call arch_serial_write
    mov edi, [rel apic_init_failure_stage]
    call arch_serial_write_hex64
    jmp kernel_halt
.ap_remote_tlb_shootdown:
    ; Exercise the real remote vector/invalidation/ack path before scheduler
    ; startup. This global flush also clears translations retained from AP
    ; trampoline execution and the initial kernel-root transition.
    call paging_global_lock_try_acquire
    test eax, eax
    jz .remote_tlb_lock_failed
    lea rdi, [rel paging_smp_info_record]
    mov rsi, cr3
    and rsi, -4096
    mov rax, [rel paging_smp_info_record + PAGING_SMP_INFO.root_set]
    test rax, rax
    jz .remote_tlb_root_failed
    mov rdx, [rax + PAGING_ROOT_SET_INFO.generation]
    xor ecx, ecx
    mov r8d, PAGING_SMP_SCOPE_GLOBAL
    mov r9d, 10000000
    call paging_smp_tlb_shootdown
    mov [rel remote_tlb_failure_status], eax
    test eax, eax
    jnz .remote_tlb_release_failed
    mov dword [rel ap_startup_slot_index], 0
.remote_tlb_ack_loop:
    mov eax, [rel ap_startup_slot_index]
    cmp eax, [rel ap_startup_resource_slot_count]
    jae .remote_tlb_ack_all
    imul rax, AP_TRAMPOLINE_RESOURCE_RECORD_size
    lea rdx, [rel ap_startup_resource_records]
    add rdx, rax
    mov esi, [rdx + AP_TRAMPOLINE_RESOURCE_RECORD.apic_id]
    lea rdi, [rel paging_smp_info_record]
    call paging_smp_find_cpu
    test rax, rax
    jz .remote_tlb_ack_failed
    mov rbx, rax
    test dword [rbx + PAGING_SMP_CPU.flags], PAGING_SMP_CPU_FLAG_ONLINE
    jz .remote_tlb_ack_failed
    mov rdx, [rel paging_smp_info_record + PAGING_SMP_INFO.next_shootdown_generation]
    test rdx, rdx
    jz .remote_tlb_ack_failed
    cmp [rbx + PAGING_SMP_CPU.request_generation], rdx
    jne .remote_tlb_ack_failed
    cmp [rbx + PAGING_SMP_CPU.acknowledge_generation], rdx
    jne .remote_tlb_ack_failed
    cmp dword [rbx + PAGING_SMP_CPU.last_error], 0
    jne .remote_tlb_ack_failed
    lea rdi, [rel serial_remote_tlb_ready]
    call arch_serial_write
    mov eax, [rel ap_startup_slot_index]
    imul rax, AP_TRAMPOLINE_RESOURCE_RECORD_size
    lea rdx, [rel ap_startup_resource_records]
    add rdx, rax
    mov edi, [rdx + AP_TRAMPOLINE_RESOURCE_RECORD.apic_id]
    call arch_serial_write_hex64
    inc dword [rel ap_startup_slot_index]
    jmp .remote_tlb_ack_loop
.remote_tlb_ack_all:
    test dword [rel paging_smp_info_record + PAGING_SMP_INFO.flags], PAGING_SMP_FLAG_SHOOTDOWN_PENDING
    jnz .remote_tlb_ack_failed
    call paging_global_lock_release
    jmp .ap_online_admission_complete
.remote_tlb_root_failed:
    mov dword [rel remote_tlb_failure_status], PAGING_SMP_STATUS_ROOT
    jmp .remote_tlb_release_failed
.remote_tlb_ack_failed:
    mov dword [rel remote_tlb_failure_status], PAGING_SMP_STATUS_ACK
.remote_tlb_release_failed:
    call paging_global_lock_release
    jmp .remote_tlb_failed
.remote_tlb_lock_failed:
    mov dword [rel remote_tlb_failure_status], PAGING_SMP_STATUS_BUSY
.remote_tlb_failed:
    cli
    lea rdi, [rel serial_remote_tlb_failed]
    call arch_serial_write
    mov edi, [rel remote_tlb_failure_status]
    call arch_serial_write_hex64
    jmp kernel_halt
.ap_online_admission_complete:
    ; M201: require a real AP-local periodic timer interrupt before starting
    ; the BSP scheduler. A one-CPU firmware configuration reports an explicit
    ; skip; a two-CPU configuration must observe a tick on the admitted AP.
    mov eax, [rel ap_startup_resource_slot_count]
    inc eax
    cmp [rel paging_smp_info_record + PAGING_SMP_INFO.online_count], eax
    jne .ap_timer_delivery_failed
    cmp dword [rel ap_startup_resource_slot_count], 0
    jne .ap_timer_wait_for_tick
    lea rdi, [rel serial_ap_timer_skipped]
    call arch_serial_write
    lea rdi, [rel serial_ap_dispatch_skipped]
    call arch_serial_write
    jmp .ap_timer_delivery_complete
.ap_timer_wait_for_tick:
    ; Every admitted AP has its own timer and private two-thread dispatcher.
    ; Open and verify each local dispatch gate independently after the global
    ; TLB acknowledgement barrier.
    mov dword [rel ap_startup_slot_index], 0
.ap_timer_slot_loop:
    mov eax, [rel ap_startup_slot_index]
    cmp eax, [rel ap_startup_resource_slot_count]
    jae .ap_timer_all_observed
    imul rax, AP_TRAMPOLINE_REQUEST_size
    lea rdx, [rel ap_startup_resource_requests]
    add rdx, rax
    mov rbx, [rdx + AP_TRAMPOLINE_REQUEST.cpu_local]
    test rbx, rbx
    jz .ap_timer_delivery_failed
    mov [rel ap_startup_resource_request + AP_TRAMPOLINE_REQUEST.cpu_local], rbx
    mov dword [rbx + AP_TRAMPOLINE_CPU_LOCAL.scheduler_dispatch_enabled], 1
    mfence
    mov r8d, 1000
.ap_timer_tick_poll:
    cmp dword [rbx + AP_TRAMPOLINE_CPU_LOCAL.scheduler_error], 0
    jne .ap_timer_delivery_failed
    cmp qword [rbx + AP_TRAMPOLINE_CPU_LOCAL.scheduler_tick_count], 0
    je .ap_timer_tick_wait
    cmp qword [rbx + AP_TRAMPOLINE_CPU_LOCAL.scheduler_thread_a_runs], 0
    je .ap_timer_tick_wait
    cmp qword [rbx + AP_TRAMPOLINE_CPU_LOCAL.scheduler_thread_b_runs], 0
    je .ap_timer_tick_wait
    cmp qword [rbx + AP_TRAMPOLINE_CPU_LOCAL.scheduler_switch_count], 2
    jae .ap_timer_tick_observed
.ap_timer_tick_wait:
    sti
    hlt
    cli
    dec r8d
    jnz .ap_timer_tick_poll
    jmp .ap_timer_delivery_failed
.ap_timer_tick_observed:
    lea rdi, [rel serial_ap_timer_ready]
    call arch_serial_write
    mov edi, [rbx + AP_TRAMPOLINE_CPU_LOCAL.apic_id]
    call arch_serial_write_hex64
    lea rdi, [rel serial_ap_timer_count]
    call arch_serial_write
    mov rdi, [rbx + AP_TRAMPOLINE_CPU_LOCAL.scheduler_tick_count]
    call arch_serial_write_hex64
    lea rdi, [rel serial_ap_dispatch_ready]
    call arch_serial_write
    mov edi, [rbx + AP_TRAMPOLINE_CPU_LOCAL.apic_id]
    call arch_serial_write_hex64
    lea rdi, [rel serial_ap_scheduler_a_runs]
    call arch_serial_write
    mov rdi, [rbx + AP_TRAMPOLINE_CPU_LOCAL.scheduler_thread_a_runs]
    call arch_serial_write_hex64
    lea rdi, [rel serial_ap_scheduler_b_runs]
    call arch_serial_write
    mov rdi, [rbx + AP_TRAMPOLINE_CPU_LOCAL.scheduler_thread_b_runs]
    call arch_serial_write_hex64
    lea rdi, [rel serial_ap_scheduler_switches]
    call arch_serial_write
    mov rdi, [rbx + AP_TRAMPOLINE_CPU_LOCAL.scheduler_switch_count]
    call arch_serial_write_hex64
    inc dword [rel ap_startup_slot_index]
    jmp .ap_timer_slot_loop
.ap_timer_all_observed:
.ap_timer_delivery_complete:
    ; Keep the BSP scheduler's global dispatch state quiescent during init.
    cli
    call kernel_scheduler_init
    test eax, eax
    jnz .scheduler_failed
    jmp .idle_loop
.ap_timer_delivery_failed:
    cli
    lea rdi, [rel serial_ap_timer_failed]
    call arch_serial_write
    mov rbx, [rel ap_startup_resource_request + AP_TRAMPOLINE_REQUEST.cpu_local]
    test rbx, rbx
    jz .ap_timer_delivery_halt
    lea rdi, [rel serial_ap_timer_error]
    call arch_serial_write
    mov edi, [rbx + AP_TRAMPOLINE_CPU_LOCAL.scheduler_error]
    call arch_serial_write_hex64
    lea rdi, [rel serial_ap_timer_ticks]
    call arch_serial_write
    mov rdi, [rbx + AP_TRAMPOLINE_CPU_LOCAL.scheduler_tick_count]
    call arch_serial_write_hex64
    lea rdi, [rel serial_ap_timer_mode]
    call arch_serial_write
    mov edi, [rel apic_info_record + APIC_INFO.mode]
    call arch_serial_write_hex64
.ap_timer_delivery_halt:
    jmp kernel_halt

.ext4_namespace_failed:
    mov [rel ext4_namespace_error], eax
    lea rdi, [rel serial_ext4_namespace_failed]
    call arch_serial_write
    mov edi, [rel ext4_namespace_error]
    call arch_serial_write_hex64
    jmp kernel_halt

.elf64_plan_failed:
    mov eax, [rel kernel_elf64_test_status]
    test eax, eax
    jnz .elf64_plan_report
    mov eax, 0xFFFF
    mov [rel kernel_elf64_test_status], eax
.elf64_plan_report:
    lea rdi, [rel serial_kernel_elf64_plan_failed]
    call arch_serial_write
    mov edi, [rel kernel_elf64_test_status]
    call arch_serial_write_hex64
    jmp kernel_halt

.elf64_page_plan_failed:
    lea rdi, [rel serial_kernel_elf64_page_plan_failed]
    call arch_serial_write
    mov edi, [rel kernel_elf64_page_plan_status]
    call arch_serial_write_hex64
    jmp kernel_halt

.elf64_cpl3_transition_failed:
    mov [rel kernel_user_exit_status], rax
    lea rdi, [rel serial_kernel_elf64_cpl3_roundtrip_failed]
    call arch_serial_write
    mov rdi, [rel kernel_user_exit_status]
    call arch_serial_write_hex64
    jmp kernel_halt
.elf64_initial_stack_failed:
    sub rsp, 16
    mov [rsp], rax
    lea rdi, [rel serial_kernel_elf64_initial_stack_failed]
    call arch_serial_write
    mov rdi, [rsp]
    call arch_serial_write_hex64
    add rsp, 16
    lea rdi, [rel serial_kernel_elf64_initial_stack_diag_stage]
    call arch_serial_write
    mov edi, [rel kernel_elf64_initial_stack_diag_stage]
    call arch_serial_write_hex64
    jmp kernel_halt

.elf64_backing_failed:
    lea rdi, [rel serial_kernel_elf64_backing_failed]
    call arch_serial_write
    mov edi, [rel kernel_elf64_backing_status]
    call arch_serial_write_hex64
    jmp kernel_halt

.elf64_process_map_failed:
    lea rdi, [rel serial_kernel_elf64_process_map_failed]
    call arch_serial_write
    mov edi, [rel kernel_elf64_process_map_status]
    call arch_serial_write_hex64
    lea rdi, [rel serial_kernel_elf64_process_map_diag_stage]
    call arch_serial_write
    mov edi, [rel kernel_elf64_process_map_diag_stage]
    call arch_serial_write_hex64
    lea rdi, [rel serial_kernel_elf64_process_map_diag_segment]
    call arch_serial_write
    mov edi, [rel kernel_elf64_process_map_diag_segment]
    call arch_serial_write_hex64
    lea rdi, [rel serial_kernel_elf64_process_map_diag_page]
    call arch_serial_write
    mov edi, [rel kernel_elf64_process_map_diag_page]
    call arch_serial_write_hex64
    lea rdi, [rel serial_kernel_elf64_process_map_diag_error]
    call arch_serial_write
    mov edi, [rel kernel_elf64_process_map_diag_error]
    call arch_serial_write_hex64
    lea rdi, [rel serial_kernel_elf64_process_map_diag_va]
    call arch_serial_write
    mov rdi, [rel kernel_elf64_process_map_diag_va]
    call arch_serial_write_hex64
    lea rdi, [rel serial_kernel_elf64_process_map_diag_space_error]
    call arch_serial_write
    mov edi, [rel kernel_elf64_process_map_diag_space_error]
    call arch_serial_write_hex64
    lea rdi, [rel serial_kernel_elf64_process_map_diag_reclaimed]
    call arch_serial_write
    mov edi, [rel kernel_elf64_process_map_diag_reclaimed]
    call arch_serial_write_hex64
    lea rdi, [rel serial_kernel_elf64_process_map_diag_leaked]
    call arch_serial_write
    mov edi, [rel kernel_elf64_process_map_diag_leaked]
    call arch_serial_write_hex64
    lea rdi, [rel serial_kernel_elf64_process_map_diag_tables]
    call arch_serial_write
    mov edi, [rel kernel_elf64_process_map_diag_tables]
    call arch_serial_write_hex64
    lea rdi, [rel serial_kernel_elf64_process_map_diag_pa]
    call arch_serial_write
    mov rdi, [rel kernel_elf64_process_map_diag_pa]
    call arch_serial_write_hex64
    lea rdi, [rel serial_address_space_build_substage]
    call arch_serial_write
    mov edi, [rel address_space_build_stage]
    call arch_serial_write_hex64
    lea rdi, [rel serial_process_build_info_flags]
    call arch_serial_write
    mov edi, [rel kernel_process_address_space_build_info + ADDRESS_SPACE_BUILD_INFO.flags]
    call arch_serial_write_hex64
    lea rdi, [rel serial_process_build_info_error]
    call arch_serial_write
    mov edi, [rel kernel_process_address_space_build_info + ADDRESS_SPACE_BUILD_INFO.last_error]
    call arch_serial_write_hex64
    lea rdi, [rel serial_process_direct_map_preflight_stage]
    call arch_serial_write
    mov edi, [rel kernel_process_direct_map_install_info + DIRECT_MAP_INSTALL_INFO.current_range]
    call arch_serial_write_hex64
    lea rdi, [rel serial_process_direct_map_install_error]
    call arch_serial_write
    mov edi, [rel kernel_process_direct_map_install_info + DIRECT_MAP_INSTALL_INFO.last_error]
    call arch_serial_write_hex64
    jmp kernel_halt

.breakpoint_exception_smoke_failed:
    lea rdi, [rel serial_breakpoint_exception_failed]
    call arch_serial_write
    jmp kernel_halt
.irq_dispatch_smoke_failed:
    lea rdi, [rel serial_irq_dispatch_smoke_failed]
    call arch_serial_write
    jmp kernel_halt
.apic_timer_failed:
    cli
    lea rdi, [rel serial_apic_timer_failed]
    call arch_serial_write
    jmp kernel_halt
.idle_loop:
    sti
    hlt
    jmp .idle_loop
.apic_init_failed:
    cli
    lea rdi, [rel serial_ap_init_failed]
    call arch_serial_write
    mov edi, [rel apic_init_failure_stage]
    call arch_serial_write_hex64
    mov edi, [rel apic_init_transport_status]
    call arch_serial_write_hex64
    lea rdi, [rel serial_ap_init_diag_target]
    call arch_serial_write
    mov edi, [rel apic_init_target_id]
    call arch_serial_write_hex64
    jmp kernel_halt
.tlb_ipi_failed:
    cli
    lea rdi, [rel serial_tlb_ipi_failed]
    call arch_serial_write
    jmp kernel_halt
.scheduler_failed:
    lea rdi, [rel serial_scheduler_failed]
    call arch_serial_write
    jmp kernel_halt

.kernel_root_walk_failed:
    lea rdi, [rel serial_kernel_root_walk_failed]
    call arch_serial_write
    mov edi, [rel kernel_root_walk_stage]
    call arch_serial_write_hex64
    mov rdi, [rel kernel_root_walk_va]
    call arch_serial_write_hex64
    mov rdi, [rel kernel_root_walk_result + PAGING_RESULT.effective_flags]
    call arch_serial_write_hex64
    jmp kernel_halt
.kernel_root_activation_failed:
    lea rdi, [rel serial_kernel_root_activation_failed]
    call arch_serial_write
    mov edi, [rel kernel_root_activation_status]
    call arch_serial_write_hex64
    jmp kernel_halt

; One-page AP stack/CPU-local mapper callback.
; RDI=target PAGING_INFO *, RSI=VA, RDX=PA, ECX=map flags, R8=startup context.
ap_startup_map_page:
    test r8, r8
    jz .map_callback_invalid_nostack
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 8
    mov rbx, rdi
    mov rbp, rsi
    mov r12, rdx
    mov r13d, ecx
    mov r14, r8
    lea rax, [rel ap_startup_map_context]
    cmp r14, rax
    jne .map_callback_invalid
    cmp r13d, (PAGING_MAP_FLAG_WRITE | PAGING_MAP_FLAG_NX)
    jne .map_callback_invalid
    test rbp, (PAGE_ALLOCATOR_PAGE_SIZE - 1)
    jnz .map_callback_invalid
    test r12, (PAGE_ALLOCATOR_PAGE_SIZE - 1)
    jnz .map_callback_invalid
    mov rax, [r14 + AP_TRAMPOLINE_STARTUP_MAP_CONTEXT.target_paging_info]
    cmp rbx, rax
    jne .map_callback_invalid
    mov rax, [r14 + AP_TRAMPOLINE_STARTUP_MAP_CONTEXT.resource_record]
    lea rdx, [rel ap_startup_resource_record]
    cmp rax, rdx
    jne .map_callback_invalid
    mov rax, [r14 + AP_TRAMPOLINE_STARTUP_MAP_CONTEXT.request]
    lea rdx, [rel ap_startup_resource_request]
    cmp rax, rdx
    jne .map_callback_invalid
    cmp dword [rax + AP_TRAMPOLINE_REQUEST.flags], 0
    jne .map_callback_invalid
    cmp dword [rel ap_startup_resource_record + AP_TRAMPOLINE_RESOURCE_RECORD.state], AP_TRAMPOLINE_RESOURCE_STATE_READY
    jne .map_callback_invalid

    ; Classify the virtual page against the exact resource object and require
    ; the corresponding physical page offset. Existing translations are never
    ; adopted because the transaction has no borrowed-mapping ownership bit.
    mov rax, [rel ap_startup_resource_request + AP_TRAMPOLINE_REQUEST.stack_top]
    sub rax, [rel ap_startup_resource_record + AP_TRAMPOLINE_RESOURCE_RECORD.stack_bytes]
    jc .map_callback_invalid
    cmp rbp, rax
    jb .map_callback_cpu_local
    mov rdx, [rel ap_startup_resource_request + AP_TRAMPOLINE_REQUEST.stack_top]
    cmp rbp, rdx
    jae .map_callback_cpu_local
    mov rcx, rbp
    sub rcx, rax
    add rcx, [rel ap_startup_resource_record + AP_TRAMPOLINE_RESOURCE_RECORD.stack_base]
    jc .map_callback_invalid
    cmp rcx, r12
    jne .map_callback_invalid
    mov r15d, PAGE_OWNER_AP_STACK
    jmp .map_callback_owner_ready

.map_callback_cpu_local:
    mov rax, [rel ap_startup_resource_request + AP_TRAMPOLINE_REQUEST.cpu_local]
    and rax, -PAGE_ALLOCATOR_PAGE_SIZE
    mov rdx, [rel ap_startup_resource_record + AP_TRAMPOLINE_RESOURCE_RECORD.cpu_local_page_count]
    shl rdx, PAGE_ALLOCATOR_PAGE_SHIFT
    add rdx, rax
    mov rax, [rel ap_startup_resource_request + AP_TRAMPOLINE_REQUEST.cpu_local]
    and rax, -PAGE_ALLOCATOR_PAGE_SIZE
    mov rdx, [rel ap_startup_resource_record + AP_TRAMPOLINE_RESOURCE_RECORD.cpu_local_page_count]
    shl rdx, PAGE_ALLOCATOR_PAGE_SHIFT
    add rdx, rax
    jc .map_callback_invalid
    cmp rbp, rax
    jb .map_callback_invalid
    cmp rbp, rdx
    jae .map_callback_invalid
    mov rcx, rbp
    sub rcx, rax
    add rcx, [rel ap_startup_resource_record + AP_TRAMPOLINE_RESOURCE_RECORD.cpu_local_base]
    jc .map_callback_invalid
    cmp rcx, r12
    jne .map_callback_invalid
    mov r15d, PAGE_OWNER_AP_CPU_LOCAL

.map_callback_owner_ready:
    mov rax, [r14 + AP_TRAMPOLINE_STARTUP_MAP_CONTEXT.edit_context]
    lea rdx, [rel direct_map_edit_context]
    cmp rax, rdx
    jne .map_callback_invalid
    mov [rax + PAGING_EDIT_CONTEXT.paging_info], rbx
    mov rdx, [r14 + AP_TRAMPOLINE_STARTUP_MAP_CONTEXT.table_resolver]
    mov [rax + PAGING_EDIT_CONTEXT.table_resolver], rdx
    mov rdx, [r14 + AP_TRAMPOLINE_STARTUP_MAP_CONTEXT.resolver_cookie]
    mov [rax + PAGING_EDIT_CONTEXT.resolver_cookie], rdx
    lea rdx, [rel address_space_build_validate_mapping_owner]
    mov [rax + PAGING_EDIT_CONTEXT.target_validator], rdx
    lea rdx, [rel address_space_mapping_owner_context_record]
    mov [rax + PAGING_EDIT_CONTEXT.target_cookie], rdx
    mov [rax + PAGING_EDIT_CONTEXT.target_owner_id], r15d
    mov dword [rax + PAGING_EDIT_CONTEXT.flags], PAGING_EDIT_CONTEXT_VALID
    mov qword [rax + PAGING_EDIT_CONTEXT.reserved], 0
    mov rdi, rax
    mov rsi, rbp
    mov rdx, r12
    mov ecx, r13d
    mov r8, [r14 + AP_TRAMPOLINE_STARTUP_MAP_CONTEXT.plan_scratch]
    call paging_plan_map_4k
    test eax, eax
    jnz .map_callback_plan_error
    mov rax, [r14 + AP_TRAMPOLINE_STARTUP_MAP_CONTEXT.plan_scratch]
    mov edx, [rax + PAGING_EDIT_PLAN.plan_flags]
    cmp edx, PAGING_PLAN_FLAG_VALID
    je .map_callback_plan_ready
    cmp edx, (PAGING_PLAN_FLAG_VALID | PAGING_PLAN_FLAG_MISSING)
    jne .map_callback_invalid
.map_callback_plan_ready:
    mov rdi, [r14 + AP_TRAMPOLINE_STARTUP_MAP_CONTEXT.commit_context]
    lea rdx, [rel direct_map_commit_context]
    cmp rdi, rdx
    jne .map_callback_invalid
    mov rsi, [r14 + AP_TRAMPOLINE_STARTUP_MAP_CONTEXT.plan_scratch]
    mov rdx, [r14 + AP_TRAMPOLINE_STARTUP_MAP_CONTEXT.table_alloc_context]
    call paging_commit_map_full
    test eax, eax
    jnz .map_callback_failed
    mov eax, AP_TRAMPOLINE_MAP_ADAPTER_RESULT_COMMITTED
    jmp .map_callback_return

.map_callback_plan_error:
    cmp eax, PAGING_ERROR_MAP_CONFLICT
    jne .map_callback_failed
    mov eax, AP_TRAMPOLINE_MAP_ADAPTER_RESULT_EXISTING
    jmp .map_callback_return
.map_callback_invalid:
.map_callback_failed:
    mov eax, AP_TRAMPOLINE_MAP_ADAPTER_RESULT_FAILED
.map_callback_return:
    add rsp, 8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.map_callback_invalid_nostack:
    mov eax, AP_TRAMPOLINE_MAP_ADAPTER_RESULT_FAILED
    ret

; Independent post-commit verification callback.
; RDI=target PAGING_INFO *, RSI=VA, RDX=PA, ECX=map flags, R8=startup context.
ap_startup_verify_page:
    test r8, r8
    jz .verify_callback_invalid_nostack
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 8
    mov rbx, rdi
    mov rbp, rsi
    mov r12, rdx
    mov r13d, ecx
    mov r14, r8
    lea rax, [rel ap_startup_map_context]
    cmp r14, rax
    jne .verify_callback_invalid
    cmp r13d, (PAGING_MAP_FLAG_WRITE | PAGING_MAP_FLAG_NX)
    jne .verify_callback_invalid
    mov rax, [r14 + AP_TRAMPOLINE_STARTUP_MAP_CONTEXT.target_paging_info]
    cmp rbx, rax
    jne .verify_callback_invalid
    mov rdi, rbx
    mov rsi, rbp
    mov rdx, [r14 + AP_TRAMPOLINE_STARTUP_MAP_CONTEXT.table_resolver]
    mov rcx, [r14 + AP_TRAMPOLINE_STARTUP_MAP_CONTEXT.resolver_cookie]
    mov r8, [r14 + AP_TRAMPOLINE_STARTUP_MAP_CONTEXT.walk_result]
    call paging_walk_virtual
    test eax, eax
    jz .verify_callback_present
    cmp eax, PAGING_ERROR_NOT_PRESENT
    je .verify_callback_absent
    jmp .verify_callback_invalid

.verify_callback_present:
    mov rax, [r14 + AP_TRAMPOLINE_STARTUP_MAP_CONTEXT.walk_result]
    cmp qword [rax + PAGING_RESULT.page_size], PAGE_ALLOCATOR_PAGE_SIZE
    jne .verify_callback_invalid
    cmp [rax + PAGING_RESULT.physical_address], r12
    jne .verify_callback_invalid
    mov rdx, [rax + PAGING_RESULT.effective_flags]
    mov rcx, (PAGING_RESULT_PRESENT | PAGING_RESULT_WRITABLE | PAGING_RESULT_NO_EXECUTE)
    cmp edx, ecx
    jne .verify_callback_invalid
    test edx, PAGING_RESULT_USER
    jnz .verify_callback_invalid
    mov rdx, [rax + PAGING_RESULT.leaf_entry]
    test rdx, ((1 << 3) | (1 << 4) | (1 << 7))
    jnz .verify_callback_invalid
    mov rdi, [r14 + AP_TRAMPOLINE_STARTUP_MAP_CONTEXT.cache_policy_info]
    mov rsi, r12
    mov edx, PAGE_ALLOCATOR_PAGE_SIZE
    call cache_policy_range_is_wb
    test eax, eax
    jnz .verify_callback_invalid
    mov eax, AP_TRAMPOLINE_MAP_ADAPTER_VERIFY_PRESENT
    jmp .verify_callback_return

.verify_callback_absent:
    mov eax, AP_TRAMPOLINE_MAP_ADAPTER_VERIFY_ABSENT
    jmp .verify_callback_return
.verify_callback_invalid:
    mov eax, AP_TRAMPOLINE_MAP_ADAPTER_VERIFY_CONFLICT
.verify_callback_return:
    add rsp, 8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.verify_callback_invalid_nostack:
    mov eax, AP_TRAMPOLINE_MAP_ADAPTER_VERIFY_CONFLICT
    ret

; M225: nvme_io_read_lba(RDI=buffer physical, RSI=first LBA, EDX=LBA count-1,
; RBX=NVMe BAR0) issues one NVM Read on I/O queue 1, polls the completion with
; phase tracking across ring wrap, and returns EAX=0 on success.
nvme_io_read_lba:
    xor r8d, r8d
    mov r9d, NVME_IO_READ
    jmp nvme_io_transfer_lba

; M226: nvme_io_write_lba has the same ABI and issues an NVM Write.
nvme_io_write_lba:
    xor r8d, r8d
    mov r9d, NVME_IO_WRITE
    jmp nvme_io_transfer_lba

; M422: Force Unit Access for synchronous snapshot writeback.
nvme_io_write_lba_fua:
    mov r8d, 1 << 30
    mov r9d, NVME_IO_WRITE

; nvme_io_transfer_lba: R9D = NVM opcode, R8D = CDW12 flags.
nvme_io_transfer_lba:
    ; Invalidate before any write, even when completion is uncertain.
    ; Raw readback verification must never reuse a clean cached block.
    cmp r9d, NVME_IO_WRITE
    jne .cache_ready
%assign cache_slot 0
%rep EXT4_READ_CACHE_SLOTS
    mov qword [rel ext4_read_cache_tags + cache_slot * 8], 0
%assign cache_slot cache_slot + 1
%endrep
    mov qword [rel ext4_inode_reader + EXT4_INODE_READER.cached_gdt], 0
.cache_ready:
    mov eax, [rel nvme_io_sq_tail]
    shl eax, 6
    lea r10, [rel nvme_io_sq]
    add r10, rax
    xor eax, eax
    mov [r10 + 0], rax
    mov [r10 + 8], rax
    mov [r10 + 16], rax
    mov [r10 + 32], rax
    mov [r10 + 56], rax
    mov eax, [rel nvme_io_next_cid]
    and eax, 0xFFFF
    mov r11d, eax
    shl eax, 16
    or eax, r9d
    mov [r10 + 0], eax
    mov dword [r10 + 4], 1                      ; NSID 1
    mov [r10 + 24], rdi                         ; PRP1 (4-KiB aligned buffer)
    mov [r10 + 40], rsi                         ; SLBA (64-bit, CDW10-11)
    or edx, r8d
    mov [r10 + 48], edx                         ; NLB - 1 and command flags
    mov dword [r10 + 52], 0
    inc dword [rel nvme_io_next_cid]
    mov eax, [rel nvme_io_sq_tail]
    inc eax
    and eax, NVME_IO_ENTRIES - 1
    mov [rel nvme_io_sq_tail], eax
    mfence
    mov [rbx + 0x1008], eax
    mov eax, [rel nvme_io_cq_head]
    shl eax, 4
    lea r10, [rel nvme_io_cq]
    add r10, rax
    mov ecx, NVME_POLL_LIMIT
.io_read_wait:
    mov eax, [r10 + 12]
    shr eax, 16
    and eax, 1
    cmp eax, [rel nvme_io_phase]
    je .io_read_done
    pause
    dec ecx
    jnz .io_read_wait
    mov eax, 1
    ret
.io_read_done:
    mov eax, [rel nvme_io_cq_head]
    inc eax
    and eax, NVME_IO_ENTRIES - 1
    mov [rel nvme_io_cq_head], eax
    jnz .io_read_head_ready
    xor dword [rel nvme_io_phase], 1
.io_read_head_ready:
    mov [rbx + 0x100C], eax
    mov eax, [r10 + 12]
    cmp ax, r11w
    jne .io_read_bad
    shr eax, 17
    and eax, 0x7FFF
    ret
.io_read_bad:
    mov eax, 1
    ret

; ext4_read_block(RDI=buffer, RSI=filesystem block) -> EAX=0 on success.
ext4_read_block:
    ; Every filesystem block read must lie within s_blocks_count and convert
    ; to an NVMe LBA without 64-bit overflow.
    cmp rsi, [rel ext4_block_count]
    jae .read_block_bad
    mov ecx, [rel ext4_lba_shift]
    mov rax, -1
    shr rax, cl
    cmp rsi, rax
    ja .read_block_bad
    shl rsi, cl
    mov edx, [rel ext4_lbas_per_block]
    dec edx
    jmp nvme_io_read_lba
.read_block_bad:
    mov eax, 1
    ret

; Cached read ABI matches ext4_read_block. The caller keeps its own
; aligned scratch page; raw writeback/readback paths still bypass the cache.
ext4_cached_read_block:
    cmp rsi, [rel ext4_block_count]
    jae .bad
    test rsi, rsi
    jz .bad
    lea rdx, [rel ext4_read_cache_tags]
    lea rcx, [rel ext4_read_cache_data]
    mov r8d, [rel ext4_block_size]
    lea r9, [rel ext4_read_block]
    jmp ext4_read_cached_block
.bad:
    mov eax, 1
    ret

; ext4_write_block(RDI=buffer, RSI=filesystem block) -> EAX=0 on success.
ext4_write_block:
    cmp rsi, [rel ext4_block_count]
    jae .write_block_bad
    mov ecx, [rel ext4_lba_shift]
    mov rax, -1
    shr rax, cl
    cmp rsi, rax
    ja .write_block_bad
    shl rsi, cl
    mov edx, [rel ext4_lbas_per_block]
    dec edx
    jmp nvme_io_write_lba
.write_block_bad:
    mov eax, 1
    ret

; M424: raw reflected CRC32C, no final complement.
; EAX=initial CRC, RDI=bytes, ECX=count -> EAX=CRC.
ext4_crc32c:
    test ecx, ecx
    jz .done
.byte:
    movzx edx, byte [rdi]
    xor eax, edx
    mov edx, 8
.bit:
    shr eax, 1
    jnc .next_bit
    xor eax, 0x82F63B78
.next_bit:
    dec edx
    jnz .bit
    inc rdi
    dec ecx
    jnz .byte
.done:
    ret

; RDI=256-byte inode with validated extra_isize, ESI=inode number.
; Calculate the inode checksum with both checksum fields logically zero.
; Restore both fields before returning; no DMA or publication here.
ext4_inode_checksum:
    push r12
    push r13
    push r14
    sub rsp, 16
    mov r12, rdi
    mov [rsp], esi
    mov eax, [r12 + EXT4_INODE_GENERATION]
    mov [rsp + 4], eax
    movzx r13d, word [r12 + EXT4_INODE_CHECKSUM_LO]
    movzx r14d, word [r12 + EXT4_INODE_CHECKSUM_HI]
    mov word [r12 + EXT4_INODE_CHECKSUM_LO], 0
    mov word [r12 + EXT4_INODE_CHECKSUM_HI], 0
    mov eax, [rel ext4_checksum_seed]
    mov rdi, rsp
    mov ecx, 8
    call ext4_crc32c
    mov rdi, r12
    mov ecx, 256
    call ext4_crc32c
    mov [r12 + EXT4_INODE_CHECKSUM_LO], r13w
    mov [r12 + EXT4_INODE_CHECKSUM_HI], r14w
    add rsp, 16
    pop r14
    pop r13
    pop r12
    ret

; M426: group zero's 64-byte descriptor checksum. RDI=descriptor.
; CRC32C(seed, le32(0), descriptor with bg_checksum zero).
ext4_group0_checksum:
    push r12
    push r13
    sub rsp, 8
    mov r12, rdi
    movzx r13d, word [r12 + EXT4_BG_CHECKSUM]
    mov word [r12 + EXT4_BG_CHECKSUM], 0
    mov dword [rsp], 0
    mov eax, [rel ext4_checksum_seed]
    mov rdi, rsp
    mov ecx, 4
    call ext4_crc32c
    mov rdi, r12
    mov ecx, 64
    call ext4_crc32c
    mov [r12 + EXT4_BG_CHECKSUM], r13w
    add rsp, 8
    pop r13
    pop r12
    ret

; Read and authenticate every child of an existing depth-one inline root.
; RDI=inode, ESI=inode number, RDX=aligned independent 4096-byte buffer.
; RAX=rightmost physical leaf block or -errno, EDX=inode checksum seed.
; Leave the rightmost leaf in the caller's buffer.
ext4_index_leaf_read:
    push r12
    push r13
    push r14
    push r15
    sub rsp, 56
    mov r12, rdi
    mov r14, rdx
    mov [rsp], esi
    mov eax, [r12 + EXT4_INODE_GENERATION]
    mov [rsp + 4], eax
    lea rdi, [rel ext4_read_index_blocks]
    xor eax, eax
    mov ecx, 1364
    cld
    rep stosq
    mov qword [rsp + 24], 0
    mov qword [rsp + 32], 0
    mov qword [rsp + 40], 0
    lea rdi, [r12 + EXT4_INODE_BLOCK]
    cmp word [rdi], EXT4_EXT_MAGIC
    jne .bad
    cmp word [rdi + 4], EXT4_EXTENT_ROOT_MAX
    jne .unsupported
    mov eax, [rel ext4_checksum_seed]
    mov rdi, rsp
    mov ecx, 8
    call ext4_crc32c
    mov r13d, eax
    lea rdi, [r12 + EXT4_INODE_BLOCK]
    cmp word [rdi + 6], 1
    je .inline_indexes
    cmp word [rdi + 6], 2
    jne .unsupported
    ; Walk each external parent in root order. Keep the rightmost
    ; parent in scratch and collect all addresses across the complete tree.
    movzx eax, word [rdi + 2]
    test eax, eax
    jz .bad
    cmp eax, EXT4_EXTENT_ROOT_MAX
    ja .bad
    imul eax, EXT4_EXTENT_SIZE
    lea rdi, [rdi + EXT4_EXT_HEADER_SIZE]
    mov [rsp + 24], rdi
    add rax, rdi
    mov [rsp + 32], rax
    ; Earlier parents use slots 341 onward. The final parent's leaf
    ; children occupy the original 0..339 slots.
    lea rax, [rel ext4_read_index_blocks + 341 * 8]
    mov [rsp + 40], rax
.parent_loop:
    mov rdi, [rsp + 24]
    cmp word [rdi + 8], 0
    jne .bad
    mov esi, [rdi + 4]
    cmp esi, 2
    jb .bad
    cmp rsi, [rel ext4_block_count]
    jae .bad
    lea rdi, [rel ext4_read_index_blocks]
    mov ecx, 1364
.unique_parent:
    cmp rsi, [rdi]
    je .bad
    add rdi, 8
    dec ecx
    jnz .unique_parent
    mov rax, [rsp + 24]
    add rax, EXT4_EXTENT_SIZE
    cmp rax, [rsp + 32]
    je .last_parent
    mov rax, [rsp + 40]
    mov [rax], rsi
    add rax, 8
    mov [rsp + 40], rax
    jmp .read_parent
.last_parent:
    mov [rel ext4_read_index_blocks + 340 * 8], rsi
.read_parent:
    lea rdi, [rel ext4_read_index_parent]
    call ext4_read_block
    test eax, eax
    jnz .bad
    lea rdi, [rel ext4_read_index_parent]
    cmp word [rdi], EXT4_EXT_MAGIC
    jne .bad
    cmp word [rdi + 6], 1
    jne .bad
    cmp word [rdi + 4], 340
    jne .unsupported
    mov eax, r13d
    mov ecx, 4092
    call ext4_crc32c
    cmp eax, [rel ext4_read_index_parent + 4092]
    jne .bad
    lea rdi, [rel ext4_read_index_parent]
    mov eax, [rdi + EXT4_EXT_HEADER_SIZE]
    mov rdx, [rsp + 24]
    cmp eax, [rdx]
    jne .bad
    movzx eax, word [rdi + 2]
    test eax, eax
    jz .bad
    cmp eax, 340
    ja .bad
    jmp .index_bounds
.inline_indexes:
    movzx eax, word [rdi + 2]
    test eax, eax
    jz .bad
    cmp eax, EXT4_EXTENT_ROOT_MAX
    ja .bad
.index_bounds:
    imul eax, EXT4_EXTENT_SIZE
    lea r15, [rdi + EXT4_EXT_HEADER_SIZE]
    add rax, r15
    mov [rsp + 8], rax
    ; Record every child for reservation/alias checks, rejecting any
    ; duplicate address (including the parent) before following it.
    lea r8, [rel ext4_read_index_blocks]
    cmp qword [rsp + 24], 0
    je .record_begin
    mov rax, [rsp + 24]
    add rax, EXT4_EXTENT_SIZE
    cmp rax, [rsp + 32]
    je .record_begin
    mov r8, [rsp + 40]
.record_begin:
    mov r9, r15
.record_index:
    mov eax, [r9 + 4]
    cmp eax, 2
    jb .bad
    cmp rax, [rel ext4_block_count]
    jae .bad
    lea rdi, [rel ext4_read_index_blocks]
    mov ecx, 1364
.unique_index:
    cmp rax, [rdi]
    je .bad
    add rdi, 8
    dec ecx
    jnz .unique_index
    mov [r8], rax
    add r8, 8
    add r9, EXT4_EXTENT_SIZE
    cmp r9, [rsp + 8]
    jb .record_index
    cmp qword [rsp + 24], 0
    je .child
    mov rax, [rsp + 24]
    add rax, EXT4_EXTENT_SIZE
    cmp rax, [rsp + 32]
    je .child
    mov [rsp + 40], r8
.child:
    ; Walk each child at its first key to validate root ordering, uniqueness,
    ; subtree bounds and the complete initialized extent leaf.
    mov rdi, r12
    mov esi, [r15]
    call ext4_inode_map_block
    test rax, rax
    jle .bad
    cmp word [r15 + 8], 0
    jne .bad
    mov esi, [r15 + 4]
    cmp esi, 2
    jb .bad
    cmp rsi, [rel ext4_block_count]
    jae .bad
    mov [rsp + 16], rsi
    mov rdi, r14
    call ext4_read_block
    test eax, eax
    jnz .bad
    cmp word [r14], EXT4_EXT_MAGIC
    jne .bad
    cmp word [r14 + 6], 0
    jne .bad
    cmp word [r14 + 4], 340
    jne .unsupported
    movzx eax, word [r14 + 2]
    test eax, eax
    jz .bad
    cmp eax, 340
    ja .bad
    mov ecx, [r14 + EXT4_EXT_HEADER_SIZE]
    cmp ecx, [r15]
    jne .bad
    ; Refuse preallocated initialized extents past the old logical EOF.
    dec eax
    imul eax, EXT4_EXTENT_SIZE
    lea rdi, [r14 + EXT4_EXT_HEADER_SIZE + rax]
    mov eax, [rdi]
    movzx ecx, word [rdi + 4]
    add rax, rcx
    mov ecx, [r12 + EXT4_INODE_SIZE_LO]
    add ecx, 4095
    shr ecx, 12
    cmp rax, rcx
    ja .unsupported
    mov eax, r13d
    mov rdi, r14
    mov ecx, 4092
    call ext4_crc32c
    cmp eax, [r14 + 4092]
    jne .bad
    add r15, EXT4_EXTENT_SIZE
    cmp r15, [rsp + 8]
    jb .child
    cmp qword [rsp + 24], 0
    je .done
    add qword [rsp + 24], EXT4_EXTENT_SIZE
    mov rax, [rsp + 24]
    cmp rax, [rsp + 32]
    jb .parent_loop
.done:
    mov edx, r13d
    mov rax, [rsp + 16]
    jmp .return
.unsupported:
    mov rax, -LINUX_EOPNOTSUPP
    jmp .return
.bad:
    mov rax, -LINUX_EIO
.return:
    add rsp, 56
    pop r15
    pop r14
    pop r13
    pop r12
    ret

; Stage a block change in the private single-group allocation transaction.
; RDI=validated inode, ESI=logical block, EDX=0 append or 1 release final block,
; ECX=inode number for the external extent checksum.
; RAX=physical block/-errno. Only one inode and direction per transaction.
; On the first request, copy its inline or rightmost external leaf and verify metadata.
; Later requests use the staged bitmap, counters and current rightmost leaf.
ext4_alloc_prepare:
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 16                         ; aligned calls; transaction direction
    mov [rsp], edx
    mov [rsp + 4], ecx
    mov eax, [rdi + EXT4_INODE_GENERATION]
    mov [rsp + 8], eax
    mov eax, [rdi + EXT4_INODE_BLOCKS_LO]
    mov [rsp + 12], eax
    mov r12, rdi
    mov r13d, esi
    cmp dword [rel ext4_block_size], 4096
    jne .unsupported
    cmp dword [rel ext4_desc_size], 64
    jne .unsupported
    cmp qword [rel ext4_block_count], 32768
    ja .unsupported
    lea rdi, [r12 + EXT4_INODE_BLOCK]
    cmp word [rdi + 4], EXT4_EXTENT_ROOT_MAX
    jne .unsupported
    cmp word [rdi + 2], EXT4_EXTENT_ROOT_MAX
    ja .bad
    cmp word [rdi + 6], 0
    je .root_ready
    ; Append or release within the rightmost external parent at depth two.
    ; Fully removed leaves need no writeback; stage at most one surviving leaf.
    cmp word [rdi + 6], 1
    je .indexed_ready
    cmp word [rdi + 6], 2
    jne .unsupported
    ; Tail release may remove whole parents from the staged root.
.indexed_ready:
    cmp word [rdi + 2], 0
    je .bad
.root_ready:
    cmp word [r12 + EXT4_INODE_BLOCKS_HI], 0
    jne .unsupported
    cmp dword [rsp], 0
    jne .release_bounds
    mov eax, [rel ext4_alloc_count]
    test eax, eax
    js .unsupported
    cmp eax, EXT4_CACHE_BYTES / 4096 + 2
    jae .unsupported
    inc eax
    shl eax, 3
    add eax, [r12 + EXT4_INODE_BLOCKS_LO]
    jc .unsupported
    cmp dword [rel ext4_alloc_count], 0
    jne .reuse_metadata
    jmp .load_metadata
.release_bounds:
    mov eax, [rel ext4_alloc_count]
    test eax, eax
    jg .unsupported
    neg eax
    cmp eax, EXT4_CACHE_BYTES / 4096 + 1364
    jae .unsupported
    inc eax
    shl eax, 3
    ; Count released blocks plus the remaining metadata reservations.
    ; On reuse, the staged root has already dropped emptied children.
    cmp dword [rel ext4_alloc_count], 0
    je .release_root_ready
    lea rdi, [rel ext4_alloc_leaf]
.release_root_ready:
    cmp word [rdi + 6], 0
    je .release_sectors
    movzx ecx, word [rdi + 2]
    cmp word [rdi + 6], 2
    jne .release_metadata_sectors
    cmp dword [rel ext4_alloc_count], 0
    je .release_metadata_sectors
    ; Count all surviving original metadata using the staged bitmap.
    ; Retain the full original address array for alias checks.
    xor ecx, ecx
    lea r8, [rel ext4_alloc_index_blocks]
    lea r10, [rel ext4_alloc_bitmap]
    mov r9d, 1364
.release_remaining_count:
    mov edx, [r8]
    test edx, edx
    jz .release_remaining_next
    bt dword [r10], edx
    jnc .release_remaining_next
    inc ecx
.release_remaining_next:
    add r8, 8
    dec r9d
    jnz .release_remaining_count
.release_metadata_sectors:
    lea eax, [rax + rcx * 8]
.release_sectors:
    cmp [r12 + EXT4_INODE_BLOCKS_LO], eax
    jb .bad
    cmp dword [rel ext4_alloc_count], 0
    je .load_metadata
    cmp byte [rel ext4_alloc_leaf_collapsed], 0
    je .reuse_metadata
    ; The previous leaf was removed. Load the next surviving rightmost
    ; child from the private root; all original children were authenticated
    ; and their reservations checked before the first release.
    lea rdi, [rel ext4_alloc_leaf]
    cmp word [rdi + 6], 2
    jne .reload_child
    ; If the last parent emptied, reload the new rightmost parent.
    cmp word [rel ext4_alloc_parent + 2], 0
    jne .reload_parent_ready
    movzx eax, word [rdi + 2]
    test eax, eax
    jz .bad
    dec eax
    imul eax, EXT4_EXTENT_SIZE
    mov esi, [rdi + EXT4_EXT_HEADER_SIZE + rax + 4]
    lea rdi, [rel ext4_alloc_parent]
    call ext4_read_block
    test eax, eax
    jnz .bad
    mov eax, [rel ext4_alloc_leaf_seed]
    lea rdi, [rel ext4_alloc_parent]
    mov ecx, 4092
    call ext4_crc32c
    cmp eax, [rel ext4_alloc_parent + 4092]
    jne .bad
.reload_parent_ready:
    lea rdi, [rel ext4_alloc_parent]
.reload_child:
    movzx eax, word [rdi + 2]
    test eax, eax
    jz .bad
    dec eax
    imul eax, EXT4_EXTENT_SIZE
    mov esi, [rdi + EXT4_EXT_HEADER_SIZE + rax + 4]
    mov [rel ext4_alloc_leaf_block], rsi
    lea rdi, [rel ext4_alloc_external]
    call ext4_read_block
    test eax, eax
    jnz .bad
    mov eax, [rel ext4_alloc_leaf_seed]
    lea rdi, [rel ext4_alloc_external]
    mov ecx, 4092
    call ext4_crc32c
    cmp eax, [rel ext4_alloc_external + 4092]
    jne .bad
    mov byte [rel ext4_alloc_leaf_collapsed], 0
    jmp .reuse_metadata
.load_metadata:
    ; The mapper validated the selected tree before this call.
    cmp word [rdi + 6], 0
    jne .load_external
    mov rsi, rdi
    lea rdi, [rel ext4_alloc_leaf]
    mov ecx, (EXT4_EXT_HEADER_SIZE + EXT4_EXTENT_ROOT_MAX * EXT4_EXTENT_SIZE) / 4
    cld
    rep movsd
    jmp .load_super
.load_external:
    mov rdi, r12
    mov esi, [rsp + 4]
    lea rdx, [rel ext4_alloc_external]
    call ext4_index_leaf_read
    cmp rax, -LINUX_EOPNOTSUPP
    je .unsupported
    test rax, rax
    jle .bad
    mov [rel ext4_alloc_leaf_block], rax
    mov [rel ext4_alloc_leaf_seed], edx
    ; Copy validated addresses from scratch only when staging a transaction.
    lea rsi, [rel ext4_read_index_blocks]
    lea rdi, [rel ext4_alloc_index_blocks]
    mov ecx, 1364
    cld
    rep movsq
    ; Preserve the authenticated external index in transaction storage.
    cmp word [r12 + EXT4_INODE_BLOCK + 6], 2
    jne .stage_root
    lea rsi, [rel ext4_read_index_parent]
    lea rdi, [rel ext4_alloc_parent]
    mov ecx, 4096 / 8
    rep movsq
    cmp dword [rsp], 0
    je .stage_root
    ; At least one released data block, all leaves and the parent must
    ; be accounted for before the first release.
    mov eax, 1
    lea r8, [rel ext4_alloc_index_blocks]
    mov ecx, 1364
.release_original_count:
    cmp qword [r8], 0
    je .release_original_next
    inc eax
.release_original_next:
    add r8, 8
    dec ecx
    jnz .release_original_count
    shl eax, 3
    cmp [rsp + 12], eax
    jb .bad
.stage_root:
    ; Stage the original root separately from its rightmost leaf.
    lea rsi, [r12 + EXT4_INODE_BLOCK]
    lea rdi, [rel ext4_alloc_leaf]
    mov ecx, (EXT4_EXT_HEADER_SIZE + EXT4_EXTENT_ROOT_MAX * EXT4_EXTENT_SIZE) / 4
    cld
    rep movsd
.load_super:
    lea rdi, [rel ext4_alloc_super]
    xor esi, esi
    call ext4_read_block
    test eax, eax
    jnz .bad
    lea rbp, [rel ext4_alloc_super + 1024]
    cmp word [rbp + EXT4_SB_MAGIC], EXT4_SUPER_MAGIC
    jne .bad
    cmp word [rbp + EXT4_SB_STATE], 1
    jne .unsupported
    cmp dword [rbp + EXT4_SB_FIRST_DATA_BLOCK], 0
    jne .unsupported
    cmp dword [rbp + EXT4_SB_LOG_BLOCK_SIZE], 2
    jne .unsupported
    cmp dword [rbp + EXT4_SB_BLOCKS_COUNT_HI], 0
    jne .unsupported
    mov eax, [rbp + EXT4_SB_BLOCKS_COUNT_LO]
    cmp rax, [rel ext4_block_count]
    jne .bad
    mov r14d, [rbp + EXT4_SB_BLOCKS_PER_GROUP]
    cmp r14d, eax
    jb .unsupported
    cmp r14d, 32768
    ja .unsupported
    test r14d, 7
    jnz .unsupported
    mov eax, [rbp + EXT4_SB_FEATURE_RO_COMPAT]
    test eax, EXT4_FEATURE_RO_COMPAT_METADATA_CSUM
    jz .unsupported
    and eax, ~0x46B                    ; ordinary sparse_super/large_file/etc.
    jnz .unsupported
    cmp byte [rbp + EXT4_SB_CHECKSUM_TYPE], EXT4_CSUM_TYPE_CRC32C
    jne .unsupported
    cmp dword [rbp + EXT4_SB_FREE_BLOCKS_HI], 0
    jne .bad
    cmp dword [rbp + EXT4_SB_RESERVED_BLOCKS_HI], 0
    jne .unsupported
    mov eax, -1
    mov rdi, rbp
    mov ecx, EXT4_SB_CHECKSUM
    call ext4_crc32c
    cmp eax, [rbp + EXT4_SB_CHECKSUM]
    jne .bad
    lea rdi, [rel ext4_alloc_gdt]
    mov esi, 1
    call ext4_read_block
    test eax, eax
    jnz .bad
    lea r12, [rel ext4_alloc_gdt]
    test word [r12 + EXT4_BG_FLAGS], EXT4_BG_BLOCK_UNINIT
    jnz .unsupported
    cmp dword [r12 + EXT4_BG_BLOCK_BITMAP_HI], 0
    jne .unsupported
    cmp dword [r12 + EXT4_BG_INODE_BITMAP_HI], 0
    jne .unsupported
    cmp dword [r12 + EXT4_BG_INODE_TABLE_HI], 0
    jne .unsupported
    cmp word [r12 + EXT4_BG_FREE_BLOCKS_HI], 0
    jne .bad
    mov rdi, r12
    call ext4_group0_checksum
    cmp ax, [r12 + EXT4_BG_CHECKSUM]
    jne .bad
    mov esi, [r12 + EXT4_BG_BLOCK_BITMAP_LO]
    cmp esi, 2
    jb .bad
    cmp rsi, [rel ext4_block_count]
    jae .bad
    mov [rel ext4_alloc_bitmap_block], rsi
    lea rdi, [rel ext4_alloc_bitmap]
    call ext4_read_block
    test eax, eax
    jnz .bad
    mov eax, [rel ext4_checksum_seed]
    lea rdi, [rel ext4_alloc_bitmap]
    mov ecx, r14d
    shr ecx, 3
    call ext4_crc32c
    cmp ax, [r12 + EXT4_BG_BLOCK_CSUM_LO]
    jne .bad
    shr eax, 16
    cmp ax, [r12 + EXT4_BG_BLOCK_CSUM_HI]
    jne .bad
    ; Validate metadata reservations before trusting free bits.
    lea rdi, [rel ext4_alloc_bitmap]
    test byte [rdi], 1
    jz .bad
    test byte [rdi], 2
    jz .bad
    mov ecx, [r12 + EXT4_BG_BLOCK_BITMAP_LO]
    bt dword [rdi], ecx
    jnc .bad
    mov ecx, [r12 + EXT4_BG_INODE_BITMAP_LO]
    cmp ecx, 2
    jb .bad
    cmp rcx, [rel ext4_block_count]
    jae .bad
    bt dword [rdi], ecx
    jnc .bad
    mov ecx, [r12 + EXT4_BG_INODE_TABLE_LO]
    cmp ecx, 2
    jb .bad
    mov eax, [rel ext4_inodes_per_group]
    shl rax, 8                         ; verified 256-byte inodes
    add rax, 4095
    shr rax, 12
    add rax, rcx
    cmp rax, [rel ext4_block_count]
    ja .bad
.table_bits:
    cmp rcx, rax
    jae .count_free
    bt dword [rdi], ecx
    jnc .bad
    inc ecx
    jmp .table_bits
.count_free:
    xor ecx, ecx
    xor r15d, r15d                    ; first free block (zero is reserved)
    xor edx, edx
.scan:
    cmp rcx, [rel ext4_block_count]
    jae .count_done
    bt dword [rdi], ecx
    jc .next
    inc edx
    test r15d, r15d
    cmovz r15d, ecx
.next:
    inc ecx
    jmp .scan
.count_done:
    cmp edx, [rbp + EXT4_SB_FREE_BLOCKS_LO]
    jne .bad
    movzx eax, word [r12 + EXT4_BG_FREE_BLOCKS_LO]
    cmp edx, eax
    jne .bad
    ; Check original child reservations once, before any staged bit clears.
    cmp dword [rel ext4_alloc_count], 0
    jne .leaf_reserved
    xor r11d, r11d
.check_child_reservation:
    lea r8, [rel ext4_alloc_index_blocks]
    mov rcx, [r8 + r11 * 8]
    test rcx, rcx
    jz .next_child_reservation
    bt dword [rdi], ecx
    jnc .bad
    cmp ecx, [r12 + EXT4_BG_BLOCK_BITMAP_LO]
    je .bad
    cmp ecx, [r12 + EXT4_BG_INODE_BITMAP_LO]
    je .bad
    mov eax, [rel ext4_inodes_per_group]
    shl rax, 8
    add rax, 4095
    shr rax, 12
    mov r10d, [r12 + EXT4_BG_INODE_TABLE_LO]
    add rax, r10
    cmp rcx, rax
    jb .bad
.next_child_reservation:
    inc r11d
    cmp r11d, 1364
    jb .check_child_reservation
.leaf_reserved:
    cmp dword [rsp], 0
    jne .release_extent
    cmp edx, [rbp + EXT4_SB_RESERVED_BLOCKS_LO]
    jbe .full
    test r15d, r15d
    jz .full
    ; Stage the new extent before touching bitmap/counters. Append in
    ; logical order and coalesce consecutive logical AND physical blocks.
    lea r8, [rel ext4_alloc_leaf]
    cmp qword [rel ext4_alloc_leaf_block], 0
    je .append_leaf_ready
    lea r8, [rel ext4_alloc_external]
.append_leaf_ready:
    movzx r9d, word [r8 + 2]
    test r9d, r9d
    jz .append_extent
    lea eax, [r9d - 1]
    imul eax, EXT4_EXTENT_SIZE
    lea rdx, [r8 + EXT4_EXT_HEADER_SIZE + rax]
    mov eax, [rdx]
    movzx ecx, word [rdx + 4]
    add rax, rcx
    cmp rax, r13
    ja .unsupported
    jne .append_extent
    cmp ecx, EXT4_EXTENT_INITIALIZED_MAX
    jae .append_extent
    cmp word [rdx + 6], 0
    jne .append_extent
    mov eax, [rdx + 8]
    add rax, rcx
    cmp rax, r15
    jne .append_extent
    inc word [rdx + 4]
    jmp .extent_ready
.append_extent:
    movzx eax, word [r8 + 4]
    cmp r9d, eax
    jb .append_slot
    ; Allocate at most one new leaf; a full indexed root additionally
    ; needs one new external index. Never grow the tree twice per sync.
    cmp byte [rel ext4_alloc_new_leaf], 0
    jne .unsupported
    ; The authenticated rightmost external parent can grow until full.
    ; Its child slots and physical address are reserved separately from
    ; earlier parents in the metadata address array.
    cmp word [rel ext4_alloc_leaf + 6], 2
    jne .new_leaf_space
    cmp word [rel ext4_alloc_parent + 2], 340
    jb .new_leaf_space
    cmp word [rel ext4_alloc_leaf + 2], EXT4_EXTENT_ROOT_MAX
    jae .unsupported
.new_leaf_space:
    ; The current free candidate is data. Reserve another free block for
    ; the leaf, respecting the reserved pool and the inode sector limit.
    mov eax, [rbp + EXT4_SB_RESERVED_BLOCKS_LO]
    inc eax
    cmp [rbp + EXT4_SB_FREE_BLOCKS_LO], eax
    jbe .full
    mov eax, [rel ext4_alloc_count]
    add eax, 2
    shl eax, 3
    add eax, [rsp + 12]
    jc .unsupported
    lea r10d, [r15 + 1]
.find_leaf_block:
    cmp r10, [rel ext4_block_count]
    jae .full
    bt dword [rdi], r10d
    jnc .reserve_leaf_block
    inc r10d
    jmp .find_leaf_block
.reserve_leaf_block:
    mov eax, [rel ext4_inodes_per_group]
    shl rax, 8
    add rax, 4095
    shr rax, 12
    mov ecx, [r12 + EXT4_BG_INODE_TABLE_LO]
    add rax, rcx
    cmp r10, rax
    jb .bad
    ; The ordinary alias preflight also checks the newly reserved leaf.
    bts dword [rdi], r10d
    jc .bad
    mov byte [rel ext4_alloc_new_leaf], 1
    dec word [r12 + EXT4_BG_FREE_BLOCKS_LO]
    dec dword [rbp + EXT4_SB_FREE_BLOCKS_LO]
    inc dword [rel ext4_alloc_count]
    cmp qword [rel ext4_alloc_leaf_block], 0
    jne .grow_index
    mov [rel ext4_alloc_leaf_block], r10
    mov [rel ext4_alloc_index_blocks], r10
    ; Initialize the complete new metadata block, then copy the old leaf.
    lea rdi, [rel ext4_alloc_external]
    xor eax, eax
    mov ecx, 4096 / 8
    cld
    rep stosq
    lea rsi, [rel ext4_alloc_leaf]
    lea rdi, [rel ext4_alloc_external]
    mov ecx, (EXT4_EXT_HEADER_SIZE + EXT4_EXTENT_ROOT_MAX * EXT4_EXTENT_SIZE) / 4
    rep movsd
    mov word [rel ext4_alloc_external + 4], 340
    ; The root key is the first original extent, not the appended key.
    mov edx, [rel ext4_alloc_leaf + EXT4_EXT_HEADER_SIZE]
    lea rdi, [rel ext4_alloc_leaf]
    xor eax, eax
    mov ecx, (EXT4_EXT_HEADER_SIZE + EXT4_EXTENT_ROOT_MAX * EXT4_EXTENT_SIZE) / 4
    rep stosd
    mov word [rel ext4_alloc_leaf], EXT4_EXT_MAGIC
    mov word [rel ext4_alloc_leaf + 2], 1
    mov word [rel ext4_alloc_leaf + 4], EXT4_EXTENT_ROOT_MAX
    mov word [rel ext4_alloc_leaf + 6], 1
    mov [rel ext4_alloc_leaf + EXT4_EXT_HEADER_SIZE], edx
    mov [rel ext4_alloc_leaf + EXT4_EXT_HEADER_SIZE + 4], r10d
    ; The leaf checksum seed binds it to the original inode and generation.
    mov eax, [rel ext4_checksum_seed]
    lea rdi, [rsp + 4]
    mov ecx, 8
    call ext4_crc32c
    mov [rel ext4_alloc_leaf_seed], eax
    jmp .new_leaf_ready
.grow_index:
    ; Keep the old full leaf, including any staged appends in this sync.
    ; Its first key is unchanged; the new rightmost index starts at R13.
    mov rax, [rel ext4_alloc_leaf_block]
    mov [rel ext4_alloc_previous_leaf_block], rax
    mov [rel ext4_alloc_leaf_block], r10
    lea rsi, [rel ext4_alloc_external]
    lea rdi, [rel ext4_alloc_previous_external]
    mov ecx, 4096 / 8
    cld
    rep movsq
    cmp word [rel ext4_alloc_leaf + 6], 2
    je .grow_external_index
    movzx ecx, word [rel ext4_alloc_leaf + 2]
    lea rdi, [rel ext4_alloc_index_blocks]
    mov [rdi + rcx * 8], r10
    cmp ecx, EXT4_EXTENT_ROOT_MAX
    je .promote_index
    imul ecx, EXT4_EXTENT_SIZE
    lea rdi, [rel ext4_alloc_leaf + EXT4_EXT_HEADER_SIZE]
    mov [rdi + rcx], r13d
    mov [rdi + rcx + 4], r10d
    mov dword [rdi + rcx + 8], 0
    inc word [rel ext4_alloc_leaf + 2]
    jmp .init_new_external
.grow_external_index:
    ; The parent was authenticated and copied during initial preflight.
    ; Keep the inode root unchanged; publish the parent only after leaves.
    movzx ecx, word [rel ext4_alloc_parent + 2]
    cmp ecx, 340
    je .promote_index
    lea rdi, [rel ext4_alloc_index_blocks]
    mov [rdi + rcx * 8], r10
    mov rax, [rdi + 340 * 8]
    mov [rel ext4_alloc_parent_block], rax
    imul ecx, EXT4_EXTENT_SIZE
    lea rdi, [rel ext4_alloc_parent + EXT4_EXT_HEADER_SIZE]
    mov [rdi + rcx], r13d
    mov [rdi + rcx + 4], r10d
    mov dword [rdi + rcx + 8], 0
    inc word [rel ext4_alloc_parent + 2]
    jmp .init_new_external
.promote_index:
    ; The new leaf is already staged. Reserve one more free block
    ; beyond it for an external index, without consuming reserved space.
    mov eax, [rbp + EXT4_SB_RESERVED_BLOCKS_LO]
    inc eax
    cmp [rbp + EXT4_SB_FREE_BLOCKS_LO], eax
    jbe .full
    mov eax, [rel ext4_alloc_count]
    add eax, 2
    shl eax, 3
    add eax, [rsp + 12]
    jc .unsupported
    lea rdi, [rel ext4_alloc_bitmap]
    lea r11d, [r10 + 1]
.find_parent_block:
    cmp r11, [rel ext4_block_count]
    jae .full
    bt dword [rdi], r11d
    jnc .reserve_parent_block
    inc r11d
    jmp .find_parent_block
.reserve_parent_block:
    bts dword [rdi], r11d
    jc .bad
    mov [rel ext4_alloc_parent_block], r11
    cmp word [rel ext4_alloc_leaf + 6], 2
    je .new_parent_reservations
    mov [rel ext4_alloc_index_blocks + 340 * 8], r11
    dec word [r12 + EXT4_BG_FREE_BLOCKS_LO]
    dec dword [rbp + EXT4_SB_FREE_BLOCKS_LO]
    inc dword [rel ext4_alloc_count]
    ; Copy all four old indexes and append the new rightmost one.
    lea rdi, [rel ext4_alloc_parent]
    xor eax, eax
    mov ecx, 4096 / 8
    cld
    rep stosq
    lea rsi, [rel ext4_alloc_leaf]
    lea rdi, [rel ext4_alloc_parent]
    mov ecx, (EXT4_EXT_HEADER_SIZE + EXT4_EXTENT_ROOT_MAX * EXT4_EXTENT_SIZE) / 4
    rep movsd
    mov word [rel ext4_alloc_parent + 2], EXT4_EXTENT_ROOT_MAX + 1
    mov word [rel ext4_alloc_parent + 4], 340
    lea rdi, [rel ext4_alloc_parent + EXT4_EXT_HEADER_SIZE + EXT4_EXTENT_ROOT_MAX * EXT4_EXTENT_SIZE]
    mov [rdi], r13d
    mov [rdi + 4], r10d
    ; Replace the inline root with a single depth-two index.
    mov edx, [rel ext4_alloc_leaf + EXT4_EXT_HEADER_SIZE]
    lea rdi, [rel ext4_alloc_leaf]
    xor eax, eax
    mov ecx, (EXT4_EXT_HEADER_SIZE + EXT4_EXTENT_ROOT_MAX * EXT4_EXTENT_SIZE) / 4
    rep stosd
    mov word [rel ext4_alloc_leaf], EXT4_EXT_MAGIC
    mov word [rel ext4_alloc_leaf + 2], 1
    mov word [rel ext4_alloc_leaf + 4], EXT4_EXTENT_ROOT_MAX
    mov word [rel ext4_alloc_leaf + 6], 2
    mov [rel ext4_alloc_leaf + EXT4_EXT_HEADER_SIZE], edx
    mov [rel ext4_alloc_leaf + EXT4_EXT_HEADER_SIZE + 4], r11d
    jmp .init_new_external
.new_parent_reservations:
    ; A full parent is immutable. Register both new blocks in unused
    ; slots without losing any original address for alias checking.
    lea rdi, [rel ext4_alloc_index_blocks]
    mov ecx, 1364
    mov rax, r10
.new_parent_find_slot:
    cmp qword [rdi], 0
    je .new_parent_record
    add rdi, 8
    dec ecx
    jnz .new_parent_find_slot
    jmp .bad
.new_parent_record:
    mov [rdi], rax
    cmp rax, r11
    je .new_parent_count
    mov rax, r11
    jmp .new_parent_find_slot
.new_parent_count:
    dec word [r12 + EXT4_BG_FREE_BLOCKS_LO]
    dec dword [rbp + EXT4_SB_FREE_BLOCKS_LO]
    inc dword [rel ext4_alloc_count]
    ; Publish a new one-child parent; the original full parent stays on disk.
    lea rdi, [rel ext4_alloc_parent]
    xor eax, eax
    mov ecx, 4096 / 8
    cld
    rep stosq
    mov word [rel ext4_alloc_parent], EXT4_EXT_MAGIC
    mov word [rel ext4_alloc_parent + 2], 1
    mov word [rel ext4_alloc_parent + 4], 340
    mov word [rel ext4_alloc_parent + 6], 1
    mov [rel ext4_alloc_parent + EXT4_EXT_HEADER_SIZE], r13d
    mov [rel ext4_alloc_parent + EXT4_EXT_HEADER_SIZE + 4], r10d
    movzx ecx, word [rel ext4_alloc_leaf + 2]
    imul ecx, EXT4_EXTENT_SIZE
    lea rdi, [rel ext4_alloc_leaf + EXT4_EXT_HEADER_SIZE]
    mov [rdi + rcx], r13d
    mov [rdi + rcx + 4], r11d
    mov dword [rdi + rcx + 8], 0
    inc word [rel ext4_alloc_leaf + 2]
.init_new_external:
    lea rdi, [rel ext4_alloc_external]
    xor eax, eax
    mov ecx, 4096 / 8
    rep stosq
    mov word [rel ext4_alloc_external], EXT4_EXT_MAGIC
    mov word [rel ext4_alloc_external + 4], 340
.new_leaf_ready:
    lea rdi, [rel ext4_alloc_bitmap]
    lea r8, [rel ext4_alloc_external]
    movzx r9d, word [r8 + 2]
.append_slot:
    imul r9d, EXT4_EXTENT_SIZE
    lea rdx, [r8 + EXT4_EXT_HEADER_SIZE + r9]
    mov [rdx], r13d
    mov word [rdx + 4], 1
    mov word [rdx + 6], 0
    mov [rdx + 8], r15d
    inc word [r8 + 2]
.extent_ready:
    bts dword [rdi], r15d
    jc .bad
    dec word [r12 + EXT4_BG_FREE_BLOCKS_LO]
    dec dword [rbp + EXT4_SB_FREE_BLOCKS_LO]
    inc dword [rel ext4_alloc_count]
    jmp .checksum_metadata
.release_extent:
    ; The removed logical block must be the final initialized extent block.
    ; No unwritten extents or preallocation past EOF.
    lea r8, [rel ext4_alloc_leaf]
    cmp qword [rel ext4_alloc_leaf_block], 0
    je .release_leaf_ready
    lea r8, [rel ext4_alloc_external]
.release_leaf_ready:
    movzx r9d, word [r8 + 2]
    test r9d, r9d
    jz .unsupported
    lea eax, [r9d - 1]
    imul eax, EXT4_EXTENT_SIZE
    lea rdx, [r8 + EXT4_EXT_HEADER_SIZE + rax]
    movzx ecx, word [rdx + 4]
    test ecx, ecx
    jz .bad
    cmp ecx, EXT4_EXTENT_INITIALIZED_MAX
    ja .unsupported
    mov eax, [rdx]
    add rax, rcx
    lea r10d, [r13 + 1]
    cmp rax, r10
    jne .unsupported
    cmp word [rdx + 6], 0
    jne .bad
    mov r15d, [rdx + 8]
    add r15, rcx
    dec r15
    cmp r15, [rel ext4_block_count]
    jae .bad
    ; Conservatively refuse the metadata prefix and both bitmap blocks.
    mov eax, [rel ext4_inodes_per_group]
    shl rax, 8
    add rax, 4095
    shr rax, 12
    mov r10d, [r12 + EXT4_BG_INODE_TABLE_LO]
    add rax, r10
    cmp r15, rax
    jb .bad
    cmp r15d, [r12 + EXT4_BG_BLOCK_BITMAP_LO]
    je .bad
    cmp r15d, [r12 + EXT4_BG_INODE_BITMAP_LO]
    je .bad
    ; A released data block must not alias any sibling extent metadata.
    lea r10, [rel ext4_alloc_index_blocks]
    mov ecx, 1364
.release_child_alias:
    cmp r15, [r10]
    je .bad
    add r10, 8
    dec ecx
    jnz .release_child_alias
    btr dword [rdi], r15d
    jnc .bad
    dec word [rdx + 4]
    jnz .released
    ; Remove the last slot when its only block has been released.
    mov qword [rdx], 0
    mov dword [rdx + 8], 0
    dec word [r8 + 2]
.released:
    inc word [r12 + EXT4_BG_FREE_BLOCKS_LO]
    inc dword [rbp + EXT4_SB_FREE_BLOCKS_LO]
    mov eax, [rel ext4_alloc_count]
    neg eax
    lea rdx, [rel ext4_release_blocks]
    mov [rdx + rax * 8], r15
    dec dword [rel ext4_alloc_count]
    ; An empty external leaf must not remain reachable. Record its physical
    ; block in the release plan and remove its last index from the staged root.
    ; Keep all original child addresses for the preflight alias checks.
    cmp word [r8 + 2], 0
    jne .checksum_metadata
    mov rcx, [rel ext4_alloc_leaf_block]
    test rcx, rcx
    jz .checksum_metadata
    btr dword [rdi], ecx
    jnc .bad
    mov [rdx + rax * 8 + 8], rcx
    dec dword [rel ext4_alloc_count]
    inc word [r12 + EXT4_BG_FREE_BLOCKS_LO]
    inc dword [rbp + EXT4_SB_FREE_BLOCKS_LO]
    mov byte [rel ext4_alloc_leaf_collapsed], 1
    ; Remove the rightmost index from its actual parent.
    cmp word [rel ext4_alloc_leaf + 6], 2
    je .release_external_index
    ; Preserve the header and other slots unless the last child disappears.
    movzx ecx, word [rel ext4_alloc_leaf + 2]
    dec ecx
    mov [rel ext4_alloc_leaf + 2], cx
    jz .empty_inline_root
    imul ecx, EXT4_EXTENT_SIZE
    lea r8, [rel ext4_alloc_leaf]
    lea r8, [r8 + EXT4_EXT_HEADER_SIZE + rcx]
    mov qword [r8], 0
    mov dword [r8 + 8], 0
    jmp .checksum_metadata
.release_external_index:
    movzx ecx, word [rel ext4_alloc_parent + 2]
    test ecx, ecx
    jz .bad
    dec ecx
    mov [rel ext4_alloc_parent + 2], cx
    jz .release_empty_parent
    imul ecx, EXT4_EXTENT_SIZE
    lea r8, [rel ext4_alloc_parent + EXT4_EXT_HEADER_SIZE]
    mov qword [r8 + rcx], 0
    mov dword [r8 + rcx + 8], 0
    ; Identify the current parent through the staged root, not the
    ; original last-parent reservation slot.
    movzx ecx, word [rel ext4_alloc_leaf + 2]
    dec ecx
    imul ecx, EXT4_EXTENT_SIZE
    lea r8, [rel ext4_alloc_leaf + EXT4_EXT_HEADER_SIZE]
    mov ecx, [r8 + rcx + 4]
    mov [rel ext4_alloc_parent_block], rcx
    jmp .checksum_metadata
.release_empty_parent:
    ; No child remains: release the parent only after the inline root is
    ; durable. The parent and all children remain in alias checks.
    movzx ecx, word [rel ext4_alloc_leaf + 2]
    test ecx, ecx
    jz .bad
    dec ecx
    imul ecx, EXT4_EXTENT_SIZE
    lea r8, [rel ext4_alloc_leaf + EXT4_EXT_HEADER_SIZE]
    add r8, rcx
    mov ecx, [r8 + 4]
    test rcx, rcx
    jz .bad
    btr dword [rdi], ecx
    jnc .bad
    mov [rdx + rax * 8 + 16], rcx
    dec dword [rel ext4_alloc_count]
    inc word [r12 + EXT4_BG_FREE_BLOCKS_LO]
    inc dword [rbp + EXT4_SB_FREE_BLOCKS_LO]
    mov qword [rel ext4_alloc_parent_block], 0
    ; Remove the root slot. A later release reloads the preceding parent
    ; from disk; if none remains, collapse to an empty inline root.
    mov qword [r8], 0
    mov dword [r8 + 8], 0
    dec word [rel ext4_alloc_leaf + 2]
    jnz .checksum_metadata
.empty_inline_root:
    push rdi
    lea rdi, [rel ext4_alloc_leaf]
    xor eax, eax
    mov ecx, (EXT4_EXT_HEADER_SIZE + EXT4_EXTENT_ROOT_MAX * EXT4_EXTENT_SIZE) / 4
    cld
    rep stosd
    pop rdi
    mov word [rel ext4_alloc_leaf], EXT4_EXT_MAGIC
    mov word [rel ext4_alloc_leaf + 4], EXT4_EXTENT_ROOT_MAX
.checksum_metadata:
    ; Recompute checksums over all staged allocation metadata.
    mov eax, [rel ext4_checksum_seed]
    mov ecx, r14d
    shr ecx, 3
    call ext4_crc32c
    mov [r12 + EXT4_BG_BLOCK_CSUM_LO], ax
    shr eax, 16
    mov [r12 + EXT4_BG_BLOCK_CSUM_HI], ax
    mov rdi, r12
    call ext4_group0_checksum
    mov [r12 + EXT4_BG_CHECKSUM], ax
    mov eax, -1
    mov rdi, rbp
    mov ecx, EXT4_SB_CHECKSUM
    call ext4_crc32c
    mov [rbp + EXT4_SB_CHECKSUM], eax
    mov rax, r15
    jmp .return
.reuse_metadata:
    ; These buffers were validated and updated by the earlier allocation.
    lea rbp, [rel ext4_alloc_super + 1024]
    lea r12, [rel ext4_alloc_gdt]
    mov r14d, [rbp + EXT4_SB_BLOCKS_PER_GROUP]
    lea rdi, [rel ext4_alloc_bitmap]
    jmp .count_free
.full:
    mov rax, -LINUX_ENOSPC
    jmp .return
.unsupported:
    mov rax, -LINUX_EOPNOTSUPP
    jmp .return
.bad:
    mov rax, -LINUX_EIO
.return:
    add rsp, 16
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    ret

; RDI=aligned metadata block buffer, RSI=validated physical block.
; FUA followed by full-block comparison against an independent DMA buffer.
ext4_alloc_write_verify:
    push r12
    push r13
    sub rsp, 8
    mov r12, rdi
    mov r13, rsi
    cmp rsi, [rel ext4_block_count]
    jae .bad
    shl rsi, 3
    mov edx, 7
    call nvme_io_write_lba_fua
    test eax, eax
    jnz .bad
    lea rdi, [rel ext4_data_block]
    mov rsi, r13
    call ext4_read_block
    test eax, eax
    jnz .bad
    lea rdi, [rel ext4_data_block]
    mov rsi, r12
    mov ecx, 4096
    cld
    repe cmpsb
    jne .bad
    xor eax, eax
    jmp .return
.bad:
    mov eax, 1
.return:
    add rsp, 8
    pop r13
    pop r12
    ret

; Publish a staged external leaf and verify every byte of its readback.
ext4_alloc_leaf_publish:
    sub rsp, 8
    ; If append created a new sibling, publish the saved full leaf first.
    cmp qword [rel ext4_alloc_previous_leaf_block], 0
    je .current_leaf
    mov eax, [rel ext4_alloc_leaf_seed]
    lea rdi, [rel ext4_alloc_previous_external]
    mov ecx, 4092
    call ext4_crc32c
    mov [rel ext4_alloc_previous_external + 4092], eax
    lea rdi, [rel ext4_alloc_previous_external]
    mov rsi, [rel ext4_alloc_previous_leaf_block]
    call ext4_alloc_write_verify
    test eax, eax
    jnz .return
.current_leaf:
    ; An emptied leaf is unlinked by the inode, not written back empty.
    cmp byte [rel ext4_alloc_leaf_collapsed], 0
    jne .parent
    cmp qword [rel ext4_alloc_leaf_block], 0
    je .parent
    mov eax, [rel ext4_alloc_leaf_seed]
    lea rdi, [rel ext4_alloc_external]
    mov ecx, 4092
    call ext4_crc32c
    mov [rel ext4_alloc_external + 4092], eax
    lea rdi, [rel ext4_alloc_external]
    mov rsi, [rel ext4_alloc_leaf_block]
    call ext4_alloc_write_verify
    test eax, eax
    jnz .return
.parent:
    ; Publish a shortened parent even when its last leaf was unlinked,
    ; or an expanded parent after both new/modified leaves are durable.
    cmp qword [rel ext4_alloc_parent_block], 0
    je .none
    mov eax, [rel ext4_alloc_leaf_seed]
    lea rdi, [rel ext4_alloc_parent]
    mov ecx, 4092
    call ext4_crc32c
    mov [rel ext4_alloc_parent + 4092], eax
    lea rdi, [rel ext4_alloc_parent]
    mov rsi, [rel ext4_alloc_parent_block]
    call ext4_alloc_write_verify
    jmp .return
.none:
    xor eax, eax
.return:
    add rsp, 8
    ret

; Allocate before publishing the inode; release after removing its reference.
; An interruption can leak a block; this is not a journal transaction.
ext4_alloc_publish:
    sub rsp, 8
    lea rdi, [rel ext4_alloc_bitmap]
    mov rsi, [rel ext4_alloc_bitmap_block]
    call ext4_alloc_write_verify
    test eax, eax
    jnz .return
    lea rdi, [rel ext4_alloc_gdt]
    mov esi, 1
    call ext4_alloc_write_verify
    test eax, eax
    jnz .return
    lea rdi, [rel ext4_alloc_super]
    xor esi, esi
    call ext4_alloc_write_verify
.return:
    add rsp, 8
    ret

; M427: preflight original regular files, sparse growth and appended blocks.
; Data before inode publication. State 1 is unsupported; 2 is eligible data
; or resize. EIO latches.
; Data plan records: physical block, snapshot source, u32 length, zero-tail flag.
; Inode plan records (indexed by row): inode-table block, old size, new size.
ext4_snapshot_sync:
    cmp byte [rel ext4_writeback_failed], 0
    jne .io_error
    cmp byte [rel kernel_user_snapshot_dirty], 0
    je .clean
    cmp byte [rel kernel_user_snapshot_dirty], 2
    jne .unsupported
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 8
    cmp dword [rel nvme_mapping_status], 1
    jne .bad
    mov rbx, [rel nvme_info_record + PCI_NVME_INFO.bar0_physical]
    test rbx, rbx
    jz .bad
    mov eax, [rel ext4_namespace + EXT4_NAMESPACE.count]
    test eax, eax
    jz .bad
    cmp eax, EXT4_CACHE_MAX_NODES
    ja .bad
    mov dword [rel ext4_alloc_count], 0
    mov dword [rel ext4_alloc_row], -1
    mov qword [rel ext4_alloc_leaf_block], 0
    mov qword [rel ext4_alloc_previous_leaf_block], 0
    mov qword [rel ext4_alloc_parent_block], 0
    mov byte [rel ext4_alloc_new_leaf], 0
    mov byte [rel ext4_alloc_leaf_collapsed], 0
    lea rdi, [rel ext4_alloc_index_blocks]
    xor eax, eax
    mov ecx, 1364
    cld
    rep stosq
    lea rdi, [rel ext4_resize_plan]
    xor eax, eax
    mov ecx, EXT4_CACHE_MAX_NODES * 2
    cld
    rep stosq
    xor r12d, r12d                      ; row index
    xor r13d, r13d                      ; plan count
.preflight_row:
    cmp r12d, [rel ext4_namespace + EXT4_NAMESPACE.count]
    jae .preflight_done
    lea rax, [rel ext4_snapshot_dirty_rows]
    cmp byte [rax + r12], 0
    je .next_row
    mov rbp, r12
    shl rbp, 6                         ; EXT4_NODE_size == 64
    lea rax, [rel ext4_namespace + EXT4_NAMESPACE.nodes]
    add rbp, rax
    cmp dword [rbp + EXT4_NODE.kind], 1
    je .preflight_kind_ready
    cmp dword [rbp + EXT4_NODE.kind], 2
    je .preflight_directory_kind
    cmp dword [rbp + EXT4_NODE.kind], 7
    jne .bad
    lea rax, [rel ext4_snapshot_dirty_rows]
    test byte [rax + r12], 0xe3         ; symlinks accept owner/time/ctime bits only
    jnz .unsupported_saved
    jmp .preflight_kind_ready
.preflight_directory_kind:
    lea rax, [rel ext4_snapshot_dirty_rows]
    test byte [rax + r12], 0xe1
    jnz .unsupported_saved             ; directories accept metadata bits only
.preflight_kind_ready:
    mov eax, [rbp + EXT4_NODE.size]
    cmp eax, EXT4_CACHE_BYTES
    ja .bad
    test eax, eax
    jz .load_original
    mov rdx, [rbp + EXT4_NODE.data]
    test rdx, rdx
    jnz .preflight_backed
    ; All admitted metadata-only rows may be unbacked. The kind-specific
    ; masks above still reject unsupported symlink/directory dirty bits.
    ; Any data-dirty unbacked row remains an invariant failure.
    lea rdx, [rel ext4_snapshot_dirty_rows]
    test byte [rdx + r12], 1
    jnz .bad
    jmp .load_original
.preflight_backed:
    cmp rdx, [rel ext4_namespace + EXT4_NAMESPACE.arena]
    jb .bad
    sub rdx, [rel ext4_namespace + EXT4_NAMESPACE.arena]
    add rdx, rax
    jc .bad
    mov eax, [rel ext4_namespace + EXT4_NAMESPACE.used]
    cmp rdx, rax
    ja .bad
.load_original:
    mov edi, [rbp + EXT4_NODE.inode]
    call ext4_load_inode
    test rax, rax
    jz .bad
    mov r14, rax
    movzx eax, word [r14 + EXT4_INODE_MODE]
    and eax, EXT4_S_IFMT
    mov edx, EXT4_S_IFREG
    cmp dword [rbp + EXT4_NODE.kind], 1
    je .preflight_disk_kind
    mov edx, 0o040000
    cmp dword [rbp + EXT4_NODE.kind], 2
    je .preflight_disk_kind
    mov edx, 0o120000
.preflight_disk_kind:
    cmp eax, edx
    jne .bad
    ; Directory setgid is handled by the metadata-only mode checks below.
    ; Existing regular-file set-ID bits may only be removed, without
    ; publishing data or size changes in the same inode transaction.
    cmp dword [rbp + EXT4_NODE.kind], 2
    je .preflight_setid_ready
    test word [r14 + EXT4_INODE_MODE], 0o6000
    jz .preflight_setid_ready
    cmp dword [rbp + EXT4_NODE.kind], 1
    jne .unsupported_saved
    lea rdx, [rel ext4_snapshot_dirty_rows]
    test byte [rdx + r12], 1
    jnz .unsupported_saved
    test byte [rdx + r12], 2
    jz .unsupported_saved
    test dword [rbp + EXT4_NODE.mode], 0o7000
    jnz .unsupported_saved
    mov eax, [r14 + EXT4_INODE_SIZE_LO]
    cmp eax, [rbp + EXT4_NODE.size]
    jne .unsupported_saved
.preflight_setid_ready:
    cmp dword [rbp + EXT4_NODE.kind], 7
    je .preflight_inline_link
    cmp dword [r14 + EXT4_INODE_FLAGS], EXT4_EXTENTS_FL
    jne .unsupported_saved
    cmp dword [r14 + EXT4_INODE_SIZE_HI], 0
    jne .bad
    mov eax, [r14 + EXT4_INODE_SIZE_LO]
    cmp eax, EXT4_CACHE_BYTES
    ja .bad
    lea rdx, [rel ext4_snapshot_dirty_rows]
    test byte [rdx + r12], 14
    jz .size_compare
    ; Sticky/setgid directories and removal of regular-file set-ID bits.
    cmp dword [rbp + EXT4_NODE.kind], 2
    je .metadata_directory_mode
    test word [r14 + EXT4_INODE_MODE], 0o1000
    jnz .unsupported_saved
    test dword [rbp + EXT4_NODE.mode], 0o7000
    jnz .unsupported_saved
    jmp .metadata_mode_checked
.metadata_directory_mode:
    test word [r14 + EXT4_INODE_MODE], 0o4000
    jnz .unsupported_saved
    test dword [rbp + EXT4_NODE.mode], 0o4000
    jnz .unsupported_saved
.metadata_mode_checked:
    ; M463: directory timestamps share metadata-only publication.
    test byte [rdx + r12], 8
    jz .metadata_size_checked
    test byte [rdx + r12], 1
    jnz .unsupported_saved
    cmp dword [rbp + EXT4_NODE.kind], 2
    je .timestamp_size_checked        ; directory mode already checked
    test word [r14 + EXT4_INODE_MODE], 0o7000
    jnz .unsupported_saved
.timestamp_size_checked:
    cmp eax, [rbp + EXT4_NODE.size]
    jne .unsupported_saved
.metadata_size_checked:
    cmp eax, [rbp + EXT4_NODE.size]
    je .resize_checksum
    cmp dword [rbp + EXT4_NODE.kind], 2
    je .bad                            ; directory size must be unchanged
.size_compare:
    cmp eax, [rbp + EXT4_NODE.size]
    jne .size_changed
    ; Automatic data timestamps require an inode transaction even in place.
    test byte [rdx + r12], 32
    jnz .resize_checksum
    jmp .size_ready
.size_changed:
    ; An empty original inode must have a validated empty inline leaf;
    ; never turn preallocated blocks beyond EOF into initialized data.
    test eax, eax
    jnz .resize_checksum
    cmp dword [rel ext4_block_size], 4096
    jne .unsupported_saved
    cmp word [r14 + EXT4_INODE_BLOCK + 6], 0
    jne .unsupported_saved
    cmp word [r14 + EXT4_INODE_BLOCK + 2], 0
    jne .unsupported_saved
    cmp word [r14 + EXT4_INODE_BLOCK + 4], EXT4_EXTENT_ROOT_MAX
    jne .unsupported_saved
    mov rdi, r14
    xor esi, esi
    call ext4_inode_map_block
    test rax, rax
    jnz .bad
    jmp .resize_checksum
.preflight_inline_link:
    ; Ordinary fast or single-block extent-backed symlink, target intact.
    cmp dword [r14 + EXT4_INODE_FLAGS], EXT4_EXTENTS_FL
    je .preflight_block_link
    cmp dword [r14 + EXT4_INODE_FLAGS], 0
    jne .unsupported_saved
    cmp dword [r14 + EXT4_INODE_BLOCKS_LO], 0
    jne .unsupported_saved
    cmp word [r14 + EXT4_INODE_BLOCKS_HI], 0
    jne .unsupported_saved
    cmp dword [r14 + EXT4_INODE_SIZE_HI], 0
    jne .bad
    mov eax, [r14 + EXT4_INODE_SIZE_LO]
    test eax, eax
    jz .bad
    cmp eax, 60
    ja .unsupported_saved
    cmp eax, [rbp + EXT4_NODE.size]
    jne .bad
    test dword [rbp + EXT4_NODE.mode], 0o7000
    jnz .unsupported_saved
    test word [r14 + EXT4_INODE_MODE], 0o7000
    jnz .unsupported_saved
    lea rsi, [r14 + EXT4_INODE_BLOCK]
    mov rdi, rbp
    call ext4_symlink_metadata_target_valid
    test eax, eax
    jz .bad
    jmp .resize_checksum
.preflight_block_link:
    ; One initialized extent covering exactly logical block zero.
    cmp word [r14 + EXT4_INODE_BLOCK + 6], 0
    jne .unsupported_saved
    cmp word [r14 + EXT4_INODE_BLOCK + 2], 1
    jne .unsupported_saved
    cmp dword [r14 + EXT4_INODE_BLOCK + 12], 0
    jne .unsupported_saved
    cmp word [r14 + EXT4_INODE_BLOCK + 16], 1
    jne .unsupported_saved
    cmp word [r14 + EXT4_INODE_BLOCKS_HI], 0
    jne .unsupported_saved
    mov eax, [rel ext4_block_size]
    shr eax, 9
    cmp [r14 + EXT4_INODE_BLOCKS_LO], eax
    jne .unsupported_saved
    cmp dword [r14 + EXT4_INODE_SIZE_HI], 0
    jne .bad
    mov eax, [r14 + EXT4_INODE_SIZE_LO]
    cmp eax, 60
    jbe .unsupported_saved
    cmp eax, [rel ext4_block_size]
    ja .unsupported_saved
    cmp eax, [rbp + EXT4_NODE.size]
    jne .bad
    test word [r14 + EXT4_INODE_MODE], 0o7000
    jnz .unsupported_saved
    test dword [rbp + EXT4_NODE.mode], 0o7000
    jnz .unsupported_saved
    mov rdi, r14
    xor esi, esi
    call ext4_inode_map_block
    test rax, rax
    jle .bad
    mov rsi, rax
    lea rdi, [rel ext4_data_block]
    call ext4_read_block
    test eax, eax
    jnz .bad
    lea rsi, [rel ext4_data_block]
    mov rdi, rbp
    call ext4_symlink_metadata_target_valid
    test eax, eax
    jz .bad
.resize_checksum:
    ; Restrict inode writes to the verified 256-byte CRC32C layout.
    test dword [rel ext4_feature_ro_compat], EXT4_FEATURE_RO_COMPAT_METADATA_CSUM
    jz .unsupported_saved
    cmp byte [rel ext4_checksum_type], EXT4_CSUM_TYPE_CRC32C
    jne .unsupported_saved
    cmp dword [rel ext4_inode_size], 256
    jne .unsupported_saved
    movzx eax, word [r14 + EXT4_INODE_EXTRA_ISIZE]
    cmp eax, 4
    jb .unsupported_saved
    cmp eax, 128
    ja .unsupported_saved
    test eax, 3
    jnz .unsupported_saved
    lea rdx, [rel ext4_snapshot_dirty_rows]
    test byte [rdx + r12], 8
    jnz .timestamp_all_preflight
    test byte [rdx + r12], 32
    jz .timestamp_ctime_preflight
    ; Automatic data changes need mtime_extra and ctime_extra.
    cmp eax, 12
    jb .unsupported_saved
    imul ecx, r12d, EXT4_NODE_TIMES_SIZE
    lea r8, [rel ext4_namespace + EXT4_NAMESPACE.times]
    lea r8, [r8 + rcx + 16]
    mov ecx, 2
    jmp .timestamp_preflight
.timestamp_ctime_preflight:
    test byte [rdx + r12], 16
    jz .timestamp_preflight_done
    ; Automatic ctime needs only its own extension.
    cmp eax, 8
    jb .unsupported_saved
    imul ecx, r12d, EXT4_NODE_TIMES_SIZE
    lea r8, [rel ext4_namespace + EXT4_NAMESPACE.times]
    lea r8, [r8 + rcx + 32]
    mov ecx, 1
    jmp .timestamp_preflight
.timestamp_all_preflight:
    ; All three extra words must fit the declared extra-isize.
    cmp eax, 16
    jb .unsupported_saved
    imul ecx, r12d, EXT4_NODE_TIMES_SIZE
    lea r8, [rel ext4_namespace + EXT4_NAMESPACE.times]
    add r8, rcx
    mov ecx, 3
.timestamp_preflight:
    mov r9, [r8]
    cmp r9, -2147483648
    jl .unsupported_saved
    mov r10, 15032385535
    cmp r9, r10
    jg .unsupported_saved
    cmp qword [r8 + 8], 999999999
    ja .unsupported_saved
    add r8, 16
    dec ecx
    jnz .timestamp_preflight
.timestamp_preflight_done:
    test byte [rdx + r12], 62
    jz .verify_inode_checksum
    ; Metadata changes exclude ACL, capability and other xattrs.
    ; i_file_acl_lo (104), i_file_acl_high (118), then inline xattr header.
    cmp dword [r14 + 104], 0
    jne .unsupported_saved
    cmp word [r14 + 118], 0
    jne .unsupported_saved
    cmp eax, 128
    je .verify_inode_checksum
    cmp dword [r14 + rax + 128], 0
    jne .unsupported_saved
.verify_inode_checksum:
    mov rdi, r14
    mov esi, [rbp + EXT4_NODE.inode]
    call ext4_inode_checksum
    cmp ax, [r14 + EXT4_INODE_CHECKSUM_LO]
    jne .bad
    shr eax, 16
    cmp ax, [r14 + EXT4_INODE_CHECKSUM_HI]
    jne .bad
    lea rdx, [rel ext4_resize_plan]
    mov rax, r12
    shl rax, 4
    add rdx, rax
    mov rax, [rel ext4_inode_disk_block]
    mov [rdx], rax
    mov eax, [r14 + EXT4_INODE_SIZE_LO]
    mov [rdx + 8], eax
    mov eax, [rbp + EXT4_NODE.size]
    mov [rdx + 12], eax
    mov eax, [rdx + 8]
    cmp eax, [rdx + 12]
    jbe .size_ready
    ; Stage removed initialized logical blocks from EOF backwards.
    mov ecx, [rel ext4_block_size]
    lea eax, [rax + rcx - 1]
    mov esi, [rdx + 12]
    lea esi, [rsi + rcx - 1]
    neg ecx
    and eax, ecx
    and esi, ecx
    cmp eax, esi
    je .size_ready
    cmp dword [rel ext4_block_size], 4096
    jne .unsupported_saved
    mov r15d, eax
    shr r15d, 12
    ; Require a validated leaf with no allocation past old EOF.
    lea rdi, [r14 + EXT4_INODE_BLOCK]
    cmp word [rdi + 6], 0
    jne .indexed_shrink
    cmp word [rdi + 4], EXT4_EXTENT_ROOT_MAX
    jne .unsupported_saved
    movzx ecx, word [rdi + 2]
    cmp ecx, EXT4_EXTENT_ROOT_MAX
    ja .bad
    jmp .shrink_leaf_ready
.indexed_shrink:
    ; Read into scratch, never overwrite a staged transaction for another row.
    mov rdi, r14
    mov esi, [rbp + EXT4_NODE.inode]
    lea rdx, [rel ext4_data_block]
    call ext4_index_leaf_read
    cmp rax, -LINUX_EOPNOTSUPP
    je .unsupported_saved
    test rax, rax
    jle .bad
    lea rdi, [rel ext4_data_block]
    ; Fully removed leaves can be discarded while descending the staged root.
    movzx ecx, word [rdi + 2]
.shrink_leaf_ready:
    test ecx, ecx
    jz .release_next
    dec ecx
    imul ecx, EXT4_EXTENT_SIZE
    lea rdi, [rdi + EXT4_EXT_HEADER_SIZE + rcx]
    mov eax, [rdi]
    movzx ecx, word [rdi + 4]
    add rax, rcx
    cmp rax, r15
    ja .unsupported_saved
.release_next:
    dec r15d
    ; Validate the original mapping; the private leaf shrinks separately.
    mov rdi, r14
    mov esi, r15d
    call ext4_inode_map_block
    test rax, rax
    js .bad
    jz .release_advance
    cmp dword [rel ext4_alloc_count], 0
    je .release_stage
    cmp r12d, [rel ext4_alloc_row]
    jne .unsupported_saved
.release_stage:
    mov rdi, r14
    mov esi, r15d
    mov edx, 1
    mov ecx, [rbp + EXT4_NODE.inode]
    call ext4_alloc_prepare
    cmp rax, -LINUX_EOPNOTSUPP
    je .unsupported_saved
    test rax, rax
    jle .bad
    mov [rel ext4_alloc_row], r12d
.release_advance:
    mov eax, [rbp + EXT4_NODE.size]
    add eax, 4095
    shr eax, 12
    cmp r15d, eax
    ja .release_next
.size_ready:
    lea rdx, [rel ext4_snapshot_dirty_rows]
    test byte [rdx + r12], 1
    jz .next_row                       ; permission-only sync writes no data
    xor r15d, r15d                     ; byte offset within the file
.preflight_block:
    cmp r15d, [rbp + EXT4_NODE.size]
    jae .next_row
    mov rdi, r14
    mov esi, r15d
    bsf ecx, [rel ext4_block_size]
    shr esi, cl
    call ext4_inode_map_block
    mov r10d, 0                         ; existing block, preserve mapper flags
    test rax, rax
    js .bad
    jnz .mapped_block
    ; An unmapped logical block is already durable as zeros. Never allocate
    ; or publish a size that would expose nonzero bytes in an unbacked hole.
    mov rdi, [rbp + EXT4_NODE.data]
    add rdi, r15
    mov ecx, [rbp + EXT4_NODE.size]
    sub ecx, r15d
    mov edx, [rel ext4_block_size]
    cmp ecx, edx
    cmova ecx, edx
    xor eax, eax
    cld
    repe scasb
    jne .allocate_hole
    add r15d, edx
    jmp .preflight_block
.allocate_hole:
    ; Only appended logical blocks of one growing inode qualify per sync.
    cmp dword [rel ext4_alloc_count], 0
    je .allocation_row_ready
    cmp r12d, [rel ext4_alloc_row]
    jne .unsupported_saved
.allocation_row_ready:
    lea rdx, [rel ext4_resize_plan]
    mov rax, r12
    shl rax, 4
    add rdx, rax
    cmp qword [rdx], 0
    je .unsupported_saved
    ; The bound is ceil(old_size/block_size)*block_size.
    mov eax, [rdx + 8]
    mov ecx, [rel ext4_block_size]
    lea eax, [rax + rcx - 1]
    neg ecx
    and eax, ecx
    cmp r15d, eax
    jb .unsupported_saved
    mov rdi, r14
    mov esi, r15d
    shr esi, 12
    xor edx, edx
    mov ecx, [rbp + EXT4_NODE.inode]
    call ext4_alloc_prepare
    cmp rax, -LINUX_ENOSPC
    je .return
    cmp rax, -LINUX_EOPNOTSUPP
    je .unsupported_saved
    test rax, rax
    jle .bad
    mov [rel ext4_alloc_row], r12d
    mov r10d, 1                         ; new block: clear its unused tail
.mapped_block:
    cmp r13d, EXT4_CACHE_BYTES / 1024
    jae .bad
    ; Reject physical aliases within the entire dirty writeback plan.
    lea rdx, [rel ext4_writeback_plan]
    xor ecx, ecx
.unique_block:
    cmp ecx, r13d
    jae .record_block
    cmp [rdx], rax
    je .bad
    add rdx, 24
    inc ecx
    jmp .unique_block
.record_block:
    mov [rdx], rax
    mov rax, [rbp + EXT4_NODE.data]
    add rax, r15
    mov [rdx + 8], rax
    mov eax, [rbp + EXT4_NODE.size]
    sub eax, r15d
    mov ecx, [rel ext4_block_size]
    cmp eax, ecx
    cmova eax, ecx
    mov [rdx + 16], rax
    test r10d, r10d
    jz .existing_block
    ; Do not expose stale bytes in the unused tail of a newly allocated block.
    cmp eax, ecx
    je .record_done
    mov dword [rdx + 20], 1
    jmp .record_done
.existing_block:
    ; Shrinking clears the now-unused final-block tail before i_size changes.
    cmp eax, ecx
    je .record_done
    lea r8, [rel ext4_resize_plan]
    mov rax, r12
    shl rax, 4
    add r8, rax
    mov eax, [r8 + 8]
    cmp eax, [r8 + 12]
    jbe .record_done
    mov dword [rdx + 20], 1
.record_done:
    inc r13d
    add r15d, ecx
    jmp .preflight_block
.next_row:
    inc r12d
    jmp .preflight_row
.preflight_done:
    test r13d, r13d
    jz .check_resize_blocks            ; still validate inode destinations
    ; Check allocation metadata against all data destinations.
    cmp dword [rel ext4_alloc_count], 0
    je .check_resize_blocks
    lea rdi, [rel ext4_writeback_plan]
    mov ecx, r13d
    mov rax, [rel ext4_alloc_bitmap_block]
.check_alloc_alias:
    cmp qword [rdi], 1
    jbe .bad
    cmp [rdi], rax
    je .bad
    lea r8, [rel ext4_alloc_index_blocks]
    mov r9d, 1364
.check_child_data:
    mov rdx, [r8]
    cmp [rdi], rdx
    je .bad
    add r8, 8
    dec r9d
    jnz .check_child_data
    mov edx, [rel ext4_alloc_count]
    test edx, edx
    jns .next_alloc_alias
    neg edx
    lea r8, [rel ext4_release_blocks]
.check_released_data:
    mov r9, [r8]
    cmp [rdi], r9
    je .bad
    add r8, 8
    dec edx
    jnz .check_released_data
.next_alloc_alias:
    add rdi, 24
    dec ecx
    jnz .check_alloc_alias
.check_resize_blocks:
    ; A data block must not alias any inode-table block in the resize plan.
    lea rdx, [rel ext4_resize_plan]
    mov r15d, EXT4_CACHE_MAX_NODES
.check_inode_block:
    mov rax, [rdx]
    test rax, rax
    jz .next_inode_block
    cmp dword [rel ext4_alloc_count], 0
    je .check_inode_data
    cmp rax, 1
    jbe .bad
    cmp rax, [rel ext4_alloc_bitmap_block]
    je .bad
    lea r8, [rel ext4_alloc_index_blocks]
    mov ecx, 1364
.check_child_inode:
    cmp rax, [r8]
    je .bad
    add r8, 8
    dec ecx
    jnz .check_child_inode
    mov ecx, [rel ext4_alloc_count]
    test ecx, ecx
    jns .check_inode_data
    neg ecx
    lea r8, [rel ext4_release_blocks]
.check_released_inode:
    cmp rax, [r8]
    je .bad
    add r8, 8
    dec ecx
    jnz .check_released_inode
.check_inode_data:
    test r13d, r13d
    jz .next_inode_block
    lea rdi, [rel ext4_writeback_plan]
    mov ecx, r13d
.check_inode_alias:
    cmp [rdi], rax
    je .bad
    add rdi, 24
    dec ecx
    jnz .check_inode_alias
.next_inode_block:
    add rdx, 16
    dec r15d
    jnz .check_inode_block
    test r13d, r13d
    jz .metadata_start
    lea r12, [rel ext4_writeback_plan]
.write_block:
    mov r14, [r12]
    mov r15, [r12 + 8]
    mov ebp, [r12 + 16]
    ; Read-modify-write the block so bytes beyond logical EOF are preserved.
    mov rsi, r14
    lea rdi, [rel ext4_data_block]
    call ext4_read_block
    test eax, eax
    jnz .bad
    lea rdi, [rel ext4_data_block]
    mov rsi, r15
    mov ecx, ebp
    cld
    rep movsb
    cmp dword [r12 + 20], 0
    je .write_data
    mov ecx, [rel ext4_block_size]
    sub ecx, ebp
    xor eax, eax
    rep stosb
.write_data:
    mov rsi, r14
    cmp rsi, [rel ext4_block_count]
    jae .bad
    mov ecx, [rel ext4_lba_shift]
    mov rax, -1
    shr rax, cl
    cmp rsi, rax
    ja .bad
    shl rsi, cl
    mov edx, [rel ext4_lbas_per_block]
    dec edx
    lea rdi, [rel ext4_data_block]
    call nvme_io_write_lba_fua
    test eax, eax
    jnz .bad
    lea rdi, [rel ext4_data_block]
    xor eax, eax
    mov ecx, 4096 / 8
    rep stosq
    lea rdi, [rel ext4_data_block]
    mov rsi, r14
    call ext4_read_block
    test eax, eax
    jnz .bad
    lea rdi, [rel ext4_data_block]
    mov rsi, r15
    mov ecx, ebp
    repe cmpsb
    jne .bad
    cmp dword [r12 + 20], 0
    je .next_data_block
    mov ecx, [rel ext4_block_size]
    sub ecx, ebp
    xor eax, eax
    repe scasb
    jne .bad
.next_data_block:
    add r12, 24
    dec r13d
    jnz .write_block
    ; Publish each changed inode only after every data block has read back.
    ; Reload the table block for each inode: multiple inodes may share it.
.metadata_start:
    cmp dword [rel ext4_alloc_count], 0
    jle .no_allocation
    call ext4_alloc_publish
    test eax, eax
    jnz .bad
    ; Allocate before exposing new external leaf references, then inode.
    call ext4_alloc_leaf_publish
    test eax, eax
    jnz .bad
.no_allocation:
    xor r12d, r12d
.metadata_row:
    cmp r12d, [rel ext4_namespace + EXT4_NAMESPACE.count]
    jae .sync_success
    lea r13, [rel ext4_resize_plan]
    mov rax, r12
    shl rax, 4
    add r13, rax
    cmp qword [r13], 0
    je .next_metadata
    mov rbp, r12
    shl rbp, 6
    lea rax, [rel ext4_namespace + EXT4_NAMESPACE.nodes]
    add rbp, rax
    mov edi, [rbp + EXT4_NODE.inode]
    call ext4_load_inode
    test rax, rax
    jz .bad
    mov r14, rax
    mov rax, [rel ext4_inode_disk_block]
    cmp rax, [r13]
    jne .bad
    mov eax, [r13 + 8]
    cmp [r14 + EXT4_INODE_SIZE_LO], eax
    jne .bad
    mov rdi, r14
    mov esi, [rbp + EXT4_NODE.inode]
    call ext4_inode_checksum
    cmp ax, [r14 + EXT4_INODE_CHECKSUM_LO]
    jne .bad
    shr eax, 16
    cmp ax, [r14 + EXT4_INODE_CHECKSUM_HI]
    jne .bad
    mov eax, [r13 + 12]
    mov [r14 + EXT4_INODE_SIZE_LO], eax
    lea rdx, [rel ext4_snapshot_dirty_rows]
    test byte [rdx + r12], 2
    jz .inode_mode_ready
    mov ax, [rbp + EXT4_NODE.mode]
    mov [r14 + EXT4_INODE_MODE], ax
.inode_mode_ready:
    test byte [rdx + r12], 4
    jz .inode_owner_ready
    mov eax, [rbp + EXT4_NODE.uid]
    mov [r14 + EXT4_INODE_UID_LO], ax
    shr eax, 16
    mov [r14 + EXT4_INODE_UID_HI], ax
    mov eax, [rbp + EXT4_NODE.gid]
    mov [r14 + EXT4_INODE_GID_LO], ax
    shr eax, 16
    mov [r14 + EXT4_INODE_GID_HI], ax
.inode_owner_ready:
    test byte [rdx + r12], 56
    jz .inode_times_ready
    imul ecx, r12d, EXT4_NODE_TIMES_SIZE
    lea r8, [rel ext4_namespace + EXT4_NAMESPACE.times]
    add r8, rcx
    test byte [rdx + r12], 8
    jnz .inode_atime
    test byte [rdx + r12], 32
    jnz .inode_mtime
    jmp .inode_ctime_only
.inode_atime:
    mov rax, [r8 + 0]
    mov [r14 + EXT4_INODE_ATIME], eax
    movsxd rcx, eax
    sub rax, rcx
    shr rax, 32
    mov ecx, [r8 + 8]
    shl ecx, 2
    or eax, ecx
    mov [r14 + EXT4_INODE_ATIME_EXTRA], eax
.inode_mtime:
    mov rax, [r8 + 16]
    mov [r14 + EXT4_INODE_MTIME], eax
    movsxd rcx, eax
    sub rax, rcx
    shr rax, 32
    mov ecx, [r8 + 24]
    shl ecx, 2
    or eax, ecx
    mov [r14 + EXT4_INODE_MTIME_EXTRA], eax
.inode_ctime_only:
    mov rax, [r8 + 32]
    mov [r14 + EXT4_INODE_CTIME], eax
    movsxd rcx, eax
    sub rax, rcx
    shr rax, 32
    mov ecx, [r8 + 40]
    shl ecx, 2
    or eax, ecx
    mov [r14 + EXT4_INODE_CTIME_EXTRA], eax
.inode_times_ready:
    cmp r12d, [rel ext4_alloc_row]
    jne .inode_checksum
    ; The staged root records every removed index even when the final
    ; surviving leaf was subsequently loaded and shortened.
    lea rdi, [r14 + EXT4_INODE_BLOCK]
    lea rsi, [rel ext4_alloc_leaf]
    mov ecx, (EXT4_EXT_HEADER_SIZE + EXT4_EXTENT_ROOT_MAX * EXT4_EXTENT_SIZE) / 4
    cld
    rep movsd
.update_sectors:
    mov eax, [rel ext4_alloc_count]
    shl eax, 3
    add [r14 + EXT4_INODE_BLOCKS_LO], eax
.inode_checksum:
    mov rdi, r14
    mov esi, [rbp + EXT4_NODE.inode]
    call ext4_inode_checksum
    mov [r14 + EXT4_INODE_CHECKSUM_LO], ax
    shr eax, 16
    mov [r14 + EXT4_INODE_CHECKSUM_HI], ax
    lea rdi, [rel ext4_inode_block]
    mov rsi, [r13]
    ; Checked block-to-LBA conversion was already performed on load.
    mov ecx, [rel ext4_lba_shift]
    shl rsi, cl
    mov edx, [rel ext4_lbas_per_block]
    dec edx
    call nvme_io_write_lba_fua
    test eax, eax
    jnz .bad
    lea rdi, [rel ext4_data_block]
    mov rsi, [r13]
    call ext4_read_block
    test eax, eax
    jnz .bad
    lea rdi, [rel ext4_data_block]
    lea rsi, [rel ext4_inode_block]
    mov ecx, [rel ext4_block_size]
    cld
    repe cmpsb
    jne .bad
    cmp r12d, [rel ext4_alloc_row]
    jne .next_metadata
    mov eax, [rel ext4_alloc_count]
    shl eax, 3
    cdqe
    add [rbp + EXT4_NODE.blocks], rax
.next_metadata:
    inc r12d
    jmp .metadata_row
.sync_success:
    ; All changed inode blocks and external references must be durable
    ; before releasing the physical bits.
    cmp dword [rel ext4_alloc_count], 0
    jge .clear_dirty
    call ext4_alloc_leaf_publish
    test eax, eax
    jnz .bad
    call ext4_alloc_publish
    test eax, eax
    jnz .bad
.clear_dirty:
    lea rdi, [rel ext4_snapshot_dirty_rows]
    xor eax, eax
    mov ecx, EXT4_CACHE_MAX_NODES
    rep stosb
    mov byte [rel kernel_user_snapshot_dirty], 0
    jmp .return
.unsupported_saved:
    mov byte [rel kernel_user_snapshot_dirty], 1
    mov rax, -LINUX_EOPNOTSUPP
    jmp .return
.bad:
    mov byte [rel ext4_writeback_failed], 1
    mov rax, -LINUX_EIO
.return:
    add rsp, 8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.io_error:
    mov rax, -LINUX_EIO
    ret
.unsupported:
    mov rax, -LINUX_EOPNOTSUPP
    ret
.clean:
    xor eax, eax
    ret

; ext4_load_inode(EDI=inode number) -> pointer to the requested inode or zero.
; Preserve the existing writeback location outputs.
ext4_load_inode:
    sub rsp, 8
    lea rsi, [rel ext4_inode_reader]
    lea rdx, [rel ext4_cached_read_block]
    lea rcx, [rel ext4_gdt_block]
    lea r8, [rel ext4_inode_block]
    call ext4_read_inode_record
    mov rdx, [rel ext4_inode_reader + EXT4_INODE_READER.disk_block]
    mov [rel ext4_inode_disk_block], rdx
    mov edx, [rel ext4_inode_reader + EXT4_INODE_READER.inode_offset]
    mov [rel ext4_inode_offset], edx
    add rsp, 8
    ret

; ext4_inode_map_block(RDI=inode, RSI=logical block, RBX=NVMe BAR0).
; The BSP owns the NVMe queue and the mapper scratch page during boot.
ext4_inode_map_block:
    mov rdx, [rel ext4_block_count]
    mov ecx, [rel ext4_block_size]
    lea r8, [rel ext4_cached_read_block]
    jmp ext4_map_extent_block

; ext4_inode_first_block(RAX=inode) -> RAX=physical block of logical block 0.
; This bootstrap helper requires a mapped block, so holes and mapper errors
; both fail closed as zero. General callers use ext4_inode_map_block
; directly and distinguish zero (hole) from -1 (corrupt/unsupported).
ext4_inode_first_block:
    test rax, rax
    jz .first_fail
    mov rdi, rax
    xor esi, esi
    sub rsp, 8                                  ; align the nested call
    call ext4_inode_map_block
    add rsp, 8
    test rax, rax
    jle .first_fail
    ret
.first_fail:
    xor eax, eax
    ret

; The paging lock covers claims and alias proofs only. The BSP is still
; alone during all NVMe reads. Retain the claim for the lifetime of the
; snapshot, independently of the user image's access registry.
ext4_namespace_mount:
    push rbx
    push r12
    push r13
    pushfq
    pop r13
    cli
    mov ebx, 7
    cmp dword [rel ext4_file_inode_num], 0
    je .return
    lea r12, [rel ext4_namespace]
    call paging_global_lock_try_acquire
    test eax, eax
    jz .return
    lea rdi, [rel page_allocator_info_record]
    mov esi, EXT4_CACHE_PAGE_COUNT
    mov edx, 1
    mov ecx, PAGE_OWNER_DRIVER
    lea r8, [rel ext4_namespace_physical]
    call page_allocator_allocate
    test eax, eax
    jz .unlock
    lea rdi, [rel page_allocator_info_record]
    mov rsi, [rel ext4_namespace_physical]
    test rsi, rsi
    jz .rollback
    mov rdx, rsi
    add rdx, EXT4_CACHE_BYTES
    jc .rollback
    mov ecx, PAGE_OWNER_DRIVER
    call page_access_owner_contains
    test eax, eax
    jnz .rollback
    mov rdi, [rel ext4_namespace_physical]
    mov esi, EXT4_CACHE_PAGE_COUNT
    lea rdx, [rel kernel_elf64_direct_alias_context]
    call page_allocator_mapping_resolve_direct_alias
    test rax, rax
    jz .rollback
    mov [r12 + EXT4_NAMESPACE.arena], rax
    call paging_global_lock_release
    mov dword [r12 + EXT4_NAMESPACE.capacity], EXT4_CACHE_BYTES
    mov eax, [rel ext4_block_size]
    mov [r12 + EXT4_NAMESPACE.block_size], eax
    mov eax, [rel ext4_inode_count]
    mov [r12 + EXT4_NAMESPACE.inode_count], eax
    movzx eax, byte [rel ext4_dirent_has_filetype]
    mov [r12 + EXT4_NAMESPACE.has_filetype], eax
    mov eax, [rel ext4_feature_ro_compat]
    mov [r12 + EXT4_NAMESPACE.ro_compat], eax
    mov eax, [rel ext4_inode_size]
    mov [r12 + EXT4_NAMESPACE.inode_size], eax
    lea rax, [rel ext4_namespace_read_inode]
    mov [r12 + EXT4_NAMESPACE.read_inode], rax
    lea rax, [rel ext4_namespace_copy_block]
    mov [r12 + EXT4_NAMESPACE.copy_block], rax
    mov rdi, r12
    mov byte [rel ext4_namespace_sparse], 0
    call ext4_namespace_build_demand_metadata
    test eax, eax
    jnz .mount_result
    ; Child metadata is resolved from its containing directory on demand.
    mov byte [rel ext4_namespace_sparse], 1
.mount_result:
    mov ebx, eax
    test eax, eax
    jnz .discard
    ; A successful boot must have deferred all original data reservations.
    mov ebx, 5
    cmp dword [r12 + EXT4_NAMESPACE.used], 0
    jne .discard
    mov ecx, [r12 + EXT4_NAMESPACE.count]
    test ecx, ecx
    jz .discard
    lea rax, [r12 + EXT4_NAMESPACE.nodes]
    cmp dword [rax + EXT4_NODE.kind], 2
    jne .discard
.verify_deferred:
    cmp qword [rax + EXT4_NODE.data], 0
    jne .discard
    add rax, EXT4_NODE_size
    dec ecx
    jnz .verify_deferred
    ; No abandoned ranges exist immediately after a successful mount.
    lea rdi, [rel ext4_snapshot_free_blocks]
    xor eax, eax
    mov ecx, EXT4_CACHE_BYTES / 1024
    cld
    rep stosb
    ; The existing user probe must read exactly the post-write file, even
    ; after the DMA scratch page has been reused for unrelated files.
    mov ebx, 8
    mov rdi, r12
    mov esi, [rel ext4_file_inode_num]
    call ext4_namespace_find
    test rax, rax
    jnz .hello_row
    mov rdi, r12
    lea rsi, [r12 + EXT4_NAMESPACE.nodes]
    mov edx, [rel ext4_file_inode_num]
    call ext4_discover_regular_row
    test rax, rax
    jz .discard
.hello_row:
    cmp dword [rax + EXT4_NODE.kind], 1
    jne .discard
    cmp dword [rax + EXT4_NODE.size], ext4_new_text_len
    jne .discard
    sub rsp, 16
    mov [rsp], rax
    mov rdi, rax
    call ext4_materialize_row
    mov rdx, [rsp]
    add rsp, 16
    test rax, rax
    jnz .discard
    mov rax, rdx
    mov rsi, [rax + EXT4_NODE.data]
    lea rdi, [rel ext4_new_text]
    mov ecx, ext4_new_text_len
    cld
    repe cmpsb
    jne .discard
    mov [rel ext4_hello_cached], rax
    xor ebx, ebx
    jmp .return
.discard:
    mov dword [r12 + EXT4_NAMESPACE.count], 0
    call paging_global_lock_try_acquire
    test eax, eax
    jz .release_failed
.rollback:
    mov qword [r12 + EXT4_NAMESPACE.arena], 0
    lea rdi, [rel page_allocator_info_record]
    mov rsi, [rel ext4_namespace_physical]
    mov edx, EXT4_CACHE_PAGE_COUNT
    mov ecx, PAGE_OWNER_DRIVER
    call page_allocator_release
    test eax, eax
    jz .unlock_failed
    mov qword [rel ext4_namespace_physical], 0
.unlock:
    call paging_global_lock_release
    jmp .return
.unlock_failed:
    call paging_global_lock_release
.release_failed:
    mov ebx, 9
.return:
    push r13
    popfq
    mov eax, ebx
    pop r13
    pop r12
    pop rbx
    ret

ext4_namespace_read_inode:
    push rbx
    mov rbx, [rel nvme_info_record + PCI_NVME_INFO.bar0_physical]
    call ext4_load_inode
    pop rbx
    ret

; RDI=stable regular-file or directory row. Kernel root active. Allocate and fill only
; if no RAM backing exists. Failed fills release their reservation without
; publishing a pointer; the free map can reuse that range.
ext4_materialize_row:
    cmp qword [rdi + EXT4_NODE.data], 0
    jne .ready
    cmp dword [rdi + EXT4_NODE.kind], 1
    je .allocate
    cmp dword [rdi + EXT4_NODE.kind], 2
    jne .invalid
.allocate:
    push rbx
    push r12
    push r13
    push r14
    push r15
    mov r12, rdi
    lea r15, [rel ext4_namespace]
    mov r13d, [r12 + EXT4_NODE.size]
    cmp r13d, EXT4_CACHE_BYTES
    ja .full
    mov ecx, [r15 + EXT4_NAMESPACE.block_size]
    lea r13d, [r13 + rcx - 1]
    neg ecx
    and r13d, ecx
    mov r14, [r15 + EXT4_NAMESPACE.arena]
    test r13d, r13d
    jz .fill
    mov edi, r13d
    call ext4_snapshot_allocate_growth
    test rax, rax
    jz .full
    mov r14, rax
.fill:
    mov rdi, r15
    mov rsi, r12
    mov rdx, r14
    mov ecx, r13d
    call ext4_materialize_snapshot_row
    mov rbx, rax
    test rax, rax
    jz .return
    test r13d, r13d
    jz .return
    ; The failed reservation has no published owner. Mark its whole
    ; block run free, including when it extended the arena high-water.
    sub r14, [r15 + EXT4_NAMESPACE.arena]
    bsf ecx, [r15 + EXT4_NAMESPACE.block_size]
    shr r14, cl
    shr r13d, cl
    lea rdi, [rel ext4_snapshot_free_blocks]
    add rdi, r14
    mov ecx, r13d
    mov al, 1
    cld
    rep stosb
    jmp .return
.full:
    mov rbx, -LINUX_ENOSPC
.return:
    mov rax, rbx
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret
.ready:
    xor eax, eax
    ret
.invalid:
    mov rax, -LINUX_EIO
    ret

; RDI=row in syscall context. No user address is touched while using
; the kernel root. The original process root is restored on all results.
ext4_user_materialize_row:
    cmp qword [rdi + EXT4_NODE.data], 0
    jne .ready
    push r12
    push r13
    push r14
    mov r12, rdi
    mov rdi, [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.root_set]
    mov rsi, [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.kernel_root_physical]
    mov rdx, [rdi + PAGING_ROOT_SET_INFO.generation]
    lea rcx, [rel inactive_root_smoke_space_info]
    mov r8, [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.space_info]
    call paging_root_set_switch_active_root
    test eax, eax
    jnz kernel_halt
    mov rdi, r12
    call ext4_materialize_row
    mov r13, rax
    mov rdi, [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.root_set]
    mov rsi, [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.root_physical]
    mov rdx, [rdi + PAGING_ROOT_SET_INFO.generation]
    mov rcx, [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.space_info]
    lea r8, [rel inactive_root_smoke_space_info]
    call paging_root_set_switch_active_root
    test eax, eax
    jnz kernel_halt
    mov rax, r13
    pop r14
    pop r13
    pop r12
    ret
.ready:
    xor eax, eax
    ret

; RDI=regular row, RSI=new size. The existing RAM resize algorithm
; requires materialized backing, including for a shrink.
ext4_user_resize_file:
    cmp rsi, EXT4_CACHE_BYTES
    ja .full
    cmp esi, [rdi + EXT4_NODE.size]
    je .ready
    push r12
    push r13
    push r14
    mov r12, rdi
    mov r13, rsi
    call ext4_user_materialize_row
    test rax, rax
    jnz .done
    mov rdi, r12
    mov rsi, r13
    call ext4_snapshot_resize
.done:
    pop r14
    pop r13
    pop r12
    ret
.full:
    mov rax, -LINUX_ENOSPC
    ret
.ready:
    xor eax, eax
    ret

; RDI=stable regular-file row, RSI=offset, RDX=clipped count,
; RCX=already-validated user destination. RAX=bytes copied or -EIO.
; Preserve the dirty snapshot's RAM view. Clean reads use the kernel
; root for NVMe MMIO and copy only after restoring the process root.
ext4_user_read_range:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 8
    mov r12, rdi
    mov r13, rsi
    mov r14, rdx
    mov r15, rcx
    xor ebp, ebp
    test r14, r14
    jz .return_count
    ; A lazy original cannot have unsynchronized data changes: all
    ; mutation paths materialize it first. Even a dirty namespace can
    ; read that original directly until the row is reused.
    cmp qword [r12 + EXT4_NODE.data], 0
    je .next_chunk
    movzx edi, byte [rel kernel_user_snapshot_dirty]
    movzx esi, byte [rel ext4_writeback_failed]
    call ext4_read_uses_disk
    test eax, eax
    jnz .next_chunk
    mov rsi, [r12 + EXT4_NODE.data]
    add rsi, r13
    mov rdi, r15
    mov rcx, r14
    cld
    rep movsb
    mov rbp, r14
    jmp .return_count
.next_chunk:
    mov rax, 4096
    cmp r14, rax
    cmovb rax, r14
    mov [rsp], rax
    mov rdi, [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.root_set]
    mov rsi, [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.kernel_root_physical]
    mov rdx, [rdi + PAGING_ROOT_SET_INFO.generation]
    lea rcx, [rel inactive_root_smoke_space_info]
    mov r8, [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.space_info]
    call paging_root_set_switch_active_root
    test eax, eax
    jnz kernel_halt
    lea rdi, [rel ext4_namespace]
    mov rsi, r12
    mov rdx, r13
    mov rcx, [rsp]
    lea r8, [rel ext4_user_read_bounce]
    call ext4_read_original_range
    mov rbx, rax
    ; Restore the process root even on read failure.
    mov rdi, [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.root_set]
    mov rsi, [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.root_physical]
    mov rdx, [rdi + PAGING_ROOT_SET_INFO.generation]
    mov rcx, [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.space_info]
    lea r8, [rel inactive_root_smoke_space_info]
    call paging_root_set_switch_active_root
    test eax, eax
    jnz kernel_halt
    test rbx, rbx
    js .failed
    jz .return_count
    cmp rbx, [rsp]
    ja .failed
    lea rsi, [rel ext4_user_read_bounce]
    mov rdi, r15
    mov rcx, rbx
    cld
    rep movsb
    add rbp, rbx
    add r13, rbx
    add r15, rbx
    sub r14, rbx
    jz .return_count
    cmp rbx, [rsp]
    je .next_chunk
    jmp .return_count
.failed:
    test rbp, rbp
    jnz .return_count
    mov rbp, -LINUX_EIO
.return_count:
    mov rax, rbp
    add rsp, 8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

; DMA targets only an identity-mapped page. The destination is a supervisor
; direct alias and must never be passed to the NVMe controller as a PRP.
ext4_namespace_copy_block:
    push rbx
    push r12
    push r13
    mov r12, rdx
    mov rbx, [rel nvme_info_record + PCI_NVME_INFO.bar0_physical]
    call ext4_inode_map_block
    test rax, rax
    js .bad
    jz .hole
    mov rsi, rax
    lea rdi, [rel ext4_data_block]
    call ext4_cached_read_block
    test eax, eax
    jnz .bad
    mov rdi, r12
    lea rsi, [rel ext4_data_block]
    mov ecx, [rel ext4_block_size]
    cld
    rep movsb
    xor eax, eax
    jmp .return
.hole:
    mov eax, 1
    jmp .return
.bad:
    mov eax, -1
.return:
    pop r13
    pop r12
    pop rbx
    ret

; Stream callback: RDI=inode, ESI=logical block, RDX=aligned scratch.
; EAX=0 on transfer, 1 for invalid mapping/hole, -1 for I/O failure.
ext4_stream_directory_block:
    push r12
    mov r12, rdx
    call ext4_inode_map_block
    test rax, rax
    jle .mapping
    mov rsi, rax
    mov rdi, r12
    call ext4_cached_read_block
    test eax, eax
    jz .done
    mov eax, -1
    jmp .done
.mapping:
    mov eax, 1
.done:
    pop r12
    ret

; ext4_read_hello -> EAX=0 and ext4_file_text filled with /hello.txt (up to
; 63 bytes, trailing newline removed), or a nonzero stage code.
ext4_read_hello:
%assign cache_slot 0
%rep EXT4_READ_CACHE_SLOTS
    mov qword [rel ext4_read_cache_tags + cache_slot * 8], 0
%assign cache_slot cache_slot + 1
%endrep
    sub rsp, 8                                  ; keep calls 16-byte aligned
    mov dword [rel ext4_root_mode], 0           ; publish root only after directory validation
    mov dword [rel ext4_file_inode_num], 0      ; publish file only after its data is cached
    mov dword [rel ext4_dirent_has_filetype], 0
    lea rsi, [rel nvme_read_buffer]
    ; The inode osd2 UID/GID high words have Linux-specific meanings.
    cmp dword [rsi + EXT4_SB_CREATOR_OS], EXT4_OS_LINUX
    jne .hello_fail_1
    ; Refuse layouts/features this bounded ext4 reader does not implement.
    ; Extents are mandatory; FILETYPE, 64BIT, FLEX_BG, and CSUM_SEED are
    ; layout-tolerated. Metadata checksums are not verified by this reader.
    mov eax, [rsi + EXT4_SB_FEATURE_INCOMPAT]
    test eax, EXT4_FEATURE_INCOMPAT_EXTENTS
    jz .hello_fail_1
    ; This reader assumes extent block addresses use filesystem-block units.
    ; BIGALLOC changes extent addressing to clusters, so reject it up front.
    test dword [rsi + EXT4_SB_FEATURE_RO_COMPAT], EXT4_FEATURE_RO_COMPAT_BIGALLOC
    jnz .hello_fail_1
    ; CSUM_SEED is defined only for metadata_csum filesystems.
    test eax, EXT4_FEATURE_INCOMPAT_CSUM_SEED
    jz .hello_csum_seed_ready
    test dword [rsi + EXT4_SB_FEATURE_RO_COMPAT], EXT4_FEATURE_RO_COMPAT_METADATA_CSUM
    jz .hello_fail_1
.hello_csum_seed_ready:
    mov edx, eax
    and edx, ~EXT4_FEATURE_INCOMPAT_SUPPORTED
    jnz .hello_fail_1
    ; Every active root dirent inode must refer to an allocated inode number.
    mov eax, [rsi + EXT4_SB_INODES_COUNT]
    cmp eax, EXT4_ROOT_INODE
    jb .hello_fail_1
    mov [rel ext4_inode_count], eax
    mov eax, [rsi + EXT4_SB_FEATURE_RO_COMPAT]
    mov [rel ext4_feature_ro_compat], eax
    mov al, [rsi + EXT4_SB_CHECKSUM_TYPE]
    mov [rel ext4_checksum_type], al
    test dword [rsi + EXT4_SB_FEATURE_INCOMPAT], EXT4_FEATURE_INCOMPAT_CSUM_SEED
    jz .hello_uuid_seed
    mov eax, [rsi + EXT4_SB_CHECKSUM_SEED]
    jmp .hello_seed_ready
.hello_uuid_seed:
    mov eax, -1
    lea rdi, [rsi + EXT4_SB_UUID]
    mov ecx, 16
    call ext4_crc32c
.hello_seed_ready:
    mov [rel ext4_checksum_seed], eax
    ; Cache the filesystem block count so extents cannot address beyond it.
    mov eax, [rsi + EXT4_SB_BLOCKS_COUNT_LO]
    mov [rel ext4_block_count], eax
    mov dword [rel ext4_block_count + 4], 0
    test dword [rsi + EXT4_SB_FEATURE_INCOMPAT], EXT4_FEATURE_INCOMPAT_64BIT
    jz .hello_blocks_count_ready
    mov eax, [rsi + EXT4_SB_BLOCKS_COUNT_HI]
    mov [rel ext4_block_count + 4], eax
.hello_blocks_count_ready:
    cmp qword [rel ext4_block_count], 0
    je .hello_fail_1
    test dword [rsi + EXT4_SB_FEATURE_INCOMPAT], EXT4_FEATURE_INCOMPAT_FILETYPE
    setnz byte [rel ext4_dirent_has_filetype]
    mov eax, [rsi + EXT4_SB_INODES_PER_GROUP]
    test eax, eax
    jz .hello_fail_1
    mov [rel ext4_inodes_per_group], eax
    movzx eax, word [rsi + EXT4_SB_INODE_SIZE]
    cmp eax, 128
    jb .hello_fail_1
    cmp eax, [rel ext4_block_size]
    ja .hello_fail_1
    mov [rel ext4_inode_size], eax
    ; An inode record must fit in one block. This also keeps the computed
    ; within-block offset from crossing into the next inode-table block.
    mov ecx, eax
    mov eax, [rel ext4_block_size]
    xor edx, edx
    div ecx
    test edx, edx
    jnz .hello_fail_1
    ; ext4 requires at least one inode block per group and caps the inode
    ; bitmap at one bit per filesystem block-size byte.
    mov eax, [rel ext4_block_size]
    xor edx, edx
    div dword [rel ext4_inode_size]
    cmp [rel ext4_inodes_per_group], eax
    jb .hello_fail_1
    mov eax, [rel ext4_block_size]
    shl eax, 3
    cmp [rel ext4_inodes_per_group], eax
    ja .hello_fail_1
    mov dword [rel ext4_desc_size], 32
    test dword [rsi + EXT4_SB_FEATURE_INCOMPAT], EXT4_FEATURE_INCOMPAT_64BIT
    jz .hello_desc_ready
    movzx eax, word [rsi + EXT4_SB_DESC_SIZE]
    cmp eax, 64
    jb .hello_fail_1
    cmp eax, 1024
    ja .hello_fail_1
    cmp eax, [rel ext4_block_size]
    ja .hello_fail_1
    test eax, 7
    jnz .hello_fail_1
    ; ext4 group descriptors are powers of two; block_size is also a
    ; power of two, so divisibility validates both size and alignment.
    mov ecx, eax
    mov eax, [rel ext4_block_size]
    xor edx, edx
    div ecx
    test edx, edx
    jnz .hello_fail_1
    mov [rel ext4_desc_size], ecx
.hello_desc_ready:
    mov eax, [rel ext4_block_size]
    cmp eax, 4096                               ; buffers are one page each
    ja .hello_fail_1
    bsf ecx, eax
    sub ecx, 9
    mov [rel ext4_lba_shift], ecx
    mov edx, 1
    shl edx, cl
    mov [rel ext4_lbas_per_block], edx
    ; The complete ext4 volume must fit in namespace 1's 512-byte LBA range.
    mov rax, [rel ext4_block_count]
    mov ecx, [rel ext4_lbas_per_block]
    mul rcx
    test rdx, rdx
    jnz .hello_fail_1
    cmp rax, [rel nvme_namespace_lba_count]
    ja .hello_fail_1
    ; NCAP counts allocated LBAs, not the namespace's addressable LBA range.
    ; The ext4 filesystem's block address space is bounded by NSZE above.
    ; META_BG is unsupported, so the primary descriptor table is contiguous.
    mov esi, [rsi + EXT4_SB_FIRST_DATA_BLOCK]
    xor eax, eax
    cmp dword [rel ext4_block_size], 1024
    sete al
    cmp esi, eax
    jne .hello_fail_1
    inc esi
    lea rdi, [rel ext4_inode_reader]
    mov [rdi + EXT4_INODE_READER.gdt_start], rsi
    mov qword [rdi + EXT4_INODE_READER.cached_gdt], 0
    mov rax, [rel ext4_block_count]
    mov [rdi + EXT4_INODE_READER.block_count], rax
    mov eax, [rel ext4_inode_count]
    mov [rdi + EXT4_INODE_READER.inode_count], eax
    mov eax, [rel ext4_inodes_per_group]
    mov [rdi + EXT4_INODE_READER.inodes_per_group], eax
    mov eax, [rel ext4_block_size]
    mov [rdi + EXT4_INODE_READER.block_size], eax
    mov eax, [rel ext4_inode_size]
    mov [rdi + EXT4_INODE_READER.inode_size], eax
    mov eax, [rel ext4_desc_size]
    mov [rdi + EXT4_INODE_READER.desc_size], eax
    lea rdi, [rel ext4_gdt_block]
    call ext4_read_block
    test eax, eax
    jnz .hello_fail_2
    mov rax, [rel ext4_inode_reader + EXT4_INODE_READER.gdt_start]
    mov [rel ext4_inode_reader + EXT4_INODE_READER.cached_gdt], rax
    mov edi, EXT4_ROOT_INODE
    call ext4_load_inode
    test rax, rax
    jz .hello_fail_3
    ; Retain the root directory's inode metadata and all mapped blocks.
    movzx edx, word [rax + EXT4_INODE_MODE]
    mov [rel ext4_root_mode_pending], edx
    and edx, 0xF000
    cmp edx, 0x4000
    jne .hello_fail_4
    ; The Linux ext4 osd2 fields carry the upper 16 owner bits.
    movzx edx, word [rax + EXT4_INODE_UID_LO]
    movzx ecx, word [rax + EXT4_INODE_UID_HI]
    shl ecx, 16
    or edx, ecx
    mov [rel ext4_root_uid], edx
    ; The Linux ext4 osd2 fields carry the upper 16 owner bits.
    movzx edx, word [rax + EXT4_INODE_GID_LO]
    movzx ecx, word [rax + EXT4_INODE_GID_HI]
    shl ecx, 16
    or edx, ecx
    mov [rel ext4_root_gid], edx
    movzx edx, word [rax + EXT4_INODE_LINKS]
    mov [rel ext4_root_nlink], edx
    ; Linux i_blocks is 48-bit. Normally it is measured in 512-byte
    ; sectors; HUGE_FILE_FL switches this inode to filesystem-block units.
    mov r8d, [rax + EXT4_INODE_FLAGS]
    mov edx, [rax + EXT4_INODE_BLOCKS_LO]
    movzx ecx, word [rax + EXT4_INODE_BLOCKS_HI]
    shl rcx, 32
    or rdx, rcx
    test r8d, EXT4_INODE_HUGE_FILE_FL
    jz .root_blocks_ready
    test dword [rel ext4_feature_ro_compat], EXT4_FEATURE_RO_COMPAT_HUGE_FILE
    jz .hello_fail_4
    mov ecx, [rel ext4_lba_shift]
    shl rdx, cl
.root_blocks_ready:
    mov [rel ext4_root_blocks], rdx
    mov rdi, rax
    lea rsi, [rel ext4_hello_name]
    mov edx, ext4_hello_name_len
    sub rsp, EXT4_DIRECTORY_STREAM_size
    mov rcx, rsp
    mov eax, [rel ext4_block_size]
    mov [rcx + EXT4_DIRECTORY_STREAM.block_size], eax
    mov eax, [rel ext4_inode_count]
    mov [rcx + EXT4_DIRECTORY_STREAM.inode_count], eax
    movzx eax, byte [rel ext4_dirent_has_filetype]
    mov [rcx + EXT4_DIRECTORY_STREAM.has_filetype], eax
    mov dword [rcx + EXT4_DIRECTORY_STREAM.reserved], 0
    lea rax, [rel ext4_stream_directory_block]
    mov [rcx + EXT4_DIRECTORY_STREAM.read_block], rax
    lea rax, [rel ext4_data_block]
    mov [rcx + EXT4_DIRECTORY_STREAM.scratch], rax
    call ext4_directory_stream_lookup
    add rsp, EXT4_DIRECTORY_STREAM_size
    cmp rax, -1
    je .hello_fail_4
    cmp rax, -2
    je .hello_fail_5
    test rax, rax
    jle .hello_fail_6
    mov edx, [rel ext4_root_mode_pending]
    mov [rel ext4_root_mode], edx
    mov edi, eax
    mov [rel ext4_file_inode_pending], edi
    call ext4_load_inode
    test rax, rax
    jz .hello_fail_7
    ; M387: retain metadata only after verifying the root entry is regular.
    movzx edx, word [rax + EXT4_INODE_MODE]
    mov [rel ext4_file_mode], edx
    and edx, 0xF000
    cmp edx, 0x8000
    jne .hello_fail_8
    ; The Linux ext4 osd2 fields carry the upper 16 owner bits.
    movzx edx, word [rax + EXT4_INODE_UID_LO]
    movzx ecx, word [rax + EXT4_INODE_UID_HI]
    shl ecx, 16
    or edx, ecx
    mov [rel ext4_file_uid], edx
    ; The Linux ext4 osd2 fields carry the upper 16 owner bits.
    movzx edx, word [rax + EXT4_INODE_GID_LO]
    movzx ecx, word [rax + EXT4_INODE_GID_HI]
    shl ecx, 16
    or edx, ecx
    mov [rel ext4_file_gid], edx
    movzx edx, word [rax + EXT4_INODE_LINKS]
    mov [rel ext4_file_nlink], edx
    ; Linux i_blocks is 48-bit. Normally it is measured in 512-byte
    ; sectors; HUGE_FILE_FL switches this inode to filesystem-block units.
    mov r8d, [rax + EXT4_INODE_FLAGS]
    mov edx, [rax + EXT4_INODE_BLOCKS_LO]
    movzx ecx, word [rax + EXT4_INODE_BLOCKS_HI]
    shl rcx, 32
    or rdx, rcx
    test r8d, EXT4_INODE_HUGE_FILE_FL
    jz .file_blocks_ready
    test dword [rel ext4_feature_ro_compat], EXT4_FEATURE_RO_COMPAT_HUGE_FILE
    jz .hello_fail_8
    mov ecx, [rel ext4_lba_shift]
    shl rdx, cl
.file_blocks_ready:
    mov [rel ext4_file_blocks], rdx
    mov ecx, [rax + EXT4_INODE_SIZE_LO]
    cmp dword [rax + EXT4_INODE_SIZE_HI], 0
    jne .hello_fail_8
    cmp ecx, [rel ext4_block_size]
    ja .hello_fail_8
    mov [rel ext4_file_size], ecx
    call ext4_inode_first_block
    test rax, rax
    jz .hello_fail_8
    mov [rel ext4_file_block], rax
    lea rdi, [rel ext4_data_block]
    mov rsi, rax
    call ext4_read_block
    test eax, eax
    jnz .hello_fail_9
    mov ecx, [rel ext4_file_size]
    cmp ecx, 63
    jbe .hello_copy
    mov ecx, 63
.hello_copy:
    lea rsi, [rel ext4_data_block]
    lea rdi, [rel ext4_file_text]
    rep movsb
    mov byte [rdi], 0
    lea rax, [rel ext4_file_text]
    cmp rdi, rax
    je .hello_done
    cmp byte [rdi - 1], 10
    jne .hello_done
    mov byte [rdi - 1], 0
.hello_done:
    mov eax, [rel ext4_file_inode_pending]
    mov [rel ext4_file_inode_num], eax
    xor eax, eax
    add rsp, 8
    ret
.hello_fail_1:
    mov eax, 0xE401
    add rsp, 8
    ret
.hello_fail_2:
    mov eax, 0xE402
    add rsp, 8
    ret
.hello_fail_3:
    mov eax, 0xE403
    add rsp, 8
    ret
.hello_fail_4:
    mov eax, 0xE404
    add rsp, 8
    ret
.hello_fail_5:
    mov eax, 0xE405
    add rsp, 8
    ret
.hello_fail_6:
    mov eax, 0xE406
    add rsp, 8
    ret
.hello_fail_7:
    mov eax, 0xE407
    add rsp, 8
    ret
.hello_fail_8:
    mov eax, 0xE408
    add rsp, 8
    ret
.hello_fail_9:
    mov eax, 0xE409
    add rsp, 8
    ret

; ext4_root_path_lookup(RDI=user path, ESI=signed dirfd, EDX=1 to follow a
; final symlink) resolves through the M395 snapshot (M397). RAX=snapshot row
; with EDX=0; EDX=1 means malformed ext4 directory data (-EIO); EDX=2 means
; RAX already holds -errno. Absolute paths ignore dirfd. Directory fds
; still name only the root, so relative paths start there.
ext4_root_path_lookup:
    ; Five pushes preserve callee-saved registers and align nested calls.
    push rbx
    push r12
    push r13
    push r14
    push r15
    mov ebx, edx
    mov r13, rdi
    movsxd r15, esi
    xor r14d, r14d
.ext4_path_scan:
    cmp r14d, LINUX_PATH_MAX
    jae .ext4_path_toolong
    lea rdi, [r13 + r14]
    cmp rdi, r13
    jb .ext4_path_fault
    mov esi, 1
    call kernel_user_range_readable
    test eax, eax
    jz .ext4_path_fault
    cmp byte [r13 + r14], 0
    je .ext4_path_ready
    inc r14d
    jmp .ext4_path_scan
.ext4_path_ready:
    test r14d, r14d
    jz .ext4_path_enoent
    cmp dword [rel ext4_root_mode], 0
    je .ext4_path_enoent
    cmp dword [rel ext4_namespace + EXT4_NAMESPACE.count], 0
    je .ext4_path_enoent
    lea r12, [rel ext4_namespace + EXT4_NAMESPACE.nodes]
    cmp byte [r13], '/'
    je .ext4_path_walk
    cmp r15, LINUX_AT_FDCWD
    jne .ext4_path_dirfd
    mov rax, [rel kernel_user_cwd_node]
    test rax, rax
    cmovnz r12, rax
    jmp .ext4_path_walk
.ext4_path_dirfd:
    mov rdi, r15
    call kernel_user_fd_state
    test eax, eax
    jz .ext4_path_ebadf
    and eax, LINUX_FD_TYPE_MASK
    test eax, LINUX_FD_EXT4_READ
    jnz .ext4_path_enotdir
    test eax, LINUX_FD_EVENTFD
    jnz .ext4_path_enotdir
    test eax, LINUX_FD_PIPE_READ | LINUX_FD_PIPE_WRITE
    jnz .ext4_path_enotdir
    test eax, LINUX_FD_EXT4_DIR
    jz .ext4_path_enotdir
    and eax, LINUX_FD_EXT4_DIR_INDEX_MASK
    imul eax, eax, LINUX_EXT4_FD_SIZE
    lea rcx, [rel kernel_user_ext4_files]
    add rcx, rax
    cmp dword [rcx + LINUX_EXT4_FD_IN_USE], 1
    jne .ext4_path_ebadf
    mov r12, [rcx + LINUX_EXT4_FD_DIR_NODE]
.ext4_path_walk:
    cmp dword [rel ext4_namespace + EXT4_NAMESPACE.count], 0
    je .ext4_path_enoent
    lea rdi, [rel ext4_path_buffer]
    mov rsi, r13
    lea ecx, [r14 + 1]
    cld
    rep movsb
    ; Parent lookup for creation: preserve the final name separately.
    test ebx, 2
    jz .ext4_path_resolve
    lea r8, [rel ext4_path_buffer]
    mov ecx, r14d
    mov byte [rel ext4_create_trailing], 0
    test ebx, 4                       ; mkdir accepts trailing separators
    jz .ext4_path_no_trim
.ext4_path_trim:
    test ecx, ecx
    jz .ext4_path_exists
    cmp byte [r8 + rcx - 1], '/'
    jne .ext4_path_trimmed
    mov byte [rel ext4_create_trailing], 1
    dec ecx
    jmp .ext4_path_trim
.ext4_path_trimmed:
    mov r14d, ecx
    mov byte [r8 + rcx], 0
.ext4_path_no_trim:
    cmp byte [r8 + rcx - 1], '/'
    je .ext4_path_enoent
.ext4_path_basename:
    test ecx, ecx
    jz .ext4_path_name
    cmp byte [r8 + rcx - 1], '/'
    je .ext4_path_name
    dec ecx
    jmp .ext4_path_basename
.ext4_path_name:
    mov r9d, r14d
    sub r9d, ecx
    cmp r9d, 255
    ja .ext4_path_toolong
    mov [rel ext4_create_name_length], r9d
    mov r10d, ecx
    lea rsi, [r8 + rcx]
    lea rdi, [rel ext4_create_name]
    lea ecx, [r9 + 1]
    rep movsb
    test r10d, r10d
    jnz .ext4_path_parent_prefix
    mov word [r8], '.'
    jmp .ext4_path_parent_ready
.ext4_path_parent_prefix:
    mov byte [r8 + r10], 0
.ext4_path_parent_ready:
    or ebx, 1
.ext4_path_resolve:
    sub rsp, 16
    ; The entire user path is already private. Clean walks may stream
    ; directory blocks, including unbacked originals in mixed namespaces,
    ; but never access user memory under the kernel root.
    xor r15d, r15d
    movzx edi, byte [rel kernel_user_snapshot_dirty]
    movzx esi, byte [rel ext4_writeback_failed]
    call ext4_read_uses_disk
    test eax, eax
    jnz .ext4_path_clean
    mov r15d, 64                    ; mixed I/O, complete metadata table
    cmp byte [rel ext4_namespace_sparse], 0
    je .ext4_path_switch
    mov r15d, 160                   ; mixed I/O plus regular/directory/symlink discovery
    jmp .ext4_path_switch
.ext4_path_clean:
    mov r15d, 176                   ; clean disk lookup plus all metadata discovery
.ext4_path_switch:
    mov rdi, [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.root_set]
    mov rsi, [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.kernel_root_physical]
    mov rdx, [rdi + PAGING_ROOT_SET_INFO.generation]
    lea rcx, [rel inactive_root_smoke_space_info]
    mov r8, [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.space_info]
    call paging_root_set_switch_active_root
    test eax, eax
    jnz kernel_halt
.ext4_path_walk_ready:
    lea rax, [rel ext4_node_permission]
    mov [rsp], rax                  ; seventh argument: search callback
    lea rdi, [rel ext4_namespace]
    mov rsi, r12
    lea rdx, [rel ext4_path_buffer]
    mov ecx, ebx
    and ecx, 9                      ; follow and real-ID flags
    or ecx, 4                       ; enforce search
    or ecx, r15d                    ; stream clean directory blocks
    lea r8, [rel ext4_path_scratch]
    lea r9, [rsp + 8]
    call ext4_namespace_lookup
    mov r13d, eax
    mov r12, [rsp + 8]
    test r15d, r15d
    jz .ext4_path_walk_done
    mov rdi, [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.root_set]
    mov rsi, [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.root_physical]
    mov rdx, [rdi + PAGING_ROOT_SET_INFO.generation]
    mov rcx, [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.space_info]
    lea r8, [rel inactive_root_smoke_space_info]
    call paging_root_set_switch_active_root
    test eax, eax
    jnz kernel_halt
.ext4_path_walk_done:
    mov eax, r13d
    add rsp, 16
    cmp eax, LINUX_EIO
    je .ext4_path_corrupt
    test eax, eax
    jnz .ext4_path_errno
    ; Parent lookup removes the basename; check its containing directory
    ; explicitly before a caller searches or modifies that entry.
    test ebx, 2
    jz .ext4_path_success
    cmp dword [r12 + EXT4_NODE.kind], 2
    jne .ext4_path_enotdir
    mov rdi, r12
    mov esi, 1
    xor edx, edx
    test ebx, 8
    setnz dl
    call ext4_node_permission
    neg eax
    cmp eax, LINUX_EIO
    je .ext4_path_corrupt
    test eax, eax
    jnz .ext4_path_errno
.ext4_path_success:
    mov rax, r12
    xor edx, edx
    jmp .ext4_path_done
.ext4_path_errno:
    neg rax
    mov edx, 2
    jmp .ext4_path_done
.ext4_path_corrupt:
    xor eax, eax
    mov edx, 1
    jmp .ext4_path_done
.ext4_path_toolong:
    mov rax, -LINUX_ENAMETOOLONG
    mov edx, 2
    jmp .ext4_path_done
.ext4_path_fault:
    mov rax, -LINUX_EFAULT
    mov edx, 2
    jmp .ext4_path_done
.ext4_path_ebadf:
    mov rax, -LINUX_EBADF
    mov edx, 2
    jmp .ext4_path_done
.ext4_path_enotdir:
    mov rax, -LINUX_ENOTDIR
    mov edx, 2
    jmp .ext4_path_done
.ext4_path_exists:
    mov rax, -LINUX_EEXIST
    mov edx, 2
    jmp .ext4_path_done
.ext4_path_enoent:
    mov rax, -LINUX_ENOENT
    mov edx, 2
.ext4_path_done:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

; RDI=byte cookie, RSI=pinned directory row. Same validator as root.
; RDI=absolute cookie, RSI=directory row. Clean directories use a
; streamed validation pass; in dirty namespaces only unbacked originals
; stream and materialized directories retain their RAM view.
; This also establishes the mode and invalidates the per-walk bounce tag.
ext4_user_validate_directory:
    mov byte [rel ext4_dir_stream_active], 0
    mov dword [rel ext4_dir_stream_logical], -1
    push r12
    push r13
    push r14
    mov r12, rdi
    mov r13, rsi
    mov rdi, r13
    movzx esi, byte [rel kernel_user_snapshot_dirty]
    movzx edx, byte [rel ext4_writeback_failed]
    call ext4_directory_uses_disk
    test eax, eax
    jz .ram
    mov rdi, [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.root_set]
    mov rsi, [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.kernel_root_physical]
    mov rdx, [rdi + PAGING_ROOT_SET_INFO.generation]
    lea rcx, [rel inactive_root_smoke_space_info]
    mov r8, [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.space_info]
    call paging_root_set_switch_active_root
    test eax, eax
    jnz kernel_halt
    lea rdi, [rel ext4_namespace]
    mov rsi, r13
    mov rdx, r12
    call ext4_original_directory_validate
    mov r14d, eax
    mov rdi, [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.root_set]
    mov rsi, [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.root_physical]
    mov rdx, [rdi + PAGING_ROOT_SET_INFO.generation]
    mov rcx, [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.space_info]
    lea r8, [rel inactive_root_smoke_space_info]
    call paging_root_set_switch_active_root
    test eax, eax
    jnz kernel_halt
    mov eax, r14d
    test eax, eax
    jnz .done
    mov byte [rel ext4_dir_stream_active], 1
.done:
    pop r14
    pop r13
    pop r12
    ret
.ram:
    mov rdi, r12
    mov rsi, r13
    pop r14
    pop r13
    pop r12
    jmp ext4_validate_fd_directory

; RDI=row, RSI=validated absolute record cookie. RAX=record pointer or
; zero on failure. Preserve R9/R10/R11, the getdents iterator state.
; At most one private bounce block is retained for the current walk.
ext4_user_directory_record:
    cmp byte [rel ext4_dir_stream_active], 0
    jne .disk
    mov rax, [rdi + EXT4_NODE.data]
    test rax, rax
    jz .ram_done
    add rax, rsi
.ram_done:
    ret
.disk:
    push r9
    push r10
    push r11
    push r12
    push r13
    push r14
    push r15
    mov r12, rdi
    mov r13, rsi
    mov ecx, [rel ext4_block_size]
    lea eax, [rcx - 1]
    and eax, esi
    mov r15d, eax
    bsf ecx, ecx
    shr rsi, cl
    mov r14d, esi
    cmp r14d, [rel ext4_dir_stream_logical]
    je .hit
    mov dword [rel ext4_dir_stream_logical], -1
    mov rdi, [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.root_set]
    mov rsi, [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.kernel_root_physical]
    mov rdx, [rdi + PAGING_ROOT_SET_INFO.generation]
    lea rcx, [rel inactive_root_smoke_space_info]
    mov r8, [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.space_info]
    call paging_root_set_switch_active_root
    test eax, eax
    jnz kernel_halt
    lea rdi, [rel ext4_namespace]
    mov rsi, r12
    mov edx, r14d
    lea rcx, [rel ext4_dir_stream_bounce]
    xor r8d, r8d
    call ext4_original_directory_block
    mov r13d, eax
    mov rdi, [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.root_set]
    mov rsi, [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.root_physical]
    mov rdx, [rdi + PAGING_ROOT_SET_INFO.generation]
    mov rcx, [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.space_info]
    lea r8, [rel inactive_root_smoke_space_info]
    call paging_root_set_switch_active_root
    test eax, eax
    jnz kernel_halt
    test r13d, r13d
    jnz .bad
    mov [rel ext4_dir_stream_logical], r14d
.hit:
    lea rax, [rel ext4_dir_stream_bounce]
    add rax, r15
    jmp .done
.bad:
    xor eax, eax
.done:
    pop r15
    pop r14
    pop r13
    pop r12
    pop r11
    pop r10
    pop r9
    ret

; RDI=child row. Clean namespace names come from their original directory
; block; dirty names use RAM if their parent is backed, otherwise disk.
; No user pointer crosses roots.
; The returned bounce record is consumed immediately by getcwd.
ext4_user_canonical_entry:
    push r12
    push r13
    push r14
    mov r12, rdi
    mov rdi, [r12 + EXT4_NODE.parent]
    test rdi, rdi
    jz .ram
    movzx esi, byte [rel kernel_user_snapshot_dirty]
    movzx edx, byte [rel ext4_writeback_failed]
    call ext4_directory_uses_disk
    test eax, eax
    jz .ram
    mov dword [rel ext4_dir_stream_logical], -1
    mov rdi, [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.root_set]
    mov rsi, [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.kernel_root_physical]
    mov rdx, [rdi + PAGING_ROOT_SET_INFO.generation]
    lea rcx, [rel inactive_root_smoke_space_info]
    mov r8, [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.space_info]
    call paging_root_set_switch_active_root
    test eax, eax
    jnz kernel_halt
    lea rdi, [rel ext4_namespace]
    mov rsi, r12
    lea rdx, [rel ext4_dir_stream_bounce]
    call ext4_original_canonical_entry
    mov r13, rax
    mov rdi, [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.root_set]
    mov rsi, [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.root_physical]
    mov rdx, [rdi + PAGING_ROOT_SET_INFO.generation]
    mov rcx, [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.space_info]
    lea r8, [rel inactive_root_smoke_space_info]
    call paging_root_set_switch_active_root
    test eax, eax
    jnz kernel_halt
    mov rax, r13
    jmp .done
.ram:
    mov rdi, r12
    call ext4_canonical_entry
.done:
    pop r14
    pop r13
    pop r12
    ret

; RDI=symlink row. RAX=target pointer or zero; consume before further I/O.
; Backed targets stay authoritative. Read original targets into the private
; directory bounce page under the kernel root, restoring process CR3 first.
ext4_user_symlink_target:
    mov rax, [rdi + EXT4_NODE.data]
    test rax, rax
    jnz .ready
    push r12
    push r13
    push r14
    mov r12, rdi
    mov dword [rel ext4_dir_stream_logical], -1
    mov rdi, [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.root_set]
    mov rsi, [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.kernel_root_physical]
    mov rdx, [rdi + PAGING_ROOT_SET_INFO.generation]
    lea rcx, [rel inactive_root_smoke_space_info]
    mov r8, [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.space_info]
    call paging_root_set_switch_active_root
    test eax, eax
    jnz kernel_halt
    lea rdi, [rel ext4_namespace]
    mov rsi, r12
    lea rdx, [rel ext4_dir_stream_bounce]
    call ext4_original_symlink_target
    mov r13d, eax
    mov rdi, [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.root_set]
    mov rsi, [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.root_physical]
    mov rdx, [rdi + PAGING_ROOT_SET_INFO.generation]
    mov rcx, [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.space_info]
    lea r8, [rel inactive_root_smoke_space_info]
    call paging_root_set_switch_active_root
    test eax, eax
    jnz kernel_halt
    xor eax, eax
    test r13d, r13d
    jnz .done
    lea rax, [rel ext4_dir_stream_bounce]
.done:
    pop r14
    pop r13
    pop r12
.ready:
    ret

ext4_validate_fd_directory:
    mov r9, rdi
    mov rdi, [rsi + EXT4_NODE.data]
    mov esi, [rsi + EXT4_NODE.size]
    mov edx, [rel ext4_block_size]
    mov ecx, [rel ext4_inode_count]
    movzx r8d, byte [rel ext4_dirent_has_filetype]
    jmp ext4_validate_directory

; M405: RDI=parent row, RSI=target row, private basename already validated.
; Delete only this directory entry. Preserve record length and node identity;
; even a zero-link row is retained so pinned descriptions remain usable.
ext4_snapshot_unlink:
    cmp dword [rdi + EXT4_NODE.kind], 2
    jne .notdir
    cmp dword [rsi + EXT4_NODE.kind], 2
    jne .file
    cmp edx, 2
    jne .isdir
    jmp .check_links
.file:
    test edx, edx
    jnz .notdir
.check_links:
    cmp dword [rsi + EXT4_NODE.nlink], 0
    je .corrupt
    cmp dword [rsi + EXT4_NODE.references], 0
    je .corrupt
    sub rsp, 8
    call ext4_mutation_permission
    add rsp, 8
    test rax, rax
    jnz .denied
    ; Preserve the target while obtaining the parent's mutable backing.
    push rdi
    push rsi
    sub rsp, 8
    call ext4_user_materialize_row
    add rsp, 8
    pop rsi
    pop rdi
    test rax, rax
    jnz .denied
    mov r9, [rdi + EXT4_NODE.data]
    mov r8d, [rdi + EXT4_NODE.size]
    add r8, r9
    lea r11, [rel ext4_create_name]
    mov ecx, [rel ext4_create_name_length]
.record:
    cmp r9, r8
    jae .missing
    movzx r10d, word [r9 + 4]
    mov eax, [rsi + EXT4_NODE.inode]
    cmp [r9], eax
    jne .next
    movzx eax, byte [r9 + 6]
    cmp eax, ecx
    jne .next
    xor eax, eax
.compare:
    cmp eax, ecx
    je .remove
    mov dl, [r11 + rax]
    cmp dl, [r9 + rax + 8]
    jne .next
    inc eax
    jmp .compare
.next:
    add r9, r10
    jmp .record
.remove:
    mov dword [r9], 0
    mov word [r9 + 6], 0
    dec dword [rsi + EXT4_NODE.nlink]
    dec dword [rsi + EXT4_NODE.references]
    cmp dword [rsi + EXT4_NODE.kind], 2
    jne .canonical
    mov dword [rsi + EXT4_NODE.nlink], 0
    dec dword [rdi + EXT4_NODE.nlink]
.canonical:
    cmp [rsi + EXT4_NODE.parent], rdi
    jne .dirty
    mov rax, r9
    sub rax, [rdi + EXT4_NODE.data]
    inc rax
    cmp [rsi + EXT4_NODE.entry_cookie], rax
    jne .dirty
    mov qword [rsi + EXT4_NODE.entry_cookie], 0
.dirty:
    mov byte [rel kernel_user_snapshot_dirty], 1
    ; Save the detached target across the parent timestamp update.
    push rsi
    call ext4_snapshot_touch_data_times
    pop rdi
    sub rsp, 8
    call ext4_snapshot_touch_ctime
    add rsp, 8
    xor eax, eax
    ret
.notdir:
    mov rax, -LINUX_ENOTDIR
    ret
.isdir:
    mov rax, -LINUX_EISDIR
    ret
.corrupt:
    mov rax, -LINUX_EIO
    ret
.missing:
    mov rax, -LINUX_ENOENT
.denied:
    ret

; M412: find the private basename's active directory record. Validate
; the directory first. RAX=record, 0 on miss, or negative errno.
; RDI=parent row, ESI=inode. Resolve a missing original from a
; pinned directory in sparse mode, with the tracked kernel root active.
ext4_user_find_row:
    push r12
    push r13
    push r14
    mov r12, rdi
    mov r13d, esi
    lea rdi, [rel ext4_namespace]
    call ext4_namespace_find
    test rax, rax
    jz .discover
    cmp dword [rax + EXT4_NODE.kind], 2
    jne .done
    cmp [rax + EXT4_NODE.parent], r12
    je .done
    xor eax, eax
    jmp .done
.discover:
    cmp byte [rel ext4_namespace_sparse], 0
    je .done
    mov rdi, [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.root_set]
    mov rsi, [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.kernel_root_physical]
    mov rdx, [rdi + PAGING_ROOT_SET_INFO.generation]
    lea rcx, [rel inactive_root_smoke_space_info]
    mov r8, [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.space_info]
    call paging_root_set_switch_active_root
    test eax, eax
    jnz kernel_halt
    lea rdi, [rel ext4_namespace]
    mov rsi, r12
    mov edx, r13d
    call ext4_discover_regular_row
    test rax, rax
    jnz .discovered
    lea rdi, [rel ext4_namespace]
    mov rsi, r12
    mov edx, r13d
    call ext4_discover_directory_row
    test rax, rax
    jnz .discovered
    lea rdi, [rel ext4_namespace]
    mov rsi, r12
    mov edx, r13d
    call ext4_discover_symlink_row
.discovered:
    mov r14, rax
    mov rdi, [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.root_set]
    mov rsi, [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.root_physical]
    mov rdx, [rdi + PAGING_ROOT_SET_INFO.generation]
    mov rcx, [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.space_info]
    lea r8, [rel inactive_root_smoke_space_info]
    call paging_root_set_switch_active_root
    test eax, eax
    jnz kernel_halt
    mov rax, r14
.done:
    pop r14
    pop r13
    pop r12
    ret

; RDI=namespace, ESI=inode. Check references in RAM and original
; directories under the tracked kernel root. Uncertain records are occupied.
ext4_user_inode_referenced:
    push r12
    push r13
    push r14
    mov r12, rdi
    mov r13d, esi
    mov rdi, [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.root_set]
    mov rsi, [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.kernel_root_physical]
    mov rdx, [rdi + PAGING_ROOT_SET_INFO.generation]
    lea rcx, [rel inactive_root_smoke_space_info]
    mov r8, [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.space_info]
    call paging_root_set_switch_active_root
    test eax, eax
    jnz kernel_halt
    mov rdi, r12
    mov esi, r13d
    call ext4_namespace_inode_referenced
    mov r14d, eax
    mov rdi, [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.root_set]
    mov rsi, [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.root_physical]
    mov rdx, [rdi + PAGING_ROOT_SET_INFO.generation]
    mov rcx, [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.space_info]
    lea r8, [rel inactive_root_smoke_space_info]
    call paging_root_set_switch_active_root
    test eax, eax
    jnz kernel_halt
    mov eax, r14d
    pop r14
    pop r13
    pop r12
    ret

; Same six arguments as ext4_namespace_lookup, flags=0. Internal
; create/rmdir basename walks must distinguish an absent row from
; an absent name, even after volatile changes. No user pointers here.
ext4_user_private_lookup:
    cmp byte [rel ext4_namespace_sparse], 0
    jne .sparse
    jmp ext4_namespace_lookup
.sparse:
    push r12
    push r13
    push r14
    push r15
    push rbx
    mov r12, rsi
    mov r13, rdx
    mov r14, r8
    mov r15, r9
    mov rdi, [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.root_set]
    mov rsi, [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.kernel_root_physical]
    mov rdx, [rdi + PAGING_ROOT_SET_INFO.generation]
    lea rcx, [rel inactive_root_smoke_space_info]
    mov r8, [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.space_info]
    call paging_root_set_switch_active_root
    test eax, eax
    jnz kernel_halt
    lea rdi, [rel ext4_namespace]
    mov rsi, r12
    mov rdx, r13
    mov ecx, 160                   ; mixed I/O plus all metadata discovery
    mov r8, r14
    mov r9, r15
    call ext4_namespace_lookup
    mov ebx, eax
    mov rdi, [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.root_set]
    mov rsi, [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.root_physical]
    mov rdx, [rdi + PAGING_ROOT_SET_INFO.generation]
    mov rcx, [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.space_info]
    lea r8, [rel inactive_root_smoke_space_info]
    call paging_root_set_switch_active_root
    test eax, eax
    jnz kernel_halt
    mov eax, ebx
    pop rbx
    pop r15
    pop r14
    pop r13
    pop r12
    ret

ext4_snapshot_rename_find:
    push r12
    mov r12, rdi
    cmp dword [r12 + EXT4_NODE.kind], 2
    jne .notdir
    cmp dword [r12 + EXT4_NODE.nlink], 0
    je .detached
    mov rdi, r12
    call ext4_user_materialize_row
    test rax, rax
    jnz .done
    mov rsi, r12
    xor edi, edi
    call ext4_validate_fd_directory
    test eax, eax
    jnz .corrupt
    mov r8, [r12 + EXT4_NODE.data]
    mov r9d, [r12 + EXT4_NODE.size]
    add r9, r8
    mov ecx, [rel ext4_create_name_length]
    lea r11, [rel ext4_create_name]
.record:
    cmp r8, r9
    jae .missing
    cmp dword [r8], 0
    je .next
    movzx eax, byte [r8 + 6]
    cmp eax, ecx
    jne .next
    xor eax, eax
.compare:
    cmp eax, ecx
    je .found
    mov dl, [r11 + rax]
    cmp dl, [r8 + rax + 8]
    jne .next
    inc eax
    jmp .compare
.next:
    movzx eax, word [r8 + 4]
    add r8, rax
    jmp .record
.found:
    mov rax, r8
    jmp .done
.missing:
    xor eax, eax
    jmp .done
.notdir:
    mov rax, -LINUX_ENOTDIR
    jmp .done
.detached:
    mov rax, -LINUX_ENOENT
    jmp .done
.corrupt:
    mov rax, -LINUX_EIO
.done:
    pop r12
    ret

; M414: insert an additional name for an existing non-directory inode.
; RDI=source path, ESI=source dirfd, RDX=destination path, ECX=dest dirfd,
; R8D=AT_SYMLINK_FOLLOW|AT_EMPTY_PATH. No new inode or file backing.
ext4_snapshot_link:
    push rbx
    push r12
    push r13
    push r14
    push r15
    mov r12, rdx
    mov r13d, ecx
    mov r14, rdi
    mov r15d, esi
    mov ebx, r8d
    test ebx, LINUX_AT_EMPTY_PATH
    jz .source_path
    mov esi, 1
    call kernel_user_range_readable
    test eax, eax
    jz .fault
    cmp byte [r14], 0
    jne .source_path
    call kernel_user_caps_load
    bt rax, LINUX_CAP_DAC_READ_SEARCH
    jnc .missing
    movsxd rdi, r15d
    cmp rdi, LINUX_AT_FDCWD
    je .permission
    call kernel_user_fd_state
    test eax, eax
    jz .badfd
    and eax, LINUX_FD_TYPE_MASK
    test eax, LINUX_FD_EXT4_READ
    jnz .source_fd
    test eax, LINUX_FD_EVENTFD | LINUX_FD_PIPE_READ | LINUX_FD_PIPE_WRITE
    jnz .cross_device
    test eax, LINUX_FD_EXT4_DIR
    jnz .permission
    jmp .cross_device
.source_fd:
    and eax, LINUX_FD_PIPE_INDEX_MASK
    imul eax, eax, LINUX_EXT4_FD_SIZE
    lea rcx, [rel kernel_user_ext4_files]
    add rcx, rax
    cmp dword [rcx + LINUX_EXT4_FD_IN_USE], 1
    jne .badfd
    mov rax, [rcx + LINUX_EXT4_FD_NODE]
    jmp .source_ready
.source_path:
    mov rdi, r14
    mov esi, r15d
    xor edx, edx
    test ebx, 0x400
    setnz dl
    call ext4_root_path_lookup
    test edx, edx
    jnz .path_error
.source_ready:
    mov r14, rax
    cmp dword [r14 + EXT4_NODE.kind], 2
    je .permission
    cmp dword [r14 + EXT4_NODE.nlink], 0
    je .missing                      ; no resurrection of an unlinked inode
    cmp dword [r14 + EXT4_NODE.references], 0
    je .corrupt
    cmp dword [r14 + EXT4_NODE.nlink], 65000
    jae .too_many
    cmp dword [r14 + EXT4_NODE.references], -1
    je .too_many
    mov rdi, r12
    mov esi, r13d
    mov edx, 7
    call ext4_root_path_lookup
    test edx, edx
    jnz .path_error
    mov r15, rax
    mov rdi, r15
    call ext4_snapshot_rename_find
    test rax, rax
    js .done
    jnz .exists
    cmp byte [rel ext4_create_trailing], 0
    jne .missing
    mov rdi, r15
    xor esi, esi
    call ext4_mutation_permission
    test rax, rax
    jnz .done
    mov ebx, [rel ext4_create_name_length]
    lea edx, [rbx + 11]
    and edx, -4
    mov r9, [r15 + EXT4_NODE.data]
    mov r8d, [r15 + EXT4_NODE.size]
    add r8, r9
.record:
    cmp r9, r8
    jae .grow
    movzx r10d, word [r9 + 4]
    xor r11d, r11d
    cmp dword [r9], 0
    jne .active
    cmp byte [r9 + 7], 0xDE
    je .next
    jmp .space
.active:
    movzx r11d, byte [r9 + 6]
    add r11d, 11
    and r11d, -4
.space:
    mov eax, r10d
    sub eax, r11d
    cmp eax, edx
    jae .insert
.next:
    add r9, r10
    jmp .record
.grow:
    mov r12d, [r15 + EXT4_NODE.size]
    mov ecx, [rel ext4_namespace + EXT4_NAMESPACE.block_size]
    mov edx, EXT4_CACHE_BYTES
    lea esi, [r12 + rcx]
    cmp esi, edx
    ja .full
    mov rdi, r15
    call ext4_snapshot_resize
    test rax, rax
    jnz .done
    mov r9, [r15 + EXT4_NODE.data]
    add r9, r12
    mov eax, [rel ext4_namespace + EXT4_NAMESPACE.block_size]
    xor r11d, r11d
.insert:
    ; All checks and allocations succeeded. Publish the alias in place.
    test r11d, r11d
    jz .record_length
    mov [r9 + 4], r11w
    add r9, r11
.record_length:
    mov [r9 + 4], ax
    mov eax, [r14 + EXT4_NODE.inode]
    mov [r9], eax
    mov ecx, ebx
    mov [r9 + 6], cl
    mov eax, [r14 + EXT4_NODE.kind]
    imul eax, [rel ext4_namespace + EXT4_NAMESPACE.has_filetype]
    mov [r9 + 7], al
    lea rdi, [r9 + 8]
    lea rsi, [rel ext4_create_name]
    cld
    rep movsb
    inc dword [r14 + EXT4_NODE.nlink]
    inc dword [r14 + EXT4_NODE.references]
    mov byte [rel kernel_user_snapshot_dirty], 1
    mov rdi, r15
    call ext4_snapshot_touch_data_times
    mov rdi, r14
    call ext4_snapshot_touch_ctime
    xor eax, eax
    jmp .done
.path_error:
    cmp edx, 1
    je .corrupt
    jmp .done
.fault:
    mov rax, -LINUX_EFAULT
    jmp .done
.badfd:
    mov rax, -LINUX_EBADF
    jmp .done
.cross_device:
    mov rax, -LINUX_EXDEV
    jmp .done
.permission:
    mov rax, -LINUX_EPERM
    jmp .done
.missing:
    mov rax, -LINUX_ENOENT
    jmp .done
.exists:
    mov rax, -LINUX_EEXIST
    jmp .done
.too_many:
    mov rax, -LINUX_EMLINK
    jmp .done
.corrupt:
    mov rax, -LINUX_EIO
    jmp .done
.full:
    mov rax, -LINUX_ENOSPC
.done:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

; M412/M413: rename a file, symlink or directory without following its final name.
; RDI=old path, ESI=old dirfd, RDX=new path, ECX=new dirfd, R8D=NOREPLACE.
; Check both names before mutation. Retain the old record as a byte offset
; across a possible relocation of its parent.
ext4_snapshot_rename:
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 48
    mov [rsp], rdx
    mov [rsp + 8], ecx
    mov [rsp + 12], r8d
    mov qword [rsp + 16], 0          ; replaced row, if any
    mov qword [rsp + 40], 0          ; source directory's dotdot record
    mov edx, 7
    call ext4_root_path_lookup
    test edx, edx
    jnz .path_error
    mov r12, rax
    call .reject_dots
    test eax, eax
    jnz .busy
    mov rdi, r12
    call ext4_snapshot_rename_find
    test rax, rax
    js .done
    jz .missing
    mov r14, rax
    sub r14, [r12 + EXT4_NODE.data]
    mov esi, [rax]
    mov rdi, r12
    call ext4_user_find_row
    test rax, rax
    jz .corrupt
    mov r13, rax
    cmp dword [r13 + EXT4_NODE.kind], 2
    je .source_dir
    cmp byte [rel ext4_create_trailing], 0
    jne .notdir
    jmp .source_links
.source_dir:
    cmp dword [r13 + EXT4_NODE.inode], EXT4_ROOT_INODE
    je .busy
    cmp [r13 + EXT4_NODE.parent], r12
    jne .corrupt
    mov rdi, r13
    call ext4_user_materialize_row
    test rax, rax
    jnz .done
    xor edi, edi
    mov rsi, r13
    call ext4_validate_fd_directory
    test eax, eax
    jnz .corrupt
    ; The mount and mkdir both place dot and dotdot first. Validate the
    ; actual second record before retaining its address for commit.
    mov rax, [r13 + EXT4_NODE.data]
    movzx ecx, word [rax + 4]
    add rax, rcx
    mov edx, [r13 + EXT4_NODE.size]
    sub edx, ecx
    cmp edx, 12
    jb .corrupt
    cmp byte [rax + 6], 2
    jne .corrupt
    cmp word [rax + 8], '..'
    jne .corrupt
    mov ecx, [r12 + EXT4_NODE.inode]
    cmp [rax], ecx
    jne .corrupt
    mov [rsp + 40], rax
.source_links:
    cmp dword [r13 + EXT4_NODE.nlink], 0
    je .corrupt
    cmp dword [r13 + EXT4_NODE.references], 0
    je .corrupt
    mov rdi, [rsp]
    mov esi, [rsp + 8]
    mov edx, 7
    call ext4_root_path_lookup
    test edx, edx
    jnz .path_error
    mov r15, rax
    call .reject_dots
    test eax, eax
    jnz .busy
    cmp qword [rsp + 40], 0
    jne .ancestry
    cmp byte [rel ext4_create_trailing], 0
    jne .notdir
    jmp .destination
.ancestry:
    ; A directory cannot become its own ancestor. Bound the walk even
    ; if the internal parent chain is corrupt.
    mov rax, r15
    mov ecx, EXT4_CACHE_MAX_NODES
.ancestor:
    cmp rax, r13
    je .invalid
    cmp dword [rax + EXT4_NODE.kind], 2
    jne .notdir
    cmp dword [rax + EXT4_NODE.inode], EXT4_ROOT_INODE
    je .destination
    mov rax, [rax + EXT4_NODE.parent]
    test rax, rax
    jz .corrupt
    dec ecx
    jnz .ancestor
    jmp .corrupt
.destination:
    mov rdi, r15
    call ext4_snapshot_rename_find
    test rax, rax
    js .done
    jz .find_space
    cmp dword [rsp + 12], 0
    jne .exists
    mov [rsp + 24], rax              ; destination record
    mov esi, [rax]
    mov rdi, r15
    call ext4_user_find_row
    test rax, rax
    jz .corrupt
    cmp rax, r13                     ; hard-link aliases: successful no-op
    je .success
    mov [rsp + 16], rax
    call .authorize_source
    test rax, rax
    jnz .done
    mov rdi, r15
    mov rsi, [rsp + 16]
    call ext4_mutation_permission
    test rax, rax
    jnz .done
    mov rax, [rsp + 16]
    cmp qword [rsp + 40], 0
    jne .replace_directory
    cmp dword [rax + EXT4_NODE.kind], 2
    je .isdir
    jmp .replace_links
.replace_directory:
    cmp dword [rax + EXT4_NODE.kind], 2
    jne .notdir
    mov [rsp + 16], rax
    mov rdi, rax
    call ext4_user_materialize_row
    test rax, rax
    jnz .done
    xor edi, edi
    mov rsi, [rsp + 16]
    call ext4_validate_fd_directory
    test eax, eax
    jnz .corrupt
    mov rax, [rsp + 16]
    mov r8, [rax + EXT4_NODE.data]
    mov r9d, [rax + EXT4_NODE.size]
    add r9, r8
.empty_scan:
    cmp r8, r9
    jae .replace_links
    cmp dword [r8], 0
    je .empty_next
    cmp byte [r8 + 6], 1
    jne .empty_dotdot
    cmp byte [r8 + 8], '.'
    je .empty_next
    jmp .notempty
.empty_dotdot:
    cmp byte [r8 + 6], 2
    jne .notempty
    cmp word [r8 + 8], '..'
    jne .notempty
.empty_next:
    movzx ecx, word [r8 + 4]
    add r8, rcx
    jmp .empty_scan
.replace_links:
    cmp dword [rax + EXT4_NODE.nlink], 0
    je .corrupt
    cmp dword [rax + EXT4_NODE.references], 0
    je .corrupt
    mov [rsp + 16], rax
    mov r9, [rsp + 24]
    jmp .publish
.find_space:
    call .authorize_source
    test rax, rax
    jnz .done
    mov rdi, r15
    xor esi, esi
    call ext4_mutation_permission
    test rax, rax
    jnz .done
    ; A move to a new parent adds one directory link unless replacing
    ; another directory. Do not mutate anything on overflow.
    cmp qword [rsp + 40], 0
    je .space_ready
    cmp r12, r15
    je .space_ready
    cmp dword [r15 + EXT4_NODE.nlink], -1
    je .full
.space_ready:
    mov ebx, [rel ext4_create_name_length]
    lea edx, [rbx + 11]
    and edx, -4
    cmp r12, r15
    jne .scan_start
    mov r9, [r12 + EXT4_NODE.data]
    add r9, r14
    movzx eax, word [r9 + 4]
    cmp eax, edx
    jae .publish                    ; rename in place if the record fits
.scan_start:
    mov r9, [r15 + EXT4_NODE.data]
    mov r8d, [r15 + EXT4_NODE.size]
    add r8, r9
.record:
    cmp r9, r8
    jae .grow
    movzx r10d, word [r9 + 4]
    xor r11d, r11d
    cmp dword [r9], 0
    jne .active
    cmp byte [r9 + 7], 0xDE
    je .next
    jmp .space
.active:
    movzx r11d, byte [r9 + 6]
    add r11d, 11
    and r11d, -4
.space:
    mov eax, r10d
    sub eax, r11d
    cmp eax, edx
    jae .insert
.next:
    add r9, r10
    jmp .record
.grow:
    mov eax, [r15 + EXT4_NODE.size]
    mov [rsp + 32], rax
    mov ecx, [rel ext4_namespace + EXT4_NAMESPACE.block_size]
    mov edx, EXT4_CACHE_BYTES
    lea esi, [rax + rcx]
    cmp esi, edx
    ja .full
    mov rdi, r15
    call ext4_snapshot_resize
    test rax, rax
    jnz .done
    mov r9, [r15 + EXT4_NODE.data]
    add r9, [rsp + 32]
    mov eax, [rel ext4_namespace + EXT4_NAMESPACE.block_size]
    xor r11d, r11d
.insert:
    ; All checks succeeded. Initialize a split/reused record or new block.
    test r11d, r11d
    jz .record_length
    mov [r9 + 4], r11w
    add r9, r11
.record_length:
    mov [r9 + 4], ax
.publish:
    mov rsi, [r12 + EXT4_NODE.data]
    add rsi, r14
    mov r10, [rsp + 16]
    test r10, r10
    jz .publish_source
    dec dword [r10 + EXT4_NODE.nlink]
    dec dword [r10 + EXT4_NODE.references]
    cmp dword [r10 + EXT4_NODE.kind], 2
    jne .replacement_entry
    mov dword [r10 + EXT4_NODE.nlink], 0
    dec dword [r15 + EXT4_NODE.nlink]
.replacement_entry:
    cmp [r10 + EXT4_NODE.parent], r15
    jne .publish_source
    mov rax, r9
    sub rax, [r15 + EXT4_NODE.data]
    inc rax
    cmp [r10 + EXT4_NODE.entry_cookie], rax
    jne .publish_source
    mov qword [r10 + EXT4_NODE.entry_cookie], 0
.publish_source:
    mov rax, [rsp + 40]
    test rax, rax
    jz .publish_name
    cmp r12, r15
    je .publish_name
    dec dword [r12 + EXT4_NODE.nlink]
    inc dword [r15 + EXT4_NODE.nlink]
    mov ecx, [r15 + EXT4_NODE.inode]
    mov [rax], ecx                   ; on-directory dotdot matches row parent
.publish_name:
    mov eax, [r13 + EXT4_NODE.inode]
    mov [r9], eax
    mov ecx, [rel ext4_create_name_length]
    mov [r9 + 6], cl
    mov eax, [r13 + EXT4_NODE.kind]
    imul eax, [rel ext4_namespace + EXT4_NAMESPACE.has_filetype]
    mov [r9 + 7], al
    cmp qword [r13 + EXT4_NODE.entry_cookie], 0
    je .canonical
    cmp [r13 + EXT4_NODE.parent], r12
    jne .clear_old
    mov rax, rsi
    sub rax, [r12 + EXT4_NODE.data]
    inc rax
    cmp [r13 + EXT4_NODE.entry_cookie], rax
    jne .clear_old
.canonical:
    mov [r13 + EXT4_NODE.parent], r15
    mov rax, r9
    sub rax, [r15 + EXT4_NODE.data]
    inc rax
    mov [r13 + EXT4_NODE.entry_cookie], rax
.clear_old:
    cmp rsi, r9
    je .copy_name
    mov dword [rsi], 0
    mov word [rsi + 6], 0
.copy_name:
    lea rdi, [r9 + 8]
    lea rsi, [rel ext4_create_name]
    cld
    rep movsb
    mov byte [rel kernel_user_snapshot_dirty], 1
    mov rdi, r12
    call ext4_snapshot_touch_data_times
    cmp r12, r15
    je .touch_source
    mov rdi, r15
    call ext4_snapshot_touch_data_times
.touch_source:
    mov rdi, r13
    call ext4_snapshot_touch_ctime
    mov rdi, [rsp + 16]
    test rdi, rdi
    jz .success
    call ext4_snapshot_touch_ctime
.success:
    xor eax, eax
    jmp .done
.path_error:
    cmp edx, 1
    je .corrupt
    cmp rax, -LINUX_EEXIST          ; all-slash parent lookup
    je .busy
    jmp .done
.missing:
    mov rax, -LINUX_ENOENT
    jmp .done
.notdir:
    mov rax, -LINUX_ENOTDIR
    jmp .done
.isdir:
    mov rax, -LINUX_EISDIR
    jmp .done
.busy:
    mov rax, -LINUX_EBUSY
    jmp .done
.exists:
    mov rax, -LINUX_EEXIST
    jmp .done
.invalid:
    mov rax, -LINUX_EINVAL
    jmp .done
.notempty:
    mov rax, -LINUX_ENOTEMPTY
    jmp .done
.corrupt:
    mov rax, -LINUX_EIO
    jmp .done
.full:
    mov rax, -LINUX_ENOSPC
.done:
    add rsp, 48
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret
.authorize_source:
    sub rsp, 8
    mov rdi, r12
    mov rsi, r13
    call ext4_mutation_permission
    test rax, rax
    jnz .source_authorized
    cmp r12, r15
    je .source_authorized
    cmp dword [r13 + EXT4_NODE.kind], 2
    jne .source_authorized
    ; Moving a directory across parents changes its dotdot entry.
    mov rdi, r13
    mov esi, 2
    xor edx, edx
    call ext4_node_permission
.source_authorized:
    add rsp, 8
    ret
.reject_dots:
    xor eax, eax
    cmp word [rel ext4_create_name], '.'
    je .dot
    cmp word [rel ext4_create_name], '..'
    jne .not_dot
    cmp byte [rel ext4_create_name + 2], 0
    jne .not_dot
.dot:
    inc eax
.not_dot:
    ret

; M407: resolve the private basename without following its final symlink,
; require an empty directory, then detach its parent record. Node/backing
; remain pinned for existing descriptions and cwd. RDI=parent.
ext4_snapshot_rmdir:
    push r12
    push r13
    push r14
    sub rsp, 16
    mov r12, rdi
    cmp dword [r12 + EXT4_NODE.kind], 2
    jne .notdir
    lea rdx, [rel ext4_create_name]
    cmp word [rdx], '.'
    je .invalid
    cmp word [rdx], '..'
    jne .lookup
    cmp byte [rdx + 2], 0
    je .notempty
.lookup:
    mov rdi, r12
    call ext4_user_materialize_row
    test rax, rax
    jnz .done
    lea rdi, [rel ext4_namespace]
    mov rsi, r12
    xor ecx, ecx
    lea r8, [rel ext4_path_scratch]
    mov r9, rsp
    call ext4_user_private_lookup
    test eax, eax
    jnz .lookup_error
    mov r13, [rsp]
    cmp dword [r13 + EXT4_NODE.kind], 2
    jne .notdir
    cmp dword [r13 + EXT4_NODE.inode], EXT4_ROOT_INODE
    je .busy
    cmp dword [r12 + EXT4_NODE.nlink], 0
    je .corrupt
    mov rdi, r12
    mov rsi, r13
    call ext4_mutation_permission
    test rax, rax
    jnz .done
    mov rdi, r13
    call ext4_user_materialize_row
    test rax, rax
    jnz .done
    mov r8, [r13 + EXT4_NODE.data]
    mov r9d, [r13 + EXT4_NODE.size]
    add r9, r8
.scan:
    cmp r8, r9
    jae .empty
    movzx ecx, word [r8 + 4]
    cmp ecx, 8
    jb .corrupt
    lea r10, [r8 + rcx]
    cmp r10, r9
    ja .corrupt
    cmp dword [r8], 0
    je .next
    cmp byte [r8 + 6], 1
    jne .dotdot
    cmp byte [r8 + 8], '.'
    je .next
    jmp .notempty
.dotdot:
    cmp byte [r8 + 6], 2
    jne .notempty
    cmp word [r8 + 8], '..'
    jne .notempty
.next:
    mov r8, r10
    jmp .scan
.empty:
    mov rdi, r12
    mov rsi, r13
    mov edx, 2
    call ext4_snapshot_unlink
    jmp .done
.lookup_error:
    neg rax
    jmp .done
.notdir:
    mov rax, -LINUX_ENOTDIR
    jmp .done
.invalid:
    mov rax, -LINUX_EINVAL
    jmp .done
.notempty:
    mov rax, -LINUX_ENOTEMPTY
    jmp .done
.busy:
    mov rax, -LINUX_EBUSY
    jmp .done
.corrupt:
    mov rax, -LINUX_EIO
.done:
    add rsp, 16
    pop r14
    pop r13
    pop r12
    ret

; M408: locate the first detached inode that no descriptor, cwd, or
; directory's parent pointer can still reach. Return its stable row or zero.
; The caller overwrites it only after all creation checks pass. No movement
; of other rows or early mutation; the original backing remains reserved.
ext4_snapshot_reusable_row:
    lea rdi, [rel ext4_namespace]
    mov r9d, [rdi + EXT4_NAMESPACE.count]
    lea r8, [rdi + EXT4_NAMESPACE.nodes]
.row:
    test r9d, r9d
    jz .none
    cmp dword [r8 + EXT4_NODE.inode], 0
    je .found                         ; reclaimed unbacked slot
    cmp dword [r8 + EXT4_NODE.inode], 11
    jb .next
    cmp dword [r8 + EXT4_NODE.nlink], 0
    jne .next
    cmp [rel kernel_user_cwd_node], r8
    je .next
    ; Fixed directory and regular-file description partitions have
    ; different node pointer offsets.
    lea r10, [rel kernel_user_ext4_files]
    mov ecx, LINUX_EXT4_DIR_FD_COUNT
.dir_fd:
    cmp dword [r10 + LINUX_EXT4_FD_IN_USE], 0
    je .dir_next
    cmp [r10 + LINUX_EXT4_FD_DIR_NODE], r8
    je .next
.dir_next:
    add r10, LINUX_EXT4_FD_SIZE
    dec ecx
    jnz .dir_fd
    mov ecx, LINUX_EXT4_FILE_FD_COUNT
.file_fd:
    cmp dword [r10 + LINUX_EXT4_FD_IN_USE], 0
    je .file_next
    cmp [r10 + LINUX_EXT4_FD_NODE], r8
    je .next
.file_next:
    add r10, LINUX_EXT4_FD_SIZE
    dec ecx
    jnz .file_fd
    ; A detached descendant can still walk "..". Keep its ancestors
    ; until the descendant itself has been reused.
    cmp dword [r8 + EXT4_NODE.kind], 2
    jne .found
    mov ecx, [rdi + EXT4_NAMESPACE.count]
    lea r10, [rdi + EXT4_NAMESPACE.nodes]
.child:
    cmp r10, r8
    je .child_next
    cmp dword [r10 + EXT4_NODE.kind], 2
    jne .child_next
    cmp [r10 + EXT4_NODE.parent], r8
    je .next
.child_next:
    add r10, EXT4_NODE_size
    dec ecx
    jnz .child
.found:
    mov rax, r8
    ret
.next:
    add r8, EXT4_NODE_size
    dec r9d
    jmp .row
.none:
    xor eax, eax
    ret

; M403/M406: RDI=parent directory, ESI=creation mode, EDX=kind (1/2).
; Basename in private buffer. Return a pinned new row or negative errno.
; Reuse record slack first; expansion preserves rows and byte cookies.
ext4_snapshot_create:
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 64
    mov [rsp + 48], edx             ; requested kind
    mov dword [rsp + 52], 0          ; required child reservation
    mov qword [rsp + 32], 0           ; new child backing (if needed)
    lea r12, [rel ext4_namespace]
    mov r13, rdi
    mov r14d, esi
    and r14d, 0o777
    cmp edx, 1
    je .create_kind
    mov ecx, [r12 + EXT4_NAMESPACE.block_size]
    mov eax, ecx
    cmp edx, 2
    je .child_capacity
    mov eax, [rel ext4_symlink_target_length]
    lea eax, [rax + rcx - 1]
    neg ecx
    and eax, ecx
.child_capacity:
    mov [rsp + 52], eax
.create_kind:
    cmp dword [r13 + EXT4_NODE.kind], 2
    jne .notdir
    cmp dword [r13 + EXT4_NODE.nlink], 0
    je .detached
    mov rdi, r13
    call ext4_user_materialize_row
    test rax, rax
    jnz .done
    ; Do not duplicate a final dangling symlink (target creation is deferred).
    mov rdi, r12
    mov rsi, r13
    lea rdx, [rel ext4_create_name]
    xor ecx, ecx
    lea r8, [rel ext4_path_scratch]
    mov r9, rsp
    call ext4_user_private_lookup
    cmp eax, LINUX_ENOENT
    je .find_inode
    test eax, eax
    jnz .lookup_error
    mov eax, LINUX_ENOENT
    cmp dword [rsp + 48], 1
    je .lookup_error
    mov eax, LINUX_EEXIST
.lookup_error:
    neg rax
    jmp .done
.find_inode:
    mov rdi, r13
    xor esi, esi
    call ext4_mutation_permission
    test rax, rax
    jnz .done
    ; Select a reclaimable row but do not change it until all creation
    ; checks (including parent relocation) have succeeded.
    call ext4_snapshot_reusable_row
    mov [rsp + 16], rax
    mov dword [rsp + 24], 0
    test rax, rax
    jz .fresh_slot
    ; Reuse the row's existing reservation, including truncated capacity.
    mov rdx, rax
    lea rcx, [r12 + EXT4_NAMESPACE.nodes]
    sub rdx, rcx
    shr rdx, 6
    lea rcx, [rel ext4_snapshot_capacities]
    mov edx, [rcx + rdx * 4]
    test edx, edx
    jnz .save_capacity
    ; An unmaterialized detached row owns no arena reservation.
    cmp qword [rax + EXT4_NODE.data], 0
    je .save_capacity
    mov edx, [rax + EXT4_NODE.size]
    mov ecx, [r12 + EXT4_NAMESPACE.block_size]
    lea edx, [rdx + rcx - 1]
    neg ecx
    and edx, ecx
.save_capacity:
    mov [rsp + 24], edx
    jmp .slot_ready
.fresh_slot:
    cmp dword [r12 + EXT4_NAMESPACE.count], EXT4_CACHE_MAX_NODES
    jae .full
.slot_ready:
    mov eax, [rsp + 48]
    mov [rsp], eax
    cmp eax, 2
    jne .scan_inode_start
    cmp dword [r13 + EXT4_NODE.nlink], -1
    je .full
.scan_inode_start:
    mov rax, [rsp + 16]
    test rax, rax
    jz .fresh_inode
    mov r15d, [rax + EXT4_NODE.inode]
    test r15d, r15d
    jnz .find_record
.fresh_inode:
    mov r15d, 11
.inode_scan:
    cmp r15d, [r12 + EXT4_NAMESPACE.inode_count]
    ja .full
    mov rdi, r12
    mov esi, r15d
    call ext4_namespace_find
    test rax, rax
    jnz .inode_occupied
    cmp byte [rel ext4_namespace_sparse], 0
    je .find_record
    mov rdi, r12
    mov esi, r15d
    call ext4_user_inode_referenced
    test eax, eax
    jz .find_record
.inode_occupied:
    inc r15d
    jnz .inode_scan
    jmp .full
.find_record:
    mov ebx, [rel ext4_create_name_length]
    lea edx, [rbx + 11]
    and edx, -4
    mov r9, [r13 + EXT4_NODE.data]
    mov r8d, [r13 + EXT4_NODE.size]
    add r8, r9
.record:
    cmp r9, r8
    jae .grow_directory
    movzx r10d, word [r9 + 4]
    xor r11d, r11d
    cmp dword [r9], 0
    jne .active
    cmp byte [r9 + 7], 0xDE
    je .next
    jmp .space
.active:
    movzx r11d, byte [r9 + 6]
    add r11d, 11
    and r11d, -4
.space:
    mov eax, r10d
    sub eax, r11d
    cmp eax, edx
    jae .insert
.next:
    add r9, r10
    jmp .record
.grow_directory:
    ; M404: append exactly one block, subject to the directory and arena caps.
    ; No further allocation or failure is possible after successful resize.
    mov eax, [r13 + EXT4_NODE.size]
    mov [rsp + 8], rax
    mov ecx, [r12 + EXT4_NAMESPACE.block_size]
    mov edx, EXT4_CACHE_BYTES
    lea esi, [rax + rcx]
    cmp esi, edx
    ja .full
    ; Plan parent growth and any child backing before publishing either.
    xor edx, edx
    mov ecx, [rsp + 52]
    cmp [rsp + 24], ecx
    jae .plan_growth
    mov edx, ecx
.plan_growth:
    mov [rsp + 40], rsi
    mov rdi, r13
    call ext4_snapshot_plan_directory
    test eax, eax
    jz .full
    mov rsi, [rsp + 40]
.resize_parent:
    mov rdi, r13
    call ext4_snapshot_resize
    test rax, rax
    jnz .done
    mov r9, [r13 + EXT4_NODE.data]
    add r9, [rsp + 8]
    mov eax, [r12 + EXT4_NAMESPACE.block_size]
    xor r11d, r11d
.insert:
    ; Allocate child backing before publishing the name. The plan above
    ; guarantees success after any parent relocation.
    mov edi, [rsp + 52]
    cmp [rsp + 24], edi
    jae .insert_ready
    push rax
    push r9
    push r11
    sub rsp, 8
    call ext4_snapshot_allocate_growth
    add rsp, 8
    mov [rsp + 56], rax              ; original rsp + 32
    pop r11
    pop r9
    pop rax
    cmp qword [rsp + 32], 0
    je .full
.insert_ready:
    ; All resource and name checks succeeded. Publish an empty inode and
    ; split/reuse the selected record or initialize the new block.
    test r11d, r11d
    jz .new_record
    mov [r9 + 4], r11w
    add r9, r11
.new_record:
    mov [r9], r15d
    mov [r9 + 4], ax
    mov [r9 + 6], bl
    mov eax, [rsp]
    imul eax, [r12 + EXT4_NAMESPACE.has_filetype]
    mov [r9 + 7], al
    lea rdi, [r9 + 8]
    lea rsi, [rel ext4_create_name]
    mov ecx, ebx
    cld
    rep movsb
    mov rax, [rsp + 16]
    test rax, rax
    jz .append_row
    ; Keep the unpinned row's reservation. The new logical file is empty;
    ; resize zeroes every byte before exposing it to the replacement file.
    mov rdx, rax
    lea rcx, [r12 + EXT4_NAMESPACE.nodes]
    sub rdx, rcx
    shr rdx, 6
    lea rcx, [rel ext4_snapshot_capacities]
    mov edi, [rsp + 24]
    mov [rcx + rdx * 4], edi
    jmp .initialize_row
.append_row:
    mov eax, [r12 + EXT4_NAMESPACE.count]
    shl rax, 6
    lea rax, [r12 + EXT4_NAMESPACE.nodes + rax]
    inc dword [r12 + EXT4_NAMESPACE.count]
.initialize_row:
    ; Fresh or reused rows must never expose the previous inode's timestamps.
    mov rdx, rax
    lea rcx, [r12 + EXT4_NAMESPACE.nodes]
    sub rdx, rcx
    shr rdx, 6
    imul edx, EXT4_NODE_TIMES_SIZE
    lea rdx, [r12 + EXT4_NAMESPACE.times + rdx]
    xor ecx, ecx
    mov [rdx], rcx
    mov [rdx + 8], rcx
    mov [rdx + 16], rcx
    mov [rdx + 24], rcx
    mov [rdx + 32], rcx
    mov [rdx + 40], rcx
    mov [rax + EXT4_NODE.inode], r15d
    mov edx, [rel kernel_user_umask_xor]
    xor edx, LINUX_DEFAULT_UMASK
    not edx
    and r14d, edx
    and r14d, 0o777
    or r14d, EXT4_S_IFREG
    cmp dword [rsp], 2
    jne .mode_ready
    and r14d, 0o777
    or r14d, 0o040000
.mode_ready:
    cmp dword [rsp], 7
    jne .store_mode
    mov r14d, 0o120777              ; symlink mode ignores umask
.store_mode:
    mov [rax + EXT4_NODE.mode], r14d
    mov rdx, [rel kernel_user_fsids]
    mov [rax + EXT4_NODE.uid], rdx
    ; Linux grpid inheritance for a set-group-ID parent. The new directory
    ; inherits the bit independently of the caller's group or umask.
    test dword [r13 + EXT4_NODE.mode], 0o2000
    jz .creation_owner_ready
    mov edx, [r13 + EXT4_NODE.gid]
    mov [rax + EXT4_NODE.gid], edx
    cmp dword [rsp], 2
    jne .creation_owner_ready
    or dword [rax + EXT4_NODE.mode], 0o2000
.creation_owner_ready:
    mov dword [rax + EXT4_NODE.nlink], 1
    mov dword [rax + EXT4_NODE.size], 0
    mov qword [rax + EXT4_NODE.blocks], 0
    cmp dword [rsp + 24], 0
    jne .keep_backing
    mov rdx, [r12 + EXT4_NAMESPACE.arena]
    mov [rax + EXT4_NODE.data], rdx
.keep_backing:
    mov [rax + EXT4_NODE.parent], r13
    mov rdx, r9
    sub rdx, [r13 + EXT4_NODE.data]
    inc rdx
    mov [rax + EXT4_NODE.entry_cookie], rdx
    mov edx, [rsp]
    mov [rax + EXT4_NODE.kind], edx
    mov dword [rax + EXT4_NODE.references], 1
    cmp edx, 1
    je .publish_created
    ; Commit the child reservation. If it supersedes a smaller retained
    ; range, release that range only now, after both allocations succeeded.
    mov r8, rax
    mov ecx, [rsp + 52]
    cmp [rsp + 24], ecx
    jae .capacity_ready
    mov rdi, [r8 + EXT4_NODE.data]
    mov eax, [rsp + 24]
    test eax, eax
    jz .new_backing
    sub rdi, [r12 + EXT4_NAMESPACE.arena]
    bsf ecx, [r12 + EXT4_NAMESPACE.block_size]
    shr rdi, cl
    shr eax, cl
    lea rdx, [rel ext4_snapshot_free_blocks]
    add rdi, rdx
    mov ecx, eax
    mov al, 1
    cld
    rep stosb
.new_backing:
    mov rdi, [rsp + 32]
    mov [r8 + EXT4_NODE.data], rdi
    mov ecx, [rsp + 52]
    mov [rsp + 24], ecx
.capacity_ready:
    mov rax, r8
    lea rdx, [r12 + EXT4_NAMESPACE.nodes]
    sub rax, rdx
    shr rax, 6
    lea rdx, [rel ext4_snapshot_capacities]
    mov ecx, [rsp + 24]
    mov [rdx + rax * 4], ecx
    cmp dword [rsp], 7
    je .initialize_symlink
    ; Initialize the child's dot records. No on-disk checksum tail.
    mov ecx, [r12 + EXT4_NAMESPACE.block_size]
    mov [r8 + EXT4_NODE.size], ecx
    mov eax, ecx
    shr eax, 9
    mov [r8 + EXT4_NODE.blocks], rax
    mov dword [r8 + EXT4_NODE.nlink], 2
    inc dword [r13 + EXT4_NODE.nlink]
    mov rdi, [r8 + EXT4_NODE.data]
    mov r9, rdi
    xor eax, eax
    cld
    rep stosb
    mov [r9], r15d
    mov word [r9 + 4], 12
    mov byte [r9 + 6], 1
    mov eax, [r12 + EXT4_NAMESPACE.has_filetype]
    shl eax, 1
    mov [r9 + 7], al
    mov byte [r9 + 8], '.'
    mov edx, [r13 + EXT4_NODE.inode]
    mov [r9 + 12], edx
    mov edx, [r12 + EXT4_NAMESPACE.block_size]
    sub edx, 12
    mov [r9 + 16], dx
    mov byte [r9 + 18], 2
    mov [r9 + 19], al
    mov word [r9 + 20], '..'
    mov rax, r8
    jmp .publish_created
.initialize_symlink:
    mov ecx, [rel ext4_symlink_target_length]
    mov [r8 + EXT4_NODE.size], ecx
    mov eax, [rsp + 52]
    shr eax, 9
    mov [r8 + EXT4_NODE.blocks], rax
    mov rdi, [r8 + EXT4_NODE.data]
    lea rsi, [rel ext4_symlink_target]
    cld
    rep movsb
    mov rax, r8
.publish_created:
    mov byte [rel kernel_user_snapshot_dirty], 1
    mov r15, rax                    ; retain the returned row
    mov rdi, r13
    call ext4_snapshot_touch_data_times
    mov rdi, r15
    call ext4_snapshot_touch_new_times
    mov rax, r15
    jmp .done
.detached:
    mov rax, -LINUX_ENOENT
    jmp .done
.notdir:
    mov rax, -LINUX_ENOTDIR
    jmp .done
.full:
    mov rax, -LINUX_ENOSPC
.done:
    add rsp, 64
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

; M410: allocate a whole-block range for relocation, preferring the first
; contiguous abandoned run. RDI=rounded bytes, RAX=address or zero.
; Free-map bytes are indexed by filesystem block (minimum 1024 bytes).
; Only superseded reservations are marked free; live rows are never moved.
ext4_snapshot_allocate_growth:
    lea rsi, [rel ext4_namespace]
    mov r8d, edi
    bsf ecx, [rsi + EXT4_NAMESPACE.block_size]
    mov r9d, edi
    shr r9d, cl
    mov r10d, [rsi + EXT4_NAMESPACE.used]
    shr r10d, cl
    lea r11, [rel ext4_snapshot_free_blocks]
    xor eax, eax
    xor edx, edx
.scan:
    cmp eax, r10d
    jae .tail
    cmp byte [r11 + rax], 0
    je .reset
    inc edx
    cmp edx, r9d
    je .found
    jmp .next
.reset:
    xor edx, edx
.next:
    inc eax
    jmp .scan
.found:
    sub eax, edx
    inc eax
    lea rdi, [r11 + rax]
    shl eax, cl
    mov r8d, eax
    mov ecx, r9d
    xor eax, eax
    cld
    rep stosb
    mov eax, r8d
    add rax, [rsi + EXT4_NAMESPACE.arena]
    ret
.tail:
    mov eax, [rsi + EXT4_NAMESPACE.used]
    lea edx, [rax + r8]
    cmp edx, [rsi + EXT4_NAMESPACE.capacity]
    ja .full
    mov [rsi + EXT4_NAMESPACE.used], edx
    add rax, [rsi + EXT4_NAMESPACE.arena]
    ret
.full:
    xor eax, eax
    ret

; M411: RDI=parent row, ESI=new size, EDX=child reservation bytes or 0.
; Simulate the real allocation order on the live map, then restore every
; byte and the high-water mark. Single bootstrap process, no concurrent
; arena mutation. No namespace row or data is written during the plan.
; EAX=1 if both reservations fit, 0 otherwise.
ext4_snapshot_plan_directory:
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 16
    mov r12, rdi
    mov r13d, esi
    mov r14d, edx
    lea r15, [rel ext4_namespace]
    mov ebx, [r15 + EXT4_NAMESPACE.used]
    lea rsi, [rel ext4_snapshot_free_blocks]
    lea rdi, [rel ext4_snapshot_plan_blocks]
    mov ecx, EXT4_CACHE_BYTES / 1024
    cld
    rep movsb
    mov rax, r12
    lea rcx, [r15 + EXT4_NAMESPACE.nodes]
    sub rax, rcx
    shr rax, 6
    lea rcx, [rel ext4_snapshot_capacities]
    mov eax, [rcx + rax * 4]
    test eax, eax
    jnz .capacity
    mov eax, [r12 + EXT4_NODE.size] ; directory size is block-aligned
.capacity:
    mov [rsp], eax
    cmp r13d, eax
    jbe .child
    mov edi, r13d
    call ext4_snapshot_allocate_growth
    test rax, rax
    jz .fail
    ; Actual parent relocation releases its old backing before the child
    ; allocation. Include that newly available range in the simulation.
    mov eax, [rsp]
    test eax, eax
    jz .child
    mov rdx, [r12 + EXT4_NODE.data]
    sub rdx, [r15 + EXT4_NAMESPACE.arena]
    bsf ecx, [r15 + EXT4_NAMESPACE.block_size]
    shr eax, cl
    shr rdx, cl
    lea rdi, [rel ext4_snapshot_free_blocks]
    add rdi, rdx
    mov ecx, eax
    mov al, 1
    rep stosb
.child:
    test r14d, r14d
    jz .success
    mov edi, r14d
    call ext4_snapshot_allocate_growth
    test rax, rax
    jz .fail
.success:
    mov r14d, 1
    jmp .restore
.fail:
    xor r14d, r14d
.restore:
    mov [r15 + EXT4_NAMESPACE.used], ebx
    lea rsi, [rel ext4_snapshot_plan_blocks]
    lea rdi, [rel ext4_snapshot_free_blocks]
    mov ecx, EXT4_CACHE_BYTES / 1024
    cld
    rep movsb
    mov eax, r14d
    add rsp, 16
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

; M402/M404/M410: RDI=pinned node, RSI=new logical size (unsigned).
; Directories are grown only by the creation routine, which initializes the new record.
; Return RAX=0 or -ENOSPC; preserves all callee-saved registers.
; Track block-rounded capacity separately from logical size. Superseded
; reservations become reusable only after a distinct destination is secured.
ext4_snapshot_resize:
    cmp rsi, EXT4_CACHE_BYTES
    ja .full
    mov r8, rdi
    mov r9, rsi
    mov eax, [r8 + EXT4_NODE.size]
    cmp r9, rax
    je .unchanged
    lea r11, [rel ext4_namespace]
    mov rax, r8
    lea rdx, [r11 + EXT4_NAMESPACE.nodes]
    sub rax, rdx
    shr rax, 6                         ; EXT4_NODE_size is asserted as 64
    lea r10, [rel ext4_snapshot_capacities]
    lea r10, [r10 + rax * 4]
    mov ecx, [r10]
    test ecx, ecx
    jnz .capacity_known
    mov eax, [r8 + EXT4_NODE.size]
    mov edx, [r11 + EXT4_NAMESPACE.block_size]
    lea ecx, [rax + rdx - 1]
    neg edx
    and ecx, edx
.capacity_known:
    cmp r9, rcx
    jbe .reuse
    mov edx, [r11 + EXT4_NAMESPACE.block_size]
    lea eax, [r9 + rdx - 1]
    neg edx
    and eax, edx                       ; required new reservation
    push rcx                         ; old reserved capacity
    push rax                         ; new reserved capacity
    push r8
    push r9
    push r10
    push r11
    sub rsp, 8
    mov edi, eax
    call ext4_snapshot_allocate_growth
    add rsp, 8
    pop r11
    pop r10
    pop r9
    pop r8
    mov rdi, rax
    pop rax
    pop rcx
    test rdi, rdi
    jz .full
    ; No error or other allocation is possible beyond this point.
    mov [r10], eax
    mov rsi, [r8 + EXT4_NODE.data]
    mov [r8 + EXT4_NODE.data], rdi
    test ecx, ecx
    jz .copy_old
    ; The destination is disjoint. Release the old reservation into
    ; the free map; its bytes remain intact until the copy completes.
    push rdi
    push rsi
    mov eax, ecx
    mov rdx, rsi
    sub rdx, [r11 + EXT4_NAMESPACE.arena]
    bsf ecx, [r11 + EXT4_NAMESPACE.block_size]
    shr eax, cl
    shr rdx, cl
    lea rdi, [rel ext4_snapshot_free_blocks]
    add rdi, rdx
    mov ecx, eax
    mov al, 1
    cld
    rep stosb
    pop rsi
    pop rdi
.copy_old:
    mov ecx, [r8 + EXT4_NODE.size]
    cld
    rep movsb
    ; Canonical entry cookies remain stable across directory relocation.
    jmp .zero_growth
.reuse:
    mov [r10], ecx
.zero_growth:
    mov eax, [r8 + EXT4_NODE.size]
    cmp r9, rax
    jbe .publish
    mov rdi, [r8 + EXT4_NODE.data]
    add rdi, rax
    mov rcx, r9
    sub rcx, rax
    xor eax, eax
    cld
    rep stosb
.publish:
    ; Preflight determines whether the final size change can be persisted.
    ; Namespace mutations remain volatile.
    cmp byte [rel kernel_user_snapshot_dirty], 1
    je .volatile_resize
    cmp dword [r8 + EXT4_NODE.kind], 1
    jne .volatile_resize
.eligible_resize:
    mov [r8 + EXT4_NODE.size], r9d
    lea rax, [r11 + EXT4_NAMESPACE.nodes]
    mov rdx, r8
    sub rdx, rax
    shr rdx, 6
    lea rax, [rel ext4_snapshot_dirty_rows]
    or byte [rax + rdx], 1
    mov byte [rel kernel_user_snapshot_dirty], 2
    jmp .touch_resize
.volatile_resize:
    mov [r8 + EXT4_NODE.size], r9d
    mov ecx, [r11 + EXT4_NAMESPACE.block_size]
    lea eax, [r9 + rcx - 1]
    neg ecx
    and eax, ecx
    shr eax, 9                         ; synthetic RAM allocation in 512B units
    mov [r8 + EXT4_NODE.blocks], rax
    mov byte [rel kernel_user_snapshot_dirty], 1
.touch_resize:
    cmp dword [r8 + EXT4_NODE.kind], 1
    jne .unchanged
    mov rdi, r8
    sub rsp, 8
    call ext4_snapshot_touch_data_times
    add rsp, 8
.unchanged:
    xor eax, eax
    ret
.full:
    mov rax, -LINUX_ENOSPC
    ret

; M222: nvme_submit_and_poll(R8D=new SQ tail, RSI=expected CQ entry,
; EDX=expected CID, ECX=SQ tail doorbell offset, RBX=NVMe BAR0).
; Rings the doorbell and waits, bounded by NVME_POLL_LIMIT, for the phase-1
; completion. EAX=0 on success with status 0 and the expected CID.
nvme_submit_and_poll:
    mfence
    mov [rbx + rcx], r8d
    mov ecx, NVME_POLL_LIMIT
.nvme_submit_wait:
    test dword [rsi + 12], (1 << 16)
    jnz .nvme_submit_done
    pause
    dec ecx
    jnz .nvme_submit_wait
    mov eax, 1
    ret
.nvme_submit_done:
    mov eax, [rsi + 12]
    cmp ax, dx
    jne .nvme_submit_bad
    shr eax, 17
    and eax, 0x7FFF
    ret
.nvme_submit_bad:
    mov eax, 1
    ret

kernel_halt:
    cli
    lea rdi, [rel serial_kernel_halt]
    call arch_serial_write
.halt:
    hlt
    jmp .halt

; Emitted only after a thread observes the real A-B-A-B serial sequence.

kernel_scheduler_report_ready:
    sub rsp, 8
    lea rdi, [rel serial_scheduler_ready]
    call arch_serial_write
    lea rdi, [rel serial_kernel_idle]
    call arch_serial_write
    add rsp, 8
    ret

; Final long-mode landing point supplied to the SIPI trampoline. The BSP
; pre-populates the AP stack top in the CPU-local record. Install this AP's
; private GDT/TSS/IST state and load the shared immutable IDT before publishing
; ARRIVED; the AP remains offline and interrupts stay disabled.
ap_entry:
    cli
    cld
    test rdi, rdi
    jz .ap_entry_halt
    test rdx, rdx
    jz .ap_entry_halt
    test rcx, rcx
    jz .ap_entry_halt
    mov r12, rdi
    mov [r12 + AP_TRAMPOLINE_CPU_LOCAL.apic_id], esi
    mov [r12 + AP_TRAMPOLINE_CPU_LOCAL.launch_generation], rdx
    mov [r12 + AP_TRAMPOLINE_CPU_LOCAL.root_generation], rcx
    mov rsi, [r12 + AP_TRAMPOLINE_CPU_LOCAL.stack_top]
    test rsi, rsi
    jz .ap_entry_halt
    mov rdi, r12
    sub rsp, 8
    call arch_init_ap_descriptors
    add rsp, 8
    test eax, eax
    jnz .ap_entry_halt
    mov dword [r12 + AP_TRAMPOLINE_CPU_LOCAL.cache_state], AP_TRAMPOLINE_CPU_LOCAL_CACHE_BUSY
    lea rdi, [rel ap_startup_local_cache_context]
    sub rsp, 8
    call ap_trampoline_validate_local_cache
    add rsp, 8
    test eax, eax
    jz .ap_entry_cache_failed
    mov dword [r12 + AP_TRAMPOLINE_CPU_LOCAL.cache_state], AP_TRAMPOLINE_CPU_LOCAL_CACHE_READY
    mov dword [r12 + AP_TRAMPOLINE_CPU_LOCAL.cache_error], 0
    mfence
    mov dword [r12 + AP_TRAMPOLINE_CPU_LOCAL.descriptor_state], AP_TRAMPOLINE_CPU_LOCAL_DESCRIPTOR_READY
    mfence
    mov rdi, r12
    sub rsp, 8
    call kernel_scheduler_ap_init
    add rsp, 8
    test eax, eax
    jnz .ap_entry_scheduler_failed
    mfence
    mov dword [r12 + AP_TRAMPOLINE_CPU_LOCAL.state], AP_TRAMPOLINE_CPU_LOCAL_STATE_ARRIVED

    ; Start the AP-local idle thread from the frame prepared by
    ; kernel_scheduler_ap_init. IRETQ restores its private stack and keeps IF
    ; clear; the AP is still OFFLINE and cannot receive scheduler ticks.
    mov rsp, [r12 + AP_TRAMPOLINE_CPU_LOCAL.scheduler_current_thread]
    test rsp, rsp
    jz .ap_entry_scheduler_failed
    pop r15
    pop r14
    pop r13
    pop r12
    pop r11
    pop r10
    pop r9
    pop r8
    pop rdi
    pop rsi
    pop rbp
    pop rdx
    pop rcx
    pop rbx
    pop rax
    add rsp, 16
    iretq
.ap_entry_halt:
    cli
    hlt
    jmp .ap_entry_halt
.ap_entry_scheduler_failed:
    mfence
    jmp .ap_entry_halt
.ap_entry_cache_failed:
    mov eax, [rel ap_startup_local_cache_stage]
    mov [r12 + AP_TRAMPOLINE_CPU_LOCAL.cache_error], eax
    mov dword [r12 + AP_TRAMPOLINE_CPU_LOCAL.cache_state], AP_TRAMPOLINE_CPU_LOCAL_CACHE_FAILED
    mfence
    jmp .ap_entry_halt
ap_entry_end:

; draw_text input:
;   RDI = framebuffer base, RSI = pixels per scan line,
;   EDX = x, ECX = y, R8 = NUL-terminated ASCII uppercase text,
;   R9D = 32-bit framebuffer pixel value.
; Glyphs are 8x8, enlarged to 2x2 physical pixels.
draw_text:
    push rbp
    mov rbp, rsp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 40

    mov r12, rdi                         ; framebuffer base
    mov r13d, esi                        ; stride
    mov r14d, edx                        ; cursor x
    mov r15d, ecx                        ; cursor y
    mov rbx, r8                          ; text pointer
    mov [rbp - 48], r9d                  ; color

.next_character:
    movzx eax, byte [rbx]
    test al, al
    jz .done
    inc rbx
    cmp al, ' '
    je .space
    cmp al, 'A'
    jb .advance
    cmp al, 'Z'
    ja .advance

    sub eax, 'A'
    shl eax, 3
    lea r10, [rel font8x8]
    add r10, rax
    mov [rbp - 64], r10                  ; preserve glyph base across rows
    xor r9d, r9d                         ; row 0..7
.row_loop:
    mov rax, [rbp - 64]
    movzx r10d, byte [rax + r9]
    xor r11d, r11d                       ; column 0..7
.column_loop:
    test r10d, 0x80
    jz .pixel_off

    mov rdi, r12
    mov esi, r13d
    lea edx, [r14 + r11 * 2]
    lea ecx, [r15 + r9 * 2]
    mov r8d, [rbp - 48]
    call put_pixel

    inc edx
    call put_pixel
    inc ecx
    call put_pixel
    dec edx
    call put_pixel

.pixel_off:
    shl r10d, 1
    inc r11d
    cmp r11d, 8
    jb .column_loop
    inc r9d
    cmp r9d, 8
    jb .row_loop

.advance:
    add r14d, 20
    jmp .next_character
.space:
    add r14d, 12
    jmp .next_character
.done:
    add rsp, 40
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret

; put_pixel input: RDI=base, RSI=stride, EDX=x, ECX=y, R8D=pixel.
; Clobbers EAX only.
put_pixel:
    mov eax, ecx
    imul rax, rsi
    add rax, rdx
    shl rax, 2
    mov [rdi + rax], r8d
    ret

; draw_rectangle input: RDI=base, RSI=stride, EDX=x, ECX=y,
; R8D=width, R9D=height, EAX=pixel.
draw_rectangle:
    push rbp
    mov rbp, rsp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 40
    mov r12, rdi
    mov r13d, esi
    mov r14d, edx
    mov r15d, ecx
    mov ebx, r8d
    mov [rbp - 48], r9d
    mov [rbp - 52], eax
    xor r10d, r10d
.row:
    xor r11d, r11d
.column:
    mov rdi, r12
    mov esi, r13d
    lea edx, [r14 + r11]
    lea ecx, [r15 + r10]
    mov r8d, [rbp - 52]
    call put_pixel
    inc r11d
    cmp r11d, ebx
    jb .column
    inc r10d
    cmp r10d, [rbp - 48]
    jb .row
    add rsp, 40
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret

kernel_irq_smoke_handler:
    ; Accept BSP vector 32 and AP-local vector 33.
    cmp qword [rdi + IRQ_FRAME_VECTOR_OFFSET], 33
    je .smoke_frame_ap_timer
    cmp qword [rdi + IRQ_FRAME_VECTOR_OFFSET], 32
    jne .smoke_frame_bad_vector
    cmp qword [rdi + IRQ_FRAME_ERROR_OFFSET], 0
    jne .smoke_frame_bad_error
    test qword [rdi + IRQ_FRAME_RFLAGS_OFFSET], 0x200
    jnz .apic_timer_interrupt

    ; Software INT 0x20 runs with saved IF=0 and validates the dispatch path.
    inc qword [rel kernel_irq_smoke_count]
    ret
.smoke_frame_ap_timer:
    cmp qword [rdi + IRQ_FRAME_ERROR_OFFSET], 0
    jne .smoke_frame_bad_error
    test qword [rdi + IRQ_FRAME_RFLAGS_OFFSET], 0x200
    jz .smoke_frame_bad_if
    jmp .apic_timer_interrupt

.apic_timer_interrupt:
    ; Vector 33 belongs to the admitted AP. Keep it separate from the BSP's
    ; vector-32 scheduler callback and its shared switch-frame publication.
    cmp qword [rdi + IRQ_FRAME_VECTOR_OFFSET], 33
    je .apic_timer_ap_interrupt
    ; A hardware vector-32 interrupt arrives with saved IF=1. Count it and
    ; issue the mode-appropriate local APIC EOI before returning through IRETQ.
    inc qword [rel kernel_apic_timer_ticks]
    cmp dword [rel apic_info_record + APIC_INFO.mode], APIC_MODE_X2APIC
    jne .apic_timer_eoi_xapic
    mov ecx, 0x80B
    xor eax, eax
    xor edx, edx
    wrmsr
    jmp .apic_timer_schedule
.apic_timer_eoi_xapic:
    mov rax, [rel apic_info_record + APIC_INFO.local_apic_base]
    mov dword [rax + 0x0B0], 0
.apic_timer_schedule:
    cmp byte [rel kernel_scheduler_enabled], 0
    je .apic_timer_callback_done
    sub rsp, 8
    call kernel_scheduler_tick
    add rsp, 8
.apic_timer_callback_done:
    ret
.apic_timer_ap_interrupt:
    sub rsp, 8
    call kernel_scheduler_ap_timer_tick
    add rsp, 8
    ret

.smoke_frame_bad_vector:
    mov qword [rel kernel_irq_smoke_frame_error], 1
    ret
.smoke_frame_bad_error:
    mov qword [rel kernel_irq_smoke_frame_error], 2
    ret
.smoke_frame_bad_if:
    mov qword [rel kernel_irq_smoke_frame_error], 3
    ret

kernel_elf64_build_process_kernel_mappings:
    test rdi, rdi
    jz .process_kernel_map_input
    test rsi, rsi
    jz .process_kernel_map_input
    test rdx, rdx
    jz .process_kernel_map_input
    test rcx, rcx
    jz .process_kernel_map_input
    test r8, r8
    jz .process_kernel_map_input
    test rdi, 7
    jnz .process_kernel_map_input
    test rsi, 7
    jnz .process_kernel_map_input
    test rdx, 7
    jnz .process_kernel_map_input
    test rcx, 7
    jnz .process_kernel_map_input
    test r8, 7
    jnz .process_kernel_map_input

    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 168
    cld
    mov [rsp + 0], rdi
    mov [rsp + 8], rsi
    mov [rsp + 16], rdx
    mov [rsp + 24], rcx
    mov [rsp + 32], r8
    pushfq
    pop rax
    mov [rsp + 40], rax
    cli
    mov dword [rsp + 48], ADDRESS_SPACE_BUILD_ERROR_INPUT

    mov rbx, [rsp + 0]
    mov rbp, [rsp + 8]
    mov r12, [rsp + 16]
    mov r13, [rsp + 24]
    mov r14, [rsp + 32]

    cmp dword [rel kernel_elf64_process_map_context + ELF64_PROCESS_MAP_CONTEXT.flags], (ELF64_PROCESS_MAP_CONTEXT_VALID | ELF64_PROCESS_MAP_CONTEXT_KEEP_ROOT)
    jne .process_kernel_map_return
    cmp dword [rel kernel_elf64_process_map_context + ELF64_PROCESS_MAP_CONTEXT.reserved], 0
    jne .process_kernel_map_return
    mov r15, [rel kernel_elf64_process_map_context + ELF64_PROCESS_MAP_CONTEXT.active_paging_info]
    test r15, r15
    jz .process_kernel_map_return
    test r15, 7
    jnz .process_kernel_map_return
    test dword [r15 + PAGING_INFO.flags], PAGING_FLAG_VALID
    jz .process_kernel_map_return
    test dword [rbx + PAGING_INFO.flags], PAGING_FLAG_VALID
    jz .process_kernel_map_return
    cmp dword [rbx + PAGING_INFO.reserved], 0
    jne .process_kernel_map_return
    mov rax, [rbx + PAGING_INFO.root_physical]
    test rax, 0xFFF
    jnz .process_kernel_map_return
    cmp rax, [r15 + PAGING_INFO.root_physical]
    je .process_kernel_map_return
    mov [rsp + 80], rax

    cmp dword [rbp + PAGING_SPACE_INFO.flags], (PAGING_SPACE_FLAG_VALID | PAGING_SPACE_FLAG_TLB_FLUSH_REQUIRED)
    jne .process_kernel_map_return
    cmp dword [rbp + PAGING_SPACE_INFO.pcid], 0
    jne .process_kernel_map_return
    cmp [rbp + PAGING_SPACE_INFO.root_physical], rax
    jne .process_kernel_map_return
    cmp dword [r12 + PAGING_SPACE_CONTEXT.flags], PAGING_SPACE_CONTEXT_VALID
    jne .process_kernel_map_return
    cmp [r12 + PAGING_SPACE_CONTEXT.target_paging_info], rbx
    jne .process_kernel_map_return
    cmp [r12 + PAGING_SPACE_CONTEXT.active_paging_info], r15
    jne .process_kernel_map_return
    cmp dword [r13 + PAGING_ROOT_DESCRIPTOR.flags], (PAGING_ROOT_FLAG_VALID | PAGING_ROOT_FLAG_INACTIVE)
    jne .process_kernel_map_return
    cmp [r13 + PAGING_ROOT_DESCRIPTOR.paging_info], rbx
    jne .process_kernel_map_return

    ; The pre-existing ledger must consist only of valid allocator-owned user
    ; pages. Kernel direct-map physical aliases are checked by their installer.
    mov rdi, rbp
    mov rsi, r12
    call paging_space_validate_pair
    test eax, eax
    jnz .process_kernel_map_return
    mov rdi, rbp
    mov rsi, r12
    call paging_space_validate_ledger
    test eax, eax
    jnz .process_kernel_map_return
    mov eax, [rbp + PAGING_SPACE_INFO.mapping_count]
    test eax, eax
    jz .process_kernel_map_return
    cmp eax, [rbp + PAGING_SPACE_INFO.mapping_capacity]
    ja .process_kernel_map_return
    mov [rsp + 64], rax
    mov rax, [rbp + PAGING_SPACE_INFO.generation]
    test rax, rax
    jz .process_kernel_map_return
    mov [rsp + 72], rax

    mov rdx, [rbp + PAGING_SPACE_INFO.mappings_pointer]
    test rdx, rdx
    jz .process_kernel_map_return
    xor r10d, r10d
.process_kernel_map_ledger:
    cmp r10, [rsp + 64]
    jae .process_kernel_map_ledger_done
    mov rax, r10
    imul rax, PAGING_SPACE_MAPPING_size
    add rax, rdx
    cmp dword [rax + PAGING_SPACE_MAPPING.owner_id], PAGE_OWNER_USER_IMAGE
    jne .process_kernel_map_return
    cmp dword [rax + PAGING_SPACE_MAPPING.flags], PAGING_SPACE_MAP_FLAG_VALID
    jne .process_kernel_map_return
    mov ecx, [rax + PAGING_SPACE_MAPPING.map_flags]
    test ecx, PAGING_MAP_FLAG_USER
    jz .process_kernel_map_return
    test ecx, ~(PAGING_MAP_FLAG_USER | PAGING_MAP_FLAG_WRITE | PAGING_MAP_FLAG_NX)
    jnz .process_kernel_map_return
    inc r10
    jmp .process_kernel_map_ledger
.process_kernel_map_ledger_done:

    ; Verify CR3 still identifies the active kernel root used for page-table
    ; reads and writable aliases; the process root is never loaded here.
    mov ecx, [r15 + PAGING_INFO.physical_address_bits]
    cmp ecx, 32
    jb .process_kernel_map_return
    cmp ecx, 52
    ja .process_kernel_map_return
    mov rax, 1
    shl rax, cl
    dec rax
    and rax, -4096
    mov rdx, cr3
    and rdx, rax
    cmp rdx, [r15 + PAGING_INFO.root_physical]
    jne .process_kernel_map_return
    mov [rsp + 88], rdx

    ; Keep the active root's installer/resolver state intact.
    lea rdi, [rel kernel_process_direct_map_install_info]
    xor eax, eax
    mov ecx, DIRECT_MAP_INSTALL_INFO_size / 8
    rep stosq
    lea rdi, [rel kernel_process_direct_map_plan_scratch]
    xor eax, eax
    mov ecx, PAGING_EDIT_PLAN_size / 8
    rep stosq
    mov qword [rel kernel_process_direct_map_install_lock], 0
    lea rdi, [rel kernel_process_boot_map_install_info]
    xor eax, eax
    mov ecx, BOOT_MAP_INSTALL_INFO_size / 8
    rep stosq
    mov qword [rel kernel_process_boot_map_install_lock], 0
    lea rdi, [rel kernel_process_address_space_build_info]
    xor eax, eax
    mov ecx, ADDRESS_SPACE_BUILD_INFO_size / 8
    rep stosq
    lea rdi, [rel kernel_process_address_space_activation_report]
    xor eax, eax
    mov ecx, ADDRESS_SPACE_ACTIVATION_REPORT_size / 8
    rep stosq

    ; Clone and retarget the direct-map installer.
    lea rdi, [rel kernel_process_direct_map_edit_context]
    lea rsi, [rel direct_map_edit_context]
    mov ecx, PAGING_EDIT_CONTEXT_size / 8
    rep movsq
    mov rax, [rel kernel_elf64_process_map_context + ELF64_PROCESS_MAP_CONTEXT.direct_map_context]
    mov rdx, [rax + DIRECT_MAP_RESOLVER_CONTEXT.plan_info]
    mov [rel kernel_process_direct_map_edit_context + PAGING_EDIT_CONTEXT.target_cookie], rdx
    mov [rel kernel_process_direct_map_edit_context + PAGING_EDIT_CONTEXT.paging_info], rbx
    lea rdx, [rel direct_map_resolve_table]
    mov [rel kernel_process_direct_map_edit_context + PAGING_EDIT_CONTEXT.table_resolver], rdx
    mov [rel kernel_process_direct_map_edit_context + PAGING_EDIT_CONTEXT.resolver_cookie], rax

    lea rdi, [rel kernel_process_direct_map_commit_context]
    lea rsi, [rel direct_map_commit_context]
    mov ecx, PAGING_COMMIT_CONTEXT_size / 8
    rep movsq
    lea rax, [rel kernel_process_direct_map_edit_context]
    mov [rel kernel_process_direct_map_commit_context + PAGING_COMMIT_CONTEXT.edit_context], rax
    mov [rel kernel_process_direct_map_commit_context + PAGING_COMMIT_CONTEXT.active_paging_info], r15
    lea rax, [rel page_allocator_mapping_resolve_direct_alias_one]
    mov [rel kernel_process_direct_map_commit_context + PAGING_COMMIT_CONTEXT.writable_alias_resolver], rax
    mov rax, [rel kernel_elf64_process_map_context + ELF64_PROCESS_MAP_CONTEXT.direct_alias_context]
    mov [rel kernel_process_direct_map_commit_context + PAGING_COMMIT_CONTEXT.writable_cookie], rax
    lea rax, [rel paging_global_mutation_lock]
    mov [rel kernel_process_direct_map_commit_context + PAGING_COMMIT_CONTEXT.serialization_lock], rax

    lea rdi, [rel kernel_process_direct_map_install_context]
    lea rsi, [rel direct_map_install_context]
    mov ecx, DIRECT_MAP_INSTALL_CONTEXT_size / 8
    rep movsq
    mov [rel kernel_process_direct_map_install_context + DIRECT_MAP_INSTALL_CONTEXT.target_paging_info], rbx
    lea rax, [rel kernel_process_direct_map_edit_context]
    mov [rel kernel_process_direct_map_install_context + DIRECT_MAP_INSTALL_CONTEXT.edit_context], rax
    lea rax, [rel kernel_process_direct_map_commit_context]
    mov [rel kernel_process_direct_map_install_context + DIRECT_MAP_INSTALL_CONTEXT.commit_context], rax
    mov [rel kernel_process_direct_map_install_context + DIRECT_MAP_INSTALL_CONTEXT.table_alloc_context], r14
    lea rax, [rel kernel_process_direct_map_plan_scratch]
    mov [rel kernel_process_direct_map_install_context + DIRECT_MAP_INSTALL_CONTEXT.plan_scratch], rax
    lea rax, [rel kernel_process_direct_map_install_info]
    mov [rel kernel_process_direct_map_install_context + DIRECT_MAP_INSTALL_CONTEXT.install_info], rax
    lea rax, [rel kernel_process_direct_map_install_lock]
    mov [rel kernel_process_direct_map_install_context + DIRECT_MAP_INSTALL_CONTEXT.install_lock], rax

    ; Clone and retarget the boot-continuity installer to the same root/journal.
    lea rdi, [rel kernel_process_boot_map_edit_context]
    lea rsi, [rel boot_map_edit_context]
    mov ecx, PAGING_EDIT_CONTEXT_size / 8
    rep movsq
    mov [rel kernel_process_boot_map_edit_context + PAGING_EDIT_CONTEXT.paging_info], rbx
    lea rax, [rel direct_map_resolve_table]
    mov [rel kernel_process_boot_map_edit_context + PAGING_EDIT_CONTEXT.table_resolver], rax
    mov rax, [rel kernel_elf64_process_map_context + ELF64_PROCESS_MAP_CONTEXT.direct_map_context]
    mov [rel kernel_process_boot_map_edit_context + PAGING_EDIT_CONTEXT.resolver_cookie], rax

    lea rdi, [rel kernel_process_boot_map_commit_context]
    lea rsi, [rel boot_map_commit_context]
    mov ecx, PAGING_COMMIT_CONTEXT_size / 8
    rep movsq
    lea rax, [rel kernel_process_boot_map_edit_context]
    mov [rel kernel_process_boot_map_commit_context + PAGING_COMMIT_CONTEXT.edit_context], rax
    mov [rel kernel_process_boot_map_commit_context + PAGING_COMMIT_CONTEXT.active_paging_info], r15
    lea rax, [rel page_allocator_mapping_resolve_direct_alias_one]
    mov [rel kernel_process_boot_map_commit_context + PAGING_COMMIT_CONTEXT.writable_alias_resolver], rax
    mov rax, [rel kernel_elf64_process_map_context + ELF64_PROCESS_MAP_CONTEXT.direct_alias_context]
    mov [rel kernel_process_boot_map_commit_context + PAGING_COMMIT_CONTEXT.writable_cookie], rax
    lea rax, [rel paging_global_mutation_lock]
    mov [rel kernel_process_boot_map_commit_context + PAGING_COMMIT_CONTEXT.serialization_lock], rax

    lea rdi, [rel kernel_process_boot_map_context]
    lea rsi, [rel boot_map_context_record]
    mov ecx, BOOT_MAP_CONTEXT_size / 8
    rep movsq
    mov [rel kernel_process_boot_map_context + BOOT_MAP_CONTEXT.target_paging_info], rbx
    lea rax, [rel kernel_process_direct_map_install_info]
    mov [rel kernel_process_boot_map_context + BOOT_MAP_CONTEXT.direct_map_install_info], rax
    lea rax, [rel kernel_process_boot_map_edit_context]
    mov [rel kernel_process_boot_map_context + BOOT_MAP_CONTEXT.edit_context], rax
    lea rax, [rel kernel_process_boot_map_commit_context]
    mov [rel kernel_process_boot_map_context + BOOT_MAP_CONTEXT.commit_context], rax
    mov [rel kernel_process_boot_map_context + BOOT_MAP_CONTEXT.table_alloc_context], r14
    lea rax, [rel kernel_process_boot_map_install_info]
    mov [rel kernel_process_boot_map_context + BOOT_MAP_CONTEXT.install_info], rax
    lea rax, [rel kernel_process_boot_map_install_lock]
    mov [rel kernel_process_boot_map_context + BOOT_MAP_CONTEXT.install_lock], rax

    lea rdi, [rel kernel_process_mapping_owner_context]
    lea rsi, [rel address_space_mapping_owner_context_record]
    mov ecx, ADDRESS_SPACE_MAPPING_OWNER_CONTEXT_size / 8
    rep movsq
    lea rax, [rel kernel_process_boot_map_context]
    mov [rel kernel_process_mapping_owner_context + ADDRESS_SPACE_MAPPING_OWNER_CONTEXT.boot_map_context], rax

    ; Append supervisor mappings after the user leaves. Existing user ancestors
    ; may carry U/S=1, while each supervisor leaf must still have U/S=0.
    lea rdi, [rel kernel_process_address_space_build_context]
    xor eax, eax
    mov ecx, ADDRESS_SPACE_BUILD_CONTEXT_size / 8
    rep stosq
    lea rax, [rel kernel_process_direct_map_install_context]
    mov [rel kernel_process_address_space_build_context + ADDRESS_SPACE_BUILD_CONTEXT.direct_map_context], rax
    lea rax, [rel kernel_process_boot_map_context]
    mov [rel kernel_process_address_space_build_context + ADDRESS_SPACE_BUILD_CONTEXT.boot_map_context], rax
    lea rax, [rel kernel_process_address_space_build_info]
    mov [rel kernel_process_address_space_build_context + ADDRESS_SPACE_BUILD_CONTEXT.build_info], rax
    mov dword [rel kernel_process_address_space_build_context + ADDRESS_SPACE_BUILD_CONTEXT.flags], ADDRESS_SPACE_BUILD_CONTEXT_VALID
    mov dword [rel kernel_process_address_space_build_context + ADDRESS_SPACE_BUILD_CONTEXT.reserved], 0
    mov [rel kernel_process_address_space_build_context + ADDRESS_SPACE_BUILD_CONTEXT.paging_space_info], rbp
    mov [rel kernel_process_address_space_build_context + ADDRESS_SPACE_BUILD_CONTEXT.paging_space_context], r12
    lea rax, [rel kernel_process_address_space_activation_report]
    mov [rel kernel_process_address_space_build_context + ADDRESS_SPACE_BUILD_CONTEXT.activation_report], rax
    mov rax, [rel kernel_elf64_process_map_context + ELF64_PROCESS_MAP_CONTEXT.root_set]
    mov [rel kernel_process_address_space_build_context + ADDRESS_SPACE_BUILD_CONTEXT.root_set], rax
    mov [rel kernel_process_address_space_build_context + ADDRESS_SPACE_BUILD_CONTEXT.root_descriptor], r13
    lea rax, [rel kernel_process_mapping_owner_context]
    mov [rel kernel_process_address_space_build_context + ADDRESS_SPACE_BUILD_CONTEXT.mapping_owner_context], rax

    lea rdi, [rel kernel_process_address_space_build_context]
    call address_space_build_inactive
    mov [rel kernel_elf64_process_map_diag_error], eax
    test eax, eax
    jnz .process_kernel_map_return

    ; Rewalk boot identity and direct-map leaves after the installer returns.
    lea rdi, [rel kernel_process_address_space_build_context]
    call address_space_build_verify_boot_mappings
    test eax, eax
    jnz .process_kernel_map_verify_error
    lea rdi, [rel kernel_process_address_space_build_context]
    call address_space_build_verify_direct_mappings
    test eax, eax
    jnz .process_kernel_map_verify_error

    mov eax, [rel kernel_process_address_space_build_info + ADDRESS_SPACE_BUILD_INFO.flags]
    cmp eax, (ADDRESS_SPACE_BUILD_FLAG_VALID | ADDRESS_SPACE_BUILD_FLAG_STARTED | ADDRESS_SPACE_BUILD_FLAG_DIRECT_OK | ADDRESS_SPACE_BUILD_FLAG_BOOT_OK | ADDRESS_SPACE_BUILD_FLAG_LEDGER_OK)
    jne .process_kernel_map_return
    cmp dword [rel kernel_process_address_space_build_info + ADDRESS_SPACE_BUILD_INFO.last_error], ADDRESS_SPACE_BUILD_ERROR_NONE
    jne .process_kernel_map_return

    cmp dword [rel kernel_process_direct_map_install_info + DIRECT_MAP_INSTALL_INFO.flags], (DIRECT_MAP_INSTALL_FLAG_VALID | DIRECT_MAP_INSTALL_FLAG_BUILT_INACTIVE)
    jne .process_kernel_map_return
    cmp dword [rel kernel_process_direct_map_install_info + DIRECT_MAP_INSTALL_INFO.last_error], DIRECT_MAP_INSTALL_ERROR_NONE
    jne .process_kernel_map_return
    cmp dword [rel kernel_process_direct_map_install_info + DIRECT_MAP_INSTALL_INFO.reserved], 0
    jne .process_kernel_map_return
    mov rax, [rel kernel_process_direct_map_install_info + DIRECT_MAP_INSTALL_INFO.root_physical]
    cmp rax, [rsp + 80]
    jne .process_kernel_map_return
    mov rax, [rel kernel_process_direct_map_install_info + DIRECT_MAP_INSTALL_INFO.expected_4k_leaves]
    cmp rax, [rel kernel_process_direct_map_install_info + DIRECT_MAP_INSTALL_INFO.committed_4k_leaves]
    jne .process_kernel_map_return
    mov rax, [rel kernel_process_direct_map_install_info + DIRECT_MAP_INSTALL_INFO.expected_2m_leaves]
    cmp rax, [rel kernel_process_direct_map_install_info + DIRECT_MAP_INSTALL_INFO.committed_2m_leaves]
    jne .process_kernel_map_return

    cmp dword [rel kernel_process_boot_map_install_info + BOOT_MAP_INSTALL_INFO.flags], (BOOT_MAP_INSTALL_FLAG_VALID | BOOT_MAP_INSTALL_FLAG_BUILT_INACTIVE)
    jne .process_kernel_map_return
    cmp dword [rel kernel_process_boot_map_install_info + BOOT_MAP_INSTALL_INFO.last_error], BOOT_MAP_ERROR_NONE
    jne .process_kernel_map_return
    cmp dword [rel kernel_process_boot_map_install_info + BOOT_MAP_INSTALL_INFO.plan_error], 0
    jne .process_kernel_map_return
    mov rax, [rel kernel_process_boot_map_install_info + BOOT_MAP_INSTALL_INFO.root_physical]
    cmp rax, [rsp + 80]
    jne .process_kernel_map_return
    mov rax, [rel kernel_process_boot_map_install_info + BOOT_MAP_INSTALL_INFO.expected_pages]
    cmp rax, [rel kernel_process_boot_map_install_info + BOOT_MAP_INSTALL_INFO.committed_pages]
    jne .process_kernel_map_return
    mov rax, [rel kernel_process_boot_map_install_info + BOOT_MAP_INSTALL_INFO.committed_bytes]
    test rax, rax
    jz .process_kernel_map_return

    cmp dword [rbp + PAGING_SPACE_INFO.flags], (PAGING_SPACE_FLAG_VALID | PAGING_SPACE_FLAG_TLB_FLUSH_REQUIRED)
    jne .process_kernel_map_return
    cmp dword [rbp + PAGING_SPACE_INFO.pcid], 0
    jne .process_kernel_map_return
    mov eax, [rbp + PAGING_SPACE_INFO.mapping_count]
    cmp rax, [rsp + 64]
    jbe .process_kernel_map_return
    mov rax, [rbp + PAGING_SPACE_INFO.generation]
    cmp rax, [rsp + 72]
    jbe .process_kernel_map_return

    ; Confirm the active root identity did not change during inactive edits.
    mov ecx, [r15 + PAGING_INFO.physical_address_bits]
    cmp ecx, 32
    jb .process_kernel_map_return
    cmp ecx, 52
    ja .process_kernel_map_return
    mov rdx, 1
    shl rdx, cl
    dec rdx
    and rdx, -4096
    mov rax, cr3
    and rax, rdx
    cmp rax, [rsp + 88]
    jne .process_kernel_map_return

    mov rax, [r15 + PAGING_INFO.root_physical]
    mov [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.kernel_root_physical], rax
    lea rax, [rel kernel_process_address_space_build_context]
    mov [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.kernel_build_context], rax
    mov dword [rsp + 48], ADDRESS_SPACE_BUILD_ERROR_NONE
    jmp .process_kernel_map_return

.process_kernel_map_verify_error:
    mov [rel kernel_elf64_process_map_diag_error], eax
.process_kernel_map_return:
    mov eax, [rsp + 48]
    push qword [rsp + 40]
    popfq
    add rsp, 168
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.process_kernel_map_input:
    mov eax, ADDRESS_SPACE_BUILD_ERROR_INPUT
    ret

; M470: release what the exited process still holds and give the next one
; Linux's fresh-process defaults: descriptors 0-2 on the console, the root
; directory as cwd, default signal dispositions and root credentials.
kernel_user_process_reset:
    push rbx
    xor ebx, ebx
.reset_fd:
    mov rdi, rbx
    call kernel_user_fd_state
    test eax, eax
    jz .reset_fd_next
    mov rdi, rbx
    call kernel_user_fd_release
.reset_fd_next:
    inc ebx
    cmp ebx, LINUX_NOFILE_LIMIT
    jb .reset_fd
    lea rdi, [rel kernel_user_process_state_start]
    lea rcx, [rel kernel_user_process_state_end]
    sub rcx, rdi
    xor eax, eax
    cld
    rep stosb
    mov qword [rel kernel_user_exit_count], 0
    mov qword [rel kernel_user_exit_status], 0
    mov qword [rel kernel_user_write_count], 0
    pop rbx
    ret

; M470: RAX = 64 bits for AT_RANDOM, from RDRAND when the CPU has it,
; otherwise a TSC-derived mix. Clobbers RCX, RDX.
kernel_random_qword:
    test dword [rel cpu_info_record + CPU_INFO.leaf1_ecx], CPUID1_ECX_RDRAND
    jz .random_tsc
    mov ecx, RDRAND_RETRY_LIMIT
.random_retry:
    rdrand rax
    jc .random_done
    dec ecx
    jnz .random_retry
.random_tsc:
    rdtsc
    shl rdx, 32
    or rax, rdx
    mov rdx, 0x9E3779B97F4A7C15
    imul rax, rdx
    mov rdx, rax
    shr rdx, 29
    xor rax, rdx
.random_done:
    ret

; M472: the #! line of an interpreter script, parsed as Linux's binfmt_script
; parses it. RDI = the file's snapshot row. Its first 256 bytes, zero-padded,
; are copied to kernel_init_script, where the interpreter path and the
; optional argument (the rest of the line, trailing blanks removed, as one
; argument) become NUL-terminated strings. Returns EAX = 0 with
; kernel_init_interp_name = 0 when the file does not start with "#!"; EAX = 0
; with the name set, and kernel_init_interp_arg set or 0, for a script; or
; EAX = LINUX_ENOEXEC when the line names no interpreter or the name may be
; truncated. Clobbers RCX, RDX, RSI, RDI and R8-R11.
kernel_init_parse_script:
    xor eax, eax
    mov [rel kernel_init_interp_name], rax
    mov [rel kernel_init_interp_arg], rax
    mov ecx, [rdi + EXT4_NODE.size]
    cmp ecx, 2
    jb .script_done
    mov rsi, [rdi + EXT4_NODE.data]
    cmp word [rsi], 0x2123              ; "#!"
    jne .script_done
    cmp ecx, LINUX_BINPRM_BUF_SIZE
    jbe .script_copy
    mov ecx, LINUX_BINPRM_BUF_SIZE
.script_copy:
    mov edx, ecx
    lea r8, [rel kernel_init_script]
    mov rdi, r8
    mov ecx, LINUX_BINPRM_BUF_SIZE / 8
    cld
    rep stosq
    mov rdi, r8
    mov ecx, edx
    rep movsb

    ; R10 = the line end: the first newline before any NUL. Without one, the
    ; first word after "#!" must end in a blank or NUL inside the buffer (an
    ; interpreter path is never truncated), and the line ends at its last byte.
    xor r10d, r10d
.script_find_newline:
    movzx eax, byte [r8 + r10]
    test eax, eax
    jz .script_no_newline
    cmp eax, 10
    je .script_trim
    inc r10d
    cmp r10d, LINUX_BINPRM_BUF_SIZE
    jb .script_find_newline
.script_no_newline:
    mov r10d, 2
.script_skip_lead:
    cmp r10d, LINUX_BINPRM_BUF_SIZE - 1
    ja .script_enoexec
    movzx eax, byte [r8 + r10]
    cmp eax, ' '
    je .script_skip_lead_next
    cmp eax, 9
    jne .script_find_terminator
.script_skip_lead_next:
    inc r10d
    jmp .script_skip_lead
.script_find_terminator:
    cmp r10d, LINUX_BINPRM_BUF_SIZE - 1
    ja .script_enoexec
    movzx eax, byte [r8 + r10]
    test eax, eax
    jz .script_whole_buffer
    cmp eax, ' '
    je .script_whole_buffer
    cmp eax, 9
    je .script_whole_buffer
    inc r10d
    jmp .script_find_terminator
.script_whole_buffer:
    mov r10d, LINUX_BINPRM_BUF_SIZE - 1

    ; Drop blanks before the line end; the "!" at index 1 stops the scan.
.script_trim:
    movzx eax, byte [r8 + r10 - 1]
    cmp eax, ' '
    je .script_trim_next
    cmp eax, 9
    jne .script_name
.script_trim_next:
    dec r10d
    jmp .script_trim

    ; R9 = the interpreter name: the first non-blank after "#!", which must
    ; come before the line end.
.script_name:
    mov r9d, 2
.script_name_scan:
    cmp r9d, r10d
    jae .script_enoexec
    movzx eax, byte [r8 + r9]
    cmp eax, ' '
    je .script_name_next
    cmp eax, 9
    jne .script_separator
.script_name_next:
    inc r9d
    jmp .script_name_scan

    ; R11 = the first blank or NUL from the name through the line end. A
    ; blank there starts the optional argument at the next non-blank.
.script_separator:
    mov r11d, r9d
.script_separator_scan:
    cmp r11d, r10d
    ja .script_terminate
    movzx eax, byte [r8 + r11]
    test eax, eax
    jz .script_terminate
    cmp eax, ' '
    je .script_argument
    cmp eax, 9
    je .script_argument
    inc r11d
    jmp .script_separator_scan
.script_argument:
    mov ecx, r11d
.script_argument_scan:
    cmp ecx, r10d
    ja .script_terminate
    movzx eax, byte [r8 + rcx]
    cmp eax, ' '
    je .script_argument_next
    cmp eax, 9
    jne .script_have_argument
.script_argument_next:
    inc ecx
    jmp .script_argument_scan
.script_have_argument:
    mov byte [r8 + r11], 0
    lea rax, [r8 + rcx]
    mov [rel kernel_init_interp_arg], rax
.script_terminate:
    mov byte [r8 + r10], 0
    lea rax, [r8 + r9]
    mov [rel kernel_init_interp_name], rax
    xor eax, eax
.script_done:
    ret
.script_enoexec:
    mov eax, LINUX_ENOEXEC
    ret

; M470: once the CPL3 smoke has exited, and while the BSP is the only online
; CPU, start /init from the ext4 snapshot as a new process, as Linux does
; for an initramfs: argv {"/init"}, envp {"HOME=/", "TERM=linux"}, root
; credentials, descriptors 0-2 on the console. Its PT_LOADs are followed by
; stack, brk-heap and mmap reserves. Returns EAX = 0 after /init exits, with
; its exit status in RDX; 1 when the snapshot has no /init; otherwise a
; failure code, stage << 8 | status.
kernel_run_init:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 24                     ; [rsp]=lookup callback, [rsp+8]=row
    ; Run the linked M597 ET_DYN/PT_INTERP/PT_DYNAMIC parser fixture on every
    ; Stage 7 boot before inspecting the external init image.
    mov ebx, 0x3F0
    call kernel_elf64_test_dynamic_plan
    test eax, eax
    jnz .init_failed_status
    cmp dword [rel ext4_namespace + EXT4_NAMESPACE.count], 0
    je .init_absent
    ; The exited smoke's descriptors and credentials do not carry over.
    call kernel_user_process_reset
    lea rdi, [rel ext4_path_buffer]
    lea rsi, [rel kernel_init_path]
    mov ecx, kernel_init_path_size
    cld
    rep movsb
    lea rax, [rel ext4_node_permission]
    mov [rsp], rax
    lea rdi, [rel ext4_namespace]
    lea rsi, [rel ext4_namespace + EXT4_NAMESPACE.nodes]
    lea rdx, [rel ext4_path_buffer]
    mov ecx, 165                    ; follow, search, mixed and demand symlink/directory discovery
    lea r8, [rel ext4_path_scratch]
    lea r9, [rsp + 8]
    call ext4_namespace_lookup
    cmp eax, LINUX_ENOENT
    je .init_absent
    mov ebx, 0x100
    test eax, eax
    jnz .init_failed_status
    mov r12, [rsp + 8]

    ; execve requires a regular file that its credentials may execute.
    mov ebx, 0x200
    mov eax, LINUX_EACCES
    cmp dword [r12 + EXT4_NODE.kind], 1
    jne .init_failed_status
    mov rdi, r12
    mov esi, 1
    xor edx, edx
    call ext4_node_permission
    test rax, rax
    jz .init_executable
    neg eax
    jmp .init_failed_status
.init_executable:
    mov ebx, 0xB00
    mov rdi, r12
    call ext4_materialize_row
    test rax, rax
    jz .init_backed
    neg eax
    jmp .init_failed_status
.init_backed:

    ; M472: argv is {"/init"}, unless /init is a #! script. Then its
    ; interpreter, which must be an ELF executable, runs with argv
    ; {interpreter, [argument], "/init"}, as Linux's binfmt_script starts it.
    lea rax, [rel kernel_init_path]
    mov [rel kernel_init_argv], rax
    mov dword [rel kernel_init_exec_args + ELF64_EXEC_ARGS.argc], 1
    mov ebx, 0xB00
    mov rdi, r12
    call kernel_init_parse_script
    test eax, eax
    jnz .init_failed_status
    mov rsi, [rel kernel_init_interp_name]
    test rsi, rsi
    jz .init_image_ready
    lea rdi, [rel ext4_path_buffer]
    cld
.init_copy_interpreter:
    lodsb
    stosb
    test al, al
    jnz .init_copy_interpreter
    lea rax, [rel ext4_node_permission]
    mov [rsp], rax
    lea rdi, [rel ext4_namespace]
    lea rsi, [rel ext4_namespace + EXT4_NAMESPACE.nodes]
    lea rdx, [rel ext4_path_buffer]
    mov ecx, 165                    ; follow, search, mixed and demand symlink/directory discovery
    lea r8, [rel ext4_path_scratch]
    lea r9, [rsp + 8]
    call ext4_namespace_lookup
    test eax, eax
    jnz .init_failed_status
    mov r12, [rsp + 8]
    mov eax, LINUX_EACCES
    cmp dword [r12 + EXT4_NODE.kind], 1
    jne .init_failed_status
    mov rdi, r12
    mov esi, 1
    xor edx, edx
    call ext4_node_permission
    test rax, rax
    jz .init_interpreter_executable
    neg eax
    jmp .init_failed_status
.init_interpreter_executable:
    mov rdi, r12
    call ext4_materialize_row
    test rax, rax
    jz .init_interpreter_backed
    neg eax
    jmp .init_failed_status
.init_interpreter_backed:
    ; One level only: an interpreter that is itself a script is refused.
    mov eax, LINUX_ENOEXEC
    cmp dword [r12 + EXT4_NODE.size], 2
    jb .init_interpreter_argv
    mov rdx, [r12 + EXT4_NODE.data]
    cmp word [rdx], 0x2123          ; "#!"
    je .init_failed_status
.init_interpreter_argv:
    lea rdx, [rel kernel_init_argv]
    mov rax, [rel kernel_init_interp_name]
    mov [rdx], rax
    mov ecx, 1
    mov rax, [rel kernel_init_interp_arg]
    test rax, rax
    jz .init_interpreter_script
    mov [rdx + 8], rax
    mov ecx, 2
.init_interpreter_script:
    lea rax, [rel kernel_init_path]
    mov [rdx + rcx * 8], rax
    inc ecx
    mov [rel kernel_init_exec_args + ELF64_EXEC_ARGS.argc], ecx
.init_image_ready:

    ; The smoke's retained root leaves the inventory before the shared
    ; mapper metadata is rebuilt for /init. Its frames are not reclaimed yet.
    mov ebx, 0x300
    mov rdi, [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.root_set]
    mov rsi, [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.root_physical]
    mov eax, 0xFF
    test rdi, rdi
    jz .init_failed_status
    test rsi, rsi
    jz .init_failed_status
    call paging_root_set_unregister_inactive
    test eax, eax
    jnz .init_failed_status

    ; The ELF image is the snapshot's verified file bytes.
    mov ebx, 0x400
    mov rdi, [r12 + EXT4_NODE.data]
    mov esi, [r12 + EXT4_NODE.size]
    lea rdx, [rel kernel_elf64_test_plan]
    call kernel_elf64_build_plan
    test eax, eax
    jnz .init_failed_status
    ; M597 validates PIE and PT_INTERP metadata, but the second image is not
    ; mapped yet. Never enter a dynamic main image without its interpreter.
    cmp dword [rel kernel_elf64_test_plan + ELF64_LOAD_PLAN.image_type], ELF64_ET_EXEC
    je .init_static_elf
    cmp dword [rel kernel_elf64_test_plan + ELF64_LOAD_PLAN.image_type], ELF64_ET_DYN
    jne .init_dynamic_unsupported
    cmp qword [rel kernel_elf64_test_plan + ELF64_LOAD_PLAN.interpreter_size], 0
    je .init_dynamic_unsupported
    ; M601: resolve the copied absolute PT_INTERP path against the live
    ; ext4 namespace. Preserve the main executable row while the interpreter
    ; is independently permission-checked, materialized and parsed.
    mov ebx, 0x420
    mov r14, r12
    mov rdi, [r14 + EXT4_NODE.data]
    lea rsi, [rel kernel_elf64_test_plan]
    lea rdx, [rel ext4_path_buffer]
    mov ecx, LINUX_PATH_MAX
    call kernel_elf64_copy_interpreter_path
    test eax, eax
    jnz .init_failed_status

    lea rax, [rel ext4_node_permission]
    mov [rsp], rax
    lea rdi, [rel ext4_namespace]
    lea rsi, [rel ext4_namespace + EXT4_NAMESPACE.nodes]
    lea rdx, [rel ext4_path_buffer]
    mov ecx, 165                    ; follow, search, mixed and demand discovery
    lea r8, [rel ext4_path_scratch]
    lea r9, [rsp + 8]
    call ext4_namespace_lookup
    test eax, eax
    jnz .init_failed_status
    mov r12, [rsp + 8]

    mov ebx, 0x430                  ; interpreter must be executable regular file
    mov eax, LINUX_EACCES
    cmp dword [r12 + EXT4_NODE.kind], 1
    jne .init_failed_status
    mov rdi, r12
    mov esi, 1
    xor edx, edx
    call ext4_node_permission
    test rax, rax
    jz .init_pt_interp_executable
    neg eax
    jmp .init_failed_status
.init_pt_interp_executable:
    mov ebx, 0x440                  ; materialize the verified interpreter row
    mov rdi, r12
    call ext4_materialize_row
    test rax, rax
    jz .init_pt_interp_backed
    neg eax
    jmp .init_failed_status
.init_pt_interp_backed:
    mov ebx, 0x450                  ; parse the actual interpreter ELF image
    mov rdi, [r12 + EXT4_NODE.data]
    mov esi, [r12 + EXT4_NODE.size]
    lea rdx, [rel kernel_elf64_interpreter_plan]
    call kernel_elf64_build_plan
    test eax, eax
    jnz .init_failed_status
    lea rdi, [rel kernel_elf64_test_plan]
    lea rsi, [rel kernel_elf64_interpreter_plan]
    call kernel_elf64_interpreter_plan_is_acceptable
    test eax, eax
    jz .init_pt_interp_invalid

    ; M602: place the actual interpreter above the main image and its brk
    ; heap, then derive its page-granular descriptors below the mmap arena.
    mov ebx, 0x470
    lea rdi, [rel kernel_elf64_test_plan]
    lea rsi, [rel kernel_elf64_interpreter_plan]
    call kernel_elf64_place_interpreter_plan
    test eax, eax
    jnz .init_failed_status
    lea rdi, [rel kernel_elf64_interpreter_plan]
    lea rsi, [rel kernel_elf64_interpreter_page_plan]
    call kernel_elf64_build_page_plan
    test eax, eax
    jnz .init_failed_status

    ; M603: append the main process reserves, build its page plan, and
    ; combine the main and interpreter descriptors without overlapping pages.
    mov ebx, 0x480
    lea rdi, [rel kernel_elf64_test_plan]
    lea rsi, [rel kernel_init_layout]
    call kernel_elf64_append_process_reserves
    test eax, eax
    jnz .init_failed_status
    mov ebx, 0x481
    lea rdi, [rel kernel_elf64_test_plan]
    lea rsi, [rel kernel_elf64_test_page_plan]
    call kernel_elf64_build_page_plan
    test eax, eax
    jnz .init_failed_status
    mov ebx, 0x482
    lea rdi, [rel kernel_elf64_test_page_plan]
    lea rsi, [rel kernel_elf64_interpreter_page_plan]
    lea rdx, [rel kernel_elf64_combined_page_plan]
    call kernel_elf64_combine_page_plans
    test eax, eax
    jnz .init_failed_status

    ; M604: materialize the combined page plan from the original main and
    ; interpreter buffers in one allocator/page-access generation operation.
    mov dword [rel kernel_elf64_backing_sources + ELF64_BACKING_SOURCE_TABLE.source_count], ELF64_BACKING_SOURCE_COUNT
    mov dword [rel kernel_elf64_backing_sources + ELF64_BACKING_SOURCE_TABLE.flags], ELF64_BACKING_SOURCE_TABLE_VALID
    mov qword [rel kernel_elf64_backing_sources + ELF64_BACKING_SOURCE_TABLE.reserved], 0
    mov rax, [r14 + EXT4_NODE.data]
    mov [rel kernel_elf64_backing_sources + ELF64_BACKING_SOURCE_TABLE.sources + ELF64_BACKING_SOURCE.image_base], rax
    mov eax, [r14 + EXT4_NODE.size]
    mov [rel kernel_elf64_backing_sources + ELF64_BACKING_SOURCE_TABLE.sources + ELF64_BACKING_SOURCE.image_size], rax
    mov rax, [r12 + EXT4_NODE.data]
    mov [rel kernel_elf64_backing_sources + ELF64_BACKING_SOURCE_TABLE.sources + ELF64_BACKING_SOURCE_size + ELF64_BACKING_SOURCE.image_base], rax
    mov eax, [r12 + EXT4_NODE.size]
    mov [rel kernel_elf64_backing_sources + ELF64_BACKING_SOURCE_TABLE.sources + ELF64_BACKING_SOURCE_size + ELF64_BACKING_SOURCE.image_size], rax

    mov ebx, 0x484
    mov rdi, [r14 + EXT4_NODE.data]
    lea rsi, [rel kernel_elf64_combined_page_plan]
    lea rdx, [rel kernel_elf64_combined_backing_plan]
    lea rcx, [rel kernel_elf64_backing_context]
    lea r8, [rel kernel_elf64_backing_sources]
    call kernel_elf64_materialize_backing
    test eax, eax
    jnz .init_failed_status
    cmp dword [rel kernel_elf64_combined_backing_plan + ELF64_BACKING_PLAN.flags], ELF64_BACKING_PLAN_FLAG_VALID
    jne .init_backing_invalid
    mov eax, [rel kernel_elf64_combined_page_plan + ELF64_PAGE_PLAN.segment_count]
    cmp eax, [rel kernel_elf64_combined_backing_plan + ELF64_BACKING_PLAN.segment_count]
    jne .init_backing_invalid
    mov rax, [rel kernel_elf64_combined_page_plan + ELF64_PAGE_PLAN.total_page_count]
    cmp rax, [rel kernel_elf64_combined_backing_plan + ELF64_BACKING_PLAN.total_page_count]
    jne .init_backing_invalid
    cmp dword [rel page_access_info_record + PAGE_ACCESS_INFO.flags], PAGE_ACCESS_FLAG_VALID
    jne .init_backing_invalid
    mov eax, [rel kernel_elf64_combined_page_plan + ELF64_PAGE_PLAN.segment_count]
    cmp eax, [rel page_access_info_record + PAGE_ACCESS_INFO.mapping_count]
    jne .init_backing_invalid
    mov rax, [rel page_allocator_info_record + PAGE_ALLOCATOR_INFO.generation]
    cmp rax, [rel page_access_info_record + PAGE_ACCESS_INFO.allocator_generation]
    jne .init_backing_invalid

    ; M606: apply the supported RELA subset to both images while their
    ; verified allocator aliases are current and before the stack is built.
    mov ebx, 0x48C
    mov rdi, [r14 + EXT4_NODE.data]
    lea rsi, [rel kernel_elf64_test_plan]
    lea rdx, [rel kernel_elf64_combined_page_plan]
    lea rcx, [rel kernel_elf64_combined_backing_plan]
    lea r8, [rel kernel_elf64_backing_context]
    xor r9d, r9d
    call kernel_elf64_apply_relative_relocations
    test eax, eax
    jz .init_main_relocation_ok
    add ebx, 0x100
    add ebx, eax
    jmp .init_failed_status
.init_main_relocation_ok:
    mov ebx, 0x48D
    mov rdi, [r12 + EXT4_NODE.data]
    lea rsi, [rel kernel_elf64_interpreter_plan]
    lea rdx, [rel kernel_elf64_combined_page_plan]
    lea rcx, [rel kernel_elf64_combined_backing_plan]
    lea r8, [rel kernel_elf64_backing_context]
    mov r9d, 1
    call kernel_elf64_apply_relative_relocations
    test eax, eax
    jz .init_interpreter_relocation_ok
    add ebx, 0x100
    add ebx, eax
    jmp .init_failed_status
.init_interpreter_relocation_ok:
    ; M605: construct the main executable's Linux entry stack over the
    ; combined backing, then map both images and all process reserves into
    ; one verified inactive root. The interpreter is not entered yet.
    mov ebx, 0x486
    mov rdi, [r14 + EXT4_NODE.data]
    lea rsi, [rel kernel_elf64_test_plan]
    mov edx, [rel kernel_init_layout + ELF64_PROCESS_LAYOUT.image_segment_count]
    call kernel_elf64_phdr_address
    test rax, rax
    jz .init_stack_invalid
    mov [rel kernel_init_exec_args + ELF64_EXEC_ARGS.phdr], rax
    mov rdi, [r14 + EXT4_NODE.data]
    movzx eax, word [rdi + ELF64_EHDR_PHNUM]
    mov [rel kernel_init_exec_args + ELF64_EXEC_ARGS.phnum], rax

    lea rax, [rel kernel_init_path]
    mov [rel kernel_init_exec_args + ELF64_EXEC_ARGS.execfn], rax
    lea rax, [rel kernel_init_env_home]
    mov [rel kernel_init_envp], rax
    lea rax, [rel kernel_init_env_term]
    mov [rel kernel_init_envp + 8], rax
    lea rax, [rel kernel_init_argv]
    mov [rel kernel_init_exec_args + ELF64_EXEC_ARGS.argv], rax
    lea rax, [rel kernel_init_envp]
    mov [rel kernel_init_exec_args + ELF64_EXEC_ARGS.envp], rax
    mov eax, [rel kernel_init_layout + ELF64_PROCESS_LAYOUT.stack_segment_index]
    mov [rel kernel_init_exec_args + ELF64_EXEC_ARGS.stack_segment_index], eax
    mov dword [rel kernel_init_exec_args + ELF64_EXEC_ARGS.envc], 2
    mov dword [rel kernel_init_exec_args + ELF64_EXEC_ARGS.reserved], 0
    mov rax, [rel kernel_elf64_combined_page_plan + ELF64_PAGE_PLAN.entry_point]
    mov [rel kernel_init_exec_args + ELF64_EXEC_ARGS.entry], rax
    mov eax, [rel cpu_info_record + CPU_INFO.leaf1_edx]
    mov [rel kernel_init_exec_args + ELF64_EXEC_ARGS.hwcap], rax
    mov dword [rel kernel_init_exec_args + ELF64_EXEC_ARGS.uid], 0
    mov dword [rel kernel_init_exec_args + ELF64_EXEC_ARGS.euid], 0
    mov dword [rel kernel_init_exec_args + ELF64_EXEC_ARGS.gid], 0
    mov dword [rel kernel_init_exec_args + ELF64_EXEC_ARGS.egid], 0
    lea r13, [rel kernel_init_exec_args]
.dynamic_interp_base_zero_instruction:
    mov qword [r13 + ELF64_EXEC_ARGS.interp_base], 0
    ; M607 publishes the validated interpreter load bias as AT_BASE.
    mov rax, [rel kernel_elf64_interpreter_plan + ELF64_LOAD_PLAN.load_bias]
    test rax, rax
    jz .init_stack_invalid
    test rax, (ELF64_DYN_MAX_ALIGNMENT - 1)
    jnz .init_stack_invalid
.dynamic_interp_base_publish_instruction:
    mov [r13 + ELF64_EXEC_ARGS.interp_base], rax
    call kernel_random_qword
    mov [rel kernel_init_exec_args + ELF64_EXEC_ARGS.random], rax
    call kernel_random_qword
    mov [rel kernel_init_exec_args + ELF64_EXEC_ARGS.random + 8], rax

    lea rdi, [rel kernel_elf64_combined_page_plan]
    lea rsi, [rel kernel_elf64_combined_backing_plan]
    lea rdx, [rel kernel_elf64_backing_context]
    lea rcx, [rel kernel_init_exec_args]
    call kernel_elf64_prepare_linux_stack
    test eax, eax
    jnz .init_failed_status

    mov ebx, 0x487
    mov eax, [rel kernel_init_layout + ELF64_PROCESS_LAYOUT.stack_segment_index]
    mov [rel kernel_elf64_process_map_context + ELF64_PROCESS_MAP_CONTEXT.stack_segment_index], eax
    lea rdi, [rel kernel_elf64_combined_page_plan]
    lea rsi, [rel kernel_elf64_combined_backing_plan]
    lea rdx, [rel kernel_elf64_process_map_context]
    call kernel_elf64_map_backing_smoke
    test eax, eax
    jnz .init_failed_status
    mov eax, 0xFF
    cmp dword [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.flags], ELF64_PROCESS_STATE_RETAINED_FLAGS
    jne .init_failed_status

    ; The combined page plan carries the main entry. Start the dynamic image
    ; at the separately validated interpreter entry instead; AT_ENTRY on the
    ; Linux stack remains the main executable's entry point.
    mov rax, [rel kernel_elf64_interpreter_page_plan + ELF64_PAGE_PLAN.entry_point]
    test rax, rax
    jz .init_stack_invalid
.dynamic_interp_entry_store_instruction:
    mov [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.entry_point], rax

    mov ebx, 0x488
    mov rdi, [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.space_info]
    mov rsi, [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.space_context]
    mov eax, 0xFF
    test rdi, rdi
    jz .init_failed_status
    test rsi, rsi
    jz .init_failed_status
    mov rdx, [rdi + PAGING_SPACE_INFO.generation]
    call paging_space_seal_for_activation
    test eax, eax
    jnz .init_failed_status

    ; M607: configure the process reserves and enter the relocated dynamic
    ; interpreter. Its initial stack carries AT_BASE while AT_ENTRY still
    ; identifies the main executable.
    mov eax, [rel kernel_init_layout + ELF64_PROCESS_LAYOUT.image_segment_count]
    mov [rel kernel_user_image_segments], eax
    mov rax, [rel kernel_init_layout + ELF64_PROCESS_LAYOUT.heap_base]
    mov [rel kernel_user_heap_base], rax
    mov rax, [rel kernel_init_layout + ELF64_PROCESS_LAYOUT.heap_limit]
    mov [rel kernel_user_heap_limit], rax
    mov rax, [rel kernel_init_layout + ELF64_PROCESS_LAYOUT.mmap_base]
    mov [rel kernel_user_mmap_base], rax
    mov rax, [rel kernel_init_layout + ELF64_PROCESS_LAYOUT.mmap_limit]
    mov [rel kernel_user_mmap_limit], rax
    mov rax, [rel kernel_init_layout + ELF64_PROCESS_LAYOUT.stack_top]
    sub rax, [rel kernel_init_layout + ELF64_PROCESS_LAYOUT.stack_base]
    mov [rel kernel_user_stack_bytes], rax

    mov ebx, 0x48F
    call kernel_enter_user_smoke
    mov edx, eax
    xor eax, eax
    jmp .init_return
.init_stack_invalid:
    mov ebx, 0x486
    mov eax, ELF64_STATUS_INVALID
    jmp .init_failed_status
.init_backing_invalid:
    mov ebx, 0x485
    mov eax, ELF64_STATUS_INVALID
    jmp .init_failed_status
.init_pt_interp_invalid:
    mov ebx, 0x450
    mov eax, ELF64_STATUS_UNSUPPORTED
    jmp .init_failed_status
.init_static_elf:
    cmp qword [rel kernel_elf64_test_plan + ELF64_LOAD_PLAN.interpreter_size], 0
    jne .init_dynamic_unsupported
mov r13d, [rel kernel_elf64_test_plan + ELF64_LOAD_PLAN.segment_count]
    mov rdi, [r12 + EXT4_NODE.data]
    lea rsi, [rel kernel_elf64_test_plan]
    mov edx, r13d
    call kernel_elf64_phdr_address
    mov [rel kernel_init_exec_args + ELF64_EXEC_ARGS.phdr], rax
    mov rdi, [r12 + EXT4_NODE.data]
    movzx eax, word [rdi + ELF64_EHDR_PHNUM]
    mov [rel kernel_init_exec_args + ELF64_EXEC_ARGS.phnum], rax

    mov ebx, 0x500
    lea rdi, [rel kernel_elf64_test_plan]
    lea rsi, [rel kernel_init_layout]
    call kernel_elf64_append_process_reserves
    test eax, eax
    jnz .init_failed_status

    mov ebx, 0x600
    lea rdi, [rel kernel_elf64_test_plan]
    lea rsi, [rel kernel_elf64_test_page_plan]
    call kernel_elf64_build_page_plan
    test eax, eax
    jnz .init_failed_status

    mov ebx, 0x700
    mov rdi, [r12 + EXT4_NODE.data]
    lea rsi, [rel kernel_elf64_test_page_plan]
    lea rdx, [rel kernel_elf64_test_backing_plan]
    lea rcx, [rel kernel_elf64_backing_context]
    xor r8d, r8d
    call kernel_elf64_materialize_backing
    test eax, eax
    jnz .init_failed_status

    ; envp and auxv for the Linux entry stack; AT_EXECFN stays "/init" for a
    ; script, as on Linux.
    lea rax, [rel kernel_init_path]
    mov [rel kernel_init_exec_args + ELF64_EXEC_ARGS.execfn], rax
    lea rax, [rel kernel_init_env_home]
    mov [rel kernel_init_envp], rax
    lea rax, [rel kernel_init_env_term]
    mov [rel kernel_init_envp + 8], rax
    lea rax, [rel kernel_init_argv]
    mov [rel kernel_init_exec_args + ELF64_EXEC_ARGS.argv], rax
    lea rax, [rel kernel_init_envp]
    mov [rel kernel_init_exec_args + ELF64_EXEC_ARGS.envp], rax
    mov eax, [rel kernel_init_layout + ELF64_PROCESS_LAYOUT.stack_segment_index]
    mov [rel kernel_init_exec_args + ELF64_EXEC_ARGS.stack_segment_index], eax
    mov dword [rel kernel_init_exec_args + ELF64_EXEC_ARGS.envc], 2
    mov dword [rel kernel_init_exec_args + ELF64_EXEC_ARGS.reserved], 0
    mov rax, [rel kernel_elf64_test_plan + ELF64_LOAD_PLAN.entry_point]
    mov [rel kernel_init_exec_args + ELF64_EXEC_ARGS.entry], rax
    mov eax, [rel cpu_info_record + CPU_INFO.leaf1_edx]
    mov [rel kernel_init_exec_args + ELF64_EXEC_ARGS.hwcap], rax
    mov qword [rel kernel_init_exec_args + ELF64_EXEC_ARGS.uid], 0
    mov qword [rel kernel_init_exec_args + ELF64_EXEC_ARGS.gid], 0
    call kernel_random_qword
    mov [rel kernel_init_exec_args + ELF64_EXEC_ARGS.random], rax
    call kernel_random_qword
    mov [rel kernel_init_exec_args + ELF64_EXEC_ARGS.random + 8], rax
    mov ebx, 0x800
    lea rdi, [rel kernel_elf64_test_page_plan]
    lea rsi, [rel kernel_elf64_test_backing_plan]
    lea rdx, [rel kernel_elf64_backing_context]
    lea rcx, [rel kernel_init_exec_args]
    call kernel_elf64_prepare_linux_stack
    test eax, eax
    jnz .init_failed_status

    mov ebx, 0x900
    mov eax, [rel kernel_init_layout + ELF64_PROCESS_LAYOUT.stack_segment_index]
    mov [rel kernel_elf64_process_map_context + ELF64_PROCESS_MAP_CONTEXT.stack_segment_index], eax
    lea rdi, [rel kernel_elf64_test_page_plan]
    lea rsi, [rel kernel_elf64_test_backing_plan]
    lea rdx, [rel kernel_elf64_process_map_context]
    call kernel_elf64_map_backing_smoke
    test eax, eax
    jnz .init_failed_status
    mov eax, 0xFF
    cmp dword [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.flags], ELF64_PROCESS_STATE_RETAINED_FLAGS
    jne .init_failed_status

    mov ebx, 0xA00
    mov rdi, [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.space_info]
    mov rsi, [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.space_context]
    mov eax, 0xFF
    test rdi, rdi
    jz .init_failed_status
    test rsi, rsi
    jz .init_failed_status
    mov rdx, [rdi + PAGING_SPACE_INFO.generation]
    call paging_space_seal_for_activation
    test eax, eax
    jnz .init_failed_status

    ; The process's syscalls use its own reserves from here on.
    mov eax, r13d
    mov [rel kernel_user_image_segments], eax
    mov rax, [rel kernel_init_layout + ELF64_PROCESS_LAYOUT.heap_base]
    mov [rel kernel_user_heap_base], rax
    mov rax, [rel kernel_init_layout + ELF64_PROCESS_LAYOUT.heap_limit]
    mov [rel kernel_user_heap_limit], rax
    mov rax, [rel kernel_init_layout + ELF64_PROCESS_LAYOUT.mmap_base]
    mov [rel kernel_user_mmap_base], rax
    mov rax, [rel kernel_init_layout + ELF64_PROCESS_LAYOUT.mmap_limit]
    mov [rel kernel_user_mmap_limit], rax
    mov rax, [rel kernel_init_layout + ELF64_PROCESS_LAYOUT.stack_top]
    sub rax, [rel kernel_init_layout + ELF64_PROCESS_LAYOUT.stack_base]
    mov [rel kernel_user_stack_bytes], rax

    call kernel_enter_user_smoke
    mov edx, eax
    xor eax, eax
    jmp .init_return
.init_absent:
    mov eax, 1
    jmp .init_return
.init_dynamic_unsupported:
    mov ebx, 0x410
    mov eax, ELF64_STATUS_UNSUPPORTED
    jmp .init_failed_status
.init_failed_status:
    movzx eax, al
    or eax, ebx
.init_return:
    add rsp, 24
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

; Enter the retained process root only while the BSP is the sole online CPU.
; The function's prologue is retained in kernel_user_return_rsp so a successful
; vector-0x80 exit can discard the temporary TSS stack and resume this caller.
kernel_enter_user_smoke:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 8
    mov [rel kernel_user_return_rsp], rsp

    mov rdi, [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.root_set]
    mov rsi, [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.root_physical]
    test rdi, rdi
    jz kernel_halt
    test rsi, rsi
    jz kernel_halt
    mov rdx, [rdi + PAGING_ROOT_SET_INFO.generation]
    mov rcx, [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.space_info]
    lea r8, [rel inactive_root_smoke_space_info]
    call paging_root_set_switch_active_root
    test eax, eax
    jnz kernel_halt

    ; A failed post-switch identity check is fatal; never continue on the wrong root.
    mov rax, cr3
    and rax, -4096
    cmp rax, [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.root_physical]
    jne kernel_halt

    ; IRETQ consumes the five-word privilege frame and establishes the
    ; validated user selectors, user entry, and initial System V stack.
    push qword BSP_USER_DS_SELECTOR
    push qword [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.initial_rsp]
    push qword 2
    push qword BSP_USER_CS_SELECTOR
    push qword [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.entry_point]
    iretq

; This DPL0 continuation is reached only after IRETQ has left vector-0x80
; interrupt context. It runs with IF clear on TSS.RSP0, so it may safely take
; the shared root-set mutation lock and switch back to the kernel root.
kernel_user_exit_return:
    mov rdi, [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.root_set]
    test rdi, rdi
    jz kernel_halt
    mov rsi, [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.kernel_root_physical]
    test rsi, rsi
    jz kernel_halt
    mov rdx, [rdi + PAGING_ROOT_SET_INFO.generation]
    lea rcx, [rel inactive_root_smoke_space_info]
    mov r8, [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.space_info]
    test r8, r8
    jz kernel_halt
    call paging_root_set_switch_active_root
    test eax, eax
    jnz kernel_halt

    mov rax, cr3
    and rax, -4096
    cmp rax, [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.kernel_root_physical]
    jne kernel_halt
    mov r12, [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.space_info]
    cmp dword [r12 + PAGING_SPACE_INFO.flags], (PAGING_SPACE_FLAG_VALID | PAGING_SPACE_FLAG_SEALED | PAGING_SPACE_FLAG_TLB_FLUSH_REQUIRED)
    jne kernel_halt
    cmp dword [rel inactive_root_smoke_space_info + PAGING_SPACE_INFO.flags], (PAGING_SPACE_FLAG_VALID | PAGING_SPACE_FLAG_SEALED | PAGING_SPACE_FLAG_EVER_ACTIVATED)
    jne kernel_halt

    ; Publish the completed one-shot proof only after the kernel root is live.
    mov qword [rel kernel_user_exit_count], 1
    or dword [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.flags], ELF64_PROCESS_STATE_FLAG_USER_ROUNDTRIP_VALID
    mov eax, [rel kernel_user_exit_status]
    mov rsp, [rel kernel_user_return_rsp]
    add rsp, 8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

; M228: kernel_user_range_readable(RDI=user VA, RSI=length > 0) -> EAX=1
; when [VA, VA+length) lies entirely inside one readable PT_LOAD of the
; current process's validated load plan (mapped user pages), else 0.
; M234: count TSC cycles across 50 ms of PIT channel 2 (gate-started, mode 0)
; and store the rate. Leaves kernel_tsc_hz zero when the PIT never fires.
time_calibrate_tsc:
    mov dx, 0x61
    in al, dx
    mov r10b, al
    and al, 0xFC
    out dx, al
    mov dx, 0x43
    mov al, 0xB0
    out dx, al
    mov dx, 0x42
    mov ax, TSC_CALIBRATION_PIT_TICKS
    out dx, al
    mov al, ah
    out dx, al
    mov dx, 0x61
    in al, dx
    or al, 0x01
    out dx, al
    rdtsc
    shl rdx, 32
    or rax, rdx
    mov r8, rax
    mov dx, 0x61
    mov ecx, TSC_CALIBRATION_POLL_BUDGET
.calibrate_poll:
    in al, dx
    test al, 0x20
    jnz .calibrate_done
    dec ecx
    jnz .calibrate_poll
    jmp .calibrate_restore
.calibrate_done:
    rdtsc
    shl rdx, 32
    or rax, rdx
    mov [rel kernel_tsc_base], rax
    sub rax, r8
    imul rax, rax, TSC_CALIBRATION_PER_SECOND
    mov [rel kernel_tsc_hz], rax
.calibrate_restore:
    mov dx, 0x61
    in al, dx
    and al, 0xFC
    and r10b, 0x03
    or al, r10b
    out dx, al
    ret

; M235: read the CMOS RTC once (assumed UTC, years 2000-2099) and store the
; Unix time of the read in kernel_boot_epoch_seconds; it is taken to coincide
; with kernel_tsc_base. Leaves the value zero when the RTC looks invalid.
%macro CMOS_READ 2
    mov al, %2
    out 0x70, al
    in al, 0x71
    movzx %1, al
%endmacro
%macro BCD_TO_BINARY 1
    mov eax, %1
    shr eax, 4
    imul eax, eax, 10
    and %1, 0x0F
    add %1, eax
%endmacro
time_read_rtc:
    push rbx
    push r12
    push r13
    push r14
    push r15
    mov ecx, RTC_UIP_POLL_BUDGET
.rtc_wait:
    mov al, 0x0A
    out 0x70, al
    in al, 0x71
    test al, 0x80
    jz .rtc_read
    dec ecx
    jnz .rtc_wait
    jmp .rtc_done
.rtc_read:
    CMOS_READ r8d, 0x00              ; seconds
    CMOS_READ r9d, 0x02              ; minutes
    CMOS_READ r10d, 0x04             ; hours (bit 7 = PM in 12-hour mode)
    CMOS_READ r11d, 0x07             ; day of month
    CMOS_READ r12d, 0x08             ; month
    CMOS_READ r13d, 0x09             ; year within century
    CMOS_READ r14d, 0x0B             ; status B
    mov r15d, r10d
    and r15d, 0x80                   ; PM flag
    and r10d, 0x7F
    test r14d, 0x04
    jnz .rtc_binary
    BCD_TO_BINARY r8d
    BCD_TO_BINARY r9d
    BCD_TO_BINARY r10d
    BCD_TO_BINARY r11d
    BCD_TO_BINARY r12d
    BCD_TO_BINARY r13d
.rtc_binary:
    test r14d, 0x02
    jnz .rtc_24h
    cmp r10d, 12
    jne .rtc_12h_not_noon
    xor r10d, r10d                   ; 12 AM is 0; 12 PM gets 12 back below
.rtc_12h_not_noon:
    test r15d, r15d
    jz .rtc_24h
    add r10d, 12
.rtc_24h:
    cmp r8d, 60
    jae .rtc_done
    cmp r9d, 60
    jae .rtc_done
    cmp r10d, 24
    jae .rtc_done
    cmp r11d, 1
    jb .rtc_done
    cmp r11d, 31
    ja .rtc_done
    cmp r12d, 1
    jb .rtc_done
    cmp r12d, 12
    ja .rtc_done
    cmp r13d, 99
    ja .rtc_done
    ; days_from_civil (proleptic Gregorian): y = 2000 + yy, March-based year.
    lea ebx, [r13d + 2000]
    cmp r12d, 2
    ja .rtc_march_year
    dec ebx
.rtc_march_year:
    mov eax, ebx
    xor edx, edx
    mov ecx, 400
    div ecx                          ; EAX = era, EDX = year of era
    imul r14, rax, 146097            ; R14 = era days
    mov r15d, edx                    ; R15 = yoe
    mov eax, r12d
    cmp eax, 2
    ja .rtc_month_late
    add eax, 9
    jmp .rtc_month_ready
.rtc_month_late:
    sub eax, 3
.rtc_month_ready:
    imul eax, eax, 153
    add eax, 2
    xor edx, edx
    mov ecx, 5
    div ecx
    add eax, r11d
    dec eax                          ; EAX = day of year
    mov ebx, eax
    imul eax, r15d, 365
    add ebx, eax
    mov eax, r15d
    shr eax, 2
    add ebx, eax
    mov eax, r15d
    xor edx, edx
    mov ecx, 100
    div ecx
    sub ebx, eax                     ; EBX = day of era
    add r14, rbx
    sub r14, 719468                  ; days since 1970-01-01
    imul r14, r14, 86400
    imul eax, r10d, 3600
    add r14, rax
    imul eax, r9d, 60
    add r14, rax
    add r14, r8
    mov [rel kernel_boot_epoch_seconds], r14
.rtc_done:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

; Returns RAX = page-aligned end of the highest image PT_LOAD (the stack,
; heap and mmap reserves that follow the image segments are excluded), or 0
; when the plan is not valid.
kernel_user_initial_break:
    xor eax, eax
    lea r8, [rel kernel_elf64_test_plan]
    cmp dword [r8 + ELF64_LOAD_PLAN.flags], ELF64_PLAN_FLAG_VALID
    jne .break_done
    mov ecx, [r8 + ELF64_LOAD_PLAN.segment_count]
    cmp ecx, ELF64_MAX_LOAD_SEGMENTS
    ja .break_done
    cmp ecx, [rel kernel_user_image_segments]
    jb .break_done
    mov ecx, [rel kernel_user_image_segments]
    lea r9, [r8 + ELF64_LOAD_PLAN.segments]
    xor r10d, r10d
.break_segment:
    cmp r10d, ecx
    jae .break_done
    mov rdx, [r9 + ELF64_LOAD_SEGMENT.virtual_address]
    add rdx, [r9 + ELF64_LOAD_SEGMENT.memory_size]
    add rdx, ELF64_PAGE_MASK
    and rdx, ~ELF64_PAGE_MASK
    cmp rdx, rax
    jbe .break_next
    mov rax, rdx
.break_next:
    add r9, ELF64_LOAD_SEGMENT_size
    inc r10d
    jmp .break_segment
.break_done:
    ret

; M285: the user descriptor table. kernel_user_fd_xor holds each
; descriptor's state XOR its initial state, so zeroed BSS means fds 0-2
; open on the console and the rest closed. States: 0 closed,
; LINUX_FD_CONSOLE open, plus LINUX_FD_CLOEXEC_STATE for close-on-exec.
; kernel_user_fd_state(RDI=fd) -> EAX=state (0 for fd >= 1024). Clobbers RCX.
kernel_user_fd_state:
    xor eax, eax
    cmp rdi, LINUX_NOFILE_LIMIT
    jae .fd_state_done
    lea rcx, [rel kernel_user_fd_xor]
    movzx eax, byte [rcx + rdi]
    cmp rdi, 3
    jae .fd_state_done
    xor eax, LINUX_FD_CONSOLE
.fd_state_done:
    ret

; kernel_user_fd_store(RDI=fd < 1024, ESI=state). Clobbers RAX, RCX.
kernel_user_fd_store:
    mov eax, esi
    cmp rdi, 3
    jae .fd_store_write
    xor eax, LINUX_FD_CONSOLE
.fd_store_write:
    lea rcx, [rel kernel_user_fd_xor]
    mov [rcx + rdi], al
    ret

; kernel_user_fd_lowest_free(RDI=first) -> RAX=lowest closed fd >= RDI,
; or -1 when none is left below 1024. Clobbers RCX, RDX, RDI.
kernel_user_fd_lowest_free:
    mov rdx, rdi
    lea rcx, [rel kernel_user_fd_xor]
.fd_lowest_next:
    cmp rdx, LINUX_NOFILE_LIMIT
    jae .fd_lowest_none
    movzx eax, byte [rcx + rdx]
    cmp rdx, 3
    jae .fd_lowest_test
    xor eax, LINUX_FD_CONSOLE
.fd_lowest_test:
    test eax, eax
    jz .fd_lowest_found
    inc rdx
    jmp .fd_lowest_next
.fd_lowest_none:
    mov rax, -1
    ret
.fd_lowest_found:
    mov rax, rdx
    ret

; M286/M385: take a reference on pipe, eventfd, or cached ext4 open-file state.
; Clobbers RAX, RCX, RDX.
kernel_user_fd_acquire:
    ; Directory marker 0x04 overlaps low index bits on pipes/eventfds.
    ; Classify those descriptor classes before interpreting the marker.
    test esi, LINUX_FD_EXT4_READ
    jnz .fd_acquire_ext4_file
    test esi, LINUX_FD_EVENTFD
    jnz .fd_acquire_eventfd
    test esi, LINUX_FD_PIPE_READ | LINUX_FD_PIPE_WRITE
    jnz .fd_acquire_pipe
    test esi, LINUX_FD_EXT4_DIR
    jnz .fd_acquire_ext4_dir
    ret
.fd_acquire_ext4_file:
    mov eax, esi
    and eax, LINUX_FD_PIPE_INDEX_MASK
    imul eax, eax, LINUX_EXT4_FD_SIZE
    lea rcx, [rel kernel_user_ext4_files]
    add rcx, rax
    inc dword [rcx + LINUX_EXT4_FD_REFS]
    ret
.fd_acquire_ext4_dir:
    mov eax, esi
    and eax, LINUX_FD_EXT4_DIR_INDEX_MASK
    imul eax, eax, LINUX_EXT4_FD_SIZE
    lea rcx, [rel kernel_user_ext4_files]
    add rcx, rax
    inc dword [rcx + LINUX_EXT4_FD_REFS]
    ret
.fd_acquire_eventfd:
    mov eax, esi                        ; M288: an eventfd counts references
    and eax, LINUX_FD_PIPE_INDEX_MASK
    shl eax, 4                          ; LINUX_EVENTFD_SIZE
    lea rcx, [rel kernel_user_eventfds]
    add rcx, rax
    inc dword [rcx + LINUX_EVENTFD_REFS_OFFSET]
    ret
.fd_acquire_pipe:
    mov eax, esi
    and eax, LINUX_FD_PIPE_INDEX_MASK
    imul eax, eax, LINUX_PIPE_SIZE
    lea rcx, [rel kernel_user_pipes]
    add rcx, rax
    test esi, LINUX_FD_PIPE_READ
    jz .fd_acquire_writer
    inc byte [rcx + LINUX_PIPE_READERS_OFFSET]
    ret
.fd_acquire_writer:
    inc byte [rcx + LINUX_PIPE_WRITERS_OFFSET]
    ret

; M286: kernel_user_fd_release(RDI=fd < 1024) closes the descriptor: drops
; its pipe reference (freeing the pipe with its last end) and marks the
; number free. A closed descriptor is left closed. Clobbers RAX, RCX, RDX.
kernel_user_fd_release:
    lea rcx, [rel kernel_user_fd_xor]
    movzx eax, byte [rcx + rdi]
    xor edx, edx
    cmp rdi, 3
    jae .fd_release_state
    xor eax, LINUX_FD_CONSOLE
    mov edx, LINUX_FD_CONSOLE           ; closed fds 0-2 are stored as 1
.fd_release_state:
    mov [rcx + rdi], dl
    test eax, LINUX_FD_EXT4_READ
    jnz .fd_release_ext4
    test eax, LINUX_FD_EVENTFD
    jnz .fd_release_eventfd
    test eax, LINUX_FD_PIPE_READ | LINUX_FD_PIPE_WRITE
    jnz .fd_release_pipe
    test eax, LINUX_FD_EXT4_DIR
    jnz .fd_release_ext4_dir
    jmp .fd_release_done
.fd_release_eventfd:
    and eax, LINUX_FD_PIPE_INDEX_MASK
    shl eax, 4                          ; LINUX_EVENTFD_SIZE
    lea rcx, [rel kernel_user_eventfds]
    add rcx, rax
    dec dword [rcx + LINUX_EVENTFD_REFS_OFFSET]
    jnz .fd_release_done
    mov byte [rcx + LINUX_EVENTFD_IN_USE_OFFSET], 0
    ret
.fd_release_ext4:
    and eax, LINUX_FD_PIPE_INDEX_MASK
    jmp .fd_release_ext4_slot
.fd_release_ext4_dir:
    and eax, LINUX_FD_EXT4_DIR_INDEX_MASK
.fd_release_ext4_slot:
    imul eax, eax, LINUX_EXT4_FD_SIZE
    lea rcx, [rel kernel_user_ext4_files]
    add rcx, rax
    dec dword [rcx + LINUX_EXT4_FD_REFS]
    jnz .fd_release_done
    mov dword [rcx + LINUX_EXT4_FD_IN_USE], 0
    ret
.fd_release_pipe:
    test eax, LINUX_FD_PIPE_READ | LINUX_FD_PIPE_WRITE
    jz .fd_release_done
    mov edx, eax
    and eax, LINUX_FD_PIPE_INDEX_MASK
    imul eax, eax, LINUX_PIPE_SIZE
    lea rcx, [rel kernel_user_pipes]
    add rcx, rax
    test edx, LINUX_FD_PIPE_READ
    jz .fd_release_writer
    dec byte [rcx + LINUX_PIPE_READERS_OFFSET]
    jmp .fd_release_check
.fd_release_writer:
    dec byte [rcx + LINUX_PIPE_WRITERS_OFFSET]
.fd_release_check:
    cmp byte [rcx + LINUX_PIPE_READERS_OFFSET], 0
    jne .fd_release_done
    cmp byte [rcx + LINUX_PIPE_WRITERS_OFFSET], 0
    jne .fd_release_done
    mov byte [rcx + LINUX_PIPE_IN_USE_OFFSET], 0
.fd_release_done:
    ret

; M281: kernel_user_caps_load() -> RAX=effective, RDX=permitted,
; RCX=inheritable capability sets of the user process. Clobbers nothing else.
; M419: RDI=row, ESI=R/W/X mask, EDX=1 real IDs, 0 filesystem IDs.
; Return RAX=0 or negative errno, preserve all callee-saved registers.
; M421: RDI=parent, RSI=victim or zero for creation.
; Require parent write/search; sticky removal requires ownership of the
; parent or victim, or effective CAP_FOWNER. Preserve RDI and RSI.
ext4_mutation_permission:
    push rdi
    push rsi
    sub rsp, 8
    mov esi, 3
    xor edx, edx
    call ext4_node_permission
    add rsp, 8
    pop rsi
    pop rdi
    test rax, rax
    jnz .done
    test rsi, rsi
    jz .done
    test dword [rdi + EXT4_NODE.mode], 0o1000
    jz .done
    mov ecx, [rel kernel_user_fsids]
    cmp ecx, [rdi + EXT4_NODE.uid]
    je .done
    cmp ecx, [rsi + EXT4_NODE.uid]
    je .done
    sub rsp, 8
    call kernel_user_caps_load
    add rsp, 8
    bt rax, LINUX_CAP_FOWNER
    jc .allowed
    mov rax, -LINUX_EPERM
    ret
.allowed:
    xor eax, eax
.done:
    ret

ext4_node_permission:
    test rdi, rdi
    jz .corrupt
    test esi, esi
    jz .allowed
    mov r10d, edx
    sub rsp, 8
    call kernel_user_caps_load
    add rsp, 8
    test r10d, r10d
    jz .effective
    mov r8d, [rel kernel_user_ids]
    mov r9d, [rel kernel_user_ids + 12]
    xor eax, eax
    test r8d, r8d
    cmovz rax, rdx
    jmp .identity
.effective:
    mov r8d, [rel kernel_user_fsids]
    mov r9d, [rel kernel_user_fsids + 4]
.identity:
    mov edx, [rdi + EXT4_NODE.mode]
    cmp r8d, [rdi + EXT4_NODE.uid]
    je .owner
    mov r10d, [rdi + EXT4_NODE.gid]
    cmp r9d, r10d
    je .group
    lea r11, [rel kernel_user_groups]
    mov ecx, [rel kernel_user_group_count]
    cmp ecx, LINUX_GROUPS_CAPACITY
    ja .corrupt
.group_scan:
    test ecx, ecx
    jz .mode
    cmp [r11], r10d
    je .group
    add r11, 4
    dec ecx
    jmp .group_scan
.owner:
    shr edx, 6
    jmp .mode
.group:
    shr edx, 3
.mode:
    not edx
    test edx, esi
    jz .allowed
    bt rax, LINUX_CAP_DAC_OVERRIDE
    jnc .read_search
    cmp dword [rdi + EXT4_NODE.kind], 2
    je .allowed
    test esi, 1
    jz .allowed
    test dword [rdi + EXT4_NODE.mode], 0o111
    jnz .allowed
.read_search:
    bt rax, LINUX_CAP_DAC_READ_SEARCH
    jnc .denied
    cmp dword [rdi + EXT4_NODE.kind], 2
    jne .file_read
    test esi, 2
    jz .allowed
    jmp .denied
.file_read:
    cmp esi, 4
    je .allowed
.denied:
    mov rax, -LINUX_EACCES
    ret
.corrupt:
    mov rax, -LINUX_EIO
    ret
.allowed:
    xor eax, eax
    ret

; M465: update change time after a successful mode/ownership mutation.
; rdi = shared inode row. No clock means retain the prior timestamp.
; No calls; preserve all nonvolatile registers.
ext4_snapshot_touch_ctime:
    xor r10d, r10d
    jmp ext4_snapshot_touch_times
; M466: mtime and ctime share a single realtime sample.
ext4_snapshot_touch_data_times:
    mov r10d, 1
    jmp ext4_snapshot_touch_times
; M467: newly created inodes start with all three times.
ext4_snapshot_touch_new_times:
    mov r10d, 2
    jmp ext4_snapshot_touch_times
; M468: access-only timestamps are volatile and never mark data dirty.
ext4_snapshot_touch_atime:
    mov r10d, 3
ext4_snapshot_touch_times:
    mov r8, [rel kernel_boot_epoch_seconds]
    test r8, r8
    jz .done
    mov r9, [rel kernel_tsc_hz]
    test r9, r9
    jz .done
    rdtsc
    shl rdx, 32
    or rax, rdx
    sub rax, [rel kernel_tsc_base]
    jc .done
    xor edx, edx
    div r9
    add r8, rax
    jc .done
    mov rax, rdx
    mov ecx, LINUX_NSEC_PER_SEC
    mul rcx
    div r9
    lea rcx, [rel ext4_namespace + EXT4_NAMESPACE.nodes]
    sub rdi, rcx
    shr rdi, 6
    imul ecx, edi, EXT4_NODE_TIMES_SIZE
    lea rdx, [rel ext4_namespace + EXT4_NAMESPACE.times]
    cmp r10d, 3
    je .access_only
    mov [rdx + rcx + 32], r8
    mov [rdx + rcx + 40], rax
    test r10d, r10d
    jz .mark_ctime
    mov [rdx + rcx + 16], r8
    mov [rdx + rcx + 24], rax
    cmp r10d, 2
    jne .mark_ctime
    mov [rdx + rcx], r8
    mov [rdx + rcx + 8], rax
.mark_ctime:
    cmp byte [rel kernel_user_snapshot_dirty], 2
    jne .done
    lea rdx, [rel ext4_snapshot_dirty_rows]
    or byte [rdx + rdi], 16
    test r10d, r10d
    jz .done
    or byte [rdx + rdi], 32
    jmp .done
.access_only:
    mov [rdx + rcx], r8
    mov [rdx + rcx + 8], rax
.done:
    ret

kernel_user_caps_load:
    mov rcx, (LINUX_CAP_HIGH_ALL << 32) | LINUX_CAP_LOW_ALL
    mov rax, rcx
    xor rax, [rel kernel_user_cap_effective_dropped]
    mov rdx, rcx
    xor rdx, [rel kernel_user_cap_permitted_dropped]
    mov rcx, [rel kernel_user_cap_inheritable]
    ret

kernel_user_range_readable:
    mov rax, rdi
    add rax, rsi
    jc .range_no
    lea r8, [rel kernel_elf64_test_plan]
    cmp dword [r8 + ELF64_LOAD_PLAN.flags], ELF64_PLAN_FLAG_VALID
    jne .range_no
    mov ecx, [r8 + ELF64_LOAD_PLAN.segment_count]
    cmp ecx, ELF64_MAX_LOAD_SEGMENTS
    ja .range_no
    lea r9, [r8 + ELF64_LOAD_PLAN.segments]
.range_segment:
    test ecx, ecx
    jz .range_no
    test dword [r9 + ELF64_LOAD_SEGMENT.flags], ELF64_PF_R
    jz .range_next
    mov rdx, [r9 + ELF64_LOAD_SEGMENT.virtual_address]
    cmp rdi, rdx
    jb .range_next
    add rdx, [r9 + ELF64_LOAD_SEGMENT.memory_size]
    cmp rax, rdx
    ja .range_next
    mov eax, 1
    ret
.range_next:
    add r9, ELF64_LOAD_SEGMENT_size
    dec ecx
    jmp .range_segment
.range_no:
    xor eax, eax
    ret

; RDI=user VA, RSI=length. EAX=1 when [RDI, RDI+RSI) lies in one writable PT_LOAD.
kernel_user_range_writable:
    mov rax, rdi
    add rax, rsi
    jc .wrange_no
    lea r8, [rel kernel_elf64_test_plan]
    cmp dword [r8 + ELF64_LOAD_PLAN.flags], ELF64_PLAN_FLAG_VALID
    jne .wrange_no
    mov ecx, [r8 + ELF64_LOAD_PLAN.segment_count]
    cmp ecx, ELF64_MAX_LOAD_SEGMENTS
    ja .wrange_no
    lea r9, [r8 + ELF64_LOAD_PLAN.segments]
.wrange_segment:
    test ecx, ecx
    jz .wrange_no
    test dword [r9 + ELF64_LOAD_SEGMENT.flags], ELF64_PF_W
    jz .wrange_next
    mov rdx, [r9 + ELF64_LOAD_SEGMENT.virtual_address]
    cmp rdi, rdx
    jb .wrange_next
    add rdx, [r9 + ELF64_LOAD_SEGMENT.memory_size]
    cmp rax, rdx
    ja .wrange_next
    mov eax, 1
    ret
.wrange_next:
    add r9, ELF64_LOAD_SEGMENT_size
    dec ecx
    jmp .wrange_segment
.wrange_no:
    xor eax, eax
    ret

; RDI=normalized IRQ_FRAME *. Accept the one fixed stdout write and exit
; sequence from the static fixture. The write reads only its verified RX buffer;
; the exit rewrites IRETQ to the DPL0 root-restoration continuation.
; Reclaim at the boundary, never during a multi-row syscall. No I/O.
; Keep two slots available for source/destination lookup or creation.
; Dirty or uncertain namespaces must retain their volatile metadata.
ext4_reclaim_at_syscall_boundary:
    cmp byte [rel ext4_namespace_sparse], 1
    jne .done
    cmp byte [rel kernel_user_snapshot_dirty], 0
    jne .done
    cmp byte [rel ext4_writeback_failed], 0
    jne .done
    cmp dword [rel ext4_namespace + EXT4_NAMESPACE.count], EXT4_CACHE_MAX_NODES - 1
    jb .done
    push r12
    lea r12, [rel ext4_reclaim_protected]
    lea r8, [rel ext4_namespace + EXT4_NAMESPACE.nodes]
    lea r9, [rel ext4_snapshot_dirty_rows]
    lea r10, [rel ext4_snapshot_capacities]
    xor ecx, ecx
.protect:
    xor eax, eax
    cmp byte [r9 + rcx], 0
    setne al
    cmp dword [r10 + rcx * 4], 0
    setne dl
    or al, dl
    mov [r12 + rcx], al
    inc ecx
    cmp ecx, EXT4_CACHE_MAX_NODES
    jb .protect
    ; The current working directory and both descriptor partitions hold
    ; stable row pointers and therefore pin their complete parent ancestry.
    mov rax, [rel kernel_user_cwd_node]
    test rax, rax
    jz .directory_fds
    sub rax, r8
    cmp rax, EXT4_CACHE_MAX_NODES * EXT4_NODE_size
    jae .directory_fds
    test eax, EXT4_NODE_size - 1
    jnz .directory_fds
    shr rax, 6
    mov byte [r12 + rax], 1
.directory_fds:
    lea r9, [rel kernel_user_ext4_files]
    mov ecx, LINUX_EXT4_DIR_FD_COUNT
.dir_fd:
    cmp dword [r9 + LINUX_EXT4_FD_IN_USE], 0
    je .dir_next_fd
    mov rax, [r9 + LINUX_EXT4_FD_DIR_NODE]
    sub rax, r8
    cmp rax, EXT4_CACHE_MAX_NODES * EXT4_NODE_size
    jae .dir_next_fd
    test eax, EXT4_NODE_size - 1
    jnz .dir_next_fd
    shr rax, 6
    mov byte [r12 + rax], 1
.dir_next_fd:
    add r9, LINUX_EXT4_FD_SIZE
    dec ecx
    jnz .dir_fd
    lea r9, [rel kernel_user_ext4_files + LINUX_EXT4_DIR_FD_COUNT * LINUX_EXT4_FD_SIZE]
    mov ecx, LINUX_EXT4_FILE_FD_COUNT
.file_fd:
    cmp dword [r9 + LINUX_EXT4_FD_IN_USE], 0
    je .file_next_fd
    mov rax, [r9 + LINUX_EXT4_FD_NODE]
    sub rax, r8
    cmp rax, EXT4_CACHE_MAX_NODES * EXT4_NODE_size
    jae .file_next_fd
    test eax, EXT4_NODE_size - 1
    jnz .file_next_fd
    shr rax, 6
    mov byte [r12 + rax], 1
.file_next_fd:
    add r9, LINUX_EXT4_FD_SIZE
    dec ecx
    jnz .file_fd
    lea rdi, [rel ext4_namespace]
    mov rsi, r12
    mov edx, 2
    call ext4_reclaim_metadata_rows
    pop r12
.done:
    ret

kernel_user_exit_handler:
    test rdi, rdi
    jz .user_exit_invalid_nostack
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 8
    mov rbx, rdi

    cmp qword [rbx + IRQ_FRAME_VECTOR_OFFSET], BSP_USER_SYSCALL_VECTOR
    jne .user_exit_invalid
    cmp qword [rbx + IRQ_FRAME_CS_OFFSET], BSP_USER_CS_SELECTOR
    jne .user_exit_invalid
    cmp qword [rbx + IRQ_FRAME_SS_OFFSET], BSP_USER_DS_SELECTOR
    jne .user_exit_invalid
    cmp qword [rel kernel_user_exit_count], 0
    jne .user_exit_invalid
    cmp dword [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.flags], ELF64_PROCESS_STATE_RETAINED_FLAGS
    jne .user_exit_invalid

    mov rax, cr3
    and rax, -4096
    cmp rax, [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.root_physical]
    jne .user_exit_invalid
    mov r12, [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.space_info]
    test r12, r12
    jz .user_exit_invalid
    cmp dword [r12 + PAGING_SPACE_INFO.flags], (PAGING_SPACE_FLAG_VALID | PAGING_SPACE_FLAG_SEALED | PAGING_SPACE_FLAG_EVER_ACTIVATED)
    jne .user_exit_invalid

    ; Require the retained kernel-root destination before accepting either ABI call.
    cmp qword [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.root_set], 0
    je .user_exit_invalid
    cmp qword [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.kernel_root_physical], 0
    je .user_exit_invalid

    call ext4_reclaim_at_syscall_boundary

    ; M228: Linux x86-64 system-call table. RAX = number; arguments in RDI,
    ; RSI, RDX, R10, R8, R9; the result (or -errno) returns in RAX.
    mov rax, [rbx + IRQ_FRAME_RAX_OFFSET]
    cmp rax, LINUX_SYS_WRITE
    je .sys_write
    cmp rax, LINUX_SYS_EXIT
    je .sys_exit
    cmp rax, LINUX_SYS_EXIT_GROUP
    je .sys_exit
    ; M229: identity calls. The only process is PID/TID 1, parent 0, root.
    cmp rax, LINUX_SYS_BRK
    je .sys_brk
    cmp rax, LINUX_SYS_RT_SIGACTION
    je .sys_rt_sigaction
    cmp rax, LINUX_SYS_RT_SIGPROCMASK
    je .sys_rt_sigprocmask
    cmp rax, LINUX_SYS_SCHED_YIELD
    je .sys_ret_zero
    cmp rax, LINUX_SYS_NANOSLEEP
    je .sys_nanosleep
    cmp rax, LINUX_SYS_WRITEV
    je .sys_writev
    cmp rax, LINUX_SYS_IOCTL
    je .sys_ioctl
    cmp rax, LINUX_SYS_MMAP
    je .sys_mmap
    cmp rax, LINUX_SYS_MUNMAP
    je .sys_munmap
    cmp rax, LINUX_SYS_UNAME
    je .sys_uname
    cmp rax, LINUX_SYS_MKNOD
    je .sys_mknod
    cmp rax, LINUX_SYS_MKNODAT
    je .sys_mknodat
    cmp rax, LINUX_SYS_REBOOT
    je .sys_reboot
    cmp rax, LINUX_SYS_INIT_MODULE
    je .sys_init_module
    cmp rax, LINUX_SYS_FINIT_MODULE
    je .sys_finit_module
    cmp rax, LINUX_SYS_DELETE_MODULE
    je .sys_delete_module
    cmp rax, LINUX_SYS_UNSHARE
    je .sys_unshare
    cmp rax, LINUX_SYS_SETNS
    je .sys_setns
    cmp rax, LINUX_SYS_SYNC_FILE_RANGE
    je .sys_sync_file_range
    cmp rax, LINUX_SYS_FALLOCATE
    je .sys_fallocate
    cmp rax, LINUX_SYS_FADVISE64
    je .sys_fadvise64
    cmp rax, LINUX_SYS_READAHEAD
    je .sys_readahead
    cmp rax, LINUX_SYS_CHROOT
    je .sys_path_rdi_enoent
    cmp rax, LINUX_SYS_PIVOT_ROOT
    je .sys_pivot_root
    cmp rax, LINUX_SYS_UMOUNT2
    je .sys_umount2
    cmp rax, LINUX_SYS_SWAPON
    je .sys_swap_path
    cmp rax, LINUX_SYS_SWAPOFF
    je .sys_swap_path
    cmp rax, LINUX_SYS_ACCT
    je .sys_acct
    cmp rax, LINUX_SYS_VHANGUP
    je .sys_vhangup
    cmp rax, LINUX_SYS_SYSLOG
    je .sys_syslog
    cmp rax, LINUX_SYS_SETHOSTNAME
    je .sys_sethostname
    cmp rax, LINUX_SYS_SETDOMAINNAME
    je .sys_setdomainname
    cmp rax, LINUX_SYS_ARCH_PRCTL
    je .sys_arch_prctl
    cmp rax, LINUX_SYS_CLOCK_ADJTIME
    je .sys_clock_adjtime
    cmp rax, LINUX_SYS_ADJTIMEX
    je .sys_adjtimex
    cmp rax, LINUX_SYS_SETTIMEOFDAY
    je .sys_settimeofday
    cmp rax, LINUX_SYS_CLOCK_SETTIME
    je .sys_clock_settime
    cmp rax, LINUX_SYS_CLOCK_GETTIME
    je .sys_clock_gettime
    cmp rax, LINUX_SYS_SET_TID_ADDRESS
    je .sys_set_tid_address
    cmp rax, LINUX_SYS_SET_ROBUST_LIST
    je .sys_set_robust_list
    cmp rax, LINUX_SYS_GETRANDOM
    je .sys_getrandom
    cmp rax, LINUX_SYS_SET_MEMPOLICY
    je .sys_set_mempolicy
    cmp rax, LINUX_SYS_MBIND
    je .sys_mbind
    cmp rax, LINUX_SYS_MIGRATE_PAGES
    je .sys_migrate_pages
    cmp rax, LINUX_SYS_MOVE_PAGES
    je .sys_move_pages
    cmp rax, LINUX_SYS_MSEAL
    je .sys_mseal
    cmp rax, LINUX_SYS_QUOTACTL
    je .sys_quotactl
    cmp rax, LINUX_SYS_SYSFS
    je .sys_sysfs
    cmp rax, LINUX_SYS_FACCESSAT2
    je .sys_faccessat2
    cmp rax, LINUX_SYS_FCHMODAT2
    je .sys_fchmodat2
    cmp rax, LINUX_SYS_MOUNT_SETATTR
    je .sys_mount_setattr
    cmp rax, LINUX_SYS_OPENAT2
    je .sys_openat2
    cmp rax, LINUX_SYS_STATMOUNT
    je .sys_statmount
    cmp rax, LINUX_SYS_FUTEX_WAKE
    je .sys_futex2_wake
    cmp rax, LINUX_SYS_FUTEX_REQUEUE
    je .sys_futex2_requeue
    cmp rax, LINUX_SYS_PROCESS_MADVISE
    je .sys_process_madvise
    cmp rax, LINUX_SYS_CACHESTAT
    je .sys_cachestat
    cmp rax, LINUX_SYS_MAP_SHADOW_STACK
    je .sys_landlock
    cmp rax, LINUX_SYS_COPY_FILE_RANGE
    je .sys_copy_file_range
    cmp rax, LINUX_SYS_PERF_EVENT_OPEN
    je .sys_perf_event_open
    cmp rax, LINUX_SYS_KEXEC_LOAD
    je .sys_kexec_load
    cmp rax, LINUX_SYS_USERFAULTFD
    je .sys_userfaultfd
    ; M358: remap_file_pages only rearranges a shared file mapping
    ; (VM_SHARED with a file); no such mapping can exist here, so every
    ; call is -EINVAL, as Linux returns for any other kind of range.
    cmp rax, LINUX_SYS_REMAP_FILE_PAGES
    je .sys_dup_einval
    cmp rax, LINUX_SYS_PROCESS_VM_READV
    je .sys_process_vm
    cmp rax, LINUX_SYS_PROCESS_VM_WRITEV
    je .sys_process_vm
    cmp rax, LINUX_SYS_KEXEC_FILE_LOAD
    je .sys_kexec_file_load
    cmp rax, LINUX_SYS_LANDLOCK_CREATE_RULESET
    jb .sys_not_landlock
    cmp rax, LINUX_SYS_LANDLOCK_RESTRICT_SELF
    jbe .sys_landlock
.sys_not_landlock:
    cmp rax, LINUX_SYS_LISTMOUNT
    je .sys_listmount
    cmp rax, LINUX_SYS_LSM_GET_SELF_ATTR
    je .sys_lsm_get_self_attr
    cmp rax, LINUX_SYS_LSM_LIST_MODULES
    je .sys_lsm_list_modules
    cmp rax, LINUX_SYS_NAME_TO_HANDLE_AT
    je .sys_name_to_handle_at
    cmp rax, LINUX_SYS_OPEN_BY_HANDLE_AT
    je .sys_open_by_handle_at
    cmp rax, LINUX_SYS_USELIB
    je .sys_path_rdi_enoent
    cmp rax, LINUX_SYS_USTAT
    je .sys_dup_einval
    cmp rax, LINUX_SYS_PIDFD_SEND_SIGNAL
    je .sys_pidfd_send_signal
    cmp rax, LINUX_SYS_PIDFD_GETFD
    je .sys_pidfd_getfd
    cmp rax, LINUX_SYS_PROCESS_MRELEASE
    je .sys_process_mrelease
    cmp rax, LINUX_SYS_SET_MEMPOLICY_HOME_NODE
    je .sys_mempolicy_home_node
    cmp rax, LINUX_SYS_GET_MEMPOLICY
    je .sys_get_mempolicy
    cmp rax, LINUX_SYS_KCMP
    je .sys_kcmp
    cmp rax, LINUX_SYS_GETPID
    je .sys_getpid
    cmp rax, LINUX_SYS_GETTID
    je .sys_gettid
    cmp rax, LINUX_SYS_GETPPID
    je .sys_getppid
    cmp rax, LINUX_SYS_GETUID           ; M295: IDs as setuid/setgid left them
    je .sys_getid
    cmp rax, LINUX_SYS_GETGID
    je .sys_getid
    cmp rax, LINUX_SYS_GETEUID
    je .sys_getid
    cmp rax, LINUX_SYS_GETEGID
    je .sys_getid
    cmp rax, LINUX_SYS_SETUID
    je .sys_setid
    cmp rax, LINUX_SYS_SETGID
    je .sys_setid
    cmp rax, LINUX_SYS_SETGROUPS
    je .sys_setgroups
    cmp rax, LINUX_SYS_SETRESUID
    je .sys_setresid
    cmp rax, LINUX_SYS_SETREUID
    je .sys_setreid
    cmp rax, LINUX_SYS_SETFSUID
    je .sys_setfsid
    cmp rax, LINUX_SYS_RSEQ
    je .sys_rseq
    cmp rax, LINUX_SYS_CLOSE_RANGE
    je .sys_close_range
    cmp rax, LINUX_SYS_SETFSGID
    je .sys_setfsid
    cmp rax, LINUX_SYS_SETREGID
    je .sys_setreid
    cmp rax, LINUX_SYS_SETRESGID
    je .sys_setresid
    cmp rax, LINUX_SYS_PRLIMIT64
    je .sys_prlimit64
    cmp rax, LINUX_SYS_GETCWD
    je .sys_getcwd
    ; M385: open/openat expose the Stage 5 cached ext4 /hello.txt file read-only.
    cmp rax, LINUX_SYS_OPEN
    je .sys_open
    cmp rax, LINUX_SYS_ACCESS
    je .sys_access
    cmp rax, LINUX_SYS_CHDIR            ; M388: root-only cwd resolution
    je .sys_chdir
    cmp rax, LINUX_SYS_FCHDIR
    je .sys_fchdir
    cmp rax, LINUX_SYS_SCHED_RR_GET_INTERVAL
    je .sys_rr_interval
    cmp rax, LINUX_SYS_IOPRIO_GET
    je .sys_ioprio
    cmp rax, LINUX_SYS_GET_ROBUST_LIST
    je .sys_get_robust_list
    cmp rax, LINUX_SYS_IOPRIO_SET
    je .sys_ioprio
    cmp rax, LINUX_SYS_READLINK
    je .sys_readlink
    cmp rax, LINUX_SYS_OPENAT
    je .sys_openat
    cmp rax, LINUX_SYS_READLINKAT
    je .sys_readlinkat
    cmp rax, LINUX_SYS_FACCESSAT
    je .sys_faccessat
    cmp rax, LINUX_SYS_CLOSE
    je .sys_close
    cmp rax, LINUX_SYS_FSTAT
    je .sys_fstat
    cmp rax, LINUX_SYS_READ
    je .sys_read
    cmp rax, LINUX_SYS_FUTEX
    je .sys_futex
    cmp rax, LINUX_SYS_SIGALTSTACK
    je .sys_sigaltstack
    cmp rax, LINUX_SYS_POLL
    je .sys_poll
    cmp rax, LINUX_SYS_GETRUSAGE
    je .sys_getrusage
    cmp rax, LINUX_SYS_FCNTL
    je .sys_fcntl
    cmp rax, LINUX_SYS_SYSINFO
    je .sys_sysinfo
    cmp rax, LINUX_SYS_TIMES
    je .sys_times
    cmp rax, LINUX_SYS_CLOCK_GETRES
    je .sys_clock_getres
    cmp rax, LINUX_SYS_TIME
    je .sys_time
    cmp rax, LINUX_SYS_GETTIMEOFDAY
    je .sys_gettimeofday
    cmp rax, LINUX_SYS_CLOCK_NANOSLEEP
    je .sys_clock_nanosleep
    cmp rax, LINUX_SYS_PREAD64
    je .sys_pread64
    cmp rax, LINUX_SYS_PWRITE64
    je .sys_pwrite64
    cmp rax, LINUX_SYS_PREADV2
    je .sys_preadv2
    cmp rax, LINUX_SYS_EPOLL_CREATE
    je .sys_epoll_create
    cmp rax, LINUX_SYS_INOTIFY_INIT
    je .sys_epoll_enosys
    cmp rax, LINUX_SYS_FANOTIFY_INIT
    je .sys_fanotify_init
    cmp rax, LINUX_SYS_PIDFD_OPEN
    je .sys_pidfd_open
    cmp rax, LINUX_SYS_CLONE3
    je .sys_clone3
    cmp rax, LINUX_SYS_CLONE
    je .sys_clone
    cmp rax, LINUX_SYS_BPF
    je .sys_bpf
    cmp rax, LINUX_SYS_IO_URING_SETUP
    je .sys_io_uring_setup
    cmp rax, LINUX_SYS_ADD_KEY
    je .sys_add_key
    cmp rax, LINUX_SYS_FUTEX2_WAIT
    je .sys_futex2_wait
    cmp rax, LINUX_SYS_FUTEX_WAITV
    je .sys_futex_waitv
    cmp rax, LINUX_SYS_GETITIMER
    je .sys_getitimer
    ; M388: stat/lstat resolve the cached root and hello.txt path entries.
    cmp rax, LINUX_SYS_STAT
    je .sys_stat_path
    cmp rax, LINUX_SYS_LSTAT
    je .sys_lstat_path
    ; M381: creat(path, mode) = open(path, O_CREAT|O_WRONLY|O_TRUNC).
    cmp rax, LINUX_SYS_CREAT
    je .sys_creat
    ; M380: attribute changes on fds.
    cmp rax, LINUX_SYS_FCHMOD
    je .sys_fchmod
    cmp rax, LINUX_SYS_FCHOWN
    je .sys_fchown
    ; Timestamp setters share the snapshot update path.
    cmp rax, LINUX_SYS_UTIME
    je .sys_utime
    cmp rax, LINUX_SYS_UTIMES
    je .sys_utimes
    cmp rax, LINUX_SYS_FUTIMESAT
    je .sys_futimesat
    cmp rax, LINUX_SYS_UTIMENSAT
    je .sys_utimensat
    ; M378: *at path-mutating calls: flag checks, then the path lookup.
    cmp rax, LINUX_SYS_MKDIRAT
    je .sys_mkdirat
    cmp rax, LINUX_SYS_FCHMODAT
    je .sys_fchmodat
    cmp rax, LINUX_SYS_RENAMEAT
    je .sys_renameat
    cmp rax, LINUX_SYS_UNLINKAT
    je .sys_unlinkat
    cmp rax, LINUX_SYS_RENAMEAT2
    je .sys_renameat2
    cmp rax, LINUX_SYS_LINKAT
    je .sys_linkat
    cmp rax, LINUX_SYS_FCHOWNAT
    je .sys_fchownat
    cmp rax, LINUX_SYS_SYMLINKAT
    je .sys_symlinkat
    ; M377: legacy path-mutating calls: no path resolves yet.
    cmp rax, LINUX_SYS_TRUNCATE
    je .sys_truncate
    cmp rax, LINUX_SYS_RENAME
    je .sys_rename
    cmp rax, LINUX_SYS_MKDIR
    je .sys_mkdir
    cmp rax, LINUX_SYS_RMDIR
    je .sys_rmdir
    cmp rax, LINUX_SYS_LINK
    je .sys_link
    cmp rax, LINUX_SYS_UNLINK
    je .sys_unlink
    cmp rax, LINUX_SYS_CHMOD
    je .sys_chmod
    cmp rax, LINUX_SYS_CHOWN
    je .sys_chown
    cmp rax, LINUX_SYS_LCHOWN
    je .sys_lchown
    cmp rax, LINUX_SYS_SYMLINK
    je .sys_symlink
    cmp rax, LINUX_SYS_IOPL
    je .sys_iopl
    cmp rax, LINUX_SYS_IOPERM
    je .sys_ioperm
    cmp rax, LINUX_SYS_SOCKET
    je .sys_socket
    cmp rax, LINUX_SYS_SOCKETPAIR
    je .sys_socket
    cmp rax, LINUX_SYS_CONNECT
    je .sys_sock_fd
    cmp rax, LINUX_SYS_ACCEPT
    je .sys_sock_fd
    cmp rax, LINUX_SYS_SENDTO
    je .sys_sock_fd
    cmp rax, LINUX_SYS_RECVFROM
    je .sys_sock_fd
    cmp rax, LINUX_SYS_SENDMSG
    je .sys_sock_fd
    cmp rax, LINUX_SYS_RECVMSG
    je .sys_sock_fd
    cmp rax, LINUX_SYS_SHUTDOWN
    je .sys_sock_fd
    cmp rax, LINUX_SYS_BIND
    je .sys_sock_fd
    cmp rax, LINUX_SYS_LISTEN
    je .sys_sock_fd
    cmp rax, LINUX_SYS_GETSOCKNAME
    je .sys_sock_fd
    cmp rax, LINUX_SYS_GETPEERNAME
    je .sys_sock_fd
    cmp rax, LINUX_SYS_SETSOCKOPT
    je .sys_sock_fd
    cmp rax, LINUX_SYS_GETSOCKOPT
    je .sys_sock_fd
    cmp rax, LINUX_SYS_ACCEPT4
    je .sys_sock_fd
    cmp rax, LINUX_SYS_RECVMMSG
    je .sys_sock_fd
    cmp rax, LINUX_SYS_SENDMMSG
    je .sys_sock_fd
    cmp rax, LINUX_SYS_MQ_OPEN
    je .sys_mq_open
    cmp rax, LINUX_SYS_MQ_UNLINK
    je .sys_path_rdi_enoent
    cmp rax, LINUX_SYS_MQ_TIMEDSEND
    je .sys_ret_ebadf
    cmp rax, LINUX_SYS_MQ_TIMEDRECEIVE
    je .sys_ret_ebadf
    cmp rax, LINUX_SYS_MQ_NOTIFY
    je .sys_ret_ebadf
    cmp rax, LINUX_SYS_MQ_GETSETATTR
    je .sys_ret_ebadf
    cmp rax, LINUX_SYS_SHMGET
    je .sys_ipcget
    cmp rax, LINUX_SYS_SEMGET
    je .sys_semget
    cmp rax, LINUX_SYS_MSGGET
    je .sys_msgget
    cmp rax, LINUX_SYS_SHMAT
    je .sys_dup_einval
    cmp rax, LINUX_SYS_SHMCTL
    je .sys_dup_einval
    cmp rax, LINUX_SYS_SEMOP
    je .sys_dup_einval
    cmp rax, LINUX_SYS_SEMCTL
    je .sys_dup_einval
    cmp rax, LINUX_SYS_SHMDT
    je .sys_dup_einval
    cmp rax, LINUX_SYS_MSGSND
    je .sys_dup_einval
    cmp rax, LINUX_SYS_MSGRCV
    je .sys_dup_einval
    cmp rax, LINUX_SYS_MSGCTL
    je .sys_dup_einval
    cmp rax, LINUX_SYS_SEMTIMEDOP
    je .sys_dup_einval
    cmp rax, LINUX_SYS_REQUEST_KEY
    je .sys_request_key
    cmp rax, LINUX_SYS_KEYCTL
    je .sys_keyctl
    cmp rax, LINUX_SYS_IO_URING_ENTER
    je .sys_io_uring_fd
    cmp rax, LINUX_SYS_IO_URING_REGISTER
    je .sys_io_uring_fd
    cmp rax, LINUX_SYS_SETXATTRAT
    jb .sys_not_xattrat
    cmp rax, LINUX_SYS_REMOVEXATTRAT
    jbe .sys_xattrat
.sys_not_xattrat:
    cmp rax, LINUX_SYS_SETXATTR
    jb .sys_not_xattr
    cmp rax, LINUX_SYS_FREMOVEXATTR
    jbe .sys_xattr
.sys_not_xattr:
    cmp rax, LINUX_SYS_FORK
    je .sys_pipe_eagain
    cmp rax, LINUX_SYS_VFORK
    je .sys_pipe_eagain
    cmp rax, LINUX_SYS_FANOTIFY_MARK
    je .sys_inotify_rm_watch
    cmp rax, LINUX_SYS_INOTIFY_INIT1
    je .sys_inotify_init1
    cmp rax, LINUX_SYS_INOTIFY_ADD_WATCH
    je .sys_inotify_add_watch
    cmp rax, LINUX_SYS_INOTIFY_RM_WATCH
    je .sys_inotify_rm_watch
    cmp rax, LINUX_SYS_EPOLL_CREATE1
    je .sys_epoll_create1
    cmp rax, LINUX_SYS_EPOLL_CTL
    je .sys_epoll_ctl
    cmp rax, LINUX_SYS_EPOLL_WAIT
    je .sys_epoll_wait
    cmp rax, LINUX_SYS_EPOLL_PWAIT
    je .sys_epoll_wait
    cmp rax, LINUX_SYS_EPOLL_PWAIT2
    je .sys_epoll_wait
    cmp rax, LINUX_SYS_PWRITEV2
    je .sys_preadv2
    cmp rax, LINUX_SYS_PREADV
    je .sys_preadv
    cmp rax, LINUX_SYS_PWRITEV
    je .sys_preadv
    cmp rax, LINUX_SYS_READV
    je .sys_readv
    cmp rax, LINUX_SYS_KILL
    je .sys_kill
    cmp rax, LINUX_SYS_TKILL
    je .sys_tkill
    cmp rax, LINUX_SYS_TGKILL
    je .sys_tgkill
    cmp rax, LINUX_SYS_DUP
    je .sys_dup
    cmp rax, LINUX_SYS_DUP2
    je .sys_dup2
    cmp rax, LINUX_SYS_DUP3
    je .sys_dup3
    cmp rax, LINUX_SYS_PIPE
    je .sys_pipe
    cmp rax, LINUX_SYS_PIPE2
    je .sys_pipe2
    cmp rax, LINUX_SYS_EVENTFD
    je .sys_eventfd
    cmp rax, LINUX_SYS_EVENTFD2
    je .sys_eventfd2
    cmp rax, LINUX_SYS_RT_SIGPENDING
    je .sys_rt_sigpending
    cmp rax, LINUX_SYS_GETPRIORITY
    je .sys_priority
    cmp rax, LINUX_SYS_PRCTL
    je .sys_prctl
    cmp rax, LINUX_SYS_GETGROUPS
    je .sys_getgroups
    cmp rax, LINUX_SYS_GETRLIMIT
    je .sys_getrlimit
    cmp rax, LINUX_SYS_WAIT4
    je .sys_wait4
    cmp rax, LINUX_SYS_NEWFSTATAT
    je .sys_newfstatat
    cmp rax, LINUX_SYS_STATX
    je .sys_statx
    cmp rax, LINUX_SYS_GETCPU
    je .sys_getcpu
    cmp rax, LINUX_SYS_MEMBARRIER
    je .sys_membarrier
    cmp rax, LINUX_SYS_SCHED_SETAFFINITY
    je .sys_sched_setaffinity
    cmp rax, LINUX_SYS_SCHED_SETSCHEDULER
    je .sys_sched_setscheduler
    cmp rax, LINUX_SYS_SETSID
    je .sys_ret_eperm_leader
    cmp rax, LINUX_SYS_PERSONALITY
    je .sys_personality
    cmp rax, LINUX_SYS_FSYNC
    je .sys_fsync
    cmp rax, LINUX_SYS_FDATASYNC
    je .sys_fsync
    cmp rax, LINUX_SYS_SYNC
    je .sys_snapshot_sync
    cmp rax, LINUX_SYS_SYNCFS
    je .sys_syncfs
    cmp rax, LINUX_SYS_FLOCK
    je .sys_flock
    cmp rax, LINUX_SYS_FTRUNCATE
    je .sys_ftruncate
    cmp rax, LINUX_SYS_MINCORE
    je .sys_mincore
    cmp rax, LINUX_SYS_MUNLOCKALL
    je .sys_ret_zero
    cmp rax, LINUX_SYS_MSYNC
    je .sys_msync
    cmp rax, LINUX_SYS_CAPGET
    je .sys_capget
    cmp rax, LINUX_SYS_CAPSET
    je .sys_capget
    cmp rax, LINUX_SYS_MLOCKALL
    je .sys_mlockall
    cmp rax, LINUX_SYS_MLOCK
    je .sys_mlock
    cmp rax, LINUX_SYS_MUNLOCK
    je .sys_mlock
    cmp rax, LINUX_SYS_MLOCK2
    je .sys_mlock2
    cmp rax, LINUX_SYS_SETPGID
    je .sys_setpgid
    cmp rax, LINUX_SYS_SCHED_SETPARAM
    je .sys_sched_setscheduler
    cmp rax, LINUX_SYS_WAITID
    je .sys_waitid
    cmp rax, LINUX_SYS_SETRLIMIT
    je .sys_getrlimit
    cmp rax, LINUX_SYS_GETRESUID
    je .sys_getresid
    cmp rax, LINUX_SYS_GETRESGID
    je .sys_getresid
    cmp rax, LINUX_SYS_SCHED_GET_PRIORITY_MAX
    je .sys_sched_prio_range
    cmp rax, LINUX_SYS_SCHED_GET_PRIORITY_MIN
    je .sys_sched_prio_range
    cmp rax, LINUX_SYS_SCHED_GETSCHEDULER
    je .sys_sched_query
    cmp rax, LINUX_SYS_SCHED_GETPARAM
    je .sys_sched_query
    cmp rax, LINUX_SYS_SETPRIORITY
    je .sys_priority
    cmp rax, LINUX_SYS_GETPGRP
    je .sys_getpgrp
    cmp rax, LINUX_SYS_GETPGID
    je .sys_getpgid
    cmp rax, LINUX_SYS_GETSID
    je .sys_getsid
    cmp rax, LINUX_SYS_UMASK
    je .sys_umask
    cmp rax, LINUX_SYS_SCHED_GETAFFINITY
    je .sys_sched_getaffinity
    cmp rax, LINUX_SYS_MPROTECT
    je .sys_memory_hint
    cmp rax, LINUX_SYS_PKEY_MPROTECT
    je .sys_pkey_mprotect
    cmp rax, LINUX_SYS_PKEY_ALLOC
    je .sys_pkey_alloc
    cmp rax, LINUX_SYS_PKEY_FREE
    je .sys_dup_einval
    cmp rax, LINUX_SYS_MADVISE
    je .sys_memory_hint
    cmp rax, LINUX_SYS_LSEEK
    je .sys_lseek
    cmp rax, LINUX_SYS_GETDENTS64
    je .sys_getdents64
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], -LINUX_ENOSYS
    xor eax, eax
    jmp .user_exit_return

.sys_brk:
    ; M238: brk moves the break inside the pre-mapped heap reserve. Requests
    ; outside [initial break, heap limit] leave it unchanged (Linux's failure
    ; convention). Growth zero-fills, as fresh Linux heap pages are zero.
    ; M470: the reserve comes from the running process's layout.
    mov r13, [rel kernel_user_current_break]
    test r13, r13
    jnz .sys_brk_have_break
    call kernel_user_initial_break
    mov r13, rax
    mov [rel kernel_user_current_break], r13
.sys_brk_have_break:
    mov r14, [rbx + IRQ_FRAME_RDI_OFFSET]
    cmp r14, [rel kernel_user_heap_base]
    jb .sys_brk_return
    cmp r14, [rel kernel_user_heap_limit]
    ja .sys_brk_return
    cmp r14, r13
    jbe .sys_brk_set
    mov rdi, r13
    mov rcx, r14
    sub rcx, r13
    xor eax, eax
    cld
    rep stosb
.sys_brk_set:
    mov r13, r14
    mov [rel kernel_user_current_break], r13
.sys_brk_return:
    mov [rbx + IRQ_FRAME_RAX_OFFSET], r13
    xor eax, eax
    jmp .user_exit_return

.sys_mmap:
    ; M239: anonymous private RW mappings, bump-allocated from the
    ; pre-mapped reserve. Hints are ignored; MAP_FIXED, file mappings,
    ; PROT_EXEC and non-zero offsets give -EINVAL; exhaustion gives -ENOMEM.
    ; PROT_NONE/read-only are not enforced yet: the reserve is RW+NX.
    mov rax, [rbx + IRQ_FRAME_RDX_OFFSET]
    test rax, ~LINUX_PROT_RW_MASK
    jnz .sys_mmap_einval
    cmp qword [rbx + IRQ_FRAME_R10_OFFSET], (LINUX_MAP_PRIVATE | LINUX_MAP_ANONYMOUS)
    jne .sys_mmap_einval
    cmp qword [rbx + IRQ_FRAME_R9_OFFSET], 0
    jne .sys_mmap_einval
    mov r13, [rbx + IRQ_FRAME_RSI_OFFSET]
    test r13, r13
    jz .sys_mmap_einval
    mov rax, [rel kernel_user_mmap_limit]
    sub rax, [rel kernel_user_mmap_base]
    cmp r13, rax
    ja .sys_mmap_enomem
    add r13, ELF64_PAGE_MASK
    and r13, ~ELF64_PAGE_MASK
    mov r14, [rel kernel_user_mmap_next]
    test r14, r14
    jnz .sys_mmap_have_next
    mov r14, [rel kernel_user_mmap_base]
.sys_mmap_have_next:
    mov rax, [rel kernel_user_mmap_limit]
    sub rax, r14
    cmp r13, rax
    ja .sys_mmap_enomem
    mov rdi, r14
    mov rcx, r13
    xor eax, eax
    cld
    rep stosb
    lea rax, [r14 + r13]
    mov [rel kernel_user_mmap_next], rax
    mov [rbx + IRQ_FRAME_RAX_OFFSET], r14
    xor eax, eax
    jmp .user_exit_return
.sys_mmap_einval:
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], -LINUX_EINVAL
    xor eax, eax
    jmp .user_exit_return
.sys_mmap_enomem:
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], -LINUX_ENOMEM
    xor eax, eax
    jmp .user_exit_return

.sys_munmap:
    ; M239: accept page-aligned ranges inside the mmap reserve. Pages are not
    ; reclaimed for reuse yet; the bump allocator only moves forward.
    mov rax, [rbx + IRQ_FRAME_RDI_OFFSET]
    test rax, ELF64_PAGE_MASK
    jnz .sys_mmap_einval
    cmp rax, [rel kernel_user_mmap_base]
    jb .sys_mmap_einval
    mov rdx, [rbx + IRQ_FRAME_RSI_OFFSET]
    test rdx, rdx
    jz .sys_mmap_einval
    add rdx, rax
    jc .sys_mmap_einval
    cmp rdx, [rel kernel_user_mmap_limit]
    ja .sys_mmap_einval
    jmp .sys_ret_zero

.sys_uname:
    ; M232: uname(buf) fills a struct utsname inside one writable PT_LOAD.
    mov rdi, [rbx + IRQ_FRAME_RDI_OFFSET]
    mov esi, LINUX_UTSNAME_SIZE
    call kernel_user_range_writable
    test eax, eax
    jnz .sys_uname_ok
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], -LINUX_EFAULT
    xor eax, eax
    jmp .user_exit_return
.sys_uname_ok:
    call .sys_utsname_init
    mov rdi, [rbx + IRQ_FRAME_RDI_OFFSET]
    lea rsi, [rel kernel_user_utsname]
    mov ecx, LINUX_UTSNAME_SIZE
    cld
    rep movsb
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], 0
    xor eax, eax
    jmp .user_exit_return

.sys_utsname_init:
    ; M314: the live utsname starts as a copy of the template.
    cmp byte [rel kernel_user_utsname_set], 0
    jne .sys_utsname_init_done
    lea rdi, [rel kernel_user_utsname]
    lea rsi, [rel kernel_utsname_template]
    mov ecx, LINUX_UTSNAME_SIZE
    cld
    rep movsb
    mov byte [rel kernel_user_utsname_set], 1
.sys_utsname_init_done:
    ret

.sys_sethostname:
    ; M314: sethostname(name, len) replaces utsname.nodename.
    mov r12d, LINUX_UTSNAME_FIELD
    jmp .sys_setutsfield
.sys_setdomainname:
    ; M314: setdomainname(name, len) replaces utsname.domainname.
    mov r12d, 5 * LINUX_UTSNAME_FIELD
.sys_setutsfield:
    ; Needs CAP_SYS_ADMIN; len above 64 is -EINVAL; unreadable is -EFAULT.
    call kernel_user_caps_load
    bt rax, LINUX_CAP_SYS_ADMIN
    jnc .sys_getrlimit_eperm
    mov r13, [rbx + IRQ_FRAME_RSI_OFFSET]
    cmp r13, LINUX_UTS_NAME_MAX
    ja .sys_dup_einval
    mov rdi, [rbx + IRQ_FRAME_RDI_OFFSET]
    mov rsi, r13
    call kernel_user_range_readable
    test eax, eax
    jz .sys_misc_efault
    call .sys_utsname_init
    lea rdi, [rel kernel_user_utsname]
    add rdi, r12
    push rdi
    xor eax, eax
    mov ecx, LINUX_UTSNAME_FIELD
    cld
    rep stosb
    pop rdi
    mov rsi, [rbx + IRQ_FRAME_RDI_OFFSET]
    mov rcx, r13
    rep movsb
    jmp .sys_ret_zero

.sys_mknod:
    ; M325: mknod(path, mode, dev) / mknodat(dirfd, path, mode, dev). The
    ; file type is checked first: a directory is -EPERM, an unknown type
    ; -EINVAL; then the path is read and its directory is not found.
    mov eax, [rbx + IRQ_FRAME_RSI_OFFSET]
    lea rcx, [rel .sys_path_rdi_enoent]
    jmp .sys_mknod_type
.sys_mknodat:
    mov eax, [rbx + IRQ_FRAME_RDX_OFFSET]
    lea rcx, [rel .sys_path_rsi_enoent]
.sys_mknod_type:
    and eax, 0o170000
    jz .sys_mknod_ok
    cmp eax, 0o040000
    je .sys_getrlimit_eperm
    cmp eax, 0o100000
    je .sys_mknod_ok
    cmp eax, 0o020000
    je .sys_mknod_ok
    cmp eax, 0o060000
    je .sys_mknod_ok
    cmp eax, 0o010000
    je .sys_mknod_ok
    cmp eax, 0o140000
    jne .sys_dup_einval
.sys_mknod_ok:
    jmp rcx

.sys_reboot:
    ; M324: reboot(magic1, magic2, cmd, arg) needs CAP_SYS_BOOT, then the
    ; Linux magic numbers. CAD_ON/CAD_OFF set the Ctrl-Alt-Del flag;
    ; there is no kexec image (-EINVAL) or hibernation (-ENOSYS), and
    ; restart, halt and power-off are not supported yet (-ENOSYS).
    call kernel_user_caps_load
    bt rax, LINUX_CAP_SYS_BOOT
    jnc .sys_getrlimit_eperm
    cmp dword [rbx + IRQ_FRAME_RDI_OFFSET], LINUX_REBOOT_MAGIC1
    jne .sys_dup_einval
    mov eax, [rbx + IRQ_FRAME_RSI_OFFSET]
    cmp eax, 672274793
    je .sys_reboot_cmd
    cmp eax, 85072278
    je .sys_reboot_cmd
    cmp eax, 369367448
    je .sys_reboot_cmd
    cmp eax, 537993216
    jne .sys_dup_einval
.sys_reboot_cmd:
    mov eax, [rbx + IRQ_FRAME_RDX_OFFSET]
    test eax, eax
    jz .sys_reboot_cad
    cmp eax, LINUX_REBOOT_CMD_CAD_ON
    je .sys_reboot_cad
    cmp eax, LINUX_REBOOT_CMD_KEXEC
    je .sys_dup_einval
    cmp eax, 0x01234567
    je .sys_reboot_enosys
    cmp eax, 0xCDEF0123
    je .sys_reboot_enosys
    cmp eax, 0x4321FEDC
    je .sys_reboot_enosys
    cmp eax, 0xA1B2C3D4
    je .sys_reboot_enosys
    cmp eax, LINUX_REBOOT_CMD_SW_SUSPEND
    jne .sys_dup_einval
.sys_reboot_enosys:
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], -LINUX_ENOSYS
    xor eax, eax
    jmp .user_exit_return
.sys_reboot_cad:
    test eax, eax
    setnz byte [rel kernel_user_cad_enabled]
    jmp .sys_ret_zero

.sys_init_module:
    ; M323: init_module(image, len, args): there is no module loader, so a
    ; readable image of at least an ELF header is still -ENOEXEC.
    ; M323: module calls need CAP_SYS_MODULE.
    call kernel_user_caps_load
    bt rax, LINUX_CAP_SYS_MODULE
    jnc .sys_getrlimit_eperm
    mov rsi, [rbx + IRQ_FRAME_RSI_OFFSET]
    cmp rsi, 64
    jb .sys_module_enoexec
    mov rdi, [rbx + IRQ_FRAME_RDI_OFFSET]
    call kernel_user_range_readable
    test eax, eax
    jz .sys_misc_efault
.sys_module_enoexec:
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], -LINUX_ENOEXEC
    xor eax, eax
    jmp .user_exit_return
.sys_finit_module:
    ; M323: finit_module(fd, args, flags): flags beyond 7 -EINVAL, a
    ; closed fd -EBADF; no open fd is a regular file, so -EINVAL.
    ; M323: module calls need CAP_SYS_MODULE.
    call kernel_user_caps_load
    bt rax, LINUX_CAP_SYS_MODULE
    jnc .sys_getrlimit_eperm
    test dword [rbx + IRQ_FRAME_RDX_OFFSET], ~7
    jnz .sys_dup_einval
    mov rdi, [rbx + IRQ_FRAME_RDI_OFFSET]
    call kernel_user_fd_state
    test eax, eax
    jz .sys_ret_ebadf
    jmp .sys_dup_einval
.sys_delete_module:
    ; M323: delete_module(name, flags): the name must be readable; no
    ; module is loaded, so -ENOENT.
    ; M323: module calls need CAP_SYS_MODULE.
    call kernel_user_caps_load
    bt rax, LINUX_CAP_SYS_MODULE
    jnc .sys_getrlimit_eperm
    mov rdi, [rbx + IRQ_FRAME_RDI_OFFSET]
    mov esi, 1
    call kernel_user_range_readable
    test eax, eax
    jz .sys_misc_efault
    jmp .sys_ret_enoent

.sys_unshare:
    ; M322: unshare(flags). The one single-threaded process already owns
    ; its VM, fs, files, signal handlers and SysV undo list; there are no
    ; namespaces, so any other bit is -EINVAL.
    mov rax, [rbx + IRQ_FRAME_RDI_OFFSET]
    test rax, ~LINUX_UNSHARE_NOOP_FLAGS
    jnz .sys_dup_einval
    jmp .sys_ret_zero
.sys_setns:
    ; M322: setns(fd, nstype): no fd refers to a namespace.
    mov rdi, [rbx + IRQ_FRAME_RDI_OFFSET]
    call kernel_user_fd_state
    test eax, eax
    jz .sys_ret_ebadf
    jmp .sys_dup_einval

.sys_sync_file_range:
    ; M321: sync_file_range(fd, offset, nbytes, flags): bad fd -EBADF;
    ; flags beyond 7, a negative range or one that overflows -EINVAL; no
    ; open fd is a regular file, so -ESPIPE.
    mov rdi, [rbx + IRQ_FRAME_RDI_OFFSET]
    call kernel_user_fd_state
    test eax, eax
    jz .sys_ret_ebadf
    test dword [rbx + IRQ_FRAME_R10_OFFSET], ~7
    jnz .sys_dup_einval
    mov rax, [rbx + IRQ_FRAME_RSI_OFFSET]
    test rax, rax
    js .sys_dup_einval
    add rax, [rbx + IRQ_FRAME_RDX_OFFSET]
    js .sys_dup_einval
    cmp qword [rbx + IRQ_FRAME_RDX_OFFSET], 0
    jl .sys_dup_einval
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], -LINUX_ESPIPE
    xor eax, eax
    jmp .user_exit_return

.sys_fallocate:
    ; M321: fallocate(fd, mode, offset, len): bad fd -EBADF; offset < 0
    ; or len <= 0 -EINVAL; unknown mode bits -EOPNOTSUPP; a pipe's read
    ; end -EBADF, its write end -ESPIPE; console/eventfd -ENODEV.
    mov rdi, [rbx + IRQ_FRAME_RDI_OFFSET]
    call kernel_user_fd_state
    test eax, eax
    jz .sys_ret_ebadf
    cmp qword [rbx + IRQ_FRAME_RDX_OFFSET], 0
    jl .sys_dup_einval
    cmp qword [rbx + IRQ_FRAME_R10_OFFSET], 0
    jle .sys_dup_einval
    test dword [rbx + IRQ_FRAME_RSI_OFFSET], ~0x7F
    jnz .sys_fallocate_eopnotsupp
    test eax, LINUX_FD_PIPE_READ
    jnz .sys_ret_ebadf
    test eax, LINUX_FD_PIPE_WRITE
    jnz .sys_lseek
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], -LINUX_ENODEV
    xor eax, eax
    jmp .user_exit_return
.sys_fallocate_eopnotsupp:
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], -LINUX_EOPNOTSUPP
    xor eax, eax
    jmp .user_exit_return

.sys_fadvise64:
    ; fadvise64 uses a signed 32-bit fd and advice plus signed 64-bit range.
    ; The cached ext4 image is already resident, so supported hints are no-ops.
    mov edi, [rbx + IRQ_FRAME_RDI_OFFSET]
    call kernel_user_fd_state
    test eax, eax
    jz .sys_ret_ebadf
    and eax, LINUX_FD_TYPE_MASK
    test eax, LINUX_FD_EXT4_READ
    jnz .sys_fadvise64_ext4
    test eax, LINUX_FD_EVENTFD
    jnz .sys_dup_einval
    test eax, LINUX_FD_PIPE_READ | LINUX_FD_PIPE_WRITE
    jnz .sys_positional_io_espipe
    test eax, LINUX_FD_EXT4_DIR
    jz .sys_dup_einval
.sys_fadvise64_ext4:
    mov rax, [rbx + IRQ_FRAME_RSI_OFFSET]
    test rax, rax
    js .sys_dup_einval
    mov rax, [rbx + IRQ_FRAME_RDX_OFFSET]
    test rax, rax
    js .sys_dup_einval
    mov eax, [rbx + IRQ_FRAME_R10_OFFSET]
    cmp eax, 5                         ; POSIX_FADV_NORMAL through DONTNEED
    ja .sys_dup_einval
    jmp .sys_ret_zero
.sys_readahead:
    ; readahead requires a readable regular file; the ext4 data block is
    ; already cached, so a valid request is a no-op. fd is signed 32-bit.
    mov edi, [rbx + IRQ_FRAME_RDI_OFFSET]
    call kernel_user_fd_state
    test eax, eax
    jz .sys_ret_ebadf
    test eax, LINUX_FD_PIPE_WRITE
    jnz .sys_ret_ebadf
    test eax, LINUX_FD_EXT4_READ
    jnz .sys_readahead_ext4
    jmp .sys_dup_einval
.sys_readahead_ext4:
    mov rax, [rbx + IRQ_FRAME_RSI_OFFSET]
    test rax, rax
    js .sys_dup_einval
    mov rax, [rbx + IRQ_FRAME_RDX_OFFSET]
    test rax, rax
    js .sys_dup_einval
    jmp .sys_ret_zero

.sys_pivot_root:
    ; M319: pivot_root(new_root, put_old) needs CAP_SYS_ADMIN; both paths
    ; are read and new_root is not found. chroot (path lookup first, as
    ; Linux) is -ENOENT through .sys_path_rdi_enoent.
    call kernel_user_caps_load
    bt rax, LINUX_CAP_SYS_ADMIN
    jnc .sys_getrlimit_eperm
    jmp .sys_path_rdi_enoent

.sys_umount2:
    ; M318: umount2(target, flags): flags beyond FORCE|DETACH|EXPIRE|
    ; NOFOLLOW are -EINVAL; then like swapon/swapoff.
    test qword [rbx + IRQ_FRAME_RSI_OFFSET], ~LINUX_UMOUNT_FLAGS
    jnz .sys_dup_einval
.sys_swap_path:
    ; M318: swapon/swapoff/umount2 need CAP_SYS_ADMIN; there is no file
    ; or mount to name, so a readable path is -ENOENT.
    call kernel_user_caps_load
    bt rax, LINUX_CAP_SYS_ADMIN
    jnc .sys_getrlimit_eperm
    jmp .sys_path_rdi_enoent

.sys_acct:
    ; M317: acct(path) needs CAP_SYS_PACCT. acct(NULL) turns accounting
    ; off (it is never on); any file path is read and is not found.
    call kernel_user_caps_load
    bt rax, LINUX_CAP_SYS_PACCT
    jnc .sys_getrlimit_eperm
    cmp qword [rbx + IRQ_FRAME_RDI_OFFSET], 0
    je .sys_ret_zero
    jmp .sys_path_rdi_enoent

.sys_vhangup:
    ; M316: vhangup() needs CAP_SYS_TTY_CONFIG; the console has no other
    ; sessions to hang up, so it then succeeds.
    call kernel_user_caps_load
    bt rax, LINUX_CAP_SYS_TTY_CONFIG
    jnc .sys_getrlimit_eperm
    jmp .sys_ret_zero

.sys_syslog:
    ; M315: syslog(type, buf, len) over an empty kernel log. READ_ALL (3)
    ; and SIZE_BUFFER (10) are unprivileged; actions 0-9 need CAP_SYSLOG.
    mov eax, [rbx + IRQ_FRAME_RDI_OFFSET]
    cmp eax, 10
    ja .sys_dup_einval
    je .sys_syslog_size
    cmp eax, 3
    je .sys_syslog_read
    push rax
    call kernel_user_caps_load
    bt rax, LINUX_CAP_SYSLOG
    pop rax
    jnc .sys_getrlimit_eperm
    cmp eax, 2
    je .sys_syslog_read
    cmp eax, 4
    je .sys_syslog_read
    jmp .sys_ret_zero
.sys_syslog_read:
    ; NULL buf or negative len is -EINVAL; len 0 reads nothing.
    mov rdi, [rbx + IRQ_FRAME_RSI_OFFSET]
    test rdi, rdi
    jz .sys_dup_einval
    movsxd rsi, dword [rbx + IRQ_FRAME_RDX_OFFSET]
    test rsi, rsi
    js .sys_dup_einval
    jz .sys_ret_zero
    call kernel_user_range_writable
    test eax, eax
    jz .sys_misc_efault
    jmp .sys_ret_zero
.sys_syslog_size:
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], LINUX_SYSLOG_BUFFER
    xor eax, eax
    jmp .user_exit_return

.sys_arch_prctl:
    ; M233: arch_prctl(ARCH_SET_FS/ARCH_GET_FS, addr) for libc TLS. The
    ; kernel's own FS base is saved on first use and restored at exit.
    mov rax, [rbx + IRQ_FRAME_RDI_OFFSET]
    cmp rax, LINUX_ARCH_SET_FS
    je .sys_set_fs
    cmp rax, LINUX_ARCH_GET_FS
    je .sys_get_fs
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], -LINUX_EINVAL
    xor eax, eax
    jmp .user_exit_return
.sys_set_fs:
    mov r13, [rbx + IRQ_FRAME_RSI_OFFSET]
    mov rax, ELF64_USER_ADDRESS_LIMIT
    cmp r13, rax
    jb .sys_set_fs_ok
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], -LINUX_EPERM
    xor eax, eax
    jmp .user_exit_return
.sys_set_fs_ok:
    cmp byte [rel kernel_user_fs_saved], 0
    jne .sys_set_fs_write
    mov ecx, LINUX_MSR_FS_BASE
    rdmsr
    mov [rel kernel_user_saved_fs_base], eax
    mov [rel kernel_user_saved_fs_base + 4], edx
    mov byte [rel kernel_user_fs_saved], 1
.sys_set_fs_write:
    mov ecx, LINUX_MSR_FS_BASE
    mov eax, r13d
    mov rdx, r13
    shr rdx, 32
    wrmsr
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], 0
    xor eax, eax
    jmp .user_exit_return
.sys_get_fs:
    mov rdi, [rbx + IRQ_FRAME_RSI_OFFSET]
    mov esi, 8
    call kernel_user_range_writable
    test eax, eax
    jnz .sys_get_fs_ok
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], -LINUX_EFAULT
    xor eax, eax
    jmp .user_exit_return
.sys_get_fs_ok:
    mov ecx, LINUX_MSR_FS_BASE
    rdmsr
    shl rdx, 32
    or rax, rdx
    mov rdi, [rbx + IRQ_FRAME_RSI_OFFSET]
    mov [rdi], rax
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], 0
    xor eax, eax
    jmp .user_exit_return

.sys_clock_gettime:
    ; M234: monotonic clocks from the calibrated TSC, counted from calibration.
    xor r14d, r14d                   ; R14 = seconds added to the monotonic value
    mov rax, [rbx + IRQ_FRAME_RDI_OFFSET]
    cmp rax, LINUX_CLOCK_REALTIME
    jne .sys_clock_not_realtime
    mov r14, [rel kernel_boot_epoch_seconds]
    test r14, r14
    jnz .sys_clock_id_ok
    jmp .sys_clock_einval
.sys_clock_not_realtime:
    cmp rax, LINUX_CLOCK_MONOTONIC
    je .sys_clock_id_ok
    cmp rax, LINUX_CLOCK_MONOTONIC_RAW
    je .sys_clock_id_ok
    cmp rax, LINUX_CLOCK_BOOTTIME
    je .sys_clock_id_ok
.sys_clock_einval:
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], -LINUX_EINVAL
    xor eax, eax
    jmp .user_exit_return
.sys_clock_id_ok:
    mov r13, [rel kernel_tsc_hz]
    test r13, r13
    jz .sys_clock_einval
    mov rdi, [rbx + IRQ_FRAME_RSI_OFFSET]
    mov esi, 16
    call kernel_user_range_writable
    test eax, eax
    jnz .sys_clock_buffer_ok
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], -LINUX_EFAULT
    xor eax, eax
    jmp .user_exit_return
.sys_clock_buffer_ok:
    rdtsc
    shl rdx, 32
    or rax, rdx
    sub rax, [rel kernel_tsc_base]
    mov ecx, LINUX_NSEC_PER_SEC
    mul rcx
    div r13                          ; RAX = nanoseconds since calibration
    xor edx, edx
    div rcx                          ; RAX = seconds, RDX = nanoseconds
    add rax, r14
    mov rdi, [rbx + IRQ_FRAME_RSI_OFFSET]
    mov [rdi], rax
    mov [rdi + 8], rdx
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], 0
    xor eax, eax
    jmp .user_exit_return

.sys_settimeofday:
    ; M327: settimeofday(tv, tz), checked in Linux's order: both structs
    ; readable (-EFAULT), tv_usec below 1e6 and tv_sec not negative
    ; (-EINVAL), CAP_SYS_TIME (-EPERM), then tz_minuteswest within +-15h
    ; (-EINVAL). tz is stored for gettimeofday; tv sets CLOCK_REALTIME.
    mov r13, [rbx + IRQ_FRAME_RDI_OFFSET]
    mov r14, [rbx + IRQ_FRAME_RSI_OFFSET]
    test r13, r13
    jz .sys_stod_tz_read
    mov rdi, r13
    mov esi, 16
    call kernel_user_range_readable
    test eax, eax
    jz .sys_misc_efault
    cmp qword [r13 + 8], LINUX_USEC_PER_SEC
    jae .sys_clock_einval
.sys_stod_tz_read:
    test r14, r14
    jz .sys_stod_valid
    mov rdi, r14
    mov esi, 8
    call kernel_user_range_readable
    test eax, eax
    jz .sys_misc_efault
.sys_stod_valid:
    test r13, r13
    jz .sys_stod_cap
    cmp qword [r13], 0
    jl .sys_clock_einval
.sys_stod_cap:
    call kernel_user_caps_load
    bt rax, LINUX_CAP_SYS_TIME
    jnc .sys_getrlimit_eperm
    test r14, r14
    jz .sys_stod_tv
    mov eax, [r14]
    add eax, 15 * 60
    cmp eax, 30 * 60
    ja .sys_clock_einval
    mov rax, [r14]
    mov [rel kernel_user_timezone], rax
.sys_stod_tv:
    test r13, r13
    jz .sys_ret_zero
    mov r12, [r13]
    jmp .sys_clock_settime_set

.sys_clock_settime:
    ; M326: clock_settime(clockid, tp). Only CLOCK_REALTIME can be set
    ; (the monotonic clocks and unknown ids are -EINVAL); tp must be
    ; readable, a valid timespec (else -EINVAL), and the caller needs
    ; CAP_SYS_TIME. The boot epoch moves so CLOCK_REALTIME reads tv_sec
    ; now (whole seconds: sub-second parts follow the monotonic clock).
    mov rax, [rbx + IRQ_FRAME_RDI_OFFSET]
    cmp rax, LINUX_CLOCK_REALTIME
    jne .sys_clock_einval
    mov rdi, [rbx + IRQ_FRAME_RSI_OFFSET]
    mov esi, 16
    call kernel_user_range_readable
    test eax, eax
    jz .sys_misc_efault
    mov rdi, [rbx + IRQ_FRAME_RSI_OFFSET]
    mov r12, [rdi]
    test r12, r12
    js .sys_clock_einval
    cmp qword [rdi + 8], LINUX_NSEC_PER_SEC
    jae .sys_clock_einval
    call kernel_user_caps_load
    bt rax, LINUX_CAP_SYS_TIME
    jnc .sys_getrlimit_eperm
.sys_clock_settime_set:
    ; R12 = the new CLOCK_REALTIME whole seconds.
    mov r13, [rel kernel_tsc_hz]
    test r13, r13
    jz .sys_clock_einval
    rdtsc
    shl rdx, 32
    or rax, rdx
    sub rax, [rel kernel_tsc_base]
    xor edx, edx
    div r13                          ; RAX = whole seconds since calibration
    sub r12, rax
    jg .sys_clock_settime_store
    mov r12d, 1                      ; 0 means "no wall clock"; keep it set
.sys_clock_settime_store:
    mov [rel kernel_boot_epoch_seconds], r12
    jmp .sys_ret_zero

.sys_mbind:
    ; M332: mbind(start, len, mode, nodemask, maxnode, flags) with one
    ; NUMA node: start must be page aligned, the range readable, and the
    ; mode/nodemask valid as for set_mempolicy; the task policy is kept.
    mov rax, [rbx + IRQ_FRAME_RDI_OFFSET]
    test eax, 0xFFF
    jnz .sys_dup_einval
    mov eax, [rbx + IRQ_FRAME_RDX_OFFSET]
    mov r12d, eax
    and r12d, ~LINUX_MPOL_MODE_FLAGS
    cmp r12d, LINUX_MPOL_MAX
    ja .sys_dup_einval
    and eax, 0xC000
    cmp eax, 0xC000
    je .sys_dup_einval
    mov rsi, [rbx + IRQ_FRAME_RSI_OFFSET]
    test rsi, rsi
    jz .sys_mbind_mask
    mov rdi, [rbx + IRQ_FRAME_RDI_OFFSET]
    call kernel_user_range_readable
    test eax, eax
    jz .sys_misc_efault
.sys_mbind_mask:
    xor r13d, r13d
    mov rdi, [rbx + IRQ_FRAME_R10_OFFSET]
    test rdi, rdi
    jz .sys_mbind_nodes
    mov rcx, [rbx + IRQ_FRAME_R8_OFFSET]
    cmp rcx, 1
    jbe .sys_mbind_nodes
    mov esi, 8
    call kernel_user_range_readable
    test eax, eax
    jz .sys_misc_efault
    mov rdi, [rbx + IRQ_FRAME_R10_OFFSET]
    mov r13, [rdi]
    mov rcx, [rbx + IRQ_FRAME_R8_OFFSET]
    dec rcx
    cmp rcx, 64
    jae .sys_mbind_nodes
    mov rax, 1
    shl rax, cl
    dec rax
    and r13, rax
.sys_mbind_nodes:
    test r12d, r12d
    jz .sys_mbind_empty
    cmp r12d, 4
    je .sys_mbind_empty
    cmp r12d, 1
    je .sys_ret_zero
    test r13d, 1
    jz .sys_dup_einval
    jmp .sys_ret_zero
.sys_mbind_empty:
    test r13, r13
    jnz .sys_dup_einval
    jmp .sys_ret_zero
.sys_set_mempolicy:
    ; M331: set_mempolicy(mode, nodemask, maxnode) with one NUMA node (0).
    ; Unknown modes, STATIC_NODES with RELATIVE_NODES, DEFAULT or LOCAL
    ; with nodes, and BIND/INTERLEAVE/PREFERRED_MANY/WEIGHTED_INTERLEAVE
    ; without node 0 are -EINVAL; PREFERRED may name no node (local).
    mov eax, [rbx + IRQ_FRAME_RDI_OFFSET]
    mov r12d, eax
    and r12d, ~LINUX_MPOL_MODE_FLAGS
    cmp r12d, LINUX_MPOL_MAX
    ja .sys_dup_einval
    and eax, 0xC000
    cmp eax, 0xC000
    je .sys_dup_einval
    xor r13d, r13d                   ; R13 = first nodemask word (bits)
    mov rdi, [rbx + IRQ_FRAME_RSI_OFFSET]
    test rdi, rdi
    jz .sys_set_mempolicy_nodes
    mov rcx, [rbx + IRQ_FRAME_RDX_OFFSET]
    cmp rcx, 1
    jbe .sys_set_mempolicy_nodes
    mov esi, 8
    call kernel_user_range_readable
    test eax, eax
    jz .sys_misc_efault
    mov rdi, [rbx + IRQ_FRAME_RSI_OFFSET]
    mov r13, [rdi]
    mov rcx, [rbx + IRQ_FRAME_RDX_OFFSET]
    dec rcx                          ; Linux reads maxnode - 1 bits
    cmp rcx, 64
    jae .sys_set_mempolicy_nodes
    mov rax, 1
    shl rax, cl
    dec rax
    and r13, rax
.sys_set_mempolicy_nodes:
    test r12d, r12d
    jz .sys_set_mempolicy_empty
    cmp r12d, 4
    je .sys_set_mempolicy_empty
    cmp r12d, 1
    je .sys_set_mempolicy_store
    test r13d, 1
    jz .sys_dup_einval
    jmp .sys_set_mempolicy_store
.sys_set_mempolicy_empty:
    test r13, r13
    jnz .sys_dup_einval
.sys_set_mempolicy_store:
    mov [rel kernel_user_mempolicy], r12b
    jmp .sys_ret_zero

.sys_get_mempolicy:
    ; M331: get_mempolicy(policy, nmask, maxnode, addr, flags). Flags are
    ; NODE 1, ADDR 2, MEMS_ALLOWED 4; nmask needs maxnode >= 1. ADDR
    ; reports the (default) policy of a mapped address, or its node 0;
    ; NODE alone is -EINVAL (no interleave); MEMS_ALLOWED gives {0}.
    mov r12d, [rbx + IRQ_FRAME_R8_OFFSET]
    test r12d, ~7
    jnz .sys_dup_einval
    cmp qword [rbx + IRQ_FRAME_RSI_OFFSET], 0
    je .sys_get_mempolicy_flags
    cmp qword [rbx + IRQ_FRAME_RDX_OFFSET], 0
    je .sys_dup_einval
    cmp qword [rbx + IRQ_FRAME_RDX_OFFSET], 4096 * 8
    ja .sys_dup_einval
.sys_get_mempolicy_flags:
    xor r13d, r13d                   ; R13 = policy value to report
    xor r14d, r14d                   ; R14 = node mask to report
    test r12d, 4
    jz .sys_get_mempolicy_addr
    test r12d, 3
    jnz .sys_dup_einval
    mov r14d, 1
    jmp .sys_get_mempolicy_write
.sys_get_mempolicy_addr:
    test r12d, 2
    jz .sys_get_mempolicy_task
    mov rdi, [rbx + IRQ_FRAME_R10_OFFSET]
    mov esi, 1
    call kernel_user_range_readable
    test eax, eax
    jz .sys_misc_efault
    jmp .sys_get_mempolicy_write
.sys_get_mempolicy_task:
    test r12d, 1
    jnz .sys_dup_einval
    cmp qword [rbx + IRQ_FRAME_R10_OFFSET], 0
    jne .sys_dup_einval
    movzx r13d, byte [rel kernel_user_mempolicy]
    test r13d, r13d
    jz .sys_get_mempolicy_write
    cmp r13d, 4
    je .sys_get_mempolicy_local
    mov r14d, 1
    jmp .sys_get_mempolicy_write
.sys_get_mempolicy_local:
    xor r13d, r13d                   ; MPOL_LOCAL reads back as DEFAULT
.sys_get_mempolicy_write:
    mov rdi, [rbx + IRQ_FRAME_RDI_OFFSET]
    test rdi, rdi
    jz .sys_get_mempolicy_mask
    mov esi, 4
    call kernel_user_range_writable
    test eax, eax
    jz .sys_misc_efault
    mov rdi, [rbx + IRQ_FRAME_RDI_OFFSET]
    mov [rdi], r13d
.sys_get_mempolicy_mask:
    mov rdi, [rbx + IRQ_FRAME_RSI_OFFSET]
    test rdi, rdi
    jz .sys_ret_zero
    mov rsi, [rbx + IRQ_FRAME_RDX_OFFSET]
    add rsi, 63
    shr rsi, 6
    shl rsi, 3                       ; whole 64-bit words for maxnode bits
    mov r12, rsi
    call kernel_user_range_writable
    test eax, eax
    jz .sys_misc_efault
    mov rdi, [rbx + IRQ_FRAME_RSI_OFFSET]
    mov rcx, r12
    xor eax, eax
    cld
    rep stosb
    mov rdi, [rbx + IRQ_FRAME_RSI_OFFSET]
    or [rdi], r14b
    jmp .sys_ret_zero

.sys_mempolicy_home_node:
    ; M335: set_mempolicy_home_node(start, len, home_node, flags). Flags
    ; must be 0, start page aligned, start + len must not wrap, and node 0
    ; is the only node (-EINVAL otherwise). No range carries a bind or
    ; preferred-many policy, so there is nothing to update (0).
    cmp qword [rbx + IRQ_FRAME_R10_OFFSET], 0
    jne .sys_dup_einval
    cmp qword [rbx + IRQ_FRAME_RDX_OFFSET], 0
    jne .sys_dup_einval
    mov rax, [rbx + IRQ_FRAME_RDI_OFFSET]
    test eax, 0xFFF
    jnz .sys_dup_einval
    add rax, [rbx + IRQ_FRAME_RSI_OFFSET]
    jc .sys_dup_einval
    jmp .sys_ret_zero
.sys_pidfd_send_signal:
    ; M336: pidfd_send_signal(pidfd, sig, info, flags), pidfd_getfd(pidfd,
    ; fd, flags) and process_mrelease(pidfd, flags). Nonzero flags are
    ; -EINVAL first; there is no pidfd_open yet, so no descriptor is a
    ; pidfd and every call is then -EBADF.
    cmp dword [rbx + IRQ_FRAME_R10_OFFSET], 0
    jne .sys_dup_einval
    jmp .sys_ret_ebadf
.sys_pidfd_getfd:
    cmp dword [rbx + IRQ_FRAME_RDX_OFFSET], 0
    jne .sys_dup_einval
    jmp .sys_ret_ebadf
.sys_process_mrelease:
    cmp dword [rbx + IRQ_FRAME_RSI_OFFSET], 0
    jne .sys_dup_einval
    jmp .sys_ret_ebadf
    ; M339: uselib(path) looks its library up (-ENOENT, -EFAULT or
    ; -ENAMETOOLONG: there are no files); ustat(dev, ubuf) finds no
    ; mounted block device for any dev (-EINVAL).
.sys_name_to_handle_at:
    ; M341: name_to_handle_at(dirfd, path, handle, mount_id, flags). Flags
    ; beyond AT_SYMLINK_FOLLOW|AT_EMPTY_PATH are -EINVAL; the path is then
    ; looked up and, with no files, ends in -ENOENT.
    test dword [rbx + IRQ_FRAME_R8_OFFSET], ~0x1400
    jnz .sys_dup_einval
    jmp .sys_path_rsi_enoent
.sys_open_by_handle_at:
    ; M341: open_by_handle_at(mount_fd, handle, flags) needs
    ; CAP_DAC_READ_SEARCH (-EPERM) and an open mount_fd (-EBADF). The
    ; handle header must be readable (-EFAULT); no file has a handle, so
    ; every handle is stale (-ESTALE).
    call kernel_user_caps_load
    bt rax, LINUX_CAP_DAC_READ_SEARCH
    jnc .sys_getrlimit_eperm
    mov rdi, [rbx + IRQ_FRAME_RDI_OFFSET]
    call kernel_user_fd_state
    test eax, eax
    jz .sys_ret_ebadf
    mov rdi, [rbx + IRQ_FRAME_RSI_OFFSET]
    mov esi, 8
    call kernel_user_range_readable
    test eax, eax
    jz .sys_misc_efault
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], -LINUX_ESTALE
    xor eax, eax
    jmp .user_exit_return
.sys_access:
    mov r14, [rbx + IRQ_FRAME_RDI_OFFSET]
    mov r15d, LINUX_AT_FDCWD
    mov r12d, [rbx + IRQ_FRAME_RSI_OFFSET]
    xor r13d, r13d
    jmp .sys_access_common
.sys_faccessat:
    xor r13d, r13d
    jmp .sys_access_at_args
.sys_faccessat2:
    mov r13d, [rbx + IRQ_FRAME_R10_OFFSET]
    test r13d, ~0x1300
    jnz .sys_dup_einval
.sys_access_at_args:
    mov r15d, [rbx + IRQ_FRAME_RDI_OFFSET]
    mov r14, [rbx + IRQ_FRAME_RSI_OFFSET]
    mov r12d, [rbx + IRQ_FRAME_RDX_OFFSET]
.sys_access_common:
    ; M416: resolve an ext4 inode, then test the requested mode against
    ; owner/group/other bits and the selected credentials. Never mutate.
    test r12d, ~7
    jnz .sys_dup_einval
    test r13d, LINUX_AT_EMPTY_PATH
    jz .sys_access_path
    mov rdi, r14
    mov esi, 1
    call kernel_user_range_readable
    test eax, eax
    jz .sys_misc_efault
    cmp byte [r14], 0
    jne .sys_access_path
    cmp r15d, LINUX_AT_FDCWD
    je .sys_access_cwd
    movsxd rdi, r15d
    call kernel_user_fd_state
    test eax, eax
    jz .sys_ret_ebadf
    and eax, LINUX_FD_TYPE_MASK
    test eax, LINUX_FD_EXT4_READ
    jnz .sys_access_file
    test eax, LINUX_FD_EVENTFD | LINUX_FD_PIPE_READ | LINUX_FD_PIPE_WRITE
    jnz .sys_landlock
    test eax, LINUX_FD_EXT4_DIR
    jz .sys_landlock
    and eax, LINUX_FD_EXT4_DIR_INDEX_MASK
    imul eax, eax, LINUX_EXT4_FD_SIZE
    lea rcx, [rel kernel_user_ext4_files]
    add rcx, rax
    cmp dword [rcx + LINUX_EXT4_FD_IN_USE], 1
    jne .sys_ret_ebadf
    mov r14, [rcx + LINUX_EXT4_FD_DIR_NODE]
    jmp .sys_access_node
.sys_access_file:
    and eax, LINUX_FD_PIPE_INDEX_MASK
    imul eax, eax, LINUX_EXT4_FD_SIZE
    lea rcx, [rel kernel_user_ext4_files]
    add rcx, rax
    cmp dword [rcx + LINUX_EXT4_FD_IN_USE], 1
    jne .sys_ret_ebadf
    mov r14, [rcx + LINUX_EXT4_FD_NODE]
    jmp .sys_access_node
.sys_access_cwd:
    cmp dword [rel ext4_namespace + EXT4_NAMESPACE.count], 0
    je .sys_ret_enoent
    lea r14, [rel ext4_namespace + EXT4_NAMESPACE.nodes]
    mov rax, [rel kernel_user_cwd_node]
    test rax, rax
    cmovnz r14, rax
    jmp .sys_access_node
.sys_access_path:
    mov rdi, r14
    mov esi, r15d
    xor edx, edx
    test r13d, LINUX_AT_SYMLINK_NOFOLLOW
    setz dl
    test r13d, 0x200
    jnz .sys_access_walk
    or edx, 8                       ; real credentials throughout access walk
.sys_access_walk:
    call ext4_root_path_lookup
    test edx, edx
    jnz .sys_access_path_error
    mov r14, rax
.sys_access_node:
    mov rdi, r14
    mov esi, r12d
    xor edx, edx
    test r13d, 0x200                 ; AT_EACCESS: filesystem credentials
    setz dl
    call ext4_node_permission
    jmp .sys_open_error
.sys_access_path_error:
    cmp edx, 1
    je .sys_ret_eio
    jmp .sys_open_error
.sys_lsm_get_self_attr:
    ; M345: lsm_get_self_attr(attr, ctx, size, flags) and
    ; lsm_list_modules(ids, size, flags) with no security modules. Bad
    ; flags are -EINVAL (only LSM_FLAG_SINGLE for get); the u32 size must
    ; be readable and writable (-EFAULT); it is set to 0 and 0 entries
    ; are reported.
    test dword [rbx + IRQ_FRAME_R10_OFFSET], ~1
    jnz .sys_dup_einval
    mov rdi, [rbx + IRQ_FRAME_RDX_OFFSET]
    jmp .sys_lsm_zero_size
.sys_lsm_list_modules:
    cmp dword [rbx + IRQ_FRAME_RDX_OFFSET], 0
    jne .sys_dup_einval
    mov rdi, [rbx + IRQ_FRAME_RSI_OFFSET]
.sys_lsm_zero_size:
    mov r12, rdi
    mov esi, 4
    call kernel_user_range_writable
    test eax, eax
    jz .sys_misc_efault
    mov dword [r12], 0
    jmp .sys_ret_zero
.sys_landlock:
    ; M351: landlock_create_ruleset, landlock_add_rule and
    ; landlock_restrict_self: Landlock is not built in, so every call is
    ; -EOPNOTSUPP before its arguments are looked at, as on Linux.
    ; M352: map_shadow_stack shares this: user shadow stacks (CET) are
    ; not enabled, so it is -EOPNOTSUPP first as well.
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], -LINUX_EOPNOTSUPP
    xor eax, eax
    jmp .user_exit_return
.sys_userfaultfd:
    ; M357: userfaultfd(flags). Flags past O_CLOEXEC, O_NONBLOCK and
    ; UFFD_USER_MODE_ONLY are -EINVAL. As with vm.unprivileged_userfaultfd
    ; at 0, handling kernel faults (no UFFD_USER_MODE_ONLY) needs
    ; CAP_SYS_PTRACE (-EPERM). The fault-handling descriptor itself is not
    ; implemented yet (-ENOSYS).
    test qword [rbx + IRQ_FRAME_RDI_OFFSET], ~0x80801
    jnz .sys_dup_einval
    test byte [rbx + IRQ_FRAME_RDI_OFFSET], 1
    jnz .sys_userfaultfd_enosys
    call kernel_user_caps_load
    bt rax, LINUX_CAP_SYS_PTRACE
    jnc .sys_getrlimit_eperm
.sys_userfaultfd_enosys:
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], -LINUX_ENOSYS
    xor eax, eax
    jmp .user_exit_return
.sys_process_vm:
    ; M356: process_vm_readv/writev(pid, lvec, liovcnt, rvec, riovcnt,
    ; flags). Nonzero flags or an iovec count past UIO_MAXIOV (1024) is
    ; -EINVAL; only the one process exists, so any other pid (0 included)
    ; is -ESRCH. With either count 0 nothing moves (0); a real
    ; cross-address-space copy is not implemented yet (-ENOSYS).
    cmp qword [rbx + IRQ_FRAME_R9_OFFSET], 0
    jne .sys_dup_einval
    cmp qword [rbx + IRQ_FRAME_RDX_OFFSET], 1024
    ja .sys_dup_einval
    cmp qword [rbx + IRQ_FRAME_R8_OFFSET], 1024
    ja .sys_dup_einval
    cmp dword [rbx + IRQ_FRAME_RDI_OFFSET], LINUX_INIT_PID
    jne .sys_kcmp_esrch
    cmp qword [rbx + IRQ_FRAME_RDX_OFFSET], 0
    je .sys_ret_zero
    cmp qword [rbx + IRQ_FRAME_R8_OFFSET], 0
    je .sys_ret_zero
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], -LINUX_ENOSYS
    xor eax, eax
    jmp .user_exit_return
.sys_kexec_load:
    ; M355: kexec_load(entry, nr_segments, segments, flags). CAP_SYS_BOOT
    ; first (-EPERM), more than KEXEC_SEGMENT_MAX (16) segments is
    ; -EINVAL; there is no kexec image loader, so it ends in -EOPNOTSUPP.
    call kernel_user_caps_load
    bt rax, LINUX_CAP_SYS_BOOT
    jnc .sys_getrlimit_eperm
    cmp qword [rbx + IRQ_FRAME_RSI_OFFSET], 16
    ja .sys_dup_einval
    jmp .sys_landlock
.sys_kexec_file_load:
    ; M355: kexec_file_load(kernel_fd, initrd_fd, cmdline_len, cmdline,
    ; flags). CAP_SYS_BOOT (-EPERM), flags past bit 4 (-EINVAL), the
    ; kernel fd must be open (-EBADF), then -EOPNOTSUPP like kexec_load.
    call kernel_user_caps_load
    bt rax, LINUX_CAP_SYS_BOOT
    jnc .sys_getrlimit_eperm
    test qword [rbx + IRQ_FRAME_R8_OFFSET], ~0x1F
    jnz .sys_dup_einval
    mov rdi, [rbx + IRQ_FRAME_RDI_OFFSET]
    call kernel_user_fd_state
    test eax, eax
    jz .sys_ret_ebadf
    jmp .sys_landlock
.sys_perf_event_open:
    ; M354: perf_event_open(attr, pid, cpu, group_fd, flags). Flags past
    ; PERF_FLAG_FD_CLOEXEC (bits 0-3) are -EINVAL; the attr header (type,
    ; size) must be readable (-EFAULT). No PMU or software event source
    ; is exposed, so every event type is -ENOENT, as on a kernel without
    ; perf events for that type; profilers then run without counters.
    test qword [rbx + IRQ_FRAME_R8_OFFSET], ~0xF
    jnz .sys_dup_einval
    mov rdi, [rbx + IRQ_FRAME_RDI_OFFSET]
    mov esi, 8
    call kernel_user_range_readable
    test eax, eax
    jz .sys_misc_efault
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], -LINUX_ENOENT
    xor eax, eax
    jmp .user_exit_return
.sys_copy_file_range:
    ; M353: copy_file_range(fd_in, off_in, fd_out, off_out, len, flags).
    ; Nonzero flags are -EINVAL and both descriptors must be open
    ; (-EBADF). There is no in-kernel copy offload, so the call ends in
    ; -EXDEV and libc/coreutils fall back to read and write.
    cmp dword [rbx + IRQ_FRAME_R9_OFFSET], 0
    jne .sys_dup_einval
    mov rdi, [rbx + IRQ_FRAME_RDI_OFFSET]
    call kernel_user_fd_state
    test eax, eax
    jz .sys_ret_ebadf
    mov rdi, [rbx + IRQ_FRAME_RDX_OFFSET]
    call kernel_user_fd_state
    test eax, eax
    jz .sys_ret_ebadf
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], -LINUX_EXDEV
    xor eax, eax
    jmp .user_exit_return
.sys_cachestat:
    ; M350: cachestat(fd, range, cstat, flags). The 16-byte range must be
    ; readable (-EFAULT), flags 0 (-EINVAL) and fd open (-EBADF). Nothing
    ; is cached, so all five counters of the 40-byte cstat are 0 (-EFAULT
    ; if it cannot be written).
    mov rdi, [rbx + IRQ_FRAME_RSI_OFFSET]
    mov esi, 16
    call kernel_user_range_readable
    test eax, eax
    jz .sys_misc_efault
    cmp dword [rbx + IRQ_FRAME_R10_OFFSET], 0
    jne .sys_dup_einval
    mov rdi, [rbx + IRQ_FRAME_RDI_OFFSET]
    call kernel_user_fd_state
    test eax, eax
    jz .sys_ret_ebadf
    mov rdi, [rbx + IRQ_FRAME_RDX_OFFSET]
    mov esi, 40
    call kernel_user_range_writable
    test eax, eax
    jz .sys_misc_efault
    mov rdi, [rbx + IRQ_FRAME_RDX_OFFSET]
    xor eax, eax
    mov ecx, 5
    rep stosq
    jmp .sys_ret_zero
.sys_process_madvise:
    ; M349: process_madvise(pidfd, iovec, vlen, advice, flags). Nonzero
    ; flags or vlen past UIO_MAXIOV are -EINVAL; the iovec array must be
    ; readable (-EFAULT); no descriptor is a pidfd, so it ends in -EBADF.
    cmp dword [rbx + IRQ_FRAME_R8_OFFSET], 0
    jne .sys_dup_einval
    mov rsi, [rbx + IRQ_FRAME_RDX_OFFSET]
    cmp rsi, 1024
    ja .sys_dup_einval
    test rsi, rsi
    jz .sys_ret_ebadf
    shl rsi, 4
    mov rdi, [rbx + IRQ_FRAME_RSI_OFFSET]
    call kernel_user_range_readable
    test eax, eax
    jz .sys_misc_efault
    jmp .sys_ret_ebadf
.sys_futex2_requeue:
    ; M348: futex_requeue(waiters, flags, nr_wake, nr_requeue). Flags must
    ; be 0; both struct futex_waitv entries must be readable (-EFAULT) and
    ; each needs FUTEX2_SIZE_U32 (optionally PRIVATE), a zero reserved
    ; word and a 4-byte aligned uaddr (-EINVAL). With one thread there is
    ; no waiter to wake or requeue (0).
    cmp dword [rbx + IRQ_FRAME_RSI_OFFSET], 0
    jne .sys_dup_einval
    mov rdi, [rbx + IRQ_FRAME_RDI_OFFSET]
    mov esi, 48
    call kernel_user_range_readable
    test eax, eax
    jz .sys_misc_efault
    mov rdi, [rbx + IRQ_FRAME_RDI_OFFSET]
    xor ecx, ecx
.sys_futex2_requeue_entry:
    mov eax, [rdi + 16]
    and eax, ~128
    cmp eax, 2
    jne .sys_dup_einval
    cmp dword [rdi + 20], 0
    jne .sys_dup_einval
    test byte [rdi + 8], 3
    jnz .sys_dup_einval
    add rdi, 24
    inc ecx
    cmp ecx, 2
    jb .sys_futex2_requeue_entry
    jmp .sys_ret_zero
.sys_futex2_wake:
    ; M347: futex_wake(uaddr, mask, nr, flags). Flags must be FUTEX2_SIZE_U32
    ; with at most FUTEX2_PRIVATE; uaddr must be 4-byte aligned and the
    ; mask nonzero (-EINVAL). The only thread is the caller, so no waiter
    ; is ever woken (0).
    mov eax, [rbx + IRQ_FRAME_R10_OFFSET]
    and eax, ~128
    cmp eax, 2
    jne .sys_dup_einval
    cmp dword [rbx + IRQ_FRAME_R10_OFFSET + 4], 0
    jne .sys_dup_einval
    test byte [rbx + IRQ_FRAME_RDI_OFFSET], 3
    jnz .sys_dup_einval
    mov eax, [rbx + IRQ_FRAME_RSI_OFFSET]
    test eax, eax
    jz .sys_dup_einval
    jmp .sys_ret_zero
.sys_statmount:
    ; M346: statmount(req, buf, bufsize, flags) and listmount(req, ids,
    ; nr, flags). Unknown flags (none for statmount, LISTMOUNT_REVERSE for
    ; listmount) are -EINVAL; the mnt_id_req must be readable (-EFAULT)
    ; and at least MNT_ID_REQ_SIZE_VER0 (24) long (-EINVAL). Nothing is
    ; mounted, so no mount id is found (-ENOENT).
    cmp qword [rbx + IRQ_FRAME_R10_OFFSET], 0
    jne .sys_dup_einval
    jmp .sys_mount_req
.sys_listmount:
    test qword [rbx + IRQ_FRAME_R10_OFFSET], ~1
    jnz .sys_dup_einval
.sys_mount_req:
    mov rdi, [rbx + IRQ_FRAME_RDI_OFFSET]
    mov esi, 24
    call kernel_user_range_readable
    test eax, eax
    jz .sys_misc_efault
    mov rdi, [rbx + IRQ_FRAME_RDI_OFFSET]
    cmp dword [rdi], 24
    jb .sys_dup_einval
    jmp .sys_ret_enoent
.sys_openat2:
    ; M344: openat2(dirfd, path, how, size). A size below OPEN_HOW_SIZE_VER0
    ; (24) is -EINVAL, past a page -E2BIG; how must be readable (-EFAULT).
    ; Flags above 32 bits, a mode without O_CREAT or O_TMPFILE, or
    ; unknown RESOLVE_* bits are -EINVAL; the path then ends in -ENOENT.
    mov rsi, [rbx + IRQ_FRAME_R10_OFFSET]
    cmp rsi, 24
    jb .sys_dup_einval
    cmp rsi, 4096
    ja .sys_openat2_e2big
    mov rdi, [rbx + IRQ_FRAME_RDX_OFFSET]
    call kernel_user_range_readable
    test eax, eax
    jz .sys_misc_efault
    mov rdi, [rbx + IRQ_FRAME_RDX_OFFSET]
    mov rax, [rdi]
    mov rcx, rax
    shr rcx, 32
    jnz .sys_dup_einval
    test qword [rdi + 16], ~0x3F
    jnz .sys_dup_einval
    cmp qword [rdi + 8], 0
    je .sys_path_rsi_enoent
    test eax, 0x40
    jnz .sys_path_rsi_enoent
    and eax, 0x410000
    cmp eax, 0x410000
    jne .sys_dup_einval
    jmp .sys_path_rsi_enoent
.sys_openat2_e2big:
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], -LINUX_E2BIG
    xor eax, eax
    jmp .user_exit_return
.sys_mount_setattr:
    ; M343: mount_setattr(dirfd, path, flags, uattr, usize). Lookup flags
    ; beyond AT_SYMLINK_NOFOLLOW|AT_NO_AUTOMOUNT|AT_EMPTY_PATH|AT_RECURSIVE
    ; or a size below MOUNT_ATTR_SIZE_VER0 (32) are -EINVAL; a size past a
    ; page is -E2BIG; the attr must be readable (-EFAULT); the path then
    ; ends in -ENOENT (nothing is mounted).
    test dword [rbx + IRQ_FRAME_RDX_OFFSET], ~0x9900
    jnz .sys_dup_einval
    mov rsi, [rbx + IRQ_FRAME_R8_OFFSET]
    cmp rsi, 32
    jb .sys_dup_einval
    cmp rsi, 4096
    jbe .sys_mount_setattr_read
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], -LINUX_E2BIG
    xor eax, eax
    jmp .user_exit_return
.sys_mount_setattr_read:
    mov rdi, [rbx + IRQ_FRAME_R10_OFFSET]
    call kernel_user_range_readable
    test eax, eax
    jz .sys_misc_efault
    jmp .sys_path_rsi_enoent
.sys_chmod:
    mov r14, [rbx + IRQ_FRAME_RDI_OFFSET]
    mov r15d, LINUX_AT_FDCWD
    mov r12d, [rbx + IRQ_FRAME_RSI_OFFSET]
    xor r13d, r13d
    jmp .sys_chmod_common
.sys_fchmodat:
    xor r13d, r13d
    jmp .sys_chmod_at_args
.sys_fchmodat2:
    mov r13d, [rbx + IRQ_FRAME_R10_OFFSET]
    test r13d, ~0x1100
    jnz .sys_dup_einval
.sys_chmod_at_args:
    mov r15d, [rbx + IRQ_FRAME_RDI_OFFSET]
    mov r14, [rbx + IRQ_FRAME_RSI_OFFSET]
    mov r12d, [rbx + IRQ_FRAME_RDX_OFFSET]
.sys_chmod_common:
    ; M417: resolve path or empty-path pinned inode before authorization.
    test r13d, LINUX_AT_EMPTY_PATH
    jz .sys_chmod_path
    mov rdi, r14
    mov esi, 1
    call kernel_user_range_readable
    test eax, eax
    jz .sys_misc_efault
    cmp byte [r14], 0
    jne .sys_chmod_path
    cmp r15d, LINUX_AT_FDCWD
    je .sys_chmod_cwd
.sys_chmod_fd:
    mov edi, r15d
    call kernel_user_fd_state
    test eax, eax
    jz .sys_ret_ebadf
    and eax, LINUX_FD_TYPE_MASK
    test eax, LINUX_FD_EXT4_READ
    jnz .sys_chmod_file
    test eax, LINUX_FD_EVENTFD | LINUX_FD_PIPE_READ | LINUX_FD_PIPE_WRITE
    jnz .sys_getrlimit_eperm
    test eax, LINUX_FD_EXT4_DIR
    jz .sys_getrlimit_eperm
    and eax, LINUX_FD_EXT4_DIR_INDEX_MASK
    imul eax, eax, LINUX_EXT4_FD_SIZE
    lea rcx, [rel kernel_user_ext4_files]
    add rcx, rax
    cmp dword [rcx + LINUX_EXT4_FD_IN_USE], 1
    jne .sys_ret_ebadf
    mov r14, [rcx + LINUX_EXT4_FD_DIR_NODE]
    jmp .sys_chmod_node
.sys_chmod_file:
    and eax, LINUX_FD_PIPE_INDEX_MASK
    imul eax, eax, LINUX_EXT4_FD_SIZE
    lea rcx, [rel kernel_user_ext4_files]
    add rcx, rax
    cmp dword [rcx + LINUX_EXT4_FD_IN_USE], 1
    jne .sys_ret_ebadf
    mov r14, [rcx + LINUX_EXT4_FD_NODE]
    jmp .sys_chmod_node
.sys_chmod_cwd:
    cmp dword [rel ext4_namespace + EXT4_NAMESPACE.count], 0
    je .sys_ret_enoent
    lea r14, [rel ext4_namespace + EXT4_NAMESPACE.nodes]
    mov rax, [rel kernel_user_cwd_node]
    test rax, rax
    cmovnz r14, rax
    jmp .sys_chmod_node
.sys_chmod_path:
    mov rdi, r14
    mov esi, r15d
    xor edx, edx
    test r13d, LINUX_AT_SYMLINK_NOFOLLOW
    setz dl
    call ext4_root_path_lookup
    test edx, edx
    jz .sys_chmod_path_ready
    cmp edx, 1
    je .sys_ret_eio
    jmp .sys_open_error
.sys_chmod_path_ready:
    mov r14, rax
.sys_chmod_node:
    test r14, r14
    jz .sys_ret_eio
    cmp dword [r14 + EXT4_NODE.kind], 7
    je .sys_landlock                ; Linux does not chmod symlink itself
    call kernel_user_caps_load
    mov edx, [rel kernel_user_fsids]
    cmp edx, [r14 + EXT4_NODE.uid]
    je .sys_chmod_owner
    bt rax, LINUX_CAP_FOWNER
    jnc .sys_getrlimit_eperm
.sys_chmod_owner:
    and r12d, 0o7777                ; ignore supplied type/upper bits
    test r12d, 0o2000
    jz .sys_chmod_publish
    bt rax, LINUX_CAP_FSETID
    jc .sys_chmod_publish
    mov edx, [r14 + EXT4_NODE.gid]
    cmp edx, [rel kernel_user_fsids + 4]
    je .sys_chmod_publish
    mov ecx, [rel kernel_user_group_count]
    cmp ecx, LINUX_GROUPS_CAPACITY
    ja .sys_ret_eio
    lea rsi, [rel kernel_user_groups]
.sys_chmod_group_scan:
    test ecx, ecx
    jz .sys_chmod_strip_sgid
    cmp [rsi], edx
    je .sys_chmod_publish
    add rsi, 4
    dec ecx
    jmp .sys_chmod_group_scan
.sys_chmod_strip_sgid:
    and r12d, ~0o2000
.sys_chmod_publish:
    mov eax, [r14 + EXT4_NODE.mode]
    and eax, ~0o7777
    or eax, r12d
    cmp eax, [r14 + EXT4_NODE.mode]
    je .sys_ret_zero
    ; Namespace mutations and unsupported special-mode changes stay volatile.
    cmp byte [rel kernel_user_snapshot_dirty], 1
    je .sys_chmod_volatile
    cmp dword [r14 + EXT4_NODE.kind], 1
    je .sys_chmod_kind_ready
    cmp dword [r14 + EXT4_NODE.kind], 2
    jne .sys_chmod_volatile
.sys_chmod_kind_ready:
    mov edx, [r14 + EXT4_NODE.mode]
    cmp dword [r14 + EXT4_NODE.kind], 1
    jne .sys_chmod_other_kind
    test edx, 0o1000
    jnz .sys_chmod_volatile
    test eax, 0o7000
    jnz .sys_chmod_volatile
    jmp .sys_chmod_mode_checked
.sys_chmod_other_kind:
    or edx, eax
    mov ecx, 0o7000
    cmp dword [r14 + EXT4_NODE.kind], 2
    jne .sys_chmod_mask_ready
    mov ecx, 0o4000
.sys_chmod_mask_ready:
    test edx, ecx
    jnz .sys_chmod_volatile
.sys_chmod_mode_checked:
    mov [r14 + EXT4_NODE.mode], eax
    lea rax, [rel ext4_namespace + EXT4_NAMESPACE.nodes]
    mov rdx, r14
    sub rdx, rax
    shr rdx, 6
    lea rax, [rel ext4_snapshot_dirty_rows]
    or byte [rax + rdx], 2
    mov byte [rel kernel_user_snapshot_dirty], 2
    jmp .sys_chmod_touch
.sys_chmod_volatile:
    mov [r14 + EXT4_NODE.mode], eax
    mov byte [rel kernel_user_snapshot_dirty], 1
.sys_chmod_touch:
    mov rdi, r14
    call ext4_snapshot_touch_ctime
    jmp .sys_ret_zero
.sys_sysfs:
    ; M340: sysfs(option, arg1, arg2) with no filesystem types registered.
    ; Option 3 counts them (0); option 2 indexes past the end (-EINVAL);
    ; option 1 reads a type name (-EFAULT if unreadable) and finds no
    ; match (-EINVAL); other options are -EINVAL.
    mov eax, [rbx + IRQ_FRAME_RDI_OFFSET]
    cmp eax, 3
    je .sys_ret_zero
    cmp eax, 1
    jne .sys_dup_einval
    mov rdi, [rbx + IRQ_FRAME_RSI_OFFSET]
    mov esi, 1
    call kernel_user_range_readable
    test eax, eax
    jz .sys_misc_efault
    jmp .sys_dup_einval
.sys_quotactl:
    ; M338: quotactl(cmd, special, id, addr). A quota type past PRJQUOTA
    ; is -EINVAL; Q_SYNC with no device syncs every filesystem (none has
    ; quotas, 0); otherwise the device path is looked up and, with no
    ; block devices, ends in -ENOENT (or -EFAULT/-ENAMETOOLONG).
    mov eax, [rbx + IRQ_FRAME_RDI_OFFSET]
    cmp al, 3
    jae .sys_dup_einval
    shr eax, 8
    cmp eax, 0x800001
    jne .sys_path_rsi_enoent
    cmp qword [rbx + IRQ_FRAME_RSI_OFFSET], 0
    je .sys_ret_zero
    jmp .sys_path_rsi_enoent
.sys_mseal:
    ; M337: mseal(start, len, flags). Flags must be 0 and start page
    ; aligned (-EINVAL); len rounds up to pages and must not wrap; a zero
    ; length is 0; the whole range must be mapped (-ENOMEM). The loaded
    ; image is never remapped, so sealing it changes nothing.
    cmp qword [rbx + IRQ_FRAME_RDX_OFFSET], 0
    jne .sys_dup_einval
    mov rdi, [rbx + IRQ_FRAME_RDI_OFFSET]
    test edi, 0xFFF
    jnz .sys_dup_einval
    mov rsi, [rbx + IRQ_FRAME_RSI_OFFSET]
    add rsi, 0xFFF
    jc .sys_dup_einval
    and rsi, ~0xFFF
    jz .sys_ret_zero
    mov rax, rdi
    add rax, rsi
    jc .sys_dup_einval
    call kernel_user_range_readable
    test eax, eax
    jnz .sys_ret_zero
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], -LINUX_ENOMEM
    xor eax, eax
    jmp .user_exit_return
.sys_move_pages:
    ; M334: move_pages(pid, count, pages, nodes, status, flags) with one
    ; NUMA node. Flags other than MPOL_MF_MOVE/MOVE_ALL are -EINVAL and
    ; MOVE_ALL needs CAP_SYS_NICE; the pid must be this process. Each
    ; status is 0 for a mapped page on node 0, -EFAULT for an unmapped
    ; page and -ENODEV for a target node other than 0.
    mov eax, [rbx + IRQ_FRAME_R9_OFFSET]
    test eax, ~6
    jnz .sys_dup_einval
    test eax, 4
    jz .sys_move_pages_pid
    call kernel_user_caps_load
    bt rax, LINUX_CAP_SYS_NICE
    jnc .sys_getrlimit_eperm
.sys_move_pages_pid:
    mov eax, [rbx + IRQ_FRAME_RDI_OFFSET]
    test eax, eax
    jz .sys_move_pages_arrays
    cmp eax, LINUX_INIT_PID
    jne .sys_kcmp_esrch
.sys_move_pages_arrays:
    mov r13, [rbx + IRQ_FRAME_RSI_OFFSET]
    test r13, r13
    jz .sys_ret_zero
    mov rax, r13
    shr rax, 28
    jnz .sys_misc_efault
    mov rdi, [rbx + IRQ_FRAME_RDX_OFFSET]
    lea rsi, [r13 * 8]
    call kernel_user_range_readable
    test eax, eax
    jz .sys_misc_efault
    mov rdi, [rbx + IRQ_FRAME_R10_OFFSET]
    test rdi, rdi
    jz .sys_move_pages_status
    lea rsi, [r13 * 4]
    call kernel_user_range_readable
    test eax, eax
    jz .sys_misc_efault
.sys_move_pages_status:
    mov rdi, [rbx + IRQ_FRAME_R8_OFFSET]
    lea rsi, [r13 * 4]
    call kernel_user_range_writable
    test eax, eax
    jz .sys_misc_efault
    xor r12d, r12d
.sys_move_pages_loop:
    mov rdx, [rbx + IRQ_FRAME_R10_OFFSET]
    test rdx, rdx
    jz .sys_move_pages_page
    cmp dword [rdx + r12 * 4], 0
    mov eax, -LINUX_ENODEV
    jne .sys_move_pages_store
.sys_move_pages_page:
    mov rdx, [rbx + IRQ_FRAME_RDX_OFFSET]
    mov rdi, [rdx + r12 * 8]
    mov esi, 1
    call kernel_user_range_readable
    neg eax
    and eax, LINUX_EFAULT
    neg eax
.sys_move_pages_store:
    mov rdx, [rbx + IRQ_FRAME_R8_OFFSET]
    mov [rdx + r12 * 4], eax
    inc r12
    cmp r12, r13
    jb .sys_move_pages_loop
    jmp .sys_ret_zero
.sys_migrate_pages:
    ; M333: migrate_pages(pid, maxnode, old_nodes, new_nodes) with one NUMA
    ; node: the pid must be this process (0 or init, else -ESRCH), present
    ; nodemasks must be readable (-EFAULT), and nothing ever moves (0).
    mov eax, [rbx + IRQ_FRAME_RDI_OFFSET]
    test eax, eax
    jz .sys_migrate_pages_old
    cmp eax, LINUX_INIT_PID
    jne .sys_kcmp_esrch
.sys_migrate_pages_old:
    cmp qword [rbx + IRQ_FRAME_RSI_OFFSET], 1
    jbe .sys_ret_zero
    mov rdi, [rbx + IRQ_FRAME_RDX_OFFSET]
    test rdi, rdi
    jz .sys_migrate_pages_new
    mov esi, 8
    call kernel_user_range_readable
    test eax, eax
    jz .sys_misc_efault
.sys_migrate_pages_new:
    mov rdi, [rbx + IRQ_FRAME_R10_OFFSET]
    test rdi, rdi
    jz .sys_ret_zero
    mov esi, 8
    call kernel_user_range_readable
    test eax, eax
    jz .sys_misc_efault
    jmp .sys_ret_zero
.sys_kcmp:
    ; M330: kcmp(pid1, pid2, type, idx1, idx2). Both pids must be the one
    ; process (0 means the caller, else -ESRCH); a type past KCMP_EPOLL_TFD
    ; is -EINVAL. Every resource but a file is shared with itself (0).
    ; KCMP_FILE compares descriptors: the same open file (same state, close-
    ; on-exec aside) is 0, otherwise 1 or 2 by a fixed order; a closed fd
    ; is -EBADF. KCMP_EPOLL_TFD is -EINVAL: there is no epoll.
    mov eax, [rbx + IRQ_FRAME_RDI_OFFSET]
    test eax, eax
    jz .sys_kcmp_pid2
    cmp eax, LINUX_INIT_PID
    jne .sys_kcmp_esrch
.sys_kcmp_pid2:
    mov eax, [rbx + IRQ_FRAME_RSI_OFFSET]
    test eax, eax
    jz .sys_kcmp_type
    cmp eax, LINUX_INIT_PID
    jne .sys_kcmp_esrch
.sys_kcmp_type:
    mov eax, [rbx + IRQ_FRAME_RDX_OFFSET]
    cmp eax, LINUX_KCMP_TYPES - 1
    jae .sys_dup_einval
    test eax, eax
    jnz .sys_ret_zero
    mov rdi, [rbx + IRQ_FRAME_R10_OFFSET]
    call kernel_user_fd_state
    and eax, LINUX_FD_TYPE_MASK
    jz .sys_ret_ebadf
    mov r12d, eax
    mov rdi, [rbx + IRQ_FRAME_R8_OFFSET]
    call kernel_user_fd_state
    and eax, LINUX_FD_TYPE_MASK
    jz .sys_ret_ebadf
    cmp r12d, eax
    je .sys_ret_zero
    mov eax, 1
    jb .sys_kcmp_store
    mov eax, 2
.sys_kcmp_store:
    mov [rbx + IRQ_FRAME_RAX_OFFSET], rax
    xor eax, eax
    jmp .user_exit_return
.sys_kcmp_esrch:
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], -LINUX_ESRCH
    xor eax, eax
    jmp .user_exit_return

.sys_set_tid_address:
    ; M236: remember clear_child_tid (used once threads exist); return the TID.
    mov rax, [rbx + IRQ_FRAME_RDI_OFFSET]
    mov [rel kernel_user_clear_child_tid], rax
    jmp .sys_ret_one
.sys_chdir:
    ; M400: follow the same checked snapshot walk as open/stat.
    mov rdi, [rbx + IRQ_FRAME_RDI_OFFSET]
    mov esi, LINUX_AT_FDCWD
    mov edx, 1
    call ext4_root_path_lookup
    test edx, edx
    jz .sys_chdir_node
    cmp edx, 1
    je .sys_ret_eio
    mov [rbx + IRQ_FRAME_RAX_OFFSET], rax
    xor eax, eax
    jmp .user_exit_return
.sys_chdir_node:
    cmp dword [rax + EXT4_NODE.kind], 2
    jne .sys_ret_enotdir
    mov r13, rax
.sys_chdir_permission:
    mov rdi, r13
    mov esi, 1
    xor edx, edx
    call ext4_node_permission
    test rax, rax
    js .sys_open_error
    mov [rel kernel_user_cwd_node], r13
    jmp .sys_ret_zero

.sys_path_rdi_enoent:
    ; M309: open/access/chdir/readlink read their path (RDI) first.
    mov rdi, [rbx + IRQ_FRAME_RDI_OFFSET]
    jmp .sys_path_scan_enoent
.sys_path_rsi_enoent:
    ; M309: openat/readlinkat/faccessat read their path (RSI) first.
    mov rdi, [rbx + IRQ_FRAME_RSI_OFFSET]
.sys_path_scan_enoent:
    ; M308: a nonempty path (RDI) is read to its NUL before -ENOENT: an
    ; unreadable byte is -EFAULT; no NUL within PATH_MAX is -ENAMETOOLONG.
    mov r13, rdi
    xor r14d, r14d
.sys_path_scan_byte:
    cmp r14d, LINUX_PATH_MAX
    jae .sys_path_scan_toolong
    lea rdi, [r13 + r14]
    mov esi, 1
    call kernel_user_range_readable
    test eax, eax
    jz .sys_misc_efault
    cmp byte [r13 + r14], 0
    je .sys_ret_enoent
    inc r14d
    jmp .sys_path_scan_byte
.sys_path_scan_toolong:
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], -LINUX_ENAMETOOLONG
    xor eax, eax
    jmp .user_exit_return
.sys_ret_enoent:
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], -LINUX_ENOENT
    xor eax, eax
    jmp .user_exit_return
.sys_ret_eio:
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], -LINUX_EIO
    xor eax, eax
    jmp .user_exit_return

.sys_openat:
    ; M398: absolute paths ignore dirfd; relative paths may use the ext4 root
    ; directory descriptor (or AT_FDCWD, whose current directory is root).
    ; dirfd is a signed 32-bit Linux syscall argument.
    movsxd r12, dword [rbx + IRQ_FRAME_RDI_OFFSET]
    mov rdi, [rbx + IRQ_FRAME_RSI_OFFSET]
    mov r15, [rbx + IRQ_FRAME_RDX_OFFSET]
    jmp .sys_open_common
.sys_open:
    mov r12, LINUX_AT_FDCWD
    mov rdi, [rbx + IRQ_FRAME_RDI_OFFSET]
    mov r15, [rbx + IRQ_FRAME_RSI_OFFSET]
    jmp .sys_open_common
.sys_creat:
    mov r12, LINUX_AT_FDCWD
    mov rdi, [rbx + IRQ_FRAME_RDI_OFFSET]
    mov r15d, LINUX_O_CREAT | 1 | LINUX_O_TRUNC
.sys_open_common:
    mov r15d, r15d
    ; M398: resolve the entire path against the pinned namespace. Directory
    ; descriptors still name only inode 2; regular files may live anywhere.
    mov esi, r12d
    xor edx, edx
    test r15d, LINUX_O_NOFOLLOW
    setz dl
    mov eax, r15d
    and eax, LINUX_O_CREAT | LINUX_O_EXCL
    cmp eax, LINUX_O_CREAT | LINUX_O_EXCL
    jne .sys_open_lookup
    xor edx, edx
.sys_open_lookup:
    call ext4_root_path_lookup
    test edx, edx
    jz .sys_open_node
    cmp edx, 1
    je .sys_ret_eio
    cmp rax, -LINUX_ENOENT
    jne .sys_open_error
    test r15d, LINUX_O_CREAT
    jz .sys_open_error
    mov rdi, [rbx + IRQ_FRAME_RDI_OFFSET]
    cmp qword [rbx + IRQ_FRAME_RAX_OFFSET], LINUX_SYS_OPENAT
    cmove rdi, [rbx + IRQ_FRAME_RSI_OFFSET]
    mov esi, r12d
    mov edx, 3
    call ext4_root_path_lookup
    test edx, edx
    jz .sys_open_create_parent
    cmp edx, 1
    je .sys_ret_eio
.sys_open_error:
    mov [rbx + IRQ_FRAME_RAX_OFFSET], rax
    xor eax, eax
    jmp .user_exit_return
.sys_open_create_parent:
    mov r13, rax
    cmp dword [r13 + EXT4_NODE.kind], 2
    jne .sys_ret_enotdir
    bts r15, 63
    jmp .sys_open_regular_flags
.sys_open_node:
    mov r13, rax
    mov eax, r15d
    and eax, LINUX_O_CREAT | LINUX_O_EXCL
    cmp eax, LINUX_O_CREAT | LINUX_O_EXCL
    jne .sys_open_existing
    mov rax, -LINUX_EEXIST
    jmp .sys_open_error
.sys_open_existing:
    ; A final unfollowed symlink is not an openable regular file. Linux
    ; reports ENOTDIR instead when O_DIRECTORY is also present.
    cmp dword [r13 + EXT4_NODE.kind], 7
    jne .sys_open_not_link
    test r15d, LINUX_O_DIRECTORY
    jnz .sys_ret_enotdir
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], -LINUX_ELOOP
    xor eax, eax
    jmp .user_exit_return
.sys_open_not_link:
    cmp dword [r13 + EXT4_NODE.kind], 2
    jne .sys_open_regular
    jmp .sys_open_directory
.sys_open_regular:
    cmp dword [r13 + EXT4_NODE.kind], 1
    jne .sys_ret_enoent
.sys_open_regular_flags:
    test r15d, LINUX_O_DIRECTORY
    jnz .sys_ret_enotdir
    mov eax, r15d
    and eax, 3
    cmp eax, 3
    jae .sys_dup_einval
    test r15d, ~(3 | LINUX_O_CLOEXEC | LINUX_O_LARGEFILE | LINUX_O_NOCTTY | LINUX_O_NONBLOCK | LINUX_O_DIRECTORY | LINUX_O_NOFOLLOW | LINUX_O_TRUNC | LINUX_O_CREAT | LINUX_O_EXCL)
    jnz .sys_dup_einval
    test r15d, LINUX_O_TRUNC
    jz .sys_open_check_permissions
    test r15d, 3
    jz .sys_dup_einval
.sys_open_check_permissions:
    ; Existing regular file: enforce the access mode. Creation checks the
    ; parent, not the new mode (O_CREAT may create a mode-000 file).
    mov esi, 3                     ; parent write + search
    bt r15, 63
    jc .sys_open_permission_ready
    mov eax, r15d
    and eax, 3
    mov esi, 4
    test eax, eax
    jz .sys_open_permission_ready
    mov esi, 2
    cmp eax, 1
    je .sys_open_permission_ready
    mov esi, 6
.sys_open_permission_ready:
    mov rdi, r13
    xor edx, edx
    call ext4_node_permission
    test rax, rax
    js .sys_open_error
    jmp .sys_open_allocate_file
.sys_open_directory:
    test r15d, LINUX_O_CREAT
    jnz .sys_open_dir_access
    ; M399: directory rows pin the selected snapshot node and a shared cookie.
    cmp dword [rel ext4_root_mode], 0
    je .sys_ret_enoent
    mov eax, r15d
    and eax, 3
    cmp eax, 3
    jae .sys_dup_einval
    test eax, eax
    jnz .sys_open_dir_access
    test r15d, ~(LINUX_O_CLOEXEC | LINUX_O_LARGEFILE | LINUX_O_NOCTTY | LINUX_O_NONBLOCK | LINUX_O_DIRECTORY | LINUX_O_NOFOLLOW)
    jnz .sys_dup_einval
    mov rdi, r13
    mov esi, 4                     ; opening a directory requires read
    xor edx, edx
    call ext4_node_permission
    test rax, rax
    js .sys_open_error
    xor edi, edi
    call kernel_user_fd_lowest_free
    test rax, rax
    js .sys_dup_emfile
    mov r14, rax
    lea rcx, [rel kernel_user_ext4_files]
    xor eax, eax
.sys_open_dir_slot_scan:
    cmp eax, LINUX_EXT4_DIR_FD_COUNT
    jae .sys_dup_emfile
    cmp dword [rcx + LINUX_EXT4_FD_IN_USE], 0
    je .sys_open_dir_slot_found
    add rcx, LINUX_EXT4_FD_SIZE
    inc eax
    jmp .sys_open_dir_slot_scan
.sys_open_dir_slot_found:
    mov r12d, eax
    mov [rcx + LINUX_EXT4_FD_DIR_NODE], r13
    mov qword [rcx + LINUX_EXT4_FD_DIR_POS], 0
    mov dword [rcx + LINUX_EXT4_FD_REFS], 0
    mov dword [rcx + LINUX_EXT4_FD_IN_USE], 1
    mov eax, r15d
    and eax, LINUX_O_NONBLOCK | LINUX_O_DIRECTORY | LINUX_O_NOFOLLOW
    or eax, LINUX_O_LARGEFILE
    mov [rcx + LINUX_EXT4_FD_FLAGS], eax
    mov esi, r12d
    or esi, LINUX_FD_EXT4_DIR
    test r15d, LINUX_O_CLOEXEC
    jz .sys_open_dir_store
    or esi, LINUX_FD_CLOEXEC_STATE
.sys_open_dir_store:
    call kernel_user_fd_acquire
    mov rdi, r14
    call kernel_user_fd_store
    mov [rbx + IRQ_FRAME_RAX_OFFSET], r14
    xor eax, eax
    jmp .user_exit_return
.sys_open_allocate_file:
    xor edi, edi
    call kernel_user_fd_lowest_free
    test rax, rax
    js .sys_dup_emfile
    mov r14, rax
    ; Rows 0-3 are reserved for directory descriptors. File descriptions
    ; use rows 4-7 so opening files first cannot starve the root directory.
    lea rcx, [rel kernel_user_ext4_files + LINUX_EXT4_FILE_FD_BASE * LINUX_EXT4_FD_SIZE]
    mov eax, LINUX_EXT4_FILE_FD_BASE
.sys_open_slot_scan:
    cmp eax, (LINUX_EXT4_FILE_FD_BASE + LINUX_EXT4_FILE_FD_COUNT)
    jae .sys_dup_emfile
    cmp dword [rcx + LINUX_EXT4_FD_IN_USE], 0
    je .sys_open_slot_found
    add rcx, LINUX_EXT4_FD_SIZE
    inc eax
    jmp .sys_open_slot_scan
.sys_open_slot_found:
    mov r12d, eax
    bt r15, 63
    jnc .sys_open_maybe_truncate
    mov esi, [rbx + IRQ_FRAME_RDX_OFFSET]
    cmp qword [rbx + IRQ_FRAME_RAX_OFFSET], LINUX_SYS_OPENAT
    jne .sys_open_create_not_at
    mov esi, [rbx + IRQ_FRAME_R10_OFFSET]
    jmp .sys_open_create
.sys_open_create_not_at:
    cmp qword [rbx + IRQ_FRAME_RAX_OFFSET], LINUX_SYS_CREAT
    jne .sys_open_create
    mov esi, [rbx + IRQ_FRAME_RSI_OFFSET]
.sys_open_create:
    mov rdi, r13
    mov edx, 1                       ; regular file
    call ext4_snapshot_create
    test rax, rax
    js .sys_open_error
    mov r13, rax
    mov eax, r12d
    imul eax, eax, LINUX_EXT4_FD_SIZE
    lea rcx, [rel kernel_user_ext4_files]
    add rcx, rax
    jmp .sys_open_file_init
.sys_open_maybe_truncate:
    ; Only truncate after both fd and description slot are available.
    test r15d, LINUX_O_TRUNC
    jz .sys_open_file_init
    mov rdi, r13
    xor esi, esi
    call ext4_user_resize_file
    test rax, rax
    js .sys_open_error
    mov eax, r12d
    imul eax, eax, LINUX_EXT4_FD_SIZE
    lea rcx, [rel kernel_user_ext4_files]
    add rcx, rax
.sys_open_file_init:
    mov [rcx + LINUX_EXT4_FD_NODE], r13
    mov qword [rcx + LINUX_EXT4_FD_OFFSET], 0
    mov dword [rcx + LINUX_EXT4_FD_REFS], 0
    mov dword [rcx + LINUX_EXT4_FD_IN_USE], 1
    mov eax, r15d
    and eax, 3 | LINUX_O_NONBLOCK | LINUX_O_NOFOLLOW
    or eax, LINUX_O_LARGEFILE
    mov [rcx + LINUX_EXT4_FD_FLAGS], eax
    mov esi, r12d
    or esi, LINUX_FD_EXT4_READ
    test r15d, LINUX_O_CLOEXEC
    jz .sys_open_store
    or esi, LINUX_FD_CLOEXEC_STATE
.sys_open_store:
    call kernel_user_fd_acquire
    mov rdi, r14
    call kernel_user_fd_store
    mov [rbx + IRQ_FRAME_RAX_OFFSET], r14
    xor eax, eax
    jmp .user_exit_return
.sys_open_dir_access:
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], -LINUX_EISDIR
    xor eax, eax
    jmp .user_exit_return
.sys_open_rofs:
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], -LINUX_EROFS
    xor eax, eax
    jmp .user_exit_return
.sys_ret_enotdir:
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], -LINUX_ENOTDIR
    xor eax, eax
    jmp .user_exit_return

.sys_capget:
    ; M280: capget(header, data). Root holds every capability (0..40)
    ; effective and permitted, none inheritable. Only version 3 is served:
    ; another version gets version 3 written back and -EINVAL (the probe
    ; libcap uses). A NULL data pointer is a valid version probe.
    mov r13, [rbx + IRQ_FRAME_RDI_OFFSET]
    mov rdi, r13
    mov esi, 8
    call kernel_user_range_writable
    test eax, eax
    jz .sys_misc_efault
    cmp dword [r13], LINUX_CAPABILITY_VERSION_3
    je .sys_capget_version_ok
    mov dword [r13], LINUX_CAPABILITY_VERSION_3
    jmp .sys_dup_einval
.sys_capget_version_ok:
    cmp qword [rbx + IRQ_FRAME_RAX_OFFSET], LINUX_SYS_CAPSET
    je .sys_capset
    mov eax, [r13 + 4]
    test eax, eax
    js .sys_dup_einval
    jz .sys_capget_pid_ok
    cmp eax, LINUX_INIT_PID
    jne .sys_priority_esrch
.sys_capget_pid_ok:
    mov r14, [rbx + IRQ_FRAME_RSI_OFFSET]
    test r14, r14
    jz .sys_ret_zero
    mov rdi, r14
    mov esi, 24
    call kernel_user_range_writable
    test eax, eax
    jz .sys_misc_efault
    call kernel_user_caps_load          ; rax=effective rdx=permitted rcx=inheritable
    mov [r14], eax
    mov [r14 + 4], edx
    mov [r14 + 8], ecx
    shr rax, 32
    shr rdx, 32
    shr rcx, 32
    mov [r14 + 12], eax
    mov [r14 + 16], edx
    mov [r14 + 20], ecx
    jmp .sys_ret_zero

.sys_capset:
    ; M281: capset(header, data) may only drop capabilities, as Linux allows
    ; root: permitted must shrink, effective must stay within the new
    ; permitted set, and without CAP_SETPCAP inheritable stays within the
    ; old inheritable | permitted. Other pids: -EPERM. Bits above
    ; capability 40 are ignored. The state is stored as the capabilities
    ; dropped from the root set so zeroed BSS means full root.
    mov eax, [r13 + 4]
    test eax, eax
    jz .sys_capset_pid_ok
    cmp eax, LINUX_INIT_PID
    jne .sys_getrlimit_eperm
.sys_capset_pid_ok:
    mov r14, [rbx + IRQ_FRAME_RSI_OFFSET]
    mov rdi, r14
    mov esi, 24
    call kernel_user_range_readable
    test eax, eax
    jz .sys_misc_efault
    call kernel_user_caps_load
    mov r8, rax                         ; old effective
    mov r9, rdx                         ; old permitted
    mov r10, rcx                        ; old inheritable
    mov r11, (LINUX_CAP_HIGH_ALL << 32) | LINUX_CAP_LOW_ALL
    mov eax, [r14 + 12]                 ; new effective
    shl rax, 32
    mov ecx, [r14]
    or rax, rcx
    and rax, r11
    mov r15d, [r14 + 16]                ; new permitted
    shl r15, 32
    mov ecx, [r14 + 4]
    or r15, rcx
    and r15, r11
    mov edx, [r14 + 20]                 ; new inheritable
    shl rdx, 32
    mov ecx, [r14 + 8]
    or rdx, rcx
    and rdx, r11
    bt r8, LINUX_CAP_SETPCAP
    jc .sys_capset_inheritable_ok
    mov rcx, r10
    or rcx, r9
    not rcx
    test rdx, rcx
    jnz .sys_capset_eperm
.sys_capset_inheritable_ok:
    mov rcx, r9
    not rcx
    test r15, rcx
    jnz .sys_capset_eperm
    mov rcx, r15
    not rcx
    test rax, rcx
    jnz .sys_capset_eperm
    xor rax, r11                        ; store dropped effective/permitted
    xor r15, r11
    mov [rel kernel_user_cap_effective_dropped], rax
    mov [rel kernel_user_cap_permitted_dropped], r15
    mov [rel kernel_user_cap_inheritable], rdx
    jmp .sys_ret_zero
.sys_capset_eperm:
    jmp .sys_getrlimit_eperm

.sys_msync:
    ; M279: msync(addr, len, flags). All user memory is anonymous, so a
    ; valid request has nothing to write back. addr must be page-aligned,
    ; MS_ASYNC and MS_SYNC exclude each other, and the range must be mapped.
    mov rdi, [rbx + IRQ_FRAME_RDI_OFFSET]
    test rdi, ELF64_PAGE_MASK
    jnz .sys_dup_einval
    mov eax, [rbx + IRQ_FRAME_RDX_OFFSET]
    test eax, ~LINUX_MS_VALID_FLAGS
    jnz .sys_dup_einval
    and eax, LINUX_MS_ASYNC | LINUX_MS_SYNC
    cmp eax, LINUX_MS_ASYNC | LINUX_MS_SYNC
    je .sys_dup_einval
    mov rsi, [rbx + IRQ_FRAME_RSI_OFFSET]
    test rsi, rsi
    jz .sys_ret_zero
    add rsi, rdi
    jc .sys_msync_enomem
    add rsi, ELF64_PAGE_MASK
    jc .sys_msync_enomem
    and rsi, ~ELF64_PAGE_MASK
    sub rsi, rdi
    call kernel_user_range_readable
    test eax, eax
    jnz .sys_ret_zero
.sys_msync_enomem:
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], -LINUX_ENOMEM
    xor eax, eax
    jmp .user_exit_return

.sys_mlockall:
    ; M278: nothing is ever paged out, so every user page is already
    ; resident and the mlock family is a validated no-op. mlockall needs
    ; MCL_CURRENT or MCL_FUTURE (MCL_ONFAULT only with one of them).
    mov eax, [rbx + IRQ_FRAME_RDI_OFFSET]
    test eax, ~(LINUX_MCL_CURRENT | LINUX_MCL_FUTURE | LINUX_MCL_ONFAULT)
    jnz .sys_dup_einval
    test eax, LINUX_MCL_CURRENT | LINUX_MCL_FUTURE
    jz .sys_dup_einval
    jmp .sys_ret_zero

.sys_mlock2:
    test dword [rbx + IRQ_FRAME_RDX_OFFSET], ~LINUX_MLOCK_ONFAULT
    jnz .sys_dup_einval
.sys_mlock:
    ; mlock/munlock/mlock2(addr, len): the page-rounded range must be
    ; mapped (-ENOMEM otherwise); len 0 succeeds; wrap-around is -EINVAL.
    mov rsi, [rbx + IRQ_FRAME_RSI_OFFSET]
    test rsi, rsi
    jz .sys_ret_zero
    mov rdi, [rbx + IRQ_FRAME_RDI_OFFSET]
    add rsi, rdi
    jc .sys_dup_einval
    add rsi, ELF64_PAGE_MASK
    jc .sys_dup_einval
    and rsi, ~ELF64_PAGE_MASK
    and rdi, ~ELF64_PAGE_MASK
    sub rsi, rdi
    call kernel_user_range_readable
    test eax, eax
    jnz .sys_ret_zero
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], -LINUX_ENOMEM
    xor eax, eax
    jmp .user_exit_return

.sys_truncate:
    cmp qword [rbx + IRQ_FRAME_RSI_OFFSET], 0
    jl .sys_dup_einval
    mov rdi, [rbx + IRQ_FRAME_RDI_OFFSET]
    mov esi, LINUX_AT_FDCWD
    mov edx, 1
    call ext4_root_path_lookup
    test edx, edx
    jz .sys_truncate_node
    cmp edx, 1
    je .sys_ret_eio
    mov [rbx + IRQ_FRAME_RAX_OFFSET], rax
    xor eax, eax
    jmp .user_exit_return
.sys_truncate_node:
    cmp dword [rax + EXT4_NODE.kind], 2
    je .sys_read_isdir
    cmp dword [rax + EXT4_NODE.kind], 1
    jne .sys_dup_einval
    mov r13, rax
    mov rdi, r13
    mov esi, 2
    xor edx, edx
    call ext4_node_permission
    test rax, rax
    js .sys_open_error
    mov rdi, r13
    jmp .sys_resize_file

.sys_ftruncate:
    mov edi, [rbx + IRQ_FRAME_RDI_OFFSET]
    call kernel_user_fd_state
    test eax, eax
    jz .sys_ret_ebadf
    test qword [rbx + IRQ_FRAME_RSI_OFFSET], -1
    js .sys_dup_einval
    and eax, LINUX_FD_TYPE_MASK
    test eax, LINUX_FD_EXT4_READ
    jz .sys_dup_einval
    and eax, LINUX_FD_PIPE_INDEX_MASK
    imul eax, eax, LINUX_EXT4_FD_SIZE
    lea rcx, [rel kernel_user_ext4_files]
    add rcx, rax
    cmp dword [rcx + LINUX_EXT4_FD_IN_USE], 1
    jne .sys_ret_ebadf
    test dword [rcx + LINUX_EXT4_FD_FLAGS], 3
    jz .sys_dup_einval
    mov rdi, [rcx + LINUX_EXT4_FD_NODE]
.sys_resize_file:
    mov rsi, [rbx + IRQ_FRAME_RSI_OFFSET]
    call ext4_user_resize_file
    mov [rbx + IRQ_FRAME_RAX_OFFSET], rax
    xor eax, eax
    jmp .user_exit_return

.sys_fsync:
    ; fsync/fdatasync accept cached ext4 file and directory descriptors.
    ; M422 synchronizes the eligible data-only snapshot as a whole.
    ; fd is an unsigned-int syscall argument.
    mov edi, [rbx + IRQ_FRAME_RDI_OFFSET]
    call kernel_user_fd_state
    test eax, eax
    jz .sys_ret_ebadf
    and eax, LINUX_FD_TYPE_MASK
    test eax, LINUX_FD_EXT4_READ
    jnz .sys_snapshot_sync
    test eax, LINUX_FD_EVENTFD
    jnz .sys_dup_einval
    test eax, LINUX_FD_PIPE_READ | LINUX_FD_PIPE_WRITE
    jnz .sys_dup_einval
    test eax, LINUX_FD_EXT4_DIR
    jnz .sys_snapshot_sync
    jmp .sys_dup_einval

.sys_mincore:
    ; M290: mincore(addr, len, vec). Nothing is ever paged out, so each
    ; page of a mapped range is reported resident (vec byte = 1). addr must
    ; be page-aligned; an unwritable vec is -EFAULT, an unmapped page -ENOMEM.
    mov r13, [rbx + IRQ_FRAME_RDI_OFFSET]
    test r13, ELF64_PAGE_MASK
    jnz .sys_dup_einval
    mov r14, [rbx + IRQ_FRAME_RSI_OFFSET]
    add r14, r13
    jc .sys_msync_enomem
    add r14, ELF64_PAGE_MASK
    jc .sys_msync_enomem
    and r14, ~ELF64_PAGE_MASK
    sub r14, r13                        ; bytes covered by whole pages
    jz .sys_ret_zero
    mov r15, r14
    shr r15, 12                         ; vec bytes
    mov rdi, [rbx + IRQ_FRAME_RDX_OFFSET]
    mov rsi, r15
    call kernel_user_range_writable
    test eax, eax
    jz .sys_misc_efault
    mov rdi, r13
    mov rsi, r14
    call kernel_user_range_readable
    test eax, eax
    jz .sys_msync_enomem
    mov rdi, [rbx + IRQ_FRAME_RDX_OFFSET]
    mov rcx, r15
    mov al, 1
    rep stosb
    jmp .sys_ret_zero

.sys_get_robust_list:
    ; M294: get_robust_list(pid, head_ptr, len_ptr) for this process only:
    ; the head set_robust_list recorded and the 24-byte ABI size.
    mov eax, [rbx + IRQ_FRAME_RDI_OFFSET]
    cmp eax, 1
    ja .sys_priority_esrch
    mov rdi, [rbx + IRQ_FRAME_RDX_OFFSET]
    mov esi, 8
    call kernel_user_range_writable
    test eax, eax
    jz .sys_misc_efault
    mov rdi, [rbx + IRQ_FRAME_RSI_OFFSET]
    mov esi, 8
    call kernel_user_range_writable
    test eax, eax
    jz .sys_misc_efault
    mov rdi, [rbx + IRQ_FRAME_RDX_OFFSET]
    mov qword [rdi], 24
    mov rdi, [rbx + IRQ_FRAME_RSI_OFFSET]
    mov rax, [rel kernel_user_robust_list_head]
    mov [rdi], rax
    jmp .sys_ret_zero

.sys_ioprio:
    ; M293: ioprio_get/ioprio_set(which, who[, ioprio]). One priority for
    ; the one process. which: PROCESS 1, PGRP 2, USER 3 (else -EINVAL); who:
    ; 0 or the process (pid/pgid 1, uid 0), else -ESRCH. Classes: NONE 0 and
    ; IDLE 3 take no data, BE 2 data 0-7; RT 1 needs privilege (-EPERM).
    mov ecx, [rbx + IRQ_FRAME_RDI_OFFSET]
    mov edx, [rbx + IRQ_FRAME_RSI_OFFSET]
    lea r8d, [rcx - 1]
    cmp r8d, 2
    ja .sys_dup_einval
    test edx, edx
    jz .sys_ioprio_who_ok
    cmp ecx, 3
    je .sys_priority_esrch
    cmp edx, 1
    jne .sys_priority_esrch
.sys_ioprio_who_ok:
    cmp qword [rbx + IRQ_FRAME_RAX_OFFSET], LINUX_SYS_IOPRIO_GET
    jne .sys_ioprio_set
    mov eax, [rel kernel_user_ioprio]
    mov [rbx + IRQ_FRAME_RAX_OFFSET], rax
    xor eax, eax
    jmp .user_exit_return
.sys_ioprio_set:
    mov eax, [rbx + IRQ_FRAME_RDX_OFFSET]
    mov ecx, eax
    shr ecx, 13
    mov edx, eax
    and edx, 0x1FFF
    cmp ecx, 1
    je .sys_getrlimit_eperm
    cmp ecx, 3
    ja .sys_dup_einval
    cmp ecx, 2
    jne .sys_ioprio_nodata
    cmp edx, 7
    ja .sys_dup_einval
    jmp .sys_ioprio_store
.sys_ioprio_nodata:
    test edx, edx
    jnz .sys_dup_einval
.sys_ioprio_store:
    mov [rel kernel_user_ioprio], eax
    jmp .sys_ret_zero

.sys_rr_interval:
    ; M292: sched_rr_get_interval(pid, tp). No round-robin class exists,
    ; so the quantum is zero. Negative pid -EINVAL, other pids -ESRCH.
    mov rax, [rbx + IRQ_FRAME_RDI_OFFSET]
    test rax, rax
    js .sys_dup_einval
    cmp rax, 1
    ja .sys_priority_esrch
    mov rdi, [rbx + IRQ_FRAME_RSI_OFFSET]
    mov esi, 16
    call kernel_user_range_writable
    test eax, eax
    jz .sys_misc_efault
    mov rdi, [rbx + IRQ_FRAME_RSI_OFFSET]
    xor eax, eax
    mov [rdi], rax
    mov [rdi + 8], rax
    jmp .sys_ret_zero

.sys_fchdir:
    ; M400: the pinned directory node survives closing its descriptor.
    ; fd is an unsigned-int syscall argument.
    mov edi, [rbx + IRQ_FRAME_RDI_OFFSET]
    call kernel_user_fd_state
    test eax, eax
    jz .sys_ret_ebadf
    and eax, LINUX_FD_TYPE_MASK
    test eax, LINUX_FD_EXT4_READ
    jnz .sys_fchdir_notdir
    test eax, LINUX_FD_EVENTFD
    jnz .sys_fchdir_notdir
    test eax, LINUX_FD_PIPE_READ | LINUX_FD_PIPE_WRITE
    jnz .sys_fchdir_notdir
    test eax, LINUX_FD_EXT4_DIR
    jz .sys_fchdir_notdir
    and eax, LINUX_FD_EXT4_DIR_INDEX_MASK
    imul eax, eax, LINUX_EXT4_FD_SIZE
    lea rcx, [rel kernel_user_ext4_files]
    add rcx, rax
    cmp dword [rcx + LINUX_EXT4_FD_IN_USE], 1
    jne .sys_ret_ebadf
    mov r13, [rcx + LINUX_EXT4_FD_DIR_NODE]
    jmp .sys_chdir_permission
.sys_fchdir_notdir:
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], -LINUX_ENOTDIR
    xor eax, eax
    jmp .user_exit_return

.sys_syncfs:
    ; M289: syncfs(fd): nothing is cached, so only the descriptor is checked.
    ; fd is truncated to its 32-bit syscall argument type.
    mov edi, [rbx + IRQ_FRAME_RDI_OFFSET]
    call kernel_user_fd_state
    test eax, eax
    jz .sys_ret_ebadf
    jmp .sys_snapshot_sync
.sys_snapshot_sync:
    ; The process root deliberately excludes device MMIO. Only eligible
    ; writeback needs the kernel root, and no user pointer is used there.
    cmp byte [rel ext4_writeback_failed], 0
    jne .sys_snapshot_sync_no_io
    cmp byte [rel kernel_user_snapshot_dirty], 2
    jne .sys_snapshot_sync_no_io
    ; The sole BSP is in a syscall with IF clear on the shared kernel stack.
    ; Use the sealed root inventory transition, not an untracked CR3 write.
    mov rdi, [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.root_set]
    mov rsi, [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.kernel_root_physical]
    mov rdx, [rdi + PAGING_ROOT_SET_INFO.generation]
    lea rcx, [rel inactive_root_smoke_space_info]
    mov r8, [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.space_info]
    call paging_root_set_switch_active_root
    test eax, eax
    jnz kernel_halt
    call ext4_snapshot_sync
    mov r12, rax
    ; Restore the process root even on I/O failure before returning to CPL3.
    mov rdi, [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.root_set]
    mov rsi, [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.root_physical]
    mov rdx, [rdi + PAGING_ROOT_SET_INFO.generation]
    mov rcx, [rel kernel_elf64_process_state + ELF64_PROCESS_STATE.space_info]
    lea r8, [rel inactive_root_smoke_space_info]
    call paging_root_set_switch_active_root
    test eax, eax
    jnz kernel_halt
    mov rax, r12
    jmp .sys_open_error
.sys_snapshot_sync_no_io:
    call ext4_snapshot_sync
    jmp .sys_open_error

.sys_flock:
    ; M289: flock(fd, op). One process holds every lock, so LOCK_SH (1),
    ; LOCK_EX (2) and LOCK_UN (8), optionally with LOCK_NB (4), succeed.
    ; fd is an unsigned-int syscall argument.
    mov edi, [rbx + IRQ_FRAME_RDI_OFFSET]
    call kernel_user_fd_state
    test eax, eax
    jz .sys_ret_ebadf
    mov eax, [rbx + IRQ_FRAME_RSI_OFFSET]
    and eax, ~4
    cmp eax, 1
    je .sys_ret_zero
    cmp eax, 2
    je .sys_ret_zero
    cmp eax, 8
    je .sys_ret_zero
    jmp .sys_dup_einval

.sys_personality:
    ; M277: personality(persona). Any 32-bit persona is stored and the
    ; previous one returned; 0xFFFFFFFF only queries. Starts as PER_LINUX.
    mov eax, [rel kernel_user_personality]
    mov [rbx + IRQ_FRAME_RAX_OFFSET], rax
    mov eax, [rbx + IRQ_FRAME_RDI_OFFSET]
    cmp eax, LINUX_PERSONALITY_QUERY
    je .sys_personality_done
    mov [rel kernel_user_personality], eax
.sys_personality_done:
    xor eax, eax
    jmp .user_exit_return

.sys_setpgid:
    ; M276: setpgid(pid, pgid). The one process (pid 1) already leads its
    ; session, and a session leader cannot change group: -EPERM. A negative
    ; pgid is -EINVAL; other pids -ESRCH.
    test dword [rbx + IRQ_FRAME_RSI_OFFSET], 0x80000000
    jnz .sys_dup_einval
    mov eax, [rbx + IRQ_FRAME_RDI_OFFSET]
    test eax, eax
    jz .sys_ret_eperm_leader
    cmp eax, LINUX_INIT_PID
    jne .sys_priority_esrch
.sys_ret_eperm_leader:
    ; setsid: the process already leads session and group 1 (-EPERM).
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], -LINUX_EPERM
    xor eax, eax
    jmp .user_exit_return

.sys_sched_setscheduler:
    ; M275: sched_setscheduler(pid, policy, param) / sched_setparam(pid,
    ; param). SCHED_OTHER, BATCH and IDLE with priority 0 are recorded
    ; (sched_getscheduler reports them); there is no real-time class yet,
    ; so a valid FIFO/RR request (priority 1..99) is -EPERM.
    mov rdx, [rbx + IRQ_FRAME_RDI_OFFSET]
    test rdx, rdx
    js .sys_dup_einval
    cmp rax, LINUX_SYS_SCHED_SETSCHEDULER
    jne .sys_setparam_args
    mov r13d, [rbx + IRQ_FRAME_RSI_OFFSET]
    and r13d, ~LINUX_SCHED_RESET_ON_FORK
    js .sys_dup_einval
    mov r14, [rbx + IRQ_FRAME_RDX_OFFSET]
    jmp .sys_setsched_have_args
.sys_setparam_args:
    movzx r13d, byte [rel kernel_user_sched_policy]
    mov r14, [rbx + IRQ_FRAME_RSI_OFFSET]
.sys_setsched_have_args:
    test r14, r14
    jz .sys_dup_einval
    test rdx, rdx
    jz .sys_setsched_pid_ok
    cmp rdx, LINUX_INIT_PID
    jne .sys_priority_esrch
.sys_setsched_pid_ok:
    mov rdi, r14
    mov esi, 4
    call kernel_user_range_readable
    test eax, eax
    jz .sys_misc_efault
    mov eax, [r14]
    cmp r13d, 1
    je .sys_setsched_rt
    cmp r13d, LINUX_SCHED_RR
    je .sys_setsched_rt
    test eax, eax
    jnz .sys_dup_einval
    test r13d, r13d
    jz .sys_setsched_store
    cmp r13d, 3
    je .sys_setsched_store
    cmp r13d, LINUX_SCHED_IDLE
    jne .sys_dup_einval
.sys_setsched_store:
    mov [rel kernel_user_sched_policy], r13b
    jmp .sys_ret_zero
.sys_setsched_rt:
    sub eax, 1
    cmp eax, LINUX_RT_PRIORITY_MAX - 1
    ja .sys_dup_einval
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], -LINUX_EPERM
    xor eax, eax
    jmp .user_exit_return

.sys_sched_setaffinity:
    ; M274: sched_setaffinity(pid, len, mask). Only CPU 0 exists, so a mask
    ; that includes it is accepted (the process already runs there) and one
    ; without it is -EINVAL. At most the first 8 bytes are read.
    mov rax, [rbx + IRQ_FRAME_RDI_OFFSET]
    test rax, rax
    jz .sys_setaffinity_pid_ok
    cmp rax, LINUX_INIT_PID
    jne .sys_priority_esrch
.sys_setaffinity_pid_ok:
    mov rsi, [rbx + IRQ_FRAME_RSI_OFFSET]
    test rsi, rsi
    jz .sys_dup_einval
    mov eax, LINUX_CPUMASK_BYTES
    cmp rsi, rax
    cmova rsi, rax
    mov rdi, [rbx + IRQ_FRAME_RDX_OFFSET]
    call kernel_user_range_readable
    test eax, eax
    jz .sys_misc_efault
    mov rdi, [rbx + IRQ_FRAME_RDX_OFFSET]
    test byte [rdi], 1
    jz .sys_dup_einval
    jmp .sys_ret_zero

.sys_membarrier:
    ; M273: membarrier(cmd, flags, cpu_id). One CPU, so a valid barrier is
    ; already satisfied. QUERY lists GLOBAL and PRIVATE_EXPEDITED (which
    ; needs registration first, else -EPERM); other commands -EINVAL.
    cmp dword [rbx + IRQ_FRAME_RSI_OFFSET], 0
    jne .sys_dup_einval
    mov eax, [rbx + IRQ_FRAME_RDI_OFFSET]
    test eax, eax
    jnz .sys_membarrier_not_query
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], LINUX_MEMBARRIER_SUPPORTED
    xor eax, eax
    jmp .user_exit_return
.sys_membarrier_not_query:
    cmp eax, LINUX_MEMBARRIER_CMD_GLOBAL
    je .sys_ret_zero
    cmp eax, LINUX_MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED
    jne .sys_membarrier_not_register
    mov byte [rel kernel_user_membarrier_registered], 1
    jmp .sys_ret_zero
.sys_membarrier_not_register:
    cmp eax, LINUX_MEMBARRIER_CMD_PRIVATE_EXPEDITED
    jne .sys_dup_einval
    cmp byte [rel kernel_user_membarrier_registered], 0
    jne .sys_ret_zero
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], -LINUX_EPERM
    xor eax, eax
    jmp .user_exit_return

.sys_getcpu:
    ; M272: getcpu(cpu, node, tcache). The process runs on CPU 0, NUMA
    ; node 0; a NULL pointer is skipped, an unwritable one is -EFAULT.
    mov r13, [rbx + IRQ_FRAME_RDI_OFFSET]
    test r13, r13
    jz .sys_getcpu_node
    mov rdi, r13
    mov esi, 4
    call kernel_user_range_writable
    test eax, eax
    jz .sys_misc_efault
    mov dword [r13], 0
.sys_getcpu_node:
    mov r13, [rbx + IRQ_FRAME_RSI_OFFSET]
    test r13, r13
    jz .sys_ret_zero
    mov rdi, r13
    mov esi, 4
    call kernel_user_range_writable
    test eax, eax
    jz .sys_misc_efault
    mov dword [r13], 0
    jmp .sys_ret_zero

.sys_statx:
    ; M271: statx(dirfd, path, flags, mask, buf). Same path rules as
    ; newfstatat (M270); fds 0-2 report the terminal with the basic stats.
    mov eax, [rbx + IRQ_FRAME_RDX_OFFSET]
    test eax, ~LINUX_STATX_VALID_FLAGS
    jnz .sys_dup_einval
    and eax, LINUX_AT_STATX_SYNC_TYPE
    cmp eax, LINUX_AT_STATX_SYNC_TYPE
    je .sys_dup_einval
    test dword [rbx + IRQ_FRAME_R10_OFFSET], LINUX_STATX_RESERVED
    jnz .sys_dup_einval
    mov rdi, [rbx + IRQ_FRAME_RSI_OFFSET]
    mov esi, 1
    call kernel_user_range_readable
    test eax, eax
    jz .sys_misc_efault
    mov rdi, [rbx + IRQ_FRAME_RSI_OFFSET]
    cmp byte [rdi], 0
    jne .sys_statx_nonempty_path
    test dword [rbx + IRQ_FRAME_RDX_OFFSET], LINUX_AT_EMPTY_PATH
    jz .sys_ret_enoent
    movsxd rdi, dword [rbx + IRQ_FRAME_RDI_OFFSET]
    cmp rdi, LINUX_AT_FDCWD
    je .sys_statx_empty_cwd
    call kernel_user_fd_state
    test eax, eax
    jz .sys_ret_ebadf
    and eax, LINUX_FD_TYPE_MASK
    mov r15d, eax
    jmp .sys_statx_empty_type_ready
.sys_statx_empty_cwd:
    mov r15d, LINUX_FD_EXT4_DIR
.sys_statx_empty_type_ready:
    mov r13, [rbx + IRQ_FRAME_R8_OFFSET]
    jmp .sys_statx_buffer
.sys_statx_nonempty_path:
    mov rdi, [rbx + IRQ_FRAME_RSI_OFFSET]
    mov esi, [rbx + IRQ_FRAME_RDI_OFFSET]
    xor edx, edx
    test dword [rbx + IRQ_FRAME_RDX_OFFSET], LINUX_AT_SYMLINK_NOFOLLOW
    setz dl
    call ext4_root_path_lookup
    test edx, edx
    jz .sys_statx_path_inode
    cmp edx, 1
    je .sys_ret_eio
    mov [rbx + IRQ_FRAME_RAX_OFFSET], rax
    xor eax, eax
    jmp .user_exit_return
.sys_statx_path_inode:
    mov r14, rax
    mov r13, [rbx + IRQ_FRAME_R8_OFFSET]
    mov rdi, r13
    mov esi, LINUX_STATX_SIZE
    call kernel_user_range_writable
    test eax, eax
    jz .sys_misc_efault
    jmp .sys_statx_node
.sys_statx_buffer:
    mov rdi, r13
    mov esi, LINUX_STATX_SIZE
    call kernel_user_range_writable
    test eax, eax
    jz .sys_misc_efault
    mov rdi, r13
    xor eax, eax
    mov ecx, LINUX_STATX_SIZE
    cld
    rep stosb
    mov dword [r13], LINUX_STATX_BASIC_STATS
    mov dword [r13 + 4], LINUX_TTY_BLKSIZE
    mov dword [r13 + 16], 1
    mov word [r13 + 28], LINUX_TTY_MODE
    mov dword [r13 + 128], LINUX_TTY_RDEV_MAJOR
    cmp r15d, LINUX_FD_CONSOLE
    je .sys_ret_zero
    test r15d, LINUX_FD_EXT4_READ
    jnz .sys_statx_ext4_file
    test r15d, LINUX_FD_EVENTFD | LINUX_FD_PIPE_READ | LINUX_FD_PIPE_WRITE
    jnz .sys_statx_non_ext4
    test r15d, LINUX_FD_EXT4_DIR
    jnz .sys_statx_ext4_dir
.sys_statx_non_ext4:
    mov dword [r13 + 4], LINUX_PIPE_CAPACITY
    mov word [r13 + 28], LINUX_FIFO_MODE
    mov dword [r13 + 128], 0
    test r15d, LINUX_FD_EVENTFD
    jz .sys_ret_zero
    mov word [r13 + 28], LINUX_ANON_INODE_MODE
    jmp .sys_ret_zero
.sys_statx_ext4_dir:
    ; AT_FDCWD has no open-description slot; cwd is still root.
    cmp dword [rbx + IRQ_FRAME_RDI_OFFSET], LINUX_AT_FDCWD
    je .sys_statx_root_node
    mov eax, r15d
    and eax, LINUX_FD_EXT4_DIR_INDEX_MASK
    imul eax, eax, LINUX_EXT4_FD_SIZE
    lea rcx, [rel kernel_user_ext4_files]
    add rcx, rax
    cmp dword [rcx + LINUX_EXT4_FD_IN_USE], 1
    jne .sys_ret_ebadf
    mov r14, [rcx + LINUX_EXT4_FD_DIR_NODE]
    jmp .sys_statx_node
.sys_statx_root_node:
    lea r14, [rel ext4_namespace + EXT4_NAMESPACE.nodes]
    mov rax, [rel kernel_user_cwd_node]
    test rax, rax
    cmovnz r14, rax
    jmp .sys_statx_node

.sys_statx_ext4_file:
    mov eax, r15d
    and eax, LINUX_FD_PIPE_INDEX_MASK
    imul eax, eax, LINUX_EXT4_FD_SIZE
    lea rcx, [rel kernel_user_ext4_files]
    add rcx, rax
    cmp dword [rcx + LINUX_EXT4_FD_IN_USE], 1
    jne .sys_ret_ebadf
    mov r14, [rcx + LINUX_EXT4_FD_NODE]
    jmp .sys_statx_node

.sys_stat_path:
    ; stat/lstat(path, statbuf): resolve the path from AT_FDCWD (root).
    mov edx, 1
    jmp .sys_stat_path_lookup
.sys_lstat_path:
    xor edx, edx
.sys_stat_path_lookup:
    mov rdi, [rbx + IRQ_FRAME_RDI_OFFSET]
    mov esi, LINUX_AT_FDCWD
    call ext4_root_path_lookup
    jmp .sys_stat_path_result

.sys_stat_path_result:
    test edx, edx
    jz .sys_stat_path_inode
    cmp edx, 1
    je .sys_ret_eio
    mov [rbx + IRQ_FRAME_RAX_OFFSET], rax
    xor eax, eax
    jmp .user_exit_return

.sys_stat_path_inode:
    mov r14, rax
    mov rdi, [rbx + IRQ_FRAME_RSI_OFFSET]
    mov esi, LINUX_STAT_SIZE
    call kernel_user_range_writable
    test eax, eax
    jz .sys_misc_efault
    mov rdi, [rbx + IRQ_FRAME_RSI_OFFSET]
    jmp .sys_stat_node

; M397: RDI=writable user struct stat, R14=ext4 snapshot row.
.sys_stat_node:
    mov r13, rdi
    xor eax, eax
    mov ecx, LINUX_STAT_SIZE
    cld
    rep stosb
    mov eax, [r14 + EXT4_NODE.inode]
    mov [r13 + LINUX_STAT_INO_OFFSET], rax
    mov eax, [r14 + EXT4_NODE.nlink]
    mov [r13 + LINUX_STAT_NLINK_OFFSET], rax
    mov eax, [r14 + EXT4_NODE.mode]
    mov [r13 + LINUX_STAT_MODE_OFFSET], eax
    mov eax, [r14 + EXT4_NODE.uid]
    mov [r13 + LINUX_STAT_UID_OFFSET], eax
    mov eax, [r14 + EXT4_NODE.gid]
    mov [r13 + LINUX_STAT_GID_OFFSET], eax
    mov eax, [r14 + EXT4_NODE.size]
    mov [r13 + LINUX_STAT_SIZE_OFFSET], rax
    mov eax, [rel ext4_block_size]
    mov [r13 + LINUX_STAT_BLKSIZE_OFFSET], eax
    mov rax, [r14 + EXT4_NODE.blocks]
    mov [r13 + LINUX_STAT_BLOCKS_OFFSET], rax
    mov rdx, r14
    lea rcx, [rel ext4_namespace + EXT4_NAMESPACE.nodes]
    sub rdx, rcx
    shr rdx, 6
    imul edx, EXT4_NODE_TIMES_SIZE
    lea rcx, [rel ext4_namespace + EXT4_NAMESPACE.times]
    add rdx, rcx
    mov rax, [rdx + 0]
    mov [r13 + 72], rax
    mov rax, [rdx + 8]
    mov [r13 + 80], rax
    mov rax, [rdx + 16]
    mov [r13 + 88], rax
    mov rax, [rdx + 24]
    mov [r13 + 96], rax
    mov rax, [rdx + 32]
    mov [r13 + 104], rax
    mov rax, [rdx + 40]
    mov [r13 + 112], rax
    jmp .sys_ret_zero

; M397: R13=user struct statx (checked writable), R14=ext4 snapshot row.
.sys_statx_node:
    mov rdi, r13
    xor eax, eax
    mov ecx, LINUX_STATX_SIZE
    cld
    rep stosb
    mov dword [r13], LINUX_STATX_BASIC_STATS
    mov eax, [rel ext4_block_size]
    mov [r13 + 4], eax
    mov eax, [r14 + EXT4_NODE.nlink]
    mov [r13 + 16], eax
    mov eax, [r14 + EXT4_NODE.uid]
    mov [r13 + 20], eax
    mov eax, [r14 + EXT4_NODE.gid]
    mov [r13 + 24], eax
    mov eax, [r14 + EXT4_NODE.mode]
    mov [r13 + 28], ax
    mov eax, [r14 + EXT4_NODE.inode]
    mov [r13 + 32], rax
    mov eax, [r14 + EXT4_NODE.size]
    mov [r13 + 40], rax
    mov rax, [r14 + EXT4_NODE.blocks]
    mov [r13 + 48], rax
    mov rdx, r14
    lea rcx, [rel ext4_namespace + EXT4_NAMESPACE.nodes]
    sub rdx, rcx
    shr rdx, 6
    imul edx, EXT4_NODE_TIMES_SIZE
    lea rcx, [rel ext4_namespace + EXT4_NAMESPACE.times]
    add rdx, rcx
    mov rax, [rdx + 0]
    mov [r13 + 64], rax
    mov rax, [rdx + 8]
    mov [r13 + 72], rax
    mov rax, [rdx + 16]
    mov [r13 + 112], rax
    mov rax, [rdx + 24]
    mov [r13 + 120], rax
    mov rax, [rdx + 32]
    mov [r13 + 96], rax
    mov rax, [rdx + 40]
    mov [r13 + 104], rax
    jmp .sys_ret_zero

.sys_newfstatat:
    ; M270/M388: empty-path AT_EMPTY_PATH is fstat(dirfd); nonempty paths
    ; resolve against AT_FDCWD or a root-directory fd. Absolute paths ignore
    ; dirfd. Unknown flags: -EINVAL.
    mov eax, [rbx + IRQ_FRAME_R10_OFFSET]
    test eax, ~LINUX_NEWFSTATAT_VALID_FLAGS
    jnz .sys_dup_einval
    ; M390: with AT_EMPTY_PATH, Linux treats a NULL pathname as empty.
    cmp qword [rbx + IRQ_FRAME_RSI_OFFSET], 0
    jne .sys_newfstatat_read_path
    test dword [rbx + IRQ_FRAME_R10_OFFSET], LINUX_AT_EMPTY_PATH
    jnz .sys_newfstatat_empty
.sys_newfstatat_read_path:
    mov rdi, [rbx + IRQ_FRAME_RSI_OFFSET]
    mov esi, 1
    call kernel_user_range_readable
    test eax, eax
    jz .sys_misc_efault
    mov rdi, [rbx + IRQ_FRAME_RSI_OFFSET]
    cmp byte [rdi], 0
    je .sys_newfstatat_empty
    mov rdi, [rbx + IRQ_FRAME_RSI_OFFSET]
    mov esi, [rbx + IRQ_FRAME_RDI_OFFSET]
    xor edx, edx
    test dword [rbx + IRQ_FRAME_R10_OFFSET], LINUX_AT_SYMLINK_NOFOLLOW
    setz dl
    call ext4_root_path_lookup
    test edx, edx
    jz .sys_newfstatat_path_inode
    cmp edx, 1
    je .sys_ret_eio
    mov [rbx + IRQ_FRAME_RAX_OFFSET], rax
    xor eax, eax
    jmp .user_exit_return
.sys_newfstatat_path_inode:
    mov r14, rax
    mov r13, [rbx + IRQ_FRAME_RDX_OFFSET]
    mov rdi, r13
    mov esi, LINUX_STAT_SIZE
    call kernel_user_range_writable
    test eax, eax
    jz .sys_misc_efault
    mov rdi, r13
    jmp .sys_stat_node
.sys_newfstatat_empty:
    test dword [rbx + IRQ_FRAME_R10_OFFSET], LINUX_AT_EMPTY_PATH
    jz .sys_ret_enoent
    movsxd rdi, dword [rbx + IRQ_FRAME_RDI_OFFSET]
    cmp rdi, LINUX_AT_FDCWD
    je .sys_newfstatat_empty_cwd
    call kernel_user_fd_state
    test eax, eax
    jz .sys_ret_ebadf
    and eax, LINUX_FD_TYPE_MASK
    mov r15d, eax
    jmp .sys_newfstatat_empty_buffer
.sys_newfstatat_empty_cwd:
    mov r15d, LINUX_FD_EXT4_DIR
.sys_newfstatat_empty_buffer:
    mov r13, [rbx + IRQ_FRAME_RDX_OFFSET]
    mov rdi, r13
    mov esi, LINUX_STAT_SIZE
    call kernel_user_range_writable
    test eax, eax
    jz .sys_misc_efault
    mov rdi, r13
    jmp .sys_fstat_store_rdi

.sys_fstat:
    ; Linux declares fd as unsigned int; discard the unused upper register bits.
    ; M246: fstat on fds 0-2 describes the serial console as a terminal
    ; (S_IFCHR, /dev/pts/0) so libc picks line buffering for stdout.
    ; M285: any open descriptor (all of them are the console).
    ; M287: a pipe end is a FIFO (R15D holds the descriptor type).
    mov edi, [rbx + IRQ_FRAME_RDI_OFFSET]
    call kernel_user_fd_state
    test eax, eax
    jz .sys_ret_ebadf
    and eax, LINUX_FD_TYPE_MASK
    mov r15d, eax
    mov rdi, [rbx + IRQ_FRAME_RSI_OFFSET]
    mov esi, LINUX_STAT_SIZE
    call kernel_user_range_writable
    test eax, eax
    jnz .sys_fstat_store
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], -LINUX_EFAULT
    xor eax, eax
    jmp .user_exit_return
.sys_fstat_store:
    mov rdi, [rbx + IRQ_FRAME_RSI_OFFSET]
.sys_fstat_store_rdi:
    mov r13, rdi
    xor eax, eax
    mov ecx, LINUX_STAT_SIZE
    cld
    rep stosb
    test r15d, LINUX_FD_EXT4_READ
    jnz .sys_fstat_ext4
    test r15d, LINUX_FD_EVENTFD | LINUX_FD_PIPE_READ | LINUX_FD_PIPE_WRITE
    jnz .sys_fstat_non_ext4
    test r15d, LINUX_FD_EXT4_DIR
    jnz .sys_fstat_ext4
.sys_fstat_non_ext4:
    mov qword [r13 + LINUX_STAT_NLINK_OFFSET], 1
    mov dword [r13 + LINUX_STAT_MODE_OFFSET], LINUX_TTY_MODE
    mov qword [r13 + LINUX_STAT_RDEV_OFFSET], LINUX_TTY_RDEV
    mov qword [r13 + LINUX_STAT_BLKSIZE_OFFSET], LINUX_TTY_BLKSIZE
    cmp r15d, LINUX_FD_CONSOLE
    je .sys_ret_zero
    mov dword [r13 + LINUX_STAT_MODE_OFFSET], LINUX_FIFO_MODE
    mov qword [r13 + LINUX_STAT_RDEV_OFFSET], 0
    mov qword [r13 + LINUX_STAT_BLKSIZE_OFFSET], LINUX_PIPE_CAPACITY
    test r15d, LINUX_FD_EVENTFD         ; M288: eventfd is an anonymous inode
    jz .sys_ret_zero
    mov dword [r13 + LINUX_STAT_MODE_OFFSET], LINUX_ANON_INODE_MODE
    jmp .sys_ret_zero
.sys_fstat_ext4:
    test r15d, LINUX_FD_EXT4_READ
    jz .sys_fstat_ext4_dir
    mov eax, r15d
    and eax, LINUX_FD_PIPE_INDEX_MASK
    imul eax, eax, LINUX_EXT4_FD_SIZE
    lea rcx, [rel kernel_user_ext4_files]
    add rcx, rax
    cmp dword [rcx + LINUX_EXT4_FD_IN_USE], 1
    jne .sys_ret_ebadf
    mov r14, [rcx + LINUX_EXT4_FD_NODE]
    mov rdi, r13
    jmp .sys_stat_node
.sys_fstat_ext4_dir:
    cmp dword [rbx + IRQ_FRAME_RDI_OFFSET], LINUX_AT_FDCWD
    je .sys_fstat_root_node
    mov eax, r15d
    and eax, LINUX_FD_EXT4_DIR_INDEX_MASK
    imul eax, eax, LINUX_EXT4_FD_SIZE
    lea rcx, [rel kernel_user_ext4_files]
    add rcx, rax
    cmp dword [rcx + LINUX_EXT4_FD_IN_USE], 1
    jne .sys_ret_ebadf
    mov r14, [rcx + LINUX_EXT4_FD_DIR_NODE]
    mov rdi, r13
    jmp .sys_stat_node
.sys_fstat_root_node:
    lea r14, [rel ext4_namespace + EXT4_NAMESPACE.nodes]
    mov rax, [rel kernel_user_cwd_node]
    test rax, rax
    cmovnz r14, rax
    mov rdi, r13
    jmp .sys_stat_node

.sys_clock_getres:
    ; M255: clock_getres reports 1 ns for every clock clock_gettime serves
    ; (the TSC-derived clocks are nanosecond-granular).
    mov rax, [rbx + IRQ_FRAME_RDI_OFFSET]
    cmp rax, LINUX_CLOCK_REALTIME
    je .sys_getres_ok
    cmp rax, LINUX_CLOCK_MONOTONIC
    je .sys_getres_ok
    cmp rax, LINUX_CLOCK_MONOTONIC_RAW
    je .sys_getres_ok
    cmp rax, LINUX_CLOCK_BOOTTIME
    je .sys_getres_ok
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], -LINUX_EINVAL
    xor eax, eax
    jmp .user_exit_return
.sys_getres_ok:
    mov r13, [rbx + IRQ_FRAME_RSI_OFFSET]
    test r13, r13
    jz .sys_ret_zero
    mov rdi, r13
    mov esi, 16
    call kernel_user_range_writable
    test eax, eax
    jz .sys_misc_efault
    mov qword [r13], 0
    mov qword [r13 + 8], 1
    jmp .sys_ret_zero

.sys_gettimeofday:
    ; M256: gettimeofday(tv, tz): RTC boot epoch plus TSC uptime as seconds
    ; and microseconds; a non-null tz is zeroed (UTC, no DST).
    mov r13, [rbx + IRQ_FRAME_RDI_OFFSET]
    mov r14, [rbx + IRQ_FRAME_RSI_OFFSET]
    test r13, r13
    jz .sys_gtod_check_tz
    mov rdi, r13
    mov esi, 16
    call kernel_user_range_writable
    test eax, eax
    jz .sys_misc_efault
.sys_gtod_check_tz:
    test r14, r14
    jz .sys_gtod_fill
    mov rdi, r14
    mov esi, 8
    call kernel_user_range_writable
    test eax, eax
    jz .sys_misc_efault
    mov rax, [rel kernel_user_timezone]
    mov [r14], rax                   ; M327: as settimeofday stored it
.sys_gtod_fill:
    test r13, r13
    jz .sys_ret_zero
    xor eax, eax
    xor edx, edx
    mov rcx, [rel kernel_tsc_hz]
    test rcx, rcx
    jz .sys_gtod_store
    rdtsc
    shl rdx, 32
    or rax, rdx
    sub rax, [rel kernel_tsc_base]
    mov r8d, LINUX_NSEC_PER_SEC
    mul r8
    div rcx                          ; RAX = nanoseconds since calibration
    xor edx, edx
    div r8                           ; RAX = seconds, RDX = nanoseconds
    mov r9, rax
    mov rax, rdx
    xor edx, edx
    mov r8d, LINUX_NSEC_PER_USEC
    div r8
    mov rdx, rax                     ; RDX = microseconds
    mov rax, r9
.sys_gtod_store:
    add rax, [rel kernel_boot_epoch_seconds]
    mov [r13], rax
    mov [r13 + 8], rdx
    jmp .sys_ret_zero

.sys_clock_adjtime:
    ; M329: clock_adjtime(clockid, buf): CLOCK_REALTIME is adjtimex; the
    ; other clocks (1-9, 11) cannot be adjusted (-EOPNOTSUPP); anything
    ; else is not a clock (-EINVAL).
    mov rax, [rbx + IRQ_FRAME_RDI_OFFSET]
    mov r13, [rbx + IRQ_FRAME_RSI_OFFSET]
    test rax, rax
    jz .sys_adjtimex_buf
    cmp rax, 11
    ja .sys_dup_einval
    cmp rax, 10
    je .sys_dup_einval
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], -LINUX_EOPNOTSUPP
    xor eax, eax
    jmp .user_exit_return

.sys_adjtimex:
    ; M328: adjtimex(buf) reads the kernel clock state. The clock is not
    ; NTP-disciplined: status STA_UNSYNC, maximum errors, a 10 ms tick and
    ; the current wall time, returning TIME_ERROR. Changing anything
    ; (modes != 0) needs CAP_SYS_TIME and is not supported yet (-EINVAL).
    mov r13, [rbx + IRQ_FRAME_RDI_OFFSET]
.sys_adjtimex_buf:
    mov rdi, r13
    mov esi, LINUX_TIMEX_SIZE
    call kernel_user_range_writable
    test eax, eax
    jz .sys_misc_efault
    cmp dword [r13], 0
    je .sys_adjtimex_read
    call kernel_user_caps_load
    bt rax, LINUX_CAP_SYS_TIME
    jnc .sys_getrlimit_eperm
    jmp .sys_dup_einval
.sys_adjtimex_read:
    mov rdi, r13
    xor eax, eax
    mov ecx, LINUX_TIMEX_SIZE
    cld
    rep stosb
    mov qword [r13 + 24], 16000000   ; maxerror (NTP_PHASE_LIMIT, us)
    mov qword [r13 + 32], 16000000   ; esterror
    mov dword [r13 + 40], 0x40       ; status = STA_UNSYNC
    mov qword [r13 + 48], 2          ; constant
    mov qword [r13 + 56], 1          ; precision (us)
    mov qword [r13 + 64], 500 << 16  ; tolerance (500 ppm, scaled)
    mov qword [r13 + 88], 10000      ; tick (us)
    xor eax, eax
    xor edx, edx
    mov rcx, [rel kernel_tsc_hz]
    test rcx, rcx
    jz .sys_adjtimex_time
    rdtsc
    shl rdx, 32
    or rax, rdx
    sub rax, [rel kernel_tsc_base]
    mov r8d, LINUX_NSEC_PER_SEC
    mul r8
    div rcx
    xor edx, edx
    div r8
    mov r9, rax
    mov rax, rdx
    xor edx, edx
    mov r8d, LINUX_NSEC_PER_USEC
    div r8
    mov rdx, rax
    mov rax, r9
.sys_adjtimex_time:
    add rax, [rel kernel_boot_epoch_seconds]
    mov [r13 + 72], rax
    mov [r13 + 80], rdx
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], LINUX_TIME_ERROR
    xor eax, eax
    jmp .user_exit_return

.sys_time:
    ; M255: time(tloc) returns epoch seconds: the RTC boot epoch plus the
    ; TSC-measured uptime, also stored at tloc when it is non-null.
    mov r13, [rbx + IRQ_FRAME_RDI_OFFSET]
    test r13, r13
    jz .sys_time_compute
    mov rdi, r13
    mov esi, 8
    call kernel_user_range_writable
    test eax, eax
    jz .sys_misc_efault
.sys_time_compute:
    xor eax, eax
    mov rcx, [rel kernel_tsc_hz]
    test rcx, rcx
    jz .sys_time_add_epoch
    rdtsc
    shl rdx, 32
    or rax, rdx
    sub rax, [rel kernel_tsc_base]
    xor edx, edx
    div rcx
.sys_time_add_epoch:
    add rax, [rel kernel_boot_epoch_seconds]
    mov [rbx + IRQ_FRAME_RAX_OFFSET], rax
    test r13, r13
    jz .sys_time_done
    mov [r13], rax
.sys_time_done:
    xor eax, eax
    jmp .user_exit_return

.sys_times:
    ; M254: times(buf) zeroes struct tms (no CPU accounting yet) and
    ; returns clock ticks (USER_HZ) since TSC calibration.
    mov r13, [rbx + IRQ_FRAME_RDI_OFFSET]
    test r13, r13
    jz .sys_times_ticks
    mov rdi, r13
    mov esi, LINUX_TMS_SIZE
    call kernel_user_range_writable
    test eax, eax
    jz .sys_misc_efault
    xor eax, eax
    mov [r13], rax
    mov [r13 + 8], rax
    mov [r13 + 16], rax
    mov [r13 + 24], rax
.sys_times_ticks:
    xor eax, eax
    mov rcx, [rel kernel_tsc_hz]
    test rcx, rcx
    jz .sys_times_store
    mov r8d, LINUX_USER_HZ
    xor edx, edx
    mov rax, rcx
    div r8                          ; RCX/100 = TSC ticks per clock tick
    mov rcx, rax
    test rcx, rcx
    jz .sys_times_zero
    rdtsc
    shl rdx, 32
    or rax, rdx
    sub rax, [rel kernel_tsc_base]
    xor edx, edx
    div rcx
    jmp .sys_times_store
.sys_times_zero:
    xor eax, eax
.sys_times_store:
    mov [rbx + IRQ_FRAME_RAX_OFFSET], rax
    xor eax, eax
    jmp .user_exit_return

.sys_getpid:
    mov esi, LINUX_TASK_IDENTITY.pid
    xor edx, edx
    jmp .sys_task_identity_read
.sys_gettid:
    mov esi, LINUX_TASK_IDENTITY.tid
    xor edx, edx
    jmp .sys_task_identity_read
.sys_getppid:
    mov esi, LINUX_TASK_IDENTITY.ppid
    xor edx, edx
    jmp .sys_task_identity_read
.sys_getpgrp:
    mov esi, LINUX_TASK_IDENTITY.pgid
    xor edx, edx
    jmp .sys_task_identity_read
.sys_getpgid:
    mov esi, LINUX_TASK_IDENTITY.pgid
    mov edx, 1
    jmp .sys_task_identity_read
.sys_getsid:
    mov esi, LINUX_TASK_IDENTITY.sid
    mov edx, 1
    jmp .sys_task_identity_read

; ESI selects a DWORD in the current task's identity record. EDX=1 requests
; Linux getpgid/getsid PID validation; PID 0 means the current task.
.sys_task_identity_read:
.task_identity_base_instruction:
    lea rdi, [rel kernel_user_init_task_identity]
    test edx, edx
    jz .sys_task_identity_load
    mov eax, [rbx + IRQ_FRAME_RDI_OFFSET]
    test eax, eax
    jz .sys_task_identity_load
    cmp eax, [rdi + LINUX_TASK_IDENTITY.pid]
    jne .sys_task_identity_esrch
.sys_task_identity_load:
.task_identity_read_instruction:
    mov eax, [rdi + rsi]
    mov [rbx + IRQ_FRAME_RAX_OFFSET], rax
    xor eax, eax
    jmp .user_exit_return
.sys_task_identity_esrch:
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], -LINUX_ESRCH
    xor eax, eax
    jmp .user_exit_return

.sys_sysinfo:
    ; M253: sysinfo(info): uptime from the calibrated TSC (0 if uncalibrated),
    ; RAM totals from the page allocator in page units, one process.
    mov rdi, [rbx + IRQ_FRAME_RDI_OFFSET]
    mov esi, LINUX_SYSINFO_SIZE
    call kernel_user_range_writable
    test eax, eax
    jz .sys_misc_efault
    mov r13, [rbx + IRQ_FRAME_RDI_OFFSET]
    mov rdi, r13
    xor eax, eax
    mov ecx, LINUX_SYSINFO_SIZE
    cld
    rep stosb
    mov rcx, [rel kernel_tsc_hz]
    test rcx, rcx
    jz .sys_sysinfo_memory
    rdtsc
    shl rdx, 32
    or rax, rdx
    sub rax, [rel kernel_tsc_base]
    xor edx, edx
    div rcx
    mov [r13], rax
.sys_sysinfo_memory:
    mov rax, [rel page_allocator_info_record + PAGE_ALLOCATOR_INFO.total_pages]
    mov [r13 + LINUX_SYSINFO_TOTALRAM_OFFSET], rax
    mov rax, [rel page_allocator_info_record + PAGE_ALLOCATOR_INFO.free_pages]
    mov [r13 + LINUX_SYSINFO_FREERAM_OFFSET], rax
    mov word [r13 + LINUX_SYSINFO_PROCS_OFFSET], 1
    mov dword [r13 + LINUX_SYSINFO_MEM_UNIT_OFFSET], ELF64_PAGE_SIZE
    jmp .sys_ret_zero

.sys_fcntl:
    ; fd and cmd are Linux unsigned-int syscall arguments.
    ; M252: fcntl on fds 0-2: F_GETFL reports O_RDWR (the console),
    ; M285: F_GETFD/F_SETFD keep the descriptor's close-on-exec flag, and
    ; F_DUPFD/F_DUPFD_CLOEXEC take the lowest free descriptor >= arg.
    mov edi, [rbx + IRQ_FRAME_RDI_OFFSET]
    call kernel_user_fd_state
    test eax, eax
    jz .sys_ret_ebadf
    mov r13d, eax                       ; descriptor state
    mov r15d, eax
    and r15d, LINUX_FD_TYPE_MASK
    mov eax, [rbx + IRQ_FRAME_RSI_OFFSET]
    cmp eax, LINUX_F_GETFL
    je .sys_fcntl_getfl
    cmp rax, LINUX_F_GETFD
    je .sys_fcntl_getfd
    cmp rax, LINUX_F_SETFD
    je .sys_fcntl_setfd
    cmp rax, LINUX_F_SETFL
    je .sys_fcntl_setfl
    cmp rax, LINUX_F_DUPFD
    je .sys_fcntl_dupfd
    cmp rax, LINUX_F_DUPFD_CLOEXEC
    je .sys_fcntl_dupfd
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], -LINUX_EINVAL
    xor eax, eax
    jmp .user_exit_return
.sys_fcntl_getfd:
    shr r13d, 7                         ; LINUX_FD_CLOEXEC_STATE -> FD_CLOEXEC
    mov [rbx + IRQ_FRAME_RAX_OFFSET], r13
    xor eax, eax
    jmp .user_exit_return
.sys_fcntl_setfd:
    mov esi, r15d
    mov eax, r15d
    or eax, LINUX_FD_CLOEXEC_STATE
    test qword [rbx + IRQ_FRAME_RDX_OFFSET], LINUX_FD_CLOEXEC
    cmovnz esi, eax
    mov edi, [rbx + IRQ_FRAME_RDI_OFFSET]
    call kernel_user_fd_store
    jmp .sys_ret_zero
.sys_fcntl_setfl:
    ; M287/M388: F_SETFL changes only O_NONBLOCK on pipe, eventfd, and ext4 descriptions.
    cmp r15d, LINUX_FD_CONSOLE
    je .sys_ret_zero
    test r15d, LINUX_FD_EXT4_READ
    jnz .sys_fcntl_setfl_ext4_file
    test r15d, LINUX_FD_EVENTFD
    jnz .sys_fcntl_setfl_eventfd
    test r15d, LINUX_FD_PIPE_READ | LINUX_FD_PIPE_WRITE
    jnz .sys_fcntl_setfl_pipe
    test r15d, LINUX_FD_EXT4_DIR
    jnz .sys_fcntl_setfl_ext4_dir
    jmp .sys_ret_zero
.sys_fcntl_setfl_ext4_file:
    mov eax, r15d
    and eax, LINUX_FD_PIPE_INDEX_MASK
    jmp .sys_fcntl_setfl_ext4_common
.sys_fcntl_setfl_ext4_dir:
    mov eax, r15d
    and eax, LINUX_FD_EXT4_DIR_INDEX_MASK
.sys_fcntl_setfl_ext4_common:
    imul eax, eax, LINUX_EXT4_FD_SIZE
    lea rcx, [rel kernel_user_ext4_files]
    add rcx, rax
    mov eax, [rcx + LINUX_EXT4_FD_FLAGS]
    and eax, ~LINUX_O_NONBLOCK
    mov edx, [rbx + IRQ_FRAME_RDX_OFFSET]
    and edx, LINUX_O_NONBLOCK
    or eax, edx
    mov [rcx + LINUX_EXT4_FD_FLAGS], eax
    jmp .sys_ret_zero
.sys_fcntl_setfl_eventfd:
    mov eax, r15d
    and eax, LINUX_FD_PIPE_INDEX_MASK
    shl eax, 4                          ; LINUX_EVENTFD_SIZE
    lea rcx, [rel kernel_user_eventfds]
    add rcx, rax
    mov edx, LINUX_EVENTFD_NONBLOCK_FLAG
    test qword [rbx + IRQ_FRAME_RDX_OFFSET], LINUX_O_NONBLOCK
    jz .sys_fcntl_setfl_clear_eventfd
    or [rcx + LINUX_EVENTFD_FLAGS_OFFSET], dl
    jmp .sys_ret_zero
.sys_fcntl_setfl_clear_eventfd:
    and byte [rcx + LINUX_EVENTFD_FLAGS_OFFSET], ~LINUX_EVENTFD_NONBLOCK_FLAG
    jmp .sys_ret_zero
.sys_fcntl_setfl_pipe:
    mov eax, r15d
    and eax, LINUX_FD_PIPE_INDEX_MASK
    imul eax, eax, LINUX_PIPE_SIZE
    lea rcx, [rel kernel_user_pipes]
    add rcx, rax
    mov edx, LINUX_PIPE_NONBLOCK_READ
    test r15d, LINUX_FD_PIPE_READ
    jnz .sys_fcntl_setfl_bit
    mov edx, LINUX_PIPE_NONBLOCK_WRITE
.sys_fcntl_setfl_bit:
    test qword [rbx + IRQ_FRAME_RDX_OFFSET], LINUX_O_NONBLOCK
    jz .sys_fcntl_setfl_clear
    or [rcx + LINUX_PIPE_FLAGS_OFFSET], dl
    jmp .sys_ret_zero
.sys_fcntl_setfl_clear:
    not edx
    and [rcx + LINUX_PIPE_FLAGS_OFFSET], dl
    jmp .sys_ret_zero
.sys_fcntl_dupfd:
    xor r14d, r14d
    mov ecx, LINUX_FD_CLOEXEC_STATE
    cmp rax, LINUX_F_DUPFD_CLOEXEC
    cmove r14d, ecx
    mov rdi, [rbx + IRQ_FRAME_RDX_OFFSET]
    cmp rdi, LINUX_NOFILE_LIMIT
    jae .sys_dup_einval
    jmp .sys_dup_lowest
.sys_fcntl_getfl:
    ; M286: the console is O_RDWR; a pipe read end O_RDONLY and a write end
    ; O_WRONLY, with O_NONBLOCK when the pipe was made non-blocking.
    mov eax, LINUX_O_RDWR
    cmp r15d, LINUX_FD_CONSOLE
    je .sys_fcntl_getfl_store
    test r15d, LINUX_FD_EXT4_READ
    jnz .sys_fcntl_getfl_file
    test r15d, LINUX_FD_EVENTFD
    jnz .sys_fcntl_getfl_eventfd
    test r15d, LINUX_FD_PIPE_READ | LINUX_FD_PIPE_WRITE
    jnz .sys_fcntl_getfl_pipe
    test r15d, LINUX_FD_EXT4_DIR
    jnz .sys_fcntl_getfl_dir
    jmp .sys_fcntl_getfl_store
.sys_fcntl_getfl_eventfd:
    mov eax, r15d
    and eax, LINUX_FD_PIPE_INDEX_MASK
    shl eax, 4                          ; LINUX_EVENTFD_SIZE
    lea rcx, [rel kernel_user_eventfds]
    add rcx, rax
    mov eax, LINUX_O_RDWR
    test byte [rcx + LINUX_EVENTFD_FLAGS_OFFSET], LINUX_EVENTFD_NONBLOCK_FLAG
    jz .sys_fcntl_getfl_store
    or eax, LINUX_O_NONBLOCK
    jmp .sys_fcntl_getfl_store
.sys_fcntl_getfl_pipe:
    mov ecx, r15d
    and ecx, LINUX_FD_PIPE_INDEX_MASK
    imul ecx, ecx, LINUX_PIPE_SIZE
    lea rdx, [rel kernel_user_pipes]
    movzx edx, byte [rdx + rcx + LINUX_PIPE_FLAGS_OFFSET]
    xor eax, eax                        ; O_RDONLY
    test r15d, LINUX_FD_PIPE_READ
    jnz .sys_fcntl_getfl_nonblock
    mov eax, 1                          ; O_WRONLY
    shr edx, 1
.sys_fcntl_getfl_nonblock:
    test edx, 1
    jz .sys_fcntl_getfl_store
    or eax, LINUX_O_NONBLOCK
    jmp .sys_fcntl_getfl_store
.sys_fcntl_getfl_file:
    mov eax, r15d
    and eax, LINUX_FD_PIPE_INDEX_MASK
    jmp .sys_fcntl_getfl_ext4_common
.sys_fcntl_getfl_dir:
    mov eax, r15d
    and eax, LINUX_FD_EXT4_DIR_INDEX_MASK
.sys_fcntl_getfl_ext4_common:
    imul eax, eax, LINUX_EXT4_FD_SIZE
    lea rcx, [rel kernel_user_ext4_files]
    add rcx, rax
    mov eax, [rcx + LINUX_EXT4_FD_FLAGS]
.sys_fcntl_getfl_store:
    mov [rbx + IRQ_FRAME_RAX_OFFSET], rax
    xor eax, eax
    jmp .user_exit_return

.sys_umask:
    ; M252: umask(mask) swaps the file-creation mask (default 022; stored
    ; XORed with the default so zero-filled BSS means 022).
    mov eax, [rel kernel_user_umask_xor]
    xor eax, LINUX_DEFAULT_UMASK
    mov [rbx + IRQ_FRAME_RAX_OFFSET], rax
    mov rax, [rbx + IRQ_FRAME_RDI_OFFSET]
    and eax, 0o777
    xor eax, LINUX_DEFAULT_UMASK
    mov [rel kernel_user_umask_xor], eax
    xor eax, eax
    jmp .user_exit_return

.sys_getrusage:
    ; M251: getrusage(who, usage) for SELF, CHILDREN (-1) or THREAD reports
    ; zeroed usage: CPU time and fault accounting do not exist yet.
    mov rax, [rbx + IRQ_FRAME_RDI_OFFSET]
    cmp rax, 1
    jbe .sys_getrusage_who_ok
    cmp rax, -1
    je .sys_getrusage_who_ok
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], -LINUX_EINVAL
    xor eax, eax
    jmp .user_exit_return
.sys_getrusage_who_ok:
    mov rdi, [rbx + IRQ_FRAME_RSI_OFFSET]
    mov esi, LINUX_RUSAGE_SIZE
    call kernel_user_range_writable
    test eax, eax
    jz .sys_misc_efault
    mov rdi, [rbx + IRQ_FRAME_RSI_OFFSET]
    xor eax, eax
    mov ecx, LINUX_RUSAGE_SIZE
    cld
    rep stosb
    jmp .sys_ret_zero

.sys_sched_getaffinity:
    ; M251: sched_getaffinity(pid, len, mask): the user process runs on one
    ; CPU, so the mask is CPU 0 only; returns the 8 bytes written.
    mov rax, [rbx + IRQ_FRAME_RDI_OFFSET]
    test rax, rax
    jz .sys_affinity_pid_ok
    cmp rax, LINUX_INIT_PID
    je .sys_affinity_pid_ok
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], -LINUX_ESRCH
    xor eax, eax
    jmp .user_exit_return
.sys_affinity_pid_ok:
    mov rax, [rbx + IRQ_FRAME_RSI_OFFSET]
    cmp rax, LINUX_CPUMASK_BYTES
    jb .sys_affinity_einval
    test rax, 7
    jz .sys_affinity_len_ok
.sys_affinity_einval:
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], -LINUX_EINVAL
    xor eax, eax
    jmp .user_exit_return
.sys_affinity_len_ok:
    mov rdi, [rbx + IRQ_FRAME_RDX_OFFSET]
    mov esi, LINUX_CPUMASK_BYTES
    call kernel_user_range_writable
    test eax, eax
    jz .sys_misc_efault
    mov rdi, [rbx + IRQ_FRAME_RDX_OFFSET]
    mov qword [rdi], 1
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], LINUX_CPUMASK_BYTES
    xor eax, eax
    jmp .user_exit_return

.sys_misc_efault:
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], -LINUX_EFAULT
    xor eax, eax
    jmp .user_exit_return

.sys_poll:
    ; M250: poll(fds, nfds, timeout). stdout/stderr are always writable;
    ; stdin never has input (no input device yet), so it is never ready and
    ; the timeout is not waited out: nothing could arrive. fd > 2 gets
    ; POLLNVAL, a negative fd is ignored. Returns the number of ready fds.
    mov r14, [rbx + IRQ_FRAME_RSI_OFFSET]
    cmp r14, LINUX_POLL_MAX_FDS
    jbe .sys_poll_count_ok
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], -LINUX_EINVAL
    xor eax, eax
    jmp .user_exit_return
.sys_poll_count_ok:
    test r14, r14
    jz .sys_ret_zero
    mov r13, [rbx + IRQ_FRAME_RDI_OFFSET]
    mov rdi, r13
    lea rsi, [r14 * 8]
    call kernel_user_range_writable
    test eax, eax
    jnz .sys_poll_scan
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], -LINUX_EFAULT
    xor eax, eax
    jmp .user_exit_return
.sys_poll_scan:
    xor r15d, r15d
.sys_poll_next:
    movsxd rax, dword [r13]
    xor ecx, ecx
    test rax, rax
    js .sys_poll_store
    ; M285: every open descriptor is the console: always writable, never
    ; readable (no input device); a closed one is POLLNVAL.
    mov rdi, rax
    call kernel_user_fd_state
    xor ecx, ecx
    test eax, eax
    jnz .sys_poll_open
    mov ecx, LINUX_POLLNVAL
    jmp .sys_poll_store
.sys_poll_open:
    and eax, LINUX_FD_TYPE_MASK
    cmp eax, LINUX_FD_CONSOLE
    je .sys_poll_std
    ; M287: a pipe read end is readable with buffered bytes and reports
    ; POLLHUP once no writer is left; a write end is writable with free
    ; space and reports POLLERR once no reader is left.
    test eax, LINUX_FD_EXT4_READ
    jnz .sys_poll_ext4
    test eax, LINUX_FD_EVENTFD
    jnz .sys_poll_eventfd
    test eax, LINUX_FD_PIPE_READ | LINUX_FD_PIPE_WRITE
    jnz .sys_poll_pipe
    test eax, LINUX_FD_EXT4_DIR
    jnz .sys_poll_ext4
    jmp .sys_poll_store
.sys_poll_ext4:
    ; Cached ext4 files/directories are immediately readable/writable to poll.
    movzx ecx, word [r13 + 4]
    and ecx, LINUX_POLLIN | LINUX_POLLOUT
    jmp .sys_poll_store
.sys_poll_eventfd:
    ; M288: an eventfd is readable with a non-zero counter and writable
    ; while at least 1 can still be added.
    and eax, LINUX_FD_PIPE_INDEX_MASK
    shl eax, 4                          ; LINUX_EVENTFD_SIZE
    lea r12, [rel kernel_user_eventfds]
    add r12, rax
    movzx ecx, word [r13 + 4]
    and ecx, LINUX_POLLIN | LINUX_POLLOUT
    mov rax, [r12 + LINUX_EVENTFD_COUNTER_OFFSET]
    test rax, rax
    jnz .sys_poll_eventfd_out
    and ecx, ~LINUX_POLLIN
.sys_poll_eventfd_out:
    cmp rax, -2
    jb .sys_poll_store
    and ecx, ~LINUX_POLLOUT
    jmp .sys_poll_store
.sys_poll_pipe:
    mov edx, eax
    and eax, LINUX_FD_PIPE_INDEX_MASK
    imul eax, eax, LINUX_PIPE_SIZE
    lea r12, [rel kernel_user_pipes]
    add r12, rax
    movzx ecx, word [r13 + 4]
    test edx, LINUX_FD_PIPE_READ
    jz .sys_poll_pipe_write
    and ecx, LINUX_POLLIN
    cmp dword [r12 + LINUX_PIPE_COUNT_OFFSET], 0
    jne .sys_poll_pipe_read_hup
    xor ecx, ecx
.sys_poll_pipe_read_hup:
    cmp byte [r12 + LINUX_PIPE_WRITERS_OFFSET], 0
    jne .sys_poll_store
    or ecx, LINUX_POLLHUP
    jmp .sys_poll_store
.sys_poll_pipe_write:
    and ecx, LINUX_POLLOUT
    cmp dword [r12 + LINUX_PIPE_COUNT_OFFSET], LINUX_PIPE_CAPACITY
    jb .sys_poll_pipe_write_err
    xor ecx, ecx
.sys_poll_pipe_write_err:
    cmp byte [r12 + LINUX_PIPE_READERS_OFFSET], 0
    jne .sys_poll_store
    or ecx, LINUX_POLLERR
    jmp .sys_poll_store
.sys_poll_std:
    movzx ecx, word [r13 + 4]
    and ecx, LINUX_POLLOUT
.sys_poll_store:
    mov [r13 + 6], cx
    test ecx, ecx
    jz .sys_poll_advance
    inc r15
.sys_poll_advance:
    add r13, 8
    dec r14
    jnz .sys_poll_next
    mov [rbx + IRQ_FRAME_RAX_OFFSET], r15
    xor eax, eax
    jmp .user_exit_return

.sys_sigaltstack:
    ; M249: sigaltstack(ss, old_ss) records the alternate signal stack
    ; (signals are not delivered yet, M230). Disabled until first set.
    mov r13, [rbx + IRQ_FRAME_RDI_OFFSET]
    test r13, r13
    jz .sys_sigaltstack_old
    mov rdi, r13
    mov esi, LINUX_STACK_T_SIZE
    call kernel_user_range_readable
    test eax, eax
    jz .sys_sigaltstack_efault
    mov eax, [r13 + 8]
    cmp eax, LINUX_SS_DISABLE
    je .sys_sigaltstack_old
    test eax, eax
    jz .sys_sigaltstack_size
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], -LINUX_EINVAL
    xor eax, eax
    jmp .user_exit_return
.sys_sigaltstack_size:
    cmp qword [r13 + 16], LINUX_MINSIGSTKSZ
    jae .sys_sigaltstack_old
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], -LINUX_ENOMEM
    xor eax, eax
    jmp .user_exit_return
.sys_sigaltstack_old:
    ; Snapshot the new stack_t first: ss and old_ss may be the same buffer.
    test r13, r13
    jz .sys_sigaltstack_snapshot_done
    mov rax, [r13]
    mov [rel kernel_user_altstack_new_sp], rax
    mov eax, [r13 + 8]
    mov [rel kernel_user_altstack_new_flags], eax
    mov rax, [r13 + 16]
    mov [rel kernel_user_altstack_new_size], rax
.sys_sigaltstack_snapshot_done:
    mov r14, [rbx + IRQ_FRAME_RSI_OFFSET]
    test r14, r14
    jz .sys_sigaltstack_apply
    mov rdi, r14
    mov esi, LINUX_STACK_T_SIZE
    call kernel_user_range_writable
    test eax, eax
    jz .sys_sigaltstack_efault
    xor eax, eax
    mov [r14], rax
    mov [r14 + 16], rax
    mov qword [r14 + 8], LINUX_SS_DISABLE
    cmp byte [rel kernel_user_altstack_set], 0
    je .sys_sigaltstack_apply
    mov rax, [rel kernel_user_altstack_sp]
    mov [r14], rax
    mov qword [r14 + 8], 0
    mov rax, [rel kernel_user_altstack_size]
    mov [r14 + 16], rax
.sys_sigaltstack_apply:
    test r13, r13
    jz .sys_ret_zero
    mov byte [rel kernel_user_altstack_set], 0
    cmp dword [rel kernel_user_altstack_new_flags], LINUX_SS_DISABLE
    je .sys_ret_zero
    mov rax, [rel kernel_user_altstack_new_sp]
    mov [rel kernel_user_altstack_sp], rax
    mov rax, [rel kernel_user_altstack_new_size]
    mov [rel kernel_user_altstack_size], rax
    mov byte [rel kernel_user_altstack_set], 1
    jmp .sys_ret_zero
.sys_sigaltstack_efault:
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], -LINUX_EFAULT
    xor eax, eax
    jmp .user_exit_return

.sys_futex:
    ; M248: futex for the single user thread. WAKE has no waiters (0).
    ; WAIT returns -EAGAIN if *uaddr != val; otherwise nothing else could
    ; ever wake the caller, so it returns -ETIMEDOUT instead of hanging.
    mov rax, [rbx + IRQ_FRAME_RSI_OFFSET]
    and eax, LINUX_FUTEX_CMD_MASK
    cmp eax, LINUX_FUTEX_WAKE
    je .sys_futex_wake
    cmp eax, LINUX_FUTEX_WAIT
    je .sys_futex_wait
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], -LINUX_ENOSYS
    xor eax, eax
    jmp .user_exit_return
.sys_futex_wake:
    ; M306: WAKE needs a 4-aligned address (else -EINVAL); a shared
    ; (non-private) futex must also be readable (else -EFAULT).
    mov rdi, [rbx + IRQ_FRAME_RDI_OFFSET]
    test dil, 3
    jnz .sys_dup_einval
    test qword [rbx + IRQ_FRAME_RSI_OFFSET], LINUX_FUTEX_PRIVATE_FLAG
    jnz .sys_ret_zero
    mov esi, 4
    call kernel_user_range_readable
    test eax, eax
    jz .sys_misc_efault
    jmp .sys_ret_zero
.sys_futex_wait:
    mov r13, [rbx + IRQ_FRAME_RDI_OFFSET]
    test r13, 3
    jz .sys_futex_aligned
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], -LINUX_EINVAL
    xor eax, eax
    jmp .user_exit_return
.sys_futex_aligned:
    mov rdi, r13
    mov esi, 4
    call kernel_user_range_readable
    test eax, eax
    jnz .sys_futex_compare
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], -LINUX_EFAULT
    xor eax, eax
    jmp .user_exit_return
.sys_futex_compare:
    mov eax, [r13]
    cmp eax, [rbx + IRQ_FRAME_RDX_OFFSET]
    je .sys_futex_timeout
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], -LINUX_EAGAIN
    xor eax, eax
    jmp .user_exit_return
.sys_futex_timeout:
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], -LINUX_ETIMEDOUT
    xor eax, eax
    jmp .user_exit_return

.sys_getdents64:
    ; Enumerate clean or unbacked original directories from disk, and
    ; materialized dirty-namespace directories from RAM, into Linux dirent64
    ; records. fd and count are Linux unsigned-int syscall arguments.
    mov edi, [rbx + IRQ_FRAME_RDI_OFFSET]
    call kernel_user_fd_state
    test eax, eax
    jz .sys_ret_ebadf
    and eax, LINUX_FD_TYPE_MASK
    ; The ext4 directory marker overlaps low slot-index bits on files,
    ; pipes and eventfds. Classify those descriptor types before the marker.
    test eax, LINUX_FD_EXT4_READ
    jnz .sys_ret_enotdir
    test eax, LINUX_FD_EVENTFD
    jnz .sys_ret_enotdir
    test eax, LINUX_FD_PIPE_READ | LINUX_FD_PIPE_WRITE
    jnz .sys_ret_enotdir
    test eax, LINUX_FD_EXT4_DIR
    jz .sys_ret_enotdir
    and eax, LINUX_FD_EXT4_DIR_INDEX_MASK
    imul eax, eax, LINUX_EXT4_FD_SIZE
    lea r13, [rel kernel_user_ext4_files]
    add r13, rax
    cmp dword [r13 + LINUX_EXT4_FD_IN_USE], 1
    jne .sys_ret_ebadf
    mov r12, [r13 + LINUX_EXT4_FD_DIR_POS]
    mov r14, [rbx + IRQ_FRAME_RSI_OFFSET]
    mov r15d, [rbx + IRQ_FRAME_RDX_OFFSET]  ; unsigned-int count
    mov rdi, r12
    mov rsi, [r13 + LINUX_EXT4_FD_DIR_NODE]
    cmp dword [rsi + EXT4_NODE.nlink], 0
    je .sys_ret_zero
    call ext4_user_validate_directory
    xor r10d, r10d                            ; output byte count
    test eax, eax
    jnz .sys_getdents64_eio
    mov r11, [r13 + LINUX_EXT4_FD_DIR_NODE]
    mov r11d, [r11 + EXT4_NODE.size]

.sys_getdents64_emit:
    cmp r12, r11
    jae .sys_getdents64_done
    mov rdi, [r13 + LINUX_EXT4_FD_DIR_NODE]
    mov rsi, r12
    call ext4_user_directory_record
    test rax, rax
    jz .sys_getdents64_eio
    mov r8, rax
    mov eax, [r8]                            ; inode number
    movzx ecx, word [r8 + 4]                 ; source ext4 rec_len
    test eax, eax
    jz .sys_getdents64_skip_deleted
    cmp byte [rel ext4_dirent_has_filetype], 0
    je .sys_getdents64_emit_legacy_len
    movzx edx, byte [r8 + 6]
    jmp .sys_getdents64_emit_len_ready
.sys_getdents64_emit_legacy_len:
    movzx edx, word [r8 + 6]
.sys_getdents64_emit_len_ready:
    ; Convert ext4's file_type to Linux DT_* (legacy dirents use DT_UNKNOWN).
    xor ebp, ebp
    cmp byte [rel ext4_dirent_has_filetype], 0
    je .sys_getdents64_type_ready
    movzx eax, byte [r8 + 7]
    cmp eax, 1
    jne .sys_getdents64_type_dir
    mov ebp, LINUX_DT_REG
    jmp .sys_getdents64_type_ready
.sys_getdents64_type_dir:
    cmp eax, 2
    jne .sys_getdents64_type_chr
    mov ebp, LINUX_DT_DIR
    jmp .sys_getdents64_type_ready
.sys_getdents64_type_chr:
    cmp eax, 3
    jne .sys_getdents64_type_blk
    mov ebp, LINUX_DT_CHR
    jmp .sys_getdents64_type_ready
.sys_getdents64_type_blk:
    cmp eax, 4
    jne .sys_getdents64_type_fifo
    mov ebp, LINUX_DT_BLK
    jmp .sys_getdents64_type_ready
.sys_getdents64_type_fifo:
    cmp eax, 5
    jne .sys_getdents64_type_sock
    mov ebp, LINUX_DT_FIFO
    jmp .sys_getdents64_type_ready
.sys_getdents64_type_sock:
    cmp eax, 6
    jne .sys_getdents64_type_lnk
    mov ebp, LINUX_DT_SOCK
    jmp .sys_getdents64_type_ready
.sys_getdents64_type_lnk:
    cmp eax, 7
    jne .sys_getdents64_type_ready
    mov ebp, LINUX_DT_LNK
.sys_getdents64_type_ready:
    ; sizeof(linux_dirent64) = align8(20 + name_len), including NUL.
    lea eax, [rdx + 27]
    and eax, -8
    cmp r15, rax
    jb .sys_getdents64_no_room
    mov rdi, r14
    mov esi, eax
    call kernel_user_range_writable
    test eax, eax
    jz .sys_getdents64_fault
    mov rdi, [r13 + LINUX_EXT4_FD_DIR_NODE]
    mov rsi, r12
    call ext4_user_directory_record
    test rax, rax
    jz .sys_getdents64_eio
    mov r8, rax
    ; d_off is the next visible dirent position, after any deleted records.
    mov r9, r12
    movzx eax, word [r8 + 4]
    add r9, rax
.sys_getdents64_cookie_scan:
    cmp r9, r11
    jae .sys_getdents64_cookie_ready
    mov rdi, [r13 + LINUX_EXT4_FD_DIR_NODE]
    mov rsi, r9
    call ext4_user_directory_record
    test rax, rax
    jz .sys_getdents64_eio
    mov r8, rax
    cmp dword [r8], 0
    jne .sys_getdents64_cookie_ready
    movzx eax, word [r8 + 4]
    add r9, rax
    jmp .sys_getdents64_cookie_scan
.sys_getdents64_cookie_ready:
    mov rdi, [r13 + LINUX_EXT4_FD_DIR_NODE]
    mov rsi, r12
    call ext4_user_directory_record
    test rax, rax
    jz .sys_getdents64_eio
    mov r8, rax
    ; Only publish after the next-visible cookie and current record are ready.
    mov eax, [r8]
    mov [r14], rax
    mov [r14 + 8], r9
    movzx edx, byte [r8 + 6]
    cmp byte [rel ext4_dirent_has_filetype], 0
    jne .sys_getdents64_store_header
    movzx edx, word [r8 + 6]
.sys_getdents64_store_header:
    lea eax, [rdx + 27]
    and eax, -8
    mov [r14 + 16], ax                      ; d_reclen
    mov byte [r14 + 18], bpl               ; d_type
    lea rsi, [r8 + 8]
    lea rdi, [r14 + 19]
    mov ecx, edx
    cld
    rep movsb
    mov byte [rdi], 0
    inc rdi
    mov eax, edx
    add eax, 27
    and eax, -8
    sub eax, edx
    sub eax, 20
    mov ecx, eax
    xor eax, eax
    rep stosb                               ; zero alignment padding
    ; Keep the shared cursor equal to the next-visible-entry d_off cookie,
    ; including when deleted ext4 records were skipped by cookie_scan.
    mov r12, r9
    mov eax, edx
    add eax, 27
    and eax, -8
    mov ecx, eax
    add r14, rcx
    sub r15, rcx
    add r10, rcx
    jmp .sys_getdents64_emit

.sys_getdents64_skip_deleted:
    movzx eax, word [r8 + 4]
    add r12, rax
    jmp .sys_getdents64_emit
.sys_getdents64_no_room:
    test r10, r10
    jnz .sys_getdents64_done
    ; ext4 advances ctx->pos across deleted inode-zero records before trying
    ; to emit the first live entry. Preserve that position on a first-record
    ; EINVAL so a retry resumes at the pending visible entry.
    mov [r13 + LINUX_EXT4_FD_DIR_POS], r12
    jmp .sys_getdents64_einval
.sys_getdents64_fault:
    test r10, r10
    jnz .sys_getdents64_done
    ; A first-record EFAULT has the same iterator-position semantics: skipped
    ; deleted records remain consumed, but the live record stays pending.
    mov [r13 + LINUX_EXT4_FD_DIR_POS], r12
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], -LINUX_EFAULT
    xor eax, eax
    jmp .user_exit_return
.sys_getdents64_eio:
    test r10, r10
    jnz .sys_getdents64_done
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], -LINUX_EIO
    xor eax, eax
    jmp .user_exit_return
.sys_getdents64_einval:
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], -LINUX_EINVAL
    xor eax, eax
    jmp .user_exit_return
.sys_getdents64_done:
    mov [r13 + LINUX_EXT4_FD_DIR_POS], r12
    mov [rbx + IRQ_FRAME_RAX_OFFSET], r10
    test r10, r10
    jz .sys_getdents64_return
    mov rdi, [r13 + LINUX_EXT4_FD_DIR_NODE]
    call ext4_snapshot_touch_atime
.sys_getdents64_return:
    xor eax, eax
    jmp .user_exit_return

.sys_read:
    ; Linux declares fd as unsigned int; discard the unused upper register bits.
    ; M247: there is no input device yet, so reading fds 0-2 reports end of
    ; input (0) after checking the buffer start lies in a writable segment.
    mov edi, [rbx + IRQ_FRAME_RDI_OFFSET]
    call kernel_user_fd_state
    test eax, eax
    jz .sys_ret_ebadf
    and eax, LINUX_FD_TYPE_MASK
    cmp eax, LINUX_FD_CONSOLE
    jne .sys_read_pipe
    cmp qword [rbx + IRQ_FRAME_RDX_OFFSET], 0
    je .sys_ret_zero
    mov rdi, [rbx + IRQ_FRAME_RSI_OFFSET]
    mov esi, 1
    call kernel_user_range_writable
    test eax, eax
    jnz .sys_ret_zero
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], -LINUX_EFAULT
    xor eax, eax
    jmp .user_exit_return

.sys_read_pipe:
    test eax, LINUX_FD_EXT4_READ
    jnz .sys_read_ext4
    ; Pipe/eventfd slot indices use the same low bits as the directory marker.
    test eax, LINUX_FD_EVENTFD
    jnz .sys_read_eventfd
    test eax, LINUX_FD_PIPE_READ
    jnz .sys_read_pipe_read
    test eax, LINUX_FD_PIPE_WRITE
    jnz .sys_ret_ebadf
    test eax, LINUX_FD_EXT4_DIR
    jnz .sys_read_isdir
    jmp .sys_ret_ebadf
.sys_read_pipe_read:
    ; M286: read from a pipe read end (a write end is -EBADF). An empty pipe
    ; with no writer left is end of file; with a writer it would block
    ; forever (the process has one thread), so it reports -EAGAIN.
    and eax, LINUX_FD_PIPE_INDEX_MASK
    imul eax, eax, LINUX_PIPE_SIZE
    lea r13, [rel kernel_user_pipes]
    add r13, rax
    mov r14, [rbx + IRQ_FRAME_RDX_OFFSET]
    test r14, r14
    jz .sys_ret_zero
    mov eax, [r13 + LINUX_PIPE_COUNT_OFFSET]
    test eax, eax
    jnz .sys_read_pipe_data
    cmp byte [r13 + LINUX_PIPE_WRITERS_OFFSET], 0
    je .sys_ret_zero
.sys_pipe_eagain:
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], -LINUX_EAGAIN
    xor eax, eax
    jmp .user_exit_return
.sys_read_isdir:
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], -LINUX_EISDIR
    xor eax, eax
    jmp .user_exit_return

.sys_read_ext4:
    ; M479: read through the stable row, using the shared file offset.
    ; Clean files use inode-backed I/O; dirty snapshots retain RAM data.
    mov r14, [rbx + IRQ_FRAME_RDX_OFFSET]
    and eax, LINUX_FD_PIPE_INDEX_MASK
    imul eax, eax, LINUX_EXT4_FD_SIZE
    lea r13, [rel kernel_user_ext4_files]
    add r13, rax
    cmp dword [r13 + LINUX_EXT4_FD_IN_USE], 1
    jne .sys_ret_ebadf
    mov eax, [r13 + LINUX_EXT4_FD_FLAGS]
    and eax, 3
    cmp eax, 1
    je .sys_ret_ebadf
    test r14, r14
    jz .sys_ret_zero
    mov rax, [r13 + LINUX_EXT4_FD_OFFSET]
    mov rdx, [r13 + LINUX_EXT4_FD_NODE]
    mov edx, [rdx + EXT4_NODE.size]
    cmp rax, rdx
    jae .sys_ret_zero
    sub rdx, rax
    cmp r14, rdx
    cmova r14, rdx
    mov rdi, [rbx + IRQ_FRAME_RSI_OFFSET]
    mov rsi, r14
    call kernel_user_range_writable
    test eax, eax
    jz .sys_misc_efault
    mov rdi, [r13 + LINUX_EXT4_FD_NODE]
    mov rsi, [r13 + LINUX_EXT4_FD_OFFSET]
    mov rdx, r14
    mov rcx, [rbx + IRQ_FRAME_RSI_OFFSET]
    call ext4_user_read_range
    test rax, rax
    js .sys_open_error
    jz .sys_ret_zero
    mov r14, rax
    add [r13 + LINUX_EXT4_FD_OFFSET], r14
    mov rdi, [r13 + LINUX_EXT4_FD_NODE]
    call ext4_snapshot_touch_atime
    mov [rbx + IRQ_FRAME_RAX_OFFSET], r14
    xor eax, eax
    jmp .user_exit_return

.sys_read_pipe_data:
    cmp r14, rax
    cmova r14, rax
    mov rdi, [rbx + IRQ_FRAME_RSI_OFFSET]
    mov rsi, r14
    call kernel_user_range_writable
    test eax, eax
    jz .sys_misc_efault
    mov rdi, [rbx + IRQ_FRAME_RSI_OFFSET]
    mov edx, [r13 + LINUX_PIPE_HEAD_OFFSET]
    xor ecx, ecx
.sys_read_pipe_copy:
    movzx eax, byte [r13 + rdx]
    mov [rdi + rcx], al
    inc edx
    and edx, LINUX_PIPE_CAPACITY - 1
    inc rcx
    cmp rcx, r14
    jb .sys_read_pipe_copy
    mov [r13 + LINUX_PIPE_HEAD_OFFSET], edx
    sub [r13 + LINUX_PIPE_COUNT_OFFSET], r14d
    mov [rbx + IRQ_FRAME_RAX_OFFSET], r14
    xor eax, eax
    jmp .user_exit_return

.sys_write_pipe:
    test eax, LINUX_FD_EXT4_READ
    jnz .sys_write_ext4
    ; M286: write to a pipe write end (a read end is -EBADF). With no
    ; reader left this raises SIGPIPE: the default action ends the process
    ; (status 128+13); an ignored or handled SIGPIPE gives -EPIPE. A full
    ; pipe would block forever, so it reports -EAGAIN; a write larger than
    ; the free space is short.
    test eax, LINUX_FD_EVENTFD
    jnz .sys_write_eventfd
    test eax, LINUX_FD_PIPE_WRITE
    jz .sys_ret_ebadf
    and eax, LINUX_FD_PIPE_INDEX_MASK
    imul eax, eax, LINUX_PIPE_SIZE
    lea r13, [rel kernel_user_pipes]
    add r13, rax
    ; M305: a zero-byte write succeeds even with no reader.
    cmp qword [rbx + IRQ_FRAME_RDX_OFFSET], 0
    je .sys_ret_zero
    cmp byte [r13 + LINUX_PIPE_READERS_OFFSET], 0
    jne .sys_write_pipe_reader
.sys_write_pipe_noreader:
    lea rcx, [rel kernel_user_sigactions]
    cmp qword [rcx + (LINUX_SIGPIPE - 1) * 32], 0
    jne .sys_write_pipe_epipe
    mov qword [rbx + IRQ_FRAME_RDI_OFFSET], LINUX_SIGNAL_EXIT_BASE + LINUX_SIGPIPE
    jmp .sys_exit
.sys_write_pipe_epipe:
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], -LINUX_EPIPE
    xor eax, eax
    jmp .user_exit_return
.sys_write_pipe_reader:
    mov r14, [rbx + IRQ_FRAME_RDX_OFFSET]
    test r14, r14
    jz .sys_ret_zero
    mov eax, LINUX_PIPE_CAPACITY
    sub eax, [r13 + LINUX_PIPE_COUNT_OFFSET]
    jz .sys_pipe_eagain
    ; M305: writes up to PIPE_BUF (the capacity) are all or -EAGAIN.
    cmp r14, LINUX_PIPE_CAPACITY
    ja .sys_write_pipe_clamp
    cmp r14, rax
    ja .sys_pipe_eagain
.sys_write_pipe_clamp:
    cmp r14, rax
    cmova r14, rax
    mov rdi, [rbx + IRQ_FRAME_RSI_OFFSET]
    mov rsi, r14
    call kernel_user_range_readable
    test eax, eax
    jz .sys_misc_efault
    mov rsi, [rbx + IRQ_FRAME_RSI_OFFSET]
    mov edx, [r13 + LINUX_PIPE_HEAD_OFFSET]
    add edx, [r13 + LINUX_PIPE_COUNT_OFFSET]
    and edx, LINUX_PIPE_CAPACITY - 1
    xor ecx, ecx
.sys_write_pipe_copy:
    movzx eax, byte [rsi + rcx]
    mov [r13 + rdx], al
    inc edx
    and edx, LINUX_PIPE_CAPACITY - 1
    inc rcx
    cmp rcx, r14
    jb .sys_write_pipe_copy
    add [r13 + LINUX_PIPE_COUNT_OFFSET], r14d
    mov [rbx + IRQ_FRAME_RAX_OFFSET], r14
    xor eax, eax
    jmp .user_exit_return

.sys_pkey_mprotect:
    ; M313: no protection keys; only pkey -1 (plain mprotect) is accepted.
    cmp qword [rbx + IRQ_FRAME_R10_OFFSET], -1
    jne .sys_dup_einval
    jmp .sys_memory_hint

.sys_pkey_alloc:
    ; M313: flags and access rights must be valid; no keys are available.
    cmp qword [rbx + IRQ_FRAME_RDI_OFFSET], 0
    jne .sys_dup_einval
    cmp qword [rbx + IRQ_FRAME_RSI_OFFSET], 3
    ja .sys_dup_einval
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], -LINUX_ENOSPC
    xor eax, eax
    jmp .user_exit_return

.sys_memory_hint:
    ; M247: mprotect and madvise accept page-aligned requests without
    ; changing anything (protections are not enforced yet, see M239).
    test qword [rbx + IRQ_FRAME_RDI_OFFSET], ELF64_PAGE_SIZE - 1
    jz .sys_ret_zero
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], -LINUX_EINVAL
    xor eax, eax
    jmp .user_exit_return

.sys_kill:
    ; M259: kill/tkill/tgkill can only name the single process (pid/tid 1;
    ; kill also takes 0; -1 excludes the caller so finds nobody). Signal 0
    ; probes existence. M260: SIG_IGN and default-ignore/stop signals are
    ; discarded, default-terminate signals end the process with exit status
    ; 128+sig, and installed handlers return -ENOSYS until delivery exists.
    mov rax, [rbx + IRQ_FRAME_RDI_OFFSET]
    mov r13, [rbx + IRQ_FRAME_RSI_OFFSET]
    test rax, rax
    jz .sys_kill_signal
    jmp .sys_kill_pid_one
.sys_tkill:
    mov rax, [rbx + IRQ_FRAME_RDI_OFFSET]
    mov r13, [rbx + IRQ_FRAME_RSI_OFFSET]
    jmp .sys_kill_pid_one
.sys_tgkill:
    mov r13, [rbx + IRQ_FRAME_RDX_OFFSET]
    cmp r13, LINUX_NSIG
    ja .sys_signal_einval
    cmp qword [rbx + IRQ_FRAME_RSI_OFFSET], LINUX_INIT_PID
    jne .sys_kill_esrch
    mov rax, [rbx + IRQ_FRAME_RDI_OFFSET]
.sys_kill_pid_one:
    cmp r13, LINUX_NSIG
    ja .sys_signal_einval
    cmp rax, LINUX_INIT_PID
    jne .sys_kill_esrch
.sys_kill_signal:
    cmp r13, LINUX_NSIG
    ja .sys_signal_einval
    test r13, r13
    jz .sys_ret_zero
    lea rax, [r13 - 1]
    shl rax, 5
    lea rcx, [rel kernel_user_sigactions]
    mov rax, [rcx + rax]             ; sa_handler
    cmp rax, LINUX_SIG_IGN
    je .sys_ret_zero
    test rax, rax
    jz .sys_kill_default
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], -LINUX_ENOSYS
    xor eax, eax
    jmp .user_exit_return
.sys_kill_default:
    lea ecx, [r13d - 1]
    mov eax, 1
    shl rax, cl
    test rax, LINUX_DEFAULT_NO_TERMINATE_MASK
    jnz .sys_ret_zero
    lea rax, [r13 + LINUX_SIGNAL_EXIT_BASE]
    mov [rbx + IRQ_FRAME_RDI_OFFSET], rax
    jmp .sys_exit
.sys_kill_esrch:
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], -LINUX_ESRCH
    xor eax, eax
    jmp .user_exit_return

.sys_readv:
    ; M258: readv on fds 0-2 reports end of input, like read (M247).
    ; M287: readv on a pipe read end scatters its bytes over the iovecs.
    mov rdi, [rbx + IRQ_FRAME_RDI_OFFSET]
    call kernel_user_fd_state
    test eax, eax
    jz .sys_ret_ebadf
    and eax, LINUX_FD_TYPE_MASK
    cmp eax, LINUX_FD_CONSOLE
    je .sys_readv_console
    test eax, LINUX_FD_EXT4_READ
    jnz .sys_ret_ebadf                   ; regular-file readv is not implemented
    test eax, LINUX_FD_EVENTFD          ; M288: no vectored eventfd I/O
    jnz .sys_dup_einval
    test eax, LINUX_FD_PIPE_READ
    jnz .sys_readv_pipe
    test eax, LINUX_FD_PIPE_WRITE
    jnz .sys_ret_ebadf
    test eax, LINUX_FD_EXT4_DIR
    jnz .sys_read_isdir
    jmp .sys_ret_ebadf
.sys_readv_pipe:
    mov r14, [rbx + IRQ_FRAME_RDX_OFFSET]
    cmp r14, LINUX_IOV_MAX
    ja .sys_dup_einval
    test r14, r14
    jz .sys_ret_zero
    ; M307: the iovec array must be readable before anything else.
    mov r12d, eax
    mov rdi, [rbx + IRQ_FRAME_RSI_OFFSET]
    mov rsi, r14
    shl rsi, 4
    call kernel_user_range_readable
    test eax, eax
    jz .sys_misc_efault
    mov eax, r12d
    and eax, LINUX_FD_PIPE_INDEX_MASK
    imul eax, eax, LINUX_PIPE_SIZE
    lea r13, [rel kernel_user_pipes]
    add r13, rax
    cmp dword [r13 + LINUX_PIPE_COUNT_OFFSET], 0
    jne .sys_readv_pipe_table
    cmp byte [r13 + LINUX_PIPE_WRITERS_OFFSET], 0
    je .sys_ret_zero
    jmp .sys_pipe_eagain
.sys_readv_pipe_table:
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], 0   ; bytes copied so far
    mov r12, [rbx + IRQ_FRAME_RSI_OFFSET]
    xor r15d, r15d
.sys_readv_pipe_iov:
    cmp r15, r14
    jae .sys_readv_pipe_done
    cmp dword [r13 + LINUX_PIPE_COUNT_OFFSET], 0
    je .sys_readv_pipe_done
    mov rsi, [r12 + 8]
    mov eax, [r13 + LINUX_PIPE_COUNT_OFFSET]
    cmp rsi, rax
    cmova rsi, rax
    test rsi, rsi
    jz .sys_readv_pipe_next
    mov rdi, [r12]
    call kernel_user_range_writable
    test eax, eax
    jnz .sys_readv_pipe_copy
    cmp qword [rbx + IRQ_FRAME_RAX_OFFSET], 0
    je .sys_misc_efault
    jmp .sys_readv_pipe_done
.sys_readv_pipe_copy:
    mov rsi, [r12 + 8]                  ; recompute the chunk after the call
    mov eax, [r13 + LINUX_PIPE_COUNT_OFFSET]
    cmp rsi, rax
    cmova rsi, rax
    add [rbx + IRQ_FRAME_RAX_OFFSET], rsi
    sub [r13 + LINUX_PIPE_COUNT_OFFSET], esi
    mov rdi, [r12]
    mov edx, [r13 + LINUX_PIPE_HEAD_OFFSET]
.sys_readv_pipe_byte:
    movzx eax, byte [r13 + rdx]
    mov [rdi], al
    inc rdi
    inc edx
    and edx, LINUX_PIPE_CAPACITY - 1
    dec rsi
    jnz .sys_readv_pipe_byte
    mov [r13 + LINUX_PIPE_HEAD_OFFSET], edx
.sys_readv_pipe_next:
    add r12, LINUX_IOVEC_SIZE
    inc r15
    jmp .sys_readv_pipe_iov
.sys_readv_pipe_done:
    xor eax, eax
    jmp .user_exit_return
.sys_readv_console:
    mov rsi, [rbx + IRQ_FRAME_RDX_OFFSET]
    cmp rsi, LINUX_IOV_MAX
    ja .sys_dup_einval
    test rsi, rsi
    jz .sys_ret_zero
    ; M307: end of input only after the iovec array proves readable.
    mov rdi, [rbx + IRQ_FRAME_RSI_OFFSET]
    shl rsi, 4
    call kernel_user_range_readable
    test eax, eax
    jz .sys_misc_efault
    jmp .sys_ret_zero

.sys_getitimer:
    ; M383: getitimer(which, curr): REAL/VIRTUAL/PROF only. No interval
    ; timer is ever armed, so the 32-byte itimerval reads back as zero.
    cmp qword [rbx + IRQ_FRAME_RDI_OFFSET], 2
    ja .sys_dup_einval
    mov rdi, [rbx + IRQ_FRAME_RSI_OFFSET]
    mov esi, 32
    call kernel_user_range_writable
    test eax, eax
    jz .sys_misc_efault
    mov rdi, [rbx + IRQ_FRAME_RSI_OFFSET]
    xor eax, eax
    mov [rdi], rax
    mov [rdi + 8], rax
    mov [rdi + 16], rax
    mov [rdi + 24], rax
    jmp .sys_ret_zero
.sys_fchown:
    mov r15d, [rbx + IRQ_FRAME_RDI_OFFSET]
    mov r12d, [rbx + IRQ_FRAME_RSI_OFFSET]
    mov r13d, [rbx + IRQ_FRAME_RDX_OFFSET]
    jmp .sys_chown_fd
.sys_fchmod:
    ; Direct fd arguments are unsigned, not AT_FDCWD.
    mov r15d, [rbx + IRQ_FRAME_RDI_OFFSET]
    mov r12d, [rbx + IRQ_FRAME_RSI_OFFSET]
    jmp .sys_chmod_fd
.sys_utime:
    ; M461: legacy utimbuf contains two signed 64-bit seconds.
    mov r14, [rbx + IRQ_FRAME_RDI_OFFSET]
    test r14, r14
    jz .sys_misc_efault
    mov r15d, LINUX_AT_FDCWD
    xor r13d, r13d
    mov r12, [rbx + IRQ_FRAME_RSI_OFFSET]
    test r12, r12
    jz .sys_utimens_resolve
    mov rdi, r12
    mov esi, 16
    call kernel_user_range_readable
    test eax, eax
    jz .sys_misc_efault
    mov rax, [r12]
    mov rdx, [r12 + 8]
    lea r12, [rel kernel_user_timestamp_args]
    mov [r12], rax
    mov qword [r12 + 8], 0
    mov [r12 + 16], rdx
    mov qword [r12 + 24], 0
    jmp .sys_utimens_resolve
.sys_utimes:
    mov r14, [rbx + IRQ_FRAME_RDI_OFFSET]
    test r14, r14
    jz .sys_misc_efault
    mov r15d, LINUX_AT_FDCWD
    mov r12, [rbx + IRQ_FRAME_RSI_OFFSET]
    jmp .sys_timeval_common
.sys_futimesat:
    mov r15d, [rbx + IRQ_FRAME_RDI_OFFSET]
    mov r14, [rbx + IRQ_FRAME_RSI_OFFSET]
    mov r12, [rbx + IRQ_FRAME_RDX_OFFSET]
.sys_timeval_common:
    xor r13d, r13d
    test r12, r12
    jz .sys_utimens_resolve
    mov rdi, r12
    mov esi, 32
    call kernel_user_range_readable
    test eax, eax
    jz .sys_misc_efault
    mov rax, [r12 + 8]
    mov rdx, [r12 + 24]
    cmp rax, 999999
    ja .sys_dup_einval
    cmp rdx, 999999
    ja .sys_dup_einval
    imul rax, 1000
    imul rdx, 1000
    mov rcx, [r12]
    mov r8, [r12 + 16]
    lea r12, [rel kernel_user_timestamp_args]
    mov [r12], rcx
    mov [r12 + 8], rax
    mov [r12 + 16], r8
    mov [r12 + 24], rdx
    jmp .sys_utimens_resolve
.sys_utimensat:
    ; M460: update the shared atime/mtime pair and ctime in RAM.
    mov r15d, [rbx + IRQ_FRAME_RDI_OFFSET]
    mov r14, [rbx + IRQ_FRAME_RSI_OFFSET]
    mov r13d, [rbx + IRQ_FRAME_R10_OFFSET]
    test r13d, ~0x1100
    jnz .sys_dup_einval
    mov r12, [rbx + IRQ_FRAME_RDX_OFFSET]
    test r12, r12
    jz .sys_utimens_resolve
    mov rdi, r12
    mov esi, 32
    call kernel_user_range_readable
    test eax, eax
    jz .sys_misc_efault
    mov rax, [r12 + 8]
    cmp rax, 999999999
    jbe .sys_utimens_second
    cmp rax, 0x3ffffffe             ; UTIME_OMIT
    je .sys_utimens_second
    cmp rax, 0x3fffffff             ; UTIME_NOW
    jne .sys_dup_einval
.sys_utimens_second:
    mov rdx, [r12 + 24]
    cmp rdx, 999999999
    jbe .sys_utimens_valid
    cmp rdx, 0x3ffffffe
    je .sys_utimens_valid
    cmp rdx, 0x3fffffff
    jne .sys_dup_einval
.sys_utimens_valid:
    cmp rax, 0x3ffffffe
    jne .sys_utimens_resolve
    cmp rdx, 0x3ffffffe
    je .sys_ret_zero                 ; two OMITs need no inode lookup
.sys_utimens_resolve:
    test r14, r14
    jnz .sys_utimens_nonnull
    test r13d, r13d
    jnz .sys_dup_einval
    jmp .sys_utimens_fd
.sys_utimens_nonnull:
    test r13d, LINUX_AT_EMPTY_PATH
    jz .sys_utimens_path
    mov rdi, r14
    mov esi, 1
    call kernel_user_range_readable
    test eax, eax
    jz .sys_misc_efault
    cmp byte [r14], 0
    jne .sys_utimens_path
    cmp r15d, LINUX_AT_FDCWD
    je .sys_utimens_cwd
.sys_utimens_fd:
    mov edi, r15d
    call kernel_user_fd_state
    test eax, eax
    jz .sys_ret_ebadf
    and eax, LINUX_FD_TYPE_MASK
    test eax, LINUX_FD_EXT4_READ
    jnz .sys_utimens_file
    test eax, LINUX_FD_EVENTFD | LINUX_FD_PIPE_READ | LINUX_FD_PIPE_WRITE
    jnz .sys_utimens_other_fd
    test eax, LINUX_FD_EXT4_DIR
    jz .sys_utimens_other_fd
    and eax, LINUX_FD_EXT4_DIR_INDEX_MASK
    imul eax, eax, LINUX_EXT4_FD_SIZE
    lea rcx, [rel kernel_user_ext4_files]
    add rcx, rax
    cmp dword [rcx + LINUX_EXT4_FD_IN_USE], 1
    jne .sys_ret_ebadf
    mov r14, [rcx + LINUX_EXT4_FD_DIR_NODE]
    jmp .sys_utimens_node
.sys_utimens_file:
    and eax, LINUX_FD_PIPE_INDEX_MASK
    imul eax, eax, LINUX_EXT4_FD_SIZE
    lea rcx, [rel kernel_user_ext4_files]
    add rcx, rax
    cmp dword [rcx + LINUX_EXT4_FD_IN_USE], 1
    jne .sys_ret_ebadf
    mov r14, [rcx + LINUX_EXT4_FD_NODE]
    jmp .sys_utimens_node
.sys_utimens_other_fd:
    ; Preserve the existing no-times console/pipe behavior.
    test r12, r12
    jz .sys_ret_zero
    jmp .sys_landlock
.sys_utimens_cwd:
    cmp dword [rel ext4_namespace + EXT4_NAMESPACE.count], 0
    je .sys_ret_enoent
    lea r14, [rel ext4_namespace + EXT4_NAMESPACE.nodes]
    mov rax, [rel kernel_user_cwd_node]
    test rax, rax
    cmovnz r14, rax
    jmp .sys_utimens_node
.sys_utimens_path:
    mov rdi, r14
    mov esi, r15d
    xor edx, edx
    test r13d, LINUX_AT_SYMLINK_NOFOLLOW
    setz dl
    call ext4_root_path_lookup
    test edx, edx
    jz .sys_utimens_path_ready
    cmp edx, 1
    je .sys_ret_eio
    jmp .sys_open_error
.sys_utimens_path_ready:
    mov r14, rax
.sys_utimens_node:
    test r14, r14
    jz .sys_ret_eio
    call kernel_user_caps_load
    mov edx, [rel kernel_user_fsids]
    cmp edx, [r14 + EXT4_NODE.uid]
    je .sys_utimens_authorized
    bt rax, LINUX_CAP_FOWNER
    jc .sys_utimens_authorized
    ; Only NULL or two NOW values allow a nonowner with write access.
    test r12, r12
    jz .sys_utimens_write
    cmp qword [r12 + 8], 0x3fffffff
    jne .sys_getrlimit_eperm
    cmp qword [r12 + 24], 0x3fffffff
    jne .sys_getrlimit_eperm
.sys_utimens_write:
    mov rdi, r14
    mov esi, 2
    xor edx, edx
    call ext4_node_permission
    test rax, rax
    jnz .sys_open_error
.sys_utimens_authorized:
    ; Sample realtime once, including for the change timestamp.
    mov r13, [rel kernel_boot_epoch_seconds]
    test r13, r13
    jz .sys_dup_einval
    mov r15, [rel kernel_tsc_hz]
    test r15, r15
    jz .sys_dup_einval
    rdtsc
    shl rdx, 32
    or rax, rdx
    sub rax, [rel kernel_tsc_base]
    mov ecx, LINUX_NSEC_PER_SEC
    mul rcx
    div r15
    xor edx, edx
    div rcx
    add rax, r13
    mov r8, rax
    mov r9, rdx
    mov r15, r14
    lea rcx, [rel ext4_namespace + EXT4_NAMESPACE.nodes]
    sub r15, rcx
    shr r15, 6
    imul r15d, EXT4_NODE_TIMES_SIZE
    lea rcx, [rel ext4_namespace + EXT4_NAMESPACE.times]
    add r15, rcx
    test r12, r12
    jz .sys_utimens_both_now
    mov rcx, [r12 + 8]
    cmp rcx, 0x3ffffffe
    je .sys_utimens_mtime
    mov rax, [r12]
    cmp rcx, 0x3fffffff
    jne .sys_utimens_atime_store
    mov rax, r8
    mov rcx, r9
.sys_utimens_atime_store:
    mov [r15], rax
    mov [r15 + 8], rcx
.sys_utimens_mtime:
    mov rcx, [r12 + 24]
    cmp rcx, 0x3ffffffe
    je .sys_utimens_ctime
    mov rax, [r12 + 16]
    cmp rcx, 0x3fffffff
    jne .sys_utimens_mtime_store
    mov rax, r8
    mov rcx, r9
.sys_utimens_mtime_store:
    mov [r15 + 16], rax
    mov [r15 + 24], rcx
    jmp .sys_utimens_ctime
.sys_utimens_both_now:
    mov [r15], r8
    mov [r15 + 8], r9
    mov [r15 + 16], r8
    mov [r15 + 24], r9
.sys_utimens_ctime:
    mov [r15 + 32], r8
    mov [r15 + 40], r9
    cmp byte [rel kernel_user_snapshot_dirty], 1
    je .sys_utimens_volatile
    cmp dword [r14 + EXT4_NODE.kind], 2
    je .sys_utimens_directory_mode
    cmp dword [r14 + EXT4_NODE.kind], 1
    je .sys_utimens_regular_link_mode
    cmp dword [r14 + EXT4_NODE.kind], 7
    jne .sys_utimens_volatile
.sys_utimens_regular_link_mode:
    test dword [r14 + EXT4_NODE.mode], 0o7000
    jnz .sys_utimens_volatile
    jmp .sys_utimens_mark_time
.sys_utimens_directory_mode:
    test dword [r14 + EXT4_NODE.mode], 0o4000
    jnz .sys_utimens_volatile
.sys_utimens_mark_time:
    lea rax, [rel ext4_namespace + EXT4_NAMESPACE.nodes]
    mov rdx, r14
    sub rdx, rax
    shr rdx, 6
    lea rax, [rel ext4_snapshot_dirty_rows]
    or byte [rax + rdx], 8
    mov byte [rel kernel_user_snapshot_dirty], 2
    jmp .sys_ret_zero
.sys_utimens_volatile:
    mov byte [rel kernel_user_snapshot_dirty], 1
    jmp .sys_ret_zero
.sys_mkdirat:
    mov r12d, [rbx + IRQ_FRAME_RDI_OFFSET]
    mov rdi, [rbx + IRQ_FRAME_RSI_OFFSET]
    mov r15d, [rbx + IRQ_FRAME_RDX_OFFSET]
    jmp .sys_mkdir_common
.sys_mkdir:
    mov r12d, LINUX_AT_FDCWD
    mov rdi, [rbx + IRQ_FRAME_RDI_OFFSET]
    mov r15d, [rbx + IRQ_FRAME_RSI_OFFSET]
.sys_mkdir_common:
    mov esi, r12d
    mov edx, 7                       ; resolve parent, trim trailing slash
    call ext4_root_path_lookup
    test edx, edx
    jz .sys_mkdir_parent
    cmp edx, 1
    je .sys_ret_eio
    jmp .sys_open_error
.sys_mkdir_parent:
    mov rdi, rax
    mov esi, r15d
    mov edx, 2                       ; directory
    call ext4_snapshot_create
    test rax, rax
    js .sys_open_error
    jmp .sys_ret_zero

.sys_unlinkat:
    test dword [rbx + IRQ_FRAME_RDX_OFFSET], ~0x200
    jnz .sys_dup_einval
    mov r12d, [rbx + IRQ_FRAME_RDI_OFFSET]
    mov r15, [rbx + IRQ_FRAME_RSI_OFFSET]
    test dword [rbx + IRQ_FRAME_RDX_OFFSET], 0x200
    jnz .sys_rmdir_common
    jmp .sys_unlink_common
.sys_rmdir:
    mov r12d, LINUX_AT_FDCWD
    mov r15, [rbx + IRQ_FRAME_RDI_OFFSET]
.sys_rmdir_common:
    ; Resolve parent first, trimming trailing slashes but never following
    ; the final name (even if it is a symlink with a trailing slash).
    mov rdi, r15
    mov esi, r12d
    mov edx, 7
    call ext4_root_path_lookup
    test edx, edx
    jz .sys_rmdir_parent
    cmp edx, 1
    je .sys_ret_eio
    cmp rax, -LINUX_EEXIST
    jne .sys_open_error
    mov rax, -LINUX_EBUSY
    jmp .sys_open_error
.sys_rmdir_parent:
    mov rdi, rax
    call ext4_snapshot_rmdir
    jmp .sys_open_error
.sys_unlink:
    mov r12d, LINUX_AT_FDCWD
    mov r15, [rbx + IRQ_FRAME_RDI_OFFSET]
.sys_unlink_common:
    ; Resolve without following the final symlink; reject directory removal.
    mov rdi, r15
    mov esi, r12d
    xor edx, edx
    call ext4_root_path_lookup
    test edx, edx
    jz .sys_unlink_node
    cmp edx, 1
    je .sys_ret_eio
    jmp .sys_open_error
.sys_unlink_node:
    mov r13, rax
    cmp dword [r13 + EXT4_NODE.kind], 2
    je .sys_read_isdir
    ; Resolve the actual parent and basename, not the inode's canonical
    ; entry: multiple hard links can name the same pinned regular-file row.
    mov rdi, r15
    mov esi, r12d
    mov edx, 3
    call ext4_root_path_lookup
    test edx, edx
    jz .sys_unlink_parent
    cmp edx, 1
    je .sys_ret_eio
    jmp .sys_open_error
.sys_unlink_parent:
    mov rdi, rax
    mov rsi, r13
    xor edx, edx
    call ext4_snapshot_unlink
    jmp .sys_open_error
.sys_rename:
    mov rdi, [rbx + IRQ_FRAME_RDI_OFFSET]
    mov esi, LINUX_AT_FDCWD
    mov rdx, [rbx + IRQ_FRAME_RSI_OFFSET]
    mov ecx, LINUX_AT_FDCWD
    xor r8d, r8d
    jmp .sys_rename_common
.sys_renameat2:
    mov r8d, [rbx + IRQ_FRAME_R8_OFFSET]
    test r8d, ~7
    jnz .sys_dup_einval
    mov eax, r8d
    and eax, 3
    cmp eax, 3
    je .sys_dup_einval
    test r8d, ~1
    jnz .sys_rename_unsupported
    jmp .sys_renameat_args
.sys_renameat:
    xor r8d, r8d
.sys_renameat_args:
    mov esi, [rbx + IRQ_FRAME_RDI_OFFSET]
    mov rdi, [rbx + IRQ_FRAME_RSI_OFFSET]
    mov ecx, [rbx + IRQ_FRAME_RDX_OFFSET]
    mov rdx, [rbx + IRQ_FRAME_R10_OFFSET]
.sys_rename_common:
    call ext4_snapshot_rename
    jmp .sys_open_error
.sys_rename_unsupported:
    mov rax, -LINUX_EOPNOTSUPP
    jmp .sys_open_error
.sys_link:
    mov rdi, [rbx + IRQ_FRAME_RDI_OFFSET]
    mov esi, LINUX_AT_FDCWD
    mov rdx, [rbx + IRQ_FRAME_RSI_OFFSET]
    mov ecx, LINUX_AT_FDCWD
    xor r8d, r8d
    jmp .sys_link_common
.sys_linkat:
    mov r8d, [rbx + IRQ_FRAME_R8_OFFSET]
    test r8d, ~0x1400
    jnz .sys_dup_einval
    mov esi, [rbx + IRQ_FRAME_RDI_OFFSET]
    mov rdi, [rbx + IRQ_FRAME_RSI_OFFSET]
    mov ecx, [rbx + IRQ_FRAME_RDX_OFFSET]
    mov rdx, [rbx + IRQ_FRAME_R10_OFFSET]
.sys_link_common:
    call ext4_snapshot_link
    jmp .sys_open_error
.sys_chown:
    xor r10d, r10d
    jmp .sys_chown_legacy
.sys_lchown:
    mov r10d, LINUX_AT_SYMLINK_NOFOLLOW
.sys_chown_legacy:
    mov r14, [rbx + IRQ_FRAME_RDI_OFFSET]
    mov r15d, LINUX_AT_FDCWD
    mov r12d, [rbx + IRQ_FRAME_RSI_OFFSET]
    mov r13d, [rbx + IRQ_FRAME_RDX_OFFSET]
    jmp .sys_chown_path
.sys_fchownat:
    mov r10d, [rbx + IRQ_FRAME_R8_OFFSET]
    test r10d, ~0x1100
    jnz .sys_dup_einval
    mov r15d, [rbx + IRQ_FRAME_RDI_OFFSET]
    mov r14, [rbx + IRQ_FRAME_RSI_OFFSET]
    mov r12d, [rbx + IRQ_FRAME_RDX_OFFSET]
    mov r13d, [rbx + IRQ_FRAME_R10_OFFSET]
    test r10d, LINUX_AT_EMPTY_PATH
    jz .sys_chown_path
    mov rdi, r14
    mov esi, 1
    call kernel_user_range_readable
    test eax, eax
    jz .sys_misc_efault
    cmp byte [r14], 0
    jne .sys_chown_at_path
    cmp r15d, LINUX_AT_FDCWD
    je .sys_chown_cwd
.sys_chown_fd:
    mov edi, r15d
    call kernel_user_fd_state
    test eax, eax
    jz .sys_ret_ebadf
    and eax, LINUX_FD_TYPE_MASK
    test eax, LINUX_FD_EXT4_READ
    jnz .sys_chown_file
    test eax, LINUX_FD_EVENTFD | LINUX_FD_PIPE_READ | LINUX_FD_PIPE_WRITE
    jnz .sys_chown_non_ext4
    test eax, LINUX_FD_EXT4_DIR
    jz .sys_chown_non_ext4
    and eax, LINUX_FD_EXT4_DIR_INDEX_MASK
    imul eax, eax, LINUX_EXT4_FD_SIZE
    lea rcx, [rel kernel_user_ext4_files]
    add rcx, rax
    cmp dword [rcx + LINUX_EXT4_FD_IN_USE], 1
    jne .sys_ret_ebadf
    mov r14, [rcx + LINUX_EXT4_FD_DIR_NODE]
    jmp .sys_chown_node
.sys_chown_file:
    and eax, LINUX_FD_PIPE_INDEX_MASK
    imul eax, eax, LINUX_EXT4_FD_SIZE
    lea rcx, [rel kernel_user_ext4_files]
    add rcx, rax
    cmp dword [rcx + LINUX_EXT4_FD_IN_USE], 1
    jne .sys_ret_ebadf
    mov r14, [rcx + LINUX_EXT4_FD_NODE]
    jmp .sys_chown_node
.sys_chown_non_ext4:
    cmp r12d, -1
    jne .sys_getrlimit_eperm
    cmp r13d, -1
    jne .sys_getrlimit_eperm
    jmp .sys_ret_zero
.sys_chown_cwd:
    cmp dword [rel ext4_namespace + EXT4_NAMESPACE.count], 0
    je .sys_ret_enoent
    lea r14, [rel ext4_namespace + EXT4_NAMESPACE.nodes]
    mov rax, [rel kernel_user_cwd_node]
    test rax, rax
    cmovnz r14, rax
    jmp .sys_chown_node
.sys_chown_at_path:
    mov r10d, [rbx + IRQ_FRAME_R8_OFFSET]
.sys_chown_path:
    mov rdi, r14
    mov esi, r15d
    xor edx, edx
    test r10d, LINUX_AT_SYMLINK_NOFOLLOW
    setz dl
    call ext4_root_path_lookup
    test edx, edx
    jz .sys_chown_path_ready
    cmp edx, 1
    je .sys_ret_eio
    jmp .sys_open_error
.sys_chown_path_ready:
    mov r14, rax
.sys_chown_node:
    ; M418: -1 is an omitted uid/gid. Nonprivileged owners may retain
    ; uid and choose their existing group or a group they belong to.
    test r14, r14
    jz .sys_ret_eio
    cmp r12d, -1
    jne .sys_chown_authorize
    cmp r13d, -1
    je .sys_ret_zero
.sys_chown_authorize:
    call kernel_user_caps_load
    bt rax, LINUX_CAP_CHOWN
    jc .sys_chown_prepare
    mov edx, [r14 + EXT4_NODE.uid]
    cmp edx, [rel kernel_user_fsids]
    jne .sys_getrlimit_eperm
    cmp r12d, -1
    je .sys_chown_group
    cmp r12d, edx
    jne .sys_getrlimit_eperm
.sys_chown_group:
    cmp r13d, -1
    je .sys_chown_prepare
    cmp r13d, [r14 + EXT4_NODE.gid]
    je .sys_chown_prepare
    cmp r13d, [rel kernel_user_fsids + 4]
    je .sys_chown_prepare
    mov ecx, [rel kernel_user_group_count]
    cmp ecx, LINUX_GROUPS_CAPACITY
    ja .sys_ret_eio
    lea rsi, [rel kernel_user_groups]
.sys_chown_scan_groups:
    test ecx, ecx
    jz .sys_getrlimit_eperm
    cmp r13d, [rsi]
    je .sys_chown_prepare
    add rsi, 4
    dec ecx
    jmp .sys_chown_scan_groups
.sys_chown_prepare:
    cmp r12d, -1
    cmove r12d, [r14 + EXT4_NODE.uid]
    cmp r13d, -1
    cmove r13d, [r14 + EXT4_NODE.gid]
    mov eax, [r14 + EXT4_NODE.mode]
    cmp dword [r14 + EXT4_NODE.kind], 1
    jne .sys_chown_publish
    ; Explicit chown strips setuid and executable setgid on regular files.
    ; Non-executable setgid (mandatory-lock marker) and directory bits stay.
    and eax, ~0o4000
    test eax, 0o010
    jz .sys_chown_publish
    and eax, ~0o2000
.sys_chown_publish:
    cmp r12d, [r14 + EXT4_NODE.uid]
    jne .sys_chown_store
    cmp r13d, [r14 + EXT4_NODE.gid]
    jne .sys_chown_store
    cmp eax, [r14 + EXT4_NODE.mode]
    je .sys_ret_zero
.sys_chown_store:
    cmp byte [rel kernel_user_snapshot_dirty], 1
    je .sys_chown_volatile
    cmp dword [r14 + EXT4_NODE.kind], 1
    je .sys_chown_kind_ready
    cmp dword [r14 + EXT4_NODE.kind], 2
    je .sys_chown_kind_ready
    cmp dword [r14 + EXT4_NODE.kind], 7
    jne .sys_chown_volatile
.sys_chown_kind_ready:
    mov edx, [r14 + EXT4_NODE.mode]
    cmp dword [r14 + EXT4_NODE.kind], 1
    jne .sys_chown_other_kind
    test edx, 0o1000
    jnz .sys_chown_volatile
    test eax, 0o7000
    jnz .sys_chown_volatile
    jmp .sys_chown_mode_checked
.sys_chown_other_kind:
    or edx, eax
    mov ecx, 0o7000
    cmp dword [r14 + EXT4_NODE.kind], 2
    jne .sys_chown_mask_ready
    mov ecx, 0o4000
.sys_chown_mask_ready:
    test edx, ecx
    jnz .sys_chown_volatile
.sys_chown_mode_checked:
    mov ecx, 4
    cmp eax, [r14 + EXT4_NODE.mode]
    je .sys_chown_dirty_ready
    or ecx, 2
.sys_chown_dirty_ready:
    mov [r14 + EXT4_NODE.uid], r12d
    mov [r14 + EXT4_NODE.gid], r13d
    mov [r14 + EXT4_NODE.mode], eax
    lea rax, [rel ext4_namespace + EXT4_NAMESPACE.nodes]
    mov rdx, r14
    sub rdx, rax
    shr rdx, 6
    lea rax, [rel ext4_snapshot_dirty_rows]
    or byte [rax + rdx], cl
    mov byte [rel kernel_user_snapshot_dirty], 2
    jmp .sys_chown_touch
.sys_chown_volatile:
    mov [r14 + EXT4_NODE.uid], r12d
    mov [r14 + EXT4_NODE.gid], r13d
    mov [r14 + EXT4_NODE.mode], eax
    mov byte [rel kernel_user_snapshot_dirty], 1
.sys_chown_touch:
    mov rdi, r14
    call ext4_snapshot_touch_ctime
    jmp .sys_ret_zero
.sys_symlink:
    mov r12d, LINUX_AT_FDCWD
    mov r13, [rbx + IRQ_FRAME_RSI_OFFSET]
    jmp .sys_symlink_common
.sys_symlinkat:
    mov r12d, [rbx + IRQ_FRAME_RSI_OFFSET]
    mov r13, [rbx + IRQ_FRAME_RDX_OFFSET]
.sys_symlink_common:
    ; Copy the opaque target first, checking every byte. It need not exist.
    mov r14, [rbx + IRQ_FRAME_RDI_OFFSET]
    xor r15d, r15d
.sys_symlink_target_byte:
    cmp r15d, LINUX_PATH_MAX
    jae .sys_path_scan_toolong
    lea rdi, [r14 + r15]
    cmp rdi, r14
    jb .sys_misc_efault
    mov esi, 1
    call kernel_user_range_readable
    test eax, eax
    jz .sys_misc_efault
    mov al, [r14 + r15]
    test al, al
    jz .sys_symlink_target_ready
    lea rdx, [rel ext4_symlink_target]
    mov [rdx + r15], al
    inc r15d
    jmp .sys_symlink_target_byte
.sys_symlink_target_ready:
    test r15d, r15d
    jz .sys_ret_enoent
    mov [rel ext4_symlink_target_length], r15d
    mov rdi, r13
    mov esi, r12d
    mov edx, 7
    call ext4_root_path_lookup
    test edx, edx
    jnz .sys_symlink_path_error
    cmp byte [rel ext4_create_trailing], 0
    jne .sys_ret_enoent
    mov rdi, rax
    mov esi, 0o777
    mov edx, 7
    call ext4_snapshot_create
    test rax, rax
    js .sys_open_error
    jmp .sys_ret_zero
.sys_symlink_path_error:
    cmp edx, 1
    je .sys_ret_eio
    jmp .sys_open_error
.sys_readlink:
    mov rdi, [rbx + IRQ_FRAME_RDI_OFFSET]
    mov esi, LINUX_AT_FDCWD
    mov r12, [rbx + IRQ_FRAME_RSI_OFFSET]
    mov r13d, [rbx + IRQ_FRAME_RDX_OFFSET]
    jmp .sys_readlink_common
.sys_readlinkat:
    mov esi, [rbx + IRQ_FRAME_RDI_OFFSET]
    mov rdi, [rbx + IRQ_FRAME_RSI_OFFSET]
    mov r12, [rbx + IRQ_FRAME_RDX_OFFSET]
    mov r13d, [rbx + IRQ_FRAME_R10_OFFSET]
.sys_readlink_common:
    test r13d, r13d
    jle .sys_dup_einval
    xor edx, edx
    call ext4_root_path_lookup
    test edx, edx
    jnz .sys_symlink_path_error
    cmp dword [rax + EXT4_NODE.kind], 7
    jne .sys_dup_einval
    mov r14, rax
    cmp r13d, [r14 + EXT4_NODE.size]
    cmova r13d, [r14 + EXT4_NODE.size]
    mov rdi, r12
    mov esi, r13d
    call kernel_user_range_writable
    test eax, eax
    jz .sys_misc_efault
    mov rdi, r14
    call ext4_user_symlink_target
    test rax, rax
    jz .sys_ret_eio
    mov rdi, r12
    mov rsi, rax
    mov ecx, r13d
    cld
    rep movsb                       ; readlink never appends a NUL
    test r13, r13
    jz .sys_readlink_return
    mov rdi, r14
    call ext4_snapshot_touch_atime
.sys_readlink_return:
    mov rax, r13
    jmp .sys_open_error
.sys_iopl:
    ; M376: iopl(level). level > 3 -> EINVAL; 0 is a no-op; raising
    ; needs CAP_SYS_RAWIO, and user port I/O is never granted.
    mov rax, [rbx + IRQ_FRAME_RDI_OFFSET]
    cmp eax, 3
    ja .sys_dup_einval
    test eax, eax
    jz .sys_ret_zero
    jmp .sys_ioperm_cap
.sys_ioperm:
    ; M376: ioperm(from, num, turn_on): range within 65536 ports.
    mov rax, [rbx + IRQ_FRAME_RDI_OFFSET]
    mov rcx, [rbx + IRQ_FRAME_RSI_OFFSET]
    add rcx, rax
    jc .sys_dup_einval
    cmp rcx, rax
    jbe .sys_dup_einval
    cmp rcx, 65536
    ja .sys_dup_einval
    mov rax, [rbx + IRQ_FRAME_RDX_OFFSET]
    test eax, eax
    jz .sys_ret_zero
.sys_ioperm_cap:
    call kernel_user_caps_load
    bt rax, LINUX_CAP_SYS_RAWIO
    jnc .sys_getrlimit_eperm
    jmp .sys_landlock
.sys_socket:
    ; M375: no network stack. Validate domain/type, then no family is supported.
    mov rax, [rbx + IRQ_FRAME_RSI_OFFSET]
    test eax, ~0x8080F
    jnz .sys_dup_einval
    and eax, 0xF
    jz .sys_dup_einval
    cmp eax, 7
    jae .sys_dup_einval
    cmp eax, 4
    je .sys_dup_einval
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], -LINUX_EAFNOSUPPORT
    xor eax, eax
    jmp .user_exit_return
.sys_sock_fd:
    ; M375: socket calls on fds: closed -> EBADF, otherwise not a socket.
    mov rdi, [rbx + IRQ_FRAME_RDI_OFFSET]
    call kernel_user_fd_state
    test eax, eax
    jz .sys_ret_ebadf
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], -LINUX_ENOTSOCK
    xor eax, eax
    jmp .user_exit_return
.sys_mq_open:
    ; M374: no message queues; O_CREAT needs storage we lack.
    mov rax, [rbx + IRQ_FRAME_RSI_OFFSET]
    test eax, 0x40
    jnz .sys_ipcget_enospc
    jmp .sys_path_rdi_enoent
.sys_semget:
    ; M373: SysV IPC. semget nsems must be 0..32000.
    mov rax, [rbx + IRQ_FRAME_RSI_OFFSET]
    cmp eax, 32000
    ja .sys_dup_einval
.sys_ipcget:
    ; M373: no IPC objects exist; creating one needs storage we lack.
    mov rcx, [rbx + IRQ_FRAME_RDX_OFFSET]
    jmp .sys_ipcget_key
.sys_msgget:
    mov rcx, [rbx + IRQ_FRAME_RSI_OFFSET]
.sys_ipcget_key:
    mov rax, [rbx + IRQ_FRAME_RDI_OFFSET]
    test eax, eax
    jz .sys_ipcget_enospc
    test ecx, 0x200
    jnz .sys_ipcget_enospc
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], -LINUX_ENOENT
    xor eax, eax
    jmp .user_exit_return
.sys_ipcget_enospc:
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], -LINUX_ENOSPC
    xor eax, eax
    jmp .user_exit_return
.sys_futex_waitv:
    ; M372: futex_waitv(waiters, nr, flags, timeout, clockid). flags must
    ; be 0, nr 1..FUTEX_WAITV_MAX (128) and, with a timeout, the clock
    ; REALTIME or MONOTONIC (-EINVAL). The nr 24-byte entries must be
    ; readable (-EFAULT) and each valid as in M348 (-EINVAL). Each futex
    ; word is then read (-EFAULT); a changed value is -EAGAIN, otherwise
    ; the only thread would wait for good, so it times out.
    cmp dword [rbx + IRQ_FRAME_RDX_OFFSET], 0
    jne .sys_dup_einval
    mov r13d, [rbx + IRQ_FRAME_RSI_OFFSET]
    test r13d, r13d
    jz .sys_dup_einval
    cmp r13d, 128
    ja .sys_dup_einval
    cmp qword [rbx + IRQ_FRAME_R10_OFFSET], 0
    je .sys_futex_waitv_read
    cmp qword [rbx + IRQ_FRAME_R8_OFFSET], 1
    ja .sys_dup_einval
.sys_futex_waitv_read:
    mov rdi, [rbx + IRQ_FRAME_RDI_OFFSET]
    imul esi, r13d, 24
    call kernel_user_range_readable
    test eax, eax
    jz .sys_misc_efault
    mov r12, [rbx + IRQ_FRAME_RDI_OFFSET]
    mov ecx, r13d
.sys_futex_waitv_check:
    mov eax, [r12 + 16]
    and eax, ~128
    cmp eax, 2
    jne .sys_dup_einval
    cmp dword [r12 + 20], 0
    jne .sys_dup_einval
    test byte [r12 + 8], 3
    jnz .sys_dup_einval
    add r12, 24
    dec ecx
    jnz .sys_futex_waitv_check
    mov r12, [rbx + IRQ_FRAME_RDI_OFFSET]
.sys_futex_waitv_word:
    mov rdi, [r12 + 8]
    mov esi, 4
    call kernel_user_range_readable
    test eax, eax
    jz .sys_misc_efault
    mov rdi, [r12 + 8]
    mov eax, [rdi]
    cmp eax, [r12]
    jne .sys_pipe_eagain
    add r12, 24
    dec r13d
    jnz .sys_futex_waitv_word
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], -LINUX_ETIMEDOUT
    xor eax, eax
    jmp .user_exit_return
.sys_futex2_wait:
    ; M371: futex_wait(uaddr, val, mask, flags, timeout, clockid). The
    ; flag, alignment and mask rules of futex_wake apply (-EINVAL), and the
    ; clock must be CLOCK_REALTIME or CLOCK_MONOTONIC (-EINVAL). As with
    ; FUTEX_WAIT (M306): an unreadable word is -EFAULT, a changed value
    ; -EAGAIN, and a match would wait on the only thread, so it times out.
    mov eax, [rbx + IRQ_FRAME_R10_OFFSET]
    and eax, ~128
    cmp eax, 2
    jne .sys_dup_einval
    cmp dword [rbx + IRQ_FRAME_R10_OFFSET + 4], 0
    jne .sys_dup_einval
    test byte [rbx + IRQ_FRAME_RDI_OFFSET], 3
    jnz .sys_dup_einval
    cmp dword [rbx + IRQ_FRAME_RDX_OFFSET], 0
    je .sys_dup_einval
    cmp qword [rbx + IRQ_FRAME_R9_OFFSET], 1
    ja .sys_dup_einval
    mov rdi, [rbx + IRQ_FRAME_RDI_OFFSET]
    mov esi, 4
    call kernel_user_range_readable
    test eax, eax
    jz .sys_misc_efault
    mov rdi, [rbx + IRQ_FRAME_RDI_OFFSET]
    mov eax, [rdi]
    cmp eax, [rbx + IRQ_FRAME_RSI_OFFSET]
    jne .sys_pipe_eagain
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], -LINUX_ETIMEDOUT
    xor eax, eax
    jmp .user_exit_return
.sys_add_key:
    ; M370: key management. add_key(type, desc, payload, plen, ring): a
    ; payload past 1 MiB - 1 is -E2BIG and must be readable (-EFAULT).
    ; add_key and request_key read their type string (-EFAULT). keyctl
    ; operations past KEYCTL_WATCH_KEY (32) are -EOPNOTSUPP. There are no
    ; keyrings yet, so the rest is -ENOSYS, as without CONFIG_KEYS.
    cmp qword [rbx + IRQ_FRAME_R10_OFFSET], 0xFFFFF
    ja .sys_clone3_e2big
    mov rsi, [rbx + IRQ_FRAME_R10_OFFSET]
    test rsi, rsi
    jz .sys_request_key
    mov rdi, [rbx + IRQ_FRAME_RDX_OFFSET]
    call kernel_user_range_readable
    test eax, eax
    jz .sys_misc_efault
.sys_request_key:
    mov rdi, [rbx + IRQ_FRAME_RDI_OFFSET]
    mov esi, 1
    call kernel_user_range_readable
    test eax, eax
    jz .sys_misc_efault
    jmp .sys_epoll_enosys
.sys_keyctl:
    cmp dword [rbx + IRQ_FRAME_RDI_OFFSET], 32
    ja .sys_landlock
    jmp .sys_epoll_enosys
.sys_io_uring_setup:
    ; M369: io_uring_setup(entries, params). 0 entries, or more than
    ; IORING_MAX_ENTRIES (32768) without IORING_SETUP_CLAMP, is -EINVAL;
    ; the 120-byte params must be readable and writable (-EFAULT). Rings
    ; are not implemented yet (-ENOSYS), so liburing callers fall back to
    ; plain syscalls. enter/register need an open fd (-EBADF); no fd is a
    ; ring (-EOPNOTSUPP).
    mov eax, [rbx + IRQ_FRAME_RDI_OFFSET]
    test eax, eax
    jz .sys_dup_einval
    cmp eax, 32768
    jbe .sys_io_uring_params
    mov rdi, [rbx + IRQ_FRAME_RSI_OFFSET]
    mov esi, 120
    call kernel_user_range_readable
    test eax, eax
    jz .sys_misc_efault
    mov rdi, [rbx + IRQ_FRAME_RSI_OFFSET]
    test dword [rdi + 8], 0x10
    jz .sys_dup_einval
.sys_io_uring_params:
    mov rdi, [rbx + IRQ_FRAME_RSI_OFFSET]
    mov esi, 120
    call kernel_user_range_writable
    test eax, eax
    jz .sys_misc_efault
    jmp .sys_epoll_enosys
.sys_io_uring_fd:
    mov rdi, [rbx + IRQ_FRAME_RDI_OFFSET]
    call kernel_user_fd_state
    test eax, eax
    jz .sys_ret_ebadf
    jmp .sys_landlock
.sys_bpf:
    ; M368: bpf(cmd, attr, size). As with kernel.unprivileged_bpf_disabled
    ; set, it needs CAP_BPF or CAP_SYS_ADMIN (-EPERM); attr past a page is
    ; -E2BIG and must be readable (-EFAULT). There is no BPF verifier or
    ; JIT, so every command is -ENOSYS (as on a kernel without BPF).
    call kernel_user_caps_load
    bt rax, LINUX_CAP_BPF
    jc .sys_bpf_size
    bt rax, LINUX_CAP_SYS_ADMIN
    jnc .sys_getrlimit_eperm
.sys_bpf_size:
    mov esi, [rbx + IRQ_FRAME_RDX_OFFSET]
    cmp esi, 4096
    ja .sys_clone3_e2big
    mov rdi, [rbx + IRQ_FRAME_RSI_OFFSET]
    call kernel_user_range_readable
    test eax, eax
    jz .sys_misc_efault
    jmp .sys_epoll_enosys
.sys_xattrat:
    ; M367: setxattrat/getxattrat/listxattrat/removexattrat(dfd, path,
    ; at_flags, ...). at_flags past AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH are
    ; -EINVAL. An empty path with AT_EMPTY_PATH acts on dfd like the fd
    ; forms of M366; any other path is looked up (-ENOENT and friends).
    test dword [rbx + IRQ_FRAME_RDX_OFFSET], ~0x1100
    jnz .sys_dup_einval
    test dword [rbx + IRQ_FRAME_RDX_OFFSET], 0x1000
    jz .sys_path_rsi_enoent
    mov rdi, [rbx + IRQ_FRAME_RSI_OFFSET]
    mov esi, 1
    call kernel_user_range_readable
    test eax, eax
    jz .sys_misc_efault
    mov rdi, [rbx + IRQ_FRAME_RSI_OFFSET]
    cmp byte [rdi], 0
    jne .sys_path_rsi_enoent
    mov rdi, [rbx + IRQ_FRAME_RDI_OFFSET]
    call kernel_user_fd_state
    test eax, eax
    jz .sys_ret_ebadf
    cmp qword [rbx + IRQ_FRAME_RAX_OFFSET], LINUX_SYS_LISTXATTRAT
    je .sys_ret_zero
    jmp .sys_landlock
.sys_xattr:
    ; M366: the twelve xattr calls (188-199) come in threes: path, lpath,
    ; fd. The path forms look their path up first (no files: -ENOENT,
    ; -EFAULT or -ENAMETOOLONG). The fd forms need an open fd (-EBADF);
    ; consoles, pipes and eventfds carry no extended attributes, so
    ; flistxattr lists none (0) and the rest are -EOPNOTSUPP.
    sub eax, LINUX_SYS_SETXATTR
    xor edx, edx
    mov ecx, 3
    div ecx
    cmp edx, 2
    jne .sys_path_rdi_enoent
    mov rdi, [rbx + IRQ_FRAME_RDI_OFFSET]
    call kernel_user_fd_state
    test eax, eax
    jz .sys_ret_ebadf
    cmp qword [rbx + IRQ_FRAME_RAX_OFFSET], LINUX_SYS_FLISTXATTR
    je .sys_ret_zero
    jmp .sys_landlock
.sys_clone:
    ; M365: clone(flags, stack, ptid, ctid, tls). The flag combinations
    ; Linux rejects are -EINVAL: CLONE_THREAD needs CLONE_SIGHAND,
    ; CLONE_SIGHAND needs CLONE_VM, and CLONE_FS cannot go with
    ; CLONE_NEWNS or CLONE_NEWUSER. No second task can be created yet, so
    ; clone, fork and vfork report the task limit (-EAGAIN), which
    ; callers already handle.
    mov eax, [rbx + IRQ_FRAME_RDI_OFFSET]
    test eax, 0x10000
    jz .sys_clone_sighand
    test eax, 0x800
    jz .sys_dup_einval
.sys_clone_sighand:
    test eax, 0x800
    jz .sys_clone_fs
    test eax, 0x100
    jz .sys_dup_einval
.sys_clone_fs:
    test eax, 0x200
    jz .sys_pipe_eagain
    test eax, 0x10020000
    jnz .sys_dup_einval
    jmp .sys_pipe_eagain
.sys_clone3:
    ; M364: clone3(args, size). size below CLONE_ARGS_SIZE_VER0 (64) is
    ; -EINVAL and above a page -E2BIG; the struct must be readable
    ; (-EFAULT). New tasks are not implemented yet (-ENOSYS), so libc
    ; falls back the way it does on kernels without clone3.
    mov rsi, [rbx + IRQ_FRAME_RSI_OFFSET]
    cmp rsi, 64
    jb .sys_dup_einval
    cmp rsi, 4096
    ja .sys_clone3_e2big
    mov rdi, [rbx + IRQ_FRAME_RDI_OFFSET]
    call kernel_user_range_readable
    test eax, eax
    jz .sys_misc_efault
    jmp .sys_epoll_enosys
.sys_clone3_e2big:
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], -LINUX_E2BIG
    xor eax, eax
    jmp .user_exit_return
.sys_pidfd_open:
    ; M363: pidfd_open(pid, flags). Flags past PIDFD_NONBLOCK (O_NONBLOCK)
    ; and PIDFD_THREAD (O_EXCL, 0x80) or a pid below 1 are -EINVAL; only
    ; the one process exists (-ESRCH). pidfds are not implemented yet, so
    ; the caller's own pid is -ENOSYS.
    test dword [rbx + IRQ_FRAME_RSI_OFFSET], ~(LINUX_O_NONBLOCK | 0x80)
    jnz .sys_dup_einval
    cmp dword [rbx + IRQ_FRAME_RDI_OFFSET], 0
    jle .sys_dup_einval
    cmp dword [rbx + IRQ_FRAME_RDI_OFFSET], LINUX_INIT_PID
    jne .sys_kcmp_esrch
    jmp .sys_epoll_enosys
.sys_fanotify_init:
    ; M362: fanotify_init(flags, event_f_flags) needs CAP_SYS_ADMIN
    ; (-EPERM) and known FAN_* init flags (-EINVAL); groups are not
    ; implemented yet (-ENOSYS). fanotify_mark shares inotify_rm_watch:
    ; a closed fd is -EBADF, any open one is not a group (-EINVAL).
    call kernel_user_caps_load
    bt rax, LINUX_CAP_SYS_ADMIN
    jnc .sys_getrlimit_eperm
    test dword [rbx + IRQ_FRAME_RDI_OFFSET], ~0x3FFF
    jnz .sys_dup_einval
    jmp .sys_epoll_enosys
.sys_inotify_init1:
    ; M361: inotify argument checks, ahead of inotify instances (the init
    ; calls are -ENOSYS for now, sharing the epoll exit). inotify_init1
    ; takes only IN_CLOEXEC and IN_NONBLOCK (-EINVAL). add_watch needs an
    ; event bit in the mask (-EINVAL), then an open fd (-EBADF); no fd is
    ; an inotify instance, so both watch calls end in -EINVAL.
    test dword [rbx + IRQ_FRAME_RDI_OFFSET], ~(LINUX_O_CLOEXEC | LINUX_O_NONBLOCK)
    jnz .sys_dup_einval
    jmp .sys_epoll_enosys
.sys_inotify_add_watch:
    test dword [rbx + IRQ_FRAME_RDX_OFFSET], 0xFFF
    jz .sys_dup_einval
.sys_inotify_rm_watch:
    mov rdi, [rbx + IRQ_FRAME_RDI_OFFSET]
    call kernel_user_fd_state
    test eax, eax
    jz .sys_ret_ebadf
    jmp .sys_dup_einval
.sys_epoll_create:
    ; M360: epoll argument checks, ahead of epoll instances. epoll_create
    ; needs a positive size and epoll_create1 only EPOLL_CLOEXEC (-EINVAL);
    ; instances themselves are not implemented yet (-ENOSYS), so no open
    ; descriptor is an epoll fd: epoll_ctl and the waits check their fds
    ; (-EBADF) and then report the epoll fd as not one (-EINVAL).
    cmp dword [rbx + IRQ_FRAME_RDI_OFFSET], 0
    jle .sys_dup_einval
    jmp .sys_epoll_enosys
.sys_epoll_create1:
    test dword [rbx + IRQ_FRAME_RDI_OFFSET], ~LINUX_O_CLOEXEC
    jnz .sys_dup_einval
.sys_epoll_enosys:
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], -LINUX_ENOSYS
    xor eax, eax
    jmp .user_exit_return
.sys_epoll_ctl:
    mov rdi, [rbx + IRQ_FRAME_RDI_OFFSET]
    call kernel_user_fd_state
    test eax, eax
    jz .sys_ret_ebadf
    mov rdi, [rbx + IRQ_FRAME_RDX_OFFSET]
    call kernel_user_fd_state
    test eax, eax
    jz .sys_ret_ebadf
    jmp .sys_dup_einval
.sys_epoll_wait:
    ; maxevents must be 1..EP_MAX_EVENTS (INT_MAX / 12).
    mov eax, [rbx + IRQ_FRAME_RDX_OFFSET]
    cmp eax, 0
    jle .sys_dup_einval
    cmp eax, 0x7FFFFFFF / 12
    ja .sys_dup_einval
    mov rdi, [rbx + IRQ_FRAME_RDI_OFFSET]
    call kernel_user_fd_state
    test eax, eax
    jz .sys_ret_ebadf
    jmp .sys_dup_einval
.sys_preadv2:
    ; M359: preadv2/pwritev2(fd, iov, count, pos_l, pos_h, flags). RWF
    ; flags past RWF_ATOMIC (0x7F) are -EOPNOTSUPP. A position of -1 means
    ; the current file position, so the call is readv/writev (the same
    ; fd, iov and count registers); otherwise it follows preadv/pwritev.
    test qword [rbx + IRQ_FRAME_R9_OFFSET], ~0x7F
    jnz .sys_landlock
    cmp qword [rbx + IRQ_FRAME_R10_OFFSET], -1
    jne .sys_preadv
    cmp qword [rbx + IRQ_FRAME_RAX_OFFSET], LINUX_SYS_PREADV2
    je .sys_readv
    jmp .sys_writev
.sys_preadv:
    ; M312: preadv/pwritev(fd, iov, count, pos): a negative position is
    ; -EINVAL; then the fd rules of lseek (-EBADF, else -ESPIPE).
    cmp qword [rbx + IRQ_FRAME_R10_OFFSET], 0
    jl .sys_dup_einval
    jmp .sys_positional_io
.sys_pwrite64:
    ; Explicit position is signed; unlike write, never advance the OFD.
    cmp qword [rbx + IRQ_FRAME_R10_OFFSET], 0
    jl .sys_dup_einval
    mov edi, [rbx + IRQ_FRAME_RDI_OFFSET]
    call kernel_user_fd_state
    test eax, eax
    jz .sys_ret_ebadf
    and eax, LINUX_FD_TYPE_MASK
    test eax, LINUX_FD_EXT4_READ
    jnz .sys_write_ext4
    test eax, LINUX_FD_EVENTFD | LINUX_FD_PIPE_READ | LINUX_FD_PIPE_WRITE
    jnz .sys_positional_io_espipe
    test eax, LINUX_FD_EXT4_DIR
    jnz .sys_ret_ebadf
    jmp .sys_positional_io_espipe

.sys_write_ext4:
    ; M402: grow the pinned volatile file when the complete write fits.
    ; M423: synchronization of mapped in-place file writes uses DMA.
    and eax, LINUX_FD_PIPE_INDEX_MASK
    imul eax, eax, LINUX_EXT4_FD_SIZE
    lea r13, [rel kernel_user_ext4_files]
    add r13, rax
    cmp dword [r13 + LINUX_EXT4_FD_IN_USE], 1
    jne .sys_ret_ebadf
    test dword [r13 + LINUX_EXT4_FD_FLAGS], 3
    jz .sys_ret_ebadf
    mov r14, [rbx + IRQ_FRAME_RDX_OFFSET]
    test r14, r14
    jz .sys_ret_zero
    mov r15, [r13 + LINUX_EXT4_FD_OFFSET]
    cmp qword [rbx + IRQ_FRAME_RAX_OFFSET], LINUX_SYS_PWRITE64
    cmove r15, [rbx + IRQ_FRAME_R10_OFFSET]
    mov r12, [r13 + LINUX_EXT4_FD_NODE]
    mov rax, r15
    add rax, r14
    jc .sys_write_ext4_full
    cmp rax, EXT4_CACHE_BYTES
    ja .sys_write_ext4_full
    mov rdi, [rbx + IRQ_FRAME_RSI_OFFSET]
    mov rsi, r14
    call kernel_user_range_readable
    test eax, eax
    jz .sys_misc_efault
    mov rdi, r12
    call ext4_user_materialize_row
    test rax, rax
    js .sys_open_error
    lea rsi, [r15 + r14]
    cmp esi, [r12 + EXT4_NODE.size]
    jbe .sys_write_ext4_copy
    mov rdi, r12
    call ext4_snapshot_resize
    test rax, rax
    jnz .sys_write_ext4_full
.sys_write_ext4_copy:
    mov rdi, [r12 + EXT4_NODE.data]
    add rdi, r15
    mov rsi, [rbx + IRQ_FRAME_RSI_OFFSET]
    mov rcx, r14
    cld
    rep movsb
    cmp byte [rel kernel_user_snapshot_dirty], 1
    je .sys_write_ext4_dirty_done
    ; Only eligible data or tail-resize writes reach here without state 1. Track the
    ; stable inode row, not the descriptor, so aliases share dirty state.
    lea rax, [rel ext4_namespace + EXT4_NAMESPACE.nodes]
    mov rdx, r12
    sub rdx, rax
    shr rdx, 6
    lea rax, [rel ext4_snapshot_dirty_rows]
    or byte [rax + rdx], 1
    mov byte [rel kernel_user_snapshot_dirty], 2
.sys_write_ext4_dirty_done:
    mov rdi, r12
    call ext4_snapshot_touch_data_times
    cmp qword [rbx + IRQ_FRAME_RAX_OFFSET], LINUX_SYS_PWRITE64
    je .sys_write_ext4_done
    add [r13 + LINUX_EXT4_FD_OFFSET], r14
.sys_write_ext4_done:
    mov [rbx + IRQ_FRAME_RAX_OFFSET], r14
    xor eax, eax
    jmp .user_exit_return
.sys_write_ext4_full:
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], -LINUX_ENOSPC
    xor eax, eax
    jmp .user_exit_return

.sys_pread64:
    ; M398: read a regular file at a signed 64-bit position without
    ; modifying its shared open description. Keep the read hot path intact.
    mov r15, [rbx + IRQ_FRAME_R10_OFFSET]
    test r15, r15
    js .sys_dup_einval
    mov edi, [rbx + IRQ_FRAME_RDI_OFFSET]
    call kernel_user_fd_state
    test eax, eax
    jz .sys_ret_ebadf
    and eax, LINUX_FD_TYPE_MASK
    test eax, LINUX_FD_EXT4_READ
    jnz .sys_pread64_file
    test eax, LINUX_FD_EVENTFD | LINUX_FD_PIPE_READ | LINUX_FD_PIPE_WRITE
    jnz .sys_positional_io_espipe
    test eax, LINUX_FD_EXT4_DIR
    jnz .sys_read_isdir
    jmp .sys_positional_io_espipe
.sys_pread64_file:
    and eax, LINUX_FD_PIPE_INDEX_MASK
    imul eax, eax, LINUX_EXT4_FD_SIZE
    lea r13, [rel kernel_user_ext4_files]
    add r13, rax
    cmp dword [r13 + LINUX_EXT4_FD_IN_USE], 1
    jne .sys_ret_ebadf
    mov eax, [r13 + LINUX_EXT4_FD_FLAGS]
    and eax, 3
    cmp eax, 1
    je .sys_ret_ebadf
    mov r13, [r13 + LINUX_EXT4_FD_NODE]
    mov edx, [r13 + EXT4_NODE.size]
    cmp r15, rdx
    jae .sys_ret_zero
    sub rdx, r15
    mov r14, [rbx + IRQ_FRAME_RDX_OFFSET]
    cmp r14, rdx
    cmova r14, rdx
    test r14, r14
    jz .sys_ret_zero
    mov rdi, [rbx + IRQ_FRAME_RSI_OFFSET]
    mov rsi, r14
    call kernel_user_range_writable
    test eax, eax
    jz .sys_misc_efault
    mov rdi, r13
    mov rsi, r15
    mov rdx, r14
    mov rcx, [rbx + IRQ_FRAME_RSI_OFFSET]
    call ext4_user_read_range
    test rax, rax
    js .sys_open_error
    jz .sys_ret_zero
    mov r14, rax
    mov rdi, r13
    call ext4_snapshot_touch_atime
    mov [rbx + IRQ_FRAME_RAX_OFFSET], r14
    xor eax, eax
    jmp .user_exit_return

.sys_positional_io:
    ; M386: positional I/O has its own argument layout; it is not lseek.
    mov rdi, [rbx + IRQ_FRAME_RDI_OFFSET]
    call kernel_user_fd_state
    test eax, eax
    jz .sys_ret_ebadf
    and eax, LINUX_FD_TYPE_MASK
    test eax, LINUX_FD_EXT4_READ
    jnz .sys_positional_io_file
.sys_positional_io_espipe:
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], -LINUX_ESPIPE
    xor eax, eax
    jmp .user_exit_return
.sys_positional_io_file:
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], -LINUX_EOPNOTSUPP
    xor eax, eax
    jmp .user_exit_return

.sys_lseek:
    ; M386/M388: regular-file offsets and cached-root directory cookies are
    ; shared by duplicated descriptors in their open-description rows.
    ; fd and whence are Linux unsigned-int syscall arguments; offset is 64-bit.
    mov edi, [rbx + IRQ_FRAME_RDI_OFFSET]
    call kernel_user_fd_state
    test eax, eax
    jz .sys_ret_ebadf
    and eax, LINUX_FD_TYPE_MASK
    test eax, LINUX_FD_EXT4_READ
    jnz .sys_lseek_file
    ; The directory marker overlaps file/pipe/eventfd index bits. Classify
    ; those object types before treating the marker as a directory handle.
    test eax, LINUX_FD_EVENTFD
    jnz .sys_positional_io_espipe
    test eax, LINUX_FD_PIPE_READ | LINUX_FD_PIPE_WRITE
    jnz .sys_positional_io_espipe
    test eax, LINUX_FD_EXT4_DIR
    jz .sys_positional_io_espipe
    and eax, LINUX_FD_EXT4_DIR_INDEX_MASK
    imul eax, eax, LINUX_EXT4_FD_SIZE
    lea r13, [rel kernel_user_ext4_files]
    add r13, rax
    cmp dword [r13 + LINUX_EXT4_FD_IN_USE], 1
    jne .sys_ret_ebadf
    mov r15d, [rbx + IRQ_FRAME_RDX_OFFSET]
    cmp r15, LINUX_SEEK_SET
    je .sys_lseek_dir_set
    cmp r15, LINUX_SEEK_CUR
    je .sys_lseek_dir_cur
    cmp r15, LINUX_SEEK_END
    jne .sys_dup_einval
    mov rax, [r13 + LINUX_EXT4_FD_DIR_NODE]
    mov eax, [rax + EXT4_NODE.size]
    jmp .sys_lseek_dir_add
.sys_lseek_dir_set:
    xor eax, eax
    jmp .sys_lseek_dir_add
.sys_lseek_dir_cur:
    mov rax, [r13 + LINUX_EXT4_FD_DIR_POS]
.sys_lseek_dir_add:
    mov r14, [rbx + IRQ_FRAME_RSI_OFFSET]
    add rax, r14
    jo .sys_lseek_overflow
    test rax, rax
    js .sys_dup_einval
    mov r14, rax
    mov rdi, r14
    mov rsi, [r13 + LINUX_EXT4_FD_DIR_NODE]
    call ext4_user_validate_directory
    cmp eax, 1
    je .sys_lseek_dir_eio
    test eax, eax
    jnz .sys_dup_einval
.sys_lseek_dir_ready:
    mov [r13 + LINUX_EXT4_FD_DIR_POS], r14
    mov [rbx + IRQ_FRAME_RAX_OFFSET], r14
    xor eax, eax
    jmp .user_exit_return
.sys_lseek_dir_eio:
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], -LINUX_EIO
    xor eax, eax
    jmp .user_exit_return

.sys_lseek_file:
    and eax, LINUX_FD_PIPE_INDEX_MASK
    imul eax, eax, LINUX_EXT4_FD_SIZE
    lea r13, [rel kernel_user_ext4_files]
    add r13, rax
    cmp dword [r13 + LINUX_EXT4_FD_IN_USE], 1
    jne .sys_ret_ebadf
    mov r15d, [rbx + IRQ_FRAME_RDX_OFFSET]
    cmp r15, LINUX_SEEK_SET
    je .sys_lseek_set
    cmp r15, LINUX_SEEK_CUR
    je .sys_lseek_cur
    cmp r15, LINUX_SEEK_END
    jne .sys_dup_einval
    mov rax, [r13 + LINUX_EXT4_FD_NODE]
    mov eax, [rax + EXT4_NODE.size]
    jmp .sys_lseek_add
.sys_lseek_set:
    xor eax, eax
    jmp .sys_lseek_add
.sys_lseek_cur:
    mov rax, [r13 + LINUX_EXT4_FD_OFFSET]
.sys_lseek_add:
    mov r14, [rbx + IRQ_FRAME_RSI_OFFSET]
    add rax, r14
    jo .sys_lseek_overflow
    test rax, rax
    js .sys_dup_einval
    mov [r13 + LINUX_EXT4_FD_OFFSET], rax
    mov [rbx + IRQ_FRAME_RAX_OFFSET], rax
    xor eax, eax
    jmp .user_exit_return
.sys_lseek_overflow:
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], -LINUX_EOVERFLOW
    xor eax, eax
    jmp .user_exit_return

.sys_ret_ebadf:
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], -LINUX_EBADF
    xor eax, eax
    jmp .user_exit_return

.sys_wait4:
    ; M269: wait4(pid, status, options, rusage). The one process has no
    ; children: valid options give -ECHILD, unknown bits -EINVAL.
    mov eax, [rbx + IRQ_FRAME_RDX_OFFSET]
    test eax, ~LINUX_WAIT4_VALID_OPTIONS
    jnz .sys_dup_einval
.sys_wait_echild:
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], -LINUX_ECHILD
    xor eax, eax
    jmp .user_exit_return

.sys_waitid:
    ; M269: waitid(idtype, id, infop, options): idtype at most P_PIDFD,
    ; only known option bits, and at least one of WEXITED, WSTOPPED or
    ; WCONTINUED; then -ECHILD.
    cmp dword [rbx + IRQ_FRAME_RDI_OFFSET], LINUX_P_PIDFD
    ja .sys_dup_einval
    mov eax, [rbx + IRQ_FRAME_R10_OFFSET]
    test eax, ~LINUX_WAITID_VALID_OPTIONS
    jnz .sys_dup_einval
    test eax, LINUX_WAITID_EVENT_OPTIONS
    jz .sys_dup_einval
    jmp .sys_wait_echild

.sys_getrlimit:
    ; M268: getrlimit/setrlimit(resource, rlim) share prlimit64's fixed
    ; limits (M243); limits cannot be changed yet (-EPERM).
    mov r13, [rbx + IRQ_FRAME_RDI_OFFSET]
    cmp r13, LINUX_RLIM_NLIMITS
    jae .sys_dup_einval
    cmp rax, LINUX_SYS_SETRLIMIT
    je .sys_getrlimit_eperm
    mov r14, [rbx + IRQ_FRAME_RSI_OFFSET]
    jmp .sys_prlimit64_old
.sys_getrlimit_eperm:
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], -LINUX_EPERM
    xor eax, eax
    jmp .user_exit_return

.sys_getgroups:
    ; M267/M296: getgroups(size, list). Size 0 returns the count; a size
    ; below the count or negative is -EINVAL; otherwise the groups setgroups
    ; stored are copied out.
    mov eax, [rbx + IRQ_FRAME_RDI_OFFSET]
    test eax, eax
    js .sys_dup_einval
    mov r13d, [rel kernel_user_group_count]
    test eax, eax
    jz .sys_getgroups_count
    cmp eax, r13d
    jb .sys_dup_einval
    test r13d, r13d
    jz .sys_getgroups_count
    mov rdi, [rbx + IRQ_FRAME_RSI_OFFSET]
    lea esi, [r13d * 4]
    call kernel_user_range_writable
    test eax, eax
    jz .sys_misc_efault
    mov rdi, [rbx + IRQ_FRAME_RSI_OFFSET]
    lea rsi, [rel kernel_user_groups]
    mov ecx, r13d
    rep movsd
.sys_getgroups_count:
    mov [rbx + IRQ_FRAME_RAX_OFFSET], r13
    xor eax, eax
    jmp .user_exit_return

.sys_setgroups:
    ; M296: setgroups(size, list). Needs CAP_SETGID; above NGROUPS_MAX
    ; (65536) is -EINVAL; only 32 groups fit (more is -ENOMEM).
    mov r13d, [rbx + IRQ_FRAME_RDI_OFFSET]
    cmp r13d, 65536
    ja .sys_dup_einval
    call kernel_user_caps_load
    bt rax, LINUX_CAP_SETGID
    jnc .sys_getrlimit_eperm
    cmp r13d, LINUX_GROUPS_CAPACITY
    ja .sys_setgroups_enomem
    test r13d, r13d
    jz .sys_setgroups_store
    mov rdi, [rbx + IRQ_FRAME_RSI_OFFSET]
    lea esi, [r13d * 4]
    call kernel_user_range_readable
    test eax, eax
    jz .sys_misc_efault
    ; M304: a -1 gid anywhere in the list is -EINVAL, list unchanged.
    mov rsi, [rbx + IRQ_FRAME_RSI_OFFSET]
    mov ecx, r13d
.sys_setgroups_scan:
    cmp dword [rsi], -1
    je .sys_dup_einval
    add rsi, 4
    dec ecx
    jnz .sys_setgroups_scan
    mov rsi, [rbx + IRQ_FRAME_RSI_OFFSET]
    lea rdi, [rel kernel_user_groups]
    mov ecx, r13d
    rep movsd
.sys_setgroups_store:
    mov [rel kernel_user_group_count], r13d
    jmp .sys_ret_zero
.sys_setgroups_enomem:
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], -LINUX_ENOMEM
    xor eax, eax
    jmp .user_exit_return

.sys_getresid:
    ; M267: getresuid/getresgid(r, e, s). All IDs are 0 (root). Every
    ; pointer is checked before any is written.
    mov rdi, [rbx + IRQ_FRAME_RDI_OFFSET]
    mov esi, 4
    call kernel_user_range_writable
    test eax, eax
    jz .sys_misc_efault
    mov rdi, [rbx + IRQ_FRAME_RSI_OFFSET]
    mov esi, 4
    call kernel_user_range_writable
    test eax, eax
    jz .sys_misc_efault
    mov rdi, [rbx + IRQ_FRAME_RDX_OFFSET]
    mov esi, 4
    call kernel_user_range_writable
    test eax, eax
    jz .sys_misc_efault
    lea rcx, [rel kernel_user_ids]      ; M295: real, effective, saved
    cmp qword [rbx + IRQ_FRAME_RAX_OFFSET], LINUX_SYS_GETRESUID
    je .sys_getresid_ids
    add rcx, 12
.sys_getresid_ids:
    mov eax, [rcx]
    mov rdi, [rbx + IRQ_FRAME_RDI_OFFSET]
    mov [rdi], eax
    mov eax, [rcx + 4]
    mov rdi, [rbx + IRQ_FRAME_RSI_OFFSET]
    mov [rdi], eax
    mov eax, [rcx + 8]
    mov rdi, [rbx + IRQ_FRAME_RDX_OFFSET]
    mov [rdi], eax
    jmp .sys_ret_zero

.sys_getid:
    ; M295: getuid/geteuid/getgid/getegid read kernel_user_ids
    ; (uid real, effective, saved, then gid real, effective, saved).
    lea rcx, [rel kernel_user_ids]
    mov rax, [rbx + IRQ_FRAME_RAX_OFFSET]
    cmp rax, LINUX_SYS_GETUID
    je .sys_getid_load
    add rcx, 4
    cmp rax, LINUX_SYS_GETEUID
    je .sys_getid_load
    add rcx, 8
    cmp rax, LINUX_SYS_GETGID
    je .sys_getid_load
    add rcx, 4
.sys_getid_load:
    mov eax, [rcx]
    mov [rbx + IRQ_FRAME_RAX_OFFSET], rax
    xor eax, eax
    jmp .user_exit_return

.sys_rseq:
    ; M300: rseq(ptr, len, flags, sig). One 32-byte-aligned area of at
    ; least 32 bytes; flag 1 unregisters (ptr/len must match, else -EINVAL;
    ; sig must match, else -EPERM). Registering twice: -EBUSY when it
    ; matches. Registration writes cpu_id_start = cpu_id = 0.
    mov r12, [rbx + IRQ_FRAME_RDI_OFFSET]
    mov r13d, [rbx + IRQ_FRAME_RSI_OFFSET]
    mov eax, [rbx + IRQ_FRAME_RDX_OFFSET]
    mov r14d, [rbx + IRQ_FRAME_R10_OFFSET]
    test eax, ~1
    jnz .sys_dup_einval
    mov rcx, [rel kernel_user_rseq_ptr]
    test eax, eax
    jz .sys_rseq_register
    test rcx, rcx
    jz .sys_dup_einval
    call .sys_rseq_match
    mov qword [rel kernel_user_rseq_ptr], 0
    jmp .sys_ret_zero
.sys_rseq_register:
    test rcx, rcx
    jz .sys_rseq_new
    call .sys_rseq_match
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], -LINUX_EBUSY
    xor eax, eax
    jmp .user_exit_return
.sys_rseq_match:
    ; Registered area must equal (r12, r13d), else -EINVAL; sig r14d,
    ; else -EPERM. Failing drops the return address.
    cmp rcx, r12
    jne .sys_rseq_einval
    cmp r13d, [rel kernel_user_rseq_len]
    jne .sys_rseq_einval
    cmp r14d, [rel kernel_user_rseq_sig]
    jne .sys_rseq_eperm
    ret
.sys_rseq_einval:
    add rsp, 8
    jmp .sys_dup_einval
.sys_rseq_eperm:
    add rsp, 8
    jmp .sys_getrlimit_eperm
.sys_rseq_new:
    cmp r13d, 32
    jb .sys_dup_einval
    test r12, r12
    jz .sys_dup_einval
    test r12b, 31
    jnz .sys_dup_einval
    mov rdi, r12
    mov esi, r13d
    call kernel_user_range_writable
    test eax, eax
    jz .sys_misc_efault
    mov qword [r12], 0
    mov [rel kernel_user_rseq_ptr], r12
    mov [rel kernel_user_rseq_len], r13d
    mov [rel kernel_user_rseq_sig], r14d
    jmp .sys_ret_zero

.sys_setfsid:
    ; M299: setfsuid/setfsgid(id) return the old fs ID. It changes with
    ; CAP_SETUID/CAP_SETGID or when id is a current real/effective/saved/fs
    ; ID; set*id calls reset it to the effective ID.
    call kernel_user_caps_load
    lea r12, [rel kernel_user_ids]
    lea r11, [rel kernel_user_fsids]
    mov ecx, LINUX_CAP_SETUID
    cmp qword [rbx + IRQ_FRAME_RAX_OFFSET], LINUX_SYS_SETFSUID
    je .sys_setfsid_kind
    add r12, 12
    add r11, 4
    mov ecx, LINUX_CAP_SETGID
.sys_setfsid_kind:
    mov r13d, [r11]
    mov edx, [rbx + IRQ_FRAME_RDI_OFFSET]
    cmp edx, -1
    je .sys_setfsid_done
    bt rax, rcx
    jc .sys_setfsid_set
    cmp edx, r13d
    je .sys_setfsid_set
    cmp edx, [r12]
    je .sys_setfsid_set
    cmp edx, [r12 + 4]
    je .sys_setfsid_set
    cmp edx, [r12 + 8]
    jne .sys_setfsid_done
.sys_setfsid_set:
    mov [r11], edx
.sys_setfsid_done:
    mov [rbx + IRQ_FRAME_RAX_OFFSET], r13
    xor eax, eax
    jmp .user_exit_return

.sys_setreid:
    ; M298: setreuid/setregid(r, e); -1 keeps an ID. Unprivileged: real
    ; only to old real/effective, effective to any old ID (else -EPERM).
    ; Saved follows the new effective when real is set or the effective
    ; moves away from the old real. Capabilities follow the setuid rules.
    ; M304: setre*id(-1, -1) changes nothing (fs ID kept).
    mov eax, [rbx + IRQ_FRAME_RDI_OFFSET]
    and eax, [rbx + IRQ_FRAME_RSI_OFFSET]
    cmp eax, -1
    je .sys_ret_zero
    call kernel_user_caps_load
    mov r15, rax
    mov r11, rdx
    lea r12, [rel kernel_user_ids]
    mov ecx, LINUX_CAP_SETUID
    xor r14d, r14d
    cmp qword [rbx + IRQ_FRAME_RAX_OFFSET], LINUX_SYS_SETREUID
    je .sys_setreid_kind
    add r12, 12
    mov ecx, LINUX_CAP_SETGID
    mov r14d, 1
.sys_setreid_kind:
    mov r8d, [r12]
    mov r9d, [r12 + 4]
    mov r10d, [r12 + 8]
    mov eax, [rbx + IRQ_FRAME_RDI_OFFSET]
    mov edx, [rbx + IRQ_FRAME_RSI_OFFSET]
    bt r15, rcx
    jc .sys_setreid_write
    cmp eax, -1
    je .sys_setreid_check_e
    cmp eax, r8d
    je .sys_setreid_check_e
    cmp eax, r9d
    jne .sys_getrlimit_eperm
.sys_setreid_check_e:
    cmp edx, -1
    je .sys_setreid_write
    cmp edx, r8d
    je .sys_setreid_write
    cmp edx, r9d
    je .sys_setreid_write
    cmp edx, r10d
    jne .sys_getrlimit_eperm
.sys_setreid_write:
    xor ecx, ecx                        ; 1 = saved follows effective
    cmp eax, -1
    je .sys_setreid_e
    mov [r12], eax
    mov ecx, 1
.sys_setreid_e:
    cmp edx, -1
    je .sys_setreid_saved
    mov [r12 + 4], edx
    cmp edx, r8d
    je .sys_setreid_saved
    mov ecx, 1
.sys_setreid_saved:
    test ecx, ecx
    jz .sys_setid_stored
    mov eax, [r12 + 4]
    mov [r12 + 8], eax
    jmp .sys_setid_stored

.sys_setresid:
    ; M297: setresuid/setresgid(r, e, s); -1 keeps an ID. Without
    ; CAP_SETUID/CAP_SETGID each new ID must be one of the current three
    ; (else -EPERM). Capabilities then follow the setuid rules below.
    ; M304: setres*id(-1, -1, -1) changes nothing (fs ID kept).
    mov eax, [rbx + IRQ_FRAME_RDI_OFFSET]
    and eax, [rbx + IRQ_FRAME_RSI_OFFSET]
    and eax, [rbx + IRQ_FRAME_RDX_OFFSET]
    cmp eax, -1
    je .sys_ret_zero
    call kernel_user_caps_load
    mov r15, rax                        ; effective
    mov r11, rdx                        ; permitted
    lea r12, [rel kernel_user_ids]
    mov ecx, LINUX_CAP_SETUID
    xor r14d, r14d
    cmp qword [rbx + IRQ_FRAME_RAX_OFFSET], LINUX_SYS_SETRESUID
    je .sys_setresid_kind
    add r12, 12
    mov ecx, LINUX_CAP_SETGID
    mov r14d, 1
.sys_setresid_kind:
    mov r8d, [r12]
    mov r9d, [r12 + 4]
    mov r10d, [r12 + 8]
    bt r15, rcx
    jc .sys_setresid_write
    mov eax, [rbx + IRQ_FRAME_RDI_OFFSET]
    call .sys_setresid_allowed
    mov eax, [rbx + IRQ_FRAME_RSI_OFFSET]
    call .sys_setresid_allowed
    mov eax, [rbx + IRQ_FRAME_RDX_OFFSET]
    call .sys_setresid_allowed
.sys_setresid_write:
    mov eax, [rbx + IRQ_FRAME_RDI_OFFSET]
    cmp eax, -1
    je .sys_setresid_e
    mov [r12], eax
.sys_setresid_e:
    mov eax, [rbx + IRQ_FRAME_RSI_OFFSET]
    cmp eax, -1
    je .sys_setresid_s
    mov [r12 + 4], eax
.sys_setresid_s:
    mov eax, [rbx + IRQ_FRAME_RDX_OFFSET]
    cmp eax, -1
    je .sys_setid_stored
    mov [r12 + 8], eax
    jmp .sys_setid_stored
.sys_setresid_allowed:
    ; EAX is allowed if -1 or one of the old IDs; else drop the return
    ; address and fail with -EPERM.
    cmp eax, -1
    je .sys_setresid_ok
    cmp eax, r8d
    je .sys_setresid_ok
    cmp eax, r9d
    je .sys_setresid_ok
    cmp eax, r10d
    je .sys_setresid_ok
    add rsp, 8
    jmp .sys_getrlimit_eperm
.sys_setresid_ok:
    ret

.sys_setid:
    ; M295: setuid/setgid(id). With CAP_SETUID/CAP_SETGID the real,
    ; effective and saved IDs all become id; without it only the effective
    ; ID may change, to the real or saved one (else -EPERM). -1 is -EINVAL.
    ; For uids, capabilities follow Linux (no keep-caps): losing every 0 uid
    ; clears permitted and effective; effective 0 -> non-0 clears effective;
    ; non-0 -> 0 restores effective from permitted.
    mov r13d, [rbx + IRQ_FRAME_RDI_OFFSET]
    cmp r13d, -1
    je .sys_dup_einval
    call kernel_user_caps_load
    mov r15, rax                        ; effective
    mov r11, rdx                        ; permitted
    lea r12, [rel kernel_user_ids]
    mov ecx, LINUX_CAP_SETUID
    xor r14d, r14d                      ; 0 = uid, 1 = gid
    cmp qword [rbx + IRQ_FRAME_RAX_OFFSET], LINUX_SYS_SETUID
    je .sys_setid_kind
    add r12, 12
    mov ecx, LINUX_CAP_SETGID
    mov r14d, 1
.sys_setid_kind:
    mov r8d, [r12]
    mov r9d, [r12 + 4]
    mov r10d, [r12 + 8]
    bt r15, rcx
    jnc .sys_setid_unprivileged
    mov [r12], r13d
    mov [r12 + 4], r13d
    mov [r12 + 8], r13d
    jmp .sys_setid_stored
.sys_setid_unprivileged:
    cmp r13d, r8d
    je .sys_setid_effective
    cmp r13d, r10d
    jne .sys_getrlimit_eperm
.sys_setid_effective:
    mov [r12 + 4], r13d
.sys_setid_stored:
    lea rax, [rel kernel_user_fsids]
    mov ecx, [r12 + 4]
    mov [rax + r14 * 4], ecx
    test r14d, r14d
    jnz .sys_ret_zero
    ; old had a 0 uid?
    xor eax, eax
    test r8d, r8d
    setz al
    test r9d, r9d
    setz cl
    or al, cl
    test r10d, r10d
    setz cl
    or al, cl
    ; new has a 0 uid?
    xor edx, edx
    cmp dword [r12], 0
    setz dl
    cmp dword [r12 + 4], 0
    setz cl
    or dl, cl
    cmp dword [r12 + 8], 0
    setz cl
    or dl, cl
    test al, al
    jz .sys_setid_effective_rule
    test dl, dl
    jnz .sys_setid_effective_rule
    xor r15d, r15d
    cmp byte [rel kernel_user_keepcaps], 0
    jne .sys_setid_caps
    xor r11d, r11d
    jmp .sys_setid_caps
.sys_setid_effective_rule:
    mov eax, [r12 + 4]
    test r9d, r9d
    jnz .sys_setid_was_nonroot
    test eax, eax
    jz .sys_ret_zero
    xor r15d, r15d
    jmp .sys_setid_caps
.sys_setid_was_nonroot:
    test eax, eax
    jnz .sys_ret_zero
    mov r15, r11
.sys_setid_caps:
    mov rcx, (LINUX_CAP_HIGH_ALL << 32) | LINUX_CAP_LOW_ALL
    xor r15, rcx
    xor r11, rcx
    mov [rel kernel_user_cap_effective_dropped], r15
    mov [rel kernel_user_cap_permitted_dropped], r11
    jmp .sys_ret_zero

.sys_prctl:
    ; M266: prctl(PR_SET_NAME / PR_GET_NAME, name). The task name is 16
    ; bytes: at most 15 characters, NUL-padded. Other options: -EINVAL.
    mov rax, [rbx + IRQ_FRAME_RDI_OFFSET]
    cmp rax, LINUX_PR_SET_NAME
    je .sys_prctl_set_name
    cmp rax, LINUX_PR_SET_PDEATHSIG
    je .sys_prctl_set_pdeathsig
    cmp rax, LINUX_PR_GET_PDEATHSIG
    je .sys_prctl_get_pdeathsig
    cmp rax, LINUX_PR_GET_DUMPABLE
    je .sys_prctl_get_dumpable
    cmp rax, LINUX_PR_SET_DUMPABLE
    je .sys_prctl_set_dumpable
    cmp rax, LINUX_PR_CAPBSET_READ
    je .sys_prctl_capbset_read
    cmp rax, LINUX_PR_GET_KEEPCAPS
    je .sys_prctl_get_keepcaps
    cmp rax, LINUX_PR_GET_SECCOMP
    je .sys_ret_zero
    cmp rax, LINUX_PR_SET_THP_DISABLE
    je .sys_prctl_set_thp
    cmp rax, LINUX_PR_GET_THP_DISABLE
    je .sys_prctl_get_thp
    cmp rax, LINUX_PR_SET_TIMERSLACK
    je .sys_prctl_set_timerslack
    cmp rax, LINUX_PR_GET_TIMERSLACK
    je .sys_prctl_get_timerslack
    cmp rax, LINUX_PR_SET_CHILD_SUBREAPER
    je .sys_prctl_set_subreaper
    cmp rax, LINUX_PR_GET_CHILD_SUBREAPER
    je .sys_prctl_get_subreaper
    cmp rax, LINUX_PR_SET_KEEPCAPS
    je .sys_prctl_set_keepcaps
    cmp rax, LINUX_PR_SET_NO_NEW_PRIVS
    je .sys_prctl_set_no_new_privs
    cmp rax, LINUX_PR_GET_NO_NEW_PRIVS
    je .sys_prctl_get_no_new_privs
    cmp rax, LINUX_PR_GET_NAME
    jne .sys_dup_einval
    mov rdi, [rbx + IRQ_FRAME_RSI_OFFSET]
    mov esi, LINUX_TASK_COMM_LEN
    call kernel_user_range_writable
    test eax, eax
    jz .sys_misc_efault
    mov rdi, [rbx + IRQ_FRAME_RSI_OFFSET]
    lea rsi, [rel kernel_user_comm]
    lea rax, [rel kernel_user_comm_default]
    cmp byte [rel kernel_user_comm_set], 0
    cmove rsi, rax                      ; BSS starts zeroed: default "init"
    mov rax, [rsi]
    mov [rdi], rax
    mov rax, [rsi + 8]
    mov [rdi + 8], rax
    jmp .sys_ret_zero
.sys_prctl_set_pdeathsig:
    ; M282: the prctl options browser sandboxes use. PDEATHSIG is stored
    ; (the parent never dies first: the process is init), DUMPABLE starts
    ; at 1 (kept as its complement so zeroed BSS is the default),
    ; NO_NEW_PRIVS is sticky once set, and the bounding set holds 0..40.
    mov rax, [rbx + IRQ_FRAME_RSI_OFFSET]
    cmp rax, LINUX_SIGNAL_MAX
    ja .sys_dup_einval
    mov [rel kernel_user_pdeathsig], al
    jmp .sys_ret_zero
.sys_prctl_get_pdeathsig:
    mov r13, [rbx + IRQ_FRAME_RSI_OFFSET]
    mov rdi, r13
    mov esi, 4
    call kernel_user_range_writable
    test eax, eax
    jz .sys_misc_efault
    movzx eax, byte [rel kernel_user_pdeathsig]
    mov [r13], eax
    jmp .sys_ret_zero
.sys_prctl_get_dumpable:
    movzx eax, byte [rel kernel_user_not_dumpable]
    xor eax, 1
    mov [rbx + IRQ_FRAME_RAX_OFFSET], rax
    xor eax, eax
    jmp .user_exit_return
.sys_prctl_set_dumpable:
    mov rax, [rbx + IRQ_FRAME_RSI_OFFSET]
    cmp rax, 1
    ja .sys_dup_einval
    xor eax, 1
    mov [rel kernel_user_not_dumpable], al
    jmp .sys_ret_zero
.sys_prctl_capbset_read:
    cmp qword [rbx + IRQ_FRAME_RSI_OFFSET], LINUX_CAP_LAST_CAP
    ja .sys_dup_einval
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], 1
    xor eax, eax
    jmp .user_exit_return
.sys_prctl_set_no_new_privs:
    cmp qword [rbx + IRQ_FRAME_RSI_OFFSET], 1
    jne .sys_dup_einval
    call .sys_prctl_rest_zero
    jnz .sys_dup_einval
    mov byte [rel kernel_user_no_new_privs], 1
    jmp .sys_ret_zero
.sys_prctl_get_no_new_privs:
    cmp qword [rbx + IRQ_FRAME_RSI_OFFSET], 0
    jne .sys_dup_einval
    call .sys_prctl_rest_zero
    jnz .sys_dup_einval
    movzx eax, byte [rel kernel_user_no_new_privs]
    mov [rbx + IRQ_FRAME_RAX_OFFSET], rax
    xor eax, eax
    jmp .user_exit_return
.sys_prctl_set_timerslack:
    ; M302: timer slack in ns, stored XOR the 50 us default so zeroed BSS
    ; means the default; setting 0 restores it.
    mov rax, [rbx + IRQ_FRAME_RSI_OFFSET]
    test rax, rax
    jnz .sys_prctl_timerslack_store
    mov eax, LINUX_TIMER_SLACK_DEFAULT
.sys_prctl_timerslack_store:
    xor rax, LINUX_TIMER_SLACK_DEFAULT
    mov [rel kernel_user_timer_slack_xor], rax
    jmp .sys_ret_zero
.sys_prctl_get_timerslack:
    mov rax, [rel kernel_user_timer_slack_xor]
    xor rax, LINUX_TIMER_SLACK_DEFAULT
    mov [rbx + IRQ_FRAME_RAX_OFFSET], rax
    xor eax, eax
    jmp .user_exit_return
.sys_prctl_set_subreaper:
    ; M302: PR_SET_CHILD_SUBREAPER / PR_GET_CHILD_SUBREAPER (int at arg2).
    cmp qword [rbx + IRQ_FRAME_RSI_OFFSET], 0
    setne byte [rel kernel_user_child_subreaper]
    jmp .sys_ret_zero
.sys_prctl_get_subreaper:
    mov rdi, [rbx + IRQ_FRAME_RSI_OFFSET]
    mov esi, 4
    call kernel_user_range_writable
    test eax, eax
    jz .sys_misc_efault
    mov rdi, [rbx + IRQ_FRAME_RSI_OFFSET]
    movzx eax, byte [rel kernel_user_child_subreaper]
    mov [rdi], eax
    jmp .sys_ret_zero
.sys_prctl_set_thp:
    ; M303: PR_SET_THP_DISABLE / PR_GET_THP_DISABLE; PR_GET_SECCOMP is 0.
    call .sys_prctl_rest_zero
    jnz .sys_dup_einval
    cmp qword [rbx + IRQ_FRAME_RSI_OFFSET], 0
    setne byte [rel kernel_user_thp_disable]
    jmp .sys_ret_zero
.sys_prctl_get_thp:
    cmp qword [rbx + IRQ_FRAME_RSI_OFFSET], 0
    jne .sys_dup_einval
    call .sys_prctl_rest_zero
    jnz .sys_dup_einval
    movzx eax, byte [rel kernel_user_thp_disable]
    mov [rbx + IRQ_FRAME_RAX_OFFSET], rax
    xor eax, eax
    jmp .user_exit_return
.sys_prctl_get_keepcaps:
    ; M301: PR_GET_KEEPCAPS / PR_SET_KEEPCAPS (0 or 1, else -EINVAL).
    movzx eax, byte [rel kernel_user_keepcaps]
    mov [rbx + IRQ_FRAME_RAX_OFFSET], rax
    xor eax, eax
    jmp .user_exit_return
.sys_prctl_set_keepcaps:
    mov rax, [rbx + IRQ_FRAME_RSI_OFFSET]
    cmp rax, 1
    ja .sys_dup_einval
    mov [rel kernel_user_keepcaps], al
    jmp .sys_ret_zero
.sys_prctl_rest_zero:
    ; ZF=1 when prctl arguments 3..5 (RDX, R10, R8) are all zero.
    mov rax, [rbx + IRQ_FRAME_RDX_OFFSET]
    or rax, [rbx + IRQ_FRAME_R10_OFFSET]
    or rax, [rbx + IRQ_FRAME_R8_OFFSET]
    ret

.sys_prctl_set_name:
    mov rdi, [rbx + IRQ_FRAME_RSI_OFFSET]
    mov esi, LINUX_TASK_COMM_LEN
    call kernel_user_range_readable
    test eax, eax
    jz .sys_misc_efault
    mov rsi, [rbx + IRQ_FRAME_RSI_OFFSET]
    lea rdi, [rel kernel_user_comm]
    xor ecx, ecx
    xor edx, edx                        ; becomes 0xFF once a NUL is seen
.sys_prctl_copy:
    movzx eax, byte [rsi + rcx]
    test eax, eax
    jnz .sys_prctl_char
    mov edx, 0xFF
.sys_prctl_char:
    test edx, edx
    jz .sys_prctl_store
    xor eax, eax
.sys_prctl_store:
    mov [rdi + rcx], al
    inc ecx
    cmp ecx, LINUX_TASK_COMM_LEN - 1
    jb .sys_prctl_copy
    mov byte [rdi + LINUX_TASK_COMM_LEN - 1], 0
    mov byte [rel kernel_user_comm_set], 1
    jmp .sys_ret_zero

.sys_sched_prio_range:
    ; M265: sched_get_priority_max/min(policy). SCHED_OTHER, BATCH and IDLE
    ; have static priority 0; FIFO and RR use 1..99.
    mov rdx, [rbx + IRQ_FRAME_RDI_OFFSET]
    cmp rdx, 1
    je .sys_sched_prio_rt
    cmp rdx, LINUX_SCHED_RR
    je .sys_sched_prio_rt
    test rdx, rdx
    jz .sys_ret_zero
    cmp rdx, 3
    je .sys_ret_zero
    cmp rdx, LINUX_SCHED_IDLE
    je .sys_ret_zero
    jmp .sys_dup_einval
.sys_sched_prio_rt:
    mov ecx, 1
    mov edx, LINUX_RT_PRIORITY_MAX
    cmp rax, LINUX_SYS_SCHED_GET_PRIORITY_MAX
    cmove ecx, edx
    mov [rbx + IRQ_FRAME_RAX_OFFSET], rcx
    xor eax, eax
    jmp .user_exit_return

.sys_sched_query:
    ; M265: sched_getscheduler(pid) / sched_getparam(pid, param). The one
    ; process runs under SCHED_OTHER with static priority 0.
    mov rdx, [rbx + IRQ_FRAME_RDI_OFFSET]
    test rdx, rdx
    js .sys_dup_einval
    jz .sys_sched_query_ok
    cmp rdx, LINUX_INIT_PID
    jne .sys_priority_esrch
.sys_sched_query_ok:
    cmp rax, LINUX_SYS_SCHED_GETSCHEDULER
    jne .sys_sched_query_param
    movzx eax, byte [rel kernel_user_sched_policy]
    mov [rbx + IRQ_FRAME_RAX_OFFSET], rax
    xor eax, eax
    jmp .user_exit_return
.sys_sched_query_param:
    mov rdi, [rbx + IRQ_FRAME_RSI_OFFSET]
    test rdi, rdi
    jz .sys_dup_einval
    mov esi, 4
    call kernel_user_range_writable
    test eax, eax
    jz .sys_misc_efault
    mov rdi, [rbx + IRQ_FRAME_RSI_OFFSET]
    mov dword [rdi], 0
    jmp .sys_ret_zero

.sys_priority:
    ; M264: get/setpriority(which, who[, prio]). One process: pid and pgrp
    ; 1 (or 0 = self), uid 0 for PRIO_USER. One nice value, clamped to
    ; [-20, 19]; getpriority returns 20 - nice.
    mov rdx, [rbx + IRQ_FRAME_RDI_OFFSET]
    cmp rdx, LINUX_PRIO_USER
    ja .sys_dup_einval
    mov rcx, [rbx + IRQ_FRAME_RSI_OFFSET]
    test rcx, rcx
    jz .sys_priority_target_ok
    cmp rdx, LINUX_PRIO_USER
    je .sys_priority_esrch
    cmp rcx, LINUX_INIT_PID
    je .sys_priority_target_ok
.sys_priority_esrch:
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], -LINUX_ESRCH
    xor eax, eax
    jmp .user_exit_return
.sys_priority_target_ok:
    cmp rax, LINUX_SYS_SETPRIORITY
    je .sys_setpriority
    mov eax, 20
    sub eax, [rel kernel_user_nice]
    mov [rbx + IRQ_FRAME_RAX_OFFSET], rax
    xor eax, eax
    jmp .user_exit_return
.sys_setpriority:
    movsxd rax, dword [rbx + IRQ_FRAME_RDX_OFFSET]
    mov rcx, LINUX_NICE_MIN
    cmp rax, rcx
    cmovl rax, rcx
    mov rcx, LINUX_NICE_MAX
    cmp rax, rcx
    cmovg rax, rcx
    mov [rel kernel_user_nice], eax
    jmp .sys_ret_zero

.sys_rt_sigpending:
    ; M263: rt_sigpending(set, sigsetsize). Self-sent signals take effect
    ; at once, so no signal is ever pending: the set is all zeros.
    mov rsi, [rbx + IRQ_FRAME_RSI_OFFSET]
    cmp rsi, LINUX_SIGSET_BYTES
    ja .sys_dup_einval
    test rsi, rsi
    jz .sys_ret_zero
    mov rdi, [rbx + IRQ_FRAME_RDI_OFFSET]
    call kernel_user_range_writable
    test eax, eax
    jz .sys_misc_efault
    mov rdi, [rbx + IRQ_FRAME_RDI_OFFSET]
    mov rcx, [rbx + IRQ_FRAME_RSI_OFFSET]
.sys_rt_sigpending_zero:
    mov byte [rdi], 0
    inc rdi
    dec rcx
    jnz .sys_rt_sigpending_zero
    jmp .sys_ret_zero

.sys_dup3:
    ; dup3 oldfd, newfd and flags are Linux 32-bit syscall arguments.
    ; M262: dup3 rejects flags other than O_CLOEXEC and oldfd == newfd.
    mov eax, [rbx + IRQ_FRAME_RDX_OFFSET]
    test eax, ~LINUX_O_CLOEXEC
    jnz .sys_dup_einval
    mov eax, [rbx + IRQ_FRAME_RDI_OFFSET]
    cmp eax, [rbx + IRQ_FRAME_RSI_OFFSET]
    je .sys_dup_einval
    xor r14d, r14d
    mov ecx, LINUX_FD_CLOEXEC_STATE
    test dword [rbx + IRQ_FRAME_RDX_OFFSET], LINUX_O_CLOEXEC
    cmovnz r14d, ecx
    jmp .sys_dup2_common
.sys_dup2:
    ; M285: descriptors are real numbers over the one console (0-1023, as
    ; RLIMIT_NOFILE reports). dup2 replaces newfd, keeps it when equal.
    ; M286: the new descriptor shares the old one's console or pipe end;
    ; R14D holds its close-on-exec bit, R15D the shared type.
    xor r14d, r14d
.sys_dup2_common:
    ; Keep the descriptor number zero-extended across the reference updates.
    mov r12d, [rbx + IRQ_FRAME_RDI_OFFSET]
    mov rdi, r12
    call kernel_user_fd_state
    test eax, eax
    jz .sys_ret_ebadf
    and eax, LINUX_FD_TYPE_MASK
    mov r15d, eax
    mov edi, [rbx + IRQ_FRAME_RSI_OFFSET]
    cmp rdi, LINUX_NOFILE_LIMIT
    jae .sys_ret_ebadf
    cmp edi, r12d
    je .sys_dup_return_rdi
    call kernel_user_fd_release         ; close newfd first if it was open
    mov esi, r15d
    or esi, r14d
    call kernel_user_fd_acquire
    mov edi, [rbx + IRQ_FRAME_RSI_OFFSET]
    call kernel_user_fd_store
    mov edi, [rbx + IRQ_FRAME_RSI_OFFSET]
.sys_dup_return_rdi:
    mov [rbx + IRQ_FRAME_RAX_OFFSET], rdi
    xor eax, eax
    jmp .user_exit_return
.sys_dup:
    ; dup's fd argument is Linux unsigned int.
    ; dup takes the lowest free descriptor (close-on-exec clear).
    mov edi, [rbx + IRQ_FRAME_RDI_OFFSET]
    call kernel_user_fd_state
    test eax, eax
    jz .sys_ret_ebadf
    and eax, LINUX_FD_TYPE_MASK
    mov r15d, eax
    xor r14d, r14d
    xor edi, edi
.sys_dup_lowest:
    ; RDI = first candidate, R15D = shared type, R14D = close-on-exec bit.
    call kernel_user_fd_lowest_free
    test rax, rax
    js .sys_dup_emfile
    mov r13, rax
    mov esi, r15d
    or esi, r14d
    call kernel_user_fd_acquire
    mov rdi, r13
    call kernel_user_fd_store
    mov [rbx + IRQ_FRAME_RAX_OFFSET], r13
    xor eax, eax
    jmp .user_exit_return
.sys_dup_emfile:
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], -LINUX_EMFILE
    xor eax, eax
    jmp .user_exit_return
.sys_dup_einval:
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], -LINUX_EINVAL
    xor eax, eax
    jmp .user_exit_return

.sys_close:
    ; close's fd argument is Linux unsigned int.
    ; M245/M285: closing frees the descriptor number for reuse; M286: and
    ; drops its pipe reference (the pipe is freed with its last end).
    mov edi, [rbx + IRQ_FRAME_RDI_OFFSET]
    call kernel_user_fd_state
    test eax, eax
    jz .sys_ret_ebadf
    mov edi, [rbx + IRQ_FRAME_RDI_OFFSET]
    call kernel_user_fd_release
    jmp .sys_ret_zero

.sys_close_range:
    ; M311: close_range(first, last, flags): close, or with
    ; CLOSE_RANGE_CLOEXEC mark close-on-exec, every open fd in [first,
    ; last]. UNSHARE is a no-op with one process; other flags -EINVAL.
    mov eax, [rbx + IRQ_FRAME_RDX_OFFSET]
    test eax, ~(LINUX_CLOSE_RANGE_UNSHARE | LINUX_CLOSE_RANGE_CLOEXEC)
    jnz .sys_dup_einval
    mov r12d, [rbx + IRQ_FRAME_RDI_OFFSET]
    mov r13d, [rbx + IRQ_FRAME_RSI_OFFSET]
    cmp r12d, r13d
    ja .sys_dup_einval
    cmp r13d, LINUX_NOFILE_LIMIT - 1
    jbe .sys_close_range_fd
    mov r13d, LINUX_NOFILE_LIMIT - 1
.sys_close_range_fd:
    cmp r12d, r13d
    ja .sys_ret_zero
    mov edi, r12d
    call kernel_user_fd_state
    test eax, eax
    jz .sys_close_range_next
    test dword [rbx + IRQ_FRAME_RDX_OFFSET], LINUX_CLOSE_RANGE_CLOEXEC
    jnz .sys_close_range_cloexec
    mov edi, r12d
    call kernel_user_fd_release
    jmp .sys_close_range_next
.sys_close_range_cloexec:
    or eax, LINUX_FD_CLOEXEC_STATE
    mov esi, eax
    mov edi, r12d
    call kernel_user_fd_store
.sys_close_range_next:
    inc r12d
    jmp .sys_close_range_fd

.sys_eventfd:
    ; M288: eventfd(initval) / eventfd2(initval, flags): up to 8 counters
    ; on the lowest free descriptor. Flags: EFD_CLOEXEC, EFD_NONBLOCK,
    ; EFD_SEMAPHORE; others -EINVAL. The initial value is 32-bit.
    xor r14d, r14d
    jmp .sys_eventfd_common
.sys_eventfd2:
    mov r14d, [rbx + IRQ_FRAME_RSI_OFFSET]
    test r14d, ~(LINUX_O_CLOEXEC | LINUX_O_NONBLOCK | LINUX_EFD_SEMAPHORE)
    jnz .sys_dup_einval
.sys_eventfd_common:
    xor edi, edi
    call kernel_user_fd_lowest_free
    test rax, rax
    js .sys_dup_emfile
    mov r13, rax
    lea rcx, [rel kernel_user_eventfds]
    xor eax, eax
.sys_eventfd_find:
    cmp eax, LINUX_EVENTFD_COUNT
    jae .sys_pipe_enfile
    cmp byte [rcx + LINUX_EVENTFD_IN_USE_OFFSET], 0
    je .sys_eventfd_found
    add rcx, LINUX_EVENTFD_SIZE
    inc eax
    jmp .sys_eventfd_find
.sys_eventfd_found:
    mov edx, [rbx + IRQ_FRAME_RDI_OFFSET]
    mov [rcx + LINUX_EVENTFD_COUNTER_OFFSET], rdx
    mov dword [rcx + LINUX_EVENTFD_REFS_OFFSET], 0
    mov byte [rcx + LINUX_EVENTFD_IN_USE_OFFSET], 1
    xor edx, edx
    test r14d, LINUX_EFD_SEMAPHORE
    jz .sys_eventfd_nonblock
    or edx, LINUX_EVENTFD_SEMAPHORE_FLAG
.sys_eventfd_nonblock:
    test r14d, LINUX_O_NONBLOCK
    jz .sys_eventfd_flags
    or edx, LINUX_EVENTFD_NONBLOCK_FLAG
.sys_eventfd_flags:
    mov [rcx + LINUX_EVENTFD_FLAGS_OFFSET], dl
    or eax, LINUX_FD_EVENTFD
    test r14d, LINUX_O_CLOEXEC
    jz .sys_eventfd_state
    or eax, LINUX_FD_CLOEXEC_STATE
.sys_eventfd_state:
    mov esi, eax
    call kernel_user_fd_acquire
    mov rdi, r13
    call kernel_user_fd_store
    mov [rbx + IRQ_FRAME_RAX_OFFSET], r13
    xor eax, eax
    jmp .user_exit_return
.sys_read_eventfd:
    ; M288: read takes the whole counter (1 with EFD_SEMAPHORE) as 8
    ; bytes; a zero counter would block forever (one thread): -EAGAIN.
    and eax, LINUX_FD_PIPE_INDEX_MASK
    shl eax, 4                          ; LINUX_EVENTFD_SIZE
    lea r13, [rel kernel_user_eventfds]
    add r13, rax
    cmp qword [rbx + IRQ_FRAME_RDX_OFFSET], 8
    jb .sys_dup_einval
    mov rdi, [rbx + IRQ_FRAME_RSI_OFFSET]
    mov esi, 8
    call kernel_user_range_writable
    test eax, eax
    jz .sys_misc_efault
    mov rax, [r13 + LINUX_EVENTFD_COUNTER_OFFSET]
    test rax, rax
    jz .sys_pipe_eagain
    test byte [r13 + LINUX_EVENTFD_FLAGS_OFFSET], LINUX_EVENTFD_SEMAPHORE_FLAG
    jz .sys_read_eventfd_take
    mov eax, 1
.sys_read_eventfd_take:
    sub [r13 + LINUX_EVENTFD_COUNTER_OFFSET], rax
    mov rdi, [rbx + IRQ_FRAME_RSI_OFFSET]
    mov [rdi], rax
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], 8
    xor eax, eax
    jmp .user_exit_return

.sys_write_eventfd:
    ; M288: write adds an 8-byte value (all ones is -EINVAL); a sum above
    ; 0xFFFFFFFFFFFFFFFE would block forever: -EAGAIN.
    and eax, LINUX_FD_PIPE_INDEX_MASK
    shl eax, 4                          ; LINUX_EVENTFD_SIZE
    lea r13, [rel kernel_user_eventfds]
    add r13, rax
    cmp qword [rbx + IRQ_FRAME_RDX_OFFSET], 8
    jb .sys_dup_einval
    mov rdi, [rbx + IRQ_FRAME_RSI_OFFSET]
    mov esi, 8
    call kernel_user_range_readable
    test eax, eax
    jz .sys_misc_efault
    mov rdi, [rbx + IRQ_FRAME_RSI_OFFSET]
    mov rax, [rdi]
    cmp rax, -1
    je .sys_dup_einval
    mov rdx, -2
    sub rdx, [r13 + LINUX_EVENTFD_COUNTER_OFFSET]
    cmp rax, rdx
    ja .sys_pipe_eagain
    add [r13 + LINUX_EVENTFD_COUNTER_OFFSET], rax
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], 8
    xor eax, eax
    jmp .user_exit_return

.sys_pipe:
    ; M286: pipe(fds) / pipe2(fds, flags). Up to 8 pipes of 4096 bytes;
    ; pipe2 takes O_CLOEXEC and O_NONBLOCK (other flags -EINVAL). The two
    ; lowest free descriptors become the read and write ends.
    xor r14d, r14d
    jmp .sys_pipe_common
.sys_pipe2:
    mov r14d, [rbx + IRQ_FRAME_RSI_OFFSET]
    test r14d, ~(LINUX_O_CLOEXEC | LINUX_O_NONBLOCK)
    jnz .sys_dup_einval
.sys_pipe_common:
    mov rdi, [rbx + IRQ_FRAME_RDI_OFFSET]
    mov esi, 8
    call kernel_user_range_writable
    test eax, eax
    jz .sys_misc_efault
    xor edi, edi
    call kernel_user_fd_lowest_free
    test rax, rax
    js .sys_dup_emfile
    mov r13, rax
    lea rdi, [rax + 1]
    call kernel_user_fd_lowest_free
    test rax, rax
    js .sys_dup_emfile
    mov r15, rax
    lea rcx, [rel kernel_user_pipes]
    xor eax, eax
.sys_pipe_find:
    cmp eax, LINUX_PIPE_COUNT
    jae .sys_pipe_enfile
    cmp byte [rcx + LINUX_PIPE_IN_USE_OFFSET], 0
    je .sys_pipe_found
    add rcx, LINUX_PIPE_SIZE
    inc eax
    jmp .sys_pipe_find
.sys_pipe_enfile:
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], -LINUX_ENFILE
    xor eax, eax
    jmp .user_exit_return
.sys_pipe_found:
    mov byte [rcx + LINUX_PIPE_IN_USE_OFFSET], 1
    mov dword [rcx + LINUX_PIPE_HEAD_OFFSET], 0
    mov dword [rcx + LINUX_PIPE_COUNT_OFFSET], 0
    mov byte [rcx + LINUX_PIPE_READERS_OFFSET], 0
    mov byte [rcx + LINUX_PIPE_WRITERS_OFFSET], 0
    xor edx, edx
    test r14d, LINUX_O_NONBLOCK
    jz .sys_pipe_flags
    mov edx, LINUX_PIPE_NONBLOCK_READ | LINUX_PIPE_NONBLOCK_WRITE
.sys_pipe_flags:
    mov [rcx + LINUX_PIPE_FLAGS_OFFSET], dl
    xor edx, edx
    test r14d, LINUX_O_CLOEXEC
    jz .sys_pipe_cloexec
    mov edx, LINUX_FD_CLOEXEC_STATE
.sys_pipe_cloexec:
    or eax, edx                         ; index | close-on-exec
    mov r14d, eax
    mov esi, r14d
    or esi, LINUX_FD_PIPE_READ
    call kernel_user_fd_acquire
    mov rdi, r13
    call kernel_user_fd_store
    mov esi, r14d
    or esi, LINUX_FD_PIPE_WRITE
    call kernel_user_fd_acquire
    mov rdi, r15
    call kernel_user_fd_store
    mov rdi, [rbx + IRQ_FRAME_RDI_OFFSET]
    mov [rdi], r13d
    mov [rdi + 4], r15d
    jmp .sys_ret_zero

.sys_getcwd:
    ; M400: prepend each verified parent entry into the bounded scratch
    ; buffer, including the NUL. A zero cwd pointer denotes initial root.
    lea r12, [rel ext4_path_buffer]
    lea r13, [r12 + LINUX_PATH_MAX - 1]
    mov byte [r13], 0
    mov r14, [rel kernel_user_cwd_node]
    mov r15d, EXT4_CACHE_MAX_NODES
    test r14, r14
    jz .sys_getcwd_root
.sys_getcwd_component:
    cmp dword [r14 + EXT4_NODE.inode], EXT4_ROOT_INODE
    je .sys_getcwd_root
    dec r15d
    jz .sys_ret_eio
    cmp dword [r14 + EXT4_NODE.nlink], 0
    je .sys_ret_enoent
    mov rdi, r14
    call ext4_user_canonical_entry
    mov rsi, rax
    test rsi, rsi
    jz .sys_ret_eio
    movzx ecx, byte [rsi + 6]
    test ecx, ecx
    jz .sys_ret_eio
    mov rax, r13
    sub rax, r12
    lea edx, [ecx + 1]
    cmp rax, rdx
    jb .sys_path_scan_toolong
    sub r13, rdx
    mov byte [r13], '/'
    lea rdi, [r13 + 1]
    add rsi, 8
    cld
    rep movsb
    mov r14, [r14 + EXT4_NODE.parent]
    test r14, r14
    jz .sys_ret_eio
    jmp .sys_getcwd_component
.sys_getcwd_root:
    lea rax, [r12 + LINUX_PATH_MAX - 1]
    cmp r13, rax
    jne .sys_getcwd_length
    dec r13
    mov byte [r13], '/'
.sys_getcwd_length:
    lea r14, [r12 + LINUX_PATH_MAX]
    sub r14, r13
    cmp [rbx + IRQ_FRAME_RSI_OFFSET], r14
    jb .sys_getcwd_range
    mov rdi, [rbx + IRQ_FRAME_RDI_OFFSET]
    mov rsi, r14
    call kernel_user_range_writable
    test eax, eax
    jz .sys_misc_efault
    mov rdi, [rbx + IRQ_FRAME_RDI_OFFSET]
    mov rsi, r13
    mov rcx, r14
    cld
    rep movsb
    mov [rbx + IRQ_FRAME_RAX_OFFSET], r14
    xor eax, eax
    jmp .user_exit_return
.sys_getcwd_range:
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], -LINUX_ERANGE
    xor eax, eax
    jmp .user_exit_return

.sys_prlimit64:
    ; M243: prlimit64(pid, resource, new, old) reports fixed limits for the
    ; one process: RLIMIT_STACK is the mapped stack, RLIMIT_NOFILE is 1024,
    ; the rest are RLIM_INFINITY. Limits cannot be changed yet (-EPERM).
    mov rax, [rbx + IRQ_FRAME_RDI_OFFSET]
    test rax, rax
    jz .sys_prlimit64_pid_ok
    cmp rax, LINUX_INIT_PID
    je .sys_prlimit64_pid_ok
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], -LINUX_ESRCH
    xor eax, eax
    jmp .user_exit_return
.sys_prlimit64_pid_ok:
    mov r13, [rbx + IRQ_FRAME_RSI_OFFSET]
    cmp r13, LINUX_RLIM_NLIMITS
    jb .sys_prlimit64_resource_ok
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], -LINUX_EINVAL
    xor eax, eax
    jmp .user_exit_return
.sys_prlimit64_resource_ok:
    cmp qword [rbx + IRQ_FRAME_RDX_OFFSET], 0
    je .sys_prlimit64_no_new
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], -LINUX_EPERM
    xor eax, eax
    jmp .user_exit_return
.sys_prlimit64_no_new:
    mov r14, [rbx + IRQ_FRAME_R10_OFFSET]
    test r14, r14
    jz .sys_ret_zero
.sys_prlimit64_old:
    mov rdi, r14
    mov esi, 16
    call kernel_user_range_writable
    test eax, eax
    jnz .sys_prlimit64_store
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], -LINUX_EFAULT
    xor eax, eax
    jmp .user_exit_return
.sys_prlimit64_store:
    mov rax, -1
    cmp r13, LINUX_RLIMIT_STACK
    jne .sys_prlimit64_not_stack
    mov rax, [rel kernel_user_stack_bytes]
.sys_prlimit64_not_stack:
    cmp r13, LINUX_RLIMIT_NOFILE
    jne .sys_prlimit64_write
    mov eax, LINUX_NOFILE_LIMIT
.sys_prlimit64_write:
    mov [r14], rax
    mov [r14 + 8], rax
    jmp .sys_ret_zero

.sys_set_robust_list:
    ; M236: record the robust-futex list head; the size must match the ABI.
    cmp qword [rbx + IRQ_FRAME_RSI_OFFSET], LINUX_ROBUST_LIST_HEAD_SIZE
    je .sys_set_robust_list_ok
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], -LINUX_EINVAL
    xor eax, eax
    jmp .user_exit_return
.sys_set_robust_list_ok:
    mov rax, [rbx + IRQ_FRAME_RDI_OFFSET]
    mov [rel kernel_user_robust_list_head], rax
    jmp .sys_ret_zero

.sys_getrandom:
    ; M237: getrandom(buf, count, flags) from RDRAND, at most 4096 bytes per
    ; call (a short read, as Linux allows). -ENOSYS without RDRAND.
    test qword [rbx + IRQ_FRAME_RDX_OFFSET], ~LINUX_GRND_VALID_FLAGS
    jz .sys_getrandom_flags_ok
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], -LINUX_EINVAL
    xor eax, eax
    jmp .user_exit_return
.sys_getrandom_flags_ok:
    mov r13, [rbx + IRQ_FRAME_RSI_OFFSET]
    test r13, r13
    jz .sys_getrandom_store_count
    test dword [rel cpu_info_record + CPU_INFO.leaf1_ecx], CPUID1_ECX_RDRAND
    jnz .sys_getrandom_supported
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], -LINUX_ENOSYS
    xor eax, eax
    jmp .user_exit_return
.sys_getrandom_supported:
    cmp r13, LINUX_WRITE_MAX_BYTES
    jbe .sys_getrandom_count_ok
    mov r13, LINUX_WRITE_MAX_BYTES
.sys_getrandom_count_ok:
    mov rdi, [rbx + IRQ_FRAME_RDI_OFFSET]
    mov rsi, r13
    call kernel_user_range_writable
    test eax, eax
    jnz .sys_getrandom_fill
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], -LINUX_EFAULT
    xor eax, eax
    jmp .user_exit_return
.sys_getrandom_fill:
    mov r12, [rbx + IRQ_FRAME_RDI_OFFSET]
    xor r14d, r14d                   ; bytes written
.sys_getrandom_word:
    cmp r14, r13
    jae .sys_getrandom_done
    mov ecx, RDRAND_RETRY_LIMIT
.sys_getrandom_retry:
    rdrand rax
    jc .sys_getrandom_got
    dec ecx
    jnz .sys_getrandom_retry
    test r14, r14
    jnz .sys_getrandom_done          ; return the bytes already produced
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], -LINUX_EAGAIN
    xor eax, eax
    jmp .user_exit_return
.sys_getrandom_got:
    mov rdx, r13
    sub rdx, r14
    cmp rdx, 8
    jb .sys_getrandom_tail
    mov [r12 + r14], rax
    add r14, 8
    jmp .sys_getrandom_word
.sys_getrandom_tail:
    mov [r12 + r14], al
    shr rax, 8
    inc r14
    dec rdx
    jnz .sys_getrandom_tail
.sys_getrandom_done:
    mov r13, r14
.sys_getrandom_store_count:
    mov [rbx + IRQ_FRAME_RAX_OFFSET], r13
    xor eax, eax
    jmp .user_exit_return

.sys_ret_one:
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], LINUX_INIT_PID
    xor eax, eax
    jmp .user_exit_return
.sys_ret_zero:
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], 0
    xor eax, eax
    jmp .user_exit_return

.sys_write:
    ; fd is a Linux unsigned-int syscall argument.
    ; write(fd, buf, count): stdout/stderr go to the serial console. The
    ; buffer must lie entirely inside one readable PT_LOAD of the process.
    ; M285: any open descriptor (the console terminal, opened O_RDWR).
    mov edi, [rbx + IRQ_FRAME_RDI_OFFSET]
    call kernel_user_fd_state
    test eax, eax
    jz .sys_ret_ebadf
    and eax, LINUX_FD_TYPE_MASK
    cmp eax, LINUX_FD_CONSOLE
    jne .sys_write_pipe
.sys_write_fd_ok:
    mov r13, [rbx + IRQ_FRAME_RDX_OFFSET]
    test r13, r13
    jz .sys_write_done
    cmp r13, LINUX_WRITE_MAX_BYTES
    jbe .sys_write_count_ok
    mov r13, LINUX_WRITE_MAX_BYTES              ; short write, as Linux allows
.sys_write_count_ok:
    mov rdi, [rbx + IRQ_FRAME_RSI_OFFSET]
    mov rsi, r13
    call kernel_user_range_readable
    test eax, eax
    jnz .sys_write_range_ok
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], -LINUX_EFAULT
    xor eax, eax
    jmp .user_exit_return
.sys_write_range_ok:
    mov rdi, [rbx + IRQ_FRAME_RSI_OFFSET]
    mov rsi, r13
    call arch_serial_write_bytes
    inc qword [rel kernel_user_write_count]
.sys_write_done:
    mov [rbx + IRQ_FRAME_RAX_OFFSET], r13
    xor eax, eax
    jmp .user_exit_return

.sys_writev:
    ; M240: writev(fd, iov, iovcnt) to the serial console. Every iovec and
    ; every non-empty buffer must be readable before any byte is written.
    mov rdi, [rbx + IRQ_FRAME_RDI_OFFSET]
    call kernel_user_fd_state
    test eax, eax
    jz .sys_ret_ebadf
    and eax, LINUX_FD_TYPE_MASK
    cmp eax, LINUX_FD_CONSOLE
    je .sys_writev_fd_ok
    test eax, LINUX_FD_EVENTFD          ; M288: no vectored eventfd I/O
    jnz .sys_dup_einval
    test eax, LINUX_FD_PIPE_WRITE       ; M287: a pipe write end gathers too
    jz .sys_ret_ebadf
.sys_writev_fd_ok:
    mov r14, [rbx + IRQ_FRAME_RDX_OFFSET]
    test r14, r14
    jz .sys_writev_zero
    cmp r14, LINUX_IOV_MAX
    jbe .sys_writev_count_ok
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], -LINUX_EINVAL
    xor eax, eax
    jmp .user_exit_return
.sys_writev_count_ok:
    mov rdi, [rbx + IRQ_FRAME_RSI_OFFSET]
    mov rsi, r14
    shl rsi, 4
    call kernel_user_range_readable
    test eax, eax
    jz .sys_writev_efault
    mov r12, [rbx + IRQ_FRAME_RSI_OFFSET]
    xor r15d, r15d
    xor r13d, r13d                   ; total bytes
.sys_writev_check:
    cmp r15, r14
    jae .sys_writev_emit
    mov rsi, [r12 + 8]
    test rsi, rsi
    jz .sys_writev_check_next
    mov rdi, [r12]
    call kernel_user_range_readable
    test eax, eax
    jz .sys_writev_efault
    add r13, [r12 + 8]
.sys_writev_check_next:
    add r12, LINUX_IOVEC_SIZE
    inc r15
    jmp .sys_writev_check
.sys_writev_emit:
    test r13, r13
    jz .sys_writev_zero
    mov rdi, [rbx + IRQ_FRAME_RDI_OFFSET]
    call kernel_user_fd_state
    and eax, LINUX_FD_TYPE_MASK
    cmp eax, LINUX_FD_CONSOLE
    jne .sys_writev_pipe
    mov r12, [rbx + IRQ_FRAME_RSI_OFFSET]
    xor r15d, r15d
.sys_writev_write:
    cmp r15, r14
    jae .sys_writev_written
    mov rsi, [r12 + 8]
    test rsi, rsi
    jz .sys_writev_write_next
    mov rdi, [r12]
    call arch_serial_write_bytes
.sys_writev_write_next:
    add r12, LINUX_IOVEC_SIZE
    inc r15
    jmp .sys_writev_write
.sys_writev_written:
    inc qword [rel kernel_user_write_count]
    mov [rbx + IRQ_FRAME_RAX_OFFSET], r13
    xor eax, eax
    jmp .user_exit_return
.sys_writev_pipe:
    ; M287: gather the validated iovecs into the pipe, as write does (M286):
    ; SIGPIPE with no reader, -EAGAIN when full, short when nearly full.
    mov r10, r13                        ; total bytes requested
    and eax, LINUX_FD_PIPE_INDEX_MASK
    imul eax, eax, LINUX_PIPE_SIZE
    lea r13, [rel kernel_user_pipes]
    add r13, rax
    cmp byte [r13 + LINUX_PIPE_READERS_OFFSET], 0
    je .sys_write_pipe_noreader
    mov eax, [r13 + LINUX_PIPE_COUNT_OFFSET]
    cmp eax, LINUX_PIPE_CAPACITY
    jae .sys_pipe_eagain
    ; M310: a total up to PIPE_BUF (the capacity) is all or -EAGAIN.
    cmp r10, LINUX_PIPE_CAPACITY
    ja .sys_writev_pipe_fits
    mov edx, LINUX_PIPE_CAPACITY
    sub edx, eax
    cmp r10, rdx
    ja .sys_pipe_eagain
.sys_writev_pipe_fits:
    mov [rbx + IRQ_FRAME_RAX_OFFSET], rax  ; count before, for the result
    mov r12, [rbx + IRQ_FRAME_RSI_OFFSET]
    xor r15d, r15d
.sys_writev_pipe_iov:
    cmp r15, r14
    jae .sys_writev_pipe_done
    mov rsi, [r12]
    mov rcx, [r12 + 8]
.sys_writev_pipe_byte:
    test rcx, rcx
    jz .sys_writev_pipe_next
    mov eax, [r13 + LINUX_PIPE_COUNT_OFFSET]
    cmp eax, LINUX_PIPE_CAPACITY
    jae .sys_writev_pipe_done
    mov edx, [r13 + LINUX_PIPE_HEAD_OFFSET]
    add edx, eax
    and edx, LINUX_PIPE_CAPACITY - 1
    movzx eax, byte [rsi]
    mov [r13 + rdx], al
    inc dword [r13 + LINUX_PIPE_COUNT_OFFSET]
    inc rsi
    dec rcx
    jmp .sys_writev_pipe_byte
.sys_writev_pipe_next:
    add r12, LINUX_IOVEC_SIZE
    inc r15
    jmp .sys_writev_pipe_iov
.sys_writev_pipe_done:
    mov eax, [r13 + LINUX_PIPE_COUNT_OFFSET]
    sub rax, [rbx + IRQ_FRAME_RAX_OFFSET]
    mov [rbx + IRQ_FRAME_RAX_OFFSET], rax
    xor eax, eax
    jmp .user_exit_return
.sys_writev_zero:
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], 0
    xor eax, eax
    jmp .user_exit_return
.sys_writev_efault:
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], -LINUX_EFAULT
    xor eax, eax
    jmp .user_exit_return

.sys_rt_sigaction:
    ; M241: record per-signal actions (delivery is a later milestone).
    ; The old action is copied out before the new one is installed.
    cmp qword [rbx + IRQ_FRAME_R10_OFFSET], LINUX_SIGSET_SIZE
    jne .sys_signal_einval
    mov r13, [rbx + IRQ_FRAME_RDI_OFFSET]
    lea rax, [r13 - 1]
    cmp rax, LINUX_NSIG
    jae .sys_signal_einval
    mov r14, [rbx + IRQ_FRAME_RSI_OFFSET]
    test r14, r14
    jz .sys_sigaction_no_act
    cmp r13, LINUX_SIGKILL
    je .sys_signal_einval
    cmp r13, LINUX_SIGSTOP
    je .sys_signal_einval
    mov rdi, r14
    mov esi, LINUX_SIGACTION_SIZE
    call kernel_user_range_readable
    test eax, eax
    jz .sys_signal_efault
.sys_sigaction_no_act:
    mov r15, [rbx + IRQ_FRAME_RDX_OFFSET]
    test r15, r15
    jz .sys_sigaction_no_oact
    mov rdi, r15
    mov esi, LINUX_SIGACTION_SIZE
    call kernel_user_range_writable
    test eax, eax
    jz .sys_signal_efault
.sys_sigaction_no_oact:
    lea r12, [rel kernel_user_sigactions]
    lea rax, [r13 - 1]
    shl rax, 5
    add r12, rax
    test r15, r15
    jz .sys_sigaction_install
    mov rax, [r12]
    mov [r15], rax
    mov rax, [r12 + 8]
    mov [r15 + 8], rax
    mov rax, [r12 + 16]
    mov [r15 + 16], rax
    mov rax, [r12 + 24]
    mov [r15 + 24], rax
.sys_sigaction_install:
    test r14, r14
    jz .sys_ret_zero
    mov rax, [r14]
    mov [r12], rax
    mov rax, [r14 + 8]
    mov [r12 + 8], rax
    mov rax, [r14 + 16]
    mov [r12 + 16], rax
    mov rax, [r14 + 24]
    mov [r12 + 24], rax
    jmp .sys_ret_zero

.sys_rt_sigprocmask:
    ; M241: track the blocked-signal mask. SIGKILL/SIGSTOP stay unblockable.
    cmp qword [rbx + IRQ_FRAME_R10_OFFSET], LINUX_SIGSET_SIZE
    jne .sys_signal_einval
    mov r14, [rbx + IRQ_FRAME_RSI_OFFSET]
    mov r15, [rbx + IRQ_FRAME_RDX_OFFSET]
    test r14, r14
    jz .sys_sigprocmask_how_ok
    cmp qword [rbx + IRQ_FRAME_RDI_OFFSET], LINUX_SIG_SETMASK
    ja .sys_signal_einval
    mov rdi, r14
    mov esi, LINUX_SIGSET_SIZE
    call kernel_user_range_readable
    test eax, eax
    jz .sys_signal_efault
.sys_sigprocmask_how_ok:
    test r15, r15
    jz .sys_sigprocmask_apply
    mov rdi, r15
    mov esi, LINUX_SIGSET_SIZE
    call kernel_user_range_writable
    test eax, eax
    jz .sys_signal_efault
    mov rax, [rel kernel_user_sigmask]
    mov [r15], rax
.sys_sigprocmask_apply:
    test r14, r14
    jz .sys_ret_zero
    mov rax, [r14]
    mov rcx, ~LINUX_UNBLOCKABLE_MASK
    and rax, rcx
    mov rdx, [rel kernel_user_sigmask]
    mov rcx, [rbx + IRQ_FRAME_RDI_OFFSET]
    cmp rcx, LINUX_SIG_BLOCK
    jne .sys_sigprocmask_not_block
    or rdx, rax
    jmp .sys_sigprocmask_store
.sys_sigprocmask_not_block:
    cmp rcx, LINUX_SIG_UNBLOCK
    jne .sys_sigprocmask_set
    not rax
    and rdx, rax
    jmp .sys_sigprocmask_store
.sys_sigprocmask_set:
    mov rdx, rax
.sys_sigprocmask_store:
    mov [rel kernel_user_sigmask], rdx
    jmp .sys_ret_zero
.sys_signal_einval:
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], -LINUX_EINVAL
    xor eax, eax
    jmp .user_exit_return
.sys_signal_efault:
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], -LINUX_EFAULT
    xor eax, eax
    jmp .user_exit_return

.sys_clock_nanosleep:
    ; M257: clock_nanosleep(clock, flags, req, rem). A relative request
    ; reuses the nanosleep spin; TIMER_ABSTIME spins until the clock reaches
    ; req (REALTIME deadlines subtract the RTC boot epoch first).
    mov rax, [rbx + IRQ_FRAME_RDI_OFFSET]
    cmp rax, LINUX_CLOCK_REALTIME
    je .sys_cns_clock_ok
    cmp rax, LINUX_CLOCK_MONOTONIC
    je .sys_cns_clock_ok
    cmp rax, LINUX_CLOCK_MONOTONIC_RAW
    je .sys_cns_clock_ok
    cmp rax, LINUX_CLOCK_BOOTTIME
    jne .sys_signal_einval
.sys_cns_clock_ok:
    mov rax, [rbx + IRQ_FRAME_RSI_OFFSET]
    test rax, ~LINUX_TIMER_ABSTIME
    jnz .sys_signal_einval
    test rax, rax
    jnz .sys_cns_absolute
    mov rax, [rbx + IRQ_FRAME_RDX_OFFSET]
    mov [rbx + IRQ_FRAME_RDI_OFFSET], rax
    jmp .sys_nanosleep
.sys_cns_absolute:
    mov rdi, [rbx + IRQ_FRAME_RDX_OFFSET]
    mov esi, 16
    call kernel_user_range_readable
    test eax, eax
    jz .sys_signal_efault
    mov rdi, [rbx + IRQ_FRAME_RDX_OFFSET]
    mov r13, [rdi]
    mov r14, [rdi + 8]
    test r13, r13
    js .sys_signal_einval
    cmp r14, LINUX_NSEC_PER_SEC
    jae .sys_signal_einval
    mov r15, [rel kernel_tsc_hz]
    test r15, r15
    jz .sys_signal_einval
    cmp qword [rbx + IRQ_FRAME_RDI_OFFSET], LINUX_CLOCK_REALTIME
    jne .sys_cns_bound
    sub r13, [rel kernel_boot_epoch_seconds]
    jb .sys_ret_zero                 ; deadline before boot: already passed
.sys_cns_bound:
    cmp r13, LINUX_SLEEP_MAX_SECONDS
    ja .sys_signal_einval
    mov rax, r13
    mov ecx, LINUX_NSEC_PER_SEC
    mul rcx
    add rax, r14
    mul r15
    div rcx                          ; RAX = deadline in TSC ticks since base
    add rax, [rel kernel_tsc_base]
    mov r13, rax
    jmp .sys_nanosleep_spin

.sys_nanosleep:
    ; M242: sleep by spinning on the calibrated TSC. There is one user
    ; process and no user scheduler yet, so nothing else could run anyway;
    ; interrupts stay masked as for every system call (SFMASK).
    mov rdi, [rbx + IRQ_FRAME_RDI_OFFSET]
    mov esi, 16
    call kernel_user_range_readable
    test eax, eax
    jz .sys_signal_efault
    mov rdi, [rbx + IRQ_FRAME_RDI_OFFSET]
    mov r13, [rdi]                   ; tv_sec
    mov r14, [rdi + 8]               ; tv_nsec
    cmp r13, LINUX_SLEEP_MAX_SECONDS
    ja .sys_signal_einval            ; also rejects negative seconds
    cmp r14, LINUX_NSEC_PER_SEC
    jae .sys_signal_einval           ; also rejects negative nanoseconds
    mov r15, [rel kernel_tsc_hz]
    test r15, r15
    jz .sys_signal_einval
    mov rax, r13
    mov ecx, LINUX_NSEC_PER_SEC
    mul rcx
    add rax, r14                     ; RAX = requested nanoseconds (< 2^60)
    mul r15
    div rcx                          ; RAX = TSC ticks to wait
    mov r13, rax
    rdtsc
    shl rdx, 32
    or rax, rdx
    add r13, rax                     ; R13 = deadline
.sys_nanosleep_spin:
    pause
    rdtsc
    shl rdx, 32
    or rax, rdx
    cmp rax, r13
    jb .sys_nanosleep_spin
    jmp .sys_ret_zero

.sys_ioctl:
    ; fd and cmd are Linux unsigned-int syscall arguments.
    ; M240/M283: fds 0-2 are a serial terminal, matching fstat (M246):
    ; TCGETS/TCSETS* read and replace a stored termios (sane defaults),
    ; TIOCGWINSZ reports 24x80 and TIOCGPGRP group 1. Other requests are
    ; -ENOTTY, any other fd -EBADF. M286: pipes are not terminals.
    mov edi, [rbx + IRQ_FRAME_RDI_OFFSET]
    call kernel_user_fd_state
    test eax, eax
    jz .sys_ret_ebadf
    and eax, LINUX_FD_TYPE_MASK
    cmp eax, LINUX_FD_CONSOLE
    jne .sys_ioctl_pipe
    mov eax, [rbx + IRQ_FRAME_RSI_OFFSET]
    mov r13, [rbx + IRQ_FRAME_RDX_OFFSET]
    cmp eax, LINUX_TCGETS
    je .sys_ioctl_tcgets
    cmp eax, LINUX_TIOCGWINSZ
    je .sys_ioctl_winsize
    cmp eax, LINUX_TIOCGPGRP
    je .sys_ioctl_pgrp
    cmp eax, LINUX_TIOCGSID
    je .sys_ioctl_pgrp
    cmp eax, LINUX_FIONREAD
    je .sys_ioctl_fionread
    cmp eax, LINUX_TIOCSWINSZ
    je .sys_ioctl_set_winsize
    cmp eax, LINUX_TIOCSPGRP
    je .sys_ioctl_set_pgrp
    cmp eax, LINUX_TCSETS
    jb .sys_ioctl_notty
    cmp eax, LINUX_TCSETSF
    ja .sys_ioctl_notty
    mov rdi, r13
    mov esi, LINUX_TERMIOS_SIZE
    call kernel_user_range_readable
    test eax, eax
    jz .sys_misc_efault
    mov rsi, r13
    lea rdi, [rel kernel_user_termios]
    mov ecx, LINUX_TERMIOS_SIZE
    cld
    rep movsb
    mov byte [rel kernel_user_termios_set], 1
    jmp .sys_ret_zero
.sys_ioctl_tcgets:
    mov rdi, r13
    mov esi, LINUX_TERMIOS_SIZE
    call kernel_user_range_writable
    test eax, eax
    jz .sys_misc_efault
    lea rsi, [rel kernel_user_termios]
    lea rax, [rel kernel_user_termios_default]
    cmp byte [rel kernel_user_termios_set], 0
    cmove rsi, rax
    mov rdi, r13
    mov ecx, LINUX_TERMIOS_SIZE
    cld
    rep movsb
    jmp .sys_ret_zero
.sys_ioctl_winsize:
    mov rdi, r13
    mov esi, LINUX_WINSIZE_SIZE
    call kernel_user_range_writable
    test eax, eax
    jz .sys_misc_efault
    cmp byte [rel kernel_user_winsize_set], 0
    jne .sys_ioctl_winsize_stored
    mov word [r13], LINUX_CONSOLE_ROWS
    mov word [r13 + 2], LINUX_CONSOLE_COLS
    mov dword [r13 + 4], 0
    jmp .sys_ret_zero
.sys_ioctl_winsize_stored:
    mov rax, [rel kernel_user_winsize]
    mov [r13], rax
    jmp .sys_ret_zero
.sys_ioctl_set_winsize:
    ; M284: TIOCSWINSZ stores the size as given; TIOCSPGRP accepts the one
    ; group (1) and refuses others (-EPERM, not in the session); TIOCGSID
    ; reports session 1; FIONREAD reports no pending input.
    mov rdi, r13
    mov esi, LINUX_WINSIZE_SIZE
    call kernel_user_range_readable
    test eax, eax
    jz .sys_misc_efault
    mov rax, [r13]
    mov [rel kernel_user_winsize], rax
    mov byte [rel kernel_user_winsize_set], 1
    jmp .sys_ret_zero
.sys_ioctl_set_pgrp:
    mov rdi, r13
    mov esi, 4
    call kernel_user_range_readable
    test eax, eax
    jz .sys_misc_efault
    mov eax, [r13]
    test eax, eax
    js .sys_dup_einval
    cmp eax, LINUX_INIT_PID
    je .sys_ret_zero
    jmp .sys_getrlimit_eperm
.sys_ioctl_fionread:
    mov rdi, r13
    mov esi, 4
    call kernel_user_range_writable
    test eax, eax
    jz .sys_misc_efault
    mov dword [r13], 0
    jmp .sys_ret_zero
.sys_ioctl_pgrp:
    mov rdi, r13
    mov esi, 4
    call kernel_user_range_writable
    test eax, eax
    jz .sys_misc_efault
    mov dword [r13], LINUX_INIT_PID
    jmp .sys_ret_zero
.sys_ioctl_pipe:
    ; M287: FIONREAD on a pipe end counts its buffered bytes. A directory
    ; descriptor is not a pipe and receives the ordinary non-terminal error.
    test eax, LINUX_FD_EVENTFD
    jnz .sys_ioctl_notty
    test eax, LINUX_FD_PIPE_READ | LINUX_FD_PIPE_WRITE
    jz .sys_ioctl_notty
    cmp dword [rbx + IRQ_FRAME_RSI_OFFSET], LINUX_FIONREAD
    jne .sys_ioctl_notty
    and eax, LINUX_FD_PIPE_INDEX_MASK
    imul eax, eax, LINUX_PIPE_SIZE
    lea r14, [rel kernel_user_pipes]
    add r14, rax
    mov r13, [rbx + IRQ_FRAME_RDX_OFFSET]
    mov rdi, r13
    mov esi, 4
    call kernel_user_range_writable
    test eax, eax
    jz .sys_misc_efault
    mov eax, [r14 + LINUX_PIPE_COUNT_OFFSET]
    mov [r13], eax
    jmp .sys_ret_zero
.sys_ioctl_notty:
    mov qword [rbx + IRQ_FRAME_RAX_OFFSET], -LINUX_ENOTTY
    xor eax, eax
    jmp .user_exit_return

.sys_exit:
    ; Restore the kernel FS base if the process changed it (M233).
    cmp byte [rel kernel_user_fs_saved], 0
    je .sys_exit_fs_done
    mov ecx, LINUX_MSR_FS_BASE
    mov eax, [rel kernel_user_saved_fs_base]
    mov edx, [rel kernel_user_saved_fs_base + 4]
    wrmsr
    mov byte [rel kernel_user_fs_saved], 0
.sys_exit_fs_done:
    ; exit/exit_group(status): Linux reports only the low 8 bits.
    movzx eax, byte [rbx + IRQ_FRAME_RDI_OFFSET]
    mov [rbx + IRQ_FRAME_RDI_OFFSET], rax
.user_exit_accept:

    ; IRETQ first leaves interrupt context. Root restoration and root-set
    ; mutation happen later in kernel_user_exit_return on the TSS RSP0 stack.
    mov rax, [rbx + IRQ_FRAME_RDI_OFFSET]
    mov [rel kernel_user_exit_status], rax
    mov qword [rbx + IRQ_FRAME_CS_OFFSET], BSP_KERNEL_CS_SELECTOR
    ; A CPL0 IRETQ target needs a CPL0 stack: keep the user SS/RSP and the
    ; CPU raises #GP(0x18). Resume on the TSS.RSP0 stack top just above this
    ; frame, with the kernel data selector.
    mov qword [rbx + IRQ_FRAME_SS_OFFSET], BSP_KERNEL_DS_SELECTOR
    lea rax, [rbx + IRQ_FRAME_SS_OFFSET + 8]
    mov [rbx + IRQ_FRAME_RSP_OFFSET], rax
    lea rax, [rel kernel_user_exit_return]
    mov [rbx + IRQ_FRAME_RIP_OFFSET], rax
    mov qword [rbx + IRQ_FRAME_RFLAGS_OFFSET], 2
    xor eax, eax
    jmp .user_exit_return
.user_exit_invalid:
    mov eax, 1
.user_exit_return:
    add rsp, 8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.user_exit_invalid_nostack:
    mov eax, 1
    ret

section .rdata progbits alloc noexec nowrite align=8
align 8, db 0
kernel_user_init_task_identity:
    dd LINUX_INIT_PID, LINUX_INIT_PID, 0, LINUX_INIT_PID, LINUX_INIT_PID
    align 8, db 0
kernel_user_termios_default:
    ; M283: sane serial-terminal termios (iflag, oflag, cflag, lflag, line, c_cc[19]).
    dd 0x500, 0x5, 0xBF, 0x8A3B
    db 0
    db 0x3, 0x1c, 0x7f, 0x15, 0x4, 0x0, 0x1, 0x0, 0x11, 0x13, 0x1a, 0x0, 0x12, 0xf, 0x17, 0x16, 0x0, 0x0, 0x0
    align 8, db 0
kernel_user_comm_default: db "init", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
%macro UTSNAME_FIELD 1
%%start:
    db %1
    times (LINUX_UTSNAME_FIELD - ($ - %%start)) db 0
%endmacro
; M232 struct utsname: sysname, nodename, release, version, machine, domainname.
kernel_utsname_template:
    UTSNAME_FIELD 'Linux'
    UTSNAME_FIELD 'project-assembly'
    UTSNAME_FIELD '6.1.0-project-assembly'
    UTSNAME_FIELD '#1 Project Assembly'
    UTSNAME_FIELD 'x86_64'
    UTSNAME_FIELD '(none)'
kernel_utsname_template_end:
%if (kernel_utsname_template_end - kernel_utsname_template) != LINUX_UTSNAME_SIZE
    %error "struct utsname template size changed"
%endif

title_text:
    db 'PROJECT ASSEMBLY', 0
status_text:
    db 'KERNEL ONLINE', 0
serial_kernel_start:
    db 'Project Assembly: kernel entry reached', 13, 10, 0
kernel_load_base_diagnostic:
    db 'Project Assembly: kernel load base (hex): ', 0
serial_user_descriptors_ready:
    db 'Project Assembly: ring-3 GDT descriptors, DPL3 exit gate and BSP TSS RSP0 stack verified', 13, 10, 0
serial_kernel_root_activated:
    db 'Project Assembly: CR3 handed off to sealed kernel root (PCID 0, full TLB flush); firmware root inactive', 13, 10, 0
serial_kernel_root_cr3:
    db 'Project Assembly: live CR3 (hex): ', 0
serial_kernel_root_walk_ready:
    db 'Project Assembly: kernel root self-walk via high direct map verified code RX, stack RW+NX, and root-table alias', 13, 10, 0
serial_kernel_root_isolation_ready:
    db 'Project Assembly: firmware root page and null page are not present in the live kernel root', 13, 10, 0
serial_kernel_elf64_plan_ready:
    db 'Project Assembly: ELF64 static executable load-plan validation passed; no user transition yet', 13, 10, 0
serial_kernel_elf64_plan_failed:
    db 'Project Assembly: ELF64 load-plan validation failed; status (hex): ', 0
serial_kernel_elf64_page_plan_ready:
    db 'Project Assembly: ELF64 page-granular mapping plan passed; ELF segment pages not mapped yet', 13, 10, 0
serial_kernel_elf64_page_plan_failed:
    db 'Project Assembly: ELF64 page-plan preparation failed; status (hex): ', 0
serial_ext4_namespace_ready:
    db 'Project Assembly: ext4 namespace loaded, unique inodes (hex): ', 0
serial_ext4_directories_deferred:
    db 'Project Assembly: ext4 original directory backing deferred at mount; symlink backing also deferred', 13, 10, 0
serial_ext4_namespace_failed:
    db 'Project Assembly: ext4 namespace rejected, status (hex): ', 0
serial_kernel_elf64_backing_ready:
    db 'Project Assembly: ELF64 image pages allocated, verified, zeroed and populated; still supervisor-only', 13, 10, 0
serial_kernel_elf64_initial_stack_ready:
    db 'Project Assembly: ELF64 initial user stack frame verified: argc=1 argv[0]=hello envp=empty auxv=AT_PAGESZ,AT_ENTRY,AT_NULL RSP aligned', 13, 10, 0
serial_kernel_elf64_initial_stack_failed:
    db 'Project Assembly: ELF64 initial user stack frame preparation failed; status (hex): ', 0
serial_kernel_elf64_initial_stack_diag_stage:
    db 'Project Assembly: initial stack plan validation stage (hex): ', 0
serial_kernel_elf64_backing_failed:
    db 'Project Assembly: ELF64 physical backing population failed; status (hex): ', 0
serial_kernel_elf64_process_map_ready:
    db 'Project Assembly: ELF64 process root has verified supervisor direct-map and boot-continuity mappings plus user image and guarded stack; CPL3 smoke follows', 13, 10, 0
serial_kernel_elf64_user_stack_ready:
    db 'Project Assembly: ELF64 user stack verified as 16 KiB RW+NX with a non-present lower guard page and 16-byte-aligned top', 13, 10, 0
serial_kernel_elf64_cpl3_roundtrip_ready:
    db 'Project Assembly: ELF64 CPL3 entry and vector-0x80 exit returned to the kernel root; status 42 verified', 13, 10, 0
serial_kernel_elf64_user_hello_ready:
    db 'Project Assembly: ELF64 user fixture wrote hello, read ext4 /hello.txt, and exited with status 42', 13, 10, 0
serial_kernel_elf64_cpl3_roundtrip_failed:
    db 'Project Assembly: ELF64 CPL3 entry/exit transition failed; status (hex): ', 0
serial_kernel_elf64_process_map_failed:
    db 'Project Assembly: ELF64 private process-root mapping/teardown smoke failed; status (hex): ', 0
serial_address_space_build_substage:
    db 'Project Assembly: process supervisor address-space build substage (hex): ', 0
serial_process_build_info_flags:
    db 'Project Assembly: process supervisor build flags (hex): ', 0
serial_process_build_info_error:
    db 'Project Assembly: process supervisor build error (hex): ', 0
serial_process_direct_map_preflight_stage:
    db 'Project Assembly: process direct-map preflight stage (hex): ', 0
serial_process_direct_map_install_error:
    db 'Project Assembly: process direct-map install error (hex): ', 0
serial_kernel_elf64_process_map_diag_stage:
    db 'Project Assembly: M209 diagnostic stage: ', 0
serial_kernel_elf64_process_map_diag_segment:
    db 'Project Assembly: M209 diagnostic segment: ', 0
serial_kernel_elf64_process_map_diag_page:
    db 'Project Assembly: M209 diagnostic page: ', 0
serial_kernel_elf64_process_map_diag_error:
    db 'Project Assembly: M209 paging error: ', 0
serial_kernel_elf64_process_map_diag_va:
    db 'Project Assembly: M209 virtual address: ', 0
serial_kernel_elf64_process_map_diag_pa:
    db 'Project Assembly: M209 physical address: ', 0
serial_kernel_elf64_process_map_diag_space_error:
    db 'Project Assembly: M209 space last_error: ', 0
serial_kernel_elf64_process_map_diag_reclaimed:
    db 'Project Assembly: M209 reclaimed tables: ', 0
serial_kernel_elf64_process_map_diag_leaked:
    db 'Project Assembly: M209 leaked tables: ', 0
serial_kernel_elf64_process_map_diag_tables:
    db 'Project Assembly: M209 table journal count: ', 0
serial_breakpoint_exception_ready:
    db 'Project Assembly: recoverable breakpoint exception preserved all GPRs, RSP, and DF/IF RFLAGS through IRETQ', 13, 10, 0
serial_breakpoint_exception_failed:
    db 'Project Assembly: recoverable breakpoint exception smoke failed', 13, 10, 0
serial_kernel_root_walk_failed:
    db 'Project Assembly: kernel root self-walk failed; stage, VA, flags (hex): ', 0
serial_kernel_root_activation_failed:
    db 'Project Assembly: kernel-root CR3 activation failed; status (hex): ', 0
serial_irq_dispatch_smoke_ready:
    db 'Project Assembly: software interrupt vector 32 frame, error-code, IF-clear, dispatch, duplicate-registration, and IRET smoke passed', 13, 10, 0
serial_ap_init_ready:
    db 'Project Assembly: BSP INIT delivered to APIC ID: ', 0
serial_ap_init_skipped:
    db 'Project Assembly: no enabled AP candidate; INIT transport skipped', 13, 10, 0
serial_ap_init_complete:
    db 'Project Assembly: AP INIT startup gate complete', 13, 10, 0
serial_ap_init_failed:
    db 'Project Assembly: BSP AP INIT transport failed', 13, 10, 0
serial_ap_init_diag_target:
    db 'AP INIT target: ', 0
serial_ap_init_diag_stage:
    db 'AP INIT stage: ', 0
serial_ap_init_diag_status:
    db 'AP INIT status: ', 0
serial_apic_timer_ready:
    db 'Project Assembly: APIC timer ticks counted on serial for 1 s: ', 0
serial_apic_timer_failed:
    db 'Project Assembly: APIC timer failed to deliver ticks during the one-second test', 13, 10, 0
serial_tlb_ipi_ready:
    db 'Project Assembly: BSP TLB IPI vector delivered, validated, and EOI completed', 13, 10, 0
serial_tlb_ipi_failed:
    db 'Project Assembly: BSP TLB IPI transport or self-delivery failed', 13, 10, 0
serial_scheduler_ready:
    db 'Project Assembly: two kernel threads alternated output A-B-A-B', 13, 10, 0
serial_scheduler_failed:
    db 'Project Assembly: kernel scheduler initialization failed', 13, 10, 0
serial_irq_dispatch_smoke_failed:
    db 'Project Assembly: software interrupt vector 32 dispatch smoke failed', 13, 10, 0
serial_kernel_idle:
    db 'Project Assembly: kernel reached idle loop', 13, 10, 0
serial_kernel_halt:
    db 'Project Assembly: kernel halted during startup', 13, 10, 0
serial_cpu_discovery:
    db 'Project Assembly: CPU capability discovery complete', 13, 10, 0
serial_acpi_discovery:
    db 'Project Assembly: ACPI root tables validated', 13, 10, 0
serial_mcfg_discovery:
    db 'Project Assembly: PCIe ECAM allocation inventory complete; windows not mapped', 13, 10, 0
serial_mcfg_partial:
    db 'Project Assembly: PCIe ECAM inventory partial; invalid/overlapping or excess windows excluded', 13, 10, 0
serial_mcfg_empty:
    db 'Project Assembly: ACPI MCFG table has no valid ECAM windows', 13, 10, 0
serial_mcfg_invalid:
    db 'Project Assembly: ACPI MCFG table failed validation', 13, 10, 0
serial_mcfg_unavailable:
    db 'Project Assembly: ACPI MCFG table not present', 13, 10, 0
serial_pci_discovery:
    db 'Project Assembly: PCI configuration scan complete', 13, 10, 0
serial_nvme_found:
    db 'Project Assembly: NVMe controller found with a 64-bit memory BAR0', 13, 10, 0
serial_nvme_bar0:
    db 'Project Assembly: NVMe BAR0 physical address (hex): ', 0
serial_nvme_absent:
    db 'Project Assembly: no NVMe controller with a 64-bit memory BAR0 was found', 13, 10, 0
serial_nvme_claim_ready:
    db 'Project Assembly: NVMe BAR0 register pages claimed as exclusive UC MMIO; not mapped', 13, 10, 0
serial_nvme_claim_unavailable:
    db 'Project Assembly: NVMe BAR0 claim unavailable; registry/guard status (hex): ', 0
serial_nvme_claim_skipped:
    db 'Project Assembly: NVMe BAR0 claim skipped (no controller or no MMIO registry)', 13, 10, 0
serial_nvme_mapping_installed:
    db 'Project Assembly: NVMe BAR0 register and doorbell pages mapped UC in the private kernel root', 13, 10, 0
serial_nvme_mapping_unavailable:
    db 'Project Assembly: NVMe BAR0 register page mapping unavailable', 13, 10, 0
serial_nvme_cap:
    db 'Project Assembly: NVMe CAP (hex): ', 0
serial_nvme_vs:
    db 'Project Assembly: NVMe VS (hex): ', 0
serial_nvme_registers_ready:
    db 'Project Assembly: NVMe controller registers readable; version 1.0 or newer', 13, 10, 0
serial_nvme_enabled:
    db 'Project Assembly: NVMe controller enabled with a 16-entry admin queue pair', 13, 10, 0
serial_nvme_identify_ready:
    db 'Project Assembly: NVMe Identify Controller completed; model: ', 0
serial_nvme_admin_failed:
    db 'Project Assembly: NVMe admin bring-up failed', 13, 10, 0
serial_crlf:
    db 13, 10, 0
serial_nvme_io_queues_ready:
    db 'Project Assembly: NVMe I/O queue pair 1 created', 13, 10, 0
serial_nvme_lba0_read:
    db 'Project Assembly: NVMe read LBA 0 of namespace 1: ', 0
serial_nvme_write_verified:
    db 'Project Assembly: NVMe wrote LBA 1 and read it back identical', 13, 10, 0
nvme_write_pattern:
    db 'PA-NVME-WRITE-LBA1-VERIFY-0001', 13, 10
NVME_WRITE_PATTERN_BYTES equ $ - nvme_write_pattern
serial_ext4_superblock_ready:
    db 'Project Assembly: ext4 superblock valid on NVMe namespace 1; volume label: ', 0
serial_ext4_block_size:
    db '; block size (hex): ', 0
serial_ext4_superblock_invalid:
    db 'Project Assembly: NVMe namespace 1 has no valid ext4 superblock', 13, 10, 0
ext4_user_path:
    db '/hello.txt', 0
ext4_user_path_len equ $ - ext4_user_path - 1
serial_ext4_file_read:
    db 'Project Assembly: ext4 read /hello.txt: ', 0
serial_ext4_file_failed:
    db 'Project Assembly: ext4 /hello.txt read failed; stage (hex): ', 0
ext4_hello_name:
    db 'hello.txt'
ext4_hello_name_len equ $ - ext4_hello_name
serial_ext4_file_written:
    db 'Project Assembly: ext4 rewrote /hello.txt and read back: ', 0
serial_ext4_write_failed:
    db 'Project Assembly: ext4 /hello.txt write/readback failed', 13, 10, 0
ext4_new_text:
    db 'Overwritten in place by the Project Assembly OS.', 10
ext4_new_text_len equ $ - ext4_new_text
serial_syscall_ready:
    db 'Project Assembly: SYSCALL entry enabled (EFER.SCE, STAR, LSTAR, SFMASK)', 13, 10, 0
serial_user_exit_status:
    db 'Project Assembly: user process exited with status (hex): ', 0
serial_init_absent:
    db 'Project Assembly: init: no /init in the ext4 snapshot; skipped', 13, 10, 0
serial_init_exited:
    db 'Project Assembly: init: /init exited with status (hex): ', 0
serial_init_failed:
    db 'Project Assembly: init: /init could not be started; status (hex): ', 0
kernel_init_path:
    db '/init', 0
kernel_init_path_size equ $ - kernel_init_path
kernel_init_env_home:
    db 'HOME=/', 0
kernel_init_env_term:
    db 'TERM=linux', 0
serial_madt_discovery:
    db 'Project Assembly: MADT topology parsed', 13, 10, 0
serial_madt_invalid:
    db 'Project Assembly: MADT parse failed validation', 13, 10, 0
serial_madt_unavailable:
    db 'Project Assembly: MADT not present', 13, 10, 0
serial_fadt_discovery:
    db 'Project Assembly: FADT metadata parsed', 13, 10, 0
serial_fadt_invalid:
    db 'Project Assembly: FADT parse failed validation', 13, 10, 0
serial_fadt_unavailable:
    db 'Project Assembly: FADT not present', 13, 10, 0
serial_aml_complete:
    db 'Project Assembly: AML namespace inventory complete', 13, 10, 0
serial_aml_partial:
    db 'Project Assembly: AML namespace inventory partial or limited', 13, 10, 0
serial_aml_unavailable:
    db 'Project Assembly: no validated AML tables available', 13, 10, 0
serial_memory_map_complete:
    db 'Project Assembly: physical memory inventory complete', 13, 10, 0
serial_memory_map_partial:
    db 'Project Assembly: physical memory inventory partial or truncated', 13, 10, 0
serial_memory_map_unavailable:
    db 'Project Assembly: physical memory inventory unavailable', 13, 10, 0
serial_memory_usable_complete:
    db 'Project Assembly: physical memory candidate plan complete', 13, 10, 0
serial_memory_usable_unavailable:
    db 'Project Assembly: physical memory candidate plan unavailable', 13, 10, 0
serial_direct_map_planned:
    db 'Project Assembly: allocator-RAM direct-map layout planned; not installed', 13, 10, 0
serial_direct_map_plan_start:
    db 'Project Assembly: direct-map planning input range count (hex): ', 0
serial_direct_map_cache_verify_start:
    db 'Project Assembly: direct-map cache-policy verification starting', 13, 10, 0
serial_direct_map_cache_capture_failed:
    db 'Project Assembly: PAT/MTRR snapshot capture failed; error code (hex): ', 0
serial_direct_map_cache_validate_failed:
    db 'Project Assembly: effective WB range validation failed; error code (hex): ', 0
serial_direct_map_cache_failure_stage:
    db 'Project Assembly: cache validation failure stage (hex): ', 0
serial_direct_map_cache_inner_error:
    db 'Project Assembly: nested cache/address validation error (hex): ', 0
serial_acpi_discovery_start:
    db 'Project Assembly: ACPI discovery starting', 13, 10, 0
serial_paging_root_inventory_init_start:
    db 'Project Assembly: initial page-table root inventory initialization starting', 13, 10, 0
serial_direct_map_unavailable:
    db 'Project Assembly: allocator-RAM direct-map layout unavailable', 13, 10, 0
serial_direct_map_cache_verified:
    db 'Project Assembly: direct-map effective WB policy verified; mapping not installed', 13, 10, 0
serial_direct_map_cache_unavailable:
    db 'Project Assembly: direct-map cache policy unavailable; mapping remains disabled', 13, 10, 0
serial_boot_map_planned:
    db 'Project Assembly: kernel/boot/ACPI/framebuffer identity-map plan complete; not installed', 13, 10, 0
serial_boot_map_unavailable:
    db 'Project Assembly: boot-continuity identity-map plan unavailable', 13, 10, 0
serial_boot_map_plan_status:
    db 'Project Assembly: boot-map plan status (hex): ', 0
serial_boot_map_plan_stage:
    db 'Project Assembly: boot-map plan failure stage (hex): ', 0
serial_boot_map_helper_status:
    db 'Project Assembly: boot-map helper status (hex): ', 0
serial_boot_map_pages:
    db 'Project Assembly: boot-map planned pages (hex): ', 0
serial_boot_map_ranges:
    db 'Project Assembly: boot-map normalized ranges (hex): ', 0
serial_boot_map_table_pages:
    db 'Project Assembly: boot-map estimated table pages (hex): ', 0
serial_boot_map_framebuffer_base:
    db 'Project Assembly: GOP framebuffer base (hex): ', 0
serial_boot_map_framebuffer_size:
    db 'Project Assembly: GOP framebuffer size (hex): ', 0
serial_boot_map_descriptor_requested_type:
    db 'Project Assembly: requested descriptor type (hex): ', 0
serial_boot_map_descriptor_overlap_count:
    db 'Project Assembly: overlapping descriptor count (hex): ', 0
serial_boot_map_descriptor_candidate_type:
    db 'Project Assembly: overlapping descriptor type (hex): ', 0
serial_boot_map_descriptor_candidate_base:
    db 'Project Assembly: overlapping descriptor base (hex): ', 0
serial_boot_map_descriptor_candidate_length:
    db 'Project Assembly: overlapping descriptor length (hex): ', 0
serial_boot_map_descriptor_candidate_flags:
    db 'Project Assembly: overlapping descriptor flags (hex): ', 0
serial_paging_root_inventory_scanning:
    db 'Project Assembly: validating inherited page-table root inventory', 13, 10, 0
serial_paging_root_inventory_ready:
    db 'Project Assembly: complete inherited page-table root inventory sealed', 13, 10, 0
serial_paging_root_inventory_unavailable:
    db 'Project Assembly: page-table root inventory unavailable; MMIO stays disabled', 13, 10, 0
serial_mmio_registry_ready:
    db 'Project Assembly: empty MMIO ownership registry initialized', 13, 10, 0
serial_paging_smp_unavailable:
    db 'Project Assembly: SMP paging coordinator unavailable; allocator mutations and MMIO mappings remain disabled', 13, 10, 0
serial_paging_smp_init_failed:
    db 'Project Assembly: paging_smp_init status (hex): ', 0
serial_paging_smp_init_stage:
    db 'Project Assembly: paging_smp_init failure stage (hex): ', 0
serial_apic_probe_ready:
    db 'Project Assembly: BSP Local APIC mode and MADT identity verified; AP startup remains offline', 13, 10, 0
serial_apic_probe_unavailable:
    db 'Project Assembly: BSP APIC preflight unavailable; all application processors remain offline', 13, 10, 0
serial_lapic_ownership_ready:
    db 'Project Assembly: BSP Local APIC MMIO ownership preflight passed; page is not claimed or mapped', 13, 10, 0
serial_lapic_ownership_unavailable:
    db 'Project Assembly: BSP Local APIC MMIO ownership preflight unavailable; LAPIC access remains disabled', 13, 10, 0
serial_lapic_claim_ready:
    db 'Project Assembly: BSP Local APIC MMIO page exclusively claimed under the global alias guard; mapping remains disabled', 13, 10, 0
serial_lapic_claim_unavailable:
    db 'Project Assembly: BSP Local APIC MMIO claim unavailable; register mapping and access remain disabled', 13, 10, 0
serial_lapic_claim_skipped:
    db 'Project Assembly: BSP Local APIC MMIO claim skipped because ownership preflight did not pass', 13, 10, 0
serial_lapic_claim_fatal:
    db 'Project Assembly: fatal BSP Local APIC alias-guard END failure; halting with mutation lock retained', 13, 10, 0
serial_lapic_mapping_policy_ready:
    db 'Project Assembly: BSP Local APIC future RW/NX UC mapping policy authorized; no page-table entry installed', 13, 10, 0
serial_lapic_mapping_policy_unavailable:
    db 'Project Assembly: BSP Local APIC mapping policy proof unavailable; page remains claimed but unmapped', 13, 10, 0
serial_lapic_x2apic_no_mmio:
    db 'Project Assembly: x2APIC mode selected; legacy Local APIC MMIO page is not claimed or mapped', 13, 10, 0
serial_lapic_mapping_installed:
    db 'Project Assembly: BSP xAPIC page mapped RW/NX/UC in inactive kernel root, manifest refreshed, lifecycle ledger registered', 13, 10, 0
serial_lapic_mapping_unavailable:
    db 'Project Assembly: BSP xAPIC mapping unavailable; startup continues without LAPIC register access or timer delivery', 13, 10, 0
serial_lapic_mapping_fatal_locked:
    db 'Project Assembly: fatal BSP xAPIC mapping/manifest/guard failure; halting with mutation lock retained', 13, 10, 0
serial_mmio_registry_unavailable:
    db 'Project Assembly: MMIO ownership registry initialization failed', 13, 10, 0
serial_page_allocator_ready:
    db 'Project Assembly: physical page allocator metadata initialized', 13, 10, 0
serial_page_allocator_runtime_smoke_ready:
    db 'Project Assembly: physical page allocator allocate/release runtime smoke passed', 13, 10, 0
serial_page_allocator_runtime_smoke_failed:
    db 'Project Assembly: physical page allocator runtime smoke failed; stage (hex): ', 0
serial_ap_resource_runtime_smoke_ready:
    db 'Project Assembly: AP stack/CPU-local physical resource reservation runtime smoke passed', 13, 10, 0
serial_ap_resource_zero_gate_ready:
    db 'Project Assembly: AP resource zeroing rejected without a verified writable-WB access alias', 13, 10, 0
serial_ap_resource_runtime_smoke_failed:
    db 'Project Assembly: AP physical resource reservation runtime smoke failed; stage (hex): ', 0
serial_ap_startup_resources_reserved:
    db 'Project Assembly: AP startup resources reserved for APIC ID: ', 0
serial_ap_resource_batch_ready:
    db 'Project Assembly: AP startup resource reservations completed for enabled AP count: ', 0
serial_ap_startup_resource_pages:
    db 'Project Assembly: AP startup resource pages (stack, CPU-local): ', 13, 10, 0
serial_ap_startup_resources_skipped:
    db 'Project Assembly: no enabled AP candidate; AP startup resources skipped', 13, 10, 0
serial_ap_startup_resources_ready:
    db 'Project Assembly: AP startup resource reservation gate complete', 13, 10, 0
serial_ap_startup_resources_mapped_initialized:
    db 'Project Assembly: AP startup resources mapped and initialized for APIC ID: ', 0
serial_ap_startup_resources_map_skipped:
    db 'Project Assembly: no enabled AP candidate; AP resource mapping and initialization skipped', 13, 10, 0
serial_ap_startup_resources_map_gate_ready:
    db 'Project Assembly: AP startup resource mapping and initialization gate complete', 13, 10, 0
serial_ap_startup_resource_mapping_failed:
    db 'Project Assembly: AP startup resource mapping or initialization failed; stage (hex): ', 0
serial_ap_trampoline_ready:
    db 'Project Assembly: AP trampoline mailbox READY for APIC ID: ', 0
serial_ap_trampoline_arrived:
    db 'Project Assembly: AP passed local cache qualification and published ARRIVED for APIC ID: ', 0
serial_ap_scheduler_ready:
    db 'Project Assembly: AP-local scheduler context initialized offline for APIC ID: ', 0
serial_ap_scheduler_skipped:
    db 'Project Assembly: no enabled AP candidate; AP scheduler initialization skipped', 13, 10, 0
serial_ap_scheduler_idle_running:
    db 'Project Assembly: AP entered its local idle thread for APIC ID: ', 0
serial_ap_scheduler_idle_skipped:
    db 'Project Assembly: no enabled AP candidate; AP idle thread startup skipped', 13, 10, 0
serial_ap_online:
    db 'Project Assembly: AP admitted online with interrupts enabled for APIC ID: ', 0
serial_ap_online_skipped:
    db 'Project Assembly: no enabled AP candidate; online admission skipped', 13, 10, 0
serial_ap_online_failed:
    db 'Project Assembly: AP online admission failed; stage (hex): ', 0
serial_remote_tlb_ready:
    db 'Project Assembly: remote global TLB invalidation completed and AP acknowledged generation for APIC ID: ', 0
serial_remote_tlb_skipped:
    db 'Project Assembly: no enabled AP candidate; remote TLB invalidation skipped', 13, 10, 0
serial_remote_tlb_failed:
    db 'Project Assembly: remote TLB invalidation failed; status (hex): ', 0
serial_ap_timer_ready:
    db 'Project Assembly: AP-local APIC timer ticks observed for APIC ID: ', 0
serial_ap_timer_count:
    db 'Project Assembly: AP-local APIC timer tick count: ', 0
serial_ap_timer_skipped:
    db 'Project Assembly: no admitted AP; AP-local timer delivery skipped', 13, 10, 0
serial_ap_timer_failed:
    db 'Project Assembly: AP-local APIC timer delivery failed', 13, 10, 0
serial_ap_timer_error:
    db 'AP-local timer scheduler error: ', 0
serial_ap_timer_ticks:
    db 'AP-local timer ticks: ', 0
serial_ap_timer_mode:
    db 'APIC mode: ', 0
serial_ap_dispatch_ready:
    db 'Project Assembly: AP-local scheduler ran both threads for APIC ID: ', 0
serial_ap_scheduler_a_runs:
    db 'Project Assembly: AP-local scheduler thread A run count: ', 0
serial_ap_scheduler_b_runs:
    db 'Project Assembly: AP-local scheduler thread B run count: ', 0
serial_ap_scheduler_switches:
    db 'Project Assembly: AP-local scheduler switch count: ', 0
serial_ap_dispatch_skipped:
    db 'Project Assembly: no admitted AP; AP-local thread dispatch skipped', 13, 10, 0
serial_ap_trampoline_arrived_skipped:
    db 'Project Assembly: no enabled AP candidate; AP entry launch skipped', 13, 10, 0
serial_ap_trampoline_sipi_failed:
    db 'Project Assembly: AP SIPI transport failed; status (hex): ', 0
serial_ap_trampoline_arrival_failed:
    db 'Project Assembly: AP failed to publish a valid ARRIVED record; stage and state diagnostics (hex): ', 0
serial_ap_trampoline_skipped:
    db 'Project Assembly: no enabled AP candidate; AP trampoline preparation skipped', 13, 10, 0
serial_ap_trampoline_failed:
    db 'Project Assembly: AP resource binding or trampoline preparation failed; bind/preparation status (hex): ', 0
serial_ap_trampoline_mailbox_state:
    db 'Project Assembly: AP trampoline mailbox state before/after prepare (hex): ', 0
serial_ap_startup_map_transaction_state:
    db 'Project Assembly: AP map transaction state/stack/local progress (hex): ', 0
serial_ap_startup_init_stage:
    db 'Project Assembly: AP resource initialization stage (hex): ', 0
serial_ap_startup_init_ranges:
    db 'Project Assembly: AP init active-info/stack base/top/input base/bytes (hex): ', 0
serial_ap_startup_init_pte:
    db 'Project Assembly: AP init alias effective-flags/page-size/leaf-entry/active-flags/efer (hex): ', 0
serial_ap_startup_init_registry:
    db 'Project Assembly: AP init registry count/capacity/generation/row VA/PA/pages/owner/flags/aliases/physical bases (hex): ', 0
serial_ap_startup_init_last_error:
    db 'Project Assembly: AP access registry last_error (hex): ', 0
serial_ap_startup_init_row1:
    db 'Project Assembly: AP registry row 1 VA/PA/pages/owner/flags (hex): ', 0
serial_ap_startup_init_owner_rows:
    db 'Project Assembly: AP allocator owner rows overlapping CPU-local physical extent (hex): ', 0
serial_ap_startup_init_row:
    db 'Project Assembly: AP init current row index/VA/PA/pages/owner/flags (hex): ', 0
serial_ap_startup_resources_failed:
    db 'Project Assembly: AP startup resource reservation failed; stage (hex): ', 0
serial_ap_resource_diag:
    db 'AP resource state/error/stack-bytes/local-bytes/stack-pages/local-pages/allocator-error/free-pages/free-ranges: ', 0
serial_page_allocator_unavailable:
    db 'Project Assembly: physical page allocator metadata unavailable', 13, 10, 0
serial_page_access_ready:
    db 'Project Assembly: verified page-access registry initialized; no mappings yet', 13, 10, 0
serial_page_access_unavailable:
    db 'Project Assembly: verified page-access registry unavailable', 13, 10, 0
serial_paging_space_active_root_rejected:
    db 'Project Assembly: inactive address-space initialization rejected the active CR3 root without touching mapping storage', 13, 10, 0
serial_paging_space_active_root_failed:
    db 'Project Assembly: active-root rejection smoke failed; stage (hex): ', 0
serial_allocator_inactive_root_ready:
    db 'Project Assembly: allocator-owned empty inactive root registered with an empty mapping ledger; not activation-ready', 13, 10, 0
serial_allocator_inactive_root_failed:
    db 'Project Assembly: allocator-owned inactive-root bootstrap failed; stage (hex): ', 0
serial_allocator_inactive_mapping_ready:
    db 'Project Assembly: inactive-root two-range mapping smoke completed with verified allocator ownership; not activation-ready', 13, 10, 0
serial_allocator_inactive_multi_mapping_ready:
    db 'Project Assembly: four allocator-owned pages mapped as two disjoint 2-page inactive-root ledger ranges with a one-page hole; not activation-ready', 13, 10, 0
serial_allocator_inactive_unmap_ready:
    db 'Project Assembly: first disjoint mapping range fully unmapped while second survived; both ranges then removed; shared tables reclaimed; data pages and inactive root retained', 13, 10, 0
serial_allocator_inactive_user_permissions_ready:
    db 'Project Assembly: private inactive root verified user RX and RW+NX page permissions; root remains inactive', 13, 10, 0
serial_address_space_build_ready:
    db 'Project Assembly: allocator-RAM direct map and boot-continuity mappings installed, ledger-registered, and sealed in private inactive root; page-access registry verified; root not activated', 13, 10, 0
serial_address_space_activation_ready:
    db 'Project Assembly: software activation-readiness preconditions passed; paging-space metadata sealed; PCID 0 flush required; candidate root remains inactive', 13, 10, 0
serial_kernel_root_inventory_preflight_ready:
    db 'Project Assembly: kernel-active root inventory handoff preflight passed; firmware root remains active', 13, 10, 0
serial_kernel_root_inventory_preflight_failed:
    db 'Project Assembly: kernel-active root inventory handoff preflight failed; status and root-set generation (hex): ', 0
serial_address_space_activation_failed:
    db 'Project Assembly: software activation-readiness gate failed; error, report flags, root, space generation, allocator generation, required CR3 flush, PCID, stage (hex): ', 0
serial_address_space_build_failed:
    db 'Project Assembly: inactive address-space build, ledger, access-registry, or seal failed; build status, build error, boot error, plan stage, plan error, install error, inner paging error, range, failed PA, committed, expected, range base, range length, owner, map flags, context install-info ptr, install-info address, context plan ptr, plan-info address, context ranges ptr, ranges address, plan range count, plan total pages, install flags, install root, build stage, ledger range/error, space error/count, owner validator detail/PA/owner/flags (hex): ', 0
serial_allocator_inactive_mapping_failed:
    db 'Project Assembly: inactive-root user mapping smoke failed; stage (hex): ', 0
serial_paging_context_ready:
    db 'Project Assembly: active x86-64 paging context captured; walking is resolver-gated', 13, 10, 0
serial_paging_context_unavailable:
    db 'Project Assembly: active paging context could not be validated', 13, 10, 0
serial_paging_resolver_ready:
    db 'Project Assembly: UEFI resolver verified kernel BSS translation', 13, 10, 0
serial_paging_resolver_unavailable:
    db 'Project Assembly: trusted UEFI identity resolver unavailable; paging inspection remains disabled', 13, 10, 0
serial_paging_resolver_table_denied:
    db 'Project Assembly: UEFI identity resolver rejected a page-table physical page', 13, 10, 0
serial_paging_resolver_diag_stage:
    db 'Project Assembly: resolver failure stage (hex): ', 0
serial_paging_resolver_diag_page:
    db 'Project Assembly: requested page-table PA (hex): ', 0
serial_paging_resolver_diag_descriptor_type:
    db 'Project Assembly: last descriptor type (hex): ', 0
serial_paging_resolver_diag_descriptor_attributes:
    db 'Project Assembly: last descriptor attributes (hex): ', 0
serial_paging_resolver_diag_cover_found:
    db 'Project Assembly: matching page descriptor found (hex): ', 0
serial_paging_resolver_diag_cover_type:
    db 'Project Assembly: matching descriptor type (hex): ', 0
serial_paging_resolver_diag_cover_attributes:
    db 'Project Assembly: matching descriptor attributes (hex): ', 0
serial_paging_resolver_walk_not_present:
    db 'Project Assembly: initial page-table walk found a non-present entry', 13, 10, 0
serial_paging_resolver_walk_reserved:
    db 'Project Assembly: initial page-table walk found reserved address bits', 13, 10, 0
serial_paging_resolver_walk_alignment:
    db 'Project Assembly: initial page-table walk received an unaligned table alias', 13, 10, 0
serial_paging_resolver_walk_unsupported:
    db 'Project Assembly: initial page-table walk rejected paging context metadata', 13, 10, 0
serial_paging_resolver_walk_unknown:
    db 'Project Assembly: initial page-table walk failed with another paging error', 13, 10, 0
serial_paging_resolver_translation_mismatch:
    db 'Project Assembly: kernel BSS translation is not identity-mapped', 13, 10, 0
serial_paging_resolver_leaf_not_present:
    db 'Project Assembly: kernel BSS translation is not present', 13, 10, 0
serial_paging_resolver_user_accessible:
    db 'Project Assembly: kernel BSS identity mapping is user-accessible', 13, 10, 0

; 8 rows per uppercase ASCII letter A-Z. Bit 7 is the leftmost pixel.
font8x8:
    db 0x18,0x24,0x42,0x7E,0x42,0x42,0x42,0x00 ; A
    db 0x7C,0x42,0x42,0x7C,0x42,0x42,0x7C,0x00 ; B
    db 0x3C,0x42,0x40,0x40,0x40,0x42,0x3C,0x00 ; C
    db 0x78,0x44,0x42,0x42,0x42,0x44,0x78,0x00 ; D
    db 0x7E,0x40,0x40,0x7C,0x40,0x40,0x7E,0x00 ; E
    db 0x7E,0x40,0x40,0x7C,0x40,0x40,0x40,0x00 ; F
    db 0x3C,0x42,0x40,0x4E,0x42,0x42,0x3C,0x00 ; G
    db 0x42,0x42,0x42,0x7E,0x42,0x42,0x42,0x00 ; H
    db 0x3E,0x08,0x08,0x08,0x08,0x08,0x3E,0x00 ; I
    db 0x1E,0x04,0x04,0x04,0x44,0x44,0x38,0x00 ; J
    db 0x42,0x44,0x48,0x70,0x48,0x44,0x42,0x00 ; K
    db 0x40,0x40,0x40,0x40,0x40,0x40,0x7E,0x00 ; L
    db 0x42,0x66,0x5A,0x5A,0x42,0x42,0x42,0x00 ; M
    db 0x42,0x62,0x52,0x4A,0x46,0x42,0x42,0x00 ; N
    db 0x3C,0x42,0x42,0x42,0x42,0x42,0x3C,0x00 ; O
    db 0x7C,0x42,0x42,0x7C,0x40,0x40,0x40,0x00 ; P
    db 0x3C,0x42,0x42,0x42,0x4A,0x44,0x3A,0x00 ; Q
    db 0x7C,0x42,0x42,0x7C,0x48,0x44,0x42,0x00 ; R
    db 0x3C,0x42,0x40,0x3C,0x02,0x42,0x3C,0x00 ; S
    db 0x7F,0x08,0x08,0x08,0x08,0x08,0x08,0x00 ; T
    db 0x42,0x42,0x42,0x42,0x42,0x42,0x3C,0x00 ; U
    db 0x42,0x42,0x42,0x42,0x42,0x24,0x18,0x00 ; V
    db 0x42,0x42,0x42,0x5A,0x5A,0x66,0x42,0x00 ; W
    db 0x42,0x42,0x24,0x18,0x24,0x42,0x42,0x00 ; X
    db 0x41,0x41,0x22,0x14,0x08,0x08,0x08,0x00 ; Y
    db 0x7E,0x02,0x04,0x18,0x20,0x40,0x7E,0x00 ; Z

section .bss nobits alloc noexec write align=16
alignb 8
kernel_tsc_hz: resq 1
kernel_tsc_base: resq 1
kernel_boot_epoch_seconds: resq 1
; System-wide state that outlives a process: the console terminal, the UTS
; and time-zone settings, the reboot policy and the ext4 snapshot status.
kernel_user_winsize: resq 1
kernel_user_timezone: resq 1
kernel_user_termios_set: resb 1
kernel_user_winsize_set: resb 1
kernel_user_utsname_set: resb 1
kernel_user_cad_enabled: resb 1
kernel_user_snapshot_dirty: resb 1 ; 0 clean, 1 unsupported, 2 file data only
ext4_writeback_failed: resb 1
alignb 8
kernel_user_termios: resb LINUX_TERMIOS_SIZE
kernel_user_utsname: resb LINUX_UTSNAME_SIZE
; M470: the running process's address-space layout, set before it is entered.
alignb 8
kernel_user_heap_base: resq 1
kernel_user_heap_limit: resq 1
kernel_user_mmap_base: resq 1
kernel_user_mmap_limit: resq 1
kernel_user_stack_bytes: resq 1
kernel_user_image_segments: resd 1 ; leading plan segments from the executable
; M470: everything from here to kernel_user_process_state_end belongs to the
; running process. Zero encodes each Linux default, so a new process starts
; from a zeroed block after its predecessor's descriptors are released.
alignb 16
kernel_user_process_state_start:
kernel_user_saved_fs_base: resq 1
kernel_user_fs_saved: resb 1
alignb 8
kernel_user_clear_child_tid: resq 1
kernel_user_current_break: resq 1
kernel_user_mmap_next: resq 1
kernel_user_sigmask: resq 1
alignb 8
kernel_user_sigactions: resb (LINUX_NSIG * LINUX_SIGACTION_SIZE)
alignb 16
kernel_user_robust_list_head: resq 1
kernel_user_altstack_sp: resq 1
kernel_user_altstack_size: resq 1
kernel_user_altstack_set: resb 1
alignb 8
kernel_user_altstack_new_sp: resq 1
kernel_user_altstack_new_size: resq 1
kernel_user_altstack_new_flags: resd 1
kernel_user_umask_xor: resd 1
kernel_user_nice: resd 1
kernel_user_personality: resd 1
kernel_user_comm_set: resb 1
kernel_user_membarrier_registered: resb 1
kernel_user_sched_policy: resb 1
kernel_user_pdeathsig: resb 1
kernel_user_not_dumpable: resb 1
kernel_user_no_new_privs: resb 1
kernel_user_keepcaps: resb 1
kernel_user_child_subreaper: resb 1
kernel_user_thp_disable: resb 1
kernel_user_mempolicy: resb 1
alignb 8
kernel_user_timer_slack_xor: resq 1
; Private normalized legacy timestamp arguments, single bootstrap process.
kernel_user_timestamp_args: resq 4
alignb 8
kernel_user_comm: resb LINUX_TASK_COMM_LEN
kernel_user_fd_xor: resb LINUX_NOFILE_LIMIT
alignb 16
kernel_user_pipes: resb LINUX_PIPE_COUNT * LINUX_PIPE_SIZE
kernel_user_eventfds: resb LINUX_EVENTFD_COUNT * LINUX_EVENTFD_SIZE
alignb 16
kernel_user_ext4_files: resb LINUX_EXT4_FD_COUNT * LINUX_EXT4_FD_SIZE
kernel_user_cwd_node: resq 1 ; zero denotes root until first chdir
alignb 4
kernel_user_ioprio: resd 1
kernel_user_ids: resd 6
kernel_user_group_count: resd 1
kernel_user_groups: resd LINUX_GROUPS_CAPACITY
kernel_user_fsids: resd 2
kernel_user_rseq_ptr: resq 1
kernel_user_rseq_len: resd 1
kernel_user_rseq_sig: resd 1
kernel_user_cap_effective_dropped: resq 1
kernel_user_cap_permitted_dropped: resq 1
kernel_user_cap_inheritable: resq 1
alignb 16
kernel_user_process_state_end:
; M470: /init's argv, envp, layout and Linux entry-stack inputs.
alignb 8
kernel_init_argv: resq 3        ; M472: interpreter, argument, "/init"
kernel_init_interp_name: resq 1
kernel_init_interp_arg: resq 1
kernel_init_script: resb LINUX_BINPRM_BUF_SIZE
kernel_init_envp: resq 3
kernel_init_layout: resb ELF64_PROCESS_LAYOUT_size
alignb 8
kernel_init_exec_args: resb ELF64_EXEC_ARGS_size

alignb 8
kernel_irq_smoke_count:
    resq 1
alignb 8
kernel_apic_timer_ticks:
    resq 1
alignb 8
kernel_irq_smoke_frame_error:
    resq 1
alignb 16
paging_info_record:
    resb PAGING_INFO_size
alignb 16
paging_uefi_resolver_context:
    resb PAGING_UEFI_RESOLVER_CONTEXT_size
alignb 16
paging_bootstrap_result_record:
    resb PAGING_RESULT_size
alignb 16
cpu_info_record:
    resb CPU_INFO_size
alignb 16
acpi_info_record:
    resb ACPI_INFO_size
alignb 16
fadt_info_record:
    resb FADT_INFO_size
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
nvme_vs_value:
    resd 1
nvme_mapping_status:
    resd 1
nvme_mapping_begin_status:
    resd 1
nvme_mapping_commit_status:
    resd 1
nvme_mapping_refresh_status:
    resd 1
nvme_mapping_ledger_status:
    resd 1
nvme_mapping_end_status:
    resd 1
alignb 8
nvme_cap_value:
    resq 1
nvme_namespace_lba_count:
    resq 1
nvme_map_page_physical:
    resq 1
nvme_map_page_index:
    resd 1
ext4_block_size:
    resd 1
ext4_inodes_per_group:
    resd 1
ext4_inode_size:
    resd 1
ext4_desc_size:
    resd 1
ext4_lba_shift:
    resd 1
ext4_lbas_per_block:
    resd 1
ext4_inode_offset:
    resd 1
ext4_checksum_seed:
    resd 1
ext4_checksum_type:
    resb 1
alignb 8
ext4_inode_disk_block:
    resq 1
ext4_block_count:
    resq 1
ext4_inode_reader:
    resb EXT4_INODE_READER_size
alignb 8
ext4_read_cache_tags:
    resq EXT4_READ_CACHE_SLOTS
alignb 16
ext4_read_cache_data:
    resb EXT4_READ_CACHE_SLOTS * EXT4_READ_CACHE_SLOT_BYTES
alignb 8
ext4_namespace:
    resb EXT4_NAMESPACE_size
ext4_path_buffer:
    resb LINUX_PATH_MAX
ext4_path_scratch:
    resb 2 * LINUX_PATH_MAX
ext4_create_name:
    resb 256
alignb 4
ext4_create_name_length:
    resd 1
ext4_create_trailing:
    resb 1
ext4_symlink_target:
    resb LINUX_PATH_MAX
alignb 4
ext4_symlink_target_length:
    resd 1
alignb 4
ext4_snapshot_capacities:
    resd EXT4_CACHE_MAX_NODES
ext4_snapshot_dirty_rows:
    resb EXT4_CACHE_MAX_NODES
ext4_reclaim_protected:
    resb EXT4_CACHE_MAX_NODES
alignb 8
ext4_writeback_plan:
    resq 3 * (EXT4_CACHE_BYTES / 1024)
ext4_resize_plan:
    resq 2 * EXT4_CACHE_MAX_NODES
ext4_alloc_bitmap_block:
    resq 1
ext4_alloc_count:
    resd 1                             ; signed cumulative block delta
ext4_alloc_row:
    resd 1
ext4_alloc_leaf_block:
    resq 1
ext4_alloc_previous_leaf_block:
    resq 1
ext4_alloc_parent_block:
    resq 1
ext4_alloc_leaf_seed:
    resd 1
ext4_alloc_new_leaf:
    resb 1
ext4_alloc_leaf_collapsed:
    resb 1
alignb 8
ext4_read_index_blocks:
    resq 1364
ext4_alloc_index_blocks:
    resq 1364
ext4_release_blocks:
    resq EXT4_CACHE_BYTES / 4096 + 1364
ext4_alloc_leaf:
    resb EXT4_EXT_HEADER_SIZE + EXT4_EXTENT_ROOT_MAX * EXT4_EXTENT_SIZE
ext4_snapshot_free_blocks:
    resb EXT4_CACHE_BYTES / 1024
ext4_snapshot_plan_blocks:
    resb EXT4_CACHE_BYTES / 1024
alignb 8
ext4_namespace_physical:
    resq 1
ext4_hello_cached:
    resq 1
ext4_namespace_error:
    resd 1
ext4_namespace_sparse:
    resb 1
ext4_dir_stream_active:
    resb 1
alignb 4
ext4_dir_stream_logical:
    resd 1
alignb 4
ext4_inode_count:
    resd 1
ext4_dirent_has_filetype:
    resd 1
ext4_feature_ro_compat:
    resd 1
ext4_file_size:
    resd 1
ext4_file_inode_num:
    resd 1
ext4_file_inode_pending:
    resd 1
ext4_file_mode:
    resd 1
ext4_file_uid:
    resd 1
ext4_file_gid:
    resd 1
ext4_file_nlink:
    resd 1
alignb 8
ext4_file_blocks:
    resq 1
ext4_root_mode:
    resd 1
ext4_root_mode_pending:
    resd 1
ext4_root_uid:
    resd 1
ext4_root_gid:
    resd 1
ext4_root_nlink:
    resd 1
alignb 8
ext4_root_blocks:
    resq 1
nvme_io_sq_tail:
    resd 1
nvme_io_cq_head:
    resd 1
nvme_io_phase:
    resd 1
nvme_io_next_cid:
    resd 1
ext4_file_text:
    resb 64
alignb 8
ext4_file_block:
    resq 1
nvme_model_text:
    resb 48
alignb 4096
nvme_admin_sq:
    resb 4096
nvme_admin_cq:
    resb 4096
nvme_identify_buffer:
    resb 4096
nvme_io_sq:
    resb 4096
nvme_io_cq:
    resb 4096
nvme_read_buffer:
    resb 4096
ext4_gdt_block:
    resb 4096
ext4_inode_block:
    resb 4096
ext4_data_block:
    resb 4096
ext4_user_read_bounce:
    resb 4096
ext4_dir_stream_bounce:
    resb 4096
ext4_alloc_super:
    resb 4096
ext4_alloc_gdt:
    resb 4096
ext4_alloc_bitmap:
    resb 4096
ext4_alloc_external:
    resb 4096
ext4_alloc_previous_external:
    resb 4096
ext4_read_index_parent:
    resb 4096
ext4_alloc_parent:
    resb 4096
alignb 16
nvme_mapping_edit_context:
    resb PAGING_EDIT_CONTEXT_size
alignb 16
nvme_mapping_commit_context:
    resb PAGING_COMMIT_CONTEXT_size
alignb 16
nvme_mapping_plan:
    resb PAGING_EDIT_PLAN_size
alignb 16
nvme_mapping_request:
    resb PAGING_SPACE_MAP_REQUEST_size
nvme_guard_begin_status:
    resd 1
nvme_registry_claim_status:
    resd 1
nvme_mapping_authorization_status:
    resd 1
alignb 16
madt_info_record:
    resb MADT_INFO_size
alignb 16
apic_info_record:
    resb APIC_INFO_size
alignb 16
apic_startup_sequence_record:
    resb APIC_IPI_SEQUENCE_size
apic_init_transport_status:
    resd 1
apic_init_failure_stage:
    resd 1
remote_tlb_failure_status:
    resd 1
apic_init_target_id:
    resd 1
alignb 16
paging_smp_ipi_setup_status:
    resd 1
paging_smp_ipi_send_status:
    resd 1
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
lapic_ownership_status:
    resd 1
lapic_alias_guard_begin_status:
    resd 1
lapic_registry_claim_status:
    resd 1
lapic_alias_guard_end_status:
    resd 1
lapic_claim_status:
    resd 1
lapic_mapping_authorization_status:
    resd 1
lapic_cache_uc_status:
    resd 1
lapic_mapping_policy_status:
    resd 1
lapic_mapping_begin_status:
    resd 1
lapic_mapping_commit_status:
    resd 1
lapic_mapping_refresh_status:
    resd 1
lapic_mapping_end_status:
    resd 1
lapic_mapping_ledger_status:
    resd 1
lapic_mapping_status:
    resd 1
lapic_mapping_access_refresh_status:
    resd 1
alignb 8
lapic_mmio_handle:
    resb MMIO_REGISTRY_HANDLE_size
alignb 16
mcfg_info_record:
    resb MCFG_INFO_size
alignb 16
aml_system_info_record:
    resb AML_SYSTEM_INFO_size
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
direct_map_cache_capture_status:
    resd 1
alignb 16
paging_root_set_info_record:
    resb PAGING_ROOT_SET_INFO_size
alignb 16
paging_root_descriptors:
    resb PAGING_ROOT_SET_MAX_ROOTS * PAGING_ROOT_DESCRIPTOR_size
alignb 16
paging_root_set_init_context_record:
    resb PAGING_ROOT_SET_INIT_CONTEXT_size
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
paging_smp_init_context_record:
    resb PAGING_SMP_INIT_CONTEXT_size
alignb 16
paging_smp_init_status:
    resd 1
alignb 16
boot_map_plan_status:
    resd 1
alignb 16
mmio_registry_info_record:
    resb MMIO_REGISTRY_INFO_size
alignb 16
mmio_registry_entries:
    resb MMIO_REGISTRY_MAX_ENTRIES * MMIO_REGISTRY_ENTRY_size
alignb 16
paging_root_set_init_status:
    resd 1
paging_root_set_scan_status:
    resd 1
mmio_registry_init_status:
    resd 1
alignb 16
page_allocator_runtime_smoke_status:
    resd 1
alignb 16
page_allocator_info_record:
    resb PAGE_ALLOCATOR_INFO_size
alignb 16
page_allocator_free_ranges:
    resb PAGE_ALLOCATOR_MAX_FREE_RANGES * PAGE_FREE_RANGE_size
alignb 16
page_allocator_owners:
    resb PAGE_ALLOCATOR_MAX_OWNERS * PAGE_OWNER_RANGE_size
alignb 16
ap_resource_runtime_smoke_status:
    resd 1
alignb 16
ap_resource_runtime_smoke_record:
    resb AP_TRAMPOLINE_RESOURCE_RECORD_size
alignb 16
ap_resource_runtime_smoke_request:
    resb AP_TRAMPOLINE_REQUEST_size
alignb 16
ap_startup_resource_status:
    resd 1
ap_startup_resource_owner_start:
    resd 1
alignb 16
ap_startup_resource_record:
    resb AP_TRAMPOLINE_RESOURCE_RECORD_size
alignb 16
ap_startup_resource_request:
    resb AP_TRAMPOLINE_REQUEST_size
alignb 16
ap_startup_resource_slot_count:
    resd 1
ap_startup_slot_index:
    resd 1
alignb 16
ap_startup_resource_records:
    resb PAGING_SMP_MAX_CPUS * AP_TRAMPOLINE_RESOURCE_RECORD_size
alignb 16
ap_startup_resource_requests:
    resb PAGING_SMP_MAX_CPUS * AP_TRAMPOLINE_REQUEST_size
alignb 16
ap_startup_map_transaction:
    resb AP_TRAMPOLINE_MAP_TRANSACTION_size
alignb 16
ap_startup_map_adapter:
    resb AP_TRAMPOLINE_MAP_ADAPTER_CONTEXT_size
alignb 16
ap_startup_map_context:
    resb AP_TRAMPOLINE_STARTUP_MAP_CONTEXT_size
alignb 16
ap_startup_unmap_context:
    resb PAGING_SPACE_UNMAP_CONTEXT_size
alignb 16
ap_startup_resource_init_context:
    resb AP_TRAMPOLINE_RESOURCE_INIT_CONTEXT_size
alignb 8
kernel_boot_info_pointer:
    resq 1
alignb 16
ap_startup_validate_context:
    resb AP_TRAMPOLINE_VALIDATE_CONTEXT_size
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
ap_startup_local_cache_cpu_info:
    resb CPU_INFO_size
alignb 16
ap_startup_local_cache_paging_info:
    resb PAGING_INFO_size
alignb 16
ap_startup_local_cache_policy_info:
    resb CACHE_POLICY_INFO_size
alignb 16
ap_startup_local_cache_mtrr_ranges:
    resb CACHE_POLICY_MAX_VARIABLE_MTRRS * CACHE_MTRR_RANGE_size
alignb 16
ap_startup_bind_status:
    resd 1
ap_startup_prepare_status:
    resd 1
ap_startup_sipi_status:
    resd 1
ap_startup_arrival_failure_stage:
    resd 1
ap_startup_mailbox_state_before:
    resd 1
ap_startup_mailbox_state_first:
    resd 1
ap_startup_mailbox_state_second:
    resd 1
ap_startup_root_validate_status:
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
ap_startup_active_paging_info:
    resb PAGING_INFO_size
alignb 16
ap_startup_map_result:
    resb PAGING_RESULT_size
alignb 16
ap_startup_map_status:
    resd 1
ap_startup_init_status:
    resd 1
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
paging_space_active_root_smoke_info:
    resb PAGING_SPACE_INFO_size
alignb 16
paging_space_active_root_smoke_target_info:
    resb PAGING_INFO_size
alignb 16
paging_space_active_root_smoke_mapping:
    resb PAGING_SPACE_MAPPING_size
alignb 16
paging_space_active_root_smoke_context:
    resb PAGING_SPACE_CONTEXT_size
alignb 16
paging_space_active_root_smoke_status:
    resd 1
alignb 16
page_allocator_root_smoke_context:
    resb PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT_size
alignb 16
page_allocator_root_smoke_status:
    resd 1
alignb 16
page_allocator_mapping_smoke_context:
    resb PAGE_ALLOCATOR_MAPPING_SMOKE_CONTEXT_size
alignb 16
page_allocator_mapping_smoke_status:
    resd 1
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
address_space_build_status:
    resd 1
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
address_space_build_seal_status:
    resd 1
alignb 16
direct_map_access_refresh_status:
    resd 1
alignb 16
lapic_mapping_edit_context:
    resb PAGING_EDIT_CONTEXT_size
alignb 16
lapic_mapping_commit_context:
    resb PAGING_COMMIT_CONTEXT_size
alignb 16
lapic_mapping_plan:
    resb PAGING_EDIT_PLAN_size
alignb 16
lapic_mapping_request:
    resb PAGING_SPACE_MAP_REQUEST_size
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
kernel_process_direct_map_edit_context:
    resb PAGING_EDIT_CONTEXT_size
alignb 16
kernel_process_direct_map_commit_context:
    resb PAGING_COMMIT_CONTEXT_size
alignb 16
kernel_process_direct_map_install_context:
    resb DIRECT_MAP_INSTALL_CONTEXT_size
alignb 16
kernel_process_direct_map_install_info:
    resb DIRECT_MAP_INSTALL_INFO_size
alignb 16
kernel_process_direct_map_plan_scratch:
    resb PAGING_EDIT_PLAN_size
alignb 16
kernel_process_direct_map_install_lock:
    resq 1
alignb 16
kernel_process_boot_map_edit_context:
    resb PAGING_EDIT_CONTEXT_size
alignb 16
kernel_process_boot_map_commit_context:
    resb PAGING_COMMIT_CONTEXT_size
alignb 16
kernel_process_boot_map_context:
    resb BOOT_MAP_CONTEXT_size
alignb 16
kernel_process_boot_map_install_info:
    resb BOOT_MAP_INSTALL_INFO_size
alignb 16
kernel_process_boot_map_install_lock:
    resq 1
alignb 16
kernel_process_mapping_owner_context:
    resb ADDRESS_SPACE_MAPPING_OWNER_CONTEXT_size
alignb 16
kernel_process_address_space_build_context:
    resb ADDRESS_SPACE_BUILD_CONTEXT_size
alignb 16
kernel_process_address_space_build_info:
    resb ADDRESS_SPACE_BUILD_INFO_size
alignb 16
kernel_process_address_space_activation_report:
    resb ADDRESS_SPACE_ACTIVATION_REPORT_size
alignb 16
kernel_root_inventory_preflight_status: resd 1
kernel_root_activation_status: resd 1
kernel_root_activation_attempted: resd 1
kernel_root_walk_stage: resd 1
alignb 8
kernel_root_walk_va: resq 1
kernel_root_resolver_context:
    resb DIRECT_MAP_RESOLVER_CONTEXT_size
alignb 8
kernel_root_walk_result:
    resb PAGING_RESULT_size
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
kernel_elf64_test_plan:
    resb ELF64_LOAD_PLAN_size
alignb 16
kernel_elf64_interpreter_plan:
    resb ELF64_LOAD_PLAN_size
alignb 16
kernel_elf64_interpreter_page_plan:
    resb ELF64_PAGE_PLAN_size
alignb 16
kernel_elf64_combined_page_plan:
    resb ELF64_PAGE_PLAN_size
alignb 16
kernel_elf64_combined_backing_plan:
    resb ELF64_BACKING_PLAN_size
alignb 16
kernel_elf64_backing_sources:
    resb ELF64_BACKING_SOURCE_TABLE_size
alignb 16
kernel_elf64_test_overlap_plan:
    resb ELF64_LOAD_PLAN_size
alignb 16
kernel_elf64_test_page_plan:
    resb ELF64_PAGE_PLAN_size
kernel_elf64_test_backing_plan:
    resb ELF64_BACKING_PLAN_size
alignb 16
kernel_elf64_backing_context:
    resb ELF64_BACKING_CONTEXT_size
alignb 16
kernel_elf64_direct_alias_context:
    resb PAGE_ALLOCATOR_DIRECT_ALIAS_CONTEXT_size
alignb 8
kernel_elf64_test_status:
    resd 1
kernel_elf64_page_plan_status:
    resd 1
kernel_elf64_backing_status:
    resd 1
kernel_elf64_process_map_status:
    resd 1
alignb 8
kernel_user_return_rsp:
    resq 1
kernel_user_exit_status:
    resq 1
kernel_user_exit_count:
    resq 1
kernel_user_write_count:
    resq 1
alignb 16
kernel_stack_bottom:
    resb 16384
kernel_stack_top:
