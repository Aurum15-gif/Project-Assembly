; Project Assembly - sealed page-table root inventory and lifecycle.
;
; paging_root_set_init_active(RDI=PAGING_ROOT_SET_INIT_CONTEXT *) -> status.
; paging_root_set_register_inactive(RDI=root set, RSI=root descriptor) -> status.
; paging_root_set_unregister_inactive(RDI=root set, RSI=root physical) -> status.
; paging_validate_uefi_table_owner(RDI=table PA, RSI=PAGE_OWNER_PAGE_TABLE,
;                                  RDX=MEMORY_MAP_INFO *) -> EAX=1/0.
;
; The initial set contains exactly the live CR3 root and is sealed only after
; paging_alias_guard_callback's validate-only operation has walked every table.
; Later inactive roots are added/removed under the same mutation lock used by
; all page-table writers and alias scans. The BSP-only activation APIs reload
; CR3 only between registered, sealed kernel-covered roots; they reject an
; online-CPU count above one and keep the BSP root inventory synchronized.

BITS 64
DEFAULT REL

%include "include/paging.inc"
%include "include/paging_alias_guard.inc"
%include "include/paging_root_set.inc"
%include "include/paging_smp.inc"
%include "include/memory_info.inc"
%include "include/mmio_registry.inc"
%include "include/page_allocator.inc"

EXTERN paging_space_checked_table_resolver
EXTERN paging_space_check_active_snapshot
EXTERN paging_space_validate_pair
EXTERN paging_space_validate_ledger
EXTERN paging_space_ranges_disjoint
EXTERN paging_guard_forget_root
EXTERN paging_resolve_uefi_identity
EXTERN paging_global_mutation_lock
EXTERN paging_global_lock_try_acquire
EXTERN paging_global_lock_is_owned
EXTERN paging_global_lock_release
EXTERN paging_aperture_root_has_reservation
EXTERN paging_smp_root_quiescent
EXTERN paging_smp_mutations_allowed
EXTERN paging_smp_info_record
EXTERN paging_smp_current_apic_id
EXTERN paging_smp_bsp_root_handoff

GLOBAL paging_root_set_init_active
GLOBAL paging_root_set_register_inactive
GLOBAL paging_root_set_unregister_inactive
GLOBAL paging_root_set_retire_inactive
GLOBAL paging_root_set_validate_locked
GLOBAL paging_root_set_prepare_kernel_activation
GLOBAL paging_root_set_activate_kernel_root
GLOBAL paging_root_set_switch_active_root
GLOBAL paging_root_set_finalize_retired
GLOBAL paging_validate_uefi_table_owner

SECTION .text

; Strict ownership predicate for inherited firmware page-table pages.
; Only WB, reserved EFI LoaderData or BootServicesData descriptors qualify.
paging_validate_uefi_table_owner:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 8
    mov rbx, rdi
    mov r12, rdx
    cmp esi, PAGE_OWNER_PAGE_TABLE
    jne .owner_no
    test rbx, rbx
    jz .owner_no
    test rbx, 0xFFF
    jnz .owner_no
    mov rax, rbx
    add rax, 4096
    jc .owner_no
    mov rbp, rax
    test r12, r12
    jz .owner_no
    test r12, 7
    jnz .owner_no
    mov eax, [r12 + MEMORY_MAP_INFO.flags]
    cmp eax, MEMORY_MAP_FLAG_VALID
    jne .owner_no
    mov eax, [r12 + MEMORY_MAP_INFO.descriptor_count]
    test eax, eax
    jz .owner_no
    cmp eax, MEMORY_MAP_MAX_RANGES
    ja .owner_no
    cmp eax, [r12 + MEMORY_MAP_INFO.valid_count]
    jne .owner_no
    cmp eax, [r12 + MEMORY_MAP_INFO.stored_count]
    jne .owner_no
    cmp eax, [r12 + MEMORY_MAP_INFO.ranges_capacity]
    ja .owner_no
    cmp dword [r12 + MEMORY_MAP_INFO.rejected_count], 0
    jne .owner_no
    cmp dword [r12 + MEMORY_MAP_INFO.truncated_count], 0
    jne .owner_no
    cmp dword [r12 + MEMORY_MAP_INFO.reserved0], 0
    jne .owner_no
    mov r13, [r12 + MEMORY_MAP_INFO.ranges_pointer]
    test r13, r13
    jz .owner_no
    test r13, 7
    jnz .owner_no
    mov rax, [r12 + MEMORY_MAP_INFO.stored_count]
    shl rax, 5
    add rax, r13
    jc .owner_no
    mov r14d, [r12 + MEMORY_MAP_INFO.stored_count]
    xor r15d, r15d                ; intersecting descriptors
.owner_loop:
    test r14d, r14d
    jz .owner_done
    mov eax, [r13 + MEMORY_RANGE.flags]
    test eax, MEMORY_RANGE_FLAG_VALID
    jz .owner_no
    mov rax, [r13 + MEMORY_RANGE.base]
    mov rcx, [r13 + MEMORY_RANGE.length]
    test rcx, rcx
    jz .owner_no
    mov rdx, rax
    add rdx, rcx
    jc .owner_no
    cmp rbx, rdx
    jae .owner_next
    cmp rbp, rax
    jbe .owner_next
    inc r15d
    cmp r15d, 1
    jne .owner_no                ; no overlapping descriptor aliases
    cmp rbx, rax
    jb .owner_no
    cmp rbp, rdx
    ja .owner_no
    mov eax, [r13 + MEMORY_RANGE.type]
    cmp eax, EFI_LOADER_DATA
    je .owner_type_ok
    cmp eax, EFI_BOOT_SERVICES_DATA
    jne .owner_no
.owner_type_ok:
    cmp dword [r13 + MEMORY_RANGE.flags], (MEMORY_RANGE_FLAG_VALID | MEMORY_RANGE_FLAG_RESERVED)
    jne .owner_no
    mov rax, [r13 + MEMORY_RANGE.attributes]
    ; UEFI cacheability fields describe supported modes and may be combined.
    test rax, EFI_MEMORY_WB
    jz .owner_no
    test rax, (EFI_MEMORY_RP | EFI_MEMORY_WP | EFI_MEMORY_RO | EFI_MEMORY_NV | EFI_MEMORY_SP | EFI_MEMORY_CPU_CRYPTO | EFI_MEMORY_HOT_PLUGGABLE)
    jnz .owner_no
    bt rax, 62
    jc .owner_no
    bt rax, 63
    jc .owner_no                ; runtime pages are not inherited table storage
.owner_next:
    add r13, MEMORY_RANGE_size
    dec r14d
    jmp .owner_loop
.owner_done:
    cmp r15d, 1
    jne .owner_no
    mov eax, 1
    jmp .owner_return
.owner_no:
    xor eax, eax
.owner_return:
    add rsp, 8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

; RDI=PAGING_ROOT_SET_INIT_CONTEXT *.
paging_root_set_init_active:
    test rdi, rdi
    jz .init_invalid_no_stack
    test rdi, 7
    jnz .init_invalid_no_stack
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 8
    mov rbx, rdi
    cmp dword [rbx + PAGING_ROOT_SET_INIT_CONTEXT.flags], PAGING_ROOT_SET_INIT_CONTEXT_VALID
    jne .init_invalid
    cmp dword [rbx + PAGING_ROOT_SET_INIT_CONTEXT.reserved], 0
    jne .init_invalid
    mov r12, [rbx + PAGING_ROOT_SET_INIT_CONTEXT.root_set]
    mov r13, [rbx + PAGING_ROOT_SET_INIT_CONTEXT.roots_pointer]
    mov r14, [rbx + PAGING_ROOT_SET_INIT_CONTEXT.paging_info]
    mov r15, [rbx + PAGING_ROOT_SET_INIT_CONTEXT.resolver_cookie]
    mov rbp, [rbx + PAGING_ROOT_SET_INIT_CONTEXT.owner_cookie]
    test r12, r12
    jz .init_invalid
    test r13, r13
    jz .init_invalid
    test r14, r14
    jz .init_invalid
    test r15, r15
    jz .init_invalid
    test rbp, rbp
    jz .init_invalid
    test r12, 7
    jnz .init_invalid
    test r13, 7
    jnz .init_invalid
    test r14, 7
    jnz .init_invalid
    test r15, 7
    jnz .init_invalid
    test rbp, 7
    jnz .init_invalid
    mov rax, r12
    add rax, PAGING_ROOT_SET_INFO_size
    jc .init_invalid
    mov rdx, r13
    add rdx, PAGING_ROOT_SET_MAX_ROOTS * PAGING_ROOT_DESCRIPTOR_size
    jc .init_invalid
    mov [rsp], rdx               ; root descriptor array end
    ; Root-set header and descriptor array must be disjoint.
    cmp r13, rax
    jae .init_header_disjoint
    cmp r12, rdx
    jb .init_invalid
.init_header_disjoint:
    ; Context and paging info may not alias either output object.
    mov rax, rbx
    add rax, PAGING_ROOT_SET_INIT_CONTEXT_size
    jc .init_invalid
    cmp rbx, rdx
    jae .init_ctx_array_disjoint
    cmp r13, rax
    jb .init_invalid
.init_ctx_array_disjoint:
    cmp rbx, r12
    jae .init_ctx_header_disjoint
    cmp rax, r12
    jbe .init_ctx_header_disjoint
    jmp .init_invalid
.init_ctx_header_disjoint:
    mov rax, r14
    add rax, PAGING_INFO_size
    jc .init_invalid
    cmp r14, rdx
    jae .init_paging_array_disjoint
    cmp r13, rax
    jb .init_invalid
.init_paging_array_disjoint:
    cmp r14, r12
    jae .init_paging_header_disjoint
    cmp rax, r12
    jbe .init_paging_header_disjoint
    jmp .init_invalid
.init_paging_header_disjoint:
    ; Only the audited UEFI resolver and its matching active-root cookie are
    ; valid for the initial firmware root.
    lea rax, [rel paging_resolve_uefi_identity]
    cmp [rbx + PAGING_ROOT_SET_INIT_CONTEXT.table_resolver], rax
    jne .init_invalid
    lea rax, [rel paging_validate_uefi_table_owner]
    cmp [rbx + PAGING_ROOT_SET_INIT_CONTEXT.table_owner_validator], rax
    jne .init_invalid
    cmp [r15 + PAGING_UEFI_RESOLVER_CONTEXT.paging_info], r14
    jne .init_invalid
    mov rax, [r15 + PAGING_UEFI_RESOLVER_CONTEXT.boot_info]
    test rax, rax
    jz .init_invalid
    test rax, 7
    jnz .init_invalid
    ; Require a complete UEFI inventory and a page-table root in retained
    ; loader-owned RAM before publishing the initial descriptor.
    mov rdi, [r14 + PAGING_INFO.root_physical]
    mov esi, PAGE_OWNER_PAGE_TABLE
    mov rdx, rbp
    call paging_validate_uefi_table_owner
    cmp eax, 1
    jne .init_owner
    ; Require both mandatory flags and reject every unknown flag bit.
    mov eax, [r14 + PAGING_INFO.flags]
    mov edx, eax
    and edx, (PAGING_FLAG_VALID | PAGING_FLAG_UEFI_IDENTITY_VALIDATED)
    cmp edx, (PAGING_FLAG_VALID | PAGING_FLAG_UEFI_IDENTITY_VALIDATED)
    jne .init_invalid
    test eax, ~(PAGING_FLAG_VALID | PAGING_FLAG_NXE | PAGING_FLAG_LA57 | PAGING_FLAG_PCID | PAGING_FLAG_WRITE_PROTECT | PAGING_FLAG_GLOBAL_PAGES | PAGING_FLAG_PAGE_1G | PAGING_FLAG_UEFI_IDENTITY_VALIDATED)
    jnz .init_invalid
    cmp dword [r14 + PAGING_INFO.reserved], 0
    jne .init_invalid
    mov rdi, r14
    call paging_space_check_active_snapshot
    test eax, eax
    jnz .init_invalid
    ; Initialization is one-shot: refuse to overwrite an existing or
    ; partially initialized inventory instead of orphaning registered roots.
    cmp qword [r12 + PAGING_ROOT_SET_INFO.flags], 0
    jne .init_state
    cmp qword [r12 + PAGING_ROOT_SET_INFO.capacity], 0
    jne .init_state
    cmp qword [r12 + PAGING_ROOT_SET_INFO.generation], 0
    jne .init_state
    cmp qword [r12 + PAGING_ROOT_SET_INFO.roots_pointer], 0
    jne .init_state
    cmp qword [r12 + PAGING_ROOT_SET_INFO.reserved1], 0
    jne .init_state
    ; No root inventory can be replaced while any mutation/guard is active.
    pushfq
    pop rax
    test rax, 0x200
    jnz .init_locked
    cmp qword [rel paging_global_mutation_lock], 0
    jne .init_locked
    ; Every descriptor slot must still be zero before first publication.
    mov rdi, r13
    mov ecx, PAGING_ROOT_SET_MAX_ROOTS * PAGING_ROOT_DESCRIPTOR_size / 8
.init_zero_descriptors:
    cmp qword [rdi], 0
    jne .init_state
    add rdi, 8
    dec ecx
    jnz .init_zero_descriptors
    ; Clear the complete descriptor capacity then publish one active root.
    mov rdi, r12
    xor eax, eax
    mov ecx, PAGING_ROOT_SET_INFO_size / 8
    cld
    rep stosq
    mov rdi, r13
    mov ecx, PAGING_ROOT_SET_MAX_ROOTS * PAGING_ROOT_DESCRIPTOR_size / 8
    rep stosq
    mov [r12 + PAGING_ROOT_SET_INFO.roots_pointer], r13
    mov dword [r12 + PAGING_ROOT_SET_INFO.capacity], PAGING_ROOT_SET_MAX_ROOTS
    mov dword [r12 + PAGING_ROOT_SET_INFO.count], 1
    mov qword [r12 + PAGING_ROOT_SET_INFO.generation], 1
    mov [r13 + PAGING_ROOT_DESCRIPTOR.paging_info], r14
    mov rax, [rbx + PAGING_ROOT_SET_INIT_CONTEXT.table_resolver]
    mov [r13 + PAGING_ROOT_DESCRIPTOR.table_resolver], rax
    mov rax, [rbx + PAGING_ROOT_SET_INIT_CONTEXT.resolver_cookie]
    mov [r13 + PAGING_ROOT_DESCRIPTOR.resolver_cookie], rax
    mov rax, [rbx + PAGING_ROOT_SET_INIT_CONTEXT.table_owner_validator]
    mov [r13 + PAGING_ROOT_DESCRIPTOR.table_owner_validator], rax
    mov rax, [rbx + PAGING_ROOT_SET_INIT_CONTEXT.owner_cookie]
    mov [r13 + PAGING_ROOT_DESCRIPTOR.owner_cookie], rax
    mov dword [r13 + PAGING_ROOT_DESCRIPTOR.flags], (PAGING_ROOT_FLAG_VALID | PAGING_ROOT_FLAG_ACTIVE | PAGING_ROOT_FLAG_FIRMWARE_COVERED)
    mov dword [r13 + PAGING_ROOT_DESCRIPTOR.reserved], 0
    ; READY is published last; COMPLETE|SEALED are added only by a full scan.
    mov dword [r12 + PAGING_ROOT_SET_INFO.flags], PAGING_ROOT_SET_FLAG_READY
    xor eax, eax
    jmp .init_return
.init_owner:
    mov eax, PAGING_ROOT_SET_STATUS_OWNER
    jmp .init_return
.init_state:
    mov eax, PAGING_ROOT_SET_STATUS_STATE
    jmp .init_return
.init_locked:
    mov eax, PAGING_ROOT_SET_STATUS_LOCKED
    jmp .init_return
.init_invalid:
    mov eax, PAGING_ROOT_SET_STATUS_INVALID
.init_return:
    add rsp, 8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.init_invalid_no_stack:
    mov eax, PAGING_ROOT_SET_STATUS_INVALID
    ret

; Validate an already sealed root set while its global lock is held.
; RDI=root-set pointer. EAX=1 when the set has one live root and all records
; are structurally valid. This is intentionally a cheap ledger validation; the
; alias guard performs the expensive full page-table tree scan separately.
paging_root_set_validate_locked:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 24
    mov rbx, rdi
    call paging_global_lock_is_owned
    test eax, eax
    jz .validate_no
    test rbx, rbx
    jz .validate_no
    test rbx, 7
    jnz .validate_no
    mov eax, [rbx + PAGING_ROOT_SET_INFO.flags]
    cmp eax, PAGING_ROOT_SET_FLAGS_REQUIRED
    jne .validate_no
    cmp dword [rbx + PAGING_ROOT_SET_INFO.reserved0], 0
    jne .validate_no
    cmp qword [rbx + PAGING_ROOT_SET_INFO.reserved1], 0
    jne .validate_no
    mov r12d, [rbx + PAGING_ROOT_SET_INFO.count]
    test r12d, r12d
    jz .validate_no
    mov r13d, [rbx + PAGING_ROOT_SET_INFO.capacity]
    test r13d, r13d
    jz .validate_no
    cmp r13d, PAGING_ROOT_SET_MAX_ROOTS
    ja .validate_no
    cmp r12d, r13d
    ja .validate_no
    cmp qword [rbx + PAGING_ROOT_SET_INFO.generation], 0
    je .validate_no
    mov r14, [rbx + PAGING_ROOT_SET_INFO.roots_pointer]
    test r14, r14
    jz .validate_no
    test r14, 7
    jnz .validate_no
    mov rax, r13
    imul rax, PAGING_ROOT_DESCRIPTOR_size
    add rax, r14
    jc .validate_no
    mov [rsp + 8], rax          ; descriptor-array end
    ; Header and descriptor storage must remain disjoint.
    mov rdx, rbx
    add rdx, PAGING_ROOT_SET_INFO_size
    jc .validate_no
    mov [rsp], rdx              ; root-set header end
    cmp r14, rdx
    jae .validate_array_disjoint
    cmp rbx, rax
    jb .validate_no
.validate_array_disjoint:
    mov r15d, 0                  ; active root count
    xor ebp, ebp
.validate_loop:
    cmp ebp, r12d
    jae .validate_done
    mov rax, rbp
    imul rax, PAGING_ROOT_DESCRIPTOR_size
    add rax, r14
    mov rdi, rax
    cmp dword [rdi + PAGING_ROOT_DESCRIPTOR.reserved], 0
    jne .validate_no
    mov eax, [rdi + PAGING_ROOT_DESCRIPTOR.flags]
    cmp eax, (PAGING_ROOT_FLAG_VALID | PAGING_ROOT_FLAG_ACTIVE | PAGING_ROOT_FLAG_FIRMWARE_COVERED)
    je .validate_active_firmware
    cmp eax, (PAGING_ROOT_FLAG_VALID | PAGING_ROOT_FLAG_ACTIVE | PAGING_ROOT_FLAG_KERNEL_COVERED)
    je .validate_active_kernel
    cmp eax, (PAGING_ROOT_FLAG_VALID | PAGING_ROOT_FLAG_INACTIVE)
    je .validate_desc_flags_ok
    cmp eax, (PAGING_ROOT_FLAG_VALID | PAGING_ROOT_FLAG_INACTIVE | PAGING_ROOT_FLAG_RETIRING)
    jne .validate_no
    jmp .validate_desc_flags_ok
.validate_active_firmware:
    test ebp, ebp
    jnz .validate_no             ; the inherited firmware root remains slot 0
    mov rax, [rdi + PAGING_ROOT_DESCRIPTOR.paging_info]
    test dword [rax + PAGING_INFO.flags], PAGING_FLAG_UEFI_IDENTITY_VALIDATED
    jz .validate_no
    inc r15d
    jmp .validate_desc_flags_ok
.validate_active_kernel:
    mov rax, [rdi + PAGING_ROOT_DESCRIPTOR.paging_info]
    test dword [rax + PAGING_INFO.flags], PAGING_FLAG_UEFI_IDENTITY_VALIDATED
    jnz .validate_no
    inc r15d
.validate_desc_flags_ok:
    mov rsi, [rdi + PAGING_ROOT_DESCRIPTOR.paging_info]
    test rsi, rsi
    jz .validate_no
    test rsi, 7
    jnz .validate_no
    mov rdx, rsi
    add rdx, PAGING_INFO_size
    jc .validate_no
    mov [rsp + 16], rdx         ; current PAGING_INFO end
    ; PAGING_INFO storage must not alias the root-set header or descriptor
    ; array, even when two different pointers partially overlap.
    cmp rsi, [rsp]
    jae .validate_info_header_disjoint
    cmp rbx, rdx
    jb .validate_no
.validate_info_header_disjoint:
    cmp rsi, [rsp + 8]
    jae .validate_info_array_disjoint
    cmp r14, rdx
    jb .validate_no
.validate_info_array_disjoint:
    cmp qword [rdi + PAGING_ROOT_DESCRIPTOR.table_resolver], 0
    je .validate_no
    cmp qword [rdi + PAGING_ROOT_DESCRIPTOR.resolver_cookie], 0
    je .validate_no
    cmp qword [rdi + PAGING_ROOT_DESCRIPTOR.table_owner_validator], 0
    je .validate_no
    cmp qword [rdi + PAGING_ROOT_DESCRIPTOR.owner_cookie], 0
    je .validate_no
    test dword [rsi + PAGING_INFO.flags], PAGING_FLAG_VALID
    jz .validate_no
    cmp dword [rsi + PAGING_INFO.reserved], 0
    jne .validate_no
    mov eax, [rsi + PAGING_INFO.flags]
    test eax, ~(PAGING_FLAG_VALID | PAGING_FLAG_NXE | PAGING_FLAG_LA57 | PAGING_FLAG_PCID | PAGING_FLAG_WRITE_PROTECT | PAGING_FLAG_GLOBAL_PAGES | PAGING_FLAG_PAGE_1G | PAGING_FLAG_UEFI_IDENTITY_VALIDATED)
    jnz .validate_no
    mov ecx, [rsi + PAGING_INFO.level_count]
    cmp ecx, 4
    je .validate_four_level
    cmp ecx, 5
    jne .validate_no
    cmp dword [rsi + PAGING_INFO.virtual_address_bits], 57
    jne .validate_no
    test dword [rsi + PAGING_INFO.flags], PAGING_FLAG_LA57
    jz .validate_no
    test qword [rsi + PAGING_INFO.cr4], (1 << 12)
    jz .validate_no
    jmp .validate_arch_flags
.validate_four_level:
    cmp dword [rsi + PAGING_INFO.virtual_address_bits], 48
    jne .validate_no
    test dword [rsi + PAGING_INFO.flags], PAGING_FLAG_LA57
    jnz .validate_no
    test qword [rsi + PAGING_INFO.cr4], (1 << 12)
    jnz .validate_no
.validate_arch_flags:
    mov eax, [rsi + PAGING_INFO.flags]
    test eax, PAGING_FLAG_NXE
    jz .validate_nxe_clear
    test qword [rsi + PAGING_INFO.efer], (1 << 11)
    jz .validate_no
    jmp .validate_nxe_done
.validate_nxe_clear:
    test qword [rsi + PAGING_INFO.efer], (1 << 11)
    jnz .validate_no
.validate_nxe_done:
    test eax, PAGING_FLAG_PCID
    jz .validate_pcid_clear
    test qword [rsi + PAGING_INFO.cr4], (1 << 17)
    jz .validate_no
    jmp .validate_pcid_done
.validate_pcid_clear:
    test qword [rsi + PAGING_INFO.cr4], (1 << 17)
    jnz .validate_no
.validate_pcid_done:
    test eax, PAGING_FLAG_WRITE_PROTECT
    jz .validate_wp_clear
    test qword [rsi + PAGING_INFO.cr0], (1 << 16)
    jz .validate_no
    jmp .validate_wp_done
.validate_wp_clear:
    test qword [rsi + PAGING_INFO.cr0], (1 << 16)
    jnz .validate_no
.validate_wp_done:
    test eax, PAGING_FLAG_GLOBAL_PAGES
    jz .validate_global_clear
    test qword [rsi + PAGING_INFO.cr4], (1 << 7)
    jz .validate_no
    jmp .validate_global_done
.validate_global_clear:
    test qword [rsi + PAGING_INFO.cr4], (1 << 7)
    jnz .validate_no
.validate_global_done:
    ; All roots share one CPU paging mode and feature snapshot. CR3 differs,
    ; but CR0/CR4/EFER, address widths, and feature flags must match slot 0.
    mov rdx, [r14 + PAGING_ROOT_DESCRIPTOR.paging_info]
    cmp rsi, rdx
    je .validate_root_mode_consistent
    mov rax, [rsi + PAGING_INFO.cr0]
    cmp rax, [rdx + PAGING_INFO.cr0]
    jne .validate_no
    mov rax, [rsi + PAGING_INFO.cr4]
    cmp rax, [rdx + PAGING_INFO.cr4]
    jne .validate_no
    mov rax, [rsi + PAGING_INFO.efer]
    cmp rax, [rdx + PAGING_INFO.efer]
    jne .validate_no
    mov eax, [rsi + PAGING_INFO.level_count]
    cmp eax, [rdx + PAGING_INFO.level_count]
    jne .validate_no
    mov eax, [rsi + PAGING_INFO.virtual_address_bits]
    cmp eax, [rdx + PAGING_INFO.virtual_address_bits]
    jne .validate_no
    mov eax, [rsi + PAGING_INFO.physical_address_bits]
    cmp eax, [rdx + PAGING_INFO.physical_address_bits]
    jne .validate_no
    mov eax, [rsi + PAGING_INFO.flags]
    and eax, (PAGING_FLAG_NXE | PAGING_FLAG_LA57 | PAGING_FLAG_PCID | PAGING_FLAG_WRITE_PROTECT | PAGING_FLAG_GLOBAL_PAGES | PAGING_FLAG_PAGE_1G)
    mov ecx, [rdx + PAGING_INFO.flags]
    and ecx, (PAGING_FLAG_NXE | PAGING_FLAG_LA57 | PAGING_FLAG_PCID | PAGING_FLAG_WRITE_PROTECT | PAGING_FLAG_GLOBAL_PAGES | PAGING_FLAG_PAGE_1G)
    cmp eax, ecx
    jne .validate_no
.validate_root_mode_consistent:
    mov rax, [rsi + PAGING_INFO.root_physical]
    test rax, 0xFFF
    jnz .validate_no
    mov ecx, [rsi + PAGING_INFO.physical_address_bits]
    cmp ecx, 32
    jb .validate_no
    cmp ecx, 52
    ja .validate_no
    mov rdx, 1
    shl rdx, cl
    cmp rax, rdx
    jae .validate_no
    mov ecx, [rsi + PAGING_INFO.physical_address_bits]
    mov rdx, 1
    shl rdx, cl
    dec rdx
    and rdx, -4096
    and rdx, [rsi + PAGING_INFO.cr3_raw]
    cmp rdx, rax
    jne .validate_no
    ; Root physical addresses and PAGING_INFO records must be unique.
    xor ecx, ecx
.validate_unique_loop:
    cmp ecx, ebp
    jae .validate_next
    mov rdx, rcx
    imul rdx, PAGING_ROOT_DESCRIPTOR_size
    add rdx, r14
    mov r8, [rdx + PAGING_ROOT_DESCRIPTOR.paging_info]
    cmp r8, rsi
    je .validate_no
    mov r9, r8
    add r9, PAGING_INFO_size
    jc .validate_no
    cmp rsi, r9
    jae .validate_previous_info_disjoint
    cmp r8, [rsp + 16]
    jb .validate_no
.validate_previous_info_disjoint:
    mov r8, [rdx + PAGING_ROOT_DESCRIPTOR.paging_info]
    mov r8, [r8 + PAGING_INFO.root_physical]
    cmp r8, rax
    je .validate_no
    inc ecx
    jmp .validate_unique_loop
.validate_next:
    inc ebp
    jmp .validate_loop
.validate_done:
    cmp r15d, 1
    jne .validate_no
    ; Every unused descriptor slot must remain completely zeroed so stale or
    ; forged metadata cannot be resurrected by a later count update.
    mov ebp, r12d
.validate_free_slots_zero:
    cmp ebp, r13d
    jae .validate_active_find_start
    mov rax, rbp
    imul rax, PAGING_ROOT_DESCRIPTOR_size
    add rax, r14
    mov ecx, PAGING_ROOT_DESCRIPTOR_size / 8
.validate_free_slot_words:
    cmp qword [rax], 0
    jne .validate_no
    add rax, 8
    dec ecx
    jnz .validate_free_slot_words
    inc ebp
    jmp .validate_free_slots_zero
.validate_active_find_start:
    ; The active descriptor must still identify the live CR3 root.
    xor ebp, ebp
.validate_active_find:
    cmp ebp, r12d
    jae .validate_no
    mov rax, rbp
    imul rax, PAGING_ROOT_DESCRIPTOR_size
    add rax, r14
    mov ecx, [rax + PAGING_ROOT_DESCRIPTOR.flags]
    cmp ecx, (PAGING_ROOT_FLAG_VALID | PAGING_ROOT_FLAG_ACTIVE | PAGING_ROOT_FLAG_FIRMWARE_COVERED)
    je .validate_active_found
    cmp ecx, (PAGING_ROOT_FLAG_VALID | PAGING_ROOT_FLAG_ACTIVE | PAGING_ROOT_FLAG_KERNEL_COVERED)
    je .validate_active_found
    inc ebp
    jmp .validate_active_find
.validate_active_found:
    mov rsi, [rax + PAGING_ROOT_DESCRIPTOR.paging_info]
    mov rax, cr3
    mov ecx, [rsi + PAGING_INFO.physical_address_bits]
    mov rdx, 1
    shl rdx, cl
    dec rdx
    and rdx, -4096
    and rax, rdx
    cmp rax, [rsi + PAGING_INFO.root_physical]
    jne .validate_no
    mov eax, 1
    jmp .validate_return
.validate_no:
    xor eax, eax
.validate_return:
    add rsp, 24
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret


; RDI=sealed root set, RSI=prospective kernel root PA, RDX=expected root-set generation.
; Read-only preflight for the future firmware-to-kernel active-root handoff.
; It does not load CR3, change root flags, or alter TLB state.
paging_root_set_prepare_kernel_activation:
    test rdi, rdi
    jz .prepare_invalid_nostack
    test rdi, 7
    jnz .prepare_invalid_nostack
    test rsi, rsi
    jz .prepare_invalid_nostack
    test rsi, 0xFFF
    jnz .prepare_invalid_nostack
    test rdx, rdx
    jz .prepare_invalid_nostack
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 8
    mov rbx, rdi
    mov r12, rsi
    mov r13, rdx
    pushfq
    pop rax
    test rax, 0x200
    jnz .prepare_locked
    call paging_global_lock_try_acquire
    test eax, eax
    jz .prepare_locked
    mov rdi, rbx
    call paging_root_set_validate_locked
    test eax, eax
    jz .prepare_state
    call paging_smp_mutations_allowed
    test eax, eax
    jz .prepare_state
    mov rax, [rbx + PAGING_ROOT_SET_INFO.generation]
    cmp rax, r13
    jne .prepare_generation
    cmp rax, -1
    je .prepare_generation
    mov r14, [rbx + PAGING_ROOT_SET_INFO.roots_pointer]
    mov r15d, [rbx + PAGING_ROOT_SET_INFO.count]
    cmp dword [r14 + PAGING_ROOT_DESCRIPTOR.flags], (PAGING_ROOT_FLAG_VALID | PAGING_ROOT_FLAG_ACTIVE | PAGING_ROOT_FLAG_FIRMWARE_COVERED)
    jne .prepare_active
    mov rbp, [r14 + PAGING_ROOT_DESCRIPTOR.paging_info]
    cmp [rbp + PAGING_INFO.root_physical], r12
    je .prepare_active
    xor r10d, r10d
    xor r11d, r11d
    xor r9d, r9d
.prepare_scan:
    cmp r10d, r15d
    jae .prepare_scan_done
    mov eax, r10d
    imul rax, PAGING_ROOT_DESCRIPTOR_size
    add rax, r14
    cmp dword [rax + PAGING_ROOT_DESCRIPTOR.flags], (PAGING_ROOT_FLAG_VALID | PAGING_ROOT_FLAG_INACTIVE)
    jne .prepare_scan_next
    mov rdx, [rax + PAGING_ROOT_DESCRIPTOR.paging_info]
    cmp [rdx + PAGING_INFO.root_physical], r12
    jne .prepare_scan_next
    inc r9d
    mov r11, rdx
    mov r8, rax
.prepare_scan_next:
    inc r10d
    jmp .prepare_scan
.prepare_scan_done:
    cmp r9d, 1
    jne .prepare_space
    cmp qword [r8 + PAGING_ROOT_DESCRIPTOR.table_resolver], 0
    je .prepare_owner
    cmp qword [r8 + PAGING_ROOT_DESCRIPTOR.resolver_cookie], 0
    je .prepare_owner
    cmp qword [r8 + PAGING_ROOT_DESCRIPTOR.table_owner_validator], 0
    je .prepare_owner
    cmp qword [r8 + PAGING_ROOT_DESCRIPTOR.owner_cookie], 0
    je .prepare_owner
    lea rax, [rel paging_validate_uefi_table_owner]
    cmp [r8 + PAGING_ROOT_DESCRIPTOR.table_owner_validator], rax
    je .prepare_owner
    test dword [r11 + PAGING_INFO.flags], PAGING_FLAG_VALID
    jz .prepare_space
    test dword [r11 + PAGING_INFO.flags], PAGING_FLAG_UEFI_IDENTITY_VALIDATED
    jnz .prepare_owner
    cmp dword [r11 + PAGING_INFO.reserved], 0
    jne .prepare_space
    mov eax, [r11 + PAGING_INFO.physical_address_bits]
    cmp eax, 32
    jb .prepare_space
    cmp eax, 52
    ja .prepare_space
    mov rax, [r11 + PAGING_INFO.root_physical]
    cmp rax, r12
    jne .prepare_space
    test rax, 0xFFF
    jnz .prepare_space
    mov ecx, [r11 + PAGING_INFO.physical_address_bits]
    mov rdx, 1
    shl rdx, cl
    dec rdx
    and rdx, -4096
    and rdx, [r11 + PAGING_INFO.cr3_raw]
    cmp rdx, r12
    jne .prepare_space
    test dword [r11 + PAGING_INFO.flags], PAGING_FLAG_PCID
    jz .prepare_pcid_ok
    test qword [r11 + PAGING_INFO.cr3_raw], 0xFFF
    jnz .prepare_space
.prepare_pcid_ok:
    mov eax, PAGING_ROOT_SET_STATUS_OK
    jmp .prepare_release
.prepare_owner:
    mov eax, PAGING_ROOT_SET_STATUS_OWNER
    jmp .prepare_release
.prepare_space:
    mov eax, PAGING_ROOT_SET_STATUS_SPACE
    jmp .prepare_release
.prepare_active:
    mov eax, PAGING_ROOT_SET_STATUS_ACTIVE
    jmp .prepare_release
.prepare_generation:
    mov eax, PAGING_ROOT_SET_STATUS_GENERATION
    jmp .prepare_release
.prepare_state:
    mov eax, PAGING_ROOT_SET_STATUS_STATE
.prepare_release:
    mov [rsp], eax
    call paging_global_lock_release
    mov eax, [rsp]
    jmp .prepare_return
.prepare_locked:
    mov eax, PAGING_ROOT_SET_STATUS_LOCKED
.prepare_return:
    add rsp, 8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.prepare_invalid_nostack:
    mov eax, PAGING_ROOT_SET_STATUS_INVALID
    ret

; ---------------------------------------------------------------------------
; paging_root_set_activate_kernel_root
;   RDI = sealed root set
;   RSI = candidate kernel root physical address (sealed, never activated)
;   RDX = expected root-set generation
;   RCX = candidate PAGING_SPACE_INFO *
; -> EAX = PAGING_ROOT_SET_STATUS_*
;
; Performs the BSP firmware-to-kernel CR3 handoff. The read-only M178 preflight
; runs first; then, with IF=0 and the shared mutation lock held, the generation,
; root set, and candidate space are revalidated so nothing can have changed
; between preflight and switch. CR3 is loaded with PCID 0 and the no-flush bit
; clear, and CR4.PGE is toggled immediately afterwards so every TLB entry,
; including firmware global translations, is invalidated. The inventory is
; then updated in one locked step: the firmware root becomes inactive, the
; kernel root becomes ACTIVE|KERNEL_COVERED, the root-set generation advances,
; and the space is marked EVER_ACTIVATED with its flush requirement satisfied.
; The full root-set validation (including the live-CR3 identity check) must pass
; before the lock is released.
;
; After CR3 changes, only memory mapped by the kernel root may be touched. The
; caller must not return to firmware-backed data. BSP-only; APs are not running.
; If the post-switch validation fails the CPU is already on the kernel root and
; the routine returns PAGING_ROOT_SET_STATUS_STATE; the caller must halt.
; ---------------------------------------------------------------------------
paging_root_set_activate_kernel_root:
    test rdi, rdi
    jz .act_invalid_nostack
    test rdi, 7
    jnz .act_invalid_nostack
    test rsi, rsi
    jz .act_invalid_nostack
    test rsi, 0xFFF
    jnz .act_invalid_nostack
    test rdx, rdx
    jz .act_invalid_nostack
    test rcx, rcx
    jz .act_invalid_nostack
    test rcx, 7
    jnz .act_invalid_nostack
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 8
    mov rbx, rdi
    mov r12, rsi
    mov r13, rdx
    mov r14, rcx

    ; Full read-only preflight (acquires and releases the lock itself).
    mov rdi, rbx
    mov rsi, r12
    mov rdx, r13
    call paging_root_set_prepare_kernel_activation
    test eax, eax
    jnz .act_return

    pushfq
    pop rax
    test rax, 0x200
    jnz .act_locked
    call paging_global_lock_try_acquire
    test eax, eax
    jz .act_locked

    ; Revalidate under the lock. An unchanged generation means no descriptor
    ; was added, removed, or changed since the preflight on this BSP-only path.
    mov rdi, rbx
    call paging_root_set_validate_locked
    test eax, eax
    jz .act_state
    call paging_smp_mutations_allowed
    test eax, eax
    jz .act_state
    mov rax, [rbx + PAGING_ROOT_SET_INFO.generation]
    cmp rax, r13
    jne .act_generation
    cmp rax, -1
    je .act_generation

    ; Candidate lifecycle record: sealed for activation, never activated,
    ; PCID 0, flush required, and describing exactly this root.
    cmp dword [r14 + PAGING_SPACE_INFO.flags], (PAGING_SPACE_FLAG_VALID | PAGING_SPACE_FLAG_SEALED | PAGING_SPACE_FLAG_TLB_FLUSH_REQUIRED)
    jne .act_space
    cmp dword [r14 + PAGING_SPACE_INFO.pcid], 0
    jne .act_space
    cmp [r14 + PAGING_SPACE_INFO.root_physical], r12
    jne .act_space
    cmp qword [r14 + PAGING_SPACE_INFO.activation_generation], -1
    je .act_space

    ; Slot zero must be the active firmware root; locate the unique inactive
    ; candidate descriptor (the preflight proved uniqueness and ownership).
    mov r15, [rbx + PAGING_ROOT_SET_INFO.roots_pointer]
    cmp dword [r15 + PAGING_ROOT_DESCRIPTOR.flags], (PAGING_ROOT_FLAG_VALID | PAGING_ROOT_FLAG_ACTIVE | PAGING_ROOT_FLAG_FIRMWARE_COVERED)
    jne .act_active
    xor ecx, ecx
    xor ebp, ebp
    xor r8d, r8d
.act_scan:
    cmp ecx, [rbx + PAGING_ROOT_SET_INFO.count]
    jae .act_scan_done
    mov eax, ecx
    imul rax, PAGING_ROOT_DESCRIPTOR_size
    add rax, r15
    cmp dword [rax + PAGING_ROOT_DESCRIPTOR.flags], (PAGING_ROOT_FLAG_VALID | PAGING_ROOT_FLAG_INACTIVE)
    jne .act_scan_next
    mov rdx, [rax + PAGING_ROOT_DESCRIPTOR.paging_info]
    cmp [rdx + PAGING_INFO.root_physical], r12
    jne .act_scan_next
    mov rbp, rax
    inc r8d
.act_scan_next:
    inc ecx
    jmp .act_scan
.act_scan_done:
    cmp r8d, 1
    jne .act_space

    ; ---- Point of no return: switch to the kernel root. ----
    mfence
    mov rax, r12                    ; PCID 0, bit 63 (no-flush) clear
    mov cr3, rax
    mov rax, cr4
    test rax, (1 << 7)
    jz .act_pge_flush_done          ; CR3 already flushed all entries when PGE=0
    mov rcx, rax
    xor rcx, (1 << 7)               ; PGE 1->0 flushes global entries
    mov cr4, rcx
    mov cr4, rax                    ; restore the original PGE state
.act_pge_flush_done:

    ; Prove the live CR3 now names the kernel root with PCID 0.
    mov rax, cr3
    mov rcx, rax
    and rcx, 0xFFF
    jnz .act_post_state
    bt rax, 63
    jc .act_post_state
    mov rdx, [rbp + PAGING_ROOT_DESCRIPTOR.paging_info]
    mov ecx, [rdx + PAGING_INFO.physical_address_bits]
    mov r9, 1
    shl r9, cl
    dec r9
    and r9, -4096
    and rax, r9
    cmp rax, r12
    jne .act_post_state

    ; Publish the handoff in one locked step.
    mov dword [r15 + PAGING_ROOT_DESCRIPTOR.flags], (PAGING_ROOT_FLAG_VALID | PAGING_ROOT_FLAG_INACTIVE)
    mov dword [rbp + PAGING_ROOT_DESCRIPTOR.flags], (PAGING_ROOT_FLAG_VALID | PAGING_ROOT_FLAG_ACTIVE | PAGING_ROOT_FLAG_KERNEL_COVERED)
    inc qword [rbx + PAGING_ROOT_SET_INFO.generation]
    mov dword [r14 + PAGING_SPACE_INFO.flags], (PAGING_SPACE_FLAG_VALID | PAGING_SPACE_FLAG_SEALED | PAGING_SPACE_FLAG_EVER_ACTIVATED)
    inc qword [r14 + PAGING_SPACE_INFO.activation_generation]

    ; The complete set, including the live-CR3 identity of the new active
    ; descriptor, must validate before the lock is released.
    mov rdi, rbx
    call paging_root_set_validate_locked
    test eax, eax
    jz .act_post_state
    mov eax, PAGING_ROOT_SET_STATUS_OK
    jmp .act_release

.act_post_state:
    mov eax, PAGING_ROOT_SET_STATUS_STATE
    jmp .act_release
.act_space:
    mov eax, PAGING_ROOT_SET_STATUS_SPACE
    jmp .act_release
.act_active:
    mov eax, PAGING_ROOT_SET_STATUS_ACTIVE
    jmp .act_release
.act_generation:
    mov eax, PAGING_ROOT_SET_STATUS_GENERATION
    jmp .act_release
.act_state:
    mov eax, PAGING_ROOT_SET_STATUS_STATE
.act_release:
    mov [rsp], eax
    call paging_global_lock_release
    mov eax, [rsp]
    jmp .act_return
.act_locked:
    mov eax, PAGING_ROOT_SET_STATUS_LOCKED
.act_return:
    add rsp, 8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.act_invalid_nostack:
    mov eax, PAGING_ROOT_SET_STATUS_INVALID
    ret

; Switch the sole online BSP between two registered kernel-covered roots.
; RDI=root set, RSI=target root PA, RDX=expected root-set generation,
; RCX=target PAGING_SPACE_INFO, R8=current PAGING_SPACE_INFO.
; Both spaces are PCID-0 and sealed. IF must be clear. Multi-CPU switches are
; rejected; a later scheduler must use a shootdown-aware per-CPU activation API.
; Every switch reloads CR3 with bit 63 clear, flushes global translations through
; CR4.PGE when enabled, updates both space flush states, and republishes the BSP
; root under the root-set lock. A post-CR3 error is fatal to the caller.
paging_root_set_switch_active_root:
    test rdi, rdi
    jz .switch_invalid_nostack
    test rsi, rsi
    jz .switch_invalid_nostack
    test rsi, 0xFFF
    jnz .switch_invalid_nostack
    test rdx, rdx
    jz .switch_invalid_nostack
    test rcx, rcx
    jz .switch_invalid_nostack
    test r8, r8
    jz .switch_invalid_nostack
    test rdi, 7
    jnz .switch_invalid_nostack
    test rcx, 7
    jnz .switch_invalid_nostack
    test r8, 7
    jnz .switch_invalid_nostack
    cmp rcx, r8
    je .switch_invalid_nostack

    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 40
    mov rbx, rdi
    mov r12, rsi
    mov r13, rdx
    mov r14, rcx
    mov r15, r8
    mov qword [rsp], PAGING_ROOT_SET_STATUS_STATE
    mov qword [rsp + 8], 0           ; current active descriptor
    mov qword [rsp + 16], 0          ; target inactive descriptor
    mov qword [rsp + 24], 0          ; current active PAGING_INFO
    mov qword [rsp + 32], 0          ; target PAGING_INFO

    pushfq
    pop rax
    test rax, 0x200
    jnz .switch_locked
    call paging_global_lock_try_acquire
    test eax, eax
    jz .switch_locked

    mov rdi, rbx
    call paging_root_set_validate_locked
    test eax, eax
    jz .switch_release
    call paging_smp_mutations_allowed
    test eax, eax
    jz .switch_release
    cmp [rbx + PAGING_ROOT_SET_INFO.generation], r13
    jne .switch_generation
    cmp qword [rbx + PAGING_ROOT_SET_INFO.generation], -1
    je .switch_generation

    ; This early transition is deliberately BSP-only. The SMP mutation gate
    ; proves the whole CPU inventory is coherent; this exact count prevents
    ; changing the address space underneath any other online processor.
    cmp dword [rel paging_smp_info_record + PAGING_SMP_INFO.online_count], 1
    jne .switch_state

    mov r10, [rbx + PAGING_ROOT_SET_INFO.roots_pointer]
    mov r11d, [rbx + PAGING_ROOT_SET_INFO.count]
    xor ebp, ebp
.switch_find_roots:
    cmp ebp, r11d
    jae .switch_roots_found
    mov eax, ebp
    imul rax, PAGING_ROOT_DESCRIPTOR_size
    lea rdi, [r10 + rax]
    mov eax, [rdi + PAGING_ROOT_DESCRIPTOR.flags]
    cmp eax, (PAGING_ROOT_FLAG_VALID | PAGING_ROOT_FLAG_ACTIVE | PAGING_ROOT_FLAG_KERNEL_COVERED)
    jne .switch_check_target
    cmp qword [rsp + 8], 0
    jne .switch_state
    mov [rsp + 8], rdi
    mov rax, [rdi + PAGING_ROOT_DESCRIPTOR.paging_info]
    mov [rsp + 24], rax
    jmp .switch_find_next
.switch_check_target:
    cmp eax, (PAGING_ROOT_FLAG_VALID | PAGING_ROOT_FLAG_INACTIVE)
    jne .switch_find_next
    mov rax, [rdi + PAGING_ROOT_DESCRIPTOR.paging_info]
    cmp [rax + PAGING_INFO.root_physical], r12
    jne .switch_find_next
    cmp qword [rsp + 16], 0
    jne .switch_state
    mov [rsp + 16], rdi
    mov [rsp + 32], rax
.switch_find_next:
    inc ebp
    jmp .switch_find_roots
.switch_roots_found:
    cmp qword [rsp + 8], 0
    je .switch_state
    cmp qword [rsp + 16], 0
    je .switch_state
    mov rax, [rsp + 24]
    cmp [rax + PAGING_INFO.root_physical], r12
    je .switch_state
    mov rdx, [rax + PAGING_INFO.root_physical]
    cmp rdx, [r15 + PAGING_SPACE_INFO.root_physical]
    jne .switch_space
    mov rax, [rsp + 32]
    mov rdx, [rax + PAGING_INFO.root_physical]
    cmp rdx, [r14 + PAGING_SPACE_INFO.root_physical]
    jne .switch_space
    test dword [rax + PAGING_INFO.flags], PAGING_FLAG_UEFI_IDENTITY_VALIDATED
    jnz .switch_space

    ; The source must be the currently active, sealed space. The destination
    ; must be sealed and explicitly require a PCID-0 flush on every re-entry.
    cmp dword [r15 + PAGING_SPACE_INFO.flags], (PAGING_SPACE_FLAG_VALID | PAGING_SPACE_FLAG_SEALED | PAGING_SPACE_FLAG_EVER_ACTIVATED)
    jne .switch_space
    cmp dword [r15 + PAGING_SPACE_INFO.pcid], 0
    jne .switch_space
    cmp qword [r15 + PAGING_SPACE_INFO.activation_generation], 0
    je .switch_space
    cmp dword [r14 + PAGING_SPACE_INFO.flags], (PAGING_SPACE_FLAG_VALID | PAGING_SPACE_FLAG_SEALED | PAGING_SPACE_FLAG_TLB_FLUSH_REQUIRED)
    jne .switch_space
    cmp dword [r14 + PAGING_SPACE_INFO.pcid], 0
    jne .switch_space
    cmp qword [r14 + PAGING_SPACE_INFO.activation_generation], 0
    je .switch_space
    cmp qword [r14 + PAGING_SPACE_INFO.activation_generation], -1
    je .switch_generation

    ; Confirm the live CR3 still belongs to the source descriptor before the
    ; point of no return. The BSP/SMP registry was independently checked above.
    mov rax, cr3
    and rax, -4096
    cmp rax, [r15 + PAGING_SPACE_INFO.root_physical]
    jne .switch_state

    ; ---- Point of no return: enter the validated destination root. ----
    mfence
    mov rax, r12
    mov cr3, rax
    mov rax, cr4
    test rax, (1 << 7)
    jz .switch_pge_flushed
    mov rcx, rax
    xor rcx, (1 << 7)
    mov cr4, rcx
    mov cr4, rax
.switch_pge_flushed:
    mov rax, cr3
    and rax, -4096
    cmp rax, r12
    jne .switch_post_state

    ; Publish exactly one ACTIVE descriptor and retain explicit flush
    ; requirements on the root being left.
    mov rdi, [rsp + 8]
    mov dword [rdi + PAGING_ROOT_DESCRIPTOR.flags], (PAGING_ROOT_FLAG_VALID | PAGING_ROOT_FLAG_INACTIVE)
    mov rdi, [rsp + 16]
    mov dword [rdi + PAGING_ROOT_DESCRIPTOR.flags], (PAGING_ROOT_FLAG_VALID | PAGING_ROOT_FLAG_ACTIVE | PAGING_ROOT_FLAG_KERNEL_COVERED)
    mov dword [r15 + PAGING_SPACE_INFO.flags], (PAGING_SPACE_FLAG_VALID | PAGING_SPACE_FLAG_SEALED | PAGING_SPACE_FLAG_TLB_FLUSH_REQUIRED)
    mov dword [r14 + PAGING_SPACE_INFO.flags], (PAGING_SPACE_FLAG_VALID | PAGING_SPACE_FLAG_SEALED | PAGING_SPACE_FLAG_EVER_ACTIVATED)
    inc qword [r14 + PAGING_SPACE_INFO.activation_generation]
    inc qword [rbx + PAGING_ROOT_SET_INFO.generation]

    ; Root inventory and hardware CR3 now agree. Publish the same root and
    ; generation in the BSP's online-CPU descriptor before releasing the lock.
    call paging_smp_current_apic_id
    mov esi, eax
    lea rdi, [rel paging_smp_info_record]
    mov rdx, r12
    mov rcx, [rbx + PAGING_ROOT_SET_INFO.generation]
    call paging_smp_bsp_root_handoff
    test eax, eax
    jnz .switch_post_state
    mov rdi, rbx
    call paging_root_set_validate_locked
    test eax, eax
    jz .switch_post_state
    mov dword [rsp], PAGING_ROOT_SET_STATUS_OK
    jmp .switch_release

.switch_generation:
    mov dword [rsp], PAGING_ROOT_SET_STATUS_GENERATION
    jmp .switch_release
.switch_space:
    mov dword [rsp], PAGING_ROOT_SET_STATUS_SPACE
    jmp .switch_release
.switch_state:
    mov dword [rsp], PAGING_ROOT_SET_STATUS_STATE
    jmp .switch_release
.switch_post_state:
    ; CR3 has already changed. The caller must halt rather than resume on
    ; metadata that failed to publish or validate.
    mov dword [rsp], PAGING_ROOT_SET_STATUS_STATE
.switch_release:
    call paging_global_lock_release
    mov eax, [rsp]
    jmp .switch_return
.switch_locked:
    mov eax, PAGING_ROOT_SET_STATUS_LOCKED
    jmp .switch_return
.switch_return:
    add rsp, 40
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.switch_invalid_nostack:
    mov eax, PAGING_ROOT_SET_STATUS_INVALID
    ret

; RDI=sealed root set, RSI=caller-owned PAGING_ROOT_DESCRIPTOR.
paging_root_set_register_inactive:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 8
    mov rbx, rdi
    mov rbp, rsi
    test rbx, rbx
    jz .register_invalid
    test rbp, rbp
    jz .register_invalid
    test rbx, 7
    jnz .register_invalid
    test rbp, 7
    jnz .register_invalid
    mov rax, rbp
    add rax, PAGING_ROOT_DESCRIPTOR_size
    jc .register_invalid
    mov [rsp], rax              ; caller descriptor scratch end
    pushfq
    pop rax
    test rax, 0x200
    jnz .register_locked
    call paging_global_lock_try_acquire
    test eax, eax
    jz .register_locked
    mov rdi, rbx
    call paging_root_set_validate_locked
    test eax, eax
    jz .register_state
    call paging_smp_mutations_allowed
    test eax, eax
    jz .register_state
    cmp dword [rbp + PAGING_ROOT_DESCRIPTOR.flags], (PAGING_ROOT_FLAG_VALID | PAGING_ROOT_FLAG_INACTIVE)
    jne .register_invalid_locked
    cmp dword [rbp + PAGING_ROOT_DESCRIPTOR.reserved], 0
    jne .register_invalid_locked
    mov r12, [rbp + PAGING_ROOT_DESCRIPTOR.paging_info]
    test r12, r12
    jz .register_invalid_locked
    test r12, 7
    jnz .register_invalid_locked
    cmp qword [rbp + PAGING_ROOT_DESCRIPTOR.table_resolver], 0
    je .register_invalid_locked
    cmp qword [rbp + PAGING_ROOT_DESCRIPTOR.table_owner_validator], 0
    je .register_invalid_locked
    cmp qword [rbp + PAGING_ROOT_DESCRIPTOR.resolver_cookie], 0
    je .register_invalid_locked
    cmp qword [rbp + PAGING_ROOT_DESCRIPTOR.owner_cookie], 0
    je .register_invalid_locked
    mov eax, [r12 + PAGING_INFO.flags]
    test eax, PAGING_FLAG_VALID
    jz .register_invalid_locked
    test eax, ~(PAGING_FLAG_VALID | PAGING_FLAG_NXE | PAGING_FLAG_LA57 | PAGING_FLAG_PCID | PAGING_FLAG_WRITE_PROTECT | PAGING_FLAG_GLOBAL_PAGES | PAGING_FLAG_PAGE_1G | PAGING_FLAG_UEFI_IDENTITY_VALIDATED)
    jnz .register_invalid_locked
    cmp dword [r12 + PAGING_INFO.reserved], 0
    jne .register_invalid_locked
    mov ecx, [r12 + PAGING_INFO.physical_address_bits]
    cmp ecx, 32
    jb .register_invalid_locked
    cmp ecx, 52
    ja .register_invalid_locked
    mov eax, [r12 + PAGING_INFO.level_count]
    cmp eax, 4
    je .register_levels_ok
    cmp eax, 5
    jne .register_invalid_locked
.register_levels_ok:
    mov eax, [r12 + PAGING_INFO.virtual_address_bits]
    cmp eax, 48
    je .register_virtual_ok
    cmp eax, 57
    jne .register_invalid_locked
.register_virtual_ok:
    ; Paging metadata must describe a self-consistent architectural mode.
    mov eax, [r12 + PAGING_INFO.level_count]
    cmp eax, 4
    je .register_four_level
    cmp dword [r12 + PAGING_INFO.virtual_address_bits], 57
    jne .register_invalid_locked
    test dword [r12 + PAGING_INFO.flags], PAGING_FLAG_LA57
    jz .register_invalid_locked
    test qword [r12 + PAGING_INFO.cr4], (1 << 12)
    jz .register_invalid_locked
    jmp .register_arch_flags
.register_four_level:
    cmp dword [r12 + PAGING_INFO.virtual_address_bits], 48
    jne .register_invalid_locked
    test dword [r12 + PAGING_INFO.flags], PAGING_FLAG_LA57
    jnz .register_invalid_locked
    test qword [r12 + PAGING_INFO.cr4], (1 << 12)
    jnz .register_invalid_locked
.register_arch_flags:
    mov eax, [r12 + PAGING_INFO.flags]
    test eax, PAGING_FLAG_NXE
    jz .register_nxe_clear
    test qword [r12 + PAGING_INFO.efer], (1 << 11)
    jz .register_invalid_locked
    jmp .register_nxe_done
.register_nxe_clear:
    test qword [r12 + PAGING_INFO.efer], (1 << 11)
    jnz .register_invalid_locked
.register_nxe_done:
    test eax, PAGING_FLAG_PCID
    jz .register_pcid_clear
    test qword [r12 + PAGING_INFO.cr4], (1 << 17)
    jz .register_invalid_locked
    jmp .register_pcid_done
.register_pcid_clear:
    test qword [r12 + PAGING_INFO.cr4], (1 << 17)
    jnz .register_invalid_locked
.register_pcid_done:
    test eax, PAGING_FLAG_WRITE_PROTECT
    jz .register_wp_clear
    test qword [r12 + PAGING_INFO.cr0], (1 << 16)
    jz .register_invalid_locked
    jmp .register_wp_done
.register_wp_clear:
    test qword [r12 + PAGING_INFO.cr0], (1 << 16)
    jnz .register_invalid_locked
.register_wp_done:
    test eax, PAGING_FLAG_GLOBAL_PAGES
    jz .register_global_clear
    test qword [r12 + PAGING_INFO.cr4], (1 << 7)
    jz .register_invalid_locked
    jmp .register_global_done
.register_global_clear:
    test qword [r12 + PAGING_INFO.cr4], (1 << 7)
    jnz .register_invalid_locked
.register_global_done:
    mov rax, [r12 + PAGING_INFO.root_physical]
    test rax, 0xFFF
    jnz .register_invalid_locked
    mov rdx, 1
    shl rdx, cl
    cmp rax, rdx
    jae .register_invalid_locked
    ; CR3 is masked using MAXPHYADDR.
    mov ecx, [r12 + PAGING_INFO.physical_address_bits]
    mov rdx, 1
    shl rdx, cl
    dec rdx
    and rdx, -4096
    and rdx, [r12 + PAGING_INFO.cr3_raw]
    cmp rdx, rax
    jne .register_invalid_locked
    ; Match the currently active architectural mode across all roots.
    mov r13, [rbx + PAGING_ROOT_SET_INFO.roots_pointer]
    mov r14, [r13 + PAGING_ROOT_DESCRIPTOR.paging_info]
    mov rax, [r12 + PAGING_INFO.cr0]
    cmp rax, [r14 + PAGING_INFO.cr0]
    jne .register_invalid_locked
    mov rax, [r12 + PAGING_INFO.cr4]
    cmp rax, [r14 + PAGING_INFO.cr4]
    jne .register_invalid_locked
    mov rax, [r12 + PAGING_INFO.efer]
    cmp rax, [r14 + PAGING_INFO.efer]
    jne .register_invalid_locked
    mov eax, [r12 + PAGING_INFO.level_count]
    cmp eax, [r14 + PAGING_INFO.level_count]
    jne .register_invalid_locked
    mov eax, [r12 + PAGING_INFO.virtual_address_bits]
    cmp eax, [r14 + PAGING_INFO.virtual_address_bits]
    jne .register_invalid_locked
    mov eax, [r12 + PAGING_INFO.physical_address_bits]
    cmp eax, [r14 + PAGING_INFO.physical_address_bits]
    jne .register_invalid_locked
    mov eax, [r12 + PAGING_INFO.flags]
    and eax, (PAGING_FLAG_NXE | PAGING_FLAG_LA57 | PAGING_FLAG_PCID | PAGING_FLAG_WRITE_PROTECT | PAGING_FLAG_GLOBAL_PAGES | PAGING_FLAG_PAGE_1G)
    mov edx, [r14 + PAGING_INFO.flags]
    and edx, (PAGING_FLAG_NXE | PAGING_FLAG_LA57 | PAGING_FLAG_PCID | PAGING_FLAG_WRITE_PROTECT | PAGING_FLAG_GLOBAL_PAGES | PAGING_FLAG_PAGE_1G)
    cmp eax, edx
    jne .register_invalid_locked
    ; Caller descriptor storage must not alias the root-set header, descriptor
    ; array, or the PAGING_INFO record copied by reference into the registry.
    mov r8, rbp
    add r8, PAGING_ROOT_DESCRIPTOR_size
    jc .register_invalid_locked
    mov r9, rbx
    add r9, PAGING_ROOT_SET_INFO_size
    jc .register_invalid_locked
    cmp rbp, r9
    jae .register_source_header_disjoint
    cmp rbx, r8
    jb .register_invalid_locked
.register_source_header_disjoint:
    mov r9, [rbx + PAGING_ROOT_SET_INFO.roots_pointer]
    mov rax, [rbx + PAGING_ROOT_SET_INFO.capacity]
    imul rax, PAGING_ROOT_DESCRIPTOR_size
    add rax, r9
    jc .register_invalid_locked
    cmp rbp, rax
    jae .register_source_array_disjoint
    cmp r9, r8
    jb .register_invalid_locked
.register_source_array_disjoint:
    mov r9, r12
    add r9, PAGING_INFO_size
    jc .register_invalid_locked
    cmp rbp, r9
    jae .register_source_info_disjoint
    cmp r12, r8
    jb .register_invalid_locked
.register_source_info_disjoint:
    ; The new PAGING_INFO record itself must be disjoint from the set header
    ; and full descriptor array, and from every already registered info record.
    mov r8, r12
    add r8, PAGING_INFO_size
    jc .register_invalid_locked
    mov r9, rbx
    add r9, PAGING_ROOT_SET_INFO_size
    jc .register_invalid_locked
    cmp r12, r9
    jae .register_info_header_disjoint
    cmp rbx, r8
    jb .register_invalid_locked
.register_info_header_disjoint:
    mov r9, r13
    mov rax, [rbx + PAGING_ROOT_SET_INFO.capacity]
    imul rax, PAGING_ROOT_DESCRIPTOR_size
    add r9, rax
    jc .register_invalid_locked
    cmp r12, r9
    jae .register_info_array_disjoint
    cmp r13, r8
    jb .register_invalid_locked
.register_info_array_disjoint:
    mov r15, [r12 + PAGING_INFO.root_physical]
    mov ecx, [rbx + PAGING_ROOT_SET_INFO.count]
    xor edx, edx
.register_duplicate_loop:
    cmp edx, ecx
    jae .register_duplicate_done
    mov rax, rdx
    imul rax, PAGING_ROOT_DESCRIPTOR_size
    add rax, r13
    mov rax, [rax + PAGING_ROOT_DESCRIPTOR.paging_info]
    cmp rax, r12
    je .register_duplicate
    mov r9, rax
    add r9, PAGING_INFO_size
    jc .register_invalid_locked
    ; The input descriptor scratch must also be disjoint from all previously
    ; registered PAGING_INFO records before it can be used as a copy source.
    cmp rbp, r9
    jae .register_source_previous_info_disjoint
    cmp rax, [rsp]
    jb .register_invalid_locked
.register_source_previous_info_disjoint:
    cmp r12, r9
    jae .register_info_record_disjoint
    cmp rax, r8
    jb .register_invalid_locked
.register_info_record_disjoint:
    cmp r15, [rax + PAGING_INFO.root_physical]
    je .register_duplicate
    inc edx
    jmp .register_duplicate_loop
.register_duplicate_done:
    mov eax, [rbx + PAGING_ROOT_SET_INFO.count]
    cmp eax, [rbx + PAGING_ROOT_SET_INFO.capacity]
    jae .register_capacity
    cmp qword [rbx + PAGING_ROOT_SET_INFO.generation], -1
    je .register_generation
    mov ecx, eax
    imul rcx, PAGING_ROOT_DESCRIPTOR_size
    add rcx, r13
    mov rsi, rbp
    mov rdi, rcx
    mov ecx, PAGING_ROOT_DESCRIPTOR_size / 8
    cld
    rep movsq
    inc dword [rbx + PAGING_ROOT_SET_INFO.count]
    inc qword [rbx + PAGING_ROOT_SET_INFO.generation]
    call paging_global_lock_release
    xor eax, eax
    jmp .register_return
.register_duplicate:
    mov eax, PAGING_ROOT_SET_STATUS_DUPLICATE
    jmp .register_release
.register_capacity:
    mov eax, PAGING_ROOT_SET_STATUS_CAPACITY
    jmp .register_release
.register_generation:
    mov eax, PAGING_ROOT_SET_STATUS_GENERATION
    jmp .register_release
.register_state:
    mov eax, PAGING_ROOT_SET_STATUS_STATE
    jmp .register_release
.register_invalid_locked:
    mov eax, PAGING_ROOT_SET_STATUS_INVALID
.register_release:
    call paging_global_lock_release
    jmp .register_return
.register_locked:
    mov eax, PAGING_ROOT_SET_STATUS_LOCKED
    jmp .register_return
.register_invalid:
    mov eax, PAGING_ROOT_SET_STATUS_INVALID
.register_return:
    add rsp, 8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

; RDI=root set, RSI=root physical, RDX=PAGING_SPACE_INFO *,
; RCX=PAGING_SPACE_CONTEXT *. Begin irreversible retirement of an inactive
; root. It remains in the inventory and is still scanned by the alias guard.
; New mapping commits, mapping-ledger additions, and activation are refused;
; existing mappings may be unmapped. This API does not reclaim table pages.
paging_root_set_retire_inactive:
    test rdi, rdi
    jz .retire_invalid_nostack
    test rsi, rsi
    jz .retire_invalid_nostack
    test rdx, rdx
    jz .retire_invalid_nostack
    test rcx, rcx
    jz .retire_invalid_nostack
    test rdi, 7
    jnz .retire_invalid_nostack
    test rdx, 7
    jnz .retire_invalid_nostack
    test rcx, 7
    jnz .retire_invalid_nostack
    mov rax, rdi
    add rax, PAGING_ROOT_SET_INFO_size
    jc .retire_invalid_nostack
    mov rax, rdx
    add rax, PAGING_SPACE_INFO_size
    jc .retire_invalid_nostack
    mov rax, rcx
    add rax, PAGING_SPACE_CONTEXT_size
    jc .retire_invalid_nostack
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
    mov r13, rcx
    mov qword [rsp], 0
    pushfq
    pop rax
    test rax, 0x200
    jnz .retire_locked
    call paging_global_lock_try_acquire
    test eax, eax
    jz .retire_locked

    mov rdi, rbx
    call paging_root_set_validate_locked
    test eax, eax
    jz .retire_state
    call paging_smp_mutations_allowed
    test eax, eax
    jz .retire_state
    ; Caller-owned space metadata must not overlap the root-set header,
    ; descriptor capacity, or each other before any lifecycle flag is written.
    mov rdi, rbx
    mov esi, PAGING_ROOT_SET_INFO_size
    mov rdx, r12
    mov ecx, PAGING_SPACE_INFO_size
    call paging_space_ranges_disjoint
    test eax, eax
    jz .retire_space
    mov rdi, rbx
    mov esi, PAGING_ROOT_SET_INFO_size
    mov rdx, r13
    mov ecx, PAGING_SPACE_CONTEXT_size
    call paging_space_ranges_disjoint
    test eax, eax
    jz .retire_space
    mov rdi, [rbx + PAGING_ROOT_SET_INFO.roots_pointer]
    mov esi, [rbx + PAGING_ROOT_SET_INFO.capacity]
    imul rsi, PAGING_ROOT_DESCRIPTOR_size
    mov rdx, r12
    mov ecx, PAGING_SPACE_INFO_size
    call paging_space_ranges_disjoint
    test eax, eax
    jz .retire_space
    mov rdi, [rbx + PAGING_ROOT_SET_INFO.roots_pointer]
    mov esi, [rbx + PAGING_ROOT_SET_INFO.capacity]
    imul rsi, PAGING_ROOT_DESCRIPTOR_size
    mov rdx, r13
    mov ecx, PAGING_SPACE_CONTEXT_size
    call paging_space_ranges_disjoint
    test eax, eax
    jz .retire_space
    mov rdi, r12
    mov esi, PAGING_SPACE_INFO_size
    mov rdx, r13
    mov ecx, PAGING_SPACE_CONTEXT_size
    call paging_space_ranges_disjoint
    test eax, eax
    jz .retire_space
    mov rdi, r12
    mov rsi, r13
    call paging_space_validate_pair
    test eax, eax
    jnz .retire_space
    mov rdi, r12
    mov rsi, r13
    call paging_space_validate_ledger
    test eax, eax
    jnz .retire_space

    mov eax, [r12 + PAGING_SPACE_INFO.flags]
    test eax, PAGING_SPACE_FLAG_VALID
    jz .retire_space
    test eax, (PAGING_SPACE_FLAG_SEALED | PAGING_SPACE_FLAG_EVER_ACTIVATED | PAGING_SPACE_FLAG_RETIRING)
    jnz .retire_state
    test eax, PAGING_SPACE_FLAG_TLB_FLUSH_REQUIRED
    jz .retire_space
    cmp dword [r12 + PAGING_SPACE_INFO.pcid], 0
    jne .retire_space
    cmp qword [r12 + PAGING_SPACE_INFO.generation], -1
    je .retire_space
    cmp qword [rbx + PAGING_ROOT_SET_INFO.generation], -1
    je .retire_space

    mov r14, [r13 + PAGING_SPACE_CONTEXT.target_paging_info]
    test r14, r14
    jz .retire_space
    test r14, 7
    jnz .retire_space
    mov rax, r14
    add rax, PAGING_INFO_size
    jc .retire_space
    mov r15, [r13 + PAGING_SPACE_CONTEXT.active_paging_info]
    test r15, r15
    jz .retire_space
    test r15, 7
    jnz .retire_space
    mov rax, r15
    add rax, PAGING_INFO_size
    jc .retire_space
    ; All lifecycle records and both PAGING_INFO snapshots must be disjoint.
    ; Validate this explicitly because the general pair validator checks
    ; pointer shape and semantic equality, not every caller-storage alias.
    mov rdi, r12
    mov esi, PAGING_SPACE_INFO_size
    mov rdx, r14
    mov ecx, PAGING_INFO_size
    call paging_space_ranges_disjoint
    test eax, eax
    jz .retire_space
    mov rdi, r13
    mov esi, PAGING_SPACE_CONTEXT_size
    mov rdx, r14
    mov ecx, PAGING_INFO_size
    call paging_space_ranges_disjoint
    test eax, eax
    jz .retire_space
    mov rdi, r12
    mov esi, PAGING_SPACE_INFO_size
    mov rdx, r15
    mov ecx, PAGING_INFO_size
    call paging_space_ranges_disjoint
    test eax, eax
    jz .retire_space
    mov rdi, r13
    mov esi, PAGING_SPACE_CONTEXT_size
    mov rdx, r15
    mov ecx, PAGING_INFO_size
    call paging_space_ranges_disjoint
    test eax, eax
    jz .retire_space
    mov rdi, r14
    mov esi, PAGING_INFO_size
    mov rdx, r15
    mov ecx, PAGING_INFO_size
    call paging_space_ranges_disjoint
    test eax, eax
    jz .retire_space
    cmp [r14 + PAGING_INFO.root_physical], rbp
    jne .retire_space
    cmp [r12 + PAGING_SPACE_INFO.root_physical], rbp
    jne .retire_space
    ; Read CR3 independently; the candidate must not be the live root even if
    ; caller-supplied descriptor flags or context records were corrupted.
    mov rax, cr3
    mov ecx, [r14 + PAGING_INFO.physical_address_bits]
    cmp ecx, 32
    jb .retire_space
    cmp ecx, 52
    ja .retire_space
    mov rdx, 1
    shl rdx, cl
    dec rdx
    and rdx, -4096
    and rax, rdx
    cmp rax, rbp
    je .retire_state

    mov r15, [rbx + PAGING_ROOT_SET_INFO.roots_pointer]
    mov ecx, [rbx + PAGING_ROOT_SET_INFO.count]
    xor r14d, r14d
.retire_find:
    cmp r14d, ecx
    jae .retire_not_found
    mov eax, r14d
    imul rax, PAGING_ROOT_DESCRIPTOR_size
    add rax, r15
    mov rdx, [rax + PAGING_ROOT_DESCRIPTOR.paging_info]
    cmp rdx, [r13 + PAGING_SPACE_CONTEXT.target_paging_info]
    je .retire_match
    cmp [rdx + PAGING_INFO.root_physical], rbp
    je .retire_duplicate
    inc r14d
    jmp .retire_find
.retire_match:
    cmp dword [rax + PAGING_ROOT_DESCRIPTOR.flags], (PAGING_ROOT_FLAG_VALID | PAGING_ROOT_FLAG_INACTIVE)
    jne .retire_state
    mov [rsp], rax
    jmp .retire_publish
.retire_duplicate:
    jmp .retire_space
.retire_not_found:
    jmp .retire_space
.retire_publish:
    mov rax, [rsp]
    or dword [rax + PAGING_ROOT_DESCRIPTOR.flags], PAGING_ROOT_FLAG_RETIRING
    or dword [r12 + PAGING_SPACE_INFO.flags], PAGING_SPACE_FLAG_RETIRING
    inc qword [r12 + PAGING_SPACE_INFO.generation]
    inc qword [rbx + PAGING_ROOT_SET_INFO.generation]
    mov dword [r12 + PAGING_SPACE_INFO.last_error], PAGING_SPACE_ERROR_NONE
    call paging_global_lock_release
    xor eax, eax
    jmp .retire_return
.retire_space:
    mov eax, PAGING_ROOT_SET_STATUS_SPACE
    jmp .retire_release
.retire_state:
    mov eax, PAGING_ROOT_SET_STATUS_RETIRE
.retire_release:
    call paging_global_lock_release
    jmp .retire_return
.retire_locked:
    mov eax, PAGING_ROOT_SET_STATUS_LOCKED
.retire_return:
    add rsp, 8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.retire_invalid_nostack:
    mov eax, PAGING_ROOT_SET_STATUS_INVALID
    ret

; RDI=sealed root set, RSI=physical root to unregister. Inactive-only removal
; compacts the descriptor array and advances the inventory generation. A
; retiring root remains registered until a later teardown executor proves its
; mappings and table pages have been safely detached/reclaimed.
paging_root_set_unregister_inactive:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 8
    mov rbx, rdi
    mov r15, rsi
    test rbx, rbx
    jz .unregister_invalid
    test r15, r15
    jz .unregister_invalid
    test rbx, 7
    jnz .unregister_invalid
    test r15, 0xFFF
    jnz .unregister_invalid
    pushfq
    pop rax
    test rax, 0x200
    jnz .unregister_locked
    call paging_global_lock_try_acquire
    test eax, eax
    jz .unregister_locked
    mov rdi, rbx
    call paging_root_set_validate_locked
    test eax, eax
    jz .unregister_state
    call paging_smp_mutations_allowed
    test eax, eax
    jz .unregister_state
    mov r12, [rbx + PAGING_ROOT_SET_INFO.roots_pointer]
    mov r13d, [rbx + PAGING_ROOT_SET_INFO.count]
    xor r14d, r14d
.unregister_find:
    cmp r14d, r13d
    jae .unregister_not_found
    mov eax, r14d
    imul rax, PAGING_ROOT_DESCRIPTOR_size
    add rax, r12
    mov rax, [rax + PAGING_ROOT_DESCRIPTOR.paging_info]
    cmp r15, [rax + PAGING_INFO.root_physical]
    je .unregister_found
    inc r14d
    jmp .unregister_find
.unregister_found:
    mov eax, r14d
    imul rax, PAGING_ROOT_DESCRIPTOR_size
    add rax, r12
    cmp dword [rax + PAGING_ROOT_DESCRIPTOR.flags], (PAGING_ROOT_FLAG_VALID | PAGING_ROOT_FLAG_INACTIVE)
    jne .unregister_active
    mov rdi, r15
    call paging_aperture_root_has_reservation
    test eax, eax
    jnz .unregister_not_empty
    cmp qword [rbx + PAGING_ROOT_SET_INFO.generation], -1
    je .unregister_generation
    ; The active CR3 root can never be removed, even if flags were corrupted.
    mov rax, cr3
    mov rcx, [rbx + PAGING_ROOT_SET_INFO.roots_pointer]
    mov rcx, [rcx + PAGING_ROOT_DESCRIPTOR.paging_info]
    mov ecx, [rcx + PAGING_INFO.physical_address_bits]
    mov rdx, 1
    shl rdx, cl
    dec rdx
    and rdx, -4096
    and rax, rdx
    cmp rax, r15
    je .unregister_active
    ; Move later descriptors down; the inventory remains sealed under the lock.
    mov eax, r14d
    imul rax, PAGING_ROOT_DESCRIPTOR_size
    add rax, r12
    lea rdi, [rax]
    mov esi, r14d
    inc esi
    imul rsi, PAGING_ROOT_DESCRIPTOR_size
    add rsi, r12
    mov ecx, r13d
    sub ecx, r14d
    dec ecx
    jz .unregister_no_shift
    imul rcx, PAGING_ROOT_DESCRIPTOR_size / 8
    cld
    rep movsq
.unregister_no_shift:
    cld
    dec r13d
    mov dword [rbx + PAGING_ROOT_SET_INFO.count], r13d
    inc qword [rbx + PAGING_ROOT_SET_INFO.generation]
    mov eax, r13d
    imul rax, PAGING_ROOT_DESCRIPTOR_size
    add rax, r12
    mov rdi, rax
    xor eax, eax
    mov ecx, PAGING_ROOT_DESCRIPTOR_size / 8
    rep stosq
    call paging_global_lock_release
    xor eax, eax
    jmp .unregister_return
.unregister_not_found:
    mov eax, PAGING_ROOT_SET_STATUS_NOT_FOUND
    jmp .unregister_release
.unregister_active:
    mov eax, PAGING_ROOT_SET_STATUS_ACTIVE
    jmp .unregister_release
.unregister_not_empty:
    mov eax, PAGING_ROOT_SET_STATUS_NOT_EMPTY
    jmp .unregister_release
.unregister_generation:
    mov eax, PAGING_ROOT_SET_STATUS_GENERATION
    jmp .unregister_release
.unregister_state:
    mov eax, PAGING_ROOT_SET_STATUS_STATE
.unregister_release:
    call paging_global_lock_release
    jmp .unregister_return
.unregister_locked:
    mov eax, PAGING_ROOT_SET_STATUS_LOCKED
    jmp .unregister_return
.unregister_invalid:
    mov eax, PAGING_ROOT_SET_STATUS_INVALID
.unregister_return:
    add rsp, 8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret


; Finalize a retired inactive root after every mapping and child table has
; already been removed. The root remains in the inventory until its release
; callback succeeds, so a failed callback leaves a retryable, owned root.
;
; This is intentionally a finalization gate, not a recursive tree destroyer:
; a nonempty root is rejected. Existing unmap operations detach empty child
; tables and return them through their checked release callback. Their failures
; are accumulated in PAGING_SPACE_INFO.table_page_release_failures and block
; finalization permanently unless an external recovery procedure repairs the
; allocator ledger and supplies a fresh, independently validated lifecycle.
;
; RDI=PAGING_ROOT_SET_FINALIZE_CONTEXT * -> PAGING_ROOT_SET_STATUS_*.
paging_root_set_finalize_retired:
    test rdi, rdi
    jz .finalize_invalid_nostack
    test rdi, 7
    jnz .finalize_invalid_nostack
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 120
    mov rbx, rdi
    cmp dword [rbx + PAGING_ROOT_SET_FINALIZE_CONTEXT.flags], PAGING_ROOT_SET_FINALIZE_CONTEXT_VALID
    jne .finalize_invalid
    cmp dword [rbx + PAGING_ROOT_SET_FINALIZE_CONTEXT.reserved], 0
    jne .finalize_invalid
    mov rbp, [rbx + PAGING_ROOT_SET_FINALIZE_CONTEXT.root_set]
    mov r12, [rbx + PAGING_ROOT_SET_FINALIZE_CONTEXT.space_info]
    mov r13, [rbx + PAGING_ROOT_SET_FINALIZE_CONTEXT.space_context]
    mov r14, [rbx + PAGING_ROOT_SET_FINALIZE_CONTEXT.root_physical]
    mov r15, [rbx + PAGING_ROOT_SET_FINALIZE_CONTEXT.release_root_page]
    mov [rsp + 8], rbp
    mov [rsp + 16], r12
    mov [rsp + 24], r13
    mov [rsp + 32], r14
    mov [rsp + 88], r15
    mov rax, [rbx + PAGING_ROOT_SET_FINALIZE_CONTEXT.release_cookie]
    mov [rsp + 96], rax
    test rbp, rbp
    jz .finalize_invalid
    test r12, r12
    jz .finalize_invalid
    test r13, r13
    jz .finalize_invalid
    test r14, r14
    jz .finalize_invalid
    test r14, 0xFFF
    jnz .finalize_invalid
    test r15, r15
    jz .finalize_invalid
    test rbp, 7
    jnz .finalize_invalid
    test r12, 7
    jnz .finalize_invalid
    test r13, 7
    jnz .finalize_invalid
    mov rax, rbp
    add rax, PAGING_ROOT_SET_INFO_size
    jc .finalize_invalid
    mov rax, r12
    add rax, PAGING_SPACE_INFO_size
    jc .finalize_invalid
    mov rax, r13
    add rax, PAGING_SPACE_CONTEXT_size
    jc .finalize_invalid
    mov rax, rbx
    add rax, PAGING_ROOT_SET_FINALIZE_CONTEXT_size
    jc .finalize_invalid

    ; Capture and validate both paging-info pointers before any callback.
    mov rax, [r13 + PAGING_SPACE_CONTEXT.target_paging_info]
    test rax, rax
    jz .finalize_metadata
    test rax, 7
    jnz .finalize_metadata
    mov rcx, rax
    add rcx, PAGING_INFO_size
    jc .finalize_metadata
    mov [rsp + 64], rax
    mov rax, [r13 + PAGING_SPACE_CONTEXT.active_paging_info]
    test rax, rax
    jz .finalize_metadata
    test rax, 7
    jnz .finalize_metadata
    mov rcx, rax
    add rcx, PAGING_INFO_size
    jc .finalize_metadata
    mov [rsp + 72], rax

    ; Caller control and lifecycle storage must be pairwise disjoint.
%macro FINALIZE_DISJOINT 4
    mov rdi, %1
    mov esi, %2
    mov rdx, %3
    mov ecx, %4
    call paging_space_ranges_disjoint
    test eax, eax
    jz .finalize_metadata
%endmacro
    FINALIZE_DISJOINT rbx, PAGING_ROOT_SET_FINALIZE_CONTEXT_size, rbp, PAGING_ROOT_SET_INFO_size
    FINALIZE_DISJOINT rbx, PAGING_ROOT_SET_FINALIZE_CONTEXT_size, r12, PAGING_SPACE_INFO_size
    FINALIZE_DISJOINT rbx, PAGING_ROOT_SET_FINALIZE_CONTEXT_size, r13, PAGING_SPACE_CONTEXT_size
    FINALIZE_DISJOINT rbx, PAGING_ROOT_SET_FINALIZE_CONTEXT_size, [rsp + 64], PAGING_INFO_size
    FINALIZE_DISJOINT rbx, PAGING_ROOT_SET_FINALIZE_CONTEXT_size, [rsp + 72], PAGING_INFO_size
    FINALIZE_DISJOINT rbp, PAGING_ROOT_SET_INFO_size, r12, PAGING_SPACE_INFO_size
    FINALIZE_DISJOINT rbp, PAGING_ROOT_SET_INFO_size, r13, PAGING_SPACE_CONTEXT_size
    FINALIZE_DISJOINT rbp, PAGING_ROOT_SET_INFO_size, [rsp + 64], PAGING_INFO_size
    FINALIZE_DISJOINT rbp, PAGING_ROOT_SET_INFO_size, [rsp + 72], PAGING_INFO_size
    FINALIZE_DISJOINT r12, PAGING_SPACE_INFO_size, r13, PAGING_SPACE_CONTEXT_size
    FINALIZE_DISJOINT r12, PAGING_SPACE_INFO_size, [rsp + 64], PAGING_INFO_size
    FINALIZE_DISJOINT r12, PAGING_SPACE_INFO_size, [rsp + 72], PAGING_INFO_size
    FINALIZE_DISJOINT r13, PAGING_SPACE_CONTEXT_size, [rsp + 64], PAGING_INFO_size
    FINALIZE_DISJOINT r13, PAGING_SPACE_CONTEXT_size, [rsp + 72], PAGING_INFO_size
    FINALIZE_DISJOINT [rsp + 64], PAGING_INFO_size, [rsp + 72], PAGING_INFO_size
%unmacro FINALIZE_DISJOINT 4

    ; IF=0 and the global mutation lock are mandatory for the full operation.
    pushfq
    pop rax
    test rax, 0x200
    jnz .finalize_locked
    lea rax, [rel paging_global_mutation_lock]
    mov [rsp], rax
    call paging_global_lock_try_acquire
    test eax, eax
    jz .finalize_locked

    mov rdi, rbp
    call paging_root_set_validate_locked
    test eax, eax
    jz .finalize_state

    ; Validate the complete root-descriptor and mapping-storage extents, then
    ; reject every overlap with the finalizer and lifecycle control records.
    mov rax, [rbp + PAGING_ROOT_SET_INFO.roots_pointer]
    mov [rsp + 56], rax
    mov eax, [rbp + PAGING_ROOT_SET_INFO.capacity]
    imul rdx, rax, PAGING_ROOT_DESCRIPTOR_size
    mov [rsp + 48], rdx
    add rdx, [rsp + 56]
    jc .finalize_metadata
    mov rax, [r12 + PAGING_SPACE_INFO.mappings_pointer]
    mov [rsp + 104], rax
    mov eax, [r12 + PAGING_SPACE_INFO.mapping_capacity]
    imul rdx, rax, PAGING_SPACE_MAPPING_size
    mov [rsp + 112], rdx
    add rdx, [rsp + 104]
    jc .finalize_metadata
%macro FINALIZE_DISJOINT 4
    mov rdi, %1
    mov esi, %2
    mov rdx, %3
    mov rcx, %4
    call paging_space_ranges_disjoint
    test eax, eax
    jz .finalize_metadata
%endmacro
    FINALIZE_DISJOINT [rsp + 56], [rsp + 48], rbx, PAGING_ROOT_SET_FINALIZE_CONTEXT_size
    FINALIZE_DISJOINT [rsp + 56], [rsp + 48], r12, PAGING_SPACE_INFO_size
    FINALIZE_DISJOINT [rsp + 56], [rsp + 48], r13, PAGING_SPACE_CONTEXT_size
    FINALIZE_DISJOINT [rsp + 56], [rsp + 48], [rsp + 64], PAGING_INFO_size
    FINALIZE_DISJOINT [rsp + 56], [rsp + 48], [rsp + 72], PAGING_INFO_size
    FINALIZE_DISJOINT [rsp + 56], [rsp + 48], [rsp + 104], [rsp + 112]
    FINALIZE_DISJOINT rbp, PAGING_ROOT_SET_INFO_size, [rsp + 104], [rsp + 112]
    FINALIZE_DISJOINT rbx, PAGING_ROOT_SET_FINALIZE_CONTEXT_size, [rsp + 104], [rsp + 112]
    FINALIZE_DISJOINT r12, PAGING_SPACE_INFO_size, [rsp + 104], [rsp + 112]
    FINALIZE_DISJOINT r13, PAGING_SPACE_CONTEXT_size, [rsp + 104], [rsp + 112]
    FINALIZE_DISJOINT [rsp + 64], PAGING_INFO_size, [rsp + 104], [rsp + 112]
    FINALIZE_DISJOINT [rsp + 72], PAGING_INFO_size, [rsp + 104], [rsp + 112]
%unmacro FINALIZE_DISJOINT 4

    mov rdi, r12
    mov rsi, r13
    call paging_space_validate_pair
    test eax, eax
    jnz .finalize_metadata
    mov rdi, r12
    mov rsi, r13
    call paging_space_validate_ledger
    test eax, eax
    jnz .finalize_metadata
    ; A root cannot be unregistered/freed while its sparse aperture hold exists.
    mov rdi, r14
    call paging_aperture_root_has_reservation
    test eax, eax
    jnz .finalize_not_empty

    ; Only an inactive, never-activated, quarantined PCID-0 space is eligible.
    mov eax, [r12 + PAGING_SPACE_INFO.flags]
    cmp eax, (PAGING_SPACE_FLAG_VALID | PAGING_SPACE_FLAG_TLB_FLUSH_REQUIRED | PAGING_SPACE_FLAG_RETIRING)
    jne .finalize_state
    cmp dword [r12 + PAGING_SPACE_INFO.mapping_count], 0
    jne .finalize_not_empty
    cmp dword [r12 + PAGING_SPACE_INFO.table_page_release_failures], 0
    jne .finalize_leaked
    cmp qword [r12 + PAGING_SPACE_INFO.generation], -1
    je .finalize_generation
    cmp qword [rbp + PAGING_ROOT_SET_INFO.generation], -1
    je .finalize_generation
    cmp [r12 + PAGING_SPACE_INFO.root_physical], r14
    jne .finalize_metadata
    mov rax, [rsp + 64]
    cmp [rax + PAGING_INFO.root_physical], r14
    jne .finalize_metadata

    ; The target can never be the live CR3 root, even if caller flags lie.
    mov rax, cr3
    mov rcx, [rsp + 72]
    mov ecx, [rcx + PAGING_INFO.physical_address_bits]
    cmp ecx, 32
    jb .finalize_metadata
    cmp ecx, 52
    ja .finalize_metadata
    mov rdx, 1
    shl rdx, cl
    dec rdx
    and rdx, -4096
    and rax, rdx
    cmp rax, r14
    je .finalize_active

    ; Find the exact retiring descriptor and reject duplicate physical roots.
    mov rax, [rbp + PAGING_ROOT_SET_INFO.roots_pointer]
    mov [rsp + 56], rax
    mov ecx, [rbp + PAGING_ROOT_SET_INFO.count]
    xor r14d, r14d
.finalize_find:
    cmp r14d, ecx
    jae .finalize_not_found
    mov eax, r14d
    imul rax, PAGING_ROOT_DESCRIPTOR_size
    add rax, [rsp + 56]
    mov rdx, [rax + PAGING_ROOT_DESCRIPTOR.paging_info]
    cmp rdx, [rsp + 64]
    je .finalize_match
    mov rax, [rdx + PAGING_INFO.root_physical]
    cmp rax, [rsp + 32]
    je .finalize_metadata
    inc r14d
    jmp .finalize_find
.finalize_match:
    mov rax, r14
    imul rax, PAGING_ROOT_DESCRIPTOR_size
    add rax, [rsp + 56]
    mov [rsp + 40], rax
    cmp dword [rax + PAGING_ROOT_DESCRIPTOR.flags], (PAGING_ROOT_FLAG_VALID | PAGING_ROOT_FLAG_INACTIVE | PAGING_ROOT_FLAG_RETIRING)
    jne .finalize_state
    ; Resolver and owner callbacks must be the exact pair used by the space.
    mov rdx, [r13 + PAGING_SPACE_CONTEXT.table_resolver]
    cmp [rax + PAGING_ROOT_DESCRIPTOR.table_resolver], rdx
    jne .finalize_metadata
    mov rdx, [r13 + PAGING_SPACE_CONTEXT.resolver_cookie]
    cmp [rax + PAGING_ROOT_DESCRIPTOR.resolver_cookie], rdx
    jne .finalize_metadata
    mov rdx, [r13 + PAGING_SPACE_CONTEXT.table_owner_validator]
    cmp [rax + PAGING_ROOT_DESCRIPTOR.table_owner_validator], rdx
    jne .finalize_metadata
    mov rdx, [r13 + PAGING_SPACE_CONTEXT.table_owner_cookie]
    cmp [rax + PAGING_ROOT_DESCRIPTOR.owner_cookie], rdx
    jne .finalize_metadata

    ; The root page must still be exclusively owned and resolvable. The checked
    ; resolver validates PAGE_OWNER_PAGE_TABLE before returning a read-only alias.
    ; R14 currently holds the descriptor index; reload the physical root.
    mov rdi, [rsp + 32]
    mov rsi, r13
    call paging_space_checked_table_resolver
    test rax, rax
    jz .finalize_owner
    test rax, 0xFFF
    jnz .finalize_resolver
    mov [rsp + 80], rax
    mov rcx, 512
.finalize_root_empty_loop:
    cmp qword [rax], 0
    jne .finalize_not_empty
    add rax, 8
    dec rcx
    jnz .finalize_root_empty_loop

    ; Revalidate state after the resolver callback, before the irreversible root
    ; release. A failed release callback must have made no allocator mutation.
    mov rdi, rbp
    call paging_root_set_validate_locked
    test eax, eax
    jz .finalize_state

    mov rdi, r12
    mov rsi, r13
    call paging_space_validate_pair
    test eax, eax
    jnz .finalize_metadata
    mov rdi, r12
    mov rsi, r13
    call paging_space_validate_ledger
    test eax, eax
    jnz .finalize_metadata
    mov eax, [r12 + PAGING_SPACE_INFO.flags]
    cmp eax, (PAGING_SPACE_FLAG_VALID | PAGING_SPACE_FLAG_TLB_FLUSH_REQUIRED | PAGING_SPACE_FLAG_RETIRING)
    jne .finalize_state
    cmp dword [r12 + PAGING_SPACE_INFO.mapping_count], 0
    jne .finalize_not_empty
    cmp dword [r12 + PAGING_SPACE_INFO.table_page_release_failures], 0
    jne .finalize_leaked

    ; Every online CPU must have relinquished this root, and no shootdown
    ; barrier may be pending, before physical root storage can be reclaimed.
    mov rsi, [rsp + 32]
    call paging_smp_root_quiescent
    test eax, eax
    jz .finalize_active

    ; The root is now empty, inactive, and permanently RETIRING. Remove its
    ; virtual guard reservations before releasing the root page. A failed
    ; release callback leaves the root retired and non-mappable, so dropping
    ; its guard rows at this point cannot expose a live address space.
    mov rdi, [rsp + 32]
    call paging_guard_forget_root
    test eax, eax
    jz .finalize_metadata

    ; Release the empty root while the descriptor is still present and the
    ; global lock prevents alias scans. Failure leaves the descriptor retryable.
    mov rdi, [rsp + 32]
    mov esi, PAGE_OWNER_PAGE_TABLE
    mov rdx, [rsp + 96]
    mov rax, [rsp + 88]
    call rax
    cmp eax, 1
    jne .finalize_reclaim

    ; Success is now irreversible: remove the descriptor before dropping the
    ; lock, then mark caller metadata terminal so it may be released by owner.
    mov eax, r14d
    imul rax, PAGING_ROOT_DESCRIPTOR_size
    add rax, [rsp + 56]
    mov rdi, rax
    mov esi, r14d
    inc esi
    imul rsi, PAGING_ROOT_DESCRIPTOR_size
    add rsi, [rsp + 56]
    mov ecx, [rbp + PAGING_ROOT_SET_INFO.count]
    sub ecx, r14d
    dec ecx
    jz .finalize_no_shift
    imul rcx, PAGING_ROOT_DESCRIPTOR_size / 8
    cld
    rep movsq
.finalize_no_shift:
    dec dword [rbp + PAGING_ROOT_SET_INFO.count]
    inc qword [rbp + PAGING_ROOT_SET_INFO.generation]
    mov eax, [rbp + PAGING_ROOT_SET_INFO.count]
    imul rax, PAGING_ROOT_DESCRIPTOR_size
    add rax, [rsp + 56]
    mov rdi, rax
    xor eax, eax
    mov ecx, PAGING_ROOT_DESCRIPTOR_size / 8
    rep stosq

    ; Clear stale mapping rows, then publish the terminal metadata state.
    mov rdi, [r12 + PAGING_SPACE_INFO.mappings_pointer]
    mov ecx, [r12 + PAGING_SPACE_INFO.mapping_capacity]
    imul ecx, PAGING_SPACE_MAPPING_size / 8
    xor eax, eax
    cld
    rep stosq
    mov dword [r12 + PAGING_SPACE_INFO.flags], PAGING_SPACE_FLAG_DESTROYED
    mov dword [r12 + PAGING_SPACE_INFO.last_error], PAGING_SPACE_ERROR_NONE
    mov qword [r12 + PAGING_SPACE_INFO.root_physical], 0
    mov dword [r12 + PAGING_SPACE_INFO.mapping_count], 0
    mov dword [r12 + PAGING_SPACE_INFO.pcid], 0
    inc qword [r12 + PAGING_SPACE_INFO.generation]
    jmp .finalize_success

.finalize_success:
    call paging_global_lock_release
    xor eax, eax
    jmp .finalize_return
.finalize_state:
    mov eax, PAGING_ROOT_SET_STATUS_STATE
    jmp .finalize_unlock
.finalize_metadata:
    mov eax, PAGING_ROOT_SET_STATUS_METADATA
    jmp .finalize_unlock
.finalize_not_found:
    mov eax, PAGING_ROOT_SET_STATUS_NOT_FOUND
    jmp .finalize_unlock
.finalize_not_empty:
    mov eax, PAGING_ROOT_SET_STATUS_NOT_EMPTY
    jmp .finalize_unlock
.finalize_leaked:
    mov eax, PAGING_ROOT_SET_STATUS_LEAKED
    jmp .finalize_unlock
.finalize_owner:
    mov eax, PAGING_ROOT_SET_STATUS_OWNER
    jmp .finalize_unlock
.finalize_resolver:
    mov eax, PAGING_ROOT_SET_STATUS_METADATA
    jmp .finalize_unlock
.finalize_reclaim:
    mov eax, PAGING_ROOT_SET_STATUS_RECLAIM
    jmp .finalize_unlock
.finalize_generation:
    mov eax, PAGING_ROOT_SET_STATUS_GENERATION
    jmp .finalize_unlock
.finalize_active:
    mov eax, PAGING_ROOT_SET_STATUS_ACTIVE
.finalize_unlock:
    call paging_global_lock_release
    jmp .finalize_return
.finalize_locked:
    mov eax, PAGING_ROOT_SET_STATUS_LOCKED
    jmp .finalize_return
.finalize_invalid:
    mov eax, PAGING_ROOT_SET_STATUS_INVALID
.finalize_return:
    add rsp, 120
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.finalize_invalid_nostack:
    mov eax, PAGING_ROOT_SET_STATUS_INVALID
    ret

SECTION .note.GNU-stack noalloc noexec nowrite progbits
