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
; all page-table writers and alias scans. No function changes CR3 or maps pages.

BITS 64
DEFAULT REL

%include "include/paging.inc"
%include "include/paging_alias_guard.inc"
%include "include/paging_root_set.inc"
%include "include/memory_info.inc"
%include "include/mmio_registry.inc"
%include "include/page_allocator.inc"

EXTERN paging_space_check_active_snapshot
EXTERN paging_resolve_uefi_identity
EXTERN paging_global_mutation_lock

GLOBAL paging_root_set_init_active
GLOBAL paging_root_set_register_inactive
GLOBAL paging_root_set_unregister_inactive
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
    mov rcx, rax
    and ecx, 0x1F
    cmp ecx, EFI_MEMORY_WB
    jne .owner_no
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
    je .validate_active
    cmp eax, (PAGING_ROOT_FLAG_VALID | PAGING_ROOT_FLAG_INACTIVE)
    jne .validate_no
    jmp .validate_desc_flags_ok
.validate_active:
    test ebp, ebp
    jnz .validate_no             ; the firmware-active root is the stable slot 0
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
    and rdx, 0x000FFFFFFFFFF000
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
    cmp dword [rax + PAGING_ROOT_DESCRIPTOR.flags], (PAGING_ROOT_FLAG_VALID | PAGING_ROOT_FLAG_ACTIVE | PAGING_ROOT_FLAG_FIRMWARE_COVERED)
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
    and rdx, 0x000FFFFFFFFFF000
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
    xor eax, eax
    mov edx, 1
    lock cmpxchg qword [rel paging_global_mutation_lock], rdx
    jne .register_locked
    mov rdi, rbx
    call paging_root_set_validate_locked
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
    and rdx, 0x000FFFFFFFFFF000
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
    mov qword [rel paging_global_mutation_lock], 0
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
    mov qword [rel paging_global_mutation_lock], 0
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

; RDI=sealed root set, RSI=physical root to unregister. Inactive-only removal
; compacts the descriptor array and advances the inventory generation. The
; caller must destroy table pages only after this function returns success.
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
    xor eax, eax
    mov edx, 1
    lock cmpxchg qword [rel paging_global_mutation_lock], rdx
    jne .unregister_locked
    mov rdi, rbx
    call paging_root_set_validate_locked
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
    and rdx, 0x000FFFFFFFFFF000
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
    mov qword [rel paging_global_mutation_lock], 0
    xor eax, eax
    jmp .unregister_return
.unregister_not_found:
    mov eax, PAGING_ROOT_SET_STATUS_NOT_FOUND
    jmp .unregister_release
.unregister_active:
    mov eax, PAGING_ROOT_SET_STATUS_ACTIVE
    jmp .unregister_release
.unregister_generation:
    mov eax, PAGING_ROOT_SET_STATUS_GENERATION
    jmp .unregister_release
.unregister_state:
    mov eax, PAGING_ROOT_SET_STATUS_STATE
.unregister_release:
    mov qword [rel paging_global_mutation_lock], 0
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

SECTION .note.GNU-stack noalloc noexec nowrite progbits
