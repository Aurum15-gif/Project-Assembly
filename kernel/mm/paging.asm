; Project Assembly - read-only x86-64 paging inspection.
;
; paging_capture_context(RDI=PAGING_INFO *, RSI=CPU_INFO *)
; paging_walk_virtual(RDI=PAGING_INFO *, RSI=linear address,
;                     RDX=trusted table-page resolver, RCX=resolver cookie,
;                     R8=PAGING_RESULT *)
;
; Resolver ABI (System V AMD64): RDI=physical table-page base, RSI=cookie;
; RAX=canonical, page-aligned virtual alias of the complete readable 4 KiB
; table page, or zero on failure. The resolver must independently guarantee
; that the returned alias is a stable, supervisor-readable, non-MMIO mapping.
;
; This module does not modify CR0/CR3/CR4/EFER, page tables, or TLB state.
; It cannot prove the resolver's mapping; the resolver is a trusted backend.

BITS 64
DEFAULT REL

%include "include/cpu_info.inc"
%include "include/paging.inc"
%include "include/paging_guard.inc"
%include "include/paging_aperture.inc"
%include "include/page_allocator.inc"
%include "boot/uefi/bootinfo.inc"
%include "include/memory_info.inc"

SECTION .text
GLOBAL paging_capture_context
GLOBAL paging_walk_virtual
GLOBAL paging_resolve_uefi_identity
EXTERN paging_guard_check_range
EXTERN paging_aperture_check_range
EXTERN paging_aperture_authorize_plan

; Resolve a physical page-table page through the UEFI x64 identity map.
;
; ABI: RDI=physical page base, RSI=PAGING_UEFI_RESOLVER_CONTEXT *.
; RAX=physical address as its identity virtual alias, or zero on failure.
;
; This relies on the inherited UEFI x64 boot-time identity mappings. The
; descriptor WB attribute is an eligibility/capability filter, not proof of
; current PAT/MTRR/PTE cache settings. We reject RP, NV, SP, CPU-crypto,
; hot-pluggable, and ISA-specific attributes. RO/XP/WP capability bits remain
; compatible with this read-only callback. It never changes cache policy.
;
; The resolver does not write page tables or change control/TLB state.
paging_resolve_uefi_identity:
    mov dword [rel paging_uefi_resolver_diag_stage], 1
    mov [rel paging_uefi_resolver_diag_page], rdi
    mov dword [rel paging_uefi_resolver_diag_descriptor_type], 0
    mov qword [rel paging_uefi_resolver_diag_descriptor_attributes], 0
    mov dword [rel paging_uefi_resolver_diag_cover_found], 0
    mov dword [rel paging_uefi_resolver_diag_cover_type], 0
    mov qword [rel paging_uefi_resolver_diag_cover_attributes], 0
    test rdi, rdi
    jz .resolve_fail
    test rdi, 0xFFF
    jnz .resolve_fail
    test rsi, rsi
    jz .resolve_fail
    test rsi, 7
    jnz .resolve_fail

    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    mov dword [rel paging_uefi_resolver_diag_stage], 2
    mov rbx, rdi                    ; requested physical page base
    mov r12, rsi                    ; resolver context

    mov rdi, [r12 + PAGING_UEFI_RESOLVER_CONTEXT.boot_info]
    mov rsi, [r12 + PAGING_UEFI_RESOLVER_CONTEXT.paging_info]
    test rdi, rdi
    jz .resolve_fail_saved
    test rdi, 7
    jnz .resolve_fail_saved
    test rsi, rsi
    jz .resolve_fail_saved
    test rsi, 7
    jnz .resolve_fail_saved
    mov r12, rdi                    ; boot information
    mov rbp, rsi                    ; captured paging information

    mov dword [rel paging_uefi_resolver_diag_stage], 3
    mov rax, BOOTINFO_MAGIC
    cmp [r12 + BI_MAGIC], rax
    jne .resolve_fail_saved
    cmp dword [r12 + BI_VERSION], BOOTINFO_VERSION
    jne .resolve_fail_saved
    cmp dword [r12 + BI_SIZE], BOOTINFO_SIZE
    jne .resolve_fail_saved
    test dword [rbp + PAGING_INFO.flags], PAGING_FLAG_VALID
    jz .resolve_fail_saved

    ; Identity aliases must be canonical in the captured paging mode.
    mov dword [rel paging_uefi_resolver_diag_stage], 4
    mov ecx, [rbp + PAGING_INFO.virtual_address_bits]
    cmp ecx, 48
    je .resolve_width_valid
    cmp ecx, 57
    jne .resolve_fail_saved
.resolve_width_valid:
    dec ecx                         ; Lower canonical half ends at 1<<(VA_BITS-1).
    mov rax, 1
    shl rax, cl
    mov rdi, rax                    ; lower canonical limit for identity aliases
    cmp rbx, rdi
    jae .resolve_fail_saved
    mov r10, rbx
    add r10, 4096                   ; Exclusive end of requested table page.
    jc .resolve_fail_saved
    cmp r10, rdi                    ; Entire page must remain lower-canonical.
    ja .resolve_fail_saved

    mov dword [rel paging_uefi_resolver_diag_stage], 5
    mov r13, [r12 + BI_MEMORY_MAP]
    mov r14, [r12 + BI_MEMORY_MAP_SIZE]
    mov r15, [r12 + BI_MEMORY_DESCRIPTOR_SIZE]
    test r13, r13
    jz .resolve_fail_saved
    test r13, 7
    jnz .resolve_fail_saved
    test r14, r14
    jz .resolve_fail_saved
    cmp r14, MEMORY_MAP_MAX_BYTES
    ja .resolve_fail_saved
    cmp r15, MEMORY_MAP_DESCRIPTOR_MIN
    jb .resolve_fail_saved
    cmp r15, MEMORY_MAP_DESCRIPTOR_MAX
    ja .resolve_fail_saved
    cmp dword [r12 + BI_MEMORY_DESCRIPTOR_VERSION], MEMORY_MAP_DESCRIPTOR_VERSION
    jne .resolve_fail_saved
    test r15, 7
    jnz .resolve_fail_saved
    ; The loader-owned descriptor buffer itself must be in the lower
    ; canonical identity region before we dereference its entries.
    mov dword [rel paging_uefi_resolver_diag_stage], 6
    cmp r13, rdi
    jae .resolve_fail_saved
    mov rax, r13
    add rax, r14
    jc .resolve_fail_saved
    cmp rax, rdi
    ja .resolve_fail_saved
    mov rsi, rax                    ; Exclusive map-buffer end.

    ; Require an integral descriptor array with at least one entry.
    mov dword [rel paging_uefi_resolver_diag_stage], 7
    mov rax, r14
    xor edx, edx
    div r15
    test rdx, rdx
    jnz .resolve_fail_saved
    test rax, rax
    jz .resolve_fail_saved
    mov rbp, rax                    ; Remaining descriptor count.
    mov dword [rel paging_uefi_resolver_diag_stage], 8

.resolve_descriptor_loop:
    cmp r13, rsi
    jae .resolve_fail_saved

    ; Only standard RAM-like types are eligible. EFI_RESERVED_MEMORY_TYPE
    ; and platform-specific/unknown types are intentionally excluded.
    mov eax, [r13]
    mov [rel paging_uefi_resolver_diag_descriptor_type], eax
    mov rax, [r13 + 32]             ; EFI_MEMORY_DESCRIPTOR.Attribute
    mov [rel paging_uefi_resolver_diag_descriptor_attributes], rax

    ; Record a descriptor that physically contains the complete requested
    ; page before applying type/cache eligibility filters. This is diagnostic
    ; state only; the production checks below remain unchanged.
    mov r8, [r13 + 8]
    mov rcx, [r13 + 24]
    test rcx, rcx
    jz .resolve_diag_range_done
    mov rdx, rcx
    shr rdx, 52
    jnz .resolve_diag_range_done
    shl rcx, 12
    add rcx, r8
    jc .resolve_diag_range_done
    cmp rbx, r8
    jb .resolve_diag_range_done
    cmp r10, rcx
    ja .resolve_diag_range_done
    mov dword [rel paging_uefi_resolver_diag_cover_found], 1
    mov ecx, [rel paging_uefi_resolver_diag_descriptor_type]
    mov [rel paging_uefi_resolver_diag_cover_type], ecx
    mov rcx, [rel paging_uefi_resolver_diag_descriptor_attributes]
    mov [rel paging_uefi_resolver_diag_cover_attributes], rcx
.resolve_diag_range_done:
    mov eax, [r13]
    cmp eax, EFI_LOADER_CODE
    jb .resolve_next_descriptor
    cmp eax, EFI_CONVENTIONAL_MEMORY
    jbe .resolve_type_allowed
    cmp eax, EFI_ACPI_RECLAIM_MEMORY
    je .resolve_type_allowed
    cmp eax, EFI_ACPI_MEMORY_NVS
    jne .resolve_next_descriptor
.resolve_type_allowed:
    mov rax, [r13 + 32]             ; EFI_MEMORY_DESCRIPTOR.Attribute
    ; UEFI cacheability fields are capability bits and may be ORed together.
    ; Require WB support; effective PAT/MTRR policy is validated separately.
    test rax, EFI_MEMORY_WB
    jz .resolve_next_descriptor
    test rax, EFI_MEMORY_RP        ; Read-protected pages cannot be inspected.
    jnz .resolve_next_descriptor
    test rax, EFI_MEMORY_NV        ; Persistent-memory semantics are not supported.
    jnz .resolve_next_descriptor
    test rax, EFI_MEMORY_SP        ; Specific-purpose memory is not general RAM.
    jnz .resolve_next_descriptor
    test rax, EFI_MEMORY_CPU_CRYPTO ; CPU-crypto-capable memory is not supported.
    jnz .resolve_next_descriptor
    test rax, EFI_MEMORY_HOT_PLUGGABLE ; Page-table backing must not be removable.
    jnz .resolve_next_descriptor
    bt rax, 62                     ; Reject ISA-specific descriptor attributes.
    jc .resolve_next_descriptor

    mov r8, [r13 + 8]              ; PhysicalStart
    test r8, 0xFFF
    jnz .resolve_next_descriptor
    mov rcx, [r13 + 24]            ; NumberOfPages
    test rcx, rcx
    jz .resolve_next_descriptor
    mov rdx, rcx
    shr rdx, 52                    ; Reject page-count shift overflow.
    jnz .resolve_next_descriptor
    shl rcx, 12
    add rcx, r8                    ; Exclusive descriptor end.
    jc .resolve_next_descriptor
    cmp rbx, r8
    jb .resolve_next_descriptor
    cmp r10, rcx
    jbe .resolve_identity

.resolve_next_descriptor:
    add r13, r15
    dec rbp
    jnz .resolve_descriptor_loop
.resolve_fail_saved:
    xor eax, eax
    jmp .resolve_done
.resolve_identity:
    mov dword [rel paging_uefi_resolver_diag_stage], 0
    mov rax, rbx                   ; UEFI identity-mapped physical address.
.resolve_done:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.resolve_fail:
    xor eax, eax
    ret

; Read current paging state. No control register is written.
paging_capture_context:
    test rdi, rdi
    jz .capture_input
    test rsi, rsi
    jz .capture_input
    test rdi, 7
    jnz .capture_input
    test rsi, 7
    jnz .capture_input

    push rbx
    push r12
    push r13
    mov rbx, rdi
    mov r12, rsi

    xor eax, eax
    mov ecx, PAGING_INFO_size / 8
    mov rdi, rbx
    cld
    rep stosq

    ; Long mode requires MSR and long-mode support. EFER is read only after
    ; checking the CPUID capability record supplied by the kernel.
    mov rax, [r12 + CPU_INFO.features]
    bt rax, CPU_FEAT_MSR
    jnc .capture_cpu_error
    bt rax, CPU_FEAT_LONG_MODE
    jnc .capture_cpu_error

    mov rax, cr0
    mov [rbx + PAGING_INFO.cr0], rax
    bt rax, 31                    ; CR0.PG must be active.
    jnc .capture_inactive

    mov rax, cr4
    mov [rbx + PAGING_INFO.cr4], rax
    bt rax, 5                     ; CR4.PAE is mandatory in long mode.
    jnc .capture_inactive

    mov rax, cr3
    mov [rbx + PAGING_INFO.cr3_raw], rax

    mov ecx, 0xC0000080            ; IA32_EFER
    rdmsr
    shl rdx, 32
    or rax, rdx
    mov [rbx + PAGING_INFO.efer], rax
    bt rax, 10                    ; EFER.LMA confirms active long mode.
    jnc .capture_inactive

    movzx r13d, byte [r12 + CPU_INFO.physical_address_bits]
    cmp r13d, 32
    jb .capture_unsupported
    cmp r13d, 52
    ja .capture_unsupported
    mov [rbx + PAGING_INFO.physical_address_bits], r13d

    ; LA57 changes the active canonical width and root depth. Do not infer
    ; active width from CPUID support alone: CR4.LA57 is authoritative.
    bt qword [rbx + PAGING_INFO.cr4], 12
    jnc .capture_four_level
    cmp byte [r12 + CPU_INFO.virtual_address_bits], 57
    jb .capture_unsupported
    mov dword [rbx + PAGING_INFO.virtual_address_bits], 57
    mov dword [rbx + PAGING_INFO.level_count], 5
    or dword [rbx + PAGING_INFO.flags], PAGING_FLAG_LA57
    jmp .capture_levels_done
.capture_four_level:
    cmp byte [r12 + CPU_INFO.virtual_address_bits], 48
    jb .capture_unsupported
    mov dword [rbx + PAGING_INFO.virtual_address_bits], 48
    mov dword [rbx + PAGING_INFO.level_count], 4
.capture_levels_done:

    ; Save supported architectural interpretation flags.
    bt qword [rbx + PAGING_INFO.efer], 11
    jnc .capture_no_nx
    or dword [rbx + PAGING_INFO.flags], PAGING_FLAG_NXE
.capture_no_nx:
    bt qword [rbx + PAGING_INFO.cr4], 17
    jnc .capture_no_pcid
    or dword [rbx + PAGING_INFO.flags], PAGING_FLAG_PCID
.capture_no_pcid:
    bt qword [rbx + PAGING_INFO.cr0], 16
    jnc .capture_no_wp
    or dword [rbx + PAGING_INFO.flags], PAGING_FLAG_WRITE_PROTECT
.capture_no_wp:
    bt qword [rbx + PAGING_INFO.cr4], 7
    jnc .capture_no_global
    or dword [rbx + PAGING_INFO.flags], PAGING_FLAG_GLOBAL_PAGES
.capture_no_global:
    mov rax, [r12 + CPU_INFO.features]
    bt rax, CPU_FEAT_PAGE_1G
    jnc .capture_no_1g
    or dword [rbx + PAGING_INFO.flags], PAGING_FLAG_PAGE_1G
.capture_no_1g:

    ; Mask CR3 to the advertised physical-address width. The low 12 bits are
    ; PCID or CR3 cache controls and never form part of the root page address.
    mov ecx, r13d
    mov rax, 1
    shl rax, cl
    dec rax
    and rax, -4096
    mov rdx, [rbx + PAGING_INFO.cr3_raw]
    and rdx, rax
    mov [rbx + PAGING_INFO.root_physical], rdx
    or dword [rbx + PAGING_INFO.flags], PAGING_FLAG_VALID
    mov dword [rbx + PAGING_INFO.last_error], PAGING_ERROR_NONE
    xor eax, eax
    jmp .capture_done

.capture_cpu_error:
    mov eax, PAGING_ERROR_CPU
    jmp .capture_fail
.capture_inactive:
    mov eax, PAGING_ERROR_INACTIVE
    jmp .capture_fail
.capture_unsupported:
    mov eax, PAGING_ERROR_UNSUPPORTED
.capture_fail:
    mov dword [rbx + PAGING_INFO.flags], 0
    mov [rbx + PAGING_INFO.last_error], eax
.capture_done:
    pop r13
    pop r12
    pop rbx
    ret
.capture_input:
    mov eax, PAGING_ERROR_INPUT
    ret

; Walk one linear address through the active root captured above. A resolver
; supplies a separately verified virtual alias for each physical table page.
paging_walk_virtual:
    test rdi, rdi
    jz .walk_input
    test rdx, rdx
    jz .walk_input
    test r8, r8
    jz .walk_input
    test rdi, 7
    jnz .walk_input
    test r8, 7
    jnz .walk_input

    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 24                  ; Keep RSP 16-byte aligned before resolver calls.
    mov r12, rdi                 ; context
    mov r13, rsi                 ; linear address
    mov r14, rdx                 ; resolver function
    mov r15, rcx                 ; resolver cookie
    mov rbp, r8                  ; result
    mov dword [rsp], (PAGING_RESULT_PRESENT | PAGING_RESULT_WRITABLE | PAGING_RESULT_USER)

    test dword [r12 + PAGING_INFO.flags], PAGING_FLAG_VALID
    jz .walk_context_error
    cmp dword [r12 + PAGING_INFO.level_count], 4
    je .walk_four_level_context
    cmp dword [r12 + PAGING_INFO.level_count], 5
    jne .walk_context_error
    cmp dword [r12 + PAGING_INFO.virtual_address_bits], 57
    jne .walk_context_error
    test dword [r12 + PAGING_INFO.flags], PAGING_FLAG_LA57
    jz .walk_context_error
    jmp .walk_context_width_valid
.walk_four_level_context:
    cmp dword [r12 + PAGING_INFO.virtual_address_bits], 48
    jne .walk_context_error
    test dword [r12 + PAGING_INFO.flags], PAGING_FLAG_LA57
    jnz .walk_context_error
.walk_context_width_valid:
    mov eax, [r12 + PAGING_INFO.physical_address_bits]
    cmp eax, 32
    jb .walk_context_error
    cmp eax, 52
    ja .walk_context_error
    test qword [r12 + PAGING_INFO.root_physical], 0xFFF
    jnz .walk_alignment_error
    mov rax, [r12 + PAGING_INFO.root_physical]
    mov ecx, [r12 + PAGING_INFO.physical_address_bits]
    shr rax, cl
    jnz .walk_context_error
    mov eax, [r12 + PAGING_INFO.virtual_address_bits]
.walk_canonical:
    mov ecx, 64
    sub ecx, eax
    mov rax, r13
    mov rdx, rax
    shl rdx, cl
    sar rdx, cl
    cmp rdx, rax
    jne .walk_noncanonical

    mov ebx, [r12 + PAGING_INFO.level_count]
    mov r11, [r12 + PAGING_INFO.root_physical]
.walk_level:
    ; Resolve the current physical table page; a null or malformed alias is
    ; rejected before any table-entry load.
    mov rdi, r11
    mov rsi, r15
    call r14
    test rax, rax
    jz .walk_resolver_error
    test rax, 0xFFF
    jnz .walk_alignment_error
    mov ecx, 64
    mov edx, [r12 + PAGING_INFO.virtual_address_bits]
    sub ecx, edx
    mov [rsp + 16], rax            ; resolved alias of the complete 4-KiB page
    mov rdx, rax
    add rdx, 4095
    jc .walk_resolver_error
    mov rax, rdx
    shl rax, cl
    sar rax, cl
    cmp rax, rdx
    jne .walk_resolver_error
    mov rax, [rsp + 16]

    ; Index bits are 12 + 9*(level-1), 9 bits per level.
    mov ecx, ebx
    dec ecx
    imul ecx, 9
    add ecx, 12
    mov rdx, r13
    shr rdx, cl
    and edx, 0x1FF
    mov r10, [rax + rdx * 8]
    test r10, 1
    jz .walk_not_present

    ; NX is reserved unless EFER.NXE was enabled at capture time.
    bt r10, 63
    jnc .walk_nx_checked
    test dword [r12 + PAGING_INFO.flags], PAGING_FLAG_NXE
    jz .walk_reserved_error
    or dword [rsp], PAGING_RESULT_NO_EXECUTE
.walk_nx_checked:
    test r10, 2
    jnz .walk_rw_done
    and dword [rsp], ~PAGING_RESULT_WRITABLE
.walk_rw_done:
    test r10, 4
    jnz .walk_user_done
    and dword [rsp], ~PAGING_RESULT_USER
.walk_user_done:
    ; PWT/PCD are effective at every paging level, not only the leaf.
    test r10, 8
    jz .walk_pwt_done
    or dword [rsp], PAGING_RESULT_WRITE_THROUGH
.walk_pwt_done:
    test r10, 16
    jz .walk_pcd_done
    or dword [rsp], PAGING_RESULT_CACHE_DISABLE
.walk_pcd_done:

    ; Validate that address bits above MAXPHYADDR are clear.
    mov ecx, [r12 + PAGING_INFO.physical_address_bits]
    mov rdx, 1
    shl rdx, cl
    dec rdx
    mov rax, 0x000FFFFFFFFFF000
    and rdx, rax                 ; Physical-address mask for entry bits 12..51.
    mov rcx, r10
    and rcx, rax
    mov rax, rdx
    not rax
    and rcx, rax
    jnz .walk_reserved_error

    ; Bit 7 is a huge-page marker at levels 2/3, reserved at 4/5, and PAT at
    ; level 1. A 1-GiB leaf also requires CPUID support.
    cmp ebx, 1
    je .walk_4k_leaf
    test r10, 0x80
    jz .walk_next_table
    cmp ebx, 2
    je .walk_huge_leaf
    cmp ebx, 3
    jne .walk_reserved_error
    test dword [r12 + PAGING_INFO.flags], PAGING_FLAG_PAGE_1G
    jz .walk_unsupported_error

.walk_huge_leaf:
    ; Large-leaf PAT is bit 12; global is bit 8.
    test r10, 0x1000
    jz .walk_huge_pat_done
    or dword [rsp], PAGING_RESULT_PAT
.walk_huge_pat_done:
    test r10, 0x100
    jz .walk_huge_global_done
    or dword [rsp], PAGING_RESULT_GLOBAL
.walk_huge_global_done:
    mov ecx, ebx
    dec ecx
    imul ecx, 9
    add ecx, 12                 ; 21 for 2 MiB, 30 for 1 GiB.
    mov r8d, ecx
    mov rax, 1
    shl rax, cl
    mov [rsp + 8], rax          ; leaf page size
    dec rax
    and rax, -8192              ; Bits 13..(shift-1); bit 12 is large-page PAT.
    test r10, rax
    jnz .walk_reserved_error
    mov rax, r10
    and rax, rdx
    mov rcx, [rsp + 8]
    dec rcx
    not rcx
    and rax, rcx                ; aligned physical base, excluding PAT/offset.
    jmp .walk_finish_leaf

.walk_4k_leaf:
    ; A 4-KiB leaf uses bit 7 for PAT and bit 8 for global.
    test r10, 0x80
    jz .walk_4k_pat_done
    or dword [rsp], PAGING_RESULT_PAT
.walk_4k_pat_done:
    test r10, 0x100
    jz .walk_4k_global_done
    or dword [rsp], PAGING_RESULT_GLOBAL
.walk_4k_global_done:
    mov qword [rsp + 8], 4096
    mov rax, r10
    and rax, rdx
    jmp .walk_finish_leaf

.walk_next_table:
    ; Non-leaf entry: preserve only the validated physical table-page address.
    mov r11, r10
    and r11, rdx
    dec ebx
    jmp .walk_level

.walk_finish_leaf:
    mov rcx, [rsp + 8]
    dec rcx
    mov rdx, r13
    and rdx, rcx
    or rax, rdx
    mov [rbp + PAGING_RESULT.physical_address], rax
    mov rdx, [rsp + 8]
    mov [rbp + PAGING_RESULT.page_size], rdx
    mov [rbp + PAGING_RESULT.leaf_entry], r10
    mov edx, [rsp]
    mov [rbp + PAGING_RESULT.effective_flags], rdx
    mov dword [r12 + PAGING_INFO.last_error], PAGING_ERROR_NONE
    xor eax, eax
    jmp .walk_done

.walk_context_error:
    mov eax, PAGING_ERROR_UNSUPPORTED
    jmp .walk_fail
.walk_noncanonical:
    mov eax, PAGING_ERROR_NONCANONICAL
    jmp .walk_fail
.walk_resolver_error:
    mov eax, PAGING_ERROR_RESOLVER
    jmp .walk_fail
.walk_not_present:
    mov eax, PAGING_ERROR_NOT_PRESENT
    jmp .walk_fail
.walk_reserved_error:
    mov eax, PAGING_ERROR_RESERVED
    jmp .walk_fail
.walk_alignment_error:
    mov eax, PAGING_ERROR_ALIGNMENT
    jmp .walk_fail
.walk_unsupported_error:
    mov eax, PAGING_ERROR_UNSUPPORTED
.walk_fail:
    mov [r12 + PAGING_INFO.last_error], eax
.walk_done:
    add rsp, 24
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret
.walk_input:
    mov eax, PAGING_ERROR_INPUT
    ret

; Build a read-only preflight for mapping one 4-KiB page.
;
; ABI (System V AMD64):
;   RDI = PAGING_EDIT_CONTEXT *
;   RSI = canonical, 4-KiB-aligned virtual address
;   RDX = 4-KiB-aligned physical target page
;   ECX = PAGING_MAP_FLAG_* permissions
;   R8  = PAGING_EDIT_PLAN * output
;   EAX = PAGING_ERROR_* (zero on success)
;
; The target validator is a mandatory policy callback:
;   RDI=physical page, RSI=owner ID, EDX=map flags, RCX=target cookie;
;   EAX=1 only when the page is owned by that owner and eligible for mapping.
; The table resolver is the existing read-only resolver contract. This routine
; never allocates pages, writes a PTE, changes CR*, or invalidates a TLB entry.
;
; A successful plan is only a snapshot/preflight. A future commit backend must
; revalidate CR3, table entries, target ownership, writable aliases, effective
; cache type, serialization, and TLB/PCID/global-page requirements before edits.
GLOBAL paging_plan_map
GLOBAL paging_plan_map_4k
paging_plan_map:
paging_plan_map_4k:
    test rdi, rdi
    jz .plan_input
    test r8, r8
    jz .plan_input
    test rdi, 7
    jnz .plan_input
    mov rax, rdi
    add rax, PAGING_EDIT_CONTEXT_size
    jc .plan_input
    test r8, 7
    jnz .plan_input
    mov rax, r8
    add rax, PAGING_EDIT_PLAN_size
    jc .plan_input

    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 104                 ; Aligned; leaf-level local is separate from entry scratch.
    mov qword [rsp + 72], 0      ; Safe error path until paging_info is validated.

    mov rbx, rdi                 ; edit context
    mov rbp, r8                  ; output plan
    mov r14d, ecx                ; preserve requested flags before clearing
    ; Clear caller-visible output before any later validation can fail.
    mov rdi, rbp
    xor eax, eax
    mov ecx, PAGING_EDIT_PLAN_size / 8
    cld
    rep stosq
    mov r12, rsi                 ; virtual page
    mov r13, rdx                 ; physical target page

    ; Validate context and all callback pointers before following them.
    cmp dword [rbx + PAGING_EDIT_CONTEXT.flags], PAGING_EDIT_CONTEXT_VALID
    jne .plan_context_error
    mov rdi, [rbx + PAGING_EDIT_CONTEXT.paging_info]
    test rdi, rdi
    jz .plan_context_error
    test rdi, 7
    jnz .plan_context_error
    mov rax, rdi
    add rax, PAGING_INFO_size
    jc .plan_context_error
    mov [rsp + 72], rdi           ; captured paging context
    cmp dword [rdi + PAGING_INFO.flags], 0
    je .plan_context_error
    test dword [rdi + PAGING_INFO.flags], PAGING_FLAG_VALID
    jz .plan_context_error

    mov r15, [rbx + PAGING_EDIT_CONTEXT.table_resolver]
    test r15, r15
    jz .plan_context_error
    mov rax, [rbx + PAGING_EDIT_CONTEXT.resolver_cookie]
    mov [rsp + 24], rax
    mov rax, [rbx + PAGING_EDIT_CONTEXT.target_validator]
    test rax, rax
    jz .plan_context_error
    mov [rsp + 8], rax
    mov rax, [rbx + PAGING_EDIT_CONTEXT.target_cookie]
    mov [rsp + 16], rax
    mov eax, [rbx + PAGING_EDIT_CONTEXT.target_owner_id]
    test eax, eax
    jz .plan_context_error

    ; The mapper supports 4-KiB leaves or explicit 2-MiB PDE leaves.
    ; Cache-control, global, PAT, and software bits are never caller-selectable.
    test r14d, ~PAGING_MAP_FLAG_MASK
    jnz .plan_input_error
    ; This first cache-control extension intentionally exposes only PAT index
    ; zero (PWT=PCD=0, WB) and index three (PWT=PCD=1, UC when PAT[3]=UC).
    ; Partial PWT/PCD combinations and the PAT bit remain unavailable.
    mov eax, r14d
    and eax, PAGING_MAP_FLAG_CACHE_MASK
    cmp eax, 0
    je .plan_cache_flags_valid
    cmp eax, PAGING_MAP_FLAG_CACHE_MASK
    jne .plan_input_error
.plan_cache_flags_valid:
    test r14d, PAGING_MAP_FLAG_LARGE_2M
    jz .plan_4k_alignment
    mov dword [rsp + 88], 2
    test r12, 0x1FFFFF
    jnz .plan_alignment_error
    test r13, 0x1FFFFF
    jnz .plan_alignment_error
    jmp .plan_alignment_valid
.plan_4k_alignment:
    mov dword [rsp + 88], 1
    test r12, 0xFFF
    jnz .plan_alignment_error
    test r13, 0xFFF
    jnz .plan_alignment_error
.plan_alignment_valid:

    mov rax, [rsp + 72]
    mov ecx, [rax + PAGING_INFO.level_count]
    cmp ecx, 4
    je .plan_four_level
    cmp ecx, 5
    jne .plan_context_error
    cmp dword [rax + PAGING_INFO.virtual_address_bits], 57
    jne .plan_context_error
    test dword [rax + PAGING_INFO.flags], PAGING_FLAG_LA57
    jz .plan_context_error
    jmp .plan_levels_valid
.plan_four_level:
    cmp dword [rax + PAGING_INFO.virtual_address_bits], 48
    jne .plan_context_error
    test dword [rax + PAGING_INFO.flags], PAGING_FLAG_LA57
    jnz .plan_context_error
.plan_levels_valid:
    mov ecx, [rax + PAGING_INFO.physical_address_bits]
    cmp ecx, 32
    jb .plan_context_error
    cmp ecx, 52
    ja .plan_context_error
    mov [rsp + 52], ecx
    mov rdx, [rax + PAGING_INFO.root_physical]
    test rdx, 0xFFF
    jnz .plan_alignment_error
    mov ecx, [rsp + 52]
    mov rax, 1
    shl rax, cl
    dec rax
    cmp rdx, rax
    ja .plan_context_error
    mov [rsp + 80], rdx           ; root snapshot
    mov [rsp], rdx               ; current table physical address
    mov rax, [rsp + 72]
    cmp dword [rax + PAGING_INFO.reserved], 0
    jne .plan_context_error
    ; The raw CR3 root bits must agree with the separately captured root, and
    ; all physical-address bits above MAXPHYADDR must be clear.
    mov ecx, [rsp + 52]
    mov rdx, 1
    shl rdx, cl
    dec rdx
    not rdx
    mov rax, [rax + PAGING_INFO.cr3_raw]
    and rax, rdx
    and rax, -4096
    jnz .plan_context_error
    mov rax, [rsp + 72]
    mov rax, [rax + PAGING_INFO.cr3_raw]
    and rax, -4096
    cmp rax, [rsp + 80]
    jne .plan_context_error

    ; Check canonicality by sign-extending the configured linear-address width.
    mov rax, [rsp + 72]
    mov ecx, [rax + PAGING_INFO.virtual_address_bits]
    mov edx, 64
    sub edx, ecx
    mov ecx, edx
    mov rax, r12
    mov rdx, rax
    shl rdx, cl
    sar rdx, cl
    cmp rdx, rax
    jne .plan_noncanonical

    ; Physical target must fit MAXPHYADDR, not merely the 52-bit PTE field.
    mov ecx, [rsp + 52]
    mov rax, r13
    shr rax, cl
    test rax, rax
    jnz .plan_context_error

    ; NX is legal only when the captured EFER.NXE state is active.
    test r14d, PAGING_MAP_FLAG_NX
    jz .plan_nx_policy_valid
    mov rax, [rsp + 72]
    test dword [rax + PAGING_INFO.flags], PAGING_FLAG_NXE
    jz .plan_context_error
.plan_nx_policy_valid:

    ; Every planned 4-KiB or 2-MiB leaf is checked against the global virtual
    ; guard registry. The commit backend re-runs this planner while holding the
    ; shared mutation lock, so a concurrent reservation cannot race a commit.
    mov rdi, [rsp + 80]            ; target root physical snapshot
    mov rsi, r12                   ; requested virtual base
    cmp dword [rsp + 88], 2
    jne .plan_guard_4k
    mov edx, 0x200000
    jmp .plan_guard_check
.plan_guard_4k:
    mov edx, PAGE_ALLOCATOR_PAGE_SIZE
.plan_guard_check:
    call paging_guard_check_range
    test eax, eax
    jnz .plan_guard_error

    ; Ordinary plans cannot overlap any root-scoped aperture reservation,
    ; including the deliberately unmapped sparse hash slots.
    mov rdi, [rsp + 80]
    mov rsi, r12
    cmp dword [rsp + 88], 2
    jne .plan_aperture_4k
    mov edx, 0x200000
    jmp .plan_aperture_check
.plan_aperture_4k:
    mov edx, PAGE_ALLOCATOR_PAGE_SIZE
.plan_aperture_check:
    call paging_aperture_check_range
    test eax, eax
    jz .plan_aperture_clear
    cmp eax, PAGING_APERTURE_ERROR_RESERVED
    jne .plan_guard_error
    ; A capability authorizes only the exact 4-KiB RO/S/NX/WB manifest slot.
    mov rdi, rbx
    mov rsi, r12
    mov rdx, r13
    mov ecx, r14d
    cmp dword [rsp + 88], 2
    jne .plan_aperture_authorize_4k
    mov r8d, 0x200000
    jmp .plan_aperture_authorize
.plan_aperture_authorize_4k:
    mov r8d, PAGE_ALLOCATOR_PAGE_SIZE
.plan_aperture_authorize:
    call paging_aperture_authorize_plan
    test eax, eax
    jnz .plan_guard_error
    jmp .plan_aperture_done
.plan_aperture_clear:
    cmp qword [rbx + PAGING_EDIT_CONTEXT.reserved], 0
    jne .plan_context_error
.plan_aperture_done:

    ; The policy callback must validate ownership and mapping eligibility for
    ; the exact target page. No page-table state has been read or changed yet.
    mov rax, [rsp + 8]
    mov rdi, r13
    mov esi, [rbx + PAGING_EDIT_CONTEXT.target_owner_id]
    mov edx, r14d
    mov rcx, [rsp + 16]
    call rax
    cmp eax, 1
    jne .plan_target_error

    ; Clear and populate the bounded output snapshot.
    mov rdi, rbp
    xor eax, eax
    mov ecx, PAGING_EDIT_PLAN_size / 8
    cld
    rep stosq
    mov [rbp + PAGING_EDIT_PLAN.virtual_address], r12
    mov [rbp + PAGING_EDIT_PLAN.physical_address], r13
    mov rax, [rsp + 72]
    mov eax, [rax + PAGING_INFO.level_count]
    mov [rbp + PAGING_EDIT_PLAN.level_count], eax
    mov [rbp + PAGING_EDIT_PLAN.map_flags], r14d
    mov eax, [rbx + PAGING_EDIT_CONTEXT.target_owner_id]
    mov [rbp + PAGING_EDIT_PLAN.owner_id], eax
    mov rax, [rsp + 80]
    mov [rbp + PAGING_EDIT_PLAN.root_physical], rax
    mov rax, [rsp + 72]
    mov rax, [rax + PAGING_INFO.cr3_raw]
    mov [rbp + PAGING_EDIT_PLAN.cr3_raw], rax

    ; Compose the requested leaf using only supported policy bits.
    mov rax, r13
    or rax, 1
    test r14d, PAGING_MAP_FLAG_LARGE_2M
    jz .plan_leaf_size_ready
    or rax, 0x80             ; PS=1 denotes a 2-MiB PDE leaf
.plan_leaf_size_ready:
    test r14d, PAGING_MAP_FLAG_WRITE
    jz .plan_leaf_no_write
    or rax, 2
.plan_leaf_no_write:
    test r14d, PAGING_MAP_FLAG_USER
    jz .plan_leaf_no_user
    or rax, 4
.plan_leaf_no_user:
    test r14d, PAGING_MAP_FLAG_PWT
    jz .plan_leaf_no_pwt
    or rax, (1 << 3)
.plan_leaf_no_pwt:
    test r14d, PAGING_MAP_FLAG_PCD
    jz .plan_leaf_no_pcd
    or rax, (1 << 4)
.plan_leaf_no_pcd:
    test r14d, PAGING_MAP_FLAG_NX
    jz .plan_leaf_done
    bts rax, 63
.plan_leaf_done:
    mov [rbp + PAGING_EDIT_PLAN.leaf_entry], rax

    ; Existing ancestors begin with permissive RW/US state; every present
    ; ancestor can only remove rights. NX is accumulated separately.
    mov dword [rsp + 32], 3       ; bit0=write allowed, bit1=user allowed
    mov rax, [rsp + 72]
    mov ecx, [rax + PAGING_INFO.level_count]
    mov [rsp + 36], ecx
    mov dword [rsp + 40], 0       ; output index ordinal

    ; Precompute every root-to-leaf index before walking. If the first absent
    ; parent is high in the tree, the plan still carries lower-level indices.
.plan_precompute_indices:
    mov eax, [rsp + 36]
    test eax, eax
    jz .plan_indices_ready
    dec eax
    imul eax, 9
    add eax, 12
    mov [rsp + 48], eax
    mov rax, r12
    mov ecx, [rsp + 48]
    shr rax, cl
    and eax, 0x1FF
    mov ecx, [rsp + 40]
    shl rcx, 3
    lea rdx, [rbp + PAGING_EDIT_PLAN.indices]
    add rdx, rcx
    mov [rdx], rax
    dec dword [rsp + 36]
    inc dword [rsp + 40]
    jmp .plan_precompute_indices
.plan_indices_ready:
    mov rax, [rsp + 72]
    mov ecx, [rax + PAGING_INFO.level_count]
    mov [rsp + 36], ecx
    mov dword [rsp + 40], 0

.plan_walk_level:
    mov eax, [rsp + 36]
    test eax, eax
    jz .plan_context_error
    mov ecx, eax
    dec ecx
    imul ecx, 9
    add ecx, 12
    mov [rsp + 48], ecx

    mov rax, r12
    shr rax, cl
    and eax, 0x1FF
    mov [rsp + 44], eax
    mov ecx, [rsp + 40]
    shl rcx, 3
    lea rdx, [rbp + PAGING_EDIT_PLAN.indices]
    add rdx, rcx
    mov eax, [rsp + 44]
    mov [rdx], rax

    ; Resolve this whole table page through the trusted read-only callback.
    mov rdi, [rsp]
    mov rsi, [rsp + 24]
    call r15
    test rax, rax
    jz .plan_resolver_error
    test rax, 0xFFF
    jnz .plan_resolver_error
    mov [rsp + 56], rax

    ; Both ends of the complete table page must be canonical.
    mov rdx, [rsp + 72]
    mov ecx, [rdx + PAGING_INFO.virtual_address_bits]
    mov eax, 64
    sub eax, ecx
    mov ecx, eax
    mov rdx, [rsp + 56]
    mov rax, rdx
    shl rax, cl
    sar rax, cl
    cmp rax, rdx
    jne .plan_resolver_error
    add rdx, 4095
    jc .plan_resolver_error
    mov rax, rdx
    shl rax, cl
    sar rax, cl
    cmp rax, rdx
    jne .plan_resolver_error

    mov eax, [rsp + 44]
    mov rdx, [rsp + 56]
    mov r10, [rdx + rax * 8]
    mov [rsp + 64], r10
    test r10, 1
    jnz .plan_present_entry

    ; Do not overwrite nonzero software or reserved metadata in a non-present
    ; slot. A zero slot is a clean point where a later commit may add tables.
    test r10, r10
    jnz .plan_reserved_error
    mov eax, [rsp + 36]
    cmp eax, [rsp + 88]
    je .plan_leaf_slot_available
    mov rdx, [rsp]
    mov [rbp + PAGING_EDIT_PLAN.parent_table_physical], rdx
    mov [rbp + PAGING_EDIT_PLAN.missing_level], eax
    jmp .plan_check_parent_permissions

.plan_leaf_slot_available:
    mov rdx, [rsp]
    mov [rbp + PAGING_EDIT_PLAN.parent_table_physical], rdx
    ; 4-KiB PTE slots need no new table here. A 2-MiB request deliberately
    ; enters the full commit path with missing_level=2 and zero new tables.
    cmp dword [rsp + 88], 2
    jne .plan_check_parent_permissions
    mov dword [rbp + PAGING_EDIT_PLAN.missing_level], 2
    jmp .plan_check_parent_permissions

.plan_present_entry:
    ; Reject reserved high bits and NX use without EFER.NXE.
    bt r10, 63
    jnc .plan_entry_nx_valid
    mov rax, [rsp + 72]
    test dword [rax + PAGING_INFO.flags], PAGING_FLAG_NXE
    jz .plan_reserved_error
    or dword [rsp + 32], 4       ; one existing ancestor is NX
.plan_entry_nx_valid:
    mov rax, 0x7FF0000000000000  ; bits 52..62 are reserved in non-leaf entries
    test r10, rax
    jnz .plan_reserved_error

    ; Reject physical address bits above MAXPHYADDR.
    mov ecx, [rsp + 52]
    mov rax, 1
    shl rax, cl
    dec rax
    mov r11, 0x000FFFFFFFFFF000
    and rax, r11
    not rax
    mov rdx, r10
    and rdx, r11
    test rdx, rax
    jnz .plan_reserved_error

    ; A present requested leaf is always a conflict. A 2-MiB request also
    ; rejects an existing PT pointer rather than attempting huge-page demotion.
    mov eax, [rsp + 36]
    cmp eax, [rsp + 88]
    je .plan_conflict_error

    ; Dirty and Global are reserved in the non-leaf entries traversed here.
    test r10, ((1 << 6) | (1 << 8))
    jnz .plan_reserved_error

    ; Existing large-page ancestors are never demoted by this planner.
    test r10, 0x80
    jz .plan_nonleaf_size_valid
    cmp eax, 2
    je .plan_huge_conflict
    cmp eax, 3
    je .plan_huge_conflict
    jmp .plan_reserved_error
.plan_huge_conflict:
    mov eax, PAGING_ERROR_UNSUPPORTED
    jmp .plan_fail
.plan_nonleaf_size_valid:
    test r10, 2
    jnz .plan_parent_write_valid
    and dword [rsp + 32], ~1
.plan_parent_write_valid:
    test r10, 4
    jnz .plan_parent_user_valid
    and dword [rsp + 32], ~2
.plan_parent_user_valid:

    ; Continue through the child table named by this non-leaf entry.
    mov rax, 0x000FFFFFFFFFF000
    and r10, rax
    mov [rsp], r10
    dec dword [rsp + 36]
    inc dword [rsp + 40]
    jmp .plan_walk_level

.plan_check_parent_permissions:
    mov eax, [rsp + 32]
    test r14d, PAGING_MAP_FLAG_WRITE
    jz .plan_parent_write_ok
    test eax, 1
    jz .plan_permission_error
.plan_parent_write_ok:
    test r14d, PAGING_MAP_FLAG_USER
    jz .plan_parent_user_ok
    test eax, 2
    jz .plan_permission_error
.plan_parent_user_ok:
    test r14d, PAGING_MAP_FLAG_NX
    jnz .plan_parent_exec_ok
    test eax, 4
    jnz .plan_permission_error
.plan_parent_exec_ok:
    mov dword [rbp + PAGING_EDIT_PLAN.plan_flags], PAGING_PLAN_FLAG_VALID
    test dword [rbp + PAGING_EDIT_PLAN.missing_level], -1
    jz .plan_success
    or dword [rbp + PAGING_EDIT_PLAN.plan_flags], PAGING_PLAN_FLAG_MISSING
.plan_success:
    mov rax, [rsp + 72]
    mov dword [rax + PAGING_INFO.last_error], PAGING_ERROR_NONE
    xor eax, eax
    jmp .plan_done

.plan_input_error:
    mov eax, PAGING_ERROR_INPUT
    jmp .plan_fail
.plan_alignment_error:
    mov eax, PAGING_ERROR_ALIGNMENT
    jmp .plan_fail
.plan_noncanonical:
    mov eax, PAGING_ERROR_NONCANONICAL
    jmp .plan_fail
.plan_resolver_error:
    mov eax, PAGING_ERROR_RESOLVER
    jmp .plan_fail
.plan_reserved_error:
    mov eax, PAGING_ERROR_RESERVED
    jmp .plan_fail
.plan_conflict_error:
    mov eax, PAGING_ERROR_MAP_CONFLICT
    jmp .plan_fail
.plan_permission_error:
    mov eax, PAGING_ERROR_MAP_PERMISSION
    jmp .plan_fail
.plan_target_error:
    mov eax, PAGING_ERROR_MAP_TARGET
    jmp .plan_fail
.plan_guard_error:
    ; Preserve the exact fail-closed guard/registry error from the checker.
    jmp .plan_fail
.plan_context_error:
    mov eax, PAGING_ERROR_MAP_CONTEXT
.plan_fail:
    mov rdx, [rsp + 72]
    test rdx, rdx
    jz .plan_done
    mov [rdx + PAGING_INFO.last_error], eax
.plan_done:
    add rsp, 104
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.plan_input:
    mov eax, PAGING_ERROR_INPUT
    ret

SECTION .bss nobits alloc noexec write align=8
alignb 8
GLOBAL paging_uefi_resolver_diag_stage
paging_uefi_resolver_diag_stage:
    resd 1
GLOBAL paging_uefi_resolver_diag_descriptor_type
paging_uefi_resolver_diag_descriptor_type:
    resd 1
GLOBAL paging_uefi_resolver_diag_cover_found
paging_uefi_resolver_diag_cover_found:
    resd 1
GLOBAL paging_uefi_resolver_diag_cover_type
paging_uefi_resolver_diag_cover_type:
    resd 1
GLOBAL paging_uefi_resolver_diag_page
paging_uefi_resolver_diag_page:
    resq 1
GLOBAL paging_uefi_resolver_diag_descriptor_attributes
paging_uefi_resolver_diag_descriptor_attributes:
    resq 1
GLOBAL paging_uefi_resolver_diag_cover_attributes
paging_uefi_resolver_diag_cover_attributes:
    resq 1
