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
%include "boot/uefi/bootinfo.inc"
%include "include/memory_info.inc"

SECTION .text
GLOBAL paging_capture_context
GLOBAL paging_walk_virtual
GLOBAL paging_resolve_uefi_identity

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
    cmp r13, rdi
    jae .resolve_fail_saved
    mov rax, r13
    add rax, r14
    jc .resolve_fail_saved
    cmp rax, rdi
    ja .resolve_fail_saved
    mov rsi, rax                    ; Exclusive map-buffer end.

    ; Require an integral descriptor array with at least one entry.
    mov rax, r14
    xor edx, edx
    div r15
    test rdx, rdx
    jnz .resolve_fail_saved
    test rax, rax
    jz .resolve_fail_saved
    mov rbp, rax                    ; Remaining descriptor count.

.resolve_descriptor_loop:
    cmp r13, rsi
    jae .resolve_fail_saved

    ; Only standard RAM-like types are eligible. EFI_RESERVED_MEMORY_TYPE
    ; and platform-specific/unknown types are intentionally excluded.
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
    mov edx, eax
    and edx, 0x1F                  ; Require WB eligibility, no competing cache bits.
    cmp edx, EFI_MEMORY_WB
    jne .resolve_next_descriptor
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
    mov rdx, rax
    shl rdx, cl
    sar rdx, cl
    cmp rdx, rax
    jne .walk_resolver_error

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
