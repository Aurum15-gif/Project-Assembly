; Ordered orchestration for a complete inactive kernel address space.
; This routine does not activate CR3. Any failure after direct-map construction
; leaves the target root inactive and unsuitable for activation; destroy it as
; a whole rather than attempting to resume a partially built transaction.
BITS 64
DEFAULT REL
%include "include/address_space_build.inc"
%include "include/transition_state.inc"
%include "include/direct_map_install.inc"
%include "include/memory_info.inc"
%include "include/boot_map.inc"
%include "include/paging.inc"
%include "include/paging_alias_guard.inc"
%include "include/page_allocator.inc"
%include "include/direct_map.inc"
EXTERN direct_map_install
EXTERN boot_map_install
EXTERN paging_space_register_verified
EXTERN paging_walk_virtual
EXTERN paging_space_seal_for_activation
EXTERN paging_space_validate_pair
EXTERN paging_root_set_register_inactive
SECTION .text
GLOBAL address_space_build_inactive

; RDI=ADDRESS_SPACE_BUILD_CONTEXT * -> EAX=ADDRESS_SPACE_BUILD_ERROR_*.
address_space_build_inactive:
    test rdi, rdi
    jz .input
    test rdi, 7
    jnz .input
    push rbx
    push r12
    push r13
    push r14
    push r15
    mov rbx, rdi
    cmp dword [rbx + ADDRESS_SPACE_BUILD_CONTEXT.flags], ADDRESS_SPACE_BUILD_CONTEXT_VALID
    jne .bad_context
    cmp dword [rbx + ADDRESS_SPACE_BUILD_CONTEXT.reserved], 0
    jne .bad_context
    mov r12, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.direct_map_context]
    test r12, r12
    jz .bad_context
    test r12, 7
    jnz .bad_context
    mov r13, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.boot_map_context]
    test r13, r13
    jz .bad_context
    test r13, 7
    jnz .bad_context
    mov rax, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.build_info]
    test rax, rax
    jz .bad_context
    test rax, 7
    jnz .bad_context
    mov rdx, rax
    add rdx, ADDRESS_SPACE_BUILD_INFO_size
    jc .bad_context
    test r12, r12
    jz .bad_context
    test r12, 7
    jnz .bad_context
    test r13, r13
    jz .bad_context
    test r13, 7
    jnz .bad_context
    ; Both stages must target the exact same PAGING_INFO and hence root.
    mov rax, [r12 + DIRECT_MAP_INSTALL_CONTEXT.target_paging_info]
    test rax, rax
    jz .root_error
    cmp rax, [r13 + BOOT_MAP_CONTEXT.target_paging_info]
    jne .root_error
    test rax, 7
    jnz .root_error
    ; Require a fresh, initialized ledger for this same inactive root before
    ; either installer mutates the page tables.
    mov r14, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.paging_space_info]
    mov r15, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.paging_space_context]
    test r14, r14
    jz .bad_context
    test r15, r15
    jz .bad_context
    test r14, 7
    jnz .bad_context
    test r15, 7
    jnz .bad_context
    cmp [r15 + PAGING_SPACE_CONTEXT.target_paging_info], rax
    jne .bad_context
    test dword [r14 + PAGING_SPACE_INFO.flags], PAGING_SPACE_FLAG_VALID
    jz .bad_context
    cmp dword [r14 + PAGING_SPACE_INFO.mapping_count], 0
    jne .bad_context
    mov rdx, [rax + PAGING_INFO.root_physical]
    cmp rdx, [r14 + PAGING_SPACE_INFO.root_physical]
    jne .bad_context
    mov rcx, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.build_info]
    mov [rcx + ADDRESS_SPACE_BUILD_INFO.root_physical], rdx
    mov dword [rcx + ADDRESS_SPACE_BUILD_INFO.flags], ADDRESS_SPACE_BUILD_FLAG_VALID | ADDRESS_SPACE_BUILD_FLAG_STARTED
    mov dword [rcx + ADDRESS_SPACE_BUILD_INFO.last_error], ADDRESS_SPACE_BUILD_ERROR_NONE
    mov dword [rcx + ADDRESS_SPACE_BUILD_INFO.direct_error], 0
    mov dword [rcx + ADDRESS_SPACE_BUILD_INFO.boot_error], 0

    mov rdi, r12
    call direct_map_install
    test eax, eax
    jnz .direct_failed
    mov rcx, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.build_info]
    or dword [rcx + ADDRESS_SPACE_BUILD_INFO.flags], ADDRESS_SPACE_BUILD_FLAG_DIRECT_OK

    ; Direct-map installer must report a complete inactive build for this root.
    mov rax, [r12 + DIRECT_MAP_INSTALL_CONTEXT.install_info]
    test rax, rax
    jz .partial
    cmp dword [rax + DIRECT_MAP_INSTALL_INFO.flags], (DIRECT_MAP_INSTALL_FLAG_VALID | DIRECT_MAP_INSTALL_FLAG_BUILT_INACTIVE)
    jne .partial
    mov rdx, [rax + DIRECT_MAP_INSTALL_INFO.root_physical]
    mov rcx, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.build_info]
    cmp rdx, [rcx + ADDRESS_SPACE_BUILD_INFO.root_physical]
    jne .partial

    mov rdi, r13
    call boot_map_install
    test eax, eax
    jnz .boot_failed
    mov rax, [r13 + BOOT_MAP_CONTEXT.install_info]
    test rax, rax
    jz .partial
    cmp dword [rax + BOOT_MAP_INSTALL_INFO.flags], (BOOT_MAP_INSTALL_FLAG_VALID | BOOT_MAP_INSTALL_FLAG_BUILT_INACTIVE)
    jne .partial
    mov rdx, [rax + BOOT_MAP_INSTALL_INFO.root_physical]
    mov rcx, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.build_info]
    cmp rdx, [rcx + ADDRESS_SPACE_BUILD_INFO.root_physical]
    jne .partial
    or dword [rcx + ADDRESS_SPACE_BUILD_INFO.flags], ADDRESS_SPACE_BUILD_FLAG_BOOT_OK

    ; The generic lifecycle ledger currently models 4-KiB leaves. Register
    ; boot-continuity identity extents here; the direct-map installer retains
    ; its own verified 4-KiB/2-MiB leaf accounting and is checked by the seal.
    mov r14, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.paging_space_info]
    mov r15, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.paging_space_context]
    test r14, r14
    jz .ledger_error
    test r15, r15
    jz .ledger_error
    test r14, 7
    jnz .ledger_error
    test r15, 7
    jnz .ledger_error
    mov rax, [r15 + PAGING_SPACE_CONTEXT.target_paging_info]
    test rax, rax
    jz .ledger_error
    cmp rax, [r12 + DIRECT_MAP_INSTALL_CONTEXT.target_paging_info]
    jne .ledger_error
    cmp rax, [r13 + BOOT_MAP_CONTEXT.target_paging_info]
    jne .ledger_error
    mov rdx, [rax + PAGING_INFO.root_physical]
    cmp rdx, [r14 + PAGING_SPACE_INFO.root_physical]
    jne .ledger_error
    test dword [r14 + PAGING_SPACE_INFO.flags], PAGING_SPACE_FLAG_VALID
    jz .ledger_error
    cmp dword [r14 + PAGING_SPACE_INFO.mapping_count], 0
    jne .ledger_error
    sub rsp, 80

    mov rax, [r13 + BOOT_MAP_CONTEXT.plan_info]
    test rax, rax
    jz .ledger_boot_fail
    mov edx, [rax + BOOT_MAP_PLAN_INFO.range_count]
    cmp edx, [r13 + BOOT_MAP_CONTEXT.ranges_capacity]
    ja .ledger_boot_fail
    mov [rsp + 56], rdx
    mov rdx, [rax + BOOT_MAP_PLAN_INFO.ranges_pointer]
    mov rax, [r13 + BOOT_MAP_CONTEXT.ranges_pointer]
    test rax, rax
    jz .ledger_boot_fail
    cmp rax, rdx
    jne .ledger_boot_fail
    mov [rsp + 48], rax
    mov qword [rsp + 64], 0
.boot_range_loop:
    mov r10, [rsp + 64]
    cmp r10, [rsp + 56]
    jae .ledger_done
    imul rax, r10, BOOT_MAP_RANGE_size
    add rax, [rsp + 48]
    mov r11, rax
    mov rax, [r11 + BOOT_MAP_RANGE.length]
    test rax, 0xFFF
    jnz .ledger_boot_fail
    shr rax, 12
    test rax, rax
    jz .ledger_boot_fail
    mov [rsp + 40], rax
    mov [rsp + PAGING_SPACE_MAP_REQUEST.page_count], rax
    mov rax, [r11 + BOOT_MAP_RANGE.base]
    mov [rsp + PAGING_SPACE_MAP_REQUEST.virtual_base], rax
    mov [rsp + PAGING_SPACE_MAP_REQUEST.physical_base], rax
    mov eax, [r11 + BOOT_MAP_RANGE.owner_id]
    mov [rsp + PAGING_SPACE_MAP_REQUEST.owner_id], eax
    mov eax, [r11 + BOOT_MAP_RANGE.map_flags]
    and eax, PAGING_SPACE_MAP_MASK
    mov [rsp + PAGING_SPACE_MAP_REQUEST.map_flags], eax
    call .ledger_register_chunks
    test eax, eax
    jnz .ledger_boot_fail
    inc qword [rsp + 64]
    jmp .boot_range_loop

.ledger_done:
    add rsp, 80
    mov rcx, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.build_info]
    or dword [rcx + ADDRESS_SPACE_BUILD_INFO.flags], ADDRESS_SPACE_BUILD_FLAG_LEDGER_OK
    xor eax, eax
    jmp .return
.ledger_boot_fail:
    add rsp, 80
.ledger_error:
    mov rcx, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.build_info]
    mov dword [rcx + ADDRESS_SPACE_BUILD_INFO.last_error], ADDRESS_SPACE_BUILD_ERROR_LEDGER
    or dword [rcx + ADDRESS_SPACE_BUILD_INFO.flags], ADDRESS_SPACE_BUILD_FLAG_FAILED
    mov eax, ADDRESS_SPACE_BUILD_ERROR_LEDGER
    jmp .return

; R14=PAGING_SPACE_INFO, R15=PAGING_SPACE_CONTEXT, request at [RSP].
; Split very large extents to the ledger's per-record page limit.
.ledger_register_chunks:
    ; Local call entered with RSP misaligned by its return address. One push
    ; restores SysV call alignment and keeps the caller's request at RSP+16.
    push rax
.ledger_chunk_loop:
    mov rax, [rsp + 56] ; caller's remaining page count at +40
    cmp rax, PAGING_SPACE_MAX_PAGES_PER_MAP
    jbe .ledger_set_chunk
    mov eax, PAGING_SPACE_MAX_PAGES_PER_MAP
.ledger_set_chunk:
    mov [rsp + 16 + PAGING_SPACE_MAP_REQUEST.page_count], rax
    mov [rsp + 48], rax ; preserve chunk across the API call
    mov rdi, r14
    mov rsi, r15
    lea rdx, [rsp + 16]
    call paging_space_register_verified
    test eax, eax
    jnz .ledger_chunk_error
    ; Advance virtual/physical bases and remaining count by the registered chunk.
    mov rax, [rsp + 48]
    mov rdx, rax
    shl rdx, 12
    add [rsp + 16 + PAGING_SPACE_MAP_REQUEST.virtual_base], rdx
    add [rsp + 16 + PAGING_SPACE_MAP_REQUEST.physical_base], rdx
    sub [rsp + 56], rax
    jnz .ledger_chunk_loop
    xor eax, eax
    pop rdx
    ret
.ledger_chunk_error:
    pop rdx
    ret
.direct_failed:
    mov rcx, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.build_info]
    mov [rcx + ADDRESS_SPACE_BUILD_INFO.direct_error], eax
    mov dword [rcx + ADDRESS_SPACE_BUILD_INFO.last_error], ADDRESS_SPACE_BUILD_ERROR_DIRECT
    or dword [rcx + ADDRESS_SPACE_BUILD_INFO.flags], ADDRESS_SPACE_BUILD_FLAG_FAILED
    mov eax, ADDRESS_SPACE_BUILD_ERROR_DIRECT
    jmp .return
.boot_failed:
    mov rcx, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.build_info]
    mov [rcx + ADDRESS_SPACE_BUILD_INFO.boot_error], eax
    mov dword [rcx + ADDRESS_SPACE_BUILD_INFO.last_error], ADDRESS_SPACE_BUILD_ERROR_BOOT
    or dword [rcx + ADDRESS_SPACE_BUILD_INFO.flags], ADDRESS_SPACE_BUILD_FLAG_FAILED
    mov eax, ADDRESS_SPACE_BUILD_ERROR_PARTIAL
    jmp .return
.partial:
    mov rcx, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.build_info]
    mov dword [rcx + ADDRESS_SPACE_BUILD_INFO.last_error], ADDRESS_SPACE_BUILD_ERROR_PARTIAL
    or dword [rcx + ADDRESS_SPACE_BUILD_INFO.flags], ADDRESS_SPACE_BUILD_FLAG_FAILED
    mov eax, ADDRESS_SPACE_BUILD_ERROR_PARTIAL
    jmp .return
.root_error:
    mov rcx, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.build_info]
    mov dword [rcx + ADDRESS_SPACE_BUILD_INFO.last_error], ADDRESS_SPACE_BUILD_ERROR_ROOT
    or dword [rcx + ADDRESS_SPACE_BUILD_INFO.flags], ADDRESS_SPACE_BUILD_FLAG_FAILED
    mov eax, ADDRESS_SPACE_BUILD_ERROR_ROOT
    jmp .return
.bad_context:
    mov eax, ADDRESS_SPACE_BUILD_ERROR_INPUT
.return:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret
.input:
    mov eax, ADDRESS_SPACE_BUILD_ERROR_INPUT
    ret

; RDI=ADDRESS_SPACE_BUILD_CONTEXT * -> EAX=ADDRESS_SPACE_BUILD_ERROR_*.
; Re-walk every boot-continuity 4-KiB identity page through the target root.
; The configured resolver must provide stable readable aliases for page tables.
; Read-only proof that the captured BSP continuation and descriptor-table
; storage are present in the prepared inactive root.
; RDI=ADDRESS_SPACE_BUILD_CONTEXT *, RSI=BSP_TRANSITION_STATE *.
; EAX=ADDRESS_SPACE_BUILD_ERROR_*; no active paging or descriptor state changes.
GLOBAL address_space_build_verify_transition_state
address_space_build_verify_transition_state:
    test rdi, rdi
    jz .transition_input
    test rdi, 7
    jnz .transition_input
    test rsi, rsi
    jz .transition_input
    test rsi, 7
    jnz .transition_input
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 56
    mov rbx, rdi
    mov r12, rsi

    ; The record is accepted only after the capture API's VALID-last publish.
    cmp dword [r12 + BSP_TRANSITION_STATE.flags], BSP_TRANSITION_STATE_FLAG_VALID
    jne .transition_bad_record
    cmp dword [r12 + BSP_TRANSITION_STATE.reserved], 0
    jne .transition_bad_record
    cmp dword [r12 + BSP_TRANSITION_STATE.tail_reserved], 0
    jne .transition_bad_record
    cmp dword [r12 + BSP_TRANSITION_STATE.gdtr_reserved], 0
    jne .transition_bad_record
    cmp word [r12 + BSP_TRANSITION_STATE.gdtr_reserved + 4], 0
    jne .transition_bad_record
    cmp dword [r12 + BSP_TRANSITION_STATE.idtr_reserved], 0
    jne .transition_bad_record
    cmp word [r12 + BSP_TRANSITION_STATE.idtr_reserved + 4], 0
    jne .transition_bad_record
    cmp dword [r12 + BSP_TRANSITION_STATE.tr_reserved], 0
    jne .transition_bad_record
    cmp word [r12 + BSP_TRANSITION_STATE.tr_reserved + 4], 0
    jne .transition_bad_record

    ; The capture point is required to have IF=0. NMI/MCE are not masked by
    ; CLI and remain a separate transition-design requirement.
    test qword [r12 + BSP_TRANSITION_STATE.rflags], (1 << 9)
    jnz .transition_bad_record
    cmp qword [r12 + BSP_TRANSITION_STATE.rip], 0
    je .transition_bad_record
    mov rax, [r12 + BSP_TRANSITION_STATE.rsp]
    test rax, rax
    jz .transition_bad_record
    mov [rsp], rax              ; enclosing caller's saved return-address slot

    ; The current descriptor image is a six-entry GDT with a 16-byte TSS
    ; descriptor in the final two slots and a complete 256-gate IDT.
    cmp word [r12 + BSP_TRANSITION_STATE.gdtr_limit], 39
    jb .transition_bad_record
    cmp word [r12 + BSP_TRANSITION_STATE.idtr_limit], 4095
    jne .transition_bad_record
    cmp qword [r12 + BSP_TRANSITION_STATE.gdtr_base], 0
    je .transition_bad_record
    cmp qword [r12 + BSP_TRANSITION_STATE.idtr_base], 0
    je .transition_bad_record

    ; Validate selector shape and bounds against the captured GDTR. The
    ; follow-on descriptor audit will inspect descriptor contents and TSS.
    movzx eax, word [r12 + BSP_TRANSITION_STATE.tr_selector]
    test eax, 7                  ; non-null GDT selector, RPL=0, TI=0
    jnz .transition_bad_record
    mov ecx, eax
    and ecx, 0xFFF8
    test ecx, ecx
    jz .transition_bad_record
    add ecx, 15                  ; 64-bit TSS descriptor occupies 16 bytes
    jc .transition_bad_record
    movzx edx, word [r12 + BSP_TRANSITION_STATE.gdtr_limit]
    cmp ecx, edx
    ja .transition_bad_record

%macro CHECK_TRANSITION_SELECTOR 2
    movzx eax, word [r12 + %1]
%if %2
    test eax, eax
    jz %%selector_done
%else
    test eax, eax
    jz .transition_bad_record
%endif
    test eax, 7                  ; this kernel uses ring-0 GDT selectors only
    jnz .transition_bad_record
    mov ecx, eax
    and ecx, 0xFFF8
    add ecx, 7
    jc .transition_bad_record
    movzx edx, word [r12 + BSP_TRANSITION_STATE.gdtr_limit]
    cmp ecx, edx
    ja .transition_bad_record
%%selector_done:
%endmacro
    CHECK_TRANSITION_SELECTOR BSP_TRANSITION_STATE.cs_selector, 0
    CHECK_TRANSITION_SELECTOR BSP_TRANSITION_STATE.ss_selector, 0
    CHECK_TRANSITION_SELECTOR BSP_TRANSITION_STATE.ds_selector, 1
    CHECK_TRANSITION_SELECTOR BSP_TRANSITION_STATE.es_selector, 1
    CHECK_TRANSITION_SELECTOR BSP_TRANSITION_STATE.fs_selector, 1
    CHECK_TRANSITION_SELECTOR BSP_TRANSITION_STATE.gs_selector, 1
%undef CHECK_TRANSITION_SELECTOR

    ; Require a complete sealed build and a distinct inactive candidate root.
    cmp dword [rbx + ADDRESS_SPACE_BUILD_CONTEXT.flags], ADDRESS_SPACE_BUILD_CONTEXT_VALID
    jne .transition_bad_context
    cmp dword [rbx + ADDRESS_SPACE_BUILD_CONTEXT.reserved], 0
    jne .transition_bad_context
    mov rbp, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.build_info]
    test rbp, rbp
    jz .transition_bad_context
    test rbp, 7
    jnz .transition_bad_context
    mov eax, [rbp + ADDRESS_SPACE_BUILD_INFO.flags]
    cmp eax, (ADDRESS_SPACE_BUILD_FLAG_VALID | ADDRESS_SPACE_BUILD_FLAG_STARTED | ADDRESS_SPACE_BUILD_FLAG_DIRECT_OK | ADDRESS_SPACE_BUILD_FLAG_BOOT_OK | ADDRESS_SPACE_BUILD_FLAG_SEALED | ADDRESS_SPACE_BUILD_FLAG_LEDGER_OK)
    jne .transition_incomplete

    mov r14, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.paging_space_context]
    test r14, r14
    jz .transition_bad_context
    test r14, 7
    jnz .transition_bad_context
    cmp dword [r14 + PAGING_SPACE_CONTEXT.flags], PAGING_SPACE_CONTEXT_VALID
    jne .transition_bad_context
    cmp dword [r14 + PAGING_SPACE_CONTEXT.reserved], 0
    jne .transition_bad_context
    mov r13, [r14 + PAGING_SPACE_CONTEXT.target_paging_info]
    test r13, r13
    jz .transition_bad_context
    test r13, 7
    jnz .transition_bad_context
    test dword [r13 + PAGING_INFO.flags], PAGING_FLAG_VALID
    jz .transition_bad_context
    mov rax, [r14 + PAGING_SPACE_CONTEXT.active_paging_info]
    test rax, rax
    jz .transition_bad_context
    test rax, 7
    jnz .transition_bad_context
    test dword [rax + PAGING_INFO.flags], PAGING_FLAG_VALID
    jz .transition_bad_context
    cmp rax, r13
    je .transition_active_root
    mov rdx, [rax + PAGING_INFO.root_physical]
    cmp rdx, [r13 + PAGING_INFO.root_physical]
    je .transition_active_root

    ; The direct-map and boot-map contexts must be the same candidate root
    ; whose completed build seal is being verified.
    mov rax, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.direct_map_context]
    test rax, rax
    jz .transition_bad_context
    test rax, 7
    jnz .transition_bad_context
    cmp [rax + DIRECT_MAP_INSTALL_CONTEXT.target_paging_info], r13
    jne .transition_bad_context
    mov rax, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.boot_map_context]
    test rax, rax
    jz .transition_bad_context
    test rax, 7
    jnz .transition_bad_context
    cmp dword [rax + BOOT_MAP_CONTEXT.flags], BOOT_MAP_CONTEXT_VALID
    jne .transition_bad_context
    cmp [rax + BOOT_MAP_CONTEXT.target_paging_info], r13
    jne .transition_bad_context

    mov rdx, [r13 + PAGING_INFO.root_physical]
    cmp rdx, [rbp + ADDRESS_SPACE_BUILD_INFO.root_physical]
    jne .transition_incomplete
    mov rax, [r14 + PAGING_SPACE_CONTEXT.table_resolver]
    test rax, rax
    jz .transition_bad_context

    ; Candidate translation of the return address (RIP) must be supervisor,
    ; read-only, executable identity-mapped text.
    mov rdi, r13
    mov rsi, [r14 + PAGING_SPACE_CONTEXT.table_resolver]
    mov rdx, [r14 + PAGING_SPACE_CONTEXT.resolver_cookie]
    mov rcx, [r12 + BSP_TRANSITION_STATE.rip]
    mov r8d, 1
    mov r9d, ADDRESS_SPACE_TRANSITION_MAP_READ_ONLY | ADDRESS_SPACE_TRANSITION_MAP_EXEC
    call .transition_verify_range
    test eax, eax
    jnz .transition_failed

    ; The enclosing caller's saved return-address slot at recorded RSP must be
    ; supervisor, writable, NX stack memory. The capture routine has returned,
    ; so its own return slot at RSP-8 is no longer live.
    mov rdi, r13
    mov rsi, [r14 + PAGING_SPACE_CONTEXT.table_resolver]
    mov rdx, [r14 + PAGING_SPACE_CONTEXT.resolver_cookie]
    mov rcx, [rsp]
    mov r8d, 8
    mov r9d, ADDRESS_SPACE_TRANSITION_MAP_WRITE | ADDRESS_SPACE_TRANSITION_MAP_NX
    call .transition_verify_range
    test eax, eax
    jnz .transition_failed

    ; GDTR and IDTR storage must remain resident, writable, supervisor and NX.
    mov rdi, r13
    mov rsi, [r14 + PAGING_SPACE_CONTEXT.table_resolver]
    mov rdx, [r14 + PAGING_SPACE_CONTEXT.resolver_cookie]
    mov rcx, [r12 + BSP_TRANSITION_STATE.gdtr_base]
    movzx r8d, word [r12 + BSP_TRANSITION_STATE.gdtr_limit]
    inc r8
    mov r9d, ADDRESS_SPACE_TRANSITION_MAP_WRITE | ADDRESS_SPACE_TRANSITION_MAP_NX
    call .transition_verify_range
    test eax, eax
    jnz .transition_failed

    mov rdi, r13
    mov rsi, [r14 + PAGING_SPACE_CONTEXT.table_resolver]
    mov rdx, [r14 + PAGING_SPACE_CONTEXT.resolver_cookie]
    mov rcx, [r12 + BSP_TRANSITION_STATE.idtr_base]
    mov r8d, 4096
    mov r9d, ADDRESS_SPACE_TRANSITION_MAP_WRITE | ADDRESS_SPACE_TRANSITION_MAP_NX
    call .transition_verify_range
    test eax, eax
    jnz .transition_failed

    xor eax, eax
    jmp .transition_return
.transition_failed:
    mov eax, ADDRESS_SPACE_BUILD_ERROR_VERIFY
    jmp .transition_return
.transition_active_root:
    mov eax, ADDRESS_SPACE_BUILD_ERROR_ACTIVE_ROOT
    jmp .transition_return
.transition_incomplete:
    mov eax, ADDRESS_SPACE_BUILD_ERROR_INCOMPLETE
    jmp .transition_return
.transition_bad_record:
    mov eax, ADDRESS_SPACE_BUILD_ERROR_INPUT
    jmp .transition_return
.transition_bad_context:
    mov eax, ADDRESS_SPACE_BUILD_ERROR_INPUT
.transition_return:
    add rsp, 56
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.transition_input:
    mov eax, ADDRESS_SPACE_BUILD_ERROR_INPUT
    ret

; Internal range walker. RDI=target PAGING_INFO, RSI=table resolver,
; RDX=resolver cookie, RCX=virtual base, R8=byte length, R9D=policy.
; Every touched 4-KiB candidate leaf must be identity mapped, present,
; supervisor, WB PAT0, and satisfy the requested W^X permissions.
.transition_verify_range:
    test rdi, rdi
    jz .transition_range_bad
    test rdi, 7
    jnz .transition_range_bad
    test rsi, rsi
    jz .transition_range_bad
    test r8, r8
    jz .transition_range_bad
    test r9d, ~(ADDRESS_SPACE_TRANSITION_MAP_WRITE | ADDRESS_SPACE_TRANSITION_MAP_NX | ADDRESS_SPACE_TRANSITION_MAP_EXEC | ADDRESS_SPACE_TRANSITION_MAP_READ_ONLY)
    jnz .transition_range_bad
    mov eax, r9d
    and eax, (ADDRESS_SPACE_TRANSITION_MAP_WRITE | ADDRESS_SPACE_TRANSITION_MAP_READ_ONLY)
    cmp eax, (ADDRESS_SPACE_TRANSITION_MAP_WRITE | ADDRESS_SPACE_TRANSITION_MAP_READ_ONLY)
    je .transition_range_bad
    mov eax, r9d
    and eax, (ADDRESS_SPACE_TRANSITION_MAP_NX | ADDRESS_SPACE_TRANSITION_MAP_EXEC)
    cmp eax, (ADDRESS_SPACE_TRANSITION_MAP_NX | ADDRESS_SPACE_TRANSITION_MAP_EXEC)
    je .transition_range_bad
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 40
    mov rbx, rdi
    mov rbp, rsi
    mov r12, rdx
    mov r13, rcx
    mov r14, r8
    mov r15d, r9d
    mov rax, r13
    add rax, r14
    jc .transition_range_error
    and r13, -4096
    add rax, 4095
    jc .transition_range_error
    and rax, -4096
    mov r14, rax
    cmp r13, r14
    jae .transition_range_error
.transition_range_page:
    mov rdi, rbx
    mov rsi, r13
    mov rdx, rbp
    mov rcx, r12
    lea r8, [rsp + 8]
    call paging_walk_virtual
    test eax, eax
    jnz .transition_range_error
    mov rax, [rsp + 8 + PAGING_RESULT.physical_address]
    cmp rax, r13
    jne .transition_range_error
    cmp qword [rsp + 8 + PAGING_RESULT.page_size], 0x1000
    jne .transition_range_error
    mov eax, [rsp + 8 + PAGING_RESULT.effective_flags]
    test eax, PAGING_RESULT_PRESENT
    jz .transition_range_error
    test eax, PAGING_RESULT_USER
    jnz .transition_range_error
    test r15d, ADDRESS_SPACE_TRANSITION_MAP_WRITE
    jz .transition_range_readonly
    test eax, PAGING_RESULT_WRITABLE
    jz .transition_range_error
.transition_range_readonly:
    test r15d, ADDRESS_SPACE_TRANSITION_MAP_READ_ONLY
    jz .transition_range_nx
    test eax, PAGING_RESULT_WRITABLE
    jnz .transition_range_error
.transition_range_nx:
    test r15d, ADDRESS_SPACE_TRANSITION_MAP_NX
    jz .transition_range_exec
    test eax, PAGING_RESULT_NO_EXECUTE
    jz .transition_range_error
.transition_range_exec:
    test r15d, ADDRESS_SPACE_TRANSITION_MAP_EXEC
    jz .transition_range_leaf_policy
    test eax, PAGING_RESULT_NO_EXECUTE
    jnz .transition_range_error
.transition_range_leaf_policy:
    test qword [rsp + 8 + PAGING_RESULT.leaf_entry], (1 << 3) | (1 << 4) | (1 << 7) | (1 << 8)
    jnz .transition_range_error
    add r13, 0x1000
    jc .transition_range_error
    cmp r13, r14
    jb .transition_range_page
    xor eax, eax
    jmp .transition_range_return
.transition_range_error:
    mov eax, ADDRESS_SPACE_BUILD_ERROR_VERIFY
.transition_range_return:
    add rsp, 40
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.transition_range_bad:
    mov eax, ADDRESS_SPACE_BUILD_ERROR_INPUT
    ret

GLOBAL address_space_build_verify_boot_mappings
address_space_build_verify_boot_mappings:
    test rdi, rdi
    jz .verify_input
    test rdi, 7
    jnz .verify_input
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 104
    mov rbx, rdi
    mov rbp, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.boot_map_context]
    mov r12, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.paging_space_context]
    test rbp, rbp
    jz .verify_bad
    test r12, r12
    jz .verify_bad
    test rbp, 7
    jnz .verify_bad
    test r12, 7
    jnz .verify_bad
    mov r13, [rbp + BOOT_MAP_CONTEXT.target_paging_info]
    test r13, r13
    jz .verify_bad
    test r13, 7
    jnz .verify_bad
    cmp r13, [r12 + PAGING_SPACE_CONTEXT.target_paging_info]
    jne .verify_bad
    mov rax, [rbp + BOOT_MAP_CONTEXT.plan_info]
    test rax, rax
    jz .verify_bad
    test rax, 7
    jnz .verify_bad
    test dword [rax + BOOT_MAP_PLAN_INFO.flags], BOOT_MAP_FLAG_VALID
    jz .verify_bad
    mov r15d, [rax + BOOT_MAP_PLAN_INFO.range_count]
    test r15d, r15d
    jz .verify_bad
    cmp r15d, BOOT_MAP_MAX_RANGES
    ja .verify_bad
    cmp r15d, [rbp + BOOT_MAP_CONTEXT.ranges_capacity]
    ja .verify_bad
    mov r14, [rax + BOOT_MAP_PLAN_INFO.ranges_pointer]
    test r14, r14
    jz .verify_bad
    test r14, 7
    jnz .verify_bad
    cmp r14, [rbp + BOOT_MAP_CONTEXT.ranges_pointer]
    jne .verify_bad
    mov [rsp + 16], r15
    mov [rsp + 24], r14
    mov qword [rsp + 0], 0
.verify_range:
    mov rax, [rsp + 0]
    cmp rax, [rsp + 16]
    jae .verify_ok
    imul rax, BOOT_MAP_RANGE_size
    add rax, [rsp + 24]
    mov [rsp + 32], rax
    mov rdx, [rax + BOOT_MAP_RANGE.base]
    mov [rsp + 48], rdx
    mov [rsp + 56], rdx
    mov rcx, [rax + BOOT_MAP_RANGE.length]
    test rcx, rcx
    jz .verify_bad
    test rdx, 0xFFF
    jnz .verify_bad
    test rcx, 0xFFF
    jnz .verify_bad
    shr rcx, 12
    mov [rsp + 8], rcx
    mov ecx, [rax + BOOT_MAP_RANGE.map_flags]
    test ecx, ~PAGING_MAP_FLAG_MASK
    jnz .verify_bad
    test ecx, (PAGING_MAP_FLAG_USER | PAGING_MAP_FLAG_LARGE_2M)
    jnz .verify_bad
    mov [rsp + 40], ecx
.verify_page:
    cmp qword [rsp + 8], 0
    je .verify_next_range
    mov rdi, r13
    mov rsi, [rsp + 48]
    mov rdx, [r12 + PAGING_SPACE_CONTEXT.table_resolver]
    test rdx, rdx
    jz .verify_bad
    mov rcx, [r12 + PAGING_SPACE_CONTEXT.resolver_cookie]
    lea r8, [rsp + 64]
    call paging_walk_virtual
    test eax, eax
    jnz .verify_failed
    mov rax, [rsp + 64 + PAGING_RESULT.physical_address]
    cmp rax, [rsp + 56]
    jne .verify_failed
    cmp qword [rsp + 64 + PAGING_RESULT.page_size], 0x1000
    jne .verify_failed
    mov eax, [rsp + 64 + PAGING_RESULT.effective_flags]
    test eax, PAGING_RESULT_PRESENT
    jz .verify_failed
    test eax, PAGING_RESULT_USER
    jnz .verify_failed
    test dword [rsp + 40], PAGING_MAP_FLAG_WRITE
    jz .verify_readonly
    test eax, PAGING_RESULT_WRITABLE
    jz .verify_failed
    jmp .verify_write_done
.verify_readonly:
    test eax, PAGING_RESULT_WRITABLE
    jnz .verify_failed
.verify_write_done:
    test dword [rsp + 40], PAGING_MAP_FLAG_NX
    jz .verify_executable
    test eax, PAGING_RESULT_NO_EXECUTE
    jz .verify_failed
    jmp .verify_nx_done
.verify_executable:
    test eax, PAGING_RESULT_NO_EXECUTE
    jnz .verify_failed
.verify_nx_done:
    mov rax, [rsp + 64 + PAGING_RESULT.leaf_entry]
    and eax, 0x18                 ; Hardware PWT/PCD bits.
    mov ecx, [rsp + 40]
    ; PAGING_MAP_FLAG_PWT and PAGING_MAP_FLAG_PCD map to leaf bits 3/4.
    shr ecx, 1                    ; Map PWT/PCD bits occupy bits 4/5.
    and ecx, 0x18
    cmp eax, ecx
    jne .verify_failed
    test qword [rsp + 64 + PAGING_RESULT.leaf_entry], (1 << 7) | (1 << 8)
    jnz .verify_failed            ; 4-KiB PAT and Global are not requested.
    add qword [rsp + 48], 0x1000
    jc .verify_failed
    add qword [rsp + 56], 0x1000
    jc .verify_failed
    dec qword [rsp + 8]
    jmp .verify_page
.verify_next_range:
    inc qword [rsp + 0]
    jmp .verify_range
.verify_ok:
    xor eax, eax
    jmp .verify_done
.verify_failed:
    mov eax, ADDRESS_SPACE_BUILD_ERROR_VERIFY
.verify_done:
    add rsp, 104
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.verify_bad:
    mov eax, ADDRESS_SPACE_BUILD_ERROR_INPUT
    jmp .verify_done
.verify_input:
    mov eax, ADDRESS_SPACE_BUILD_ERROR_INPUT
    ret

; RDI=ADDRESS_SPACE_BUILD_CONTEXT * -> EAX=ADDRESS_SPACE_BUILD_ERROR_*.
; This final seal checks installer accounting and re-walks all boot mappings.
; Direct-map leaf permissions/cache selectors are independently checked by
; direct_map_install for each 4-KiB/2-MiB leaf before its success flag is set.
GLOBAL address_space_build_seal
address_space_build_seal:
    test rdi, rdi
    jz .seal_input
    test rdi, 7
    jnz .seal_input
    push rbx
    push r12
    push r13
    push r14
    sub rsp, 8
    mov rbx, rdi
    cmp dword [rbx + ADDRESS_SPACE_BUILD_CONTEXT.flags], ADDRESS_SPACE_BUILD_CONTEXT_VALID
    jne .seal_context
    cmp dword [rbx + ADDRESS_SPACE_BUILD_CONTEXT.reserved], 0
    jne .seal_context
    mov r12, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.direct_map_context]
    mov r13, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.boot_map_context]
    mov rax, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.build_info]
    test rax, rax
    jz .seal_context
    test rax, 7
    jnz .seal_context
    mov rdx, rax
    add rdx, ADDRESS_SPACE_BUILD_INFO_size
    jc .seal_context
    mov rdx, ADDRESS_SPACE_BUILD_FLAG_VALID | ADDRESS_SPACE_BUILD_FLAG_STARTED | ADDRESS_SPACE_BUILD_FLAG_DIRECT_OK | ADDRESS_SPACE_BUILD_FLAG_BOOT_OK | ADDRESS_SPACE_BUILD_FLAG_LEDGER_OK
    cmp [rax + ADDRESS_SPACE_BUILD_INFO.flags], edx
    jne .seal_incomplete
    mov rax, [r12 + DIRECT_MAP_INSTALL_CONTEXT.install_info]
    test rax, rax
    jz .seal_incomplete
    test rax, 7
    jnz .seal_incomplete
    cmp dword [rax + DIRECT_MAP_INSTALL_INFO.flags], (DIRECT_MAP_INSTALL_FLAG_VALID | DIRECT_MAP_INSTALL_FLAG_BUILT_INACTIVE)
    jne .seal_incomplete
    cmp dword [rax + DIRECT_MAP_INSTALL_INFO.last_error], DIRECT_MAP_INSTALL_ERROR_NONE
    jne .seal_incomplete
    cmp dword [rax + DIRECT_MAP_INSTALL_INFO.reserved], 0
    jne .seal_incomplete
    mov rdx, [rax + DIRECT_MAP_INSTALL_INFO.expected_4k_leaves]
    cmp rdx, [rax + DIRECT_MAP_INSTALL_INFO.committed_4k_leaves]
    jne .seal_incomplete
    mov rdx, [rax + DIRECT_MAP_INSTALL_INFO.expected_2m_leaves]
    cmp rdx, [rax + DIRECT_MAP_INSTALL_INFO.committed_2m_leaves]
    jne .seal_incomplete
    mov rdx, [rax + DIRECT_MAP_INSTALL_INFO.committed_bytes]
    test rdx, rdx
    jz .seal_incomplete
    mov rdx, [rax + DIRECT_MAP_INSTALL_INFO.allocator_generation]
    test rdx, rdx
    jz .seal_generation
    mov r8, rdx
    mov r9, [rax + DIRECT_MAP_INSTALL_INFO.root_physical]
    mov rax, [r13 + BOOT_MAP_CONTEXT.install_info]
    test rax, rax
    jz .seal_incomplete
    test rax, 7
    jnz .seal_incomplete
    cmp dword [rax + BOOT_MAP_INSTALL_INFO.flags], (BOOT_MAP_INSTALL_FLAG_VALID | BOOT_MAP_INSTALL_FLAG_BUILT_INACTIVE)
    jne .seal_incomplete
    cmp dword [rax + BOOT_MAP_INSTALL_INFO.last_error], BOOT_MAP_ERROR_NONE
    jne .seal_incomplete
    cmp dword [rax + BOOT_MAP_INSTALL_INFO.reserved], 0
    jne .seal_incomplete
    mov rdx, [rax + BOOT_MAP_INSTALL_INFO.expected_pages]
    cmp rdx, [rax + BOOT_MAP_INSTALL_INFO.committed_pages]
    jne .seal_incomplete
    mov rdx, [rax + BOOT_MAP_INSTALL_INFO.committed_bytes]
    test rdx, rdx
    jz .seal_incomplete
    mov rdx, [rax + BOOT_MAP_INSTALL_INFO.allocator_generation]
    test rdx, rdx
    jz .seal_generation
    cmp rdx, r8
    jb .seal_generation
    mov r10, [rax + BOOT_MAP_INSTALL_INFO.root_physical]
    cmp r10, r9
    jne .seal_incomplete
    mov r10, [r13 + BOOT_MAP_CONTEXT.target_paging_info]
    test r10, r10
    jz .seal_incomplete
    test r10, 7
    jnz .seal_incomplete
    cmp r10, [r12 + DIRECT_MAP_INSTALL_CONTEXT.target_paging_info]
    jne .seal_incomplete
    cmp r9, [r10 + PAGING_INFO.root_physical]
    jne .seal_incomplete
    mov r10, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.paging_space_info]
    test r10, r10
    jz .seal_incomplete
    test r10, 7
    jnz .seal_incomplete
    mov r11d, [r10 + PAGING_SPACE_INFO.flags]
    test r11d, PAGING_SPACE_FLAG_VALID
    jz .seal_incomplete
    cmp r9, [r10 + PAGING_SPACE_INFO.root_physical]
    jne .seal_incomplete
    cmp dword [r10 + PAGING_SPACE_INFO.mapping_count], 0
    je .seal_incomplete
    mov r10, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.build_info]
    cmp r9, [r10 + ADDRESS_SPACE_BUILD_INFO.root_physical]
    jne .seal_incomplete
    mov r14, rdx                  ; Preserve final allocator generation across verifier call.
    mov rdi, rbx
    call address_space_build_verify_boot_mappings
    test eax, eax
    jnz .seal_verify_error

    ; Publish this fully verified inactive root into the sealed global root
    ; inventory. The descriptor scratch record and PAGING_SPACE_CONTEXT must
    ; remain caller-owned and disjoint until this call has copied the record.
    mov r10, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.root_set]
    test r10, r10
    jz .seal_root_registry_error
    test r10, 7
    jnz .seal_root_registry_error
    mov r11, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.root_descriptor]
    test r11, r11
    jz .seal_root_registry_error
    test r11, 7
    jnz .seal_root_registry_error
    mov rax, rbx
    add rax, ADDRESS_SPACE_BUILD_CONTEXT_size
    jc .seal_root_registry_error
    mov rcx, r11
    add rcx, PAGING_ROOT_DESCRIPTOR_size
    jc .seal_root_registry_error
    cmp r11, rax
    jae .seal_descriptor_context_disjoint
    cmp rbx, rcx
    jb .seal_root_registry_error
.seal_descriptor_context_disjoint:
    mov rax, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.paging_space_context]
    test rax, rax
    jz .seal_root_registry_error
    test rax, 7
    jnz .seal_root_registry_error
    mov rdx, rax
    add rdx, PAGING_SPACE_CONTEXT_size
    jc .seal_root_registry_error
    cmp r11, rdx
    jae .seal_descriptor_space_disjoint
    cmp rax, rcx
    jb .seal_root_registry_error
.seal_descriptor_space_disjoint:
    mov rdx, [rax + PAGING_SPACE_CONTEXT.target_paging_info]
    test rdx, rdx
    jz .seal_root_registry_error
    mov [r11 + PAGING_ROOT_DESCRIPTOR.paging_info], rdx
    mov rdx, [rax + PAGING_SPACE_CONTEXT.table_resolver]
    mov [r11 + PAGING_ROOT_DESCRIPTOR.table_resolver], rdx
    mov rdx, [rax + PAGING_SPACE_CONTEXT.resolver_cookie]
    mov [r11 + PAGING_ROOT_DESCRIPTOR.resolver_cookie], rdx
    mov rdx, [rax + PAGING_SPACE_CONTEXT.table_owner_validator]
    mov [r11 + PAGING_ROOT_DESCRIPTOR.table_owner_validator], rdx
    mov rdx, [rax + PAGING_SPACE_CONTEXT.table_owner_cookie]
    mov [r11 + PAGING_ROOT_DESCRIPTOR.owner_cookie], rdx
    mov dword [r11 + PAGING_ROOT_DESCRIPTOR.flags], (PAGING_ROOT_FLAG_VALID | PAGING_ROOT_FLAG_INACTIVE)
    mov dword [r11 + PAGING_ROOT_DESCRIPTOR.reserved], 0
    mov rdi, r10
    mov rsi, r11
    call paging_root_set_register_inactive
    test eax, eax
    jnz .seal_root_registry_error

    mov r10, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.build_info]
    mov [r10 + ADDRESS_SPACE_BUILD_INFO.sealed_generation], r14
    or dword [r10 + ADDRESS_SPACE_BUILD_INFO.flags], ADDRESS_SPACE_BUILD_FLAG_SEALED
    xor eax, eax
    jmp .seal_return
.seal_verify_error:
    mov r10, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.build_info]
    mov [r10 + ADDRESS_SPACE_BUILD_INFO.last_error], eax
    jmp .seal_return
.seal_root_registry_error:
    mov eax, ADDRESS_SPACE_BUILD_ERROR_ROOT_REGISTRY
    jmp .seal_record_error
.seal_generation:
    mov eax, ADDRESS_SPACE_BUILD_ERROR_GENERATION
    jmp .seal_record_error
.seal_incomplete:
    mov eax, ADDRESS_SPACE_BUILD_ERROR_INCOMPLETE
.seal_record_error:
    mov r10, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.build_info]
    mov [r10 + ADDRESS_SPACE_BUILD_INFO.last_error], eax
    jmp .seal_return
.seal_context:
    mov eax, ADDRESS_SPACE_BUILD_ERROR_INPUT
    jmp .seal_return
.seal_input:
    mov eax, ADDRESS_SPACE_BUILD_ERROR_INPUT
    ret
.seal_return:
    add rsp, 8
    pop r14
    pop r13
    pop r12
    pop rbx
    ret


; Final activation-readiness gate. This seals paging-space metadata only; it
; does not load CR3, change control registers, or invalidate TLB entries.
; RDI=ADDRESS_SPACE_BUILD_CONTEXT * -> EAX=ADDRESS_SPACE_BUILD_ERROR_*.
; The caller must have IF=0, as required by the allocator and paging-space APIs.
GLOBAL address_space_build_prepare_activation
address_space_build_prepare_activation:
    test rdi, rdi
    jz .activation_input
    test rdi, 7
    jnz .activation_input
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 8
    mov rbx, rdi
    cmp dword [rbx + ADDRESS_SPACE_BUILD_CONTEXT.flags], ADDRESS_SPACE_BUILD_CONTEXT_VALID
    jne .activation_no_record
    cmp dword [rbx + ADDRESS_SPACE_BUILD_CONTEXT.reserved], 0
    jne .activation_no_record

    mov rbp, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.build_info]
    test rbp, rbp
    jz .activation_no_record
    test rbp, 7
    jnz .activation_no_record
    mov rax, rbp
    add rax, ADDRESS_SPACE_BUILD_INFO_size
    jc .activation_no_record
    mov r12, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.activation_report]
    test r12, r12
    jz .activation_no_record
    test r12, 7
    jnz .activation_no_record
    mov rax, r12
    add rax, ADDRESS_SPACE_ACTIVATION_REPORT_size
    jc .activation_no_record

    ; A previous successful call is idempotent only while all snapshots remain
    ; unchanged and the paging-space seal is still present.
    mov eax, [r12 + ADDRESS_SPACE_ACTIVATION_REPORT.flags]
    cmp eax, (ADDRESS_SPACE_ACTIVATION_REPORT_VALID | ADDRESS_SPACE_ACTIVATION_REPORT_READY | ADDRESS_SPACE_ACTIVATION_REPORT_LEDGER_SEALED | ADDRESS_SPACE_ACTIVATION_REPORT_ALLOCATOR_STABLE | ADDRESS_SPACE_ACTIVATION_REPORT_ROOT_INACTIVE | ADDRESS_SPACE_ACTIVATION_REPORT_TLB_FLUSH_REQUIRED | ADDRESS_SPACE_ACTIVATION_REPORT_BOOT_VERIFIED)
    je .activation_idempotent

    ; Reset report before evaluating this attempt.
    mov dword [r12 + ADDRESS_SPACE_ACTIVATION_REPORT.flags], ADDRESS_SPACE_ACTIVATION_REPORT_VALID
    mov dword [r12 + ADDRESS_SPACE_ACTIVATION_REPORT.last_error], ADDRESS_SPACE_BUILD_ERROR_NONE
    mov qword [r12 + ADDRESS_SPACE_ACTIVATION_REPORT.root_physical], 0
    mov qword [r12 + ADDRESS_SPACE_ACTIVATION_REPORT.space_generation], 0
    mov qword [r12 + ADDRESS_SPACE_ACTIVATION_REPORT.allocator_generation], 0
    mov qword [r12 + ADDRESS_SPACE_ACTIVATION_REPORT.activation_generation], 0
    mov dword [r12 + ADDRESS_SPACE_ACTIVATION_REPORT.required_cr3_flush], 0
    mov dword [r12 + ADDRESS_SPACE_ACTIVATION_REPORT.pcid], 0

    ; The build seal, not a mere successful installer return, is required.
    mov eax, [rbp + ADDRESS_SPACE_BUILD_INFO.flags]
    cmp eax, (ADDRESS_SPACE_BUILD_FLAG_VALID | ADDRESS_SPACE_BUILD_FLAG_STARTED | ADDRESS_SPACE_BUILD_FLAG_DIRECT_OK | ADDRESS_SPACE_BUILD_FLAG_BOOT_OK | ADDRESS_SPACE_BUILD_FLAG_SEALED | ADDRESS_SPACE_BUILD_FLAG_LEDGER_OK)
    jne .activation_incomplete

    mov r14, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.paging_space_info]
    mov r13, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.paging_space_context]
    test r14, r14
    jz .activation_bad_context
    test r13, r13
    jz .activation_bad_context
    test r14, 7
    jnz .activation_bad_context
    test r13, 7
    jnz .activation_bad_context

    ; Verify this is a fresh PCID-0 candidate root with an explicit flush
    ; requirement. The actual active-root comparison is repeated by the seal.
    mov eax, [r14 + PAGING_SPACE_INFO.flags]
    test eax, PAGING_SPACE_FLAG_VALID
    jz .activation_incomplete
    test eax, (PAGING_SPACE_FLAG_SEALED | PAGING_SPACE_FLAG_EVER_ACTIVATED | PAGING_SPACE_FLAG_RETIRING)
    jnz .activation_active_root
    test eax, PAGING_SPACE_FLAG_TLB_FLUSH_REQUIRED
    jz .activation_tlb_policy
    cmp dword [r14 + PAGING_SPACE_INFO.pcid], 0
    jne .activation_tlb_policy
    mov rax, [r13 + PAGING_SPACE_CONTEXT.target_paging_info]
    test rax, rax
    jz .activation_bad_context
    test rax, 7
    jnz .activation_bad_context
    cmp rax, [r13 + PAGING_SPACE_CONTEXT.active_paging_info]
    je .activation_active_root
    mov rdx, [rax + PAGING_INFO.root_physical]
    cmp rdx, [r14 + PAGING_SPACE_INFO.root_physical]
    jne .activation_incomplete
    cmp rdx, [rbp + ADDRESS_SPACE_BUILD_INFO.root_physical]
    jne .activation_incomplete
    mov [r12 + ADDRESS_SPACE_ACTIVATION_REPORT.root_physical], rdx
    or dword [r12 + ADDRESS_SPACE_ACTIVATION_REPORT.flags], ADDRESS_SPACE_ACTIVATION_REPORT_ROOT_INACTIVE | ADDRESS_SPACE_ACTIVATION_REPORT_TLB_FLUSH_REQUIRED

    ; Both installers must reference exactly the same allocator. Its current
    ; generation must equal the last boot-map commit generation; otherwise an
    ; owner/free-list mutation happened after the candidate mappings were built.
    mov rax, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.direct_map_context]
    test rax, rax
    jz .activation_bad_context
    test rax, 7
    jnz .activation_bad_context
    mov rdx, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.boot_map_context]
    test rdx, rdx
    jz .activation_bad_context
    test rdx, 7
    jnz .activation_bad_context
    mov rcx, [rax + DIRECT_MAP_INSTALL_CONTEXT.page_allocator_info]
    test rcx, rcx
    jz .activation_allocator
    cmp rcx, [rdx + BOOT_MAP_CONTEXT.page_allocator_info]
    jne .activation_allocator
    test rcx, 7
    jnz .activation_allocator
    mov r15, rcx
    cmp dword [r15 + PAGE_ALLOCATOR_INFO.flags], PAGE_ALLOCATOR_FLAG_VALID
    jne .activation_allocator
    mov eax, [r15 + PAGE_ALLOCATOR_INFO.free_range_count]
    cmp eax, [r15 + PAGE_ALLOCATOR_INFO.free_range_capacity]
    ja .activation_allocator
    mov eax, [r15 + PAGE_ALLOCATOR_INFO.owner_count]
    cmp eax, [r15 + PAGE_ALLOCATOR_INFO.owner_capacity]
    ja .activation_allocator
    cmp dword [r15 + PAGE_ALLOCATOR_INFO.free_range_capacity], 0
    je .activation_allocator
    cmp dword [r15 + PAGE_ALLOCATOR_INFO.owner_capacity], 0
    je .activation_allocator
    mov rax, [r15 + PAGE_ALLOCATOR_INFO.free_ranges_pointer]
    test rax, rax
    jz .activation_allocator
    test rax, 7
    jnz .activation_allocator
    mov rax, [r15 + PAGE_ALLOCATOR_INFO.owners_pointer]
    test rax, rax
    jz .activation_allocator
    test rax, 7
    jnz .activation_allocator
    mov rax, [r15 + PAGE_ALLOCATOR_INFO.free_pages]
    add rax, [r15 + PAGE_ALLOCATOR_INFO.owned_pages]
    jc .activation_allocator
    cmp rax, [r15 + PAGE_ALLOCATOR_INFO.total_pages]
    jne .activation_allocator
    mov rax, [r15 + PAGE_ALLOCATOR_INFO.generation]
    test rax, rax
    jz .activation_allocator
    mov [rsp], rax

    mov rax, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.direct_map_context]
    mov rax, [rax + DIRECT_MAP_INSTALL_CONTEXT.install_info]
    test rax, rax
    jz .activation_allocator
    test rax, 7
    jnz .activation_allocator
    cmp dword [rax + DIRECT_MAP_INSTALL_INFO.flags], (DIRECT_MAP_INSTALL_FLAG_VALID | DIRECT_MAP_INSTALL_FLAG_BUILT_INACTIVE)
    jne .activation_allocator
    cmp dword [rax + DIRECT_MAP_INSTALL_INFO.last_error], DIRECT_MAP_INSTALL_ERROR_NONE
    jne .activation_allocator
    cmp dword [rax + DIRECT_MAP_INSTALL_INFO.reserved], 0
    jne .activation_allocator
    mov rdx, [rax + DIRECT_MAP_INSTALL_INFO.root_physical]
    cmp rdx, [r12 + ADDRESS_SPACE_ACTIVATION_REPORT.root_physical]
    jne .activation_incomplete
    mov rdx, [rax + DIRECT_MAP_INSTALL_INFO.expected_4k_leaves]
    cmp rdx, [rax + DIRECT_MAP_INSTALL_INFO.committed_4k_leaves]
    jne .activation_incomplete
    mov rdx, [rax + DIRECT_MAP_INSTALL_INFO.expected_2m_leaves]
    cmp rdx, [rax + DIRECT_MAP_INSTALL_INFO.committed_2m_leaves]
    jne .activation_incomplete
    cmp qword [rax + DIRECT_MAP_INSTALL_INFO.committed_bytes], 0
    je .activation_incomplete
    mov rdx, [rax + DIRECT_MAP_INSTALL_INFO.allocator_generation]
    test rdx, rdx
    jz .activation_allocator
    cmp rdx, [rsp]
    ja .activation_allocator

    mov rax, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.boot_map_context]
    mov rax, [rax + BOOT_MAP_CONTEXT.install_info]
    test rax, rax
    jz .activation_allocator
    test rax, 7
    jnz .activation_allocator
    cmp dword [rax + BOOT_MAP_INSTALL_INFO.flags], (BOOT_MAP_INSTALL_FLAG_VALID | BOOT_MAP_INSTALL_FLAG_BUILT_INACTIVE)
    jne .activation_allocator
    cmp dword [rax + BOOT_MAP_INSTALL_INFO.last_error], BOOT_MAP_ERROR_NONE
    jne .activation_allocator
    cmp dword [rax + BOOT_MAP_INSTALL_INFO.reserved], 0
    jne .activation_incomplete
    mov rdx, [rax + BOOT_MAP_INSTALL_INFO.root_physical]
    cmp rdx, [r12 + ADDRESS_SPACE_ACTIVATION_REPORT.root_physical]
    jne .activation_incomplete
    mov rdx, [rax + BOOT_MAP_INSTALL_INFO.expected_pages]
    cmp rdx, [rax + BOOT_MAP_INSTALL_INFO.committed_pages]
    jne .activation_incomplete
    cmp qword [rax + BOOT_MAP_INSTALL_INFO.committed_bytes], 0
    je .activation_incomplete
    mov rdx, [rax + BOOT_MAP_INSTALL_INFO.allocator_generation]
    cmp rdx, [rsp]
    jne .activation_allocator
    cmp rdx, [rbp + ADDRESS_SPACE_BUILD_INFO.sealed_generation]
    jne .activation_allocator
    mov [r12 + ADDRESS_SPACE_ACTIVATION_REPORT.allocator_generation], rdx
    or dword [r12 + ADDRESS_SPACE_ACTIVATION_REPORT.flags], ADDRESS_SPACE_ACTIVATION_REPORT_ALLOCATOR_STABLE

    ; Independent mapping rewalk is repeated at this final boundary.
    mov rdi, rbx
    call address_space_build_verify_boot_mappings
    test eax, eax
    jnz .activation_verify
    or dword [r12 + ADDRESS_SPACE_ACTIVATION_REPORT.flags], ADDRESS_SPACE_ACTIVATION_REPORT_BOOT_VERIFIED

    ; The paging-space API acquires the shared lock, rechecks the active-root
    ; snapshot and page-table ownership, validates every ledger record, and
    ; atomically seals the metadata with PCID 0's flush-required policy.
    mov rdx, [r14 + PAGING_SPACE_INFO.generation]
    mov rdi, r14
    mov rsi, r13
    call paging_space_seal_for_activation
    test eax, eax
    jnz .activation_seal_error
    mov eax, [r14 + PAGING_SPACE_INFO.flags]
    cmp eax, (PAGING_SPACE_FLAG_VALID | PAGING_SPACE_FLAG_SEALED | PAGING_SPACE_FLAG_TLB_FLUSH_REQUIRED)
    jne .activation_stale
    cmp dword [r14 + PAGING_SPACE_INFO.pcid], 0
    jne .activation_tlb_policy
    mov rax, [r15 + PAGE_ALLOCATOR_INFO.generation]
    cmp rax, [rsp]
    jne .activation_stale
    mov rax, [r14 + PAGING_SPACE_INFO.generation]
    mov [r12 + ADDRESS_SPACE_ACTIVATION_REPORT.space_generation], rax
    mov rax, [r14 + PAGING_SPACE_INFO.activation_generation]
    mov [r12 + ADDRESS_SPACE_ACTIVATION_REPORT.activation_generation], rax
    mov dword [r12 + ADDRESS_SPACE_ACTIVATION_REPORT.required_cr3_flush], ADDRESS_SPACE_ACTIVATION_CR3_FLUSH_PCID0
    mov dword [r12 + ADDRESS_SPACE_ACTIVATION_REPORT.pcid], 0
    or dword [r12 + ADDRESS_SPACE_ACTIVATION_REPORT.flags], ADDRESS_SPACE_ACTIVATION_REPORT_LEDGER_SEALED | ADDRESS_SPACE_ACTIVATION_REPORT_READY
    mov dword [r12 + ADDRESS_SPACE_ACTIVATION_REPORT.last_error], ADDRESS_SPACE_BUILD_ERROR_NONE
    mov dword [rbp + ADDRESS_SPACE_BUILD_INFO.last_error], ADDRESS_SPACE_BUILD_ERROR_NONE
    xor eax, eax
    jmp .activation_return

.activation_idempotent:
    mov r14, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.paging_space_info]
    mov r13, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.paging_space_context]
    test r14, r14
    jz .activation_stale
    test r13, r13
    jz .activation_stale
    test r14, 7
    jnz .activation_stale
    test r13, 7
    jnz .activation_stale
    mov rdi, r14
    mov rsi, r13
    call paging_space_validate_pair
    test eax, eax
    jnz .activation_stale
    mov rax, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.direct_map_context]
    test rax, rax
    jz .activation_stale
    test rax, 7
    jnz .activation_stale
    mov rdx, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.boot_map_context]
    test rdx, rdx
    jz .activation_stale
    test rdx, 7
    jnz .activation_stale
    mov rax, [rax + DIRECT_MAP_INSTALL_CONTEXT.page_allocator_info]
    test rax, rax
    jz .activation_stale
    cmp rax, [rdx + BOOT_MAP_CONTEXT.page_allocator_info]
    jne .activation_stale
    mov rdx, [rax + PAGE_ALLOCATOR_INFO.generation]
    cmp rdx, [r12 + ADDRESS_SPACE_ACTIVATION_REPORT.allocator_generation]
    jne .activation_stale
    mov rdx, [r14 + PAGING_SPACE_INFO.flags]
    cmp edx, (PAGING_SPACE_FLAG_VALID | PAGING_SPACE_FLAG_SEALED | PAGING_SPACE_FLAG_TLB_FLUSH_REQUIRED)
    jne .activation_stale
    cmp dword [r14 + PAGING_SPACE_INFO.pcid], 0
    jne .activation_stale
    mov rax, [r14 + PAGING_SPACE_INFO.generation]
    cmp rax, [r12 + ADDRESS_SPACE_ACTIVATION_REPORT.space_generation]
    jne .activation_stale
    mov rax, [r14 + PAGING_SPACE_INFO.activation_generation]
    cmp rax, [r12 + ADDRESS_SPACE_ACTIVATION_REPORT.activation_generation]
    jne .activation_stale
    mov rax, [r14 + PAGING_SPACE_INFO.root_physical]
    cmp rax, [r12 + ADDRESS_SPACE_ACTIVATION_REPORT.root_physical]
    jne .activation_stale
    mov rax, [r13 + PAGING_SPACE_CONTEXT.target_paging_info]
    test rax, rax
    jz .activation_stale
    mov rdx, [r13 + PAGING_SPACE_CONTEXT.active_paging_info]
    test rdx, rdx
    jz .activation_stale
    mov rcx, [rax + PAGING_INFO.root_physical]
    cmp rcx, [rdx + PAGING_INFO.root_physical]
    je .activation_stale
    cmp dword [r12 + ADDRESS_SPACE_ACTIVATION_REPORT.required_cr3_flush], ADDRESS_SPACE_ACTIVATION_CR3_FLUSH_PCID0
    jne .activation_stale
    cmp dword [r12 + ADDRESS_SPACE_ACTIVATION_REPORT.pcid], 0
    jne .activation_stale
    xor eax, eax
    jmp .activation_return
.activation_bad_context:
    mov eax, ADDRESS_SPACE_BUILD_ERROR_INPUT
    jmp .activation_record
.activation_incomplete:
    mov eax, ADDRESS_SPACE_BUILD_ERROR_INCOMPLETE
    jmp .activation_record
.activation_allocator:
    mov eax, ADDRESS_SPACE_BUILD_ERROR_ALLOCATOR
    jmp .activation_record
.activation_active_root:
    mov eax, ADDRESS_SPACE_BUILD_ERROR_ACTIVE_ROOT
    jmp .activation_record
.activation_tlb_policy:
    mov eax, ADDRESS_SPACE_BUILD_ERROR_TLB_POLICY
    jmp .activation_record
.activation_verify:
    mov eax, ADDRESS_SPACE_BUILD_ERROR_VERIFY
    jmp .activation_record
.activation_seal_error:
    mov eax, ADDRESS_SPACE_BUILD_ERROR_ACTIVATION
    jmp .activation_record
.activation_stale:
    mov eax, ADDRESS_SPACE_BUILD_ERROR_STALE
.activation_record:
    and dword [r12 + ADDRESS_SPACE_ACTIVATION_REPORT.flags], ~ADDRESS_SPACE_ACTIVATION_REPORT_READY
    mov [r12 + ADDRESS_SPACE_ACTIVATION_REPORT.last_error], eax
    mov [rbp + ADDRESS_SPACE_BUILD_INFO.last_error], eax
    jmp .activation_return
.activation_no_record:
    mov eax, ADDRESS_SPACE_BUILD_ERROR_INPUT
.activation_return:
    add rsp, 8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.activation_input:
    mov eax, ADDRESS_SPACE_BUILD_ERROR_INPUT
    ret
