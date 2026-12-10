; Ordered orchestration for a complete inactive kernel address space.
; This routine does not activate CR3. Any failure after direct-map construction
; leaves the target root inactive and unsuitable for activation; destroy it as
; a whole rather than attempting to resume a partially built transaction.
BITS 64
DEFAULT REL
%include "include/address_space_build.inc"
%include "include/direct_map_install.inc"
%include "include/boot_map.inc"
%include "include/paging.inc"
EXTERN direct_map_install
EXTERN boot_map_install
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
    mov rbx, rdi
    cmp dword [rbx + ADDRESS_SPACE_BUILD_CONTEXT.flags], ADDRESS_SPACE_BUILD_CONTEXT_VALID
    jne .bad_context
    cmp dword [rbx + ADDRESS_SPACE_BUILD_CONTEXT.reserved], 0
    jne .bad_context
    mov r12, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.direct_map_context]
    test r12, r12
    jz .seal_context
    test r12, 7
    jnz .seal_context
    mov r13, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.boot_map_context]
    test r13, r13
    jz .seal_context
    test r13, 7
    jnz .seal_context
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
    mov rdx, [rax + PAGING_INFO.root_physical]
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
    xor eax, eax
    jmp .return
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
    pop r13
    pop r12
    pop rbx
    ret
.input:
    mov eax, ADDRESS_SPACE_BUILD_ERROR_INPUT
    ret

; RDI=ADDRESS_SPACE_BUILD_CONTEXT * -> EAX=ADDRESS_SPACE_BUILD_ERROR_*.
; This is a metadata/accounting seal only. Both installers already perform
; leaf-by-leaf walks; this routine checks their final records agree and that
; allocator generation did not move backwards between the two stages.
GLOBAL address_space_build_seal
address_space_build_seal:
    test rdi, rdi
    jz .seal_input
    test rdi, 7
    jnz .seal_input
    push rbx
    push r12
    push r13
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
    mov rdx, ADDRESS_SPACE_BUILD_FLAG_VALID | ADDRESS_SPACE_BUILD_FLAG_STARTED | ADDRESS_SPACE_BUILD_FLAG_DIRECT_OK | ADDRESS_SPACE_BUILD_FLAG_BOOT_OK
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
    mov r10, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.build_info]
    cmp r9, [r10 + ADDRESS_SPACE_BUILD_INFO.root_physical]
    jne .seal_incomplete
    mov [r10 + ADDRESS_SPACE_BUILD_INFO.sealed_generation], rdx
    or dword [r10 + ADDRESS_SPACE_BUILD_INFO.flags], ADDRESS_SPACE_BUILD_FLAG_SEALED
    xor eax, eax
    jmp .seal_return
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
    pop r13
    pop r12
    pop rbx
    ret
