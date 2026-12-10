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
    mov r13, [rbx + ADDRESS_SPACE_BUILD_CONTEXT.boot_map_context]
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
