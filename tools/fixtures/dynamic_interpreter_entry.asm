bits 64
default rel

%define SYS_WRITE       1
%define SYS_EXIT_GROUP  231

; The kernel's Linux initial stack for this fixture has argc=1, two envp
; entries and the fixed 19-pair auxv. AT_BASE is auxv pair 6 and AT_ENTRY
; is pair 8, measured from the initial RSP.
_start:
    test rsp, 15
    jnz .fail
    cmp qword [rsp + 144], 7
    jne .fail
    mov rax, 0x0000001000000000
    cmp qword [rsp + 152], rax
    jne .fail
    cmp qword [rsp + 176], 9
    jne .fail
    mov rax, 0x0000000040000200
    cmp qword [rsp + 184], rax
    jne .fail

    mov eax, SYS_WRITE
    mov edi, 1
    lea rsi, [rel msg_ok]
    mov edx, msg_ok_len
    syscall
    xor edi, edi
    mov eax, SYS_EXIT_GROUP
    syscall
    ud2

.fail:
    mov eax, SYS_WRITE
    mov edi, 1
    lea rsi, [rel msg_fail]
    mov edx, msg_fail_len
    syscall
    mov edi, 42
    mov eax, SYS_EXIT_GROUP
    syscall
    ud2

msg_ok: db 'PA_INIT_PROBE_OK', 10
msg_ok_len equ $ - msg_ok
msg_fail: db 'PA_INIT_PROBE_FAIL', 10
msg_fail_len equ $ - msg_fail
