bits 64
default rel

%define SYS_EXIT_GROUP  231
%define SYS_GETPID       39
%define SYS_GETPPID      110
%define SYS_GETPGRP      111
%define SYS_GETPGID      121
%define SYS_GETSID       124
%define SYS_GETTID       186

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

    ; Each writable PT_LOAD starts at image offset 0x2000. Read the
    ; relocated words through the actual CPL3 mappings, not kernel aliases.
    mov rdx, [rsp + 184]           ; main entry = load bias + 0x200
    sub rdx, 0x200
    lea rcx, [rdx + 0x1234]
    cmp [rdx + 0x2040], rcx
    jne .bad_main_relocation
    mov rdx, [rsp + 152]           ; interpreter bias from AT_BASE
    lea rcx, [rdx + 0x234]
    cmp [rdx + 0x2040], rcx
    jne .bad_interpreter_relocation

    mov eax, SYS_GETPID
    syscall
    cmp rax, 1
    jne .fail
    mov eax, SYS_GETTID
    syscall
    cmp rax, 1
    jne .fail
    mov eax, SYS_GETPPID
    syscall
    test rax, rax
    jne .fail
    mov eax, SYS_GETPGRP
    syscall
    cmp rax, 1
    jne .fail
    xor edi, edi
    mov eax, SYS_GETPGID
    syscall
    cmp rax, 1
    jne .fail
    mov edi, 1
    mov eax, SYS_GETPGID
    syscall
    cmp rax, 1
    jne .fail
    mov edi, 2
    mov eax, SYS_GETPGID
    syscall
    cmp rax, -3
    jne .fail
    xor edi, edi
    mov eax, SYS_GETSID
    syscall
    cmp rax, 1
    jne .fail
    mov edi, 1
    mov eax, SYS_GETSID
    syscall
    cmp rax, 1
    jne .fail
    mov edi, 2
    mov eax, SYS_GETSID
    syscall
    cmp rax, -3
    jne .fail

    xor edi, edi
    mov eax, SYS_EXIT_GROUP
    syscall
    ud2

.bad_main_relocation:
    mov edi, 43
    jmp .exit_failure
.bad_interpreter_relocation:
    mov edi, 44
    jmp .exit_failure
.fail:
    mov edi, 42
.exit_failure:
    mov eax, SYS_EXIT_GROUP
    syscall
    ud2

