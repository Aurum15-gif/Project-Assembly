; /init probe: a static x86-64 ELF executable started from the ext4 snapshot.
; Assemble with `nasm -f bin`. It checks the Linux entry stack, process
; memory syscalls, child processes, descriptor behavior and pidfd self-process operations,
; starts itself again, prints PA_INIT_PROBE_OK and exits with status 6 + argc. As /init, argv is
; {"/init"} (status 7); as a script interpreter, argv is
; {"/init-link", "-x  y", "/init"} (status 9). A failed check prints
; PA_INIT_PROBE_FAIL and exits with its check number.
bits 64
default rel
org 0x400000

%define SYS_WRITE        1
%define SYS_FCNTL         72
%define SYS_PIDFD_SEND_SIGNAL 424
%define SYS_PIDFD_OPEN    434
%define SYS_PIDFD_GETFD   438
%define SYS_PROCESS_MRELEASE 448
%define F_GETFD           1
%define FD_CLOEXEC        1
%define PIDFD_NONBLOCK    0x800
%define PIDFD_THREAD      0x80
%define SYS_READ         0
%define SYS_OPEN         2
%define SYS_CLOSE        3
%define SYS_MMAP         9
%define SYS_MPROTECT     10
%define SYS_MUNMAP       11
%define SYS_BRK          12
%define SYS_PIPE         22
%define SYS_SCHED_YIELD  24
%define SYS_GETPID       39
%define SYS_FORK         57
%define SYS_VFORK        58
%define SYS_EXECVE       59
%define SYS_POLL         7
%define SYS_IOCTL        16
%define TIOCSCTTY        0x540E
%define TIOCGSID         0x5429
%define SYS_DUP3         292
%define O_CLOEXEC        0x80000
%define CLOEXEC_FD       100
%define SYS_WAIT4        61
%define SYS_GETPPID      110
%define SYS_GETPGRP      111
%define SYS_GETPGID      121
%define SYS_GETSID       124
%define SYS_GETTID       186
%define SYS_ARCH_PRCTL   158
%define SYS_EXIT_GROUP   231
%define SYS_MOVE_PAGES   279
%define SYS_PRLIMIT64    302
%define ARCH_SET_FS      0x1002
%define RLIMIT_STACK     3
%define PHNUM            4
%define DATA_MEMSZ       0x1800
%define STACK_BYTES      0x40000      ; ELF64_PROCESS_STACK_PAGE_COUNT pages
%define HEAP_BYTES       0x100000     ; ELF64_PROCESS_HEAP_PAGE_COUNT pages

ehdr:
    ; EI_OSABI 3 (GNU), accepted by Linux for static executables.
    db 0x7F, 'E', 'L', 'F', 2, 1, 1, 3
    dq 0
    dw 2, 62                          ; ET_EXEC, EM_X86_64
    dd 1
    dq _start
    dq phdrs - ehdr
    dq 0
    dd 0
    dw 64, 56, PHNUM, 0, 0, 0
phdrs:
    ; p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align
    dd 1, 5                           ; PT_LOAD R+X: headers and text
    dq 0, ehdr, ehdr, text_end - ehdr, text_end - ehdr, 0x1000
    dd 1, 6                           ; PT_LOAD R+W: data and bss
    dq data - ehdr, data, data, data_end - data, DATA_MEMSZ, 0x1000
    dd 7, 4                           ; PT_TLS template inside the data
    dq tls - ehdr, tls, tls, 8, 16, 8
    dd 0x6474E551, 6                  ; PT_GNU_STACK
    dq 0, 0, 0, 0, 0, 16

_start:
    mov r15, rsp
    mov edi, 1
    test rsp, 15
    jnz fail
    ; Checks near the end start this program again under these names.
    mov rsi, [r15 + 8]
    lea rdx, [str_child]
    call streq
    je exec_child
    mov rsi, [r15 + 8]
    lea rdx, [str_last]
    call streq
    je exec_last
    mov edi, 2
    mov rax, [r15]                    ; argc
    cmp rax, 1
    je .argv_direct
    cmp rax, 3
    jne fail
    mov edi, 3
    mov rsi, [r15 + 8]
    lea rdx, [str_interpreter]
    call streq
    jne fail
    mov rsi, [r15 + 16]
    lea rdx, [str_argument]
    call streq
    jne fail
    mov rsi, [r15 + 24]
    lea rdx, [str_init]
    call streq
    jne fail
    jmp .argv_done
.argv_direct:
    mov edi, 3
    mov rsi, [r15 + 8]
    lea rdx, [str_init]
    call streq
    jne fail
.argv_done:
    mov rax, [r15]
    lea r14, [r15 + 8 + rax * 8]      ; argv[argc]
    mov edi, 4
    cmp qword [r14], 0
    jne fail
    mov edi, 5
    mov rsi, [r14 + 8]
    lea rdx, [str_home]
    call streq
    jne fail
    mov edi, 6
    mov rsi, [r14 + 16]
    lea rdx, [str_term]
    call streq
    jne fail
    mov edi, 7
    cmp qword [r14 + 24], 0
    jne fail

    ; Record every auxv entry; types must be small Linux AT_* values.
    lea rbx, [r14 + 32]
.aux:
    mov rax, [rbx]
    test rax, rax
    jz .aux_done
    mov edi, 8
    cmp rax, 64
    jae fail
    mov rcx, [rbx + 8]
    lea rdx, [auxv_table]
    mov [rdx + rax * 8], rcx
    bts qword [aux_seen], rax
    add rbx, 16
    jmp .aux
.aux_done:
    mov edi, 33
    cmp qword [auxv_table + 7 * 8], 0    ; static ET_EXEC: AT_BASE stays zero
    jne fail
    mov edi, 9
    cmp qword [auxv_table + 6 * 8], 4096          ; AT_PAGESZ
    jne fail
    mov edi, 10
    lea rax, [_start]
    cmp [auxv_table + 9 * 8], rax                 ; AT_ENTRY
    jne fail
    mov edi, 11
    lea rax, [phdrs]
    cmp [auxv_table + 3 * 8], rax                 ; AT_PHDR
    jne fail
    mov edi, 12
    cmp qword [auxv_table + 4 * 8], 56            ; AT_PHENT
    jne fail
    cmp qword [auxv_table + 5 * 8], PHNUM         ; AT_PHNUM
    jne fail
    mov edi, 13
    mov rax, (1 << 3) | (1 << 4) | (1 << 5) | (1 << 6) | (1 << 9) | (1 << 11) | (1 << 12) | (1 << 13) | (1 << 14) | (1 << 15) | (1 << 17) | (1 << 23) | (1 << 25) | (1 << 31)
    mov rcx, [aux_seen]
    and rcx, rax
    cmp rcx, rax
    jne fail
    mov edi, 14
    mov rax, [auxv_table + 11 * 8]                ; AT_UID
    or rax, [auxv_table + 12 * 8]                 ; AT_EUID
    or rax, [auxv_table + 13 * 8]                 ; AT_GID
    or rax, [auxv_table + 14 * 8]                 ; AT_EGID
    or rax, [auxv_table + 23 * 8]                 ; AT_SECURE
    jnz fail
    mov edi, 15
    cmp qword [auxv_table + 17 * 8], 100          ; AT_CLKTCK
    jne fail
    mov edi, 16
    mov rsi, [auxv_table + 31 * 8]                ; AT_EXECFN
    lea rdx, [str_init]
    call streq
    jne fail
    mov edi, 17
    mov rsi, [auxv_table + 15 * 8]                ; AT_PLATFORM
    lea rdx, [str_platform]
    call streq
    jne fail
    mov edi, 18
    mov rsi, [auxv_table + 25 * 8]                ; AT_RANDOM
    cmp rsi, rbx
    jbe fail
    mov rax, [rsi]
    or rax, [rsi + 8]
    jz fail

    ; The break starts on the first page after the image and moves within
    ; the 1 MiB heap reserve. Beyond it, pages come and go with the break.
    xor edi, edi
    mov eax, SYS_BRK
    syscall
    mov r12, rax
    mov edi, 19
    lea rcx, [data + DATA_MEMSZ + 0xFFF]
    and rcx, -4096
    cmp r12, rcx
    jne fail
    lea rdi, [r12 + 0x21000]
    mov eax, SYS_BRK
    syscall
    mov edi, 20
    lea rcx, [r12 + 0x21000]
    cmp rax, rcx
    jne fail
    cmp qword [r12 + 0x20FF8], 0
    jne fail
    mov qword [r12 + 0x20FF8], -1
    lea rdi, [r12 + HEAP_BYTES + 0x1000]
    mov eax, SYS_BRK
    syscall
    mov edi, 21
    lea rcx, [r12 + HEAP_BYTES + 0x1000]
    cmp rax, rcx
    jne fail
    cmp qword [r12 + HEAP_BYTES + 0xFF8], 0
    jne fail
    mov qword [r12 + HEAP_BYTES + 0xFF8], -1
    ; The stack is in the way of this one, so the break stays.
    mov rdi, 0x7FFFFFFFF000
    mov eax, SYS_BRK
    syscall
    mov edi, 21
    lea rcx, [r12 + HEAP_BYTES + 0x1000]
    cmp rax, rcx
    jne fail
    lea rdi, [r12 + 0x21000]
    mov eax, SYS_BRK
    syscall
    mov edi, 21
    lea rcx, [r12 + 0x21000]
    cmp rax, rcx
    jne fail

    ; Anonymous private memory comes zeroed, below the stack.
    xor edi, edi
    mov esi, 0x2000
    mov edx, 3
    mov r10d, 0x22
    mov r8, -1
    xor r9d, r9d
    mov eax, SYS_MMAP
    syscall
    mov edi, 22
    cmp rax, -4096
    ja fail
    test rax, 0xFFF
    jnz fail
    mov r13, rax
    mov edi, 23
    lea rcx, [r12 + HEAP_BYTES]
    cmp r13, rcx
    jb fail
    cmp r13, r15
    jae fail
    cmp qword [r13 + 0x1FF8], 0
    jne fail
    mov qword [r13 + 0x1FF8], -1
    mov rdi, r13
    mov esi, 0x2000
    mov eax, SYS_MUNMAP
    syscall
    mov edi, 24
    test rax, rax
    jnz fail

    ; A file mapping holds the file. r13 = mapping, rbp = descriptor.
    lea rdi, [str_init]
    xor esi, esi
    mov eax, SYS_OPEN
    syscall
    mov edi, 53
    test rax, rax
    js fail
    mov rbp, rax
    xor edi, edi
    mov esi, 0x2000
    mov edx, 1                        ; PROT_READ
    mov r10d, 2                       ; MAP_PRIVATE
    mov r8, rbp
    xor r9d, r9d
    mov eax, SYS_MMAP
    syscall
    mov edi, 54
    cmp rax, -4096
    ja fail
    mov r13, rax
    ; Its pages are read-only: read(2) into them fails with EFAULT.
    mov rdi, rbp
    mov rsi, r13
    mov edx, 8
    mov eax, SYS_READ
    syscall
    mov edi, 55
    cmp rax, -14
    jne fail
    mov rdi, rbp
    lea rsi, [rlimit]
    mov edx, 8
    mov eax, SYS_READ
    syscall
    mov edi, 56
    cmp rax, 8
    jne fail
    mov rax, [rlimit]
    cmp rax, [r13]
    jne fail
    mov rdi, rbp
    mov eax, SYS_CLOSE
    syscall
    ; /init is this program unless a script started it. Compare page two.
    mov edi, 57
    cmp qword [r15], 1
    jne .second_page_done
    mov rax, [tls]
    cmp rax, [r13 + 0x1000 + tls - data]
    jne fail
.second_page_done:
    ; mprotect makes the private copy writable without touching the rest.
    lea rdi, [r13 + 0x1000]
    mov esi, 0x1000
    mov edx, 3
    mov eax, SYS_MPROTECT
    syscall
    mov edi, 58
    test rax, rax
    jnz fail
    mov qword [r13 + 0x1000], -1
    mov rax, [rlimit]
    cmp rax, [r13]
    jne fail
    ; MAP_FIXED puts zero pages over the second one.
    lea rdi, [r13 + 0x1000]
    mov esi, 0x1000
    mov edx, 3
    mov r10d, 0x32
    mov r8, -1
    xor r9d, r9d
    mov eax, SYS_MMAP
    syscall
    mov edi, 59
    lea rcx, [r13 + 0x1000]
    cmp rax, rcx
    jne fail
    cmp qword [rcx], 0
    jne fail
    ; Unmapped memory is gone, so mprotect fails with ENOMEM.
    mov rdi, r13
    mov esi, 0x2000
    mov eax, SYS_MUNMAP
    syscall
    mov edi, 60
    test rax, rax
    jnz fail
    mov rdi, r13
    mov esi, 0x1000
    mov edx, 1
    mov eax, SYS_MPROTECT
    syscall
    mov edi, 61
    cmp rax, -12
    jne fail

    ; /dev/zero reads as zeros and /dev/null accepts any write.
    lea rdi, [str_zero]
    xor esi, esi
    mov eax, SYS_OPEN
    syscall
    mov edi, 62
    test rax, rax
    js fail
    mov rbp, rax
    mov rdi, rbp
    lea rsi, [rlimit]
    mov edx, 8
    xor eax, eax                      ; SYS_READ
    syscall
    mov edi, 63
    cmp rax, 8
    jne fail
    cmp qword [rlimit], 0
    jne fail
    mov rdi, rbp
    mov eax, SYS_CLOSE
    syscall
    lea rdi, [str_null]
    mov esi, 1                        ; O_WRONLY
    mov eax, SYS_OPEN
    syscall
    mov rdi, rax
    mov rbp, rax
    lea rsi, [msg_fail]
    mov edx, msg_fail_len
    mov eax, SYS_WRITE
    syscall
    mov edi, 64
    cmp rax, msg_fail_len
    jne fail
    mov rdi, rbp
    mov eax, SYS_CLOSE
    syscall

    ; The thread pointer is the process's own: %fs:0 reads the TCB.
    lea rax, [tcb]
    mov [tcb], rax
    mov edi, ARCH_SET_FS
    lea rsi, [tcb]
    mov eax, SYS_ARCH_PRCTL
    syscall
    mov edi, 25
    test rax, rax
    jnz fail
    mov edi, 26
    mov rax, [fs:0]
    lea rcx, [tcb]
    cmp rax, rcx
    jne fail

    ; RLIMIT_STACK reports the stack reserve; the process is PID 1.
    xor edi, edi
    mov esi, RLIMIT_STACK
    xor edx, edx
    lea r10, [rlimit]
    mov eax, SYS_PRLIMIT64
    syscall
    mov edi, 27
    test rax, rax
    jnz fail
    cmp qword [rlimit], STACK_BYTES
    jne fail
    mov eax, SYS_GETPID
    syscall
    mov edi, 28
    cmp rax, 1
    jne fail

    mov eax, SYS_GETTID
    syscall
    mov edi, 29
    cmp rax, 1
    jne fail
    mov eax, SYS_GETPPID
    syscall
    mov edi, 30
    test rax, rax
    jne fail
    mov eax, SYS_GETPGRP
    syscall
    mov edi, 31
    cmp rax, 1
    jne fail
    xor edi, edi
    mov eax, SYS_GETPGID
    syscall
    mov edi, 32
    cmp rax, 1
    jne fail
    mov edi, 1
    mov eax, SYS_GETPGID
    syscall
    mov edi, 33
    cmp rax, 1
    jne fail
    mov edi, 2
    mov eax, SYS_GETPGID
    syscall
    mov edi, 34
    cmp rax, -3
    jne fail
    xor edi, edi
    mov eax, SYS_GETSID
    syscall
    mov edi, 35
    cmp rax, 1
    jne fail
    mov edi, 1
    mov eax, SYS_GETSID
    syscall
    mov edi, 36
    cmp rax, 1
    jne fail
    mov edi, 2
    mov eax, SYS_GETSID
    syscall
    mov edi, 37
    cmp rax, -3
    jne fail

    ; Query one readable page and the unmapped null page. Start both
    ; output slots with sentinels so a skipped store cannot pass.
    sub rsp, 32
    lea rax, [data]
    mov [rsp], rax
    mov qword [rsp + 8], 0
    mov qword [rsp + 16], -1
    xor edi, edi
    mov esi, 2
    mov rdx, rsp
    xor r10d, r10d
    lea r8, [rsp + 16]
    xor r9d, r9d
    mov eax, SYS_MOVE_PAGES
    syscall
    mov edi, 38
    test rax, rax
    jnz fail
    cmp dword [rsp + 16], 0
    jne fail
    cmp dword [rsp + 20], -14         ; -EFAULT
    jne fail
    add rsp, 32

    ; Open a pidfd for the current task. Linux sets FD_CLOEXEC by default.
    ; This model has one process and one thread, so both accepted open flags
    ; refer to the same initial task.
    mov rdi, 1
    mov esi, PIDFD_NONBLOCK | PIDFD_THREAD
    mov eax, SYS_PIDFD_OPEN
    syscall
    mov edi, 39
    cmp rax, 3
    jb fail
    cmp rax, -4096
    jae fail
    mov r14, rax
    mov rdi, r14
    mov esi, F_GETFD
    mov eax, SYS_FCNTL
    syscall
    mov edi, 40
    cmp rax, FD_CLOEXEC
    jne fail

    ; pidfd points to this live process: mrelease must return EINVAL.
    mov rdi, r14
    xor esi, esi
    mov eax, SYS_PROCESS_MRELEASE
    syscall
    mov edi, 50
    cmp rax, -22                    ; -EINVAL: target is not dying
    jne fail

    ; Flags are checked before pidfd validity.
    mov rdi, -1
    mov esi, 1
    mov eax, SYS_PROCESS_MRELEASE
    syscall
    mov edi, 51
    cmp rax, -22                    ; -EINVAL
    jne fail

    mov rdi, -1
    xor esi, esi
    mov eax, SYS_PROCESS_MRELEASE
    syscall
    mov edi, 52
    cmp rax, -9                     ; -EBADF
    jne fail

    ; pidfd_getfd duplicates this task's stdout as a close-on-exec fd.
    mov rdi, r14
    xor esi, esi
    xor edx, edx
    mov eax, SYS_PIDFD_GETFD
    syscall
    mov edi, 41
    cmp rax, 4
    jne fail
    mov r9, rax
    mov rdi, r9
    mov esi, F_GETFD
    mov eax, SYS_FCNTL
    syscall
    mov edi, 42
    cmp rax, FD_CLOEXEC
    jne fail

    ; Signal zero checks that the pidfd target still exists. Invalid flags,
    ; invalid descriptors and absent PIDs retain the Linux errno results.
    mov rdi, r14
    xor esi, esi
    xor edx, edx
    xor r10d, r10d
    mov eax, SYS_PIDFD_SEND_SIGNAL
    syscall
    mov edi, 43
    test rax, rax
    jnz fail

    mov rdi, r14
    xor esi, esi
    xor edx, edx
    mov r10d, 1
    mov eax, SYS_PIDFD_SEND_SIGNAL
    syscall
    mov edi, 44
    cmp rax, -22                    ; -EINVAL
    jne fail

    mov rdi, -1
    xor esi, esi
    xor edx, edx
    xor r10d, r10d
    mov eax, SYS_PIDFD_SEND_SIGNAL
    syscall
    mov edi, 45
    cmp rax, -9                     ; -EBADF
    jne fail

    mov rdi, r14
    mov esi, 1024
    xor edx, edx
    mov eax, SYS_PIDFD_GETFD
    syscall
    mov edi, 46
    cmp rax, -9                     ; -EBADF
    jne fail

    mov rdi, 2
    xor esi, esi
    mov eax, SYS_PIDFD_OPEN
    syscall
    mov edi, 47
    cmp rax, -3                     ; -ESRCH
    jne fail

    mov rdi, 1
    mov esi, 1
    mov eax, SYS_PIDFD_OPEN
    syscall
    mov edi, 48
    cmp rax, -22                    ; -EINVAL
    jne fail

    ; Invalid syscall flags are rejected before target-fd lookup.
    mov rdi, r14
    xor esi, esi
    mov edx, 1
    mov eax, SYS_PIDFD_GETFD
    syscall
    mov edi, 49
    cmp rax, -22                    ; -EINVAL
    jne fail

    ; A child has its own memory, waits for the pipe and reports its status.
    lea rdi, [pipe_ends]
    mov eax, SYS_PIPE
    syscall
    mov edi, 65
    test rax, rax
    jnz fail
    mov eax, SYS_FORK
    syscall
    test rax, rax
    jz .child
    mov rbp, rax
    mov edi, 66
    cmp rax, 1
    jle fail
    mov eax, SYS_SCHED_YIELD          ; The child now waits for the pipe.
    syscall
    mov edi, [pipe_ends + 4]
    lea rsi, [str_home]
    mov edx, 1
    mov eax, SYS_WRITE
    syscall
    mov edi, 67
    cmp rax, 1
    jne fail
    call wait_child
    mov edi, 68
    cmp rax, rbp
    jne fail
    mov edi, 69
    cmp dword [child_status], 42 << 8
    jne fail
    mov edi, 70
    cmp dword [shared_word], 0
    jne fail

    ; A vfork child borrows the memory until it starts a program. Only that
    ; program ends with status 3, and it cannot change the word seen here.
    mov eax, SYS_VFORK
    syscall
    test rax, rax
    jnz .vfork_parent
    inc dword [shared_word]
    mov edi, 1
    mov esi, CLOEXEC_FD
    mov edx, O_CLOEXEC
    mov eax, SYS_DUP3
    syscall
    lea rdi, [str_term]               ; No such file: the child goes on.
    mov rsi, r15
    xor edx, edx
    mov eax, SYS_EXECVE
    syscall
    mov edi, 5
    cmp rax, -2                       ; -ENOENT
    jne .child_exit
    push 0
    mov rdx, rsp                      ; No environment.
    lea rax, [str_child]
    push rax
    mov rsi, rsp
    mov rdi, [r15 + 8]
    mov eax, SYS_EXECVE
    syscall
    mov edi, 6
    jmp .child_exit
.child:
    inc dword [shared_word]
    mov eax, SYS_GETPID
    syscall
    mov edi, 1
    cmp rax, 1
    je .child_exit
    mov eax, SYS_GETPPID
    syscall
    mov edi, 2
    cmp rax, 1
    jne .child_exit
    mov edi, [pipe_ends]
    lea rsi, [child_status]
    mov edx, 1
    mov eax, SYS_READ
    syscall
    mov edi, 3
    cmp rax, 1
    jne .child_exit
    mov edi, 4
    cmp byte [child_status], 'H'
    jne .child_exit
    mov edi, 42
.child_exit:
    mov eax, SYS_EXIT_GROUP
    syscall
    ud2
.vfork_parent:
    mov edi, 71
    cmp dword [shared_word], 1
    jne fail
    call wait_child
    mov edi, 72
    cmp dword [child_status], 3 << 8
    jne fail
    call wait_child
    mov edi, 73
    cmp rax, -10                    ; -ECHILD
    jne fail

    ; Start this program again in place of itself, with one more argument.
    mov rdi, [r15 + 8]
    mov rax, [r15]
    lea rdx, [r15 + 16 + rax * 8]
    lea rcx, [str_last]
    mov [r15], rcx
    mov rsi, r15
    mov eax, SYS_EXECVE
    syscall
    mov edi, 74
    jmp fail

; Started by the vfork child: new memory, the same process.
exec_child:
    mov edi, 10
    cmp qword [r15], 1
    jne .exit
    cmp qword [r15 + 24], 0           ; envp[0]
    jne .exit
    inc edi
    cmp dword [shared_word], 0
    jne .exit
    inc dword [shared_word]
    mov eax, SYS_GETPPID
    syscall
    mov edi, 12
    cmp rax, 1
    jne .exit
    mov edi, CLOEXEC_FD
    mov esi, F_GETFD
    mov eax, SYS_FCNTL
    syscall
    mov edi, 13
    cmp rax, -9                       ; -EBADF
    jne .exit
    mov edi, 3
.exit:
    mov eax, SYS_EXIT_GROUP
    syscall
    ud2

; The first process after it replaced its own program.
exec_last:
    mov edi, 75
    cmp dword [shared_word], 0
    jne fail
    mov rax, [r15]
    mov rsi, [r15 + 16 + rax * 8]
    lea rdx, [str_home]
    call streq
    jne fail
    mov eax, SYS_GETPID
    syscall
    mov edi, 76
    cmp rax, 1
    jne fail
    ; The new heap can grow and is zero.
    xor edi, edi
    mov eax, SYS_BRK
    syscall
    mov rbx, rax
    lea rdi, [rax + 8]
    mov eax, SYS_BRK
    syscall
    mov edi, 77
    cmp qword [rbx], 0
    jne fail
    mov [rbx], rax

    ; Take the terminal, then wait in vain for input.
    mov ebp, 78
    mov esi, TIOCSCTTY
    xor edx, edx
    call terminal_control
    mov ebp, 79
    mov esi, TIOCGSID
    lea rdx, [child_status]
    call terminal_control
    mov edi, ebp
    cmp dword [child_status], 1
    jne fail
    mov dword [pipe_ends], 0          ; struct pollfd
    mov dword [pipe_ends + 4], 1      ; POLLIN
    lea rdi, [pipe_ends]
    mov esi, 1
    mov edx, 20
    mov eax, SYS_POLL
    syscall
    mov edi, 80
    test rax, rax
    jnz fail

    mov edi, 1
    lea rsi, [msg_ok]
    mov edx, msg_ok_len
    mov eax, SYS_WRITE
    syscall
    mov rdi, [r15]
    add edi, 5                        ; 7 as /init, 9 as an interpreter
    mov eax, SYS_EXIT_GROUP
    syscall
    ud2

; ioctl(0, ESI, RDX); EBP = number of the check
terminal_control:
    xor edi, edi
    mov eax, SYS_IOCTL
    syscall
    mov edi, ebp
    test rax, rax
    jnz fail
    ret

; wait4(-1, &child_status, 0, NULL)
wait_child:
    mov rdi, -1
    lea rsi, [child_status]
    xor edx, edx
    xor r10d, r10d
    mov eax, SYS_WAIT4
    syscall
    ret

; EDI = number of the failed check, used as the exit status.
fail:
    mov ebx, edi
    mov edi, 1
    lea rsi, [msg_fail]
    mov edx, msg_fail_len
    mov eax, SYS_WRITE
    syscall
    mov edi, ebx
    mov eax, SYS_EXIT_GROUP
    syscall
    ud2

; RSI, RDX = NUL-terminated strings. ZF=1 when equal; a NULL RSI is unequal.
streq:
    test rsi, rsi
    jnz .next
    or eax, 1
    ret
.next:
    mov al, [rsi]
    cmp al, [rdx]
    jne .done
    test al, al
    jz .done
    inc rsi
    inc rdx
    jmp .next
.done:
    ret

str_init: db '/init', 0
str_child: db 'child', 0
str_last: db 'last', 0
str_zero: db '/dev/zero', 0
str_null: db '/dev/null', 0
str_interpreter: db '/init-link', 0
str_argument: db '-x  y', 0
str_home: db 'HOME=/', 0
str_term: db 'TERM=linux', 0
str_platform: db 'x86_64', 0
msg_ok: db 'PA_INIT_PROBE_OK', 10
msg_ok_len equ $ - msg_ok
msg_fail: db 'PA_INIT_PROBE_FAIL', 10
msg_fail_len equ $ - msg_fail
text_end:

%if text_end - ehdr > 0x1000
    %error "probe text must fit in its first page"
%endif
    times 0x1000 - ($ - $$) db 0
data:
auxv_table: times 64 dq 0
aux_seen: dq 0
rlimit: dq 0, 0
tls: dq 0x1122334455667788
pipe_ends: dd 0, 0
child_status: dd 0
shared_word: dd 0
data_end:
tcb equ data + 0x1000
