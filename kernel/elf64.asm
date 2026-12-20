; Embedded user-space ELF64 bootstrap test program.
; The kernel loader and process mapper live in kernel/rust/src/elf64/.
BITS 64
DEFAULT REL

%include "include/elf64.inc"

global kernel_elf64_test_image
global kernel_elf64_test_image_end

section .rodata
align 4096

align 16
kernel_elf64_test_image:
    db 0x7F, 'E', 'L', 'F', 2, 1, 1, 0, 0
    times 7 db 0
    dw ELF64_ET_EXEC
    dw ELF64_EM_X86_64
    dd ELF64_EV_CURRENT
    dq 0x0000000000400000
    dq ELF64_EHDR_SIZE
    dq 0
    dd 0
    dw ELF64_EHDR_SIZE
    dw ELF64_PHDR_SIZE
    dw ELF64_BOOTSTRAP_SEGMENT_COUNT + 1     ; five PT_LOADs and one PT_TLS
    dw ELF64_EHDR_SIZE
    dw 0
    dw 0

    dd ELF64_PT_LOAD
    dd (ELF64_PF_R | ELF64_PF_X)
    dq 0x1000
    dq 0x0000000000400000
    dq 0
    dq ELF64_BOOTSTRAP_TEST_TEXT_FILE_SIZE
    dq ELF64_BOOTSTRAP_TEST_TEXT_FILE_SIZE
    dq 0x1000

    ; Second PT_LOAD is writable BSS-only memory: no file bytes, 16 runtime
    ; bytes, and a disjoint lower-half VA after the executable fixture.
    dd ELF64_PT_LOAD
    dd (ELF64_PF_R | ELF64_PF_W)
    dq 0x1000
    dq 0x0000000000401000
    dq 0
    dq 0
    dq 16
    dq 0x1000

    ; M210: reserve a distinct four-page user stack extent. It is deliberately
    ; zero-fill, writable and non-executable; the preceding page is the guard.
    dd ELF64_PT_LOAD
    dd (ELF64_PF_R | ELF64_PF_W)
    dq 0x1000
    dq ELF64_BOOTSTRAP_STACK_BASE
    dq 0
    dq 0
    dq (ELF64_BOOTSTRAP_STACK_PAGE_COUNT * ELF64_PAGE_SIZE)
    dq ELF64_PAGE_SIZE

    ; M238: zero-fill heap reserve that brk grows into.
    dd ELF64_PT_LOAD
    dd (ELF64_PF_R | ELF64_PF_W)
    dq 0x1000
    dq ELF64_BOOTSTRAP_HEAP_BASE
    dq 0
    dq 0
    dq (ELF64_BOOTSTRAP_HEAP_PAGE_COUNT * ELF64_PAGE_SIZE)
    dq ELF64_PAGE_SIZE

    ; M239: zero-fill reserve for anonymous mmap.
    dd ELF64_PT_LOAD
    dd (ELF64_PF_R | ELF64_PF_W)
    dq 0x1000
    dq ELF64_BOOTSTRAP_MMAP_BASE
    dq 0
    dq 0
    dq (ELF64_BOOTSTRAP_MMAP_PAGE_COUNT * ELF64_PAGE_SIZE)
    dq ELF64_PAGE_SIZE

    ; M469: a zero-initialized TLS template inside the RW BSS segment, as
    ; static libc executables carry. The load plan must ignore it.
    dd ELF64_PT_TLS
    dd ELF64_PF_R
    dq 0x1000
    dq 0x0000000000401000
    dq 0
    dq 0
    dq 8
    dq 8

    times (0x1000 - ($ - kernel_elf64_test_image)) db 0
    ; M228 Linux x86-64 ABI: write(1, hello, 7) then exit(42), both via SYSCALL.
    ; mov eax,1; mov edi,1; mov esi,hello; mov edx,7; syscall
    ; cmp eax,7; jne ud2
    ; mov eax,39; syscall; cmp eax,1; jne ud2
    ; mov eax,60; mov edi,42; syscall; ud2
    ; The fixture traps if the write syscall returns the wrong byte count.
    db 0xB8
    dd ELF64_BOOTSTRAP_TEST_WRITE_SYSCALL
    db 0xBF
    dd ELF64_BOOTSTRAP_TEST_STDOUT_FD
    db 0xBE
    dd ELF64_BOOTSTRAP_TEST_HELLO_VA
    db 0xBA
    dd ELF64_BOOTSTRAP_TEST_HELLO_LENGTH
    db 0x0F, 0x05
    ; cmp eax,7; je short +2; ud2
    db 0x83, 0xF8, ELF64_BOOTSTRAP_TEST_HELLO_LENGTH, 0x74, 0x02, 0x0F, 0x0B
    ; M231: mov eax,getpid; syscall; cmp eax,1; je short +2; ud2
    db 0xB8
    dd LINUX_SYS_GETPID
    db 0x0F, 0x05
    db 0x83, 0xF8, LINUX_INIT_PID, 0x74, 0x02, 0x0F, 0x0B
    ; M232: sub rsp,400; mov rdi,rsp; mov eax,uname; syscall;
    ; test eax,eax; je short +2; ud2; add rsp,400
    db 0x48, 0x81, 0xEC
    dd 400
    db 0x48, 0x89, 0xE7
    db 0xB8
    dd LINUX_SYS_UNAME
    db 0x0F, 0x05
    db 0x85, 0xC0, 0x74, 0x02, 0x0F, 0x0B
    db 0x48, 0x81, 0xC4
    dd 400
    ; M233: mov rsi,rsp; mov edi,ARCH_SET_FS; mov eax,arch_prctl; syscall;
    ; test eax,eax; je +2; ud2; mov rax,fs:[0]; cmp rax,[rsp]; je +2; ud2
    db 0x48, 0x89, 0xE6
    db 0xBF
    dd LINUX_ARCH_SET_FS
    db 0xB8
    dd LINUX_SYS_ARCH_PRCTL
    db 0x0F, 0x05
    db 0x85, 0xC0, 0x74, 0x02, 0x0F, 0x0B
    db 0x64, 0x48, 0x8B, 0x04, 0x25, 0x00, 0x00, 0x00, 0x00
    db 0x48, 0x3B, 0x04, 0x24, 0x74, 0x02, 0x0F, 0x0B
    ; M234: sub rsp,16; mov edi,CLOCK_MONOTONIC; mov rsi,rsp; mov eax,
    ; clock_gettime; syscall; test eax,eax; je +2; ud2;
    ; cmp qword [rsp+8],1e9; jb +2; ud2; add rsp,16
    db 0x48, 0x83, 0xEC, 0x10
    db 0xBF
    dd LINUX_CLOCK_MONOTONIC
    db 0x48, 0x89, 0xE6
    db 0xB8
    dd LINUX_SYS_CLOCK_GETTIME
    db 0x0F, 0x05
    db 0x85, 0xC0, 0x74, 0x02, 0x0F, 0x0B
    db 0x48, 0x81, 0x7C, 0x24, 0x08
    dd LINUX_NSEC_PER_SEC
    db 0x72, 0x02, 0x0F, 0x0B
    db 0x48, 0x83, 0xC4, 0x10
    ; M235: sub rsp,16; xor edi,edi (CLOCK_REALTIME); mov rsi,rsp;
    ; mov eax,clock_gettime; syscall; test eax,eax; je +2; ud2;
    ; cmp qword [rsp],FIXTURE_MIN_EPOCH_SECONDS; ja +2; ud2; add rsp,16
    db 0x48, 0x83, 0xEC, 0x10
    db 0x31, 0xFF
    db 0x48, 0x89, 0xE6
    db 0xB8
    dd LINUX_SYS_CLOCK_GETTIME
    db 0x0F, 0x05
    db 0x85, 0xC0, 0x74, 0x02, 0x0F, 0x0B
    db 0x48, 0x81, 0x3C, 0x24
    dd FIXTURE_MIN_EPOCH_SECONDS
    db 0x77, 0x02, 0x0F, 0x0B
    db 0x48, 0x83, 0xC4, 0x10
    ; M236: mov rdi,rsp; mov eax,set_tid_address; syscall; cmp eax,1; je +2; ud2
    db 0x48, 0x89, 0xE7
    db 0xB8
    dd LINUX_SYS_SET_TID_ADDRESS
    db 0x0F, 0x05
    db 0x83, 0xF8, LINUX_INIT_PID, 0x74, 0x02, 0x0F, 0x0B
    ; M237: sub rsp,16; mov rdi,rsp; mov esi,16; xor edx,edx; mov eax,
    ; getrandom; syscall; cmp eax,16; je +2; ud2; add rsp,16
    db 0x48, 0x83, 0xEC, 0x10
    db 0x48, 0x89, 0xE7
    db 0xBE
    dd FIXTURE_RANDOM_BYTES
    db 0x31, 0xD2
    db 0xB8
    dd LINUX_SYS_GETRANDOM
    db 0x0F, 0x05
    db 0x83, 0xF8, FIXTURE_RANDOM_BYTES, 0x74, 0x02, 0x0F, 0x0B
    db 0x48, 0x83, 0xC4, 0x10
    ; M238: xor edi,edi; mov eax,brk; syscall; lea rdi,[rax+4096];
    ; mov rbx,rdi; mov eax,brk; syscall; cmp rax,rbx; je +2; ud2;
    ; mov byte [rbx-1],0x5A
    db 0x31, 0xFF
    db 0xB8
    dd LINUX_SYS_BRK
    db 0x0F, 0x05
    db 0x48, 0x8D, 0xB8
    dd ELF64_PAGE_SIZE
    db 0x48, 0x89, 0xFB
    db 0xB8
    dd LINUX_SYS_BRK
    db 0x0F, 0x05
    db 0x48, 0x39, 0xD8, 0x74, 0x02, 0x0F, 0x0B
    db 0xC6, 0x43, 0xFF, 0x5A
    ; M239: mmap(NULL, 4096, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS,
    ; -1, 0), then store into the returned page (a bad result faults).
    db 0x31, 0xFF
    db 0xBE
    dd ELF64_PAGE_SIZE
    db 0xBA
    dd LINUX_PROT_RW_MASK
    db 0x41, 0xBA
    dd (LINUX_MAP_PRIVATE | LINUX_MAP_ANONYMOUS)
    db 0x49, 0xC7, 0xC0, 0xFF, 0xFF, 0xFF, 0xFF
    db 0x45, 0x31, 0xC9
    db 0xB8
    dd LINUX_SYS_MMAP
    db 0x0F, 0x05
    db 0xC6, 0x00, 0x5A
    ; M240: writev(1, {hello, 0}, 1) must return 0: sub rsp,16;
    ; mov qword [rsp],hello; mov qword [rsp+8],0; mov edi,1; mov rsi,rsp;
    ; mov edx,1; mov eax,writev; syscall; test eax,eax; je +2; ud2; add rsp,16
    db 0x48, 0x83, 0xEC, 0x10
    db 0x48, 0xC7, 0x04, 0x24
    dd ELF64_BOOTSTRAP_TEST_HELLO_VA
    db 0x48, 0xC7, 0x44, 0x24, 0x08
    dd 0
    db 0xBF
    dd ELF64_BOOTSTRAP_TEST_STDOUT_FD
    db 0x48, 0x89, 0xE6
    db 0xBA
    dd 1
    db 0xB8
    dd LINUX_SYS_WRITEV
    db 0x0F, 0x05
    db 0x85, 0xC0, 0x74, 0x02, 0x0F, 0x0B
    db 0x48, 0x83, 0xC4, 0x10
    ; M241: rt_sigprocmask(SIG_BLOCK, NULL, &old, 8) must return 0:
    ; sub rsp,16; xor edi,edi; xor esi,esi; mov rdx,rsp; mov r10d,8;
    ; mov eax,rt_sigprocmask; syscall; test eax,eax; je +2; ud2; add rsp,16
    db 0x48, 0x83, 0xEC, 0x10
    db 0x31, 0xFF
    db 0x31, 0xF6
    db 0x48, 0x89, 0xE2
    db 0x41, 0xBA
    dd LINUX_SIGSET_SIZE
    db 0xB8
    dd LINUX_SYS_RT_SIGPROCMASK
    db 0x0F, 0x05
    db 0x85, 0xC0, 0x74, 0x02, 0x0F, 0x0B
    db 0x48, 0x83, 0xC4, 0x10
    ; M242: nanosleep({0, 1 ms}, NULL) must return 0: sub rsp,16;
    ; mov qword [rsp],0; mov qword [rsp+8],1000000; mov rdi,rsp;
    ; xor esi,esi; mov eax,nanosleep; syscall; test eax,eax; je +2; ud2;
    ; add rsp,16
    db 0x48, 0x83, 0xEC, 0x10
    db 0x48, 0xC7, 0x04, 0x24
    dd 0
    db 0x48, 0xC7, 0x44, 0x24, 0x08
    dd FIXTURE_SLEEP_NSEC
    db 0x48, 0x89, 0xE7
    db 0x31, 0xF6
    db 0xB8
    dd LINUX_SYS_NANOSLEEP
    db 0x0F, 0x05
    db 0x85, 0xC0, 0x74, 0x02, 0x0F, 0x0B
    db 0x48, 0x83, 0xC4, 0x10
    ; M388: open the ext4 root directory, then resolve hello.txt relative
    ; to that directory fd. Closing the base fd must not invalidate the file.
    db 0x48, 0x81, 0xEC, 0x00, 0x01, 0x00, 0x00 ; sub rsp,256 for stat/statx
    db 0xC6, 0x44, 0x24, 0x40, 0x2F       ; "/" on the stack
    db 0xC6, 0x44, 0x24, 0x41, 0x00
    db 0x48, 0x8D, 0x7C, 0x24, 0x40
    db 0xBE
    dd (LINUX_O_DIRECTORY | LINUX_O_NONBLOCK)
    db 0xB8
    dd LINUX_SYS_OPEN
    db 0x0F, 0x05
    db 0x83, 0xF8, 0x03, 0x74, 0x02, 0x0F, 0x0B ; root fd must be 3
    db 0x41, 0x89, 0xC5                   ; save root fd in r13d
    ; F_GETFL must retain O_LARGEFILE, O_DIRECTORY, and O_NONBLOCK.
    db 0x44, 0x89, 0xEF
    db 0xBE
    dd LINUX_F_GETFL
    db 0xB8
    dd LINUX_SYS_FCNTL
    db 0x0F, 0x05
    db 0x3D
    dd (LINUX_O_LARGEFILE | LINUX_O_DIRECTORY | LINUX_O_NONBLOCK)
    db 0x74, 0x02, 0x0F, 0x0B
    ; Duplicate the directory descriptor: status flags belong to the shared
    ; open description, so changing the duplicate must affect the original.
    db 0x44, 0x89, 0xEF
    db 0xB8
    dd LINUX_SYS_DUP
    db 0x0F, 0x05
    db 0x83, 0xF8, 0x04, 0x74, 0x02, 0x0F, 0x0B ; duplicate fd must be 4
    db 0x41, 0x89, 0xC6                   ; save duplicate fd in r14d
    ; F_SETFL through the duplicate clears O_NONBLOCK without clearing
    ; O_DIRECTORY/O_LARGEFILE on the shared open description.
    db 0x44, 0x89, 0xF7
    db 0xBE
    dd LINUX_F_SETFL
    db 0x31, 0xD2
    db 0xB8
    dd LINUX_SYS_FCNTL
    db 0x0F, 0x05
    db 0x85, 0xC0, 0x74, 0x02, 0x0F, 0x0B
    ; The update is visible to a subsequent F_GETFL.
    db 0x44, 0x89, 0xEF
    db 0xBE
    dd LINUX_F_GETFL
    db 0xB8
    dd LINUX_SYS_FCNTL
    db 0x0F, 0x05
    db 0x3D
    dd (LINUX_O_LARGEFILE | LINUX_O_DIRECTORY)
    db 0x74, 0x02, 0x0F, 0x0B
    ; Close the duplicate before openat("./") reuses fd 4.
    db 0x44, 0x89, 0xF7
    db 0xB8
    dd LINUX_SYS_CLOSE
    db 0x0F, 0x05
    db 0x85, 0xC0, 0x74, 0x02, 0x0F, 0x0B
    ; The root directory descriptor reports inode 2 and S_IFDIR through fstat.
    db 0x44, 0x89, 0xEF                   ; fd = r13d
    db 0x48, 0x89, 0xE6                   ; stat buffer = rsp
    db 0xB8
    dd LINUX_SYS_FSTAT
    db 0x0F, 0x05
    db 0x85, 0xC0, 0x74, 0x02, 0x0F, 0x0B
    db 0x48, 0x83, 0x7C, 0x24, 0x08, 0x02 ; st_ino == 2
    db 0x74, 0x02, 0x0F, 0x0B
    ; Preserve st_nlink across statx. The pinned Debian fixture has 18
    ; links; small QEMU fixtures have 3 or 5. Accept the valid range.
    mov r14, [rsp + 0x10]
    cmp r14, 3
    jb .root_links_bad
    cmp r14, 18
    jbe .root_links_ok
.root_links_bad:
    ud2
.root_links_ok:
    db 0x8B, 0x44, 0x24, 0x18             ; st_mode
    db 0x25, 0x00, 0xF0, 0x00, 0x00     ; S_IFMT
    db 0x3D, 0x00, 0x40, 0x00, 0x00     ; S_IFDIR
    db 0x74, 0x02, 0x0F, 0x0B
    ; statx(AT_EMPTY_PATH) must report the root directory inode and type.
    db 0xC7, 0x44, 0x24, 0x40
    dd 0
    db 0x44, 0x89, 0xEF                   ; dirfd = r13d
    db 0x48, 0x8D, 0x74, 0x24, 0x40     ; empty pathname
    db 0xBA
    dd LINUX_AT_EMPTY_PATH
    db 0x41, 0xBA
    dd LINUX_STATX_BASIC_STATS
    db 0x49, 0x89, 0xE0                   ; statx buffer = rsp
    db 0xB8
    dd LINUX_SYS_STATX
    db 0x0F, 0x05
    db 0x85, 0xC0, 0x74, 0x02, 0x0F, 0x0B
    db 0x48, 0x83, 0x7C, 0x24, 0x20, 0x02 ; stx_ino == 2
    db 0x74, 0x02, 0x0F, 0x0B
    cmp [rsp + 0x10], r14d                ; stx_nlink == st_nlink
    je .statx_links_ok
    ud2
.statx_links_ok:
    db 0x0F, 0xB7, 0x44, 0x24, 0x1C     ; stx_mode
    db 0x25, 0x00, 0xF0, 0x00, 0x00
    db 0x3D, 0x00, 0x40, 0x00, 0x00     ; S_IFDIR
    db 0x74, 0x02, 0x0F, 0x0B
    ; M397: path syscalls resolve below the root. Every image has lost+found.
    ; Keep stx_size for the directory walk below.
    mov rax, [rsp + 0x28]
    mov [rsp + 0xF8], rax
    mov rax, 'lost+fou'
    mov [rsp + 0xA0], rax
    mov dword [rsp + 0xA8], 'nd'          ; "nd" and NUL padding
    lea rdi, [rsp + 0xA0]
    mov rsi, rsp
    mov eax, LINUX_SYS_STAT
    syscall
    test eax, eax
    jnz .nested_bad
    mov eax, [rsp + 0x18]                 ; st_mode
    and eax, 0xF000
    cmp eax, 0x4000                       ; S_IFDIR
    jne .nested_bad
    cmp qword [rsp + 0x08], 2             ; a real child, not the root
    jbe .nested_bad
    mov dword [rsp + 0xAA], '/..'         ; "lost+found/.." NUL
    lea rdi, [rsp + 0xA0]
    mov rsi, rsp
    mov eax, LINUX_SYS_LSTAT
    syscall
    test eax, eax
    jnz .nested_bad
    cmp qword [rsp + 0x08], 2
    jne .nested_bad
    mov rax, 'hello.tx'
    mov [rsp + 0xA0], rax
    mov dword [rsp + 0xA8], 't/'          ; "hello.txt/" NUL
    lea rdi, [rsp + 0xA0]
    mov rsi, rsp
    mov eax, LINUX_SYS_STAT
    syscall
    cmp eax, -LINUX_ENOTDIR
    je .nested_ok
.nested_bad:
    ud2
.nested_ok:
    mov rax, [rsp + 0xF8]
    mov [rsp + 0x28], rax
    ; M388: exercise getdents64 from CPL3 on the cached root directory.
    db 0x4C, 0x89, 0xEF                   ; mov rdi,r13
    db 0x48, 0x8D, 0x74, 0x24, 0x60     ; lea rsi,[rsp+0x60] (disp8 0x80 would be -128)
    db 0xBA
    dd 24
    db 0xB8
    dd LINUX_SYS_GETDENTS64
    db 0x0F, 0x05
    db 0x83, 0xF8, 24, 0x74, 0x02, 0x0F, 0x0B ; exactly one 24-byte record
    cmp qword [rsp + 0x60], 2             ; d_ino
    jne .bad_root_entry
    cmp qword [rsp + 0x68], 12            ; d_off
    jne .bad_root_entry
    cmp byte [rsp + 0x72], 4              ; DT_DIR
    jne .bad_root_entry
    cmp dword [rsp + 0x73], '.'           ; NUL-terminated and padded
    je .root_entry_ok
.bad_root_entry:
    ud2
.root_entry_ok:
    jmp near .verify_directory
.verified_directory:
    ; openat(rootfd, "./", O_DIRECTORY) normalizes to the root directory.
    db 0xC7, 0x44, 0x24, 0x40
    dd 0x002F2E
    db 0x44, 0x89, 0xEF
    db 0x48, 0x8D, 0x74, 0x24, 0x40
    db 0xBA
    dd LINUX_O_DIRECTORY
    db 0xB8
    dd LINUX_SYS_OPENAT
    db 0x0F, 0x05
    db 0x83, 0xF8, 0x04, 0x74, 0x02, 0x0F, 0x0B
    db 0x89, 0xC7
    db 0xB8
    dd LINUX_SYS_CLOSE
    db 0x0F, 0x05
    db 0x85, 0xC0, 0x74, 0x02, 0x0F, 0x0B
    db 0xC7, 0x44, 0x24, 0x40
    dd 0x65682F2E                         ; "./he"
    db 0xC7, 0x44, 0x24, 0x44
    dd 0x2E6F6C6C                         ; "llo."
    db 0xC7, 0x44, 0x24, 0x48
    dd 0x00747874                         ; "txt" plus NUL
    db 0x44, 0x89, 0xEF                   ; dirfd = r13d
    db 0x48, 0x8D, 0x74, 0x24, 0x40     ; pathname = rsp+64
    db 0xBA
    dd LINUX_O_NONBLOCK
    db 0xB8
    dd LINUX_SYS_OPENAT
    db 0x0F, 0x05
    db 0x83, 0xF8, 0x04, 0x74, 0x02, 0x0F, 0x0B ; file fd must be 4
    db 0x41, 0x89, 0xC4                   ; save file fd in r12d
    ; Regular-file F_GETFL reports O_LARGEFILE and the requested O_NONBLOCK.
    db 0x44, 0x89, 0xE7
    db 0xBE
    dd LINUX_F_GETFL
    db 0xB8
    dd LINUX_SYS_FCNTL
    db 0x0F, 0x05
    db 0x3D
    dd (LINUX_O_LARGEFILE | LINUX_O_NONBLOCK)
    db 0x74, 0x02, 0x0F, 0x0B
    ; F_SETFL clears O_NONBLOCK on the regular-file open description.
    db 0x44, 0x89, 0xE7
    db 0xBE
    dd LINUX_F_SETFL
    db 0x31, 0xD2
    db 0xB8
    dd LINUX_SYS_FCNTL
    db 0x0F, 0x05
    db 0x85, 0xC0, 0x74, 0x02, 0x0F, 0x0B
    db 0x44, 0x89, 0xE7
    db 0xBE
    dd LINUX_F_GETFL
    db 0xB8
    dd LINUX_SYS_FCNTL
    db 0x0F, 0x05
    db 0x3D
    dd LINUX_O_LARGEFILE
    db 0x74, 0x02, 0x0F, 0x0B
    db 0x44, 0x89, 0xEF                   ; close root directory fd
    db 0xB8
    dd LINUX_SYS_CLOSE
    db 0x0F, 0x05, 0x85, 0xC0, 0x74, 0x02, 0x0F, 0x0B
    ; M387: verify the cached ext4 inode metadata from CPL3.
    db 0x44, 0x89, 0xE7                   ; fd = r12d
    db 0x48, 0x89, 0xE6                   ; stat buffer = rsp
    db 0xB8
    dd LINUX_SYS_FSTAT
    db 0x0F, 0x05
    db 0x85, 0xC0, 0x74, 0x02, 0x0F, 0x0B
    ; st_ino != 0; st_nlink == 1.
    db 0x48, 0x83, 0x7C, 0x24, 0x08, 0x00
    db 0x75, 0x02, 0x0F, 0x0B
    db 0x48, 0x83, 0x7C, 0x24, 0x10, 0x01
    db 0x74, 0x02, 0x0F, 0x0B
    ; st_mode == S_IFREG | 0644.
    db 0x81, 0x7C, 0x24, 0x18
    dd 0x81A4
    db 0x74, 0x02, 0x0F, 0x0B
    ; Root-owned regular file.
    db 0x83, 0x7C, 0x24, 0x1C, 0x00
    db 0x74, 0x02, 0x0F, 0x0B
    db 0x83, 0x7C, 0x24, 0x20, 0x00
    db 0x74, 0x02, 0x0F, 0x0B
    ; st_size == 49; st_blksize == 4096; st_blocks == 8 sectors.
    db 0x48, 0x83, 0x7C, 0x24, 0x30, ELF64_BOOTSTRAP_TEST_EXT4_FILE_LENGTH
    db 0x74, 0x02, 0x0F, 0x0B
    db 0x81, 0x7C, 0x24, 0x38
    dd 4096
    db 0x74, 0x02, 0x0F, 0x0B
    db 0x48, 0x83, 0x7C, 0x24, 0x40, 0x08
    db 0x74, 0x02, 0x0F, 0x0B
    db 0x44, 0x89, 0xE7                   ; fd
    db 0x48, 0x89, 0xE6                   ; buffer = rsp
    db 0xBA
    dd ELF64_BOOTSTRAP_TEST_EXT4_FILE_LENGTH
    db 0x31, 0xC0, 0x0F, 0x05
    db 0x83, 0xF8, ELF64_BOOTSTRAP_TEST_EXT4_FILE_LENGTH, 0x74, 0x02, 0x0F, 0x0B
    db 0x48, 0x89, 0xE7                   ; compare source = stack buffer
    db 0xBE
    dd ELF64_BOOTSTRAP_TEST_FILE_VA
    db 0xB9
    dd ELF64_BOOTSTRAP_TEST_EXT4_FILE_LENGTH
    db 0xFC                               ; cld
    db 0xF3, 0xA6, 0x74, 0x02, 0x0F, 0x0B ; reject any byte mismatch
    ; M386: lseek(fd, 0, SEEK_SET) resets the shared open-file offset.
    db 0x44, 0x89, 0xE7
    db 0x31, 0xF6
    db 0x31, 0xD2
    db 0xB8
    dd LINUX_SYS_LSEEK
    db 0x0F, 0x05
    db 0x85, 0xC0, 0x74, 0x02, 0x0F, 0x0B ; returned offset must be zero
    ; Read five bytes again and compare the start of the ext4 file.
    db 0x44, 0x89, 0xE7
    db 0x48, 0x89, 0xE6
    db 0xBA
    dd 5
    db 0x31, 0xC0, 0x0F, 0x05
    db 0x83, 0xF8, 5, 0x74, 0x02, 0x0F, 0x0B
    db 0x48, 0x89, 0xE7
    db 0xBE
    dd ELF64_BOOTSTRAP_TEST_FILE_VA
    db 0xB9
    dd 5
    db 0xFC
    db 0xF3, 0xA6, 0x74, 0x02, 0x0F, 0x0B
    db 0xBF
    dd ELF64_BOOTSTRAP_TEST_STDOUT_FD
    db 0xBE
    dd ELF64_BOOTSTRAP_TEST_FILE_MARKER_VA
    db 0xBA
    dd ELF64_BOOTSTRAP_TEST_FILE_MARKER_LENGTH
    db 0xB8
    dd LINUX_SYS_WRITE
    db 0x0F, 0x05
    db 0x83, 0xF8, ELF64_BOOTSTRAP_TEST_FILE_MARKER_LENGTH, 0x74, 0x02, 0x0F, 0x0B
    db 0x44, 0x89, 0xE7                   ; close(fd)
    db 0xB8
    dd LINUX_SYS_CLOSE
    db 0x0F, 0x05, 0x85, 0xC0, 0x74, 0x02, 0x0F, 0x0B
    db 0x48, 0x81, 0xC4, 0x00, 0x01, 0x00, 0x00 ; add rsp,256
    db 0xB8
    dd ELF64_BOOTSTRAP_TEST_EXIT_SYSCALL
    db 0xBF
    dd ELF64_BOOTSTRAP_TEST_EXIT_CODE
    db 0x0F, 0x05
%if ($ - kernel_elf64_test_image - 0x1000) != (ELF64_BOOTSTRAP_TEST_EXIT_RETURN_RIP - ELF64_BOOTSTRAP_TEST_ENTRY_VA)
    %error "CPL3 exit return RIP differs from the bootstrap ABI"
%endif
    db 0x0F, 0x0B
    ; Walk all remaining entries via a duplicate. Check its initial cookie,
    ; each returned d_off, and the original descriptor at EOF against statx.
.verify_directory:
    mov rax, [rsp + 0x28]                  ; saved stx_size
    push rbx
    push r12
    push r14
    push r15
    sub rsp, 512
    mov r12, rax
    mov edi, r13d
    mov eax, LINUX_SYS_DUP
    syscall
    cmp eax, 4
    jne .bad_directory
    mov r14d, eax
    mov edi, r14d
    xor esi, esi
    mov edx, LINUX_SEEK_CUR
    mov eax, LINUX_SYS_LSEEK
    syscall
    cmp rax, 12
    jne .bad_directory
    mov r15, rax
    xor ebx, ebx
.directory_batch:
    mov edi, r14d
    mov rsi, rsp
    mov edx, 512
    mov eax, LINUX_SYS_GETDENTS64
    syscall
    cmp rax, 512
    ja .bad_directory
    test eax, eax
    jz .directory_eof
    mov r8, rsp
    lea r9, [rsp + rax]
.directory_record:
    lea rax, [r8 + 24]
    cmp rax, r9
    ja .bad_directory
    movzx edx, word [r8 + 16]
    cmp edx, 24
    jb .bad_directory
    test edx, 7
    jnz .bad_directory
    lea rax, [r8 + rdx]
    cmp rax, r9
    ja .bad_directory
    cmp [r8 + 8], r15
    jbe .bad_directory
    mov r15, [r8 + 8]
    cmp r15, r12
    ja .bad_directory
    cmp edx, 32
    jne .directory_next
    mov rcx, 'hello.tx'
    cmp [r8 + 19], rcx
    jne .directory_next
    cmp word [r8 + 27], 't'
    jne .directory_next
    inc ebx
.directory_next:
    mov r8, rax
    cmp r8, r9
    jb .directory_record
    jmp .directory_batch
.directory_eof:
    cmp ebx, 1
    jne .bad_directory
    cmp r15, r12
    jne .bad_directory
    mov edi, r13d
    xor esi, esi
    mov edx, LINUX_SEEK_CUR
    mov eax, LINUX_SYS_LSEEK
    syscall
    cmp rax, r12
    jne .bad_directory
    mov edi, r14d
    mov eax, LINUX_SYS_CLOSE
    syscall
    test eax, eax
    jnz .bad_directory
    add rsp, 512
    pop r15
    pop r14
    pop r12
    pop rbx
    jmp .verify_nested_dirfd
.bad_directory:
    ud2

    ; M398: the QEMU ext4 test adds a subdirectory to lost+found. Use its
    ; link count (not the result of looking up the tested path) to decide
    ; whether the nested payload must exist. Normal images have two links.
    ; This helper lies after the exit instruction so its fixed RIP is intact.
.verify_nested:
    lea rdi, [rel .nested_dir_path]
    mov rsi, rsp
    mov eax, LINUX_SYS_STAT
    syscall
    test eax, eax
    jnz .bad_nested_file
    cmp qword [rsp + 0x10], 2
    je .verified_directory
    mov edi, r13d
    lea rsi, [rel .nested_link_path]
    xor edx, edx
    mov eax, LINUX_SYS_OPENAT
    syscall
    test eax, eax
    js .bad_nested_file
    mov r14d, eax
    mov edi, r14d
    mov rsi, rsp
    mov eax, LINUX_SYS_FSTAT
    syscall
    test eax, eax
    jnz .bad_nested_file
    mov r12, [rsp + 0x30]
    ; NULL pathname + AT_EMPTY_PATH must write the descriptor's actual stat.
    mov edi, r14d
    xor esi, esi
    mov rdx, rsp
    mov qword [rsp + 0x30], -1
    mov r10d, LINUX_AT_EMPTY_PATH
    mov eax, LINUX_SYS_NEWFSTATAT
    syscall
    test eax, eax
    jnz .bad_nested_file
    cmp [rsp + 0x30], r12
    jne .bad_nested_file
    ; Both fixtures: EOF seek must match size and read returns zero.
    mov edi, r14d
    xor esi, esi
    mov edx, LINUX_SEEK_END
    mov eax, LINUX_SYS_LSEEK
    syscall
    cmp rax, r12
    jne .bad_nested_file
    mov edi, r14d
    mov rsi, rsp
    mov edx, 8
    xor eax, eax
    syscall
    test rax, rax
    jne .bad_nested_file
    mov edi, r14d
    mov eax, LINUX_SYS_CLOSE
    syscall
    test eax, eax
    jnz .bad_nested_file
    jmp .verified_directory
.bad_nested_file:
    ud2
.nested_dir_path:
    db 'lost+found', 0
.nested_link_path:
    db 'lost+found/nested/link', 0
    ; M430: append beyond a hole, sync and truncate to zero.
.verify_mapped_writeback:
    lea rdi, [rel .nested_link_path]
    mov esi, LINUX_O_RDWR
    mov eax, LINUX_SYS_OPEN
    syscall
    cmp eax, -LINUX_ENOENT
    je .sync_snapshot_write
    test eax, eax
    js .bad_snapshot_write
    mov r12d, eax
    mov edi, eax
    mov rsi, rsp
    push byte LINUX_SYS_FSTAT
    pop rax
    syscall
    test eax, eax
    jnz .bad_snapshot_write
    jmp .mapped_append
    times (ELF64_BOOTSTRAP_TEST_HELLO_VA - ELF64_BOOTSTRAP_TEST_ENTRY_VA - ($ - kernel_elf64_test_image - 0x1000)) db 0
    db 'hello', 13, 10, 0
    db '/hello.txt', 0
    db 'Overwritten in place by the Project Assembly OS.', 10
    db 'Project Assembly: CPL3 ext4 open/read verified /hello.txt', 13, 10
    ; M399: exercise a real non-root dirfd on every boot fixture.
.verify_nested_dirfd:
    lea rdi, [rel .nested_dir_path]
    mov esi, LINUX_O_DIRECTORY
    mov eax, LINUX_SYS_OPEN
    syscall
    cmp eax, 4
    jne .bad_dirfd
    mov r14d, eax
    mov edi, eax
    mov rsi, rsp
    mov eax, LINUX_SYS_FSTAT
    syscall
    test eax, eax
    jnz .bad_dirfd
    mov r12, [rsp + 8]
    cmp r12, 2
    jbe .bad_dirfd
    mov edi, r14d
    mov rsi, rsp
    mov edx, 24
    mov eax, LINUX_SYS_GETDENTS64
    syscall
    cmp eax, 24
    jne .bad_dirfd
    cmp [rsp], r12
    jne .bad_dirfd
    cmp byte [rsp + 18], 4
    jne .bad_dirfd
    cmp word [rsp + 19], '.'
    jne .bad_dirfd
    mov edi, r14d
    lea rsi, [rel .parent_path]
    mov edx, LINUX_O_DIRECTORY
    mov eax, LINUX_SYS_OPENAT
    syscall
    cmp eax, 5
    jne .bad_dirfd
    mov r12d, eax
    mov edi, eax
    mov rsi, rsp
    mov eax, LINUX_SYS_FSTAT
    syscall
    test eax, eax
    jnz .bad_dirfd
    cmp qword [rsp + 8], 2
    jne .bad_dirfd
    mov edi, r12d
    mov eax, LINUX_SYS_CLOSE
    syscall
    test eax, eax
    jnz .bad_dirfd
    mov edi, r14d
    mov eax, LINUX_SYS_FCHDIR
    syscall
    test eax, eax
    jnz .bad_dirfd
    mov edi, r14d
    mov eax, LINUX_SYS_CLOSE
    syscall
    test eax, eax
    jnz .bad_dirfd
    jmp .verify_cwd
.bad_dirfd:
    ud2
.parent_path:
    db '..', 0
    ; M400: fchdir persists after close, getcwd is canonical, and
    ; a relative chdir returns to root before the existing nested probe.
.verify_cwd:
    mov rdi, rsp
    mov esi, 11
    mov eax, LINUX_SYS_GETCWD
    syscall
    cmp rax, -LINUX_ERANGE
    jne .bad_cwd
    mov rdi, rsp
    mov esi, 12
    mov eax, LINUX_SYS_GETCWD
    syscall
    cmp eax, 12
    jne .bad_cwd
    mov rdi, rsp
    lea rsi, [rel .cwd_expected]
    mov ecx, 12
    cld
    repe cmpsb
    jne .bad_cwd
    mov edi, LINUX_AT_FDCWD
    xor esi, esi
    mov rdx, rsp
    mov r10d, LINUX_AT_EMPTY_PATH
    mov eax, LINUX_SYS_NEWFSTATAT
    syscall
    test eax, eax
    jnz .bad_cwd
    cmp qword [rsp + 8], 2
    jbe .bad_cwd
    lea rdi, [rel .parent_path]
    mov eax, LINUX_SYS_CHDIR
    syscall
    test eax, eax
    jnz .bad_cwd
    mov rdi, rsp
    mov esi, 2
    mov eax, LINUX_SYS_GETCWD
    syscall
    cmp eax, 2
    jne .bad_cwd
    cmp word [rsp], '/'
    jne .bad_cwd
    jmp .verify_snapshot_write
.bad_cwd:
    ud2
.cwd_expected:
    db '/lost+found', 0
    ; M401: modify one byte of hello.txt, observe it through an
    ; independent open, synchronize it, then restore and synchronize it.
.verify_snapshot_write:
    lea rdi, [rel .write_path]
    mov esi, LINUX_O_RDWR
    mov eax, LINUX_SYS_OPEN
    syscall
    cmp eax, 4
    jne .bad_snapshot_write
    mov r14d, eax
    lea rdi, [rel .write_path]
    xor esi, esi
    mov eax, LINUX_SYS_OPEN
    syscall
    cmp eax, 5
    jne .bad_snapshot_write
    mov r15d, eax
    mov edi, r14d
    lea rsi, [rel .write_byte]
    mov edx, 1
    mov eax, LINUX_SYS_WRITE
    syscall
    cmp eax, 1
    jne .bad_snapshot_write
    mov edi, r15d
    mov rsi, rsp
    mov edx, 1
    xor eax, eax
    syscall
    cmp eax, 1
    jne .bad_snapshot_write
    cmp byte [rsp], 'X'
    jne .bad_snapshot_write
    mov edi, r14d
    mov eax, LINUX_SYS_FDATASYNC
    syscall
    test rax, rax
    jnz .bad_snapshot_write
    mov edi, r14d
    lea rsi, [rel .write_original]
    mov edx, 1
    xor r10d, r10d
    mov eax, LINUX_SYS_PWRITE64
    syscall
    cmp eax, 1
    jne .bad_snapshot_write
    mov edi, r14d
    xor esi, esi
    mov edx, LINUX_SEEK_CUR
    mov eax, LINUX_SYS_LSEEK
    syscall
    cmp eax, 1
    jne .bad_snapshot_write
    mov edi, r15d
    mov rsi, rsp
    mov edx, 1
    xor r10d, r10d
    mov eax, LINUX_SYS_PREAD64
    syscall
    cmp eax, 1
    jne .bad_snapshot_write
    cmp byte [rsp], 'O'
    jne .bad_snapshot_write
    jmp .verify_mapped_writeback
.sync_snapshot_write:
    mov edi, r14d
    mov eax, LINUX_SYS_FSYNC
    syscall
    test rax, rax
    jnz .bad_snapshot_write
    jmp .verify_resize
.close_snapshot_write:
    mov edi, r15d
    mov eax, LINUX_SYS_CLOSE
    syscall
    test eax, eax
    jnz .bad_snapshot_write
    mov edi, r14d
    mov eax, LINUX_SYS_CLOSE
    syscall
    test eax, eax
    jnz .bad_snapshot_write
    jmp .verify_create
.bad_snapshot_write:
    ud2
.write_path:
    db '/hello.txt', 0
.write_byte:
    db 'X'
.write_original:
    db 'O'
.mapped_append:
    mov r10d, 20478
    cmp dword [rsp + 48], 339 * 4096
    jb .mapped_append_data
    mov r10d, [rsp + 48]
    add r10d, 4094
.mapped_append_data:
    mov edi, r12d
    lea rsi, [rel .allocated_bytes]
    push byte 4
    pop rdx
    push byte LINUX_SYS_PWRITE64
    pop rax
    syscall
    cmp eax, 4
    jne .bad_snapshot_write
    ; Global sync persists the two-block append before the tail release.
    mov edi, r12d
    push byte LINUX_SYS_FSYNC
    pop rax
    syscall
    test eax, eax
    jnz .bad_snapshot_write
    ; Three-child fixture removes all leaves in one sync; retain the
    ; earlier two-child fixture's sequential shrink coverage.
    mov edi, r12d
    mov rsi, rsp
    push byte LINUX_SYS_FSTAT
    pop rax
    syscall
    test eax, eax
    jnz .bad_snapshot_write
    cmp dword [rsp + 48], 339 * 4096
    jae .close_mapped_writeback
    xor esi, esi
    cmp byte [rsp + 0x40], 40
    je .truncate_mapped
    cmp byte [rsp + 0x40], 64
    je .truncate_mapped
    mov si, 4097
    cmp byte [rsp + 0x40], 48
    je .truncate_mapped
    inc esi
.truncate_mapped:
    mov edi, r12d
    push byte LINUX_SYS_FTRUNCATE
    pop rax
    syscall
    test eax, eax
    jnz .bad_snapshot_write
    mov edi, r12d
    push byte LINUX_SYS_FSYNC
    pop rax
    syscall
    test eax, eax
    jnz .bad_snapshot_write
    cmp esi, 4097
    jb .close_mapped_writeback
    mov si, 4096
    ja .truncate_mapped
    xor esi, esi
    jmp .truncate_mapped
.close_mapped_writeback:
    mov edi, r12d
    push byte LINUX_SYS_CLOSE
    pop rax
    syscall
    test eax, eax
    jnz .bad_snapshot_write
    jmp .verify_resize
.allocated_bytes:
    db 'XY12'
    ; M402: write beyond the original block reservation, verify a zero
    ; gap through another descriptor, then restore the original size.
.verify_resize:
    mov edi, r14d
    lea rsi, [rel .write_byte]
    mov edx, 1
    mov r10d, 4097
    push byte LINUX_SYS_PWRITE64
    pop rax
    syscall
    cmp eax, 1
    jne .bad_snapshot_write
    mov edi, r15d
    mov rsi, rsp
    mov edx, 4
    mov r10d, 4094
    push byte LINUX_SYS_PREAD64
    pop rax
    syscall
    cmp eax, 4
    jne .bad_snapshot_write
    cmp dword [rsp], 0x58000000
    jne .bad_snapshot_write
    mov edi, r15d
    mov rsi, rsp
    push byte LINUX_SYS_FSTAT
    pop rax
    syscall
    test eax, eax
    jnz .bad_snapshot_write
    cmp qword [rsp + 48], 4098
    jne .bad_snapshot_write
    mov edi, r14d
    mov esi, ELF64_BOOTSTRAP_TEST_EXT4_FILE_LENGTH
    push byte LINUX_SYS_FTRUNCATE
    pop rax
    syscall
    test eax, eax
    jnz .bad_snapshot_write
    mov edi, r15d
    xor esi, esi
    mov edx, LINUX_SEEK_END
    push byte LINUX_SYS_LSEEK
    pop rax
    syscall
    cmp eax, ELF64_BOOTSTRAP_TEST_EXT4_FILE_LENGTH
    jne .bad_snapshot_write
    ; The final size matches the original disk inode: the transient
    ; unsynchronized growth needs neither allocation nor block release.
    mov edi, r14d
    push byte LINUX_SYS_FSYNC
    pop rax
    syscall
    test rax, rax
    jnz .bad_snapshot_write
    jmp .close_snapshot_write
    ; M403: create, write, close, reopen, check exclusive creation and read-back.
.verify_create:
    lea rdi, [rel .create_path]
    mov esi, 0o666
    mov eax, LINUX_SYS_CREAT
    syscall
    test eax, eax
    js .bad_snapshot_write
    mov r14d, eax
    mov edi, eax
    lea rsi, [rel .write_byte]
    mov edx, 1
    mov eax, LINUX_SYS_WRITE
    syscall
    cmp eax, 1
    jne .bad_snapshot_write
    mov edi, r14d
    mov eax, LINUX_SYS_CLOSE
    syscall
    test eax, eax
    jnz .bad_snapshot_write
    lea rdi, [rel .create_path]
    mov esi, LINUX_O_CREAT | LINUX_O_EXCL
    mov eax, LINUX_SYS_OPEN
    syscall
    cmp rax, -LINUX_EEXIST
    jne .bad_snapshot_write
    lea rdi, [rel .create_path]
    xor esi, esi
    mov eax, LINUX_SYS_OPEN
    syscall
    test eax, eax
    js .bad_snapshot_write
    mov r14d, eax
    ; M405: unlink the name while this read descriptor pins the inode.
    lea rdi, [rel .create_path]
    mov eax, LINUX_SYS_UNLINK
    syscall
    test eax, eax
    jnz .bad_snapshot_write
    lea rdi, [rel .create_path]
    xor esi, esi
    mov eax, LINUX_SYS_OPEN
    syscall
    cmp rax, -LINUX_ENOENT
    jne .bad_snapshot_write
    mov edi, r14d
    mov rsi, rsp
    mov eax, LINUX_SYS_FSTAT
    syscall
    test eax, eax
    jnz .bad_snapshot_write
    cmp qword [rsp + 16], 0
    jne .bad_snapshot_write
    mov edi, r14d
    mov rsi, rsp
    mov edx, 1
    mov eax, LINUX_SYS_READ
    syscall
    cmp eax, 1
    jne .bad_snapshot_write
    cmp byte [rsp], 'X'
    jne .bad_snapshot_write
    mov edi, r14d
    mov eax, LINUX_SYS_CLOSE
    syscall
    test eax, eax
    jnz .bad_snapshot_write
    jmp .verify_directory_growth
.create_path:
    db '/lost+found/m403', 0
    ; M404: on the standard one-block root, create enough long names to
    ; force relocation. Other fixture layouts keep their original probe.
.verify_directory_growth:
    sub rsp, 288
    mov edi, r13d
    mov rsi, rsp
    mov eax, LINUX_SYS_FSTAT
    syscall
    test eax, eax
    jnz .bad_growth
    cmp qword [rsp + 48], 4096
    jne .growth_done
    mov rdi, rsp
    mov al, 'g'
    mov ecx, 255
    cld
    rep stosb
    mov byte [rsp + 255], 0
    xor r12d, r12d
.growth_create:
    mov eax, r12d
    add al, 'A'
    mov [rsp], al
    mov edi, r13d
    mov rsi, rsp
    mov edx, LINUX_O_CREAT | LINUX_O_EXCL | 1
    mov r10d, 0o600
    mov eax, LINUX_SYS_OPENAT
    syscall
    test eax, eax
    js .bad_growth
    mov edi, eax
    mov eax, LINUX_SYS_CLOSE
    syscall
    test eax, eax
    jnz .bad_growth
    inc r12d
    cmp r12d, 16
    jb .growth_create
    mov edi, r13d
    mov rsi, rsp
    mov eax, LINUX_SYS_FSTAT
    syscall
    test eax, eax
    jnz .bad_growth
    cmp qword [rsp + 48], 8192
    jne .bad_growth
    ; The original root descriptor was at EOF. Its cookie is unchanged
    ; and now names the appended block, which must be enumerable.
    mov edi, r13d
    xor esi, esi
    mov edx, LINUX_SEEK_CUR
    mov eax, LINUX_SYS_LSEEK
    syscall
    cmp rax, 4096
    jne .bad_growth
    mov edi, r13d
    mov rsi, rsp
    mov edx, 288
    mov eax, LINUX_SYS_GETDENTS64
    syscall
    cmp eax, 280
    jne .bad_growth
    cmp word [rsp + 16], 280
    jne .bad_growth
    ; Verify canonical child dirent rebasing through getcwd.
    lea rdi, [rel .cwd_expected]
    mov eax, LINUX_SYS_CHDIR
    syscall
    test eax, eax
    jnz .bad_growth
    mov rdi, rsp
    mov esi, 12
    mov eax, LINUX_SYS_GETCWD
    syscall
    cmp eax, 12
    jne .bad_growth
    mov rdi, rsp
    lea rsi, [rel .cwd_expected]
    mov ecx, 12
    cld
    repe cmpsb
    jne .bad_growth
    mov edi, r13d
    mov eax, LINUX_SYS_FCHDIR
    syscall
    test eax, eax
    jnz .bad_growth
.growth_done:
    ; M406: create a root child so lost+found's link count still identifies
    ; the separate nested-payload test fixture.
    lea rdi, [rel .mkdir_path]
    mov esi, 0o755
    mov eax, LINUX_SYS_MKDIR
    syscall
    test eax, eax
    jnz .bad_growth
    lea rdi, [rel .mkdir_path]
    mov esi, 0o755
    mov eax, LINUX_SYS_MKDIR
    syscall
    cmp rax, -LINUX_EEXIST
    jne .bad_growth
    lea rdi, [rel .mkdir_path]
    mov rsi, rsp
    mov eax, LINUX_SYS_STAT
    syscall
    test eax, eax
    jnz .bad_growth
    cmp qword [rsp + 16], 2
    jne .bad_growth
    mov eax, [rsp + 24]
    and eax, 0o170000
    cmp eax, 0o040000
    jne .bad_growth
    ; M407: detach the empty test directory and verify path disappearance.
    lea rdi, [rel .mkdir_path]
    mov eax, LINUX_SYS_RMDIR
    syscall
    test eax, eax
    jnz .bad_growth
    lea rdi, [rel .mkdir_path]
    mov rsi, rsp
    mov eax, LINUX_SYS_STAT
    syscall
    cmp rax, -LINUX_ENOENT
    jne .bad_growth
    ; M409: 600 cycles of 8 KiB growth exceed the 4 MiB arena without
    ; reuse of detached backing. Also exceeds M408's node-table limit.
    mov r12d, 600
.reuse_loop:
    lea rdi, [rel .mkdir_path]
    mov esi, 0o600
    mov eax, LINUX_SYS_CREAT
    syscall
    test eax, eax
    js .bad_growth
    mov r14d, eax
    mov edi, eax
    mov esi, 8192
    mov eax, LINUX_SYS_FTRUNCATE
    syscall
    test eax, eax
    jnz .bad_growth
    mov edi, r14d
    mov eax, LINUX_SYS_CLOSE
    syscall
    test eax, eax
    jnz .bad_growth
    lea rdi, [rel .mkdir_path]
    mov eax, LINUX_SYS_UNLINK
    syscall
    test eax, eax
    jnz .bad_growth
    dec r12d
    jnz .reuse_loop
    add rsp, 288
    jmp .verify_nested
.bad_growth:
    ud2
.mkdir_path:
    db '/m406', 0
    times (ELF64_BOOTSTRAP_TEST_TEXT_FILE_SIZE - ($ - kernel_elf64_test_image - 0x1000)) db 0
kernel_elf64_test_image_end:
