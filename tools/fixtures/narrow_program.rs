//! A small 32-bit program as the bytes of its file. It checks system calls whose records
//! differ from those of 64-bit programs, and then starts BusyBox's `true`. A check that
//! fails ends it with the number in EDI.

core::arch::global_asm!(
    r#"
    .section .rodata.narrow_program, "a"
    .globl narrow_program
    .globl narrow_program_end
    .balign 4
narrow_program:
    .byte 0x7f, 0x45, 0x4c, 0x46, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0
    .short 2, 3
    .long 1, (2f - narrow_program) + 0x10000000, 1f - narrow_program, 0, 0
    .short 52, 32, 2, 0, 0, 0
1:
    .long 1, 0, 0x10000000, 0x10000000, narrow_program_end - narrow_program, narrow_program_end - narrow_program, 5, 0x1000
    // Memory for its records.
    .long 1, 0, 0x10010000, 0x10010000, 0, 0x1000, 6, 0x1000

    .code32
2:
    mov ebp, 0x10010000
    mov edi, 1
    cmp dword ptr [esp], 2
    jne 9f
    mov eax, [esp + 8]
    cmp byte ptr [eax], 0x6e
    jne 9f

    // set_thread_area, and a word that GS leads to
    inc edi
    mov dword ptr [ebp], -1
    lea eax, [ebp + 0x100]
    mov dword ptr [eax], 0x1234
    mov [ebp + 4], eax
    mov dword ptr [ebp + 8], 0xfffff
    mov dword ptr [ebp + 12], 0x51
    mov ebx, ebp
    mov eax, 243
    int 0x80
    test eax, eax
    jnz 9f
    mov eax, [ebp]
    lea eax, [eax * 8 + 3]
    mov gs, eax
    cmp dword ptr gs:[0], 0x1234
    jne 9f

    // nanosleep, clock_gettime
    inc edi
    mov dword ptr [ebp + 16], 0
    mov dword ptr [ebp + 20], 1000000
    lea ebx, [ebp + 16]
    xor ecx, ecx
    mov eax, 162
    int 0x80
    test eax, eax
    jnz 9f
    mov ebx, 1
    lea ecx, [ebp + 16]
    mov eax, 265
    int 0x80
    test eax, eax
    jnz 9f
    cmp dword ptr [ebp + 20], 1000000000
    jae 9f

    // rt_sigaction and kill
    inc edi
    call .Lnarrow_base
.Lnarrow_base:
    pop esi
    lea eax, [esi + INFORMED_HANDLER]
    mov [ebp + 32], eax
    mov dword ptr [ebp + 36], 0x04000004
    lea eax, [esi + INFORMED_RETURN]
    mov [ebp + 40], eax
    mov ebx, 10
    lea ecx, [ebp + 32]
    xor edx, edx
    push esi
    mov esi, 8
    mov eax, 174
    int 0x80
    mov ebx, 4
    mov eax, 174
    int 0x80
    pop esi
    mov eax, 20
    int 0x80
    mov ebx, eax
    mov ecx, 10
    mov eax, 37
    int 0x80
    test eax, eax
    jnz 9f
    cmp dword ptr [ebp + 64], 10
    jne 9f
    cmp dword ptr gs:[0], 0x1234
    jne 9f

    // The handler skips what no 32-bit program may use here.
    inc edi
    ud2
    cmp dword ptr [ebp + 64], 4
    jne 9f
    mov dword ptr [ebp + 64], 0
    syscall
    cmp dword ptr [ebp + 64], 4
    jne 9f

    // timer_create, timer_settime, timer_gettime and timer_delete
    inc edi
    mov dword ptr [ebp + 64], 0
    mov dword ptr [ebp + 32], 7
    mov dword ptr [ebp + 36], 10
    mov dword ptr [ebp + 40], 0
    mov dword ptr [ebp + 44], 0
    mov ebx, 1
    lea ecx, [ebp + 32]
    lea edx, [ebp + 48]
    mov eax, 259
    int 0x80
    test eax, eax
    jnz 9f
    mov dword ptr [ebp + 16], 100
    mov dword ptr [ebp + 20], 0
    mov dword ptr [ebp + 24], 0
    mov dword ptr [ebp + 28], 1000000
    push esi
    mov ebx, [ebp + 48]
    xor ecx, ecx
    lea edx, [ebp + 16]
    xor esi, esi
    mov eax, 260
    int 0x80
    pop esi
    test eax, eax
    jnz 9f
3:
    mov eax, 158
    int 0x80
    cmp dword ptr [ebp + 64], 10
    jne 3b
    lea ecx, [ebp + 16]
    mov eax, 261
    int 0x80
    test eax, eax
    jnz 9f
    cmp dword ptr [ebp + 16], 100
    jne 9f
    cmp dword ptr [ebp + 24], 99
    jne 9f
    mov eax, 263
    int 0x80
    test eax, eax
    jnz 9f

    // sigaction, whose handler finds another frame
    inc edi
    lea eax, [esi + PLAIN_HANDLER]
    mov [ebp + 32], eax
    mov dword ptr [ebp + 36], 0
    mov dword ptr [ebp + 40], 0x04000000
    lea eax, [esi + PLAIN_RETURN]
    mov [ebp + 44], eax
    mov ebx, 12
    lea ecx, [ebp + 32]
    xor edx, edx
    mov eax, 67
    int 0x80
    mov eax, 20
    int 0x80
    mov ebx, eax
    mov ecx, 12
    mov eax, 37
    int 0x80
    test eax, eax
    jnz 9f
    cmp dword ptr [ebp + 64], 12
    jne 9f

    // mmap2, and a thread with its own GS on that memory
    inc edi
    push esi
    push edi
    push ebp
    xor ebx, ebx
    mov ecx, 0x4000
    mov edx, 3
    mov esi, 0x22
    mov edi, -1
    xor ebp, ebp
    mov eax, 192
    int 0x80
    pop ebp
    pop edi
    pop esi
    cmp eax, 0xfffff000
    ja 9f
    inc edi
    mov dword ptr [eax], 0x5678
    mov [ebp + 4], eax
    lea ecx, [eax + 0x4000]
    mov dword ptr [ebp + 68], 1
    push esi
    push edi
    // The flags of `pthread_create`.
    mov ebx, 0x3d0f00
    lea edx, [ebp + 76]
    mov esi, ebp
    lea edi, [ebp + 68]
    mov eax, 120
    int 0x80
    test eax, eax
    jz 4f
    pop edi
    pop esi
    js 9f
    inc edi
    // Wait until the kernel has cleared the word.
2:
    mov edx, [ebp + 68]
    test edx, edx
    jz 2f
    push esi
    lea ebx, [ebp + 68]
    xor ecx, ecx
    xor esi, esi
    mov eax, 240
    int 0x80
    pop esi
    jmp 2b
2:
    cmp dword ptr [ebp + 72], 0x5678
    jne 9f
    inc edi
    cmp dword ptr gs:[0], 0x1234
    jne 9f

    // socketpair, and the time limit of a read
    inc edi
    push esi
    push edi
    mov ebx, 1
    mov ecx, 1
    xor edx, edx
    lea esi, [ebp + 96]
    mov eax, 360
    int 0x80
    test eax, eax
    jnz 8f
    mov dword ptr [ebp + 104], 0
    mov dword ptr [ebp + 108], 20000
    mov ebx, [ebp + 96]
    mov edx, 20
    lea esi, [ebp + 104]
    mov edi, 8
    mov eax, 366
    int 0x80
    test eax, eax
    jnz 8f
    mov dword ptr [ebp + 108], 0
    mov [ebp + 112], edi
    lea edi, [ebp + 112]
    mov eax, 365
    int 0x80
    test eax, eax
    jnz 8f
    cmp dword ptr [ebp + 108], 20000
    jne 8f
    lea ecx, [ebp + 104]
    mov edx, 1
    mov eax, 3
    int 0x80
    cmp eax, -11
    jne 8f

    // sendfile with a short offset
    mov esi, [esp + 4]
    lea ebx, [esi + NEXT_PROGRAM]
    xor ecx, ecx
    mov eax, 5
    int 0x80
    test eax, eax
    js 8f
    mov ecx, eax
    mov dword ptr [ebp + 104], 1
    mov dword ptr [ebp + 108], 0x5678
    mov ebx, [ebp + 96]
    lea edx, [ebp + 104]
    mov esi, 3
    mov eax, 187
    int 0x80
    cmp eax, 3
    jne 8f
    cmp dword ptr [ebp + 104], 4
    jne 8f
    cmp dword ptr [ebp + 108], 0x5678
    jne 8f
    mov ebx, [ebp + 100]
    lea ecx, [ebp + 104]
    mov edx, 4
    mov eax, 3
    int 0x80
    cmp eax, 3
    jne 8f
    // What follows the first byte of an ELF file.
    cmp dword ptr [ebp + 104], 0x00464c45
    jne 8f
    pop edi
    pop esi
    jmp 2f
8:
    pop edi
    jmp 9f
2:

    // execve
    inc edi
    lea ebx, [esi + NEXT_PROGRAM]
    mov [ebp + 80], ebx
    lea eax, [ebx + 13]
    mov [ebp + 84], eax
    mov dword ptr [ebp + 88], 0
    lea ecx, [ebp + 80]
    xor edx, edx
    mov eax, 11
    int 0x80
9:
    mov ebx, edi
    mov eax, 252
    int 0x80
    .set NEXT_PROGRAM, . - .Lnarrow_base
    .asciz "/bin/busybox"
    .asciz "true"

4:  // the thread
    mov eax, gs:[0]
    mov [ebp + 72], eax
    xor ebx, ebx
    mov eax, 1
    int 0x80

    .set INFORMED_HANDLER, . - .Lnarrow_base
    // the handler of rt_sigaction
    mov eax, [esp + 8]
    mov eax, [eax]
    cmp eax, [esp + 4]
    jne 2f
    mov [0x10010040], eax
    cmp eax, 4
    jne 2f
    mov eax, [esp + 12]
    add dword ptr [eax + 76], 2
2:
    // The kernel gives the registers back.
    mov ebx, 0
    mov gs, ebx
    ret
    .set INFORMED_RETURN, . - .Lnarrow_base
    mov eax, 173
    int 0x80

    .set PLAIN_HANDLER, . - .Lnarrow_base
    // the handler of sigaction
    mov eax, [esp + 4]
    mov [0x10010040], eax
    ret
    .set PLAIN_RETURN, . - .Lnarrow_base
    pop eax
    mov eax, 119
    int 0x80
narrow_program_end:
    .code64
    .text
"#
);

extern "C" {
    static narrow_program: u8;
    static narrow_program_end: u8;
}

pub fn file() -> &'static [u8] {
    // SAFETY: the two names are the start and the end of the bytes above.
    unsafe {
        let start = &raw const narrow_program;
        core::slice::from_raw_parts(start, (&raw const narrow_program_end).offset_from(start) as usize)
    }
}
