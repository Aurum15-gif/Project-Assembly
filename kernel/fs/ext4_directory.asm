; Validate the complete, immutable boot cache before exposing directory data.
BITS 64
DEFAULT REL
%include "include/ext4_info.inc"

SECTION .text
GLOBAL ext4_validate_directory

; RDI=cache, RSI=valid bytes, EDX=block size, ECX=inode count,
; R8D=FILETYPE flag, R9=requested byte cookie (including EOF).
; EAX=0 valid, 1 malformed, 2 valid directory but invalid cookie.
ext4_validate_directory:
    test rdi, rdi
    jz .invalid
    cmp edx, 1024
    jb .invalid
    cmp edx, 4096
    ja .invalid
    lea eax, [rdx - 1]
    test edx, eax
    jnz .invalid
    imul eax, edx, EXT4_DIRECTORY_MAX_BLOCKS
    cmp rsi, rax
    ja .invalid
    cmp r8d, 1
    ja .invalid
    push rbx
    push rbp
    push r12
    mov ebp, 2
    xor r10d, r10d
.record:
    cmp r10, r9
    jne .check_end
    xor ebp, ebp
.check_end:
    cmp r10, rsi
    je .done
    ; Each block has its own record chain, even when the next block
    ; happens to be contiguous in the cache.
    lea eax, [rdx - 1]
    and eax, r10d
    mov ebx, edx
    sub ebx, eax
    mov eax, esi
    sub eax, r10d
    cmp ebx, eax
    cmova ebx, eax
    cmp ebx, 8
    jb .bad
    lea r11, [rdi + r10]
    movzx r12d, word [r11 + 4]
    cmp r12d, 8
    jb .bad
    test r12d, 3
    jnz .bad
    cmp r12d, ebx
    ja .bad
    movzx eax, byte [r11 + 6]
    test r8d, r8d
    jnz .name
    cmp byte [r11 + 7], 0             ; legacy 16-bit name length
    je .name
    ; Metadata checksum tail is a fake, deleted record in either format.
    cmp dword [r11], 0
    jne .bad
    cmp dword [r11 + 4], 0xDE00000C
    jne .bad
    cmp ebx, 12
    jne .bad
.name:
    lea ebx, [rax + 8]
    cmp ebx, r12d
    ja .bad
    cmp dword [r11], 0
    je .next
    cmp [r11], ecx
    ja .bad
    cmp byte [r11 + 7], 7
    ja .bad
    test eax, eax
    jz .bad
.name_byte:
    dec eax
    cmp byte [r11 + rax + 8], 0
    je .bad
    cmp byte [r11 + rax + 8], '/'
    je .bad
    test eax, eax
    jnz .name_byte
.next:
    add r10d, r12d
    jmp .record
.bad:
    mov ebp, 1
.done:
    mov eax, ebp
    pop r12
    pop rbp
    pop rbx
    ret
.invalid:
    mov eax, 1
    ret
