; Validate the complete, immutable boot cache before exposing directory data.
BITS 64
DEFAULT REL
%include "include/ext4_info.inc"

SECTION .text
GLOBAL ext4_validate_directory
GLOBAL ext4_directory_stream_lookup

; M504: arithmetic effect is proved in formal/ProjectAssembly/Ext4Assembly.lean.
; The native fixture invokes this same macro as the production validator.
%macro EXT4_REMAINING_IN_BLOCK 5
    lea %1, [%2 - 1]
    and %1, %3
    mov %4, %2
    sub %4, %1
    mov %1, %5
    sub %1, %3
    cmp %4, %1
    cmova %4, %1
%endmacro

; M505: the byte-layout proof is in formal/ProjectAssembly/Ext4AssemblyHeader.lean.
; It is shared by the production validator and its native test entry point.
%macro EXT4_DECODE_NAME_LENGTH 1
    movzx eax, byte [r11 + 6]
    test r8d, r8d
    jnz %%done
    cmp byte [r11 + 7], 0
    je %%done
    cmp dword [r11], 0
    jne %1
    cmp dword [r11 + 4], 0xDE00000C
    jne %1
    cmp ebx, 12
    jne %1
%%done:
%endmacro

; M506: record-length guards are modelled in
; formal/ProjectAssembly/Ext4AssemblyRecordLength.lean.
%macro EXT4_VALIDATE_DIRENT_LENGTH 1
    movzx r12d, word [r11 + 4]
    cmp r12d, 8
    jb %1
    test r12d, 3
    jnz %1
    cmp r12d, ebx
    ja %1
    lea ebx, [rax + 8]
    cmp ebx, r12d
    ja %1
%endmacro

; M507: the reverse name-byte scan is modelled in
; formal/ProjectAssembly/Ext4AssemblyNameBytes.lean.
%macro EXT4_VALIDATE_NAME_BYTES 2
    test eax, eax
    jz %1
%%loop:
    dec eax
    cmp byte [r11 + rax + %2], 0
    je %1
    cmp byte [r11 + rax + %2], '/'
    je %1
    test eax, eax
    jnz %%loop
%endmacro

; M508: active inode/file-type bounds are modelled in
; formal/ProjectAssembly/Ext4AssemblyActiveMetadata.lean.
%macro EXT4_VALIDATE_ACTIVE_DIRENT_METADATA 1
    cmp dword [r11], ecx
    ja %1
    cmp byte [r11 + 7], 7
    ja %1
%endmacro

; RDI=cache, RSI=valid bytes, EDX=block size, ECX=inode count,
; R8D=FILETYPE flag, R9=requested byte cookie (including EOF).
; EAX=0 valid, 1 malformed, 2 valid directory but invalid cookie.
; M503 specification: formal/ProjectAssembly/Ext4Dirent.lean.
; Keep record layout, legacy checksum-tail handling, block bounds, complete
; scan semantics, and cursor results synchronized with that specification.
; This is a specification cross-reference, not an assembly refinement proof.
ext4_validate_directory:
ext4_validate_directory_impl:
    test rdi, rdi
    jz .invalid
    cmp edx, 1024
    jb .invalid
    cmp edx, 4096
    ja .invalid
    lea eax, [rdx - 1]
    test edx, eax
    jnz .invalid
    cmp rsi, EXT4_CACHE_BYTES
    ja .invalid
    ; The caller owns the contiguous buffer; reject wrapping end addresses.
    mov rax, rdi
    add rax, rsi
    jc .invalid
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
    EXT4_REMAINING_IN_BLOCK eax, edx, r10d, ebx, esi
    cmp ebx, 8
    jb .bad
    lea r11, [rdi + r10]
    EXT4_DECODE_NAME_LENGTH .bad
    EXT4_VALIDATE_DIRENT_LENGTH .bad
.name:
    cmp dword [r11], 0
    je .next
    EXT4_VALIDATE_ACTIVE_DIRENT_METADATA .bad
    EXT4_VALIDATE_NAME_BYTES .bad, 8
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


%ifdef EXT4_TEST
GLOBAL ext4_test_remaining_in_block
; SysV test ABI: RDI=directory size, RSI=block size, RDX=record offset.
; Preconditions match ext4_validate_directory's validated geometry and bounds.
ext4_test_remaining_in_block:
    push rbx
    mov ecx, esi
    mov esi, edi
    mov r10d, edx
    mov edx, ecx
    EXT4_REMAINING_IN_BLOCK eax, edx, r10d, ebx, esi
    mov eax, ebx
    pop rbx
    ret
GLOBAL ext4_test_decode_name_length
; SysV test ABI: RDI=8-byte header, ESI=FILETYPE flag, EDX=bytes remaining,
; RCX=pointer to output name length. EAX=0 accepted, 1 rejected.
ext4_test_decode_name_length:
    push rbx
    mov r11, rdi
    mov r8d, esi
    mov ebx, edx
    mov r9, rcx
    EXT4_DECODE_NAME_LENGTH .bad
    mov [r9], eax
    xor eax, eax
    pop rbx
    ret
.bad:
    mov eax, 1
    pop rbx
    ret
GLOBAL ext4_test_validate_dirent_length
; SysV test ABI: RDI=8-byte header, ESI=decoded name length, EDX=remaining
; bytes, RCX=pointer to output rec_len. EAX=0 accepted, 1 rejected.
ext4_test_validate_dirent_length:
    push rbx
    push r12
    mov r11, rdi
    mov eax, esi
    mov ebx, edx
    mov r9, rcx
    EXT4_VALIDATE_DIRENT_LENGTH .bad
    mov [r9], r12d
    xor eax, eax
    pop r12
    pop rbx
    ret
.bad:
    mov eax, 1
    pop r12
    pop rbx
    ret
GLOBAL ext4_test_validate_name_bytes
; SysV test ABI: RDI=name-byte buffer, ESI=length. EAX=0 valid, 1 invalid.
ext4_test_validate_name_bytes:
    mov r11, rdi
    mov eax, esi
    EXT4_VALIDATE_NAME_BYTES .bad, 0
    xor eax, eax
    ret
.bad:
    mov eax, 1
    ret
GLOBAL ext4_test_validate_active_metadata
; SysV test ABI: RDI=8-byte dirent header, ESI=inode_count.
; EAX=0 accepted, 1 rejected. The production parser skips inode==0 before
; invoking this upper-bound macro.
ext4_test_validate_active_metadata:
    mov r11, rdi
    mov ecx, esi
    EXT4_VALIDATE_ACTIVE_DIRENT_METADATA .bad
    xor eax, eax
    ret
.bad:
    mov eax, 1
    ret
%endif

; RDI=directory inode, RSI=name, EDX=name length, RCX=stream context.
; RAX=unsigned inode (first match), 0 miss, -1 geometry/mapping,
; -2 transfer, -3 malformed records. No partial result is published.
ext4_directory_stream_lookup:
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 32
    test rdi, rdi
    jz .mapping
    test rsi, rsi
    jz .mapping
    test rcx, rcx
    jz .mapping
    test edx, edx
    jz .mapping
    cmp edx, 255
    ja .mapping
    mov r12, rdi
    mov r13, rsi
    mov r14, rcx
    mov [rsp + 16], edx
    mov r15, [r14 + EXT4_DIRECTORY_STREAM.scratch]
    test r15, r15
    jz .mapping
    test r15d, 4095
    jnz .mapping
    cmp qword [r14 + EXT4_DIRECTORY_STREAM.read_block], 0
    je .mapping
    cmp dword [r14 + EXT4_DIRECTORY_STREAM.has_filetype], 1
    ja .mapping
    mov ebp, [r14 + EXT4_DIRECTORY_STREAM.block_size]
    cmp ebp, 1024
    jb .mapping
    cmp ebp, 4096
    ja .mapping
    lea eax, [rbp - 1]
    test eax, ebp
    jnz .mapping
    movzx edx, word [r12 + EXT4_INODE_MODE]
    and edx, EXT4_S_IFMT
    cmp edx, EXT4_S_IFDIR
    jne .mapping
    cmp dword [r12 + EXT4_INODE_SIZE_HI], 0
    jne .mapping
    mov edx, [r12 + EXT4_INODE_SIZE_LO]
    test edx, edx
    jz .mapping
    test edx, eax
    jnz .mapping
    mov eax, edx
    xor edx, edx
    div ebp
    mov [rsp + 4], eax
    mov dword [rsp], 0
    mov dword [rsp + 8], 0
.block:
    mov rdi, r12
    mov esi, [rsp]
    mov rdx, r15
    call [r14 + EXT4_DIRECTORY_STREAM.read_block]
    test eax, eax
    js .io
    jnz .mapping
    mov rdi, r15
    mov esi, ebp
    mov edx, ebp
    mov ecx, [r14 + EXT4_DIRECTORY_STREAM.inode_count]
    mov r8d, [r14 + EXT4_DIRECTORY_STREAM.has_filetype]
    xor r9d, r9d
    call ext4_validate_directory_impl
    test eax, eax
    jnz .malformed
    cmp dword [rsp + 8], 0
    jne .next_block
    mov r8, r15
    lea r9, [r15 + rbp]
.record:
    cmp r8, r9
    jae .next_block
    cmp dword [r8], 0
    je .next_record
    movzx ecx, byte [r8 + 6]
    cmp ecx, [rsp + 16]
    jne .next_record
    lea rsi, [r8 + 8]
    mov rdi, r13
    cld
    repe cmpsb
    jne .next_record
    mov eax, [r8]
    mov [rsp + 8], eax
    jmp .next_block
.next_record:
    movzx eax, word [r8 + 4]
    add r8, rax
    jmp .record
.next_block:
    inc dword [rsp]
    mov eax, [rsp]
    cmp eax, [rsp + 4]
    jb .block
    mov eax, [rsp + 8]
    jmp .done
.mapping:
    mov rax, -1
    jmp .done
.io:
    mov rax, -2
    jmp .done
.malformed:
    mov rax, -3
.done:
    add rsp, 32
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    ret
