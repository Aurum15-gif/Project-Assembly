; Bounded ext4 logical-to-physical block lookup for the bootstrap reader.
bits 64
default rel

%include "include/ext4_info.inc"

global ext4_map_extent_block

; A single scratch page suffices because all keys and child addresses in the
; current node are checked before following an index. Only the BSP uses it.
%define WALK_READ        0
%define WALK_BLOCKS      8
%define WALK_CAPACITY   16
%define WALK_VISITED    20
%define WALK_PATH       24
%define WALK_BYTES      64
%if WALK_PATH + 8 * EXT4_EXTENT_MAX_DEPTH > WALK_BYTES
    %error "extent path must fit the walk frame"
%endif

section .text progbits alloc exec nowrite align=16

; RDI = inode, RSI = logical block, RDX = filesystem block count,
; ECX = block size, R8 = read_block(RDI=page, RSI=physical block).
; The callback must fill one block and return EAX=0, or return nonzero.
; RBX carries the caller's NVMe BAR through to the callback unchanged.
; RAX = physical block, 0 for a hole, -1 for invalid metadata or I/O failure.
ext4_map_extent_block:
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, WALK_BYTES
    test rdi, rdi
    jz .bad
    test dword [rdi + EXT4_INODE_FLAGS], EXT4_EXTENTS_FL
    jz .bad
    mov r12d, esi
    cmp rsi, r12
    jne .bad
    test rdx, rdx
    jz .bad
    mov [rsp + WALK_BLOCKS], rdx
    mov [rsp + WALK_READ], r8
    mov dword [rsp + WALK_VISITED], 0
    cmp ecx, 1024
    jb .bad
    cmp ecx, 4096
    ja .bad
    lea eax, [rcx - 1]
    test eax, ecx
    jnz .bad
    lea eax, [rcx - EXT4_EXT_HEADER_SIZE]
    xor edx, edx
    mov ecx, EXT4_EXTENT_SIZE
    div ecx
    mov [rsp + WALK_CAPACITY], eax

    add rdi, EXT4_INODE_BLOCK
    mov ebp, EXT4_EXTENT_ROOT_MAX
    movzx r15d, word [rdi + 6]              ; expected depth
    cmp r15d, EXT4_EXTENT_MAX_DEPTH
    ja .bad
    xor r13d, r13d                          ; inclusive subtree start
    mov r14, 0x100000000                    ; exclusive end (may exceed u32)
.node:
    cmp word [rdi], EXT4_EXT_MAGIC
    jne .bad
    cmp [rdi + 6], r15w
    jne .bad
    movzx eax, word [rdi + 4]               ; eh_max
    test eax, eax
    jz .bad
    cmp eax, ebp
    ja .bad
    movzx r11d, word [rdi + 2]              ; eh_entries
    cmp r11d, eax
    ja .bad
    add rdi, EXT4_EXT_HEADER_SIZE
    test r11d, r11d
    jnz .nonempty
    ; Only the inline depth-zero tree can be empty.
    or r15d, [rsp + WALK_VISITED]
    jnz .bad
    jmp .hole
.nonempty:
    cmp dword [rsp + WALK_VISITED], 0
    je .first
    cmp [rdi], r13d                         ; child must match parent key
    jne .bad
.first:
    mov r8, r13                             ; minimum next logical key
    test r15d, r15d
    jz .leaf
    cmp qword [rsp + WALK_READ], 0
    je .bad
    mov rbp, rdi                            ; start of this index
    xor r9d, r9d                            ; child addresses seen, modulo 64
    xor esi, esi                            ; selected child, 0 if before first key
    mov r10, r14                            ; selected child's exclusive bound
.index:
    mov edx, [rdi]                          ; ei_block
    cmp rdx, r8
    jb .bad
    cmp rdx, r14
    jae .bad
    lea r8, [rdx + 1]                       ; keys strictly increase
    movzx eax, word [rdi + 8]               ; ei_leaf_hi
    shl rax, 32
    mov ecx, [rdi + 4]                      ; ei_leaf_lo
    or rax, rcx
    jz .bad
    cmp rax, [rsp + WALK_BLOCKS]
    jae .bad
    ; Two distinct keys cannot both equal the first key of one child.
    ; Scan prior entries only on a bitmap collision and compare all 48 bits.
    bts r9, rax
    jnc .unique
    mov rdx, rbp
.sibling:
    cmp rdx, rdi
    je .unique
    cmp [rdx + 4], eax
    jne .next_sibling
    movzx ecx, word [rdx + 8]
    cmp [rdi + 8], cx
    je .bad
.next_sibling:
    add rdx, EXT4_EXTENT_SIZE
    jmp .sibling
.unique:
    mov ecx, [rsp + WALK_VISITED]
.check_path:
    test ecx, ecx
    jz .choose
    dec ecx
    cmp rax, [rsp + WALK_PATH + rcx * 8]
    je .bad
    jmp .check_path
.choose:
    mov edx, [rdi]
    cmp rdx, r12
    ja .right
    mov r13, rdx                            ; last key <= request
    mov rsi, rax
    jmp .next_index
.right:
    cmp rdx, r10
    cmovb r10, rdx                          ; first key > request
.next_index:
    add rdi, EXT4_EXTENT_SIZE
    dec r11d
    jnz .index

    test rsi, rsi
    jz .hole
    mov r14, r10
    mov ecx, [rsp + WALK_VISITED]
    mov [rsp + WALK_PATH + rcx * 8], rsi
    inc dword [rsp + WALK_VISITED]
    dec r15d                                ; one read per level, at most five
    lea rdi, [rel ext4_extent_scratch]
    call [rsp + WALK_READ]
    test eax, eax
    jnz .bad
    lea rdi, [rel ext4_extent_scratch]
    mov ebp, [rsp + WALK_CAPACITY]
    jmp .node

.leaf:
    xor r9d, r9d                            ; keep match until entire leaf passes
.extent:
    mov eax, [rdi]                          ; ee_block
    cmp rax, r8
    jb .bad
    movzx ecx, word [rdi + 4]               ; ee_len
    test ecx, ecx
    jz .bad
    cmp ecx, EXT4_EXTENT_INITIALIZED_MAX
    ja .bad                                 ; unwritten extents unsupported
    lea r8, [rax + rcx]
    cmp r8, r14
    ja .bad                                 ; cannot spill into next subtree
    movzx edx, word [rdi + 6]               ; ee_start_hi
    shl rdx, 32
    mov esi, [rdi + 8]                      ; ee_start_lo
    or rdx, rsi
    jz .bad
    lea rsi, [rdx + rcx]                    ; physical end fits u64 by construction
    cmp rsi, [rsp + WALK_BLOCKS]
    ja .bad
    lea r10, [rsi - 1]
    shr r10, 48
    jnz .bad
    mov ecx, [rsp + WALK_VISITED]
.check_data:
    test ecx, ecx
    jz .match
    dec ecx
    mov r10, [rsp + WALK_PATH + rcx * 8]
    cmp r10, rdx
    jb .check_data
    cmp r10, rsi
    jb .bad                                 ; data may not alias a visited node
    jmp .check_data
.match:
    cmp r12, rax
    jb .next_extent
    cmp r12, r8
    jae .next_extent
    mov r9, r12
    sub r9, rax
    add r9, rdx
.next_extent:
    add rdi, EXT4_EXTENT_SIZE
    dec r11d
    jnz .extent
    mov rax, r9
    jmp .done
.hole:
    xor eax, eax
    jmp .done
.bad:
    mov rax, -1
.done:
    add rsp, WALK_BYTES
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    ret

section .bss nobits alloc noexec write align=4096
ext4_extent_scratch:
    resb 4096
