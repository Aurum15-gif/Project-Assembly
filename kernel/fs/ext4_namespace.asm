; Read-only, bounded ext4 snapshot for the bootstrap user process.
bits 64
default rel

%include "include/ext4_info.inc"

extern ext4_validate_directory
global ext4_namespace_find
global ext4_namespace_build

section .text progbits alloc exec nowrite align=16

; RDI=namespace, ESI=inode. RAX=stable row address or zero.
ext4_namespace_find:
    mov ecx, [rdi + EXT4_NAMESPACE.count]
    cmp ecx, EXT4_CACHE_MAX_NODES
    ja .miss
    lea rax, [rdi + EXT4_NAMESPACE.nodes]
.scan:
    test ecx, ecx
    jz .miss
    cmp [rax + EXT4_NODE.inode], esi
    je .found
    add rax, EXT4_NODE_size
    dec ecx
    jmp .scan
.miss:
    xor eax, eax
.found:
    ret

; RDI=private namespace with geometry, arena and two synchronous callbacks:
;   read_inode(EDI=ino) -> RAX=inode, valid until next read_inode, or NULL
;   copy_block(RDI=inode, ESI=logical, RDX=destination) -> EAX=0 mapped,
;     1 hole (destination untouched), other value on failure.
; Process the queue breadth first. Publish only on success. EAX=0 success,
; 1 bad geometry, 2 inode, 3 capacity, 4 data, 5 directory, 6 link.
ext4_namespace_build:
    push rbx
    push r12
    push r13
    push r14
    push r15
    mov r12, rdi
    mov dword [r12 + EXT4_NAMESPACE.count], 0
    mov dword [r12 + EXT4_NAMESPACE.used], 0
    cmp qword [r12 + EXT4_NAMESPACE.arena], 0
    je .geometry
    mov eax, [r12 + EXT4_NAMESPACE.capacity]
    cmp eax, EXT4_CACHE_BYTES
    ja .geometry
    add rax, [r12 + EXT4_NAMESPACE.arena]
    jc .geometry
    mov r15d, [r12 + EXT4_NAMESPACE.block_size]
    cmp r15d, 1024
    jb .geometry
    cmp r15d, 4096
    ja .geometry
    lea eax, [r15 - 1]
    test r15d, eax
    jnz .geometry
    cmp dword [r12 + EXT4_NAMESPACE.inode_count], EXT4_ROOT_INODE
    jb .geometry
    cmp dword [r12 + EXT4_NAMESPACE.has_filetype], 1
    ja .geometry
    cmp qword [r12 + EXT4_NAMESPACE.read_inode], 0
    je .geometry
    cmp qword [r12 + EXT4_NAMESPACE.copy_block], 0
    je .geometry
    lea r13, [r12 + EXT4_NAMESPACE.nodes]
    mov rdi, r13
    xor eax, eax
    mov ecx, EXT4_CACHE_MAX_NODES * EXT4_NODE_size / 8
    cld
    rep stosq
    mov dword [r13 + EXT4_NODE.inode], EXT4_ROOT_INODE
    mov [r13 + EXT4_NODE.parent], r13
    mov dword [r13 + EXT4_NODE.kind], 2
    mov dword [r13 + EXT4_NODE.references], 1
    mov dword [r12 + EXT4_NAMESPACE.count], 1
    xor ebx, ebx
.populate:
    mov edi, [r13 + EXT4_NODE.inode]
    call [r12 + EXT4_NAMESPACE.read_inode]
    test rax, rax
    jz .inode
    mov r14, rax
    movzx eax, word [r14 + EXT4_INODE_MODE]
    mov [r13 + EXT4_NODE.mode], eax
    and eax, EXT4_S_IFMT
    mov edx, 1
    cmp eax, EXT4_S_IFREG
    je .check_kind
    mov edx, 7
    cmp eax, EXT4_S_IFLNK
    je .check_kind
    cmp eax, EXT4_S_IFDIR
    jne .inode
    cmp dword [r13 + EXT4_NODE.references], 1
    jne .directory
    mov edx, 2
.check_kind:
    cmp dword [r13 + EXT4_NODE.kind], 0
    je .kind
    cmp [r13 + EXT4_NODE.kind], edx
    jne .inode
.kind:
    mov [r13 + EXT4_NODE.kind], edx
    movzx eax, word [r14 + EXT4_INODE_LINKS]
    test eax, eax
    jz .inode
    mov [r13 + EXT4_NODE.nlink], eax
    movzx eax, word [r14 + EXT4_INODE_UID_HI]
    shl eax, 16
    mov ax, [r14 + EXT4_INODE_UID_LO]
    mov [r13 + EXT4_NODE.uid], eax
    movzx eax, word [r14 + EXT4_INODE_GID_HI]
    shl eax, 16
    mov ax, [r14 + EXT4_INODE_GID_LO]
    mov [r13 + EXT4_NODE.gid], eax
    movzx eax, word [r14 + EXT4_INODE_BLOCKS_HI]
    shl rax, 32
    mov ecx, [r14 + EXT4_INODE_BLOCKS_LO]
    or rax, rcx
    test dword [r14 + EXT4_INODE_FLAGS], EXT4_INODE_HUGE_FILE_FL
    jz .blocks
    test dword [r12 + EXT4_NAMESPACE.ro_compat], EXT4_FEATURE_RO_COMPAT_HUGE_FILE
    jz .inode
    imul rax, r15
    shr rax, 9
.blocks:
    mov [r13 + EXT4_NODE.blocks], rax
    cmp dword [r14 + EXT4_INODE_SIZE_HI], 0
    jne .capacity
    mov eax, [r14 + EXT4_INODE_SIZE_LO]
    cmp eax, [r12 + EXT4_NAMESPACE.capacity]
    ja .capacity
    mov [r13 + EXT4_NODE.size], eax
    cmp edx, 2
    jne .reserve
    test eax, eax
    jz .directory
    lea ecx, [r15 - 1]
    test eax, ecx
    jnz .directory
    imul ecx, r15d, EXT4_DIRECTORY_MAX_BLOCKS
    cmp eax, ecx
    ja .directory
.reserve:
    ; Reserve whole filesystem blocks even for a short final read.
    lea ecx, [rax + r15 - 1]
    mov edx, r15d
    neg edx
    and ecx, edx
    mov edx, [r12 + EXT4_NAMESPACE.used]
    add ecx, edx
    cmp ecx, [r12 + EXT4_NAMESPACE.capacity]
    ja .capacity
    mov [r12 + EXT4_NAMESPACE.used], ecx
    add rdx, [r12 + EXT4_NAMESPACE.arena]
    mov [r13 + EXT4_NODE.data], rdx

    mov rdi, r12
    mov rsi, r13
    mov rdx, r14
    call ext4_namespace_copy
    test eax, eax
    jnz .failed
    cmp dword [r13 + EXT4_NODE.kind], 2
    jne .next
    mov rdi, r12
    mov rsi, r13
    call ext4_namespace_queue
    test eax, eax
    jnz .failed
.next:
    add r13, EXT4_NODE_size
    inc ebx
    cmp ebx, [r12 + EXT4_NAMESPACE.count]
    jb .populate
    xor eax, eax
    jmp .return
.geometry:
    mov eax, 1
    jmp .failed
.inode:
    mov eax, 2
    jmp .failed
.capacity:
    mov eax, 3
    jmp .failed
.directory:
    mov eax, 5
.failed:
    mov dword [r12 + EXT4_NAMESPACE.count], 0
    mov dword [r12 + EXT4_NAMESPACE.used], 0
.return:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

; RDI=namespace, RSI=row, RDX=source inode.
ext4_namespace_copy:
    push rbx
    push r12
    push r13
    push r14
    push r15
    mov r12, rdi
    mov r13, rsi
    mov r14, rdx
    mov r15, [r13 + EXT4_NODE.data]
    xor ebx, ebx
    cmp dword [r13 + EXT4_NODE.kind], 7
    jne .block
    mov ecx, [r13 + EXT4_NODE.size]
    test ecx, ecx
    jz .bad_link
    cmp ecx, 4096
    jae .bad_link
    cmp qword [r13 + EXT4_NODE.blocks], 0
    jne .block
    cmp ecx, 60
    ja .bad_link
    lea rsi, [r14 + EXT4_INODE_BLOCK]
    mov rdi, r15
    cld
    rep movsb
    jmp .check_link
.block:
    mov eax, ebx
    imul eax, [r12 + EXT4_NAMESPACE.block_size]
    cmp eax, [r13 + EXT4_NODE.size]
    jae .copied
    mov rdi, r14
    mov esi, ebx
    mov rdx, r15
    call [r12 + EXT4_NAMESPACE.copy_block]
    test eax, eax
    jz .advance
    cmp eax, 1
    jne .bad_data
    cmp dword [r13 + EXT4_NODE.kind], 1
    jne .bad_data
    mov rdi, r15
    mov ecx, [r12 + EXT4_NAMESPACE.block_size]
    xor eax, eax
    cld
    rep stosb
.advance:
    mov eax, [r12 + EXT4_NAMESPACE.block_size]
    add r15, rax
    inc ebx
    jmp .block
.copied:
    cmp dword [r13 + EXT4_NODE.kind], 7
    jne .done
.check_link:
    mov rdi, [r13 + EXT4_NODE.data]
    mov ecx, [r13 + EXT4_NODE.size]
    xor eax, eax
    cld
    repne scasb
    je .bad_link
.done:
    xor eax, eax
    jmp .return
.bad_data:
    mov eax, 4
    jmp .return
.bad_link:
    mov eax, 6
.return:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

; RDI=namespace, RSI=directory row. Check dot and dot-dot at the start
; and enqueue each new inode once. Regular hard links share the data.
ext4_namespace_queue:
    push rbx
    push r12
    push r13
    push r14
    push r15
    mov r12, rdi
    mov r13, rsi
    mov r14, [r13 + EXT4_NODE.data]
    mov rdi, r14
    mov esi, [r13 + EXT4_NODE.size]
    lea r15, [r14 + rsi]
    mov edx, [r12 + EXT4_NAMESPACE.block_size]
    mov ecx, [r12 + EXT4_NAMESPACE.inode_count]
    mov r8d, [r12 + EXT4_NAMESPACE.has_filetype]
    xor r9d, r9d
    call ext4_validate_directory
    test eax, eax
    jnz .bad
    cmp byte [r14 + 7], 0
    je .dot
    cmp byte [r14 + 7], 2
    jne .bad
.dot:
    cmp byte [r14 + 6], 1
    jne .bad
    cmp byte [r14 + 8], '.'
    jne .bad
    mov eax, [r13 + EXT4_NODE.inode]
    cmp [r14], eax
    jne .bad
    movzx eax, word [r14 + 4]
    add r14, rax
    cmp r14, r15
    jae .bad
    cmp byte [r14 + 7], 0
    je .parent
    cmp byte [r14 + 7], 2
    jne .bad
.parent:
    cmp byte [r14 + 6], 2
    jne .bad
    cmp word [r14 + 8], '..'
    jne .bad
    mov rax, [r13 + EXT4_NODE.parent]
    mov eax, [rax + EXT4_NODE.inode]
    cmp [r14], eax
    jne .bad
.next:
    movzx eax, word [r14 + 4]
    add r14, rax
    cmp r14, r15
    jae .done
    mov esi, [r14]
    test esi, esi
    jz .next
    cmp byte [r14 + 8], '.'
    jne .child
    cmp byte [r14 + 6], 1
    je .bad
    cmp byte [r14 + 6], 2
    jne .child
    cmp byte [r14 + 9], '.'
    je .bad
.child:
    movzx ebx, byte [r14 + 7]
    mov rdi, r12
    call ext4_namespace_find
    test rax, rax
    jnz .existing
    mov eax, [r12 + EXT4_NAMESPACE.count]
    cmp eax, EXT4_CACHE_MAX_NODES
    jae .capacity
    inc dword [r12 + EXT4_NAMESPACE.count]
    imul eax, eax, EXT4_NODE_size
    lea rax, [r12 + EXT4_NAMESPACE.nodes + rax]
    mov edx, [r14]
    mov [rax + EXT4_NODE.inode], edx
    mov [rax + EXT4_NODE.parent], r13
    mov [rax + EXT4_NODE.entry], r14
    mov [rax + EXT4_NODE.kind], ebx
    mov dword [rax + EXT4_NODE.references], 1
    jmp .next
.existing:
    cmp dword [rax + EXT4_NODE.kind], 2
    je .bad
    cmp ebx, 2
    je .bad
    test ebx, ebx
    jz .alias
    cmp dword [rax + EXT4_NODE.kind], 0
    je .set_kind
    cmp [rax + EXT4_NODE.kind], ebx
    jne .bad
.set_kind:
    mov [rax + EXT4_NODE.kind], ebx
.alias:
    inc dword [rax + EXT4_NODE.references]
    jmp .next
.done:
    xor eax, eax
    jmp .return
.capacity:
    mov eax, 3
    jmp .return
.bad:
    mov eax, 5
.return:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret
