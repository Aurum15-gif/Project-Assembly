; Read-only, bounded ext4 snapshot for the bootstrap user process.
bits 64
default rel

%include "include/ext4_info.inc"

extern ext4_validate_directory
extern ext4_directory_stream_lookup
extern ext4_namespace_find
extern ext4_canonical_entry
extern ext4_original_canonical_entry
global ext4_namespace_build
global ext4_namespace_build_lazy
global ext4_namespace_build_lazy_directories
global ext4_namespace_build_sparse
global ext4_namespace_build_deferred_directories
global ext4_namespace_build_metadata
global ext4_namespace_build_sparse_metadata
global ext4_namespace_build_demand_metadata
global ext4_materialize_original
global ext4_materialize_directory
global ext4_materialize_snapshot_row
global ext4_read_file_range
global ext4_read_original_range
extern ext4_read_uses_disk
extern ext4_directory_uses_disk
extern ext4_original_symlink_target
extern ext4_symlink_metadata_target_valid
extern ext4_original_directory_validate
extern ext4_namespace_lookup
extern ext4_namespace_copy
extern ext4_read_file_range
extern ext4_read_original_range
extern ext4_original_directory_lookup
extern ext4_decode_row_metadata
extern ext4_discover_regular_row
extern ext4_discover_directory_row
extern ext4_discover_symlink_row
extern ext4_namespace_queue
extern ext4_validate_sparse_rows
global ext4_range_scratch
global ext4_range_scratch_end

section .text progbits alloc exec nowrite align=16

ext4_namespace_build:
    xor esi, esi
    jmp ext4_namespace_build_impl
; The kernel mount uses the lazy variant. Keep the eager entry for the
; existing reference-model regression suite and explicit eager clients.
ext4_namespace_build_lazy:
    mov esi, 1
    jmp ext4_namespace_build_impl
; Spare regular rows only for explicitly typed directory records.
ext4_namespace_build_sparse:
    mov esi, 3
    jmp ext4_namespace_build_impl
; Defer directory bytes and regular bytes, retaining complete inode metadata.
ext4_namespace_build_lazy_directories:
    mov esi, 5
    jmp ext4_namespace_build_impl
; Metadata-only directory mount with sparse regular rows.
ext4_namespace_build_deferred_directories:
    mov esi, 7
    jmp ext4_namespace_build_impl
; Retain symlink metadata but validate target bytes in bounded scratch.
ext4_namespace_build_metadata:
    mov esi, 21
    jmp ext4_namespace_build_impl
ext4_namespace_build_sparse_metadata:
    mov esi, 23
    jmp ext4_namespace_build_impl
; M501: root-only metadata mount. Child rows are validated on demand.
; Bits: lazy regular (1), deferred directories (4), demand queue (8),
; deferred symlinks (16). The mount no longer fills the fixed row table.
ext4_namespace_build_demand_metadata:
    mov esi, 29
ext4_namespace_build_impl:
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 16
    mov [rsp], esi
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
    cmp dword [r12 + EXT4_NAMESPACE.inode_size], 128
    jb .geometry
    cmp dword [r12 + EXT4_NAMESPACE.inode_size], r15d
    ja .geometry
    cmp qword [r12 + EXT4_NAMESPACE.read_inode], 0
    je .geometry
    cmp qword [r12 + EXT4_NAMESPACE.copy_block], 0
    je .geometry
    lea r13, [r12 + EXT4_NAMESPACE.nodes]
    mov rdi, r13
    xor eax, eax
    mov ecx, EXT4_CACHE_MAX_NODES * (EXT4_NODE_size + EXT4_NODE_TIMES_SIZE) / 8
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
    mov rdi, r12
    mov rsi, r13
    mov rdx, r14
    call ext4_decode_row_metadata
    test eax, eax
    jnz .failed
    mov eax, [r13 + EXT4_NODE.size]
    mov edx, [r13 + EXT4_NODE.kind]
    cmp dword [rsp], 0
    je .eager_size
    cmp dword [r13 + EXT4_NODE.kind], 1
    jne .eager_size
    ; No regular-file reservation and no data reads at mount.
    ; A null data pointer identifies the original disk-backed row.
    jmp .next
.eager_size:
    cmp edx, 7
    jne .directory_mode
    test dword [rsp], 16
    jz .backed_size
    mov rdi, r12
    mov rsi, r13
    lea rdx, [rel ext4_range_scratch]
    call ext4_original_symlink_target
    test eax, eax
    jnz .failed
    jmp .next
.directory_mode:
    cmp edx, 2
    jne .backed_size
    test dword [rsp], 4
    jnz .queue_directory
.backed_size:
    cmp eax, [r12 + EXT4_NAMESPACE.capacity]
    ja .capacity
    cmp edx, 2
    jne .reserve
    test eax, eax
    jz .directory
    lea ecx, [r15 - 1]
    test eax, ecx
    jnz .directory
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
    cmp dword [r13 + EXT4_NODE.kind], 2
    je .fill_directory
    mov [r13 + EXT4_NODE.data], rdx
    mov rdi, r12
    mov rsi, r13
    mov rdx, r14
    call ext4_namespace_copy
    test eax, eax
    jnz .failed
    jmp .next
.fill_directory:
    mov rdi, r12
    mov rsi, r13
    mov ecx, [r13 + EXT4_NODE.size]
    call ext4_materialize_directory
    test eax, eax
    jnz .failed
.queue_directory:
    mov rdi, r12
    mov rsi, r13
    mov edx, [rsp]
    call ext4_namespace_queue
    test eax, eax
    jnz .failed
.next:
    add r13, EXT4_NODE_size
    inc ebx
    cmp ebx, [r12 + EXT4_NAMESPACE.count]
    jb .populate
    test dword [rsp], 2
    jz .complete
    mov rdi, r12
    call ext4_validate_sparse_rows
    test eax, eax
    jnz .failed
.complete:
    ; Eager builders observe every queued parent. Keep global i_links_count
    ; for non-directories even when the bounded row set saw fewer aliases.
    mov ebx, [r12 + EXT4_NAMESPACE.count]
    lea r13, [r12 + EXT4_NAMESPACE.nodes]
.reconcile_links:
    test ebx, ebx
    jz .built
    mov eax, [r13 + EXT4_NODE.kind]
    cmp eax, 1
    je .reconcile_non_directory
    cmp eax, 7
    jne .reconcile_next
.reconcile_non_directory:
    mov eax, [r13 + EXT4_NODE.nlink]
    cmp [r13 + EXT4_NODE.references], eax
    ja .bad_links
    test eax, eax
    jz .bad_links
    mov [r13 + EXT4_NODE.references], eax
.reconcile_next:
    add r13, EXT4_NODE_size
    dec ebx
    jmp .reconcile_links
.built:
    xor eax, eax
    jmp .return
.bad_links:
    mov eax, 5
    jmp .failed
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
    add rsp, 16
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

ext4_materialize_original:
    test rdi, rdi
    jz .invalid
    test rsi, rsi
    jz .invalid
    test rdx, rdx
    jz .invalid
    cmp qword [rsi + EXT4_NODE.data], 0
    jne .invalid
    cmp dword [rsi + EXT4_NODE.kind], 1
    jne .invalid
    mov eax, [rdi + EXT4_NAMESPACE.block_size]
    cmp eax, 1024
    jb .invalid
    cmp eax, 4096
    ja .invalid
    lea r9d, [rax - 1]
    test eax, r9d
    jnz .invalid
    mov r10d, [rsi + EXT4_NODE.size]
    lea rax, [r10 + r9]
    not r9
    and rax, r9
    cmp rcx, rax
    jb .invalid
    add rax, rdx
    jc .invalid
    push rbp
    push r12
    push r13
    push r14
    push r15
    mov r12, rsi
    mov r13, rdx
    mov r14, r10
    mov r15, rcx
    mov rcx, r14
    xor edx, edx
    mov r8, r13
    call ext4_read_original_range
    cmp rax, r14
    jne .failed
    lea rdi, [r13 + r14]
    mov rcx, r15
    sub rcx, r14
    xor eax, eax
    cld
    rep stosb
    mov [r12 + EXT4_NODE.data], r13
    jmp .done
.failed:
    mov rax, -5
.done:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    ret
.invalid:
    mov rax, -5
    ret

; RDI=namespace, RSI=unbacked directory row, RDX=private destination,
; RCX=reservation size. Return mount status (0, 2, 3, 4 or 5).
; Check the original inode and complete directory record chain before
; publishing data. The caller owns the reservation and canonical dirents.
ext4_materialize_directory:
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 16
    mov r12, rdi
    mov r13, rsi
    mov r14, rdx
    mov r15, rcx
    test r12, r12
    jz .bad_directory
    test r13, r13
    jz .bad_directory
    cmp dword [r13 + EXT4_NODE.kind], 2
    jne .bad_directory
    cmp qword [r13 + EXT4_NODE.data], 0
    jne .bad_directory
    mov eax, [r12 + EXT4_NAMESPACE.block_size]
    cmp eax, 1024
    jb .bad_directory
    cmp eax, 4096
    ja .bad_directory
    lea ecx, [rax - 1]
    test eax, ecx
    jnz .bad_directory
    mov edx, [r13 + EXT4_NODE.size]
    test edx, edx
    jz .bad_directory
    test edx, ecx
    jnz .bad_directory
    cmp r15, rdx
    jb .capacity
    test r14, r14
    jz .capacity
    mov rax, r14
    add rax, r15
    jc .capacity
    cmp qword [r12 + EXT4_NAMESPACE.read_inode], 0
    je .bad_inode
    cmp qword [r12 + EXT4_NAMESPACE.copy_block], 0
    je .bad_block
    mov edi, [r13 + EXT4_NODE.inode]
    test edi, edi
    jz .bad_inode
    cmp edi, [r12 + EXT4_NAMESPACE.inode_count]
    ja .bad_inode
    call [r12 + EXT4_NAMESPACE.read_inode]
    test rax, rax
    jz .bad_inode
    mov rbx, rax
    movzx eax, word [rbx + EXT4_INODE_MODE]
    and eax, EXT4_S_IFMT
    cmp eax, EXT4_S_IFDIR
    jne .bad_inode
    cmp dword [rbx + EXT4_INODE_SIZE_HI], 0
    jne .bad_inode
    mov eax, [r13 + EXT4_NODE.size]
    cmp [rbx + EXT4_INODE_SIZE_LO], eax
    jne .bad_inode
    mov dword [rsp], 0
.block:
    mov esi, [rsp]
    mov eax, esi
    mov edx, [r12 + EXT4_NAMESPACE.block_size]
    imul rax, rdx
    mov ecx, [r13 + EXT4_NODE.size]
    cmp rax, rcx
    jae .validate
    lea rdx, [r14 + rax]
    mov rdi, rbx
    call [r12 + EXT4_NAMESPACE.copy_block]
    test eax, eax
    jnz .bad_block
    inc dword [rsp]
    jmp .block
.validate:
    mov rdi, r14
    mov esi, [r13 + EXT4_NODE.size]
    mov edx, [r12 + EXT4_NAMESPACE.block_size]
    mov ecx, [r12 + EXT4_NAMESPACE.inode_count]
    mov r8d, [r12 + EXT4_NAMESPACE.has_filetype]
    xor r9d, r9d
    call ext4_validate_directory
    test eax, eax
    jnz .bad_directory
    mov eax, [r13 + EXT4_NODE.size]
    lea rdi, [r14 + rax]
    mov rcx, r15
    sub rcx, rax
    xor eax, eax
    cld
    rep stosb
    mov [r13 + EXT4_NODE.data], r14
    jmp .done
.bad_inode:
    mov eax, 2
    jmp .done
.capacity:
    mov eax, 3
    jmp .done
.bad_block:
    mov eax, 4
    jmp .done
.bad_directory:
    mov eax, 5
.done:
    add rsp, 16
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

; RDI=namespace, RSI=unbacked row, RDX=private reservation, RCX=size.
; Unified mutation fill: keep regular-file Linux errno semantics and map
; directory mount statuses into syscall errors. Publication is transactional.
ext4_materialize_snapshot_row:
    test rsi, rsi
    jz .invalid
    cmp dword [rsi + EXT4_NODE.kind], 1
    je ext4_materialize_original
    cmp dword [rsi + EXT4_NODE.kind], 2
    jne .invalid
    sub rsp, 8
    call ext4_materialize_directory
    add rsp, 8
    test eax, eax
    jz .done
    cmp eax, 3
    je .full
.invalid:
    mov rax, -5
    ret
.full:
    mov rax, -28
.done:
    ret

section .bss nobits alloc noexec write align=4096

ext4_range_scratch:
    resb 4096
ext4_range_scratch_end:
