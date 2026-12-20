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
extern ext4_read_uses_disk
extern ext4_directory_uses_disk
extern ext4_original_symlink_target
extern ext4_symlink_metadata_target_valid
extern ext4_original_directory_validate
extern ext4_namespace_lookup
extern ext4_namespace_copy
extern ext4_original_directory_lookup
extern ext4_decode_row_metadata
extern ext4_discover_regular_row
extern ext4_discover_directory_row
extern ext4_discover_symlink_row
extern ext4_namespace_queue
extern ext4_validate_sparse_rows
extern ext4_materialize_directory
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

section .bss nobits alloc noexec write align=4096

ext4_range_scratch:
    resb 4096
ext4_range_scratch_end:
