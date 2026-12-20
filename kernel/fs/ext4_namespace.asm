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
global ext4_namespace_lookup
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

; Resolve a NUL-terminated path against a published namespace.
; RDI=namespace, RSI=start directory row (relative paths), RDX=path,
; ECX=flags (bit 0 follows a final symlink; bit 2 checks search permission,
; bit 3 selects real credentials, bit 4 streams clean disk directories,
; bit 5 permits discovery and unbacked directory I/O during a mixed walk,
; bit 6 permits unbacked directory I/O without missing-row discovery,
; bit 7 permits absent directory/symlink discovery in a demand-metadata walk),
; R8=8 KiB scratch for symlink
; expansion, R9=receives the row. When bit 2 is set, the seventh SysV
; argument is a callback (RDI=row, ESI=1, EDX=real-ID flag), returning
; RAX=0 or negative errno. EAX=0 or a positive Linux errno:
; ENOENT 2, EIO 5, EACCES 13, EFAULT 14, ENOTDIR 20, EINVAL 22,
; ENAMETOOLONG 36, ELOOP 40.
; A trailing slash requires a directory and always follows a final symlink.
ext4_namespace_lookup:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 24                 ; [rsp]=out, +8=length, +16=callback
    mov [rsp], r9
    mov r12, rdi
    mov r13, rsi
    mov r14, rdx
    mov r15, r8
    mov ebp, ecx
    and ebp, 253                ; follow, DAC, disk and mixed directory modes
    xor ebx, ebx                ; symlink expansions
    test r12, r12
    jz .einval
    test r9, r9
    jz .einval
    test r15, r15
    jz .einval
    test ecx, ~253
    jnz .einval
    test ebp, 4
    jz .geometry
    mov rax, [rsp + 80]          ; seventh argument, only read in checked mode
    test rax, rax
    jz .einval
    mov [rsp + 16], rax
.geometry:
    cmp dword [r12 + EXT4_NAMESPACE.count], 0
    je .eio
    test r14, r14
    jz .efault
    xor eax, eax
.length:
    cmp byte [r14 + rax], 0
    je .measured
    inc eax
    cmp eax, EXT4_PATH_MAX
    jb .length
    jmp .toolong
.measured:
    test eax, eax
    jz .enoent
    test r13, r13
    jz .enotdir
    cmp dword [r13 + EXT4_NODE.kind], 2
    jne .enotdir
.restart:
    cmp byte [r14], '/'
    jne .component
    lea r13, [r12 + EXT4_NAMESPACE.nodes]
.component:
    cmp byte [r14], '/'
    jne .start
    inc r14
    jmp .component
.start:
    cmp byte [r14], 0
    je .found_dir
    ; Every actual component, including dot/dotdot and expanded symlinks,
    ; requires search on the containing directory, not the final inode.
    test ebp, 4
    jz .scan_component
    mov rdi, r13
    mov esi, 1
    xor edx, edx
    test ebp, 8
    setnz dl
    call [rsp + 16]
    test rax, rax
    jz .scan_component
    neg eax
    jmp .done
.scan_component:
    mov rsi, r14
.scan_name:
    mov al, [r14]
    test al, al
    jz .named
    cmp al, '/'
    je .named
    inc r14
    jmp .scan_name
.named:
    mov rcx, r14
    sub rcx, rsi
    cmp rcx, 255
    ja .toolong
    mov [rsp + 8], rcx
    cmp ecx, 1
    jne .not_dot
    cmp byte [rsi], '.'
    je .component
.not_dot:
    cmp ecx, 2
    jne .search
    cmp word [rsi], '..'
    jne .search
    mov r13, [r13 + EXT4_NODE.parent]
    jmp .component
.search:
    ; RSI=name, RCX=length. Clean mode streams all directories.
    ; Mixed mode streams only unbacked originals, never stale RAM edits.
    test ebp, 16
    jnz .search_disk
    cmp qword [r13 + EXT4_NODE.data], 0
    jne .search_ram
    test ebp, 224
    jz .eio
.search_disk:
    mov rdx, rsi
    mov rdi, r12
    mov rsi, r13
    call ext4_original_directory_lookup
    test rax, rax
    js .eio
    jz .enoent
    mov edi, eax
    jmp .match
.search_ram:
    mov r8, [r13 + EXT4_NODE.data]
    test r8, r8
    jz .eio
    mov r10d, [r13 + EXT4_NODE.size]
    xor r9d, r9d
.record:
    cmp r9, r10
    jae .enoent
    lea r11, [r8 + r9]
    movzx edx, word [r11 + 4]
    cmp edx, 8
    jb .eio
    add r9, rdx
    cmp r9, r10
    ja .eio
    mov edi, [r11]
    test edi, edi
    jz .record
    movzx eax, byte [r11 + 6]
    cmp eax, ecx
    jne .record
    xor eax, eax
.compare:
    cmp eax, ecx
    je .match
    mov dl, [r11 + 8 + rax]
    cmp dl, [rsi + rax]
    jne .record
    inc eax
    jmp .compare
.match:
    mov [rsp + 8], edi
    mov esi, edi
    mov rdi, r12
    call ext4_namespace_find
    test rax, rax
    jnz .row_ready
    test ebp, 176
    jz .eio
    mov rdi, r12
    mov rsi, r13
    mov edx, [rsp + 8]
    call ext4_discover_regular_row
    test rax, rax
    jnz .row_ready
    test ebp, 128
    jz .eio
    mov rdi, r12
    mov rsi, r13
    mov edx, [rsp + 8]
    call ext4_discover_directory_row
    test rax, rax
    jnz .row_ready
    mov rdi, r12
    mov rsi, r13
    mov edx, [rsp + 8]
    call ext4_discover_symlink_row
    test rax, rax
    jz .eio
.row_ready:
    ; Demand walks must not traverse an alias of a pinned directory.
    test ebp, 128
    jz .classify_rest
    cmp dword [rax + EXT4_NODE.kind], 2
    jne .classify_rest
    cmp [rax + EXT4_NODE.parent], r13
    jne .eio
.classify_rest:
    ; Classify the rest: final component, with or without trailing slash.
    mov rdx, r14
    xor ecx, ecx                ; 1 when a slash follows
.trail:
    cmp byte [rdx], '/'
    jne .trailed
    mov ecx, 1
    inc rdx
    jmp .trail
.trailed:
    cmp dword [rax + EXT4_NODE.kind], 7
    jne .not_link
    cmp byte [rdx], 0
    jne .expand
    test ecx, ecx
    jnz .expand
    test ebp, 1
    jz .return_row
.expand:
    inc ebx
    cmp ebx, EXT4_SYMLINK_MAX
    ja .eloop
    ; Target + rest (rest keeps its leading slashes) into the idle half.
    ; Backed targets are authoritative. Unbacked targets require I/O mode.
    mov ecx, [rax + EXT4_NODE.size]
    mov [rsp + 8], rcx
    mov rsi, [rax + EXT4_NODE.data]
    test rsi, rsi
    jnz .target_ready
    test ebp, 240
    jz .eio
    mov rsi, rax
    mov rdi, r12
    lea rdx, [rel ext4_range_scratch]
    call ext4_original_symlink_target
    test eax, eax
    jnz .eio
    lea rsi, [rel ext4_range_scratch]
.target_ready:
    mov ecx, [rsp + 8]
    xor edx, edx
.rest:
    cmp byte [r14 + rdx], 0
    je .sized
    inc edx
    jmp .rest
.sized:
    lea r8d, [rcx + rdx]
    cmp r8d, EXT4_PATH_MAX
    jae .toolong
    xor ebp, 2
    mov rdi, r15
    test ebp, 2
    jz .half
    add rdi, EXT4_PATH_MAX
.half:
    mov r8, rdi
    cld
    rep movsb
    mov rsi, r14
    lea ecx, [rdx + 1]
    rep movsb
    mov r14, r8
    jmp .restart
.not_link:
    cmp byte [rdx], 0
    jne .descend
    test ecx, ecx
    jz .return_row
    cmp dword [rax + EXT4_NODE.kind], 2
    jne .enotdir
    jmp .return_row
.descend:
    cmp dword [rax + EXT4_NODE.kind], 2
    jne .enotdir
    mov r13, rax
    jmp .component
.found_dir:
    mov rax, r13
.return_row:
    mov rdx, [rsp]
    mov [rdx], rax
    xor eax, eax
    jmp .done
.enoent:
    mov eax, 2
    jmp .done
.eio:
    mov eax, 5
    jmp .done
.efault:
    mov eax, 14
    jmp .done
.enotdir:
    mov eax, 20
    jmp .done
.einval:
    mov eax, 22
    jmp .done
.toolong:
    mov eax, 36
    jmp .done
.eloop:
    mov eax, 40
.done:
    add rsp, 24
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

; RDI=private namespace with geometry, arena and two synchronous callbacks:
;   read_inode(EDI=ino) -> RAX=inode, valid until next read_inode, or NULL
;   copy_block(RDI=inode, ESI=logical, RDX=destination) -> EAX=0 mapped,
;     1 hole (destination untouched), other value on failure.
; Process the queue breadth first. Publish only on success. EAX=0 success,
; 1 bad geometry, 2 inode, 3 capacity, 4 data, 5 directory, 6 link.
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
    cmp dword [r13 + EXT4_NODE.kind], 1
    jne .nonregular
    ; The byte-range reader is also the complete-file materializer for
    ; the legacy snapshot. Never publish a short or failed fill.
    mov rdi, r12
    mov rsi, r14
    xor edx, edx
    mov ecx, [r13 + EXT4_NODE.size]
    mov r8, r15
    call ext4_read_file_range
    mov edx, [r13 + EXT4_NODE.size]
    cmp rax, rdx
    jne .bad_data
    ; Keep the unused tail deterministic for future snapshot growth.
    mov ecx, [r12 + EXT4_NAMESPACE.block_size]
    dec ecx
    mov eax, edx
    neg eax
    and ecx, eax
    lea rdi, [r15 + rdx]
    xor eax, eax
    cld
    rep stosb
    jmp .done
.nonregular:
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
    jmp .bad_data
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

; RDI=namespace, RSI=directory, EDX=absolute block offset.
; RAX=validated block pointer or zero. Unbacked originals use one shared
; scratch page, valid until the next block read; callers must not retain it.

ext4_read_file_range:
    test rdi, rdi
    jz .invalid
    test rsi, rsi
    jz .invalid
    movzx eax, word [rsi + EXT4_INODE_MODE]
    and eax, EXT4_S_IFMT
    cmp eax, EXT4_S_IFREG
    jne .invalid
    mov eax, [rdi + EXT4_NAMESPACE.block_size]
    cmp eax, 1024
    jb .invalid
    cmp eax, 4096
    ja .invalid
    lea r9d, [rax - 1]
    test eax, r9d
    jnz .invalid
    cmp qword [rdi + EXT4_NAMESPACE.copy_block], 0
    je .invalid
    mov r9d, [rsi + EXT4_INODE_SIZE_HI]
    shl r9, 32
    mov r10d, [rsi + EXT4_INODE_SIZE_LO]
    or r9, r10
    cmp rdx, r9
    jae .empty
    sub r9, rdx
    cmp rcx, r9
    cmova rcx, r9
    test rcx, rcx
    jz .empty
    test r8, r8
    jz .invalid
    mov r9, r8
    add r9, rcx
    jc .invalid
    ; Reject any range extending beyond the 32-bit logical block space.
    mov r9, rax
    shl r9, 32
    lea r10, [rdx + rcx]
    cmp r10, r9
    ja .invalid
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 40
    mov [rsp], rdi                 ; context
    mov [rsp + 8], rsi             ; inode
    mov [rsp + 16], rcx            ; remaining
    mov r12, rdx                   ; current file position
    mov r13, r8                    ; destination
    mov r14d, eax                  ; block size
    xor r15d, r15d                 ; copied bytes
    bsf ebp, r14d
.next:
    mov rax, r12
    mov ecx, ebp
    shr rax, cl
    mov esi, eax
    lea ebx, [r14 - 1]
    and ebx, r12d                  ; within-block offset
    mov eax, r14d
    sub eax, ebx
    cmp rax, [rsp + 16]
    cmova rax, [rsp + 16]
    mov [rsp + 24], rax            ; bytes in this block
    mov rdi, [rsp + 8]
    lea rdx, [rel ext4_range_scratch]
    mov rax, [rsp]
    call [rax + EXT4_NAMESPACE.copy_block]
    test eax, eax
    jz .mapped
    cmp eax, 1
    jne .failed
    mov rdi, r13
    mov rcx, [rsp + 24]
    xor eax, eax
    cld
    rep stosb
    jmp .advance
.mapped:
    lea rsi, [rel ext4_range_scratch]
    add rsi, rbx
    mov rdi, r13
    mov rcx, [rsp + 24]
    cld
    rep movsb
.advance:
    mov rax, [rsp + 24]
    add r12, rax
    add r13, rax
    add r15, rax
    sub [rsp + 16], rax
    jnz .next
    mov rax, r15
    jmp .done
.failed:
    mov rax, r15
    test rax, rax
    jnz .done
    mov rax, -5
.done:
    add rsp, 40
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.empty:
    xor eax, eax
    ret
.invalid:
    mov rax, -5
    ret

; RDI=namespace, RSI=stable regular-file row, RDX=offset,
; RCX=count, R8=kernel destination. Resolve the original disk inode
; and check its type and full size before issuing range reads.
ext4_read_original_range:
    test rdi, rdi
    jz .invalid
    test rsi, rsi
    jz .invalid
    cmp dword [rsi + EXT4_NODE.kind], 1
    jne .invalid
    cmp qword [rdi + EXT4_NAMESPACE.read_inode], 0
    je .invalid
    push r12
    push r13
    push r14
    push r15
    push rbp
    mov r12, rdi
    mov r13, rsi
    mov r14, rdx
    mov r15, rcx
    mov rbp, r8
    mov edi, [r13 + EXT4_NODE.inode]
    test edi, edi
    jz .failed
    cmp edi, [r12 + EXT4_NAMESPACE.inode_count]
    ja .failed
    call [r12 + EXT4_NAMESPACE.read_inode]
    test rax, rax
    jz .failed
    movzx edx, word [rax + EXT4_INODE_MODE]
    and edx, EXT4_S_IFMT
    cmp edx, EXT4_S_IFREG
    jne .failed
    cmp dword [rax + EXT4_INODE_SIZE_HI], 0
    jne .failed
    mov edx, [r13 + EXT4_NODE.size]
    cmp [rax + EXT4_INODE_SIZE_LO], edx
    jne .failed
    mov rdi, r12
    mov rsi, rax
    mov rdx, r14
    mov rcx, r15
    mov r8, rbp
    call ext4_read_file_range
    jmp .done
.failed:
    mov rax, -5
.done:
    pop rbp
    pop r15
    pop r14
    pop r13
    pop r12
    ret
.invalid:
    mov rax, -5
    ret

; RDI=namespace, RSI=unmaterialized row, RDX=reserved destination,
; RCX=reservation size. RAX=0 or -EIO. Caller owns the reservation.
; Publish only after a complete original-inode read and zeroed tail.
section .text progbits alloc exec nowrite align=16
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
