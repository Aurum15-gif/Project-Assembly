; Read-only, bounded ext4 snapshot for the bootstrap user process.
bits 64
default rel

%include "include/ext4_info.inc"

extern ext4_validate_directory
extern ext4_directory_stream_lookup
global ext4_namespace_find
global ext4_canonical_entry
global ext4_original_canonical_entry
global ext4_namespace_build
global ext4_namespace_build_lazy
global ext4_namespace_build_lazy_directories
global ext4_namespace_build_sparse
global ext4_namespace_build_deferred_directories
global ext4_namespace_build_metadata
global ext4_namespace_build_sparse_metadata
global ext4_namespace_build_demand_metadata
global ext4_discover_regular_row
global ext4_discover_directory_row
global ext4_discover_symlink_row
global ext4_reclaim_regular_rows
global ext4_reclaim_metadata_rows
global ext4_namespace_inode_referenced
global ext4_materialize_original
global ext4_materialize_directory
global ext4_materialize_snapshot_row
global ext4_namespace_lookup
global ext4_read_file_range
global ext4_read_original_range
global ext4_read_uses_disk
global ext4_directory_uses_disk
global ext4_original_directory_block
global ext4_original_symlink_target
global ext4_symlink_metadata_target_valid
global ext4_original_directory_validate
global ext4_original_directory_lookup
global ext4_original_directory_lookup_frame_ready
global ext4_original_directory_lookup_stream_setup
global ext4_original_directory_lookup_stream_setup_end
global ext4_range_scratch
global ext4_range_scratch_end

section .text progbits alloc exec nowrite align=16

; RDI=namespace, ESI=inode. RAX=stable row address or zero.
ext4_namespace_find:
    test esi, esi
    jz .miss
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

; RDI=row. Resolve its canonical entry against the current parent backing.
; RAX=record address or zero. The cookie is independent of the arena address;
; only this RAM consumer needs backing. Root and detached names have no cookie.
ext4_canonical_entry:
    mov rax, [rdi + EXT4_NODE.entry_cookie]
    test rax, rax
    jz .bad
    dec rax
    test eax, 3
    jnz .bad
    mov rdx, [rdi + EXT4_NODE.parent]
    test rdx, rdx
    jz .bad
    cmp dword [rdx + EXT4_NODE.kind], 2
    jne .bad
    mov ecx, [rdx + EXT4_NODE.size]
    sub rcx, rax
    jc .bad
    cmp rcx, 8
    jb .bad
    mov rdx, [rdx + EXT4_NODE.data]
    test rdx, rdx
    jz .bad
    add rax, rdx
    jc .bad
    mov edx, [rdi + EXT4_NODE.inode]
    test edx, edx
    jz .bad
    cmp [rax], edx
    jne .bad
    movzx edx, word [rax + 4]
    cmp edx, 8
    jb .bad
    test edx, 3
    jnz .bad
    cmp rdx, rcx
    ja .bad
    sub edx, 8
    movzx ecx, byte [rax + 6]
    test ecx, ecx
    jz .bad
    cmp ecx, edx
    ja .bad
    ret
.bad:
    xor eax, eax
    ret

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

; RDI=namespace, RSI=private row within its row table, RDX=raw inode.
; Decode only metadata, with the same validation for mount and discovery.
; The caller publishes the row only on success. EAX=mount status.
ext4_decode_row_metadata:
    push r12
    push r13
    push r14
    push r15
    mov r12, rdi
    mov r13, rsi
    mov r14, rdx
    mov r15d, [r12 + EXT4_NAMESPACE.block_size]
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
    ; Keep timestamps in a parallel table so stable 64-byte rows do not move.
    ; Low seconds are signed; the low two extra bits extend the epoch.
    mov r8, r13
    lea rax, [r12 + EXT4_NAMESPACE.nodes]
    sub r8, rax
    shr r8, 6
    imul r8d, EXT4_NODE_TIMES_SIZE
    lea r8, [r12 + EXT4_NAMESPACE.times + r8]
    movsxd rax, dword [r14 + EXT4_INODE_ATIME]
    xor r9d, r9d
    cmp dword [r12 + EXT4_NAMESPACE.inode_size], EXT4_INODE_ATIME_EXTRA + 4
    jb .atime_ready
    cmp word [r14 + EXT4_INODE_EXTRA_ISIZE], EXT4_INODE_ATIME_EXTRA + 4 - 128
    jb .atime_ready
    mov r9d, [r14 + EXT4_INODE_ATIME_EXTRA]
    mov r10d, r9d
    and r10d, 3
    shl r10, 32
    add rax, r10
    shr r9d, 2
    cmp r9d, 999999999
    ja .inode
.atime_ready:
    mov [r8 + 0], rax
    mov [r8 + 8], r9
    movsxd rax, dword [r14 + EXT4_INODE_MTIME]
    xor r9d, r9d
    cmp dword [r12 + EXT4_NAMESPACE.inode_size], EXT4_INODE_MTIME_EXTRA + 4
    jb .mtime_ready
    cmp word [r14 + EXT4_INODE_EXTRA_ISIZE], EXT4_INODE_MTIME_EXTRA + 4 - 128
    jb .mtime_ready
    mov r9d, [r14 + EXT4_INODE_MTIME_EXTRA]
    mov r10d, r9d
    and r10d, 3
    shl r10, 32
    add rax, r10
    shr r9d, 2
    cmp r9d, 999999999
    ja .inode
.mtime_ready:
    mov [r8 + 16], rax
    mov [r8 + 24], r9
    movsxd rax, dword [r14 + EXT4_INODE_CTIME]
    xor r9d, r9d
    cmp dword [r12 + EXT4_NAMESPACE.inode_size], EXT4_INODE_CTIME_EXTRA + 4
    jb .ctime_ready
    cmp word [r14 + EXT4_INODE_EXTRA_ISIZE], EXT4_INODE_CTIME_EXTRA + 4 - 128
    jb .ctime_ready
    mov r9d, [r14 + EXT4_INODE_CTIME_EXTRA]
    mov r10d, r9d
    and r10d, 3
    shl r10, 32
    add rax, r10
    shr r9d, 2
    cmp r9d, 999999999
    ja .inode
.ctime_ready:
    mov [r8 + 32], rax
    mov [r8 + 40], r9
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
    mov [r13 + EXT4_NODE.size], eax
    xor eax, eax
    jmp .done
.inode:
    mov eax, 2
    jmp .done
.capacity:
    mov eax, 3
    jmp .done
.directory:
    mov eax, 5
.done:
    pop r15
    pop r14
    pop r13
    pop r12
    ret

; RDI=namespace, RSI=containing directory, EDX=streamed inode number.
; Resolve an absent regular, directory or symlink row using RAM/original records.
; Directory discovery checks the unique ordinary reference among pinned
; directories and validates the child's complete record chain and dot pair.
; Symlinks validate their target in scratch. No variant allocates backing.
; RAX=stable row or zero.
ext4_discover_regular_row:
    mov ecx, 1
    jmp ext4_discover_row_impl
ext4_discover_directory_row:
    mov ecx, 2
    jmp ext4_discover_row_impl
ext4_discover_symlink_row:
    mov ecx, 7
ext4_discover_row_impl:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 40
    mov r12, rdi
    mov r13, rsi
    mov r14d, edx
    mov [rsp + 32], ecx             ; requested kind
    test r14d, r14d
    jz .bad
    cmp r14d, [r12 + EXT4_NAMESPACE.inode_count]
    ja .bad
    cmp dword [r13 + EXT4_NODE.kind], 2
    jne .bad
    mov esi, r14d
    call ext4_namespace_find
    test rax, rax
    jnz .return
    mov ebp, [r12 + EXT4_NAMESPACE.count]
    cmp ebp, EXT4_CACHE_MAX_NODES
    ja .bad
    xor eax, eax
    lea r8, [r12 + EXT4_NAMESPACE.nodes]
.slot:
    cmp eax, ebp
    jae .append
    cmp dword [r8 + EXT4_NODE.inode], 0
    je .slot_ready
    add r8, EXT4_NODE_size
    inc eax
    jmp .slot
.append:
    cmp eax, EXT4_CACHE_MAX_NODES
    jae .bad
.slot_ready:
    mov [rsp], rax                 ; unpublished slot index
    mov qword [rsp + 8], 0         ; canonical entry
    mov qword [rsp + 16], 0        ; canonical parent
    mov dword [rsp + 24], 0        ; references
    mov dword [rsp + 28], 0        ; present in containing directory
    lea r15, [r12 + EXT4_NAMESPACE.nodes]
.row:
    test ebp, ebp
    jz .scanned
    cmp dword [r15 + EXT4_NODE.kind], 2
    jne .next_row
    mov rdi, r12
    mov rsi, r15
    mov edx, r14d
    mov ecx, [rsp + 32]
    call ext4_directory_reference_scan
    test rax, rax
    js .bad
    jz .next_row
    add [rsp + 24], eax
    jc .bad
    cmp qword [rsp + 8], 0
    jne .canonical
    mov [rsp + 8], rdx
    mov [rsp + 16], r15
.canonical:
    cmp r15, r13
    jne .next_row
    mov dword [rsp + 28], 1
.next_row:
    add r15, EXT4_NODE_size
    dec ebp
    jmp .row
.scanned:
    cmp dword [rsp + 28], 1
    jne .bad
    cmp dword [rsp + 32], 2
    jne .load_inode
    cmp dword [rsp + 24], 1
    jne .bad
.load_inode:
    cmp qword [r12 + EXT4_NAMESPACE.read_inode], 0
    je .bad
    mov edi, r14d
    call [r12 + EXT4_NAMESPACE.read_inode]
    test rax, rax
    jz .bad
    mov rbx, rax
    movzx edx, word [rbx + EXT4_INODE_MODE]
    and edx, EXT4_S_IFMT
    mov eax, EXT4_S_IFREG
    cmp dword [rsp + 32], 1
    je .check_mode
    mov eax, EXT4_S_IFDIR
    cmp dword [rsp + 32], 2
    je .check_mode
    mov eax, EXT4_S_IFLNK
.check_mode:
    cmp edx, eax
    jne .bad
    mov rax, [rsp]
    shl rax, 6
    lea r15, [r12 + EXT4_NAMESPACE.nodes + rax]
    mov rdi, r15
    xor eax, eax
    mov ecx, EXT4_NODE_size / 8
    cld
    rep stosq
    mov [r15 + EXT4_NODE.inode], r14d
    mov rax, [rsp + 8]
    mov [r15 + EXT4_NODE.entry_cookie], rax
    mov rax, [rsp + 16]
    mov [r15 + EXT4_NODE.parent], rax
    mov eax, [rsp + 24]
    mov [r15 + EXT4_NODE.references], eax
    mov eax, [rsp + 32]
    mov [r15 + EXT4_NODE.kind], eax
    mov rdi, r12
    mov rsi, r15
    mov rdx, rbx
    call ext4_decode_row_metadata
    test eax, eax
    jnz .unpublish
    cmp dword [rsp + 32], 2
    je .validate_directory
    ; The requested parent and every pinned parent must not expose more
    ; aliases than i_links_count. Store the global count, not this bounded
    ; cache's observed subset, so evicted parents remain accounted.
    mov eax, [r15 + EXT4_NODE.nlink]
    cmp [rsp + 24], eax
    ja .unpublish
    mov [r15 + EXT4_NODE.references], eax
    cmp dword [rsp + 32], 7
    je .validate_symlink
    jmp .valid_metadata
.validate_directory:
    mov rdi, r12
    mov rsi, r15
    mov edx, 8                      ; validate only, never enqueue children
    call ext4_namespace_queue
    test eax, eax
    jz .valid_metadata
    jmp .unpublish
.validate_symlink:
    mov rdi, r12
    mov rsi, r15
    lea rdx, [rel ext4_range_scratch]
    call ext4_original_symlink_target
    test eax, eax
    jz .valid_metadata
.unpublish:
    ; A failed decode or record scan must not leave a visible reused hole.
    mov rdi, r15
    xor eax, eax
    mov ecx, EXT4_NODE_size / 8
    cld
    rep stosq
    jmp .bad
.valid_metadata:
    mov eax, [rsp]
    cmp eax, [r12 + EXT4_NAMESPACE.count]
    jb .published
    inc dword [r12 + EXT4_NAMESPACE.count]
.published:
    mov rax, r15
    jmp .return
.bad:
    xor eax, eax
.return:
    add rsp, 40
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

; RDI=namespace, RSI=128-byte protection map (nonzero pins), EDX=desired
; free slots. Caller guarantees clean namespace and a syscall boundary.
; Return free-slot count. Keep all live row addresses stable; count is a
; high-water mark and inode zero represents an unpublished hole.
ext4_reclaim_regular_rows:
    jmp ext4_reclaim_metadata_rows

; RDI=namespace, RSI=128-byte protection map (nonzero pins), EDX=desired
; free slots. Caller guarantees a clean namespace and a syscall boundary.
; Reclaim unbacked files/symlinks first, then leaf directories. A parent row
; stays while any live row points to it, preserving cwd/fd/descendant ancestry.
; Stable row addresses and the high-water count are never moved.
ext4_reclaim_metadata_rows:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    mov r12, rdi
    mov r13, rsi
    mov r14d, edx
    cld
    mov r15d, [r12 + EXT4_NAMESPACE.count]
    cmp r15d, EXT4_CACHE_MAX_NODES
    ja .invalid
    mov ebx, EXT4_CACHE_MAX_NODES
    sub ebx, r15d
    xor r8d, r8d
    lea r9, [r12 + EXT4_NAMESPACE.nodes]
.count:
    cmp r8d, r15d
    jae .files
    cmp dword [r9 + EXT4_NODE.inode], 0
    jne .count_next
    inc ebx
.count_next:
    add r9, EXT4_NODE_size
    inc r8d
    jmp .count

; Linked or detached regular/symlink metadata can be dropped when its global
; reference count agrees with i_links_count and no backing is held.
.files:
    xor r8d, r8d
    lea r9, [r12 + EXT4_NAMESPACE.nodes]
.file_next:
    cmp ebx, r14d
    jae .directories
    cmp r8d, r15d
    jae .directories
    cmp byte [r13 + r8], 0
    jne .file_advance
    cmp dword [r9 + EXT4_NODE.inode], 11
    jb .file_advance
    mov eax, [r9 + EXT4_NODE.kind]
    cmp eax, 1
    je .file_eligible
    cmp eax, 7
    jne .file_advance
.file_eligible:
    cmp qword [r9 + EXT4_NODE.data], 0
    jne .file_advance
    mov eax, [r9 + EXT4_NODE.nlink]
    cmp eax, [r9 + EXT4_NODE.references]
    jne .file_advance
    mov rdi, r9
    xor eax, eax
    mov ecx, EXT4_NODE_size / 8
    cld
    rep stosq
    mov eax, r8d
    imul eax, EXT4_NODE_TIMES_SIZE
    lea rdi, [r12 + EXT4_NAMESPACE.times + rax]
    mov ecx, EXT4_NODE_TIMES_SIZE / 8
    rep stosq
    inc ebx
.file_advance:
    add r9, EXT4_NODE_size
    inc r8d
    jmp .file_next

; Directories are evicted only after every child row (of any kind) is gone.
; Repeat if slot reuse made parent/child indices non-topological.
.directories:
    xor ebp, ebp
    mov r8d, r15d
    test r8d, r8d
    jz .done
    dec r8d
.dir_next:
    cmp ebx, r14d
    jae .done
    mov rax, r8
    shl rax, 6
    lea r9, [r12 + EXT4_NAMESPACE.nodes + rax]
    cmp byte [r13 + r8], 0
    jne .dir_advance
    cmp dword [r9 + EXT4_NODE.inode], 11
    jb .dir_advance
    cmp dword [r9 + EXT4_NODE.kind], 2
    jne .dir_advance
    cmp qword [r9 + EXT4_NODE.data], 0
    jne .dir_advance
    mov eax, [r9 + EXT4_NODE.nlink]
    test eax, eax
    jz .detached_directory
    cmp dword [r9 + EXT4_NODE.references], 1
    jne .dir_advance
    jmp .parent_ready
.detached_directory:
    cmp dword [r9 + EXT4_NODE.references], 0
    jne .dir_advance
.parent_ready:
    mov rax, [r9 + EXT4_NODE.parent]
    test rax, rax
    jz .dir_advance
    cmp rax, r9
    je .dir_advance
    lea r10, [r12 + EXT4_NAMESPACE.nodes]
    mov r11d, r15d
.child_scan:
    test r11d, r11d
    jz .dir_eligible
    cmp r10, r9
    je .child_next
    cmp dword [r10 + EXT4_NODE.inode], 0
    je .child_next
    cmp [r10 + EXT4_NODE.parent], r9
    je .dir_advance
.child_next:
    add r10, EXT4_NODE_size
    dec r11d
    jmp .child_scan
.dir_eligible:
    mov rdi, r9
    xor eax, eax
    mov ecx, EXT4_NODE_size / 8
    rep stosq
    mov eax, r8d
    imul eax, EXT4_NODE_TIMES_SIZE
    lea rdi, [r12 + EXT4_NAMESPACE.times + rax]
    mov ecx, EXT4_NODE_TIMES_SIZE / 8
    rep stosq
    inc ebx
    mov ebp, 1
.dir_advance:
    test r8d, r8d
    jz .pass_complete
    dec r8d
    jmp .dir_next
.pass_complete:
    test ebp, ebp
    jnz .directories
    jmp .done
.invalid:
    xor ebx, ebx
.done:
    mov eax, ebx
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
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
ext4_namespace_directory_block:
    push rbx
    push r12
    push r13
    push r14
    push r15
    mov r12, rdi
    mov r13, rsi
    mov r14d, edx
    cmp dword [r13 + EXT4_NODE.kind], 2
    jne .bad
    mov ebx, [r12 + EXT4_NAMESPACE.block_size]
    cmp ebx, 1024
    jb .bad
    cmp ebx, 4096
    ja .bad
    lea eax, [rbx - 1]
    test ebx, eax
    jnz .bad
    test r14d, eax
    jnz .bad
    mov edx, [r13 + EXT4_NODE.size]
    test edx, eax
    jnz .bad
    cmp r14d, edx
    jae .bad
    mov r15, [r13 + EXT4_NODE.data]
    test r15, r15
    jz .disk
    add r15, r14
    jc .bad
    mov rdi, r15
    mov esi, ebx
    mov edx, ebx
    mov ecx, [r12 + EXT4_NAMESPACE.inode_count]
    mov r8d, [r12 + EXT4_NAMESPACE.has_filetype]
    xor r9d, r9d
    call ext4_validate_directory
    jmp .checked
.disk:
    mov eax, r14d
    xor edx, edx
    div ebx
    mov edx, eax
    mov rdi, r12
    mov rsi, r13
    lea r15, [rel ext4_range_scratch]
    mov rcx, r15
    xor r8d, r8d
    call ext4_original_directory_block
.checked:
    test eax, eax
    jnz .bad
    mov rax, r15
    jmp .done
.bad:
    xor eax, eax
.done:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

; RDI=namespace, RSI=directory row, EDX=mount flags.
; Check dot/dotdot and enqueue each new inode once, in record order.
ext4_namespace_queue:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 24
    mov [rsp], edx
    mov dword [rsp + 8], 0          ; number of leading dot records
    mov r12, rdi
    mov r13, rsi
    xor ebp, ebp
    cmp dword [r13 + EXT4_NODE.size], 0
    je .bad
.block:
    cmp ebp, [r13 + EXT4_NODE.size]
    jae .done
    mov rdi, r12
    mov rsi, r13
    mov edx, ebp
    call ext4_namespace_directory_block
    test rax, rax
    jz .bad
    mov [rsp + 16], rax
    mov r14, rax
    mov r15d, [r12 + EXT4_NAMESPACE.block_size]
    add r15, r14
.record:
    cmp r14, r15
    jae .advance_block
    cmp dword [rsp + 8], 0
    je .check_dot
    cmp dword [rsp + 8], 1
    je .check_parent
    jmp .ordinary
.check_dot:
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
    inc dword [rsp + 8]
    jmp .next
.check_parent:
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
    test rax, rax
    jz .bad
    mov eax, [rax + EXT4_NODE.inode]
    cmp [r14], eax
    jne .bad
    inc dword [rsp + 8]
    jmp .next
.ordinary:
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
    test dword [rsp], 8
    jz .enqueue_child
    ; Demand discovery validates the new directory itself, without
    ; publishing descendants or modifying their reference counts.
    cmp esi, [r13 + EXT4_NODE.inode]
    je .bad
    jmp .next
.enqueue_child:
    movzx ebx, byte [r14 + 7]
    mov rdi, r12
    call ext4_namespace_find
    test rax, rax
    jnz .existing
    test dword [rsp], 2
    jz .queue_row
    cmp ebx, 1
    je .next
    test ebx, ebx
    jz .capacity
.queue_row:
    mov eax, [r12 + EXT4_NAMESPACE.count]
    cmp eax, EXT4_CACHE_MAX_NODES
    jae .capacity
    inc dword [r12 + EXT4_NAMESPACE.count]
    imul eax, eax, EXT4_NODE_size
    lea rax, [r12 + EXT4_NAMESPACE.nodes + rax]
    mov edx, [r14]
    mov [rax + EXT4_NODE.inode], edx
    mov [rax + EXT4_NODE.parent], r13
    mov rdx, r14
    sub rdx, [rsp + 16]
    add rdx, rbp
    inc rdx
    mov [rax + EXT4_NODE.entry_cookie], rdx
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
.next:
    movzx eax, word [r14 + 4]
    add r14, rax
    jmp .record
.advance_block:
    add ebp, [r12 + EXT4_NAMESPACE.block_size]
    jc .bad
    jmp .block
.done:
    cmp dword [rsp + 8], 2
    jne .bad
    xor eax, eax
    jmp .return
.capacity:
    mov eax, 3
    jmp .return
.bad:
    mov eax, 5
.return:
    add rsp, 24
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret


; RDI=namespace, RSI=directory, EDX=target inode, ECX=expected type
; (0 any, 1 regular/unknown, 2 directory/unknown excluding dot entries,
; 7 symlink/unknown).
; RAX=count or -1, RDX=first offset+1.
; RAM is authoritative when present; otherwise stream validated original
; blocks under the kernel root. Never publish a partial count on error.
ext4_directory_reference_scan:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 24
    mov r12, rdi
    mov r13, rsi
    mov r14d, edx
    mov [rsp + 8], ecx
    mov qword [rsp], 0
    xor ebx, ebx
    xor r15d, r15d
    mov ebp, [r12 + EXT4_NAMESPACE.block_size]
    cmp ebp, 1024
    jb .bad
    cmp ebp, 4096
    ja .bad
    lea eax, [rbp - 1]
    test ebp, eax
    jnz .bad
    mov edx, [r13 + EXT4_NODE.size]
    test edx, eax
    jnz .bad
    test edx, edx
    jz .bad
.block:
    cmp r15d, [r13 + EXT4_NODE.size]
    jae .success
    mov rdi, r12
    mov rsi, r13
    mov edx, r15d
    call ext4_namespace_directory_block
    test rax, rax
    jz .bad
    mov r8, rax
    xor r9d, r9d
.record:
    cmp r9d, ebp
    jae .advance_block
    lea r10, [r8 + r9]
    cmp [r10], r14d
    jne .advance
    mov eax, [rsp + 8]
    test eax, eax
    jz .match
    cmp eax, 2
    jne .check_type
    cmp byte [r10 + 8], '.'
    jne .check_type
    cmp byte [r10 + 6], 1
    je .advance
    cmp byte [r10 + 6], 2
    jne .check_type
    cmp byte [r10 + 9], '.'
    je .advance
.check_type:
    cmp byte [r10 + 7], 0
    je .match
    cmp byte [r10 + 7], al
    jne .bad
.match:
    inc ebx
    cmp qword [rsp], 0
    jne .advance
    lea eax, [r15 + r9 + 1]
    mov [rsp], rax
.advance:
    movzx eax, word [r10 + 4]
    add r9d, eax
    jmp .record
.advance_block:
    add r15d, ebp
    jc .bad
    jmp .block
.success:
    mov eax, ebx
    mov rdx, [rsp]
    jmp .done
.bad:
    mov rax, -1
    xor edx, edx
.done:
    add rsp, 24
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

; RDI=namespace, ESI=inode. EAX=1 if referenced or uncertain, 0 if free.
; Scan pinned RAM/original directories first, then use global i_links_count
; so references in evicted directory rows remain visible.
; Caller must permit original-directory I/O under the kernel root.
ext4_namespace_inode_referenced:
    push rbx
    push r12
    push r13
    push r14
    push r15
    mov r12, rdi
    mov r13d, esi
    test r13d, r13d
    jz .occupied
    cmp r13d, [r12 + EXT4_NAMESPACE.inode_count]
    ja .occupied
    mov ebx, [r12 + EXT4_NAMESPACE.count]
    cmp ebx, EXT4_CACHE_MAX_NODES
    ja .occupied
    lea r14, [r12 + EXT4_NAMESPACE.nodes]
.row:
    test ebx, ebx
    jz .inode_links
    cmp dword [r14 + EXT4_NODE.kind], 2
    jne .next_row
    mov rdi, r12
    mov rsi, r14
    mov edx, r13d
    xor ecx, ecx
    call ext4_directory_reference_scan
    test rax, rax
    jnz .occupied
.next_row:
    add r14, EXT4_NODE_size
    dec ebx
    jmp .row
.inode_links:
    cmp qword [r12 + EXT4_NAMESPACE.read_inode], 0
    je .occupied
    mov edi, r13d
    call [r12 + EXT4_NAMESPACE.read_inode]
    test rax, rax
    jz .occupied
    cmp word [rax + EXT4_INODE_LINKS], 0
    jne .occupied
    xor eax, eax
    jmp .done
.occupied:
    mov eax, 1
.done:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

; Verify that no deferred typed regular dirent aliases a nonregular row.
; Only absent type-1 references are permitted in the sparse mount.
ext4_validate_sparse_rows:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 8
    mov r12, rdi
    mov ebx, [r12 + EXT4_NAMESPACE.count]
    lea r13, [r12 + EXT4_NAMESPACE.nodes]
.row:
    test ebx, ebx
    jz .ok
    cmp dword [r13 + EXT4_NODE.kind], 2
    jne .next_row
    xor ebp, ebp
    cmp dword [r13 + EXT4_NODE.size], 0
    je .bad
.block:
    cmp ebp, [r13 + EXT4_NODE.size]
    jae .next_row
    mov rdi, r12
    mov rsi, r13
    mov edx, ebp
    call ext4_namespace_directory_block
    test rax, rax
    jz .bad
    mov r14, rax
    mov r15d, [r12 + EXT4_NAMESPACE.block_size]
    add r15, r14
.record:
    cmp r14, r15
    jae .advance_block
    mov esi, [r14]
    test esi, esi
    jz .advance
    mov rdi, r12
    call ext4_namespace_find
    movzx edx, byte [r14 + 7]
    test rax, rax
    jnz .present
    cmp edx, 1
    jne .bad
    jmp .advance
.present:
    test edx, edx
    jz .advance
    cmp [rax + EXT4_NODE.kind], edx
    jne .bad
.advance:
    movzx eax, word [r14 + 4]
    add r14, rax
    jmp .record
.advance_block:
    add ebp, [r12 + EXT4_NAMESPACE.block_size]
    jc .bad
    jmp .block
.next_row:
    add r13, EXT4_NODE_size
    dec ebx
    jmp .row
.ok:
    xor eax, eax
    jmp .done
.bad:
    mov eax, 5
.done:
    add rsp, 8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

; RDI=namespace I/O context, RSI=regular-file inode, RDX=byte offset,
; RCX=byte count, R8=destination. RAX=bytes copied or -EIO.
; On an I/O failure after some progress return a short count. All
; block reads use a private page so failures cannot damage the output.
; The BSP owns the scratch and callbacks; callers must serialize.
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

; EDI=snapshot dirty state, ESI=latched writeback failure.
; Any unsynchronized mutation or uncertain writeback forces the RAM view.
ext4_read_uses_disk:
    xor eax, eax
    or edi, esi
    setz al
    ret

; RDI=directory row, ESI=dirty state, EDX=writeback failure.
; Unbacked original directories have no unsynchronized record edits:
; mutations must materialize first. Backed rows retain the clean/dirty policy.
ext4_directory_uses_disk:
    xor eax, eax
    test rdi, rdi
    jz .done
    cmp dword [rdi + EXT4_NODE.kind], 2
    jne .done
    cmp qword [rdi + EXT4_NODE.data], 0
    je .original
    or esi, edx
    setz al
.done:
    ret
.original:
    mov eax, 1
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

; RDI=namespace, RSI=directory row, RDX=name, ECX=name length.
; RAX=positive inode, zero miss, or negative error. Only original
; directory data is read; caller selects this path for clean namespaces.
ext4_original_directory_lookup:
    push rbx
    push r12
    push r13
    push r14
    push r15
    ; Keep the frame size visible to the ABI audit.
%if EXT4_DIRECTORY_STREAM_size != 32
    %error "directory stream stack frame size changed"
%endif
    sub rsp, 32
ext4_original_directory_lookup_frame_ready:
    mov r12, rdi
    mov r13, rsi
    mov r14, rdx
    mov r15d, ecx
    cmp dword [r13 + EXT4_NODE.kind], 2
    jne .bad
    cmp qword [r12 + EXT4_NAMESPACE.read_inode], 0
    je .bad
    mov edi, [r13 + EXT4_NODE.inode]
    test edi, edi
    jz .bad
    cmp edi, [r12 + EXT4_NAMESPACE.inode_count]
    ja .bad
    call [r12 + EXT4_NAMESPACE.read_inode]
    test rax, rax
    jz .bad
    cmp dword [rax + EXT4_INODE_SIZE_HI], 0
    jne .bad
    mov edx, [r13 + EXT4_NODE.size]
    cmp [rax + EXT4_INODE_SIZE_LO], edx
    jne .bad
    mov rbx, rax
ext4_original_directory_lookup_stream_setup:
    mov eax, [r12 + EXT4_NAMESPACE.block_size]
    mov [rsp + EXT4_DIRECTORY_STREAM.block_size], eax
    mov eax, [r12 + EXT4_NAMESPACE.inode_count]
    mov [rsp + EXT4_DIRECTORY_STREAM.inode_count], eax
    mov eax, [r12 + EXT4_NAMESPACE.has_filetype]
    mov [rsp + EXT4_DIRECTORY_STREAM.has_filetype], eax
    mov dword [rsp + EXT4_DIRECTORY_STREAM.reserved], 0
    mov rax, [r12 + EXT4_NAMESPACE.copy_block]
    mov [rsp + EXT4_DIRECTORY_STREAM.read_block], rax
    lea rax, [rel ext4_range_scratch]
    mov [rsp + EXT4_DIRECTORY_STREAM.scratch], rax
    mov rdi, rbx
    mov rsi, r14
    mov edx, r15d
    mov rcx, rsp
    call ext4_directory_stream_lookup
ext4_original_directory_lookup_stream_setup_end:
    jmp .done
.bad:
    mov rax, -5
.done:
    add rsp, 32
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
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

; RDI=symlink row, RSI=original target bytes (size already checked by
; writeback preflight against the raw inode). EAX=1 if valid, else 0.
; Original target bytes must be nonempty, bounded and NUL-free. A backed
; row must also match exactly; unbacked rows have no private target edits.
ext4_symlink_metadata_target_valid:
    xor eax, eax
    test rdi, rdi
    jz .done
    test rsi, rsi
    jz .done
    cmp dword [rdi + EXT4_NODE.kind], 7
    jne .done
    mov ecx, [rdi + EXT4_NODE.size]
    test ecx, ecx
    jz .done
    cmp ecx, 4096
    jae .done
    mov r8, [rdi + EXT4_NODE.data]
    mov r9, rsi
    mov rdi, rsi
    cld
    repne scasb
    je .done
    test r8, r8
    jz .valid
    mov ecx, edi
    sub ecx, r9d
    mov rdi, r8
    mov rsi, r9
    repe cmpsb
    jne .done
.valid:
    mov eax, 1
.done:
    ret

; RDI=namespace, RSI=original symlink row, RDX=aligned 4 KiB private page.
; EAX=0 valid target, 4 I/O failure, 6 malformed target. No row publication.
; All target bytes must be valid before the caller uses any of them.
ext4_original_symlink_target:
    push rbx
    push r12
    push r13
    push r14
    push r15
    mov r12, rdi
    mov r13, rsi
    mov r15, rdx
    test r15, r15
    jz .bad
    test r15d, 4095
    jnz .bad
    cmp dword [r13 + EXT4_NODE.kind], 7
    jne .bad
    mov ebx, [r12 + EXT4_NAMESPACE.block_size]
    cmp ebx, 1024
    jb .bad
    cmp ebx, 4096
    ja .bad
    lea eax, [rbx - 1]
    test ebx, eax
    jnz .bad
    mov eax, [r13 + EXT4_NODE.size]
    test eax, eax
    jz .bad
    cmp eax, 4096
    jae .bad
    cmp qword [r12 + EXT4_NAMESPACE.read_inode], 0
    je .bad
    mov edi, [r13 + EXT4_NODE.inode]
    test edi, edi
    jz .bad
    cmp edi, [r12 + EXT4_NAMESPACE.inode_count]
    ja .bad
    call [r12 + EXT4_NAMESPACE.read_inode]
    test rax, rax
    jz .io
    mov r14, rax
    movzx eax, word [r14 + EXT4_INODE_MODE]
    and eax, EXT4_S_IFMT
    cmp eax, EXT4_S_IFLNK
    jne .bad
    cmp dword [r14 + EXT4_INODE_SIZE_HI], 0
    jne .bad
    mov ecx, [r13 + EXT4_NODE.size]
    cmp [r14 + EXT4_INODE_SIZE_LO], ecx
    jne .bad
    mov eax, [r14 + EXT4_INODE_BLOCKS_LO]
    movzx edx, word [r14 + EXT4_INODE_BLOCKS_HI]
    or eax, edx
    jnz .blocks
    cmp ecx, 60
    ja .bad
    lea rsi, [r14 + EXT4_INODE_BLOCK]
    mov rdi, r15
    cld
    rep movsb
    jmp .validate
.blocks:
    cmp qword [r12 + EXT4_NAMESPACE.copy_block], 0
    je .bad
    xor ebx, ebx
.next:
    mov eax, ebx
    imul eax, [r12 + EXT4_NAMESPACE.block_size]
    cmp eax, [r13 + EXT4_NODE.size]
    jae .validate
    mov rdi, r14
    mov esi, ebx
    lea rdx, [r15 + rax]
    call [r12 + EXT4_NAMESPACE.copy_block]
    test eax, eax
    jnz .io
    inc ebx
    jmp .next
.validate:
    mov rdi, r15
    mov ecx, [r13 + EXT4_NODE.size]
    xor eax, eax
    cld
    repne scasb
    je .bad
    ; Do not expose bytes beyond the target to subsequent consumers.
    mov ecx, 4096
    sub ecx, [r13 + EXT4_NODE.size]
    rep stosb
    xor eax, eax
    jmp .done
.io:
    mov eax, 4
    jmp .done
.bad:
    mov eax, 6
.done:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

; RDI=namespace, RSI=original directory row, EDX=logical block,
; RCX=private output page, R8=block-relative cookie.
; EAX=0 valid, 1 bad geometry/I/O/records, 2 invalid cookie.
; Resolve the inode afresh; never expose directory holes as bytes.
ext4_original_directory_block:
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 16
    mov r12, rdi
    mov r13, rsi
    mov r14d, edx
    mov r15, rcx
    mov [rsp], r8
    test r15, r15
    jz .bad
    test r15d, 4095
    jnz .bad
    cmp dword [r13 + EXT4_NODE.kind], 2
    jne .bad
    mov ebx, [r12 + EXT4_NAMESPACE.block_size]
    cmp ebx, 1024
    jb .bad
    cmp ebx, 4096
    ja .bad
    lea eax, [rbx - 1]
    test eax, ebx
    jnz .bad
    mov edx, [r13 + EXT4_NODE.size]
    test edx, edx
    jz .bad
    test edx, eax
    jnz .bad
    mov eax, r14d
    imul rax, rbx
    cmp rax, rdx
    jae .bad
    cmp qword [r12 + EXT4_NAMESPACE.read_inode], 0
    je .bad
    cmp qword [r12 + EXT4_NAMESPACE.copy_block], 0
    je .bad
    mov edi, [r13 + EXT4_NODE.inode]
    test edi, edi
    jz .bad
    cmp edi, [r12 + EXT4_NAMESPACE.inode_count]
    ja .bad
    call [r12 + EXT4_NAMESPACE.read_inode]
    test rax, rax
    jz .bad
    movzx edx, word [rax + EXT4_INODE_MODE]
    and edx, EXT4_S_IFMT
    cmp edx, EXT4_S_IFDIR
    jne .bad
    cmp dword [rax + EXT4_INODE_SIZE_HI], 0
    jne .bad
    mov edx, [r13 + EXT4_NODE.size]
    cmp [rax + EXT4_INODE_SIZE_LO], edx
    jne .bad
    mov rdi, rax
    mov esi, r14d
    mov rdx, r15
    call [r12 + EXT4_NAMESPACE.copy_block]
    test eax, eax
    jnz .bad
    mov rdi, r15
    mov esi, ebx
    mov edx, ebx
    mov ecx, [r12 + EXT4_NAMESPACE.inode_count]
    mov r8d, [r12 + EXT4_NAMESPACE.has_filetype]
    mov r9, [rsp]
    call ext4_validate_directory
    jmp .done
.bad:
    mov eax, 1
.done:
    add rsp, 16
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

; RDI=namespace, RSI=child row, RDX=caller-owned aligned bounce page.
; Return a validated canonical record within that page, or zero.
; Read only the parent's block containing the canonical record.
ext4_original_canonical_entry:
    push rbx
    push r12
    push r13
    push r14
    push r15
    mov r12, rsi
    mov r13, rdx
    mov r14, [r12 + EXT4_NODE.parent]
    test r14, r14
    jz .bad
    cmp dword [r14 + EXT4_NODE.kind], 2
    jne .bad
    mov rax, [r12 + EXT4_NODE.entry_cookie]
    test rax, rax
    jz .bad
    dec rax
    test eax, 3
    jnz .bad
    mov edx, [r14 + EXT4_NODE.size]
    cmp rax, rdx
    jae .bad
    mov ebx, [rdi + EXT4_NAMESPACE.block_size]
    cmp ebx, 1024
    jb .bad
    cmp ebx, 4096
    ja .bad
    lea ecx, [rbx - 1]
    test ebx, ecx
    jnz .bad
    mov r15d, eax
    and r15d, ecx
    bsf ecx, ebx
    shr eax, cl
    mov edx, eax
    mov rsi, r14
    mov rcx, r13
    mov r8d, r15d
    call ext4_original_directory_block
    test eax, eax
    jnz .bad
    lea rax, [r13 + r15]
    mov edx, [r12 + EXT4_NODE.inode]
    test edx, edx
    jz .bad
    cmp [rax], edx
    jne .bad
    ; Directory validation already checked the complete block and name.
    jmp .done
.bad:
    xor eax, eax
.done:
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

; RDI=namespace, RSI=directory row, RDX=absolute byte cookie.
; Scan every block even after the cookie is found. Corruption takes
; precedence over an invalid cookie, exactly as for the RAM validator.
ext4_original_directory_validate:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 8
    mov r12, rdi
    mov r13, rsi
    mov r14, rdx
    mov ebx, [r12 + EXT4_NAMESPACE.block_size]
    cmp ebx, 1024
    jb .bad
    cmp ebx, 4096
    ja .bad
    lea eax, [rbx - 1]
    test eax, ebx
    jnz .bad
    mov r15d, [r13 + EXT4_NODE.size]
    test r15d, r15d
    jz .bad
    test r15d, eax
    jnz .bad
    mov dword [rsp], 2
    cmp r14, r15
    jne .scan
    mov dword [rsp], 0             ; EOF is a valid cookie
.scan:
    xor ebp, ebp
.next:
    mov rax, rbp
    imul rax, rbx
    cmp rax, r15
    jae .result
    xor r8d, r8d
    mov rdx, r14
    sub rdx, rax
    jc .read
    cmp rdx, rbx
    jae .read
    mov r8, rdx
    ; Remember whether this block owns the requested cookie.
    mov dword [rsp + 4], 1
    jmp .transfer
.read:
    mov dword [rsp + 4], 0
.transfer:
    mov rdi, r12
    mov rsi, r13
    mov edx, ebp
    lea rcx, [rel ext4_range_scratch]
    call ext4_original_directory_block
    cmp eax, 1
    je .bad
    cmp dword [rsp + 4], 0
    je .advance
    mov [rsp], eax
.advance:
    inc ebp
    jmp .next
.result:
    mov eax, [rsp]
    jmp .done
.bad:
    mov eax, 1
.done:
    add rsp, 8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

section .bss nobits alloc noexec write align=4096
ext4_range_scratch:
    resb 4096
ext4_range_scratch_end:
