; Resident ext4 records shared with Rust.
; Demand inode reader geometry and descriptor cache state.
struc EXT4_INODE_READER
    .block_count:       resq 1
    .gdt_start:         resq 1
    .cached_gdt:        resq 1    ; zero = invalid
    .disk_block:        resq 1    ; zero = no successful inode read
    .inode_count:       resd 1
    .inodes_per_group:  resd 1
    .block_size:        resd 1
    .inode_size:        resd 1
    .desc_size:         resd 1
    .inode_offset:      resd 1
endstruc
%if EXT4_INODE_READER_size != 56
    %error "EXT4_INODE_READER layout changed"
%endif
%define EXT4_NODE_TIMES_SIZE     48     ; atime, mtime, ctime: sec/ns qwords

; Boot-time, read-only namespace. The arena is a supervisor-only direct
; alias of driver-owned frames. Rows never move once added to the queue.
%define EXT4_CACHE_MAX_NODES      128

struc EXT4_NODE
    .inode:          resd 1
    .mode:           resd 1
    .uid:            resd 1
    .gid:            resd 1
    .nlink:          resd 1
    .size:           resd 1
    .blocks:         resq 1
    .data:           resq 1
    .parent:         resq 1    ; root points to itself
    .entry_cookie:   resq 1    ; canonical parent-relative byte offset + 1; 0 absent
    .kind:           resd 1    ; ext4 type, verified against i_mode
    .references:     resd 1    ; global i_links_count for non-directories; one parent link for directories
endstruc
%if EXT4_NODE_size != 64
    %error "EXT4_NODE layout changed"
%endif

struc EXT4_NAMESPACE
    .arena:          resq 1
    .capacity:       resd 1
    .used:           resd 1
    .block_size:     resd 1
    .inode_count:    resd 1
    .has_filetype:   resd 1
    .ro_compat:      resd 1
    .read_inode:     resq 1
    .copy_block:     resq 1
    .count:          resd 1
    .inode_size:     resd 1    ; on-disk record size, at least 128 bytes
    .nodes:          resb EXT4_CACHE_MAX_NODES * EXT4_NODE_size
    .times:          resb EXT4_CACHE_MAX_NODES * EXT4_NODE_TIMES_SIZE
endstruc
%if EXT4_NAMESPACE_size != 56 + EXT4_CACHE_MAX_NODES * (EXT4_NODE_size + EXT4_NODE_TIMES_SIZE)
    %error "EXT4_NAMESPACE layout changed"
%endif
