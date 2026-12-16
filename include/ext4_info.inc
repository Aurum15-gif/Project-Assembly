; Project Assembly ext4 on-disk constants (little-endian, offsets in bytes).
; The primary superblock starts 1024 bytes into the volume.
%define EXT4_SUPERBLOCK_LBA      2          ; with 512-byte NVMe LBAs
%define EXT4_SUPER_MAGIC         0xEF53
%define EXT4_SB_INODES_COUNT     0x00
%define EXT4_SB_BLOCKS_COUNT_LO  0x04
%define EXT4_SB_BLOCKS_COUNT_HI  0x150
%define EXT4_SB_LOG_BLOCK_SIZE   0x18
%define EXT4_SB_MAGIC            0x38
%define EXT4_SB_VOLUME_NAME      0x78
%define EXT4_SB_FIRST_DATA_BLOCK 0x14
%define EXT4_SB_FREE_BLOCKS_LO   0x0C
%define EXT4_SB_FREE_BLOCKS_HI   0x158
%define EXT4_SB_RESERVED_BLOCKS_LO 0x08
%define EXT4_SB_RESERVED_BLOCKS_HI 0x154
%define EXT4_SB_BLOCKS_PER_GROUP 0x20
%define EXT4_SB_STATE            0x3A
%define EXT4_SB_CHECKSUM         0x3FC
%define EXT4_SB_INODES_PER_GROUP 0x28
%define EXT4_SB_INODE_SIZE       0x58
%define EXT4_SB_FEATURE_INCOMPAT 0x60
%define EXT4_SB_FEATURE_RO_COMPAT 0x64
%define EXT4_SB_CREATOR_OS     0x48
%define EXT4_OS_LINUX            0
%define EXT4_SB_DESC_SIZE        0xFE
%define EXT4_SB_UUID             0x68
%define EXT4_SB_CHECKSUM_TYPE    0x175
%define EXT4_SB_CHECKSUM_SEED    0x270
%define EXT4_CSUM_TYPE_CRC32C    1
%define EXT4_FEATURE_INCOMPAT_64BIT 0x80
%define EXT4_FEATURE_INCOMPAT_FILETYPE 0x02
%define EXT4_FEATURE_INCOMPAT_EXTENTS 0x40
%define EXT4_FEATURE_INCOMPAT_FLEX_BG 0x200
%define EXT4_FEATURE_INCOMPAT_CSUM_SEED 0x2000
%define EXT4_FEATURE_RO_COMPAT_BIGALLOC 0x0200
%define EXT4_FEATURE_RO_COMPAT_METADATA_CSUM 0x0400
%define EXT4_FEATURE_INCOMPAT_SUPPORTED (EXT4_FEATURE_INCOMPAT_FILETYPE | EXT4_FEATURE_INCOMPAT_EXTENTS | EXT4_FEATURE_INCOMPAT_64BIT | EXT4_FEATURE_INCOMPAT_FLEX_BG | EXT4_FEATURE_INCOMPAT_CSUM_SEED)
; Block group descriptor fields.
%define EXT4_BG_INODE_TABLE_LO   0x08
%define EXT4_BG_INODE_TABLE_HI   0x28
%define EXT4_BG_BLOCK_BITMAP_LO  0x00
%define EXT4_BG_INODE_BITMAP_LO  0x04
%define EXT4_BG_FREE_BLOCKS_LO   0x0C
%define EXT4_BG_FLAGS            0x12
%define EXT4_BG_BLOCK_CSUM_LO    0x18
%define EXT4_BG_CHECKSUM         0x1E
%define EXT4_BG_BLOCK_BITMAP_HI  0x20
%define EXT4_BG_INODE_BITMAP_HI  0x24
%define EXT4_BG_FREE_BLOCKS_HI   0x2C
%define EXT4_BG_BLOCK_CSUM_HI    0x38
%define EXT4_BG_BLOCK_UNINIT     0x02
; Four direct-mapped clean read slots; block zero is the invalid tag.
%define EXT4_READ_CACHE_SLOTS 4
%define EXT4_READ_CACHE_SLOT_BYTES 4096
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
; Streaming lookup parameters: read callback returns 0, 1 (bad mapping),
; or -1 (I/O error); scratch is a separate page-aligned buffer.
struc EXT4_DIRECTORY_STREAM
    .block_size:  resd 1
    .inode_count: resd 1
    .has_filetype: resd 1
    .reserved:    resd 1
    .read_block:  resq 1
    .scratch:     resq 1
endstruc
%if EXT4_DIRECTORY_STREAM_size != 32
    %error "EXT4_DIRECTORY_STREAM layout changed"
%endif
; Inode fields.
%define EXT4_DIRECTORY_MAX_BLOCKS 16
%define EXT4_DIRECTORY_CACHE_BYTES (EXT4_DIRECTORY_MAX_BLOCKS * 4096)
%define EXT4_ROOT_INODE          2
%define EXT4_INODE_MODE          0x00
%define EXT4_INODE_UID_LO        0x02
%define EXT4_INODE_UID_HI        0x78
%define EXT4_INODE_SIZE_LO       0x04
%define EXT4_INODE_ATIME         0x08
%define EXT4_INODE_CTIME         0x0C
%define EXT4_INODE_MTIME         0x10
%define EXT4_INODE_CTIME_EXTRA   0x84
%define EXT4_INODE_MTIME_EXTRA   0x88
%define EXT4_INODE_ATIME_EXTRA   0x8C
%define EXT4_NODE_TIMES_SIZE     48     ; atime, mtime, ctime: sec/ns qwords
%define EXT4_INODE_GID_LO        0x18
%define EXT4_INODE_GID_HI        0x7A
%define EXT4_INODE_LINKS         0x1A
%define EXT4_INODE_BLOCKS_LO     0x1C
%define EXT4_INODE_BLOCKS_HI     0x74
%define EXT4_INODE_HUGE_FILE_FL  0x00040000
%define EXT4_FEATURE_RO_COMPAT_HUGE_FILE 0x0008
%define EXT4_INODE_FLAGS         0x20
%define EXT4_INODE_BLOCK         0x28
%define EXT4_INODE_SIZE_HI       0x6C
%define EXT4_INODE_GENERATION    0x64
%define EXT4_INODE_CHECKSUM_LO   0x7C
%define EXT4_INODE_EXTRA_ISIZE   0x80
%define EXT4_INODE_CHECKSUM_HI   0x82
%define EXT4_S_IFMT              0xF000
%define EXT4_S_IFDIR             0x4000
%define EXT4_EXTENTS_FL          0x00080000
%define EXT4_EXT_MAGIC           0xF30A
%define EXT4_EXT_HEADER_SIZE     12
%define EXT4_EXTENT_SIZE         12
%define EXT4_EXTENT_ROOT_MAX     4
%define EXT4_EXTENT_MAX_DEPTH    5
%define EXT4_EXTENT_INITIALIZED_MAX 0x8000

; Boot-time, read-only namespace. The arena is a supervisor-only direct
; alias of driver-owned frames. Rows never move once added to the queue.
%define EXT4_S_IFREG              0x8000
%define EXT4_S_IFLNK              0xA000
%define EXT4_CACHE_MAX_NODES      128
%define EXT4_PATH_MAX             4096   ; Linux PATH_MAX, including the NUL
%define EXT4_SYMLINK_MAX          40     ; Linux MAXSYMLINKS
%define EXT4_CACHE_PAGE_COUNT     1024
%define EXT4_CACHE_BYTES          (EXT4_CACHE_PAGE_COUNT * 4096)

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
    .entry:          resq 1    ; first dirent, NULL for root
    .kind:           resd 1    ; ext4 type, verified against i_mode
    .references:     resd 1    ; directory entries, excluding dot and dot-dot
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
