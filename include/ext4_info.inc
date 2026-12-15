; Project Assembly ext4 on-disk constants (little-endian, offsets in bytes).
; The primary superblock starts 1024 bytes into the volume.
%define EXT4_SUPERBLOCK_LBA      2          ; with 512-byte NVMe LBAs
%define EXT4_SUPER_MAGIC         0xEF53
%define EXT4_SB_INODES_COUNT     0x00
%define EXT4_SB_BLOCKS_COUNT_LO  0x04
%define EXT4_SB_LOG_BLOCK_SIZE   0x18
%define EXT4_SB_MAGIC            0x38
%define EXT4_SB_VOLUME_NAME      0x78
%define EXT4_SB_FIRST_DATA_BLOCK 0x14
%define EXT4_SB_INODES_PER_GROUP 0x28
%define EXT4_SB_INODE_SIZE       0x58
%define EXT4_SB_FEATURE_INCOMPAT 0x60
%define EXT4_SB_FEATURE_RO_COMPAT 0x64
%define EXT4_SB_CREATOR_OS     0x48
%define EXT4_OS_LINUX            0
%define EXT4_SB_BLOCKS_COUNT_HI  0x150
%define EXT4_SB_DESC_SIZE        0xFE
%define EXT4_FEATURE_INCOMPAT_64BIT 0x80
%define EXT4_FEATURE_INCOMPAT_FILETYPE 0x02
%define EXT4_FEATURE_INCOMPAT_EXTENTS 0x40
%define EXT4_FEATURE_INCOMPAT_FLEX_BG 0x200
%define EXT4_FEATURE_INCOMPAT_CSUM_SEED 0x2000
%define EXT4_FEATURE_RO_COMPAT_METADATA_CSUM 0x0400
%define EXT4_FEATURE_INCOMPAT_SUPPORTED (EXT4_FEATURE_INCOMPAT_FILETYPE | EXT4_FEATURE_INCOMPAT_EXTENTS | EXT4_FEATURE_INCOMPAT_64BIT | EXT4_FEATURE_INCOMPAT_FLEX_BG)
; Block group descriptor fields.
%define EXT4_BG_INODE_TABLE_LO   0x08
%define EXT4_BG_INODE_TABLE_HI   0x28
; Inode fields.
%define EXT4_ROOT_INODE          2
%define EXT4_INODE_MODE          0x00
%define EXT4_INODE_UID_LO        0x02
%define EXT4_INODE_UID_HI        0x78
%define EXT4_INODE_SIZE_LO       0x04
%define EXT4_INODE_GID_LO        0x18
%define EXT4_INODE_GID_HI        0x7A
%define EXT4_INODE_LINKS         0x1A
%define EXT4_INODE_BLOCKS_LO     0x1C
%define EXT4_INODE_FLAGS         0x20
%define EXT4_INODE_BLOCK         0x28
%define EXT4_INODE_SIZE_HI       0x6C
%define EXT4_EXTENTS_FL          0x00080000
%define EXT4_EXT_MAGIC           0xF30A
