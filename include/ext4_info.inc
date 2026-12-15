; Project Assembly ext4 on-disk constants (little-endian, offsets in bytes).
; The primary superblock starts 1024 bytes into the volume.
%define EXT4_SUPERBLOCK_LBA      2          ; with 512-byte NVMe LBAs
%define EXT4_SUPER_MAGIC         0xEF53
%define EXT4_SB_INODES_COUNT     0x00
%define EXT4_SB_LOG_BLOCK_SIZE   0x18
%define EXT4_SB_MAGIC            0x38
%define EXT4_SB_VOLUME_NAME      0x78
