//! Checks the ext4 superblock and derives the geometry the reader uses.

use super::ext4_checksum::crc32c;
use super::ext4_extents::InodeReader;

/// Bytes of the on-disk superblock.
pub const BYTES: usize = 1024;

const INODES_COUNT: usize = 0x00;
const BLOCKS_COUNT_LOW: usize = 0x04;
const FIRST_DATA_BLOCK: usize = 0x14;
const LOG_BLOCK_SIZE: usize = 0x18;
const INODES_PER_GROUP: usize = 0x28;
const MAGIC: usize = 0x38;
const CREATOR_OS: usize = 0x48;
const INODE_SIZE: usize = 0x58;
const FEATURE_INCOMPAT: usize = 0x60;
const FEATURE_RO_COMPAT: usize = 0x64;
const UUID: usize = 0x68;
const VOLUME_NAME: usize = 0x78;
const DESCRIPTOR_SIZE: usize = 0xFE;
const BLOCKS_COUNT_HIGH: usize = 0x150;
const CHECKSUM_TYPE: usize = 0x175;
const CHECKSUM_SEED: usize = 0x270;

const SUPER_MAGIC: u16 = 0xEF53;
const OS_LINUX: u32 = 0;
const ROOT_INODE: u32 = 2;
const SECTOR_BYTES: u64 = 512;

const FILETYPE: u32 = 0x0002;
/// The journal may have changes that are not in their places yet.
const RECOVER: u32 = 0x0004;
const EXTENTS: u32 = 0x0040;
const WIDE_BLOCKS: u32 = 0x0080;
const FLEX_BG: u32 = 0x0200;
const CSUM_SEED: u32 = 0x2000;
const SUPPORTED: u32 = FILETYPE | RECOVER | EXTENTS | WIDE_BLOCKS | FLEX_BG | CSUM_SEED;

pub const RO_HUGE_FILE: u32 = 0x0008;
const RO_BIGALLOC: u32 = 0x0200;
const RO_METADATA_CSUM: u32 = 0x0400;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Geometry {
    /// Limits and layout, with nothing cached yet.
    pub reader: InodeReader,
    pub ro_compat: u32,
    pub has_filetype: bool,
    pub checksum_type: u8,
    pub checksum_seed: u32,
}

fn u16_at(bytes: &[u8; BYTES], offset: usize) -> Option<u16> {
    Some(u16::from_le_bytes(*bytes.get(offset..)?.first_chunk()?))
}

fn u32_at(bytes: &[u8; BYTES], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(*bytes.get(offset..)?.first_chunk()?))
}

/// The block size of anything that looks like ext4, supported or not.
pub fn block_size(bytes: &[u8; BYTES]) -> Option<u32> {
    let shift = u32_at(bytes, LOG_BLOCK_SIZE)?;
    (u16_at(bytes, MAGIC)? == SUPER_MAGIC && shift <= 6).then(|| 1024 << shift)
}

pub fn volume_name(bytes: &[u8; BYTES]) -> &[u8] {
    bytes.get(VOLUME_NAME..VOLUME_NAME + 16).unwrap_or(&[])
}

fn check(condition: bool) -> Option<()> {
    condition.then_some(())
}

impl Geometry {
    /// `None` for a layout this reader does not implement, or for a volume
    /// that does not fit in the `sectors` of its device.
    ///
    /// Metadata checksums are not verified here or by the reader.
    pub fn parse(bytes: &[u8; BYTES], sectors: u64) -> Option<Self> {
        let word = |offset| u32_at(bytes, offset);
        let block_size = block_size(bytes)?;
        // Every transfer buffer is one page.
        check(block_size <= 4096)?;
        // The high halves of the inode owner have Linux-specific meanings.
        check(word(CREATOR_OS)? == OS_LINUX)?;

        let incompat = word(FEATURE_INCOMPAT)?;
        let ro_compat = word(FEATURE_RO_COMPAT)?;
        check(incompat & EXTENTS != 0 && incompat & !SUPPORTED == 0)?;
        // Extents address clusters instead of blocks with BIGALLOC.
        check(ro_compat & RO_BIGALLOC == 0)?;
        check(incompat & CSUM_SEED == 0 || ro_compat & RO_METADATA_CSUM != 0)?;

        let inode_count = word(INODES_COUNT)?;
        check(inode_count >= ROOT_INODE)?;
        let wide = incompat & WIDE_BLOCKS != 0;
        let high = if wide { word(BLOCKS_COUNT_HIGH)? } else { 0 };
        let block_count = u64::from(high) << 32 | u64::from(word(BLOCKS_COUNT_LOW)?);
        check(block_count != 0)?;
        let per_block = u64::from(block_size) / SECTOR_BYTES;
        check(block_count.checked_mul(per_block)? <= sectors)?;

        // A record lies in one block, and a group has at least one block of
        // inodes and at most one block of inode bitmap.
        let inode_size = u32::from(u16_at(bytes, INODE_SIZE)?);
        check(inode_size >= 128 && block_size.checked_rem(inode_size)? == 0)?;
        let inodes_per_group = word(INODES_PER_GROUP)?;
        check(inodes_per_group >= block_size.checked_div(inode_size)?)?;
        check(inodes_per_group <= block_size * 8)?;

        let desc_size = if wide { u32::from(u16_at(bytes, DESCRIPTOR_SIZE)?) } else { 32 };
        check(!wide || (64..=1024).contains(&desc_size))?;
        check(block_size.checked_rem(desc_size)? == 0)?;
        // Without META_BG the descriptor table directly follows the superblock.
        let first = word(FIRST_DATA_BLOCK)?;
        check(first == u32::from(block_size == 1024))?;

        Some(Self {
            reader: InodeReader {
                block_count,
                gdt_start: u64::from(first) + 1,
                cached_gdt: 0,
                disk_block: 0,
                inode_count,
                inodes_per_group,
                block_size,
                inode_size,
                desc_size,
                inode_offset: 0,
            },
            ro_compat,
            has_filetype: incompat & FILETYPE != 0,
            checksum_type: *bytes.get(CHECKSUM_TYPE)?,
            checksum_seed: if incompat & CSUM_SEED != 0 {
                word(CHECKSUM_SEED)?
            } else {
                crc32c(!0, bytes.get(UUID..UUID + 16)?)
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Super([u8; BYTES]);

    impl Super {
        /// 4096 blocks of 4 KiB, 1024 inodes, one group.
        fn new() -> Self {
            Self([0; BYTES])
                .word(INODES_COUNT, 1024).word(BLOCKS_COUNT_LOW, 4096)
                .word(LOG_BLOCK_SIZE, 2).word(INODES_PER_GROUP, 1024)
                .half(MAGIC, SUPER_MAGIC).half(INODE_SIZE, 256).half(DESCRIPTOR_SIZE, 64)
                .word(FEATURE_INCOMPAT, FILETYPE | EXTENTS | WIDE_BLOCKS | FLEX_BG)
                .word(FEATURE_RO_COMPAT, RO_METADATA_CSUM)
        }
        fn word(mut self, offset: usize, value: u32) -> Self {
            self.0[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
            self
        }
        fn half(mut self, offset: usize, value: u16) -> Self {
            self.0[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
            self
        }
        fn parse(&self) -> Option<Geometry> { Geometry::parse(&self.0, 4096 * 8) }
    }

    #[test]
    fn reads_the_layout_and_derives_the_uuid_seed() {
        let mut volume = Super::new();
        volume.0[UUID..UUID + 9].copy_from_slice(b"123456789");
        volume.0[CHECKSUM_TYPE] = 1;
        let seed = crc32c(!0, &volume.0[UUID..UUID + 16]);
        assert_eq!(volume.parse(), Some(Geometry {
            reader: InodeReader {
                block_count: 4096, gdt_start: 1, inode_count: 1024, inodes_per_group: 1024,
                block_size: 4096, inode_size: 256, desc_size: 64, ..InodeReader::default()
            },
            ro_compat: RO_METADATA_CSUM, has_filetype: true, checksum_type: 1, checksum_seed: seed,
        }));
    }

    #[test]
    fn explicit_seed_needs_metadata_checksums() {
        let volume = Super::new().word(FEATURE_INCOMPAT, EXTENTS | CSUM_SEED)
            .word(CHECKSUM_SEED, 0x1234_5678);
        let geometry = volume.parse().unwrap();
        assert_eq!((geometry.checksum_seed, geometry.has_filetype), (0x1234_5678, false));
        assert_eq!(volume.word(FEATURE_RO_COMPAT, 0).parse(), None);
    }

    #[test]
    fn small_blocks_move_the_descriptor_table_and_narrow_volumes_ignore_wide_fields() {
        let volume = Super::new().word(LOG_BLOCK_SIZE, 0).word(FIRST_DATA_BLOCK, 1)
            .word(FEATURE_INCOMPAT, EXTENTS).half(DESCRIPTOR_SIZE, 7).word(BLOCKS_COUNT_HIGH, 9);
        let reader = volume.parse().unwrap().reader;
        assert_eq!((reader.block_size, reader.gdt_start, reader.desc_size, reader.block_count),
                   (1024, 2, 32, 4096));
    }

    #[test]
    fn the_volume_must_fit_its_device() {
        let volume = Super::new();
        assert!(Geometry::parse(&volume.0, 4096 * 8 - 1).is_none());
        for high in [1, u32::MAX] {
            assert_eq!(Super::new().word(BLOCKS_COUNT_HIGH, high).parse(), None);
        }
        let huge = Super::new().word(BLOCKS_COUNT_HIGH, u32::MAX);
        assert!(Geometry::parse(&huge.0, u64::MAX).is_none());
    }

    #[test]
    fn refuses_unsupported_or_inconsistent_layouts() {
        let new = Super::new;
        for (name, volume) in [
            ("magic", new().half(MAGIC, 0)),
            ("64-KiB blocks", new().word(LOG_BLOCK_SIZE, 6)),
            ("block size shift", new().word(LOG_BLOCK_SIZE, 40)),
            ("creator", new().word(CREATOR_OS, 1)),
            ("no extents", new().word(FEATURE_INCOMPAT, FILETYPE)),
            ("journal device", new().word(FEATURE_INCOMPAT, EXTENTS | 8)),
            ("META_BG", new().word(FEATURE_INCOMPAT, EXTENTS | 0x10)),
            ("BIGALLOC", new().word(FEATURE_RO_COMPAT, RO_BIGALLOC)),
            ("no root inode", new().word(INODES_COUNT, 1)),
            ("no blocks", new().word(BLOCKS_COUNT_LOW, 0)),
            ("first data block", new().word(FIRST_DATA_BLOCK, 1)),
            ("small inode", new().half(INODE_SIZE, 64)),
            ("zero inode", new().half(INODE_SIZE, 0)),
            ("odd inode", new().half(INODE_SIZE, 384)),
            ("large inode", new().half(INODE_SIZE, 8192)),
            ("no inodes per group", new().word(INODES_PER_GROUP, 0)),
            ("few inodes per group", new().word(INODES_PER_GROUP, 15)),
            ("inode bitmap overflow", new().word(INODES_PER_GROUP, 32769)),
            ("zero descriptor", new().half(DESCRIPTOR_SIZE, 0)),
            ("small descriptor", new().half(DESCRIPTOR_SIZE, 32)),
            ("odd descriptor", new().half(DESCRIPTOR_SIZE, 72)),
            ("large descriptor", new().half(DESCRIPTOR_SIZE, 2048)),
        ] {
            assert_eq!(volume.parse(), None, "{name}");
        }
        assert_eq!(block_size(&new().word(LOG_BLOCK_SIZE, 6).0), Some(65536));
        assert_eq!(block_size(&new().word(LOG_BLOCK_SIZE, 7).0), None);
    }
}
