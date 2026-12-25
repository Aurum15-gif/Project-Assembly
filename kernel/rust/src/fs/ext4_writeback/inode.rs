//! Fields of an on-disk inode with the common 256-byte layout.

use super::super::ext4_checksum;
use super::bytes::{get16, get32, put16, put32};

pub(crate) const BYTES: usize = 256;
pub(super) const ROOT_BYTES: usize = 60;
pub(super) const EXTENTS: u32 = 0x0008_0000;
/// The directory has an index of its names, which this writer drops.
pub(super) const INDEXED: u32 = 0x1000;

const MODE: usize = 0x00;
const UID_LOW: usize = 0x02;
const SIZE_LOW: usize = 0x04;
const ACCESS: usize = 0x08;
const CHANGE: usize = 0x0C;
const MODIFY: usize = 0x10;
/// The time of deletion, or the next inode in the list of orphans.
const DELETED: usize = 0x14;
const GID_LOW: usize = 0x18;
const LINKS: usize = 0x1A;
const SECTORS_LOW: usize = 0x1C;
const FLAGS: usize = 0x20;
const ROOT: usize = 0x28;
const GENERATION: usize = 0x64;
const ATTRIBUTES_LOW: usize = 0x68;
const SIZE_HIGH: usize = 0x6C;
const SECTORS_HIGH: usize = 0x74;
const ATTRIBUTES_HIGH: usize = 0x76;
const UID_HIGH: usize = 0x78;
const GID_HIGH: usize = 0x7A;
const CHECKSUM_LOW: usize = 0x7C;
const EXTRA_SIZE: usize = 0x80;
const CHECKSUM_HIGH: usize = 0x82;
const CHANGE_EXTRA: usize = 0x84;
const MODIFY_EXTRA: usize = 0x88;
const ACCESS_EXTRA: usize = 0x8C;
const CREATE: usize = 0x90;
const CREATE_EXTRA: usize = 0x94;
/// The fields after the first 128 bytes that a new inode has.
const EXTRA_BYTES: u16 = 32;
/// A directory with more links than this counts them as one.
const MOST_LINKS: u32 = 64999;

/// Seconds since the epoch and nanoseconds.
pub(super) type Stamp = (i64, u64);

#[derive(Clone, Copy)]
pub(super) struct Times {
    pub(super) access: Stamp,
    pub(super) modify: Stamp,
    pub(super) change: Stamp,
}

/// The nearest time that 34 bits of seconds and 30 bits of nanoseconds hold.
fn encode((seconds, nanoseconds): Stamp) -> (u32, u32) {
    let seconds = seconds.clamp(-0x8000_0000, 0x3_7FFF_FFFF);
    let low = seconds as u32;
    let epoch = (seconds.wrapping_sub(i64::from(low as i32)) >> 32) as u32;
    (low, epoch & 3 | (nanoseconds.min(999_999_999) as u32) << 2)
}

/// A copy of an inode, with the location it was read from.
#[derive(Clone, Copy)]
pub(crate) struct Inode {
    pub(crate) bytes: [u8; BYTES],
    pub(super) block: u64,
    pub(crate) offset: usize,
}

impl Inode {
    /// Start a new file in this place. Its blocks and links come later.
    pub(super) fn begin(&mut self, mode: u16, created: Stamp) {
        let generation = self.generation().wrapping_add(created.1 as u32 | 1);
        self.bytes = [0; BYTES];
        put16(&mut self.bytes, MODE, mode);
        put32(&mut self.bytes, GENERATION, generation);
        put16(&mut self.bytes, EXTRA_SIZE, EXTRA_BYTES);
        let (low, extra) = encode(created);
        put32(&mut self.bytes, CREATE, low);
        put32(&mut self.bytes, CREATE_EXTRA, extra);
    }

    pub(crate) fn mode(&self) -> u16 { get16(&self.bytes, MODE) }
    pub(crate) fn size(&self) -> u32 { get32(&self.bytes, SIZE_LOW) }
    pub(crate) fn size_high(&self) -> u32 { get32(&self.bytes, SIZE_HIGH) }
    pub(crate) fn flags(&self) -> u32 { get32(&self.bytes, FLAGS) }
    pub(super) fn links(&self) -> u16 { get16(&self.bytes, LINKS) }
    pub(super) fn deleted(&self) -> u32 { get32(&self.bytes, DELETED) }
    pub(super) fn generation(&self) -> u32 { get32(&self.bytes, GENERATION) }
    pub(super) fn is_directory(&self) -> bool { self.mode() & 0o170000 == 0o040000 }

    /// The block with the extended attributes, or zero.
    pub(super) fn attributes(&self) -> u64 {
        u64::from(get16(&self.bytes, ATTRIBUTES_HIGH)) << 32 | u64::from(get32(&self.bytes, ATTRIBUTES_LOW))
    }

    /// The first node of the extent tree, or the target of a short symlink.
    pub(super) fn root(&self) -> &[u8] {
        self.bytes.get(ROOT..ROOT + ROOT_BYTES).unwrap_or(&[])
    }

    pub(super) fn set_root(&mut self, root: &[u8]) {
        for (target, byte) in self.bytes.iter_mut().skip(ROOT).take(ROOT_BYTES).zip(root) {
            *target = *byte;
        }
    }

    pub(super) fn checksum_matches(&self, seed: u32, number: u32) -> bool {
        let sum = ext4_checksum::inode(seed, number, &self.bytes);
        sum as u16 == get16(&self.bytes, CHECKSUM_LOW)
            && (sum >> 16) as u16 == get16(&self.bytes, CHECKSUM_HIGH)
    }

    /// Update the checksum after the last change.
    pub(super) fn seal(&mut self, seed: u32, number: u32) {
        let sum = ext4_checksum::inode(seed, number, &self.bytes);
        put16(&mut self.bytes, CHECKSUM_LOW, sum as u16);
        put16(&mut self.bytes, CHECKSUM_HIGH, (sum >> 16) as u16);
    }

    pub(super) fn set_mode(&mut self, mode: u16) { put16(&mut self.bytes, MODE, mode) }
    pub(super) fn set_flags(&mut self, flags: u32) { put32(&mut self.bytes, FLAGS, flags) }
    pub(super) fn set_deleted(&mut self, word: u32) { put32(&mut self.bytes, DELETED, word) }

    pub(super) fn set_size(&mut self, size: u64) {
        put32(&mut self.bytes, SIZE_LOW, size as u32);
        put32(&mut self.bytes, SIZE_HIGH, (size >> 32) as u32);
    }

    pub(super) fn set_links(&mut self, links: u32) {
        put16(&mut self.bytes, LINKS, if links > MOST_LINKS { 1 } else { links as u16 });
    }

    /// Count the 4 KiB blocks of the file, with those that describe it.
    pub(super) fn set_blocks(&mut self, blocks: u64) {
        let sectors = (blocks + u64::from(self.attributes() != 0)) * 8;
        put32(&mut self.bytes, SECTORS_LOW, sectors as u32);
        put16(&mut self.bytes, SECTORS_HIGH, (sectors >> 32) as u16);
    }

    pub(super) fn sectors(&self) -> u64 {
        u64::from(get16(&self.bytes, SECTORS_HIGH)) << 32 | u64::from(get32(&self.bytes, SECTORS_LOW))
    }

    pub(super) fn set_owner(&mut self, uid: u32, gid: u32) {
        put16(&mut self.bytes, UID_LOW, uid as u16);
        put16(&mut self.bytes, UID_HIGH, (uid >> 16) as u16);
        put16(&mut self.bytes, GID_LOW, gid as u16);
        put16(&mut self.bytes, GID_HIGH, (gid >> 16) as u16);
    }

    pub(super) fn set_times(&mut self, times: &Times) {
        let extra = get16(&self.bytes, EXTRA_SIZE) as usize;
        for (stamp, low, high) in [
            (times.access, ACCESS, ACCESS_EXTRA), (times.modify, MODIFY, MODIFY_EXTRA),
            (times.change, CHANGE, CHANGE_EXTRA),
        ] {
            let (seconds, rest) = encode(stamp);
            put32(&mut self.bytes, low, seconds);
            // Old inodes can have attributes where the finer time would be.
            if high + 4 <= 128 + extra {
                put32(&mut self.bytes, high, rest);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_outside_the_range_of_the_disk_take_its_nearest_end() {
        assert_eq!(encode((-1, 1)), (0xFFFF_FFFF, 1 << 2));
        assert_eq!(encode((0x1_0000_0002, 999_999_999)), (2, 999_999_999 << 2 | 1));
        assert_eq!(encode((0x3_7FFF_FFFF, 7)), (0x7FFF_FFFF, 7 << 2 | 3));
        assert_eq!(encode((i64::MAX, u64::MAX)), encode((0x3_7FFF_FFFF, 999_999_999)));
        assert_eq!(encode((i64::MIN, 0)), encode((-0x8000_0000, 0)));
    }

    #[test]
    fn a_new_inode_differs_from_the_one_that_had_its_place() {
        let mut inode = Inode { bytes: [0xFF; BYTES], block: 5, offset: 256 };
        inode.begin(0o100644, (3, 8));
        assert_eq!((inode.mode(), inode.size(), inode.links()), (0o100644, 0, 0));
        assert_ne!(inode.generation(), 0xFFFF_FFFF);
        inode.set_links(65000);
        inode.set_blocks(1 << 40);
        assert_eq!((inode.links(), inode.sectors()), (1, 8 << 40));
    }
}
