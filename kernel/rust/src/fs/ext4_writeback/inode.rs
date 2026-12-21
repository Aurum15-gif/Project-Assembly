//! Fields of an on-disk inode with the common 256-byte layout.

use super::super::ext4_checksum;
use super::volume::Volume;

pub(super) const BYTES: usize = 256;
pub(super) const ROOT_BYTES: usize = 60;
/// The only inode flag this writer accepts.
pub(super) const EXTENTS: u32 = 0x0008_0000;

const MODE: usize = 0x00;
const UID_LOW: usize = 0x02;
const SIZE_LOW: usize = 0x04;
const ACCESS: usize = 0x08;
const CHANGE: usize = 0x0C;
const MODIFY: usize = 0x10;
const GID_LOW: usize = 0x18;
const SECTORS_LOW: usize = 0x1C;
const FLAGS: usize = 0x20;
const ROOT: usize = 0x28;
const GENERATION: usize = 0x64;
const FILE_ACL_LOW: usize = 0x68;
const SIZE_HIGH: usize = 0x6C;
const SECTORS_HIGH: usize = 0x74;
const FILE_ACL_HIGH: usize = 0x76;
const UID_HIGH: usize = 0x78;
const GID_HIGH: usize = 0x7A;
const CHECKSUM_LOW: usize = 0x7C;
const EXTRA_SIZE: usize = 0x80;
const CHECKSUM_HIGH: usize = 0x82;
const CHANGE_EXTRA: usize = 0x84;
const MODIFY_EXTRA: usize = 0x88;
const ACCESS_EXTRA: usize = 0x8C;
/// Inode fields before `EXTRA_SIZE` more bytes and the inline attributes.
const BASE_BYTES: usize = 128;

/// Seconds since the epoch and nanoseconds.
pub(super) type Stamp = (i64, u64);

pub(super) struct Times {
    pub(super) access: Stamp,
    pub(super) modify: Stamp,
    pub(super) change: Stamp,
}

/// The range of the 34-bit seconds and 30-bit nanoseconds on disk.
pub(super) fn representable((seconds, nanoseconds): Stamp) -> bool {
    (-0x8000_0000..=0x3_7FFF_FFFF).contains(&seconds) && nanoseconds < 1_000_000_000
}

fn encode((seconds, nanoseconds): Stamp) -> (u32, u32) {
    let low = seconds as u32;
    let epoch = (seconds.wrapping_sub(i64::from(low as i32)) >> 32) as u32;
    (low, epoch & 3 | (nanoseconds as u32) << 2)
}

/// A copy of an inode, with the location it was read from.
pub(super) struct Inode {
    pub(super) bytes: [u8; BYTES],
    pub(super) block: u64,
    pub(super) offset: usize,
}

impl Inode {
    // Every offset is a constant, so these accesses cannot be out of range.
    fn u16<const AT: usize>(&self) -> u16 {
        const { assert!(AT + 2 <= BYTES) };
        u16::from_le_bytes([self.bytes[AT], self.bytes[AT + 1]])
    }

    fn u32<const AT: usize>(&self) -> u32 {
        const { assert!(AT + 4 <= BYTES) };
        u32::from_le_bytes([self.bytes[AT], self.bytes[AT + 1], self.bytes[AT + 2], self.bytes[AT + 3]])
    }

    fn put16<const AT: usize>(&mut self, value: u16) {
        const { assert!(AT + 2 <= BYTES) };
        [self.bytes[AT], self.bytes[AT + 1]] = value.to_le_bytes();
    }

    fn put32<const AT: usize>(&mut self, value: u32) {
        const { assert!(AT + 4 <= BYTES) };
        [self.bytes[AT], self.bytes[AT + 1], self.bytes[AT + 2], self.bytes[AT + 3]] =
            value.to_le_bytes();
    }

    pub(super) fn mode(&self) -> u16 { self.u16::<MODE>() }
    pub(super) fn size(&self) -> u32 { self.u32::<SIZE_LOW>() }
    pub(super) fn size_high(&self) -> u32 { self.u32::<SIZE_HIGH>() }
    pub(super) fn flags(&self) -> u32 { self.u32::<FLAGS>() }
    pub(super) fn sectors(&self) -> u32 { self.u32::<SECTORS_LOW>() }
    pub(super) fn sectors_high(&self) -> u16 { self.u16::<SECTORS_HIGH>() }
    pub(super) fn generation(&self) -> u32 { self.u32::<GENERATION>() }
    pub(super) fn extra_size(&self) -> u16 { self.u16::<EXTRA_SIZE>() }

    /// The inline extent tree root, or the target of a short symlink.
    pub(super) fn root(&self) -> &[u8] {
        &self.bytes[ROOT..ROOT + ROOT_BYTES]
    }

    /// Whether an ACL, capability or other extended attribute is attached.
    pub(super) fn has_attributes(&self) -> bool {
        let inline = BASE_BYTES + usize::from(self.extra_size());
        self.u32::<FILE_ACL_LOW>() != 0 || self.u16::<FILE_ACL_HIGH>() != 0
            || self.bytes.iter().skip(inline).take(4).any(|&byte| byte != 0)
    }

    pub(super) fn checksum_matches(&self, volume: &Volume, number: u32) -> bool {
        let sum = ext4_checksum::inode(volume.seed, number, &self.bytes);
        sum as u16 == self.u16::<CHECKSUM_LOW>() && (sum >> 16) as u16 == self.u16::<CHECKSUM_HIGH>()
    }

    /// Update the checksum after the last change.
    pub(super) fn seal(&mut self, volume: &Volume, number: u32) {
        let sum = ext4_checksum::inode(volume.seed, number, &self.bytes);
        self.put16::<CHECKSUM_LOW>(sum as u16);
        self.put16::<CHECKSUM_HIGH>((sum >> 16) as u16);
    }

    pub(super) fn set_mode(&mut self, mode: u16) { self.put16::<MODE>(mode) }
    pub(super) fn set_size(&mut self, size: u32) { self.put32::<SIZE_LOW>(size) }
    pub(super) fn set_sectors(&mut self, sectors: u32) { self.put32::<SECTORS_LOW>(sectors) }

    pub(super) fn set_root(&mut self, root: &[u8; ROOT_BYTES]) {
        self.bytes[ROOT..ROOT + ROOT_BYTES].copy_from_slice(root);
    }

    pub(super) fn set_owner(&mut self, uid: u32, gid: u32) {
        self.put16::<UID_LOW>(uid as u16);
        self.put16::<UID_HIGH>((uid >> 16) as u16);
        self.put16::<GID_LOW>(gid as u16);
        self.put16::<GID_HIGH>((gid >> 16) as u16);
    }

    pub(super) fn set_access_time(&mut self, stamp: Stamp) {
        let (low, extra) = encode(stamp);
        self.put32::<ACCESS>(low);
        self.put32::<ACCESS_EXTRA>(extra);
    }

    pub(super) fn set_modify_time(&mut self, stamp: Stamp) {
        let (low, extra) = encode(stamp);
        self.put32::<MODIFY>(low);
        self.put32::<MODIFY_EXTRA>(extra);
    }

    pub(super) fn set_change_time(&mut self, stamp: Stamp) {
        let (low, extra) = encode(stamp);
        self.put32::<CHANGE>(low);
        self.put32::<CHANGE_EXTRA>(extra);
    }
}
