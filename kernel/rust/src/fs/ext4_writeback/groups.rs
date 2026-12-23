//! The block groups: which blocks and inodes are in use, and where each group
//! keeps its table of inodes.

use super::bytes::{get16, get32, put16, put32};
use super::inode::{self, Inode, Stamp};
use super::pool::{freed_key, Kind, Memory, Pool};
use super::runs::Runs;
use super::volume::{Page, Volume, RO_COMPAT_METADATA_CSUM};
use super::{intact, supported, Refusal, Result};
use super::super::ext4_checksum::crc32c;
use super::super::ext4_rows::kernel_symbol_pointer;

const BLOCK: usize = 4096;
/// Bits in the bitmap of one group.
const BITS: u64 = BLOCK as u64 * 8;
const INODES_PER_BLOCK: u32 = (BLOCK / inode::BYTES) as u32;

/// The superblock starts 1 KiB into block zero.
pub(super) mod superblock {
    pub(in super::super) const START: usize = 1024;
    pub const RESERVED_LOW: usize = START + 0x08;
    pub const FREE_LOW: usize = START + 0x0C;
    pub const FREE_INODES: usize = START + 0x10;
    pub const BLOCKS_PER_GROUP: usize = START + 0x20;
    pub const COMPAT: usize = START + 0x5C;
    pub const INCOMPAT: usize = START + 0x60;
    pub const RO_COMPAT: usize = START + 0x64;
    pub const RESERVED_DESCRIPTORS: usize = START + 0xCE;
    pub const JOURNAL_INODE: usize = START + 0xE0;
    /// The first deleted inode that a program still had open.
    pub const ORPHANS: usize = START + 0xE8;
    pub const RESERVED_HIGH: usize = START + 0x154;
    pub const FREE_HIGH: usize = START + 0x158;
    pub const CHECKSUM: usize = START + 0x3FC;

    pub const SPARSE_SUPER2: u32 = 0x200;
    pub const HAS_JOURNAL: u32 = 0x4;
    /// The journal can have changes that are not in their places yet.
    pub const RECOVER: u32 = 0x4;
    pub const WIDE_BLOCKS: u32 = 0x80;
    pub const SPARSE_SUPER: u32 = 0x1;
    /// sparse_super, large_file, huge_file, dir_nlink, extra_isize and
    /// metadata_csum.
    pub const KNOWN_RO_COMPAT: u32 = 0x46B;
}

/// Fields of a group descriptor. The high halves are only in long ones.
mod field {
    pub const BLOCK_BITMAP: (usize, usize) = (0x00, 0x20);
    pub const INODE_BITMAP: (usize, usize) = (0x04, 0x24);
    pub const INODE_TABLE: (usize, usize) = (0x08, 0x28);
    pub const FREE_BLOCKS: (usize, usize) = (0x0C, 0x2C);
    pub const FREE_INODES: (usize, usize) = (0x0E, 0x2E);
    pub const DIRECTORIES: (usize, usize) = (0x10, 0x30);
    pub const FLAGS: usize = 0x12;
    pub const BLOCK_SUM: (usize, usize) = (0x18, 0x38);
    pub const INODE_SUM: (usize, usize) = (0x1A, 0x3A);
    /// Inodes at the end of the table that were never used.
    pub const UNUSED: (usize, usize) = (0x1C, 0x32);
    pub const CHECKSUM: usize = 0x1E;
}
const INODES_UNUSED: u16 = 1;
const BLOCKS_UNUSED: u16 = 2;
const LONG: usize = 64;

/// The layout of the groups, from the superblock.
#[derive(Clone, Copy)]
pub(super) struct Groups {
    blocks: u64,
    blocks_per_group: u64,
    inodes_per_group: u32,
    count: u32,
    descriptor: usize,
    descriptor_blocks: u64,
    reserved_descriptors: u64,
    sparse: bool,
    /// Kept for the administrator.
    reserved: u64,
    seed: u32,
}

fn bit(bitmap: &[u8], index: u64) -> bool {
    bitmap.get((index / 8) as usize).is_none_or(|byte| byte >> (index % 8) & 1 != 0)
}

fn flip(bitmap: &mut [u8], index: u64) {
    if let Some(byte) = bitmap.get_mut((index / 8) as usize) {
        *byte ^= 1 << (index % 8);
    }
}

/// The first clear bit in this range.
fn clear_bit(bitmap: &[u8], from: u64, to: u64) -> Option<u64> {
    let mut index = from;
    while index < to {
        if index % 8 == 0 && bitmap.get((index / 8) as usize) == Some(&0xFF) {
            index += 8;
        } else if bit(bitmap, index) {
            index += 1;
        } else {
            return Some(index);
        }
    }
    None
}

/// Whether this group has a copy of the superblock with sparse_super.
fn has_copy(group: u32) -> bool {
    let power = |base: u32| {
        let mut value = base;
        while value < group {
            value = value.saturating_mul(base);
        }
        value == group
    };
    group <= 1 || power(3) || power(5) || power(7)
}

impl Groups {
    pub(super) const EMPTY: Self = Self {
        blocks: 0, blocks_per_group: 1, inodes_per_group: 1, count: 0, descriptor: LONG,
        descriptor_blocks: 0, reserved_descriptors: 0, sparse: true, reserved: 0, seed: 0,
    };

    /// Read the layout, and refuse one that this writer does not know.
    pub(super) fn open(volume: &Volume, page: &Page) -> Result<Self> {
        let page = &page.0;
        let features = get32(page, superblock::RO_COMPAT);
        supported(volume.block_size as usize == BLOCK && volume.inode_size as usize == inode::BYTES)?;
        supported(volume.checksummed(features) && features & !superblock::KNOWN_RO_COMPAT == 0)?;
        supported(get32(page, superblock::COMPAT) & superblock::SPARSE_SUPER2 == 0)?;
        intact(crc32c(!0, page.get(superblock::START..superblock::CHECKSUM).unwrap_or(&[]))
            == get32(page, superblock::CHECKSUM))?;
        let blocks_per_group = u64::from(get32(page, superblock::BLOCKS_PER_GROUP));
        intact((8..=BITS).contains(&blocks_per_group) && blocks_per_group % 8 == 0)?;
        let count = volume.block_count.div_ceil(blocks_per_group.max(1));
        let descriptor = volume.descriptor_size as usize;
        intact(descriptor >= 32 && volume.inodes_per_group % 8 == 0)?;
        let wide = get32(page, superblock::INCOMPAT) & superblock::WIDE_BLOCKS != 0;
        let high = if wide { get32(page, superblock::RESERVED_HIGH) } else { 0 };
        Ok(Self {
            blocks: volume.block_count,
            blocks_per_group,
            inodes_per_group: volume.inodes_per_group,
            count: u32::try_from(count).map_err(|_| Refusal::Unsupported)?,
            descriptor,
            descriptor_blocks: (count * descriptor as u64).div_ceil(BLOCK as u64),
            reserved_descriptors: u64::from(get16(page, superblock::RESERVED_DESCRIPTORS)),
            sparse: features & superblock::SPARSE_SUPER != 0,
            reserved: u64::from(high) << 32 | u64::from(get32(page, superblock::RESERVED_LOW)),
            seed: volume.seed,
        })
    }

    fn group_of(&self, block: u64) -> (u32, u64) {
        let size = self.blocks_per_group.max(1);
        ((block / size) as u32, block % size)
    }

    fn inode_place(&self, number: u32) -> Result<(u32, u32)> {
        let index = number.checked_sub(1).ok_or(Refusal::Damaged)?;
        let size = self.inodes_per_group.max(1);
        intact(index / size < self.count)?;
        Ok((index / size, index % size))
    }

    /// The first block of the group that holds an inode.
    pub(super) fn start_of_inode(&self, number: u32) -> u64 {
        self.inode_place(number).map_or(0, |(group, _)| u64::from(group) * self.blocks_per_group)
    }

    fn blocks_in(&self, group: u32) -> u64 {
        self.blocks_per_group.min(self.blocks - u64::from(group) * self.blocks_per_group)
    }

    fn descriptor_place(&self, group: u32) -> (u64, usize) {
        let at = group as usize * self.descriptor;
        (1 + (at / BLOCK) as u64, at % BLOCK)
    }

    /// The page and place of a group's descriptor.
    fn descriptor(&self, memory: &mut Memory, pool: &mut Pool, volume: &Volume, group: u32) -> Result<(usize, usize)> {
        intact(group < self.count)?;
        let (block, at) = self.descriptor_place(group);
        Ok((pool.load(memory, volume, block, Kind::Descriptors)?, at))
    }

    fn block_field(&self, page: &Page, at: usize, (low, high): (usize, usize)) -> Result<u64> {
        let high = if self.descriptor >= LONG { get32(&page.0, at + high) } else { 0 };
        let block = u64::from(high) << 32 | u64::from(get32(&page.0, at + low));
        intact(block >= 2 && block < self.blocks)?;
        Ok(block)
    }

    fn count_field(&self, page: &Page, at: usize, (low, high): (usize, usize)) -> u32 {
        let high = if self.descriptor >= LONG { get16(&page.0, at + high) } else { 0 };
        u32::from(high) << 16 | u32::from(get16(&page.0, at + low))
    }

    fn set_count(&self, page: &mut Page, at: usize, (low, high): (usize, usize), value: u32) {
        put16(&mut page.0, at + low, value as u16);
        if self.descriptor >= LONG {
            put16(&mut page.0, at + high, (value >> 16) as u16);
        }
    }

    /// Change a count of a group. A power cut in an earlier system can have
    /// left counts that are wrong, so they stay above zero instead of failing.
    fn add_count(&self, memory: &mut Memory, pool: &mut Pool, volume: &Volume, group: u32,
                 field: (usize, usize), change: i64) -> Result<()> {
        let (index, at) = self.descriptor(memory, pool, volume, group)?;
        let page = pool.change(memory, index)?;
        let value = (i64::from(self.count_field(page, at, field)) + change).max(0);
        self.set_count(page, at, field, value as u32);
        Ok(())
    }

    fn take_flag(&self, memory: &mut Memory, pool: &mut Pool, volume: &Volume, group: u32, flag: u16) -> Result<()> {
        let (index, at) = self.descriptor(memory, pool, volume, group)?;
        let flags = get16(&pool.page(memory, index)?.0, at + field::FLAGS);
        pool.put(memory, index, at + field::FLAGS, &(flags & !flag).to_le_bytes())
    }

    fn free_blocks(&self, memory: &mut Memory, pool: &mut Pool, volume: &Volume, change: i64) -> Result<u64> {
        let index = pool.load(memory, volume, 0, Kind::Superblock)?;
        let page = pool.page(memory, index)?;
        let wide = get32(&page.0, superblock::INCOMPAT) & superblock::WIDE_BLOCKS != 0;
        let high = if wide { get32(&page.0, superblock::FREE_HIGH) } else { 0 };
        let free = u64::from(high) << 32 | u64::from(get32(&page.0, superblock::FREE_LOW));
        let new = free.saturating_add_signed(change);
        if new != free {
            let page = pool.change(memory, index)?;
            put32(&mut page.0, superblock::FREE_LOW, new as u32);
            if wide {
                put32(&mut page.0, superblock::FREE_HIGH, (new >> 32) as u32);
            }
        }
        Ok(new)
    }

    /// The page with the used blocks of a group.
    fn block_bitmap(&self, memory: &mut Memory, pool: &mut Pool, volume: &Volume, group: u32) -> Result<usize> {
        let (index, at) = self.descriptor(memory, pool, volume, group)?;
        let page = pool.page(memory, index)?;
        let block = self.block_field(page, at, field::BLOCK_BITMAP)?;
        if let Some(found) = pool.find(memory, block) {
            return Ok(found);
        }
        if get16(&page.0, at + field::FLAGS) & BLOCKS_UNUSED != 0 {
            return self.first_block_bitmap(memory, pool, volume, group, block);
        }
        let found = pool.load(memory, volume, block, Kind::Blocks(group))?;
        self.check_sum(memory, pool, found, (index, at), field::BLOCK_SUM, self.blocks_per_group / 8)?;
        Ok(found)
    }

    fn check_sum(&self, memory: &Memory, pool: &Pool, bitmap: usize, (index, at): (usize, usize),
                 (low, high): (usize, usize), bytes: u64) -> Result<()> {
        let sum = crc32c(self.seed, pool.page(memory, bitmap)?.0.get(..bytes as usize).unwrap_or(&[]));
        let descriptor = &pool.page(memory, index)?.0;
        intact(sum as u16 == get16(descriptor, at + low)
            && (self.descriptor < LONG || (sum >> 16) as u16 == get16(descriptor, at + high)))
    }

    /// The bitmap of a group whose blocks were never used: only what describes
    /// the filesystem itself is in use.
    fn first_block_bitmap(&self, memory: &mut Memory, pool: &mut Pool, volume: &Volume, group: u32, block: u64)
        -> Result<usize> {
        let (index, at) = self.descriptor(memory, pool, volume, group)?;
        let page = pool.page(memory, index)?;
        let table = u64::from(self.inodes_per_group.div_ceil(INODES_PER_BLOCK));
        let own = [
            (self.block_field(page, at, field::BLOCK_BITMAP)?, 1),
            (self.block_field(page, at, field::INODE_BITMAP)?, 1),
            (self.block_field(page, at, field::INODE_TABLE)?, table),
        ];
        let start = u64::from(group) * self.blocks_per_group;
        let copies = !self.sparse || has_copy(group);
        let first = if copies { 1 + self.descriptor_blocks + self.reserved_descriptors } else { 0 };
        let size = self.blocks_in(group);
        let bitmap = pool.blank(memory, block, Kind::Blocks(group))?;
        let bits = &mut pool.change(memory, bitmap)?.0;
        let mut take = |index: u64| if !bit(bits, index) { flip(bits, index) };
        (0..first).for_each(&mut take);
        (size..BITS).for_each(&mut take);
        for (block, length) in own {
            for block in block..block + length {
                if (start..start + size).contains(&block) {
                    take(block - start);
                }
            }
        }
        self.take_flag(memory, pool, volume, group, BLOCKS_UNUSED)?;
        Ok(bitmap)
    }

    /// Take a free block, this one if possible or else the next one after it.
    pub(super) fn allocate(&self, memory: &mut Memory, pool: &mut Pool, volume: &Volume, goal: u64) -> Result<u64> {
        if self.free_blocks(memory, pool, volume, 0)? <= self.reserved {
            return Err(Refusal::NoSpace);
        }
        let (first, place) = self.group_of(if goal < self.blocks { goal } else { 0 });
        // The group of the goal comes again at the end, for the blocks before.
        for step in 0..=self.count {
            let group = (first + step).checked_rem(self.count).ok_or(Refusal::Damaged)?;
            let (index, at) = self.descriptor(memory, pool, volume, group)?;
            if self.count_field(pool.page(memory, index)?, at, field::FREE_BLOCKS) == 0 {
                continue;
            }
            let bitmap = self.block_bitmap(memory, pool, volume, group)?;
            let from = if step == 0 { place } else { 0 };
            let free = clear_bit(&pool.page(memory, bitmap)?.0, from, self.blocks_in(group));
            let Some(free) = free else { continue };
            flip(&mut pool.change(memory, bitmap)?.0, free);
            self.add_count(memory, pool, volume, group, field::FREE_BLOCKS, -1)?;
            self.free_blocks(memory, pool, volume, -1)?;
            return Ok(u64::from(group) * self.blocks_per_group + free);
        }
        Err(Refusal::NoSpace)
    }

    /// Free a block once this save is complete.
    pub(super) fn release(&self, memory: &mut Memory, pool: &mut Pool, volume: &Volume, block: u64) -> Result<()> {
        intact(volume.allocatable(block))?;
        let (group, place) = self.group_of(block);
        let index = match pool.find(memory, freed_key(group)) {
            Some(index) => index,
            None => pool.blank(memory, freed_key(group), Kind::Freed(group))?,
        };
        let bits = &mut pool.change(memory, index)?.0;
        intact(!bit(bits, place))?;
        flip(bits, place);
        Ok(())
    }

    /// Mark the released blocks as free, and give every page its checksum.
    pub(super) fn finish(&self, memory: &mut Memory, pool: &mut Pool, volume: &Volume) -> Result<()> {
        let mut index = 0;
        while let Some((kind, _)) = pool.slot(memory, index) {
            if let Kind::Freed(group) = kind {
                let bitmap = self.block_bitmap(memory, pool, volume, group)?;
                let mut count = 0i64;
                for at in 0..BLOCK {
                    let freed = *pool.page(memory, index)?.0.get(at).ok_or(Refusal::Damaged)?;
                    if freed != 0 {
                        let used = pool.change(memory, bitmap)?.0.get_mut(at).ok_or(Refusal::Damaged)?;
                        intact(*used & freed == freed)?;
                        *used ^= freed;
                        count += i64::from(freed.count_ones());
                    }
                }
                self.add_count(memory, pool, volume, group, field::FREE_BLOCKS, count)?;
                self.free_blocks(memory, pool, volume, count)?;
            }
            index += 1;
        }
        index = 0;
        while let Some((kind, changed)) = pool.slot(memory, index) {
            let (group, sum, bytes) = match kind {
                Kind::Blocks(group) => (group, field::BLOCK_SUM, self.blocks_per_group / 8),
                Kind::Inodes(group) => (group, field::INODE_SUM, u64::from(self.inodes_per_group / 8)),
                _ => { index += 1; continue }
            };
            if changed {
                let value = crc32c(self.seed, pool.page(memory, index)?.0.get(..bytes as usize).unwrap_or(&[]));
                let (descriptor, at) = self.descriptor(memory, pool, volume, group)?;
                self.set_count(pool.change(memory, descriptor)?, at, sum, value);
            }
            index += 1;
        }
        index = 0;
        while let Some((kind, changed)) = pool.slot(memory, index) {
            if changed && kind == Kind::Descriptors {
                let block = pool.block(memory, index)?;
                self.seal_descriptors(pool.change(memory, index)?, block);
            } else if changed && kind == Kind::Superblock {
                seal_superblock(pool.change(memory, index)?);
            }
            index += 1;
        }
        Ok(())
    }

    fn seal_descriptors(&self, page: &mut Page, block: u64) {
        let mut at = 0;
        let mut group = ((block - 1) as usize * BLOCK).checked_div(self.descriptor).unwrap_or(0) as u32;
        while at < BLOCK && group < self.count {
            let state = crc32c(self.seed, &group.to_le_bytes());
            let state = crc32c(state, page.0.get(at..at + field::CHECKSUM).unwrap_or(&[]));
            let state = crc32c(state, &[0; 2]);
            let rest = page.0.get(at + field::CHECKSUM + 2..at + self.descriptor).unwrap_or(&[]);
            let sum = crc32c(state, rest) as u16;
            put16(&mut page.0, at + field::CHECKSUM, sum);
            at += self.descriptor;
            group += 1;
        }
    }

    fn inode_bitmap(&self, memory: &mut Memory, pool: &mut Pool, volume: &Volume, group: u32) -> Result<usize> {
        let (index, at) = self.descriptor(memory, pool, volume, group)?;
        let page = pool.page(memory, index)?;
        let block = self.block_field(page, at, field::INODE_BITMAP)?;
        if let Some(found) = pool.find(memory, block) {
            return Ok(found);
        }
        if get16(&page.0, at + field::FLAGS) & INODES_UNUSED != 0 {
            let bitmap = pool.blank(memory, block, Kind::Inodes(group))?;
            let bits = &mut pool.change(memory, bitmap)?.0;
            bits.iter_mut().skip(self.inodes_per_group as usize / 8).for_each(|byte| *byte = 0xFF);
            self.take_flag(memory, pool, volume, group, INODES_UNUSED)?;
            let (index, at) = self.descriptor(memory, pool, volume, group)?;
            self.set_count(pool.change(memory, index)?, at, field::UNUSED, self.inodes_per_group);
            return Ok(bitmap);
        }
        let found = pool.load(memory, volume, block, Kind::Inodes(group))?;
        self.check_sum(memory, pool, found, (index, at), field::INODE_SUM, u64::from(self.inodes_per_group / 8))?;
        Ok(found)
    }

    /// Whether an inode belongs to a file on the disk.
    pub(super) fn has_inode(&self, memory: &mut Memory, pool: &mut Pool, volume: &Volume, number: u32) -> Result<bool> {
        let (group, index) = self.inode_place(number)?;
        let bitmap = self.inode_bitmap(memory, pool, volume, group)?;
        Ok(bit(&pool.page(memory, bitmap)?.0, u64::from(index)))
    }

    fn change_inode_bit(&self, memory: &mut Memory, pool: &mut Pool, volume: &Volume, number: u32, change: i64) -> Result<()> {
        let (group, index) = self.inode_place(number)?;
        let bitmap = self.inode_bitmap(memory, pool, volume, group)?;
        flip(&mut pool.change(memory, bitmap)?.0, u64::from(index));
        self.add_count(memory, pool, volume, group, field::FREE_INODES, change)?;
        let superblock = pool.load(memory, volume, 0, Kind::Superblock)?;
        let page = pool.change(memory, superblock)?;
        let free = i64::from(get32(&page.0, superblock::FREE_INODES)) + change;
        put32(&mut page.0, superblock::FREE_INODES, free.max(0) as u32);
        Ok(())
    }

    fn count_directory(&self, memory: &mut Memory, pool: &mut Pool, volume: &Volume, number: u32, change: i64) -> Result<()> {
        let (group, _) = self.inode_place(number)?;
        self.add_count(memory, pool, volume, group, field::DIRECTORIES, change)
    }

    /// The page of the inode table that has this inode, and its place there.
    pub(super) fn inode_page(&self, memory: &mut Memory, pool: &mut Pool, volume: &Volume, number: u32) -> Result<(usize, usize)> {
        let (group, index) = self.inode_place(number)?;
        let (page, at) = self.descriptor(memory, pool, volume, group)?;
        let table = self.block_field(pool.page(memory, page)?, at, field::INODE_TABLE)?;
        let block = table + u64::from(index / INODES_PER_BLOCK);
        let page = pool.load(memory, volume, block, Kind::Ready)?;
        Ok((page, (index % INODES_PER_BLOCK) as usize * inode::BYTES))
    }

    /// An inode that is in use.
    pub(super) fn inode(&self, memory: &mut Memory, pool: &mut Pool, volume: &Volume, number: u32) -> Result<Inode> {
        let (page, offset) = self.inode_page(memory, pool, volume, number)?;
        let mut inode = Inode { bytes: [0; inode::BYTES], block: page as u64, offset };
        let record = pool.page(memory, page)?.0.get(offset..offset + inode::BYTES).ok_or(Refusal::Damaged)?;
        inode.bytes.copy_from_slice(record);
        intact(inode.checksum_matches(self.seed, number))?;
        Ok(inode)
    }

    /// Put an inode from `inode` or `begin_inode` back, with its checksum.
    pub(super) fn put_inode(&self, memory: &mut Memory, pool: &Pool, inode: &mut Inode, number: u32) -> Result<()> {
        inode.seal(self.seed, number);
        pool.put(memory, inode.block as usize, inode.offset, &inode.bytes)
    }

    /// Begin a new file with this number. An older file that had it goes.
    pub(super) fn begin_inode(&self, memory: &mut Memory, pool: &mut Pool, volume: &Volume, runs: &mut Runs,
                              number: u32, mode: u16, created: Stamp) -> Result<Inode> {
        let mut inode = if self.has_inode(memory, pool, volume, number)? {
            let inode = self.inode(memory, pool, volume, number)?;
            self.empty_inode(memory, pool, volume, runs, &inode, number)?;
            inode
        } else {
            self.change_inode_bit(memory, pool, volume, number, -1)?;
            self.reach_inode(memory, pool, volume, number)?;
            let (page, offset) = self.inode_page(memory, pool, volume, number)?;
            Inode { bytes: [0; inode::BYTES], block: page as u64, offset }
        };
        inode.begin(mode, created);
        if inode.is_directory() {
            self.count_directory(memory, pool, volume, number, 1)?;
        }
        Ok(inode)
    }

    /// The table up to this inode counts as used from now on. What it has
    /// there was never cleared.
    fn reach_inode(&self, memory: &mut Memory, pool: &mut Pool, volume: &Volume, number: u32) -> Result<()> {
        let (group, index) = self.inode_place(number)?;
        let (page, at) = self.descriptor(memory, pool, volume, group)?;
        let unused = self.count_field(pool.page(memory, page)?, at, field::UNUSED);
        let used = self.inodes_per_group.saturating_sub(unused);
        for other in used..=index {
            let number = group * self.inodes_per_group + other + 1;
            let (page, at) = self.inode_page(memory, pool, volume, number)?;
            pool.put(memory, page, at, &[0; inode::BYTES])?;
        }
        if index >= used {
            let unused = self.inodes_per_group - index - 1;
            self.set_count(pool.change(memory, page)?, at, field::UNUSED, unused);
        }
        Ok(())
    }

    /// Free what belongs to an inode, but not the inode itself.
    fn empty_inode(&self, memory: &mut Memory, pool: &mut Pool, volume: &Volume, runs: &mut Runs,
                   inode: &Inode, number: u32) -> Result<()> {
        runs.load(memory, pool, volume, inode, number, |_, _| {})?;
        runs.cut(memory, pool, self, volume, 0)?;
        runs.cut_nodes(memory, pool, self, volume)?;
        if inode.is_directory() {
            self.count_directory(memory, pool, volume, number, -1)?;
        }
        match inode.attributes() {
            0 => Ok(()),
            block => self.drop_attributes(memory, pool, volume, block),
        }
    }

    /// Files with the same attributes share one block, which counts them.
    fn drop_attributes(&self, memory: &mut Memory, pool: &mut Pool, volume: &Volume, block: u64) -> Result<()> {
        const MAGIC: u32 = 0xEA02_0000;
        const USERS: usize = 4;
        const CHECKSUM: usize = 0x10;
        intact(volume.allocatable(block))?;
        let index = pool.load(memory, volume, block, Kind::Ready)?;
        let page = pool.page(memory, index)?;
        intact(get32(&page.0, 0) == MAGIC)?;
        let users = get32(&page.0, USERS);
        if users <= 1 {
            return self.release(memory, pool, volume, block);
        }
        let page = pool.change(memory, index)?;
        put32(&mut page.0, USERS, users - 1);
        put32(&mut page.0, CHECKSUM, 0);
        let sum = crc32c(crc32c(self.seed, &block.to_le_bytes()), &page.0);
        put32(&mut page.0, CHECKSUM, sum);
        Ok(())
    }

    /// Delete a file for good.
    pub(super) fn free_inode(&self, memory: &mut Memory, pool: &mut Pool, volume: &Volume, runs: &mut Runs,
                             number: u32, now: u32) -> Result<()> {
        if !self.has_inode(memory, pool, volume, number)? {
            return Ok(());
        }
        let mut inode = self.inode(memory, pool, volume, number)?;
        self.empty_inode(memory, pool, volume, runs, &inode, number)?;
        inode.begin(inode.mode(), (0, 0));
        inode.set_deleted(now.max(1));
        self.put_inode(memory, pool, &mut inode, number)?;
        self.change_inode_bit(memory, pool, volume, number, 1)
    }
}

pub(super) fn seal_superblock(page: &mut Page) {
    let sum = crc32c(!0, page.0.get(superblock::START..superblock::CHECKSUM).unwrap_or(&[]));
    put32(&mut page.0, superblock::CHECKSUM, sum);
}

struct Search {
    descriptors: Page,
    bitmap: Page,
}
static mut SEARCH: Search = Search { descriptors: Page::ZERO, bitmap: Page::ZERO };

/// An inode number that no file on the disk has and that `taken` does not
/// know, near the inode `parent`. A search in the same group goes on after
/// the inode `last`.
///
/// # Safety
/// The caller serializes the filesystem and its device, on the kernel root.
pub(crate) unsafe fn find_free_inode(
    parent: u32, last: u32, mut taken: impl FnMut(u32) -> bool,
) -> Option<u32> {
    let volume = Volume::open().ok()?;
    // SAFETY: only this function uses the pages, one call at a time.
    let search = unsafe { &mut *kernel_symbol_pointer!(SEARCH, *mut Search) };
    let groups = Groups {
        blocks: volume.block_count,
        inodes_per_group: volume.inodes_per_group,
        count: volume.inode_count.checked_div(volume.inodes_per_group)?,
        descriptor: volume.descriptor_size as usize,
        ..Groups::EMPTY
    };
    let (first, _) = groups.inode_place(parent).ok()?;
    let (last_group, last_index) = groups.inode_place(last.max(1)).ok()?;
    let mut loaded = 0;
    for step in 0..=groups.count {
        let group = (first + step).checked_rem(groups.count)?;
        let (block, at) = groups.descriptor_place(group);
        if block != loaded {
            volume.read_cached(block, &mut search.descriptors).ok()?;
            loaded = block;
        }
        if groups.count_field(&search.descriptors, at, field::FREE_INODES) == 0 {
            continue;
        }
        if get16(&search.descriptors.0, at + field::FLAGS) & INODES_UNUSED != 0 {
            search.bitmap.0.fill(0);
        } else {
            let bitmap = groups.block_field(&search.descriptors, at, field::INODE_BITMAP).ok()?;
            volume.read_cached(bitmap, &mut search.bitmap).ok()?;
        }
        // The numbers before the last one come when the group is seen again.
        let mut from = if step == 0 && group == last_group { u64::from(last_index) } else { 0 };
        while let Some(index) = clear_bit(&search.bitmap.0, from, u64::from(groups.inodes_per_group)) {
            let number = group * groups.inodes_per_group + index as u32 + 1;
            if number >= super::super::ext4_reference::FIRST_INODE && !taken(number) {
                return Some(number);
            }
            from = index + 1;
        }
    }
    None
}

/// Whether the names of a directory on this disk have a checksum after them.
pub(crate) fn names_are_checked(ro_compat: u32) -> bool {
    ro_compat & RO_COMPAT_METADATA_CSUM != 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn copies_of_the_superblock_are_in_groups_with_powers_of_three_five_and_seven() {
        let groups: Vec<u32> = (0..130).filter(|&group| has_copy(group)).collect();
        assert_eq!(groups, [0, 1, 3, 5, 7, 9, 25, 27, 49, 81, 125]);
    }

    #[test]
    fn the_first_clear_bit_is_found_from_any_place() {
        let bitmap = [0xFF, 0xF7, 0x00];
        assert_eq!(clear_bit(&bitmap, 0, 24), Some(11));
        assert_eq!(clear_bit(&bitmap, 12, 24), Some(16));
        assert_eq!(clear_bit(&bitmap, 0, 11), None);
        assert_eq!(clear_bit(&bitmap, 24, 40), None); // Outside, nothing is free.
    }
}
