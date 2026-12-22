//! A staged change of one file's block allocation in a single-group
//! filesystem: either blocks appended at its end or blocks released from it.
//! Nothing reaches the disk until the publish calls.

use super::{intact, supported, Refusal, Result, WRITE_BYTES};
use super::inode::{self, Inode};
use super::node::{
    self, put, u16_at, u32_at, Index, Leaf, Walk, EXTENT_MAX, NODE_CAPACITY, PARENT_SLOT,
    ROOT_CAPACITY, TREE_BLOCKS,
};
use super::volume::{Page, Volume};
use super::super::ext4_checksum::{crc32c, group_zero};

const BLOCK: u32 = 4096;
const BLOCK_SECTORS: u32 = 8;
const DESCRIPTOR: usize = 64;
const DATA_BLOCKS: u32 = WRITE_BYTES / BLOCK;
/// Data blocks, a new leaf and a new parent.
const MAX_APPENDED: u32 = DATA_BLOCKS + 2;
const MAX_RELEASED: usize = DATA_BLOCKS as usize + TREE_BLOCKS;

/// The superblock starts 1 KiB into block zero.
mod superblock {
    pub const START: usize = 1024;
    pub const BYTES: usize = 1024;
    pub const BLOCKS_LOW: usize = 0x04;
    pub const RESERVED_LOW: usize = 0x08;
    pub const FREE_LOW: usize = 0x0C;
    pub const FIRST_DATA_BLOCK: usize = 0x14;
    pub const LOG_BLOCK_SIZE: usize = 0x18;
    pub const BLOCKS_PER_GROUP: usize = 0x20;
    pub const MAGIC: usize = 0x38;
    pub const STATE: usize = 0x3A;
    pub const RO_COMPAT: usize = 0x64;
    pub const BLOCKS_HIGH: usize = 0x150;
    pub const RESERVED_HIGH: usize = 0x154;
    pub const FREE_HIGH: usize = 0x158;
    pub const CHECKSUM_TYPE: usize = 0x175;
    pub const CHECKSUM: usize = 0x3FC;

    pub const MAGIC_VALUE: u16 = 0xEF53;
    pub const CLEAN: u16 = 1;
    pub const METADATA_CSUM: u32 = 0x400;
    /// sparse_super, large_file, huge_file, dir_nlink, extra_isize, metadata_csum.
    pub const KNOWN_RO_COMPAT: u32 = 0x46B;
}

/// Fields of a 64-byte block group descriptor.
mod group {
    pub const BLOCK_BITMAP: usize = 0x00;
    pub const INODE_BITMAP: usize = 0x04;
    pub const INODE_TABLE: usize = 0x08;
    pub const FREE_LOW: usize = 0x0C;
    pub const FLAGS: usize = 0x12;
    pub const BITMAP_SUM_LOW: usize = 0x18;
    pub const CHECKSUM: usize = 0x1E;
    pub const BLOCK_BITMAP_HIGH: usize = 0x20;
    pub const INODE_BITMAP_HIGH: usize = 0x24;
    pub const INODE_TABLE_HIGH: usize = 0x28;
    pub const FREE_HIGH: usize = 0x2C;
    pub const BITMAP_SUM_HIGH: usize = 0x38;
    pub const BLOCK_UNINIT: u16 = 2;
}

fn super_bytes(page: &Page) -> &[u8] {
    &page.0[superblock::START..superblock::START + superblock::BYTES]
}

fn super_bytes_mut(page: &mut Page) -> &mut [u8] {
    &mut page.0[superblock::START..superblock::START + superblock::BYTES]
}

fn marked(bitmap: &Page, block: u64) -> Result<bool> {
    let byte = usize::try_from(block / 8).ok().and_then(|index| bitmap.0.get(index));
    Ok(byte.ok_or(Refusal::Damaged)? & (1 << (block % 8)) != 0)
}

/// Flip a bit that must currently differ from `used`.
fn mark(bitmap: &mut Page, block: u64, used: bool) -> Result<()> {
    intact(marked(bitmap, block)? != used)?;
    let byte = usize::try_from(block / 8).ok().and_then(|index| bitmap.0.get_mut(index));
    *byte.ok_or(Refusal::Damaged)? ^= 1 << (block % 8);
    Ok(())
}

/// Blocks holding the inode table, after which file blocks can start.
fn table_end(volume: &Volume, descriptor: &[u8]) -> Result<u64> {
    let bytes = u64::from(volume.inodes_per_group) * inode::BYTES as u64;
    Ok(u64::from(u32_at(descriptor, group::INODE_TABLE)?) + bytes.div_ceil(u64::from(BLOCK)))
}

pub(super) struct Transaction {
    /// Blocks added to the file (positive) or released from it (negative),
    /// including its external extent nodes.
    delta: i32,
    row: Option<usize>,
    bitmap_block: u64,
    /// Destinations of the staged nodes. Zero means nothing to write.
    leaf_block: u64,
    previous_block: u64,
    parent_block: u64,
    /// Checksum seed of the inode's external nodes.
    seed: u32,
    /// A new leaf was added. This happens at most once.
    grew: bool,
    /// The staged leaf became empty and was released.
    collapsed: bool,
    /// Every external node of the file, before and after the change.
    tree: [u64; TREE_BLOCKS],
    released: [u64; MAX_RELEASED],
    pub(super) root: [u8; inode::ROOT_BYTES],
    superblock: Page,
    descriptors: Page,
    bitmap: Page,
    leaf: Page,
    /// A full leaf left of a new one.
    previous: Page,
    parent: Page,
}

impl Transaction {
    pub(super) const EMPTY: Self = Self {
        delta: 0,
        row: None,
        bitmap_block: 0,
        leaf_block: 0,
        previous_block: 0,
        parent_block: 0,
        seed: 0,
        grew: false,
        collapsed: false,
        tree: [0; TREE_BLOCKS],
        released: [0; MAX_RELEASED],
        root: [0; inode::ROOT_BYTES],
        superblock: Page::ZERO,
        descriptors: Page::ZERO,
        bitmap: Page::ZERO,
        leaf: Page::ZERO,
        previous: Page::ZERO,
        parent: Page::ZERO,
    };

    /// Forget a previous plan. Pages are filled again before they are used.
    pub(super) fn reset(&mut self) {
        self.delta = 0;
        self.row = None;
        self.bitmap_block = 0;
        self.leaf_block = 0;
        self.previous_block = 0;
        self.parent_block = 0;
        self.grew = false;
        self.collapsed = false;
        self.tree.fill(0);
    }

    pub(super) fn grows(&self) -> bool { self.delta > 0 }
    pub(super) fn shrinks(&self) -> bool { self.delta < 0 }

    pub(super) fn belongs_to(&self, row: usize) -> bool { self.row == Some(row) }

    /// The change of the inode's 512-byte sector count.
    pub(super) fn sectors(&self) -> i32 { self.delta * BLOCK_SECTORS as i32 }

    /// Only one file per write-back can change its allocation.
    pub(super) fn check_row(&self, row: usize) -> Result<()> {
        supported(self.delta == 0 || self.row == Some(row))
    }

    pub(super) fn claim_row(&mut self, row: usize) -> Result<()> {
        self.row.replace(row).map_or(Ok(()), |owner| supported(owner == row))
    }

    fn released(&self) -> &[u64] {
        let count = if self.delta < 0 { self.delta.unsigned_abs() as usize } else { 0 };
        self.released.get(..count).unwrap_or(&self.released)
    }

    /// Whether the transaction writes or frees `block`, or relies on it as
    /// metadata. Always false without a staged change.
    pub(super) fn uses(&self, block: u64) -> bool {
        self.delta != 0 && (block < 2 || block == self.bitmap_block
            || self.tree.contains(&block) || self.released().contains(&block))
    }

    fn check_layout(volume: &Volume, inode: &Inode) -> Result<()> {
        supported(volume.block_size == BLOCK && volume.descriptor_size == DESCRIPTOR as u32
            && volume.block_count <= u64::from(BLOCK) * 8)?;
        let root = inode.root();
        supported(node::capacity(root)? == ROOT_CAPACITY)?;
        intact(node::entries(root)? <= ROOT_CAPACITY)?;
        match node::depth(root)? {
            0 => {}
            1 | 2 => intact(node::entries(root)? != 0)?,
            _ => return Err(Refusal::Unsupported),
        }
        supported(inode.sectors_high() == 0)
    }

    /// Stage the file's extent tree and the allocation metadata.
    fn load(&mut self, volume: &Volume, walk: &mut Walk, inode: &Inode, number: u32) -> Result<()> {
        let root = inode.root();
        self.seed = node::seed(volume, inode, number);
        if node::depth(root)? != 0 {
            self.leaf_block = walk.rightmost_leaf(volume, inode, number, &mut self.leaf)?;
            self.tree.copy_from_slice(&walk.blocks);
            if node::depth(root)? == 2 {
                self.parent.0.copy_from_slice(&walk.parent.0);
            }
        }
        self.root.copy_from_slice(root);
        self.load_superblock(volume)?;
        self.load_group(volume)?;
        // The nodes of the tree must be allocated ordinary blocks.
        let descriptor = self.descriptor()?;
        let end = table_end(volume, descriptor)?;
        for &block in self.tree.iter().filter(|&&block| block != 0) {
            intact(marked(&self.bitmap, block)? && block >= end && !self.is_bitmap(block)?)?;
        }
        Ok(())
    }

    fn load_superblock(&mut self, volume: &Volume) -> Result<()> {
        volume.read(0, &mut self.superblock)?;
        let fields = super_bytes(&self.superblock);
        intact(u16_at(fields, superblock::MAGIC)? == superblock::MAGIC_VALUE)?;
        supported(u16_at(fields, superblock::STATE)? == superblock::CLEAN
            && u32_at(fields, superblock::FIRST_DATA_BLOCK)? == 0
            && u32_at(fields, superblock::LOG_BLOCK_SIZE)? == 2
            && u32_at(fields, superblock::BLOCKS_HIGH)? == 0)?;
        let blocks = u32_at(fields, superblock::BLOCKS_LOW)?;
        intact(u64::from(blocks) == volume.block_count)?;
        let per_group = u32_at(fields, superblock::BLOCKS_PER_GROUP)?;
        supported(per_group >= blocks && per_group <= BLOCK * 8 && per_group % 8 == 0)?;
        let features = u32_at(fields, superblock::RO_COMPAT)?;
        supported(features & superblock::METADATA_CSUM != 0
            && features & !superblock::KNOWN_RO_COMPAT == 0
            && fields.get(superblock::CHECKSUM_TYPE) == Some(&1))?;
        intact(u32_at(fields, superblock::FREE_HIGH)? == 0)?;
        supported(u32_at(fields, superblock::RESERVED_HIGH)? == 0)?;
        intact(Self::superblock_sum(fields)? == u32_at(fields, superblock::CHECKSUM)?)
    }

    fn load_group(&mut self, volume: &Volume) -> Result<()> {
        volume.read(1, &mut self.descriptors)?;
        let descriptor = self.descriptor()?;
        supported(u16_at(descriptor, group::FLAGS)? & group::BLOCK_UNINIT == 0
            && u32_at(descriptor, group::BLOCK_BITMAP_HIGH)? == 0
            && u32_at(descriptor, group::INODE_BITMAP_HIGH)? == 0
            && u32_at(descriptor, group::INODE_TABLE_HIGH)? == 0)?;
        intact(u16_at(descriptor, group::FREE_HIGH)? == 0)?;
        intact(group_zero(volume.seed, descriptor) as u16 == u16_at(descriptor, group::CHECKSUM)?)?;
        let bitmap_block = u64::from(u32_at(descriptor, group::BLOCK_BITMAP)?);
        let inode_bitmap = u64::from(u32_at(descriptor, group::INODE_BITMAP)?);
        let table = u64::from(u32_at(descriptor, group::INODE_TABLE)?);
        let end = table_end(volume, descriptor)?;
        let sum = u32::from(u16_at(descriptor, group::BITMAP_SUM_HIGH)?) << 16
            | u32::from(u16_at(descriptor, group::BITMAP_SUM_LOW)?);
        intact(volume.allocatable(bitmap_block) && volume.allocatable(inode_bitmap)
            && table >= 2 && end <= volume.block_count)?;
        volume.read(bitmap_block, &mut self.bitmap)?;
        self.bitmap_block = bitmap_block;
        intact(self.bitmap_sum(volume)? == sum)?;
        // Free bits are trusted only if all fixed metadata is marked used.
        for block in [0, 1, bitmap_block, inode_bitmap].into_iter().chain(table..end) {
            intact(marked(&self.bitmap, block)?)?;
        }
        Ok(())
    }

    fn descriptor(&self) -> Result<&[u8; DESCRIPTOR]> {
        self.descriptors.0.first_chunk().ok_or(Refusal::Damaged)
    }

    fn is_bitmap(&self, block: u64) -> Result<bool> {
        let inode_bitmap = u32_at(self.descriptor()?, group::INODE_BITMAP)?;
        Ok(block == self.bitmap_block || block == u64::from(inode_bitmap))
    }

    fn superblock_sum(fields: &[u8]) -> Result<u32> {
        Ok(crc32c(!0, fields.get(..superblock::CHECKSUM).ok_or(Refusal::Damaged)?))
    }

    fn bitmap_sum(&self, volume: &Volume) -> Result<u32> {
        let bits = u32_at(super_bytes(&self.superblock), superblock::BLOCKS_PER_GROUP)?;
        let bytes = self.bitmap.0.get(..bits as usize / 8).ok_or(Refusal::Damaged)?;
        Ok(crc32c(volume.seed, bytes))
    }

    /// Recompute the checksums of the staged allocation metadata.
    fn seal(&mut self, volume: &Volume) -> Result<()> {
        let sum = self.bitmap_sum(volume)?;
        put(&mut self.descriptors.0, group::BITMAP_SUM_LOW, (sum as u16).to_le_bytes())?;
        put(&mut self.descriptors.0, group::BITMAP_SUM_HIGH, ((sum >> 16) as u16).to_le_bytes())?;
        let sum = group_zero(volume.seed, self.descriptor()?) as u16;
        put(&mut self.descriptors.0, group::CHECKSUM, sum.to_le_bytes())?;
        let fields = super_bytes_mut(&mut self.superblock);
        let sum = Self::superblock_sum(fields)?;
        put(fields, superblock::CHECKSUM, sum.to_le_bytes())
    }

    /// The free block count, which must match the staged bitmap.
    fn free_blocks(&self) -> Result<u32> {
        u32_at(super_bytes(&self.superblock), superblock::FREE_LOW)
    }

    fn check_free_count(&self, volume: &Volume) -> Result<()> {
        let mut free = 0u32;
        for block in 0..volume.block_count {
            free += u32::from(!marked(&self.bitmap, block)?);
        }
        intact(free == self.free_blocks()?
            && free == u32::from(u16_at(self.descriptor()?, group::FREE_LOW)?))
    }

    /// Move `block` between free and used, with both free counters.
    fn account(&mut self, block: u64, used: bool) -> Result<()> {
        mark(&mut self.bitmap, block, used)?;
        let change = if used { -1 } else { 1 };
        let free = self.free_blocks()?.checked_add_signed(change).ok_or(Refusal::Damaged)?;
        let group_free = u16_at(self.descriptor()?, group::FREE_LOW)?
            .checked_add_signed(change as i16).ok_or(Refusal::Damaged)?;
        put(super_bytes_mut(&mut self.superblock), superblock::FREE_LOW, free.to_le_bytes())?;
        put(&mut self.descriptors.0, group::FREE_LOW, group_free.to_le_bytes())?;
        self.delta -= change;
        Ok(())
    }

    /// The first free block from `start`, for a file that already uses
    /// `sectors`. `pending` blocks are chosen but not yet accounted.
    fn find_free(&self, volume: &Volume, start: u64, pending: u32, sectors: u32) -> Result<u32> {
        // Leave the blocks reserved for the superuser alone.
        let reserved = u32_at(super_bytes(&self.superblock), superblock::RESERVED_LOW)?;
        if u64::from(self.free_blocks()?) <= u64::from(reserved) + u64::from(pending) {
            return Err(Refusal::NoSpace);
        }
        let added = self.delta.unsigned_abs() + pending + 1;
        supported(sectors.checked_add(added * BLOCK_SECTORS).is_some())?;
        for block in start..volume.block_count {
            if !marked(&self.bitmap, block)? {
                return u32::try_from(block).map_err(|_| Refusal::Damaged);
            }
        }
        Err(Refusal::NoSpace)
    }

    /// Stage a new last block of the file and return its address.
    pub(super) fn append(
        &mut self, volume: &Volume, walk: &mut Walk, inode: &Inode, number: u32, logical: u32,
    ) -> Result<u64> {
        Self::check_layout(volume, inode)?;
        supported(self.delta >= 0 && self.delta.unsigned_abs() < MAX_APPENDED)?;
        if self.delta == 0 {
            self.load(volume, walk, inode, number)?;
        }
        self.check_free_count(volume)?;
        let sectors = inode.sectors();
        let block = self.find_free(volume, 0, 0, sectors)?;
        let leaf = self.current_leaf();
        let mut full = node::entries(leaf)? >= node::capacity(leaf)?;
        let mut extended = None;
        if node::entries(leaf)? != 0 {
            let last = Leaf::last(leaf)?;
            supported(last.end() <= u64::from(logical))?;
            if last.end() == u64::from(logical) && last.length < EXTENT_MAX && last.high == 0
                && u64::from(last.block) + u64::from(last.length) == u64::from(block)
            {
                extended = Some(last.length + 1);
                full = false;
            }
        }
        if full {
            self.add_leaf(volume, sectors, logical, block)?;
        }
        let leaf = self.current_leaf_mut();
        match extended {
            Some(length) => Leaf::resize_last(leaf, length)?,
            None => Leaf::push(leaf, logical, block)?,
        }
        self.account(u64::from(block), true)?;
        self.seal(volume)?;
        Ok(u64::from(block))
    }

    /// The staged node that holds the file's last extents.
    fn current_leaf(&self) -> &[u8] {
        if self.leaf_block == 0 { &self.root } else { &self.leaf.0 }
    }

    fn current_leaf_mut(&mut self) -> &mut [u8] {
        if self.leaf_block == 0 { &mut self.root } else { &mut self.leaf.0 }
    }

    /// Make room for an extent at `logical` when the last leaf is full.
    /// `data` is the block chosen for it, which is still marked free.
    fn add_leaf(&mut self, volume: &Volume, sectors: u32, logical: u32, data: u32) -> Result<()> {
        supported(!self.grew)?;
        let depth = node::depth(&self.root)?;
        supported(depth != 2 || node::entries(&self.parent.0)? < NODE_CAPACITY
            || node::entries(&self.root)? < ROOT_CAPACITY)?;
        let block = self.find_free(volume, u64::from(data) + 1, 1, sectors)?;
        intact(u64::from(block) >= table_end(volume, self.descriptor()?)?)?;
        self.grew = true;
        self.account(u64::from(block), true)?;
        if depth == 0 {
            // Move the inline extents to the new leaf.
            node::expand(&self.root, &mut self.leaf)?;
            let key = node::first_key(&self.root)?;
            node::clear(&mut self.root, ROOT_CAPACITY, 1)?;
            Index::push(&mut self.root, key, block)?;
            self.leaf_block = u64::from(block);
            return self.record_node(0, block);
        }
        // Keep the full leaf, with any extents added to it in this change.
        self.previous.0.copy_from_slice(&self.leaf.0);
        self.previous_block = self.leaf_block;
        self.leaf_block = u64::from(block);
        node::clear(&mut self.leaf.0, NODE_CAPACITY, 0)?;
        if depth == 1 {
            let count = node::entries(&self.root)?;
            self.record_node(usize::from(count), block)?;
            if count < ROOT_CAPACITY {
                return Index::push(&mut self.root, logical, block);
            }
            // Move the inline indexes to a new parent.
            let parent = self.add_parent(volume, sectors, block)?;
            self.record_node(PARENT_SLOT, parent)?;
            node::expand(&self.root, &mut self.parent)?;
            Index::push(&mut self.parent.0, logical, block)?;
            let key = node::first_key(&self.root)?;
            node::clear(&mut self.root, ROOT_CAPACITY, 2)?;
            return Index::push(&mut self.root, key, parent);
        }
        let count = node::entries(&self.parent.0)?;
        if count < NODE_CAPACITY {
            self.record_node(usize::from(count), block)?;
            self.parent_block = self.tree.get(PARENT_SLOT).copied().ok_or(Refusal::Damaged)?;
            return Index::push(&mut self.parent.0, logical, block);
        }
        // The full parent stays as it is on disk. Start another one.
        let parent = self.add_parent(volume, sectors, block)?;
        for added in [block, parent] {
            let slot = self.tree.iter().position(|&used| used == 0).ok_or(Refusal::Damaged)?;
            self.record_node(slot, added)?;
        }
        node::clear(&mut self.parent.0, NODE_CAPACITY, 1)?;
        Index::push(&mut self.parent.0, logical, block)?;
        Index::push(&mut self.root, logical, parent)
    }

    fn add_parent(&mut self, volume: &Volume, sectors: u32, leaf: u32) -> Result<u32> {
        let parent = self.find_free(volume, u64::from(leaf) + 1, 1, sectors)?;
        self.account(u64::from(parent), true)?;
        self.parent_block = u64::from(parent);
        Ok(parent)
    }

    fn record_node(&mut self, slot: usize, block: u32) -> Result<()> {
        *self.tree.get_mut(slot).ok_or(Refusal::Damaged)? = u64::from(block);
        Ok(())
    }

    /// Stage the release of the file's last block, which maps `logical`.
    pub(super) fn release(
        &mut self, volume: &Volume, walk: &mut Walk, inode: &Inode, number: u32, logical: u32,
    ) -> Result<()> {
        Self::check_layout(volume, inode)?;
        supported(self.delta <= 0 && self.released().len() < MAX_RELEASED)?;
        if self.delta == 0 {
            self.load(volume, walk, inode, number)?;
        } else if self.collapsed {
            self.load_next_leaf(volume)?;
        }
        self.check_sectors(inode)?;
        self.check_free_count(volume)?;

        let last = Leaf::last(self.current_leaf())?;
        intact(last.length != 0 && last.high == 0)?;
        supported(last.length <= EXTENT_MAX && last.end() == u64::from(logical) + 1)?;
        let block = u64::from(last.block) + u64::from(last.length) - 1;
        intact(block < volume.block_count && block >= table_end(volume, self.descriptor()?)?
            && !self.is_bitmap(block)? && !self.tree.contains(&block))?;
        Leaf::resize_last(self.current_leaf_mut(), last.length - 1)?;
        self.free(block)?;
        if self.leaf_block != 0 && node::entries(&self.leaf.0)? == 0 {
            self.drop_leaf()?;
        }
        self.seal(volume)
    }

    fn free(&mut self, block: u64) -> Result<()> {
        let slot = self.released().len();
        *self.released.get_mut(slot).ok_or(Refusal::Damaged)? = block;
        self.account(block, false)
    }

    /// The inode must account for every released block, the one about to be
    /// released and the remaining external nodes.
    fn check_sectors(&self, inode: &Inode) -> Result<()> {
        let mut blocks = self.delta.unsigned_abs() + 1;
        for &block in self.tree.iter().filter(|&&block| block != 0) {
            blocks += u32::from(marked(&self.bitmap, block)?);
        }
        intact(inode.sectors() >= blocks * BLOCK_SECTORS)
    }

    /// Remove an emptied leaf, and its parent if that becomes empty too.
    fn drop_leaf(&mut self) -> Result<()> {
        self.free(self.leaf_block)?;
        self.collapsed = true;
        if node::depth(&self.root)? == 2 {
            let parent = Index::last(&self.root)?.block;
            node::pop(&mut self.parent.0)?;
            if node::entries(&self.parent.0)? != 0 {
                self.parent_block = parent;
                return Ok(());
            }
            self.free(parent)?;
            self.parent_block = 0;
        }
        node::pop(&mut self.root)?;
        if node::entries(&self.root)? == 0 {
            node::clear(&mut self.root, ROOT_CAPACITY, 0)?;
        }
        Ok(())
    }

    /// Continue with the leaf before a released one. The whole tree was
    /// checked before the first release.
    fn load_next_leaf(&mut self, volume: &Volume) -> Result<()> {
        let block = if node::depth(&self.root)? == 2 {
            if node::entries(&self.parent.0)? == 0 {
                volume.read(Index::last(&self.root)?.block, &mut self.parent)?;
                node::check_seal(self.seed, &self.parent)?;
            }
            Index::last(&self.parent.0)?.block
        } else {
            Index::last(&self.root)?.block
        };
        volume.read(block, &mut self.leaf)?;
        node::check_seal(self.seed, &self.leaf)?;
        self.leaf_block = block;
        self.collapsed = false;
        Ok(())
    }

    /// Write the staged external nodes, children before their parent.
    pub(super) fn publish_tree(&mut self, volume: &Volume) -> Result<()> {
        let leaf_block = if self.collapsed { 0 } else { self.leaf_block };
        for (block, page) in [
            (self.previous_block, &mut self.previous),
            (leaf_block, &mut self.leaf),
            (self.parent_block, &mut self.parent),
        ] {
            if block != 0 {
                node::seal(self.seed, page)?;
                volume.write(block, page)?;
            }
        }
        Ok(())
    }

    /// Write the staged block bitmap, group descriptor and superblock.
    pub(super) fn publish_counters(&self, volume: &Volume) -> Result<()> {
        volume.write(self.bitmap_block, &self.bitmap)?;
        volume.write(1, &self.descriptors)?;
        volume.write(0, &self.superblock)
    }
}
