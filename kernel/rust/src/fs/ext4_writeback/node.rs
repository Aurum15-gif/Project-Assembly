//! Extent tree nodes: the inline root in an inode and 4-KiB external blocks.

use super::{inode::Inode, intact, supported, Refusal, Result};
use super::volume::{Page, Volume};
use super::super::ext4_checksum::{crc32c, inode_seed};

const MAGIC: u16 = 0xF30A;
const HEADER: usize = 12;
const ENTRY: usize = 12;
/// Offset of the checksum at the end of an external node.
const TAIL: usize = 4092;
pub(super) const ROOT_CAPACITY: u16 = 4;
pub(super) const NODE_CAPACITY: u16 = 340;
/// The longest initialized extent. Longer lengths mark unwritten blocks.
pub(super) const EXTENT_MAX: u16 = 0x8000;

/// Slots for every external node of a two-level tree. The last parent's
/// children come first, then that parent, then each earlier parent followed
/// by its children.
pub(super) const TREE_BLOCKS: usize = 4 * (NODE_CAPACITY as usize + 1);
pub(super) const PARENT_SLOT: usize = NODE_CAPACITY as usize;

pub(super) fn u16_at(bytes: &[u8], at: usize) -> Result<u16> {
    bytes.get(at..).and_then(|rest| rest.first_chunk()).copied()
        .map(u16::from_le_bytes).ok_or(Refusal::Damaged)
}

pub(super) fn u32_at(bytes: &[u8], at: usize) -> Result<u32> {
    bytes.get(at..).and_then(|rest| rest.first_chunk()).copied()
        .map(u32::from_le_bytes).ok_or(Refusal::Damaged)
}

pub(super) fn put<const N: usize>(bytes: &mut [u8], at: usize, value: [u8; N]) -> Result<()> {
    let slot = bytes.get_mut(at..).and_then(|rest| rest.first_chunk_mut::<N>());
    *slot.ok_or(Refusal::Damaged)? = value;
    Ok(())
}

pub(super) fn entries(node: &[u8]) -> Result<u16> { u16_at(node, 2) }
pub(super) fn capacity(node: &[u8]) -> Result<u16> { u16_at(node, 4) }
pub(super) fn depth(node: &[u8]) -> Result<u16> { u16_at(node, 6) }

pub(super) fn magic(node: &[u8]) -> Result<()> {
    intact(u16_at(node, 0)? == MAGIC)
}

/// Make `node` an empty node.
pub(super) fn clear(node: &mut [u8], capacity: u16, depth: u16) -> Result<()> {
    node.fill(0);
    put(node, 0, MAGIC.to_le_bytes())?;
    put(node, 4, capacity.to_le_bytes())?;
    put(node, 6, depth.to_le_bytes())
}

/// Copy an inline root into an otherwise empty external node.
pub(super) fn expand(root: &[u8], node: &mut Page) -> Result<()> {
    node.0.fill(0);
    node.0.get_mut(..root.len()).ok_or(Refusal::Damaged)?.copy_from_slice(root);
    put(&mut node.0, 4, NODE_CAPACITY.to_le_bytes())
}

fn entry(node: &[u8], index: u16) -> Result<[u8; ENTRY]> {
    node.get(HEADER + usize::from(index) * ENTRY..).and_then(|rest| rest.first_chunk())
        .copied().ok_or(Refusal::Damaged)
}

fn last_index(node: &[u8]) -> Result<u16> {
    entries(node)?.checked_sub(1).ok_or(Refusal::Damaged)
}

fn push(node: &mut [u8], entry: [u8; ENTRY]) -> Result<()> {
    let count = entries(node)?;
    intact(count < capacity(node)?)?;
    put(node, HEADER + usize::from(count) * ENTRY, entry)?;
    put(node, 2, (count + 1).to_le_bytes())
}

pub(super) fn pop(node: &mut [u8]) -> Result<()> {
    let last = last_index(node)?;
    put(node, HEADER + usize::from(last) * ENTRY, [0; ENTRY])?;
    put(node, 2, last.to_le_bytes())
}

/// One run of data blocks in a leaf.
pub(super) struct Leaf {
    pub(super) first: u32,
    pub(super) length: u16,
    pub(super) high: u16,
    pub(super) block: u32,
}

impl Leaf {
    pub(super) fn last(node: &[u8]) -> Result<Self> {
        let raw = entry(node, last_index(node)?)?;
        Ok(Self {
            first: u32_at(&raw, 0)?,
            length: u16_at(&raw, 4)?,
            high: u16_at(&raw, 6)?,
            block: u32_at(&raw, 8)?,
        })
    }

    pub(super) fn end(&self) -> u64 {
        u64::from(self.first) + u64::from(self.length)
    }

    /// Change the length of the last run. An empty run is removed.
    pub(super) fn resize_last(node: &mut [u8], length: u16) -> Result<()> {
        if length == 0 {
            return pop(node);
        }
        let last = last_index(node)?;
        put(node, HEADER + usize::from(last) * ENTRY + 4, length.to_le_bytes())
    }

    /// Append a run of one block.
    pub(super) fn push(node: &mut [u8], logical: u32, block: u32) -> Result<()> {
        let mut raw = [0; ENTRY];
        put(&mut raw, 0, logical.to_le_bytes())?;
        put(&mut raw, 4, 1u16.to_le_bytes())?;
        put(&mut raw, 8, block.to_le_bytes())?;
        push(node, raw)
    }
}

/// A reference from a parent node to a child block.
pub(super) struct Index {
    pub(super) key: u32,
    pub(super) block: u64,
}

impl Index {
    fn at(node: &[u8], index: u16) -> Result<Self> {
        let raw = entry(node, index)?;
        intact(u16_at(&raw, 8)? == 0)?;
        Ok(Self { key: u32_at(&raw, 0)?, block: u64::from(u32_at(&raw, 4)?) })
    }

    pub(super) fn last(node: &[u8]) -> Result<Self> {
        Self::at(node, last_index(node)?)
    }

    pub(super) fn push(node: &mut [u8], key: u32, block: u32) -> Result<()> {
        let mut raw = [0; ENTRY];
        put(&mut raw, 0, key.to_le_bytes())?;
        put(&mut raw, 4, block.to_le_bytes())?;
        push(node, raw)
    }
}

/// The first logical block covered by a nonempty node of any depth.
pub(super) fn first_key(node: &[u8]) -> Result<u32> {
    u32_at(node, HEADER)
}

fn checksum(seed: u32, node: &Page) -> Result<u32> {
    Ok(crc32c(seed, node.0.get(..TAIL).ok_or(Refusal::Damaged)?))
}

pub(super) fn check_seal(seed: u32, node: &Page) -> Result<()> {
    intact(checksum(seed, node)? == u32_at(&node.0, TAIL)?)
}

pub(super) fn seal(seed: u32, node: &mut Page) -> Result<()> {
    let sum = checksum(seed, node)?;
    put(&mut node.0, TAIL, sum.to_le_bytes())
}

/// Seed of the checksums in all external nodes of an inode.
pub(super) fn seed(volume: &Volume, inode: &Inode, number: u32) -> u32 {
    inode_seed(volume.seed, number, inode.generation())
}

/// Scratch for reading a complete tree, separate from a staged transaction.
pub(super) struct Walk {
    pub(super) blocks: [u64; TREE_BLOCKS],
    /// The last external parent of a two-level tree.
    pub(super) parent: Page,
}

impl Walk {
    pub(super) const EMPTY: Self = Self { blocks: [0; TREE_BLOCKS], parent: Page::ZERO };

    fn record(&mut self, volume: &Volume, slot: usize, block: u64) -> Result<()> {
        intact(volume.allocatable(block) && !self.blocks.contains(&block))?;
        *self.blocks.get_mut(slot).ok_or(Refusal::Damaged)? = block;
        Ok(())
    }

    /// Check every external node of a one- or two-level tree. Returns the
    /// rightmost leaf's block, and its contents in `leaf`.
    pub(super) fn rightmost_leaf(
        &mut self, volume: &Volume, inode: &Inode, number: u32, leaf: &mut Page,
    ) -> Result<u64> {
        self.blocks.fill(0);
        let root = inode.root();
        magic(root)?;
        supported(capacity(root)? == ROOT_CAPACITY)?;
        let depth = depth(root)?;
        supported(depth == 1 || depth == 2)?;
        let count = entries(root)?;
        intact((1..=ROOT_CAPACITY).contains(&count))?;
        let seed = seed(volume, inode, number);
        if depth == 1 {
            for index in 0..count {
                self.record(volume, usize::from(index), Index::at(root, index)?.block)?;
            }
            let mut last = 0;
            for index in 0..count {
                last = check_leaf(volume, inode, seed, Index::at(root, index)?, leaf)?;
            }
            return Ok(last);
        }
        let mut last = 0;
        let mut next = PARENT_SLOT + 1;
        for index in 0..count {
            let reference = Index::at(root, index)?;
            let rightmost = index + 1 == count;
            let first_child = if rightmost {
                self.record(volume, PARENT_SLOT, reference.block)?;
                0
            } else {
                self.record(volume, next, reference.block)?;
                next + 1
            };
            volume.read(reference.block, &mut self.parent)?;
            magic(&self.parent.0)?;
            intact(super::node::depth(&self.parent.0)? == 1)?;
            supported(capacity(&self.parent.0)? == NODE_CAPACITY)?;
            check_seal(seed, &self.parent)?;
            let children = entries(&self.parent.0)?;
            intact((1..=NODE_CAPACITY).contains(&children))?;
            intact(first_key(&self.parent.0)? == reference.key)?;
            for child in 0..children {
                let block = Index::at(&self.parent.0, child)?.block;
                self.record(volume, first_child + usize::from(child), block)?;
            }
            for child in 0..children {
                last = check_leaf(volume, inode, seed, Index::at(&self.parent.0, child)?, leaf)?;
            }
            if !rightmost {
                next = first_child + usize::from(children);
            }
        }
        Ok(last)
    }
}

fn check_leaf(volume: &Volume, inode: &Inode, seed: u32, index: Index, leaf: &mut Page) -> Result<u64> {
    // The mapper checks key order, subtree bounds and every run on the path.
    intact(volume.map(inode, index.key)?.is_some())?;
    volume.read(index.block, leaf)?;
    magic(&leaf.0)?;
    intact(depth(&leaf.0)? == 0)?;
    supported(capacity(&leaf.0)? == NODE_CAPACITY)?;
    intact((1..=NODE_CAPACITY).contains(&entries(&leaf.0)?))?;
    intact(first_key(&leaf.0)? == index.key)?;
    // Blocks allocated past the end of the file are not supported.
    supported(Leaf::last(&leaf.0)?.end() <= u64::from(inode.size().div_ceil(4096)))?;
    check_seal(seed, leaf)?;
    Ok(index.block)
}
