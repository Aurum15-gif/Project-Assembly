//! Where the blocks of one file are: a list in memory, read from the extent
//! tree of its inode and written back as a new tree.

use super::bytes::{get16, get32, put16, put32};
use super::groups::Groups;
use super::inode::{Inode, EXTENTS, ROOT_BYTES};
use super::pool::{Kind, Memory, Pool};
use super::volume::Volume;
use super::{intact, supported, Refusal, Result};
use super::super::ext4_checksum::{crc32c, inode_seed};

/// A file in more pieces than this cannot be saved.
pub(super) const MOST_RUNS: usize = super::super::ext4_growth::CACHE_BYTES / 4096;
pub(super) const MOST_NODES: usize = 1024;

const MAGIC: u16 = 0xF30A;
const HEADER: usize = 12;
const ENTRY: usize = 12;
const ROOT_ENTRIES: usize = 4;
/// Entries in a 4 KiB node, before its checksum.
const NODE_ENTRIES: usize = 340;
const NODE_CHECKSUM: usize = HEADER + NODE_ENTRIES * ENTRY;
const MOST_LEVELS: usize = 5;
/// The longest run. Longer lengths mean blocks that were never written.
const RUN_BLOCKS: u32 = 32768;

#[derive(Clone, Copy)]
pub(super) struct Run {
    logical: u32,
    length: u32,
    block: u64,
}

fn node_seed(volume: &Volume, inode: &Inode, number: u32) -> u32 {
    inode_seed(volume.seed, number, inode.generation())
}

/// The list itself is in the shared memory.
pub(super) struct Runs {
    count: usize,
    nodes: usize,
}

impl Runs {
    pub(super) const EMPTY: Self = Self { count: 0, nodes: 0 };

    /// Read the extent tree of an inode. `unwritten` gets every run that has
    /// blocks but no data yet; they count as written from now on.
    pub(super) fn load(
        &mut self, memory: &mut Memory, pool: &mut Pool, volume: &Volume, inode: &Inode, number: u32,
        mut unwritten: impl FnMut(u32, u32),
    ) -> Result<()> {
        *self = Self::EMPTY;
        if inode.flags() & EXTENTS == 0 {
            // A short symlink, a device, or a file of an older format.
            return supported(!matches!(inode.mode() >> 12, 4 | 8) || inode.sectors() == 0);
        }
        let seed = node_seed(volume, inode, number);
        let mut positions = [0usize; MOST_LEVELS + 1];
        let first = memory.levels.first_mut().ok_or(Refusal::Damaged)?;
        first.0.get_mut(..ROOT_BYTES).ok_or(Refusal::Damaged)?.copy_from_slice(inode.root());
        let depth = usize::from(get16(&first.0, 6));
        intact(depth <= MOST_LEVELS)?;
        let mut level = 0usize;
        loop {
            let node = &memory.levels.get(level).ok_or(Refusal::Damaged)?.0;
            let entries = usize::from(get16(node, 2));
            let most = if level == 0 { ROOT_ENTRIES } else { NODE_ENTRIES };
            intact(get16(node, 0) == MAGIC && usize::from(get16(node, 6)) == depth - level && entries <= most)?;
            let position = positions.get_mut(level).ok_or(Refusal::Damaged)?;
            if level < depth && *position < entries {
                let at = HEADER + *position * ENTRY;
                let child = u64::from(get16(node, at + 8)) << 32 | u64::from(get32(node, at + 4));
                *position += 1;
                intact(volume.allocatable(child))?;
                *memory.nodes.get_mut(self.nodes).ok_or(Refusal::NoSpace)? = child;
                self.nodes += 1;
                level += 1;
                *positions.get_mut(level).ok_or(Refusal::Damaged)? = 0;
                match pool.find(memory, child) {
                    Some(index) => pool.copy_to_level(memory, index, level)?,
                    None => volume.read_cached(child, memory.levels.get_mut(level).ok_or(Refusal::Damaged)?)?,
                }
                let node = &memory.levels.get(level).ok_or(Refusal::Damaged)?.0;
                let covered = node.get(..NODE_CHECKSUM).ok_or(Refusal::Damaged)?;
                intact(crc32c(seed, covered) == get32(node, NODE_CHECKSUM))?;
                continue;
            }
            if level == depth {
                for entry in 0..entries {
                    let at = HEADER + entry * ENTRY;
                    let node = &memory.levels.get(level).ok_or(Refusal::Damaged)?.0;
                    let (logical, length) = (get32(node, at), u32::from(get16(node, at + 4)));
                    let block = u64::from(get16(node, at + 6)) << 32 | u64::from(get32(node, at + 8));
                    let real = if length > RUN_BLOCKS { length - RUN_BLOCKS } else { length };
                    let previous = self.count.checked_sub(1).and_then(|last| memory.runs.get(last));
                    intact(real != 0 && logical.checked_add(real).is_some()
                        && previous.is_none_or(|run| run.logical + run.length <= logical)
                        && volume.allocatable(block) && block + u64::from(real) <= volume.block_count)?;
                    if length > RUN_BLOCKS {
                        unwritten(logical, real);
                    }
                    *memory.runs.get_mut(self.count).ok_or(Refusal::NoSpace)? = Run { logical, length: real, block };
                    self.count += 1;
                }
            }
            if level == 0 {
                return Ok(());
            }
            level -= 1;
        }
    }

    /// The place of the last run that begins at or before `logical`, plus one.
    fn after(&self, memory: &Memory, logical: u32) -> usize {
        let runs = memory.runs.get(..self.count).unwrap_or(&[]);
        runs.partition_point(|run| run.logical <= logical)
    }

    /// The block of the disk that holds this block of the file, if any.
    pub(super) fn find(&self, memory: &Memory, logical: u32) -> Option<u64> {
        let run = memory.runs.get(self.after(memory, logical).checked_sub(1)?)?;
        (logical - run.logical < run.length).then(|| run.block + u64::from(logical - run.logical))
    }

    /// Where the block should go, so that the file is in one piece.
    pub(super) fn goal(&self, memory: &Memory, logical: u32, otherwise: u64) -> u64 {
        let before = self.after(memory, logical).checked_sub(1).and_then(|place| memory.runs.get(place));
        before.map_or(otherwise, |run| run.block + u64::from(run.length))
    }

    /// Add a block that `find` does not know.
    pub(super) fn insert(&mut self, memory: &mut Memory, logical: u32, block: u64) -> Result<()> {
        let place = self.after(memory, logical);
        if let Some(run) = place.checked_sub(1).and_then(|before| memory.runs.get_mut(before)) {
            if run.logical + run.length == logical && run.block + u64::from(run.length) == block
                && run.length < RUN_BLOCKS
            {
                run.length += 1;
                return Ok(());
            }
        }
        // The next save may find the file in fewer pieces.
        if self.count >= MOST_RUNS {
            return Err(Refusal::NoSpace);
        }
        let moved = memory.runs.get_mut(place..=self.count).ok_or(Refusal::Damaged)?;
        let start = moved.as_mut_ptr();
        // SAFETY: the first items of the slice move to its last places.
        unsafe { core::ptr::copy(start, start.add(1), moved.len().saturating_sub(1)) };
        *moved.first_mut().ok_or(Refusal::Damaged)? = Run { logical, length: 1, block };
        self.count += 1;
        Ok(())
    }

    /// Free all blocks of the file from this one on.
    pub(super) fn cut(&mut self, memory: &mut Memory, pool: &mut Pool, groups: &Groups, volume: &Volume,
                      blocks: u32) -> Result<()> {
        while let Some(last) = self.count.checked_sub(1) {
            let run = memory.runs.get_mut(last).ok_or(Refusal::Damaged)?;
            let kept = blocks.saturating_sub(run.logical).min(run.length);
            let (first, freed) = (run.block + u64::from(kept), run.length - kept);
            run.length = kept;
            for block in 0..u64::from(freed) {
                groups.release(memory, pool, volume, first + block)?;
            }
            if kept != 0 {
                break;
            }
            self.count = last;
        }
        Ok(())
    }

    /// Free the blocks of the tree as well, after `cut` to nothing.
    pub(super) fn cut_nodes(&mut self, memory: &mut Memory, pool: &mut Pool, groups: &Groups,
                            volume: &Volume) -> Result<()> {
        for index in 0..self.nodes {
            let block = *memory.nodes.get(index).ok_or(Refusal::Damaged)?;
            groups.release(memory, pool, volume, block)?;
        }
        self.nodes = 0;
        Ok(())
    }

    /// Give the inode a tree of these runs, in as few nodes as possible. The
    /// nodes of its old tree are used again.
    pub(super) fn store(&mut self, memory: &mut Memory, pool: &mut Pool, groups: &Groups,
                        volume: &Volume, inode: &mut Inode, number: u32) -> Result<()> {
        let seed = node_seed(volume, inode, number);
        let leaves = if self.count <= ROOT_ENTRIES { 0 } else { self.count.div_ceil(NODE_ENTRIES) };
        let parents = if leaves <= ROOT_ENTRIES { 0 } else { leaves.div_ceil(NODE_ENTRIES) };
        intact(parents <= ROOT_ENTRIES)?;
        let needed = leaves + parents;
        while self.nodes > needed {
            self.nodes -= 1;
            let block = *memory.nodes.get(self.nodes).ok_or(Refusal::Damaged)?;
            groups.release(memory, pool, volume, block)?;
        }
        while self.nodes < needed {
            let goal = self.goal(memory, 0, groups.start_of_inode(number));
            let block = groups.allocate(memory, pool, volume, goal)?;
            *memory.nodes.get_mut(self.nodes).ok_or(Refusal::NoSpace)? = block;
            self.nodes += 1;
        }

        let depth = usize::from(leaves != 0) + usize::from(parents != 0);
        for node in 0..needed {
            let leaf = node < leaves;
            let start = if leaf { node } else { node - leaves } * NODE_ENTRIES;
            let total = if leaf { self.count } else { leaves };
            let entries = (total - start).min(NODE_ENTRIES);
            let block = *memory.nodes.get(node).ok_or(Refusal::Damaged)?;
            let index = pool.blank(memory, block, Kind::Ready)?;
            let (page, tree) = pool.tree_page(memory, index)?;
            for entry in 0..entries {
                if leaf {
                    tree.run(&mut page.0, entry, start + entry)?;
                } else {
                    tree.index(&mut page.0, entry, start + entry, leaves)?;
                }
            }
            header(&mut page.0, entries, NODE_ENTRIES, usize::from(!leaf));
            let sum = crc32c(seed, page.0.get(..NODE_CHECKSUM).unwrap_or(&[]));
            put32(&mut page.0, NODE_CHECKSUM, sum);
        }
        let mut root = [0u8; ROOT_BYTES];
        let entries = match depth { 0 => self.count, 1 => leaves, _ => parents };
        let tree = Tree { runs: &memory.runs, nodes: &memory.nodes };
        for entry in 0..entries {
            match depth {
                0 => tree.run(&mut root, entry, entry)?,
                1 => tree.index(&mut root, entry, entry, leaves)?,
                _ => tree.index(&mut root, entry, leaves + entry, leaves)?,
            }
        }
        header(&mut root, entries, ROOT_ENTRIES, depth);
        inode.set_root(&root);
        inode.set_flags(inode.flags() | EXTENTS);
        let runs = memory.runs.get(..self.count).unwrap_or(&[]);
        let blocks: u64 = runs.iter().map(|run| u64::from(run.length)).sum();
        inode.set_blocks(blocks + needed as u64);
        Ok(())
    }
}

/// The runs of a file and the nodes of its tree: first the leaves, then their
/// parents.
pub(super) struct Tree<'a> {
    pub(super) runs: &'a [Run],
    pub(super) nodes: &'a [u64],
}

impl Tree<'_> {
    fn run(&self, node: &mut [u8], entry: usize, run: usize) -> Result<()> {
        let run = self.runs.get(run).ok_or(Refusal::Damaged)?;
        let at = HEADER + entry * ENTRY;
        put32(node, at, run.logical);
        put16(node, at + 4, run.length as u16);
        put16(node, at + 6, (run.block >> 32) as u16);
        put32(node, at + 8, run.block as u32);
        Ok(())
    }

    /// Point an entry at a leaf, or at a parent, which come after the leaves.
    fn index(&self, node: &mut [u8], entry: usize, child: usize, leaves: usize) -> Result<()> {
        let first_leaf = if child < leaves { child } else { (child - leaves) * NODE_ENTRIES };
        let logical = self.runs.get(first_leaf * NODE_ENTRIES).ok_or(Refusal::Damaged)?.logical;
        let block = *self.nodes.get(child).ok_or(Refusal::Damaged)?;
        let at = HEADER + entry * ENTRY;
        put32(node, at, logical);
        put32(node, at + 4, block as u32);
        put16(node, at + 8, (block >> 32) as u16);
        Ok(())
    }
}

fn header(node: &mut [u8], entries: usize, most: usize, depth: usize) {
    for (at, value) in [(0, MAGIC), (2, entries as u16), (4, most as u16), (6, depth as u16)] {
        put16(node, at, value);
    }
}
