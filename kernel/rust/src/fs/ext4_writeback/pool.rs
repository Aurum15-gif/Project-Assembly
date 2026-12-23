//! The metadata blocks of one save, collected in memory before any of them
//! goes to the disk.

use super::runs::{Run, Tree, MOST_NODES, MOST_RUNS};
use super::volume::{Page, Volume};
use super::{Refusal, Result};

/// The most blocks of one save.
pub(super) const PAGES: usize = 1024;

/// What a page holds, which decides the checksum it gets in the end.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Kind {
    /// Its checksum is already right.
    Ready,
    Superblock,
    Descriptors,
    /// The used blocks and inodes of a group.
    Blocks(u32),
    Inodes(u32),
    /// The blocks of a group that this save frees. Not a block of the disk:
    /// they must keep their contents until the save is complete.
    Freed(u32),
}

/// The key of the page with a group's freed blocks. No disk is that large.
pub(super) fn freed_key(group: u32) -> u64 {
    1 << 63 | u64::from(group)
}

#[derive(Clone, Copy)]
struct Slot {
    key: u64,
    kind: Kind,
    changed: bool,
}

/// Memory from the page allocator, about 5 MiB.
#[repr(C)]
pub(crate) struct Memory {
    pages: [Page; PAGES],
    /// One node of an extent tree for each level.
    pub(super) levels: [Page; 6],
    pub(super) scratch: Page,
    /// The journal's own first block.
    pub(super) journal: Page,
    pub(super) runs: [Run; MOST_RUNS],
    pub(super) nodes: [u64; MOST_NODES],
    slots: [Slot; PAGES],
}

pub(crate) const MEMORY_BYTES: usize = core::mem::size_of::<Memory>();

pub(super) struct Pool {
    count: usize,
    /// The slot found last. Files change one bitmap many times in a row.
    last: usize,
}

impl Pool {
    pub(super) const EMPTY: Self = Self { count: 0, last: 0 };

    pub(super) fn clear(&mut self) {
        *self = Self::EMPTY;
    }

    /// Whether a file with much data can still be added.
    pub(super) fn has_room(&self) -> bool {
        self.count < PAGES / 2
    }

    pub(super) fn find(&mut self, memory: &Memory, key: u64) -> Option<usize> {
        if self.last < self.count && memory.slots.get(self.last)?.key == key {
            return Some(self.last);
        }
        let index = memory.slots.iter().take(self.count).position(|slot| slot.key == key)?;
        self.last = index;
        Some(index)
    }

    fn add(&mut self, memory: &mut Memory, key: u64, kind: Kind, changed: bool) -> Result<usize> {
        *memory.slots.get_mut(self.count).ok_or(Refusal::NoSpace)? = Slot { key, kind, changed };
        self.last = self.count;
        self.count += 1;
        Ok(self.last)
    }

    /// The page of a block, which is read if this save does not have it yet.
    pub(super) fn load(&mut self, memory: &mut Memory, volume: &Volume, block: u64, kind: Kind)
        -> Result<usize> {
        if let Some(index) = self.find(memory, block) {
            return Ok(index);
        }
        let page = memory.pages.get_mut(self.count).ok_or(Refusal::NoSpace)?;
        volume.read_cached(block, page)?;
        self.add(memory, block, kind, false)
    }

    /// A page of zeros for a block whose old contents do not matter.
    pub(super) fn blank(&mut self, memory: &mut Memory, block: u64, kind: Kind) -> Result<usize> {
        let index = match self.find(memory, block) {
            Some(index) => index,
            None => self.add(memory, block, kind, true)?,
        };
        self.change(memory, index)?.0.fill(0);
        Ok(index)
    }

    /// A page to change, with the list of runs and nodes that it describes.
    pub(super) fn tree_page<'a>(&self, memory: &'a mut Memory, index: usize)
        -> Result<(&'a mut Page, Tree<'a>)> {
        memory.slots.get_mut(index).ok_or(Refusal::Damaged)?.changed = true;
        let page = memory.pages.get_mut(index).ok_or(Refusal::Damaged)?;
        Ok((page, Tree { runs: &memory.runs, nodes: &memory.nodes }))
    }

    /// Copy a page to where a level of an extent tree is read.
    pub(super) fn copy_to_level(&self, memory: &mut Memory, index: usize, level: usize) -> Result<()> {
        let page = memory.pages.get(index).ok_or(Refusal::Damaged)?;
        memory.levels.get_mut(level).ok_or(Refusal::Damaged)?.0.copy_from_slice(&page.0);
        Ok(())
    }

    pub(super) fn page<'a>(&self, memory: &'a Memory, index: usize) -> Result<&'a Page> {
        memory.pages.get(index).ok_or(Refusal::Damaged)
    }

    /// As `page`, for a page that the save has to write.
    pub(super) fn change<'a>(&self, memory: &'a mut Memory, index: usize) -> Result<&'a mut Page> {
        memory.slots.get_mut(index).ok_or(Refusal::Damaged)?.changed = true;
        memory.pages.get_mut(index).ok_or(Refusal::Damaged)
    }

    /// Replace bytes of a page, which counts as a change only if they differ.
    pub(super) fn put(&self, memory: &mut Memory, index: usize, at: usize, bytes: &[u8]) -> Result<()> {
        let end = at.checked_add(bytes.len()).ok_or(Refusal::Damaged)?;
        if self.page(memory, index)?.0.get(at..end) != Some(bytes) {
            let page = self.change(memory, index)?;
            page.0.get_mut(at..end).ok_or(Refusal::Damaged)?.copy_from_slice(bytes);
        }
        Ok(())
    }

    /// The kind of each page in turn, and whether it has changed.
    pub(super) fn slot(&self, memory: &Memory, index: usize) -> Option<(Kind, bool)> {
        let slot = memory.slots.get(index).filter(|_| index < self.count)?;
        Some((slot.kind, slot.changed))
    }

    /// Put the pages that go to the disk first, and return how many there are.
    pub(super) fn pack(&mut self, memory: &mut Memory) -> usize {
        let mut packed = 0;
        for index in 0..self.count {
            let Some(slot) = memory.slots.get(index).copied() else { break };
            if !slot.changed || matches!(slot.kind, Kind::Freed(_)) {
                continue;
            }
            if index != packed {
                let (front, back) = memory.pages.split_at_mut(index);
                if let (Some(to), Some(from)) = (front.get_mut(packed), back.first()) {
                    to.0.copy_from_slice(&from.0);
                }
                if let Some(to) = memory.slots.get_mut(packed) {
                    *to = slot;
                }
            }
            packed += 1;
        }
        self.count = packed;
        self.last = 0;
        packed
    }

    /// The block that a packed page belongs to.
    pub(super) fn block(&self, memory: &Memory, index: usize) -> Result<u64> {
        memory.slots.get(index).filter(|_| index < self.count).map(|slot| slot.key).ok_or(Refusal::Damaged)
    }
}
