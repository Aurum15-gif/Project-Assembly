//! The journal of the filesystem, in the format of jbd2.
//!
//! A save first writes copies of all its metadata blocks here, then a block
//! that makes them count, and only then the blocks in their places. After a
//! power cut the copies are put in their places when the disk is mounted, so
//! that a save is either complete or has not happened.
//!
//! This writer always starts at the beginning of the journal, because each
//! save is complete before the next one begins.

use super::bytes::{get32, get32_be, put32, put32_be};
use super::groups::{seal_superblock, superblock};
use super::inode::Inode;
use super::pool::{Memory, Pool};
use super::volume::{Page, Volume};
use super::{intact, supported, Refusal, Result};
use super::super::ext4_checksum::crc32c;
use super::super::ext4_rows::kernel_symbol_pointer;

const BLOCK: usize = 4096;
const MAGIC: u32 = 0xC03B_3998;
const INODE: u32 = 8;

const DESCRIPTOR: u32 = 1;
const COMMIT: u32 = 2;
const SUPERBLOCK: u32 = 4;
const REVOKED: u32 = 5;

// The journal's own superblock.
const BLOCK_SIZE: usize = 0x0C;
const LENGTH: usize = 0x10;
const FIRST: usize = 0x14;
const SEQUENCE: usize = 0x18;
const START: usize = 0x1C;
const COMPAT: usize = 0x24;
const INCOMPAT: usize = 0x28;
const UUID: usize = 0x30;
const CHECKSUM_TYPE: usize = 0x50;
const CHECKSUM: usize = 0xFC;
const SUPERBLOCK_BYTES: usize = 1024;
const CRC32C: u8 = 4;

const REVOKES: u32 = 0x1;
const WIDE: u32 = 0x2;
const LATE_COMMIT: u32 = 0x4;
const OLD_CHECKSUMS: u32 = 0x8;
const CHECKSUMS: u32 = 0x10;

// The block before the copies says where they belong.
const TAGS: usize = 12;
const TAG: usize = 16;
const ESCAPED: u32 = 1;
const SAME_UUID: u32 = 2;
const LAST: u32 = 8;
const TAGS_IN_BLOCK: usize = (BLOCK - TAGS - 4) / TAG;
const COMMIT_CHECKSUM: usize = 0x10;
const COMMIT_SECONDS: usize = 0x34;

fn begin(page: &mut Page, kind: u32, sequence: u32) {
    page.0.fill(0);
    put32_be(&mut page.0, 0, MAGIC);
    put32_be(&mut page.0, 4, kind);
    put32_be(&mut page.0, 8, sequence);
}

fn is(page: &Page, kind: u32, sequence: u32) -> bool {
    get32_be(&page.0, 0) == MAGIC && get32_be(&page.0, 4) == kind && get32_be(&page.0, 8) == sequence
}

fn seal(page: &mut Page) {
    put32_be(&mut page.0, CHECKSUM, 0);
    let sum = crc32c(!0, page.0.get(..SUPERBLOCK_BYTES).unwrap_or(&[]));
    put32_be(&mut page.0, CHECKSUM, sum);
}

fn seed_of(page: &Page) -> u32 {
    crc32c(!0, page.0.get(UUID..UUID + 16).unwrap_or(&[]))
}

/// Where the journal is, and what the next save has to know.
#[derive(Clone, Copy)]
pub(super) struct Journal {
    /// The inode with the journal's blocks, or `None` without a journal.
    inode: Option<Inode>,
    first: u32,
    length: u32,
    sequence: u32,
    seed: u32,
}

impl Journal {
    pub(super) const NONE: Self = Self { inode: None, first: 0, length: 0, sequence: 0, seed: 0 };

    /// Find the journal. Its superblock stays in `page`.
    fn find(volume: &Volume, superblock: &Page, page: &mut Page) -> Result<Self> {
        let sb = &superblock.0;
        if get32(sb, superblock::COMPAT) & superblock::HAS_JOURNAL == 0 {
            return Ok(Self::NONE);
        }
        supported(get32(sb, superblock::JOURNAL_INODE) == INODE)?;
        let inode = volume.load_inode(INODE, page)?;
        let mut journal = Self { inode: Some(inode), ..Self::NONE };
        volume.read(journal.block(volume, 0)?, page)?;
        intact(get32_be(&page.0, 0) == MAGIC && get32_be(&page.0, BLOCK_SIZE) as usize == BLOCK)?;
        supported(get32_be(&page.0, 4) == SUPERBLOCK)?;
        let known = REVOKES | WIDE | LATE_COMMIT | OLD_CHECKSUMS | CHECKSUMS;
        supported(get32_be(&page.0, INCOMPAT) & !known == 0)?;
        journal.first = get32_be(&page.0, FIRST);
        journal.length = get32_be(&page.0, LENGTH);
        journal.sequence = get32_be(&page.0, SEQUENCE);
        journal.seed = seed_of(page);
        intact(journal.first != 0 && journal.first < journal.length)?;
        intact(u64::from(journal.length) * BLOCK as u64 <= u64::from(inode.size()) | u64::from(inode.size_high()) << 32)?;
        Ok(journal)
    }

    fn block(&self, volume: &Volume, logical: u32) -> Result<u64> {
        let inode = self.inode.as_ref().ok_or(Refusal::Damaged)?;
        volume.map(inode, logical)?.ok_or(Refusal::Damaged)
    }

    /// Get the journal ready for the saves of this session.
    ///
    /// # Safety
    /// The caller owns the device, and the pages do not change meanwhile.
    pub(super) unsafe fn open(volume: &Volume, superblock: &mut Page, page: &mut Page) -> Result<Self> {
        let journal = Self::find(volume, superblock, page)?;
        if journal.inode.is_none() {
            return Ok(journal);
        }
        // The mount has put everything in its place.
        intact(get32_be(&page.0, START) == 0 || get32_be(&page.0, START) == journal.first)?;
        let features = get32(&superblock.0, superblock::INCOMPAT);
        if features & superblock::RECOVER == 0 {
            put32(&mut superblock.0, superblock::INCOMPAT, features | superblock::RECOVER);
            seal_superblock(superblock);
            // SAFETY: the caller's contract.
            unsafe { volume.put(0, superblock.0.as_ptr(), true)? };
        }
        let known = get32_be(&page.0, INCOMPAT) & REVOKES;
        put32_be(&mut page.0, INCOMPAT, known | WIDE | CHECKSUMS);
        put32_be(&mut page.0, COMPAT, 0);
        if let Some(kind) = page.0.get_mut(CHECKSUM_TYPE) {
            *kind = CRC32C;
        }
        // SAFETY: the caller's contract.
        unsafe { journal.write_superblock(volume, page)? };
        Ok(journal)
    }

    unsafe fn write_superblock(&self, volume: &Volume, page: &mut Page) -> Result<()> {
        put32_be(&mut page.0, START, self.first);
        put32_be(&mut page.0, SEQUENCE, self.sequence);
        seal(page);
        // SAFETY: forwarded caller contract.
        unsafe { volume.put(self.block(volume, 0)?, page.0.as_ptr(), true) }
    }

    /// The blocks that a save of this many pages takes here, without the last
    /// one. `None` if the journal is too short, or if there is none.
    pub(super) fn blocks(&self, pages: usize) -> Option<usize> {
        self.inode.as_ref()?;
        let blocks = pages + pages.div_ceil(TAGS_IN_BLOCK);
        (blocks < (self.length - self.first) as usize).then_some(blocks)
    }

    /// Write one of these blocks.
    ///
    /// # Safety
    /// The caller owns the device, and the packed pages do not change until
    /// the save is complete.
    pub(super) unsafe fn copy(&self, memory: &mut Memory, pool: &Pool, volume: &Volume, position: usize,
                              pages: usize) -> Result<()> {
        let target = self.block(volume, self.first + position as u32)?;
        let (chunk, place) = (position / (TAGS_IN_BLOCK + 1), position % (TAGS_IN_BLOCK + 1));
        let start = chunk * TAGS_IN_BLOCK;
        if let Some(offset) = place.checked_sub(1) {
            let page = pool.page(memory, start + offset)?;
            let source = if get32_be(&page.0, 0) == MAGIC {
                let bytes: *const u8 = page.0.as_ptr();
                // SAFETY: both pages are parts of the memory and disjoint.
                unsafe { core::ptr::copy_nonoverlapping(bytes, memory.scratch.0.as_mut_ptr(), BLOCK) };
                put32(&mut memory.scratch.0, 0, 0);
                memory.scratch.0.as_ptr()
            } else {
                page.0.as_ptr()
            };
            // SAFETY: the caller's contract.
            return unsafe { volume.put(target, source, false) };
        }
        begin(&mut memory.scratch, DESCRIPTOR, self.sequence);
        let count = (pages - start).min(TAGS_IN_BLOCK);
        for entry in 0..count {
            let block = pool.block(memory, start + entry)?;
            let page = &pool.page(memory, start + entry)?.0;
            let escaped = get32_be(page, 0) == MAGIC;
            let sum = crc32c(self.seed, &self.sequence.to_be_bytes());
            let sum = crc32c(sum, if escaped { &[0; 4] } else { page.get(..4).unwrap_or(&[]) });
            let sum = crc32c(sum, page.get(4..).unwrap_or(&[]));
            let flags = SAME_UUID | if escaped { ESCAPED } else { 0 } | if entry + 1 == count { LAST } else { 0 };
            let at = TAGS + entry * TAG;
            for (word, value) in [block as u32, flags, (block >> 32) as u32, sum].into_iter().enumerate() {
                put32_be(&mut memory.scratch.0, at + word * 4, value);
            }
        }
        let sum = crc32c(self.seed, &memory.scratch.0);
        put32_be(&mut memory.scratch.0, BLOCK - 4, sum);
        // SAFETY: the caller's contract.
        unsafe { volume.put(target, memory.scratch.0.as_ptr(), false) }
    }

    /// Make the copies count, once they are on the disk.
    ///
    /// # Safety
    /// As for `copy`.
    pub(super) unsafe fn commit(&self, memory: &mut Memory, volume: &Volume, blocks: usize, now: u32) -> Result<()> {
        let page = &mut memory.scratch;
        begin(page, COMMIT, self.sequence);
        put32_be(&mut page.0, COMMIT_SECONDS, now);
        let sum = crc32c(self.seed, &page.0);
        put32_be(&mut page.0, COMMIT_CHECKSUM, sum);
        let target = self.block(volume, self.first + blocks as u32)?;
        // SAFETY: the caller's contract.
        unsafe { volume.put(target, page.0.as_ptr(), true) }
    }

    /// The copies are in their places, so the next save can take theirs.
    ///
    /// # Safety
    /// As for `copy`.
    pub(super) unsafe fn close(&mut self, memory: &mut Memory, volume: &Volume) -> Result<()> {
        self.sequence = self.sequence.wrapping_add(1);
        // SAFETY: the caller's contract.
        unsafe { self.write_superblock(volume, &mut memory.journal) }
    }
}

/// Blocks that must not come back, because they got another use later.
const MOST_REVOKED: usize = 4096;

struct Replay {
    superblock: Page,
    page: Page,
    copy: Page,
    revoked: [(u64, u32); MOST_REVOKED],
    count: usize,
}
static mut REPLAY: Replay = Replay {
    superblock: Page::ZERO, page: Page::ZERO, copy: Page::ZERO, revoked: [(0, 0); MOST_REVOKED], count: 0,
};

/// Finish the saves that a power cut has interrupted. Returns how many there
/// were.
///
/// # Safety
/// Only the start of the system runs, and it owns the published disk.
pub(crate) unsafe fn replay(volume: &Volume) -> Result<u32> {
    if volume.block_size as usize != BLOCK {
        return Ok(0);
    }
    // SAFETY: only this function uses the pages.
    let work = unsafe { &mut *kernel_symbol_pointer!(REPLAY, *mut Replay) };
    volume.read(0, &mut work.superblock)?;
    if get32(&work.superblock.0, superblock::INCOMPAT) & superblock::RECOVER == 0 {
        return Ok(0);
    }
    let journal = Journal::find(volume, &work.superblock, &mut work.page)?;
    let start = get32_be(&work.page.0, START);
    if journal.inode.is_none() || start == 0 {
        return Ok(0);
    }
    let format = Format { journal, features: get32_be(&work.page.0, INCOMPAT) };
    intact(start >= journal.first && start < journal.length)?;
    work.count = 0;
    let end = format.pass(volume, work, start, Pass::Find)?;
    if end == journal.sequence {
        return Ok(0);
    }
    format.pass(volume, work, start, Pass::Revoke(end))?;
    format.pass(volume, work, start, Pass::Write(end))?;
    volume.finish_writes()?;
    volume.start_flush()?;
    while !volume.flushed()? {
        core::hint::spin_loop();
    }
    // The sequence goes on, so that nothing old in the journal looks new.
    volume.read(journal.block(volume, 0)?, &mut work.page)?;
    let next = Journal { sequence: end.wrapping_add(1), first: 0, ..journal };
    // SAFETY: the start of the system owns the device and the page.
    unsafe { next.write_superblock(volume, &mut work.page)? };
    volume.finish_writes()?;
    Ok(end.wrapping_sub(journal.sequence))
}

impl Replay {
    fn revoke(&mut self, block: u64, sequence: u32) -> Result<()> {
        let known = self.revoked.iter_mut().take(self.count).find(|entry| entry.0 == block);
        if let Some(entry) = known {
            entry.1 = sequence;
            return Ok(());
        }
        *self.revoked.get_mut(self.count).ok_or(Refusal::Unsupported)? = (block, sequence);
        self.count += 1;
        Ok(())
    }

    /// Whether this save or a later one has revoked the block.
    fn is_revoked(&self, block: u64, sequence: u32) -> bool {
        self.revoked.iter().take(self.count)
            .any(|&(other, last)| other == block && last.wrapping_sub(sequence) as i32 >= 0)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Pass {
    /// Look for the end of the last complete save.
    Find,
    Revoke(u32),
    Write(u32),
}

struct Format {
    journal: Journal,
    features: u32,
}

impl Format {
    fn has(&self, features: u32) -> bool {
        self.features & features != 0
    }

    /// Whether the checksum in a block is right for the rest of it.
    fn matches(&self, page: &mut Page, at: usize) -> bool {
        if !self.has(CHECKSUMS | OLD_CHECKSUMS) {
            return true;
        }
        let stored = get32_be(&page.0, at);
        put32_be(&mut page.0, at, 0);
        let sum = crc32c(self.journal.seed, &page.0);
        put32_be(&mut page.0, at, stored);
        sum == stored
    }

    /// Go through the journal once, and return the number after the last save
    /// in it.
    fn pass(&self, volume: &Volume, work: &mut Replay, start: u32, pass: Pass) -> Result<u32> {
        let journal = &self.journal;
        let mut sequence = journal.sequence;
        let mut at = start;
        let mut left = journal.length;
        let mut next = || {
            let place = at;
            at = if at + 1 >= journal.length { journal.first } else { at + 1 };
            // Damaged blocks must not lead around in circles.
            left = left.checked_sub(1).ok_or(Refusal::Damaged)?;
            Ok(place)
        };
        loop {
            if matches!(pass, Pass::Revoke(end) | Pass::Write(end) if end == sequence) {
                return Ok(sequence);
            }
            let Ok(place) = next() else { return Ok(sequence) };
            volume.read(journal.block(volume, place)?, &mut work.page)?;
            if is(&work.page, DESCRIPTOR, sequence) {
                if !self.matches(&mut work.page, BLOCK - 4) {
                    return Ok(sequence);
                }
                self.copies(volume, work, sequence, matches!(pass, Pass::Write(_)), &mut next)?;
            } else if is(&work.page, COMMIT, sequence) {
                if !self.matches(&mut work.page, COMMIT_CHECKSUM) {
                    return Ok(sequence);
                }
                sequence = sequence.wrapping_add(1);
            } else if is(&work.page, REVOKED, sequence) {
                if matches!(pass, Pass::Revoke(_)) {
                    intact(self.matches(&mut work.page, BLOCK - 4))?;
                    self.revoke(work, sequence)?;
                }
            } else {
                return Ok(sequence);
            }
        }
    }

    /// Go over the copies that the block in `page` announces.
    fn copies(&self, volume: &Volume, work: &mut Replay, sequence: u32, write: bool,
              next: &mut impl FnMut() -> Result<u32>) -> Result<()> {
        let new = self.has(CHECKSUMS);
        let size = if new { TAG } else {
            8 + if self.has(WIDE) { 4 } else { 0 } + if self.has(OLD_CHECKSUMS) { 2 } else { 0 }
        };
        let end = BLOCK - if self.has(CHECKSUMS | OLD_CHECKSUMS) { 4 } else { 0 };
        let mut at = TAGS;
        while at + size <= end {
            let tag = &work.page.0;
            let flags = if new { get32_be(tag, at + 4) } else { get32_be(tag, at + 4) & 0xFFFF };
            let high = if self.has(WIDE) { get32_be(tag, at + 8) } else { 0 };
            let block = u64::from(high) << 32 | u64::from(get32_be(tag, at));
            let stored = if new { get32_be(tag, at + 12) } else { get32_be(tag, at + 4) >> 16 };
            let place = next()?;
            if write && !work.is_revoked(block, sequence) {
                volume.read(self.journal.block(volume, place)?, &mut work.copy)?;
                let sum = crc32c(crc32c(self.journal.seed, &sequence.to_be_bytes()), &work.copy.0);
                intact(match (new, self.has(OLD_CHECKSUMS)) {
                    (true, _) => sum == stored,
                    (false, true) => sum & 0xFFFF == stored,
                    _ => true,
                })?;
                if flags & ESCAPED != 0 {
                    put32_be(&mut work.copy.0, 0, MAGIC);
                }
                // SAFETY: the start of the system owns the device and the page.
                unsafe { volume.put(block, work.copy.0.as_ptr(), false)? };
            }
            at += size + if flags & SAME_UUID != 0 { 0 } else { 16 };
            if flags & LAST != 0 {
                break;
            }
        }
        Ok(())
    }

    fn revoke(&self, work: &mut Replay, sequence: u32) -> Result<()> {
        let size = if self.has(WIDE) { 8 } else { 4 };
        let end = (get32_be(&work.page.0, 12) as usize).min(BLOCK);
        let mut at = 16;
        while at + size <= end {
            let first = get32_be(&work.page.0, at);
            let block = if size == 8 {
                u64::from(first) << 32 | u64::from(get32_be(&work.page.0, at + 4))
            } else {
                u64::from(first)
            };
            work.revoke(block, sequence)?;
            at += size;
        }
        Ok(())
    }
}
