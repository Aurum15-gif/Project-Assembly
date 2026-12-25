//! Save the ext4 snapshot in memory to the disk.
//!
//! A save works in steps of a few disk blocks each, so that nothing waits long
//! for the disk while programs run:
//!
//! 1. The contents of changed files go to the disk. New blocks are ones that
//!    nothing uses, and the disk does not point to them yet.
//! 2. In one step without a break, all changed metadata is collected in
//!    memory: inodes, directories, and the maps of used blocks.
//! 3. These blocks go to the journal, and then to their places. A power cut
//!    thus leaves either all of the changes or none of them.
//!
//! No step waits for the disk: it begins some transfers, and a later one finds
//! that they have ended.
//!
//! Files can change during a save. A change to a file that the save has
//! already passed marks it again for the next one.
//!
//! Damaged metadata or a failed transfer stops all later saves. On a
//! filesystem with a layout that this writer does not know, changes stay in
//! memory.

mod bytes;
mod groups;
pub(crate) mod inode;
mod journal;
mod pool;
mod runs;
pub(crate) mod volume;

pub(crate) use groups::{find_free_inode, names_are_checked};
pub(crate) use journal::replay;
pub(crate) use pool::{Memory, MEMORY_BYTES};

use super::ext4_growth::{page_marks, CACHE_BYTES};
use super::ext4_rows::{
    dirty, node as field, r32, r64, row_size, set_row_size, KIND_DIRECTORY, KIND_SYMLINK, MAX_NODES, NAMESPACE_COUNT,
    NAMESPACE_NODES, NAMESPACE_TIMES, NODE_SIZE, NODE_TIMES_BYTES,
};
use crate::storage::{
    ext4_namespace, ext4_snapshot_dirty_rows, ext4_writeback_failed, kernel_user_snapshot_dirty,
};
use super::ext4_checksum::{crc32c, inode_seed};
use super::ext4_memory::{self, is_in_memory};
use super::ext4_parts;
use super::ext4_path::is_only_a_name;
use bytes::{get16, get32, put32};
use groups::{superblock, Groups};
use inode::{Inode, Stamp, Times, EXTENTS, INDEXED, ROOT_BYTES};
use journal::Journal;
use pool::{Kind, Pool};
use runs::Runs;
use volume::{Page, Volume};

const EIO: i64 = -5;
const ENOSPC: i64 = -28;
const EOPNOTSUPP: i64 = -95;

/// Why changes cannot be saved.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Refusal {
    /// A valid layout that this writer does not know.
    Unsupported,
    NoSpace,
    /// Inconsistent state, damaged metadata or failed I/O.
    Damaged,
}

pub(crate) type Result<T> = core::result::Result<T, Refusal>;

fn supported(condition: bool) -> Result<()> {
    if condition { Ok(()) } else { Err(Refusal::Unsupported) }
}

fn intact(condition: bool) -> Result<()> {
    if condition { Ok(()) } else { Err(Refusal::Damaged) }
}

const KIND_FILE: u32 = 1;
const BLOCK: usize = 4096;
const ROWS: usize = MAX_NODES as usize;
/// The disk blocks that one step moves, about a tenth of a millisecond.
const STEP: u32 = 8;
/// How often the changed files are looked for again, so that a file that was
/// written and renamed meanwhile is saved with its contents.
const ROUNDS: u32 = 4;
/// The record at the end of a directory block that holds its checksum.
const NAMES_END: usize = BLOCK - 12;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Idle,
    /// Write the contents of files. A page of the file in `State::file` is next.
    Contents,
    /// Write block `0` of the copies in the journal.
    Copy(usize),
    CopyFlush,
    /// Write page `0` to its place.
    Place(usize),
    PlaceFlush,
    /// The journal is being emptied.
    Close,
}

/// The file whose contents are being written.
#[derive(Clone, Copy)]
struct File {
    row: usize,
    number: u32,
    size: u64,
    next: u32,
    /// Look at what the disk has, because most of it may be the same.
    compare: bool,
}

/// How a save deals with a disk that is full. What it frees is available only
/// to the next one.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Attempt {
    First,
    /// Everything but contents, to get what was deleted.
    WithoutContents,
    Last,
}

/// Which rows a deleted file still has users in.
type Held = [bool; ROWS];

struct State {
    groups: Groups,
    journal: Journal,
    open: bool,
    phase: Phase,
    pool: Pool,
    runs: Runs,
    file: Option<File>,
    row: usize,
    round: u32,
    /// Some contents are left for another save.
    partial: bool,
    attempt: Attempt,
    /// The pages of metadata, and their blocks in the journal, if it is used.
    pages: usize,
    copies: Option<usize>,
    /// What this save has taken from the marks of each row.
    taken: [u8; ROWS],
    /// The list on the disk of deleted files that are still in use may not be
    /// empty.
    orphans: bool,
    /// The rows of the files in it.
    listed: Held,
    /// The complete saves so far.
    done: u64,
    full: bool,
}

const FIRST: State = State {
    groups: Groups::EMPTY, journal: Journal::NONE, open: false, phase: Phase::Idle, pool: Pool::EMPTY,
    runs: Runs::EMPTY, file: None, row: 0, round: 0, partial: false, attempt: Attempt::First, pages: 0,
    copies: None, taken: [0; ROWS], orphans: false, listed: [false; ROWS], done: 0, full: false,
};
static mut STATE: State = FIRST;
/// Where the memory of the writer is, or zero.
static mut MEMORY: u64 = 0;
/// The least size that each file had since its last save.
static mut EXT4_LEAST_SIZES: [u64; ROWS] = [u64::MAX; ROWS];

/// Give the writer its memory, with which it begins. Without it, nothing can
/// be saved.
///
/// # Safety
/// `address` is page-aligned memory of `MEMORY_BYTES` for this alone, mapped
/// with the kernel root as well.
pub(crate) unsafe fn give_memory(address: u64) {
    // SAFETY: resident records that only system calls use later.
    unsafe {
        address!(STATE, *mut State).write(FIRST);
        address!(MEMORY, *mut u64).write(address);
    }
    ext4_parts::reset();
}

/// Read a part of one page of a file as the disk has it, or will have it at the end of the
/// save in progress.
///
/// # Safety
/// The caller is on the kernel root, and `destination` is writable for `count` bytes.
pub(super) unsafe fn read_saved(number: u32, offset: u64, count: u64, destination: u64) -> i64 {
    static mut PAGE: Page = Page::ZERO;
    // SAFETY: reads happen one at a time, and nothing else uses the page.
    let page = unsafe { &mut *address!(PAGE, *mut Page) };
    let read = |page: &mut Page| -> Result<()> {
        let volume = Volume::open()?;
        // SAFETY: the reader follows the callback contract.
        unsafe {
            let inode = volume.load_inode_with(newest_block, number, page)?;
            match volume.map_with(newest_block, &inode.bytes, (offset / BLOCK as u64) as u32)? {
                Some(block) => volume.read_cached(block, page),
                None => {
                    page.0.fill(0);
                    Ok(())
                }
            }
        }
    };
    let within = (offset % BLOCK as u64) as usize;
    if within + count as usize > BLOCK || read(page).is_err() {
        return EIO;
    }
    // SAFETY: just bounded to the page; the rest is guaranteed by the caller.
    unsafe {
        core::ptr::copy_nonoverlapping(page.0.as_ptr().add(within), destination as *mut u8, count as usize);
    }
    count as i64
}

/// Read a block of metadata. A save writes such blocks one after another, and while it does,
/// only its own copies belong together.
unsafe extern "sysv64" fn newest_block(page: *mut u8, block: u64, registers: u64) -> i32 {
    let state = state();
    if matches!(state.phase, Phase::Place(_) | Phase::PlaceFlush | Phase::Close) {
        // SAFETY: a save has this memory, and no step of it runs now.
        let memory = unsafe { &*(address!(MEMORY, *const u64).read() as *const Memory) };
        let copy = state.pool.find(memory, block).and_then(|index| state.pool.page(memory, index).ok());
        if let Some(copy) = copy {
            // SAFETY: the page is a transfer buffer of one block.
            unsafe { core::ptr::copy_nonoverlapping(copy.0.as_ptr(), page, BLOCK) };
            return 0;
        }
    }
    // SAFETY: forwarded caller contract.
    unsafe { volume::ext4_cached_read_block(page, block, registers) }
}

/// Note that a file got shorter: blocks after this size are not its own any
/// more, even if it grows again before the next save.
///
/// # Safety
/// The caller serializes the namespace, and the index is that of a row.
pub(super) unsafe fn note_size(index: usize, size: u64) {
    if index < ROWS {
        // SAFETY: just checked.
        unsafe {
            let least = address!(EXT4_LEAST_SIZES, *mut u64).add(index);
            least.write(least.read().min(size));
        }
    }
}

/// A new file has nothing on the disk.
///
/// # Safety
/// As for `note_size`.
pub(super) unsafe fn forget_size(index: usize) {
    if index < ROWS {
        // SAFETY: just checked.
        unsafe { address!(EXT4_LEAST_SIZES, *mut u64).add(index).write(u64::MAX) };
    }
}

/// Fits, as no file is longer than `LONGEST_FILE`.
fn blocks_of(size: u64) -> u32 {
    size.div_ceil(BLOCK as u64) as u32
}

/// One row of the namespace.
#[derive(Clone, Copy)]
struct Row {
    index: usize,
    address: u64,
}

// SAFETY of its methods: `rows` yields only published rows, and the caller of
// the writer serializes the namespace.
impl Row {
    fn word(&self, field: u64) -> u32 {
        // SAFETY: see above.
        unsafe { r32(self.address + field) }
    }
    fn inode(&self) -> u32 { self.word(field::INODE) }
    fn kind(&self) -> u32 { self.word(field::KIND) }
    fn size(&self) -> u64 {
        // SAFETY: see above.
        unsafe { row_size(self.address) }
    }
    fn links(&self) -> u32 { self.word(field::NLINK) }
    fn data(&self) -> u64 {
        // SAFETY: see above.
        unsafe { r64(self.address + field::DATA) }
    }

    fn times(&self) -> Times {
        let times = namespace() + NAMESPACE_TIMES + self.index as u64 * NODE_TIMES_BYTES;
        // SAFETY: see above; the table of times has a place for every row.
        let stamp = |place: u64| unsafe { (r64(times + place * 16) as i64, r64(times + place * 16 + 8)) };
        Times { access: stamp(0), modify: stamp(1), change: stamp(2) }
    }

    fn created(&self) -> Stamp {
        self.times().change
    }

    fn marks(&self) -> *mut u8 {
        // SAFETY: the index is below the number of rows.
        unsafe { address!(ext4_snapshot_dirty_rows, *mut u8).add(self.index) }
    }
    fn dirty(&self) -> u8 {
        // SAFETY: see above.
        unsafe { self.marks().read() }
    }
    fn has(&self, bits: u8) -> bool { self.dirty() & bits != 0 }
    fn mark(&self, bits: u8) {
        // SAFETY: see above.
        unsafe { self.marks().write(self.dirty() | bits) };
    }
    /// Remove marks and return which of them there were.
    fn take(&self, bits: u8) -> u8 {
        let old = self.dirty();
        // SAFETY: see above.
        unsafe { self.marks().write(old & !bits) };
        old & bits
    }

    /// A regular file with contents to save.
    fn has_contents(&self) -> bool {
        self.has(dirty::DATA) && self.kind() == KIND_FILE && self.links() != 0 && self.inode() != 0
            && !self.is_temporary()
    }

    /// Whether it is gone after a restart, so that nothing of it is saved.
    fn is_temporary(&self) -> bool {
        // SAFETY: the row is one of the table, and saves happen in system calls.
        is_only_a_name(self.kind()) || unsafe { is_in_memory(self.address) }
    }

    /// How many links the disk has to it. Those of directories that are only in
    /// memory do not count.
    fn saved_links(&self) -> u32 {
        // SAFETY: see above.
        if self.kind() != KIND_DIRECTORY || !unsafe { ext4_memory::is_directory(self.address) } {
            return self.links();
        }
        let is_link = |other: &Row| {
            other.kind() == KIND_DIRECTORY && other.links() != 0 && other.is_temporary()
                // SAFETY: see above.
                && unsafe { r64(other.address + field::PARENT) } == self.address
        };
        self.links().saturating_sub(rows().filter(is_link).count() as u32)
    }

    fn least_size(&self) -> *mut u64 {
        // SAFETY: the index is below the number of rows.
        unsafe { address!(EXT4_LEAST_SIZES, *mut u64).add(self.index) }
    }

    fn is_in_parts(&self) -> bool {
        ext4_parts::has(self.index)
    }

    /// The mark of a block and where it is, if it is in memory.
    fn page(&self, block: u32) -> Option<(*mut u8, u64)> {
        if self.is_in_parts() {
            return ext4_parts::block(self.index, block);
        }
        let place = (self.data().checked_sub(arena())? / BLOCK as u64).checked_add(u64::from(block))?;
        // SAFETY: just bounded to the table.
        (self.data() != 0 && place < (CACHE_BYTES / BLOCK) as u64)
            .then(|| (unsafe { page_marks().add(place as usize) }, self.data() + u64::from(block) * BLOCK as u64))
    }

    fn set_blocks(&self, inode: &Inode) {
        // SAFETY: the count is a field of this live row.
        unsafe { set_row_size(self.address, self.size(), inode.sectors()) };
    }
}

fn namespace() -> u64 {
    address!(ext4_namespace, *const u8) as u64
}

fn arena() -> u64 {
    // SAFETY: the first word of the fixed header.
    unsafe { r64(namespace()) }
}

fn row(index: usize) -> Row {
    Row { index, address: namespace() + NAMESPACE_NODES + index as u64 * NODE_SIZE }
}

fn rows() -> impl Iterator<Item = Row> {
    // SAFETY: a word of the fixed header.
    let count = unsafe { r32(namespace() + NAMESPACE_COUNT) }.min(MAX_NODES);
    (0..count as usize).map(row)
}

/// Whether the page has only zeros.
///
/// # Safety
/// One page is readable at `page`.
unsafe fn is_empty(page: *const u64) -> bool {
    // SAFETY: guaranteed by the caller. A program may write to the page.
    (0..BLOCK / 8).all(|place| unsafe { page.add(place).read_volatile() } == 0)
}

/// Whether the page has these bytes.
///
/// # Safety
/// As for `is_empty`.
unsafe fn is_same(page: *const u64, bytes: &Page) -> bool {
    bytes.0.chunks_exact(8).enumerate().all(|(place, chunk)| {
        // SAFETY: as above; a page has as many words as chunks.
        let word = unsafe { page.add(place).read_volatile() };
        chunk == word.to_le_bytes()
    })
}

impl State {
    /// Get the disk ready for the saves of this session.
    unsafe fn open(&mut self, memory: &mut Memory, volume: &Volume) -> Result<()> {
        if self.open {
            return Ok(());
        }
        supported(volume.block_size as usize == BLOCK)?;
        volume.read(0, &mut memory.scratch)?;
        self.groups = Groups::open(volume, &memory.scratch)?;
        // SAFETY: the writer owns the device and its memory.
        self.journal = unsafe { Journal::open(volume, &mut memory.scratch, &mut memory.journal)? };
        self.orphans = get32(&memory.scratch.0, superblock::ORPHANS) != 0;
        self.open = true;
        Ok(())
    }

    fn begin(&mut self) {
        self.pool.clear();
        self.file = None;
        self.row = 0;
        self.round = 0;
        self.partial = false;
        self.taken = [0; ROWS];
        self.phase = Phase::Contents;
    }

    /// Begin a few disk transfers once the last ones have ended. `held` tells which deleted files are in use.
    ///
    /// # Safety
    /// The caller serializes the namespace and the device, on the kernel root,
    /// and holds no reference into either.
    unsafe fn step(&mut self, memory: &mut Memory, held: &Held, now: u32) -> Result<()> {
        let volume = &Volume::open()?;
        if !volume.written()? {
            return Ok(());
        }
        // SAFETY for the calls below: forwarded caller contract.
        unsafe {
            match self.phase {
                Phase::Idle => {}
                Phase::Contents => {
                    self.open(memory, volume)?;
                    if self.write_contents(memory, volume)? {
                        self.collect(memory, volume, held, now)?;
                        self.pages = self.pool.pack(memory);
                        self.copies = self.journal.blocks(self.pages);
                        self.phase = Phase::Copy(0);
                    }
                }
                Phase::Copy(at) if at == self.copies.unwrap_or(0) => {
                    // This covers the contents of files as well.
                    volume.start_flush()?;
                    self.phase = Phase::CopyFlush;
                }
                Phase::Copy(at) => {
                    let end = self.copies.unwrap_or(0);
                    let next = end.min(at + STEP as usize);
                    for position in at..next {
                        self.journal.copy(memory, &self.pool, volume, position, self.pages)?;
                    }
                    self.phase = Phase::Copy(next);
                }
                Phase::CopyFlush => if volume.flushed()? {
                    if let (Some(copies), true) = (self.copies, self.pages != 0) {
                        self.journal.commit(memory, volume, copies, now)?;
                    }
                    self.phase = Phase::Place(0);
                }
                Phase::Place(at) if at == self.pages => {
                    volume.start_flush()?;
                    self.phase = Phase::PlaceFlush;
                }
                Phase::Place(at) => {
                    let next = self.pages.min(at + STEP as usize);
                    for index in at..next {
                        let block = self.pool.block(memory, index)?;
                        volume.put(block, self.pool.page(memory, index)?.0.as_ptr(), false)?;
                    }
                    self.phase = Phase::Place(next);
                }
                Phase::PlaceFlush => if volume.flushed()? {
                    if self.copies.is_some() && self.pages != 0 {
                        self.journal.close(memory, volume)?;
                    }
                    self.phase = Phase::Close;
                }
                Phase::Close => self.finish(),
            }
        }
        Ok(())
    }

    /// Everything of this save is on the disk.
    fn finish(&mut self) {
        self.phase = Phase::Idle;
        self.full = false;
        ext4_parts::settle(true);
        match self.attempt {
            Attempt::WithoutContents => self.attempt = Attempt::Last,
            _ => {
                self.attempt = Attempt::First;
                if !self.partial {
                    self.done += 1;
                }
            }
        }
        if rows().all(|row| row.dirty() == 0) {
            set_state(0);
        }
    }

    /// The disk is full. Nothing of this save counts, so mark it all again.
    fn give_up(&mut self) {
        for (row, &taken) in rows().zip(&self.taken) {
            if taken != 0 {
                // Which blocks have changed is not known any more.
                row.mark(taken | if taken & dirty::DATA != 0 { dirty::WHOLE } else { 0 });
            }
        }
        self.phase = Phase::Idle;
        ext4_parts::settle(false);
        self.orphans = true;
        if self.attempt == Attempt::First {
            self.attempt = Attempt::WithoutContents;
        } else {
            self.attempt = Attempt::First;
            self.full = true;
            self.done += 1;
        }
    }

    fn take(&mut self, row: &Row, bits: u8) -> u8 {
        let bits = row.take(bits);
        if let Some(taken) = self.taken.get_mut(row.index) {
            *taken |= bits;
        }
        bits
    }

    /// Write contents of files. Returns true once there are none left.
    ///
    /// # Safety
    /// As for `step`.
    unsafe fn write_contents(&mut self, memory: &mut Memory, volume: &Volume) -> Result<bool> {
        let mut budget = STEP;
        loop {
            if let Some(file) = self.file {
                // SAFETY: forwarded caller contract.
                self.file = unsafe { self.write_file(memory, volume, file, &mut budget)? };
                if self.file.is_none() {
                    self.row += 1;
                }
            }
            if budget == 0 {
                return Ok(false);
            }
            let Some(row) = rows().nth(self.row) else {
                self.round += 1;
                self.row = 0;
                if self.partial || self.round >= ROUNDS || !rows().any(|row| row.has_contents()) {
                    return Ok(true);
                }
                continue;
            };
            if row.has_contents() && self.attempt != Attempt::WithoutContents {
                if self.pool.has_room() {
                    self.file = Some(self.begin_file(memory, volume, &row)?);
                    budget = budget.saturating_sub(2);
                    continue;
                }
                self.partial = true;
            } else if row.dirty() & !dirty::FRESH != 0 && row.inode() != 0 && self.pool.has_room() {
                // Read now what the step without a break needs.
                self.groups.inode_page(memory, &mut self.pool, volume, row.inode())?;
                budget -= 1;
            }
            self.row += 1;
        }
    }

    /// The inode on the disk that this row describes, or a new one.
    fn inode_of(&mut self, memory: &mut Memory, volume: &Volume, row: &Row) -> Result<Inode> {
        if self.take(row, dirty::FRESH) != 0 {
            let mode = row.word(field::MODE) as u16;
            let mut inode = self.groups.begin_inode(memory, &mut self.pool, volume, &mut self.runs, row.inode(),
                                                    mode, row.created())?;
            self.groups.put_inode(memory, &self.pool, &mut inode, row.inode())?;
            return Ok(inode);
        }
        self.groups.inode(memory, &mut self.pool, volume, row.inode())
    }

    fn begin_file(&mut self, memory: &mut Memory, volume: &Volume, row: &Row) -> Result<File> {
        let inode = self.inode_of(memory, volume, row)?;
        let bits = self.take(row, dirty::DATA | dirty::WHOLE | dirty::SHARED_MAPPING);
        // The metadata follows, whether the row says so or not.
        row.mark(dirty::METADATA);
        let size = row.size();
        // Blocks that were never written get zeros, for which they have to be here.
        let mut is_known = true;
        let in_parts = row.is_in_parts();
        let mut mark = |first: u32, length: u32| {
            for block in first..first.saturating_add(length).min(blocks_of(size)) {
                if let Some((mark, _)) = row.page(block) {
                    // SAFETY: a byte of the table, which nothing else uses now.
                    unsafe { mark.write(1) };
                } else {
                    is_known = false;
                }
            }
        };
        if bits & (dirty::WHOLE | dirty::SHARED_MAPPING) != 0 {
            if in_parts {
                ext4_parts::mark_all(row.index);
            } else {
                mark(0, u32::MAX);
            }
        }
        self.runs.load(memory, &mut self.pool, volume, &inode, row.inode(), mark)?;
        supported(is_known || !in_parts)?;
        // SAFETY: the row's own word.
        let least = unsafe { row.least_size().replace(u64::MAX) }.min(size);
        self.runs.cut(memory, &mut self.pool, &self.groups, volume, blocks_of(least))?;
        Ok(File {
            row: row.index, number: row.inode(), size, next: 0,
            compare: !in_parts && bits & (dirty::WHOLE | dirty::SHARED_MAPPING) == dirty::SHARED_MAPPING,
        })
    }

    /// Write marked pages of a file, and return where to go on.
    ///
    /// # Safety
    /// As for `step`.
    unsafe fn write_file(&mut self, memory: &mut Memory, volume: &Volume, mut file: File, budget: &mut u32)
        -> Result<Option<File>> {
        let row = row(file.row);
        // The file may have been deleted meanwhile, and the row be another's.
        let is_same_file = row.inode() == file.number && row.links() != 0 && !row.has(dirty::FRESH);
        // SAFETY: the row's own word.
        let least = if is_same_file { unsafe { row.least_size().read() } } else { 0 };
        let size = file.size.min(row.size()).min(least);
        while is_same_file && file.next < blocks_of(size) {
            if *budget == 0 {
                return Ok(Some(file));
            }
            let in_parts = row.is_in_parts();
            if in_parts {
                match ext4_parts::next_changed(row.index, file.next) {
                    Some(block) if block < blocks_of(size) => file.next = block,
                    _ => break,
                }
            }
            let block = file.next;
            file.next += 1;
            let Some((mark, address)) = row.page(block) else { break };
            // SAFETY: a byte of the table, and a page of the row's contents.
            if unsafe { mark.replace(0) } == 0 {
                continue;
            }
            if in_parts {
                ext4_parts::note_written();
            }
            let page = address as *const u64;
            let target = match self.runs.find(memory, block) {
                Some(target) if file.compare => {
                    *budget -= 1;
                    volume.read_cached(target, &mut memory.scratch)?;
                    // SAFETY: as above.
                    if unsafe { is_same(page, &memory.scratch) } {
                        continue;
                    }
                    target
                }
                Some(target) => target,
                // SAFETY: as above.
                None if unsafe { is_empty(page) } => continue,
                None => {
                    let goal = self.runs.goal(memory, block, self.groups.start_of_inode(file.number));
                    let target = self.groups.allocate(memory, &mut self.pool, volume, goal)?;
                    self.runs.insert(memory, block, target)?;
                    target
                }
            };
            // SAFETY: as above.
            unsafe { volume.put(target, page.cast(), false)? };
            *budget = budget.saturating_sub(1);
        }
        let mut inode = self.groups.inode(memory, &mut self.pool, volume, file.number)?;
        self.runs.cut(memory, &mut self.pool, &self.groups, volume, blocks_of(size))?;
        self.runs.store(memory, &mut self.pool, &self.groups, volume, &mut inode, file.number)?;
        inode.set_size(size);
        self.groups.put_inode(memory, &self.pool, &mut inode, file.number)?;
        if is_same_file {
            row.set_blocks(&inode);
            if row.is_in_parts() {
                ext4_parts::note_saved(row.index, size);
            }
        }
        Ok(None)
    }

    /// Collect all other changes. Nothing else runs meanwhile, so that they
    /// belong together.
    ///
    /// # Safety
    /// As for `step`.
    unsafe fn collect(&mut self, memory: &mut Memory, volume: &Volume, held: &Held, now: u32) -> Result<()> {
        let mut next = 0;
        if self.orphans {
            self.free_old_orphans(memory, volume, now)?;
        }
        for row in rows().filter(|row| row.inode() != 0) {
            let Some(listed) = self.listed.get_mut(row.index) else { break };
            if !core::mem::take(listed) && row.dirty() == 0 {
                continue;
            }
            // SAFETY: forwarded caller contract.
            let bits = row.dirty();
            let is_temporary = row.is_temporary();
            if !is_temporary && row.links() != 0 {
                unsafe { self.collect_row(memory, volume, &row)? };
                continue;
            }
            self.take(&row, !0);
            // A file that lost its name before the first save never got there.
            let is_there = bits & dirty::FRESH == 0
                && self.groups.has_inode(memory, &mut self.pool, volume, row.inode())?;
            if held.get(row.index) == Some(&true) && is_there && !is_temporary {
                let mut inode = self.groups.inode(memory, &mut self.pool, volume, row.inode())?;
                inode.set_links(0);
                inode.set_deleted(next);
                self.groups.put_inode(memory, &self.pool, &mut inode, row.inode())?;
                next = row.inode();
                if let Some(listed) = self.listed.get_mut(row.index) {
                    *listed = true;
                }
                continue;
            }
            // Nothing of a temporary file or of one without a name is on the disk,
            // but an older file may have had the number.
            self.groups.free_inode(memory, &mut self.pool, volume, &mut self.runs, row.inode(), now)?;
            if let Some(taken) = self.taken.get_mut(row.index) {
                *taken |= dirty::METADATA;
            }
        }
        if self.orphans || next != 0 {
            let index = self.pool.load(memory, volume, 0, Kind::Superblock)?;
            self.pool.put(memory, index, superblock::ORPHANS, &next.to_le_bytes())?;
        }
        self.orphans = next != 0;
        self.groups.finish(memory, &mut self.pool, volume)
    }

    /// Free deleted files that were in use when the power went off. The list
    /// can also have files of this session, which `collect` puts back.
    fn free_old_orphans(&mut self, memory: &mut Memory, volume: &Volume, now: u32) -> Result<()> {
        let index = self.pool.load(memory, volume, 0, Kind::Superblock)?;
        let mut number = get32(&self.pool.page(memory, index)?.0, superblock::ORPHANS);
        for _ in 0..volume.inode_count {
            if number == 0 || !self.groups.has_inode(memory, &mut self.pool, volume, number)? {
                break;
            }
            let mut inode = self.groups.inode(memory, &mut self.pool, volume, number)?;
            let next = inode.deleted();
            if inode.links() != 0 {
                inode.set_deleted(0);
                self.groups.put_inode(memory, &self.pool, &mut inode, number)?;
            } else if rows().all(|row| row.inode() != number) {
                self.groups.free_inode(memory, &mut self.pool, volume, &mut self.runs, number, now)?;
            }
            number = next;
        }
        Ok(())
    }

    /// Collect the metadata of a file with a name, and what a directory or a
    /// symlink contains.
    ///
    /// # Safety
    /// As for `step`.
    unsafe fn collect_row(&mut self, memory: &mut Memory, volume: &Volume, row: &Row) -> Result<()> {
        let number = row.inode();
        let mut inode = self.inode_of(memory, volume, row)?;
        if row.kind() == KIND_FILE {
            // Contents that changed too late follow with the next save.
            self.take(row, dirty::METADATA);
            if inode.flags() & EXTENTS == 0 && inode.sectors() == 0 {
                self.runs = Runs::EMPTY;
                self.runs.store(memory, &mut self.pool, &self.groups, volume, &mut inode, number)?;
            }
        } else {
            let bits = self.take(row, !0);
            if bits & dirty::DATA != 0 && row.data() != 0 {
                self.runs.load(memory, &mut self.pool, volume, &inode, number, |_, _| {})?;
                // SAFETY: the contents of a row are in memory in whole blocks.
                unsafe {
                    if row.kind() == KIND_DIRECTORY {
                        self.collect_names(memory, volume, row, &inode, bits & dirty::WHOLE != 0)?;
                        inode.set_flags(inode.flags() & !INDEXED);
                        self.runs.store(memory, &mut self.pool, &self.groups, volume, &mut inode, number)?;
                    } else if row.kind() == KIND_SYMLINK {
                        self.collect_target(memory, volume, row, &mut inode)?;
                    }
                }
                inode.set_size(row.size());
                row.set_blocks(&inode);
            }
        }
        inode.set_mode(row.word(field::MODE) as u16);
        inode.set_owner(row.word(field::UID), row.word(field::GID));
        inode.set_links(row.saved_links());
        inode.set_times(&row.times());
        self.groups.put_inode(memory, &self.pool, &mut inode, number)
    }

    /// The page for a block of a small file, with a new place on the disk if
    /// it has none.
    fn block_page(&mut self, memory: &mut Memory, volume: &Volume, number: u32, block: u32) -> Result<usize> {
        let target = match self.runs.find(memory, block) {
            Some(target) => target,
            None => {
                let goal = self.runs.goal(memory, block, self.groups.start_of_inode(number));
                let target = self.groups.allocate(memory, &mut self.pool, volume, goal)?;
                self.runs.insert(memory, block, target)?;
                target
            }
        };
        self.pool.blank(memory, target, Kind::Ready)
    }

    /// Collect the blocks of a directory that have changed.
    ///
    /// # Safety
    /// As for `step`; the row's contents are in memory.
    unsafe fn collect_names(&mut self, memory: &mut Memory, volume: &Volume, row: &Row, inode: &Inode,
                            whole: bool) -> Result<()> {
        let number = row.inode();
        let seed = inode_seed(volume.seed, number, inode.generation());
        for block in 0..blocks_of(row.size()) {
            // SAFETY: a block of the row's contents, which only this function
            // uses now.
            let names = unsafe {
                &mut *((row.data() + u64::from(block) * BLOCK as u64) as *mut [u8; BLOCK])
            };
            supported(get32(names, NAMES_END) == 0 && get16(names, NAMES_END + 4) == 12
                && names.get(NAMES_END + 7) == Some(&0xDE))?;
            let sum = crc32c(seed, names.get(..NAMES_END).unwrap_or(&[]));
            if !whole && sum == get32(names, NAMES_END + 8) && self.runs.find(memory, block).is_some() {
                continue;
            }
            put32(names, NAMES_END + 8, sum);
            let index = self.block_page(memory, volume, number, block)?;
            let page = self.pool.change(memory, index)?;
            page.0.copy_from_slice(names);
            // SAFETY: a live row of the table.
            let in_memory = unsafe { ext4_memory::is_directory(row.address) };
            if remove_temporary(&mut page.0, in_memory) {
                let sum = crc32c(seed, page.0.get(..NAMES_END).unwrap_or(&[]));
                put32(&mut page.0, NAMES_END + 8, sum);
            }
        }
        Ok(())
    }

    /// Collect the target of a symlink, which is in the inode if it fits.
    ///
    /// # Safety
    /// As for `collect_names`.
    unsafe fn collect_target(&mut self, memory: &mut Memory, volume: &Volume, row: &Row, inode: &mut Inode)
        -> Result<()> {
        let size = row.size() as usize;
        intact(size != 0 && size < BLOCK)?;
        // SAFETY: the target of a symlink never changes.
        let target = unsafe { core::slice::from_raw_parts(row.data() as *const u8, size) };
        if size < ROOT_BYTES {
            inode.set_root(target);
            inode.set_blocks(0);
            return Ok(());
        }
        let index = self.block_page(memory, volume, row.inode(), 0)?;
        self.pool.put(memory, index, 0, target)?;
        self.runs.store(memory, &mut self.pool, &self.groups, volume, inode, row.inode())
    }
}

/// Blank the names of temporary files in a directory block. Returns whether it had
/// any. Without `in_memory` there can only be sockets
/// and named pipes.
fn remove_temporary(names: &mut [u8; BLOCK], in_memory: bool) -> bool {
    let mut found = false;
    let mut at = 0;
    while at < NAMES_END {
        let length = usize::from(get16(names, at + 4));
        if length < 8 {
            break;
        }
        // Only what is from this session has such a row. The rest stays.
        let kind = names.get(at + 7).copied().map_or(0, u32::from);
        if get32(names, at) != 0 && (is_only_a_name(kind) || in_memory)
            && rows().any(|row| row.inode() == get32(names, at) && row.is_temporary())
        {
            put32(names, at, 0);
            found = true;
        }
        at += length;
    }
    found
}

fn state() -> &'static mut State {
    // SAFETY: the writer runs in system calls, one step at a time, and no
    // reference outlives its step.
    unsafe { &mut *address!(STATE, *mut State) }
}

fn snapshot_state() -> u8 {
    // SAFETY: a resident byte.
    unsafe { address!(kernel_user_snapshot_dirty, *const u8).read_volatile() }
}

fn set_state(value: u8) {
    // SAFETY: a resident byte.
    unsafe { address!(kernel_user_snapshot_dirty, *mut u8).write_volatile(value) }
}

/// The error of every save from now on, if there is one.
pub(super) fn refusal() -> Option<i64> {
    // SAFETY: a resident byte.
    if unsafe { address!(ext4_writeback_failed, *const u8).read_volatile() } != 0 {
        return Some(EIO);
    }
    // SAFETY: a resident word.
    let has_memory = unsafe { address!(MEMORY, *const u64).read() } != 0;
    (snapshot_state() == 1 || !has_memory).then_some(EOPNOTSUPP)
}

pub(super) fn has_changes() -> bool {
    snapshot_state() == 2
}

pub(crate) fn is_busy() -> bool {
    state().phase != Phase::Idle
}

/// Whether the last save found the disk full.
pub(super) fn is_full() -> bool {
    state().full
}

/// How many saves have to be complete for all changes so far to be on the disk.
pub(super) fn target() -> u64 {
    // A save in progress may have passed the changes already.
    state().done + if is_busy() || state().attempt != Attempt::First { 2 } else { 1 }
}

/// The outcome of a wait for this many saves, or `None` if it goes on.
pub(super) fn outcome(target: u64) -> Option<i64> {
    if snapshot_state() == 0 {
        return Some(0);
    }
    if let Some(error) = refusal() {
        return Some(error);
    }
    (state().done >= target).then(|| if state().full { ENOSPC } else { 0 })
}

/// Whether the disk still has the deleted file of this row.
pub(super) fn is_listed(index: usize) -> bool {
    state().listed.get(index) == Some(&true)
}

/// Begin another save if the last user of a deleted file is gone. The disk
/// can then forget the file.
///
/// # Safety
/// As for `held`.
pub(crate) unsafe fn look_for_orphans() {
    if is_busy() || snapshot_state() != 0 || !state().listed.iter().any(|&listed| listed) {
        return;
    }
    // SAFETY: forwarded caller contract.
    let held = unsafe { held() };
    for row in rows().filter(|row| is_listed(row.index) && held.get(row.index) == Some(&false)) {
        row.mark(dirty::METADATA);
        set_state(2);
    }
}

/// Tell which deleted files are in use, as `step` needs it. This looks at the
/// memory of programs, so it cannot run on the kernel root.
///
/// # Safety
/// The caller serializes the namespace, the descriptors and the processes.
pub(super) unsafe fn held() -> Held {
    let mut held = [false; ROWS];
    if state().phase == Phase::Contents || state().phase == Phase::Idle {
        let deleted = |row: &Row| row.links() == 0 && row.inode() != 0;
        let nodes = namespace() + NAMESPACE_NODES;
        let mut found = None;
        for row in rows().filter(|row| deleted(row) && (row.dirty() != 0 || is_listed(row.index))) {
            // SAFETY: the rows are published; the rest is the caller's contract.
            let used = unsafe {
                let count = r32(namespace() + NAMESPACE_COUNT).min(MAX_NODES);
                let found = found.get_or_insert_with(|| super::ext4_rows::files_in_use(nodes));
                !super::ext4_rows::is_unused(nodes, count, row.address, found)
            };
            if let Some(held) = held.get_mut(row.index) {
                *held = used;
            }
        }
    }
    held
}

/// Begin a few disk transfers for the save in progress, or begin a save.
///
/// # Safety
/// The caller serializes the namespace and the device, on the kernel root.
/// `held` was made in the same system call.
pub(super) unsafe fn step(held: &Held, now: u32) {
    if refusal().is_some() {
        return;
    }
    let state = state();
    if state.phase == Phase::Idle {
        if snapshot_state() == 0 {
            return;
        }
        state.begin();
    }
    // SAFETY: the owner of the memory gave it to the writer alone.
    let memory = unsafe { address!(MEMORY, *const u64).read() } as *mut Memory;
    // SAFETY: as above, and it is not zero; the rest is the caller's contract.
    let result = unsafe { state.step(&mut *memory, held, now) };
    match result {
        Ok(()) => {}
        Err(Refusal::NoSpace) => state.give_up(),
        Err(Refusal::Unsupported) => {
            state.phase = Phase::Idle;
            set_state(1);
        }
        Err(Refusal::Damaged) => {
            state.phase = Phase::Idle;
            // SAFETY: a resident byte.
            unsafe { address!(ext4_writeback_failed, *mut u8).write_volatile(1) };
        }
    }
}
