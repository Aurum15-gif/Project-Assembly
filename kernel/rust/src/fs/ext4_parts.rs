//! Long files that programs write to. Only the parts that are in use are in memory, in
//! pieces of 256 KiB that the other contents share their room with. All else of such a
//! file is on the disk, or has never been written and is zero.
//!
//! A row is "in parts" from the first change that needs it until all of its file is on the
//! disk again. Its `DATA` is zero meanwhile, as for a file that is only on the disk, and
//! `ext4_user::read_range` asks here first.

use super::ext4_growth::{ext4_snapshot_allocate_growth, make_room, page_marks, release_backing, CACHE_BYTES};
use super::ext4_rows::{dirty, mark_row, node, r32, r64, row_index, w32, w64, MAX_NODES, NAMESPACE_BLOCK_SIZE,
    NAMESPACE_NODES};
use super::ext4_user::{self, EXT4_SHARED_MAPPING_PINS};
use super::ext4_writeback as writeback;
use super::patience::Patience;
use crate::storage::{ext4_namespace, ext4_snapshot_capacities, ext4_snapshot_dirty_rows};

const PAGE: u64 = 4096;
/// The pages of a piece, one bit each in `Piece::present`.
const PAGES: u64 = 64;
const PIECE: u64 = PAGES * PAGE;
/// Each piece has its own place in the room for contents, so there cannot be more.
const PIECES: usize = CACHE_BYTES / PIECE as usize;
const ROWS: usize = MAX_NODES as usize;
const ENOSPC: i64 = -28;
const EIO: i64 = -5;

#[derive(Clone, Copy)]
struct Piece {
    /// The pages that have their contents here.
    present: u64,
    /// The row plus one, or zero if there is no piece here.
    owner: u16,
    /// Which piece of the file this is.
    number: u16,
    /// Its first page in the room for contents.
    place: u16,
}

/// What a file in parts has on the disk.
#[derive(Clone, Copy)]
struct Extent {
    is_in_parts: bool,
    /// Pages that begin before this are as the disk has them, unless they are here.
    /// Others are zero.
    known: u32,
    /// The size that the save in progress gives the file, or zero.
    saved: u32,
}

struct Parts {
    pieces: [Piece; PIECES],
    files: [Extent; ROWS],
    used: usize,
    /// The pages that have changed since they were last written to the disk.
    changed: usize,
}

const NONE: Piece = Piece { present: 0, owner: 0, number: 0, place: 0 };
const WHOLE: Extent = Extent { is_in_parts: false, known: 0, saved: 0 };
// All zero, so that it takes no room in the image.
static mut PARTS: Parts = Parts { pieces: [NONE; PIECES], files: [WHOLE; ROWS], used: 0, changed: 0 };

/// Where a page of a file in parts is.
pub(super) enum Source {
    Memory(u64),
    Zero,
    Disk,
}

fn parts() -> &'static mut Parts {
    // SAFETY: system calls and the saves in them run one at a time, and no function keeps
    // the reference while it calls another one that uses it.
    unsafe { &mut *address!(PARTS, *mut Parts) }
}

fn namespace() -> u64 {
    address!(ext4_namespace, *const u8) as u64
}

fn arena() -> u64 {
    // SAFETY: the first word of the fixed header.
    unsafe { r64(namespace()) }
}

fn capacity() -> u64 {
    const CAPACITY: u64 = 8;
    // SAFETY: a word of the fixed header.
    u64::from(unsafe { r32(namespace() + CAPACITY) })
}

/// The longest file that programs change as a whole in memory.
pub(super) fn longest_whole() -> u64 {
    capacity() / 8
}

/// Forget everything, for a new disk.
pub(super) fn reset() {
    let parts = parts();
    parts.pieces.fill(NONE);
    parts.files.fill(WHOLE);
    (parts.used, parts.changed) = (0, 0);
}

fn index_of(row: u64) -> Option<usize> {
    row_index(namespace() + NAMESPACE_NODES, row)
}

pub(super) fn has(index: usize) -> bool {
    parts().files.get(index).is_some_and(|file| file.is_in_parts)
}

/// The index of this row if its file is in parts.
pub(super) fn index(row: u64) -> Option<usize> {
    index_of(row).filter(|&index| has(index))
}

impl Piece {
    fn is_of(&self, index: usize) -> bool {
        usize::from(self.owner) == index + 1
    }

    fn address(&self) -> u64 {
        arena() + u64::from(self.place) * PAGE
    }

    /// The marks of its pages, of which each is not zero if the disk does not have it.
    fn marks(&self) -> &'static mut [u8] {
        let place = usize::from(self.place).min((CACHE_BYTES as u64 / PAGE - PAGES) as usize);
        // SAFETY: just bounded to the table. Only the save and this file use the marks of
        // a piece, one at a time.
        unsafe { core::slice::from_raw_parts_mut(page_marks().add(place), PAGES as usize) }
    }

    /// Which of its pages have changed.
    fn changed(&self) -> u64 {
        self.marks().iter().rev().fold(0, |all, &mark| all << 1 | u64::from(mark != 0)) & self.present
    }
}

impl Parts {
    fn find(&self, index: usize, number: u64) -> Option<usize> {
        self.pieces.iter().position(|piece| piece.is_of(index) && u64::from(piece.number) == number)
    }

    fn piece(&mut self, place: usize) -> &mut Piece {
        // Never outside, as all places come from the table.
        let place = if place < PIECES { place } else { 0 };
        // SAFETY: just checked.
        unsafe { self.pieces.get_unchecked_mut(place) }
    }

    fn mark(&mut self, place: usize, pages: u64) {
        let piece = *self.piece(place);
        self.changed += (pages & piece.present & !piece.changed()).count_ones() as usize;
        for (page, mark) in piece.marks().iter_mut().enumerate() {
            if pages & piece.present & 1 << page != 0 {
                *mark = 1;
            }
        }
    }

    /// Drop these pages, and the piece if none is left.
    fn drop_pages(&mut self, place: usize, pages: u64) {
        let piece = *self.piece(place);
        self.changed = self.changed.saturating_sub((piece.changed() & pages).count_ones() as usize);
        for (page, mark) in piece.marks().iter_mut().enumerate() {
            if pages & 1 << page != 0 {
                *mark = 0;
            }
        }
        let left = piece.present & !pages;
        self.piece(place).present = left;
        if left == 0 {
            *self.piece(place) = NONE;
            self.used = self.used.saturating_sub(1);
            // SAFETY: the piece owned this range, and nothing points to it any more.
            unsafe { release_backing(piece.address(), PIECE as usize) };
        }
    }

    fn add(&mut self, index: usize, number: u64, address: u64, present: u64) -> Option<usize> {
        let place = self.pieces.iter().position(|piece| piece.owner == 0)?;
        *self.piece(place) = Piece {
            present, owner: index as u16 + 1, number: number as u16, place: ((address - arena()) / PAGE) as u16,
        };
        self.used += 1;
        self.piece(place).marks().fill(0);
        Some(place)
    }
}

/// Where the contents of the page at this place of the file are.
pub(super) fn source(index: usize, offset: u64) -> Source {
    let parts = parts();
    let (page, within) = (offset / PAGE, offset % PAGE);
    if let Some(place) = parts.find(index, page / PAGES) {
        let piece = parts.piece(place);
        if piece.present & 1 << (page % PAGES) != 0 {
            return Source::Memory(piece.address() + page % PAGES * PAGE + within);
        }
    }
    let known = parts.files.get(index).map_or(0, |file| u64::from(file.known));
    if page * PAGE < known { Source::Disk } else { Source::Zero }
}

/// Read a part of one page as the disk has it, which `source` says.
///
/// # Safety
/// The caller is on the kernel root, and `destination` is writable for `count` bytes.
pub(super) unsafe fn read_saved(index: usize, inode: u32, offset: u64, count: u64, destination: u64) -> i64 {
    // SAFETY: guaranteed by the caller.
    unsafe {
        match source(index, offset) {
            Source::Disk => writeback::read_saved(inode, offset, count, destination),
            // Only for reading ahead.
            _ => 0,
        }
    }
}

/// What a save needs of a block: its mark, and where it is. `None` if it is not here.
pub(super) fn block(index: usize, block: u32) -> Option<(*mut u8, u64)> {
    let parts = parts();
    let (page, place) = (u64::from(block) % PAGES, parts.find(index, u64::from(block) / PAGES)?);
    let piece = parts.piece(place);
    let mark: *mut u8 = piece.marks().get_mut(page as usize)?;
    (piece.present & 1 << page != 0).then(|| (mark, piece.address() + page * PAGE))
}

/// The first block from this one on that is here and has changed.
pub(super) fn next_changed(index: usize, block: u32) -> Option<u32> {
    let block = u64::from(block);
    let own = parts().pieces.iter().filter(|piece| piece.is_of(index));
    own.filter_map(|piece| {
        let first = u64::from(piece.number) * PAGES;
        let skipped = block.saturating_sub(first);
        let left = if skipped < PAGES { piece.changed() >> skipped << skipped } else { 0 };
        (left != 0).then(|| (first + u64::from(left.trailing_zeros())) as u32)
    }).min()
}

/// The save writes this changed page now.
pub(super) fn note_written() {
    let parts = parts();
    parts.changed = parts.changed.saturating_sub(1);
}

/// All that is here has to be written again.
pub(super) fn mark_all(index: usize) {
    let parts = parts();
    for place in 0..PIECES {
        if parts.piece(place).is_of(index) {
            parts.mark(place, !0);
        }
    }
}

/// The save in progress gives the file this size.
pub(super) fn note_saved(index: usize, size: u32) {
    if let Some(file) = parts().files.get_mut(index) {
        file.saved = size;
    }
}

/// A save has ended. If it succeeded, the disk has what it wrote.
pub(super) fn settle(succeeded: bool) {
    for file in parts().files.iter_mut().filter(|file| file.saved != 0) {
        if succeeded {
            file.known = file.saved;
        }
        file.saved = 0;
    }
}

/// Whether programs change long files faster than the disk takes them, so that whoever
/// writes should wait.
#[cfg(target_os = "none")]
pub(crate) fn is_pressed() -> bool {
    let (parts, pages) = (parts(), (capacity() / PAGE) as usize);
    writeback::refusal().is_none() && !writeback::is_full()
        && (parts.changed > pages / 2
            || parts.used * PAGES as usize > pages / 4 * 3 && writeback::is_busy())
}

/// The row does not have this file any more, or has it as a whole.
pub(super) fn forget(index: usize) {
    if !has(index) {
        return;
    }
    let parts = parts();
    for place in 0..PIECES {
        if parts.piece(place).is_of(index) {
            parts.drop_pages(place, !0);
        }
    }
    if let Some(file) = parts.files.get_mut(index) {
        *file = WHOLE;
    }
}

/// Free the memory of all pieces that the disk has as well. A file that it has completely
/// is not in parts any more, except that of the row `kept`. No save is in progress.
///
/// # Safety
/// The caller serializes the namespace, and uses no contents of files in parts.
pub(super) unsafe fn release_saved(kept: u64) {
    if writeback::refusal().is_some() {
        return; // Some marks may be of a save that failed.
    }
    for index in (0..ROWS).filter(|&index| has(index)) {
        let row = namespace() + NAMESPACE_NODES + index as u64 * super::ext4_rows::NODE_SIZE;
        // SAFETY: the index bounds both tables.
        let (marks, size) = unsafe {
            (address!(ext4_snapshot_dirty_rows, *const u8).add(index).read(), r32(row + node::SIZE))
        };
        if marks & dirty::WHOLE != 0 {
            continue;
        }
        let parts = parts();
        let known = parts.files.get(index).map_or(0, |file| file.known);
        let mut left = false;
        for place in 0..PIECES {
            let piece = *parts.piece(place);
            if !piece.is_of(index) {
                continue;
            }
            let last = u64::from(piece.number) * PAGES + u64::from(piece.present.checked_ilog2().unwrap_or(0));
            if piece.changed() == 0 && last * PAGE < u64::from(known) {
                parts.drop_pages(place, !0);
            } else {
                left = true;
            }
        }
        if !left && marks == 0 && known == size && row != kept {
            forget(index);
        }
    }
}

/// Let the row's file be in parts from now on. Returns false if that cannot be.
///
/// # Safety
/// The caller serializes the namespace, on a process's page tables. The row is that of a
/// regular file that is not in parts, and nobody points into its contents.
pub(super) unsafe fn begin(row: u64) -> bool {
    let Some(index) = index_of(row) else { return false };
    // SAFETY: guaranteed by the caller; the index bounds the tables of rows.
    unsafe {
        let (data, size) = (r64(row + node::DATA), u64::from(r32(row + node::SIZE)));
        if u64::from(r32(namespace() + NAMESPACE_BLOCK_SIZE)) != PAGE || super::ext4_memory::is_in_memory(row) {
            return false;
        }
        let file = Extent { is_in_parts: true, known: if data == 0 { size as u32 } else { 0 }, saved: 0 };
        if data != 0 {
            if ext4_user::is_mapped_shared(row) {
                return false;
            }
            let capacities = address!(ext4_snapshot_capacities, *mut u32).add(index);
            let reserved = match capacities.read() {
                0 => size.next_multiple_of(PAGE),
                bytes => u64::from(bytes),
            };
            // All pieces but the last stay where they are.
            let pages = size.div_ceil(PAGE);
            let (full, rest) = (pages / PAGES, pages % PAGES);
            let tail = if rest == 0 { 0 } else {
                match make_room(row, new_piece) {
                    Some(address) => address,
                    None => return false,
                }
            };
            let parts = parts();
            for number in 0..full {
                if let Some(place) = parts.add(index, number, data + number * PIECE, !0) {
                    parts.mark(place, !0);
                }
            }
            if rest != 0 {
                core::ptr::copy_nonoverlapping((data + full * PIECE) as *const u8, tail as *mut u8, (rest * PAGE) as usize);
                if let Some(place) = parts.add(index, full, tail, (1 << rest) - 1) {
                    parts.mark(place, !0);
                }
            }
            if reserved > full * PIECE {
                release_backing(data + full * PIECE, (reserved - full * PIECE) as usize);
            }
            capacities.write(0);
            w64(row + node::DATA, 0);
            // Nobody has it mapped for sharing any more.
            let pins = address!(EXT4_SHARED_MAPPING_PINS, *mut u8).add(index);
            pins.write_volatile(pins.read_volatile() & super::ext4_rows::PRIVATE_MAPPING_PIN);
            mark_row(row, dirty::DATA | dirty::METADATA);
        }
        if let Some(entry) = parts().files.get_mut(index) {
            *entry = file;
        }
    }
    true
}

/// Memory for one piece.
fn new_piece() -> Option<u64> {
    // SAFETY: the caller serializes the namespace.
    let address = unsafe { ext4_snapshot_allocate_growth(PIECE as u32) } as u64;
    (address != 0).then_some(address)
}

/// The address of a page of the file that a program is about to change. `whole` says that
/// its contents do not matter.
///
/// # Safety
/// As for `begin`, for a row whose file is in parts.
unsafe fn own_page(row: u64, index: usize, page: u64, whole: bool) -> Result<u64, i64> {
    let (number, bit) = (page / PAGES, 1 << (page % PAGES));
    let found = parts().find(index, number);
    if let Some(place) = found {
        let piece = parts().piece(place);
        if piece.present & bit != 0 {
            return Ok(piece.address() + page % PAGES * PAGE);
        }
    }
    let new = match found {
        Some(_) => 0,
        // SAFETY: no contents of a file are in use here. This can free other pieces.
        None => unsafe { make_room(row, new_piece) }.ok_or(ENOSPC)?,
    };
    let address = match found {
        Some(place) => parts().piece(place).address(),
        None => new,
    } + page % PAGES * PAGE;
    if !whole {
        // SAFETY: the page belongs to this file and nothing says yet that it has contents.
        unsafe {
            core::ptr::write_bytes(address as *mut u8, 0, PAGE as usize);
            let read = ext4_user::read_range(row, page * PAGE, PAGE, address, 0, Patience::Wait).unwrap_or(EIO);
            let size = u64::from(r32(row + node::SIZE));
            if read != size.saturating_sub(page * PAGE).min(PAGE) as i64 {
                if new != 0 {
                    release_backing(new, PIECE as usize);
                }
                return Err(EIO);
            }
        }
    }
    match found {
        Some(place) => parts().piece(place).present |= bit,
        None => {
            parts().add(index, number, new, bit);
        }
    }
    Ok(address)
}

fn mark_page(index: usize, page: u64) {
    let parts = parts();
    if let Some(place) = parts.find(index, page / PAGES) {
        parts.mark(place, 1 << (page % PAGES));
    }
}

/// # Safety
/// The row is published.
unsafe fn set_size(row: u64, size: u64) {
    // SAFETY: guaranteed by the caller.
    unsafe {
        w32(row + node::SIZE, size as u32);
        w64(row + node::BLOCKS, size.next_multiple_of(PAGE) >> 9);
    }
}

/// Write to the file. Returns how many bytes, or an error if there is none.
///
/// # Safety
/// As for `own_page`. The end is below 4 GiB, and `buffer` readable for `count` bytes.
pub(super) unsafe fn write(row: u64, index: usize, offset: u64, count: u64, buffer: u64) -> i64 {
    let end = offset + count;
    let mut done = 0;
    let mut error = ENOSPC;
    // SAFETY: guaranteed by the caller. Each page is this file's own.
    unsafe {
        if end > u64::from(r32(row + node::SIZE)) && !ext4_user::has_space() {
            return ENOSPC;
        }
        while done < count {
            let (at, size) = (offset + done, u64::from(r32(row + node::SIZE)));
            let (page, within) = (at / PAGE, at % PAGE);
            let part = (PAGE - within).min(count - done);
            let whole = within == 0 && (part == PAGE || at + part >= size);
            let address = match own_page(row, index, page, whole) {
                Ok(address) => address,
                Err(refused) => {
                    error = refused;
                    break;
                }
            };
            if whole && part < PAGE {
                core::ptr::write_bytes((address + part) as *mut u8, 0, (PAGE - part) as usize);
            }
            core::ptr::copy_nonoverlapping((buffer + done) as *const u8, (address + within) as *mut u8, part as usize);
            mark_page(index, page);
            // Now, as the next page can need a save to get memory.
            mark_row(row, dirty::DATA | dirty::METADATA);
            done += part;
            if at + part > size {
                set_size(row, at + part);
            }
        }
        if done == 0 {
            return error;
        }
        ext4_user::read_again(row, offset / PAGE..(offset + done).div_ceil(PAGE));
    }
    done as i64
}

/// Change the size of the file.
///
/// # Safety
/// As for `own_page`, with a size below 4 GiB.
pub(super) unsafe fn resize(row: u64, index: usize, size: u64) -> i64 {
    // SAFETY: guaranteed by the caller.
    unsafe {
        let old = u64::from(r32(row + node::SIZE));
        if size > old && !ext4_user::has_space() {
            return ENOSPC;
        }
        if size < old {
            let kept = size.div_ceil(PAGE);
            if size % PAGE != 0 {
                let address = match own_page(row, index, kept - 1, false) {
                    Ok(address) => address,
                    Err(error) => return error,
                };
                core::ptr::write_bytes((address + size % PAGE) as *mut u8, 0, (PAGE - size % PAGE) as usize);
                mark_page(index, kept - 1);
            }
            let parts = parts();
            for place in 0..PIECES {
                let piece = *parts.piece(place);
                let first = u64::from(piece.number) * PAGES;
                if piece.is_of(index) && kept < first + PAGES {
                    parts.drop_pages(place, !0 << kept.saturating_sub(first));
                }
            }
            if let Some(file) = parts.files.get_mut(index) {
                file.known = file.known.min(size as u32);
                file.saved = file.saved.min(size as u32);
            }
            writeback::note_size(index, size as u32);
        }
        set_size(row, size);
        mark_row(row, dirty::DATA | dirty::METADATA);
        if size < old {
            ext4_user::read_again(row, size / PAGE..old.div_ceil(PAGE));
        }
        super::ext4_times::ext4_snapshot_touch_data_times(row as *mut u8);
        if size == 0 && !ext4_user::is_followed(index) {
            // An empty file is like any other one.
            forget(index);
            w64(row + node::DATA, arena());
        }
    }
    0
}

/// Get the file into memory as a whole, for a mapping that can write to it.
///
/// # Safety
/// As for `own_page`.
pub(super) unsafe fn gather(row: u64, index: usize) -> i64 {
    // SAFETY: guaranteed by the caller.
    unsafe {
        let size = u64::from(r32(row + node::SIZE));
        let bytes = size.next_multiple_of(PAGE);
        if bytes > capacity() {
            return ENOSPC;
        }
        let mut address = arena();
        if bytes != 0 {
            let room = make_room(row, || {
                let address = ext4_snapshot_allocate_growth(bytes as u32) as u64;
                (address != 0).then_some(address)
            });
            address = match room {
                Some(address) => address,
                None => return ENOSPC,
            };
            core::ptr::write_bytes((address + bytes - PAGE) as *mut u8, 0, PAGE as usize);
            if ext4_user::read_range(row, 0, size, address, 0, Patience::Wait) != Ok(size as i64) {
                release_backing(address, bytes as usize);
                return EIO;
            }
            for page in 0..bytes / PAGE {
                let changed = block(index, page as u32).is_some_and(|(mark, _)| mark.read() != 0);
                page_marks().add(((address - arena()) / PAGE + page) as usize).write(u8::from(changed));
            }
        }
        forget(index);
        address!(ext4_snapshot_capacities, *mut u32).add(index).write(bytes as u32);
        w64(row + node::DATA, address);
    }
    0
}
