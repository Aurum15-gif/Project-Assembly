//! The running process's memory: its page tables and the frames behind them.
//!
//! The page tables are the only record of what is mapped. A page gets its frame
//! when it is first used: until then its entry is not present, but tells the
//! rights and whether the page is zero or which page of which file it holds. A
//! page without access rights keeps a nonzero, non-present entry too, so its
//! address stays taken and `mprotect` can bring its contents back.
//!
//! An area of 2 MiB or 1 GiB with untouched zero pages of the same rights has no
//! table: the entry that would lead to it is what all of its pages have. So a
//! program can reserve far more addresses than there is memory. The table is made
//! when something changes for a part of the area.
//!
//! After `fork` both processes use the same frames. Whoever writes to one first
//! gets a copy. Pages of files that exist only in memory stay shared.
//!
//! The kernel reads and writes a process's memory only after `accessible`, which
//! also gives every page of the range its frame.
//!
//! Frames and new page tables come from one contiguous pool taken from the
//! page allocator before the first process starts. Frames of the loaded
//! program image lie outside the pool and are never returned to it.

use crate::fs::patience::Patience;

mod driver_pages;
pub mod memory_files;

pub const PAGE: u64 = 4096;
/// Linux's `TASK_SIZE`: the last page of the lower half is never mapped.
pub const USER_END: u64 = 0x0000_7FFF_FFFF_F000;

const PRESENT: u64 = 1 << 0;
const WRITE: u64 = 1 << 1;
const USER: u64 = 1 << 2;
const LARGE: u64 = 1 << 7;
/// Software bits, ignored by the processor. `MAPPED` keeps the entry of a
/// page without rights nonzero; `NO_WRITE` marks a page that must not become
/// writable because its changes could not reach its file.
const MAPPED: u64 = 1 << 9;
const NO_WRITE: u64 = 1 << 10;
/// The physical frame belongs to a file's ext4 arena, not the process pool.
const BORROWED: u64 = 1 << 11;
/// The page started as a copy of file contents. The file is not remembered,
/// so the page can neither be dropped nor continued with zeros.
const FROM_FILE: u64 = 1 << 52;
/// The page belongs to a file in memory, whose other users see all changes.
const SHARED: u64 = 1 << 55;
/// The processor keeps no copies of the page, or only collects writes to it, because a card
/// has or uses it. The kernel's own view of memory does not know that, so it stays away.
const FOR_CARD: u64 = 1 << 3 | 1 << 4;
const MARKS: u64 = NO_WRITE | BORROWED | FROM_FILE | SHARED | FOR_CARD;
/// The page has not been read from its file yet. The place of the frame holds the
/// number of the file and the page in it.
const IN_FILE: u64 = 1 << 53;
/// The process may write to the page, but others may use the frame too.
const COPY: u64 = 1 << 54;
/// A card uses the frame, or did. No other process shares it, so that it is never replaced
/// by a copy that the card does not know.
const KEPT: u64 = 1 << 56;
const NO_EXECUTE: u64 = 1 << 63;
const FRAME: u64 = 0x000F_FFFF_FFFF_F000;

/// How `IN_FILE` entries are divided. The file system knows fewer files, and they
/// are shorter.
const PAGE_BITS: u32 = 28;
pub const MOST_FILES: usize = 1 << (40 - PAGE_BITS);
const MOST_PAGES: u64 = 1 << PAGE_BITS;

/// Some of the files, by their numbers. To ask about many files at once is much
/// faster than to look for each.
pub struct FileSet([u64; MOST_FILES / 64]);

impl FileSet {
    pub const EMPTY: Self = Self([0; MOST_FILES / 64]);

    pub fn add(&mut self, file: usize) {
        if let Some(bits) = self.0.get_mut(file / 64) {
            *bits |= 1 << (file % 64);
        }
    }

    pub fn remove(&mut self, file: usize) {
        if let Some(bits) = self.0.get_mut(file / 64) {
            *bits &= !(1 << (file % 64));
        }
    }

    pub fn has(&self, file: usize) -> bool {
        self.0.get(file / 64).is_some_and(|bits| bits >> (file % 64) & 1 != 0)
    }
}
/// When a page of a file is read, its neighbors in a group of this size are too.
const GROUP: u64 = 16;

/// The levels of the tables that can have the entry of an area.
const AREA_LEVELS: u32 = 3;

/// Page tables a mapping can need beyond one for each 2 MiB it covers.
const SPARE_TABLES: u64 = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The pool is empty.
    NoMemory,
    /// A page in the range is not mapped.
    NotMapped,
    /// A shared file page cannot become writable.
    Denied,
    /// The new contents could not be read; the value is a Linux error.
    Fill(i64),
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Access {
    pub read: bool,
    pub write: bool,
    pub execute: bool,
}

impl Access {
    const fn any(self) -> bool {
        self.read || self.write || self.execute
    }
}

/// Neighbouring pages with the same rights.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Region {
    pub start: u64,
    pub end: u64,
    /// How many of the pages have a frame.
    pub present: u64,
    pub access: Access,
    /// Whether others see what is written here.
    pub shared: bool,
}

/// How the use of a page ended for which the processor found no entry with the
/// rights.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The page is there now.
    Ready,
    /// The process has no right to do this.
    Denied,
    /// There is no memory, or the file cannot be read.
    Failed,
    /// The page is on its way from the disk. Use it again later.
    Later,
}

/// Physical memory and the translation cache.
pub trait Memory {
    fn read(&self, physical: u64) -> u64;
    fn write(&mut self, physical: u64, value: u64);
    fn zero_frame(&mut self, frame: u64);
    fn copy_frame(&mut self, from: u64, to: u64);
    fn flush(&mut self, virtual_address: u64);
    fn flush_all(&mut self);
    /// Read a page of a file into a zeroed frame. Beyond the end of the file it
    /// stays zero.
    /// `None` if the disk takes longer than `patience` allows.
    fn read_file(&mut self, file: u16, page: u64, frame: u64, patience: Patience) -> Option<Result<(), i64>>;
    /// The frame with this page of a file whose contents are in memory as a whole.
    fn file_frame(&self, file: u16, page: u64) -> Option<u64>;
}

/// What a program maps that a card has or uses.
#[derive(Clone, Copy)]
pub struct CardMemory {
    /// Memory or registers of the card, and not the computer's memory.
    pub is_device: bool,
    /// Bits of the page-table entries. A device always has some.
    pub caching: u64,
    pub may_write: bool,
}

/// Names an aligned word of memory: a page-table root and an address there, or
/// zero and a physical address.
pub type Word = (u64, u64);

/// How often each page that belongs to a file or picture is mapped.
pub struct Borrowed {
    /// The part of memory that each group of counts is for, plus one.
    areas: [u64; AREAS],
    counts: [[u16; AREA_PAGES]; AREAS],
    /// Mappings of pages that no group had room for.
    others: u64,
    /// Where the memory that a graphics card shares with programs starts, or zero. The
    /// kernel itself does not reach it.
    window: u64,
    /// How many pages of each part of it are mapped.
    window_counts: [u32; WINDOW_PARTS],
}

/// The parts into which the memory of a graphics card is divided.
pub const WINDOW_PART: u64 = 1 << 16;
const WINDOW_PARTS: usize = 1 << 12;
/// How much of the memory of a graphics card programs can use.
pub const LARGEST_WINDOW: u64 = WINDOW_PART * WINDOW_PARTS as u64;

/// The files' and pictures' memory is 256 MiB and 32 MiB long at most.
const AREAS: usize = 8;
const AREA_PAGES: usize = 1 << 14;

impl Borrowed {
    const EMPTY: Self = Self { areas: [0; AREAS], counts: [[0; AREA_PAGES]; AREAS], others: 0,
        window: 0, window_counts: [0; WINDOW_PARTS] };

    fn clear(&mut self) {
        self.areas.fill(0);
        self.counts.fill([0; AREA_PAGES]);
        self.others = 0;
        self.window_counts.fill(0);
    }

    /// The part of the graphics card's memory that has this address.
    fn window_part(&self, address: u64) -> Option<usize> {
        let part = address.checked_sub(self.window)? / WINDOW_PART;
        (self.window != 0 && part < WINDOW_PARTS as u64).then_some(part as usize)
    }

    /// Whether a process maps any part of this range of the graphics card's memory.
    pub fn is_window_mapped(&self, start: u64, end: u64) -> bool {
        (start..end).step_by(WINDOW_PART as usize).any(|address| {
            self.window_part(address).and_then(|part| self.window_counts.get(part)).is_some_and(|count| *count != 0)
        })
    }

    fn find(&self, frame: u64) -> (Option<usize>, u64, usize) {
        let page = frame / PAGE;
        let area = page / AREA_PAGES as u64 + 1;
        (self.areas.iter().position(|&own| own == area), area, (page % AREA_PAGES as u64) as usize)
    }

    fn add(&mut self, frame: u64) {
        if let Some(count) = self.window_part(frame).and_then(|part| self.window_counts.get_mut(part)) {
            *count += 1;
            return;
        }
        let (place, area, page) = self.find(frame);
        let place = place.or_else(|| {
            let place = self.areas.iter().position(|&own| own == 0)?;
            *self.areas.get_mut(place)? = area;
            Some(place)
        });
        match place.and_then(|place| self.counts.get_mut(place)?.get_mut(page)) {
            Some(count) => *count = count.saturating_add(1),
            None => self.others += 1,
        }
    }

    fn remove(&mut self, frame: u64) {
        if let Some(count) = self.window_part(frame).and_then(|part| self.window_counts.get_mut(part)) {
            *count = count.saturating_sub(1);
            return;
        }
        let (place, _, page) = self.find(frame);
        match place.and_then(|place| self.counts.get_mut(place)?.get_mut(page)) {
            // Nobody knows how many there are. The page stays in use.
            Some(&mut u16::MAX) => {}
            Some(count) => *count = count.saturating_sub(1),
            None => self.others = self.others.saturating_sub(1),
        }
    }

    /// How often processes map the pages of this physical range together, or `None`
    /// if that is not known.
    pub fn count(&self, start: u64, end: u64) -> Option<u64> {
        (start..end).step_by(PAGE as usize).try_fold(0, |sum, frame| {
            let (place, _, page) = self.find(frame);
            match place.and_then(|place| self.counts.get(place)?.get(page)) {
                Some(&u16::MAX) => None,
                Some(&count) => Some(sum + u64::from(count)),
                None => (self.others == 0).then_some(sum),
            }
        })
    }

    /// Whether a process maps any part of this physical range, with any rights.
    pub fn is_mapped(&self, start: u64, end: u64) -> bool {
        (start & !(PAGE - 1)..end).step_by(PAGE as usize).any(|frame| {
            let (place, _, page) = self.find(frame);
            match place.and_then(|place| self.counts.get(place)?.get(page)) {
                Some(&count) => count != 0,
                None => self.others != 0,
            }
        })
    }
}

/// How many pages an address space has, and how many of them are in memory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sizes {
    root: u64,
    pub mapped: u64,
    pub present: u64,
}

impl Sizes {
    const NONE: Self = Self { root: 0, mapped: 0, present: 0 };
}

/// The sizes that somebody has asked for. They are kept right from then on, since
/// Electron asks for those of all its processes many times a second.
struct KnownSizes {
    sizes: [Sizes; KNOWN_SIZES],
    /// The next one that makes room for another.
    next: usize,
    /// The address space that was looked for last, and where its sizes are, if
    /// they are here.
    last: (u64, usize),
}

const KNOWN_SIZES: usize = 64;

impl KnownSizes {
    const EMPTY: Self = Self { sizes: [Sizes::NONE; KNOWN_SIZES], next: 0, last: (0, 0) };

    fn find(&mut self, root: u64) -> Option<&mut Sizes> {
        if self.last.0 != root {
            let place = self.sizes.iter().position(|sizes| sizes.root == root);
            self.last = (root, place.unwrap_or(KNOWN_SIZES));
        }
        self.sizes.get_mut(self.last.1).filter(|sizes| sizes.root == root)
    }

    fn add(&mut self, sizes: Sizes) {
        if let Some(place) = self.sizes.get_mut(self.next) {
            *place = sizes;
        }
        self.next = (self.next + 1) % KNOWN_SIZES;
        self.last = (0, 0);
    }

    fn forget(&mut self, root: u64) {
        if let Some(sizes) = self.find(root) {
            *sizes = Sizes::NONE;
        }
        self.last = (0, 0);
    }
}

/// The frames processes may use, one bit each; a set bit is in use.
pub struct FramePool {
    base: u64,
    count: u64,
    free: u64,
    next: u64,
    used: Option<&'static mut [u64]>,
    /// How many page tables use a frame beyond the first.
    shares: Option<&'static mut [u16]>,
    /// How many `IN_FILE` entries name each file. It must stay known for them.
    waiting: [u32; MOST_FILES],
    files: [memory_files::MemoryFile; MOST_FILES],
    /// How many of them have no descriptor any more.
    closed_files: u32,
    pub borrowed: Borrowed,
    known_sizes: KnownSizes,
}

impl FramePool {
    pub const EMPTY: Self = Self { base: 0, count: 0, free: 0, next: 0, used: None,
        shares: None, waiting: [0; MOST_FILES],
        files: [memory_files::MemoryFile::NONE; MOST_FILES], closed_files: 0, borrowed: Borrowed::EMPTY,
        known_sizes: KnownSizes::EMPTY };

    /// Take over frames from `base`, all free: as many as `shares` has counts.
    /// `used` has a bit for each.
    pub fn assign(&mut self, base: u64, used: &'static mut [u64], shares: &'static mut [u16]) {
        self.base = base;
        self.count = (shares.len() as u64).min(used.len() as u64 * 64);
        (self.used, self.shares) = (Some(used), Some(shares));
        self.release_all();
    }

    pub fn release_all(&mut self) {
        self.free = self.count;
        self.next = 0;
        if let (Some(used), Some(shares)) = (&mut self.used, &mut self.shares) {
            used.fill(0);
            shares.fill(0);
        }
        self.waiting.fill(0);
        self.files.fill(memory_files::MemoryFile::NONE);
        self.closed_files = 0;
        self.borrowed.clear();
        self.known_sizes = KnownSizes::EMPTY;
    }

    /// Whether some page that was not read yet belongs to this file.
    pub fn waits_for(&self, file: u16) -> bool {
        self.waiting.get(usize::from(file)).is_some_and(|&count| count != 0)
    }

    fn count_waiting(&mut self, file: u64, change: i32) {
        if let Some(count) = self.waiting.get_mut(file as usize) {
            *count = count.wrapping_add_signed(change);
        }
    }

    fn share_count(&mut self, frame: u64) -> Option<&mut u16> {
        let index = self.index(frame)?;
        self.shares.as_mut()?.get_mut(index as usize)
    }

    fn is_shared(&mut self, frame: u64) -> bool {
        self.share_count(frame).is_some_and(|count| *count != 0)
    }

    /// Let one more page table use the frame, if it is one of the pool.
    fn share(&mut self, frame: u64) -> bool {
        match self.share_count(frame) {
            Some(count) if *count < u16::MAX => {
                *count += 1;
                true
            }
            _ => false,
        }
    }

    pub fn is_assigned(&self) -> bool {
        self.count != 0
    }

    /// Number of free frames available to the process.
    pub fn free_count(&self) -> u64 {
        self.free
    }

    fn index(&self, frame: u64) -> Option<u64> {
        let index = frame.checked_sub(self.base)? / PAGE;
        (index < self.count).then_some(index)
    }

    fn allocate(&mut self) -> Option<u64> {
        if self.free == 0 {
            return None;
        }
        let mut step = 0;
        while step < self.count {
            let index = self.next.wrapping_add(step) % self.count;
            let word = self.used.as_mut()?.get_mut((index / 64) as usize)?;
            if *word == u64::MAX {
                step += 64 - index % 64;
                continue;
            }
            step += 1;
            let bit = 1u64 << (index % 64);
            if *word & bit == 0 {
                *word |= bit;
                self.free -= 1;
                self.next = index + 1;
                return Some(self.base + index * PAGE);
            }
        }
        None
    }

    /// Take `count` free frames in a row, the first at a multiple of the next power of two.
    fn allocate_row(&mut self, count: u64) -> Option<u64> {
        if count > self.free {
            return None;
        }
        let align = count.checked_next_power_of_two()?.checked_mul(PAGE)?;
        let mut first = self.base.checked_next_multiple_of(align)?;
        'place: loop {
            let start = (first - self.base) / PAGE;
            if start + count > self.count {
                return None;
            }
            let used = self.used.as_mut()?;
            let mut index = start;
            while index < start + count {
                let word = *used.get((index / 64) as usize)? >> (index % 64);
                if word != 0 {
                    let taken = index + u64::from(word.trailing_zeros());
                    if taken < start + count {
                        // Go on behind the used frame.
                        first = (self.base + (taken + 1) * PAGE).checked_next_multiple_of(align)?;
                        continue 'place;
                    }
                }
                index = (index / 64 + 1) * 64;
            }
            for index in start..start + count {
                *used.get_mut((index / 64) as usize)? |= 1 << (index % 64);
            }
            self.free -= count;
            return Some(first);
        }
    }

    /// Frames of the program image are not in the pool and are ignored. A shared
    /// frame stays in use.
    fn release(&mut self, frame: u64) {
        if let Some(count) = self.share_count(frame).filter(|count| **count != 0) {
            *count -= 1;
            return;
        }
        let Some(index) = self.index(frame) else { return };
        let Some(word) = self.used.as_mut().and_then(|used| used.get_mut((index / 64) as usize)) else { return };
        let bit = 1u64 << (index % 64);
        if *word & bit != 0 {
            *word &= !bit;
            self.free += 1;
        }
    }
}

/// What the tables hold for one address.
enum Slot {
    /// The physical address and value of its last-level entry.
    Page(u64, u64),
    /// The entry at this physical address is that of every page of an untouched
    /// area with this size.
    Area(u64, u64, u64),
    /// No table: nothing is mapped up to the next multiple of this size.
    Hole(u64),
    /// The kernel's own mapping, as in every process, up to the next multiple of this
    /// size. No system call may change it or put anything in its place.
    Kernel(u64),
}

pub struct AddressSpace<'a, M: Memory> {
    pub memory: M,
    pub pool: &'a mut FramePool,
    pub root: u64,
    /// 4, or 5 with 57-bit addresses.
    pub levels: u32,
}

const fn level_shift(level: u32) -> u32 {
    12 + 9 * (level - 1)
}

const fn entry_address(table: u64, address: u64, level: u32) -> u64 {
    table + ((address >> level_shift(level)) & 511) * 8
}

/// `marks` are the software bits from `MARKS`. Without a frame the page gets one
/// when it is used.
fn leaf(frame: u64, access: Access, marks: u64) -> u64 {
    let mut entry = frame | MAPPED | marks;
    if access.any() {
        entry |= USER | if frame != 0 && marks & IN_FILE == 0 { PRESENT } else { 0 };
        if access.write {
            entry |= WRITE;
        }
        if !access.execute {
            entry |= NO_EXECUTE;
        }
    }
    entry
}

/// The software bits of a mapped page. The loader's own entries have none;
/// they hold the program image.
const fn marks(entry: u64) -> u64 {
    if entry & MAPPED == 0 { FROM_FILE } else { entry & MARKS }
}

/// The rights of a mapped page.
const fn rights(entry: u64) -> Access {
    let any = entry & USER != 0;
    Access { read: any, write: any && entry & (WRITE | COPY) != 0, execute: any && entry & NO_EXECUTE == 0 }
}

/// The frame of a page, or zero if it has none.
const fn frame_of(entry: u64) -> u64 {
    if entry & IN_FILE != 0 { 0 } else { entry & FRAME }
}

/// Whether a page is from a file that the program may only read, but whose changes by
/// others it sees.
const fn follows_file(entry: u64) -> bool {
    entry & (FROM_FILE | NO_WRITE) == FROM_FILE | NO_WRITE
}

/// The file and the page in it of an `IN_FILE` entry.
const fn place_in_file(entry: u64) -> (u64, u64) {
    let place = (entry & FRAME) / PAGE;
    (place >> PAGE_BITS, place & (MOST_PAGES - 1))
}

impl<M: Memory> AddressSpace<'_, M> {
    fn slot(&self, address: u64) -> Slot {
        match self.any_slot(address) {
            Slot::Page(_, entry) if entry != 0 && !is_user(entry, 1) => Slot::Kernel(PAGE),
            slot => slot,
        }
    }

    /// As `slot`, but a last-level entry of the kernel is a `Page` too.
    fn any_slot(&self, address: u64) -> Slot {
        let mut table = self.root;
        let mut level = self.levels;
        while level > 1 {
            let at = entry_address(table, address, level);
            let entry = self.memory.read(at);
            if is_area(entry) {
                return Slot::Area(at, entry, 1 << level_shift(level));
            }
            if entry & PRESENT == 0 {
                return Slot::Hole(1 << level_shift(level));
            }
            if entry & LARGE != 0 && level < 4 {
                return Slot::Kernel(1 << level_shift(level));
            }
            table = entry & FRAME;
            level -= 1;
        }
        let entry = entry_address(table, address, 1);
        Slot::Page(entry, self.memory.read(entry))
    }

    /// The last-level entry for `address`, adding missing tables.
    fn slot_or_create(&mut self, address: u64) -> Result<u64, Error> {
        self.slot_or_area(address, 0).map(|(slot, _)| slot)
    }

    /// Add missing tables on the way to `address`, until the last level or an
    /// entry without a table for the start of an area that is not larger than
    /// `size`. Returns where that entry is and how much it covers. Every table
    /// on the way allows all access, so the last entry alone decides. Fails where
    /// the kernel has a mapping of its own.
    fn slot_or_area(&mut self, address: u64, size: u64) -> Result<(u64, u64), Error> {
        let mut table = self.root;
        let mut level = self.levels;
        while level > 1 {
            let at = entry_address(table, address, level);
            let entry = self.memory.read(at);
            table = if entry & PRESENT == 0 {
                let covered = 1 << level_shift(level);
                if level <= AREA_LEVELS && covered <= size && address & (covered - 1) == 0 {
                    return Ok((at, covered));
                }
                let frame = self.new_frame()?;
                if is_area(entry) {
                    for offset in (0..PAGE).step_by(8) {
                        self.memory.write(frame + offset, entry);
                    }
                }
                self.memory.write(at, frame | PRESENT | WRITE | USER);
                frame
            } else if entry & LARGE != 0 && level < 4 {
                return Err(Error::NoMemory);
            } else {
                let open = (entry | WRITE | USER) & !NO_EXECUTE;
                if open != entry {
                    self.memory.write(at, open);
                }
                entry & FRAME
            };
            level -= 1;
        }
        let at = entry_address(table, address, 1);
        match self.memory.read(at) {
            entry if entry != 0 && !is_user(entry, 1) => Err(Error::NoMemory),
            _ => Ok((at, PAGE)),
        }
    }

    /// Make sure that no area lies on both sides of a page.
    pub fn split(&mut self, page: u64) -> Result<(), Error> {
        while let Slot::Area(_, _, size) = self.slot(page) {
            if page & (size - 1) == 0 {
                break;
            }
            // Down to the largest areas that end here.
            self.slot_or_area(page, size / 512)?;
        }
        Ok(())
    }

    /// The entry of a page, or zero if it is not mapped.
    fn entry(&self, page: u64) -> u64 {
        match self.slot(page) {
            Slot::Page(_, entry) | Slot::Area(_, entry, _) => entry,
            Slot::Hole(_) | Slot::Kernel(_) => 0,
        }
    }

    /// Whether every byte of the range can be read, or written, by the
    /// process. An empty range only has to lie in the user half. Afterwards the
    /// kernel can use the range too.
    pub fn accessible(&mut self, address: u64, length: u64, write: bool) -> bool {
        let Some(end) = address.checked_add(length).filter(|&end| end <= USER_END) else {
            return false;
        };
        let needed = PRESENT | USER | if write { WRITE } else { 0 };
        let mut page = address & !(PAGE - 1);
        while page < end && length != 0 {
            match self.slot(page) {
                Slot::Page(_, entry) if entry & needed == needed => {}
                _ if self.provide(page, write, false) == Outcome::Ready => {}
                _ => return false,
            }
            page += PAGE;
        }
        true
    }

    /// Give a page its frame, or its own copy of one, for a use that the
    /// processor could not do.
    pub fn provide(&mut self, address: u64, write: bool, execute: bool) -> Outcome {
        self.provide_within(address, write, execute, Patience::Wait)
    }

    /// As `provide`, but the disk may take too long.
    pub fn provide_within(&mut self, address: u64, write: bool, execute: bool, patience: Patience) -> Outcome {
        let page = address & !(PAGE - 1);
        if page >= USER_END {
            return Outcome::Denied;
        }
        let (slot, entry) = match self.slot(page) {
            Slot::Page(slot, entry) => (Some(slot), entry),
            Slot::Area(_, entry, _) => (None, entry),
            _ => return Outcome::Denied,
        };
        let access = rights(entry);
        if entry == 0 || !access.any() || write && !access.write || execute && !access.execute {
            return Outcome::Denied;
        }
        let Ok(slot) = slot.map_or_else(|| self.slot_or_create(page), Ok) else { return Outcome::Failed };
        let old = frame_of(entry);
        if old != 0 {
            if write && entry & WRITE == 0 {
                if !self.take_for_itself(page, slot, entry) {
                    return Outcome::Failed;
                }
            } else {
                self.memory.flush(page);
            }
            return Outcome::Ready;
        }
        match self.load(page, slot, entry, patience) {
            Ok(true) => {}
            Ok(false) => return Outcome::Later,
            Err(_) => return Outcome::Failed,
        }
        let loaded = self.memory.read(slot);
        if write && loaded & WRITE == 0 && !self.take_for_itself(page, slot, loaded) {
            return Outcome::Failed;
        }
        if entry & IN_FILE != 0 {
            let first = page & !(GROUP * PAGE - 1);
            for near in (first..first + GROUP * PAGE).step_by(PAGE as usize) {
                let Slot::Page(slot, other) = self.slot(near) else { break };
                if other & (IN_FILE | USER) == IN_FILE | USER
                    && place_in_file(other).0 == place_in_file(entry).0
                    && self.load(near, slot, other, Patience::Never).is_err()
                {
                    break; // Whoever uses that page will hear of it.
                }
            }
        }
        Outcome::Ready
    }

    /// Make a page writable whose frame others may use too. They keep it, and the page
    /// gets a copy. Returns whether there was memory for that.
    fn take_for_itself(&mut self, page: u64, slot: u64, entry: u64) -> bool {
        let mut frame = frame_of(entry);
        if self.pool.is_shared(frame) {
            let Some(copy) = self.pool.allocate() else { return false };
            self.memory.copy_frame(frame, copy);
            self.pool.release(frame);
            frame = copy;
        }
        self.replace(page, slot, leaf(frame, rights(entry), marks(entry)));
        true
    }

    /// Fill a page that has no frame yet. Returns whether the disk was fast
    /// enough.
    fn load(&mut self, page: u64, slot: u64, entry: u64, patience: Patience) -> Result<bool, Error> {
        let (file, place) = place_in_file(entry);
        // A private page of a file in memory shows the file until the program writes to the page.
        if entry & SHARED != 0 || entry & IN_FILE != 0 && self.is_memory_file(file as u16) {
            // Only the page that is used gets memory, not its neighbors.
            let Some(frame) = self.memory_file_page(file as u16, place, patience != Patience::Never)? else {
                return Ok(false);
            };
            if !self.pool.share(frame) {
                return Err(Error::NoMemory);
            }
            let mut new = leaf(frame, rights(entry), marks(entry));
            if entry & SHARED == 0 && new & WRITE != 0 {
                new = new & !WRITE | COPY;
            }
            self.replace(page, slot, new);
            self.forget(entry & (IN_FILE | FRAME));
            return Ok(true);
        }
        if entry & IN_FILE != 0 && follows_file(entry) {
            if let Some(frame) = self.memory.file_frame(file as u16, place) {
                self.replace(page, slot, leaf(frame, rights(entry), BORROWED | NO_WRITE));
                self.pool.borrowed.add(frame);
                self.forget(entry);
                return Ok(true);
            }
        }
        let frame = self.new_frame()?;
        if entry & IN_FILE != 0 {
            let result = self.memory.read_file(file as u16, place, frame, patience);
            if result != Some(Ok(())) {
                self.pool.release(frame);
                return result.map_or(Ok(false), |result| result.map(|()| true).map_err(Error::Fill));
            }
        }
        self.replace(page, slot, leaf(frame, rights(entry), marks(entry)));
        self.forget(entry & IN_FILE | entry & FRAME);
        Ok(true)
    }

    /// Give back what a removed entry had.
    fn forget(&mut self, entry: u64) {
        if entry & IN_FILE != 0 {
            self.pool.count_waiting(place_in_file(entry).0, -1);
        } else if entry & BORROWED != 0 {
            if entry & FOR_CARD == 0 {
                self.pool.borrowed.remove(entry & FRAME);
            }
        } else {
            self.pool.release(entry & FRAME);
        }
    }

    /// Whether nothing is mapped in the page-aligned range.
    pub fn is_free(&self, start: u64, end: u64) -> bool {
        let mut page = start;
        while page < end {
            page = match self.slot(page) {
                Slot::Page(_, 0) => page + PAGE,
                Slot::Hole(size) => (page & !(size - 1)) + size,
                _ => return false,
            };
        }
        true
    }

    /// The highest free range of `size` bytes in `[low, high)`.
    pub fn find_free(&self, size: u64, low: u64, high: u64) -> Option<u64> {
        let mut end = high;
        let mut start = high;
        while end.checked_sub(size)? >= low {
            if end - start >= size {
                return Some(end - size);
            }
            let page = start.checked_sub(PAGE)?;
            match self.slot(page) {
                Slot::Page(_, 0) => start = page,
                Slot::Hole(hole) => start = page & !(hole - 1),
                Slot::Page(..) => (start, end) = (page, page),
                Slot::Area(_, _, large) | Slot::Kernel(large) => {
                    start = page & !(large - 1);
                    end = start;
                }
            }
        }
        None
    }

    /// Map pages backed by an external, page-aligned physical range.
    ///
    /// These frames belong to their backing object, never the process pool.
    pub fn map_borrowed(
        &mut self, start: u64, end: u64, physical_start: u64, access: Access, no_write: bool,
    ) -> Result<(), Error> {
        if start & (PAGE - 1) != 0 || end & (PAGE - 1) != 0
            || physical_start == 0 || physical_start & (PAGE - 1) != 0 || end <= start
        {
            return Err(Error::NotMapped);
        }
        let length = end.checked_sub(start).ok_or(Error::NotMapped)?;
        let physical_end = physical_start.checked_add(length).ok_or(Error::NotMapped)?;
        if physical_end > FRAME + PAGE {
            return Err(Error::NotMapped);
        }
        let marks = BORROWED | if no_write { NO_WRITE } else { 0 };
        let pages = length / PAGE;
        if pages / 512 + SPARE_TABLES > self.pool.free {
            return Err(Error::NoMemory);
        }
        for index in 0..pages {
            let page = start + index * PAGE;
            let slot = match self.slot_or_create(page) {
                Ok(slot) => slot,
                Err(error) => return Err(self.give_up(start, page, error)),
            };
            let old = self.memory.read(slot);
            let physical = physical_start + index * PAGE;
            self.replace(page, slot, leaf(physical, access, marks));
            self.pool.borrowed.add(physical);
            self.forget(old);
        }
        Ok(())
    }

    /// Map whole pages from this physical address on, which a card's driver gives. Pages of
    /// memory stay until no program has them.
    pub fn map_card_memory(
        &mut self, start: u64, physical: u64, length: u64, access: Access, kind: CardMemory,
    ) -> Result<(), Error> {
        if (start | physical | length) % PAGE != 0 || physical == 0 || kind.is_device && kind.caching == 0
            || physical.checked_add(length).is_none_or(|end| end > FRAME + PAGE)
        {
            return Err(Error::NotMapped);
        }
        let marks = kind.caching & FOR_CARD | if kind.is_device { BORROWED } else { SHARED }
            | if kind.may_write { 0 } else { NO_WRITE };
        // As on Linux, the program does not hear of that.
        let access = Access { write: access.write && kind.may_write, ..access };
        for offset in (0..length).step_by(PAGE as usize) {
            let slot = self.slot_or_create(start + offset)?;
            if !kind.is_device && !self.pool.share(physical + offset) {
                return Err(Error::NoMemory);
            }
            let old = self.memory.read(slot);
            self.replace(start + offset, slot, leaf(physical + offset, access, marks));
            self.forget(old);
        }
        Ok(())
    }

    /// Keep the frame of this page for a card, also when the process unmaps it, and return
    /// where it is. A process that has the same contents until one side writes gets a copy.
    pub fn keep_for_card(&mut self, address: u64, write: bool) -> Result<u64, Error> {
        match self.provide(address, write, false) {
            Outcome::Ready => {}
            Outcome::Denied => return Err(Error::NotMapped),
            _ => return Err(Error::NoMemory),
        }
        let page = address & !(PAGE - 1);
        let Slot::Page(slot, entry) = self.slot(page) else { return Err(Error::NotMapped) };
        // The contents of a file can move, and other memory of the card is no program's own.
        if entry & (BORROWED | FOR_CARD) != 0 {
            return Err(Error::NotMapped);
        }
        let mut frame = frame_of(entry);
        if entry & (SHARED | KEPT) == 0 {
            if self.pool.is_shared(frame) || self.pool.index(frame).is_none() {
                let copy = self.pool.allocate().ok_or(Error::NoMemory)?;
                self.memory.copy_frame(frame, copy);
                self.pool.release(frame);
                frame = copy;
            }
            self.replace(page, slot, leaf(frame, rights(entry), marks(entry) | KEPT));
        }
        if self.pool.share(frame) { Ok(frame) } else { Err(Error::NoMemory) }
    }

    /// The card does not use these frames any more.
    pub fn leave_from_card(&mut self, frames: &[u64]) {
        for &frame in frames {
            self.pool.release(frame);
        }
    }

    /// Map zero pages; see `map_later`.
    pub fn map_zero(&mut self, start: u64, end: u64, access: Access) -> Result<(), Error> {
        self.map_later(start, end, access, None)
    }

    /// Map the page-aligned range `[start, end)`, replacing what was there, with
    /// zeros or a file from this page on. No page is read or gets a frame before
    /// it is used. On failure nothing stays mapped in the range that this call
    /// had reached.
    pub fn map_later(
        &mut self, start: u64, end: u64, access: Access, file: Option<(u16, u64)>,
    ) -> Result<(), Error> {
        // As on Linux, a program may ask for more memory than is free now, but not
        // for more than there is.
        if access.write && end.saturating_sub(start) / PAGE > self.pool.count {
            return Err(Error::NoMemory);
        }
        self.map_with(start, end, access, file, FROM_FILE)
    }

    /// Map a file on the disk from this page on, so that all changes to it are seen. The
    /// program can never write to it. As long as nobody changes the file, its pages are
    /// read one by one. The caller has `show_contents` called when that ends.
    pub fn map_to_follow(&mut self, start: u64, end: u64, access: Access, file: (u16, u64)) -> Result<(), Error> {
        self.map_with(start, end, access, Some(file), FROM_FILE | NO_WRITE)
    }

    /// The contents of a file are in memory as a whole now. Replace the pages from
    /// `map_to_follow` that were read before.
    pub fn show_contents(&mut self, start: u64, end: u64, (file, first): (u16, u64)) {
        let mut page = start;
        while page < end {
            page = match self.slot(page) {
                Slot::Page(slot, entry) => {
                    let frame = self.memory.file_frame(file, first + (page - start) / PAGE);
                    if let Some(frame) = frame.filter(|_| entry & IN_FILE == 0 && follows_file(entry)) {
                        self.replace(page, slot, leaf(frame, rights(entry), BORROWED | NO_WRITE));
                        self.pool.borrowed.add(frame);
                        self.forget(entry);
                    }
                    page + PAGE
                }
                Slot::Area(_, _, size) | Slot::Hole(size) | Slot::Kernel(size) => (page & !(size - 1)) + size,
            };
        }
        self.memory.flush_all();
    }

    /// Pages from `map_to_follow` that were read before are read again when they are used.
    pub fn read_again(&mut self, start: u64, end: u64, (file, first): (u16, u64)) {
        let mut page = start;
        while page < end {
            page = match self.slot(page) {
                Slot::Page(slot, entry) => {
                    let place = first + (page - start) / PAGE;
                    if entry & IN_FILE == 0 && follows_file(entry) && place < MOST_PAGES {
                        self.pool.count_waiting(file.into(), 1);
                        let place = (u64::from(file) << PAGE_BITS | place) * PAGE;
                        self.replace(page, slot, leaf(place, rights(entry), FROM_FILE | NO_WRITE | IN_FILE));
                        self.forget(entry);
                    }
                    page + PAGE
                }
                Slot::Area(_, _, size) | Slot::Hole(size) | Slot::Kernel(size) => (page & !(size - 1)) + size,
            };
        }
        self.memory.flush_all();
    }

    /// As `map_later`, with these marks for pages of the file.
    fn map_with(
        &mut self, start: u64, end: u64, access: Access, file: Option<(u16, u64)>, marks: u64,
    ) -> Result<(), Error> {
        let tables = if file.is_some() { end.saturating_sub(start) / PAGE / 512 } else { 0 };
        if tables + SPARE_TABLES > self.pool.free {
            return Err(Error::NoMemory);
        }
        self.split(start)?;
        self.split(end)?;
        let mut page = start;
        while page < end {
            let index = (page - start) / PAGE;
            let (slot, covered) = match self.slot_or_area(page, if file.is_some() { 0 } else { end - page }) {
                Ok(found) => found,
                Err(error) => return Err(self.give_up(start, page, error)),
            };
            let entry = match file {
                None => leaf(0, access, 0),
                Some((file, first)) => match first.saturating_add(index) {
                    place if place < MOST_PAGES && usize::from(file) < MOST_FILES => {
                        self.pool.count_waiting(file.into(), 1);
                        let place = (u64::from(file) << PAGE_BITS | place) * PAGE;
                        leaf(place, access, marks | IN_FILE)
                    }
                    // No file is that long.
                    _ => leaf(0, access, marks),
                },
            };
            let old = self.memory.read(slot);
            self.replace_area(page, slot, entry, covered);
            self.forget(old);
            page += covered;
        }
        Ok(())
    }

    /// Unmap what a call has mapped before it failed.
    fn give_up(&mut self, start: u64, end: u64, error: Error) -> Error {
        // The call has made all the tables that this needs.
        let _ = self.unmap(start, end);
        error
    }

    /// Map the page-aligned range `[start, end)`, replacing what was there.
    /// `fill` puts the contents of page `n` into a zeroed frame. On failure
    /// nothing stays mapped in the range that this call had reached.
    pub fn map<F: FnMut(u64, u64) -> Result<(), i64>>(
        &mut self, start: u64, end: u64, access: Access, no_write: bool, mut fill: F,
    ) -> Result<(), Error> {
        let pages = end.saturating_sub(start) / PAGE;
        if pages + pages / 512 + SPARE_TABLES > self.pool.free {
            return Err(Error::NoMemory);
        }
        for index in 0..pages {
            let page = start + index * PAGE;
            let result = self.map_page(page, index, access, no_write, &mut fill);
            if let Err(error) = result {
                return Err(self.give_up(start, page, error));
            }
        }
        Ok(())
    }

    fn map_page<F: FnMut(u64, u64) -> Result<(), i64>>(
        &mut self, page: u64, index: u64, access: Access, no_write: bool, fill: &mut F,
    ) -> Result<(), Error> {
        let slot = self.slot_or_create(page)?;
        let frame = self.new_frame()?;
        if let Err(error) = fill(index, frame) {
            self.pool.release(frame);
            return Err(Error::Fill(error));
        }
        let marks = FROM_FILE | if no_write { NO_WRITE } else { 0 };
        let old = self.memory.read(slot);
        self.replace(page, slot, leaf(frame, access, marks));
        self.forget(old);
        Ok(())
    }

    fn replace(&mut self, page: u64, slot: u64, entry: u64) {
        self.replace_area(page, slot, entry, PAGE);
    }

    /// Change an entry that is for this many bytes.
    fn replace_area(&mut self, page: u64, slot: u64, entry: u64, size: u64) {
        let old = self.memory.read(slot);
        self.memory.write(slot, entry);
        // The processor does not remember entries that are not present.
        if old & PRESENT != 0 {
            self.memory.flush(page);
        }
        if let Some(sizes) = self.pool.known_sizes.find(self.root) {
            let pages = |entry| if is_user(entry, 1) { size / PAGE } else { 0 };
            let frames = |entry| u64::from(is_user(entry, 1) && frame_of(entry) != 0);
            sizes.mapped = sizes.mapped + pages(entry) - pages(old);
            sizes.present = sizes.present + frames(entry) - frames(old);
        }
    }

    /// How large the address space is.
    pub fn sizes(&mut self) -> Sizes {
        if let Some(sizes) = self.pool.known_sizes.find(self.root) {
            return *sizes;
        }
        let mut sizes = Sizes { root: self.root, ..Sizes::NONE };
        let mut from = 0;
        while let Some(region) = self.region(from) {
            sizes.mapped += (region.end - region.start) / PAGE;
            sizes.present += region.present;
            from = region.end;
        }
        self.pool.known_sizes.add(sizes);
        sizes
    }

    /// Unmap the page-aligned range. Holes in it are allowed. Without memory for
    /// the tables of an area that goes on beyond the range, nothing changes.
    pub fn unmap(&mut self, start: u64, end: u64) -> Result<(), Error> {
        self.split(start)?;
        self.split(end)?;
        let mut page = start;
        while page < end {
            page = match self.slot(page) {
                Slot::Page(slot, entry) => {
                    if entry != 0 {
                        self.replace(page, slot, 0);
                        self.forget(entry);
                    }
                    page + PAGE
                }
                Slot::Area(slot, _, size) => {
                    self.replace_area(page, slot, 0, size);
                    page + size
                }
                Slot::Hole(size) | Slot::Kernel(size) => (page & !(size - 1)) + size,
            };
        }
        Ok(())
    }

    /// Change the rights of the page-aligned range. As on Linux, pages before
    /// the one that fails keep their new rights.
    pub fn protect(&mut self, start: u64, end: u64, access: Access) -> Result<(), Error> {
        self.split(start)?;
        self.split(end)?;
        let mut page = start;
        while page < end {
            let entry = match self.slot(page) {
                Slot::Area(slot, _, size) => {
                    self.memory.write(slot, leaf(0, access, 0));
                    page += size;
                    continue;
                }
                Slot::Page(_, entry) if entry != 0 => entry,
                _ => return Err(Error::NotMapped),
            };
            if entry & NO_WRITE != 0 && access.write {
                return Err(Error::Denied);
            }
            let slot = self.slot_or_create(page)?;
            let mut new = leaf(entry & FRAME, access, marks(entry) | entry & (IN_FILE | KEPT));
            if access.write && entry & (SHARED | KEPT) == 0 && self.pool.is_shared(frame_of(entry)) {
                new = new & !WRITE | COPY;
            }
            self.replace(page, slot, new);
            page += PAGE;
        }
        Ok(())
    }

    /// Whether every page of the page-aligned range is mapped, with any rights.
    pub fn is_mapped(&self, start: u64, end: u64) -> bool {
        let mut page = start;
        while page < end {
            page = match self.slot(page) {
                Slot::Page(_, entry) if entry != 0 => page + PAGE,
                Slot::Area(_, _, size) => (page & !(size - 1)) + size,
                _ => return false,
            };
        }
        true
    }

    /// The first range of mapped pages at or after this one that have the same
    /// rights.
    pub fn region(&self, from: u64) -> Option<Region> {
        let mut page = from;
        let mut found: Option<Region> = None;
        // Where the entry of `page` is, if it is in the same table as the one before.
        // A browser has some 100,000 pages, and it asks about them all the time.
        let mut near = 0;
        while page < USER_END {
            let mut next = page + PAGE;
            let slot = match near % PAGE {
                0 => self.slot(page),
                _ => Slot::Page(near, self.memory.read(near)),
            };
            near = 0;
            let entry = match slot {
                // The kernel has pages of its own here as well.
                Slot::Page(at, entry) => {
                    near = at + 8;
                    if is_user(entry, 1) { entry } else { 0 }
                }
                Slot::Area(_, entry, size) => {
                    next = (page & !(size - 1)) + size;
                    entry
                }
                Slot::Hole(size) | Slot::Kernel(size) if found.is_none() => {
                    page = (page & !(size - 1)) + size;
                    continue;
                }
                _ => 0,
            };
            let (access, shared) = (rights(entry), marks(entry) & (BORROWED | SHARED) != 0 || follows_file(entry));
            match &mut found {
                None if entry == 0 => {}
                None => found = Some(Region { start: page, end: page, present: 0, access, shared }),
                Some(region) if entry == 0 || region.access != access || region.shared != shared => break,
                Some(_) => {}
            }
            page = next;
            if let Some(region) = &mut found {
                region.end = page;
                region.present += u64::from(frame_of(entry) != 0);
            }
        }
        found
    }

    fn is_present(&self, page: u64) -> bool {
        matches!(self.slot(page), Slot::Page(_, entry) if entry != 0 && frame_of(entry) != 0)
    }

    /// The rights of any mapped page, including a file-backed page.
    pub fn page_access(&self, page: u64) -> Option<Access> {
        Some(self.entry(page)).filter(|&entry| entry != 0).map(rights)
    }

    /// Whether a mapped page can never become writable.
    pub fn is_write_protected(&self, page: u64) -> bool {
        self.entry(page) & NO_WRITE != 0
    }

    /// The rights of a mapped page that started as zeros.
    pub fn zero_page_access(&self, page: u64) -> Option<Access> {
        let entry = self.entry(page);
        (entry != 0 && marks(entry) == 0).then(|| rights(entry))
    }

    /// Move `size` bytes of mappings, contents and rights included, to a range
    /// that does not overlap and whose old mappings go. On failure nothing has
    /// moved.
    pub fn relocate(&mut self, from: u64, to: u64, size: u64) -> Result<(), Error> {
        for offset in (0..size).step_by(PAGE as usize) {
            self.slot_or_create(to + offset)?;
            if self.entry(from + offset) != 0 {
                self.slot_or_create(from + offset)?;
            }
        }
        self.unmap(to, to + size)?;
        for offset in (0..size).step_by(PAGE as usize) {
            let Slot::Page(old, entry) = self.slot(from + offset) else { continue };
            let new = self.slot_or_create(to + offset)?;
            self.replace(from + offset, old, 0);
            self.replace(to + offset, new, entry);
        }
        Ok(())
    }

    /// Forget the contents of the pages that started as zeros, so that they
    /// are zero again. Other pages keep theirs. Returns whether the whole range
    /// is mapped.
    pub fn discard(&mut self, start: u64, end: u64) -> bool {
        let mut complete = true;
        let mut page = start;
        while page < end {
            page = match self.slot(page) {
                Slot::Page(slot, entry) => {
                    if entry == 0 {
                        complete = false;
                    } else if marks(entry) == 0 && frame_of(entry) != 0 {
                        self.replace(page, slot, leaf(0, rights(entry), 0));
                        self.forget(entry);
                    }
                    page + PAGE
                }
                Slot::Area(_, _, size) => (page & !(size - 1)) + size,
                Slot::Hole(size) | Slot::Kernel(size) => {
                    complete = false;
                    (page & !(size - 1)) + size
                }
            };
        }
        complete
    }
}

/// Whether an entry above the last level is that of every page below it.
const fn is_area(entry: u64) -> bool {
    entry & (PRESENT | MAPPED) == MAPPED
}

/// Whether an entry belongs to the process. The other entries are the
/// kernel's own mappings, which every process root holds.
const fn is_user(entry: u64, level: u32) -> bool {
    if level == 1 {
        entry & USER != 0 || (entry & PRESENT == 0 && entry & MAPPED != 0)
    } else {
        is_area(entry) || entry & (PRESENT | USER) == PRESENT | USER && !(entry & LARGE != 0 && level < 4)
    }
}

impl<M: Memory> AddressSpace<'_, M> {
    /// Copy the whole address space and return the new root. Kernel mappings are
    /// shared, and so are the frames until one side writes to them.
    pub fn duplicate(&mut self) -> Result<u64, Error> {
        let copy = self.copy_table(self.root, self.levels);
        // The process cannot write to its shared frames any more either.
        self.memory.flush_all();
        copy
    }

    fn copy_table(&mut self, table: u64, level: u32) -> Result<u64, Error> {
        let copy = self.new_frame()?;
        for offset in (0..PAGE).step_by(8) {
            let entry = self.memory.read(table + offset);
            match self.copy_entry(entry, level) {
                Ok(0) => {}
                Ok(new) => {
                    if level == 1 && new & COPY != 0 && frame_of(new) == frame_of(entry) {
                        self.memory.write(table + offset, new);
                    }
                    self.memory.write(copy + offset, new);
                }
                Err(error) => {
                    self.free_table(copy, level);
                    return Err(error);
                }
            }
        }
        Ok(copy)
    }

    fn copy_entry(&mut self, entry: u64, level: u32) -> Result<u64, Error> {
        let from = entry & FRAME;
        if !is_user(entry, level) {
            return Ok(entry);
        }
        if level == 1 && entry & IN_FILE != 0 {
            self.pool.count_waiting(place_in_file(entry).0, 1);
            return Ok(entry);
        }
        if from == 0 {
            return Ok(entry);
        }
        if level == 1 && entry & BORROWED != 0 {
            if entry & FOR_CARD == 0 {
                self.pool.borrowed.add(from);
            }
            return Ok(entry);
        }
        if level == 1 && entry & SHARED != 0 {
            return if self.pool.share(from) { Ok(entry) } else { Err(Error::NoMemory) };
        }
        if level == 1 && entry & KEPT == 0 && self.pool.share(from) {
            return Ok(if entry & WRITE != 0 { entry & !WRITE | COPY } else { entry });
        }
        let to = if level == 1 {
            let frame = self.pool.allocate().ok_or(Error::NoMemory)?;
            self.memory.copy_frame(from, frame);
            frame
        } else {
            self.copy_table(from, level - 1)?
        };
        Ok(entry & !(FRAME | if level == 1 { KEPT } else { 0 }) | to)
    }

    /// Take the kernel's mappings below `end` out of a root, except those of `kept`.
    pub fn remove_kernel_part(&mut self, end: u64, kept: &core::ops::Range<u64>) {
        self.remove_from_table(self.root, self.levels, 0, end, kept);
        self.memory.flush_all();
    }

    fn remove_from_table(&mut self, table: u64, level: u32, base: u64, end: u64, kept: &core::ops::Range<u64>) {
        let size = 1 << level_shift(level);
        for index in 0..512 {
            let (at, start) = (table + index * 8, base + index * size);
            if start >= end {
                return;
            }
            let entry = self.memory.read(at);
            if entry & PRESENT == 0 || level == 1 && is_user(entry, 1) {
                continue;
            }
            if level > 1 && (level > 3 || entry & LARGE == 0) {
                self.remove_from_table(entry & FRAME, level - 1, start, end, kept);
            } else if start + size <= kept.start || start >= kept.end {
                self.memory.write(at, 0);
            }
        }
    }

    /// A new root with the kernel's mappings and an empty user part.
    pub fn without_user_pages(&mut self) -> Result<u64, Error> {
        match self.copy_kernel_part(self.root, self.levels)? {
            0 => self.new_frame(),
            root => Ok(root),
        }
    }

    /// Copy a table without the process's pages, or return zero if nothing
    /// else is in it.
    fn copy_kernel_part(&mut self, table: u64, level: u32) -> Result<u64, Error> {
        let mut copy = 0;
        for offset in (0..PAGE).step_by(8) {
            let entry = self.memory.read(table + offset);
            let kept = if !is_user(entry, level) {
                Ok(entry)
            } else if level == 1 || is_area(entry) {
                Ok(0)
            } else {
                self.copy_kernel_part(entry & FRAME, level - 1)
                    .map(|part| if part == 0 { 0 } else { entry & !FRAME | part })
            };
            let kept = match kept {
                Ok(0) => continue,
                Ok(kept) if copy == 0 => self.new_frame().map(|frame| {
                    copy = frame;
                    kept
                }).inspect_err(|_| self.free_entry(kept, level)),
                kept => kept,
            };
            match kept {
                Ok(kept) => self.memory.write(copy + offset, kept),
                Err(error) => {
                    if copy != 0 {
                        self.free_table(copy, level);
                    }
                    return Err(error);
                }
            }
        }
        Ok(copy)
    }

    /// Free the process's pages but keep the root and its tables.
    pub fn empty(&mut self, root: u64) {
        self.pool.known_sizes.forget(root);
        self.empty_table(root, self.levels);
    }

    fn empty_table(&mut self, table: u64, level: u32) {
        for offset in (0..PAGE).step_by(8) {
            let entry = self.memory.read(table + offset);
            if !is_user(entry, level) {
                continue;
            }
            if level == 1 || is_area(entry) {
                self.memory.write(table + offset, 0);
                self.forget(entry);
            } else {
                self.empty_table(entry & FRAME, level - 1);
            }
        }
    }

    /// Free an address space that no processor uses any more, with its root.
    pub fn free(&mut self, root: u64) {
        self.pool.known_sizes.forget(root);
        self.free_table(root, self.levels);
    }

    fn free_table(&mut self, table: u64, level: u32) {
        for offset in (0..PAGE).step_by(8) {
            let entry = self.memory.read(table + offset);
            self.free_entry(entry, level);
        }
        self.pool.release(table);
    }

    /// Free what an entry of a table at `level` leads to.
    fn free_entry(&mut self, entry: u64, level: u32) {
        if !is_user(entry, level) {
            return;
        }
        if level == 1 || is_area(entry) {
            self.forget(entry);
        } else {
            self.free_table(entry & FRAME, level - 1);
        }
    }

    /// Let every mapping of the physical range `old` show the one of the same
    /// length from `new` on. `left` is how many pages are still to be found, and
    /// the search ends with the last one. The ranges may overlap, so each address
    /// space must have its turn only once.
    pub fn move_borrowed(&mut self, old: &core::ops::Range<u64>, new: u64, left: &mut u64) {
        self.move_in_table(self.root, self.levels, old, new, left);
        self.memory.flush_all();
    }

    fn move_in_table(&mut self, table: u64, level: u32, old: &core::ops::Range<u64>, new: u64, left: &mut u64) {
        for slot in (table..table + PAGE).step_by(8) {
            if *left == 0 {
                return;
            }
            let entry = self.memory.read(slot);
            if !is_user(entry, level) || level != 1 && is_area(entry) {
                continue;
            }
            let from = entry & FRAME;
            if level != 1 {
                self.move_in_table(from, level - 1, old, new, left);
            } else if entry & (BORROWED | IN_FILE) == BORROWED && old.contains(&from) {
                let to = from - old.start + new;
                self.memory.write(slot, entry & !FRAME | to);
                self.pool.borrowed.remove(from);
                self.pool.borrowed.add(to);
                *left -= 1;
            }
        }
    }

    /// A page of zeros that no program has.
    pub fn new_page(&mut self) -> Option<u64> {
        self.new_frame().ok()
    }

    fn new_frame(&mut self) -> Result<u64, Error> {
        let frame = self.pool.allocate().ok_or(Error::NoMemory)?;
        self.memory.zero_frame(frame);
        Ok(frame)
    }

    /// The physical address behind a writable user address.
    fn writable_physical(&mut self, address: u64) -> Option<u64> {
        if !self.accessible(address, 1, true) {
            return None;
        }
        let Slot::Page(_, entry) = self.slot(address) else { return None };
        // The kernel does not reach the memory of a graphics card.
        if entry & FOR_CARD != 0 || self.pool.borrowed.window_part(entry & FRAME).is_some() {
            return None;
        }
        Some((entry & FRAME) + address % PAGE)
    }
}

#[cfg(target_os = "none")]
pub mod kernel {
    //! The live process root, reached through the direct map.

    use super::*;
    use crate::mm::allocator_claim::page_allocator_allocate;
    use crate::mm::allocator_mapping::page_allocator_mapping_resolve_direct_alias;
    use crate::process::processors::kernel as processors;
    use core::arch::asm;

    /// 16 GiB, the memory of the target machine. Less is taken until a free range
    /// is that large.
    const LARGEST_POOL: u64 = 1 << 22;
    const SMALLEST_POOL: u64 = 256;
    const OWNER_USER_IMAGE: u32 = crate::elf64::initial_stack::PAGE_OWNER_USER_IMAGE;

    static mut POOL: FramePool = FramePool::EMPTY;
    /// Virtual minus physical address in the direct map.
    static mut DIRECT_OFFSET: u64 = 0;

    use crate::mm::paging_smp_lock::{paging_global_lock_release, paging_global_lock_try_acquire};

    pub struct DirectMap {
        offset: u64,
    }

    impl DirectMap {
        /// Where the kernel sees `physical`.
        pub fn alias(&self, physical: u64) -> u64 {
            physical.wrapping_add(self.offset)
        }
    }

    impl Memory for DirectMap {
        fn read(&self, physical: u64) -> u64 {
            // SAFETY: only entries of the live page tables are read. They are
            // allocator memory, which every process root maps directly.
            unsafe { (self.alias(physical) as *const u64).read_volatile() }
        }
        fn write(&mut self, physical: u64, value: u64) {
            processors::note(self.read(physical), value);
            // SAFETY: as for `read`; system calls run one at a time.
            unsafe { (self.alias(physical) as *mut u64).write_volatile(value) }
        }
        fn zero_frame(&mut self, frame: u64) {
            // SAFETY: a frame of the pool that nothing else uses yet.
            unsafe { (self.alias(frame) as *mut u8).write_bytes(0, PAGE as usize) }
        }
        fn copy_frame(&mut self, from: u64, to: u64) {
            // SAFETY: `from` is mapped by the running process, `to` is a new
            // frame of the pool, and the direct map covers both.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    self.alias(from) as *const u8, self.alias(to) as *mut u8, PAGE as usize,
                );
            }
        }
        fn flush(&mut self, virtual_address: u64) {
            // SAFETY: drops one translation. Processors with others were told
            // when the entry changed.
            unsafe { asm!("invlpg [{}]", in(reg) virtual_address, options(nostack, preserves_flags)) }
        }
        fn flush_all(&mut self) {
            // SAFETY: loads the same root again, which drops its translations.
            unsafe { asm!("mov {0}, cr3", "mov cr3, {0}", out(reg) _, options(nostack, preserves_flags)) }
        }
        fn read_file(&mut self, file: u16, page: u64, frame: u64, patience: Patience) -> Option<Result<(), i64>> {
            // SAFETY: the frame is a new one, seen through the direct map, and an
            // entry of a page table keeps the file known.
            unsafe { crate::syscall::read_ext4::read_page(file, page, self.alias(frame), patience) }
        }
        fn file_frame(&self, file: u16, page: u64) -> Option<u64> {
            crate::syscall::ext4_user::contents_frame(file, page)
        }
    }

    pub type ProcessSpace = AddressSpace<'static, DirectMap>;

    /// The address space of the process making the current system call.
    ///
    /// # Safety
    /// The process root is live, `prepare` has succeeded, and no other value
    /// from this function is in use.
    unsafe fn current() -> ProcessSpace {
        let (cr3, cr4): (u64, u64);
        // SAFETY: reads control registers at CPL0.
        unsafe {
            asm!("mov {}, cr3", "mov {}, cr4", out(reg) cr3, out(reg) cr4,
                options(nomem, nostack, preserves_flags));
        }
        // SAFETY: resident statics; the caller has them to itself.
        let (offset, pool) = unsafe {
            ((address!(DIRECT_OFFSET, *const u64)).read_volatile(),
                &mut *(address!(POOL, *mut FramePool)))
        };
        AddressSpace {
            memory: DirectMap { offset }, pool, root: cr3 & FRAME,
            levels: if cr4 & (1 << 12) != 0 { 5 } else { 4 },
        }
    }

    /// Run `operation` on the calling process's address space.
    pub fn with_current<R>(operation: impl FnOnce(&mut ProcessSpace) -> R) -> R {
        // SAFETY: system calls run one at a time on the process root, and
        // both loaders call `prepare` before a process starts.
        let mut space = unsafe { current() };
        operation(&mut space)
    }

    /// Whether the process may read, or write, the whole range.
    pub fn accessible(address: u64, length: u64, write: bool) -> bool {
        with_current(|space| space.accessible(address, length, write))
    }

    /// Whether these whole pages of the running process are mapped, with any
    /// rights and whether they have frames or not.
    pub fn is_mapped(start: u64, length: u64) -> bool {
        start.checked_add(length).is_some_and(|end| end <= USER_END)
            && with_current(|space| space.is_mapped(start, start + length))
    }

    /// Whether a page of the running process has a frame.
    pub fn is_present(page: u64) -> bool {
        with_current(|space| space.is_present(page))
    }

    /// The running process used this address, but its page is not present or
    /// cannot be written to.
    pub fn provide(address: u64, write: bool, execute: bool) -> Outcome {
        with_current(|space| space.provide_within(address, write, execute, Patience::Retry))
    }

    /// Whether a page that some process has not read yet belongs to this file.
    pub fn waits_for(file: u16) -> bool {
        with_current(|space| space.pool.waits_for(file))
    }

    /// Where the kernel sees a frame of the pool.
    pub fn alias(physical: u64) -> u64 {
        with_current(|space| space.memory.alias(physical))
    }

    /// Convert a kernel direct-map alias to a physical address without
    /// borrowing the current process's frame pool.
    pub fn physical(alias: u64) -> Option<u64> {
        let offset = unsafe { (address!(DIRECT_OFFSET, *const u64)).read_volatile() };
        alias.checked_sub(offset)
    }

    /// Whether a process maps any part of this physical range, which belongs to
    /// a file or picture.
    pub fn is_borrowed(start: u64, end: u64) -> bool {
        with_current(|space| space.pool.borrowed.is_mapped(start, end))
    }

    /// Programs can map the memory of the graphics card from this physical address on.
    pub fn set_window(start: u64) {
        with_current(|space| space.pool.borrowed.window = start);
    }

    /// Whether a process maps any part of this range of the graphics card's memory.
    pub fn is_window_mapped(start: u64, end: u64) -> bool {
        with_current(|space| space.pool.borrowed.is_window_mapped(start, end))
    }

    /// The contents of a file have moved from the physical range `old` to one from
    /// `new` on. `roots` has every address space once.
    pub fn move_borrowed(old: core::ops::Range<u64>, new: u64, roots: impl Iterator<Item = u64>) {
        let mut left = with_current(|space| space.pool.borrowed.count(old.start, old.end)).unwrap_or(u64::MAX);
        for root in roots {
            if left == 0 {
                return;
            }
            processors::pause(root);
            with_current(|space| {
                space.root = root;
                space.move_borrowed(&old, new, &mut left);
            });
        }
    }

    /// `AddressSpace::show_contents` for the address space with this root.
    pub fn show_contents(root: u64, part: core::ops::Range<u64>, file: (u16, u64)) {
        processors::pause(root);
        with_current(|space| {
            space.root = root;
            space.show_contents(part.start, part.end, file);
        });
    }

    /// `AddressSpace::read_again` for the address space with this root.
    pub fn read_again(root: u64, part: core::ops::Range<u64>, file: (u16, u64)) {
        processors::pause(root);
        with_current(|space| {
            space.root = root;
            space.read_again(part.start, part.end, file);
        });
    }

    /// A zeroed frame of the pool, or zero when it is empty.
    pub fn zero_frame() -> u64 {
        with_current(|space| space.new_frame()).unwrap_or(0)
    }

    /// Copy one frame that the kernel owns to another.
    pub fn copy_frame(from: u64, to: u64) {
        with_current(|space| space.memory.copy_frame(from, to));
    }

    /// Copy a part of the memory of the process with this root, as far as the
    /// process could read it. Returns the number of bytes.
    pub fn read(root: u64, address: u64, output: &mut [u8]) -> usize {
        with_current(|space| {
            space.root = root;
            let mut done = 0;
            while let Some(rest) = output.get_mut(done..).filter(|rest| !rest.is_empty()) {
                let from = address.saturating_add(done as u64);
                if from >= USER_END || !space.accessible(from, 1, false) {
                    break;
                }
                let Slot::Page(_, entry) = space.slot(from) else { break };
                if entry & FOR_CARD != 0 || space.pool.borrowed.window_part(entry & FRAME).is_some() {
                    break;
                }
                let at = from % PAGE;
                let count = rest.len().min((PAGE - at) as usize);
                let source = space.memory.alias(entry & FRAME) + at;
                // SAFETY: the frame of a present page, seen through the direct
                // map, and no more than the rest of it.
                unsafe { core::ptr::copy_nonoverlapping(source as *const u8, rest.as_mut_ptr(), count) };
                done += count;
            }
            done
        })
    }

    pub fn free_pages() -> u64 {
        with_current(|space| space.pool.free_count())
    }

    pub fn free_frame(frame: u64) {
        with_current(|space| space.pool.release(frame));
    }

    /// Copy the running process's address space; the result is its root.
    pub fn copy_space() -> Option<u64> {
        with_current(|space| space.duplicate()).ok()
    }

    /// Free an address space that is not the current one.
    pub fn free_space(root: u64) {
        with_current(|space| space.free(root));
    }

    /// The name of an aligned word that the running process may read. Memory that
    /// processes share has the same name in each of them. Other memory can move
    /// to a new frame, so its name says which process and where.
    pub fn word(address: u64) -> Option<Word> {
        with_current(|space| {
            if address % 4 != 0 || !space.accessible(address, 4, false) {
                return None;
            }
            match space.slot(address) {
                Slot::Page(_, entry) if entry & (BORROWED | SHARED) != 0 => Some((0, (entry & FRAME) + address % PAGE)),
                _ => Some((space.root, address)),
            }
        })
    }

    /// Store a word in another process's memory if the process could.
    pub fn write_word(root: u64, address: u64, value: u32) {
        processors::pause(root);
        with_current(|space| {
            space.root = root;
            if address % 4 != 0 {
                return;
            }
            if let Some(physical) = space.writable_physical(address) {
                // SAFETY: an aligned word in a page of that process, which
                // is not running. The direct map covers it.
                unsafe { (space.memory.alias(physical) as *mut u32).write_volatile(value) };
            }
        });
    }

    pub fn current_root() -> u64 {
        let cr3: u64;
        // SAFETY: reads a control register at CPL0.
        unsafe { asm!("mov {}, cr3", out(reg) cr3, options(nomem, nostack, preserves_flags)) };
        cr3 & FRAME
    }

    /// Free the user pages of the first process's root, which stays.
    pub fn empty_space(root: u64) {
        with_current(|space| space.empty(root));
    }

    /// Leave programs all addresses except those of the kernel image. The firmware's memory,
    /// the screen and the processors' start page are only in the kernel's own page tables.
    pub fn leave_addresses_to_programs(root: u64) {
        extern "C" {
            static __kernel_header_start: u8;
            static __bss_end: u8;
        }
        with_current(|space| {
            space.root = root;
            space.remove_kernel_part(USER_END, &(address!(__kernel_header_start)..address!(__bss_end)));
        });
    }

    /// Switch to another page-table root.
    ///
    /// # Safety
    /// The root maps the kernel, its stack and its data like the current one.
    pub unsafe fn set_root(root: u64) {
        if root != current_root() {
            // SAFETY: guaranteed by the caller. This also drops the old
            // root's translations.
            unsafe { asm!("mov cr3, {}", in(reg) root, options(nostack, preserves_flags)) };
        }
    }

    /// Room for four pictures of 1920 by 1080 pixels, halved until the machine
    /// has a free range that large.
    const SCREEN_FRAMES: u64 = 4 * 2025;
    const SMALLEST_SCREEN: u64 = 1000;

    /// Take the memory for pictures from the page allocator. Without it,
    /// programs find no screen.
    ///
    /// # Safety
    /// As for `prepare`.
    unsafe fn prepare_screen(allocator: u64, alias_context: u64) {
        let mut frames = SCREEN_FRAMES;
        while frames >= SMALLEST_SCREEN {
            if let Some(base) = reserve(allocator, frames) {
                // SAFETY: checks the new range against the caller's records.
                let alias = unsafe { page_allocator_mapping_resolve_direct_alias(base, frames, alias_context) };
                if alias != 0 {
                    crate::syscall::screen::kernel::give_memory(base, alias, frames * PAGE);
                }
                return;
            }
            frames /= 2;
        }
    }

    const SMALLEST_CACHE: u64 = 256;

    /// Take the memory for a larger cache of disk blocks. Without it, the
    /// small one in the kernel image stays in use.
    ///
    /// # Safety
    /// As for `prepare`.
    unsafe fn prepare_disk_cache(allocator: u64, alias_context: u64) {
        use crate::bus::nvme::kernel::{cache_pages, give_cache_memory, CACHE_BLOCKS};
        // SAFETY: the caller's live record.
        let most = unsafe { (&raw const (*(allocator as *const crate::mm::records::PageAllocatorInfo)).total_pages).read() } / 8;
        let mut blocks = CACHE_BLOCKS;
        while blocks > most {
            blocks /= 2;
        }
        while blocks >= SMALLEST_CACHE {
            if let Some(base) = reserve(allocator, cache_pages(blocks)) {
                // SAFETY: checks the new range against the caller's records.
                let alias = unsafe { page_allocator_mapping_resolve_direct_alias(base, cache_pages(blocks), alias_context) };
                if alias != 0 {
                    // SAFETY: every root has the direct map, and the range is new.
                    // No process runs, so there is no read either.
                    unsafe { give_cache_memory(alias, blocks) };
                }
                return;
            }
            blocks /= 2;
        }
    }

    /// Take the memory in which saves to the disk are put together. Without it,
    /// nothing can be saved.
    ///
    /// # Safety
    /// As for `prepare`.
    unsafe fn prepare_disk_writer(allocator: u64, alias_context: u64) {
        use crate::fs::ext4_writeback::{give_memory, MEMORY_BYTES};
        let frames = (MEMORY_BYTES as u64).div_ceil(PAGE);
        let Some(base) = reserve(allocator, frames) else { return };
        // SAFETY: checks the new range against the caller's records.
        let alias = unsafe { page_allocator_mapping_resolve_direct_alias(base, frames, alias_context) };
        if alias != 0 {
            // SAFETY: every root has the direct map, and the range is new.
            unsafe { give_memory(alias) };
        }
    }

    /// Take the memory for what is in pipes. With less of it, fewer can exist.
    ///
    /// # Safety
    /// As for `prepare`.
    unsafe fn prepare_pipes(allocator: u64, alias_context: u64) {
        use crate::syscall::{fd_table::PIPE_CAPACITY, pipe_io::{give_memory, RINGS_BYTES}};
        let mut frames = RINGS_BYTES as u64 / PAGE;
        while frames >= u64::from(PIPE_CAPACITY) / PAGE {
            if let Some(base) = reserve(allocator, frames) {
                // SAFETY: checks the new range against the caller's records.
                let alias = unsafe { page_allocator_mapping_resolve_direct_alias(base, frames, alias_context) };
                if alias != 0 {
                    // SAFETY: every root has the direct map, and the range is new.
                    unsafe { give_memory(alias, frames * PAGE) };
                }
                return;
            }
            frames /= 2;
        }
    }

    /// Take the memory that the other processors need to run programs. Without it, only the
    /// first one does.
    ///
    /// # Safety
    /// As for `prepare`.
    unsafe fn prepare_processors(allocator: u64, alias_context: u64) {
        let frames = processors::MEMORY_BYTES / PAGE;
        let Some(base) = reserve(allocator, frames) else { return };
        // SAFETY: checks the new range against the caller's records.
        let alias = unsafe { page_allocator_mapping_resolve_direct_alias(base, frames, alias_context) };
        if alias != 0 {
            processors::give_memory(alias);
        }
    }

    fn reserve(allocator: u64, frames: u64) -> Option<u64> {
        let mut base = 0u64;
        let flags: u64;
        // SAFETY: the caller's interrupt flag is saved and restored, and the
        // paging lock is held only around the allocation.
        let allocated = unsafe {
            asm!("pushfq", "pop {}", "cli", out(reg) flags);
            let locked = paging_global_lock_try_acquire() != 0;
            let success = locked
                && page_allocator_allocate(allocator, frames, 1, OWNER_USER_IMAGE, &raw mut base as u64) == 1;
            if locked {
                paging_global_lock_release();
            }
            asm!("push {}", "popfq", in(reg) flags);
            success
        };
        (allocated && base != 0).then_some(base)
    }

    /// Get the pool ready for a new process: take its frames from the page
    /// allocator once, and free those of the process before.
    ///
    /// # Safety
    /// `allocator` and `alias_context` are the kernel's live records, no
    /// process is running, and no root of an earlier process is used again.
    pub unsafe fn prepare(allocator: u64, alias_context: u64) -> bool {
        // SAFETY: only the boot processor runs, outside any system call.
        let pool = unsafe { &mut *(address!(POOL, *mut FramePool)) };
        if pool.is_assigned() {
            pool.release_all();
            return true;
        }
        // Programs get what the kernel's own uses leave.
        // SAFETY: forwarded caller contract.
        unsafe {
            crate::boot_screen::log::kernel::keep_root(current_root());
            prepare_screen(allocator, alias_context);
            prepare_disk_cache(allocator, alias_context);
            prepare_disk_writer(allocator, alias_context);
            prepare_pipes(allocator, alias_context);
            prepare_processors(allocator, alias_context);
        }
        let mut frames = LARGEST_POOL;
        while frames >= SMALLEST_POOL {
            if let Some(base) = reserve(allocator, frames) {
                // SAFETY: checks the new range against the caller's records.
                let alias = unsafe { page_allocator_mapping_resolve_direct_alias(base, frames, alias_context) };
                if alias == 0 {
                    return false;
                }
                // SAFETY: as for `pool`.
                unsafe { (address!(DIRECT_OFFSET, *mut u64)).write_volatile(alias.wrapping_sub(base)) };
                // The first frames keep the records about the others.
                let words = frames.div_ceil(64);
                let records = (words * 8 + frames * 2).div_ceil(PAGE);
                // SAFETY: every root has the direct map, the range is new, and any
                // contents are numbers. Both parts fit into the records' frames.
                let (used, shares) = unsafe {
                    (core::slice::from_raw_parts_mut(alias as *mut u64, words as usize),
                        core::slice::from_raw_parts_mut((alias + words * 8) as *mut u16, (frames - records) as usize))
                };
                pool.assign(base + records * PAGE, used, shares);
                return true;
            }
            frames -= frames / 32;
        }
        false
    }
}

/// The tests have no page tables. Pointers are their own addresses.
#[cfg(not(target_os = "none"))]
pub mod kernel {
    pub fn physical(alias: u64) -> Option<u64> {
        Some(alias)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::vec;
    use std::vec::Vec;

    /// Sparse physical memory that records flushed addresses.
    #[derive(Default)]
    pub(crate) struct Fake {
        pub words: HashMap<u64, u64>,
        pub flushed: Vec<u64>,
        /// The pages that were read from files.
        pub reads: Vec<(u16, u64)>,
        pub read_error: Option<i64>,
        /// Only the patient get what is in a file.
        pub is_slow: bool,
        /// The files from this physical address on are in memory.
        pub contents: Option<u64>,
    }

    impl Memory for Fake {
        fn read(&self, physical: u64) -> u64 {
            self.words.get(&physical).copied().unwrap_or(0)
        }
        fn write(&mut self, physical: u64, value: u64) {
            self.words.insert(physical, value);
        }
        fn zero_frame(&mut self, frame: u64) {
            self.words.retain(|&at, _| at & !(PAGE - 1) != frame);
        }
        fn copy_frame(&mut self, from: u64, to: u64) {
            self.zero_frame(to);
            for offset in (0..PAGE).step_by(8) {
                let value = self.read(from + offset);
                if value != 0 {
                    self.write(to + offset, value);
                }
            }
        }
        fn flush(&mut self, virtual_address: u64) {
            self.flushed.push(virtual_address);
        }
        fn flush_all(&mut self) {}
        fn read_file(&mut self, file: u16, page: u64, frame: u64, patience: Patience) -> Option<Result<(), i64>> {
            if let Some(error) = self.read_error {
                return Some(Err(error));
            }
            if self.is_slow && patience != Patience::Wait {
                return None;
            }
            self.reads.push((file, page));
            self.write(frame, page + 100);
            Some(Ok(()))
        }
        fn file_frame(&self, _file: u16, page: u64) -> Option<u64> {
            self.contents.map(|start| start + page * PAGE)
        }
    }

    pub(crate) type Space<'a> = AddressSpace<'a, Fake>;
    pub(crate) const ROOT: u64 = 0x9000;
    pub(crate) const FRAME_MASK: u64 = super::FRAME;
    pub(crate) const BORROWED_FLAG: u64 = super::BORROWED;
    const POOL: u64 = 0x10_0000;
    const AT: u64 = 0x7000_0000_0000;
    pub(crate) const RW: Access = Access { read: true, write: true, execute: false };
    const R: Access = Access { read: true, write: false, execute: false };
    const RX: Access = Access { read: true, write: false, execute: true };
    /// Map zero pages that have their frames.
    fn map_used(space: &mut Space<'_>, start: u64, end: u64, access: Access) {
        space.map_zero(start, end, access).unwrap();
        assert!(space.accessible(start, end - start, access.write));
    }

    const NONE: Access = Access { read: false, write: false, execute: false };

    pub(crate) fn pool() -> FramePool {
        let mut pool = FramePool::EMPTY;
        pool.assign(POOL, Vec::leak(vec![0; 2]), Vec::leak(vec![0; 100]));
        pool
    }

    pub(crate) fn space(pool: &mut FramePool) -> Space<'_> {
        AddressSpace { memory: Fake::default(), pool, root: ROOT, levels: 4 }
    }

    pub(crate) fn entry(space: &Space<'_>, address: u64) -> u64 {
        match space.any_slot(address) {
            Slot::Page(_, entry) => entry,
            _ => 0,
        }
    }

    #[test]
    fn a_program_cannot_touch_the_mappings_of_the_kernel() {
        let mut pool = pool();
        let mut space = space(&mut pool);
        map_used(&mut space, AT, AT + PAGE, RW);
        let Slot::Page(slot, _) = space.slot(AT) else { panic!() };
        // One page after a free one.
        let (page, own) = (AT + 2 * PAGE, 0x6000 | PRESENT | WRITE);
        space.memory.write(slot + 16, own);
        let end = page + PAGE;

        assert!(matches!(space.map_zero(page, end, RW), Err(Error::NoMemory)));
        assert!(matches!(space.map_later(page, end, R, Some((3, 9))), Err(Error::NoMemory)));
        assert!(matches!(space.map(page, end, RW, false, |_, _| Ok(())), Err(Error::NoMemory)));
        assert!(matches!(space.map_borrowed(page, end, 0x9000, RW, false), Err(Error::NoMemory)));
        assert!(matches!(space.relocate(AT, page, PAGE), Err(Error::NoMemory)));
        assert!(matches!(space.protect(page, end, RW), Err(Error::NotMapped)));
        assert!(!space.is_mapped(page, end) && !space.is_free(page, end) && !space.is_present(page));
        assert_eq!((space.page_access(page), space.zero_page_access(page)), (None, None));
        assert!(!space.accessible(page, 1, false) && !space.discard(page, end));
        assert_eq!(space.provide(page, false, false), Outcome::Denied);
        // What lies before it goes, and the free page between stays usable.
        space.unmap(AT, end + PAGE).unwrap();
        assert_eq!(space.memory.read(slot + 16), own);
        assert_eq!(space.find_free(2 * PAGE, AT, end + PAGE), Some(AT));
        assert_eq!(space.find_free(3 * PAGE, AT, end + PAGE), None);
        // A mapping across it leaves nothing behind.
        assert!(space.map_zero(AT, end + PAGE, RW).is_err());
        assert!(space.is_free(AT, page) && space.is_free(end, end + PAGE));
        assert_eq!(space.memory.read(slot + 16), own);
    }

    #[test]
    fn a_program_gets_the_addresses_that_only_the_kernel_itself_needs() {
        let mut pool = pool();
        let mut space = space(&mut pool);
        map_used(&mut space, AT, AT + PAGE, RW);
        let Slot::Page(slot, user) = space.slot(AT) else { panic!() };
        for index in 1..5 {
            space.memory.write(slot + index * 8, 0x6000 | PRESENT | WRITE);
        }
        // The upper half stays.
        space.memory.write(ROOT + 511 * 8, 0x5000 | PRESENT | WRITE);
        space.remove_kernel_part(USER_END, &(AT + 2 * PAGE..AT + 4 * PAGE));
        assert_eq!(space.memory.read(slot), user);
        let left = [1, 2, 3, 4].map(|index| space.memory.read(slot + index * 8) != 0);
        assert_eq!(left, [false, true, true, false]);
        assert_eq!(space.memory.read(ROOT + 511 * 8), 0x5000 | PRESENT | WRITE);
    }

    #[test]
    fn a_copied_address_space_shares_frames_until_one_side_writes() {
        let mut pool = pool();
        let mut space = space(&mut pool);
        // A kernel table at the top level, and a kernel page next to a user one.
        space.memory.write(ROOT + 511 * 8, 0x5000 | PRESENT | WRITE);
        map_used(&mut space, AT, AT + 2 * PAGE, RW);
        space.protect(AT + PAGE, AT + 2 * PAGE, NONE).unwrap();
        let Slot::Page(slot, _) = space.slot(AT) else { panic!() };
        let kernel_page = 0x6000 | PRESENT | WRITE | MAPPED;
        space.memory.write(slot + 16, kernel_page);
        space.map_zero(AT + 3 * PAGE, AT + 4 * PAGE, RW).unwrap();
        space.map_later(AT + 4 * PAGE, AT + 5 * PAGE, R, Some((3, 9))).unwrap();
        let pages = [0, 1, 3, 4].map(|index| AT + index * PAGE);
        let frame = entry(&space, AT) & FRAME;
        space.memory.write(frame + 8, 77);
        let free = space.pool.free;

        let root = space.duplicate().unwrap();
        // Only the four tables are new.
        assert_eq!(space.pool.free, free - 4);
        let shared = pages.map(|page| entry(&space, page));
        assert_eq!(shared[0], leaf(frame, RW, 0) & !WRITE | COPY);
        assert_eq!(space.page_access(AT), Some(RW));
        let original = core::mem::replace(&mut space.root, root);
        assert_eq!(pages.map(|page| entry(&space, page)), shared);
        assert_eq!(entry(&space, AT + 2 * PAGE), kernel_page);
        assert_eq!(space.memory.read(root + 511 * 8), 0x5000 | PRESENT | WRITE);

        // Reading needs no copy, writing does.
        assert!(space.accessible(AT, PAGE, false));
        assert_eq!(entry(&space, AT), shared[0]);
        let physical = space.writable_physical(AT + 9).unwrap();
        assert_ne!(physical, frame + 9);
        assert_eq!(space.memory.read(physical - 1), 77);
        space.memory.write(physical - 1, 78);
        assert_eq!(space.writable_physical(AT + PAGE), None);
        // New rights do not make a shared frame writable at once.
        space.protect(AT + PAGE, AT + 2 * PAGE, RW).unwrap();
        assert_eq!(entry(&space, AT + PAGE) & (PRESENT | WRITE | COPY), PRESENT | COPY);

        space.root = original;
        space.free(root);
        assert_eq!(space.pool.free, free);
        assert!(space.pool.waits_for(3));
        // Nobody else uses the frame now.
        assert_eq!(space.provide(AT, true, false), Outcome::Ready);
        assert_eq!(entry(&space, AT), leaf(frame, RW, 0));
        assert_eq!(space.memory.read(frame + 8), 77);
    }

    #[test]
    fn the_kernel_writes_no_word_to_the_memory_of_a_graphics_card() {
        let mut pool = pool();
        let mut space = space(&mut pool);
        map_used(&mut space, AT, AT + PAGE, RW);
        let physical = space.writable_physical(AT + 8).unwrap();
        space.pool.borrowed.window = physical & !(WINDOW_PART - 1);
        assert_eq!(space.writable_physical(AT + 8), None);
    }

    #[test]
    fn a_frame_that_is_shared_very_often_is_copied() {
        let mut pool = pool();
        let mut space = space(&mut pool);
        map_used(&mut space, AT, AT + PAGE, RW);
        let frame = entry(&space, AT) & FRAME;
        *space.pool.share_count(frame).unwrap() = u16::MAX;
        let free = space.pool.free;
        let root = space.duplicate().unwrap();
        assert_eq!(space.pool.free, free - 5);
        space.root = root;
        assert_ne!(entry(&space, AT) & FRAME, frame);
        assert_eq!(space.page_access(AT), Some(RW));
    }

    #[test]
    fn only_uses_with_the_right_get_a_page() {
        let mut pool = pool();
        let mut space = space(&mut pool);
        for (index, access) in [R, RX, RW, NONE].into_iter().enumerate() {
            let page = AT + index as u64 * PAGE;
            space.map_zero(page, page + PAGE, access).unwrap();
            for (right, write, execute) in
                [(access.write, true, false), (access.execute, false, true), (access.read, false, false)]
            {
                let expected = if right { Outcome::Ready } else { Outcome::Denied };
                assert_eq!(space.provide(page + 5, write, execute), expected);
            }
        }
        assert_eq!(space.provide(AT - 1, false, false), Outcome::Denied);
        assert_eq!(space.provide(USER_END, false, false), Outcome::Denied);
        space.map_zero(AT, AT + PAGE, RW).unwrap();
        while space.pool.allocate().is_some() {}
        assert_eq!(space.provide(AT, false, false), Outcome::Failed);
    }

    #[test]
    fn a_page_of_a_file_comes_with_its_neighbors_and_the_file_is_then_forgotten() {
        let mut pool = pool();
        let mut space = space(&mut pool);
        let start = AT + 14 * PAGE;
        space.map_later(start, start + 8 * PAGE, RW, Some((5, 40))).unwrap();
        // One page belongs to another file and one is out of use.
        space.map_later(AT + 18 * PAGE, AT + 19 * PAGE, R, Some((6, 0))).unwrap();
        space.protect(AT + 19 * PAGE, AT + 20 * PAGE, NONE).unwrap();
        assert!(space.accessible(AT + 17 * PAGE, 1, false));
        assert_eq!(space.memory.reads, [(5, 43), (5, 42), (5, 46), (5, 47)]);
        assert_eq!(space.memory.read(entry(&space, AT + 21 * PAGE) & FRAME), 147);
        assert_eq!(space.page_access(AT + 21 * PAGE), Some(RW));
        assert!(space.accessible(start, 1, true));
        assert!(space.pool.waits_for(5) && space.pool.waits_for(6));
        // An unread page keeps its place in the file when it gets rights or moves.
        space.relocate(AT + 19 * PAGE, AT, PAGE).unwrap();
        space.protect(AT, AT + PAGE, R).unwrap();
        assert!(space.accessible(AT, 1, false));
        assert_eq!(space.memory.reads.last(), Some(&(5, 45)));
        assert!(!space.pool.waits_for(5));
        space.unmap(AT, AT + 30 * PAGE).unwrap();
        assert!(!space.pool.waits_for(6));
    }

    #[test]
    fn a_followed_file_is_read_page_by_page_until_it_is_in_memory() {
        const CONTENTS: u64 = 0x9000_0000;
        let mut pool = pool();
        let mut space = space(&mut pool);
        let end = AT + 32 * PAGE;
        space.map_to_follow(AT, end, R, (5, 40)).unwrap();
        assert!(space.accessible(AT, 1, false) && !space.accessible(AT, 1, true));
        assert_eq!((space.memory.reads.len(), space.memory.read(entry(&space, AT) & FRAME)), (16, 140));
        assert_eq!(space.protect(AT, end, RW), Err(Error::Denied));
        assert!(space.region(AT).unwrap().shared);
        // Another process has it too.
        let other = space.duplicate().unwrap();
        // Somebody changes the file.
        space.memory.contents = Some(CONTENTS);
        for root in [ROOT, other] {
            space.root = root;
            space.show_contents(AT, end, (5, 40));
            for page in [0, 15, 16, 31] {
                assert!(space.accessible(AT + page * PAGE, 1, false));
                let marks = FRAME | BORROWED | NO_WRITE | IN_FILE;
                assert_eq!(entry(&space, AT + page * PAGE) & marks, CONTENTS + (40 + page) * PAGE | BORROWED | NO_WRITE);
            }
        }
        assert_eq!((space.memory.reads.len(), space.pool.borrowed.count(CONTENTS + 40 * PAGE, CONTENTS + 41 * PAGE)), (16, Some(2)));
        for root in [other, ROOT] {
            space.root = root;
            space.unmap(AT, end).unwrap();
        }
        assert!(!space.pool.waits_for(5) && !space.pool.borrowed.is_mapped(CONTENTS, CONTENTS + 99 * PAGE));
    }

    #[test]
    fn a_followed_file_is_read_again_where_it_has_changed() {
        let mut pool = pool();
        let mut space = space(&mut pool);
        let end = AT + 32 * PAGE;
        space.map_to_follow(AT, end, R, (5, 40)).unwrap();
        assert!(space.accessible(AT, 1, false));
        let (free, reads) = (space.pool.free, space.memory.reads.len());
        space.read_again(AT + PAGE, AT + 3 * PAGE, (5, 41));
        assert_eq!(space.pool.free, free + 2);
        assert!(space.accessible(AT, 1, false) && space.accessible(AT + 3 * PAGE, 1, false));
        assert_eq!(space.memory.reads.len(), reads);
        assert!(space.accessible(AT + 2 * PAGE, 1, false) && !space.accessible(AT + 2 * PAGE, 1, true));
        assert!(space.memory.reads[reads..].contains(&(5, 42)));
        space.unmap(AT, end).unwrap();
        assert!(!space.pool.waits_for(5));
    }

    #[test]
    fn a_new_program_starts_without_the_old_pages() {
        let mut pool = pool();
        let mut space = space(&mut pool);
        space.memory.write(ROOT + 511 * 8, 0x5000 | PRESENT | WRITE);
        let before = space.pool.free;
        // One table holds a kernel page too, the other only user pages.
        space.map_zero(AT, AT + PAGE, RW).unwrap();
        space.map_zero(AT + (1 << 30), AT + (1 << 30) + PAGE, RW).unwrap();
        let Slot::Page(slot, _) = space.slot(AT) else { panic!() };
        let kernel_page = 0x6000 | PRESENT | WRITE;
        space.memory.write(slot + 8, kernel_page);
        let free = space.pool.free;

        let root = space.without_user_pages().unwrap();
        // The root and the three tables down to the kernel page.
        assert_eq!(space.pool.free, free - 4);
        let original = core::mem::replace(&mut space.root, root);
        assert_eq!(entry(&space, AT), 0);
        assert_eq!(entry(&space, AT + PAGE), kernel_page);
        assert!(matches!(space.slot(AT + (1 << 30)), Slot::Hole(_)));
        assert_eq!(space.memory.read(root + 511 * 8), 0x5000 | PRESENT | WRITE);
        space.root = original;
        space.free(root);
        assert_eq!(space.pool.free, free);

        space.empty(original);
        assert_eq!(entry(&space, AT), 0);
        assert_eq!(entry(&space, AT + PAGE), kernel_page);
        // Only the tables are still in use: three and two.
        assert_eq!(space.pool.free, before - 5);
    }

    #[test]
    fn an_empty_pool_stops_a_new_program_without_a_leak() {
        for spare in 0..4 {
            let mut pool = pool();
            let mut space = space(&mut pool);
            space.map_zero(AT, AT + PAGE, RW).unwrap();
            let Slot::Page(slot, _) = space.slot(AT) else { panic!() };
            space.memory.write(slot + 8, 0x6000 | PRESENT | WRITE);
            while space.pool.free > spare {
                space.pool.allocate().unwrap();
            }
            assert_eq!(space.without_user_pages(), Err(Error::NoMemory));
            assert_eq!(space.pool.free, spare);
        }
    }

    #[test]
    fn a_failed_copy_gives_everything_back() {
        let mut pool = pool();
        let mut space = space(&mut pool);
        map_used(&mut space, AT, AT + 60 * PAGE, RW);
        while space.pool.free > 3 {
            space.pool.allocate().unwrap();
        }
        let free = space.pool.free;
        assert_eq!(space.duplicate(), Err(Error::NoMemory));
        assert_eq!(space.pool.free, free);
        // The frame is no longer shared.
        let frame = entry(&space, AT) & FRAME;
        assert!(!space.pool.is_shared(frame) && space.accessible(AT, PAGE, true));
        assert_eq!(entry(&space, AT), leaf(frame, RW, 0));
    }

    const MIB: u64 = 1 << 20;
    const GIB: u64 = 1 << 30;

    #[test]
    fn untouched_areas_need_hardly_any_memory() {
        let mut pool = pool();
        let mut space = space(&mut pool);
        let all = space.pool.free;
        let (start, end) = (AT - PAGE, AT + 700 * GIB + 2 * MIB + PAGE);
        space.map_zero(start, end, NONE).unwrap();
        assert!(all - space.pool.free <= SPARE_TABLES);
        assert!(space.is_mapped(start, end) && !space.is_free(AT + 5 * GIB, AT + 5 * GIB + PAGE));
        assert_eq!(space.find_free(PAGE, start, end), None);
        let whole = Region { start, end, present: 0, access: NONE, shared: false };
        assert_eq!(space.region(0), Some(whole));
        assert!(!space.accessible(AT + 5 * GIB, 1, false));

        // A part can be used, and the rest stays as it is.
        let part = AT + 5 * GIB + 3 * MIB;
        assert_eq!(space.sizes().mapped, (end - start) / PAGE);
        space.protect(part, part + 3 * PAGE, RW).unwrap();
        assert!(space.accessible(part + PAGE, PAGE, true));
        assert_eq!(space.page_access(part - PAGE), Some(NONE));
        assert_eq!(space.region(part), Some(Region {
            start: part, end: part + 3 * PAGE, present: 1, access: RW, shared: false,
        }));
        assert!(space.discard(start, end));
        assert_eq!(space.region(part).unwrap().present, 0);
        let counted = space.sizes();
        space.pool.known_sizes.forget(ROOT);
        assert_eq!(space.sizes(), counted);

        let copy = space.duplicate().unwrap();
        space.unmap(start, end).unwrap();
        assert!(space.is_free(start, end));
        assert_eq!((space.sizes().mapped, space.sizes().present), (0, 0));
        space.root = copy;
        assert!(space.is_mapped(start, end));
        assert_eq!(space.page_access(part), Some(RW));
        space.free(copy);
        space.root = ROOT;
        space.empty(ROOT);
        space.free(ROOT);
        assert!(all - space.pool.free <= 12);
    }

    #[test]
    fn a_hole_in_an_area_leaves_its_neighbors() {
        let mut pool = pool();
        let mut space = space(&mut pool);
        space.map_zero(AT, AT + GIB, R).unwrap();
        let hole = AT + 77 * MIB;
        space.unmap(hole, hole + 4 * MIB).unwrap();
        assert!(space.is_mapped(AT, hole) && space.is_free(hole, hole + 4 * MIB));
        assert!(space.is_mapped(hole + 4 * MIB, AT + GIB));
        assert_eq!(space.find_free(PAGE, AT, AT + GIB), Some(hole + 4 * MIB - PAGE));
        space.relocate(hole - 2 * PAGE, hole, 2 * PAGE).unwrap();
        assert!(space.is_free(hole - 2 * PAGE, hole) && space.is_mapped(hole, hole + 2 * PAGE));
        // An area over another one replaces it.
        space.map_zero(AT, AT + 2 * MIB, RX).unwrap();
        assert_eq!(space.region(AT).unwrap().end, AT + 2 * MIB);
        let root = space.without_user_pages().unwrap();
        space.root = root;
        assert!(space.is_free(AT, AT + GIB));
    }

    #[test]
    fn without_memory_for_a_table_an_area_stays_whole() {
        let mut pool = pool();
        let mut space = space(&mut pool);
        space.map_zero(AT, AT + 8 * MIB, R).unwrap();
        while space.pool.allocate().is_some() {}
        assert_eq!(space.unmap(AT + PAGE, AT + 8 * MIB), Err(Error::NoMemory));
        assert_eq!(space.unmap(AT, AT + 8 * MIB - PAGE), Err(Error::NoMemory));
        assert_eq!(space.protect(AT, AT + 3 * MIB, RW), Err(Error::NoMemory));
        assert_eq!(space.region(AT), Some(Region {
            start: AT, end: AT + 8 * MIB, present: 0, access: R, shared: false,
        }));
        assert_eq!(space.provide(AT, false, false), Outcome::Failed);
        assert_eq!(space.unmap(AT, AT + 6 * MIB), Ok(()));
        assert!(space.is_mapped(AT + 6 * MIB, AT + 8 * MIB));
    }

    #[test]
    fn pool_hands_out_each_frame_once_and_ignores_foreign_frames() {
        let mut pool = pool();
        let mut frames: Vec<u64> = (0..100).map(|_| pool.allocate().unwrap()).collect();
        frames.sort_unstable();
        frames.dedup();
        assert_eq!((frames.len(), frames[0], frames[99]), (100, POOL, POOL + 99 * PAGE));
        assert_eq!(pool.allocate(), None);
        pool.release(POOL - PAGE);
        pool.release(POOL + 100 * PAGE);
        assert_eq!(pool.allocate(), None);
        pool.release(frames[7]);
        pool.release(frames[7]);
        assert_eq!((pool.free, pool.allocate(), pool.allocate()), (1, Some(frames[7]), None));
        pool.release_all();
        assert_eq!((pool.free, pool.allocate()), (100, Some(POOL)));
    }

    #[test]
    fn rights_reach_the_page_table_entry() {
        let mut pool = pool();
        let mut space = space(&mut pool);
        for (index, access, expected) in [
            (0, RW, PRESENT | USER | WRITE | NO_EXECUTE), (1, R, PRESENT | USER | NO_EXECUTE),
            (2, RX, PRESENT | USER), (3, NONE, 0),
        ] {
            let page = AT + index * PAGE;
            space.map_zero(page, page + PAGE, access).unwrap();
            assert_eq!(entry(&space, page), expected & !PRESENT | MAPPED);
            assert_eq!(space.accessible(page, PAGE, false), access.any());
            assert_eq!(entry(&space, page) & !FRAME, expected | MAPPED);
            assert_eq!(space.accessible(page, PAGE, false), access.any());
            assert_eq!(space.accessible(page, PAGE, true), access.write);
        }
        assert!(space.accessible(AT + 1, 2 * PAGE, false));
        assert!(!space.accessible(AT + 1, 3 * PAGE, false));
        assert!(!space.accessible(AT - 1, 2, false));
        assert!(!space.accessible(AT, u64::MAX, false));
        assert!(space.accessible(USER_END, 0, true) && !space.accessible(USER_END, 1, false));
    }

    #[test]
    fn unmapping_returns_the_frames_and_allows_holes() {
        let mut pool = pool();
        let mut space = space(&mut pool);
        map_used(&mut space, AT, AT + 4 * PAGE, RW);
        let free = space.pool.free;
        space.unmap(AT + PAGE, AT + 2 * PAGE).unwrap();
        space.unmap(AT - 0x4000_0000, AT + 3 * PAGE).unwrap();
        assert_eq!(space.pool.free, free + 3);
        assert!(space.is_free(AT - 0x4000_0000, AT + 3 * PAGE) && !space.is_free(AT, AT + 4 * PAGE));
        assert!(space.memory.flushed.ends_with(&[AT + PAGE, AT, AT + 2 * PAGE]));
    }

    #[test]
    fn a_page_without_rights_keeps_its_contents_and_its_address() {
        let mut pool = pool();
        let mut space = space(&mut pool);
        map_used(&mut space, AT, AT + PAGE, RW);
        let frame = entry(&space, AT) & FRAME;
        space.protect(AT, AT + PAGE, NONE).unwrap();
        assert_eq!(entry(&space, AT) & (PRESENT | FRAME), frame);
        assert!(!space.is_free(AT, AT + PAGE));
        space.protect(AT, AT + PAGE, R).unwrap();
        assert_eq!(entry(&space, AT), leaf(frame, R, 0));
        // Reserved address space takes no frame until it is used.
        let free = space.pool.free;
        space.map_zero(AT + PAGE, AT + 3 * PAGE, NONE).unwrap();
        assert_eq!(space.pool.free, free);
        space.protect(AT + PAGE, AT + 2 * PAGE, RW).unwrap();
        assert_eq!(space.pool.free, free);
        assert!(space.accessible(AT + PAGE, PAGE, true));
        assert_eq!(space.pool.free, free - 1);
        assert_eq!(space.protect(AT + 2 * PAGE, AT + 4 * PAGE, R), Err(Error::NotMapped));
        assert!(space.accessible(AT + 2 * PAGE, PAGE, false));
    }

    #[test]
    fn moved_pages_keep_frames_and_rights() {
        let mut pool = pool();
        let mut space = space(&mut pool);
        let to = AT + (1 << 30);
        map_used(&mut space, AT, AT + PAGE, RW);
        space.map_zero(AT + PAGE, AT + 2 * PAGE, NONE).unwrap();
        map_used(&mut space, to, to + PAGE, R);
        let before = [entry(&space, AT), entry(&space, AT + PAGE)];
        let free = space.pool.free;
        space.memory.flushed.clear();
        space.relocate(AT, to, 2 * PAGE).unwrap();
        assert_eq!([entry(&space, to), entry(&space, to + PAGE)], before);
        assert!(space.is_free(AT, AT + 2 * PAGE) && space.is_mapped(to, to + 2 * PAGE));
        assert!(!space.is_mapped(to, to + 3 * PAGE));
        // The page that was there is free again.
        assert_eq!(space.pool.free, free + 1);
        assert!([AT, to].iter().all(|page| space.memory.flushed.contains(page)));
    }

    #[test]
    fn a_failed_move_changes_nothing() {
        let mut pool = pool();
        let mut space = space(&mut pool);
        space.map_zero(AT, AT + PAGE, RW).unwrap();
        let before = entry(&space, AT);
        while space.pool.allocate().is_some() {}
        assert_eq!(space.relocate(AT, AT + (1 << 40), PAGE), Err(Error::NoMemory));
        assert_eq!(entry(&space, AT), before);
    }

    #[test]
    fn discarded_pages_are_zero_unless_they_came_from_a_file() {
        let mut pool = pool();
        let mut space = space(&mut pool);
        map_used(&mut space, AT, AT + 2 * PAGE, RW);
        space.map(AT + 2 * PAGE, AT + 3 * PAGE, RW, false, |_, _| Ok(())).unwrap();
        let frames = [0, 1, 2].map(|index| entry(&space, AT + index * PAGE) & FRAME);
        for frame in frames {
            space.memory.write(frame + 8, 5);
        }
        space.protect(AT + PAGE, AT + 2 * PAGE, NONE).unwrap();
        // Changing rights does not forget where a page came from.
        space.protect(AT + 2 * PAGE, AT + 3 * PAGE, R).unwrap();
        let free = space.pool.free;
        assert!(space.discard(AT, AT + 3 * PAGE));
        assert_eq!(space.memory.read(frames[2] + 8), 5);
        assert_eq!(space.pool.free, free + 2);
        assert!(space.is_mapped(AT + PAGE, AT + 2 * PAGE));
        space.protect(AT + PAGE, AT + 2 * PAGE, R).unwrap();
        for page in [AT, AT + PAGE] {
            assert!(space.accessible(page, PAGE, false));
            assert_eq!(space.memory.read((entry(&space, page) & FRAME) + 8), 0);
        }
        assert!(!space.discard(AT, AT + 4 * PAGE));
        assert_eq!(space.zero_page_access(AT), Some(RW));
        assert_eq!(space.zero_page_access(AT + 2 * PAGE), None);
    }

    #[test]
    fn a_shared_file_page_cannot_become_writable() {
        let mut pool = pool();
        let mut space = space(&mut pool);
        space.map(AT, AT + PAGE, R, true, |_, _| Ok(())).unwrap();
        assert_eq!(space.protect(AT, AT + PAGE, RW), Err(Error::Denied));
        space.protect(AT, AT + PAGE, NONE).unwrap();
        assert_eq!(space.protect(AT, AT + PAGE, RW), Err(Error::Denied));
        space.protect(AT, AT + PAGE, RX).unwrap();
    }

    #[test]
    fn memory_for_a_card_stays_until_no_program_has_it() {
        const REGISTERS: u64 = 0xC0_0000_0000;
        const CACHING: u64 = 1 << 3;
        let mut pool = pool();
        let mut space = space(&mut pool);
        // The tables come first, so that the rest is known.
        space.map_zero(AT, AT + 8 * PAGE, RW).unwrap();
        let free = space.pool.free;
        let kind = |is_device, caching, may_write| CardMemory { is_device, caching, may_write };
        let row = space.new_row(2).unwrap();
        space.map_card_memory(AT, row, 2 * PAGE, RW, kind(false, 0, true)).unwrap();
        space.map_card_memory(AT + 2 * PAGE, REGISTERS, PAGE, RW, kind(true, CACHING, true)).unwrap();
        space.map_card_memory(AT + 3 * PAGE, REGISTERS, PAGE, RW, kind(true, CACHING, false)).unwrap();
        // Caches do not fit to registers, and only the pool's frames are memory.
        assert!(space.map_card_memory(AT + 4 * PAGE, REGISTERS, PAGE, RW, kind(true, 0, true)).is_err());
        assert!(space.map_card_memory(AT + 4 * PAGE, REGISTERS, PAGE, RW, kind(false, 0, true)).is_err());
        assert_eq!(entry(&space, AT + PAGE) & (FRAME | PRESENT | WRITE | CACHING), row + PAGE | PRESENT | WRITE);
        assert_eq!(entry(&space, AT + 2 * PAGE) & (FRAME | PRESENT | WRITE | FOR_CARD), REGISTERS | PRESENT | WRITE | CACHING);
        assert_eq!(entry(&space, AT + 3 * PAGE) & (PRESENT | WRITE), PRESENT);
        assert_eq!(space.protect(AT + 3 * PAGE, AT + 4 * PAGE, RW), Err(Error::Denied));
        // Other rights change nothing else, and the kernel does not touch registers.
        space.protect(AT + 2 * PAGE, AT + 3 * PAGE, NONE).unwrap();
        space.protect(AT + 2 * PAGE, AT + 3 * PAGE, RW).unwrap();
        assert_eq!(entry(&space, AT + 2 * PAGE) & (FRAME | FOR_CARD), REGISTERS | CACHING);
        assert_eq!(space.writable_physical(AT + 2 * PAGE), None);
        assert_eq!(space.writable_physical(AT + 8), Some(row + 8));

        // A child has the same memory. It outlives the driver's use of it and the parent's.
        let child = space.duplicate().unwrap();
        assert_eq!(space.pool.borrowed.others, 0);
        let parent = core::mem::replace(&mut space.root, child);
        assert_eq!(entry(&space, AT) & (FRAME | WRITE), row | WRITE);
        assert_eq!(entry(&space, AT + 2 * PAGE) & (FRAME | FOR_CARD), REGISTERS | CACHING);
        space.root = parent;
        for frame in [row, row + PAGE] {
            space.pool.release(frame);
        }
        space.unmap(AT, AT + 8 * PAGE).unwrap();
        assert_ne!(space.new_row(2), Some(row));
        space.free(child);
        assert_eq!(space.pool.free, free - 2);
    }

    #[test]
    fn a_card_and_its_program_use_the_same_frame_until_the_card_leaves_it() {
        let mut pool = pool();
        let mut space = space(&mut pool);
        space.map_zero(AT, AT + 4 * PAGE, RW).unwrap();
        space.protect(AT + 2 * PAGE, AT + 3 * PAGE, R).unwrap();
        // Another process has the same contents before the card comes.
        let other = space.duplicate().unwrap();
        let free = space.pool.free;
        let before = frame_of(entry(&space, AT));
        let kept = [AT, AT + PAGE].map(|page| space.keep_for_card(page + 5, true).unwrap());
        assert_eq!(kept[0], frame_of(entry(&space, AT)));
        assert_ne!(kept[0], before);
        // Even without writing, it does not share the frame with the other process.
        let read = space.keep_for_card(AT + 2 * PAGE, false).unwrap();
        assert_eq!(entry(&space, AT + 2 * PAGE) & (FRAME | WRITE), read);
        assert_eq!(space.keep_for_card(AT + 2 * PAGE, true), Err(Error::NotMapped));
        assert_eq!(space.keep_for_card(AT + 9 * PAGE, false), Err(Error::NotMapped));
        assert_eq!(space.pool.free, free - 3);

        // Other rights and a new process change nothing for the card.
        space.protect(AT, AT + PAGE, R).unwrap();
        space.protect(AT, AT + PAGE, RW).unwrap();
        let child = space.duplicate().unwrap();
        assert_eq!(space.provide(AT, true, false), Outcome::Ready);
        assert_eq!(entry(&space, AT) & (FRAME | WRITE), kept[0] | WRITE);
        let parent = core::mem::replace(&mut space.root, child);
        assert_ne!(frame_of(entry(&space, AT)), kept[0]);
        assert_eq!(entry(&space, AT) & (KEPT | WRITE), WRITE);
        space.root = parent;
        space.free(child);
        // It can use a page twice.
        assert_eq!(space.keep_for_card(AT, true), Ok(kept[0]));
        space.leave_from_card(&[kept[0]]);

        // The program unmaps one and forgets the contents of another. The card still has both.
        space.unmap(AT, AT + PAGE).unwrap();
        assert!(space.discard(AT + PAGE, AT + 2 * PAGE));
        assert_eq!(space.provide(AT + PAGE, true, false), Outcome::Ready);
        assert_ne!(frame_of(entry(&space, AT + PAGE)), kept[1]);
        let free = space.pool.free;
        space.leave_from_card(&[kept[0], kept[1], read]);
        assert_eq!(space.pool.free, free + 2);
        assert_eq!(frame_of(entry(&space, AT + 2 * PAGE)), read);
        space.free(other);
    }

    #[test]
    fn borrowed_file_pages_keep_their_frames_across_protection_and_duplication() {
        const FILE_DATA: u64 = 0x8000_0000;
        let mut pool = pool();
        let mut space = space(&mut pool);
        let before = space.pool.free;

        space.map_borrowed(AT, AT + 2 * PAGE, FILE_DATA, RW, false).unwrap();
        let mapped_free = space.pool.free;
        assert_eq!(mapped_free, before - 3);
        assert_eq!(entry(&space, AT) & (FRAME | BORROWED), FILE_DATA | BORROWED);
        assert_eq!(entry(&space, AT + PAGE) & (FRAME | BORROWED), FILE_DATA + PAGE | BORROWED);
        assert!(space.pool.borrowed.is_mapped(FILE_DATA + PAGE, FILE_DATA + 2 * PAGE));
        assert!(!space.pool.borrowed.is_mapped(FILE_DATA + 2 * PAGE, FILE_DATA + 3 * PAGE));

        space.protect(AT, AT + 2 * PAGE, NONE).unwrap();
        assert!(space.pool.borrowed.is_mapped(FILE_DATA, FILE_DATA + PAGE));
        assert_eq!(entry(&space, AT) & (FRAME | BORROWED), FILE_DATA | BORROWED);
        space.protect(AT, AT + 2 * PAGE, R).unwrap();
        space.protect(AT, AT + 2 * PAGE, RW).unwrap();

        let child = space.duplicate().unwrap();
        let original = core::mem::replace(&mut space.root, child);
        assert_eq!(entry(&space, AT) & (FRAME | BORROWED), FILE_DATA | BORROWED);
        assert_eq!(entry(&space, AT + PAGE) & (FRAME | BORROWED), FILE_DATA + PAGE | BORROWED);
        // The child keeps a page that its parent gives up.
        space.root = original;
        space.unmap(AT, AT + PAGE).unwrap();
        assert!(space.pool.borrowed.is_mapped(FILE_DATA, FILE_DATA + PAGE));
        space.free(child);
        assert!(!space.pool.borrowed.is_mapped(FILE_DATA, FILE_DATA + PAGE));
        assert!(space.pool.borrowed.is_mapped(FILE_DATA, FILE_DATA + 2 * PAGE));
        assert_eq!(space.pool.free, mapped_free);

        space.unmap(AT, AT + 2 * PAGE).unwrap();
        assert_eq!(space.pool.free, mapped_free);
        assert!(!space.pool.borrowed.is_mapped(FILE_DATA, FILE_DATA + 2 * PAGE));
    }

    #[test]
    fn counts_of_borrowed_pages_agree_with_the_page_tables() {
        const FILE_DATA: u64 = 0x9000_0000 - 8 * PAGE;
        const PAGES: u64 = 16;
        let mut pool = pool();
        let mut space = space(&mut pool);
        let mut roots = std::vec![ROOT];
        let mut random = 7u64;
        let mut next = |limit: u64| {
            random = random.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            (random >> 33) % limit
        };
        for _ in 0..3000 {
            space.root = roots[next(roots.len() as u64) as usize];
            let (page, count) = (next(PAGES), next(4) + 1);
            let (start, end) = (AT + page * PAGE, AT + (page + count) * PAGE);
            match next(9) {
                0..=2 => space.map_borrowed(start, end, FILE_DATA + next(PAGES) * PAGE, RW, false).unwrap(),
                8 => {
                    let (from, to) = (next(PAGES), next(PAGES));
                    let old = FILE_DATA + from * PAGE..FILE_DATA + (from + count) * PAGE;
                    let mut left = space.pool.borrowed.count(old.start, old.end).unwrap();
                    let mut expected = std::vec![];
                    for &root in &roots {
                        space.root = root;
                        expected.extend((0..128).map(|page| match entry(&space, AT + page * PAGE) {
                            entry if entry & BORROWED != 0 && old.contains(&(entry & FRAME)) => {
                                (entry & !FRAME) | ((entry & FRAME) - old.start + FILE_DATA + to * PAGE)
                            }
                            entry => entry,
                        }));
                    }
                    for &root in &roots {
                        space.root = root;
                        space.move_borrowed(&old, FILE_DATA + to * PAGE, &mut left);
                    }
                    assert_eq!(left, 0);
                    for (place, &root) in roots.iter().enumerate() {
                        space.root = root;
                        for page in 0..128 {
                            assert_eq!(entry(&space, AT + page as u64 * PAGE), expected[place * 128 + page]);
                        }
                    }
                }
                3 => space.unmap(start, end).unwrap(),
                4 => space.map_zero(start, end, RW).unwrap(),
                5 => space.protect(start, end, NONE).unwrap_or(()),
                6 => space.relocate(start, AT + 64 * PAGE + page * PAGE, count * PAGE).unwrap(),
                _ if roots.len() < 3 => roots.push(space.duplicate().unwrap()),
                _ => {
                    let root = roots.pop().unwrap();
                    space.free(root);
                }
            }
            let mut mapped = [false; 2 * PAGES as usize];
            for &root in &roots {
                space.root = root;
                for page in 0..128 {
                    let entry = entry(&space, AT + page * PAGE);
                    if entry & BORROWED != 0 {
                        mapped[(((entry & FRAME) - FILE_DATA) / PAGE) as usize] = true;
                    }
                }
            }
            for (page, &mapped) in mapped.iter().enumerate() {
                let frame = FILE_DATA + page as u64 * PAGE;
                assert_eq!(space.pool.borrowed.is_mapped(frame, frame + 1), mapped);
            }
            for &root in &roots {
                space.root = root;
                let kept = space.sizes();
                space.pool.known_sizes.forget(root);
                assert_eq!(space.sizes(), kept);
            }
        }
    }

    #[test]
    fn pages_beyond_the_counts_stay_in_use_together() {
        let mut borrowed = std::boxed::Box::new(Borrowed::EMPTY);
        let area = |number: u64| number * AREA_PAGES as u64 * PAGE;
        for number in 0..=AREAS as u64 {
            borrowed.add(area(number));
        }
        assert!(borrowed.is_mapped(area(3), area(3) + 1) && !borrowed.is_mapped(area(3) + PAGE, area(4)));
        assert!(borrowed.is_mapped(area(20), area(20) + 1));
        borrowed.remove(area(AREAS as u64));
        assert!(!borrowed.is_mapped(area(8), area(20)));
        for _ in 0..70_000 {
            borrowed.add(area(3));
        }
        for _ in 0..70_001 {
            borrowed.remove(area(3));
        }
        assert!(borrowed.is_mapped(area(3), area(3) + 1));
    }

    #[test]
    fn read_only_borrowed_file_pages_cannot_be_made_writable() {
        const FILE_DATA: u64 = 0x9000_0000;
        let mut pool = pool();
        let mut space = space(&mut pool);
        let before = space.pool.free;
        space.map_borrowed(AT, AT + PAGE, FILE_DATA, R, true).unwrap();
        assert_eq!(space.protect(AT, AT + PAGE, RW), Err(Error::Denied));
        assert_eq!(entry(&space, AT) & (FRAME | BORROWED | NO_WRITE), FILE_DATA | BORROWED | NO_WRITE);
        space.unmap(AT, AT + PAGE).unwrap();
        assert!(!space.pool.borrowed.is_mapped(FILE_DATA, FILE_DATA + PAGE));
        assert!(space.pool.free < before);
    }

    #[test]
    fn rights_open_tables_that_an_earlier_mapping_closed() {
        let mut pool = pool();
        let mut space = space(&mut pool);
        // The loader's tables may be read-only or no-execute.
        let (l3, l2, l1) = (0xA000, 0xB000, 0xC000);
        space.memory.write(entry_address(ROOT, AT, 4), l3 | PRESENT | USER | NO_EXECUTE);
        space.memory.write(entry_address(l3, AT, 3), l2 | PRESENT | USER);
        space.memory.write(entry_address(l2, AT, 2), l1 | PRESENT | USER | WRITE);
        space.memory.write(entry_address(l1, AT, 1), 0xD000 | PRESENT | USER | NO_EXECUTE);
        space.protect(AT, AT + PAGE, RW).unwrap();
        for (table, level) in [(ROOT, 4), (l3, 3), (l2, 2)] {
            let entry = space.memory.read(entry_address(table, AT, level));
            assert_eq!(entry & (PRESENT | USER | WRITE | NO_EXECUTE), PRESENT | USER | WRITE);
        }
        assert_eq!(entry(&space, AT), leaf(0xD000, RW, FROM_FILE));
        // An image frame does not enter the pool.
        let free = space.pool.free;
        space.unmap(AT, AT + PAGE).unwrap();
        assert_eq!(space.pool.free, free);
    }

    #[test]
    fn free_ranges_are_found_from_the_top_around_mappings() {
        let mut pool = pool();
        let mut space = space(&mut pool);
        let (low, high) = (AT, AT + 64 * PAGE);
        assert_eq!(space.find_free(PAGE, low, high), Some(high - PAGE));
        space.map_zero(high - PAGE, high, RW).unwrap();
        space.map_zero(high - 4 * PAGE, high - 3 * PAGE, NONE).unwrap();
        assert_eq!(space.find_free(2 * PAGE, low, high), Some(high - 3 * PAGE));
        assert_eq!(space.find_free(3 * PAGE, low, high), Some(high - 7 * PAGE));
        assert_eq!(space.find_free(60 * PAGE, low, high), Some(low));
        assert_eq!(space.find_free(61 * PAGE, low, high), None);
        assert_eq!(space.find_free(u64::MAX - 4095, low, high), None);
        // Empty upper levels are skipped whole.
        assert_eq!(space.find_free(1 << 40, 0x1_0000, USER_END), Some(USER_END - (1 << 40)));
    }

    #[test]
    fn a_failed_mapping_leaves_nothing_behind() {
        let mut pool = pool();
        let mut space = space(&mut pool);
        assert_eq!(space.map_zero(AT, AT + 101 * PAGE, RW), Err(Error::NoMemory));
        assert_eq!(space.pool.free, 100);
        let mut fill = |index: u64, _: u64| if index == 2 { Err(-5) } else { Ok(()) };
        assert_eq!(space.map(AT, AT + 4 * PAGE, R, false, &mut fill), Err(Error::Fill(-5)));
        assert!(space.is_free(AT, AT + 4 * PAGE));
        assert_eq!(space.pool.free, 97); // Three page tables remain.
    }

    #[test]
    fn mapping_over_a_page_replaces_it_and_frees_the_old_frame() {
        let mut pool = pool();
        let mut space = space(&mut pool);
        map_used(&mut space, AT, AT + PAGE, RX);
        let (old, free) = (entry(&space, AT) & FRAME, space.pool.free);
        let mut filled = Vec::new();
        let mut fill = |index: u64, frame: u64| {
            filled.push((index, frame));
            Ok(())
        };
        space.map(AT, AT + PAGE, RW, false, &mut fill).unwrap();
        let new = entry(&space, AT) & FRAME;
        assert_ne!(new, old);
        assert_eq!((space.pool.free, filled), (free, [(0, new)].to_vec()));
    }

    #[test]
    fn five_level_tables_are_walked_from_their_own_root() {
        let mut pool = pool();
        let mut space = AddressSpace { memory: Fake::default(), pool: &mut pool, root: ROOT, levels: 5 };
        space.map_zero(AT, AT + PAGE, RW).unwrap();
        assert!(space.accessible(AT, PAGE, true));
        assert_ne!(space.memory.read(entry_address(ROOT, AT, 5)), 0);
        assert_eq!(space.pool.free, 95);
    }
}
