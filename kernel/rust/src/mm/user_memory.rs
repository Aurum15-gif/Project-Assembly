//! The running process's memory: its page tables and the frames behind them.
//!
//! The page tables are the only record of what is mapped. Each mapped page is
//! filled when it is mapped, because there is no page-fault path yet. A page
//! without access rights keeps a nonzero, non-present entry, so its address
//! stays taken and `mprotect` can bring its contents back.
//!
//! Frames and new page tables come from one contiguous pool taken from the
//! page allocator before the first process starts. Frames of the loaded
//! program image lie outside the pool and are never returned to it.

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
const MARKS: u64 = NO_WRITE | BORROWED | FROM_FILE;
const NO_EXECUTE: u64 = 1 << 63;
const FRAME: u64 = 0x000F_FFFF_FFFF_F000;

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

/// Physical memory and the translation cache.
pub trait Memory {
    fn read(&self, physical: u64) -> u64;
    fn write(&mut self, physical: u64, value: u64);
    fn zero_frame(&mut self, frame: u64);
    fn copy_frame(&mut self, from: u64, to: u64);
    fn flush(&mut self, virtual_address: u64);
}

/// The frames processes may use, one bit each; a set bit is in use.
pub struct FramePool<const WORDS: usize> {
    base: u64,
    count: u64,
    free: u64,
    next: u64,
    used: [u64; WORDS],
}

impl<const WORDS: usize> FramePool<WORDS> {
    pub const EMPTY: Self = Self { base: 0, count: 0, free: 0, next: 0, used: [0; WORDS] };
    pub const CAPACITY: u64 = WORDS as u64 * 64;

    /// Take over `count` frames from `base`, all free.
    pub fn assign(&mut self, base: u64, count: u64) {
        self.base = base;
        self.count = count.min(Self::CAPACITY);
        self.release_all();
    }

    pub fn release_all(&mut self) {
        self.free = self.count;
        self.next = 0;
        self.used = [0; WORDS];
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
            let word = self.used.get_mut((index / 64) as usize)?;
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

    /// Frames of the program image are not in the pool and are ignored.
    fn release(&mut self, frame: u64) {
        let Some(index) = self.index(frame) else { return };
        let Some(word) = self.used.get_mut((index / 64) as usize) else { return };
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
    /// No table: nothing is mapped up to the next multiple of this size.
    Hole(u64),
    /// A large page, which no process mapping uses.
    Large(u64),
}

pub struct AddressSpace<'a, M: Memory, const WORDS: usize> {
    pub memory: M,
    pub pool: &'a mut FramePool<WORDS>,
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

/// `marks` are the software bits from `MARKS`.
fn leaf(frame: u64, access: Access, marks: u64) -> u64 {
    let mut entry = frame | MAPPED | marks;
    if access.any() {
        entry |= PRESENT | USER;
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

impl<M: Memory, const WORDS: usize> AddressSpace<'_, M, WORDS> {
    fn slot(&self, address: u64) -> Slot {
        let mut table = self.root;
        let mut level = self.levels;
        while level > 1 {
            let entry = self.memory.read(entry_address(table, address, level));
            if entry & PRESENT == 0 {
                return Slot::Hole(1 << level_shift(level));
            }
            if entry & LARGE != 0 && level < 4 {
                return Slot::Large(1 << level_shift(level));
            }
            table = entry & FRAME;
            level -= 1;
        }
        let entry = entry_address(table, address, 1);
        Slot::Page(entry, self.memory.read(entry))
    }

    /// The last-level entry for `address`, adding missing tables. Every table
    /// on the way allows all access, so the last entry alone decides.
    fn slot_or_create(&mut self, address: u64) -> Result<u64, Error> {
        let mut table = self.root;
        let mut level = self.levels;
        while level > 1 {
            let at = entry_address(table, address, level);
            let entry = self.memory.read(at);
            table = if entry & PRESENT == 0 {
                let frame = self.pool.allocate().ok_or(Error::NoMemory)?;
                self.memory.zero_frame(frame);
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
        Ok(entry_address(table, address, 1))
    }

    /// Whether every byte of the range can be read, or written, by the
    /// process. An empty range only has to lie in the user half.
    pub fn accessible(&self, address: u64, length: u64, write: bool) -> bool {
        let Some(end) = address.checked_add(length).filter(|&end| end <= USER_END) else {
            return false;
        };
        let needed = PRESENT | USER | if write { WRITE } else { 0 };
        let mut page = address & !(PAGE - 1);
        while page < end && length != 0 {
            match self.slot(page) {
                Slot::Page(_, entry) if entry & needed == needed => {}
                _ => return false,
            }
            page += PAGE;
        }
        true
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
                Slot::Large(large) => {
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
                Err(error) => {
                    self.unmap(start, page);
                    return Err(error);
                }
            };
            let old = self.memory.read(slot);
            let physical = physical_start + index * PAGE;
            self.replace(page, slot, leaf(physical, access, marks));
            if old & BORROWED == 0 {
                self.pool.release(old & FRAME);
            }
        }
        Ok(())
    }

    /// Map zero pages; see `map`.
    pub fn map_zero(&mut self, start: u64, end: u64, access: Access) -> Result<(), Error> {
        self.map(start, end, access, false, None::<fn(u64, u64) -> Result<(), i64>>)
    }

    /// Map the page-aligned range `[start, end)`, replacing what was there.
    /// `fill` puts the contents of page `n` into a zeroed frame; without it
    /// the pages are zero. On failure nothing stays mapped in the range that
    /// this call had reached.
    pub fn map<F: FnMut(u64, u64) -> Result<(), i64>>(
        &mut self, start: u64, end: u64, access: Access, no_write: bool, mut fill: Option<F>,
    ) -> Result<(), Error> {
        let pages = end.saturating_sub(start) / PAGE;
        // An inaccessible zero page needs no frame until it gets rights.
        let backed = access.any() || fill.is_some();
        let frames = if backed { pages } else { 0 };
        if frames + pages / 512 + SPARE_TABLES > self.pool.free {
            return Err(Error::NoMemory);
        }
        for index in 0..pages {
            let page = start + index * PAGE;
            let result = self.map_page(page, index, access, no_write, backed, &mut fill);
            if result.is_err() {
                self.unmap(start, page);
                return result;
            }
        }
        Ok(())
    }

    fn map_page<F: FnMut(u64, u64) -> Result<(), i64>>(
        &mut self, page: u64, index: u64, access: Access, no_write: bool, backed: bool,
        fill: &mut Option<F>,
    ) -> Result<(), Error> {
        let slot = self.slot_or_create(page)?;
        let mut frame = 0;
        if backed {
            frame = self.pool.allocate().ok_or(Error::NoMemory)?;
            self.memory.zero_frame(frame);
            if let Some(fill) = fill {
                if let Err(error) = fill(index, frame) {
                    self.pool.release(frame);
                    return Err(Error::Fill(error));
                }
            }
        }
        let marks = if no_write { NO_WRITE } else { 0 } | if fill.is_some() { FROM_FILE } else { 0 };
        let old = self.memory.read(slot);
        self.replace(page, slot, leaf(frame, access, marks));
        if old & BORROWED == 0 {
            self.pool.release(old & FRAME);
        }
        Ok(())
    }

    fn replace(&mut self, page: u64, slot: u64, entry: u64) {
        self.memory.write(slot, entry);
        self.memory.flush(page);
    }

    /// Unmap the page-aligned range. Holes in it are allowed.
    pub fn unmap(&mut self, start: u64, end: u64) {
        let mut page = start;
        while page < end {
            page = match self.slot(page) {
                Slot::Page(slot, entry) => {
                    if entry != 0 {
                        self.replace(page, slot, 0);
                        if entry & BORROWED == 0 {
                            self.pool.release(entry & FRAME);
                        }
                    }
                    page + PAGE
                }
                Slot::Hole(size) | Slot::Large(size) => (page & !(size - 1)) + size,
            };
        }
    }

    /// Whether a user PTE refers to borrowed backing in this physical range.
    /// Non-present PROT_NONE entries are included.
    pub fn has_borrowed_mapping(&self, physical_start: u64, physical_end: u64) -> bool {
        physical_start < physical_end
            && self.borrowed_in_table(self.root, self.levels, physical_start, physical_end)
    }

    fn borrowed_in_table(&self, table: u64, level: u32, start: u64, end: u64) -> bool {
        for offset in (0..PAGE).step_by(8) {
            let entry = self.memory.read(table + offset);
            if level == 1 {
                if entry & (MAPPED | BORROWED) == (MAPPED | BORROWED) {
                    let frame = entry & FRAME;
                    if frame < end && frame.checked_add(PAGE).is_some_and(|page_end| page_end > start) {
                        return true;
                    }
                }
            } else if entry & (PRESENT | USER) == (PRESENT | USER) && entry & LARGE == 0
                && self.borrowed_in_table(entry & FRAME, level - 1, start, end)
            {
                return true;
            }
        }
        false
    }

    /// Change the rights of the page-aligned range. As on Linux, pages before
    /// the one that fails keep their new rights.
    pub fn protect(&mut self, start: u64, end: u64, access: Access) -> Result<(), Error> {
        let mut page = start;
        while page < end {
            let Slot::Page(_, entry) = self.slot(page) else {
                return Err(Error::NotMapped);
            };
            if entry == 0 {
                return Err(Error::NotMapped);
            }
            if entry & NO_WRITE != 0 && access.write {
                return Err(Error::Denied);
            }
            let mut frame = entry & FRAME;
            if frame == 0 && access.any() {
                frame = self.pool.allocate().ok_or(Error::NoMemory)?;
                self.memory.zero_frame(frame);
            }
            let slot = self.slot_or_create(page)?;
            self.replace(page, slot, leaf(frame, access, marks(entry)));
            page += PAGE;
        }
        Ok(())
    }

    /// Whether every page of the page-aligned range is mapped, with any rights.
    pub fn is_mapped(&self, start: u64, end: u64) -> bool {
        (start..end).step_by(PAGE as usize)
            .all(|page| matches!(self.slot(page), Slot::Page(_, entry) if entry != 0))
    }

    /// The rights of any mapped page, including a file-backed page.
    pub fn page_access(&self, page: u64) -> Option<Access> {
        let Slot::Page(_, entry) = self.slot(page) else { return None };
        if entry == 0 {
            return None;
        }
        let present = entry & PRESENT != 0;
        Some(Access {
            read: present, write: entry & WRITE != 0, execute: present && entry & NO_EXECUTE == 0,
        })
    }

    /// The rights of a mapped page that started as zeros.
    pub fn zero_page_access(&self, page: u64) -> Option<Access> {
        let Slot::Page(_, entry) = self.slot(page) else { return None };
        (entry != 0 && marks(entry) == 0).then(|| self.page_access(page)).flatten()
    }

    /// Move `size` bytes of mappings, contents and rights included, to a range
    /// that does not overlap and whose old mappings go. On failure nothing has
    /// moved.
    pub fn relocate(&mut self, from: u64, to: u64, size: u64) -> Result<(), Error> {
        for offset in (0..size).step_by(PAGE as usize) {
            self.slot_or_create(to + offset)?;
        }
        self.unmap(to, to + size);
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
                    let frame = entry & FRAME;
                    if entry == 0 {
                        complete = false;
                    } else if marks(entry) == 0 && frame != 0 {
                        if entry & PRESENT != 0 {
                            self.memory.zero_frame(frame);
                        } else {
                            // It needs no frame until it gets rights.
                            self.replace(page, slot, entry & !FRAME);
                            self.pool.release(frame);
                        }
                    }
                    page + PAGE
                }
                Slot::Hole(size) | Slot::Large(size) => {
                    complete = false;
                    (page & !(size - 1)) + size
                }
            };
        }
        complete
    }
}

/// Whether an entry belongs to the process. The other entries are the
/// kernel's own mappings, which every process root holds.
const fn is_user(entry: u64, level: u32) -> bool {
    if level == 1 {
        entry & USER != 0 || (entry & PRESENT == 0 && entry & MAPPED != 0)
    } else {
        entry & (PRESENT | USER) == PRESENT | USER && !(entry & LARGE != 0 && level < 4)
    }
}

impl<M: Memory, const WORDS: usize> AddressSpace<'_, M, WORDS> {
    /// Copy the whole address space, contents included, and return the new
    /// root. Kernel mappings are shared, not copied.
    pub fn duplicate(&mut self) -> Result<u64, Error> {
        self.copy_table(self.root, self.levels)
    }

    fn copy_table(&mut self, table: u64, level: u32) -> Result<u64, Error> {
        let copy = self.new_frame()?;
        for offset in (0..PAGE).step_by(8) {
            let entry = self.memory.read(table + offset);
            match self.copy_entry(entry, level) {
                Ok(0) => {}
                Ok(entry) => self.memory.write(copy + offset, entry),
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
        if !is_user(entry, level) || from == 0 {
            return Ok(entry);
        }
        if level == 1 && entry & BORROWED != 0 {
            return Ok(entry);
        }
        let to = if level == 1 {
            let frame = self.pool.allocate().ok_or(Error::NoMemory)?;
            self.memory.copy_frame(from, frame);
            frame
        } else {
            self.copy_table(from, level - 1)?
        };
        Ok(entry & !FRAME | to)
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
            } else if level == 1 {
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
        self.empty_table(root, self.levels);
    }

    fn empty_table(&mut self, table: u64, level: u32) {
        for offset in (0..PAGE).step_by(8) {
            let entry = self.memory.read(table + offset);
            if !is_user(entry, level) {
                continue;
            }
            if level == 1 {
                self.memory.write(table + offset, 0);
                if entry & BORROWED == 0 {
                    self.pool.release(entry & FRAME);
                }
            } else {
                self.empty_table(entry & FRAME, level - 1);
            }
        }
    }

    /// Free an address space that no processor uses any more, with its root.
    pub fn free(&mut self, root: u64) {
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
        if level == 1 {
            if entry & BORROWED == 0 {
                self.pool.release(entry & FRAME);
            }
        } else {
            self.free_table(entry & FRAME, level - 1);
        }
    }

    fn new_frame(&mut self) -> Result<u64, Error> {
        let frame = self.pool.allocate().ok_or(Error::NoMemory)?;
        self.memory.zero_frame(frame);
        Ok(frame)
    }

    /// The physical address behind a writable user address.
    fn writable_physical(&self, address: u64) -> Option<u64> {
        let Slot::Page(_, entry) = self.slot(address) else { return None };
        self.accessible(address, 1, true).then_some((entry & FRAME) + address % PAGE)
    }
}

#[cfg(target_os = "none")]
pub mod kernel {
    //! The live process root, reached through the direct map.

    use super::*;
    use crate::mm::allocator_claim::page_allocator_allocate;
    use crate::mm::allocator_mapping::page_allocator_mapping_resolve_direct_alias;
    use core::arch::asm;

    /// 1 GiB, halved until the machine has a free range that large.
    const POOL_WORDS: usize = 4096;
    const SMALLEST_POOL: u64 = 256;
    const OWNER_USER_IMAGE: u32 = crate::elf64::initial_stack::PAGE_OWNER_USER_IMAGE;

    static mut POOL: FramePool<POOL_WORDS> = FramePool::EMPTY;
    /// Virtual minus physical address in the direct map.
    static mut DIRECT_OFFSET: u64 = 0;

    extern "sysv64" {
        fn paging_global_lock_try_acquire() -> u32;
        fn paging_global_lock_release();
    }

    /// The address of a kernel symbol, without a load from the GOT.
    macro_rules! address {
        ($symbol:path) => {{
            let value: u64;
            // SAFETY: LEA only computes a resident symbol's address.
            unsafe {
                asm!("lea {}, [rip + {}]", out(reg) value, sym $symbol,
                    options(nomem, nostack, preserves_flags));
            }
            value
        }};
    }

    pub struct DirectMap {
        offset: u64,
    }

    impl DirectMap {
        /// Where the kernel sees `physical`.
        pub fn alias(&self, physical: u64) -> u64 {
            physical.wrapping_add(self.offset)
        }

        /// Recover a physical address from a verified direct-map alias.
        pub fn physical(&self, alias: u64) -> Option<u64> {
            alias.checked_sub(self.offset)
        }
    }

    impl Memory for DirectMap {
        fn read(&self, physical: u64) -> u64 {
            // SAFETY: only entries of the live page tables are read. They are
            // allocator memory, which every process root maps directly.
            unsafe { (self.alias(physical) as *const u64).read_volatile() }
        }
        fn write(&mut self, physical: u64, value: u64) {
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
            // SAFETY: drops one translation. Only this processor runs
            // processes, so no other one can hold it.
            unsafe { asm!("invlpg [{}]", in(reg) virtual_address, options(nostack, preserves_flags)) }
        }
    }

    pub type ProcessSpace = AddressSpace<'static, DirectMap, POOL_WORDS>;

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
            ((address!(DIRECT_OFFSET) as *const u64).read_volatile(),
                &mut *(address!(POOL) as *mut FramePool<POOL_WORDS>))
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

    /// Where the kernel sees a frame of the pool.
    pub fn alias(physical: u64) -> u64 {
        with_current(|space| space.memory.alias(physical))
    }

    /// Convert a kernel direct-map alias to a physical address without
    /// borrowing the current process's frame pool.
    pub fn physical(alias: u64) -> Option<u64> {
        let offset = unsafe { (address!(DIRECT_OFFSET) as *const u64).read_volatile() };
        alias.checked_sub(offset)
    }

    /// Whether the address space with this root maps any part of this physical
    /// range as borrowed file backing, including pages protected PROT_NONE.
    pub fn has_borrowed_mapping(root: u64, physical_start: u64, physical_end: u64) -> bool {
        with_current(|space| {
            space.root = root;
            space.has_borrowed_mapping(physical_start, physical_end)
        })
    }

    /// A zeroed frame of the pool, or zero when it is empty.
    pub fn zero_frame() -> u64 {
        with_current(|space| space.new_frame()).unwrap_or(0)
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

    /// The physical address behind an aligned word that the running process
    /// may read. It names the word in every process that maps it.
    pub fn word(address: u64) -> Option<u64> {
        with_current(|space| match space.slot(address) {
            Slot::Page(_, entry) if address % 4 == 0 && space.accessible(address, 4, false) => {
                Some((entry & FRAME) + address % PAGE)
            }
            _ => None,
        })
    }

    /// Store a word in another process's memory if the process could.
    pub fn write_word(root: u64, address: u64, value: u32) {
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
        use crate::bus::nvme::kernel::{give_cache_memory, CACHE_BLOCKS};
        let mut blocks = CACHE_BLOCKS;
        while blocks >= SMALLEST_CACHE {
            if let Some(base) = reserve(allocator, blocks) {
                // SAFETY: checks the new range against the caller's records.
                let alias = unsafe { page_allocator_mapping_resolve_direct_alias(base, blocks, alias_context) };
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
        let pool = unsafe { &mut *(address!(POOL) as *mut FramePool<POOL_WORDS>) };
        if pool.is_assigned() {
            pool.release_all();
            return true;
        }
        let mut frames = FramePool::<POOL_WORDS>::CAPACITY;
        while frames >= SMALLEST_POOL {
            if let Some(base) = reserve(allocator, frames) {
                // SAFETY: checks the new range against the caller's records.
                let alias = unsafe { page_allocator_mapping_resolve_direct_alias(base, frames, alias_context) };
                if alias == 0 {
                    return false;
                }
                // SAFETY: as for `pool`.
                unsafe { (address!(DIRECT_OFFSET) as *mut u64).write_volatile(alias.wrapping_sub(base)) };
                pool.assign(base, frames);
                // SAFETY: forwarded caller contract.
                unsafe {
                    prepare_screen(allocator, alias_context);
                    prepare_disk_cache(allocator, alias_context);
                }
                return true;
            }
            frames /= 2;
        }
        false
    }
}

/// Host-side ext4 harness builds do not create hardware page tables. Treat
/// arena pointers as their own addresses.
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
    use std::vec::Vec;

    /// Sparse physical memory that records flushed addresses.
    #[derive(Default)]
    pub(crate) struct Fake {
        pub words: HashMap<u64, u64>,
        pub flushed: Vec<u64>,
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
    }

    pub(crate) type Space<'a> = AddressSpace<'a, Fake, 2>;
    pub(crate) const ROOT: u64 = 0x9000;
    pub(crate) const FRAME_MASK: u64 = super::FRAME;
    pub(crate) const BORROWED_FLAG: u64 = super::BORROWED;
    const POOL: u64 = 0x10_0000;
    const AT: u64 = 0x7000_0000_0000;
    pub(crate) const RW: Access = Access { read: true, write: true, execute: false };
    const R: Access = Access { read: true, write: false, execute: false };
    const RX: Access = Access { read: true, write: false, execute: true };
    const NONE: Access = Access { read: false, write: false, execute: false };

    pub(crate) fn pool() -> FramePool<2> {
        let mut pool = FramePool::EMPTY;
        pool.assign(POOL, 100);
        pool
    }

    pub(crate) fn space(pool: &mut FramePool<2>) -> Space<'_> {
        AddressSpace { memory: Fake::default(), pool, root: ROOT, levels: 4 }
    }

    pub(crate) fn entry(space: &Space<'_>, address: u64) -> u64 {
        match space.slot(address) {
            Slot::Page(_, entry) => entry,
            _ => 0,
        }
    }

    #[test]
    fn a_copied_address_space_has_its_own_frames_and_shares_kernel_mappings() {
        let mut pool = pool();
        let mut space = space(&mut pool);
        // A kernel table at the top level, and a kernel page next to a user one.
        space.memory.write(ROOT + 511 * 8, 0x5000 | PRESENT | WRITE);
        space.map_zero(AT, AT + 2 * PAGE, RW).unwrap();
        space.protect(AT + PAGE, AT + 2 * PAGE, NONE).unwrap();
        let Slot::Page(slot, _) = space.slot(AT) else { panic!() };
        let kernel_page = 0x6000 | PRESENT | WRITE | MAPPED;
        space.memory.write(slot + 16, kernel_page);
        let (first, second) = (entry(&space, AT), entry(&space, AT + PAGE));
        space.memory.write((first & FRAME) + 8, 77);
        let free = space.pool.free;

        let root = space.duplicate().unwrap();
        let original = core::mem::replace(&mut space.root, root);
        for (old, address) in [(first, AT), (second, AT + PAGE)] {
            let new = entry(&space, address);
            assert_eq!(new & !FRAME, old & !FRAME);
            assert_ne!(new & FRAME, old & FRAME);
        }
        assert_eq!(space.memory.read((entry(&space, AT) & FRAME) + 8), 77);
        assert_eq!(entry(&space, AT + 2 * PAGE), kernel_page);
        assert_eq!(space.memory.read(root + 511 * 8), 0x5000 | PRESENT | WRITE);
        assert_eq!(space.writable_physical(AT + 9), Some((entry(&space, AT) & FRAME) + 9));
        assert_eq!(space.writable_physical(AT + PAGE), None);

        space.root = original;
        space.free(root);
        assert_eq!(space.pool.free, free);
        assert_eq!(entry(&space, AT), first);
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
        space.map_zero(AT, AT + 60 * PAGE, RW).unwrap();
        let free = space.pool.free;
        assert_eq!(space.duplicate(), Err(Error::NoMemory));
        assert_eq!(space.pool.free, free);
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
        space.map_zero(AT, AT + 4 * PAGE, RW).unwrap();
        let free = space.pool.free;
        space.unmap(AT + PAGE, AT + 2 * PAGE);
        space.unmap(AT - 0x4000_0000, AT + 3 * PAGE);
        assert_eq!(space.pool.free, free + 3);
        assert!(space.is_free(AT - 0x4000_0000, AT + 3 * PAGE) && !space.is_free(AT, AT + 4 * PAGE));
        assert!(space.memory.flushed.ends_with(&[AT + PAGE, AT, AT + 2 * PAGE]));
    }

    #[test]
    fn a_page_without_rights_keeps_its_contents_and_its_address() {
        let mut pool = pool();
        let mut space = space(&mut pool);
        space.map_zero(AT, AT + PAGE, RW).unwrap();
        let frame = entry(&space, AT) & FRAME;
        space.protect(AT, AT + PAGE, NONE).unwrap();
        assert_eq!(entry(&space, AT) & (PRESENT | FRAME), frame);
        assert!(!space.is_free(AT, AT + PAGE));
        space.protect(AT, AT + PAGE, R).unwrap();
        assert_eq!(entry(&space, AT), leaf(frame, R, 0));
        // Reserved address space takes no frame until it gets rights.
        let free = space.pool.free;
        space.map_zero(AT + PAGE, AT + 3 * PAGE, NONE).unwrap();
        assert_eq!(space.pool.free, free);
        space.protect(AT + PAGE, AT + 2 * PAGE, RW).unwrap();
        assert_eq!(space.pool.free, free - 1);
        assert!(space.accessible(AT + PAGE, PAGE, true));
        assert_eq!(space.protect(AT + 2 * PAGE, AT + 4 * PAGE, R), Err(Error::NotMapped));
        assert!(space.accessible(AT + 2 * PAGE, PAGE, false));
    }

    #[test]
    fn moved_pages_keep_frames_and_rights() {
        let mut pool = pool();
        let mut space = space(&mut pool);
        let to = AT + (1 << 30);
        space.map_zero(AT, AT + PAGE, RW).unwrap();
        space.map_zero(AT + PAGE, AT + 2 * PAGE, NONE).unwrap();
        space.map_zero(to, to + PAGE, R).unwrap();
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
        space.map_zero(AT, AT + 2 * PAGE, RW).unwrap();
        space.map(AT + 2 * PAGE, AT + 3 * PAGE, RW, false, Some(|_, _| Ok(()))).unwrap();
        let frames = [0, 1, 2].map(|index| entry(&space, AT + index * PAGE) & FRAME);
        for frame in frames {
            space.memory.write(frame + 8, 5);
        }
        space.protect(AT + PAGE, AT + 2 * PAGE, NONE).unwrap();
        // Changing rights does not forget where a page came from.
        space.protect(AT + 2 * PAGE, AT + 3 * PAGE, R).unwrap();
        let free = space.pool.free;
        assert!(space.discard(AT, AT + 3 * PAGE));
        assert_eq!(space.memory.read(frames[0] + 8), 0);
        assert_eq!(space.memory.read(frames[2] + 8), 5);
        assert_eq!(space.pool.free, free + 1);
        assert!(space.is_mapped(AT + PAGE, AT + 2 * PAGE));
        space.protect(AT + PAGE, AT + 2 * PAGE, R).unwrap();
        let frame = entry(&space, AT + PAGE) & FRAME;
        assert_eq!(space.memory.read(frame + 8), 0);
        assert!(!space.discard(AT, AT + 4 * PAGE));
        assert_eq!(space.zero_page_access(AT), Some(RW));
        assert_eq!(space.zero_page_access(AT + 2 * PAGE), None);
    }

    #[test]
    fn a_shared_file_page_cannot_become_writable() {
        let mut pool = pool();
        let mut space = space(&mut pool);
        space.map(AT, AT + PAGE, R, true, Some(|_, _| Ok(()))).unwrap();
        assert_eq!(space.protect(AT, AT + PAGE, RW), Err(Error::Denied));
        space.protect(AT, AT + PAGE, NONE).unwrap();
        assert_eq!(space.protect(AT, AT + PAGE, RW), Err(Error::Denied));
        space.protect(AT, AT + PAGE, RX).unwrap();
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
        assert!(space.has_borrowed_mapping(FILE_DATA + PAGE, FILE_DATA + 2 * PAGE));
        assert!(!space.has_borrowed_mapping(FILE_DATA + 2 * PAGE, FILE_DATA + 3 * PAGE));

        space.protect(AT, AT + 2 * PAGE, NONE).unwrap();
        assert!(space.has_borrowed_mapping(FILE_DATA, FILE_DATA + PAGE));
        assert_eq!(entry(&space, AT) & (FRAME | BORROWED), FILE_DATA | BORROWED);
        space.protect(AT, AT + 2 * PAGE, R).unwrap();
        space.protect(AT, AT + 2 * PAGE, RW).unwrap();

        let child = space.duplicate().unwrap();
        let original = core::mem::replace(&mut space.root, child);
        assert_eq!(entry(&space, AT) & (FRAME | BORROWED), FILE_DATA | BORROWED);
        assert_eq!(entry(&space, AT + PAGE) & (FRAME | BORROWED), FILE_DATA + PAGE | BORROWED);
        space.root = original;
        space.free(child);
        assert_eq!(space.pool.free, mapped_free);

        space.unmap(AT, AT + 2 * PAGE);
        assert_eq!(space.pool.free, mapped_free);
        assert!(!space.has_borrowed_mapping(FILE_DATA, FILE_DATA + 2 * PAGE));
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
        space.unmap(AT, AT + PAGE);
        assert!(!space.has_borrowed_mapping(FILE_DATA, FILE_DATA + PAGE));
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
        space.unmap(AT, AT + PAGE);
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
        assert_eq!(space.map_zero(AT, AT + 100 * PAGE, RW), Err(Error::NoMemory));
        assert_eq!(space.pool.free, 100);
        let mut fill = |index: u64, _: u64| if index == 2 { Err(-5) } else { Ok(()) };
        assert_eq!(space.map(AT, AT + 4 * PAGE, R, false, Some(&mut fill)), Err(Error::Fill(-5)));
        assert!(space.is_free(AT, AT + 4 * PAGE));
        assert_eq!(space.pool.free, 97); // Three page tables remain.
    }

    #[test]
    fn mapping_over_a_page_replaces_it_and_frees_the_old_frame() {
        let mut pool = pool();
        let mut space = space(&mut pool);
        space.map_zero(AT, AT + PAGE, RX).unwrap();
        let (old, free) = (entry(&space, AT) & FRAME, space.pool.free);
        let mut filled = Vec::new();
        let mut fill = |index: u64, frame: u64| {
            filled.push((index, frame));
            Ok(())
        };
        space.map(AT, AT + PAGE, RW, false, Some(&mut fill)).unwrap();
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
