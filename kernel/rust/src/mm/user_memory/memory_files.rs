//! Files that exist only in memory: those of `memfd_create`, and the memory that
//! an anonymous `MAP_SHARED` mapping shares with later children.
//!
//! Every file has page tables of its own, in which the address is the place in the
//! file. A page that nobody has used has no frame and reads as zeros, so a file can
//! be far larger than the memory. The file and every mapping of a page count as
//! users of its frame.

use super::*;

/// The first numbers belong to the rows of the file system. The others are for
/// shared memory without a descriptor.
const FIRST_AREA: usize = MOST_FILES / 2;
const _: () = assert!(crate::fs::ext4_rows::MAX_NODES as usize <= FIRST_AREA);

/// Enough for the largest file.
const LEVELS: u32 = 4;
/// Longer files could not be mapped.
pub const LARGEST: u64 = MOST_PAGES * PAGE;

#[derive(Clone, Copy)]
pub(super) struct MemoryFile {
    /// The page tables, or zero as long as no page was used.
    root: u64,
    size: u64,
    /// How many pages have a frame.
    pages: u64,
    exists: bool,
    /// Descriptors can find it. Without them it goes with its last mapping.
    open: bool,
    /// It was mapped for writing.
    written: bool,
}

impl MemoryFile {
    pub(super) const NONE: Self =
        Self { root: 0, size: 0, pages: 0, exists: false, open: false, written: false };
}

impl FramePool {
    fn memory_file(&self, file: u16) -> Option<&MemoryFile> {
        self.files.get(usize::from(file)).filter(|file| file.exists)
    }

    fn memory_file_mut(&mut self, file: u16) -> Option<&mut MemoryFile> {
        self.files.get_mut(usize::from(file)).filter(|file| file.exists)
    }

    /// The size of a file, and how many of its pages have a frame. `None` if this
    /// is no file in memory.
    pub fn memory_file_size(&self, file: u16) -> Option<(u64, u64)> {
        self.memory_file(file).map(|file| (file.size, file.pages))
    }

    /// Make the row's file an empty one in memory.
    pub fn open_memory_file(&mut self, file: u16) {
        if let Some(slot) = self.files.get_mut(usize::from(file)) {
            *slot = MemoryFile { exists: true, open: true, ..MemoryFile::NONE };
        }
    }
}

impl<M: Memory> AddressSpace<'_, M> {
    /// Memory of this size to share. Like a closed file, it goes when it is not
    /// mapped any more.
    pub fn new_shared_area(&mut self, size: u64) -> Option<u16> {
        let area = self.new_open_area(size)?;
        self.close_memory_file(area);
        Some(area)
    }

    /// The same, but it stays until it is closed.
    pub fn new_open_area(&mut self, size: u64) -> Option<u16> {
        let index = (FIRST_AREA..MOST_FILES).find(|&index| self.pool.memory_file(index as u16).is_none())?;
        *self.pool.files.get_mut(index)? = MemoryFile { size, exists: true, open: true, ..MemoryFile::NONE };
        Some(index as u16)
    }

    /// No descriptor can find the file any more.
    pub fn close_memory_file(&mut self, file: u16) {
        if let Some(known) = self.pool.memory_file_mut(file).filter(|file| file.open) {
            known.open = false;
            self.pool.closed_files += 1;
        }
    }

    /// The first closed file from this number on for which no page table waits.
    pub fn closed_file(&self, from: u16) -> Option<u16> {
        if self.pool.closed_files == 0 {
            return None;
        }
        (from..MOST_FILES as u16).find(|&file| {
            self.pool.memory_file(file).is_some_and(|known| !known.open) && !self.pool.waits_for(file)
        })
    }

    /// Free a closed file. Mappings keep the pages that they have.
    pub fn free_closed_file(&mut self, file: u16) {
        let Some(known) = self.pool.memory_file_mut(file).filter(|known| !known.open) else { return };
        let root = core::mem::replace(known, MemoryFile::NONE).root;
        self.pool.closed_files -= 1;
        if root != 0 {
            self.free_table(root, LEVELS);
        }
    }

    /// Do something in the page tables of a file.
    fn within<R>(&mut self, root: u64, operation: impl FnOnce(&mut Self) -> R) -> R {
        let own = (self.root, self.levels);
        (self.root, self.levels) = (root, LEVELS);
        let result = operation(self);
        (self.root, self.levels) = own;
        result
    }

    /// The frame of a page of the file. Without `create`, only if it has one.
    pub fn memory_file_page(&mut self, file: u16, page: u64, create: bool) -> Result<Option<u64>, Error> {
        const EFAULT: i64 = -14;
        let known = self.pool.memory_file(file).ok_or(Error::NotMapped)?;
        let (mut root, at) = (known.root, page.saturating_mul(PAGE));
        if at >= known.size {
            return Err(Error::Fill(EFAULT));
        }
        if root == 0 {
            if !create {
                return Ok(None);
            }
            root = self.new_frame()?;
            if let Some(known) = self.pool.memory_file_mut(file) {
                known.root = root;
            }
        }
        let (frame, new) = self.within(root, |tables| {
            if let Slot::Page(_, entry) = tables.slot(at) {
                if entry != 0 {
                    return Ok((Some(entry & FRAME), false));
                }
            }
            if !create {
                return Ok((None, false));
            }
            let slot = tables.slot_or_create(at)?;
            let frame = tables.new_frame()?;
            tables.memory.write(slot, leaf(frame, Access::default(), 0));
            Ok((Some(frame), true))
        })?;
        if let Some(known) = self.pool.memory_file_mut(file).filter(|_| new) {
            known.pages += 1;
        }
        Ok(frame)
    }

    /// Give the file another size. What it loses is gone, and zero if it grows
    /// again. Returns whether it is a file in memory.
    pub fn resize_memory_file(&mut self, file: u16, size: u64) -> bool {
        let Some(known) = self.pool.memory_file_mut(file) else { return false };
        let (root, old) = (known.root, known.size);
        known.size = size;
        if root == 0 || size >= old {
            return true;
        }
        let removed = self.within(root, |tables| tables.cut(size, old));
        if let Some(known) = self.pool.memory_file_mut(file) {
            known.pages = known.pages.saturating_sub(removed);
        }
        true
    }

    /// Remove what is between these places in the file whose tables are current.
    /// Returns how many frames it has lost.
    fn cut(&mut self, start: u64, end: u64) -> u64 {
        let mut removed = 0;
        let mut page = start & !(PAGE - 1);
        while page < end {
            page = match self.slot(page) {
                Slot::Page(slot, entry) => {
                    let frame = entry & FRAME;
                    if entry != 0 && page < start {
                        self.clear_from(frame, start - page);
                    } else if entry != 0 && self.pool.is_shared(frame) {
                        // Whoever has mapped it goes on seeing the file.
                        self.memory.zero_frame(frame);
                    } else if entry != 0 {
                        self.memory.write(slot, 0);
                        self.pool.release(frame);
                        removed += 1;
                    }
                    page + PAGE
                }
                Slot::Area(_, _, size) | Slot::Hole(size) | Slot::Kernel(size) => (page & !(size - 1)) + size,
            };
        }
        removed
    }

    /// Clear the frame from this byte on.
    fn clear_from(&mut self, frame: u64, start: u64) {
        let word = frame + (start & !7);
        let kept = self.memory.read(word) & ((1 << (start % 8 * 8)) - 1);
        self.memory.write(word, kept);
        for at in (word + 8..frame + PAGE).step_by(8) {
            self.memory.write(at, 0);
        }
    }

    /// Whether this file exists only in memory.
    pub fn is_memory_file(&self, file: u16) -> bool {
        self.pool.memory_file(file).is_some()
    }

    /// Whether a program may still write to the file through a mapping.
    pub fn is_memory_file_written(&mut self, file: u16) -> bool {
        let Some(known) = self.pool.memory_file(file).filter(|file| file.written) else { return false };
        let (root, size) = (known.root, known.size);
        let mapped = self.pool.waits_for(file) || root != 0 && self.within(root, |tables| {
            let mut page = 0;
            while page < size {
                page = match tables.slot(page) {
                    Slot::Page(_, entry) if entry != 0 && tables.pool.is_shared(entry & FRAME) => return true,
                    Slot::Page(..) => page + PAGE,
                    Slot::Area(_, _, size) | Slot::Hole(size) | Slot::Kernel(size) => (page & !(size - 1)) + size,
                };
            }
            false
        });
        if let Some(known) = self.pool.memory_file_mut(file) {
            known.written = mapped;
        }
        mapped
    }

    /// Map a file in memory from this page on, so that all see what one writes.
    pub fn map_shared(
        &mut self, start: u64, end: u64, access: Access, (file, first): (u16, u64), no_write: bool,
    ) -> Result<(), Error> {
        let pages = end.saturating_sub(start) / PAGE;
        if first.checked_add(pages).is_none_or(|last| last > MOST_PAGES) {
            return Err(Error::NoMemory);
        }
        let marks = SHARED | if no_write { NO_WRITE } else { 0 };
        let result = self.map_with(start, end, access, Some((file, first)), marks);
        if let Some(known) = self.pool.memory_file_mut(file).filter(|_| !no_write) {
            known.written = true;
        }
        result
    }
}

#[cfg(target_os = "none")]
pub mod kernel {
    //! The files as system calls use them.

    use super::super::kernel::with_current;
    use super::*;

    const ENOSPC: i64 = -28;

    /// Free the closed files that no process has mapped any more. After everything
    /// that removes mappings or the last descriptor of a file.
    pub fn free_closed() {
        crate::syscall::shared_segments::close_unused();
        let Some(first) = with_current(|space| space.closed_file(0)) else { return };
        let used = crate::process::kernel::mapped_files();
        let mut from = first;
        while let Some(file) = with_current(|space| space.closed_file(from)) {
            if !used.has(file.into()) {
                with_current(|space| space.free_closed_file(file));
            }
            from = file + 1;
        }
    }

    /// The size of the file, and how many pages it uses.
    pub fn size(file: u16) -> Option<(u64, u64)> {
        with_current(|space| space.pool.memory_file_size(file))
    }

    /// Give each part of a range that lies in one page to `operation`: the page,
    /// where the part starts in it, how much was done before, and its length.
    fn parts(
        offset: u64, length: u64, mut operation: impl FnMut(u64, u64, u64, u64) -> Result<(), i64>,
    ) -> Result<(), i64> {
        let mut done = 0;
        while done < length {
            let at = offset + done;
            let count = (PAGE - at % PAGE).min(length - done);
            operation(at / PAGE, at % PAGE, done, count)?;
            done += count;
        }
        Ok(())
    }

    /// Copy a part of the file, which lies within its size.
    ///
    /// # Safety
    /// `destination` is writable for `length` bytes.
    pub unsafe fn read(file: u16, offset: u64, length: u64, destination: u64) -> i64 {
        let result = parts(offset, length, |page, start, done, count| {
            let target = (destination + done) as *mut u8;
            let frame = with_current(|space| {
                space.memory_file_page(file, page, false).map(|frame| frame.map(|frame| space.memory.alias(frame)))
            }).map_err(|_| -5)?;
            // SAFETY: the parts stay within the frame and the caller's memory.
            unsafe {
                match frame {
                    Some(source) => core::ptr::copy((source + start) as *const u8, target, count as usize),
                    None => target.write_bytes(0, count as usize),
                }
            }
            Ok(())
        });
        result.map_or_else(|error| error, |()| length as i64)
    }

    /// Write to a part of the file, which grows if it is too short.
    ///
    /// # Safety
    /// `source` is readable for `length` bytes.
    pub unsafe fn write(file: u16, offset: u64, length: u64, source: u64) -> i64 {
        let Some(end) = offset.checked_add(length).filter(|&end| end <= LARGEST) else { return -27 }; // EFBIG
        let old = size(file).map_or(0, |(size, _)| size);
        if end > old {
            with_current(|space| space.resize_memory_file(file, end));
        }
        let mut written = 0;
        let result = parts(offset, length, |page, start, done, count| {
            let frame = with_current(|space| {
                space.memory_file_page(file, page, true).ok().flatten().map(|frame| space.memory.alias(frame))
            }).ok_or(ENOSPC)?;
            // SAFETY: the parts stay within the frame and the caller's memory.
            unsafe { core::ptr::copy((source + done) as *const u8, (frame + start) as *mut u8, count as usize) };
            written = done + count;
            Ok(())
        });
        if result.is_err() && end > old {
            with_current(|space| space.resize_memory_file(file, old.max(offset + written)));
        }
        if written == 0 { ENOSPC } else { written as i64 }
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::{entry, pool, space, RW};
    use super::*;

    const AT: u64 = 0x7000_0000_0000;
    const GIB: u64 = 1 << 30;

    #[test]
    fn a_huge_file_needs_memory_only_for_used_pages() {
        let mut pool = pool();
        let mut space = space(&mut pool);
        let all = space.pool.free;
        space.pool.open_memory_file(3);
        assert!(space.resize_memory_file(3, 16 * GIB));
        let page = 15 * GIB / PAGE;
        space.map_shared(AT, AT + 2 * PAGE, RW, (3, page), false).unwrap();
        // The same page at two addresses.
        space.map_shared(AT + 8 * PAGE, AT + 9 * PAGE, RW, (3, page), false).unwrap();
        assert!(space.accessible(AT, 1, true) && space.accessible(AT + 8 * PAGE, 1, true));
        assert_eq!(entry(&space, AT) & FRAME, entry(&space, AT + 8 * PAGE) & FRAME);
        assert_eq!(space.memory_file_page(3, page, false), Ok(Some(entry(&space, AT) & FRAME)));
        assert_eq!(space.memory_file_page(3, page + 1, false), Ok(None));
        assert_eq!(space.pool.memory_file_size(3), Some((16 * GIB, 1)));
        assert!(space.is_memory_file_written(3));
        space.unmap(AT, AT + 9 * PAGE).unwrap();
        assert!(!space.is_memory_file_written(3));
        assert_eq!(space.closed_file(0), None);
        space.close_memory_file(3);
        assert_eq!((space.closed_file(0), space.closed_file(4)), (Some(3), None));
        space.free_closed_file(3);
        assert_eq!(space.pool.memory_file_size(3), None);
        // The tables of the process stay.
        assert_eq!(space.pool.free, all - 3);
    }

    #[test]
    fn a_child_sees_what_its_parent_writes_to_shared_memory() {
        let mut pool = pool();
        let mut space = space(&mut pool);
        let area = space.new_shared_area(2 * PAGE).unwrap();
        space.map_shared(AT, AT + 2 * PAGE, RW, (area, 0), false).unwrap();
        assert!(space.accessible(AT, 1, true));
        let child = space.duplicate().unwrap();
        assert!(space.accessible(AT, 2 * PAGE, true));
        let frames = [AT, AT + PAGE].map(|page| entry(&space, page) & FRAME);
        // The parent does not need the second page to come from the file again,
        // but the child does.
        assert!(space.pool.waits_for(area));
        assert_eq!(space.closed_file(0), None);
        let parent = core::mem::replace(&mut space.root, child);
        assert!(space.accessible(AT, 2 * PAGE, true));
        assert_eq!([AT, AT + PAGE].map(|page| entry(&space, page) & FRAME), frames);
        // New rights do not take the page away from the others.
        space.protect(AT, AT + PAGE, Access::default()).unwrap();
        space.protect(AT, AT + PAGE, RW).unwrap();
        assert_ne!(entry(&space, AT) & WRITE, 0);
        // Now the mappings alone keep the memory.
        assert_eq!(space.closed_file(0), Some(area));
        space.free_closed_file(area);
        assert_eq!(space.pool.memory_file_size(area), None);
        let free = space.pool.free;
        space.unmap(AT, AT + 2 * PAGE).unwrap();
        assert_eq!(space.pool.free, free);
        space.root = parent;
        space.unmap(AT, AT + 2 * PAGE).unwrap();
        assert_eq!(space.pool.free, free + 2);
    }

    #[test]
    fn a_private_page_shows_the_file_until_it_is_written() {
        let mut pool = pool();
        let mut space = space(&mut pool);
        space.pool.open_memory_file(3);
        space.resize_memory_file(3, 2 * PAGE);
        let only_read = Access { write: false, ..RW };
        space.map_later(AT, AT + 2 * PAGE, only_read, Some((3, 0))).unwrap();
        space.map_later(AT + 8 * PAGE, AT + 10 * PAGE, RW, Some((3, 0))).unwrap();
        // Nothing is in the file yet, and all see what comes later.
        assert!(space.accessible(AT, 1, false) && space.accessible(AT + 8 * PAGE, 1, false));
        let frame = space.memory_file_page(3, 0, false).unwrap().unwrap();
        assert_eq!([AT, AT + 8 * PAGE].map(|page| entry(&space, page) & FRAME), [frame; 2]);
        assert_eq!(entry(&space, AT + 8 * PAGE) & WRITE, 0);
        assert_eq!(space.provide(AT, true, false), Outcome::Denied);
        space.memory.write(frame, 7);
        // The first write gives the page its own copy.
        assert!(space.accessible(AT + 8 * PAGE, 1, true));
        let copy = entry(&space, AT + 8 * PAGE) & FRAME;
        assert_ne!(copy, frame);
        assert_ne!(entry(&space, AT + 8 * PAGE) & WRITE, 0);
        space.memory.write(frame, 8);
        assert_eq!((space.memory.read(copy), entry(&space, AT) & FRAME), (7, frame));
        // That is so too if a write is the first use, or if the right to write comes later.
        assert!(space.accessible(AT + 9 * PAGE, 1, true));
        let last = space.memory_file_page(3, 1, false).unwrap().unwrap();
        assert_ne!(entry(&space, AT + 9 * PAGE) & FRAME, last);
        space.protect(AT, AT + PAGE, RW).unwrap();
        assert!(space.accessible(AT, 1, true));
        assert_ne!(entry(&space, AT) & FRAME, frame);
        assert_eq!(space.memory.read(entry(&space, AT) & FRAME), 8);
        // Everything is given back.
        space.unmap(AT, AT + 10 * PAGE).unwrap();
        let free = space.pool.free;
        space.close_memory_file(3);
        space.free_closed_file(3);
        assert!(space.pool.free >= free + 2);
        assert!(!space.pool.is_shared(frame) && !space.pool.is_shared(copy));
    }

    #[test]
    fn what_a_file_loses_is_zero_when_it_grows_again() {
        let mut pool = pool();
        let mut space = space(&mut pool);
        space.pool.open_memory_file(3);
        space.resize_memory_file(3, 3 * PAGE);
        space.map_shared(AT, AT + 4 * PAGE, RW, (3, 0), false).unwrap();
        // Nothing is beyond the end.
        assert_eq!(space.provide(AT + 3 * PAGE, false, false), Outcome::Failed);
        let mut frames = [0; 3];
        for (page, frame) in (0..).zip(&mut frames) {
            *frame = space.memory_file_page(3, page, true).unwrap().unwrap();
            space.memory.write(*frame, u64::MAX);
            space.memory.write(*frame + 8, u64::MAX);
        }
        assert!(space.accessible(AT + PAGE, 1, true));
        space.unmap(AT + 2 * PAGE, AT + 4 * PAGE).unwrap();
        // The neighbors were mapped with it, but the last page is not any more.
        assert!(space.resize_memory_file(3, 3));
        assert_eq!(space.pool.memory_file_size(3), Some((3, 2)));
        space.resize_memory_file(3, 3 * PAGE);
        assert_eq!(space.memory_file_page(3, 1, false), Ok(Some(frames[1])));
        assert_eq!(space.memory_file_page(3, 2, false), Ok(None));
        let words = [frames[0], frames[0] + 8, frames[1]].map(|at| space.memory.read(at));
        assert_eq!(words, [0xFF_FFFF, 0, 0]);
    }

    #[test]
    fn without_memory_a_file_gives_everything_back() {
        for spare in 0..5 {
            let mut pool = pool();
            let mut space = space(&mut pool);
            let all = space.pool.free;
            space.pool.open_memory_file(3);
            space.resize_memory_file(3, PAGE);
            let mut taken = std::vec::Vec::new();
            while space.pool.free > spare {
                taken.push(space.pool.allocate().unwrap());
            }
            assert_eq!(space.memory_file_page(3, 0, true), Err(Error::NoMemory));
            space.close_memory_file(3);
            space.free_closed_file(3);
            assert_eq!(space.pool.free, spare);
            taken.into_iter().for_each(|frame| space.pool.release(frame));
            assert_eq!(space.pool.free, all);
        }
    }
}
