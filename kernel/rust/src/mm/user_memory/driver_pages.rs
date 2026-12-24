//! Pages of a driver: only the kernel reaches them, and only through the driver's own
//! page tables. Whoever maps them keeps them away from the pages that all tables share.

use super::*;

impl<M: Memory> AddressSpace<'_, M> {
    /// Whether these page tables have nothing in the part of the top-level table where
    /// `start` lies.
    pub fn is_unused(&self, start: u64) -> bool {
        self.memory.read(entry_address(self.root, start, self.levels)) == 0
    }

    /// Where the entry of a page is, with new tables if they are missing.
    fn driver_entry(&mut self, page: u64) -> Result<u64, Error> {
        let mut table = self.root;
        for level in (2..=self.levels).rev() {
            let at = entry_address(table, page, level);
            let entry = self.memory.read(at);
            table = if entry & PRESENT == 0 {
                let frame = self.new_frame()?;
                self.memory.write(at, frame | PRESENT | WRITE);
                frame
            } else {
                entry & FRAME
            };
        }
        Ok(entry_address(table, page, 1))
    }

    /// Give the driver a zeroed page, and return its frame.
    pub fn add_driver_page(&mut self, page: u64, may_write: bool, may_execute: bool) -> Result<u64, Error> {
        let at = self.driver_entry(page)?;
        let frame = self.new_frame()?;
        let rights = if may_write { WRITE } else { 0 } | if may_execute { 0 } else { NO_EXECUTE };
        self.memory.write(at, frame | PRESENT | rights);
        Ok(frame)
    }

    /// Show the driver a page of a device's registers or memory. `bits` say how the
    /// processor keeps copies of it.
    pub fn add_device_page(&mut self, page: u64, physical: u64, bits: u64) -> Result<(), Error> {
        let at = self.driver_entry(page)?;
        self.memory.write(at, physical & FRAME | PRESENT | WRITE | NO_EXECUTE | BORROWED | bits);
        Ok(())
    }

    /// Frames in a row, with whatever they held.
    pub fn new_row(&mut self, count: u64) -> Option<u64> {
        self.pool.allocate_row(count)
    }

    /// Give the driver zeroed pages for a card. The frames of each `group` are in a row.
    /// `ready` is called with each frame before the driver has it.
    pub fn add_card_pages(
        &mut self, start: u64, count: u64, group: u64, bits: u64, ready: impl Fn(u64),
    ) -> Result<(), Error> {
        let mut done = 0;
        while done < count {
            let row = group.clamp(1, count - done);
            let Some(first) = self.pool.allocate_row(row) else {
                self.remove_driver_pages(start, done);
                return Err(Error::NoMemory);
            };
            for number in 0..row {
                let frame = first + number * PAGE;
                match self.driver_entry(start + (done + number) * PAGE) {
                    Ok(at) => {
                        self.memory.zero_frame(frame);
                        ready(frame);
                        self.memory.write(at, frame | PRESENT | WRITE | NO_EXECUTE | bits);
                    }
                    Err(error) => {
                        (number..row).for_each(|number| self.pool.release(first + number * PAGE));
                        self.remove_driver_pages(start, done + number);
                        return Err(error);
                    }
                }
            }
            done += row;
        }
        Ok(())
    }

    /// The physical address of what the driver has at `address`.
    pub fn driver_physical(&self, address: u64) -> Option<u64> {
        match self.any_slot(address) {
            Slot::Page(_, entry) if entry & PRESENT != 0 => Some(entry & FRAME | address % PAGE),
            _ => None,
        }
    }

    /// Take the pages from `start` on back. Their tables stay for the next ones.
    pub fn remove_driver_pages(&mut self, start: u64, count: u64) {
        for page in (0..count).map(|number| start + number * PAGE) {
            if let Slot::Page(at, entry) = self.any_slot(page) {
                if entry & PRESENT != 0 {
                    self.memory.write(at, 0);
                    self.memory.flush(page);
                    self.release_driver_page(entry);
                }
            }
        }
    }

    /// Give a page back, unless it belongs to a device.
    fn release_driver_page(&mut self, entry: u64) {
        if entry & BORROWED == 0 {
            self.pool.release(entry & FRAME);
        }
    }

    /// Where `count` pages in a row are free, with an empty page on each side.
    pub fn find_driver_pages(&self, start: u64, end: u64, count: u64) -> Option<u64> {
        let wanted = count.checked_add(1)?.checked_mul(PAGE)?;
        let (mut first, mut at) = (start, start);
        while at < end {
            let next = match self.any_slot(at) {
                Slot::Hole(size) => (at & !(size - 1)).saturating_add(size),
                Slot::Page(_, 0) => at + PAGE,
                _ => {
                    first = at + PAGE;
                    first
                }
            }.min(end);
            if next - first.min(next) > wanted {
                return Some(first + PAGE);
            }
            at = next;
        }
        None
    }

    /// Free the driver's page tables with all its pages, which lie from `start` to the
    /// end of the address space.
    pub fn free_driver(&mut self, root: u64, start: u64) {
        let at = entry_address(root, start, self.levels);
        let entry = self.memory.read(at);
        if entry & PRESENT != 0 {
            self.memory.write(at, 0);
            self.free_driver_table(entry & FRAME, self.levels - 1);
        }
        self.free(root);
    }

    fn free_driver_table(&mut self, table: u64, level: u32) {
        for offset in (0..PAGE).step_by(8) {
            let entry = self.memory.read(table + offset);
            if entry & PRESENT == 0 {
                continue;
            }
            if level > 1 {
                self.free_driver_table(entry & FRAME, level - 1);
            } else {
                self.release_driver_page(entry);
            }
        }
        self.pool.release(table);
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::{entry, pool, space, Space};
    use super::*;

    const START: u64 = 0xFFFF_FFFF_8000_0000;
    const END: u64 = START + (1 << 28);

    #[test]
    fn a_driver_gets_pages_that_programs_do_not_reach() {
        let mut pool = pool();
        let before = pool.free_count();
        let mut space = space(&mut pool);
        let root = space.new_page().unwrap();
        space.root = root;
        assert!(space.is_unused(START));
        let first = space.find_driver_pages(START, END, 2).unwrap();
        assert_eq!(first, START + PAGE);
        for page in [first, first + PAGE] {
            assert!(space.add_driver_page(page, true, false).is_ok());
        }
        assert!(!space.is_unused(START));
        let code = first + 0x10_0000;
        assert!(space.add_driver_page(code, false, true).is_ok());
        let flags = |space: &Space<'_>, page| entry(space, page) & !FRAME;
        assert_eq!(flags(&space, first), PRESENT | WRITE | NO_EXECUTE);
        assert_eq!(flags(&space, code), PRESENT);

        // The next ones keep a distance, and what is given back is used again.
        assert_eq!(space.find_driver_pages(START, END, 1), Some(first + 3 * PAGE));
        space.remove_driver_pages(first, 2);
        assert_eq!(space.memory.flushed, [first, first + PAGE]);
        assert_eq!(space.find_driver_pages(START, END, 2), Some(first));
        let behind_code = space.find_driver_pages(START, END, 0x200).unwrap();
        assert!(behind_code > code && behind_code < code + 3 * PAGE);
        assert_eq!(space.find_driver_pages(START, END, 1 << 16), None);
        assert_eq!(space.find_driver_pages(START, END, u64::MAX), None);

        // Pages of a device are not the pool's.
        let free = space.pool.free_count();
        for page in [first, first + PAGE] {
            assert!(space.add_device_page(page, 0xA300_0000, 1 << 4).is_ok());
        }
        assert_eq!(entry(&space, first), 0xA300_0000 | PRESENT | WRITE | NO_EXECUTE | BORROWED | 1 << 4);
        space.remove_driver_pages(first, 1);
        assert_eq!((entry(&space, first), space.pool.free_count()), (0, free));

        space.root = super::super::tests::ROOT;
        space.free_driver(root, START);
        assert_eq!(pool.free_count(), before);
    }

    #[test]
    fn a_card_gets_frames_in_a_row() {
        let mut pool = pool();
        let mut space = space(&mut pool);
        space.root = space.new_page().unwrap();
        // The tables come first, so that the rest is known.
        space.add_driver_page(START, true, false).unwrap();
        let free = space.pool.free_count();
        let seen = core::cell::Cell::new(0);
        let start = START + PAGE;
        assert!(space.add_card_pages(start, 11, 4, 1 << 3, |_| seen.set(seen.get() + 1)).is_ok());
        assert_eq!((space.pool.free_count(), seen.get()), (free - 11, 11));
        let frame = |space: &AddressSpace<'_, _>, page| space.driver_physical(start + page * PAGE).unwrap();
        for group in [0, 4] {
            let first = frame(&space, group);
            assert_eq!(first % (4 * PAGE), 0);
            assert!((0..4).all(|page| frame(&space, group + page) == first + page * PAGE));
        }
        assert_eq!(entry(&space, start) & !FRAME, PRESENT | WRITE | NO_EXECUTE | 1 << 3);
        assert_eq!(space.driver_physical(start + 5), Some(frame(&space, 0) + 5));
        assert_eq!(space.driver_physical(start + 11 * PAGE), None);

        // All frames are used only once, and a row that does not fit takes none.
        let before = space.pool.free_count();
        assert!(space.add_card_pages(start + 16 * PAGE, before + 1, 1, 0, |_| {}).is_err());
        assert!(space.add_card_pages(start + 16 * PAGE, before, before, 0, |_| {}).is_err());
        assert_eq!(space.pool.free_count(), before);
        assert!(space.add_card_pages(start + 16 * PAGE, before, 1, 0, |_| {}).is_ok());
        let mut frames: Vec<_> = (0..11).chain(16..16 + before).map(|page| frame(&space, page)).collect();
        frames.sort();
        frames.dedup();
        assert_eq!(frames.len() as u64, 11 + before);

        space.remove_driver_pages(start, 16 + before);
        assert_eq!(space.pool.free_count(), free);
    }

    #[test]
    fn without_memory_a_driver_gets_no_page() {
        let mut pool = pool();
        let mut space = space(&mut pool);
        space.root = space.new_page().unwrap();
        while space.new_page().is_some() {}
        assert!(space.add_driver_page(START, true, false).is_err());
    }
}
