//! Allocation and resizing in the fixed ext4 RAM snapshot. All ranges below
//! are in filesystem blocks until the boundary with the byte-addressed ABI.

use core::ops::Range;

/// The most memory that all files share, and so the longest a file can get.
pub const CACHE_BYTES: usize = 256 << 20;
type FreeMap = [u8; CACHE_BYTES / 1024];
/// A page of the disk and of memory. Changes are noted for whole pages.
const PAGE: usize = 4096;

#[derive(Clone, Copy)]
struct Arena {
    base: usize,
    shift: u32,
    used: usize,
    capacity: usize,
}

impl Arena {
    fn new(base: usize, block: usize, used: usize, capacity: usize) -> Option<Self> {
        if base == 0 || !matches!(block, 1024 | 2048 | 4096)
            || capacity > CACHE_BYTES || used > capacity
            || (used | capacity) & (block - 1) != 0
        {
            return None;
        }
        base.checked_add(capacity)?;
        let shift = block.trailing_zeros();
        Some(Self { base, shift, used: used >> shift, capacity: capacity >> shift })
    }

    fn bytes(self, blocks: usize) -> usize {
        blocks << self.shift
    }

    fn blocks(self, bytes: usize) -> Option<usize> {
        if bytes > CACHE_BYTES {
            return None;
        }
        Some((bytes + self.bytes(1) - 1) >> self.shift)
    }

    fn whole_blocks(self, bytes: usize) -> Option<usize> {
        let blocks = self.blocks(bytes)?;
        (self.bytes(blocks) == bytes).then_some(blocks)
    }

    /// The first run of free blocks that is long enough. The last run goes on
    /// into the unused tail.
    fn find(self, count: usize, free: impl Fn(usize) -> bool) -> Option<Range<usize>> {
        if count == 0 || count > self.capacity {
            return None;
        }
        let mut run = 0;
        for index in 0..self.used {
            run = if free(index) { run + 1 } else { 0 };
            if run == count {
                return Some(index + 1 - count..index + 1);
            }
        }
        let start = self.used - run;
        (start + count <= self.capacity).then_some(start..start + count)
    }

    fn locate(self, map: &FreeMap, count: usize) -> Option<Range<usize>> {
        self.find(count, |i| map.get(i).is_some_and(|&b| b != 0))
    }

    /// Check the complete existing reservation, including any capacity kept
    /// after truncation. It cannot overlap a run the allocator might choose.
    fn backing(self, map: &FreeMap, address: usize, size: usize, saved: usize)
        -> Option<Range<usize>>
    {
        let needed = self.blocks(size)?;
        let count = if saved == 0 { needed } else { self.whole_blocks(saved)? };
        if count < needed {
            return None;
        }
        if count == 0 {
            return Some(0..0);
        }
        let start = self.whole_blocks(address.checked_sub(self.base)?)?;
        let range = start..start.checked_add(count)?;
        if range.end > self.used || map.get(range.clone())?.iter().any(|&b| b != 0) {
            return None;
        }
        Some(range)
    }

    /// Whether a block that no one uses is at `index`.
    fn is_free(self, map: &FreeMap, index: usize) -> bool {
        index < self.capacity && (index >= self.used || map.get(index).is_some_and(|&b| b != 0))
    }

    /// Where a reservation goes that grows to `needed` blocks. It stays where it
    /// is if the blocks after it are free. If it has to move, it takes `spare`
    /// more blocks if it can, so that a file that grows in small steps is not
    /// copied each time. The last resort overlaps the old place.
    fn place(self, map: &FreeMap, old: Range<usize>, needed: usize, spare: usize) -> Option<Range<usize>> {
        let end = old.start + needed;
        if !old.is_empty() && (old.end..end).all(|index| self.is_free(map, index)) {
            return Some(old.start..end);
        }
        (if spare == 0 { None } else { self.locate(map, needed + spare) })
            .or_else(|| self.locate(map, needed))
            .or_else(|| self.find(needed, |i| old.contains(&i) || map.get(i).is_some_and(|&b| b != 0)))
    }

    /// Whether a directory can grow and a child can then get its blocks.
    fn plan(mut self, map: &FreeMap, old: Range<usize>, parent: usize, child: usize) -> bool {
        let taken = if parent > old.len() {
            let Some(next) = self.place(map, old.clone(), parent, 0) else { return false };
            self.used = self.used.max(next.end);
            next
        } else {
            old.clone()
        };
        child == 0 || self.find(child, |i| {
            !taken.contains(&i) && (old.contains(&i) || map.get(i).is_some_and(|&b| b != 0))
        }).is_some()
    }
}

pub use abi::{
    ext4_materialize_row, ext4_snapshot_allocate_growth, ext4_snapshot_plan_directory,
    ext4_snapshot_resize,
};
pub(super) use abi::{has_backing, make_room, mark_range, page_marks, release_backing};
pub(crate) use abi::published_row;

pub(crate) mod abi {
    use super::{Arena, FreeMap, CACHE_BYTES, PAGE};
    use super::super::ext4_rows::{
        dirty, ext4_materialize_snapshot_row, mark_row, node, r32, r64,
        published_index as published, release_saved, release_unused_files, row_size, set_row_size, w32, w64,
        NAMESPACE_BLOCK_SIZE,
    };
    use crate::storage::{ext4_namespace, ext4_snapshot_capacities};
    use super::super::ext4_times::ext4_snapshot_touch_data_times;
    use core::ops::Range;

    const CAPACITY: u64 = 8;
    const USED: u64 = 12;
    const ENOSPC: i64 = -28;

    #[allow(non_upper_case_globals)]
    #[no_mangle]
    pub static mut ext4_snapshot_free_blocks: FreeMap = [0; CACHE_BYTES / 1024];

    /// Not zero for every page of the arena that may differ from the disk.
    #[no_mangle]
    static mut EXT4_CHANGED_PAGES: [u8; CACHE_BYTES / PAGE] = [0; CACHE_BYTES / PAGE];

    pub(crate) fn page_marks() -> *mut u8 {
        address!(EXT4_CHANGED_PAGES, *mut u8)
    }

    /// Note that these bytes of a file's contents have changed.
    ///
    /// # Safety
    /// The row is published, with its contents in memory.
    pub(crate) unsafe fn mark_range(row: u64, offset: usize, length: usize) {
        // SAFETY: the BSP serializes the namespace. Only places in the table
        // are written.
        unsafe {
            let start = (r64(row + node::DATA) as usize).wrapping_sub(r64(namespace()) as usize) / PAGE;
            if length != 0 {
                for page in offset / PAGE..=(offset + length - 1) / PAGE {
                    if start.saturating_add(page) < CACHE_BYTES / PAGE {
                        page_marks().add(start + page).write(1);
                    }
                }
            }
            mark_row(row, dirty::DATA);
        }
    }

    /// Try something that needs memory for files. If there is none, forget
    /// files that nobody needs, then those that the disk has as well, and at
    /// last save the others first.
    ///
    /// # Safety
    /// The BSP serializes the namespace, on a process's page tables. No other
    /// contents of files than those of `row` are in use.
    pub(crate) unsafe fn make_room<T>(row: u64, mut attempt: impl FnMut() -> Option<T>) -> Option<T> {
        if let Some(result) = attempt() {
            return Some(result);
        }
        // SAFETY: forwarded caller contract.
        unsafe { release_unused_files() };
        if let Some(result) = attempt() {
            return Some(result);
        }
        // SAFETY: as above.
        unsafe { release_saved(row, false) };
        if let Some(result) = attempt() {
            return Some(result);
        }
        // SAFETY: as above.
        unsafe {
            super::super::ext4_user::save_everything();
            release_saved(row, false);
        }
        attempt()
    }

    fn namespace() -> u64 {
        address!(ext4_namespace, *mut u8) as u64
    }

    fn free_map() -> *mut FreeMap {
        address!(ext4_snapshot_free_blocks, *mut FreeMap)
    }

    fn capacities() -> *mut u32 {
        address!(ext4_snapshot_capacities, *mut u32)
    }

    // SAFETY contract for the ABI helpers below: the BSP serializes the
    // mounted namespace and its live arena for each entire operation.
    unsafe fn arena(ns: u64) -> Option<Arena> {
        // SAFETY: all four fields are in the fixed EXT4_NAMESPACE header.
        unsafe {
            Arena::new(
                r64(ns) as usize,
                r32(ns + NAMESPACE_BLOCK_SIZE) as usize,
                r32(ns + USED) as usize,
                r32(ns + CAPACITY) as usize,
            )
        }
    }

    unsafe fn backing(arena: Arena, map: &FreeMap, row: u64, index: usize) -> Option<Range<usize>> {
        // SAFETY: published() established that row and its parallel capacity
        // slot both belong to the fixed tables.
        unsafe {
            arena.backing(map, r64(row + node::DATA) as usize, row_size(row) as usize,
                          capacities().add(index).read() as usize)
        }
    }

    unsafe fn reserve(ns: u64, arena: Arena, map: &mut FreeMap, count: usize) -> Option<usize> {
        let run = arena.locate(map, count)?;
        let address = arena.base + arena.bytes(run.start);
        if run.end > arena.used {
            // SAFETY: the tail was bounded by the validated byte capacity.
            unsafe { w32(ns + USED, arena.bytes(run.end) as u32) };
        }
        map.get_mut(run)?.fill(0);
        Some(address)
    }

    /// # Safety
    /// The caller exclusively owns the live namespace and its allocation map.
    pub unsafe extern "sysv64" fn ext4_snapshot_allocate_growth(bytes: u32) -> usize {
        let ns = namespace();
        // SAFETY: the BSP serializes access to the namespace and free map.
        let Some(arena) = (unsafe { arena(ns) }) else { return 0 };
        let Some(count) = arena.whole_blocks(bytes as usize) else { return 0 };
        // SAFETY: no map borrow survives this allocation.
        unsafe { reserve(ns, arena, &mut *free_map(), count) }.unwrap_or(0)
    }

    /// Make a whole reservation available again. Ranges outside the used
    /// part of the arena are ignored.
    ///
    /// # Safety
    /// The caller owns the reservation and is about to drop its last pointer.
    pub(crate) unsafe fn release_backing(address: u64, bytes: usize) {
        // SAFETY: the BSP serializes the namespace and its free map.
        let (arena, map) = unsafe { (arena(namespace()), &mut *free_map()) };
        let run = arena.and_then(|arena| arena.backing(map, address as usize, bytes, bytes));
        if let Some(run) = run {
            if let Some(blocks) = map.get_mut(run) {
                blocks.fill(1);
            }
        }
    }

    /// # Safety
    /// The mounted namespace is stable until the caller releases the row.
    pub(crate) unsafe fn published_row(row: u64) -> bool {
        // SAFETY: published() reads only the fixed header and checks the candidate address.
        unsafe { published(namespace(), row).is_some() }
    }

    /// Check that the whole reservation is inside the allocated part of
    /// the arena and has no blocks marked for reuse.
    ///
    /// # Safety
    /// The BSP owns the mount, row table, capacity table and allocation map.
    pub(crate) unsafe fn has_backing(row: u64) -> bool {
        let ns = namespace();
        // SAFETY: published checks the candidate before any row access.
        // No map or row borrow escapes the reservation check.
        unsafe {
            let Some(index) = published(ns, row) else { return false };
            let Some(storage) = arena(ns) else { return false };
            backing(storage, &*free_map(), row, index).is_some_and(|run| !run.is_empty())
        }
    }

    /// Fill a pinned original using a private reservation. On error the
    /// high-water mark stays put, but every block in the run is reusable.
    ///
    /// # Safety
    /// The BSP holds the kernel root active and has exclusive access to the
    /// namespace, arena and original inode/block callbacks.
    pub unsafe extern "sysv64" fn ext4_materialize_row(row: u64) -> i64 {
        let ns = namespace();
        // SAFETY: the complete fixed record is checked before reading a field.
        if unsafe { published(ns, row) }.is_none() {
            return -5;
        }
        // SAFETY: this published row remains pinned through the fill.
        let (data, kind, size) = unsafe {
            (r64(row + node::DATA), r32(row + node::KIND), row_size(row) as usize)
        };
        if data != 0 {
            return 0;
        }
        if !matches!(kind, 1 | 2) {
            return -5;
        }
        // SAFETY: the mount owns a live header with a mapped arena.
        let Some(arena) = (unsafe { arena(ns) }) else { return -5 };
        let Some(count) = arena.blocks(size) else { return ENOSPC };
        let destination = if count == 0 {
            arena.base
        } else {
            // SAFETY: no other allocation can occur during this operation.
            let Some(address) = (unsafe { reserve(ns, arena, &mut *free_map(), count) }) else {
                return ENOSPC;
            };
            address
        };
        // SAFETY: the private reservation covers the block-rounded size.
        // An empty file uses the arena base without reserving any block.
        let result = unsafe {
            ext4_materialize_snapshot_row(ns, row, destination as u64, arena.bytes(count) as u64)
        };
        if result != 0 && count != 0 {
            let first = (destination - arena.base) >> arena.shift;
            // SAFETY: the failed fill published no pointer. This run was
            // just allocated inside the same serialized arena.
            let map = unsafe { &mut *free_map() };
            if let Some(run) = map.get_mut(first..first + count) {
                for byte in run {
                    *byte = 1;
                }
            }
        }
        result
    }

    /// # Safety
    /// The caller holds the mounted snapshot stable through plan and commit.
    pub unsafe extern "sysv64" fn ext4_snapshot_plan_directory(
        row: u64, size: u32, child_bytes: u32,
    ) -> u32 {
        let ns = namespace();
        // SAFETY: the mounted records are stable and the row is checked
        // against the published prefix before any of its fields are read.
        unsafe {
            let Some(index) = published(ns, row) else { return 0 };
            let Some(arena) = arena(ns) else { return 0 };
            let Some(parent) = arena.whole_blocks(size as usize) else { return 0 };
            let Some(child) = arena.whole_blocks(child_bytes as usize) else { return 0 };
            let map = &*free_map();
            let Some(old) = backing(arena, map, row, index) else { return 0 };
            if arena.plan(map, old.clone(), parent, child) {
                return 1;
            }
            // The arena may have less in use after this, but not more.
            let room = make_room(row, || {
                let arena = self::arena(ns)?;
                arena.plan(&*free_map(), old.clone(), parent, child).then_some(())
            });
            u32::from(room.is_some())
        }
    }

    /// # Safety
    /// The BSP must own the mounted snapshot and its disjoint writable arena.
    /// The caller materializes a nonempty row before requesting a size change.
    pub unsafe extern "sysv64" fn ext4_snapshot_resize(row: u64, size: usize) -> i64 {
        if size > CACHE_BYTES {
            return ENOSPC;
        }
        let ns = namespace();
        // SAFETY: the namespace is live and published() checks row membership.
        let Some(index) = (unsafe { published(ns, row) }) else { return ENOSPC };
        // SAFETY: the complete row is published and remains pinned.
        let old_size = unsafe { row_size(row) as usize };
        if old_size == size {
            return 0;
        }
        // SAFETY: the BSP has exclusive access to the fixed records and map.
        let Some(arena) = (unsafe { arena(ns) }) else { return ENOSPC };
        let Some(needed) = arena.blocks(size) else { return ENOSPC };
        // SAFETY: the published row and capacity have the same checked index.
        let Some(old) = (unsafe { backing(arena, &*free_map(), row, index) }) else { return ENOSPC };
        // SAFETY: as above.
        let regular = unsafe { r32(row + node::KIND) } == 1;
        // SAFETY: the row is published, and this runs on a process's page tables.
        let mapped = regular && unsafe { super::super::ext4_user::is_mapped_shared(row) };
        // Half as much again. An empty file often gets its final size at once.
        let spare = if regular && !old.is_empty() { needed / 2 } else { 0 };
        let place = || {
            // SAFETY: the shared borrow of the map ends here.
            unsafe { arena.place(&*free_map(), old.clone(), needed, spare) }
        };
        let new = if needed > old.len() {
            // SAFETY: the caller serializes the file system.
            if regular && unsafe { !super::super::ext4_memory::is_in_memory(row) && !super::super::ext4_user::has_space() } {
                return ENOSPC;
            }
            // SAFETY: only the row's own contents are in use, which stay.
            let Some(new) = (unsafe { make_room(row, place) }) else { return ENOSPC };
            new
        } else if mapped {
            // Programs can still use what is mapped behind the end.
            old.clone()
        } else {
            // Keep one block, so that the file still has a place.
            old.start..old.end.min(old.start + needed.max(1))
        };
        // SAFETY: the only mutable borrow of the allocation map from here on.
        let map = unsafe { &mut *free_map() };
        let old_data = arena.base + arena.bytes(old.start);
        let data = arena.base + arena.bytes(new.start);
        if new.start != old.start && !old.is_empty() {
            if mapped {
                super::super::ext4_user::hold();
            }
            // SAFETY: backing() bounded the old contents, and the new place is
            // longer. Both are in the mapped arena, and they may overlap.
            unsafe { core::ptr::copy(old_data as *const u8, data as *mut u8, old_size.min(size)) };
            if arena.bytes(1) == PAGE {
                // SAFETY: the table has a place for every block of the arena.
                unsafe {
                    core::ptr::copy(page_marks().add(old.start), page_marks().add(new.start), old.len());
                }
            }
            if mapped {
                super::super::ext4_user::follow(old_data as u64, data as u64, arena.bytes(old.len()) as u64);
            }
        }
        let reserved = new.len();
        // A mapping still shows what a file has lost.
        let cleared = if mapped { needed.max(arena.blocks(old_size).unwrap_or(0)) } else { needed };
        if let Some(released) = map.get_mut(old) {
            released.fill(1);
        }
        if new.end > arena.used {
            // SAFETY: place() stays within the validated capacity.
            unsafe { w32(ns + USED, arena.bytes(new.end) as u32) };
        }
        if let Some(taken) = map.get_mut(new) {
            taken.fill(0);
        }
        // What a block has after the end of the file is always zero, on the disk
        // too, where the block with the end thus has to be written.
        let end = size.min(old_size);
        // SAFETY: the reservation has all these blocks. They can
        // contain what other files had there.
        unsafe { core::ptr::write_bytes((data + end) as *mut u8, 0, arena.bytes(cleared) - end) };
        // SAFETY: publish only the validated row and matching fixed-array
        // slots. No fallible operation remains after the allocation.
        unsafe {
            capacities().add(index).write(arena.bytes(reserved) as u32);
            w64(row + node::DATA, data as u64);
            set_row_size(row, size as u64, (arena.bytes(needed) >> 9) as u64);
            super::super::ext4_writeback::note_size(index, size as u64);
            mark_row(row, dirty::METADATA);
            mark_range(row, end, usize::from(end % PAGE != 0));
            if regular {
                ext4_snapshot_touch_data_times(row as *mut u8);
            }
        }
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reject_invalid_arena_geometry_and_backing() {
        for (base, block, used, capacity) in [
            (0, 1024, 0, 4096), (usize::MAX - 1, 4096, 0, 4096),
            (1, 0, 0, 4096), (1, 1536, 0, 4096), (1, 1024, 1, 4096),
            (1, 2048, 4096, 2048), (1, 4096, 0, CACHE_BYTES + 4096),
        ] {
            assert!(Arena::new(base, block, used, capacity).is_none());
        }
        let arena = Arena::new(4096, 1024, 4096, 8192).unwrap();
        let mut map = [0; CACHE_BYTES / 1024];
        assert_eq!(arena.backing(&map, 4096, 1025, 0), Some(0..2));
        assert_eq!(arena.backing(&map, 4096, 1025, 1024), None);
        assert_eq!(arena.backing(&map, 4097, 1, 0), None);
        assert_eq!(arena.backing(&map, 8192, 1, 0), None);
        map[1] = 1;
        assert_eq!(arena.backing(&map, 4096, 1, 2048), None);
    }

    #[test]
    fn a_growing_file_stays_where_it_is_if_it_can() {
        let arena = Arena::new(4096, 4096, 10 * 4096, 20 * 4096).unwrap();
        let mut map = [0; CACHE_BYTES / 1024];
        // At the end of what is used, up to the last block.
        assert_eq!(arena.place(&map, 8..10, 12, 6), Some(8..20));
        // There is another file behind this one: move, with room to grow.
        assert_eq!(arena.place(&map, 2..4, 4, 2), Some(10..16));
        assert_eq!(arena.place(&map, 2..4, 8, 4), Some(10..18));
        // Free blocks behind it can be used, but not only some of them.
        map[4..6].fill(1);
        assert_eq!(arena.place(&map, 2..4, 6, 3), Some(10..19));
        assert_eq!(arena.place(&map, 2..4, 4, 2), Some(2..6));
        // The only room is before the file and the file's own place.
        let full = Arena::new(4096, 4096, 10 * 4096, 10 * 4096).unwrap();
        map.fill(0);
        map[1..3].fill(1);
        assert_eq!(full.place(&map, 3..6, 5, 2), Some(1..6));
        assert_eq!(full.place(&map, 3..6, 6, 3), None);
        // An empty file has no place yet.
        assert_eq!(arena.place(&map, 0..0, 2, 0), Some(1..3));
    }

    #[test]
    fn planning_matches_actual_reservations_for_every_small_free_map() {
        for used in 1..=7 {
            let arena = Arena::new(4096, 1024, used * 1024, 7 * 1024).unwrap();
            for bits in 0..1usize << used {
                let mut map = [0; CACHE_BYTES / 1024];
                for (i, entry) in map.iter_mut().take(used).enumerate() {
                    *entry = ((bits >> i) & 1) as u8;
                }
                for old in 0..used {
                    if map[old] != 0 { continue; }
                    for parent in 1..=4 {
                        let mut applied = map;
                        let mut after = arena;
                        let fits = if parent == 1 {
                            true
                        } else if let Some(run) = arena.place(&map, old..old + 1, parent, 0) {
                            after.used = used.max(run.end);
                            applied[old] = 1;
                            applied[run].fill(0);
                            true
                        } else {
                            false
                        };
                        for child in 0..=4 {
                            let expected = fits && (child == 0 || after.locate(&applied, child).is_some());
                            assert_eq!(arena.plan(&map, old..old + 1, parent, child), expected);
                        }
                    }
                }
            }
        }
    }
}
