//! Allocation and resizing in the fixed ext4 RAM snapshot. All ranges below
//! are in filesystem blocks until the boundary with the byte-addressed ABI.

use core::ops::Range;

/// The most memory that all files share, and so the longest a file can get.
pub const CACHE_BYTES: usize = 256 << 20;
type FreeMap = [u8; CACHE_BYTES / 1024];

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

#[cfg(not(test))]
pub(super) use abi::{
    ext4_materialize_row, ext4_snapshot_allocate_growth, ext4_snapshot_plan_directory,
    ext4_snapshot_resize, has_backing, release_backing,
};
#[cfg(not(test))]
pub(crate) use abi::published_row;

#[cfg(not(test))]
mod abi {
    use super::{Arena, FreeMap, CACHE_BYTES};
    use super::super::ext4_rows::{
        ext4_materialize_snapshot_row, ext4_namespace, ext4_snapshot_capacities, ext4_snapshot_dirty_rows,
        kernel_symbol_pointer, kernel_user_snapshot_dirty, node, r32, r64,
        published_index as published, release_unused_files, w32, w64, NAMESPACE_BLOCK_SIZE,
    };
    use super::super::ext4_times::ext4_snapshot_touch_data_times;
    use core::ops::Range;

    const CAPACITY: u64 = 8;
    const USED: u64 = 12;
    const ENOSPC: i64 = -28;

    #[allow(non_upper_case_globals)]
    #[no_mangle]
    pub static mut ext4_snapshot_free_blocks: FreeMap = [0; CACHE_BYTES / 1024];

    fn namespace() -> u64 {
        kernel_symbol_pointer!(ext4_namespace, *mut u8) as u64
    }

    fn free_map() -> *mut FreeMap {
        kernel_symbol_pointer!(ext4_snapshot_free_blocks, *mut FreeMap)
    }

    fn capacities() -> *mut u32 {
        kernel_symbol_pointer!(ext4_snapshot_capacities, *mut u32)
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
            arena.backing(map, r64(row + node::DATA) as usize, r32(row + node::SIZE) as usize,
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
    #[no_mangle]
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
    #[no_mangle]
    pub unsafe extern "sysv64" fn ext4_materialize_row(row: u64) -> i64 {
        let ns = namespace();
        // SAFETY: the complete fixed record is checked before reading a field.
        if unsafe { published(ns, row) }.is_none() {
            return -5;
        }
        // SAFETY: this published row remains pinned through the fill.
        let (data, kind, size) = unsafe {
            (r64(row + node::DATA), r32(row + node::KIND), r32(row + node::SIZE) as usize)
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
    #[no_mangle]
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
            u32::from(arena.plan(map, old, parent, child))
        }
    }

    /// # Safety
    /// The BSP must own the mounted snapshot and its disjoint writable arena.
    /// The caller materializes a nonempty row before requesting a size change.
    #[no_mangle]
    pub unsafe extern "sysv64" fn ext4_snapshot_resize(row: u64, size: usize) -> i64 {
        if size > CACHE_BYTES {
            return ENOSPC;
        }
        let ns = namespace();
        // SAFETY: the namespace is live and published() checks row membership.
        let Some(index) = (unsafe { published(ns, row) }) else { return ENOSPC };
        // SAFETY: the complete row is published and remains pinned.
        let old_size = unsafe { r32(row + node::SIZE) as usize };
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
        // Half as much again. An empty file often gets its final size at once.
        let spare = if regular && !old.is_empty() { needed / 2 } else { 0 };
        let place = || {
            // SAFETY: the shared borrow of the map ends here.
            unsafe { arena.place(&*free_map(), old.clone(), needed, spare) }
        };
        let new = if needed > old.len() {
            let mut found = place();
            if found.is_none() {
                // SAFETY: this leaves the row alone, because it is in use.
                unsafe { release_unused_files() };
                found = place();
            }
            let Some(new) = found else { return ENOSPC };
            new
        } else {
            // Keep one block, so that the file still has a place.
            old.start..old.end.min(old.start + needed.max(1))
        };
        // SAFETY: the only mutable borrow of the allocation map from here on.
        let map = unsafe { &mut *free_map() };
        let old_data = arena.base + arena.bytes(old.start);
        let data = arena.base + arena.bytes(new.start);
        if new.start != old.start && !old.is_empty() {
            // SAFETY: backing() bounded the old contents, and the new place is
            // longer. Both are in the mapped arena, and they may overlap.
            unsafe { core::ptr::copy(old_data as *const u8, data as *mut u8, old_size.min(size)) };
        }
        let reserved = new.len();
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
        if size > old_size {
            // SAFETY: the entire new suffix fits. Its blocks can contain what
            // other files had there.
            unsafe { core::ptr::write_bytes((data + old_size) as *mut u8, 0, size - old_size) };
        }
        let state = kernel_symbol_pointer!(kernel_user_snapshot_dirty, *mut u8);
        let dirty = kernel_symbol_pointer!(ext4_snapshot_dirty_rows, *mut u8);
        // SAFETY: publish only the validated row and matching fixed-array
        // slots. No fallible operation remains after the allocation.
        unsafe {
            capacities().add(index).write(arena.bytes(reserved) as u32);
            w64(row + node::DATA, data as u64);
            w32(row + node::SIZE, size as u32);
            if regular && state.read() != 1 {
                let flags = dirty.add(index);
                flags.write(flags.read() | 1);
                state.write(2);
            } else {
                w64(row + node::BLOCKS, (arena.bytes(needed) >> 9) as u64);
                state.write(1);
            }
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
