//! Bounded ext4 logical-to-physical block lookup, the inode record reader and
//! the four-slot block read cache for the bootstrap reader.
//!
//! The module is self-contained (no `crate::` paths) so the host test harness
//! can build the same source.
//!
//! Every read callback keeps the original register contract: RDI = 4-KiB
//! aligned destination, RSI = physical block, EAX = 0 on success. The kernel's
//! NVMe reader also expects the caller's RBX (NVMe BAR0) unchanged, so the
//! exported entry points capture RBX in naked shims and [`call_read`] restores
//! it around every callback.

use core::arch::naked_asm;

/// `read_block(RDI = page, RSI = physical block) -> EAX` (0 success).
pub type ReadFn = unsafe extern "sysv64" fn(*mut u8, u64) -> i32;

const INODE_FLAGS: usize = 0x20;
const INODE_BLOCK: usize = 0x28;
const EXTENTS_FL: u32 = 0x0008_0000;
const EXT_MAGIC: u16 = 0xF30A;
const HEADER_SIZE: usize = 12;
const ENTRY_SIZE: usize = 12;
const ROOT_MAX: u32 = 4;
const MAX_DEPTH: u32 = 5;
const INITIALIZED_MAX: u64 = 0x8000;
const READ_CACHE_SLOT_BYTES: usize = 4096;
const BG_INODE_TABLE_LO: usize = 0x08;
const BG_INODE_TABLE_HI: usize = 0x28;

/// Lookup results besides a physical block.
pub const MAP_HOLE: i64 = 0;
pub const MAP_INVALID: i64 = -1;

/// `EXT4_INODE_READER` (56 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct InodeReader {
    pub block_count: u64,
    pub gdt_start: u64,
    /// Zero = invalid.
    pub cached_gdt: u64,
    /// Zero = no successful inode read.
    pub disk_block: u64,
    pub inode_count: u32,
    pub inodes_per_group: u32,
    pub block_size: u32,
    pub inode_size: u32,
    pub desc_size: u32,
    pub inode_offset: u32,
}

const _: () = assert!(core::mem::size_of::<InodeReader>() == 56);

/// One page of scratch for extent tree nodes; only the BSP walks the tree.
#[repr(C, align(4096))]
struct Scratch([u8; 4096]);

#[cfg(not(test))]
static mut EXTENT_SCRATCH: Scratch = Scratch([0; 4096]);

// The kernel has a single BSP caller. Parallel unit tests have separate
// mock disks but must still serialize access to the one transfer page.
#[cfg(test)]
static EXTENT_SCRATCH: std::sync::Mutex<Scratch> = std::sync::Mutex::new(Scratch([0; 4096]));

fn block_size_valid(size: u32) -> bool {
    (1024..=4096).contains(&size) && size.is_power_of_two()
}

fn u16_at(bytes: &[u8], offset: usize) -> Option<u16> {
    let raw = bytes.get(offset..offset.checked_add(2)?)?;
    Some(u16::from_le_bytes([raw[0], raw[1]]))
}

fn u32_at(bytes: &[u8], offset: usize) -> Option<u32> {
    let raw = bytes.get(offset..offset.checked_add(4)?)?;
    Some(u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]))
}

/// Call `read` with the caller's RBX restored, as the callers expect.
///
/// # Safety
/// `read` must honor the read callback contract for `page` and `block`.
#[unsafe(naked)]
pub unsafe extern "sysv64" fn call_read(page: *mut u8, block: u64, read: ReadFn, rbx: u64) -> i32 {
    naked_asm!("push rbx", "mov rbx, rcx", "call rdx", "pop rbx", "ret")
}

/// A read through [`call_read`]; `true` on success.
///
/// # Safety
/// As for [`call_read`].
unsafe fn read_into(read: ReadFn, page: *mut u8, block: u64, rbx: u64) -> bool {
    // SAFETY: forwarded caller contract.
    unsafe { call_read(page, block, read, rbx) == 0 }
}

/// One validated extent tree node.
struct Header {
    entries: usize,
}

fn header(node: &[u8], depth: u32, capacity: u32) -> Option<Header> {
    if u16_at(node, 0)? != EXT_MAGIC || u32::from(u16_at(node, 6)?) != depth {
        return None;
    }
    let maximum = u32::from(u16_at(node, 4)?);
    let entries = u32::from(u16_at(node, 2)?);
    if maximum == 0 || maximum > capacity || entries > maximum {
        return None;
    }
    Some(Header { entries: entries as usize })
}

fn child_address(entry: &[u8]) -> Option<u64> {
    Some(u64::from(u16_at(entry, 8)?) << 32 | u64::from(u32_at(entry, 4)?))
}

/// Map `logical` in the extent tree rooted in `inode` (at least 100 bytes).
/// Returns the physical block, [`MAP_HOLE`] or [`MAP_INVALID`]. Every entry of
/// a node is checked before its child is read; one read per level.
///
/// # Safety
/// `read`, when present, must honor the callback contract; it fills the
/// module scratch page, so calls must be serialized (BSP only).
pub unsafe fn map_extent_block(
    inode: &[u8],
    logical: u64,
    block_count: u64,
    block_size: u32,
    read: Option<ReadFn>,
    rbx: u64,
) -> i64 {
    // SAFETY: forwarded caller contract.
    unsafe { walk(inode, logical, block_count, block_size, read, rbx) }.unwrap_or(MAP_INVALID)
}

unsafe fn walk(inode: &[u8], logical: u64, blocks: u64, block_size: u32, read: Option<ReadFn>, rbx: u64) -> Option<i64> {
    if u32_at(inode, INODE_FLAGS)? & EXTENTS_FL == 0 || logical > u64::from(u32::MAX) || blocks == 0 {
        return None;
    }
    if !block_size_valid(block_size) {
        return None;
    }
    let child_capacity = (block_size - HEADER_SIZE as u32) / ENTRY_SIZE as u32;
    let root = inode.get(INODE_BLOCK..INODE_BLOCK + HEADER_SIZE + ROOT_MAX as usize * ENTRY_SIZE)?;
    let mut depth = u32::from(u16_at(root, 6)?);
    if depth > MAX_DEPTH {
        return None;
    }
    let mut path = [0u64; MAX_DEPTH as usize];
    let mut visited = 0usize;
    let mut start: u64 = 0; // inclusive subtree start
    let mut end: u64 = 1 << 32; // exclusive subtree end
    let mut capacity = ROOT_MAX;
    #[cfg(test)]
    let mut scratch = EXTENT_SCRATCH.lock().expect("extent scratch lock poisoned");
    #[cfg(not(test))]
    // SAFETY: the scratch page is only touched here, serialized by the caller.
    let scratch = unsafe { &mut *core::ptr::addr_of_mut!(EXTENT_SCRATCH) };
    let mut in_root = true;
    loop {
        let node: &[u8] = if in_root { root } else { scratch.0.get(..block_size as usize)? };
        let head = header(node, depth, capacity)?;
        let body = node.get(HEADER_SIZE..HEADER_SIZE + head.entries * ENTRY_SIZE)?;
        if head.entries == 0 {
            // Only the inline depth-zero tree can be empty.
            return if depth == 0 && visited == 0 { Some(MAP_HOLE) } else { None };
        }
        if visited != 0 && u64::from(u32_at(body, 0)?) != start {
            return None; // child must match the parent key
        }
        let mut minimum = start; // minimum next logical key
        if depth == 0 {
            let mut found: u64 = 0;
            for entry in body.chunks_exact(ENTRY_SIZE) {
                let first = u64::from(u32_at(entry, 0)?);
                if first < minimum {
                    return None;
                }
                let length = u64::from(u16_at(entry, 4)?);
                if length == 0 || length > INITIALIZED_MAX {
                    return None; // unwritten extents unsupported
                }
                minimum = first + length;
                if minimum > end {
                    return None; // cannot spill into the next subtree
                }
                let physical = u64::from(u16_at(entry, 6)?) << 32 | u64::from(u32_at(entry, 8)?);
                if physical == 0 {
                    return None;
                }
                let physical_end = physical + length; // < 2^49
                if physical_end > blocks || (physical_end - 1) >> 48 != 0 {
                    return None;
                }
                // Data may not alias a visited index node.
                if path.get(..visited)?.iter().any(|&p| p >= physical && p < physical_end) {
                    return None;
                }
                if logical >= first && logical < minimum {
                    found = logical - first + physical;
                }
            }
            return Some(found as i64);
        }
        let read = read?;
        let mut selected: u64 = 0; // 0 when the request is before the first key
        let mut bound = end; // selected child's exclusive bound
        for (i, entry) in body.chunks_exact(ENTRY_SIZE).enumerate() {
            let key = u64::from(u32_at(entry, 0)?);
            if key < minimum || key >= end {
                return None;
            }
            minimum = key + 1; // keys strictly increase
            let child = child_address(entry)?;
            if child == 0 || child >= blocks {
                return None;
            }
            // Two distinct keys cannot both name the same child.
            for prior in body.get(..i * ENTRY_SIZE)?.chunks_exact(ENTRY_SIZE) {
                if child_address(prior)? == child {
                    return None;
                }
            }
            if path.get(..visited)?.contains(&child) {
                return None;
            }
            if key <= logical {
                start = key; // last key <= request
                selected = child;
            } else if key < bound {
                bound = key; // first key > request
            }
        }
        if selected == 0 {
            return Some(MAP_HOLE);
        }
        end = bound;
        *path.get_mut(visited)? = selected;
        visited += 1;
        depth -= 1;
        // SAFETY: the scratch page is 4-KiB aligned and holds a full block.
        if !unsafe { read_into(read, scratch.0.as_mut_ptr(), selected, rbx) } {
            return None;
        }
        in_root = false;
        capacity = child_capacity;
    }
}

/// Read the record of `inode` through the group descriptor table.
/// Returns the record's offset in `inode_page`, or `None`. The reader's
/// `disk_block` and `inode_offset` are cleared first and set on success;
/// `cached_gdt` names the descriptor block held in `desc_page`.
///
/// # Safety
/// The pages must be distinct, 4-KiB aligned and writable for one block;
/// `read` must honor the callback contract.
pub unsafe fn read_inode_record(
    inode: u32,
    reader: &mut InodeReader,
    read: Option<ReadFn>,
    desc_page: *mut u8,
    inode_page: *mut u8,
    rbx: u64,
) -> Option<usize> {
    reader.disk_block = 0;
    reader.inode_offset = 0;
    let read = read?;
    if desc_page.is_null() || inode_page.is_null() || desc_page == inode_page {
        return None;
    }
    if (desc_page as usize | inode_page as usize) & 4095 != 0 {
        return None;
    }
    if inode == 0 || inode > reader.inode_count {
        return None;
    }
    let size = reader.block_size;
    if !block_size_valid(size) {
        return None;
    }
    let record = reader.inode_size;
    if record < 128 || size.checked_rem(record)? != 0 {
        return None;
    }
    let per_group = reader.inodes_per_group;
    if per_group < size.checked_div(record)? || per_group > size * 8 {
        return None;
    }
    let desc = reader.desc_size;
    if desc != 32 && !(64..=1024).contains(&desc) {
        return None;
    }
    if size.checked_rem(desc)? != 0 {
        return None;
    }
    let group = (inode - 1).checked_div(per_group)?;
    let index = (inode - 1).checked_rem(per_group)?;
    let table_bytes = u64::from(group) * u64::from(desc);
    let descriptor = table_bytes.checked_rem(u64::from(size))? as usize;
    if reader.gdt_start == 0 {
        return None;
    }
    let gdt = table_bytes.checked_div(u64::from(size))?.checked_add(reader.gdt_start)?;
    if gdt >= reader.block_count {
        return None;
    }
    if gdt != reader.cached_gdt {
        reader.cached_gdt = 0;
        // SAFETY: caller contract on the descriptor page.
        if !unsafe { read_into(read, desc_page, gdt, rbx) } {
            return None;
        }
        reader.cached_gdt = gdt;
    }
    // SAFETY: the descriptor page holds one block of `size` bytes.
    let descriptors = unsafe { core::slice::from_raw_parts(desc_page, size as usize) };
    let mut table = u64::from(u32_at(descriptors, descriptor + BG_INODE_TABLE_LO)?);
    if desc >= 64 {
        table |= u64::from(u32_at(descriptors, descriptor + BG_INODE_TABLE_HI)?) << 32;
    }
    if table == 0 {
        return None;
    }
    let record_bytes = u64::from(index) * u64::from(record);
    let block = table.checked_add(record_bytes.checked_div(u64::from(size))?)?;
    if block >= reader.block_count {
        return None;
    }
    let offset = record_bytes.checked_rem(u64::from(size))? as u32;
    // SAFETY: caller contract on the inode page.
    if !unsafe { read_into(read, inode_page, block, rbx) } {
        return None;
    }
    reader.disk_block = block;
    reader.inode_offset = offset;
    Some(offset as usize)
}

/// Read `block` into `destination` through a cache of `count` slots keyed by
/// the low block bits. A failed read leaves the slot invalid; the cache is never
/// a transfer target.
///
/// # Safety
/// `destination` must be 4-KiB aligned and writable for `block_size` bytes,
/// `tags` must hold `count` qwords and `slots` as many 4-KiB pages; `read` must
/// honor the callback contract.
pub unsafe fn read_cached_block(
    destination: *mut u8,
    block: u64,
    (tags, slots, count): (*mut u64, *mut u8, u64),
    block_size: u32,
    read: Option<ReadFn>,
    rbx: u64,
) -> bool {
    let Some(read) = read else { return false };
    if destination.is_null() || block == 0 || !count.is_power_of_two() || tags.is_null() || slots.is_null() {
        return false;
    }
    if destination as usize & 4095 != 0 || !block_size_valid(block_size) {
        return false;
    }
    let slot = (block & (count - 1)) as usize;
    // SAFETY: the slot is below `count`, and the caller has that many.
    unsafe {
        let tag = tags.add(slot);
        let cached = slots.add(slot * READ_CACHE_SLOT_BYTES);
        if tag.read() == block {
            core::ptr::copy(cached, destination, block_size as usize);
            return true;
        }
        tag.write(0);
        if !read_into(read, destination, block, rbx) {
            return false;
        }
        core::ptr::copy(destination, cached, block_size as usize);
        tag.write(block);
    }
    true
}

/// Kernel ABI: RDI = inode, RSI = logical block, RDX = filesystem block count,
/// ECX = block size, R8 = read callback; RBX is passed through to it.
/// RAX = physical block, 0 for a hole, -1 for invalid metadata or I/O failure.
///
/// # Safety
/// A non-null `inode` must point to an inode record of at least 128 bytes.
#[no_mangle]
#[unsafe(naked)]
pub unsafe extern "sysv64" fn ext4_map_extent_block(
    inode: *const u8,
    logical: u64,
    block_count: u64,
    block_size: u32,
    read: Option<ReadFn>,
) -> i64 {
    naked_asm!("mov r9, rbx", "jmp {entry}", entry = sym map_extent_entry)
}

unsafe extern "sysv64" fn map_extent_entry(
    inode: *const u8,
    logical: u64,
    block_count: u64,
    block_size: u32,
    read: Option<ReadFn>,
    rbx: u64,
) -> i64 {
    if inode.is_null() {
        return MAP_INVALID;
    }
    // SAFETY: a non-null inode record holds at least 128 bytes.
    unsafe {
        let inode = core::slice::from_raw_parts(inode, 128);
        map_extent_block(inode, logical, block_count, block_size, read, rbx)
    }
}

/// Kernel ABI: EDI = inode, RSI = `EXT4_INODE_READER*`, RDX = read callback,
/// RCX = descriptor scratch page, R8 = inode scratch page; RBX is passed
/// through. RAX = pointer into the inode page, or zero.
///
/// # Safety
/// As for [`read_inode_record`]; a non-null reader must be writable.
#[no_mangle]
#[unsafe(naked)]
pub unsafe extern "sysv64" fn ext4_read_inode_record(
    inode: u32,
    reader: *mut InodeReader,
    read: Option<ReadFn>,
    desc_page: *mut u8,
    inode_page: *mut u8,
) -> *mut u8 {
    naked_asm!("mov r9, rbx", "jmp {entry}", entry = sym read_inode_entry)
}

unsafe extern "sysv64" fn read_inode_entry(
    inode: u32,
    reader: *mut InodeReader,
    read: Option<ReadFn>,
    desc_page: *mut u8,
    inode_page: *mut u8,
    rbx: u64,
) -> *mut u8 {
    if reader.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: caller contract.
    match unsafe { read_inode_record(inode, &mut *reader, read, desc_page, inode_page, rbx) } {
        // SAFETY: the offset is inside the inode page.
        Some(offset) => unsafe { inode_page.add(offset) },
        None => core::ptr::null_mut(),
    }
}

/// Kernel ABI: RDI = destination, RSI = positive physical block, RDX = four
/// qword tags, RCX = four 4-KiB cache slots, R8D = block size, R9 = read
/// callback; RBX is passed through. EAX = 0 success, 1 failure.
///
/// # Safety
/// As for [`read_cached_block`] with four slots.
#[no_mangle]
#[unsafe(naked)]
pub unsafe extern "sysv64" fn ext4_read_cached_block(
    destination: *mut u8,
    block: u64,
    tags: *mut u64,
    slots: *mut u8,
    block_size: u32,
    read: Option<ReadFn>,
) -> u32 {
    // RBX becomes the seventh (stack) argument; the push also realigns.
    naked_asm!("push rbx", "call {entry}", "pop rbx", "ret", entry = sym read_cached_entry)
}

unsafe extern "sysv64" fn read_cached_entry(
    destination: *mut u8,
    block: u64,
    tags: *mut u64,
    slots: *mut u8,
    block_size: u32,
    read: Option<ReadFn>,
    rbx: u64,
) -> u32 {
    // SAFETY: caller contract.
    let ok = unsafe { read_cached_block(destination, block, (tags, slots, 4), block_size, read, rbx) };
    u32::from(!ok)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::HashMap;

    thread_local! {
        static DISK: RefCell<(HashMap<u64, Vec<u8>>, Vec<u64>, u64)> = RefCell::new((HashMap::new(), Vec::new(), 0));
    }

    unsafe extern "sysv64" fn disk_read(page: *mut u8, block: u64) -> i32 {
        let rbx: u64;
        // SAFETY: reads a register.
        unsafe { core::arch::asm!("mov {}, rbx", out(reg) rbx) };
        DISK.with(|d| {
            let mut d = d.borrow_mut();
            d.1.push(block);
            d.2 = rbx;
            match d.0.get(&block) {
                Some(data) => {
                    // SAFETY: test pages are large enough.
                    unsafe { core::ptr::copy_nonoverlapping(data.as_ptr(), page, data.len()) };
                    0
                }
                None => 1,
            }
        })
    }

    fn node(depth: u16, entries: &[(u32, u64, u64)], size: usize) -> Vec<u8> {
        let mut data = vec![0u8; size];
        let maximum = ((size - 12) / 12) as u16;
        data[0..2].copy_from_slice(&EXT_MAGIC.to_le_bytes());
        data[2..4].copy_from_slice(&(entries.len() as u16).to_le_bytes());
        data[4..6].copy_from_slice(&maximum.to_le_bytes());
        data[6..8].copy_from_slice(&depth.to_le_bytes());
        for (i, &(key, length, address)) in entries.iter().enumerate() {
            let e = &mut data[12 + i * 12..24 + i * 12];
            e[0..4].copy_from_slice(&key.to_le_bytes());
            if depth != 0 {
                e[4..8].copy_from_slice(&(address as u32).to_le_bytes());
                e[8..10].copy_from_slice(&((address >> 32) as u16).to_le_bytes());
            } else {
                e[4..6].copy_from_slice(&(length as u16).to_le_bytes());
                e[6..8].copy_from_slice(&((address >> 32) as u16).to_le_bytes());
                e[8..12].copy_from_slice(&(address as u32).to_le_bytes());
            }
        }
        data
    }

    fn inode(root: &[u8]) -> Vec<u8> {
        let mut i = vec![0u8; 128];
        i[0x20..0x24].copy_from_slice(&EXTENTS_FL.to_le_bytes());
        i[0x28..0x28 + 60].copy_from_slice(&root[..60]);
        i
    }

    fn lookup(root: &[u8], logical: u64, blocks: &[(u64, Vec<u8>)]) -> (i64, Vec<u64>) {
        lookup_in(root, logical, blocks, 1 << 48, 4096)
    }

    fn lookup_in(root: &[u8], logical: u64, blocks: &[(u64, Vec<u8>)], count: u64, size: u32) -> (i64, Vec<u64>) {
        DISK.with(|d| {
            let mut d = d.borrow_mut();
            d.0 = blocks.iter().cloned().collect();
            d.1.clear();
        });
        let i = inode(root);
        // SAFETY: test inode and callback.
        let result = unsafe { ext4_map_extent_block(i.as_ptr(), logical, count, size, Some(disk_read)) };
        (result, DISK.with(|d| d.borrow().1.clone()))
    }

    #[test]
    fn walks_one_branch_per_level_and_reports_holes() {
        let root = node(1, &[(3, 0, 20), (30, 0, 21)], 60);
        let leaves = vec![(20, node(0, &[(3, 2, 100)], 4096)), (21, node(0, &[(30, 3, 500)], 4096))];
        assert_eq!(lookup(&root, 0, &leaves), (0, vec![]));
        assert_eq!(lookup(&root, 4, &leaves), (101, vec![20]));
        assert_eq!(lookup(&root, 5, &leaves), (0, vec![20]));
        assert_eq!(lookup(&root, 32, &leaves), (502, vec![21]));
        assert_eq!(lookup(&root, 1 << 32, &leaves), (-1, vec![]));
    }

    #[test]
    fn rejects_duplicate_children_unsorted_keys_and_aliasing_data() {
        assert_eq!(lookup(&node(1, &[(0, 0, 5), (1, 0, 5)], 60), 0, &[]), (-1, vec![]));
        assert_eq!(lookup(&node(1, &[(2, 0, 5), (1, 0, 6)], 60), 0, &[]), (-1, vec![]));
        let root = node(1, &[(0, 0, 4)], 60);
        assert_eq!(lookup(&root, 0, &[(4, node(0, &[(0, 2, 3)], 4096))]), (-1, vec![4]));
        assert_eq!(lookup(&root, 0, &[]), (-1, vec![4]));
    }

    /// A node with another header field: the offset and the value.
    fn header(mut node: Vec<u8>, offset: usize, value: u16) -> Vec<u8> {
        node[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
        node
    }

    const MAGIC: usize = 0;
    const COUNT: usize = 2;
    const MAXIMUM: usize = 4;

    #[test]
    fn the_deepest_tree_reaches_the_last_block() {
        let (key, blocks_on_disk) = (0xFFFF_8000, 1u64 << 48);
        let mut blocks: Vec<_> = (1..5).map(|i| (i, node(5 - i as u16, &[(key, 0, i + 1)], 1024))).collect();
        blocks.push((5, node(0, &[(key, 0x8000, blocks_on_disk - 0x8000)], 1024)));
        let root = node(5, &[(key, 0, 1)], 60);
        assert_eq!(
            lookup_in(&root, 0xFFFF_FFFF, &blocks, blocks_on_disk, 1024),
            (blocks_on_disk as i64 - 1, vec![1, 2, 3, 4, 5])
        );
        assert_eq!(lookup(&node(6, &[(0, 0, 1)], 60), 0, &[]), (-1, vec![]));
    }

    #[test]
    fn inline_leaves_and_the_size_of_the_filesystem() {
        let leaf = node(0, &[(2, 1, 9)], 60);
        assert_eq!(lookup(&node(0, &[], 60), 0, &[]), (0, vec![]));
        assert_eq!(lookup(&leaf, 0, &[]), (0, vec![]));
        assert_eq!(lookup_in(&leaf, 2, &[], 10, 4096), (9, vec![]));
        assert_eq!(lookup_in(&leaf, 2, &[], 9, 4096), (-1, vec![]));
        // The extent that is not asked for must also be on the disk.
        assert_eq!(lookup_in(&node(0, &[(0, 1, 9), (1, 1, 10)], 60), 0, &[], 10, 4096), (-1, vec![]));
        for size in [0, 512, 3072, 8192] {
            assert_eq!(lookup_in(&node(0, &[], 60), 0, &[], 1 << 48, size), (-1, vec![]));
        }
    }

    #[test]
    fn an_index_is_checked_whole_before_a_read() {
        let one = node(1, &[(0, 0, 5)], 60);
        for root in [
            node(1, &[], 60), node(1, &[(0, 0, 0)], 60), node(1, &[(0, 0, 5), (0, 0, 6)], 60),
            node(1, &[(0, 0, 5), (1, 0, 0)], 60), node(1, &[(0, 0, 5), (1, 0, 100)], 60),
            node(1, &[(0, 0, 5), (1, 0, 1 << 32)], 60),
            header(one.clone(), MAXIMUM, 5), header(one.clone(), MAGIC, 0), header(one, COUNT, 5),
        ] {
            assert_eq!(lookup_in(&root, 0, &[], 100, 4096), (-1, vec![]), "{root:x?}");
        }
    }

    #[test]
    fn a_child_must_fit_between_its_neighbors() {
        let root = node(2, &[(4, 0, 7), (12, 0, 8)], 60);
        for bad in [
            node(0, &[(4, 1, 9)], 4096), node(1, &[], 4096), node(1, &[(4, 0, 7)], 4096),
            node(1, &[(4, 0, 10), (5, 0, 7)], 4096), node(1, &[(3, 0, 10)], 4096),
            node(1, &[(5, 0, 10)], 4096), node(1, &[(4, 0, 10), (12, 0, 11)], 4096),
        ] {
            assert_eq!(lookup(&root, 4, &[(7, bad)]), (-1, vec![7]));
        }
        for bad in [
            vec![(3, 1, 20)], vec![(5, 1, 20)], vec![(4, 9, 20)], vec![(4, 1, 20), (11, 2, 30)],
            vec![(4, 1, 7)], vec![(4, 3, 9)],
        ] {
            let blocks = [(7, node(1, &[(4, 0, 10)], 4096)), (10, node(0, &bad, 4096))];
            assert_eq!(lookup(&root, 4, &blocks), (-1, vec![7, 10]), "{bad:?}");
        }
    }

    #[test]
    fn child_addresses_differ_in_all_48_bits() {
        let high = (1 << 32) + 6;
        let index = |children: [u64; 3]| node(1, &[(0, 0, children[0]), (10, 0, children[1]), (20, 0, children[2])], 60);
        let blocks = [(high, node(0, &[(20, 1, high + 9)], 4096))];
        assert_eq!(lookup(&index([6, 70, high]), 20, &blocks), (high as i64 + 9, vec![high]));
        assert_eq!(lookup(&index([high, 70, high]), 0, &[]), (-1, vec![]));
        assert_eq!(lookup(&index([6, 70, 70]), 0, &[]), (-1, vec![]));
    }

    #[test]
    fn damaged_leaves_are_refused_and_full_ones_are_read() {
        let root = node(1, &[(0, 0, 4)], 60);
        for size in [1024usize, 2048, 4096] {
            let capacity = (size - 12) / 12;
            let good = (0, 2, 12);
            let one = node(0, &[good], size);
            for leaf in [
                node(0, &[], size), node(1, &[(0, 0, 7)], size),
                node(0, &[good, (1, 1, 40)], size), node(0, &[good, (2, 0, 40)], size),
                node(0, &[good, (2, 0x8001, 40)], size), node(0, &[good, (2, 2, 99)], size),
                node(0, &[good, (2, 1, 0)], size),
                header(one.clone(), MAGIC, 0), header(one.clone(), MAXIMUM, 0),
                header(one.clone(), MAXIMUM, capacity as u16 + 1),
                header(node(0, &[good, (2, 1, 40)], size), MAXIMUM, 1),
            ] {
                let result = lookup_in(&root, 0, &[(4, leaf.clone())], 100, size as u32);
                assert_eq!(result, (-1, vec![4]), "{size} {:x?}", &leaf[..36]);
            }
            let entries: Vec<_> = (0..capacity as u32).map(|i| (i * 2, 1, 100 + u64::from(i))).collect();
            let &(key, _, block) = entries.last().unwrap();
            let blocks = [(4, node(0, &entries, size))];
            assert_eq!(lookup_in(&root, u64::from(key), &blocks, 1 << 48, size as u32), (block as i64, vec![4]));
        }
    }

    #[test]
    fn lookups_agree_with_a_flat_list_of_blocks() {
        let (mut index, mut blocks, mut flat) = (Vec::new(), Vec::new(), HashMap::new());
        let mut key = 2u32;
        for child in 0..4u64 {
            index.push((key, 0, 20 + child));
            let mut entries = Vec::new();
            for i in 0..8u64 {
                let length = (child * 3 + i * 5) % 8 + 1;
                let first = 1000 * (child + 1) + 10 * i;
                entries.push((key, length, first));
                flat.extend((0..length).map(|n| (u64::from(key) + n, first + n)));
                key += length as u32 + (i as u32 * 7 + child as u32) % 5;
            }
            blocks.push((20 + child, node(0, &entries, 2048)));
        }
        let root = node(1, &index, 60);
        for logical in 0..u64::from(key) + 2 {
            let block = flat.get(&logical).map_or(0, |&block| block as i64);
            let read = index.iter().rfind(|entry| u64::from(entry.0) <= logical).map(|entry| entry.2);
            assert_eq!(lookup_in(&root, logical, &blocks, 1 << 48, 2048), (block, Vec::from_iter(read)), "{logical}");
        }
    }

    #[test]
    fn inline_leaf_needs_no_callback_and_index_does() {
        let i = inode(&node(0, &[(0, 1, 3)], 60));
        // SAFETY: test inode; no callback is called.
        assert_eq!(unsafe { ext4_map_extent_block(i.as_ptr(), 0, 40, 4096, None) }, 3);
        let i = inode(&node(1, &[(0, 0, 4)], 60));
        // SAFETY: as above.
        assert_eq!(unsafe { ext4_map_extent_block(i.as_ptr(), 0, 40, 4096, None) }, -1);
        // SAFETY: null inode is rejected.
        assert_eq!(unsafe { ext4_map_extent_block(core::ptr::null(), 0, 40, 4096, None) }, -1);
        let mut old = inode(&node(0, &[(0, 1, 3)], 60));
        old[INODE_FLAGS..INODE_FLAGS + 4].fill(0);
        // SAFETY: an inode without extents is refused.
        assert_eq!(unsafe { ext4_map_extent_block(old.as_ptr(), 0, 40, 4096, None) }, -1);
    }

    #[repr(C, align(4096))]
    struct Page([u8; 4096]);

    #[test]
    fn callbacks_see_the_callers_rbx() {
        DISK.with(|d| d.borrow_mut().0 = [(7u64, vec![1u8; 16])].into_iter().collect());
        let mut page = Box::new(Page([0; 4096]));
        // SAFETY: valid test page and callback.
        assert_eq!(unsafe { call_read(page.0.as_mut_ptr(), 7, disk_read, 0x5A5A) }, 0);
        assert_eq!(DISK.with(|d| d.borrow().2), 0x5A5A);
        assert_eq!(page.0[15], 1);
    }

    #[test]
    fn cached_reads_hit_miss_and_invalidate_failed_slots() {
        DISK.with(|d| {
            let mut d = d.borrow_mut();
            d.0 = [(1u64, vec![b'A'; 1024]), (5, vec![b'B'; 1024])].into_iter().collect();
            d.1.clear();
        });
        let mut dest = Box::new(Page([0; 4096]));
        let mut tags = [0u64; 4];
        let mut slots = vec![0u8; 4 * 4096];
        let mut read = |block: u64| {
            // SAFETY: valid test buffers.
            unsafe {
                read_cached_block(dest.0.as_mut_ptr(), block, (tags.as_mut_ptr(), slots.as_mut_ptr(), 4), 1024, Some(disk_read), 0)
            }
        };
        assert!(read(1));
        assert!(read(1));
        assert!(read(5));
        assert!(!read(9));
        assert!(read(1));
        assert!(!read(0));
        assert_eq!(DISK.with(|d| d.borrow().1.clone()), vec![1, 5, 9, 1]);
        assert_eq!(tags, [0, 1, 0, 0]);
        assert_eq!(&dest.0[..1024], &[b'A'; 1024][..]);
    }

    #[test]
    fn cached_blocks_keep_their_size_and_full_address() {
        let high = (1u64 << 32) + 1;
        for size in [1024usize, 2048, 4096] {
            DISK.with(|d| {
                let mut d = d.borrow_mut();
                d.0 = [(1, vec![b'A'; size]), (2, vec![b'B'; size]), (high, vec![b'C'; size])].into_iter().collect();
                d.1.clear();
            });
            let mut dest = Box::new(Page([0; 4096]));
            let mut tags = [0u64; 4];
            let mut slots = vec![0u8; 4 * 4096];
            for (block, value, reads) in
                [(1, b'A', 1), (2, b'B', 2), (1, b'A', 2), (high, b'C', 3), (2, b'B', 3), (1, b'A', 4)]
            {
                dest.0.fill(0xA5);
                // SAFETY: valid test buffers.
                let status = unsafe {
                    ext4_read_cached_block(
                        dest.0.as_mut_ptr(), block, tags.as_mut_ptr(), slots.as_mut_ptr(), size as u32, Some(disk_read),
                    )
                };
                assert_eq!((status, tags[block as usize % 4]), (0, block));
                assert!(dest.0[..size].iter().all(|&byte| byte == value));
                assert!(dest.0[size..].iter().all(|&byte| byte == 0xA5));
                assert_eq!(DISK.with(|d| d.borrow().1.len()), reads);
            }
        }
    }

    #[test]
    fn more_slots_keep_more_blocks() {
        DISK.with(|d| {
            let mut d = d.borrow_mut();
            d.0 = (1..=9).map(|block| (block, vec![block as u8; 1024])).collect();
            d.1.clear();
        });
        let mut dest = Box::new(Page([0; 4096]));
        let mut tags = [0u64; 8];
        let mut slots = vec![0u8; 8 * 4096];
        let mut read = |block: u64, count: u64| {
            let cache = (tags.as_mut_ptr(), slots.as_mut_ptr(), count);
            // SAFETY: valid test buffers, and no count is above eight.
            let ok = unsafe { read_cached_block(dest.0.as_mut_ptr(), block, cache, 1024, Some(disk_read), 0) };
            ok.then_some(dest.0[1023])
        };
        for block in [1, 5, 1, 5, 9, 5, 1] {
            assert_eq!(read(block, 8), Some(block as u8));
        }
        assert_eq!((read(1, 0), read(1, 3)), (None, None));
        assert_eq!(DISK.with(|d| d.borrow().1.clone()), vec![1, 5, 9, 1]);
    }

    #[test]
    fn inode_reader_validates_geometry_and_caches_descriptors() {
        let mut descriptors = vec![0u8; 1024];
        descriptors[8..12].copy_from_slice(&30u32.to_le_bytes());
        DISK.with(|d| {
            let mut d = d.borrow_mut();
            d.0 = [(2u64, descriptors), (30, vec![b'A'; 1024]), (31, vec![b'B'; 1024])].into_iter().collect();
            d.1.clear();
        });
        let mut reader = InodeReader {
            block_count: 100, gdt_start: 2, inode_count: 16, inodes_per_group: 16,
            block_size: 1024, inode_size: 128, desc_size: 64, ..Default::default()
        };
        let mut pages = Box::new([Page([0; 4096]), Page([0; 4096])]);
        let (d, rest) = pages.split_at_mut(1);
        let (dp, ip) = (d[0].0.as_mut_ptr(), rest[0].0.as_mut_ptr());
        // SAFETY: valid test pages.
        unsafe {
            assert_eq!(read_inode_record(1, &mut reader, Some(disk_read), dp, ip, 0), Some(0));
            assert_eq!((reader.cached_gdt, reader.disk_block), (2, 30));
            assert_eq!(read_inode_record(16, &mut reader, Some(disk_read), dp, ip, 0), Some(896));
            assert_eq!((reader.disk_block, reader.inode_offset), (31, 896));
            assert_eq!(read_inode_record(17, &mut reader, Some(disk_read), dp, ip, 0), None);
            assert_eq!((reader.disk_block, reader.inode_offset), (0, 0));
            assert_eq!(read_inode_record(1, &mut reader, Some(disk_read), dp, dp, 0), None);
        }
        assert_eq!(DISK.with(|d| d.borrow().1.clone()), vec![2, 30, 31]);
    }

    #[test]
    fn inodes_of_later_groups_need_another_descriptor_block() {
        let high = (1u64 << 32) + 80;
        let mut first = vec![0u8; 1024];
        let mut second = vec![0u8; 1024];
        first[15 * 64 + 8..][..4].copy_from_slice(&30u32.to_le_bytes());
        second[8..12].copy_from_slice(&(high as u32).to_le_bytes());
        second[40..44].copy_from_slice(&((high >> 32) as u32).to_le_bytes());
        let disk = |block, data: Option<Vec<u8>>| DISK.with(|d| match data {
            Some(data) => d.borrow_mut().0.insert(block, data),
            None => d.borrow_mut().0.remove(&block),
        });
        DISK.with(|d| d.borrow_mut().0.clear());
        for (block, data) in [
            (2, first.clone()), (3, second), (30, vec![b'A'; 1024]), (31, vec![b'B'; 1024]),
            (high, vec![b'C'; 1024]), (high + 1, vec![b'D'; 1024]),
        ] {
            disk(block, Some(data));
        }
        let mut reader = InodeReader {
            block_count: high + 2, gdt_start: 2, inode_count: 272, inodes_per_group: 16,
            block_size: 1024, inode_size: 128, desc_size: 64, ..Default::default()
        };
        let mut pages = Box::new([Page([0; 4096]), Page([0; 4096])]);
        let [descriptors, inodes] = &mut *pages;
        let mut check = |inode, value: Option<u8>, reads: &[u64], state: (u64, u64, u32)| {
            DISK.with(|d| d.borrow_mut().1.clear());
            // SAFETY: valid test pages; a found record is 128 bytes inside one.
            let found = unsafe {
                let record = ext4_read_inode_record(
                    inode, &mut reader, Some(disk_read), descriptors.0.as_mut_ptr(), inodes.0.as_mut_ptr(),
                );
                (!record.is_null()).then(|| core::slice::from_raw_parts(record, 128).to_vec())
            };
            assert_eq!(found, value.map(|value| vec![value; 128]), "inode {inode}");
            assert_eq!(DISK.with(|d| d.borrow().1.clone()), reads, "inode {inode}");
            assert_eq!((reader.cached_gdt, reader.disk_block, reader.inode_offset), state, "inode {inode}");
        };
        check(241, Some(b'A'), &[2, 30], (2, 30, 0));
        check(256, Some(b'B'), &[31], (2, 31, 896));
        check(257, Some(b'C'), &[3, high], (3, high, 0));
        check(272, Some(b'D'), &[high + 1], (3, high + 1, 896));
        check(273, None, &[], (3, 0, 0));
        // Group 0 has no inode table.
        check(1, None, &[2], (2, 0, 0));
        // A failed read is tried again the next time.
        check(257, Some(b'C'), &[3, high], (3, high, 0));
        disk(2, None);
        check(241, None, &[2], (0, 0, 0));
        disk(2, Some(first));
        check(241, Some(b'A'), &[2, 30], (2, 30, 0));
        disk(31, None);
        check(256, None, &[31], (2, 0, 0));
        disk(31, Some(vec![b'B'; 1024]));
        check(256, Some(b'B'), &[31], (2, 31, 896));
    }
}
