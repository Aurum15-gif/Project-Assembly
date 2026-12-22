//! Write the ext4 snapshot back to its filesystem.
//!
//! `ext4_snapshot_sync() -> RAX=0|-errno` first checks every dirty row and
//! plans all block writes without touching the disk. It then writes file data,
//! publishes new blocks before the inodes that use them, and frees old blocks
//! only after the inodes that dropped them. Each write is read back. There is
//! no journal, so an interruption can leak blocks.
//!
//! A change outside the supported layouts leaves the disk alone and marks the
//! snapshot volatile. Damaged metadata or an I/O error stops all later writes.

mod allocation;
pub(crate) mod inode;
mod node;
pub(crate) mod volume;

use super::ext4_rows::{
    reschedule_shared_mapping_rows, ext4_namespace, ext4_snapshot_dirty_rows,
    ext4_writeback_failed, kernel_symbol_pointer,
    kernel_user_snapshot_dirty, node as row_field, r32, r64, symlink_target_valid, w64,
    KIND_DIRECTORY, KIND_SYMLINK, MAX_NODES, NAMESPACE_COUNT, NAMESPACE_NODES,
    NAMESPACE_RO_COMPAT, NAMESPACE_TIMES, NODE_SIZE, NODE_TIMES_BYTES,
};
use allocation::Transaction;
use inode::{Inode, Times};
use node::{Leaf, Walk, ROOT_CAPACITY};
use volume::{Page, Volume};

const EIO: i64 = -5;
const ENOSPC: i64 = -28;
const EOPNOTSUPP: i64 = -95;

/// Why a snapshot cannot be written back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Refusal {
    /// A valid layout or change this writer does not handle.
    Unsupported,
    NoSpace,
    /// Inconsistent state, damaged metadata or failed I/O.
    Damaged,
}

pub(crate) type Result<T> = core::result::Result<T, Refusal>;

fn require(condition: bool, refusal: Refusal) -> Result<()> {
    if condition { Ok(()) } else { Err(refusal) }
}

fn supported(condition: bool) -> Result<()> {
    require(condition, Refusal::Unsupported)
}

fn intact(condition: bool) -> Result<()> {
    require(condition, Refusal::Damaged)
}

const KIND_FILE: u32 = 1;
const CACHE_BYTES: u32 = super::ext4_growth::CACHE_BYTES as u32;
const DATA_BLOCKS: usize = super::ext4_growth::CACHE_BYTES / 1024;
const ROWS: usize = MAX_NODES as usize;

/// Bits of `ext4_snapshot_dirty_rows`.
mod dirty {
    pub const DATA: u8 = 1;
    pub const MODE: u8 = 2;
    pub const OWNER: u8 = 4;
    pub const TIMES: u8 = 8;
    pub const CHANGE_TIME: u8 = 16;
    pub const DATA_TIMES: u8 = 32;
    pub const METADATA: u8 = MODE | OWNER | TIMES | CHANGE_TIME | DATA_TIMES;
}

/// One dirty block of file data. `clear` zeroes the block past `length`.
#[derive(Clone, Copy)]
struct DataWrite {
    block: u64,
    source: u64,
    length: u32,
    clear: bool,
}

/// The inode-table block and sizes of a row whose inode changes.
/// A zero block means the inode is not rewritten.
#[derive(Clone, Copy)]
struct InodeWrite {
    block: u64,
    old_size: u32,
    new_size: u32,
}

impl DataWrite {
    const NONE: Self = Self { block: 0, source: 0, length: 0, clear: false };
}

impl InodeWrite {
    const NONE: Self = Self { block: 0, old_size: 0, new_size: 0 };
}

struct Work {
    inode_page: Page,
    page: Page,
    walk: Walk,
    transaction: Transaction,
    data: [DataWrite; DATA_BLOCKS],
    data_count: usize,
    inodes: [InodeWrite; ROWS],
}

// Only the serialized snapshot writer uses this area.
static mut WORK: Work = Work {
    inode_page: Page::ZERO,
    page: Page::ZERO,
    walk: Walk::EMPTY,
    transaction: Transaction::EMPTY,
    data: [DataWrite::NONE; DATA_BLOCKS],
    data_count: 0,
    inodes: [InodeWrite::NONE; ROWS],
};

/// A copy of one namespace row and its dirty bits.
struct Row {
    index: usize,
    address: u64,
    dirty: u8,
    inode: u32,
    mode: u32,
    uid: u32,
    gid: u32,
    size: u32,
    data: u64,
    kind: u32,
    times: Times,
}

impl Row {
    /// # Safety
    /// The namespace is live and `index` is below the row capacity.
    unsafe fn load(namespace: u64, index: usize) -> Self {
        let address = namespace + NAMESPACE_NODES + index as u64 * NODE_SIZE;
        let times = namespace + NAMESPACE_TIMES + index as u64 * NODE_TIMES_BYTES;
        let flags = kernel_symbol_pointer!(ext4_snapshot_dirty_rows, *const u8);
        // SAFETY: the bounded index selects one complete slot of each table.
        unsafe {
            let stamp = |slot: u64| (r64(times + slot * 16) as i64, r64(times + slot * 16 + 8));
            Self {
                index,
                address,
                dirty: flags.add(index).read_volatile(),
                inode: r32(address + row_field::INODE),
                mode: r32(address + row_field::MODE),
                uid: r32(address + row_field::UID),
                gid: r32(address + row_field::GID),
                size: r32(address + row_field::SIZE),
                data: r64(address + row_field::DATA),
                kind: r32(address + row_field::KIND),
                times: Times { access: stamp(0), modify: stamp(1), change: stamp(2) },
            }
        }
    }

    fn has(&self, bits: u8) -> bool {
        self.dirty & bits != 0
    }

    /// The row's bytes must lie in the used part of the snapshot arena.
    /// Only unchanged data may be left unloaded.
    unsafe fn check_backing(&self, namespace: u64) -> Result<()> {
        intact(self.size <= CACHE_BYTES)?;
        if self.size == 0 {
            return Ok(());
        }
        if self.data == 0 {
            return intact(!self.has(dirty::DATA));
        }
        // SAFETY: the arena base and used length are in the fixed header.
        let (arena, used) = unsafe { (r64(namespace), r32(namespace + 12)) };
        let end = self.data.checked_sub(arena).and_then(|start| start.checked_add(u64::from(self.size)));
        intact(end.is_some_and(|end| end <= u64::from(used)))
    }

    /// # Safety
    /// `check_backing` accepted this row, and the row has data.
    unsafe fn bytes(&self, offset: u32, length: u32) -> &[u8] {
        // SAFETY: the caller keeps the range inside the checked backing.
        unsafe {
            core::slice::from_raw_parts((self.data + u64::from(offset)) as *const u8, length as usize)
        }
    }
}

/// Whole blocks needed for `bytes`, which is at most the snapshot size.
fn blocks(bytes: u32, block_size: u32) -> u32 {
    bytes.div_ceil(block_size.max(1))
}

impl Work {
    fn reset(&mut self) {
        self.transaction.reset();
        self.data_count = 0;
        self.inodes.fill(InodeWrite::NONE);
    }

    fn inode_write(&self, index: usize) -> InodeWrite {
        self.inodes.get(index).copied().unwrap_or(InodeWrite::NONE)
    }

    /// Check one dirty row and add its writes to the plan.
    ///
    /// # Safety
    /// The caller owns the live namespace and the device.
    unsafe fn plan_row(&mut self, volume: &Volume, namespace: u64, row: &Row) -> Result<()> {
        match row.kind {
            KIND_FILE => {}
            KIND_DIRECTORY => supported(!row.has(!(dirty::METADATA & !dirty::DATA_TIMES)))?,
            KIND_SYMLINK => supported(!row.has(
                !(dirty::OWNER | dirty::TIMES | dirty::CHANGE_TIME)))?,
            _ => return Err(Refusal::Damaged),
        }
        // SAFETY: the namespace is live.
        unsafe { row.check_backing(namespace)? };
        let inode = volume.load_inode(row.inode, &mut self.inode_page)?;
        let format = match row.kind {
            KIND_FILE => 0o100000,
            KIND_DIRECTORY => 0o040000,
            _ => 0o120000,
        };
        intact(inode.mode() & 0o170000 == format)?;
        // Set-ID bits of a file can only be removed, on their own.
        if row.kind != KIND_DIRECTORY && inode.mode() & 0o6000 != 0 {
            supported(row.kind == KIND_FILE && !row.has(dirty::DATA) && row.has(dirty::MODE)
                && row.mode & 0o7000 == 0 && inode.size() == row.size)?;
        }
        let rewrite = if row.kind == KIND_SYMLINK {
            // SAFETY: the row and its backing were checked above.
            unsafe { self.check_symlink(volume, row, &inode)? };
            true
        } else {
            self.check_extents(volume, row, &inode)?
        };
        if rewrite {
            self.plan_inode(volume, namespace, row, &inode)?;
        }
        if row.has(dirty::DATA) {
            // SAFETY: nonempty dirty data has a checked backing range.
            unsafe { self.plan_data(volume, row, &inode)? };
        }
        Ok(())
    }

    /// Check a file or directory, and tell whether its inode has to change.
    fn check_extents(&mut self, volume: &Volume, row: &Row, inode: &Inode) -> Result<bool> {
        supported(inode.flags() == inode::EXTENTS)?;
        intact(inode.size_high() == 0)?;
        let old = inode.size();
        intact(old <= CACHE_BYTES)?;
        let directory = row.kind == KIND_DIRECTORY;
        if row.has(dirty::MODE | dirty::OWNER | dirty::TIMES) {
            if directory {
                supported(inode.mode() & 0o4000 == 0 && row.mode & 0o4000 == 0)?;
            } else {
                supported(inode.mode() & 0o1000 == 0 && row.mode & 0o7000 == 0)?;
            }
            if row.has(dirty::TIMES) {
                supported(!row.has(dirty::DATA))?;
                supported(directory || inode.mode() & 0o7000 == 0)?;
                supported(old == row.size)?;
            }
            if old == row.size {
                return Ok(true);
            }
            intact(!directory)?;
        }
        if old == row.size {
            return Ok(row.has(dirty::DATA_TIMES));
        }
        if old == 0 {
            // Blocks preallocated past the end must not become file data.
            let root = inode.root();
            supported(volume.block_size == 4096 && node::depth(root)? == 0
                && node::entries(root)? == 0 && node::capacity(root)? == ROOT_CAPACITY)?;
            intact(volume.map(inode, 0)?.is_none())?;
        }
        Ok(true)
    }

    /// Only the metadata of a symlink can change; its target must match.
    ///
    /// # Safety
    /// `row` is a copy of a live row whose backing was checked.
    unsafe fn check_symlink(&mut self, volume: &Volume, row: &Row, inode: &Inode) -> Result<()> {
        let size = inode.size();
        let target = if inode.flags() == inode::EXTENTS {
            let root = inode.root();
            supported(node::depth(root)? == 0 && node::entries(root)? == 1)?;
            let extent = Leaf::last(root)?;
            supported(extent.first == 0 && extent.length == 1)?;
            supported(inode.sectors_high() == 0 && inode.sectors() == volume.block_size >> 9)?;
            intact(inode.size_high() == 0)?;
            supported(size > inode::ROOT_BYTES as u32 && size <= volume.block_size)?;
            let block = volume.map(inode, 0)?.ok_or(Refusal::Damaged)?;
            volume.read(block, &mut self.page)?;
            self.page.0.as_ptr() as u64
        } else {
            supported(inode.flags() == 0 && inode.sectors() == 0 && inode.sectors_high() == 0)?;
            intact(inode.size_high() == 0 && size != 0)?;
            supported(size <= inode::ROOT_BYTES as u32)?;
            inode.root().as_ptr() as u64
        };
        intact(size == row.size)?;
        supported(row.mode & 0o7000 == 0 && inode.mode() & 0o7000 == 0)?;
        // SAFETY: the target holds `size` bytes: at most the inline area or
        // one block, both checked above. The row is live.
        intact(unsafe { symlink_target_valid(row.address, target) })
    }

    /// Record an inode rewrite, and free the blocks a shorter file drops.
    fn plan_inode(&mut self, volume: &Volume, namespace: u64, row: &Row, inode: &Inode) -> Result<()> {
        // SAFETY: the feature word is in the fixed namespace header.
        let features = unsafe { r32(namespace + NAMESPACE_RO_COMPAT) };
        supported(volume.checksummed(features) && volume.inode_size == inode::BYTES as u32)?;
        let extra = inode.extra_size();
        supported((4..=128).contains(&extra) && extra % 4 == 0)?;
        let (needed, stamps) = if row.has(dirty::TIMES) {
            (16, [Some(row.times.access), Some(row.times.modify), Some(row.times.change)])
        } else if row.has(dirty::DATA_TIMES) {
            (12, [None, Some(row.times.modify), Some(row.times.change)])
        } else if row.has(dirty::CHANGE_TIME) {
            (8, [None, None, Some(row.times.change)])
        } else {
            (0, [None; 3])
        };
        supported(extra >= needed)?;
        supported(stamps.into_iter().flatten().all(inode::representable))?;
        if row.has(dirty::METADATA) {
            supported(!inode.has_attributes())?;
        }
        intact(inode.checksum_matches(volume, row.inode))?;
        let write = InodeWrite { block: inode.block, old_size: inode.size(), new_size: row.size };
        *self.inodes.get_mut(row.index).ok_or(Refusal::Damaged)? = write;

        let end = blocks(write.old_size, volume.block_size);
        let keep = blocks(write.new_size, volume.block_size);
        if keep >= end {
            return Ok(());
        }
        supported(volume.block_size == 4096)?;
        let root = inode.root();
        let leaf: &[u8] = if node::depth(root)? == 0 {
            supported(node::capacity(root)? == ROOT_CAPACITY)?;
            intact(node::entries(root)? <= ROOT_CAPACITY)?;
            root
        } else {
            self.walk.rightmost_leaf(volume, inode, row.inode, &mut self.page)?;
            &self.page.0
        };
        // Nothing may be allocated past the old end of the file.
        if node::entries(leaf)? != 0 {
            supported(Leaf::last(leaf)?.end() <= u64::from(end))?;
        }
        for logical in (keep..end).rev() {
            if volume.map(inode, logical)?.is_some() {
                self.transaction.claim_row(row.index)?;
                self.transaction.release(volume, &mut self.walk, inode, row.inode, logical)?;
            }
        }
        Ok(())
    }

    /// Plan every block of a dirty file. Zeros in a hole need no block.
    ///
    /// # Safety
    /// The row's nonempty backing was checked.
    unsafe fn plan_data(&mut self, volume: &Volume, row: &Row, inode: &Inode) -> Result<()> {
        let write = self.inode_write(row.index);
        for logical in 0..blocks(row.size, volume.block_size) {
            let offset = logical * volume.block_size;
            let length = (row.size - offset).min(volume.block_size);
            let (block, fresh) = match volume.map(inode, logical)? {
                Some(block) => (block, false),
                None => {
                    // SAFETY: the range is within the row's checked backing.
                    if unsafe { row.bytes(offset, length) }.iter().all(|&byte| byte == 0) {
                        continue;
                    }
                    self.transaction.check_row(row.index)?;
                    supported(write.block != 0
                        && logical >= blocks(write.old_size, volume.block_size))?;
                    let block = self.transaction
                        .append(volume, &mut self.walk, inode, row.inode, logical)?;
                    self.transaction.claim_row(row.index)?;
                    (block, true)
                }
            };
            let planned = self.data.get(..self.data_count).ok_or(Refusal::Damaged)?;
            intact(planned.iter().all(|other| other.block != block))?;
            let slot = self.data.get_mut(self.data_count).ok_or(Refusal::Damaged)?;
            *slot = DataWrite {
                block,
                source: row.data + u64::from(offset),
                length,
                // Stale bytes must not reappear if the file grows later.
                clear: length < volume.block_size && (fresh || write.old_size > write.new_size),
            };
            self.data_count += 1;
        }
        Ok(())
    }

    /// No planned block may be used for two purposes.
    fn check_aliases(&self) -> Result<()> {
        let data = self.data.get(..self.data_count).ok_or(Refusal::Damaged)?;
        let transaction = &self.transaction;
        for write in data {
            intact(!transaction.uses(write.block))?;
        }
        for inode in self.inodes.iter().filter(|inode| inode.block != 0) {
            intact(!transaction.uses(inode.block))?;
            intact(data.iter().all(|write| write.block != inode.block))?;
        }
        Ok(())
    }

    /// # Safety
    /// The plan was made from live rows that have not changed since.
    unsafe fn write_data(&mut self, volume: &Volume) -> Result<()> {
        for write in self.data.get(..self.data_count).ok_or(Refusal::Damaged)? {
            // Keep the bytes past the end of the file that are not cleared.
            volume.read(write.block, &mut self.page)?;
            let block = self.page.0.get_mut(..volume.block_size as usize).ok_or(Refusal::Damaged)?;
            let (body, tail) = block.split_at_mut_checked(write.length as usize)
                .ok_or(Refusal::Damaged)?;
            // SAFETY: `body` is `write.length` bytes of this private page, and
            // the planned source has as many in the row's checked backing.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    write.source as *const u8, body.as_mut_ptr(), body.len());
            }
            if write.clear {
                tail.fill(0);
            }
            volume.write(write.block, &self.page)?;
        }
        Ok(())
    }

    /// Reload and rewrite one inode. Several may share a table block.
    ///
    /// # Safety
    /// `row` is a copy of the live row the plan was made from.
    unsafe fn write_inode(&mut self, volume: &Volume, row: &Row) -> Result<()> {
        let planned = self.inode_write(row.index);
        if planned.block == 0 {
            return Ok(());
        }
        let mut inode = volume.load_inode(row.inode, &mut self.inode_page)?;
        intact(inode.block == planned.block && inode.size() == planned.old_size
            && inode.checksum_matches(volume, row.inode))?;
        inode.set_size(planned.new_size);
        if row.has(dirty::MODE) {
            inode.set_mode(row.mode as u16);
        }
        if row.has(dirty::OWNER) {
            inode.set_owner(row.uid, row.gid);
        }
        if row.has(dirty::TIMES) {
            inode.set_access_time(row.times.access);
        }
        if row.has(dirty::TIMES | dirty::DATA_TIMES) {
            inode.set_modify_time(row.times.modify);
        }
        if row.has(dirty::TIMES | dirty::DATA_TIMES | dirty::CHANGE_TIME) {
            inode.set_change_time(row.times.change);
        }
        let sectors = if self.transaction.belongs_to(row.index) {
            let sectors = self.transaction.sectors();
            inode.set_root(&self.transaction.root);
            inode.set_sectors(inode.sectors().checked_add_signed(sectors).ok_or(Refusal::Damaged)?);
            sectors
        } else {
            0
        };
        inode.seal(volume, row.inode);
        self.inode_page.0
            .get_mut(inode.offset..).and_then(|rest| rest.get_mut(..inode::BYTES))
            .ok_or(Refusal::Damaged)?
            .copy_from_slice(&inode.bytes);
        volume.write(planned.block, &self.inode_page)?;
        if sectors != 0 {
            // SAFETY: the block count is a field of this live row.
            unsafe {
                let field = row.address + row_field::BLOCKS;
                w64(field, r64(field).wrapping_add_signed(i64::from(sectors)));
            }
        }
        Ok(())
    }

    /// # Safety
    /// The caller owns the live namespace, its backing and the device.
    unsafe fn run(&mut self) -> Result<()> {
        self.reset();
        let volume = Volume::open()?;
        let namespace = kernel_symbol_pointer!(ext4_namespace, *const u8) as u64;
        // SAFETY: the row count is in the fixed namespace header.
        let count = unsafe { r32(namespace + NAMESPACE_COUNT) } as usize;
        intact((1..=ROWS).contains(&count))?;
        // SAFETY: every index is below the checked row count.
        let rows = || (0..count).map(move |index| unsafe { Row::load(namespace, index) });

        for row in rows().filter(|row| row.dirty != 0) {
            // SAFETY: the row was just copied from the live namespace.
            unsafe { self.plan_row(&volume, namespace, &row)? };
        }
        self.check_aliases()?;
        // SAFETY: the serialized caller has not changed the snapshot.
        unsafe { self.write_data(&volume)? };
        if self.transaction.grows() {
            self.transaction.publish_counters(&volume)?;
            self.transaction.publish_tree(&volume)?;
        }
        for row in rows() {
            // SAFETY: as above.
            unsafe { self.write_inode(&volume, &row)? };
        }
        if self.transaction.shrinks() {
            self.transaction.publish_tree(&volume)?;
            self.transaction.publish_counters(&volume)?;
        }
        Ok(())
    }
}

/// # Safety
/// The BSP serializes the snapshot and the NVMe queue. An eligible snapshot
/// (state 2) is written on the kernel root, where the device is mapped.
#[no_mangle]
pub unsafe extern "sysv64" fn ext4_snapshot_sync() -> i64 {
    let state = kernel_symbol_pointer!(kernel_user_snapshot_dirty, *mut u8);
    let failed = kernel_symbol_pointer!(ext4_writeback_failed, *mut u8);
    let rows = kernel_symbol_pointer!(ext4_snapshot_dirty_rows, *mut [u8; ROWS]);
    let work = kernel_symbol_pointer!(WORK, *mut Work);
    // SAFETY: these are resident kernel-owned records, and the serialized
    // caller makes this the only live reference to the work area.
    unsafe {
        if failed.read_volatile() != 0 {
            return EIO;
        }
        match state.read_volatile() {
            0 => return 0,
            2 => {}
            _ => return EOPNOTSUPP,
        }
        match (*work).run() {
            Ok(()) => {
                let shared = reschedule_shared_mapping_rows(&mut *rows);
                state.write_volatile(if shared { 2 } else { 0 });
                0
            }
            Err(Refusal::NoSpace) => ENOSPC,
            Err(Refusal::Unsupported) => {
                state.write_volatile(1);
                EOPNOTSUPP
            }
            Err(Refusal::Damaged) => {
                failed.write_volatile(1);
                EIO
            }
        }
    }
}
