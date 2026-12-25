//! Adding, linking and moving names in the mounted snapshot. Every check
//! and allocation finishes before a record, inode row or link count changes.

use super::ext4_directory::{clear_names, records, CHECKSUM_BYTES, CHECKSUM_KIND};
use super::ext4_growth::{
    ext4_snapshot_allocate_growth, ext4_snapshot_plan_directory, ext4_snapshot_resize,
    published_row, release_backing, CACHE_BYTES,
};
use super::ext4_lookup::{FLAG_FOLLOW_FINAL, PATH_MAX};
use super::ext4_memory;
use super::ext4_mutation::{
    basename, check_directory, directory, ext4_create_trailing, ext4_snapshot_rmdir,
    ext4_snapshot_unlink, find_record, lookup,
};
use super::ext4_path::{
    copy_user_path, metadata_target, resolve, resolve_name, AT_FDCWD, PARENT, TRIM_TRAILING,
};
use super::ext4_permissions::{
    ext4_mutation_permission, ext4_node_permission, filesystem_ids,
    LINUX_CAP_DAC_READ_SEARCH,
};
use crate::syscall::credentials::current_effective_capabilities;
use super::ext4_rows::{
    dirty, ext4_snapshot_reusable_row, mark_new_row, mark_row, namespace_find, node,
    published_index, r32, r64, w32, w64, KIND_DIRECTORY, KIND_SYMLINK, MAX_NODES,
    NAMESPACE_BLOCK_SIZE, NAMESPACE_COUNT, NAMESPACE_HAS_FILETYPE, NAMESPACE_NODES,
    NAMESPACE_RO_COMPAT, NAMESPACE_TIMES, NODE_SIZE, NODE_TIMES_BYTES,
};
use crate::storage::{ext4_namespace, ext4_snapshot_capacities};
use super::ext4_times::{
    ext4_snapshot_touch_ctime, ext4_snapshot_touch_data_times, ext4_snapshot_touch_new_times,
};
use super::ext4_writeback::{find_free_inode, names_are_checked};
use super::ext4_user::{find_row, has_space, keep_in_memory, lost_name, set_seals, with_kernel_root};
use crate::{elf64::plan_query::user_readable_span, syscall::umask::current_umask};

use crate::syscall::{inotify, places, view};

const EPERM: i64 = -1;
const ENOENT: i64 = -2;
const EIO: i64 = -5;
const EFAULT: i64 = -14;
const EBUSY: i64 = -16;
const EEXIST: i64 = -17;
const EXDEV: i64 = -18;
const ENOTDIR: i64 = -20;
const EISDIR: i64 = -21;
const EINVAL: i64 = -22;
const ENOSPC: i64 = -28;
const EMLINK: i64 = -31;
const ENOTEMPTY: i64 = -39;

const ROOT_INODE: u32 = 2;
const LINK_MAX: u32 = 65000;
const KIND_REGULAR: u32 = 1;
pub(super) const KIND_FIFO: u32 = 5;
pub(super) const KIND_SOCKET: u32 = 6;
const S_IFMT: u32 = 0o170000;
const S_IFSOCK: u32 = 0o140000;
const S_IFIFO: u32 = 0o010000;
const S_IFCHR: u32 = 0o020000;
const S_IFBLK: u32 = 0o060000;
const S_IFDIR: u32 = 0o040000;
const S_IFREG: u32 = 0o100000;
const S_IFLNK: u32 = 0o120000;
const S_ISGID: u32 = 0o2000;
/// Resolve the containing directory, ignoring slashes after the last name.
const NEW_NAME: u32 = FLAG_FOLLOW_FINAL | PARENT | TRIM_TRAILING;

pub(crate) const AT_SYMLINK_FOLLOW: u32 = 0x400;
pub(crate) const AT_EMPTY_PATH: u32 = 0x1000;

// The target is copied before the parent walk reuses the path buffer.
static mut SYMLINK_TARGET: [u8; PATH_MAX] = [0; PATH_MAX];

// SAFETY (the helpers below): callers pass addresses inside a validated,
// exclusively owned directory reservation or namespace row.
unsafe fn w8(address: u64, value: u8) {
    // SAFETY: see above.
    unsafe { (address as *mut u8).write(value) }
}

unsafe fn w16(address: u64, value: u16) {
    // SAFETY: see above.
    unsafe { (address as *mut u16).write_unaligned(value) }
}

unsafe fn add32(address: u64, change: i32) {
    // SAFETY: see above.
    unsafe { w32(address, r32(address).wrapping_add_signed(change)) }
}

fn namespace() -> u64 {
    address!(ext4_namespace, *mut u8) as u64
}

fn check(status: i64) -> Result<(), i64> {
    if status == 0 { Ok(()) } else { Err(status) }
}

/// The space an entry needs, including its header and alignment.
fn record_bytes(name: usize) -> usize {
    (name + 11) & !3
}

/// Room for one record, as a byte offset that stays valid if the parent
/// moves. The first `used` bytes keep the record that already lives there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Slot {
    offset: usize,
    used: usize,
    length: usize,
}

/// First record with enough slack. A vacant record is wholly available,
/// unless it is the block's checksum tail.
fn find_slot(bytes: &[u8], needed: usize) -> Option<Slot> {
    records(bytes).find_map(|record| {
        let used = match record.inode {
            0 if record.kind == CHECKSUM_KIND => return None,
            0 => 0,
            _ => record_bytes(record.name.len()),
        };
        (record.length.checked_sub(used)? >= needed)
            .then_some(Slot { offset: record.offset, used, length: record.length })
    })
}

/// A new block at the end of the parent, holding one record.
///
/// # Safety
/// The parent is a checked, pinned directory row.
unsafe fn appended_slot(parent: u64) -> Result<Slot, i64> {
    // SAFETY: the row and namespace header are complete live records.
    let (offset, length) = unsafe {
        (r32(parent + node::SIZE) as usize, r32(namespace() + NAMESPACE_BLOCK_SIZE) as usize)
    };
    match offset.checked_add(length) {
        Some(end) if end <= CACHE_BYTES => Ok(Slot { offset, used: 0, length: length - checksum_bytes() }),
        _ => Err(ENOSPC),
    }
}

/// What the end of each directory block is kept for.
fn checksum_bytes() -> usize {
    // SAFETY: the feature word is in the fixed namespace header.
    if names_are_checked(unsafe { r32(namespace() + NAMESPACE_RO_COMPAT) }) { CHECKSUM_BYTES } else { 0 }
}

/// Add the block of this slot to the parent, without names.
///
/// # Safety
/// The slot comes from `appended_slot`. No borrow of the parent's bytes is live.
unsafe fn append_block(parent: u64, slot: Slot) -> Result<(), i64> {
    let size = slot.offset + slot.length + checksum_bytes();
    // SAFETY: after the resize, the block is part of the parent's reservation.
    unsafe {
        check(ext4_snapshot_resize(parent, size))?;
        let base = r64(parent + node::DATA) + slot.offset as u64;
        if checksum_bytes() != 0 {
            clear_names(core::slice::from_raw_parts_mut(base as *mut u8, size - slot.offset), 0);
        } else {
            w16(base + 4, slot.length as u16);
        }
    }
    Ok(())
}

/// Find or allocate space for a name without publishing it.
///
/// # Safety
/// The parent is a checked, pinned directory. No borrow of its bytes is
/// live, because growth may move them.
unsafe fn reserve_slot(parent: u64, name: usize) -> Result<Slot, i64> {
    // SAFETY: the directory borrow ends before any resize.
    unsafe {
        if let Some(slot) = find_slot(directory(parent)?, record_bytes(name)) {
            return Ok(slot);
        }
        let slot = appended_slot(parent)?;
        append_block(parent, slot)?;
        Ok(slot)
    }
}

/// Split the slot if needed and return the offset of the new record.
///
/// # Safety
/// The slot was found in, or appended to, this parent and is still valid.
unsafe fn claim_slot(parent: u64, slot: Slot) -> usize {
    // SAFETY: the slot and both split lengths stay in one checked block.
    unsafe {
        let base = r64(parent + node::DATA) + slot.offset as u64;
        if slot.used != 0 {
            w16(base + 4, slot.used as u16);
        }
        w16(base + slot.used as u64 + 4, (slot.length - slot.used) as u16);
    }
    slot.offset + slot.used
}

/// Fill in a claimed record, whose length is already set.
///
/// # Safety
/// The record holds the aligned name. The name is outside the directory.
unsafe fn write_record(parent: u64, offset: usize, inode: u32, kind: u32, name: &[u8]) {
    // SAFETY: the caller reserved the header and every name byte.
    unsafe {
        let record = r64(parent + node::DATA) + offset as u64;
        w32(record, inode);
        w8(record + 6, name.len() as u8);
        w8(record + 7, (kind * r32(namespace() + NAMESPACE_HAS_FILETYPE)) as u8);
        core::ptr::copy_nonoverlapping(name.as_ptr(), (record + 8) as *mut u8, name.len());
    }
}

/// # Safety
/// The preceding path lookup set the private trailing-slash flag.
unsafe fn trailing_slash() -> bool {
    // SAFETY: this one-byte flag belongs to the serialized path lookup.
    unsafe { address!(ext4_create_trailing, *const u8).read() != 0 }
}

/// The inode number that was given out last. A search goes on from there.
#[no_mangle]
static mut EXT4_LAST_INODE: u32 = 0;

/// An unused inode number, or ENOSPC. It is near the one of `parent` on the disk.
///
/// # Safety
/// The caller owns the mounted namespace on the process root.
unsafe fn free_inode(parent: u32) -> Result<u32, i64> {
    let ns = namespace();
    // SAFETY: the header is live, and system calls own the last number.
    unsafe {
        let last = address!(EXT4_LAST_INODE, *mut u32);
        // Files that are not on the disk yet have a row.
        let taken = |inode| namespace_find(ns, inode) != 0;
        let inode = with_kernel_root(|| find_free_inode(parent, last.read(), taken)).ok_or(ENOSPC)?;
        last.write(inode);
        Ok(inode)
    }
}

/// Create the private basename in `parent` and return its pinned row.
///
/// # Safety
/// The caller pins the parent, owns the private basename and serializes
/// the mounted snapshot. The symlink target is outside the snapshot arena.
unsafe fn create(parent: u64, mode: u32, kind: u32, target: &[u8]) -> Result<u64, i64> {
    let ns = namespace();
    let capacities = address!(ext4_snapshot_capacities, *mut u32);
    // SAFETY: each row is checked before use. No directory borrow survives
    // an allocation. Nothing visible changes before the last failure point.
    unsafe {
        check_directory(parent)?;
        if r32(parent + node::NLINK) == 0 {
            return Err(ENOENT);
        }
        directory(parent)?;
        match lookup(parent) {
            Err(ENOENT) => {}
            Err(error) => return Err(error),
            Ok(_) => return Err(EEXIST),
        }
        check(ext4_mutation_permission(parent as *const u8, core::ptr::null()))?;
        let in_memory = ext4_memory::keeps_in_memory(parent)?;
        if !in_memory && !has_space() {
            return Err(ENOSPC);
        }

        let block = r32(ns + NAMESPACE_BLOCK_SIZE) as usize;
        let round = |bytes: usize| (bytes + block - 1) & !(block - 1);
        let backing = match kind {
            KIND_DIRECTORY => block,
            KIND_SYMLINK => round(target.len()),
            _ => 0,
        };

        // A reused row keeps its old reservation, including spare capacity.
        let reused = ext4_snapshot_reusable_row();
        let count = r32(ns + NAMESPACE_COUNT);
        let (row, index, retained) = if reused != 0 {
            let index = published_index(ns, reused).ok_or(EIO)?;
            let saved = capacities.add(index).read() as usize;
            let retained = if saved == 0 && r64(reused + node::DATA) != 0 {
                round(r32(reused + node::SIZE) as usize)
            } else {
                saved
            };
            (reused, index, retained)
        } else if count < MAX_NODES {
            (ns + NAMESPACE_NODES + u64::from(count) * NODE_SIZE, count as usize, 0)
        } else {
            return Err(ENOSPC);
        };
        if kind == KIND_DIRECTORY && r32(parent + node::NLINK) == u32::MAX {
            return Err(ENOSPC);
        }
        let previous = if reused != 0 { r32(reused + node::INODE) } else { 0 };
        let inode = if previous != 0 { previous } else { free_inode(r32(parent + node::INODE))? };

        // Growing the parent must leave enough room for the child as well.
        let name = basename()?;
        let fresh = if retained < backing { backing } else { 0 };
        let slot = match find_slot(directory(parent)?, record_bytes(name.len())) {
            Some(slot) => slot,
            None => {
                let slot = appended_slot(parent)?;
                let size = slot.offset + slot.length + checksum_bytes();
                if ext4_snapshot_plan_directory(parent, size as u32, fresh as u32) == 0 {
                    return Err(ENOSPC);
                }
                append_block(parent, slot)?;
                slot
            }
        };
        let mut data = if retained != 0 { r64(row + node::DATA) } else { r64(ns) };
        if fresh != 0 {
            let address = ext4_snapshot_allocate_growth(fresh as u32) as u64;
            if address == 0 {
                return Err(ENOSPC);
            }
            if retained != 0 {
                release_backing(data, retained);
            }
            data = address;
        }

        // Nothing below can fail. The deleted file may have been a long one.
        let retained = if fresh != 0 { 0 } else { keep(data, retained, backing.max(block)) };
        inotify::gone(inode); // Nobody may take this for the file that had the number.
        let offset = claim_slot(parent, slot);
        write_record(parent, offset, inode, kind, name);
        if reused == 0 {
            w32(ns + NAMESPACE_COUNT, count + 1);
        }
        super::ext4_rows::row_taken();
        capacities.add(index).write(retained.max(backing) as u32);
        let times = ns + NAMESPACE_TIMES + index as u64 * NODE_TIMES_BYTES;
        core::ptr::write_bytes(times as *mut u8, 0, NODE_TIMES_BYTES as usize);

        let (uid, mut gid) = filesystem_ids();
        let permissions = mode & 0o777 & !current_umask();
        let mut mode = match kind {
            KIND_DIRECTORY => S_IFDIR | permissions,
            KIND_SYMLINK => S_IFLNK | 0o777,
            KIND_SOCKET => S_IFSOCK | permissions,
            KIND_FIFO => S_IFIFO | permissions,
            _ => S_IFREG | permissions,
        };
        // A set-group-ID parent passes on its group, and to a directory
        // also the bit itself.
        if r32(parent + node::MODE) & S_ISGID != 0 {
            gid = r32(parent + node::GID);
            if kind == KIND_DIRECTORY {
                mode |= S_ISGID;
            }
        }
        let size = if kind == KIND_DIRECTORY { block } else { target.len() };
        w32(row + node::INODE, inode);
        w32(row + node::MODE, mode);
        w32(row + node::UID, uid);
        w32(row + node::GID, gid);
        w32(row + node::NLINK, if kind == KIND_DIRECTORY { 2 } else { 1 });
        w32(row + node::SIZE, size as u32);
        w64(row + node::BLOCKS, (backing >> 9) as u64);
        w64(row + node::DATA, data);
        w64(row + node::PARENT, parent);
        w64(row + node::ENTRY_COOKIE, offset as u64 + 1);
        w32(row + node::KIND, kind);
        w32(row + node::REFERENCES, 1);

        if kind == KIND_DIRECTORY {
            write_dots(row, r32(parent + node::INODE));
            add32(parent + node::NLINK, 1);
        } else {
            core::ptr::write_bytes(data as *mut u8, 0, backing);
            core::ptr::copy_nonoverlapping(target.as_ptr(), data as *mut u8, target.len());
        }
        mark_row(parent, dirty::DATA | dirty::METADATA);
        mark_new_row(row);
        ext4_snapshot_touch_data_times(parent as *mut u8);
        ext4_snapshot_touch_new_times(row as *mut u8);
        set_seals(row, 0);
        if in_memory {
            keep_in_memory(row);
        }
        let about = if kind == KIND_DIRECTORY { inotify::IS_DIRECTORY } else { 0 };
        inotify::entry(parent, inotify::CREATE | about, 0, name);
        Ok(row)
    }
}

/// Give back all but the first `most` bytes of a reservation, and return how
/// long it is now.
///
/// # Safety
/// The caller owns the reservation and records its new length.
unsafe fn keep(data: u64, reserved: usize, most: usize) -> usize {
    if reserved > most {
        // SAFETY: forwarded caller contract.
        unsafe { release_backing(data + most as u64, reserved - most) };
    }
    reserved.min(most)
}

/// Create an empty regular file without a name for `memfd_create`. Its row is
/// free again after the last close, like that of a deleted file.
///
/// # Safety
/// The serialized syscall owns the mounted snapshot.
pub(crate) unsafe fn create_unnamed(seals: u8, executable: bool) -> Result<u64, i64> {
    // SAFETY: forwarded caller contract; the row is new.
    unsafe {
        let row = create_alone(KIND_REGULAR, S_IFREG | if executable { 0o777 } else { 0o666 })?;
        set_seals(row, seals);
        Ok(row)
    }
}

/// Create the root directory of a file system in memory.
///
/// # Safety
/// As for `create_unnamed`.
pub(crate) unsafe fn create_tree(permissions: u32) -> Result<u64, i64> {
    // SAFETY: forwarded caller contract; the row is new.
    unsafe {
        let row = create_alone(KIND_DIRECTORY, S_IFDIR | permissions)?;
        w32(row + node::NLINK, 2);
        w32(row + node::REFERENCES, 1);
        Ok(row)
    }
}

/// Delete the file systems in memory whose root `is_needed` does not want.
///
/// # Safety
/// The serialized syscall owns the mounted snapshot, and nothing holds a borrow of
/// the contents of a directory.
pub(crate) unsafe fn remove_trees(is_needed: impl Fn(u64) -> bool) {
    let ns = namespace();
    // SAFETY: the count bounds the published rows.
    unsafe {
        let rows = (0..u64::from(r32(ns + NAMESPACE_COUNT))).map(|index| ns + NAMESPACE_NODES + index * NODE_SIZE);
        for root in rows.clone() {
            if r32(root + node::INODE) == 0 || r32(root + node::NLINK) == 0 || r64(root + node::PARENT) != root
                || !ext4_memory::is_in_memory(root) || is_needed(root)
            {
                continue;
            }
            for row in rows.clone().filter(|&row| ext4_memory::top(row) == root) {
                w32(row + node::NLINK, 0);
                w32(row + node::REFERENCES, 0);
                mark_row(row, dirty::METADATA);
                lost_name(row);
            }
        }
    }
}

/// Create something without a name that exists only in memory. A directory is its own
/// parent.
///
/// # Safety
/// As for `create_unnamed`.
unsafe fn create_alone(kind: u32, mode: u32) -> Result<u64, i64> {
    let ns = namespace();
    let capacities = address!(ext4_snapshot_capacities, *mut u32);
    // SAFETY: the row is a free one of the fixed table, and nothing visible
    // changes before the last failure point. A reused row keeps its data
    // reservation, which has to be recorded because its size changes.
    unsafe {
        let count = r32(ns + NAMESPACE_COUNT);
        if count == 0 {
            return Err(ENOENT);
        }
        let block = r32(ns + NAMESPACE_BLOCK_SIZE) as usize;
        let backing = if kind == KIND_DIRECTORY { block } else { 0 };
        let reused = ext4_snapshot_reusable_row();
        let row = if reused != 0 {
            reused
        } else if count < MAX_NODES {
            ns + NAMESPACE_NODES + u64::from(count) * NODE_SIZE
        } else {
            return Err(ENOSPC);
        };
        let index = ((row - ns - NAMESPACE_NODES) / NODE_SIZE) as usize;
        let previous = if reused != 0 { r32(row + node::INODE) } else { 0 };
        let inode = if previous != 0 { previous } else { free_inode(ROOT_INODE)? };
        let (mut data, mut retained) = if reused == 0 {
            (r64(ns), 0)
        } else {
            let data = r64(row + node::DATA);
            let saved = capacities.add(index).read() as usize;
            let size = r32(row + node::SIZE) as usize;
            let kept = if saved == 0 && data != 0 { (size + block - 1) & !(block - 1) } else { saved };
            (if kept == 0 { r64(ns) } else { data }, kept)
        };
        if retained < backing {
            let address = ext4_snapshot_allocate_growth(backing as u32) as u64;
            if address == 0 {
                return Err(ENOSPC);
            }
            if retained != 0 {
                release_backing(data, retained);
            }
            (data, retained) = (address, backing);
        }

        // Nothing below can fail.
        let retained = keep(data, retained, block);
        inotify::gone(inode);
        if reused == 0 {
            w32(ns + NAMESPACE_COUNT, count + 1);
        }
        super::ext4_rows::row_taken();
        capacities.add(index).write(retained as u32);
        let times = ns + NAMESPACE_TIMES + index as u64 * NODE_TIMES_BYTES;
        core::ptr::write_bytes(times as *mut u8, 0, NODE_TIMES_BYTES as usize);
        let (uid, gid) = filesystem_ids();
        w32(row + node::INODE, inode);
        w32(row + node::MODE, mode);
        w32(row + node::UID, uid);
        w32(row + node::GID, gid);
        w32(row + node::NLINK, 0);
        w32(row + node::SIZE, backing as u32);
        w64(row + node::BLOCKS, (backing >> 9) as u64);
        w64(row + node::DATA, data);
        w64(row + node::PARENT, if kind == KIND_DIRECTORY { row } else { ns + NAMESPACE_NODES });
        w64(row + node::ENTRY_COOKIE, 0);
        w32(row + node::KIND, kind);
        w32(row + node::REFERENCES, 0);
        if kind == KIND_DIRECTORY {
            write_dots(row, inode);
        }
        mark_new_row(row);
        ext4_snapshot_touch_new_times(row as *mut u8);
        set_seals(row, 0);
        keep_in_memory(row);
        Ok(row)
    }
}

/// Fill the block of a new directory.
///
/// # Safety
/// The row has its inode number and one block of contents that nothing else uses.
unsafe fn write_dots(row: u64, parent: u32) {
    // SAFETY: guaranteed by the caller.
    unsafe {
        let block = r32(namespace() + NAMESPACE_BLOCK_SIZE) as usize;
        let data = r64(row + node::DATA);
        core::ptr::write_bytes(data as *mut u8, 0, block);
        w16(data + 4, 12);
        write_record(row, 0, r32(row + node::INODE), KIND_DIRECTORY, b".");
        if checksum_bytes() != 0 {
            clear_names(core::slice::from_raw_parts_mut(data as *mut u8, block), 12);
        } else {
            w16(data + 16, (block - 12) as u16);
        }
        write_record(row, 12, parent, KIND_DIRECTORY, b"..");
    }
}

/// Create an empty regular file under the name and parent that the open
/// path resolved.
///
/// # Safety
/// The serialized syscall owns the snapshot, pinned parent and basename.
pub(crate) unsafe fn create_file(parent: u64, mode: u32) -> Result<u64, i64> {
    // SAFETY: forwarded caller contract.
    unsafe { create(parent, mode, KIND_REGULAR, &[]) }
        // Open reaches this only for a dangling final symlink.
        .map_err(|error| if error == EEXIST { ENOENT } else { error })
}

/// Create the file of a Unix socket and return its inode number. It lasts until
/// the restart, like the socket.
///
/// # Safety
/// As for the operations below. The name is in kernel memory.
pub(crate) unsafe fn create_socket(name: &[u8]) -> Result<u32, i64> {
    // SAFETY: the walk pins the parent and fills the private basename.
    unsafe {
        let parent = resolve_name(name, AT_FDCWD, NEW_NAME)?;
        if trailing_slash() {
            return Err(ENOENT);
        }
        Ok(r32(create(parent, 0o777, KIND_SOCKET, &[])? + node::INODE))
    }
}

/// The inode number of a socket's file, if the caller may write to it.
///
/// # Safety
/// As for `create_socket`.
pub(crate) unsafe fn find_socket(name: &[u8]) -> Result<u32, i64> {
    const ECONNREFUSED: i64 = -111;
    const WRITE: u32 = 2;
    // SAFETY: a resolved row stays complete and pinned during the call.
    unsafe {
        let row = resolve_name(name, AT_FDCWD, FLAG_FOLLOW_FINAL)?;
        check(ext4_node_permission(row as *const u8, WRITE, 0))?;
        if r32(row + node::KIND) != KIND_SOCKET {
            return Err(ECONNREFUSED);
        }
        Ok(r32(row + node::INODE))
    }
}

// SAFETY contract for the operations below: the serialized syscall owns the
// process root, load plan, descriptors, credentials and mounted snapshot.
// Path addresses are untrusted and are copied before any other access.

/// # Safety
/// See the contract above.
pub(crate) unsafe fn mkdir(path: u64, dirfd: i32, mode: u32) -> Result<(), i64> {
    // SAFETY: resolve pins the parent and fills the private basename.
    unsafe { create(resolve(path, dirfd, NEW_NAME)?, mode, KIND_DIRECTORY, &[]) }.map(|_| ())
}

/// What `mknod` makes with this mode. Devices are in `/dev` already, and nobody may make
/// more of them.
pub(crate) fn new_kind(mode: u32) -> Result<u32, i64> {
    match mode & S_IFMT {
        0 | S_IFREG => Ok(KIND_REGULAR),
        S_IFIFO => Ok(KIND_FIFO),
        S_IFSOCK => Ok(KIND_SOCKET),
        S_IFCHR | S_IFBLK | S_IFDIR => Err(EPERM),
        _ => Err(EINVAL),
    }
}

/// # Safety
/// See the contract above.
pub(crate) unsafe fn mknod(path: u64, dirfd: i32, mode: u32) -> Result<(), i64> {
    let kind = new_kind(mode)?;
    // SAFETY: resolve pins the parent and fills the private basename.
    unsafe {
        let parent = resolve(path, dirfd, NEW_NAME)?;
        if trailing_slash() {
            return Err(ENOENT);
        }
        create(parent, mode, kind, &[]).map(|_| ())
    }
}

/// # Safety
/// See the contract above.
pub(crate) unsafe fn symlink(target: u64, path: u64, dirfd: i32) -> Result<(), i64> {
    let buffer = address!(SYMLINK_TARGET, *mut [u8; PATH_MAX]);
    // SAFETY: only this serialized call uses the target buffer.
    unsafe {
        let length = copy_user_path(target, &mut *buffer)?;
        let parent = resolve(path, dirfd, NEW_NAME)?;
        if trailing_slash() {
            return Err(ENOENT);
        }
        let target = (&*buffer).get(..length).ok_or(EIO)?;
        create(parent, 0o777, KIND_SYMLINK, target).map(|_| ())
    }
}

/// # Safety
/// See the contract above.
pub(crate) unsafe fn rmdir(path: u64, dirfd: i32) -> Result<(), i64> {
    // SAFETY: the final name is never followed, even with a trailing slash.
    unsafe { check(ext4_snapshot_rmdir(parent_of_existing(path, dirfd)?)) }
}

/// # Safety
/// See the contract above.
pub(crate) unsafe fn unlink(path: u64, dirfd: i32) -> Result<(), i64> {
    // SAFETY: both rows stay pinned. Several links can share one inode, so
    // the second walk finds the parent of this name, not a canonical one.
    unsafe {
        if view::is_private() && !matches!(view::lookup(dirfd, path, 0)?, places::Place::Disk(_)) {
            return Err(EBUSY);
        }
        let target = resolve(path, dirfd, 0)?;
        if r32(target + node::KIND) == KIND_DIRECTORY {
            return Err(EISDIR);
        }
        let parent = resolve(path, dirfd, FLAG_FOLLOW_FINAL | PARENT)?;
        // The path leads to what is mounted there, but the name belongs to another file.
        if view::is_private() && find_record(parent)?.map(|offset| record_row(parent, offset)) != Some(Ok(target)) {
            return Err(EBUSY);
        }
        check(ext4_snapshot_unlink(parent, target, 0))
    }
}

/// The parent of a name to remove or move. A path of only slashes names
/// the root, which is always busy.
///
/// # Safety
/// See the contract above.
unsafe fn parent_of_existing(path: u64, dirfd: i32) -> Result<u64, i64> {
    // SAFETY: forwarded caller contract.
    unsafe { resolve(path, dirfd, NEW_NAME) }
        .map_err(|error| if error == EEXIST { EBUSY } else { error })
}

/// # Safety
/// See the contract above.
unsafe fn link_source(path: u64, dirfd: i32, flags: u32) -> Result<u64, i64> {
    if flags & AT_EMPTY_PATH != 0 {
        if user_readable_span(path) == 0 {
            return Err(EFAULT);
        }
        // SAFETY: the check above covers this one byte.
        if unsafe { (path as *const u8).read_volatile() } == 0 {
            if current_effective_capabilities() & 1 << LINUX_CAP_DAC_READ_SEARCH == 0 {
                return Err(ENOENT);
            }
            // SAFETY: the descriptor table and its rows are pinned.
            let row = unsafe { metadata_target(dirfd, path, true, false) }?.ok_or(EXDEV)?;
            // SAFETY: the check reads only the fixed namespace header.
            return if unsafe { published_row(row) } { Ok(row) } else { Err(EIO) };
        }
    }
    let follow = if flags & AT_SYMLINK_FOLLOW != 0 { FLAG_FOLLOW_FINAL } else { 0 };
    // SAFETY: forwarded caller contract.
    unsafe { resolve(path, dirfd, follow) }
}

/// Add another name for an existing file or symlink.
///
/// # Safety
/// See the contract above.
pub(crate) unsafe fn link(
    old: u64, old_dirfd: i32, new: u64, new_dirfd: i32, flags: u32,
) -> Result<(), i64> {
    // SAFETY: both rows stay pinned, and the basename belongs to the second
    // walk. The slot is claimed only after every check has succeeded.
    unsafe {
        let source = link_source(old, old_dirfd, flags)?;
        let kind = r32(source + node::KIND);
        let (links, references) = (r32(source + node::NLINK), r32(source + node::REFERENCES));
        if kind == KIND_DIRECTORY {
            return Err(EPERM);
        }
        if links == 0 {
            return Err(ENOENT); // An unlinked inode cannot come back.
        }
        if references == 0 {
            return Err(EIO);
        }
        if links >= LINK_MAX || references == u32::MAX {
            return Err(EMLINK);
        }
        let parent = resolve(new, new_dirfd, NEW_NAME)?;
        if find_record(parent)?.is_some() {
            return Err(EEXIST);
        }
        if trailing_slash() {
            return Err(ENOENT);
        }
        if ext4_memory::keeps_in_memory(parent)? != ext4_memory::is_in_memory(source)
            || ext4_memory::top(parent) != ext4_memory::top(source)
        {
            return Err(EXDEV);
        }
        check(ext4_mutation_permission(parent as *const u8, core::ptr::null()))?;
        if !ext4_memory::is_in_memory(source) && !has_space() {
            return Err(ENOSPC);
        }
        let name = basename()?;
        let slot = reserve_slot(parent, name.len())?;
        let offset = claim_slot(parent, slot);
        write_record(parent, offset, r32(source + node::INODE), kind, name);
        add32(source + node::NLINK, 1);
        add32(source + node::REFERENCES, 1);
        mark_row(parent, dirty::DATA | dirty::METADATA);
        mark_row(source, dirty::METADATA);
        ext4_snapshot_touch_data_times(parent as *mut u8);
        ext4_snapshot_touch_ctime(source as *mut u8);
        inotify::entry(source, inotify::ATTRIB, 0, &[]);
        inotify::entry(parent, inotify::CREATE, 0, name);
    }
    Ok(())
}

/// # Safety
/// See the contract above.
unsafe fn rename_parent(path: u64, dirfd: i32) -> Result<u64, i64> {
    // SAFETY: the walk filled the private basename for this parent.
    unsafe {
        let parent = parent_of_existing(path, dirfd)?;
        match basename()? {
            b"." | b".." => Err(EBUSY),
            _ => Ok(parent),
        }
    }
}

/// The inode named by the record at `offset`.
///
/// # Safety
/// The offset came from a search of this still unchanged directory.
unsafe fn record_row(parent: u64, offset: usize) -> Result<u64, i64> {
    // SAFETY: the validated record holds a complete inode field.
    match unsafe { find_row(parent, r32(r64(parent + node::DATA) + offset as u64)) } {
        0 => Err(EIO),
        row => Ok(row),
    }
}

/// A rename participant must still have a name and a namespace reference.
///
/// # Safety
/// The row is published and pinned.
unsafe fn check_linked(row: u64) -> Result<(), i64> {
    // SAFETY: forwarded caller contract.
    let live = unsafe { r32(row + node::NLINK) != 0 && r32(row + node::REFERENCES) != 0 };
    if live { Ok(()) } else { Err(EIO) }
}

/// Reject a move of `source` into itself or a descendant. The walk is
/// bounded in case the parent chain is damaged.
///
/// # Safety
/// The caller owns the mounted namespace.
unsafe fn check_ancestry(source: u64, destination: u64) -> Result<(), i64> {
    let mut row = destination;
    for _ in 0..MAX_NODES {
        if row == source {
            return Err(EINVAL);
        }
        // SAFETY: check_directory validates the row before it is read.
        unsafe {
            check_directory(row)?;
            if r32(row + node::INODE) == ROOT_INODE {
                return Ok(());
            }
            row = r64(row + node::PARENT);
        }
    }
    Err(EIO)
}

/// # Safety
/// Both rows are published and pinned by the serialized rename.
unsafe fn authorize_move(from: u64, to: u64, source: u64, directory: bool) -> Result<(), i64> {
    // SAFETY: forwarded caller contract.
    unsafe {
        check(ext4_mutation_permission(from as *const u8, source as *const u8))?;
        // A directory's ".." changes when it gets a new parent.
        if directory && from != to {
            check(ext4_node_permission(source as *const u8, 2, 0))?;
        }
    }
    Ok(())
}

/// Where a moved name goes.
enum Place {
    Existing(usize),
    New(Slot),
}

/// Move a file, symlink or directory without following either final name.
///
/// # Safety
/// See the contract above.
pub(crate) unsafe fn rename(
    old: u64, old_dirfd: i32, new: u64, new_dirfd: i32, no_replace: bool,
) -> Result<(), i64> {
    // SAFETY: rows never move. Records are held as offsets because their
    // directory may move when it grows, and no directory borrow is kept.
    unsafe {
        let from = rename_parent(old, old_dirfd)?;
        let old_offset = find_record(from)?.ok_or(ENOENT)?;
        let source = record_row(from, old_offset)?;
        let is_dir = r32(source + node::KIND) == KIND_DIRECTORY;
        let mut dotdot = 0;
        if is_dir {
            if r32(source + node::INODE) == ROOT_INODE {
                return Err(EBUSY);
            }
            if r64(source + node::PARENT) != from {
                return Err(EIO);
            }
            let inode = r32(from + node::INODE);
            dotdot = records(directory(source)?).nth(1)
                .filter(|r| r.name == b".." && r.inode == inode)
                .ok_or(EIO)?.offset;
        } else if trailing_slash() {
            return Err(ENOTDIR);
        }
        check_linked(source)?;

        let to = rename_parent(new, new_dirfd)?;
        if from != to {
            let in_memory = ext4_memory::keeps_in_memory(to)?;
            // `/dev/shm` can also have directories that the disk had there before.
            if ext4_memory::keeps_in_memory(from)? != in_memory || ext4_memory::is_in_memory(source) != in_memory
                || ext4_memory::top(from) != ext4_memory::top(to)
            {
                return Err(EXDEV);
            }
        }
        if is_dir && ext4_memory::find_directory(source)? {
            return Err(EBUSY);
        }
        if is_dir {
            check_ancestry(source, to)?;
        } else if trailing_slash() {
            return Err(ENOTDIR);
        }

        let name = basename()?;
        let (victim, place) = if let Some(offset) = find_record(to)? {
            if no_replace {
                return Err(EEXIST);
            }
            let victim = record_row(to, offset)?;
            if victim == source {
                return Ok(()); // Two links to one inode: nothing to do.
            }
            authorize_move(from, to, source, is_dir)?;
            check(ext4_mutation_permission(to as *const u8, victim as *const u8))?;
            match (is_dir, r32(victim + node::KIND) == KIND_DIRECTORY) {
                (true, false) => return Err(ENOTDIR),
                (false, true) => return Err(EISDIR),
                (true, true) => {
                    if ext4_memory::find_directory(victim)? {
                        return Err(EBUSY);
                    }
                    if records(directory(victim)?)
                        .any(|r| r.inode != 0 && r.name != b"." && r.name != b"..")
                    {
                        return Err(ENOTEMPTY);
                    }
                }
                (false, false) => {}
            }
            check_linked(victim)?;
            (Some(victim), Place::Existing(offset))
        } else {
            authorize_move(from, to, source, is_dir)?;
            check(ext4_mutation_permission(to as *const u8, core::ptr::null()))?;
            if is_dir && from != to && r32(to + node::NLINK) == u32::MAX {
                return Err(ENOSPC);
            }
            // Keep the record in place when the new name still fits it.
            let fits = from == to && records(directory(from)?)
                .any(|r| r.offset == old_offset && r.length >= record_bytes(name.len()));
            let place = if fits {
                Place::Existing(old_offset)
            } else {
                Place::New(reserve_slot(to, name.len())?)
            };
            (None, place)
        };
        let mut old_name = [0u8; 255];
        let mut old_length = 0;
        if inotify::is_active() {
            if let Some(record) = records(directory(from)?).find(|r| r.offset == old_offset) {
                for (slot, byte) in old_name.iter_mut().zip(record.name) {
                    *slot = *byte;
                }
                old_length = record.name.len();
            }
        }

        // Nothing below can fail.
        let offset = match place {
            Place::Existing(offset) => offset,
            Place::New(slot) => claim_slot(to, slot),
        };
        let cookie = offset as u64 + 1;
        if let Some(victim) = victim {
            add32(victim + node::REFERENCES, -1);
            if is_dir {
                w32(victim + node::NLINK, 0);
                add32(to + node::NLINK, -1);
            } else {
                add32(victim + node::NLINK, -1);
            }
            if r64(victim + node::PARENT) == to && r64(victim + node::ENTRY_COOKIE) == cookie {
                w64(victim + node::ENTRY_COOKIE, 0);
            }
        }
        if is_dir && from != to {
            add32(from + node::NLINK, -1);
            add32(to + node::NLINK, 1);
            w32(r64(source + node::DATA) + dotdot as u64, r32(to + node::INODE));
        }
        if (from, old_offset) != (to, offset) {
            let record = r64(from + node::DATA) + old_offset as u64;
            w32(record, 0);
            w16(record + 6, 0);
        }
        write_record(to, offset, r32(source + node::INODE), r32(source + node::KIND), name);
        // Follow the canonical name, but not another link to the same inode.
        let canonical = r64(source + node::ENTRY_COOKIE);
        if canonical == 0
            || (r64(source + node::PARENT) == from && canonical == old_offset as u64 + 1)
        {
            w64(source + node::PARENT, to);
            w64(source + node::ENTRY_COOKIE, cookie);
        }
        mark_row(from, dirty::DATA | dirty::METADATA);
        mark_row(to, dirty::DATA | dirty::METADATA);
        // A directory also has the name of its parent.
        mark_row(source, dirty::METADATA | if is_dir { dirty::DATA } else { 0 });
        if let Some(victim) = victim {
            mark_row(victim, dirty::METADATA);
            lost_name(victim);
        }
        ext4_snapshot_touch_data_times(from as *mut u8);
        if from != to {
            ext4_snapshot_touch_data_times(to as *mut u8);
        }
        ext4_snapshot_touch_ctime(source as *mut u8);
        if let Some(victim) = victim {
            ext4_snapshot_touch_ctime(victim as *mut u8);
        }
        if inotify::is_active() {
            let about = if is_dir { inotify::IS_DIRECTORY } else { 0 };
            let cookie = inotify::new_cookie();
            let old_name = old_name.get(..old_length).unwrap_or(&[]);
            inotify::entry(from, inotify::MOVED_FROM | about, cookie, old_name);
            inotify::entry(to, inotify::MOVED_TO | about, cookie, name);
            if let Some(victim) = victim {
                if !is_dir {
                    inotify::entry(victim, inotify::ATTRIB, 0, &[]);
                }
                inotify::settle(victim);
            }
            inotify::entry(source, inotify::MOVE_SELF, 0, &[]);
        }
    }
    Ok(())
}
