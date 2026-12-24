//! `/dev/shm`: everything that is made in this directory and below exists only in
//! memory, like the files of `memfd_create`, and is gone after a restart. It has
//! rows and names as on the disk, but the save leaves both out.
//!
//! As on Linux, where this is a file system of its own, nothing can be moved into
//! or out of the directory, and it cannot be moved or removed itself.

use super::ext4_mutation::directory;
use super::ext4_directory::records;
use super::ext4_rows::{node, r32, r64, row_index, w32, KIND_DIRECTORY, NAMESPACE_NODES};
use crate::mm::user_memory::FileSet;
use crate::storage::ext4_namespace;

const ROOT_INODE: u32 = 2;

/// The inode number of the directory, once something has asked for it there.
#[no_mangle]
static mut EXT4_MEMORY_DIRECTORY: u32 = 0;

/// The rows whose file or directory exists only in memory.
#[no_mangle]
static mut EXT4_ONLY_IN_MEMORY: FileSet = FileSet::EMPTY;

fn index(row: u64) -> Option<usize> {
    row_index(address!(ext4_namespace, *const u8) as u64 + NAMESPACE_NODES, row)
}

/// Whether what this row stands for exists only in memory.
///
/// # Safety
/// The caller serializes the namespace.
pub(super) unsafe fn is_in_memory(row: u64) -> bool {
    // SAFETY: guaranteed by the caller.
    index(row).is_some_and(|index| unsafe { (*address!(EXT4_ONLY_IN_MEMORY, *const FileSet)).has(index) })
}

/// Note it for a row that just got a new file or directory.
///
/// # Safety
/// As for `is_in_memory`.
pub(super) unsafe fn keep(row: u64) {
    if let Some(index) = index(row) {
        // SAFETY: guaranteed by the caller.
        unsafe { (*address!(EXT4_ONLY_IN_MEMORY, *mut FileSet)).add(index) };
    }
}

/// The row with this index gets another file, or none.
///
/// # Safety
/// As for `is_in_memory`.
pub(super) unsafe fn forget(index: usize) {
    // SAFETY: guaranteed by the caller.
    unsafe { (*address!(EXT4_ONLY_IN_MEMORY, *mut FileSet)).remove(index) };
}

/// The directory with everything else of the same file system in memory: the root of
/// a mount, or `/dev/shm`. Zero for what is on the disk.
pub(crate) fn top(mut row: u64) -> u64 {
    // SAFETY: only system calls ask, with a published row. Its parents are published
    // as long as it is.
    unsafe {
        while is_in_memory(row) {
            let parent = r64(row + node::PARENT);
            if parent == row {
                return row;
            }
            row = parent;
        }
        if index(row).is_some() && is_directory(row) { row } else { 0 }
    }
}

/// Whether what is made in this directory exists only in memory.
///
/// # Safety
/// As for `find_directory`.
pub(super) unsafe fn keeps_in_memory(row: u64) -> Result<bool, i64> {
    // SAFETY: guaranteed by the caller.
    unsafe { Ok(is_in_memory(row) || find_directory(row)?) }
}

/// Whether a row is the directory. Does not find out which one it is.
///
/// # Safety
/// The row is published, and the caller serializes the namespace.
pub(super) unsafe fn is_directory(row: u64) -> bool {
    // SAFETY: a resident word, and guaranteed by the caller.
    unsafe {
        let known = r32(address!(EXT4_MEMORY_DIRECTORY, *const u32) as u64);
        known != 0 && r32(row + node::INODE) == known
    }
}

/// Whether a row is the directory.
///
/// # Safety
/// The row is a published directory, pinned on the process root. No borrow of the
/// contents of a directory is live.
pub(super) unsafe fn find_directory(row: u64) -> Result<bool, i64> {
    let known = address!(EXT4_MEMORY_DIRECTORY, *mut u32) as u64;
    // SAFETY: the parents of a published row are published as long as it is.
    unsafe {
        if r32(known) != 0 {
            return Ok(is_directory(row));
        }
        let devices = r64(row + node::PARENT);
        if r32(row + node::INODE) == ROOT_INODE || r32(devices + node::INODE) == ROOT_INODE {
            return Ok(false);
        }
        let root = r64(devices + node::PARENT);
        if r32(root + node::INODE) != ROOT_INODE
            || !has(root, b"dev", devices)? || !has(devices, b"shm", row)?
        {
            return Ok(false);
        }
        w32(known, r32(row + node::INODE));
        Ok(true)
    }
}

/// Whether the parent has this directory under this name.
///
/// # Safety
/// As for `find_directory`.
unsafe fn has(parent: u64, name: &[u8], row: u64) -> Result<bool, i64> {
    // SAFETY: guaranteed by the caller.
    unsafe {
        let inode = r32(row + node::INODE);
        Ok(r32(row + node::KIND) == KIND_DIRECTORY
            && records(directory(parent)?).any(|record| record.inode == inode && record.name == name))
    }
}
