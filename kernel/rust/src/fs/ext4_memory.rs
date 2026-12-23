//! `/dev/shm`: files in this directory exist only in memory, like those of
//! `memfd_create`, and are gone after a restart. They have a row and a name like
//! other files, but the save leaves both out.
//!
//! As on Linux, where this is a file system of its own, nothing can be moved into
//! or out of the directory, and it cannot be moved or removed itself.

use super::ext4_mutation::directory;
use super::ext4_directory::records;
use super::ext4_rows::{node, r32, r64, w32, KIND_DIRECTORY};

const ROOT_INODE: u32 = 2;

/// The inode number of the directory, once something has asked for it there.
static mut EXT4_MEMORY_DIRECTORY: u32 = 0;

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
