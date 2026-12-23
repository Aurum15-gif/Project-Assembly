//! The start of the ext4 snapshot (`EXT4_NAMESPACE`): a table that holds only
//! the root directory. Lookups add the rows of other files when a program
//! needs them.

// The row helpers are not in the unit tests of the kernel crate.
#![cfg(not(test))]

use super::ext4_original::Platform;
use super::ext4_reference::NamespacePlatform;
use super::ext4_rows::{
    self, node, r32, r64, w32, w64, KIND_DIRECTORY, MAX_NODES, NAMESPACE_BLOCK_SIZE, NAMESPACE_COUNT,
    NAMESPACE_HAS_FILETYPE, NAMESPACE_INODE_COUNT, NAMESPACE_INODE_SIZE, NAMESPACE_NODES,
    NAMESPACE_READ_INODE, NODE_SIZE, NODE_TIMES_BYTES,
};

const ROOT_INODE: u32 = 2;
const CACHE_BYTES: u32 = super::ext4_growth::CACHE_BYTES as u32;

const NAMESPACE_ARENA: u64 = 0;
const NAMESPACE_CAPACITY: u64 = 8;
const NAMESPACE_USED: u64 = 12;
const NAMESPACE_COPY_BLOCK: u64 = 40;

pub const BUILT: u32 = 0;
pub const GEOMETRY: u32 = 1;
pub const BAD_INODE: u32 = 2;
pub const BAD_DIRECTORY: u32 = 5;

/// Fill the table from the root directory on the disk. Returns [`BUILT`], or
/// why the table is empty now: [`GEOMETRY`], [`BAD_DIRECTORY`], or what
/// `ext4_decode_row_metadata` says about the inode.
///
/// # Safety
/// `namespace` is a live, writable `EXT4_NAMESPACE` whose callbacks, arena
/// and capacity were set by the caller.
#[no_mangle]
pub unsafe extern "sysv64" fn ext4_namespace_build(namespace: u64) -> u32 {
    if namespace == 0 || namespace & 7 != 0 {
        return GEOMETRY;
    }
    // SAFETY: forwarded caller contract.
    unsafe {
        w32(namespace + NAMESPACE_COUNT, 0);
        w32(namespace + NAMESPACE_USED, 0);
        let status = build_root(namespace);
        if status == BUILT {
            w32(namespace + NAMESPACE_COUNT, 1);
        }
        status
    }
}

unsafe fn build_root(namespace: u64) -> u32 {
    // SAFETY: the caller supplies a live namespace; every access below is
    // inside its fixed header or tables.
    unsafe {
        let arena = r64(namespace + NAMESPACE_ARENA);
        let capacity = r32(namespace + NAMESPACE_CAPACITY);
        let block_size = r32(namespace + NAMESPACE_BLOCK_SIZE);
        let inode_size = r32(namespace + NAMESPACE_INODE_SIZE);
        let read_inode = r64(namespace + NAMESPACE_READ_INODE);
        if arena == 0
            || capacity > CACHE_BYTES
            || arena.checked_add(u64::from(capacity)).is_none()
            || !matches!(block_size, 1024 | 2048 | 4096)
            || r32(namespace + NAMESPACE_INODE_COUNT) < ROOT_INODE
            || r32(namespace + NAMESPACE_HAS_FILETYPE) > 1
            || inode_size < 128
            || inode_size > block_size
            || read_inode == 0
            || r64(namespace + NAMESPACE_COPY_BLOCK) == 0
        {
            return GEOMETRY;
        }

        let root = namespace + NAMESPACE_NODES;
        let table_bytes = u64::from(MAX_NODES) * (NODE_SIZE + NODE_TIMES_BYTES);
        core::ptr::write_bytes(root as *mut u8, 0, table_bytes as usize);
        w32(root + node::INODE, ROOT_INODE);
        w64(root + node::PARENT, root);
        w32(root + node::KIND, KIND_DIRECTORY);
        w32(root + node::REFERENCES, 1);

        let record = NamespacePlatform.read_inode(read_inode, ROOT_INODE);
        if record == 0 {
            return BAD_INODE;
        }
        let status = ext4_rows::ext4_decode_row_metadata(namespace, root, record);
        if status != 0 {
            return status;
        }
        if ext4_rows::directory_checks_out(namespace, root) { BUILT } else { BAD_DIRECTORY }
    }
}
