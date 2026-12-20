//! Mount builders for the bounded ext4 snapshot (`EXT4_NAMESPACE`).
//!
//! Replaced the last of the NASM ext4 namespace. Every entry point
//! takes `RDI=namespace` and returns `EAX=status`: 0 built, 1 bad geometry,
//! 2 unreadable or malformed inode, 3 arena capacity, 4 block copy or symlink
//! read failure, 5 malformed directory or link counts, 6 malformed symlink.
//! On failure the namespace is left empty (`count` and `used` zero).
//!
//! The entry points differ only in their mode bits:
//!
//! * 1: lazy regular files (no reservation and no data read at mount)
//! * 2: sparse regular rows, reconciled after the walk
//! * 4: directories are queued without reading their bytes
//! * 8: demand queue (child rows are discovered on lookup)
//! * 16: symlink targets are validated in the scratch page, not stored

// The row helpers these builders call are kernel/harness exports only.
#![cfg(not(test))]

use super::ext4_original::{Platform, SYMLINK_VALID};
use super::ext4_reference::NamespacePlatform;
use super::ext4_rows::{
    self, node, KIND_DIRECTORY, KIND_SYMLINK, MAX_NODES, NAMESPACE_BLOCK_SIZE, NAMESPACE_COUNT,
    NAMESPACE_INODE_SIZE, NAMESPACE_NODES, NODE_SIZE,
};

const KIND_REGULAR: u32 = 1;
const ROOT_INODE: u32 = 2;
const NODE_TIMES_BYTES: u64 = 48;
/// `EXT4_CACHE_PAGE_COUNT * 4096`.
const CACHE_BYTES: u32 = 1024 * 4096;

const NAMESPACE_ARENA: u64 = 0;
const NAMESPACE_CAPACITY: u64 = 8;
const NAMESPACE_USED: u64 = 12;
const NAMESPACE_INODE_COUNT: u64 = 20;
const NAMESPACE_HAS_FILETYPE: u64 = 24;
const NAMESPACE_READ_INODE: u64 = 32;
const NAMESPACE_COPY_BLOCK: u64 = 40;

const MODE_LAZY_REGULAR: u32 = 1;
const MODE_SPARSE_REGULAR: u32 = 2;
const MODE_DEFERRED_DIRECTORIES: u32 = 4;
const MODE_DEMAND_QUEUE: u32 = 8;
const MODE_DEFERRED_SYMLINKS: u32 = 16;

const BUILT: u32 = 0;
const GEOMETRY: u32 = 1;
const BAD_INODE: u32 = 2;
const CAPACITY: u32 = 3;
const BAD_DIRECTORY: u32 = 5;

// SAFETY (all helpers): callers pass addresses inside the live namespace.
unsafe fn r32(address: u64) -> u32 {
    // SAFETY: see above.
    unsafe { core::ptr::read_unaligned(address as *const u32) }
}
unsafe fn r64(address: u64) -> u64 {
    // SAFETY: see above.
    unsafe { core::ptr::read_unaligned(address as *const u64) }
}
unsafe fn w32(address: u64, value: u32) {
    // SAFETY: see above.
    unsafe { core::ptr::write_unaligned(address as *mut u32, value) }
}
unsafe fn w64(address: u64, value: u64) {
    // SAFETY: see above.
    unsafe { core::ptr::write_unaligned(address as *mut u64, value) }
}

/// Build the namespace in `mode`; on failure leave it empty.
///
/// # Safety
/// `namespace` is a live, writable `EXT4_NAMESPACE` whose callbacks, arena
/// and capacity were published by the mount path.
unsafe fn build(namespace: u64, mode: u32) -> u32 {
    if namespace == 0 || namespace & 7 != 0 {
        return GEOMETRY;
    }
    // SAFETY: forwarded caller contract.
    unsafe {
        w32(namespace + NAMESPACE_COUNT, 0);
        w32(namespace + NAMESPACE_USED, 0);
        let status = build_rows(namespace, mode);
        if status != BUILT {
            w32(namespace + NAMESPACE_COUNT, 0);
            w32(namespace + NAMESPACE_USED, 0);
        }
        status
    }
}

unsafe fn build_rows(namespace: u64, mode: u32) -> u32 {
    // SAFETY: the caller supplies a live namespace; every field read below is
    // inside its fixed 56-byte header or 128-row tables.
    unsafe {
        let arena = r64(namespace + NAMESPACE_ARENA);
        let capacity = r32(namespace + NAMESPACE_CAPACITY);
        let block_size = r32(namespace + NAMESPACE_BLOCK_SIZE);
        let inode_size = r32(namespace + NAMESPACE_INODE_SIZE);
        if arena == 0
            || capacity > CACHE_BYTES
            || arena.checked_add(u64::from(capacity)).is_none()
            || !(1024..=4096).contains(&block_size)
            || !block_size.is_power_of_two()
            || r32(namespace + NAMESPACE_INODE_COUNT) < ROOT_INODE
            || r32(namespace + NAMESPACE_HAS_FILETYPE) > 1
            || inode_size < 128
            || inode_size > block_size
            || r64(namespace + NAMESPACE_READ_INODE) == 0
            || r64(namespace + NAMESPACE_COPY_BLOCK) == 0
        {
            return GEOMETRY;
        }

        let nodes = namespace + NAMESPACE_NODES;
        let table_bytes = u64::from(MAX_NODES) * (NODE_SIZE + NODE_TIMES_BYTES);
        core::ptr::write_bytes(nodes as *mut u8, 0, table_bytes as usize);
        w32(nodes + node::INODE, ROOT_INODE);
        w64(nodes + node::PARENT, nodes);
        w32(nodes + node::KIND, KIND_DIRECTORY);
        w32(nodes + node::REFERENCES, 1);
        w32(namespace + NAMESPACE_COUNT, 1);

        let mut platform = NamespacePlatform;
        let mut index = 0u32;
        while index < r32(namespace + NAMESPACE_COUNT) {
            if index >= MAX_NODES {
                return BAD_DIRECTORY;
            }
            let row = nodes + u64::from(index) * NODE_SIZE;
            let status = populate(namespace, row, mode, arena, capacity, block_size, &mut platform);
            if status != BUILT {
                return status;
            }
            index += 1;
        }

        if mode & MODE_SPARSE_REGULAR != 0 {
            let status = ext4_rows::ext4_validate_sparse_rows(namespace);
            if status != BUILT {
                return status;
            }
        }
        reconcile_links(namespace)
    }
}

/// Decode one queued row and back, validate or queue it as `mode` says.
unsafe fn populate(
    namespace: u64,
    row: u64,
    mode: u32,
    arena: u64,
    capacity: u32,
    block_size: u32,
    platform: &mut NamespacePlatform,
) -> u32 {
    // SAFETY: `row` is a published slot of the live namespace.
    unsafe {
        let record = platform.read_inode(r64(namespace + NAMESPACE_READ_INODE), r32(row + node::INODE));
        if record == 0 {
            return BAD_INODE;
        }
        let status = ext4_rows::ext4_decode_row_metadata(namespace, row, record);
        if status != BUILT {
            return status;
        }
        let size = r32(row + node::SIZE);
        let kind = r32(row + node::KIND);

        if mode != 0 && kind == KIND_REGULAR {
            // A null data pointer marks the original disk-backed row.
            return BUILT;
        }
        if kind == KIND_SYMLINK && mode & MODE_DEFERRED_SYMLINKS != 0 {
            let status = super::ext4_original::symlink_target(namespace, row, platform.scratch(), platform);
            return if status == SYMLINK_VALID { BUILT } else { status };
        }
        if kind == KIND_DIRECTORY && mode & MODE_DEFERRED_DIRECTORIES != 0 {
            return ext4_rows::ext4_namespace_queue(namespace, row, mode);
        }

        if size > capacity {
            return CAPACITY;
        }
        if kind == KIND_DIRECTORY && (size == 0 || size & (block_size - 1) != 0) {
            return BAD_DIRECTORY;
        }
        // Reserve whole filesystem blocks even for a short final read.
        let used = r32(namespace + NAMESPACE_USED);
        let reserved = (u64::from(size) + u64::from(block_size - 1)) & !u64::from(block_size - 1);
        let end = u64::from(used) + reserved;
        if end > u64::from(capacity) {
            return CAPACITY;
        }
        w32(namespace + NAMESPACE_USED, end as u32);
        let destination = arena + u64::from(used);

        if kind == KIND_DIRECTORY {
            let status = ext4_rows::ext4_materialize_directory(namespace, row, destination, u64::from(size));
            if status != BUILT {
                return status;
            }
            return ext4_rows::ext4_namespace_queue(namespace, row, mode);
        }
        w64(row + node::DATA, destination);
        ext4_rows::ext4_namespace_copy(namespace, row, record)
    }
}

/// Keep global `i_links_count` for regular files and symlinks even when the
/// bounded row set saw fewer aliases.
unsafe fn reconcile_links(namespace: u64) -> u32 {
    // SAFETY: rows below `count` (at most `MAX_NODES`) are published slots.
    unsafe {
        let count = r32(namespace + NAMESPACE_COUNT).min(MAX_NODES);
        for index in 0..u64::from(count) {
            let row = namespace + NAMESPACE_NODES + index * NODE_SIZE;
            let kind = r32(row + node::KIND);
            if kind != KIND_REGULAR && kind != KIND_SYMLINK {
                continue;
            }
            let links = r32(row + node::NLINK);
            if links == 0 || r32(row + node::REFERENCES) > links {
                return BAD_DIRECTORY;
            }
            w32(row + node::REFERENCES, links);
        }
        BUILT
    }
}

/// Eager mount: every reachable row is backed in the arena.
///
/// # Safety
/// `namespace` is a live, writable `EXT4_NAMESPACE`.
#[no_mangle]
pub unsafe extern "sysv64" fn ext4_namespace_build(namespace: u64) -> u32 {
    // SAFETY: forwarded caller contract.
    unsafe { build(namespace, 0) }
}

/// Regular-file bytes stay on disk.
///
/// # Safety
/// `namespace` is a live, writable `EXT4_NAMESPACE`.
#[no_mangle]
pub unsafe extern "sysv64" fn ext4_namespace_build_lazy(namespace: u64) -> u32 {
    // SAFETY: forwarded caller contract.
    unsafe { build(namespace, MODE_LAZY_REGULAR) }
}

/// Spare regular rows only for explicitly typed directory records.
///
/// # Safety
/// `namespace` is a live, writable `EXT4_NAMESPACE`.
#[no_mangle]
pub unsafe extern "sysv64" fn ext4_namespace_build_sparse(namespace: u64) -> u32 {
    // SAFETY: forwarded caller contract.
    unsafe { build(namespace, MODE_LAZY_REGULAR | MODE_SPARSE_REGULAR) }
}

/// Defer directory and regular bytes, keeping complete inode metadata.
///
/// # Safety
/// `namespace` is a live, writable `EXT4_NAMESPACE`.
#[no_mangle]
pub unsafe extern "sysv64" fn ext4_namespace_build_lazy_directories(namespace: u64) -> u32 {
    // SAFETY: forwarded caller contract.
    unsafe { build(namespace, MODE_LAZY_REGULAR | MODE_DEFERRED_DIRECTORIES) }
}

/// Metadata-only directory mount with sparse regular rows.
///
/// # Safety
/// `namespace` is a live, writable `EXT4_NAMESPACE`.
#[no_mangle]
pub unsafe extern "sysv64" fn ext4_namespace_build_deferred_directories(namespace: u64) -> u32 {
    // SAFETY: forwarded caller contract.
    unsafe { build(namespace, MODE_LAZY_REGULAR | MODE_SPARSE_REGULAR | MODE_DEFERRED_DIRECTORIES) }
}

/// Keep symlink metadata; validate targets in the scratch page.
///
/// # Safety
/// `namespace` is a live, writable `EXT4_NAMESPACE`.
#[no_mangle]
pub unsafe extern "sysv64" fn ext4_namespace_build_metadata(namespace: u64) -> u32 {
    // SAFETY: forwarded caller contract.
    unsafe { build(namespace, MODE_LAZY_REGULAR | MODE_DEFERRED_DIRECTORIES | MODE_DEFERRED_SYMLINKS) }
}

/// Sparse metadata mount with deferred symlink targets.
///
/// # Safety
/// `namespace` is a live, writable `EXT4_NAMESPACE`.
#[no_mangle]
pub unsafe extern "sysv64" fn ext4_namespace_build_sparse_metadata(namespace: u64) -> u32 {
    // SAFETY: forwarded caller contract.
    unsafe { build(namespace, MODE_LAZY_REGULAR | MODE_SPARSE_REGULAR | MODE_DEFERRED_DIRECTORIES | MODE_DEFERRED_SYMLINKS) }
}

/// Root-only metadata mount: child rows are validated on demand.
///
/// # Safety
/// `namespace` is a live, writable `EXT4_NAMESPACE`.
#[no_mangle]
pub unsafe extern "sysv64" fn ext4_namespace_build_demand_metadata(namespace: u64) -> u32 {
    // SAFETY: forwarded caller contract.
    unsafe { build(namespace, MODE_LAZY_REGULAR | MODE_DEFERRED_DIRECTORIES | MODE_DEMAND_QUEUE | MODE_DEFERRED_SYMLINKS) }
}
