//! Small read-only queries over the ext4 snapshot's `EXT4_NODE` rows.
//!
//! * `ext4_namespace_find(RDI=namespace, ESI=inode) -> RAX=row|0`
//! * `ext4_canonical_entry(RDI=row) -> RAX=directory record|0` resolves the
//!   row's parent-relative entry cookie against the parent's backing bytes.
//! * `ext4_symlink_metadata_target_valid(RDI=row, RSI=target) -> EAX=1|0`
//! * `ext4_decode_row_metadata(RDI=namespace, RSI=row, RDX=inode record) -> EAX=status`
//!
//! Each export keeps every caller register except RAX, as the NASM
//! routines they replace did.

#[cfg(target_os = "none")]
use crate::syscall::fd_table;
#[cfg(all(not(target_os = "none"), not(test)))]
use crate::fd_table;

pub const KIND_DIRECTORY: u32 = 2;
pub const KIND_SYMLINK: u32 = 7;
/// Files and directories whose metadata is in memory at once. A desktop has
/// some hundred libraries in use.
pub const MAX_NODES: u32 = 512;
pub const NODE_SIZE: u64 = 64;
const SYMLINK_MAX: u32 = 4096;

pub mod node {
    pub const INODE: u64 = 0;
    pub const MODE: u64 = 4;
    pub const UID: u64 = 8;
    pub const GID: u64 = 12;
    pub const NLINK: u64 = 16;
    pub const BLOCKS: u64 = 24;
    pub const REFERENCES: u64 = 60;
    pub const SIZE: u64 = 20;
    pub const DATA: u64 = 32;
    pub const PARENT: u64 = 40;
    pub const ENTRY_COOKIE: u64 = 48;
    pub const KIND: u64 = 56;
}
pub const NAMESPACE_BLOCK_SIZE: u64 = 16;
pub(super) const NAMESPACE_HAS_FILETYPE: u64 = 24;
pub const NAMESPACE_RO_COMPAT: u64 = 28;
pub const NAMESPACE_COUNT: u64 = 48;
pub(super) const NAMESPACE_INODE_COUNT: u64 = 20;
const NAMESPACE_READ_INODE: u64 = 32;
pub const NAMESPACE_INODE_SIZE: u64 = 52;
pub const NAMESPACE_NODES: u64 = 56;
pub(super) const NODE_TIMES_BYTES: u64 = 48;
pub(super) const NAMESPACE_TIMES: u64 = NAMESPACE_NODES + MAX_NODES as u64 * NODE_SIZE;
const NAMESPACE_BYTES: u64 = NAMESPACE_TIMES + MAX_NODES as u64 * NODE_TIMES_BYTES;

/// Bits of `ext4_snapshot_dirty_rows`: what of a row is not on the disk yet.
pub(super) mod dirty {
    /// The contents. The marked pages of a file have changed.
    pub const DATA: u8 = 1;
    /// Everything that the inode says besides where the contents are.
    pub const METADATA: u8 = 2;
    /// Any part of the contents may have changed.
    pub const WHOLE: u8 = 4;
    /// Programs may have written to the contents without a system call.
    pub const SHARED_MAPPING: u8 = 1 << 6;
    /// If the disk has an inode with this number, it is another file's.
    pub const FRESH: u8 = 1 << 7;
}

/// Bits in the separate per-row MAP_SHARED pin table.
pub(super) const SHARED_MAPPING_PIN: u8 = 1;
pub(super) const SHARED_MAPPING_WRITABLE: u8 = 2;
/// Pins a private file while any process retains a private file VMA.
pub(super) const PRIVATE_MAPPING_PIN: u8 = 4;

/// Return a complete block pointer only when both its start and end are
/// representable. Directory backing pointers are persistent namespace data.
pub(crate) fn checked_directory_block_pointer(
    base: u64,
    offset: u64,
    block_size: u32,
) -> Option<u64> {
    if base == 0 || block_size == 0 {
        return None;
    }
    let page = base.checked_add(offset)?;
    page.checked_add(u64::from(block_size))?;
    Some(page)
}


// SAFETY (all helpers): callers pass addresses inside live rows.
unsafe fn r8(address: u64) -> u8 {
    // SAFETY: see above.
    unsafe { core::ptr::read_volatile(address as *const u8) }
}
unsafe fn r16(address: u64) -> u16 {
    // SAFETY: see above.
    unsafe { core::ptr::read_unaligned(address as *const u16) }
}
pub(crate) unsafe fn r32(address: u64) -> u32 {
    // SAFETY: see above.
    unsafe { core::ptr::read_unaligned(address as *const u32) }
}
pub(crate) unsafe fn r64(address: u64) -> u64 {
    // SAFETY: see above.
    unsafe { core::ptr::read_unaligned(address as *const u64) }
}

const INODE_MODE: u64 = 0x00;
const INODE_UID_LO: u64 = 0x02;
const INODE_SIZE_LO: u64 = 0x04;
const INODE_ATIME: u64 = 0x08;
const INODE_CTIME: u64 = 0x0C;
const INODE_MTIME: u64 = 0x10;
const INODE_GID_LO: u64 = 0x18;
const INODE_LINKS: u64 = 0x1A;
const INODE_BLOCKS_LO: u64 = 0x1C;
const INODE_FLAGS: u64 = 0x20;
const INODE_SIZE_HI: u64 = 0x6C;
const INODE_BLOCKS_HI: u64 = 0x74;
const INODE_UID_HI: u64 = 0x78;
const INODE_GID_HI: u64 = 0x7A;
const INODE_EXTRA_ISIZE: u64 = 0x80;
const INODE_CTIME_EXTRA: u64 = 0x84;
const INODE_MTIME_EXTRA: u64 = 0x88;
const INODE_ATIME_EXTRA: u64 = 0x8C;
/// The directory has an index of its names in blocks that look empty.
const INODE_INDEXED: u32 = 0x1000;
const S_IFMT: u16 = 0xF000;
const S_IFREG: u16 = 0x8000;
const S_IFDIR: u16 = 0x4000;
const S_IFLNK: u16 = 0xA000;
const EXT4_INODE_HUGE_FILE_FL: u32 = 0x0004_0000;
const EXT4_FEATURE_RO_COMPAT_HUGE_FILE: u32 = 0x0008;

pub(super) unsafe fn w32(address: u64, value: u32) {
    // SAFETY: the caller validates the full writable containing row/table.
    unsafe { core::ptr::write_unaligned(address as *mut u32, value) }
}

pub(super) unsafe fn w64(address: u64, value: u64) {
    // SAFETY: the caller validates the full writable containing row/table.
    unsafe { core::ptr::write_unaligned(address as *mut u64, value) }
}

unsafe fn inode_timestamp(
    record: u64,
    inode_size: u32,
    seconds_offset: u64,
    extra_offset: u64,
) -> Result<(i64, u64), ()> {
    // SAFETY: caller checks record + inode_size and all offsets are fixed ABI fields.
    unsafe {
        let seconds = r32(record + seconds_offset) as i32;
        let extra_end = extra_offset.checked_add(4).ok_or(())?;
        let mut seconds = i64::from(seconds);
        let mut nanoseconds = 0u64;
        if u64::from(inode_size) >= extra_end {
            let required_extra = extra_end.checked_sub(128).ok_or(())?;
            if u64::from(r16(record + INODE_EXTRA_ISIZE)) >= required_extra {
                let packed = r32(record + extra_offset);
                nanoseconds = u64::from(packed >> 2);
                if nanoseconds > 999_999_999 {
                    return Err(());
                }
                seconds = seconds.wrapping_add(i64::from(packed & 3) << 32);
            }
        }
        Ok((seconds, nanoseconds))
    }
}

/// Decode a validated ext4 inode into one unpublished 64-byte snapshot row.
///
/// The parallel timestamp table is indexed by the row's fixed slot so callers
/// can reuse holes without moving any published row. Status values preserve the
/// previous namespace decoder: 0 success, 2 malformed/unsupported inode,
/// 3 inode size exceeds the row's 32-bit logical-size ABI, 5 invalid directory
/// reference count.
///
/// # Safety
/// namespace, row and record point to live writable/readable ABI storage. The
/// row must be one of the namespace's fixed slots; record contains inode_size
/// bytes from the namespace's trusted inode reader.
#[no_mangle]
pub unsafe extern "sysv64" fn ext4_decode_row_metadata(
    namespace: u64,
    row: u64,
    record: u64,
) -> u32 {
    if namespace == 0 || namespace & 7 != 0 || row == 0 || row & 7 != 0 || record == 0 {
        return 2;
    }
    let Some(namespace_end) = namespace.checked_add(NAMESPACE_BYTES) else {
        return 2;
    };
    let Some(nodes_base) = namespace.checked_add(NAMESPACE_NODES) else {
        return 2;
    };
    let Some(nodes_bytes) = u64::from(MAX_NODES).checked_mul(NODE_SIZE) else {
        return 2;
    };
    let Some(nodes_end) = nodes_base.checked_add(nodes_bytes) else {
        return 2;
    };
    let Some(row_end) = row.checked_add(NODE_SIZE) else {
        return 2;
    };
    if row < nodes_base || row_end > nodes_end {
        return 2;
    }
    let Some(row_delta) = row.checked_sub(nodes_base) else {
        return 2;
    };
    if row_delta % NODE_SIZE != 0 {
        return 2;
    }
    let index = row_delta / NODE_SIZE;
    let Some(inode_size_address) = namespace.checked_add(NAMESPACE_INODE_SIZE) else {
        return 2;
    };
    // SAFETY: the namespace header, row slot and inode record are live ABI data.
    let (block_size, ro_compat, inode_size, existing_kind, references) = unsafe {
        (
            r32(namespace + NAMESPACE_BLOCK_SIZE),
            r32(namespace + NAMESPACE_RO_COMPAT),
            r32(inode_size_address),
            r32(row + node::KIND),
            r32(row + node::REFERENCES),
        )
    };
    if inode_size < 128
        || record.checked_add(u64::from(inode_size)).is_none()
        || namespace_end < nodes_end
    {
        return 2;
    }

    // SAFETY: record contains inode_size bytes, including the fixed mode field.
    let mode = unsafe { r16(record + INODE_MODE) };
    let kind = match mode & S_IFMT {
        S_IFREG => 1,
        S_IFLNK => KIND_SYMLINK,
        S_IFDIR if references == 1 => KIND_DIRECTORY,
        S_IFDIR => return 5,
        _ => return 2,
    };
    if existing_kind != 0 && existing_kind != kind {
        return 2;
    }

    // SAFETY: all fields below lie inside the checked 64-byte row or inode record.
    let (links, uid_low, uid_high, gid_low, gid_high, blocks_low, blocks_high, flags) =
        unsafe {
            (
                r16(record + INODE_LINKS),
                r16(record + INODE_UID_LO),
                r16(record + INODE_UID_HI),
                r16(record + INODE_GID_LO),
                r16(record + INODE_GID_HI),
                r32(record + INODE_BLOCKS_LO),
                r16(record + INODE_BLOCKS_HI),
                r32(record + INODE_FLAGS),
            )
        };
    if links == 0 {
        return 2;
    }

    // SAFETY: the complete inode record was checked against inode_size above.
    let atime = match unsafe { inode_timestamp(record, inode_size, INODE_ATIME, INODE_ATIME_EXTRA) } {
        Ok(value) => value,
        Err(()) => return 2,
    };
    // SAFETY: the complete inode record was checked against inode_size above.
    let mtime = match unsafe { inode_timestamp(record, inode_size, INODE_MTIME, INODE_MTIME_EXTRA) } {
        Ok(value) => value,
        Err(()) => return 2,
    };
    // SAFETY: the complete inode record was checked against inode_size above.
    let ctime = match unsafe { inode_timestamp(record, inode_size, INODE_CTIME, INODE_CTIME_EXTRA) } {
        Ok(value) => value,
        Err(()) => return 2,
    };

    let mut blocks = (u64::from(blocks_high) << 32) | u64::from(blocks_low);
    if flags & EXT4_INODE_HUGE_FILE_FL != 0 {
        if ro_compat & EXT4_FEATURE_RO_COMPAT_HUGE_FILE == 0
            || !(1024..=4096).contains(&block_size)
            || !block_size.is_power_of_two()
        {
            return 2;
        }
        let Some(bytes) = blocks.checked_mul(u64::from(block_size)) else {
            return 2;
        };
        blocks = bytes / 512;
    }

    // The row's logical-size ABI is deliberately 32-bit; reject larger inodes.
    // SAFETY: inode_size is at least 128 and these fields are in its fixed header.
    unsafe {
        if r32(record + INODE_SIZE_HI) != 0 {
            return 3;
        }
    }
    let size = unsafe { r32(record + INODE_SIZE_LO) };

    let Some(times_base) = namespace.checked_add(NAMESPACE_TIMES) else {
        return 2;
    };
    let Some(times_offset) = index.checked_mul(NODE_TIMES_BYTES) else {
        return 2;
    };
    let Some(times) = times_base.checked_add(times_offset) else {
        return 2;
    };
    let Some(times_end) = times.checked_add(NODE_TIMES_BYTES) else {
        return 2;
    };
    if times_end > namespace_end {
        return 2;
    }

    // SAFETY: row and its parallel timestamp slot are bounded by the namespace ABI.
    unsafe {
        w32(row + node::MODE, u32::from(mode));
        w32(row + node::UID, (u32::from(uid_high) << 16) | u32::from(uid_low));
        w32(row + node::GID, (u32::from(gid_high) << 16) | u32::from(gid_low));
        w32(row + node::NLINK, u32::from(links));
        w64(row + node::BLOCKS, blocks);
        w32(row + node::SIZE, size);
        w32(row + node::KIND, kind);

        w64(times, atime.0 as u64);
        w64(times + 8, atime.1);
        w64(times + 16, mtime.0 as u64);
        w64(times + 24, mtime.1);
        w64(times + 32, ctime.0 as u64);
        w64(times + 40, ctime.1);
    }
    0
}

fn extents_disjoint(a: u64, a_bytes: u64, b: u64, b_bytes: u64) -> bool {
    match (a.checked_add(a_bytes), b.checked_add(b_bytes)) {
        (Some(a_end), Some(b_end)) => a_end <= b || b_end <= a,
        _ => false,
    }
}

unsafe fn clear_reclaim_slot(namespace: u64, row: u64, index: u64) -> bool {
    let Some(times_base) = namespace.checked_add(NAMESPACE_TIMES) else {
        return false;
    };
    let Some(times_offset) = index.checked_mul(NODE_TIMES_BYTES) else {
        return false;
    };
    let Some(times) = times_base.checked_add(times_offset) else {
        return false;
    };
    let Some(times_end) = times.checked_add(NODE_TIMES_BYTES) else {
        return false;
    };
    let Some(row_end) = row.checked_add(NODE_SIZE) else {
        return false;
    };
    if times_end > namespace.saturating_add(NAMESPACE_BYTES)
        || row_end > namespace.saturating_add(NAMESPACE_TIMES)
    {
        return false;
    }
    // SAFETY: caller proved the namespace table extents and this fixed row slot.
    unsafe {
        core::ptr::write_bytes(row as *mut u8, 0, NODE_SIZE as usize);
        core::ptr::write_bytes(times as *mut u8, 0, NODE_TIMES_BYTES as usize);
    }
    true
}

unsafe fn reclaim_metadata_rows_inner(
    namespace: u64,
    protected: u64,
    desired: u32,
    mut is_mapped: impl FnMut(u64) -> bool,
) -> u32 {
    if namespace == 0 || namespace & 7 != 0 || protected == 0 {
        return 0;
    }
    let Some(namespace_end) = namespace.checked_add(NAMESPACE_BYTES) else {
        return 0;
    };
    let Some(protected_end) = protected.checked_add(u64::from(MAX_NODES)) else {
        return 0;
    };
    if !extents_disjoint(namespace, NAMESPACE_BYTES, protected, u64::from(MAX_NODES)) {
        return 0;
    }
    let Some(nodes) = namespace.checked_add(NAMESPACE_NODES) else {
        return 0;
    };
    let Some(nodes_bytes) = u64::from(MAX_NODES).checked_mul(NODE_SIZE) else {
        return 0;
    };
    let Some(nodes_end) = nodes.checked_add(nodes_bytes) else {
        return 0;
    };
    let Some(times) = namespace.checked_add(NAMESPACE_TIMES) else {
        return 0;
    };
    let Some(times_bytes) = u64::from(MAX_NODES).checked_mul(NODE_TIMES_BYTES) else {
        return 0;
    };
    let Some(times_end) = times.checked_add(times_bytes) else {
        return 0;
    };
    if nodes_end > namespace_end || times_end > namespace_end {
        return 0;
    }

    // SAFETY: namespace header and node array fit the checked complete extent.
    let count = unsafe { r32(namespace + NAMESPACE_COUNT) };
    if count > MAX_NODES {
        return 0;
    }
    let mut free = MAX_NODES - count;
    let mut index = 0u64;
    while index < u64::from(count) {
        let Some(offset) = index.checked_mul(NODE_SIZE) else {
            return 0;
        };
        let Some(row) = nodes.checked_add(offset) else {
            return 0;
        };
        // SAFETY: each row is inside the validated fixed node array.
        if unsafe { r32(row + node::INODE) } == 0 {
            free = free.saturating_add(1);
        }
        index += 1;
    }

    // Reclaim unbacked regular/symlink rows first.
    index = 0;
    while index < u64::from(count) && free < desired {
        let Some(offset) = index.checked_mul(NODE_SIZE) else {
            return 0;
        };
        let Some(row) = nodes.checked_add(offset) else {
            return 0;
        };
        // SAFETY: row and protected[index] are inside their validated arrays.
        if unsafe { r8(protected + index) } == 0 {
            let (inode, kind, data, links, references) = unsafe {
                (
                    r32(row + node::INODE),
                    r32(row + node::KIND),
                    r64(row + node::DATA),
                    r32(row + node::NLINK),
                    r32(row + node::REFERENCES),
                )
            };
            if inode >= 11
                && (kind == 1 || kind == KIND_SYMLINK)
                && data == 0
                && links == references
                // A mapping may outlive its descriptor and directory entry. This
                // comes last, because it can look at the page tables of all processes.
                && !is_mapped(row)
            {
                // SAFETY: row and its parallel timestamp slot are bounded above.
                if !unsafe { clear_reclaim_slot(namespace, row, index) } {
                    return 0;
                }
                free = free.saturating_add(1);
            }
        }
        index += 1;
    }

    // Directories are evicted in descending slot order. Repeat when removing
    // a child makes its parent eligible in an earlier part of a prior pass.
    while free < desired {
        let mut changed = false;
        let mut reverse = u64::from(count);
        while reverse != 0 && free < desired {
            reverse -= 1;
            let index = reverse;
            let Some(offset) = index.checked_mul(NODE_SIZE) else {
                return 0;
            };
            let Some(row) = nodes.checked_add(offset) else {
                return 0;
            };
            // SAFETY: row and protected[index] are within the checked arrays.
            if unsafe { r8(protected + index) } != 0 {
                continue;
            }
            let (inode, kind, data, links, references, parent) = unsafe {
                (
                    r32(row + node::INODE),
                    r32(row + node::KIND),
                    r64(row + node::DATA),
                    r32(row + node::NLINK),
                    r32(row + node::REFERENCES),
                    r64(row + node::PARENT),
                )
            };
            if inode < 11 || kind != KIND_DIRECTORY || data != 0 {
                continue;
            }
            if (links != 0 && references != 1) || (links == 0 && references != 0) {
                continue;
            }
            if parent == 0 || parent == row {
                continue;
            }

            let mut has_child = false;
            let mut child_index = 0u64;
            while child_index < u64::from(count) {
                if child_index != index {
                    let Some(child_offset) = child_index.checked_mul(NODE_SIZE) else {
                        return 0;
                    };
                    let Some(child) = nodes.checked_add(child_offset) else {
                        return 0;
                    };
                    // SAFETY: child row is within the fixed node array.
                    if unsafe { r32(child + node::INODE) != 0 && r64(child + node::PARENT) == row } {
                        has_child = true;
                        break;
                    }
                }
                child_index += 1;
            }
            if has_child {
                continue;
            }
            // SAFETY: row and its timestamp slot are bounded by the namespace.
            if !unsafe { clear_reclaim_slot(namespace, row, index) } {
                return 0;
            }
            free = free.saturating_add(1);
            changed = true;
        }
        if !changed {
            break;
        }
    }
    free
}

/// Return the number of free stable row slots after conservative reclamation.
///
/// # Safety
/// namespace is a live writable EXT4_NAMESPACE; protected is a readable
/// `MAX_NODES`-byte pin map. The caller serializes namespace mutation.
#[no_mangle]
pub unsafe extern "sysv64" fn ext4_reclaim_metadata_rows(
    namespace: u64,
    protected: u64,
    desired: u32,
) -> u32 {
    // SAFETY: forwarded namespace and pin-map contract. The kernel's
    // mapping predicate includes active and saved private-file VMAs.
    #[cfg(target_os = "none")]
    unsafe {
        reclaim_metadata_rows_inner(namespace, protected, desired,
            |row| unsafe { super::ext4_user::is_mapped(row) })
    }
    #[cfg(not(target_os = "none"))]
    unsafe { reclaim_metadata_rows_inner(namespace, protected, desired, |_| false) }
}

/// Compatibility entry point for regular-row-only callers; the policy now
/// reclaims regular/symlink metadata first and then eligible leaf directories.
///
/// # Safety
/// Same contract as ext4_reclaim_metadata_rows.
#[no_mangle]
pub unsafe extern "sysv64" fn ext4_reclaim_regular_rows(
    namespace: u64,
    protected: u64,
    desired: u32,
) -> u32 {
    // SAFETY: forwarded namespace and pin-map contract. The kernel's
    // mapping predicate includes active and saved private-file VMAs.
    #[cfg(target_os = "none")]
    unsafe {
        reclaim_metadata_rows_inner(namespace, protected, desired,
            |row| unsafe { super::ext4_user::is_mapped(row) })
    }
    #[cfg(not(target_os = "none"))]
    unsafe { reclaim_metadata_rows_inner(namespace, protected, desired, |_| false) }
}



#[cfg(target_os = "none")]
macro_rules! kernel_symbol_pointer {
    ($symbol:ident, $pointer:ty) => {{
        let address: u64;
        // SAFETY: RIP-relative LEA forms a flat-image symbol address without a GOT relocation.
        unsafe {
            core::arch::asm!(
                "lea {}, [rip + {}]",
                out(reg) address,
                sym $symbol,
                options(nomem, nostack, preserves_flags)
            );
        }
        address as $pointer
    }};
}

#[cfg(not(target_os = "none"))]
macro_rules! kernel_symbol_pointer {
    ($symbol:ident, $pointer:ty) => {{
        // SAFETY: the host harness exports the matching fixed-size test record.
        unsafe { core::ptr::addr_of_mut!($symbol) as $pointer }
    }};
}

#[cfg(not(test))]
pub(super) use kernel_symbol_pointer;
#[cfg(not(test))]
use super::ext4_user::EXT4_SHARED_MAPPING_PINS;

/// The rows that are free when a system call starts. A path needs one for every
/// directory, link and file on its way that has none yet: `/lib` alone is a link
/// to two directories on Debian.
#[cfg(not(test))]
const ROWS_PER_CALL: u32 = 16;
/// The rows that one search for unused ones frees, so that it is seldom.
#[cfg(not(test))]
const ROWS_PER_SEARCH: u32 = 64;

/// At least this many rows are free. The search looks at every row, so a system
/// call does it only when this gets low.
#[cfg(not(test))]
#[no_mangle]
pub static mut EXT4_FREE_ROWS: u32 = 0;

/// A free row got a file.
#[cfg(not(test))]
pub(super) fn row_taken() {
    // SAFETY: only system calls use the namespace, one at a time.
    unsafe {
        let free = kernel_symbol_pointer!(EXT4_FREE_ROWS, *mut u32);
        free.write(free.read().saturating_sub(1));
    }
}
const RECLAIM_FD_IN_USE: u64 = 12;
const RECLAIM_FD_DIR_NODE: u64 = 0;
const RECLAIM_FD_NODE: u64 = 24;

#[cfg(not(test))]
extern "C" {
    pub(super) static mut ext4_namespace: [u8; NAMESPACE_BYTES as usize];
    pub(super) static mut ext4_namespace_sparse: u8;
    pub(super) static mut ext4_writeback_failed: u8;
    pub(super) static mut ext4_snapshot_capacities: [u32; MAX_NODES as usize];
    static mut ext4_reclaim_protected: [u8; MAX_NODES as usize];
    pub(super) static mut kernel_user_snapshot_dirty: u8;
    pub(super) static mut ext4_snapshot_dirty_rows: [u8; MAX_NODES as usize];
    pub(super) static mut kernel_user_cwd_node: u64;
    pub(super) static mut kernel_user_ext4_files: [u8; fd_table::EXT4_FD_COUNT * fd_table::EXT4_FD_SIZE];
}

/// Note that the disk does not have these parts of a row any more.
///
/// # Safety
/// The caller serializes the namespace.
#[cfg(not(test))]
pub(super) unsafe fn mark_row(row: u64, bits: u8) {
    let nodes = kernel_symbol_pointer!(ext4_namespace, *const u8) as u64 + NAMESPACE_NODES;
    let Some(index) = row_index(nodes, row) else { return };
    let state = kernel_symbol_pointer!(kernel_user_snapshot_dirty, *mut u8);
    // SAFETY: row_index bounds the index of the table. Both are resident.
    unsafe {
        let marks = kernel_symbol_pointer!(ext4_snapshot_dirty_rows, *mut u8).add(index);
        marks.write_volatile(marks.read_volatile() | bits);
        // On a filesystem that cannot be written, it stays that way.
        if state.read_volatile() != 1 {
            state.write_volatile(2);
        }
    }
}

/// Note that a row has a new file, of which the disk has nothing.
///
/// # Safety
/// As for `mark_row`.
#[cfg(not(test))]
pub(super) unsafe fn mark_new_row(row: u64) {
    let nodes = kernel_symbol_pointer!(ext4_namespace, *const u8) as u64 + NAMESPACE_NODES;
    let Some(index) = row_index(nodes, row) else { return };
    // SAFETY: row_index bounds the index of both tables. Nobody has mapped the
    // new file yet.
    unsafe {
        kernel_symbol_pointer!(ext4_snapshot_dirty_rows, *mut u8).add(index).write_volatile(0);
        kernel_symbol_pointer!(EXT4_SHARED_MAPPING_PINS, *mut u8).add(index).write_volatile(0);
        super::ext4_writeback::forget_size(index);
        mark_row(row, dirty::DATA | dirty::METADATA | dirty::WHOLE | dirty::FRESH);
    }
}

pub(super) fn row_index(nodes: u64, pointer: u64) -> Option<usize> {
    if pointer < nodes {
        return None;
    }
    let displacement = pointer.checked_sub(nodes)?;
    let node_bytes = u64::from(MAX_NODES).checked_mul(NODE_SIZE)?;
    if displacement >= node_bytes || displacement % NODE_SIZE != 0 {
        return None;
    }
    usize::try_from(displacement / NODE_SIZE).ok()
}

/// Validate a candidate row before accessing it or a parallel side table.
///
/// # Safety
/// The caller owns the mounted namespace header for the duration of the check.
#[cfg(not(test))]
pub(super) unsafe fn published_index(ns: u64, row: u64) -> Option<usize> {
    let index = row_index(ns + NAMESPACE_NODES, row)?;
    // SAFETY: the published length is in the fixed namespace header.
    let count = unsafe { r32(ns + NAMESPACE_COUNT) };
    (count <= MAX_NODES && index < count as usize).then_some(index)
}

/// A copy of the fields visible through stat, including the parallel
/// seconds/nanoseconds pairs in atime, mtime, ctime order.
#[cfg(not(test))]
pub(crate) struct InodeMetadata {
    pub inode: u32,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub nlink: u32,
    pub size: u32,
    pub blocks: u64,
    pub block_size: u32,
    pub times: [[u64; 2]; 3],
}

/// # Safety
/// The caller serializes the mounted namespace and pins the selected row.
#[cfg(not(test))]
pub(crate) unsafe fn metadata(row: u64) -> Option<InodeMetadata> {
    let ns = kernel_symbol_pointer!(ext4_namespace, *const u8) as u64;
    // SAFETY: the serialized lookup pins the namespace throughout this read.
    let index = unsafe { published_index(ns, row) }? as u64;
    let times = ns + NAMESPACE_TIMES + index * NODE_TIMES_BYTES;
    // SAFETY: index selects a complete 64-byte node and 48-byte times slot.
    // One serialized snapshot supplies both Linux record formats.
    unsafe {
        Some(InodeMetadata {
            inode: r32(row + node::INODE),
            mode: r32(row + node::MODE),
            uid: r32(row + node::UID),
            gid: r32(row + node::GID),
            nlink: r32(row + node::NLINK),
            size: r32(row + node::SIZE),
            blocks: r64(row + node::BLOCKS),
            block_size: r32(ns + NAMESPACE_BLOCK_SIZE),
            times: (times as *const [[u64; 2]; 3]).read_unaligned(),
        })
    }
}

#[cfg(not(test))]
unsafe fn pin_reclamation_pointer(nodes: u64, protected: *mut u8, pointer: u64) {
    let Some(index) = row_index(nodes, pointer) else {
        return;
    };
    if index >= MAX_NODES as usize {
        return;
    }
    // SAFETY: the checked index is inside the fixed protected map.
    unsafe { protected.add(index).write_volatile(1) };
}

/// Yield only live row pointers. Directory and regular-file descriptions
/// share one table, with the pointer in a different field in each partition.
///
/// # Safety
/// The caller must serialize access to the descriptor table during iteration.
#[cfg(not(test))]
unsafe fn open_ext4_rows() -> impl Iterator<Item = u64> {
    let descriptors = kernel_symbol_pointer!(kernel_user_ext4_files, *const u8) as u64;
    (0..fd_table::EXT4_FD_COUNT).filter_map(move |slot| {
        let descriptor = descriptors + (slot * fd_table::EXT4_FD_SIZE) as u64;
        // SAFETY: slot lies in the fixed table. Both pointer
        // offsets and the in-use word fit entirely in their 32-byte record.
        unsafe {
            if r32(descriptor + RECLAIM_FD_IN_USE) == 0 {
                return None;
            }
            let offset = if (fd_table::FILE_FD_BASE..fd_table::FILE_FD_END).contains(&slot) {
                RECLAIM_FD_NODE
            } else {
                RECLAIM_FD_DIR_NODE
            };
            Some(r64(descriptor + offset))
        }
    })
}

/// Whether a descriptor or a mapping holds this row's file.
///
/// # Safety
/// The row is published, and the caller serializes the namespace and the
/// descriptor table.
#[cfg(not(test))]
pub(crate) unsafe fn in_use(row: u64) -> bool {
    // SAFETY: guaranteed by the caller.
    unsafe { open_ext4_rows().any(|held| held == row) || super::ext4_user::is_mapped(row) }
}

/// The working directories of the processes that are not running.
#[cfg(target_os = "none")]
use crate::process::kernel::parked_directories;
#[cfg(all(not(target_os = "none"), not(test)))]
fn parked_directories() -> impl Iterator<Item = u64> {
    core::iter::empty()
}

/// Select a stable slot without clearing its metadata or moving its backing.
/// Creation publishes the replacement only after all reservations succeed.
///
/// # Safety
/// The caller must serialize namespace, cwd and descriptor access until it
/// commits the selected row or abandons the operation.
#[cfg(not(test))]
#[no_mangle]
pub unsafe extern "sysv64" fn ext4_snapshot_reusable_row() -> u64 {
    let namespace = kernel_symbol_pointer!(ext4_namespace, *const u8) as u64;
    // SAFETY: count and cwd are fixed BSS fields. Reject an invalid high-water
    // mark before inspecting even the first candidate in the namespace.
    let count = unsafe { r32(namespace + NAMESPACE_COUNT) };
    if count == 0 || count > MAX_NODES {
        return 0;
    }
    let nodes = namespace + NAMESPACE_NODES;
    // SAFETY: the cwd record is a kernel-owned, aligned pointer.
    let cwd = unsafe { kernel_symbol_pointer!(kernel_user_cwd_node, *const u64).read_volatile() };
    let mut rows = (0..u64::from(count)).map(|index| nodes + index * NODE_SIZE);
    // SAFETY: every address comes from the checked prefix of the row table.
    rows.find(|&row| unsafe { r32(row + node::INODE) == 0 || is_unused(nodes, count, cwd, row) })
        .unwrap_or(0)
}

/// Whether a row belongs to a deleted file that nobody can reach any more.
///
/// # Safety
/// The row is one of the first `count` in the live table at `nodes`, and the
/// system call owns the namespace, descriptors and working directories.
#[cfg(not(test))]
unsafe fn is_unused(nodes: u64, count: u32, cwd: u64, row: u64) -> bool {
    // SAFETY: the rows are live. Pointers read from descriptors and parents
    // are compared for equality only.
    unsafe {
        if r32(row + node::INODE) < 11 || r32(row + node::NLINK) != 0 || row == cwd
            || parked_directories().any(|held| held == row)
            || open_ext4_rows().any(|held| held == row)
            || super::ext4_user::is_mapped(row)
        {
            return false;
        }
        // A detached directory can still reach its ancestors via "..".
        r32(row + node::KIND) != KIND_DIRECTORY
            || !(0..u64::from(count)).map(|index| nodes + index * NODE_SIZE).any(|child| {
                child != row && r32(child + node::KIND) == KIND_DIRECTORY
                    && r64(child + node::PARENT) == row
            })
    }
}

/// Whether nobody can reach the deleted file of this row any more.
///
/// # Safety
/// The row is published. The caller serializes the namespace, the descriptors
/// and the processes, on a process's page tables.
#[cfg(not(test))]
pub(super) unsafe fn is_forgotten(row: u64) -> bool {
    let namespace = kernel_symbol_pointer!(ext4_namespace, *const u8) as u64;
    // SAFETY: resident words, and the caller's contract.
    unsafe {
        let count = r32(namespace + NAMESPACE_COUNT).min(MAX_NODES);
        let cwd = kernel_symbol_pointer!(kernel_user_cwd_node, *const u64).read_volatile();
        is_unused(namespace + NAMESPACE_NODES, count, cwd, row)
    }
}

/// Release the contents of a row, which the caller does not need any more.
///
/// # Safety
/// As for `is_forgotten`. Nothing points into the contents.
#[cfg(not(test))]
unsafe fn release_contents(namespace: u64, index: usize) {
    let row = namespace + NAMESPACE_NODES + index as u64 * NODE_SIZE;
    // SAFETY: the caller bounds the index of both tables.
    unsafe {
        let saved = kernel_symbol_pointer!(ext4_snapshot_capacities, *mut u32).add(index);
        let block = r32(namespace + NAMESPACE_BLOCK_SIZE).max(1);
        let bytes = match saved.read() {
            0 => r32(row + node::SIZE).div_ceil(block) * block,
            bytes => bytes,
        };
        if r64(row + node::DATA) != 0 && bytes != 0 {
            super::ext4_growth::release_backing(r64(row + node::DATA), bytes as usize);
        }
        saved.write(0);
    }
}

/// Release the contents of files that the disk has as well and that nobody has
/// open. With `everything` this includes directories, and the rows of deleted
/// files become free.
///
/// # Safety
/// As for `is_forgotten`. The caller does not use the contents of a file, and
/// with `everything` no row at all, except for the row `kept`.
#[cfg(not(test))]
pub(super) unsafe fn release_saved(kept: u64, everything: bool) {
    const SOCKET: u8 = 6;
    if super::ext4_writeback::is_busy() {
        return; // The save has rows that are not on the disk yet.
    }
    let namespace = kernel_symbol_pointer!(ext4_namespace, *const u8) as u64;
    // SAFETY: as above; count bounds the tables of rows.
    unsafe {
        let count = r32(namespace + NAMESPACE_COUNT).min(MAX_NODES) as usize;
        let cwd = kernel_symbol_pointer!(kernel_user_cwd_node, *const u64).read_volatile();
        for index in 0..count {
            let row = namespace + NAMESPACE_NODES + index as u64 * NODE_SIZE;
            let pins = kernel_symbol_pointer!(EXT4_SHARED_MAPPING_PINS, *mut u8).add(index);
            let (inode, kind) = (r32(row + node::INODE), r32(row + node::KIND));
            let known = matches!(kind, 1 | KIND_DIRECTORY | KIND_SYMLINK);
            if inode == 0 || !known || row == kept || (kind != 1 && !everything)
                || kernel_symbol_pointer!(ext4_snapshot_dirty_rows, *const u8).add(index).read_volatile() != 0
                || super::ext4_writeback::is_listed(index)
                || pins.read_volatile() & SHARED_MAPPING_WRITABLE != 0
            {
                continue;
            }
            if r32(row + node::NLINK) == 0 {
                if everything && is_forgotten(row) {
                    release_contents(namespace, index);
                    clear_reclaim_slot(namespace, row, index as u64);
                }
                continue;
            }
            if r64(row + node::DATA) == 0 || row == cwd || parked_directories().any(|held| held == row)
                || in_use(row)
            {
                continue;
            }
            if kind == KIND_DIRECTORY {
                // The disk does not have the names of sockets.
                let names = core::slice::from_raw_parts(
                    r64(row + node::DATA) as *const u8, r32(row + node::SIZE) as usize);
                if super::ext4_directory::records(names).any(|name| name.inode != 0 && name.kind == SOCKET) {
                    continue;
                }
            }
            release_contents(namespace, index);
            w64(row + node::DATA, 0);
            pins.write_volatile(0);
        }
    }
}

/// Release the memory of deleted regular files that nobody uses any more.
/// Their rows stay free for new files.
///
/// # Safety
/// As for `ext4_snapshot_reusable_row`. No borrow of the allocation map is
/// live.
#[cfg(not(test))]
pub(super) unsafe fn release_unused_files() {
    let namespace = kernel_symbol_pointer!(ext4_namespace, *const u8) as u64;
    // SAFETY: count is checked before any row is read, and each row is
    // published. An unused row has no other pointer to its data.
    unsafe {
        let count = r32(namespace + NAMESPACE_COUNT);
        if count > MAX_NODES {
            return;
        }
        for index in 0..count as usize {
            let row = namespace + NAMESPACE_NODES + index as u64 * NODE_SIZE;
            if r32(row + node::KIND) != 1 || !is_forgotten(row) {
                continue;
            }
            release_contents(namespace, index);
            w32(row + node::SIZE, 0);
            // Like any empty file. Zero would count as a mapping that cannot
            // be looked up, and the row could never be used again.
            w64(row + node::DATA, r64(namespace));
        }
    }
}

/// Keep enough rows free for the system call that comes next. No row pointer is
/// in use now except for those in descriptors and working directories.
///
/// Rows whose file is on the disk can go. If too few are, everything is saved
/// first. After a failed save, all rows stay.
#[cfg(not(test))]
#[no_mangle]
pub unsafe extern "sysv64" fn ext4_reclaim_at_syscall_boundary() {
    let namespace = kernel_symbol_pointer!(ext4_namespace, *const u8) as u64;
    let free = kernel_symbol_pointer!(EXT4_FREE_ROWS, *mut u32);
    // SAFETY: fixed, kernel-owned records, and system calls run one at a time.
    unsafe {
        let sparse = kernel_symbol_pointer!(ext4_namespace_sparse, *const u8).read_volatile();
        let failed = kernel_symbol_pointer!(ext4_writeback_failed, *const u8).read_volatile();
        if sparse != 1 || failed != 0 || r32(namespace + NAMESPACE_COUNT) <= MAX_NODES - ROWS_PER_CALL
            || free.read() >= ROWS_PER_CALL
        {
            return;
        }
        if !super::ext4_writeback::is_busy() {
            free.write(reclaim_unprotected_rows(namespace));
            if free.read() >= ROWS_PER_CALL {
                return;
            }
        }
        // All that is left is in use if this does not help, so do not try it
        // again for every call.
        let pause = kernel_symbol_pointer!(EXT4_RECLAIM_PAUSE, *mut u32);
        if pause.read() != 0 {
            pause.write(pause.read() - 1);
            return;
        }
        release_saved(0, true);
        free.write(if super::ext4_writeback::is_busy() { 0 } else { reclaim_unprotected_rows(namespace) });
        if free.read() < ROWS_PER_CALL && super::ext4_user::save_everything() == 0 {
            release_saved(0, true);
            free.write(reclaim_unprotected_rows(namespace));
        }
        if free.read() < ROWS_PER_CALL {
            pause.write(CALLS_BETWEEN_SAVES);
        }
    }
}

#[cfg(not(test))]
const CALLS_BETWEEN_SAVES: u32 = 1024;
#[cfg(not(test))]
#[no_mangle]
static mut EXT4_RECLAIM_PAUSE: u32 = 0;

/// Free the rows whose file is on the disk and nowhere in memory, and return
/// how many are free now.
///
/// # Safety
/// As for `is_forgotten`, with no save in progress.
#[cfg(not(test))]
unsafe fn reclaim_unprotected_rows(namespace: u64) -> u32 {
    let nodes = namespace + NAMESPACE_NODES;
    let protected = kernel_symbol_pointer!(ext4_reclaim_protected, *mut u8);
    let dirty_rows = kernel_symbol_pointer!(ext4_snapshot_dirty_rows, *const u8);
    let capacities = kernel_symbol_pointer!(ext4_snapshot_capacities, *const u32);
    // SAFETY: the tables have MAX_NODES entries each. Pointers from
    // descriptors and processes only mark rows of the table.
    unsafe {
        for index in 0..MAX_NODES as usize {
            let changed = dirty_rows.add(index).read_volatile() != 0
                || capacities.add(index).read_volatile() != 0
                || super::ext4_writeback::is_listed(index);
            protected.add(index).write_volatile(u8::from(changed));
        }
        let cwd = kernel_symbol_pointer!(kernel_user_cwd_node, *const u64).read_volatile();
        pin_reclamation_pointer(nodes, protected, cwd);
        for directory in parked_directories() {
            pin_reclamation_pointer(nodes, protected, directory);
        }
        for row in open_ext4_rows() {
            pin_reclamation_pointer(nodes, protected, row);
        }
        ext4_reclaim_metadata_rows(namespace, protected as u64, ROWS_PER_SEARCH)
    }
}

/// Reconcile sparse/deferred directory entries against the currently published
/// namespace rows. Missing regular-file rows are permitted; every other
/// nonzero directory entry must have a matching row and type.
///
/// # Safety
/// namespace is a live, writable EXT4_NAMESPACE. The BSP serializes namespace
/// access and original-directory callbacks.
#[no_mangle]
pub unsafe extern "sysv64" fn ext4_validate_sparse_rows(namespace: u64) -> u32 {
    if namespace == 0 || namespace & 7 != 0 {
        return 5;
    }
    let Some(namespace_end) = namespace.checked_add(NAMESPACE_BYTES) else {
        return 5;
    };
    let Some(nodes) = namespace.checked_add(NAMESPACE_NODES) else {
        return 5;
    };
    let Some(node_bytes) = u64::from(MAX_NODES).checked_mul(NODE_SIZE) else {
        return 5;
    };
    let Some(nodes_end) = nodes.checked_add(node_bytes) else {
        return 5;
    };
    if nodes_end > namespace_end {
        return 5;
    }

    // SAFETY: namespace header is within its validated fixed-size extent.
    let (count, block_size, inode_count, has_filetype) = unsafe {
        (
            r32(namespace + NAMESPACE_COUNT),
            r32(namespace + NAMESPACE_BLOCK_SIZE),
            r32(namespace + NAMESPACE_INODE_COUNT),
            r32(namespace + NAMESPACE_HAS_FILETYPE) != 0,
        )
    };
    if count > MAX_NODES || !(1024..=4096).contains(&block_size)
        || !block_size.is_power_of_two()
    {
        return 5;
    }

    let mut platform = super::ext4_reference::NamespacePlatform;
    let scratch = super::ext4_original::Platform::scratch(&mut platform);
    if scratch == 0 || scratch & 4095 != 0
        || checked_directory_block_pointer(scratch, 0, block_size).is_none()
    {
        return 5;
    }

    let mut index = 0u64;
    while index < u64::from(count) {
        let Some(displacement) = index.checked_mul(NODE_SIZE) else {
            return 5;
        };
        let Some(row) = nodes.checked_add(displacement) else {
            return 5;
        };
        // SAFETY: row is a complete slot in the checked published-row prefix.
        let (kind, size, data) = unsafe {
            (
                r32(row + node::KIND),
                r32(row + node::SIZE),
                r64(row + node::DATA),
            )
        };
        if kind != KIND_DIRECTORY {
            index += 1;
            continue;
        }
        if size == 0 || size % block_size != 0 {
            return 5;
        }

        let mut directory_offset = 0u32;
        while directory_offset < size {
            let page = if data != 0 {
                let Some(page) = checked_directory_block_pointer(data, u64::from(directory_offset), block_size) else {
                    return 5;
                };
                page
            } else {
                let logical = directory_offset / block_size;
                // SAFETY: original::directory_block checks inode geometry,
                // callback results and the full directory record chain.
                let status = unsafe {
                    super::ext4_original::directory_block(
                        namespace,
                        row,
                        logical,
                        scratch,
                        0,
                        &mut platform,
                    )
                };
                if status != super::ext4_original::BLOCK_VALID {
                    return 5;
                }
                scratch
            };

            // SAFETY: backed data supplies a complete block, or original reads
            // populated a complete block in the private scratch page.
            let bytes = unsafe {
                core::slice::from_raw_parts(page as *const u8, block_size as usize)
            };
            if data != 0
                && super::ext4_directory::validate(
                    bytes,
                    block_size,
                    inode_count,
                    has_filetype,
                    0,
                ) != super::ext4_directory::DIRECTORY_VALID
            {
                return 5;
            }

            let mut local = 0usize;
            while local < block_size as usize {
                let Some(header_end) = local.checked_add(8) else {
                    return 5;
                };
                let Some(header) = bytes.get(local..header_end) else {
                    return 5;
                };
                let inode = u32::from_le_bytes([header[0], header[1], header[2], header[3]]);
                let record_length = usize::from(u16::from_le_bytes([header[4], header[5]]));
                let file_type = u32::from(header[7]);
                let Some(record_end) = local.checked_add(record_length) else {
                    return 5;
                };
                if record_length < 8 || record_length & 3 != 0
                    || record_end > block_size as usize
                {
                    return 5;
                }
                if inode != 0 {
                    // SAFETY: namespace_find scans the bounded published prefix.
                    let found = unsafe { namespace_find(namespace, inode) };
                    if found == 0 {
                        if file_type != 1 {
                            return 5;
                        }
                    } else if file_type != 0 {
                        // SAFETY: found is a complete row inside the published prefix.
                        if unsafe { r32(found + node::KIND) } != file_type {
                            return 5;
                        }
                    }
                }
                local = record_end;
            }

            let Some(next_offset) = directory_offset.checked_add(block_size) else {
                return 5;
            };
            directory_offset = next_offset;
        }
        index += 1;
    }
    0
}

#[cfg(not(test))]
unsafe fn read_file_range_inner(
    namespace: u64,
    inode_record: u64,
    offset: u64,
    count: u64,
    destination: u64,
) -> i64 {
    if namespace == 0 || inode_record == 0 || namespace & 7 != 0 {
        return -5;
    }
    let Some(namespace_end) = namespace.checked_add(NAMESPACE_BYTES) else {
        return -5;
    };
    if namespace_end <= namespace {
        return -5;
    }
    // SAFETY: namespace header fields are within the checked full namespace extent.
    let (block_size, copy_callback) = unsafe {
        (
            r32(namespace + NAMESPACE_BLOCK_SIZE),
            r64(namespace + NAMESPACE_COPY_BLOCK),
        )
    };
    if !(1024..=4096).contains(&block_size) || !block_size.is_power_of_two()
        || copy_callback == 0
    {
        return -5;
    }
    // SAFETY: caller supplies a live inode record with the fixed ext4 inode header.
    if unsafe { r16(inode_record + INODE_MODE) } & S_IFMT != S_IFREG {
        return -5;
    }
    // SAFETY: the low/high size words are fixed fields in the ext4 inode header.
    let file_size = unsafe {
        (u64::from(r32(inode_record + INODE_SIZE_HI)) << 32)
            | u64::from(r32(inode_record + INODE_SIZE_LO))
    };
    if offset >= file_size {
        return 0;
    }
    let available = file_size - offset;
    let length = count.min(available);
    if length == 0 {
        return 0;
    }
    if destination == 0 {
        return -5;
    }
    if destination.checked_add(length).is_none() {
        return -5;
    }
    let block_space = u64::from(block_size) << 32;
    let Some(range_end) = offset.checked_add(length) else {
        return -5;
    };
    if range_end > block_space {
        return -5;
    }

    let mut platform = super::ext4_reference::NamespacePlatform;
    let scratch = super::ext4_original::Platform::scratch(&mut platform);
    if scratch == 0 || scratch & 4095 != 0
        || !extents_disjoint(destination, length, scratch, u64::from(block_size))
    {
        return -5;
    }
    let mut current = offset;
    let mut remaining = length;
    let mut copied_total = 0u64;
    while remaining != 0 {
        let logical = current / u64::from(block_size);
        let Ok(logical) = u32::try_from(logical) else {
            return if copied_total == 0 { -5 } else { copied_total as i64 };
        };
        let within = (current & u64::from(block_size - 1)) as usize;
        let block_remaining = block_size - within as u32;
        let amount = u64::from(block_remaining).min(remaining);
        let Ok(amount_bytes) = usize::try_from(amount) else {
            return if copied_total == 0 { -5 } else { copied_total as i64 };
        };
        let Some(target) = destination.checked_add(copied_total) else {
            return if copied_total == 0 { -5 } else { copied_total as i64 };
        };

        // SAFETY: callback uses the trusted SysV64 inode/block reader and
        // writes at most one complete block to the aligned scratch page.
        let status = super::ext4_original::Platform::copy_block(
            &mut platform,
            copy_callback,
            inode_record,
            logical,
            scratch,
        );
        match status {
            0 => {
                // SAFETY: within+amount_bytes lies inside the copied block,
                // and target lies inside the checked destination range.
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        (scratch as *const u8).add(within),
                        target as *mut u8,
                        amount_bytes,
                    );
                }
            }
            1 => {
                // Sparse holes are reported as status 1 and read as zero bytes.
                // SAFETY: target and amount_bytes lie inside the checked output range.
                unsafe { core::ptr::write_bytes(target as *mut u8, 0, amount_bytes) };
            }
            _ => {
                return if copied_total == 0 { -5 } else { copied_total as i64 };
            }
        }

        let Some(next_current) = current.checked_add(amount) else {
            return if copied_total == 0 { -5 } else { copied_total as i64 };
        };
        let Some(next_copied) = copied_total.checked_add(amount) else {
            return if copied_total == 0 { -5 } else { copied_total as i64 };
        };
        let Some(next_remaining) = remaining.checked_sub(amount) else {
            return if copied_total == 0 { -5 } else { copied_total as i64 };
        };
        current = next_current;
        copied_total = next_copied;
        remaining = next_remaining;
    }
    copied_total as i64
}

/// Read a regular inode byte range. Sparse blocks are zero-filled; an error
/// after progress returns the short byte count, otherwise -EIO.
///
/// # Safety
/// namespace and inode_record are live kernel records; destination is writable
/// for the returned positive byte count.
#[cfg(not(test))]
#[no_mangle]
pub unsafe extern "sysv64" fn ext4_read_file_range(
    namespace: u64,
    inode_record: u64,
    offset: u64,
    count: u64,
    destination: u64,
) -> i64 {
    // SAFETY: forwarded caller contract; the helper validates range arithmetic.
    unsafe { read_file_range_inner(namespace, inode_record, offset, count, destination) }
}

#[cfg(not(test))]
unsafe fn read_original_range_inner(
    namespace: u64,
    row: u64,
    offset: u64,
    count: u64,
    destination: u64,
) -> i64 {
    if namespace == 0 || row == 0 {
        return -5;
    }
    // Like the NASM routines they replace, these entry points take any live
    // row the caller owns; it need not be a slot of this namespace's table.
    // SAFETY: row and namespace are inside their checked fixed ABI extents.
    let (kind, inode, row_size, inode_count, inode_size, read_callback) = unsafe {
        (
            r32(row + node::KIND),
            r32(row + node::INODE),
            r32(row + node::SIZE),
            r32(namespace + NAMESPACE_INODE_COUNT),
            r32(namespace + NAMESPACE_INODE_SIZE),
            r64(namespace + NAMESPACE_READ_INODE),
        )
    };
    if kind != 1 || inode == 0 || inode > inode_count || read_callback == 0 {
        return -5;
    }

    let mut platform = super::ext4_reference::NamespacePlatform;
    // SAFETY: the namespace published this trusted SysV64 inode-reader callback.
    let record = super::ext4_original::Platform::read_inode(
        &mut platform,
        read_callback,
        inode,
    );
    if record == 0 || record.checked_add(u64::from(inode_size.max(128))).is_none() {
        return -5;
    }
    // SAFETY: the inode reader returns a complete record of at least 128 bytes.
    if unsafe { r16(record + INODE_MODE) } & S_IFMT != S_IFREG
        || unsafe { r32(record + INODE_SIZE_HI) } != 0
        || unsafe { r32(record + INODE_SIZE_LO) } != row_size
    {
        return -5;
    }
    // SAFETY: record has already passed the complete inode extent check.
    unsafe { read_file_range_inner(namespace, record, offset, count, destination) }
}

/// Resolve a stable regular-file row's on-disk inode and read a bounded range.
///
/// # Safety
/// namespace and row are live records; destination is writable for the returned
/// positive byte count.
#[cfg(not(test))]
#[no_mangle]
pub unsafe extern "sysv64" fn ext4_read_original_range(
    namespace: u64,
    row: u64,
    offset: u64,
    count: u64,
    destination: u64,
) -> i64 {
    // SAFETY: forwarded caller contract; all record and range extents are checked.
    unsafe { read_original_range_inner(namespace, row, offset, count, destination) }
}

const NAMESPACE_COPY_BLOCK: u64 = 40;
const INODE_INLINE_BLOCKS: u64 = 0x28;

#[cfg(not(test))]
#[no_mangle]
pub unsafe extern "sysv64" fn ext4_namespace_copy(
    namespace: u64,
    row: u64,
    record: u64,
) -> u32 {
    #[cfg(all(not(test), not(target_os = "none")))]
    // SAFETY: this selector takes the no-op arm; the call retains host-only
    // range/materializer exports in the static archive for ctypes consumers.
    unsafe { ext4_namespace_range_host_link_anchor(u32::MAX); }

    if namespace == 0 || namespace & 7 != 0 || row == 0 || row & 7 != 0 || record == 0 {
        return 4;
    }
    let Some(namespace_end) = namespace.checked_add(NAMESPACE_BYTES) else {
        return 4;
    };
    let Some(nodes) = namespace.checked_add(NAMESPACE_NODES) else {
        return 4;
    };
    let Some(nodes_bytes) = u64::from(MAX_NODES).checked_mul(NODE_SIZE) else {
        return 4;
    };
    let Some(nodes_end) = nodes.checked_add(nodes_bytes) else {
        return 4;
    };
    let Some(row_end) = row.checked_add(NODE_SIZE) else {
        return 4;
    };
    if nodes_end > namespace_end || row < nodes || row_end > nodes_end
        || (row - nodes) % NODE_SIZE != 0
    {
        return 4;
    }

    // SAFETY: the namespace and row headers lie in the checked fixed-size ABI.
    let (kind, size, data, blocks, block_size, inode_size, copy_callback) = unsafe {
        (
            r32(row + node::KIND),
            r32(row + node::SIZE),
            r64(row + node::DATA),
            r64(row + node::BLOCKS),
            r32(namespace + NAMESPACE_BLOCK_SIZE),
            r32(namespace + NAMESPACE_INODE_SIZE),
            r64(namespace + NAMESPACE_COPY_BLOCK),
        )
    };
    if data == 0 || inode_size < 128
        || record.checked_add(u64::from(inode_size)).is_none()
    {
        return 4;
    }

    if kind == 1 {
        if !(1024..=4096).contains(&block_size) || !block_size.is_power_of_two() {
            return 4;
        }
        // SAFETY: the Rust range reader validates the inode/range and writes
        // at most size bytes to the caller-owned materialization buffer.
        let copied = unsafe {
            ext4_read_file_range(namespace, record, 0, u64::from(size), data)
        };
        if copied != i64::from(size) {
            return 4;
        }
        let padding = (0u64.wrapping_sub(u64::from(size))) & u64::from(block_size - 1);
        let Some(end_offset) = u64::from(size).checked_add(padding) else {
            return 4;
        };
        let Some(_end) = data.checked_add(end_offset) else {
            return 4;
        };
        let Some(padding_start) = data.checked_add(u64::from(size)) else {
            return 4;
        };
        // SAFETY: materialization allocated the rounded-to-block destination;
        // the checked arithmetic bounds the deterministic unused tail.
        unsafe {
            core::ptr::write_bytes(padding_start as *mut u8, 0, padding as usize);
        }
        return 0;
    }

    let inline_symlink = kind == KIND_SYMLINK && blocks == 0;
    if kind == KIND_SYMLINK && (size == 0 || size >= 4096) {
        return 6;
    }
    if inline_symlink {
        if size > 60 {
            return 6;
        }
        let Some(source) = record.checked_add(INODE_INLINE_BLOCKS) else {
            return 4;
        };
        // SAFETY: record covers inode_size>=128 and inline symlink bytes occupy
        // the fixed 60-byte i_block field. The destination is the owned row data.
        unsafe {
            core::ptr::copy(source as *const u8, data as *mut u8, size as usize);
        }
    } else {
        if !(1024..=4096).contains(&block_size) || !block_size.is_power_of_two()
            || copy_callback == 0
        {
            return 4;
        }
        let mut platform = super::ext4_reference::NamespacePlatform;
        let mut offset = 0u64;
        let mut block = 0u32;
        while offset < u64::from(size) {
            let Some(destination) = data.checked_add(offset) else {
                return 4;
            };
            // SAFETY: the namespace callback receives the validated resident inode
            // record, logical block number and caller-owned materialization page.
            let status = super::ext4_original::Platform::copy_block(
                &mut platform,
                copy_callback,
                record,
                block,
                destination,
            );
            if status != 0 {
                return 4;
            }
            let Some(next) = offset.checked_add(u64::from(block_size)) else {
                return 4;
            };
            offset = next;
            let Some(next_block) = block.checked_add(1) else {
                return 4;
            };
            block = next_block;
        }
    }

    if kind == KIND_SYMLINK {
        // SAFETY: successful inline/block copy populated size bytes at data.
        let bytes = unsafe {
            core::slice::from_raw_parts(data as *const u8, size as usize)
        };
        // `iter().any` keeps core's memchr (built with unwind tables) out of
        // the host harness, which links without an unwinding personality.
        if bytes.iter().any(|&byte| byte == 0) {
            return 6;
        }
    }
    0
}

#[cfg(not(test))]
unsafe fn materialize_original_inner(
    namespace: u64,
    row: u64,
    destination: u64,
    capacity: u64,
) -> i64 {
    if namespace == 0 || row == 0 || destination == 0 {
        return -5;
    }
    // Like the NASM routines they replace, these entry points take any live
    // row the caller owns; it need not be a slot of this namespace's table.

    // SAFETY: the namespace and row are inside their checked fixed-size ABI extents.
    let (kind, data, size, block_size) = unsafe {
        (
            r32(row + node::KIND),
            r64(row + node::DATA),
            r32(row + node::SIZE),
            r32(namespace + NAMESPACE_BLOCK_SIZE),
        )
    };
    if data != 0 || kind != 1 || !(1024..=4096).contains(&block_size)
        || !block_size.is_power_of_two()
    {
        return -5;
    }
    let mask = u64::from(block_size - 1);
    let Some(rounded_input) = u64::from(size).checked_add(mask) else {
        return -5;
    };
    let rounded = rounded_input & !mask;
    if capacity < rounded || destination.checked_add(capacity).is_none() {
        return -5;
    }

    // SAFETY: the Rust original-range reader rechecks the disk inode and
    // writes no more than size bytes into the private reservation.
    let copied = unsafe {
        ext4_read_original_range(namespace, row, 0, u64::from(size), destination)
    };
    if copied != i64::from(size) {
        return -5;
    }

    let Some(tail_address) = destination.checked_add(u64::from(size)) else {
        return -5;
    };
    let Some(tail_len) = capacity.checked_sub(u64::from(size)) else {
        return -5;
    };
    let Ok(tail_bytes) = usize::try_from(tail_len) else {
        return -5;
    };
    // SAFETY: the caller owns the full capacity-sized reservation, whose extent
    // was checked above; clear its unused tail only after the complete read.
    unsafe {
        core::ptr::write_bytes(tail_address as *mut u8, 0, tail_bytes);
        w64(row + node::DATA, destination);
    }
    0
}

#[cfg(not(test))]
unsafe fn materialize_directory_inner(
    namespace: u64,
    row: u64,
    destination: u64,
    capacity: u64,
) -> u32 {
    if namespace == 0 || row == 0 {
        return 5;
    }
    // Like the NASM routines they replace, these entry points take any live
    // row the caller owns; it need not be a slot of this namespace's table.

    // SAFETY: the namespace and row are inside their checked fixed-size ABI extents.
    let (kind, data, size, block_size, inode_count, has_filetype, read_callback,
         copy_callback, inode_size) = unsafe {
        (
            r32(row + node::KIND),
            r64(row + node::DATA),
            r32(row + node::SIZE),
            r32(namespace + NAMESPACE_BLOCK_SIZE),
            r32(namespace + NAMESPACE_INODE_COUNT),
            r32(namespace + NAMESPACE_HAS_FILETYPE),
            r64(namespace + NAMESPACE_READ_INODE),
            r64(namespace + NAMESPACE_COPY_BLOCK),
            r32(namespace + NAMESPACE_INODE_SIZE),
        )
    };
    if kind != KIND_DIRECTORY || data != 0 || !(1024..=4096).contains(&block_size)
        || !block_size.is_power_of_two() || size == 0 || size % block_size != 0
    {
        return 5;
    }
    if capacity < u64::from(size) {
        return 3;
    }
    if destination == 0 || destination.checked_add(capacity).is_none() {
        return 3;
    }
    if read_callback == 0 {
        return 2;
    }
    if copy_callback == 0 {
        return 4;
    }
    // SAFETY: row is a complete entry inside the validated fixed node array.
    let inode = unsafe { r32(row + node::INODE) };
    if inode == 0 || inode > inode_count {
        return 2;
    }

    let mut platform = super::ext4_reference::NamespacePlatform;
    // SAFETY: namespace's reader callback is trusted mount state; the adapter
    // uses the original ext4 inode-reader SysV64 ABI.
    let record = super::ext4_original::Platform::read_inode(
        &mut platform,
        read_callback,
        inode,
    );
    if record == 0 || record.checked_add(u64::from(inode_size.max(128))).is_none() {
        return 2;
    }
    // SAFETY: the inode reader returns a complete record of at least 128 bytes.
    if unsafe { r16(record + INODE_MODE) } & S_IFMT != S_IFDIR
        || unsafe { r32(record + INODE_SIZE_HI) } != 0
        || unsafe { r32(record + INODE_SIZE_LO) } != size
    {
        return 2;
    }

    let mut logical = 0u32;
    while logical < size / block_size {
        let Some(byte_offset) = u64::from(logical).checked_mul(u64::from(block_size)) else {
            return 4;
        };
        let Some(page) = destination.checked_add(byte_offset) else {
            return 4;
        };
        // SAFETY: record is a validated complete inode and page lies in the
        // caller-owned capacity-sized writable reservation.
        let copied = super::ext4_original::Platform::copy_block(
            &mut platform,
            copy_callback,
            record,
            logical,
            page,
        );
        if copied != 0 {
            return 4;
        }
        let Some(next) = logical.checked_add(1) else {
            return 4;
        };
        logical = next;
    }

    // SAFETY: the copy loop populated exactly size bytes in the reservation,
    // and the record is a complete inode.
    let (bytes, flags) = unsafe {
        (core::slice::from_raw_parts_mut(destination as *mut u8, size as usize), r32(record + INODE_FLAGS))
    };
    // SAFETY: the feature word is in the fixed namespace header.
    let checked = super::ext4_writeback::names_are_checked(unsafe { r32(namespace + NAMESPACE_RO_COMPAT) });
    if flags & INODE_INDEXED != 0 && checked {
        super::ext4_directory::remove_index(bytes, block_size as usize);
    }
    if super::ext4_directory::validate(
        bytes,
        block_size,
        inode_count,
        has_filetype != 0,
        0,
    ) != super::ext4_directory::DIRECTORY_VALID
    {
        return 5;
    }

    let Some(tail_address) = destination.checked_add(u64::from(size)) else {
        return 3;
    };
    let Some(tail_len) = capacity.checked_sub(u64::from(size)) else {
        return 3;
    };
    let Ok(tail_bytes) = usize::try_from(tail_len) else {
        return 3;
    };
    // SAFETY: all blocks validated and copied successfully; zero the unused
    // reservation tail and publish only after complete validation.
    unsafe {
        core::ptr::write_bytes(tail_address as *mut u8, 0, tail_bytes);
        w64(row + node::DATA, destination);
    }
    0
}

/// Fill a private regular-file reservation; publish only after the full read.
///
/// # Safety
/// namespace, row and destination refer to a live namespace, row slot and
/// writable reservation of capacity bytes.
#[cfg(not(test))]
#[no_mangle]
pub unsafe extern "sysv64" fn ext4_materialize_original(
    namespace: u64,
    row: u64,
    destination: u64,
    capacity: u64,
) -> i64 {
    // SAFETY: forwarded caller contract; the helper validates every extent.
    unsafe { materialize_original_inner(namespace, row, destination, capacity) }
}

/// Fill and validate a private directory reservation; publish on full success.
///
/// # Safety
/// namespace, row and destination refer to a live namespace, row slot and
/// writable reservation of capacity bytes.
#[cfg(not(test))]
#[no_mangle]
pub unsafe extern "sysv64" fn ext4_materialize_directory(
    namespace: u64,
    row: u64,
    destination: u64,
    capacity: u64,
) -> u32 {
    // SAFETY: forwarded caller contract; the helper validates every extent.
    unsafe { materialize_directory_inner(namespace, row, destination, capacity) }
}

/// Unified mutation fill with the legacy Linux errno mapping.
///
/// # Safety
/// namespace, row and destination refer to a live namespace, row slot and
/// writable reservation of capacity bytes.
#[cfg(not(test))]
#[no_mangle]
pub unsafe extern "sysv64" fn ext4_materialize_snapshot_row(
    namespace: u64,
    row: u64,
    destination: u64,
    capacity: u64,
) -> i64 {
    if namespace == 0 || row == 0 {
        return -5;
    }
    // Like the NASM routines they replace, these entry points take any live
    // row the caller owns; it need not be a slot of this namespace's table.
    // SAFETY: row is a complete slot in the checked fixed node array.
    match unsafe { r32(row + node::KIND) } {
        1 => {
            // SAFETY: the unified entry forwards the checked reservation.
            unsafe { materialize_original_inner(namespace, row, destination, capacity) }
        }
        KIND_DIRECTORY => {
            // SAFETY: the unified entry forwards the checked reservation.
            match unsafe { materialize_directory_inner(namespace, row, destination, capacity) } {
                0 => 0,
                3 => -28,
                _ => -5,
            }
        }
        _ => -5,
    }
}

#[cfg(all(not(test), not(target_os = "none")))]
#[inline(never)]
unsafe extern "sysv64" fn ext4_namespace_range_host_link_anchor(selector: u32) -> u64 {
    match selector {
        0 => unsafe { ext4_read_file_range(0, 0, 0, 0, 0) as u64 },
        1 => unsafe { ext4_read_original_range(0, 0, 0, 0, 0) as u64 },
        2 => unsafe { ext4_namespace_copy(0, 0, 0) as u64 },
        3 => unsafe { ext4_materialize_original(0, 0, 0, 0) as u64 },
        4 => unsafe { ext4_materialize_directory(0, 0, 0, 0) as u64 },
        5 => unsafe { ext4_materialize_snapshot_row(0, 0, 0, 0) as u64 },
        6 => unsafe { ext4_namespace_builder_host_link_anchor(0, u32::MAX) as u64 },
        _ => 0,
    }
}

unsafe fn namespace_queue_inner(namespace: u64, row: u64, flags: u32) -> u32 {
    if namespace == 0 || namespace & 7 != 0 || row == 0 || row & 7 != 0 {
        return 5;
    }
    let Some(namespace_end) = namespace.checked_add(NAMESPACE_BYTES) else {
        return 5;
    };
    let Some(nodes) = namespace.checked_add(NAMESPACE_NODES) else {
        return 5;
    };
    let Some(node_bytes) = u64::from(MAX_NODES).checked_mul(NODE_SIZE) else {
        return 5;
    };
    let Some(nodes_end) = nodes.checked_add(node_bytes) else {
        return 5;
    };
    if nodes_end > namespace_end {
        return 5;
    }
    let Some(row_end) = row.checked_add(NODE_SIZE) else {
        return 5;
    };
    if row < nodes || row_end > nodes_end || (row - nodes) % NODE_SIZE != 0 {
        return 5;
    }

    // SAFETY: namespace header and current row are within the checked ABI extents.
    let (block_size, inode_count, has_filetype, mut count, directory_size, data, inode, parent) =
        unsafe {
            (
                r32(namespace + NAMESPACE_BLOCK_SIZE),
                r32(namespace + NAMESPACE_INODE_COUNT),
                r32(namespace + NAMESPACE_HAS_FILETYPE) != 0,
                r32(namespace + NAMESPACE_COUNT),
                r32(row + node::SIZE),
                r64(row + node::DATA),
                r32(row + node::INODE),
                r64(row + node::PARENT),
            )
        };
    if count > MAX_NODES || inode == 0 || directory_size == 0
        || !(1024..=4096).contains(&block_size) || !block_size.is_power_of_two()
        || directory_size % block_size != 0
    {
        return 5;
    }
    let Some(parent_end) = parent.checked_add(NODE_SIZE) else {
        return 5;
    };
    if parent == 0 || parent < nodes || parent_end > nodes_end
        || (parent - nodes) % NODE_SIZE != 0
    {
        return 5;
    }
    // SAFETY: parent is a complete row inside the checked namespace node array.
    let (parent_kind, parent_inode) = unsafe {
        (
            r32(parent + node::KIND),
            r32(parent + node::INODE),
        )
    };
    if parent_kind != KIND_DIRECTORY || parent_inode == 0
        || unsafe { r32(row + node::KIND) } != KIND_DIRECTORY
    {
        return 5;
    }

    let mut platform = super::ext4_reference::NamespacePlatform;
    let scratch = super::ext4_original::Platform::scratch(&mut platform);
    if scratch == 0 || scratch & 4095 != 0
        || checked_directory_block_pointer(scratch, 0, block_size).is_none()
    {
        return 5;
    }

    let mut dot_count = 0u32;
    let mut directory_offset = 0u32;
    while directory_offset < directory_size {
        let page = if data != 0 {
            let Some(page) = checked_directory_block_pointer(data, u64::from(directory_offset), block_size) else {
                return 5;
            };
            page
        } else {
            let block = directory_offset / block_size;
            // SAFETY: original::directory_block checks the inode, logical block,
            // callback and complete record chain before returning the scratch page.
            let status = unsafe {
                super::ext4_original::directory_block(
                    namespace,
                    row,
                    block,
                    scratch,
                    0,
                    &mut platform,
                )
            };
            if status != super::ext4_original::BLOCK_VALID {
                return 5;
            }
            scratch
        };

        // SAFETY: backed directories provide the complete block at data+offset;
        // original-directory reads have just populated the complete scratch block.
        let bytes = unsafe {
            core::slice::from_raw_parts(page as *const u8, block_size as usize)
        };
        if data != 0
            && super::ext4_directory::validate(
                bytes,
                block_size,
                inode_count,
                has_filetype,
                0,
            ) != super::ext4_directory::DIRECTORY_VALID
        {
            return 5;
        }

        let mut local = 0usize;
        while local < block_size as usize {
            let Some(header_end) = local.checked_add(8) else {
                return 5;
            };
            let Some(header) = bytes.get(local..header_end) else {
                return 5;
            };
            let child_inode = u32::from_le_bytes([
                header[0], header[1], header[2], header[3],
            ]);
            let record_length = usize::from(u16::from_le_bytes([header[4], header[5]]));
            let name_length = usize::from(header[6]);
            let child_kind = u32::from(header[7]);
            let Some(record_end) = local.checked_add(record_length) else {
                return 5;
            };
            if record_length < 8 || record_length & 3 != 0
                || record_end > block_size as usize
                || name_length > record_length.saturating_sub(8)
            {
                return 5;
            }
            let Some(name_end) = local.checked_add(8).and_then(|n| n.checked_add(name_length)) else {
                return 5;
            };
            let Some(name) = bytes.get(local + 8..name_end) else {
                return 5;
            };

            if dot_count == 0 {
                if child_kind != 0 && child_kind != KIND_DIRECTORY
                    || name_length != 1 || name.first().copied() != Some(b'.')
                    || child_inode != inode
                {
                    return 5;
                }
                dot_count = 1;
            } else if dot_count == 1 {
                if child_kind != 0 && child_kind != KIND_DIRECTORY
                    || name_length != 2 || name != b".."
                    || child_inode != parent_inode
                {
                    return 5;
                }
                dot_count = 2;
            } else if child_inode != 0 {
                if name == b"." || name == b".." {
                    return 5;
                }

                if flags & 8 != 0 {
                    // Validate-only discovery must reject a non-dot self-link.
                    if child_inode == inode {
                        return 5;
                    }
                } else {
                    // SAFETY: namespace is a checked live node table.
                    let existing = unsafe { namespace_find(namespace, child_inode) };
                    if existing != 0 {
                        // SAFETY: namespace_find returned one complete published row.
                        let (existing_kind, references) = unsafe {
                            (
                                r32(existing + node::KIND),
                                r32(existing + node::REFERENCES),
                            )
                        };
                        if existing_kind == KIND_DIRECTORY || child_kind == KIND_DIRECTORY {
                            return 5;
                        }
                        if child_kind != 0 {
                            if existing_kind == 0 {
                                // SAFETY: existing points at a published fixed row.
                                unsafe { w32(existing + node::KIND, child_kind) };
                            } else if existing_kind != child_kind {
                                return 5;
                            }
                        }
                        let Some(next_references) = references.checked_add(1) else {
                            return 5;
                        };
                        // SAFETY: existing is a published row in the validated table.
                        unsafe { w32(existing + node::REFERENCES, next_references) };
                    } else {
                        if flags & 2 != 0 {
                            if child_kind == 1 {
                                local = record_end;
                                continue;
                            }
                            if child_kind == 0 {
                                return 3;
                            }
                        }
                        if count >= MAX_NODES {
                            return 3;
                        }
                        let Some(slot_offset) = u64::from(count).checked_mul(NODE_SIZE) else {
                            return 5;
                        };
                        let Some(child_row) = nodes.checked_add(slot_offset) else {
                            return 5;
                        };
                        let Some(child_row_end) = child_row.checked_add(NODE_SIZE) else {
                            return 5;
                        };
                        if child_row_end > nodes_end {
                            return 5;
                        }
                        let Some(cookie) = u64::from(directory_offset)
                            .checked_add(u64::try_from(local).unwrap_or(u64::MAX))
                            .and_then(|value| value.checked_add(1))
                        else {
                            return 5;
                        };
                        // SAFETY: child_row is the next unused complete row slot.
                        unsafe {
                            w32(child_row + node::INODE, child_inode);
                            w64(child_row + node::PARENT, row);
                            w64(child_row + node::ENTRY_COOKIE, cookie);
                            w32(child_row + node::KIND, child_kind);
                            w32(child_row + node::REFERENCES, 1);
                            w32(namespace + NAMESPACE_COUNT, count + 1);
                        }
                        count += 1;
                    }
                }
            }
            local = record_end;
        }

        let Some(next_offset) = directory_offset.checked_add(block_size) else {
            return 5;
        };
        directory_offset = next_offset;
    }
    if dot_count == 2 { 0 } else { 5 }
}

/// Validate a directory and queue its child metadata rows.
///
/// flags bit 1 skips regular files and rejects unknown file types when lazy
/// materialization is active. flags bit 3 validates only and never queues or
/// increments child references.
///
/// # Safety
/// namespace and row are live writable ext4 ABI records; the BSP serializes
/// namespace mutation and original-directory I/O.
#[no_mangle]
pub unsafe extern "sysv64" fn ext4_namespace_queue(
    namespace: u64,
    row: u64,
    flags: u32,
) -> u32 {
    // SAFETY: forwarded live namespace/row contract.
    unsafe { namespace_queue_inner(namespace, row, flags) }
}

#[cfg(not(test))]
unsafe fn discover_row_impl(namespace: u64, requested_parent: u64, inode: u32, kind: u32) -> u64 {
    if namespace == 0 || namespace & 7 != 0 || requested_parent == 0
        || !matches!(kind, 1 | KIND_DIRECTORY | KIND_SYMLINK)
    {
        return 0;
    }
    let Some(namespace_end) = namespace.checked_add(NAMESPACE_BYTES) else {
        return 0;
    };
    let Some(nodes) = namespace.checked_add(NAMESPACE_NODES) else {
        return 0;
    };
    let Some(nodes_bytes) = u64::from(MAX_NODES).checked_mul(NODE_SIZE) else {
        return 0;
    };
    let Some(nodes_end) = nodes.checked_add(nodes_bytes) else {
        return 0;
    };
    let Some(parent_end) = requested_parent.checked_add(NODE_SIZE) else {
        return 0;
    };
    if nodes_end > namespace_end || requested_parent < nodes || parent_end > nodes_end
        || (requested_parent - nodes) % NODE_SIZE != 0
    {
        return 0;
    }

    // SAFETY: header and parent row are within the checked namespace extent.
    let (inode_count, high_water, parent_kind, read_callback) = unsafe {
        (
            r32(namespace + NAMESPACE_INODE_COUNT),
            r32(namespace + NAMESPACE_COUNT),
            r32(requested_parent + node::KIND),
            r64(namespace + NAMESPACE_READ_INODE),
        )
    };
    if inode == 0 || inode > inode_count || high_water > MAX_NODES
        || parent_kind != KIND_DIRECTORY || read_callback == 0
    {
        return 0;
    }

    // Keep the original idempotent discovery behavior.
    // SAFETY: namespace contains a bounded high-water node array.
    let existing = unsafe { namespace_find(namespace, inode) };
    if existing != 0 {
        return existing;
    }

    let mut slot = u64::from(high_water);
    let mut index = 0u64;
    while index < u64::from(high_water) {
        let Some(displacement) = index.checked_mul(NODE_SIZE) else {
            return 0;
        };
        let Some(row) = nodes.checked_add(displacement) else {
            return 0;
        };
        // SAFETY: row is a complete slot in the checked high-water prefix.
        if unsafe { r32(row + node::INODE) } == 0 {
            slot = index;
            break;
        }
        index += 1;
    }
    if slot >= u64::from(MAX_NODES) {
        return 0;
    }
    let Some(slot_offset) = slot.checked_mul(NODE_SIZE) else {
        return 0;
    };
    let Some(new_row) = nodes.checked_add(slot_offset) else {
        return 0;
    };
    if new_row.checked_add(NODE_SIZE).is_none() {
        return 0;
    }

    // Scan all currently published directories. First match supplies the
    // canonical parent/cookie; the requested parent must also contain inode.
    let mut references = 0u32;
    let mut canonical_cookie = 0u64;
    let mut canonical_parent = 0u64;
    let mut in_requested_parent = false;
    index = 0;
    while index < u64::from(high_water) {
        let Some(displacement) = index.checked_mul(NODE_SIZE) else {
            return 0;
        };
        let Some(directory) = nodes.checked_add(displacement) else {
            return 0;
        };
        // SAFETY: directory is a complete slot in the checked high-water prefix.
        if unsafe { r32(directory + node::KIND) } == KIND_DIRECTORY {
            // SAFETY: scanner validates RAM-backed and original directory blocks;
            // any malformed data or failed I/O is a conservative discovery failure.
            let scan = unsafe {
                super::ext4_reference::directory_reference_scan(
                    namespace,
                    directory,
                    inode,
                    kind,
                )
            };
            let (count, first_cookie) = match scan {
                Ok(value) => value,
                Err(()) => return 0,
            };
            let Some(total) = references.checked_add(count) else {
                return 0;
            };
            references = total;
            if count != 0 {
                if canonical_cookie == 0 {
                    canonical_cookie = first_cookie;
                    canonical_parent = directory;
                }
                if directory == requested_parent {
                    in_requested_parent = true;
                }
            }
        }
        index += 1;
    }

    if !in_requested_parent || canonical_cookie == 0 || canonical_parent == 0
        || (kind == KIND_DIRECTORY && references != 1)
    {
        return 0;
    }

    // SAFETY: the namespace published this SysV64 inode-reader callback.
    let mut platform = super::ext4_reference::NamespacePlatform;
    let record = super::ext4_original::Platform::read_inode(
        &mut platform,
        read_callback,
        inode,
    );
    if record == 0 {
        return 0;
    }
    // SAFETY: namespace header is within the validated fixed-size namespace.
    let inode_size = unsafe { r32(namespace + NAMESPACE_INODE_SIZE) };
    if inode_size < 128 || record.checked_add(u64::from(inode_size)).is_none() {
        return 0;
    }
    // SAFETY: the complete minimum inode header was checked above.
    let actual_kind = match unsafe { r16(record + INODE_MODE) } & S_IFMT {
        S_IFREG => 1,
        S_IFDIR => KIND_DIRECTORY,
        S_IFLNK => KIND_SYMLINK,
        _ => return 0,
    };
    if actual_kind != kind {
        return 0;
    }

    // Publish only after every metadata and content check has succeeded.
    // SAFETY: new_row is an unpublished complete slot within the namespace.
    unsafe {
        core::ptr::write_bytes(new_row as *mut u8, 0, NODE_SIZE as usize);
        w32(new_row + node::INODE, inode);
        w64(new_row + node::ENTRY_COOKIE, canonical_cookie);
        w64(new_row + node::PARENT, canonical_parent);
        w32(new_row + node::REFERENCES, references);
        w32(new_row + node::KIND, kind);
    }
    // SAFETY: the decoder checks and writes only the row and timestamp slot
    // identified by this complete namespace/row pair.
    if unsafe { ext4_decode_row_metadata(namespace, new_row, record) } != 0 {
        // SAFETY: clear the still-unpublished row and its fixed timestamp slot.
        let _ = unsafe { clear_reclaim_slot(namespace, new_row, slot) };
        return 0;
    }

    if kind != KIND_DIRECTORY {
        // Keep global i_links_count so references in evicted directories
        // remain accounted for when this row is considered for reclamation.
        // SAFETY: decoder just populated the fixed row.
        let links = unsafe { r32(new_row + node::NLINK) };
        if references > links {
            // SAFETY: this row has not yet been published.
            let _ = unsafe { clear_reclaim_slot(namespace, new_row, slot) };
            return 0;
        }
        // SAFETY: new_row remains unpublished until the final count update.
        unsafe { w32(new_row + node::REFERENCES, links) };

        if kind == KIND_SYMLINK {
            let scratch = super::ext4_original::Platform::scratch(&mut platform);
            if scratch == 0 || scratch & 4095 != 0 {
                // SAFETY: clear the invalid, unpublished row.
                let _ = unsafe { clear_reclaim_slot(namespace, new_row, slot) };
                return 0;
            }
            // SAFETY: row is complete and the namespace callbacks remain live.
            if unsafe {
                super::ext4_original::symlink_target(namespace, new_row, scratch, &mut platform)
            } != super::ext4_original::SYMLINK_VALID
            {
                // SAFETY: clear the failed symlink row before returning.
                let _ = unsafe { clear_reclaim_slot(namespace, new_row, slot) };
                return 0;
            }
        }
    } else {
        // The legacy queue helper performs exact dot/dotdot and child-record
        // validation with flag 8, without publishing any descendants.
        // SAFETY: new_row is a complete unpublished row; flag 8 is validate-only.
        if unsafe { ext4_namespace_queue(namespace, new_row, 8) } != 0 {
            // SAFETY: clear the failed directory row and timestamp slot.
            let _ = unsafe { clear_reclaim_slot(namespace, new_row, slot) };
            return 0;
        }
    }

    if slot == u64::from(high_water) {
        let Some(next_count) = high_water.checked_add(1) else {
            // SAFETY: row is still unpublished if count arithmetic fails.
            let _ = unsafe { clear_reclaim_slot(namespace, new_row, slot) };
            return 0;
        };
        // SAFETY: count is inside the checked namespace header.
        unsafe { w32(namespace + NAMESPACE_COUNT, next_count) };
    }
    row_taken();
    // SAFETY: the slot is one of the complete table and now holds the row,
    // which nobody has mapped yet.
    unsafe {
        kernel_symbol_pointer!(EXT4_SHARED_MAPPING_PINS, *mut u8).add(slot as usize).write_volatile(0);
        super::ext4_writeback::forget_size(slot as usize);
    }
    new_row
}

/// Rust replacement for ext4_discover_regular_row (RDI=namespace, RSI=parent, EDX=inode).
#[cfg(not(test))]
#[no_mangle]
pub unsafe extern "sysv64" fn ext4_discover_regular_row(
    namespace: u64,
    parent: u64,
    inode: u32,
) -> u64 {
    // SAFETY: caller supplies a live namespace and containing directory row.
    unsafe { discover_row_impl(namespace, parent, inode, 1) }
}

/// Rust replacement for ext4_discover_directory_row (RDI=namespace, RSI=parent, EDX=inode).
#[cfg(not(test))]
#[no_mangle]
pub unsafe extern "sysv64" fn ext4_discover_directory_row(
    namespace: u64,
    parent: u64,
    inode: u32,
) -> u64 {
    // SAFETY: caller supplies a live namespace and containing directory row.
    unsafe { discover_row_impl(namespace, parent, inode, KIND_DIRECTORY) }
}

/// Rust replacement for ext4_discover_symlink_row (RDI=namespace, RSI=parent, EDX=inode).
#[cfg(not(test))]
#[no_mangle]
pub unsafe extern "sysv64" fn ext4_discover_symlink_row(
    namespace: u64,
    parent: u64,
    inode: u32,
) -> u64 {
    // SAFETY: caller supplies a live namespace and containing directory row.
    unsafe { discover_row_impl(namespace, parent, inode, KIND_SYMLINK) }
}

/// Host static-archive link anchor: the NASM object references row helpers,
/// while Python calls the mount builders through ctypes. The direct calls keep
/// the builder code-generation unit reachable when that archive is linked
/// without --whole-archive. This is host-only and emits no kernel relocation.
#[cfg(all(not(test), not(target_os = "none")))]
#[no_mangle]
#[inline(never)]
#[inline(never)]
pub unsafe extern "sysv64" fn ext4_namespace_builder_host_link_anchor(
    namespace: u64,
    selector: u32,
) -> u32 {
    match selector {
        0 => unsafe { super::ext4_lookup::ext4_namespace_lookup(namespace, 0, 0, 0, 0, 0, 0) },
        _ => 1,
    }
}
/// The first published row for `inode`, or zero.
///
/// # Safety
/// `namespace` is a live `EXT4_NAMESPACE`.
pub unsafe fn namespace_find(namespace: u64, inode: u32) -> u64 {
    #[cfg(all(not(test), not(target_os = "none")))]
    // SAFETY: maximum selector takes the anchor's no-op arm; this ensures
    // assembly-linked host row queries retain every Rust mount-builder export.
    unsafe { ext4_namespace_builder_host_link_anchor(0, u32::MAX); }
    if inode == 0 {
        return 0;
    }
    // SAFETY: live namespace; rows are bounded by `MAX_NODES`.
    unsafe {
        let count = r32(namespace + NAMESPACE_COUNT);
        if count > MAX_NODES {
            return 0;
        }
        (0..u64::from(count))
            .map(|index| namespace + NAMESPACE_NODES + index * NODE_SIZE)
            .find(|&row| r32(row + node::INODE) == inode)
            .unwrap_or(0)
    }
}

/// The row's canonical directory record inside its parent's backing bytes,
/// or zero when the cookie, parent, or record does not check out.
///
/// # Safety
/// `row` is a live row; a nonzero parent is a live row whose nonzero data
/// pointer backs `size` bytes.
pub unsafe fn canonical_entry(row: u64) -> u64 {
    // SAFETY: forwarded caller contract.
    unsafe { canonical_checked(row) }.unwrap_or(0)
}

unsafe fn canonical_checked(row: u64) -> Option<u64> {
    // SAFETY: see `canonical_entry`; the record is read only after the
    // offset is proven at least 8 bytes inside the parent's backing.
    unsafe {
        let offset = r64(row + node::ENTRY_COOKIE).checked_sub(1)?;
        (offset & 3 == 0).then_some(())?;
        let parent = r64(row + node::PARENT);
        (parent != 0 && r32(parent + node::KIND) == KIND_DIRECTORY).then_some(())?;
        let available = u64::from(r32(parent + node::SIZE)).checked_sub(offset)?;
        (available >= 8).then_some(())?;
        let data = r64(parent + node::DATA);
        (data != 0).then_some(())?;
        let record = data.checked_add(offset)?;
        let inode = r32(row + node::INODE);
        (inode != 0 && r32(record) == inode).then_some(())?;
        let record_length = u64::from(r16(record + 4));
        (record_length >= 8 && record_length & 3 == 0 && record_length <= available).then_some(())?;
        let name_length = u64::from(r8(record + 6));
        (name_length != 0 && name_length <= record_length - 8).then_some(record)
    }
}

/// A symlink target read from disk is usable when it has no NUL within the
/// row's size and matches the row's cached copy, if there is one.
///
/// # Safety
/// A nonzero `row` is a live row; a nonzero `target` has `size` readable
/// bytes, as does the row's nonzero data pointer.
pub unsafe fn symlink_target_valid(row: u64, target: u64) -> bool {
    if row == 0 || target == 0 {
        return false;
    }
    // SAFETY: forwarded caller contract.
    unsafe {
        if r32(row + node::KIND) != KIND_SYMLINK {
            return false;
        }
        let size = r32(row + node::SIZE);
        if size == 0 || size >= SYMLINK_MAX {
            return false;
        }
        let length = u64::from(size);
        if (0..length).any(|offset| r8(target + offset) == 0) {
            return false;
        }
        let cached = r64(row + node::DATA);
        cached == 0 || (0..length).all(|offset| r8(cached + offset) == r8(target + offset))
    }
}

#[cfg(not(test))]
mod kernel {
    use super::{canonical_entry, namespace_find, symlink_target_valid};
    use core::arch::naked_asm;

    extern "sysv64" fn find_body(namespace: u64, inode: u32) -> u64 {
        // SAFETY: callers pass the published namespace.
        unsafe { namespace_find(namespace, inode) }
    }
    extern "sysv64" fn canonical_body(row: u64) -> u64 {
        // SAFETY: callers pass a live row.
        unsafe { canonical_entry(row) }
    }
    extern "sysv64" fn symlink_body(row: u64, target: u64) -> u64 {
        // SAFETY: callers pass a live row and its target buffer.
        u64::from(unsafe { symlink_target_valid(row, target) })
    }

    macro_rules! preserving_shim {
        ($body:ident) => {
            naked_asm!(
                "push rcx", "push rdx", "push rsi", "push rdi",
                "push r8", "push r9", "push r10", "push r11",
                "sub rsp, 8",
                "call {body}",
                "add rsp, 8",
                "pop r11", "pop r10", "pop r9", "pop r8",
                "pop rdi", "pop rsi", "pop rdx", "pop rcx",
                "ret",
                body = sym $body,
            )
        };
    }

    /// `ext4_namespace_find(RDI=namespace, ESI=inode) -> RAX=row|0`.
    #[no_mangle]
    #[unsafe(naked)]
    pub extern "sysv64" fn ext4_namespace_find() {
        preserving_shim!(find_body)
    }

    /// `ext4_canonical_entry(RDI=row) -> RAX=record|0`.
    #[no_mangle]
    #[unsafe(naked)]
    pub extern "sysv64" fn ext4_canonical_entry() {
        preserving_shim!(canonical_body)
    }

    /// `ext4_symlink_metadata_target_valid(RDI=row, RSI=target) -> EAX=1|0`.
    #[no_mangle]
    #[unsafe(naked)]
    pub extern "sysv64" fn ext4_symlink_metadata_target_valid() {
        preserving_shim!(symlink_body)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    fn row(inode: u32, kind: u32, size: u32, data: u64, parent: u64, cookie: u64) -> [u64; 8] {
        let mut r = [0u64; 8];
        r[0] = u64::from(inode);
        r[2] = u64::from(size) << 32;
        r[4] = data;
        r[5] = parent;
        r[6] = cookie;
        r[7] = u64::from(kind);
        r
    }
    fn addr(slot: &[u64]) -> u64 {
        slot.as_ptr() as u64
    }

    fn put16(bytes: &mut [u8], offset: usize, value: u16) {
        bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
    }

    fn put32(bytes: &mut [u8], offset: usize, value: u32) {
        bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn metadata_fixture() -> (Vec<u8>, Vec<u8>) {
        let mut namespace = std::vec![0u8; NAMESPACE_BYTES as usize];
        let mut record = std::vec![0u8; 256];
        put32(&mut namespace, NAMESPACE_BLOCK_SIZE as usize, 4096);
        put32(&mut namespace, NAMESPACE_RO_COMPAT as usize, 0);
        put32(&mut namespace, NAMESPACE_INODE_SIZE as usize, 256);
        let row = NAMESPACE_NODES as usize;
        put32(&mut namespace, row + node::KIND as usize, 1);
        put32(&mut namespace, row + node::REFERENCES as usize, 2);

        put16(&mut record, INODE_MODE as usize, S_IFREG | 0o644);
        put16(&mut record, INODE_UID_LO as usize, 0x1234);
        put16(&mut record, INODE_UID_HI as usize, 1);
        put16(&mut record, INODE_GID_LO as usize, 0x4321);
        put16(&mut record, INODE_GID_HI as usize, 2);
        put16(&mut record, INODE_LINKS as usize, 3);
        put32(&mut record, INODE_SIZE_LO as usize, 4097);
        put32(&mut record, INODE_BLOCKS_LO as usize, 9);
        put16(&mut record, INODE_BLOCKS_HI as usize, 1);
        put16(&mut record, INODE_EXTRA_ISIZE as usize, 32);
        put32(&mut record, INODE_ATIME as usize, (-3i32) as u32);
        put32(&mut record, INODE_MTIME as usize, 10);
        put32(&mut record, INODE_CTIME as usize, (-8i32) as u32);
        put32(&mut record, INODE_ATIME_EXTRA as usize, (999_999_999u32 << 2) | 2);
        put32(&mut record, INODE_MTIME_EXTRA as usize, (12_345_678u32 << 2) | 1);
        put32(&mut record, INODE_CTIME_EXTRA as usize, (500_000_000u32 << 2) | 3);
        (namespace, record)
    }

    #[test]
    fn metadata_decoder_combines_owner_block_and_extended_timestamp_fields() {
        let (mut namespace, record) = metadata_fixture();
        let ns = namespace.as_mut_ptr() as u64;
        let row = ns + NAMESPACE_NODES;
        let record = record.as_ptr() as u64;

        // SAFETY: namespace, its row and the complete 256-byte inode record are live.
        assert_eq!(unsafe { ext4_decode_row_metadata(ns, row, record) }, 0);
        // SAFETY: the decoder populated this fixed row and its parallel timestamp slot.
        unsafe {
            assert_eq!(r32(row + node::MODE), u32::from(S_IFREG | 0o644));
            assert_eq!(r32(row + node::UID), 0x0001_1234);
            assert_eq!(r32(row + node::GID), 0x0002_4321);
            assert_eq!(r32(row + node::NLINK), 3);
            assert_eq!(r32(row + node::SIZE), 4097);
            assert_eq!(r64(row + node::BLOCKS), (1u64 << 32) | 9);
            let times = ns + NAMESPACE_TIMES;
            assert_eq!(r64(times) as i64, -3i64 + (2i64 << 32));
            assert_eq!(r64(times + 8), 999_999_999);
            assert_eq!(r64(times + 16) as i64, 10i64 + (1i64 << 32));
            assert_eq!(r64(times + 24), 12_345_678);
            assert_eq!(r64(times + 32) as i64, -8i64 + (3i64 << 32));
            assert_eq!(r64(times + 40), 500_000_000);
        }
    }

    #[test]
    fn metadata_decoder_enforces_directory_links_huge_file_feature_and_size_limit() {
        let (mut namespace, mut record) = metadata_fixture();
        let ns = namespace.as_mut_ptr() as u64;
        let row = ns + NAMESPACE_NODES;
        let record_address = record.as_mut_ptr() as u64;

        put32(&mut namespace, (NAMESPACE_NODES + node::KIND) as usize, KIND_DIRECTORY);
        put32(&mut namespace, (NAMESPACE_NODES + node::REFERENCES) as usize, 2);
        put16(&mut record, INODE_MODE as usize, S_IFDIR | 0o755);
        // SAFETY: test buffers satisfy the full namespace and inode extents.
        assert_eq!(unsafe { ext4_decode_row_metadata(ns, row, record_address) }, 5);

        put32(&mut namespace, (NAMESPACE_NODES + node::KIND) as usize, 1);
        put32(&mut namespace, (NAMESPACE_NODES + node::REFERENCES) as usize, 2);
        put16(&mut record, INODE_MODE as usize, S_IFREG | 0o644);
        put32(&mut record, INODE_FLAGS as usize, EXT4_INODE_HUGE_FILE_FL);
        put32(&mut record, INODE_BLOCKS_LO as usize, 3);
        put16(&mut record, INODE_BLOCKS_HI as usize, 0);
        // Huge-file inodes require the filesystem feature.
        // SAFETY: test buffers remain live and unchanged in extent.
        assert_eq!(unsafe { ext4_decode_row_metadata(ns, row, record_address) }, 2);
        put32(&mut namespace, NAMESPACE_RO_COMPAT as usize, EXT4_FEATURE_RO_COMPAT_HUGE_FILE);
        // SAFETY: feature and inode flags now agree.
        assert_eq!(unsafe { ext4_decode_row_metadata(ns, row, record_address) }, 0);
        // SAFETY: row was populated by the successful decode above.
        assert_eq!(unsafe { r64(row + node::BLOCKS) }, 24);

        put32(&mut record, INODE_FLAGS as usize, 0);
        put32(&mut record, INODE_SIZE_HI as usize, 1);
        // SAFETY: high inode sizes are rejected before publishing a row.
        assert_eq!(unsafe { ext4_decode_row_metadata(ns, row, record_address) }, 3);
    }

    #[test]
    fn metadata_decoder_rejects_bad_nanoseconds_and_row_identity_without_partial_writes() {
        let (mut namespace, mut record) = metadata_fixture();
        let ns = namespace.as_mut_ptr() as u64;
        let row = ns + NAMESPACE_NODES;
        let row_offset = NAMESPACE_NODES as usize;
        let times_offset = NAMESPACE_TIMES as usize;
        let record_address = record.as_mut_ptr() as u64;

        // Fill the unpublished row and its parallel timestamp slot with sentinels,
        // while retaining the row kind/reference inputs required for decoding.
        namespace[row_offset..row_offset + NODE_SIZE as usize].fill(0xA5);
        put32(&mut namespace, row_offset + node::KIND as usize, 1);
        put32(&mut namespace, row_offset + node::REFERENCES as usize, 2);
        namespace[times_offset..times_offset + NODE_TIMES_BYTES as usize].fill(0x5A);
        let row_before = namespace[row_offset..row_offset + NODE_SIZE as usize].to_vec();
        let times_before =
            namespace[times_offset..times_offset + NODE_TIMES_BYTES as usize].to_vec();

        put32(&mut record, INODE_ATIME_EXTRA as usize, (1_000_000_000u32 << 2) | 1);
        // SAFETY: test buffers satisfy the full namespace and inode extents.
        assert_eq!(unsafe { ext4_decode_row_metadata(ns, row, record_address) }, 2);
        assert_eq!(&namespace[row_offset..row_offset + NODE_SIZE as usize], row_before);
        assert_eq!(
            &namespace[times_offset..times_offset + NODE_TIMES_BYTES as usize],
            times_before
        );

        put32(&mut record, INODE_ATIME_EXTRA as usize, 0);
        put32(&mut namespace, row_offset + node::KIND as usize, KIND_SYMLINK);
        // SAFETY: the row's requested kind deliberately conflicts with i_mode.
        assert_eq!(unsafe { ext4_decode_row_metadata(ns, row, record_address) }, 2);
        assert_eq!(&namespace[row_offset..row_offset + NODE_SIZE as usize][..4], &row_before[..4]);
        assert_eq!(
            &namespace[times_offset..times_offset + NODE_TIMES_BYTES as usize],
            times_before
        );
    }

    fn put64(bytes: &mut [u8], offset: usize, value: u64) {
        bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
    }

    fn reclaim_fixture() -> (Vec<u8>, Vec<u8>) {
        let mut namespace = std::vec![0u8; NAMESPACE_BYTES as usize];
        let mut protected = std::vec![0u8; MAX_NODES as usize];
        let namespace_base = namespace.as_ptr() as u64;
        let root_row = namespace_base + NAMESPACE_NODES;
        let child_directory_row = root_row + NODE_SIZE;
        put32(&mut namespace, NAMESPACE_COUNT as usize, MAX_NODES);

        let row = |index: usize| NAMESPACE_NODES as usize + index * NODE_SIZE as usize;
        // Root, removable file, protected symlink child, backed file child,
        // and non-reclaimable occupied rows filling the high-water table.
        put32(&mut namespace, row(0) + node::INODE as usize, 2);
        put32(&mut namespace, row(0) + node::KIND as usize, KIND_DIRECTORY);
        put32(&mut namespace, row(0) + node::NLINK as usize, 3);
        put32(&mut namespace, row(0) + node::REFERENCES as usize, 1);
        put64(&mut namespace, row(0) + node::PARENT as usize, root_row);

        put32(&mut namespace, row(1) + node::INODE as usize, 11);
        put32(&mut namespace, row(1) + node::KIND as usize, KIND_DIRECTORY);
        put32(&mut namespace, row(1) + node::NLINK as usize, 2);
        put32(&mut namespace, row(1) + node::REFERENCES as usize, 1);
        put64(&mut namespace, row(1) + node::PARENT as usize, root_row);

        put32(&mut namespace, row(2) + node::INODE as usize, 12);
        put32(&mut namespace, row(2) + node::KIND as usize, 1);
        put32(&mut namespace, row(2) + node::NLINK as usize, 1);
        put32(&mut namespace, row(2) + node::REFERENCES as usize, 1);
        put64(&mut namespace, row(2) + node::PARENT as usize, child_directory_row);

        put32(&mut namespace, row(3) + node::INODE as usize, 13);
        put32(&mut namespace, row(3) + node::KIND as usize, KIND_SYMLINK);
        put32(&mut namespace, row(3) + node::NLINK as usize, 1);
        put32(&mut namespace, row(3) + node::REFERENCES as usize, 1);
        put64(&mut namespace, row(3) + node::PARENT as usize, child_directory_row);
        protected[3] = 1;

        put32(&mut namespace, row(4) + node::INODE as usize, 14);
        put32(&mut namespace, row(4) + node::KIND as usize, 1);
        put32(&mut namespace, row(4) + node::NLINK as usize, 1);
        put32(&mut namespace, row(4) + node::REFERENCES as usize, 1);
        put64(&mut namespace, row(4) + node::DATA as usize, 0x1000);
        put64(&mut namespace, row(4) + node::PARENT as usize, child_directory_row);

        for index in 5..MAX_NODES as usize {
            put32(&mut namespace, row(index) + node::INODE as usize, 100 + index as u32);
            put32(&mut namespace, row(index) + node::KIND as usize, 0);
        }
        (namespace, protected)
    }

    #[test]
    fn reclaim_metadata_rows_keeps_unbacked_files_with_private_mappings() {
        let (mut namespace, protected) = reclaim_fixture();
        let ns = namespace.as_mut_ptr() as u64;
        let pins = protected.as_ptr() as u64;
        let mapped_row = ns + NAMESPACE_NODES + 2 * NODE_SIZE;
        // The last name and open-description reference are gone. Only the
        // private VMA still needs this unbacked row to resolve its file bytes.
        put32(&mut namespace, (NAMESPACE_NODES + 2 * NODE_SIZE + node::NLINK) as usize, 0);
        put32(&mut namespace, (NAMESPACE_NODES + 2 * NODE_SIZE + node::REFERENCES) as usize, 0);

        // SAFETY: the fixture is a complete namespace and pin map. The injected
        // predicate models the live process VMA table for this one row.
        let free = unsafe {
            reclaim_metadata_rows_inner(ns, pins, 1, |row| row == mapped_row)
        };
        assert_eq!(free, 0);
        // SAFETY: row 2 remains a published file record while its VMA is live.
        assert_eq!(unsafe { r32(mapped_row + node::INODE) }, 12);
    }

    #[test]
    fn reclaim_asks_about_mappings_only_for_rows_that_could_go() {
        let (mut namespace, protected) = reclaim_fixture();
        let ns = namespace.as_mut_ptr() as u64;
        // Asking walks the page tables of all processes. The file whose contents
        // are in memory cannot go in any case.
        let (mut asked, mut last) = (0, 0);
        // SAFETY: the fixture is a complete namespace and pin map.
        unsafe {
            reclaim_metadata_rows_inner(ns, protected.as_ptr() as u64, 9, |row| {
                (asked, last) = (asked + 1, row);
                true
            });
        }
        assert_eq!((asked, last), (1, ns + NAMESPACE_NODES + 2 * NODE_SIZE));
    }

    #[test]
    fn reclaim_metadata_rows_keeps_protected_backed_and_parent_rows() {
        let (mut namespace, mut protected) = reclaim_fixture();
        let ns = namespace.as_mut_ptr() as u64;
        let pins = protected.as_mut_ptr() as u64;
        // Only the regular file is reclaimed: its directory parent remains
        // because the protected symlink and backed child still point to it.
        // SAFETY: fixture contains a full namespace and pin map.
        assert_eq!(unsafe { ext4_reclaim_metadata_rows(ns, pins, 2) }, 1);
        // SAFETY: inspect rows after the successful bounded reclaim call.
        unsafe {
            let rows = ns + NAMESPACE_NODES;
            assert_eq!(r32(rows + NODE_SIZE + node::INODE), 11);
            assert_eq!(r32(rows + 2 * NODE_SIZE + node::INODE), 0);
            assert_eq!(r32(rows + 3 * NODE_SIZE + node::INODE), 13);
            assert_eq!(r32(rows + 4 * NODE_SIZE + node::INODE), 14);
        }
        protected[3] = 0;
        // Release the backed child's data so the leaf directory can be freed.
        let data = (NAMESPACE_NODES as usize) + 4 * NODE_SIZE as usize + node::DATA as usize;
        put64(&mut namespace, data, 0);
        // SAFETY: namespace and pin map remain complete and disjoint.
        assert_eq!(unsafe { ext4_reclaim_regular_rows(ns, pins, 4) }, 4);
        // SAFETY: file rows and their leaf directory have been cleared.
        unsafe {
            let rows = ns + NAMESPACE_NODES;
            assert_eq!(r32(rows + NODE_SIZE + node::INODE), 0);
            assert_eq!(r32(rows + 3 * NODE_SIZE + node::INODE), 0);
            assert_eq!(r32(rows + 4 * NODE_SIZE + node::INODE), 0);
        }
    }

    #[test]
    fn find_scans_published_rows_only() {
        let mut namespace = std::vec![0u64; (NAMESPACE_NODES / 8) as usize + 8 * 4];
        let base = (NAMESPACE_NODES / 8) as usize;
        for (index, inode) in [2u64, 11, 12, 11].iter().enumerate() {
            namespace[base + index * 8] = *inode;
        }
        namespace[(NAMESPACE_COUNT / 8) as usize] = 3;
        let ns = addr(&namespace);
        // SAFETY: live test namespace.
        unsafe {
            assert_eq!(namespace_find(ns, 11), ns + NAMESPACE_NODES + NODE_SIZE);
            assert_eq!(namespace_find(ns, 99), 0);
            assert_eq!(namespace_find(ns, 0), 0);
        }
        namespace[(NAMESPACE_COUNT / 8) as usize] = u64::from(MAX_NODES) + 1;
        // SAFETY: rejected before scanning.
        assert_eq!(unsafe { namespace_find(ns, 11) }, 0);
    }

    #[test]
    fn canonical_entry_checks_cookie_parent_and_record() {
        // Directory bytes: "." (12), then inode 12 "abc" (rec_len 12 at offset 12).
        let mut bytes = std::vec![0u8; 64];
        bytes[0..4].copy_from_slice(&2u32.to_le_bytes());
        bytes[4..6].copy_from_slice(&12u16.to_le_bytes());
        bytes[6] = 1;
        bytes[12..16].copy_from_slice(&12u32.to_le_bytes());
        bytes[16..18].copy_from_slice(&12u16.to_le_bytes());
        bytes[18] = 3;
        let parent = row(2, KIND_DIRECTORY, 24, bytes.as_ptr() as u64, 0, 0);
        let check = |inode: u32, cookie: u64, parent: &[u64; 8]| {
            let child = row(inode, 1, 0, 0, addr(parent), cookie);
            // SAFETY: live test rows and backing.
            unsafe { canonical_entry(addr(&child)) }
        };
        assert_eq!(check(12, 13, &parent), bytes.as_ptr() as u64 + 12);
        assert_eq!(check(13, 13, &parent), 0, "inode mismatch");
        assert_eq!(check(12, 0, &parent), 0, "no cookie");
        assert_eq!(check(12, 15, &parent), 0, "misaligned");
        assert_eq!(check(12, 17, &parent), 0, "past the backing");
        let small = row(2, KIND_DIRECTORY, 20, bytes.as_ptr() as u64, 0, 0);
        assert_eq!(check(12, 13, &small), 0, "record longer than the backing");
        let unbacked = row(2, KIND_DIRECTORY, 24, 0, 0, 0);
        assert_eq!(check(12, 13, &unbacked), 0);
        let file = row(2, 1, 24, bytes.as_ptr() as u64, 0, 0);
        assert_eq!(check(12, 13, &file), 0);
        bytes[18] = 5;
        assert_eq!(check(12, 13, &parent), 0, "name longer than the record");
    }

    #[test]
    fn symlink_target_must_be_nul_free_and_match_the_cache() {
        let target: Vec<u8> = b"/bin/sh".to_vec();
        let cached: Vec<u8> = b"/bin/sh".to_vec();
        let other: Vec<u8> = b"/bin/ls".to_vec();
        let t = target.as_ptr() as u64;
        let link = |data: u64, size: u32, kind: u32| row(5, kind, size, data, 0, 0);
        // SAFETY: live test rows and buffers.
        unsafe {
            assert!(symlink_target_valid(addr(&link(0, 7, KIND_SYMLINK)), t));
            assert!(symlink_target_valid(addr(&link(cached.as_ptr() as u64, 7, KIND_SYMLINK)), t));
            assert!(!symlink_target_valid(addr(&link(other.as_ptr() as u64, 7, KIND_SYMLINK)), t));
            assert!(!symlink_target_valid(addr(&link(0, 0, KIND_SYMLINK)), t));
            assert!(!symlink_target_valid(addr(&link(0, 4096, KIND_SYMLINK)), t));
            assert!(!symlink_target_valid(addr(&link(0, 7, 1)), t));
            assert!(!symlink_target_valid(addr(&link(0, 7, KIND_SYMLINK)), 0));
        }
        let nul: Vec<u8> = b"/bin\0sh".to_vec();
        // SAFETY: live test row and buffer.
        assert!(!unsafe { symlink_target_valid(addr(&link(0, 7, KIND_SYMLINK)), nul.as_ptr() as u64) });
    }
}
