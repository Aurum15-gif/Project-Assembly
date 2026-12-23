//! ext4 directory block validation and streaming name lookup.
//!
//! Self-contained (no `crate::`
//! paths) so tools/rust_harness.py can also build it into the host library
//! that the Python tests drive.
//!
//! The kernel's stream callback (in `ext4_boot.rs`) expects the
//! caller's RBX (NVMe BAR0) unchanged, so the export is a naked shim that
//! hands RBX to the inner function and [`call_read_block`] restores it.

use core::arch::naked_asm;

/// The on-disk snapshot row prefix needed by the pinned-directory adapter.
#[repr(C)]
#[derive(Clone, Copy)]
struct Ext4DirectoryNodePrefix {
    inode: u32,
    mode: u32,
    uid: u32,
    gid: u32,
    nlink: u32,
    size: u32,
    blocks: u64,
    data: u64,
}

const _: () = {
    assert!(core::mem::size_of::<Ext4DirectoryNodePrefix>() == 40);
    assert!(core::mem::offset_of!(Ext4DirectoryNodePrefix, size) == 20);
    assert!(core::mem::offset_of!(Ext4DirectoryNodePrefix, data) == 32);
};

#[cfg(not(test))]
extern "C" {
    static ext4_block_size: u32;
    static ext4_inode_count: u32;
    static ext4_dirent_has_filetype: u32;
}

#[cfg(test)]
#[allow(non_upper_case_globals)]
static mut ext4_block_size: u32 = 1024;
#[cfg(test)]
#[allow(non_upper_case_globals)]
static mut ext4_inode_count: u32 = 42;
#[cfg(test)]
#[allow(non_upper_case_globals)]
static mut ext4_dirent_has_filetype: u32 = 1;

#[cfg(target_os = "none")]
macro_rules! ext4_global_pointer {
    ($symbol:ident, $ty:ty) => {{
        let address: u64;
        // SAFETY: RIP-relative LEA forms a flat-image address without a GOT relocation.
        unsafe {
            core::arch::asm!(
                "lea {}, [rip + {}]",
                out(reg) address,
                sym $symbol,
                options(nomem, nostack, preserves_flags)
            );
        }
        address as *const $ty
    }};
}

#[cfg(target_os = "none")]
#[inline]
fn ext4_block_size_pointer() -> *const u32 {
    ext4_global_pointer!(ext4_block_size, u32)
}
#[cfg(not(target_os = "none"))]
#[inline]
fn ext4_block_size_pointer() -> *const u32 {
    // SAFETY: the host harness or the test module provides this geometry word.
    unsafe { core::ptr::addr_of!(ext4_block_size) }
}

#[cfg(target_os = "none")]
#[inline]
fn ext4_inode_count_pointer() -> *const u32 {
    ext4_global_pointer!(ext4_inode_count, u32)
}
#[cfg(not(target_os = "none"))]
#[inline]
fn ext4_inode_count_pointer() -> *const u32 {
    // SAFETY: the host harness or the test module provides this geometry word.
    unsafe { core::ptr::addr_of!(ext4_inode_count) }
}

#[cfg(target_os = "none")]
#[inline]
fn ext4_dirent_filetype_pointer() -> *const u8 {
    ext4_global_pointer!(ext4_dirent_has_filetype, u8)
}
#[cfg(not(target_os = "none"))]
#[inline]
fn ext4_dirent_filetype_pointer() -> *const u8 {
    // SAFETY: the host harness or test module provides this geometry word.
    unsafe { core::ptr::addr_of!(ext4_dirent_has_filetype).cast::<u8>() }
}

/// Whether the mounted ext4 directory format stores an explicit file type.
///
/// The mount geometry is immutable while pinned directory descriptions are
/// active, so a volatile read is sufficient for the syscall serializer.
#[cfg(not(test))]
pub(crate) fn ext4_directory_has_filetype() -> bool {
    // SAFETY: the pointer resolves to the mount-owned, initialized geometry byte.
    unsafe { core::ptr::read_volatile(ext4_dirent_filetype_pointer()) != 0 }
}

/// Adapt the pinned EXT4_NODE row to the existing directory validator.
///
/// The incoming SysV ABI is RDI=absolute directory cookie, RSI=directory row.
/// EAX is 0 for a valid record boundary, 1 for malformed metadata and 2 for
/// a valid directory with an invalid cookie.
///
/// # Safety
/// row must point to a readable 40-byte EXT4_NODE prefix.
#[no_mangle]
pub unsafe extern "sysv64" fn ext4_validate_fd_directory(cookie: u64, row: *const u8) -> u32 {
    if row.is_null() {
        return 1;
    }
    // SAFETY: the caller guarantees the complete 40-byte snapshot-row prefix.
    let node = unsafe { core::ptr::read_unaligned(row.cast::<Ext4DirectoryNodePrefix>()) };
    // SAFETY: these values are initialized by the BSP ext4 mount path and are
    // read-only while user directory descriptors are validated.
    let block_size = unsafe { core::ptr::read_volatile(ext4_block_size_pointer()) };
    let inode_count = unsafe { core::ptr::read_volatile(ext4_inode_count_pointer()) };
    let has_filetype = unsafe { u32::from(core::ptr::read_volatile(ext4_dirent_filetype_pointer())) };
    // SAFETY: the caller guarantees the row's materialized data range remains
    // readable for node.size bytes while the pinned directory descriptor lives.
    unsafe {
        ext4_validate_directory(
            node.data as *const u8,
            u64::from(node.size),
            block_size,
            inode_count,
            has_filetype,
            cookie,
        )
    }
}

/// `read_block(RDI = inode, ESI = logical block, RDX = scratch) -> EAX`.
pub type ReadBlockFn = unsafe extern "sysv64" fn(*const u8, u32, *mut u8) -> i32;

/// The largest directory buffer the validator accepts.
pub const EXT4_CACHE_BYTES: u64 = 64 << 20;
const INODE_MODE: usize = 0x00;
const INODE_SIZE_LO: usize = 0x04;
const INODE_SIZE_HI: usize = 0x6C;
const S_IFMT: u16 = 0xF000;
const S_IFDIR: u16 = 0x4000;
/// Legacy (no FILETYPE feature) checksum-tail record: inode 0, rec_len 12,
/// name_len 0, file-type byte 0xDE.
const CHECKSUM_TAIL_WORD: u32 = 0xDE00_000C;

/// Directory-entry validation result codes shared with the ext4 snapshot layer.
pub const DIRECTORY_VALID: u32 = 0;
pub const DIRECTORY_MALFORMED: u32 = 1;
pub const DIRECTORY_BAD_COOKIE: u32 = 2;


fn u16_at(bytes: &[u8], offset: usize) -> u16 {
    match bytes.get(offset..offset.wrapping_add(2)) {
        Some(&[a, b]) => u16::from_le_bytes([a, b]),
        _ => 0,
    }
}

fn u32_at(bytes: &[u8], offset: usize) -> u32 {
    match bytes.get(offset..offset.wrapping_add(4)) {
        Some(&[a, b, c, d]) => u32::from_le_bytes([a, b, c, d]),
        _ => 0,
    }
}

fn block_size_valid(block_size: u32) -> bool {
    (1024..=4096).contains(&block_size) && block_size.is_power_of_two()
}

/// Validate every record chain in `cache` (one chain per block) and whether
/// `cookie` is a record offset or the end offset. Returns 0 (valid),
/// 1 (malformed) or 2 (valid directory, invalid cookie).
pub fn validate(cache: &[u8], block_size: u32, inode_count: u32, has_filetype: bool, cookie: u64) -> u32 {
    let mut status = 2;
    let valid_bytes = cache.len();
    let mut offset = 0usize;
    loop {
        if offset as u64 == cookie {
            status = 0;
        }
        if offset == valid_bytes {
            return status;
        }
        // Each block has its own record chain.
        let block_left = block_size as usize - (offset & (block_size as usize - 1));
        let available = block_left.min(valid_bytes - offset);
        if available < 8 {
            return 1;
        }
        let Some(record) = cache.get(offset..offset + available) else { return 1 };
        let inode = u32_at(record, 0);
        let record_length = usize::from(u16_at(record, 4));
        let name_length = usize::from(record.get(6).copied().unwrap_or(0));
        let high = record.get(7).copied().unwrap_or(0);
        if !has_filetype && high != 0 {
            // Without FILETYPE the high name-length byte must be zero, except
            // in the exact legacy checksum tail.
            if inode != 0 || u32_at(record, 4) != CHECKSUM_TAIL_WORD || available != 12 {
                return 1;
            }
        }
        if record_length < 8 || record_length % 4 != 0 || record_length > available {
            return 1;
        }
        if name_length + 8 > record_length {
            return 1;
        }
        if inode != 0 {
            if inode > inode_count || high > 7 || name_length == 0 {
                return 1;
            }
            let name = record.get(8..8 + name_length).unwrap_or(&[0]);
            if name.iter().any(|&byte| byte == 0 || byte == b'/') {
                return 1;
            }
        }
        offset += record_length;
    }
}

/// A view into one validated in-memory directory. Offsets remain useful
/// after a parent grows and its byte range moves within the snapshot.
pub(super) struct Record<'a> {
    pub(super) offset: usize,
    pub(super) length: usize,
    pub(super) inode: u32,
    pub(super) kind: u8,
    pub(super) name: &'a [u8],
}

/// The record at the end of a block that holds the checksum of the block. It
/// looks like a vacant one with this kind.
pub(super) const CHECKSUM_KIND: u8 = 0xDE;
pub(super) const CHECKSUM_BYTES: usize = 12;

/// Make this block empty but for the record with its checksum, which has no
/// valid value yet. Names go in the record in front of it, from `start` on.
pub(super) fn clear_names(block: &mut [u8], start: usize) {
    let end = block.len().saturating_sub(CHECKSUM_BYTES);
    if let Some(rest) = block.get_mut(start..) {
        rest.fill(0);
    }
    let length = end.saturating_sub(start) as u16;
    for (at, value) in [(start + 4, length), (end + 4, CHECKSUM_BYTES as u16)] {
        if let Some(place) = block.get_mut(at..).and_then(|rest| rest.first_chunk_mut()) {
            *place = value.to_le_bytes();
        }
    }
    if let Some(kind) = block.get_mut(end + 7) {
        *kind = CHECKSUM_KIND;
    }
}

/// Turn the blocks with the index of a directory into ordinary ones. The names
/// themselves stay where they are, and are found without an index.
pub(super) fn remove_index(bytes: &mut [u8], block_size: usize) {
    const DOTS: usize = 24;
    for (number, block) in bytes.chunks_exact_mut(block_size.max(DOTS)).enumerate() {
        if number == 0 {
            // The record of ".." covers the root of the index.
            let length = (block.len() - DOTS + 12).saturating_sub(CHECKSUM_BYTES) as u16;
            clear_names(block, DOTS);
            if let Some(place) = block.get_mut(16..18).and_then(|place| place.first_chunk_mut()) {
                *place = length.to_le_bytes();
            }
        } else if u32_at(block, 0) == 0 && usize::from(u16_at(block, 4)) == block.len() {
            clear_names(block, 0);
        }
    }
}

/// Walk a fully validated chain, including vacant records. Every access
/// stays inside the current record and even a short chain terminates.
pub(super) fn records(bytes: &[u8]) -> impl Iterator<Item = Record<'_>> {
    let mut offset = 0usize;
    core::iter::from_fn(move || {
        let tail = bytes.get(offset..)?;
        let length = usize::from(u16_at(tail, 4));
        let entry = tail.get(..length)?;
        let name = entry.get(8..8 + usize::from(*entry.get(6)?))?;
        let record = Record { offset, length, inode: u32_at(entry, 0), kind: *entry.get(7)?, name };
        offset += length;
        Some(record)
    })
}

/// The inode of the first active record named `name` in an already
/// validated directory block, if any.
fn find_in_block(block: &[u8], name: &[u8]) -> Option<u32> {
    records(block).find(|r| r.inode != 0 && r.name == name).map(|r| r.inode)
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct DirectoryStream {
    pub block_size: u32,
    pub inode_count: u32,
    pub has_filetype: u32,
    pub reserved: u32,
    /// `read_block(inode, logical_block, scratch)`: 0 on success, negative
    /// for a transfer error, positive for a mapping error.
    pub read_block: Option<ReadBlockFn>,
    pub scratch: *mut u8,
}

const _: () = assert!(core::mem::size_of::<DirectoryStream>() == 32);

pub const LOOKUP_MAPPING: i64 = -1;
pub const LOOKUP_TRANSFER: i64 = -2;
pub const LOOKUP_MALFORMED: i64 = -3;

/// Call `read` with the caller's RBX restored, as the callbacks expect.
///
/// # Safety
/// `read` must honor the stream callback contract for its arguments.
#[unsafe(naked)]
pub unsafe extern "sysv64" fn call_read_block(
    inode: *const u8,
    logical: u32,
    scratch: *mut u8,
    read: ReadBlockFn,
    rbx: u64,
) -> i32 {
    naked_asm!("push rbx", "mov rbx, r8", "call rcx", "pop rbx", "ret")
}

/// Look `name` up in the directory `inode` by reading and validating every
/// block through `stream.read_block` into the stream's scratch page.
/// Returns the first match's inode, 0 for a miss, or a negative LOOKUP_*.
/// No partial result is published: all blocks are read and validated.
///
/// # Safety
/// `inode` must be a readable 128-byte inode, `stream.scratch` a writable
/// page, and `read_block` must honor its contract.
pub unsafe fn stream_lookup(inode: &[u8], name: &[u8], stream: &DirectoryStream, rbx: u64) -> i64 {
    if name.is_empty() || name.len() > 255 {
        return LOOKUP_MAPPING;
    }
    let (Some(read_block), scratch) = (stream.read_block, stream.scratch) else { return LOOKUP_MAPPING };
    if scratch.is_null() || scratch as usize % 4096 != 0 || stream.has_filetype > 1 {
        return LOOKUP_MAPPING;
    }
    let block_size = stream.block_size;
    if !block_size_valid(block_size) {
        return LOOKUP_MAPPING;
    }
    if u16_at(inode, INODE_MODE) & S_IFMT != S_IFDIR || u32_at(inode, INODE_SIZE_HI) != 0 {
        return LOOKUP_MAPPING;
    }
    let size = u32_at(inode, INODE_SIZE_LO);
    if size == 0 || size & (block_size - 1) != 0 {
        return LOOKUP_MAPPING;
    }
    let mut found = 0u32;
    for logical in 0..size / block_size {
        // SAFETY: the caller's contract for `read_block` and `scratch`.
        let status = unsafe { call_read_block(inode.as_ptr(), logical, scratch, read_block, rbx) };
        if status < 0 {
            return LOOKUP_TRANSFER;
        }
        if status > 0 {
            return LOOKUP_MAPPING;
        }
        // SAFETY: `scratch` is a page the transfer just filled.
        let block = unsafe { core::slice::from_raw_parts(scratch, block_size as usize) };
        if validate(block, block_size, stream.inode_count, stream.has_filetype != 0, 0) != 0 {
            return LOOKUP_MALFORMED;
        }
        if found == 0 {
            found = find_in_block(block, name).unwrap_or(0);
        }
    }
    i64::from(found)
}

/// Kernel ABI (unchanged): RDI = cache, RSI = valid bytes, EDX = block size,
/// ECX = inode count, R8D = FILETYPE flag, R9 = requested byte cookie;
/// EAX = 0 valid, 1 malformed, 2 valid directory with an invalid cookie.
///
/// # Safety
/// A non-null `cache` must be readable for `valid_bytes` bytes.
#[no_mangle]
pub unsafe extern "sysv64" fn ext4_validate_directory(
    cache: *const u8,
    valid_bytes: u64,
    block_size: u32,
    inode_count: u32,
    has_filetype: u32,
    cookie: u64,
) -> u32 {
    if cache.is_null() || !block_size_valid(block_size) || valid_bytes > EXT4_CACHE_BYTES || has_filetype > 1 {
        return 1;
    }
    if (cache as usize).checked_add(valid_bytes as usize).is_none() {
        return 1;
    }
    // SAFETY: non-null, non-wrapping and readable per the caller.
    let cache = unsafe { core::slice::from_raw_parts(cache, valid_bytes as usize) };
    validate(cache, block_size, inode_count, has_filetype != 0, cookie)
}

/// Kernel ABI (unchanged): RDI = directory inode, RSI = name, EDX = name
/// length, RCX = `EXT4_DIRECTORY_STREAM*`; RAX = inode of the first match,
/// 0 for a miss, -1 geometry/mapping, -2 transfer, -3 malformed records.
///
/// # Safety
/// Non-null pointers must be valid as described for [`stream_lookup`].
#[no_mangle]
#[unsafe(naked)]
pub unsafe extern "sysv64" fn ext4_directory_stream_lookup(
    inode: *const u8,
    name: *const u8,
    name_length: u32,
    stream: *const DirectoryStream,
) -> i64 {
    naked_asm!("mov r8, rbx", "jmp {entry}", entry = sym stream_lookup_entry)
}

unsafe extern "sysv64" fn stream_lookup_entry(
    inode: *const u8,
    name: *const u8,
    name_length: u32,
    stream: *const DirectoryStream,
    rbx: u64,
) -> i64 {
    if inode.is_null() || name.is_null() || stream.is_null() || name_length == 0 || name_length > 255 {
        return LOOKUP_MAPPING;
    }
    // SAFETY: non-null pointers to a 128-byte inode, the name and the stream.
    unsafe {
        let inode = core::slice::from_raw_parts(inode, 128);
        let name = core::slice::from_raw_parts(name, name_length as usize);
        stream_lookup(inode, name, &*stream, rbx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(inode: u32, length: u16, name: &[u8], kind: u8) -> Vec<u8> {
        let mut r = Vec::new();
        r.extend_from_slice(&inode.to_le_bytes());
        r.extend_from_slice(&length.to_le_bytes());
        r.push(name.len() as u8);
        r.push(kind);
        r.extend_from_slice(name);
        r.resize(usize::from(length), 0);
        r
    }

    #[test]
    fn block_chain_with_checksum_tail() {
        let mut block = record(42, 1012, b"x", 0);
        block.extend(record(0, 12, b"", 0xDE));
        for typed in [false, true] {
            assert_eq!(validate(&block, 1024, 42, typed, 0), 0);
            assert_eq!(validate(&block, 1024, 42, typed, 1012), 0);
            assert_eq!(validate(&block, 1024, 42, typed, 1024), 0);
            assert_eq!(validate(&block, 1024, 42, typed, 1), 2);
        }
        assert_eq!(validate(&block, 1024, 41, true, 0), 1, "inode above count");
    }

    #[test]
    fn malformed_records() {
        for bad in [
            record(1, 7, b"", 0),
            record(1, 10, b"x", 0),
            record(1, 12, b"", 1),
            record(1, 12, b"/", 1),
            record(1, 12, b"\0", 1),
            record(1, 12, b"x", 8),
        ] {
            let mut block = bad.clone();
            block.resize(1024, 0);
            if bad.len() >= 8 {
                // Keep the rest of the block a single deleted record.
                let length = bad.len();
                block[length..length + 2].copy_from_slice(&0u32.to_le_bytes()[..2]);
            }
            assert_eq!(validate(&block, 1024, 42, true, 0), 1, "{bad:?}");
        }
        // A record may not run past its block, even into the next one.
        let mut two = record(1, 1028, b"x", 1);
        two.resize(2048, 0);
        assert_eq!(validate(&two, 1024, 42, true, 0), 1);
    }

    #[test]
    fn ffi_entry_guards() {
        // SAFETY: null and empty inputs are rejected or read nothing.
        unsafe {
            assert_eq!(ext4_validate_directory(core::ptr::null(), 0, 1024, 0, 0, 0), 1);
            let empty = [0u8; 1];
            for (block, expected) in [(1024, 0), (2048, 0), (4096, 0), (512, 1), (1536, 1), (8192, 1)] {
                assert_eq!(ext4_validate_directory(empty.as_ptr(), 0, block, 0, 1, 0), expected);
            }
            assert_eq!(ext4_validate_directory(empty.as_ptr(), 0, 4096, 0, 2, 0), 1);
            assert_eq!(ext4_validate_directory(empty.as_ptr(), EXT4_CACHE_BYTES + 1, 4096, 0, 1, 0), 1);
            assert_eq!(ext4_validate_directory(empty.as_ptr(), 0, 4096, 0, 1, 1 << 32), 2);
            let largest = record(0, 4096, b"", 0).repeat(EXT4_CACHE_BYTES as usize / 4096);
            assert_eq!(ext4_validate_directory(largest.as_ptr(), EXT4_CACHE_BYTES, 4096, 0, 1, EXT4_CACHE_BYTES), 0);
        }
    }

    #[test]
    fn pinned_directory_adapter_reads_row_and_boot_geometry() {
        let mut block = record(42, 1012, b"x", 0);
        block.extend(record(0, 12, b"", 0xDE));
        let node = Ext4DirectoryNodePrefix {
            inode: 2,
            mode: 0x41ed,
            uid: 0,
            gid: 0,
            nlink: 2,
            size: block.len() as u32,
            blocks: 1,
            data: block.as_ptr() as u64,
        };
        // SAFETY: this unit test owns the geometry words and the byte buffer
        // backing the row pointer for the duration of each validator call.
        unsafe {
            core::ptr::write_volatile(core::ptr::addr_of_mut!(ext4_block_size), 1024);
            core::ptr::write_volatile(core::ptr::addr_of_mut!(ext4_inode_count), 42);
            core::ptr::write_volatile(core::ptr::addr_of_mut!(ext4_dirent_has_filetype), 1);
            let row = core::ptr::addr_of!(node).cast::<u8>();
            assert_eq!(ext4_validate_fd_directory(0, row), 0);
            assert_eq!(ext4_validate_fd_directory(1012, row), 0);
            assert_eq!(ext4_validate_fd_directory(1024, row), 0);
            assert_eq!(ext4_validate_fd_directory(1, row), 2);
            core::ptr::write_volatile(core::ptr::addr_of_mut!(ext4_inode_count), 41);
            assert_eq!(ext4_validate_fd_directory(0, row), 1);
        }
    }

    #[test]
    fn find_first_active_match() {
        let mut block = record(0, 12, b"x", 1);
        block.extend(record(7, 12, b"x", 1));
        block.extend(record(9, 1000, b"x", 1));
        assert_eq!(find_in_block(&block, b"x"), Some(7));
        assert_eq!(find_in_block(&block, b"y"), None);
    }

    #[test]
    fn a_used_record_needs_a_known_inode_and_type() {
        for (inode, count) in [
            (0, 0), (1, 0), (1, 1), (0x7FFF_FFFF, 0x8000_0000), (0x8000_0000, 0x7FFF_FFFF),
            (0x8000_0000, 0x8000_0000), (u32::MAX, u32::MAX - 1), (u32::MAX, u32::MAX),
        ] {
            for kind in 0..=255 {
                let data = record(inode, 12, b"x", kind);
                let known = inode <= count;
                // Without types on the disk, the byte is the high half of the name's length.
                assert_eq!(validate(&data, 1024, count, true, 0), u32::from(inode != 0 && !(known && kind <= 7)));
                assert_eq!(validate(&data, 1024, count, false, 0), u32::from(!(known && kind == 0)));
            }
        }
        // Only a deleted record may have no name or the checksum's mark.
        for (name, kind) in [(&b""[..], 0), (b"\0", 0), (b"/", 0), (b"", 0xDE)] {
            assert_eq!(validate(&record(0, 12, name, kind), 1024, 42, false, 0), 0);
            assert_eq!(validate(&record(1, 12, name, kind), 1024, 42, false, 0), 1);
        }
    }

    #[test]
    fn incomplete_records_and_positions_between_records() {
        for length in 1..8 {
            let mut data = record(0, 8, b"", 0);
            data.resize(8 + length, 0);
            for cookie in [0, 8, 8 + length as u64] {
                assert_eq!(validate(&data, 1024, 42, true, cookie), 1);
            }
        }
        // The smallest records, up to the last one.
        let good = record(0, 8, b"", 0).repeat(4096 / 8 * 16);
        let mut bad = good.clone();
        let size = good.len();
        bad[size - 8..].fill(0);
        for block in [1024, 2048, 4096] {
            for (cookie, expected) in [
                (0, 0), (4, 2), (size as u64 - 8, 0), (size as u64, 0), (size as u64 + 1, 2), ((1 << 32) + 8, 2),
            ] {
                assert_eq!(validate(&good, block, 0, true, cookie), expected);
                assert_eq!(validate(&bad, block, 0, true, cookie), 1);
            }
        }
    }

    #[test]
    fn a_damaged_later_block_condemns_the_directory() {
        for size in [1024u16, 2048, 4096] {
            let mut block = record(42, size - 12, b"x", 0);
            block.extend(record(0, 12, b"", 0xDE));
            let data = block.repeat(17);
            let (block, end) = (u64::from(size), data.len() as u64);
            for typed in [false, true] {
                for (cookie, expected) in [
                    (0, 0), (block - 12, 0), (block, 0), (end - 12, 0), (end, 0),
                    (1, 2), (block + 12, 2), (end - block + 1, 2), (end + 1, 2), (1 << 32, 2),
                ] {
                    assert_eq!(validate(&data, u32::from(size), 42, typed, cookie), expected, "{size} {cookie}");
                }
                let mut damaged = data.clone();
                damaged[(end - block) as usize + 4..][..2].fill(0);
                assert_eq!(validate(&damaged, u32::from(size), 42, typed, 0), 1);
            }
        }
        // Each field of a record in the second block.
        let data = record(1, 1024, b"x", 1).repeat(2);
        assert_eq!(validate(&data, 1024, 42, true, 0), 0);
        assert_eq!(validate(&data, 1024, 42, false, 0), 1);
        for (offset, value) in [(1024, 43), (1029, 0), (1030, 0), (1031, 8), (1032, 0), (1032, b'/'), (5, 8)] {
            let mut damaged = data.clone();
            damaged[offset] = value;
            assert_eq!(validate(&damaged, 1024, 42, true, 0), 1, "{offset} {value}");
        }
    }

    thread_local! {
        /// The directory's blocks (`Err` is what the read returns), and the blocks read.
        static BLOCKS: std::cell::RefCell<(Vec<Result<Vec<u8>, i32>>, Vec<u32>)> = Default::default();
    }

    unsafe extern "sysv64" fn read_block(_inode: *const u8, logical: u32, scratch: *mut u8) -> i32 {
        BLOCKS.with(|blocks| {
            let (blocks, read) = &mut *blocks.borrow_mut();
            read.push(logical);
            match &blocks[logical as usize] {
                Ok(data) => {
                    // SAFETY: the scratch page is as large as the largest block.
                    unsafe { core::ptr::copy_nonoverlapping(data.as_ptr(), scratch, data.len()) };
                    0
                }
                Err(status) => *status,
            }
        })
    }

    #[test]
    fn a_name_is_searched_in_every_block() {
        #[repr(align(4096))]
        struct Page([u8; 4096]);
        let mut page = Box::new(Page([0; 4096]));
        for size in [1024u16, 2048, 4096] {
            for typed in [0, 1] {
                let block = |inode, name: &[u8]| Ok(record(inode, size, name, typed));
                let set = |index: usize, block| BLOCKS.with(|blocks| blocks.borrow_mut().0[index] = block);
                BLOCKS.with(|blocks| blocks.borrow_mut().0 = vec![block(2, b"other"); 20]);
                set(18, block(u32::MAX, b"target"));
                let stream = DirectoryStream {
                    block_size: u32::from(size),
                    inode_count: u32::MAX,
                    has_filetype: u32::from(typed),
                    reserved: 0,
                    read_block: Some(read_block),
                    scratch: page.0.as_mut_ptr(),
                };
                let mut inode = [0u8; 128];
                inode[..2].copy_from_slice(&0x41EDu16.to_le_bytes());
                let mut find = |name: &[u8], missing_bytes: u32| {
                    inode[4..8].copy_from_slice(&(u32::from(size) * 20 - missing_bytes).to_le_bytes());
                    BLOCKS.with(|blocks| blocks.borrow_mut().1.clear());
                    // SAFETY: the inode, the name and the stream are valid.
                    let found = unsafe {
                        ext4_directory_stream_lookup(inode.as_ptr(), name.as_ptr(), name.len() as u32, &stream)
                    };
                    (found, BLOCKS.with(|blocks| blocks.borrow().1.clone()))
                };
                let all: Vec<u32> = (0..20).collect();
                assert_eq!(find(b"target", 0), (i64::from(u32::MAX), all.clone()));
                assert_eq!(find(b"other", 0), (2, all.clone()));
                assert_eq!(find(b"missing", 0), (0, all.clone()));
                assert_eq!(find(b"", 0), (LOOKUP_MAPPING, vec![]));
                assert_eq!(find(b"target", 1), (LOOKUP_MAPPING, vec![]));
                for (last, error) in [
                    (Ok(vec![0; usize::from(size)]), LOOKUP_MALFORMED), (Err(1), LOOKUP_MAPPING), (Err(-1), LOOKUP_TRANSFER),
                ] {
                    set(19, last);
                    assert_eq!(find(b"target", 0), (error, all.clone()));
                }
            }
        }
    }
}
