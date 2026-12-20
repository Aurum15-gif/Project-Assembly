//! Small read-only queries over the ext4 snapshot's `EXT4_NODE` rows.
//!
//! * `ext4_namespace_find(RDI=namespace, ESI=inode) -> RAX=row|0`
//! * `ext4_canonical_entry(RDI=row) -> RAX=directory record|0` resolves the
//!   row's parent-relative entry cookie against the parent's backing bytes.
//! * `ext4_read_uses_disk(EDI=dirty, ESI=writeback failure) -> EAX=1|0`
//! * `ext4_directory_uses_disk(RDI=row, ESI=dirty, EDX=failure) -> EAX=1|0`
//! * `ext4_symlink_metadata_target_valid(RDI=row, RSI=target) -> EAX=1|0`
//!
//! Each export keeps every caller register except RAX, as the NASM
//! routines they replace did.

pub const KIND_DIRECTORY: u32 = 2;
pub const KIND_SYMLINK: u32 = 7;
pub const MAX_NODES: u32 = 128;
pub const NODE_SIZE: u64 = 64;
const SYMLINK_MAX: u32 = 4096;

pub mod node {
    pub const INODE: u64 = 0;
    pub const SIZE: u64 = 20;
    pub const DATA: u64 = 32;
    pub const PARENT: u64 = 40;
    pub const ENTRY_COOKIE: u64 = 48;
    pub const KIND: u64 = 56;
}
pub const NAMESPACE_COUNT: u64 = 48;
pub const NAMESPACE_NODES: u64 = 56;

// SAFETY (all helpers): callers pass addresses inside live rows.
unsafe fn r8(address: u64) -> u8 {
    // SAFETY: see above.
    unsafe { core::ptr::read_volatile(address as *const u8) }
}
unsafe fn r16(address: u64) -> u16 {
    // SAFETY: see above.
    unsafe { core::ptr::read_unaligned(address as *const u16) }
}
unsafe fn r32(address: u64) -> u32 {
    // SAFETY: see above.
    unsafe { core::ptr::read_unaligned(address as *const u32) }
}
unsafe fn r64(address: u64) -> u64 {
    // SAFETY: see above.
    unsafe { core::ptr::read_unaligned(address as *const u64) }
}

/// The first published row for `inode`, or zero.
///
/// # Safety
/// `namespace` is a live `EXT4_NAMESPACE`.
pub unsafe fn namespace_find(namespace: u64, inode: u32) -> u64 {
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

/// Regular-file reads go to disk only while the row is clean and its last
/// writeback succeeded.
pub fn read_uses_disk(dirty: u32, failure: u32) -> bool {
    dirty | failure == 0
}

/// Directory reads go to disk for unbacked original directories, and for
/// backed ones only while clean.
///
/// # Safety
/// A nonzero `row` is a live row.
pub unsafe fn directory_uses_disk(row: u64, dirty: u32, failure: u32) -> bool {
    // SAFETY: forwarded caller contract.
    unsafe {
        if row == 0 || r32(row + node::KIND) != KIND_DIRECTORY {
            return false;
        }
        r64(row + node::DATA) == 0 || dirty | failure == 0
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
    use super::{canonical_entry, directory_uses_disk, namespace_find, read_uses_disk, symlink_target_valid};
    use core::arch::naked_asm;

    extern "sysv64" fn find_body(namespace: u64, inode: u32) -> u64 {
        // SAFETY: callers pass the published namespace.
        unsafe { namespace_find(namespace, inode) }
    }
    extern "sysv64" fn canonical_body(row: u64) -> u64 {
        // SAFETY: callers pass a live row.
        unsafe { canonical_entry(row) }
    }
    extern "sysv64" fn read_disk_body(dirty: u32, failure: u32) -> u64 {
        u64::from(read_uses_disk(dirty, failure))
    }
    extern "sysv64" fn directory_disk_body(row: u64, dirty: u32, failure: u32) -> u64 {
        // SAFETY: callers pass a live row or zero.
        u64::from(unsafe { directory_uses_disk(row, dirty, failure) })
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

    /// `ext4_read_uses_disk(EDI=dirty, ESI=failure) -> EAX=1|0`.
    #[no_mangle]
    #[unsafe(naked)]
    pub extern "sysv64" fn ext4_read_uses_disk() {
        preserving_shim!(read_disk_body)
    }

    /// `ext4_directory_uses_disk(RDI=row, ESI=dirty, EDX=failure) -> EAX=1|0`.
    #[no_mangle]
    #[unsafe(naked)]
    pub extern "sysv64" fn ext4_directory_uses_disk() {
        preserving_shim!(directory_disk_body)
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
        namespace[(NAMESPACE_COUNT / 8) as usize] = 129;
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
    fn disk_policies() {
        assert!(read_uses_disk(0, 0));
        assert!(!read_uses_disk(1, 0));
        assert!(!read_uses_disk(0, 1));
        let backed = row(2, KIND_DIRECTORY, 0, 0x1000, 0, 0);
        let original = row(2, KIND_DIRECTORY, 0, 0, 0, 0);
        let file = row(3, 1, 0, 0, 0, 0);
        // SAFETY: live test rows.
        unsafe {
            assert!(directory_uses_disk(addr(&backed), 0, 0));
            assert!(!directory_uses_disk(addr(&backed), 1, 0));
            assert!(directory_uses_disk(addr(&original), 1, 1));
            assert!(!directory_uses_disk(addr(&file), 0, 0));
            assert!(!directory_uses_disk(0, 0, 0));
        }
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
