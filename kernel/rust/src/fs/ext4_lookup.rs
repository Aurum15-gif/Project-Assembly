//! SysV64 pathname lookup over the bounded ext4 snapshot.
//!
//! The lookup has the flag, callback and errno ABI used by the syscall path. A caller
//! supplies two PATH_MAX scratch halves for symlink expansion; original
//! directory and symlink reads use the serialized ext4 scratch page.

use super::ext4_original::{Platform, SYMLINK_VALID};
use crate::mm::user_memory::FileSet;
use super::ext4_reference::NamespacePlatform;
use super::ext4_rows::{
    self, node, KIND_DIRECTORY, KIND_SYMLINK, MAX_NODES, NODE_SIZE,
    NAMESPACE_COUNT, NAMESPACE_NODES,
};

pub(crate) const PATH_MAX: usize = 4096;
pub(super) const NAME_MAX: usize = 255;
const SYMLINK_MAX: u32 = 40;
pub const FLAG_FOLLOW_FINAL: u32 = 1;
pub const FLAG_SEARCH_PERMISSION: u32 = 4;
pub const FLAG_REAL_IDS: u32 = 8;
const FLAGS_VALID: u32 = FLAG_FOLLOW_FINAL | FLAG_SEARCH_PERMISSION | FLAG_REAL_IDS;

const E_NOENT: u32 = 2;
const E_IO: u32 = 5;
const E_FAULT: u32 = 14;
const E_NOTDIR: u32 = 20;
const E_INVAL: u32 = 22;
const E_NAMETOOLONG: u32 = 36;
const E_LOOP: u32 = 40;

// EXT4_NAMESPACE header (56 bytes), fixed 64-byte rows and as many
// parallel 48-byte timestamp records.
const NAMESPACE_BYTES: u64 = 56 + MAX_NODES as u64 * (64 + 48);

type SearchPermission = unsafe extern "sysv64" fn(u64, u32, u32) -> i64;

unsafe fn read_u8(address: u64) -> Option<u8> {
    if address == 0 {
        return None;
    }
    // SAFETY: caller owns the readable path or ext4-record storage at address.
    Some(unsafe { core::ptr::read(address as *const u8) })
}

unsafe fn read_u16(address: u64) -> Option<u16> {
    let end = address.checked_add(2)?;
    if address == 0 || end <= address {
        return None;
    }
    // SAFETY: caller owns the readable ext4 record covering these two bytes.
    Some(unsafe { core::ptr::read_unaligned(address as *const u16) })
}

unsafe fn read_u32(address: u64) -> Option<u32> {
    let end = address.checked_add(4)?;
    if address == 0 || end <= address {
        return None;
    }
    // SAFETY: caller owns the readable ext4 record covering these four bytes.
    Some(unsafe { core::ptr::read_unaligned(address as *const u32) })
}

unsafe fn read_u64(address: u64) -> Option<u64> {
    let end = address.checked_add(8)?;
    if address == 0 || end <= address {
        return None;
    }
    // SAFETY: caller owns the readable ext4 row covering these eight bytes.
    Some(unsafe { core::ptr::read_unaligned(address as *const u64) })
}

unsafe fn path_byte(path: u64, offset: usize) -> Option<u8> {
    let displacement = u64::try_from(offset).ok()?;
    let address = path.checked_add(displacement)?;
    // SAFETY: the caller's NUL-terminated path is readable through PATH_MAX.
    unsafe { read_u8(address) }
}

unsafe fn path_component_equals(
    path: u64,
    path_offset: usize,
    path_length: usize,
    literal: &[u8],
) -> bool {
    if path_length != literal.len() {
        return false;
    }
    let mut index = 0usize;
    while index < path_length {
        let Some(actual_offset) = path_offset.checked_add(index) else {
            return false;
        };
        let Some(actual) = (unsafe { path_byte(path, actual_offset) }) else {
            return false;
        };
        let Some(expected) = literal.get(index) else {
            return false;
        };
        if actual != *expected {
            return false;
        }
        index += 1;
    }
    true
}

unsafe fn row_in_published_table(
    namespace: u64,
    rows_end: u64,
    row: u64,
) -> bool {
    let Some(nodes) = namespace.checked_add(NAMESPACE_NODES) else {
        return false;
    };
    let Some(row_end) = row.checked_add(NODE_SIZE) else {
        return false;
    };
    row >= nodes && row_end <= rows_end && (row - nodes) % NODE_SIZE == 0
}

unsafe fn lookup_ram_directory(
    data: u64,
    size: u32,
    path: u64,
    name_offset: usize,
    name_length: usize,
) -> Result<u32, ()> {
    if data == 0 || size == 0 || name_length == 0 || name_length > NAME_MAX {
        return Err(());
    }
    let total = usize::try_from(size).map_err(|_| ())?;
    let mut offset = 0usize;
    while offset < total {
        let remaining = total.checked_sub(offset).ok_or(())?;
        if remaining < 8 {
            return Err(());
        }
        let displacement = u64::try_from(offset).map_err(|_| ())?;
        let record = data.checked_add(displacement).ok_or(())?;
        let inode = unsafe { read_u32(record) }.ok_or(())?;
        let rec_len_address = record.checked_add(4).ok_or(())?;
        let name_len_address = record.checked_add(6).ok_or(())?;
        let record_length =
            usize::from(unsafe { read_u16(rec_len_address) }.ok_or(())?);
        let stored_name_length =
            usize::from(unsafe { read_u8(name_len_address) }.ok_or(())?);
        if record_length < 8 || record_length & 3 != 0
            || record_length > remaining
            || stored_name_length > record_length - 8
        {
            return Err(());
        }

        if inode != 0 && stored_name_length == name_length {
            let stored_name = record.checked_add(8).ok_or(())?;
            let mut equal = true;
            let mut index = 0usize;
            while index < name_length {
                let name_displacement = u64::try_from(index).map_err(|_| ())?;
                let name_address = stored_name.checked_add(name_displacement).ok_or(())?;
                let actual = unsafe { read_u8(name_address) }.ok_or(())?;
                let path_position = name_offset.checked_add(index).ok_or(())?;
                let expected = unsafe { path_byte(path, path_position) }.ok_or(())?;
                if actual != expected {
                    equal = false;
                    break;
                }
                index += 1;
            }
            if equal {
                return Ok(inode);
            }
        }
        offset = offset.checked_add(record_length).ok_or(())?;
    }
    if offset == total { Ok(0) } else { Err(()) }
}

/// Give a file that a directory names a row, or return zero.
///
/// # Safety
/// The BSP owns this mounted namespace and its pinned parent directory.
/// The kernel root, mount callbacks and scratch page are available.
pub(super) unsafe fn discover_missing_row(namespace: u64, parent: u64, inode: u32) -> u64 {
    // SAFETY: each attempt validates the directory references and inode
    // before publishing a row. No failed attempt advances the high-water mark.
    unsafe {
        let regular = ext4_rows::ext4_discover_regular_row(namespace, parent, inode);
        if regular != 0 {
            return regular;
        }
        let directory = ext4_rows::ext4_discover_directory_row(namespace, parent, inode);
        if directory != 0 {
            return directory;
        }
        ext4_rows::ext4_discover_symlink_row(namespace, parent, inode)
    }
}

/// Where a walk in a private view ends, whose mounts it does not know.
pub(crate) struct Stops<'a> {
    /// The rows on which something is mounted, in any view.
    pub covered: &'a FileSet,
    /// Rows that `..` does not leave.
    pub tops: [u64; 2],
    /// The links followed so far on the whole path.
    pub links: u32,
    pub reason: Stop,
    /// Where the rest of the path goes.
    pub rest: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Stop {
    /// The path has ended.
    End,
    /// Something may be mounted on this row.
    Covered,
    /// The rest begins with `..` at one of the tops.
    Top,
    /// The rest is an absolute path.
    Absolute,
}

impl Stops<'_> {
    fn covers(&self, namespace: u64, row: u64) -> bool {
        ext4_rows::row_index(namespace + NAMESPACE_NODES, row).is_some_and(|index| self.covered.has(index))
    }

    /// End the walk here, and put what is left of the path at `path`.
    ///
    /// # Safety
    /// `length` bytes are readable at `left`, and `output` is writable.
    unsafe fn end(&mut self, reason: Stop, row: u64, output: u64, left: u64, length: usize) -> u32 {
        // SAFETY: guaranteed by the caller.
        unsafe {
            core::ptr::copy(left as *const u8, self.rest as *mut u8, length);
            ((self.rest + length as u64) as *mut u8).write(0);
            (output as *mut u64).write_unaligned(row);
        }
        self.reason = reason;
        0
    }
}

unsafe fn namespace_lookup_inner(
    mut stops: Option<&mut Stops>,
    namespace: u64,
    start: u64,
    path: u64,
    flags: u32,
    scratch: u64,
    output: u64,
    permission_callback: u64,
    root: u64,
) -> u32 {
    if namespace == 0 || output == 0 || scratch == 0 || flags & !FLAGS_VALID != 0 {
        return E_INVAL;
    }
    if output.checked_add(8).is_none()
        || scratch.checked_add((PATH_MAX * 2) as u64).is_none()
    {
        return E_INVAL;
    }
    if flags & FLAG_SEARCH_PERMISSION != 0 && permission_callback == 0 {
        return E_INVAL;
    }

    let Some(namespace_end) = namespace.checked_add(NAMESPACE_BYTES) else {
        return E_INVAL;
    };
    if namespace_end <= namespace {
        return E_INVAL;
    }
    let Some(nodes) = namespace.checked_add(NAMESPACE_NODES) else {
        return E_INVAL;
    };
    let Some(rows_bytes) = u64::from(MAX_NODES).checked_mul(NODE_SIZE) else {
        return E_INVAL;
    };
    let Some(max_rows_end) = nodes.checked_add(rows_bytes) else {
        return E_INVAL;
    };
    if max_rows_end > namespace_end {
        return E_INVAL;
    }

    // SAFETY: namespace count is a fixed header field in the checked extent.
    let count = match unsafe { read_u32(namespace + NAMESPACE_COUNT) } {
        Some(value) if value != 0 && value <= MAX_NODES => value,
        _ => return E_IO,
    };
    let Some(published_bytes) = u64::from(count).checked_mul(NODE_SIZE) else {
        return E_IO;
    };
    let Some(rows_end) = nodes.checked_add(published_bytes) else {
        return E_IO;
    };

    if path == 0 {
        return E_FAULT;
    }
    let mut path_length = 0usize;
    let mut terminated = false;
    while path_length < PATH_MAX {
        let Some(byte) = (unsafe { path_byte(path, path_length) }) else {
            return E_FAULT;
        };
        if byte == 0 {
            terminated = true;
            break;
        }
        path_length += 1;
    }
    if !terminated {
        return E_NAMETOOLONG;
    }
    if path_length == 0 {
        return E_NOENT;
    }

    if start == 0 || !unsafe { row_in_published_table(namespace, rows_end, start) } {
        return E_NOTDIR;
    }
    // SAFETY: start is a complete published row in the checked node table.
    if unsafe { read_u32(start + node::KIND) } != Some(KIND_DIRECTORY) {
        return E_NOTDIR;
    }
    let root = if root == 0 { nodes } else { root };
    if !unsafe { row_in_published_table(namespace, rows_end, root) } {
        return E_IO;
    }
    // SAFETY: root is a complete published row.
    if unsafe { read_u32(root + node::KIND) } != Some(KIND_DIRECTORY) {
        return E_IO;
    }

    let mut platform = NamespacePlatform;
    let mut current = start;
    let mut active_path = path;
    let mut active_length = path_length;
    // The first expansion uses half zero; later expansions alternate halves.
    let mut active_half = 1usize;
    let mut expansions = stops.as_ref().map_or(0, |stops| stops.links);

    'restart: loop {
        let Some(first_byte) = (unsafe { path_byte(active_path, 0) }) else {
            return E_FAULT;
        };
        if first_byte == b'/' {
            if let Some(stops) = &mut stops {
                // SAFETY: the active path has this length, and all buffers are as long.
                return unsafe { stops.end(Stop::Absolute, current, output, active_path, active_length) };
            }
            current = root;
        }

        let mut position = 0usize;
        loop {
            while position < active_length {
                let Some(byte) = (unsafe { path_byte(active_path, position) }) else {
                    return E_FAULT;
                };
                if byte != b'/' {
                    break;
                }
                position += 1;
            }
            if position == active_length {
                // SAFETY: output is a nonzero caller-provided writable qword.
                unsafe { core::ptr::write_unaligned(output as *mut u64, current) };
                return 0;
            }

            let name_offset = position;
            while position < active_length {
                let Some(byte) = (unsafe { path_byte(active_path, position) }) else {
                    return E_FAULT;
                };
                if byte == b'/' {
                    break;
                }
                position += 1;
            }
            let Some(name_length) = position.checked_sub(name_offset) else {
                return E_IO;
            };
            if name_length > NAME_MAX {
                return E_NAMETOOLONG;
            }
            if name_length == 0 {
                return E_IO;
            }

            if flags & FLAG_SEARCH_PERMISSION != 0 {
                // SAFETY: permission_callback is present whenever DAC checking is requested.
                let check: SearchPermission =
                    unsafe { core::mem::transmute(permission_callback as usize) };
                let real_ids = if flags & FLAG_REAL_IDS != 0 { 1 } else { 0 };
                // SAFETY: caller's callback implements the directory-search ABI.
                let status = unsafe { check(current, 1, real_ids) };
                if status != 0 {
                    return 0u32.wrapping_sub(status as u32);
                }
            }

            if unsafe {
                path_component_equals(active_path, name_offset, name_length, b".")
            } {
                continue;
            }
            if unsafe {
                path_component_equals(active_path, name_offset, name_length, b"..")
            } {
                if let Some(stops) = stops.as_mut().filter(|stops| stops.tops.iter().any(|&top| top == current)) {
                    // SAFETY: as above.
                    return unsafe {
                        stops.end(Stop::Top, current, output, active_path + name_offset as u64,
                                  active_length - name_offset)
                    };
                }
                if current == root {
                    continue;
                }
                let Some(parent) = (unsafe { read_u64(current + node::PARENT) }) else {
                    return E_IO;
                };
                if !unsafe { row_in_published_table(namespace, rows_end, parent) } {
                    return E_IO;
                }
                current = parent;
                if let Some(stops) = stops.as_mut().filter(|stops| stops.covers(namespace, current)) {
                    // SAFETY: as above.
                    return unsafe {
                        stops.end(Stop::Covered, current, output, active_path + position as u64,
                                  active_length - position)
                    };
                }
                continue;
            }

            let mut suffix_has_component = false;
            let mut suffix_offset = position;
            while suffix_offset < active_length {
                let Some(byte) = (unsafe { path_byte(active_path, suffix_offset) }) else {
                    return E_FAULT;
                };
                if byte != b'/' {
                    suffix_has_component = true;
                    break;
                }
                suffix_offset += 1;
            }
            let Some(suffix_length) = active_length.checked_sub(position) else {
                return E_IO;
            };
            let trailing_slash = suffix_length != 0 && !suffix_has_component;
            let final_component = !suffix_has_component;

            // SAFETY: current is a complete published row in the namespace.
            let (directory_data, directory_size) = unsafe {
                (
                    read_u64(current + node::DATA).unwrap_or(0),
                    read_u32(current + node::SIZE).unwrap_or(0),
                )
            };
            let inode = if directory_data == 0 {
                let Some(name_address) =
                    active_path.checked_add(u64::try_from(name_offset).unwrap_or(u64::MAX))
                else {
                    return E_FAULT;
                };
                // SAFETY: original directory lookup streams the inode's records
                // with the live mount callbacks and the serialized scratch page.
                let found = unsafe {
                    super::ext4_original::directory_lookup(
                        namespace,
                        current,
                        name_address,
                        name_length as u32,
                        &mut platform,
                    )
                };
                if found < 0 {
                    return E_IO;
                }
                if found == 0 {
                    return E_NOENT;
                }
                match u32::try_from(found) {
                    Ok(value) => value,
                    Err(_) => return E_IO,
                }
            } else {
                match unsafe {
                    lookup_ram_directory(
                        directory_data,
                        directory_size,
                        active_path,
                        name_offset,
                        name_length,
                    )
                } {
                    Ok(0) => return E_NOENT,
                    Ok(value) => value,
                    Err(()) => return E_IO,
                }
            };

            // SAFETY: namespace_find scans only the bounded published row prefix.
            let mut row = unsafe { ext4_rows::namespace_find(namespace, inode) };
            if row == 0 {
                // SAFETY: the kernel root is active, and current is a
                // validated, published directory.
                row = unsafe { discover_missing_row(namespace, current, inode) };
                if row == 0 {
                    return E_IO;
                }
            }

            // SAFETY: the discovered or found pointer names a complete published row.
            let (kind, parent) = unsafe {
                (
                    read_u32(row + node::KIND).unwrap_or(0),
                    read_u64(row + node::PARENT).unwrap_or(0),
                )
            };
            if kind == KIND_DIRECTORY && parent != current {
                return E_IO;
            }

            if kind == KIND_SYMLINK
                && (!final_component || trailing_slash || flags & FLAG_FOLLOW_FINAL != 0)
            {
                expansions = match expansions.checked_add(1) {
                    Some(value) => value,
                    None => return E_LOOP,
                };
                if expansions > SYMLINK_MAX {
                    return E_LOOP;
                }
                if let Some(stops) = &mut stops {
                    stops.links = expansions;
                }
                let target_length = unsafe { read_u32(row + node::SIZE) }.unwrap_or(0);
                if target_length == 0 || target_length as usize >= PATH_MAX {
                    return E_IO;
                }
                let mut target = unsafe { read_u64(row + node::DATA) }.unwrap_or(0);
                if target == 0 {
                    let target_page = platform.scratch();
                    if target_page == 0 || target_page & 4095 != 0 {
                        return E_IO;
                    }
                    // SAFETY: original symlink reads validate the inode, target
                    // size, and NUL-free target bytes before exposing the page.
                    if unsafe {
                        super::ext4_original::symlink_target(
                            namespace,
                            row,
                            target_page,
                            &mut platform,
                        )
                    } != SYMLINK_VALID
                    {
                        return E_IO;
                    }
                    target = target_page;
                }

                let new_length = match (target_length as usize).checked_add(suffix_length) {
                    Some(value) if value < PATH_MAX => value,
                    _ => return E_NAMETOOLONG,
                };
                active_half ^= 1;
                let buffer_offset = active_half * PATH_MAX;
                let Some(buffer) = scratch.checked_add(buffer_offset as u64) else {
                    return E_INVAL;
                };
                let Some(buffer_end) = buffer.checked_add(new_length as u64 + 1) else {
                    return E_INVAL;
                };
                let Some(scratch_end) = scratch.checked_add((PATH_MAX * 2) as u64) else {
                    return E_INVAL;
                };
                if buffer_end > scratch_end {
                    return E_INVAL;
                }
                let Some(suffix) =
                    active_path.checked_add(u64::try_from(position).unwrap_or(u64::MAX))
                else {
                    return E_FAULT;
                };
                // SAFETY: target is validated and suffix is inside active_path;
                // the alternate PATH_MAX scratch half is not the active source.
                unsafe {
                    core::ptr::copy(
                        target as *const u8,
                        buffer as *mut u8,
                        target_length as usize,
                    );
                    core::ptr::copy(
                        suffix as *const u8,
                        (buffer + u64::from(target_length)) as *mut u8,
                        suffix_length,
                    );
                    core::ptr::write((buffer + new_length as u64) as *mut u8, 0);
                }
                active_path = buffer;
                active_length = new_length;
                continue 'restart;
            }

            if let Some(stops) = stops.as_mut().filter(|stops| stops.covers(namespace, row)) {
                // SAFETY: as above.
                return unsafe {
                    stops.end(Stop::Covered, row, output, active_path + position as u64,
                              active_length - position)
                };
            }

            if final_component {
                if trailing_slash && kind != KIND_DIRECTORY {
                    return E_NOTDIR;
                }
                // SAFETY: output is a nonzero caller-provided writable qword.
                unsafe { core::ptr::write_unaligned(output as *mut u64, row) };
                return 0;
            }
            if kind != KIND_DIRECTORY {
                return E_NOTDIR;
            }
            current = row;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ram_directory_lookup_matches_full_names_and_rejects_bad_record_chains() {
        let mut block = [0u8; 1024];
        block[0..4].copy_from_slice(&2u32.to_le_bytes());
        block[4..6].copy_from_slice(&12u16.to_le_bytes());
        block[6] = 1;
        block[7] = 2;
        block[8] = b'.';

        block[12..16].copy_from_slice(&11u32.to_le_bytes());
        block[16..18].copy_from_slice(&1012u16.to_le_bytes());
        block[18] = 4;
        block[19] = 1;
        block[20..24].copy_from_slice(b"file");

        let name = b"file\0";
        // SAFETY: block and name are live arrays for the complete scan.
        assert_eq!(
            unsafe {
                lookup_ram_directory(
                    block.as_ptr() as u64,
                    block.len() as u32,
                    name.as_ptr() as u64,
                    0,
                    4,
                )
            },
            Ok(11)
        );

        let different = b"fail\0";
        // SAFETY: block and different are live arrays for the complete scan.
        assert_eq!(
            unsafe {
                lookup_ram_directory(
                    block.as_ptr() as u64,
                    block.len() as u32,
                    different.as_ptr() as u64,
                    0,
                    4,
                )
            },
            Ok(0)
        );

        block[16..18].copy_from_slice(&0u16.to_le_bytes());
        // SAFETY: only the record length was corrupted; all arrays remain live.
        assert_eq!(
            unsafe {
                lookup_ram_directory(
                    block.as_ptr() as u64,
                    block.len() as u32,
                    name.as_ptr() as u64,
                    0,
                    4,
                )
            },
            Err(())
        );
    }

    #[test]
    fn path_component_equals_checks_exact_length_and_bytes() {
        let path = b"file/other\0";
        // SAFETY: path is a live NUL-terminated byte array.
        assert!(unsafe { path_component_equals(path.as_ptr() as u64, 0, 4, b"file") });
        // SAFETY: path is a live NUL-terminated byte array.
        assert!(!unsafe { path_component_equals(path.as_ptr() as u64, 0, 4, b"fail") });
        // SAFETY: path is a live NUL-terminated byte array.
        assert!(!unsafe { path_component_equals(path.as_ptr() as u64, 0, 5, b"file") });
    }
}

/// The same, but end where `stops` says so. What is left of the path is then at `rest`,
/// which has room for the longest path.
///
/// # Safety
/// As for `ext4_namespace_lookup`.
pub(super) unsafe fn ext4_lookup_until(
    stops: &mut Stops, namespace: u64, start: u64, path: u64, flags: u32, scratch: u64, output: u64,
    permission_callback: u64, rest: u64,
) -> u32 {
    stops.reason = Stop::End;
    stops.rest = rest;
    // SAFETY: forwarded contract.
    unsafe { namespace_lookup_inner(Some(stops), namespace, start, path, flags, scratch, output, permission_callback, 0) }
}

/// Resolve a NUL-terminated ext4 path and return its stable row through output.
///
/// # Safety
/// namespace, start, path, scratch and output are live kernel addresses. path
/// is readable through its first NUL byte (at most PATH_MAX); scratch names
/// two writable PATH_MAX halves disjoint from the namespace and input path;
/// output is writable for one qword. The kernel root is active. If the search-permission flag is set,
/// the seventh argument is a valid SysV64 callback. root is the row where absolute
/// paths start and which `..` does not leave, or zero for that of the disk.
pub unsafe extern "sysv64" fn ext4_namespace_lookup(
    namespace: u64,
    start: u64,
    path: u64,
    flags: u32,
    scratch: u64,
    output: u64,
    permission_callback: u64,
    root: u64,
) -> u32 {
    // SAFETY: forwarded ABI contract; every variable-length access is bounded.
    unsafe {
        namespace_lookup_inner(
            None,
            namespace,
            start,
            path,
            flags,
            scratch,
            output,
            permission_callback,
            root,
        )
    }
}
