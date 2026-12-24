//! Linux getcwd syscall over pinned ext4 namespace rows.

const ROOT_INODE: u32 = 2;
const MAX_DEPTH: usize = 128;
pub(super) const PATH_MAX: usize = 4096;
const NAME_MAX: usize = 255;

const ENOENT: i64 = -2;
const EIO: i64 = -5;
const EFAULT: i64 = -14;
const ERANGE: i64 = -34;
const ENAMETOOLONG: i64 = -36;

/// Linux writes this before the path of a directory that is not below the root.
const OUTSIDE: &[u8] = b"(unreachable)";

const NODE_INODE: u64 = 0;
const NODE_NLINK: u64 = 16;
const NODE_PARENT: u64 = 40;
const DIRENT_NAME_LENGTH: u64 = 6;
const DIRENT_NAME: u64 = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct RowInfo {
    inode: u32,
    nlink: u32,
    parent: u64,
}

use crate::elf64::plan_query::kernel_user_range_writable;
use crate::fs::ext4_stream::ext4_user_canonical_entry;
use super::places::{self, Place};
use super::system_files::Line;

/// Where the path is in the buffer, with its NUL, and whether it starts at the
/// caller's root or outside of it at the root of the disk.
#[derive(Debug, PartialEq, Eq)]
struct Built {
    start: usize,
    length: usize,
    is_inside: bool,
}

/// `root` is the row of the caller's root, or zero for that of the disk.
fn build_path<N, C>(
    cwd: u64,
    root: u64,
    output: &mut [u8; PATH_MAX],
    mut row_info: N,
    mut canonical_name: C,
) -> Result<Built, i64>
where
    N: FnMut(u64) -> Option<RowInfo>,
    C: FnMut(u64, &mut [u8; NAME_MAX]) -> Option<usize>,
{
    let mut cursor = PATH_MAX.checked_sub(1).ok_or(EIO)?;
    *output.get_mut(cursor).ok_or(EIO)? = 0;
    let mut current = cwd;
    let mut depth = MAX_DEPTH;
    let mut reached_root = current == 0;
    let mut is_inside = root == 0;

    while current != 0 {
        if current == root {
            (reached_root, is_inside) = (true, true);
            break;
        }
        let info = row_info(current).ok_or(EIO)?;
        if info.inode == ROOT_INODE {
            reached_root = true;
            break;
        }
        depth = depth.checked_sub(1).ok_or(EIO)?;
        if depth == 0 {
            return Err(EIO);
        }
        if info.nlink == 0 {
            return Err(ENOENT);
        }

        let mut name = [0u8; NAME_MAX];
        let length = canonical_name(current, &mut name).ok_or(EIO)?;
        if length == 0 || length > NAME_MAX {
            return Err(EIO);
        }
        let needed = length.checked_add(1).ok_or(ENAMETOOLONG)?;
        cursor = cursor.checked_sub(needed).ok_or(ENAMETOOLONG)?;
        *output.get_mut(cursor).ok_or(EIO)? = b'/';
        let name_start = cursor.checked_add(1).ok_or(EIO)?;
        let name_end = name_start.checked_add(length).ok_or(EIO)?;
        let destination = output.get_mut(name_start..name_end).ok_or(EIO)?;
        let source = name.get(..length).ok_or(EIO)?;
        destination.copy_from_slice(source);

        current = info.parent;
        if current == 0 {
            return Err(EIO);
        }
    }

    if !reached_root {
        return Err(EIO);
    }
    if cursor == PATH_MAX - 1 {
        cursor = cursor.checked_sub(1).ok_or(EIO)?;
        *output.get_mut(cursor).ok_or(EIO)? = b'/';
    }
    let length = PATH_MAX.checked_sub(cursor).ok_or(EIO)?;
    Ok(Built { start: cursor, length, is_inside })
}

fn getcwd_with_hooks<N, C, V, W>(
    output: u64,
    size: u64,
    cwd: u64,
    root: u64,
    row_info: N,
    canonical_name: C,
    mut is_writable: V,
    mut copy_to_user: W,
) -> i64
where
    N: FnMut(u64) -> Option<RowInfo>,
    C: FnMut(u64, &mut [u8; NAME_MAX]) -> Option<usize>,
    V: FnMut(u64, u64) -> bool,
    W: FnMut(u64, &[u8]) -> bool,
{
    let mut path = [0u8; PATH_MAX];
    let Built { mut start, mut length, is_inside } = match build_path(cwd, root, &mut path, row_info, canonical_name) {
        Ok(value) => value,
        Err(error) => return error,
    };
    if !is_inside {
        let Some(slots) = start.checked_sub(OUTSIDE.len()).and_then(|first| path.get_mut(first..start)) else {
            return ENAMETOOLONG;
        };
        slots.copy_from_slice(OUTSIDE);
        start -= OUTSIDE.len();
        length += OUTSIDE.len();
    }
    if size < length as u64 {
        return ERANGE;
    }
    if !is_writable(output, length as u64) {
        return EFAULT;
    }
    let end = match start.checked_add(length) {
        Some(value) => value,
        None => return EIO,
    };
    let bytes = match path.get(start..end) {
        Some(value) => value,
        None => return EIO,
    };
    if !copy_to_user(output, bytes) {
        return EFAULT;
    }
    length as i64
}

fn kernel_row_info(row: u64) -> Option<RowInfo> {
    if row == 0 {
        return None;
    }
    let inode_address = row.checked_add(NODE_INODE)?;
    let nlink_address = row.checked_add(NODE_NLINK)?;
    let parent_address = row.checked_add(NODE_PARENT)?;
    // SAFETY: cwd and parent pointers identify pinned kernel namespace rows.
    let (inode, nlink, parent) = unsafe {
        (
            core::ptr::read_unaligned(inode_address as *const u32),
            core::ptr::read_unaligned(nlink_address as *const u32),
            core::ptr::read_unaligned(parent_address as *const u64),
        )
    };
    Some(RowInfo { inode, nlink, parent })
}

pub(super) fn name_of(row: u64, output: &mut [u8; NAME_MAX]) -> Option<usize> {
    // SAFETY: this validates the row and returns a record in the pinned parent view.
    let record = unsafe { ext4_user_canonical_entry(row) };
    if record == 0 {
        return None;
    }
    let length_address = record.checked_add(DIRENT_NAME_LENGTH)?;
    let name_address = record.checked_add(DIRENT_NAME)?;
    // SAFETY: the canonical-entry helper supplies a validated dirent header.
    let length = unsafe { core::ptr::read_volatile(length_address as *const u8) } as usize;
    if length == 0 || length > NAME_MAX {
        return None;
    }
    // SAFETY: the dirent name is validated and fits the 255-byte kernel buffer.
    unsafe {
        core::ptr::copy_nonoverlapping(name_address as *const u8, output.as_mut_ptr(), length);
    }
    Some(length)
}

/// The path of a row from the caller's root, or from that of the disk if the row is
/// outside. `None` if its name is gone.
#[cfg(target_os = "none")]
pub(super) fn path_of(row: u64, path: &mut [u8; PATH_MAX]) -> Option<&[u8]> {
    if super::view::is_private() {
        return super::view::path_of(Place::Disk(row), path).map(|(path, _)| path);
    }
    let root = match places::root() {
        Place::Disk(row) => row,
        _ => NOWHERE,
    };
    let Built { start, length, .. } = build_path(row, root, path, kernel_row_info, name_of).ok()?;
    path.get(start..start.checked_add(length)?.checked_sub(1)?)
}

#[cfg(target_os = "none")]
pub(super) fn inode_of(row: u64) -> u32 {
    kernel_row_info(row).map_or(0, |info| info.inode)
}

/// No row has this address.
const NOWHERE: u64 = u64::MAX;

/// Give the caller a path that ends with a NUL.
fn give(output: u64, size: u64, path: &[u8]) -> i64 {
    if size < path.len() as u64 {
        return ERANGE;
    }
    if kernel_user_range_writable(output, path.len() as u64) == 0 {
        return EFAULT;
    }
    // SAFETY: just checked, and the two do not overlap.
    unsafe { core::ptr::copy_nonoverlapping(path.as_ptr(), output as *mut u8, path.len()) };
    path.len() as i64
}

/// `getcwd` in a private view.
fn own_path(output: u64, size: u64) -> i64 {
    let mut path = [0; PATH_MAX];
    let Some((text, is_inside)) = super::view::path_of(places::current(), &mut path) else { return ENOENT };
    let length = text.len();
    let before = if is_inside { &[][..] } else { OUTSIDE };
    // The path is at the end. Make room for its end mark and what comes before it.
    let Some(start) = (PATH_MAX - 1).checked_sub(before.len() + length) else { return ENAMETOOLONG };
    for place in 0..length {
        let byte = path.get(PATH_MAX - length + place).copied().unwrap_or(0);
        if let Some(slot) = path.get_mut(start + before.len() + place) {
            *slot = byte;
        }
    }
    for (slot, byte) in path.iter_mut().skip(start).zip(before) {
        *slot = *byte;
    }
    if let Some(last) = path.last_mut() {
        *last = 0;
    }
    give(output, size, path.get(start..).unwrap_or(&[]))
}

/// Linux getcwd(2), returning the path length including its terminating NUL.
pub extern "sysv64" fn kernel_user_getcwd(output: u64, size: u64) -> i64 {
    if super::view::is_private() {
        return own_path(output, size);
    }
    let cwd = match places::current() {
        Place::Disk(row) => row,
        place => {
            let mut path = <Line>::EMPTY;
            let mut line = <Line>::EMPTY;
            if !places::push(&mut path, place) {
                line.push(OUTSIDE);
            }
            line.push(path.text());
            line.push(b"\0");
            return give(output, size, line.text());
        }
    };
    let root = match places::root() {
        Place::Disk(row) => row,
        _ => NOWHERE,
    };
    getcwd_with_hooks(
        output,
        size,
        cwd,
        root,
        kernel_row_info,
        name_of,
        |address, length| {
            kernel_user_range_writable(address, length) != 0
        },
        |address, bytes| {
            if address == 0 {
                return false;
            }
            // SAFETY: the output range was checked immediately before copying.
            unsafe {
                core::ptr::copy_nonoverlapping(bytes.as_ptr(), address as *mut u8, bytes.len());
            }
            true
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_row(row: u64) -> Option<RowInfo> {
        match row {
            1 => Some(RowInfo { inode: 10, nlink: 1, parent: 2 }),
            2 => Some(RowInfo { inode: 11, nlink: 1, parent: 3 }),
            3 => Some(RowInfo { inode: ROOT_INODE, nlink: 2, parent: 0 }),
            _ => None,
        }
    }

    fn sample_name(row: u64, output: &mut [u8; NAME_MAX]) -> Option<usize> {
        let name: &[u8] = match row {
            1 => b"user",
            2 => b"home",
            _ => return None,
        };
        output.get_mut(..name.len())?.copy_from_slice(name);
        Some(name.len())
    }

    #[test]
    fn mount_root_returns_slash_and_nul_included_length() {
        let mut copied = [0u8; 2];
        let result = getcwd_with_hooks(
            0x1000, 2, 0, 0, |_| None, |_, _| None,
            |_, length| length == 2,
            |_, bytes| { copied.copy_from_slice(bytes); true },
        );
        assert_eq!(result, 2);
        assert_eq!(copied, *b"/\0");
    }

    #[test]
    fn nested_path_uses_the_pinned_parent_chain() {
        let mut copied = [0u8; 11];
        let result = getcwd_with_hooks(
            0x2000, 11, 1, 0, sample_row, sample_name,
            |_, length| length == 11,
            |_, bytes| { copied.copy_from_slice(bytes); true },
        );
        assert_eq!(result, 11);
        assert_eq!(&copied, b"/home/user\0");
    }

    #[test]
    fn a_path_starts_at_the_root_of_the_caller() {
        let path = |root| {
            let mut copied = Vec::new();
            getcwd_with_hooks(
                0x2000, 100, 1, root, sample_row, sample_name, |_, _| true,
                |_, bytes| { copied.extend_from_slice(bytes); true },
            );
            copied
        };
        assert_eq!(path(2), b"/user\0");
        assert_eq!(path(1), b"/\0");
        assert_eq!(path(4), b"(unreachable)/home/user\0");
    }

    #[test]
    fn insufficient_size_precedes_user_range_validation() {
        let mut writable_calls = 0;
        let result = getcwd_with_hooks(
            0x2000, 10, 1, 0, sample_row, sample_name,
            |_, _| { writable_calls += 1; true },
            |_, _| panic!("copy must not run for a short buffer"),
        );
        assert_eq!(result, ERANGE);
        assert_eq!(writable_calls, 0);
    }

    #[test]
    fn invalid_output_range_returns_efault_without_copying() {
        let mut copy_calls = 0;
        let result = getcwd_with_hooks(
            0x2000, 11, 1, 0, sample_row, sample_name,
            |_, _| false,
            |_, _| { copy_calls += 1; true },
        );
        assert_eq!(result, EFAULT);
        assert_eq!(copy_calls, 0);
    }

    #[test]
    fn dead_rows_missing_names_and_missing_parents_fail_closed() {
        assert_eq!(
            build_path(
                4, 0, &mut [0u8; PATH_MAX],
                |_| Some(RowInfo { inode: 12, nlink: 0, parent: 3 }),
                |_, _| Some(1),
            ),
            Err(ENOENT)
        );
        assert_eq!(
            build_path(
                1, 0, &mut [0u8; PATH_MAX],
                |_| Some(RowInfo { inode: 12, nlink: 1, parent: 2 }),
                |_, _| None,
            ),
            Err(EIO)
        );
        assert_eq!(
            build_path(
                1, 0, &mut [0u8; PATH_MAX],
                |_| Some(RowInfo { inode: 12, nlink: 1, parent: 0 }),
                |_, _| Some(1),
            ),
            Err(EIO)
        );
    }

    #[test]
    fn excessive_depth_and_path_length_are_rejected() {
        let depth = build_path(
            1, 0, &mut [0u8; PATH_MAX],
            |row| {
                Some(if row == (MAX_DEPTH as u64) + 1 {
                    RowInfo { inode: ROOT_INODE, nlink: 2, parent: 0 }
                } else {
                    RowInfo { inode: 12, nlink: 1, parent: row + 1 }
                })
            },
            |_, output| {
                *output.get_mut(0)? = b'x';
                Some(1)
            },
        );
        assert_eq!(depth, Err(EIO));

        let long_path = build_path(
            1, 0, &mut [0u8; PATH_MAX],
            |row| {
                Some(if row == 17 {
                    RowInfo { inode: ROOT_INODE, nlink: 2, parent: 0 }
                } else {
                    RowInfo { inode: 12, nlink: 1, parent: row + 1 }
                })
            },
            |_, output| {
                output.fill(b'x');
                Some(NAME_MAX)
            },
        );
        assert_eq!(long_path, Err(ENAMETOOLONG));
    }
}
