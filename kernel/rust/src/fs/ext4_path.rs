//! Resolve user paths on the mounted snapshot. User bytes are copied on
//! the process root before any I/O. Only private storage crosses roots.

use super::ext4_lookup::{
    ext4_lookup_until, ext4_namespace_lookup, Stops, FLAG_FOLLOW_FINAL, FLAG_REAL_IDS, FLAG_SEARCH_PERMISSION, NAME_MAX,
};
pub(crate) use super::ext4_lookup::PATH_MAX;
use super::ext4_mutation::{
    check_directory, ext4_create_name, ext4_create_name_length, ext4_create_trailing,
    ext4_path_scratch,
};
use super::ext4_permissions::ext4_node_permission;
use super::ext4_rows::{node, r32, r64, row_index, KIND_DIRECTORY, NAMESPACE_COUNT, NAMESPACE_NODES};
use crate::mm::user_memory::FileSet;
use crate::storage::{ext4_namespace, kernel_user_ext4_files};
use super::ext4_user::with_kernel_root;
use crate::elf64::plan_query::user_readable_span;
use crate::syscall::{fd_table, places::{self, Place}, system_files, view};

pub(crate) const AT_FDCWD: i32 = -100;
pub(super) const PARENT: u32 = 2;
pub(super) const TRIM_TRAILING: u32 = 4;
const ENOENT: i64 = -2;
const EBADF: i64 = -9;
const EFAULT: i64 = -14;
const EEXIST: i64 = -17;
const ENAMETOOLONG: i64 = -36;

#[allow(non_upper_case_globals)]
#[no_mangle]
pub static mut ext4_root_mode: u32 = 0;
#[allow(non_upper_case_globals)]
pub static mut ext4_path_buffer: [u8; PATH_MAX] = [0; PATH_MAX];

/// Copy a NUL-terminated path once. Adjacent readable segments are
/// allowed, with a fresh permission check before crossing each boundary.
///
/// # Safety
/// The process root is active and its validated load plan stays immutable.
/// The destination is kernel-owned and disjoint from every user segment.
pub(super) unsafe fn copy_user_path(address: u64, dest: &mut [u8; PATH_MAX]) -> Result<usize, i64> {
    if address == 0 {
        return Err(EFAULT);
    }
    let mut remaining = 0;
    for (offset, out) in dest.iter_mut().enumerate() {
        let source = address.checked_add(offset as u64).ok_or(EFAULT)?;
        if remaining == 0 {
            remaining = user_readable_span(source);
            if remaining == 0 {
                return Err(EFAULT);
            }
        }
        // SAFETY: this single byte belongs to the checked readable segment.
        // Do not speculate past a terminator at the edge of the mapping.
        let byte = unsafe { (source as *const u8).read_volatile() };
        *out = byte;
        if byte == 0 {
            return if offset == 0 { Err(ENOENT) } else { Ok(offset) };
        }
        remaining -= 1;
    }
    Err(ENAMETOOLONG)
}

/// The row of the disk's root directory.
pub(crate) fn top() -> u64 {
    address!(ext4_namespace, *const u8) as u64 + NAMESPACE_NODES
}

/// The directory that a row is in, unless it is the highest one.
pub(crate) fn parent(row: u64) -> Option<u64> {
    if row == 0 || row == top() {
        return None;
    }
    // SAFETY: only system calls ask, about a row that something holds.
    Some(unsafe { r64(row + node::PARENT) }).filter(|&parent| parent != row && parent != 0)
}

pub(crate) fn is_directory(row: u64) -> bool {
    // SAFETY: as above.
    unsafe { r32(row + node::KIND) == KIND_DIRECTORY }
}

pub(crate) fn is_fifo(row: u64) -> bool {
    // SAFETY: as above.
    unsafe { r32(row + node::KIND) == super::ext4_entries::KIND_FIFO }
}

/// Whether the file only names something in memory: a socket or a pipe. It lasts until
/// the restart.
pub(crate) fn is_only_a_name(kind: u32) -> bool {
    matches!(kind, super::ext4_entries::KIND_FIFO | super::ext4_entries::KIND_SOCKET)
}

pub(crate) fn has_no_contents(row: u64) -> bool {
    // SAFETY: as above.
    is_only_a_name(unsafe { r32(row + node::KIND) })
}

pub(crate) fn is_in(rows: &FileSet, row: u64) -> bool {
    row_index(top(), row).is_some_and(|index| rows.has(index))
}

pub(crate) fn put_in(rows: &mut FileSet, row: u64) {
    if let Some(index) = row_index(top(), row) {
        rows.add(index);
    }
}

/// Copy a path of the caller to the kernel's buffer.
///
/// # Safety
/// As for `resolve`. Nothing else uses the buffer while this borrow lives.
pub(crate) unsafe fn copy_path(address: u64) -> Result<&'static mut [u8; PATH_MAX], i64> {
    // SAFETY: guaranteed by the caller.
    unsafe {
        let path = &mut *address!(ext4_path_buffer, *mut [u8; PATH_MAX]);
        copy_user_path(address, path)?;
        Ok(path)
    }
}

/// Follow the rest of a path on the disk from a directory, to its end or a stop. What
/// is left is put at the start of `path`.
///
/// # Safety
/// As for `resolve`. The path ends with a NUL after `begin`.
pub(crate) unsafe fn walk_disk(
    path: &mut [u8; PATH_MAX], begin: usize, from: u64, flags: u32, stops: &mut Stops,
) -> Result<u64, i64> {
    let ns = address!(ext4_namespace, *const u8) as u64;
    let scratch = address!(ext4_path_scratch, *mut u8) as u64;
    #[cfg(target_os = "none")]
    let callback = address!(search_permission, u64);
    #[cfg(not(target_os = "none"))]
    let callback = search_permission as *const () as u64;
    let walk = flags & (FLAG_FOLLOW_FINAL | FLAG_REAL_IDS) | FLAG_SEARCH_PERMISSION;
    let mut row = 0u64;
    let path = path.as_mut_ptr() as u64;
    // SAFETY: as in `resolve_with`.
    let status = unsafe {
        with_kernel_root(|| {
            ext4_lookup_until(stops, ns, from, path + begin as u64, walk, scratch, &raw mut row as u64, callback, path)
        })
    };
    if status == 0 { Ok(row) } else { Err(-i64::from(status)) }
}

/// The row of the caller's root directory, if that is on the disk.
fn own_top() -> Option<u64> {
    match places::root() {
        Place::Disk(0) => Some(top()),
        Place::Disk(row) => Some(row),
        _ => None,
    }
}

/// The row where a path starts, and how many bytes of it lead there from a
/// directory that is not on the disk.
fn start_directory(path: &[u8], dirfd: i32) -> Result<(u64, usize), i64> {
    if path.first() == Some(&b'/') {
        return match system_files::way_out_of_top(path) {
            Some((row, length)) if row != 0 => Ok((row, length)),
            _ => Ok((own_top().ok_or(ENOENT)?, 0)),
        };
    }
    if let Some(place) = places::made_up(dirfd) {
        return places::way_out(place, path);
    }
    let row = if dirfd == AT_FDCWD { current_directory()? } else { directory_node(dirfd as u32)? };
    Ok((row, 0))
}

/// The row of the working directory.
fn current_directory() -> Result<u64, i64> {
    match places::current() {
        Place::Disk(0) => Ok(top()),
        Place::Disk(row) => Ok(row),
        _ => Err(ENOENT),
    }
}

/// Remove the first bytes of a path and the slashes behind them, and return the
/// new length.
fn shorten(path: &mut [u8; PATH_MAX], length: usize, mut count: usize) -> usize {
    if count == 0 {
        return length;
    }
    while path.get(count) == Some(&b'/') {
        count += 1;
    }
    let left = length.saturating_sub(count);
    for to in 0..left {
        let byte = path.get(to + count).copied().unwrap_or(0);
        if let Some(slot) = path.get_mut(to) {
            *slot = byte;
        }
    }
    let end: &[u8] = if left == 0 { b".\0" } else { b"\0" };
    for (slot, byte) in path.iter_mut().skip(left).zip(end) {
        *slot = *byte;
    }
    left.max(1)
}

pub(crate) fn directory_node(fd: u32) -> Result<u64, i64> {
    let description = fd_table::directory_description(fd)?;
    // SAFETY: a live directory description holds the pinned node in its
    // first word. The serialized caller keeps the descriptor table stable.
    Ok(unsafe { r64(description as u64) })
}

/// Whether the caller may use this row as a directory to start from.
///
/// # Safety
/// The row is live, and the running system call owns the namespace.
pub(crate) unsafe fn may_enter(row: u64) -> Result<(), i64> {
    // SAFETY: check_directory verifies membership and type before we read
    // permissions.
    let status = unsafe {
        check_directory(row)?;
        ext4_node_permission(row as *const u8, 1, 0)
    };
    if status == 0 { Ok(()) } else { Err(status) }
}

/// # Safety
/// The BSP exclusively owns the private basename, length and trailing flag.
unsafe fn split_parent(path: &mut [u8; PATH_MAX], len: usize, trim: bool) -> Result<(), i64> {
    let trailing = address!(ext4_create_trailing, *mut u8);
    let full = path.get(..len).ok_or(ENAMETOOLONG)?;
    let end = if trim {
        full.iter().rposition(|&b| b != b'/').map_or(0, |i| i + 1)
    } else {
        len
    };
    // SAFETY: trailing is the private flag for this parent lookup.
    unsafe { trailing.write(u8::from(end != len)) };
    if end == 0 {
        return Err(EEXIST);
    }
    let trimmed = full.get(..end).ok_or(ENAMETOOLONG)?;
    let start = trimmed.iter().rposition(|&b| b == b'/').map_or(0, |i| i + 1);
    let name = trimmed.get(start..).ok_or(ENOENT)?;
    if name.is_empty() {
        return Err(ENOENT);
    }
    if name.len() > NAME_MAX {
        return Err(ENAMETOOLONG);
    }
    let dest = address!(ext4_create_name, *mut u8);
    let length = address!(ext4_create_name_length, *mut u32);
    // SAFETY: name has at most 255 bytes and the separate destination
    // holds 256. Publish the terminator before storing the length.
    unsafe {
        core::ptr::copy_nonoverlapping(name.as_ptr(), dest, name.len());
        dest.add(name.len()).write(0);
        length.write(name.len() as u32);
    }
    if start == 0 {
        *path.first_mut().ok_or(EFAULT)? = b'.';
    }
    *path.get_mut(start.max(1)).ok_or(EFAULT)? = 0;
    Ok(())
}

unsafe extern "sysv64" fn search_permission(row: u64, requested: u32, real_ids: u32) -> i64 {
    // SAFETY: the namespace walker supplies a validated directory row.
    unsafe { ext4_node_permission(row as *const u8, requested, real_ids) }
}

/// # Safety
/// The current syscall owns the process root, immutable user mappings,
/// descriptor table, pinned snapshot and private path buffers.
pub(crate) unsafe fn resolve(address: u64, dirfd: i32, flags: u32) -> Result<u64, i64> {
    // SAFETY: forwarded caller contract.
    unsafe {
        if flags & PARENT == 0 && view::is_private() {
            return match view::lookup(dirfd, address, flags & (FLAG_FOLLOW_FINAL | FLAG_REAL_IDS))? {
                Place::Disk(0) => Ok(top()),
                Place::Disk(row) => Ok(row),
                _ => Err(ENOENT),
            };
        }
        resolve_with(dirfd, flags, None, |path| copy_user_path(address, path))
    }
}

/// Resolve a path in kernel memory.
///
/// # Safety
/// As for `resolve`.
pub(crate) unsafe fn resolve_kernel(name: &[u8], dirfd: i32, follow: bool) -> Result<u64, i64> {
    // SAFETY: forwarded caller contract.
    unsafe { resolve_name(name, dirfd, if follow { FLAG_FOLLOW_FINAL } else { 0 }) }
}

/// Resolve an absolute path from the root of the disk, which may not be the
/// caller's.
///
/// # Safety
/// As for `resolve`.
pub(crate) unsafe fn resolve_from_top(name: &[u8]) -> Result<u64, i64> {
    // SAFETY: forwarded caller contract.
    unsafe { resolve_with(AT_FDCWD, FLAG_FOLLOW_FINAL, Some(top()), |path| store_name(name, path)) }
}

fn store_name(name: &[u8], path: &mut [u8; PATH_MAX]) -> Result<usize, i64> {
    if name.is_empty() {
        return Err(ENOENT);
    }
    for (to, from) in path.iter_mut().zip(name) {
        *to = *from;
    }
    *path.get_mut(name.len()).ok_or(ENAMETOOLONG)? = 0;
    Ok(name.len())
}

/// Resolve a path in kernel memory with the flags of a lookup.
///
/// # Safety
/// As for `resolve`.
pub(super) unsafe fn resolve_name(name: &[u8], dirfd: i32, flags: u32) -> Result<u64, i64> {
    // SAFETY: forwarded caller contract.
    unsafe { resolve_with(dirfd, flags, None, |path| store_name(name, path)) }
}

/// The size of a regular file that the process may execute.
///
/// # Safety
/// `row` was resolved during this system call.
#[cfg(target_os = "none")]
pub(crate) unsafe fn executable_size(row: u64) -> Result<u64, i64> {
    const EACCES: i64 = -13;
    // SAFETY: a resolved row stays complete and pinned during the call.
    unsafe {
        if r32(row + super::ext4_rows::node::KIND) != 1 {
            return Err(EACCES);
        }
        match ext4_node_permission(row as *const u8, 1, 0) {
            0 => Ok(u64::from(r32(row + super::ext4_rows::node::SIZE))),
            error => Err(error),
        }
    }
}

/// # Safety
/// As for `resolve`; `copy` stores a NUL-terminated path and returns its
/// length. `from` is the row where an absolute path starts, if it is not the
/// caller's root.
unsafe fn resolve_with(
    dirfd: i32, flags: u32, from: Option<u64>, copy: impl FnOnce(&mut [u8; PATH_MAX]) -> Result<usize, i64>,
) -> Result<u64, i64> {
    let ns = address!(ext4_namespace, *const u8) as u64;
    let mode = address!(ext4_root_mode, *const u32);
    let buffer = address!(ext4_path_buffer, *mut [u8; PATH_MAX]);
    let scratch = address!(ext4_path_scratch, *mut u8) as u64;
    let parent = flags & PARENT != 0;
    let mut walk = flags & (FLAG_FOLLOW_FINAL | FLAG_REAL_IDS) | FLAG_SEARCH_PERMISSION;

    // SAFETY: the serialized syscall is the only writer of these private
    // buffers. Access to user bytes ends here, before any root handoff.
    let on_disk = unsafe {
        let path = &mut *buffer;
        let length = copy(path)?;
        if mode.read_volatile() == 0 || r32(ns + NAMESPACE_COUNT) == 0 {
            return Err(ENOENT);
        }
        let is_private = from.is_none() && view::is_private();
        let (start, skipped) = match from {
            Some(row) => (row, 0),
            None if is_private => (0, 0),
            None => start_directory(path.get(..length).ok_or(ENAMETOOLONG)?, dirfd)?,
        };
        let length = shorten(path, length, skipped);
        if parent {
            split_parent(path, length, flags & TRIM_TRAILING != 0)?;
            walk |= FLAG_FOLLOW_FINAL;
        }
        // A path that comes here although the caller's root is in `/proc` began
        // outside of it.
        if is_private { None } else { Some((start, from.or_else(own_top).unwrap_or(0))) }
    };

    #[cfg(target_os = "none")]
    let callback = address!(search_permission, u64);
    #[cfg(not(target_os = "none"))]
    let callback = search_permission as *const () as u64;
    let mut row = 0u64;
    // SAFETY: arguments now name distinct kernel buffers, a pinned start
    // row and the search callback. The walker checks row bounds and type.
    let status = if let Some((start, root)) = on_disk { unsafe {
        with_kernel_root(|| ext4_namespace_lookup(
            ns, start, buffer as u64, walk, scratch, core::ptr::addr_of_mut!(row) as u64, callback, root,
        ))
    } } else {
        // SAFETY: nothing else uses the buffer.
        row = view::follow(unsafe { &mut *buffer }, dirfd, walk & (FLAG_FOLLOW_FINAL | FLAG_REAL_IDS))?;
        0
    };
    if status != 0 {
        return Err(-i64::from(status));
    }
    if parent {
        // SAFETY: the returned row stays pinned. The shortened path did
        // not search this final directory, so explicitly require execute.
        let status = unsafe {
            check_directory(row)?;
            ext4_node_permission(row as *const u8, 1, u32::from(flags & FLAG_REAL_IDS != 0))
        };
        if status != 0 {
            return Err(status);
        }
    }
    Ok(row)
}

/// Resolve an inode for a metadata query or update. A null path denotes a descriptor.
/// An empty AT_EMPTY_PATH string can also name the current directory.
/// Descriptors and working directories that are not on the disk have no row.
///
/// # Safety
/// The current process owns its pinned descriptors, mount and load plan.
pub unsafe fn metadata_target(
    dirfd: i32, path: u64, empty: bool, follow: bool,
) -> Result<Option<u64>, i64> {
    if path != 0 && !empty {
        let flags = if follow { FLAG_FOLLOW_FINAL } else { 0 };
        // SAFETY: resolve validates the whole user path before accessing it.
        return unsafe { resolve(path, dirfd, flags) }.map(Some);
    }
    if empty && dirfd == AT_FDCWD {
        let ns = address!(ext4_namespace, *const u8) as u64;
        // SAFETY: the namespace header and pinned cwd are stable on this BSP.
        unsafe {
            if r32(ns + NAMESPACE_COUNT) == 0 {
                return Err(ENOENT);
            }
            return Ok(current_directory().ok());
        }
    }
    let state = fd_table::kernel_user_fd_state_impl(dirfd as u64);
    if state == 0 {
        return Err(EBADF);
    }
    if state & fd_table::FD_EXT4_READ != 0 {
        let files = address!(kernel_user_ext4_files, *const u8) as u64;
        let index = fd_table::object_index(state);
        let description = files + (index * fd_table::EXT4_FD_SIZE) as u64;
        // SAFETY: the number of an open file selects one of the 32-byte records.
        // A regular file stores its pinned node in the final word.
        unsafe {
            if r32(description + fd_table::EXT4_FD_IN_USE_OFFSET as u64) != 1 {
                return Err(EBADF);
            }
            return Ok(Some(r64(description + 24)));
        }
    }
    let other = fd_table::FD_EVENTFD | fd_table::FD_PIPE_READ | fd_table::FD_PIPE_WRITE;
    if state & other != 0 || state & fd_table::FD_EXT4_DIR == 0 {
        return Ok(None);
    }
    directory_node(dirfd as u32).map(Some)
}
