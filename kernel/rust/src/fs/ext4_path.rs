//! Resolve user paths on the mounted snapshot. User bytes are copied on
//! the process root before any I/O. Only private storage crosses roots.

use super::ext4_lookup::{
    ext4_namespace_lookup, FLAG_CLEAN_DISK, FLAG_DISK_IO, FLAG_FOLLOW_FINAL,
    FLAG_REAL_IDS, FLAG_SEARCH_PERMISSION, NAME_MAX, PATH_MAX, PRIVATE_DEMAND_FLAGS,
};
use super::ext4_mutation::{
    check_directory, ext4_create_name, ext4_create_name_length, ext4_create_trailing,
    ext4_path_scratch,
};
use super::ext4_permissions::ext4_node_permission;
use super::ext4_rows::{
    ext4_namespace, kernel_symbol_pointer, kernel_user_cwd_node, kernel_user_ext4_files,
    r32, r64, read_uses_disk, NAMESPACE_COUNT, NAMESPACE_NODES,
};
use super::ext4_user::{snapshot_state, sparse_mount, with_kernel_root};
#[cfg(target_os = "none")]
use crate::{elf64::plan_query::user_readable_span, syscall::fd_table};
#[cfg(not(target_os = "none"))]
use crate::{fd_table, plan_query::user_readable_span};

pub(crate) const AT_FDCWD: i32 = -100;
pub(super) const PARENT: u32 = 2;
pub(super) const TRIM_TRAILING: u32 = 4;
const ENOENT: i64 = -2;
const EIO: i64 = -5;
const EBADF: i64 = -9;
const EFAULT: i64 = -14;
const EEXIST: i64 = -17;
const ENAMETOOLONG: i64 = -36;

#[allow(non_upper_case_globals)]
#[no_mangle]
pub static mut ext4_root_mode: u32 = 0;
#[allow(non_upper_case_globals)]
#[no_mangle]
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

/// # Safety
/// The BSP owns the descriptor table and all live ext4 descriptions.
unsafe fn start_directory(root: u64, absolute: bool, dirfd: i32) -> Result<u64, i64> {
    if absolute {
        return Ok(root);
    }
    if dirfd == AT_FDCWD {
        let slot = kernel_symbol_pointer!(kernel_user_cwd_node, *const u64);
        // SAFETY: cwd is a pinned row pointer or zero for the mount root.
        let cwd = unsafe { slot.read_volatile() };
        return Ok(if cwd == 0 { root } else { cwd });
    }
    directory_node(dirfd as u32)
}

fn directory_node(fd: u32) -> Result<u64, i64> {
    let description = fd_table::directory_description(fd)?;
    // SAFETY: a live directory description holds the pinned node in its
    // first word. The serialized caller keeps the descriptor table stable.
    Ok(unsafe { r64(description as u64) })
}

pub(crate) enum DirectoryTarget {
    Path(u64),
    Descriptor(u32),
}

/// Change the pinned cwd only after the final directory grants search.
/// fchdir always checks a real descriptor. AT_FDCWD has special meaning
/// only during pathname resolution.
///
/// # Safety
/// The serialized syscall owns the mount, cwd, process root, load plan,
/// credentials, descriptor table and the path walk's private buffers.
pub(crate) unsafe fn change_directory(target: DirectoryTarget) -> Result<(), i64> {
    let row = match target {
        // SAFETY: the path is checked and copied before any root switch.
        DirectoryTarget::Path(path) => unsafe { resolve(path, AT_FDCWD, FLAG_FOLLOW_FINAL) }?,
        DirectoryTarget::Descriptor(fd) => directory_node(fd)?,
    };
    let cwd = kernel_symbol_pointer!(kernel_user_cwd_node, *mut u64);
    // SAFETY: check_directory verifies membership and type before we read
    // permissions. The pinned row outlives the descriptor used to select it.
    unsafe {
        check_directory(row)?;
        let status = ext4_node_permission(row as *const u8, 1, 0);
        if status != 0 {
            return Err(status);
        }
        cwd.write_volatile(row);
    }
    Ok(())
}

/// # Safety
/// The BSP exclusively owns the private basename, length and trailing flag.
unsafe fn split_parent(path: &mut [u8; PATH_MAX], len: usize, trim: bool) -> Result<(), i64> {
    let trailing = kernel_symbol_pointer!(ext4_create_trailing, *mut u8);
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
    let dest = kernel_symbol_pointer!(ext4_create_name, *mut u8);
    let length = kernel_symbol_pointer!(ext4_create_name_length, *mut u32);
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
pub(super) unsafe fn resolve(address: u64, dirfd: i32, flags: u32) -> Result<u64, i64> {
    // SAFETY: forwarded caller contract.
    unsafe { resolve_with(dirfd, flags, |path| copy_user_path(address, path)) }
}

/// Resolve a path in kernel memory.
///
/// # Safety
/// As for `resolve`.
#[cfg(target_os = "none")]
pub(crate) unsafe fn resolve_kernel(name: &[u8], dirfd: i32, follow: bool) -> Result<u64, i64> {
    // SAFETY: forwarded caller contract.
    unsafe { resolve_name(name, dirfd, if follow { FLAG_FOLLOW_FINAL } else { 0 }) }
}

/// Resolve a path in kernel memory with the flags of a lookup.
///
/// # Safety
/// As for `resolve`.
pub(super) unsafe fn resolve_name(name: &[u8], dirfd: i32, flags: u32) -> Result<u64, i64> {
    let copy = |path: &mut [u8; PATH_MAX]| {
        if name.is_empty() {
            return Err(ENOENT);
        }
        for (to, from) in path.iter_mut().zip(name) {
            *to = *from;
        }
        *path.get_mut(name.len()).ok_or(ENAMETOOLONG)? = 0;
        Ok(name.len())
    };
    // SAFETY: forwarded caller contract.
    unsafe { resolve_with(dirfd, flags, copy) }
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
/// length.
unsafe fn resolve_with(
    dirfd: i32, flags: u32, copy: impl FnOnce(&mut [u8; PATH_MAX]) -> Result<usize, i64>,
) -> Result<u64, i64> {
    let ns = kernel_symbol_pointer!(ext4_namespace, *const u8) as u64;
    let mode = kernel_symbol_pointer!(ext4_root_mode, *const u32);
    let buffer = kernel_symbol_pointer!(ext4_path_buffer, *mut [u8; PATH_MAX]);
    let scratch = kernel_symbol_pointer!(ext4_path_scratch, *mut u8) as u64;
    let parent = flags & PARENT != 0;
    let mut walk = flags & (FLAG_FOLLOW_FINAL | FLAG_REAL_IDS) | FLAG_SEARCH_PERMISSION;

    // SAFETY: the serialized syscall is the only writer of these private
    // buffers. Access to user bytes ends here, before any root handoff.
    let start = unsafe {
        let path = &mut *buffer;
        let length = copy(path)?;
        if mode.read_volatile() == 0 || r32(ns + NAMESPACE_COUNT) == 0 {
            return Err(ENOENT);
        }
        let start = start_directory(ns + NAMESPACE_NODES, path.first() == Some(&b'/'), dirfd)?;
        if parent {
            split_parent(path, length, flags & TRIM_TRAILING != 0)?;
            walk |= FLAG_FOLLOW_FINAL;
        }
        start
    };

    // SAFETY: namespace flags are stable throughout the syscall.
    let (dirty, failed) = unsafe { snapshot_state() };
    walk |= if read_uses_disk(dirty, failed) {
        FLAG_CLEAN_DISK | PRIVATE_DEMAND_FLAGS
    // SAFETY: the BSP owns the mounted namespace.
    } else if unsafe { sparse_mount() } {
        PRIVATE_DEMAND_FLAGS
    } else {
        FLAG_DISK_IO
    };
    #[cfg(target_os = "none")]
    let callback = kernel_symbol_pointer!(search_permission, u64);
    #[cfg(not(target_os = "none"))]
    let callback = search_permission as *const () as u64;
    let mut row = 0u64;
    // SAFETY: arguments now name distinct kernel buffers, a pinned start
    // row and the search callback. The walker checks row bounds and type.
    let status = unsafe {
        with_kernel_root(|| ext4_namespace_lookup(
            ns, start, buffer as u64, walk, scratch, core::ptr::addr_of_mut!(row) as u64, callback,
        ))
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
/// Non-filesystem descriptors have no snapshot row.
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
        let ns = kernel_symbol_pointer!(ext4_namespace, *const u8) as u64;
        // SAFETY: the namespace header and pinned cwd are stable on this BSP.
        unsafe {
            if r32(ns + NAMESPACE_COUNT) == 0 {
                return Err(ENOENT);
            }
            return start_directory(ns + NAMESPACE_NODES, false, dirfd).map(Some);
        }
    }
    let state = fd_table::kernel_user_fd_state_impl(dirfd as u64);
    if state == 0 {
        return Err(EBADF);
    }
    if state & fd_table::FD_EXT4_READ != 0 {
        let files = kernel_symbol_pointer!(kernel_user_ext4_files, *const u8) as u64;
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
    // SAFETY: dirfd names a directory, so start_directory reads its live
    // description and never uses the fallback mount root.
    unsafe { start_directory(0, false, dirfd) }.map(Some)
}

/// SysV returns two INTEGER eightbytes in RAX and RDX respectively.
#[repr(C)]
pub struct PathResult {
    pub value: i64,
    pub status: u64,
}

/// # Safety
/// Same serialized process and mount requirements as resolve. The input
/// address itself is untrusted and is checked before each segment read.
#[no_mangle]
pub unsafe extern "sysv64" fn ext4_root_path_lookup(address: u64, dirfd: i32, flags: u32)
    -> PathResult
{
    // SAFETY: the syscall entry keeps all process and mount records stable.
    match unsafe { resolve(address, dirfd, flags) } {
        Ok(row) => PathResult { value: row as i64, status: 0 },
        Err(EIO) => PathResult { value: 0, status: 1 },
        Err(error) => PathResult { value: error, status: 2 },
    }
}
