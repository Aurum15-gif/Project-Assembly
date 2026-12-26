//! Linux open(2), openat(2) and creat(2) over the pinned ext4 namespace.

use super::{fd_table, plan_query::kernel_user_range_readable, IrqFrame};

const SYS_OPEN: u64 = 2;
const SYS_CREAT: u64 = 85;
const SYS_OPENAT: u64 = 257;
const OPEN_HOW_SIZE_VER0: u64 = 24;
const OPEN_HOW_SIZE_MAX: u64 = 4096;

const ERRNO_EIO: i64 = -5;
const ERRNO_EMFILE: i64 = -24;
const ERRNO_ENOENT: i64 = -2;
const ERRNO_EEXIST: i64 = -17;
const ERRNO_ENOTDIR: i64 = -20;
const ERRNO_EISDIR: i64 = -21;
const ERRNO_EINVAL: i64 = -22;
const ERRNO_ELOOP: i64 = -40;
const ERRNO_EFAULT: i64 = -14;
const ERRNO_E2BIG: i64 = -7;
const ERRNO_EOPNOTSUPP: i64 = -95;

const AT_FDCWD: i32 = -100;
const O_WRONLY: u32 = 1;
const O_RDWR: u32 = 2;
pub(super) const O_ACCMODE: u32 = 3;
const O_CREAT: u32 = 0x40;
const O_EXCL: u32 = 0x80;
const O_NOCTTY: u32 = 0x100;
pub(super) const O_TRUNC: u32 = 0x200;
pub(super) const O_NONBLOCK: u32 = 0x800;
const O_LARGEFILE: u32 = 0x8000;
pub(super) const O_DIRECTORY: u32 = 0x10000;
const O_NOFOLLOW: u32 = 0x20000;
pub(super) const O_CLOEXEC: u32 = 0x80000;
/// Only name a file, without the right to read or write it.
pub(super) const O_PATH: u32 = 0x200000;
const O_TMPFILE: u32 = 0x410000;

pub(super) const O_CREAT_EXCL: u32 = O_CREAT | O_EXCL;
const REGULAR_ALLOWED_FLAGS: u32 =
    O_ACCMODE | O_CLOEXEC | O_LARGEFILE | O_NOCTTY | O_NONBLOCK
        | O_DIRECTORY | O_NOFOLLOW | O_TRUNC | O_CREAT | O_EXCL | fd_table::O_APPEND;
const DIRECTORY_ALLOWED_FLAGS: u32 =
    O_CLOEXEC | O_LARGEFILE | O_NOCTTY | O_NONBLOCK | O_DIRECTORY | O_NOFOLLOW
        | O_PATH | O_EXCL;
/// The flags that mean something on Linux. `open` ignores all others, `openat2` refuses them.
const KNOWN_FLAGS: u32 = {
    const O_ASYNC: u32 = 0x2000;
    const O_NOATIME: u32 = 0x40000;
    const O_SYNC: u32 = 0x101000;
    REGULAR_ALLOWED_FLAGS | O_PATH | O_TMPFILE | O_ASYNC | O_NOATIME | O_SYNC | fd_table::O_DIRECT
};

const PATH_FOLLOW_FINAL: u32 = 1;
const PATH_PARENT: u32 = 3;

const NODE_KIND_OFFSET: u64 = 56;
const NODE_KIND_REGULAR: u32 = 1;
const NODE_KIND_FIFO: u32 = 5;
const NODE_KIND_SOCKET: u32 = 6;
const ERRNO_ENXIO: i64 = -6;
const NODE_KIND_DIRECTORY: u32 = 2;
const NODE_KIND_SYMLINK: u32 = 7;

const EXT4_FD_DIR_NODE_OFFSET: usize = 0;
const EXT4_FD_DIR_POS_OFFSET: usize = 24;
const EXT4_FD_FILE_OFFSET_OFFSET: usize = 0;
pub(super) const EXT4_FD_FILE_NODE_OFFSET: usize = 24;
const FD_CLOEXEC_STATE: u32 = 0x80;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct OpenRequest {
    dirfd: i32,
    path: u64,
    flags: u32,
    mode: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ExistingNode {
    Regular,
    Directory,
    Fifo,
    /// A link, a socket or a named pipe, which `O_PATH` can name.
    Named,
}

fn decode_request(
    syscall: u64,
    rdi: u64,
    rsi: u64,
    rdx: u64,
    r10: u64,
) -> Result<OpenRequest, i64> {
    match syscall {
        SYS_OPEN => Ok(OpenRequest {
            dirfd: AT_FDCWD,
            path: rdi,
            flags: rsi as u32 & KNOWN_FLAGS,
            mode: rdx as u32,
        }),
        SYS_CREAT => Ok(OpenRequest {
            dirfd: AT_FDCWD,
            path: rdi,
            flags: O_CREAT | O_WRONLY | O_TRUNC,
            mode: rsi as u32,
        }),
        SYS_OPENAT => Ok(OpenRequest {
            dirfd: rdi as u32 as i32,
            path: rsi,
            flags: rdx as u32 & KNOWN_FLAGS,
            mode: r10 as u32,
        }),
        _ => Err(ERRNO_EINVAL),
    }
}

/// Use the same final-component policy as the original syscall path resolver.
const fn path_lookup_flags(flags: u32) -> u32 {
    if flags & O_NOFOLLOW == 0 && flags & O_CREAT_EXCL != O_CREAT_EXCL {
        PATH_FOLLOW_FINAL
    } else {
        0
    }
}

/// Check existing nodes in the same order as openat's old handler.
fn classify_existing_node(kind: u32, flags: u32) -> Result<ExistingNode, i64> {
    if flags & O_CREAT_EXCL == O_CREAT_EXCL {
        return Err(ERRNO_EEXIST);
    }
    match kind {
        NODE_KIND_REGULAR => Ok(ExistingNode::Regular),
        NODE_KIND_DIRECTORY => Ok(ExistingNode::Directory),
        NODE_KIND_FIFO | NODE_KIND_SOCKET | NODE_KIND_SYMLINK if flags & O_PATH != 0 => Ok(ExistingNode::Named),
        NODE_KIND_FIFO if flags & O_DIRECTORY == 0 => Ok(ExistingNode::Fifo),
        NODE_KIND_FIFO => Err(ERRNO_ENOTDIR),
        NODE_KIND_SOCKET => Err(if flags & O_DIRECTORY != 0 { ERRNO_ENOTDIR } else { ERRNO_ENXIO }),
        NODE_KIND_SYMLINK => {
            if flags & O_DIRECTORY != 0 {
                Err(ERRNO_ENOTDIR)
            } else {
                Err(ERRNO_ELOOP)
            }
        }
        _ => Err(ERRNO_ENOENT),
    }
}

/// Validate regular-file flags and return the DAC permission request.
fn regular_permission_request(flags: u32, creating: bool) -> Result<u32, i64> {
    if flags & O_DIRECTORY != 0 {
        return Err(ERRNO_ENOTDIR);
    }
    let access = flags & O_ACCMODE;
    if access == O_ACCMODE || flags & !REGULAR_ALLOWED_FLAGS != 0 {
        return Err(ERRNO_EINVAL);
    }
    if flags & O_TRUNC != 0 && access == 0 {
        return Err(ERRNO_EINVAL);
    }
    if creating {
        return Ok(3); // parent write and search
    }
    Ok(match access {
        0 => 4, // read
        O_WRONLY => 2, // write
        O_RDWR => 6, // read and write
        _ => return Err(ERRNO_EINVAL),
    })
}

/// Preserve directory-open error precedence before checking permissions.
fn directory_open_result(root_mounted: bool, flags: u32) -> Result<(), i64> {
    if flags & O_CREAT != 0 {
        return Err(ERRNO_EISDIR);
    }
    if !root_mounted {
        return Err(ERRNO_ENOENT);
    }
    let access = flags & O_ACCMODE;
    if access == O_ACCMODE {
        return Err(ERRNO_EINVAL);
    }
    if access != 0 {
        return Err(ERRNO_EISDIR);
    }
    if flags & !DIRECTORY_ALLOWED_FLAGS != 0 {
        return Err(ERRNO_EINVAL);
    }
    Ok(())
}

#[inline]
const fn file_record_flags(flags: u32) -> u32 {
    (flags & (O_ACCMODE | O_NONBLOCK | O_NOFOLLOW | O_PATH | fd_table::O_APPEND)) | O_LARGEFILE
}

#[inline]
const fn directory_record_flags(flags: u32) -> u32 {
    (flags & (O_NONBLOCK | O_DIRECTORY | O_NOFOLLOW | O_PATH)) | O_LARGEFILE
}

#[inline]
const fn descriptor_state(index: usize, directory: bool, flags: u32) -> u32 {
    (if directory {
        fd_table::FD_EXT4_DIR | fd_table::directory_bits(index)
    } else {
        fd_table::FD_EXT4_READ | fd_table::object_bits(index)
    })
        | if flags & O_CLOEXEC != 0 {
            FD_CLOEXEC_STATE
        } else {
            0
        }
}

/// Select the first free row in the supplied half-open range.
fn first_free_slot(
    start: usize,
    end: usize,
    mut is_in_use: impl FnMut(usize) -> bool,
) -> Option<usize> {
    let mut index = start;
    while index < end {
        if !is_in_use(index) {
            return Some(index);
        }
        index += 1;
    }
    None
}

use crate::fs::ext4_path::ext4_root_mode;
use crate::storage::kernel_user_ext4_files;

use crate::fs::ext4_path;
use crate::fs::ext4_permissions::ext4_node_permission;
use crate::fs::ext4_user::ext4_user_resize_file;

#[inline]
fn ext4_files_pointer() -> *mut u8 {
    address!(kernel_user_ext4_files, *mut u8)
}

#[inline]
fn root_mode_pointer() -> *const u32 {
    address!(ext4_root_mode, *const u32)
}

pub(super) fn descriptor_record(index: usize) -> Option<*mut u8> {
    if index >= fd_table::EXT4_FD_COUNT {
        return None;
    }
    let offset = index.checked_mul(fd_table::EXT4_FD_SIZE)?;
    let base = ext4_files_pointer() as u64;
    let address = base.checked_add(offset as u64)?;
    Some(address as *mut u8)
}

#[inline]
unsafe fn read_record_u32(record: *const u8, offset: usize) -> u32 {
    // SAFETY: record is one of the fixed 32-byte descriptor rows and offset
    // names an in-row u32 field.
    unsafe { core::ptr::read_unaligned(record.add(offset).cast::<u32>()) }
}

#[inline]
unsafe fn write_record_u32(record: *mut u8, offset: usize, value: u32) {
    // SAFETY: record is one of the fixed 32-byte descriptor rows and offset
    // names an in-row u32 field.
    unsafe { core::ptr::write_unaligned(record.add(offset).cast::<u32>(), value) };
}

#[inline]
unsafe fn write_record_u64(record: *mut u8, offset: usize, value: u64) {
    // SAFETY: record is one of the fixed 32-byte descriptor rows and offset
    // names an in-row u64 field.
    unsafe { core::ptr::write_unaligned(record.add(offset).cast::<u64>(), value) };
}

fn first_unused_file() -> Option<usize> {
    first_free_slot(fd_table::FILE_FD_BASE, fd_table::FILE_FD_END, record_in_use)
}

fn first_unused_directory() -> Option<usize> {
    first_free_slot(0, fd_table::DIRECTORY_FD_COUNT, |number| {
        record_in_use(fd_table::directory_row_of(number))
    })
}

fn record_in_use(index: usize) -> bool {
    let Some(record) = descriptor_record(index) else {
        return true;
    };
    // SAFETY: descriptor_record checked the index and returned its fixed row.
    unsafe { read_record_u32(record, fd_table::EXT4_FD_IN_USE_OFFSET) != 0 }
}

fn initialize_directory_record(number: usize, node: u64, flags: u32) -> Result<(), i64> {
    let Some(record) = descriptor_record(fd_table::directory_row_of(number)) else {
        return Err(ERRNO_EIO);
    };
    // SAFETY: the directory's row is inside the descriptor table. All
    // fields written below are part of the 32-byte directory description.
    unsafe {
        write_record_u64(record, EXT4_FD_DIR_NODE_OFFSET, node);
        write_record_u64(record, EXT4_FD_DIR_POS_OFFSET, 0);
        write_record_u32(record, fd_table::EXT4_FD_REFS_OFFSET, 0);
        write_record_u32(record, fd_table::EXT4_FD_IN_USE_OFFSET, 1);
        write_record_u32(record, fd_table::EXT4_FD_FLAGS_OFFSET, directory_record_flags(flags));
        write_record_u32(record, fd_table::EXT4_FD_MOUNT_OFFSET, super::view::last_mount(Some(node)));
    }
    Ok(())
}

fn initialize_file_record(index: usize, node: u64, flags: u32) -> Result<(), i64> {
    let Some(record) = descriptor_record(index) else {
        return Err(ERRNO_EIO);
    };
    // SAFETY: index is within the final four fixed descriptor rows. All
    // fields written below are part of the 32-byte regular-file description.
    unsafe {
        write_record_u64(record, EXT4_FD_FILE_OFFSET_OFFSET, 0);
        write_record_u64(record, EXT4_FD_FILE_NODE_OFFSET, node);
        write_record_u32(record, fd_table::EXT4_FD_REFS_OFFSET, 0);
        write_record_u32(record, fd_table::EXT4_FD_IN_USE_OFFSET, 1);
        write_record_u32(record, fd_table::EXT4_FD_FLAGS_OFFSET, file_record_flags(flags));
        write_record_u32(record, fd_table::EXT4_FD_MOUNT_OFFSET, super::view::last_mount(Some(node)));
    }
    Ok(())
}

fn publish_descriptor(fd: u64, index: usize, directory: bool, flags: u32) -> i64 {
    let state = descriptor_state(index, directory, flags);
    // SAFETY: index was selected from the bounded directory or file row range;
    // the descriptor helpers bounds-check the Linux fd before publishing it.
    fd_table::kernel_user_fd_acquire_impl(fd, state);
    fd_table::kernel_user_fd_store_impl(fd, state);
    fd as i64
}

fn open_directory(row: u64, flags: u32) -> i64 {
    // SAFETY: ext4 path lookup returned a pinned row and root_mode is a
    // kernel-owned mount state word.
    let mounted = unsafe { core::ptr::read_volatile(root_mode_pointer()) != 0 };
    if let Err(error) = directory_open_result(mounted, flags) {
        return error;
    }
    // SAFETY: the resolver pinned the directory row for this serialized call.
    let permission = unsafe { ext4_node_permission(row as *const u8, 4, 0) };
    if permission < 0 && flags & O_PATH == 0 {
        return permission;
    }
    let fd = fd_table::kernel_user_fd_lowest_free_impl(0);
    if fd == u64::MAX {
        return ERRNO_EMFILE;
    }
    let Some(index) = first_unused_directory() else {
        return ERRNO_EMFILE;
    };
    if let Err(error) = initialize_directory_record(index, row, flags) {
        return error;
    }
    let fd = publish_descriptor(fd, index, true, flags);
    if flags & O_PATH == 0 {
        // SAFETY: the new descriptor pins the row.
        unsafe { super::inotify::about(row, super::inotify::OPEN) };
    }
    fd
}

fn open_regular(row_or_parent: u64, flags: u32, mode: u32, creating: bool) -> i64 {
    let requested = match regular_permission_request(flags, creating) {
        Ok(requested) => requested,
        Err(error) => return error,
    };
    // Creation checks the parent write/search permission; an existing file
    // checks the selected inode against the requested open access mode.
    // SAFETY: row_or_parent is pinned by the path resolver for this syscall.
    let permission = unsafe {
        ext4_node_permission(row_or_parent as *const u8, requested, 0)
    };
    if permission < 0 {
        return permission;
    }

    let fd = fd_table::kernel_user_fd_lowest_free_impl(0);
    if fd == u64::MAX {
        return ERRNO_EMFILE;
    }
    let Some(index) = first_unused_file() else {
        return ERRNO_EMFILE;
    };

    let row = if creating {
        // SAFETY: the path resolver populated the private basename for this
        // pinned parent. create_file owns its mutation checks and publishes
        // only a complete row.
        match unsafe { super::ext4_entries::create_file(row_or_parent, mode) } {
            Ok(row) => row,
            Err(error) => return error,
        }
    } else {
        if flags & O_TRUNC != 0 {
            // SAFETY: row is the pinned existing regular-file row.
            let status = unsafe { ext4_user_resize_file(row_or_parent, 0) };
            if status < 0 {
                return status;
            }
            // SAFETY: as above.
            unsafe { super::inotify::about(row_or_parent, super::inotify::MODIFY) };
        }
        row_or_parent
    };

    if let Err(error) = initialize_file_record(index, row, flags) {
        return error;
    }
    let fd = publish_descriptor(fd, index, false, flags);
    // SAFETY: the new descriptor pins the row.
    unsafe { super::inotify::about(row, super::inotify::OPEN) };
    fd
}

fn open_fifo(row: u64, flags: u32) -> i64 {
    let requested = match super::named_pipes::wanted_access(flags) {
        Ok(requested) => requested,
        Err(error) => return error,
    };
    // SAFETY: the resolver pinned the row for this serialized call.
    let permission = unsafe { ext4_node_permission(row as *const u8, requested, 0) };
    if permission < 0 {
        return permission;
    }
    super::named_pipes::open(row, flags, |place| {
        let fd = name_file(row, flags);
        if fd >= 0 {
            let state = fd_table::kernel_user_fd_state_impl(fd as u64);
            if let Some(record) = descriptor_record(fd_table::object_index(state)) {
                // SAFETY: the record was just made for this descriptor.
                unsafe { write_record_u64(record, EXT4_FD_FILE_OFFSET_OFFSET, place) };
            }
            // SAFETY: the new descriptor pins the row.
            unsafe { super::inotify::about(row, super::inotify::OPEN) };
        }
        fd
    })
}

/// Name a file that is not a directory, for which nobody needs a right to it.
fn name_file(row: u64, flags: u32) -> i64 {
    if flags & O_DIRECTORY != 0 {
        return ERRNO_ENOTDIR;
    }
    let fd = fd_table::kernel_user_fd_lowest_free_impl(0);
    let Some(index) = first_unused_file().filter(|_| fd != u64::MAX) else { return ERRNO_EMFILE };
    if let Err(error) = initialize_file_record(index, row, flags) {
        return error;
    }
    publish_descriptor(fd, index, false, flags)
}

/// Whether a system call uses a descriptor in a way that is not possible if it
/// only names a file (`O_PATH`).
pub(super) fn needs_open_file(frame: &IrqFrame) -> bool {
    use super::{fd_cloexec::{F_GETFD, F_SETFD}, fd_dup::{F_DUPFD, F_DUPFD_CLOEXEC}, nr};
    const MAP_ANONYMOUS: u64 = 0x20;
    let only_names = |fd: u64| {
        let state = fd_table::kernel_user_fd_state_impl(u64::from(fd as u32));
        state & fd_table::FD_EXT4_READ != 0 && fd_table::status_flags(state) & i64::from(O_PATH) != 0
    };
    match frame.rax {
        nr::READ | nr::WRITE | nr::READV | nr::WRITEV | nr::PREAD64 | nr::PWRITE64 | nr::PREADV | nr::PWRITEV
        | nr::PREADV2 | nr::PWRITEV2 | nr::LSEEK | nr::IOCTL | nr::FLOCK | nr::FTRUNCATE | nr::FALLOCATE
        | nr::FADVISE64 | nr::READAHEAD | nr::FSYNC | nr::FDATASYNC | nr::SYNC_FILE_RANGE | nr::SYNCFS
        | nr::FCHMOD | nr::FCHOWN | nr::FSETXATTR | nr::FGETXATTR | nr::FLISTXATTR | nr::FREMOVEXATTR => {
            only_names(frame.rdi)
        }
        nr::FCNTL => {
            !matches!(frame.rsi as u32, F_GETFD | F_SETFD | F_DUPFD | F_DUPFD_CLOEXEC | fd_table::F_GETFL)
                && only_names(frame.rdi)
        }
        nr::UTIMENSAT | nr::FUTIMESAT => frame.rsi == 0 && only_names(frame.rdi),
        nr::COPY_FILE_RANGE => only_names(frame.rdi) || only_names(frame.rdx),
        nr::SPLICE => only_names(frame.rdi) || only_names(frame.rdx),
        nr::SENDFILE | nr::TEE => only_names(frame.rdi) || only_names(frame.rsi),
        nr::EPOLL_CTL => only_names(frame.rdx),
        nr::MMAP => frame.r10 & MAP_ANONYMOUS == 0 && only_names(frame.r8),
        _ => false,
    }
}

/// `memfd_create(name, flags)`. The name is only checked, because nothing
/// shows it.
pub(super) fn memfd_create(name: u64, flags: u32) -> i64 {
    const CLOEXEC: u32 = 1;
    const ALLOW_SEALING: u32 = 2;
    const NOEXEC_SEAL: u32 = 8;
    const EXEC: u32 = 0x10;
    const NAME_MAX: u64 = 249;
    if flags & !(CLOEXEC | ALLOW_SEALING | NOEXEC_SEAL | EXEC) != 0
        || flags & (NOEXEC_SEAL | EXEC) == NOEXEC_SEAL | EXEC
    {
        return ERRNO_EINVAL;
    }
    let mut length = 0;
    loop {
        let Some(address) = name.checked_add(length) else { return ERRNO_EFAULT };
        if super::plan_query::kernel_user_range_readable(address, 1) == 0 {
            return ERRNO_EFAULT;
        }
        // SAFETY: this byte was just checked.
        if unsafe { (address as *const u8).read() } == 0 {
            break;
        }
        length += 1;
        if length > NAME_MAX {
            return ERRNO_EINVAL;
        }
    }
    let fd = fd_table::kernel_user_fd_lowest_free_impl(0);
    if fd == u64::MAX {
        return ERRNO_EMFILE;
    }
    let Some(index) = first_unused_file() else { return ERRNO_EMFILE };
    use super::seals::{EXEC as SEAL_EXEC, SEAL, SEALABLE};
    let executable = flags & NOEXEC_SEAL == 0;
    let seals = SEALABLE | match (executable, flags & ALLOW_SEALING != 0) {
        (false, _) => SEAL_EXEC,
        (true, true) => 0,
        (true, false) => SEAL,
    };
    let flags = O_RDWR | if flags & CLOEXEC != 0 { O_CLOEXEC } else { 0 };
    // SAFETY: the serialized call owns the mounted snapshot. The descriptor
    // pins the new row before anything else can take it.
    let row = match unsafe { super::ext4_entries::create_unnamed(seals, executable) } {
        Ok(row) => row,
        Err(error) => return error,
    };
    if let Err(error) = initialize_file_record(index, row, flags) {
        return error;
    }
    publish_descriptor(fd, index, false, flags)
}

fn open_existing(row: u64, flags: u32, mode: u32) -> i64 {
    if row == 0 {
        return ERRNO_EIO;
    }
    let Some(kind_address) = row.checked_add(NODE_KIND_OFFSET) else {
        return ERRNO_EIO;
    };
    // SAFETY: the path resolver returned a complete, pinned 64-byte node row.
    let kind = unsafe { core::ptr::read_unaligned(kind_address as *const u32) };
    match classify_existing_node(kind, flags) {
        Ok(ExistingNode::Directory) => open_directory(row, flags),
        Ok(ExistingNode::Regular) if flags & O_PATH != 0 => name_file(row, flags),
        Ok(ExistingNode::Fifo) => open_fifo(row, flags),
        Ok(ExistingNode::Named) => name_file(row, flags),
        Ok(ExistingNode::Regular) => open_regular(row, flags, mode, false),
        Err(error) => error,
    }
}

fn lookup_path(path: u64, dirfd: i32, flags: u32) -> Result<u64, i64> {
    // SAFETY: the ext4 resolver validates and copies every user path segment;
    // the process root and pinned cwd are stable during syscall entry.
    unsafe { ext4_path::resolve(path, dirfd, flags) }
}

fn open_device(node: &super::devices::Node, flags: u32) -> i64 {
    if flags & O_CREAT_EXCL == O_CREAT_EXCL {
        return ERRNO_EEXIST;
    }
    if node.is_directory() {
        if flags & (O_ACCMODE | O_CREAT) != 0 {
            return ERRNO_EISDIR;
        }
        let denied = node.permission(4);
        return if denied != 0 { denied } else { super::event_files::open_directory(node.state, flags & O_CLOEXEC) };
    }
    if flags & O_DIRECTORY != 0 {
        return ERRNO_ENOTDIR;
    }
    if flags & O_PATH != 0 {
        return super::devices::open_name(node, flags & O_CLOEXEC);
    }
    let requested = match flags & O_ACCMODE {
        0 => 4,
        O_WRONLY => 2,
        _ => 6,
    };
    let denied = node.permission(requested);
    if denied != 0 {
        return denied;
    }
    if let Some(device) = node.input() {
        return super::event_files::open_input(device, flags & (fd_table::O_NONBLOCK | O_CLOEXEC));
    }
    if node.is_screen() {
        return super::event_files::open_screen(flags & (fd_table::O_NONBLOCK | O_CLOEXEC));
    }
    if node.is_render() {
        return super::event_files::open_render(flags & (fd_table::O_NONBLOCK | O_CLOEXEC));
    }
    if let Some(number) = node.driver() {
        return super::event_files::open_driver(number, flags & (fd_table::O_NONBLOCK | O_CLOEXEC));
    }
    if node.is_disk() {
        return super::disk_device::open(flags & O_ACCMODE, flags & (fd_table::O_NONBLOCK | O_CLOEXEC));
    }
    if node.is_sound() {
        return super::event_files::open_sound(node.state, flags & (fd_table::O_NONBLOCK | O_CLOEXEC));
    }
    let terminal = fd_table::is_terminal(node.state);
    if terminal {
        const ENXIO: i64 = -6;
        if node.is_own_terminal() && !super::terminal::controls_caller() {
            return ENXIO;
        }
        const O_NOCTTY: u32 = 0o400;
        if flags & O_NOCTTY == 0 && !node.is_console() {
            super::terminal::opened();
        }
    }
    let fd = super::devices::open(node, flags & O_CLOEXEC != 0);
    if terminal && fd >= 0 {
        fd_table::set_status_flags(fd as u64, u64::from(flags));
    }
    fd
}

fn open_target(target: super::own_files::Target, flags: u32, mode: u32) -> i64 {
    use super::own_files::Target;
    match target {
        Target::Device(node) => open_device(node, flags),
        Target::System(row) => super::system_files::open(row, flags),
        Target::Disk(row) => open_existing(row, flags, mode),
        Target::Unnamed(_) => ERRNO_ENXIO,
    }
}

fn open_request(mut request: OpenRequest) -> i64 {
    use super::own_files;
    if let Some(result) = super::named_pipes::go_on() {
        return result;
    }
    if request.flags & O_PATH != 0 {
        // The other flags have no meaning with this one.
        request.flags &= O_PATH | O_CLOEXEC | O_DIRECTORY | O_NOFOLLOW;
    }
    if let Some(found) = own_files::lookup(request.dirfd, request.path) {
        const ERRNO_ELOOP: i64 = -40;
        return match found {
            Err(error) => error,
            Ok(_) if request.flags & O_CREAT_EXCL == O_CREAT_EXCL => ERRNO_EEXIST,
            Ok(_) if request.flags & O_NOFOLLOW != 0 => ERRNO_ELOOP,
            Ok(target) => open_target(target, request.flags, request.mode),
        };
    }
    if let Some(node) = super::devices::lookup(request.dirfd, request.path) {
        return open_device(node, request.flags);
    }
    let follow = path_lookup_flags(request.flags) & PATH_FOLLOW_FINAL != 0;
    if let Some(found) = super::system_files::lookup(request.dirfd, request.path, follow) {
        return found.map_or_else(|error| error, |row| super::system_files::open(row, request.flags));
    }
    match lookup_path(
        request.path,
        request.dirfd,
        path_lookup_flags(request.flags),
    ) {
        Ok(row) => return open_existing(row, request.flags, request.mode),
        Err(ERRNO_ENOENT) => {}
        Err(error) => return error,
    }
    if follow {
        if let Some(found) = own_files::behind_link(request.dirfd, request.path) {
            return found.map_or_else(|error| error, |target| open_target(target, request.flags, request.mode));
        }
    }
    match request.flags & O_CREAT {
        0 => ERRNO_ENOENT,
        _ => {
            match lookup_path(request.path, request.dirfd, PATH_PARENT) {
                Ok(parent) => {
                    if parent == 0 {
                        return ERRNO_EIO;
                    }
                    let Some(kind_address) = parent.checked_add(NODE_KIND_OFFSET) else {
                        return ERRNO_EIO;
                    };
                    // SAFETY: parent is the path resolver's pinned final directory.
                    let kind = unsafe {
                        core::ptr::read_unaligned(kind_address as *const u32)
                    };
                    if kind != NODE_KIND_DIRECTORY {
                        return ERRNO_ENOTDIR;
                    }
                    open_regular(parent, request.flags, request.mode, true)
                }
                Err(error) => error,
            }
        }
    }
}

/// Validate the variable-sized open_how ABI before touching its user fields.
fn openat2_size(size: u64) -> Result<(), i64> {
    if size < OPEN_HOW_SIZE_VER0 {
        Err(ERRNO_EINVAL)
    } else if size > OPEN_HOW_SIZE_MAX {
        Err(ERRNO_E2BIG)
    } else {
        Ok(())
    }
}

/// Decode the fields supported by this single-ext4-root path walker.
/// NO_XDEV and NO_MAGICLINKS are inherently satisfied because there are no
/// mount transitions or magic-link objects in the mounted snapshot.
fn decode_openat2_fields(
    flags: u64,
    mode: u64,
    resolve: u64,
) -> Result<(u32, u32), i64> {
    if flags >> 32 != 0 || mode >> 32 != 0 {
        return Err(ERRNO_EINVAL);
    }
    if resolve & !0x3f != 0 {
        return Err(ERRNO_EINVAL);
    }
    if resolve & !(0x01 | 0x02) != 0 {
        return Err(ERRNO_EOPNOTSUPP);
    }
    let flags = flags as u32;
    let mode = mode as u32;
    if mode & !0o7777 != 0 {
        return Err(ERRNO_EINVAL);
    }
    if flags & O_TMPFILE == O_TMPFILE {
        return Err(ERRNO_EOPNOTSUPP);
    }
    if mode != 0 && flags & O_CREAT == 0 {
        return Err(ERRNO_EINVAL);
    }
    Ok((flags, mode))
}

/// SysV adapter for the open/openat/creat syscall branches.
///
/// # Safety
/// frame must point to the current writable, kernel-owned IRQ frame.
pub unsafe extern "sysv64" fn kernel_user_open_compat(frame: *mut IrqFrame) -> u32 {
    if frame.is_null() {
        return 0;
    }
    // SAFETY: the dispatcher passes the current mutable IRQ frame.
    let frame = unsafe { &mut *frame };
    let request = decode_request(
        frame.rax,
        frame.rdi,
        frame.rsi,
        frame.rdx,
        frame.r10,
    );
    let result = match request {
        Ok(request) => open_request(request),
        Err(error) => error,
    };
    frame.rax = result as u64;
    0
}

/// SysV adapter for openat2(dirfd, pathname, how, size).
///
/// # Safety
/// frame must point to the current writable, kernel-owned IRQ frame.
pub unsafe extern "sysv64" fn kernel_user_openat2_compat(frame: *mut IrqFrame) -> u32 {
    if frame.is_null() {
        return 0;
    }
    // SAFETY: the dispatcher passes the current mutable IRQ frame.
    let frame = unsafe { &mut *frame };
    let result = match openat2_size(frame.r10) {
        Err(error) => error,
        Ok(()) => {
            if kernel_user_range_readable(frame.rdx, frame.r10) == 0 {
                ERRNO_EFAULT
            } else {
                let Some(mode_address) = frame.rdx.checked_add(8) else {
                    frame.rax = ERRNO_EFAULT as u64;
                    return 0;
                };
                let Some(resolve_address) = frame.rdx.checked_add(16) else {
                    frame.rax = ERRNO_EFAULT as u64;
                    return 0;
                };
                // SAFETY: the complete open_how user range was validated above.
                let (flags, mode, resolve) = unsafe {
                    (
                        core::ptr::read_unaligned(frame.rdx as *const u64),
                        core::ptr::read_unaligned(mode_address as *const u64),
                        core::ptr::read_unaligned(resolve_address as *const u64),
                    )
                };
                match decode_openat2_fields(flags, mode, resolve) {
                    Ok((flags, mode)) => open_request(OpenRequest {
                        dirfd: frame.rdi as u32 as i32,
                        path: frame.rsi,
                        flags,
                        mode,
                    }),
                    Err(error) => error,
                }
            }
        }
    };
    frame.rax = result as u64;
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn openat2_checks_open_how_size_and_full_flag_width() {
        assert_eq!(openat2_size(OPEN_HOW_SIZE_VER0 - 1), Err(ERRNO_EINVAL));
        assert_eq!(openat2_size(OPEN_HOW_SIZE_VER0), Ok(()));
        assert_eq!(openat2_size(OPEN_HOW_SIZE_MAX), Ok(()));
        assert_eq!(openat2_size(OPEN_HOW_SIZE_MAX + 1), Err(ERRNO_E2BIG));
        assert_eq!(decode_openat2_fields(1u64 << 32, 0, 0), Err(ERRNO_EINVAL));
        assert_eq!(decode_openat2_fields(0, 1u64 << 32, 0), Err(ERRNO_EINVAL));
    }

    #[test]
    fn openat2_supports_simple_create_and_single_root_resolve_constraints() {
        assert_eq!(
            decode_openat2_fields(O_CREAT as u64, 0o640, 0),
            Ok((O_CREAT, 0o640))
        );
        assert_eq!(
            decode_openat2_fields(O_CLOEXEC as u64, 0, 0x01 | 0x02),
            Ok((O_CLOEXEC, 0))
        );
        assert_eq!(decode_openat2_fields(0, 0o600, 0), Err(ERRNO_EINVAL));
        assert_eq!(
            decode_openat2_fields(O_TMPFILE as u64, 0o600, 0),
            Err(ERRNO_EOPNOTSUPP)
        );
        assert_eq!(decode_openat2_fields(0, 0, 0x04), Err(ERRNO_EOPNOTSUPP));
        assert_eq!(decode_openat2_fields(0, 0, 0x40), Err(ERRNO_EINVAL));
    }

    #[test]
    fn syscall_abi_decodes_open_openat_and_creat_arguments() {
        assert_eq!(
            decode_request(SYS_OPEN, 0x1000, O_RDWR as u64, 0o640, 0),
            Ok(OpenRequest {
                dirfd: AT_FDCWD,
                path: 0x1000,
                flags: O_RDWR,
                mode: 0o640,
            })
        );
        assert_eq!(
            decode_request(SYS_OPENAT, 7, 0x2000, O_CREAT as u64, 0o600),
            Ok(OpenRequest {
                dirfd: 7,
                path: 0x2000,
                flags: O_CREAT,
                mode: 0o600,
            })
        );
        assert_eq!(
            decode_request(SYS_CREAT, 0x3000, 0o644, 0, 0),
            Ok(OpenRequest {
                dirfd: AT_FDCWD,
                path: 0x3000,
                flags: O_CREAT | O_WRONLY | O_TRUNC,
                mode: 0o644,
            })
        );
        assert_eq!(decode_request(999, 0, 0, 0, 0), Err(ERRNO_EINVAL));
        // Proton's start script gives a mode instead of flags.
        for (syscall, arguments) in [(SYS_OPEN, [0, 0o644, 0]), (SYS_OPENAT, [0, 0, 0o644])] {
            let [first, second, third] = arguments;
            let flags = decode_request(syscall, first, second, third, 0).map(|request| request.flags);
            assert_eq!(flags, Ok(O_EXCL | O_NOCTTY));
        }
    }

    #[test]
    fn path_lookup_follows_final_links_unless_nofollow_or_exclusive_create() {
        assert_eq!(path_lookup_flags(0), PATH_FOLLOW_FINAL);
        assert_eq!(path_lookup_flags(O_CREAT), PATH_FOLLOW_FINAL);
        assert_eq!(path_lookup_flags(O_NOFOLLOW), 0);
        assert_eq!(path_lookup_flags(O_CREAT_EXCL), 0);
        assert_eq!(path_lookup_flags(O_CREAT | O_EXCL | O_NOFOLLOW), 0);
    }

    #[test]
    fn exclusive_creation_wins_before_existing_node_type_checks() {
        assert_eq!(
            classify_existing_node(NODE_KIND_REGULAR, O_CREAT_EXCL),
            Err(ERRNO_EEXIST)
        );
        assert_eq!(
            classify_existing_node(NODE_KIND_DIRECTORY, O_CREAT_EXCL),
            Err(ERRNO_EEXIST)
        );
        assert_eq!(
            classify_existing_node(NODE_KIND_SYMLINK, O_CREAT_EXCL),
            Err(ERRNO_EEXIST)
        );
        assert_eq!(
            classify_existing_node(NODE_KIND_SYMLINK, O_NOFOLLOW),
            Err(ERRNO_ELOOP)
        );
        for kind in [NODE_KIND_SYMLINK, NODE_KIND_SOCKET, NODE_KIND_FIFO] {
            assert_eq!(classify_existing_node(kind, O_NOFOLLOW | O_PATH), Ok(ExistingNode::Named));
        }
        assert_eq!(
            classify_existing_node(NODE_KIND_SYMLINK, O_NOFOLLOW | O_DIRECTORY),
            Err(ERRNO_ENOTDIR)
        );
        assert_eq!(
            classify_existing_node(NODE_KIND_DIRECTORY, 0),
            Ok(ExistingNode::Directory)
        );
        assert_eq!(
            classify_existing_node(NODE_KIND_REGULAR, 0),
            Ok(ExistingNode::Regular)
        );
        assert_eq!(classify_existing_node(99, 0), Err(ERRNO_ENOENT));
    }

    #[test]
    fn regular_file_flag_validation_and_permissions_match_open_modes() {
        assert_eq!(regular_permission_request(0, false), Ok(4));
        assert_eq!(regular_permission_request(O_WRONLY, false), Ok(2));
        assert_eq!(regular_permission_request(O_RDWR, false), Ok(6));
        assert_eq!(regular_permission_request(O_CREAT | O_WRONLY, true), Ok(3));
        assert_eq!(regular_permission_request(3, false), Err(ERRNO_EINVAL));
        assert_eq!(regular_permission_request(O_TRUNC, false), Err(ERRNO_EINVAL));
        assert_eq!(regular_permission_request(O_DIRECTORY, false), Err(ERRNO_ENOTDIR));
        assert_eq!(regular_permission_request(0x40000000, false), Err(ERRNO_EINVAL));
    }

    #[test]
    fn directory_error_precedence_matches_the_existing_handler() {
        assert_eq!(directory_open_result(false, O_CREAT), Err(ERRNO_EISDIR));
        assert_eq!(directory_open_result(false, 0), Err(ERRNO_ENOENT));
        assert_eq!(directory_open_result(true, O_ACCMODE), Err(ERRNO_EINVAL));
        assert_eq!(directory_open_result(true, O_WRONLY), Err(ERRNO_EISDIR));
        assert_eq!(directory_open_result(true, O_RDWR), Err(ERRNO_EISDIR));
        assert_eq!(directory_open_result(true, O_TRUNC), Err(ERRNO_EINVAL));
        assert_eq!(directory_open_result(true, O_DIRECTORY | O_CLOEXEC), Ok(()));
        assert_eq!(directory_open_result(true, O_EXCL | O_NOCTTY), Ok(()));
    }

    #[test]
    fn the_first_free_row_of_a_range_is_taken() {
        let used = [true, true, false, true, true, false, false, false];
        assert_eq!(
            first_free_slot(0, 4, |index| used[index]),
            Some(2)
        );
        assert_eq!(
            first_free_slot(4, 8, |index| used[index]),
            Some(5)
        );
        assert_eq!(
            first_free_slot(0, 4, |_| true),
            None
        );
    }

    #[test]
    fn descriptor_bits_keep_directory_file_and_cloexec_kinds_separate() {
        assert_eq!(descriptor_state(2, true, 0), fd_table::FD_EXT4_DIR | 2);
        assert_eq!(fd_table::directory_row(descriptor_state(255, true, O_CLOEXEC)), 2299);
        assert_eq!(fd_table::object_index(descriptor_state(2047, false, O_CLOEXEC)), 2047);
        assert_eq!(
            descriptor_state(6, false, O_CLOEXEC),
            fd_table::FD_EXT4_READ | 6 | FD_CLOEXEC_STATE
        );
        assert_eq!(
            file_record_flags(O_RDWR | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC),
            O_RDWR | O_NONBLOCK | O_NOFOLLOW | O_LARGEFILE
        );
        assert_eq!(
            directory_record_flags(O_DIRECTORY | O_NONBLOCK | O_CLOEXEC),
            O_DIRECTORY | O_NONBLOCK | O_LARGEFILE
        );
    }
}
