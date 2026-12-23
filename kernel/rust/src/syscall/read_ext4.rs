//! Linux read(2) for pinned regular-file descriptions.

use super::{fd_table, plan_query::kernel_user_range_writable, IrqFrame};

const ERRNO_EIO: i64 = -5;
const ERRNO_EBADF: i64 = -9;
const ERRNO_EFAULT: i64 = -14;
const ERRNO_EINVAL: i64 = -22;
const ERRNO_EISDIR: i64 = -21;
const ERRNO_ESPIPE: i64 = -29;

const FD_TYPE_MASK: u32 = super::fd_table::FD_TYPE_MASK;
const O_ACCMODE: u32 = 3;

use fd_table::{FILE_FD_BASE, FILE_FD_END};
const FILE_OFFSET_OFFSET: usize = 0;
const FILE_NODE_OFFSET: usize = 24;

/// Decode an open regular-file descriptor into its fixed description row.
fn regular_file_index(state: u32) -> Result<usize, i64> {
    if state == 0 {
        return Err(ERRNO_EBADF);
    }
    let kind = state & FD_TYPE_MASK;
    if kind & fd_table::FD_EXT4_READ == 0 {
        return Err(ERRNO_EBADF);
    }
    let index = fd_table::object_index(kind);
    if index < FILE_FD_BASE || index >= FILE_FD_END {
        return Err(ERRNO_EBADF);
    }
    Ok(index)
}

/// Only O_RDONLY and O_RDWR descriptions can satisfy read(2).
const fn readable_open_flags(flags: u32) -> bool {
    matches!(flags & O_ACCMODE, 0 | 2)
}

/// Clip a requested read to the bytes remaining before EOF.
const fn clipped_read_length(offset: u64, file_size: u64, requested: u64) -> u64 {
    if requested == 0 || offset >= file_size {
        0
    } else {
        let remaining = file_size - offset;
        if requested < remaining { requested } else { remaining }
    }
}


/// Select the shared read offset or a caller-supplied positional offset.
fn selected_read_offset(current: u64, explicit: Option<u64>) -> Result<u64, i64> {
    match explicit {
        Some(offset) if (offset as i64) < 0 => Err(ERRNO_EINVAL),
        Some(offset) => Ok(offset),
        None => Ok(current),
    }
}

/// Preserve pread64's error precedence and descriptor-type routing.
///
/// The signed explicit offset is checked before descriptor lookup. Regular
/// files continue through the shared ext4 reader; pipes and eventfds report
/// ESPIPE, directories EISDIR, and other open descriptor kinds ESPIPE.
fn pread64_target_result(state: u32, offset: u64) -> Result<(), i64> {
    if selected_read_offset(0, Some(offset)).is_err() {
        return Err(ERRNO_EINVAL);
    }
    if state == 0 {
        return Err(ERRNO_EBADF);
    }
    let kind = state & FD_TYPE_MASK;
    if kind & fd_table::FD_EXT4_READ != 0 {
        return Ok(());
    }
    if kind & (fd_table::FD_EVENTFD | fd_table::FD_PIPE_READ | fd_table::FD_PIPE_WRITE) != 0 {
        return Err(ERRNO_ESPIPE);
    }
    if kind & fd_table::FD_EXT4_DIR != 0 {
        return Err(ERRNO_EISDIR);
    }
    Err(ERRNO_ESPIPE)
}

/// Compute the new shared file position; pread64 leaves it unchanged.
fn next_position_after_read(offset: u64, bytes: u64, positional: bool) -> Option<u64> {
    if positional { Some(offset) } else { next_read_offset(offset, bytes) }
}

/// Calculate the next shared open-description offset after a positive read.
fn next_read_offset(offset: u64, bytes_read: u64) -> Option<u64> {
    offset.checked_add(bytes_read)
}

#[cfg(not(test))]
unsafe extern "C" {
    static mut kernel_user_ext4_files: u8;
}

#[cfg(not(test))]
unsafe extern "sysv64" {
    fn ext4_user_regular_file_size(row: u64) -> i64;
    fn ext4_user_read_range(row: u64, offset: u64, count: u64, destination: u64) -> i64;
    fn ext4_user_read_for_call(row: u64, offset: u64, count: u64, destination: u64) -> i64;
    fn ext4_user_materialize_row(row: u64) -> i64;
    fn ext4_user_shared_mapping(row: u64, offset: u64, length: u64) -> u64;
    fn ext4_user_mark_shared_mapping(row: u64, writable: u64) -> i64;
    fn ext4_user_mark_private_mapping(row: u64) -> i64;
    fn ext4_snapshot_touch_atime(row: *mut u8);
    fn ext4_snapshot_touch_data_times(row: *mut u8);
}

#[cfg(target_os = "none")]
#[inline]
fn ext4_files_pointer() -> *mut u8 {
    let address: u64;
    // SAFETY: RIP-relative LEA forms the fixed kernel descriptor-table
    // address without introducing a GOT relocation into the flat image.
    unsafe {
        core::arch::asm!(
            "lea {}, [rip + {}]",
            out(reg) address,
            sym kernel_user_ext4_files,
            options(nomem, nostack, preserves_flags)
        );
    }
    address as *mut u8
}

#[cfg(all(not(target_os = "none"), not(test)))]
#[inline]
fn ext4_files_pointer() -> *mut u8 {
    // SAFETY: the native harness exports the same fixed descriptor table.
    unsafe { core::ptr::addr_of_mut!(kernel_user_ext4_files) }
}

#[cfg(not(test))]
#[inline]
unsafe fn read_record_u32(record: *const u8, offset: usize) -> u32 {
    // SAFETY: record is a fixed descriptor row and offset is an in-row word.
    unsafe { core::ptr::read_unaligned(record.add(offset).cast::<u32>()) }
}

#[cfg(not(test))]
#[inline]
unsafe fn read_record_u64(record: *const u8, offset: usize) -> u64 {
    // SAFETY: record is a fixed descriptor row and offset is an in-row qword.
    unsafe { core::ptr::read_unaligned(record.add(offset).cast::<u64>()) }
}

#[cfg(not(test))]
#[inline]
unsafe fn write_record_u64(record: *mut u8, offset: usize, value: u64) {
    // SAFETY: record is a fixed descriptor row and offset is an in-row qword.
    unsafe { core::ptr::write_unaligned(record.add(offset).cast::<u64>(), value) };
}

#[cfg(not(test))]
fn descriptor_record(index: usize) -> Result<*mut u8, i64> {
    if !(FILE_FD_BASE..FILE_FD_END).contains(&index) {
        return Err(ERRNO_EBADF);
    }
    let Some(offset) = index.checked_mul(fd_table::EXT4_FD_SIZE) else {
        return Err(ERRNO_EIO);
    };
    // SAFETY: the index is bounded to the regular files' rows of the descriptor table.
    Ok(unsafe { ext4_files_pointer().add(offset) })
}

/// The open regular file behind `fd` for mmap(2): its pinned row, size and
/// access mode. Nothing else can be mapped yet.
#[cfg(target_os = "none")]
pub(super) fn mappable(fd: u64) -> Result<(u64, super::mapping::File), i64> {
    const ERRNO_ENODEV: i64 = -19;
    let fd = u64::from(fd as u32);
    let state = fd_table::kernel_user_fd_state_impl(fd);
    if state == 0 {
        return Err(ERRNO_EBADF);
    }
    let record = descriptor_record(regular_file_index(state).map_err(|_| ERRNO_ENODEV)?)?;
    let flags = fd_table::get_status_flags(fd);
    if flags < 0 {
        return Err(flags);
    }
    // SAFETY: the row of a live descriptor, which pins its file.
    let node = unsafe { read_record_u64(record, FILE_NODE_OFFSET) };
    if node == 0 {
        return Err(ERRNO_EIO);
    }
    // SAFETY: as above.
    let size = unsafe { ext4_user_regular_file_size(node) };
    if size < 0 {
        return Err(size);
    }
    let node_index = crate::syscall::ext4_user::mapping_index(node).ok_or(ERRNO_EIO)?;
    let mode = flags as u32 & O_ACCMODE;
    let file = super::mapping::File {
        node, node_index, size: size as u64,
        readable: matches!(mode, 0 | 2), writable: matches!(mode, 1 | 2),
    };
    Ok((node, file))
}

/// Copy `count` bytes of a file to kernel memory, or fail.
///
/// # Safety
/// `node` is pinned and `destination` is writable for `count` bytes.
#[cfg(target_os = "none")]
pub(super) unsafe fn read_exact(node: u64, offset: u64, count: u64, destination: u64) -> Result<(), i64> {
    // SAFETY: forwarded caller contract.
    match unsafe { ext4_user_read_range(node, offset, count, destination) } {
        read if read == count as i64 => Ok(()),
        error if error < 0 => Err(error),
        _ => Err(ERRNO_EIO),
    }
}

/// Read a page of the file in this row of the namespace. What lies beyond the end
/// of the file is left alone. `None` says that it is not there yet, and that it
/// was not worth the wait.
///
/// # Safety
/// Something keeps the row in use, and `destination` is a page that only the
/// caller uses.
#[cfg(target_os = "none")]
pub(crate) unsafe fn read_page(
    row: u16, page: u64, destination: u64, patience: crate::syscall::ext4_user::Patience,
) -> Option<Result<(), i64>> {
    const PAGE: u64 = 4096;
    let Some(node) = crate::syscall::ext4_user::mapping_row(row) else { return Some(Err(ERRNO_EIO)) };
    // SAFETY: the row is in use.
    let size = unsafe { ext4_user_regular_file_size(node) };
    if size < 0 {
        return Some(Err(size));
    }
    let offset = page * PAGE;
    let count = (size as u64).saturating_sub(offset).min(PAGE);
    if count == 0 {
        return Some(Ok(()));
    }
    // SAFETY: forwarded caller contract.
    let read = unsafe { crate::syscall::ext4_user::read_range(node, offset, count, destination, 0, patience) }.ok()?;
    Some(if read == count as i64 { Ok(()) } else { Err(read.min(-1).max(ERRNO_EIO)) })
}

/// Resolve a pinned ext4 file to the physical frames used by its MAP_SHARED
/// PTEs. The row remains pinned by the open description during this call.
#[cfg(target_os = "none")]
pub(super) fn shared_mapping(node: u64, offset: u64, length: u64) -> Result<u64, i64> {
    const ERRNO_ENODEV: i64 = -19;
    // SAFETY: the open descriptor pins this row for the mapping syscall.
    let status = unsafe { ext4_user_materialize_row(node) };
    if status != 0 {
        return Err(status);
    }
    // SAFETY: this helper validates the row, block geometry, arena allocation
    // and direct-map-to-physical translation before returning a frame address.
    let physical = unsafe { ext4_user_shared_mapping(node, offset, length) };
    if physical == 0 { Err(ERRNO_ENODEV) } else { Ok(physical) }
}

/// Permanently pin the file's arena reservation after a MAP_SHARED mapping.
/// Writable maps also remain scheduled for writeback after every sync, because
/// stores through already-writable PTEs cannot trap to re-arm dirty bits.
#[cfg(target_os = "none")]
pub(super) fn mark_shared_mapping(node: u64, writable: bool) -> i64 {
    // SAFETY: the open description pins the row for the mapping syscall.
    let status = unsafe { ext4_user_mark_shared_mapping(node, u64::from(writable)) };
    if status == 0 && writable {
        // SAFETY: the same published row remains pinned during the syscall.
        unsafe { ext4_snapshot_touch_data_times(node as *mut u8) };
    }
    status
}

/// Pin a private mapping's inode until every process has unmapped its pages.
#[cfg(target_os = "none")]
pub(super) fn mark_private_mapping(node: u64) -> i64 {
    // SAFETY: the open description pins the row for the mapping syscall.
    unsafe { ext4_user_mark_private_mapping(node) }
}

/// Note that a pinned file's contents were read.
#[cfg(target_os = "none")]
pub(super) fn accessed(node: u64) {
    // SAFETY: the caller's descriptor pins the row.
    unsafe { ext4_snapshot_touch_atime(node as *mut u8) };
}

#[cfg(not(test))]
fn read_regular_file(fd: u64, buffer: u64, count: u64) -> i64 {
    read_regular_file_at(fd, buffer, count, None)
}

#[cfg(not(test))]
fn read_regular_file_at(fd: u64, buffer: u64, count: u64, explicit_offset: Option<u64>) -> i64 {
    if selected_read_offset(0, explicit_offset).is_err() {
        return ERRNO_EINVAL;
    }
    // The Linux read(2) ABI declares fd as an unsigned int.
    let fd = u64::from(fd as u32);
    let state = fd_table::kernel_user_fd_state_impl(fd);
    let index = match regular_file_index(state) {
        Ok(index) => index,
        Err(error) => return error,
    };
    let record = match descriptor_record(index) {
        Ok(record) => record,
        Err(error) => return error,
    };

    // SAFETY: the record comes from a live regular-file descriptor index.
    if unsafe { read_record_u32(record, fd_table::EXT4_FD_IN_USE_OFFSET) } != 1 {
        return ERRNO_EBADF;
    }
    let flags = fd_table::get_status_flags(fd);
    if flags < 0 {
        return flags;
    }
    if !readable_open_flags(flags as u32) {
        return ERRNO_EBADF;
    }
    if count == 0 {
        return 0;
    }

    // SAFETY: offset and node are in the fixed description row. Open keeps
    // the node pinned through the reference count until this description closes.
    let (shared_offset, node) = unsafe {
        (
            read_record_u64(record, FILE_OFFSET_OFFSET),
            read_record_u64(record, FILE_NODE_OFFSET),
        )
    };
    if node == 0 {
        return ERRNO_EIO;
    }
    let offset = match selected_read_offset(shared_offset, explicit_offset) {
        Ok(offset) => offset,
        Err(error) => return error,
    };

    // SAFETY: the open description pins this namespace row.
    let file_size = unsafe { ext4_user_regular_file_size(node) };
    if file_size < 0 {
        return file_size;
    }
    let length = clipped_read_length(offset, file_size as u64, count);
    if length == 0 {
        return 0;
    }
    if kernel_user_range_writable(buffer, length) == 0 {
        return ERRNO_EFAULT;
    }

    // SAFETY: destination is writable for the clipped length; the ext4 helper
    // validates the pinned namespace row and preserves the clean/dirty read view.
    let bytes_read = unsafe { ext4_user_read_for_call(node, offset, length, buffer) };
    if bytes_read < 0 {
        return bytes_read;
    }
    let bytes_read = bytes_read as u64;
    if bytes_read == 0 {
        return 0;
    }
    if bytes_read > length {
        return ERRNO_EIO;
    }
    let Some(next_offset) =
        next_position_after_read(offset, bytes_read, explicit_offset.is_some())
    else {
        return ERRNO_EIO;
    };
    if explicit_offset.is_none() {
        // SAFETY: syscall entry serializes updates to this shared open description.
        unsafe { write_record_u64(record, FILE_OFFSET_OFFSET, next_offset) };
    }
    // SAFETY: node remains pinned for the duration of the successful read.
    unsafe {
        ext4_snapshot_touch_atime(node as *mut u8);
        super::inotify::about(node, super::inotify::ACCESS);
    }
    bytes_read as i64
}

/// SysV adapter for the regular-file branch of read(fd, buffer, count).
///
/// # Safety
/// frame must point to the current writable, kernel-owned IRQ frame.
#[cfg(not(test))]
#[no_mangle]
pub unsafe extern "sysv64" fn kernel_user_read_ext4_compat(frame: *mut IrqFrame) -> u32 {
    if frame.is_null() {
        return 0;
    }
    // SAFETY: the dispatcher passes the current mutable IRQ frame.
    let frame = unsafe { &mut *frame };
    frame.rax = read_regular_file(frame.rdi, frame.rsi, frame.rdx) as u64;
    0
}

/// SysV adapter for the regular-file branch of pread64(fd, buffer, count, offset).
///
/// # Safety
/// frame must point to the current writable, kernel-owned IRQ frame.
#[cfg(not(test))]
#[no_mangle]
pub unsafe extern "sysv64" fn kernel_user_pread_ext4_compat(frame: *mut IrqFrame) -> u32 {
    if frame.is_null() {
        return 0;
    }
    // SAFETY: the dispatcher passes the current mutable IRQ frame.
    let frame = unsafe { &mut *frame };
    frame.rax = read_regular_file_at(
        frame.rdi,
        frame.rsi,
        frame.rdx,
        Some(frame.r10),
    ) as u64;
    0
}

/// Linux pread64(2) routing for the normalized syscall frame.
#[cfg(not(test))]
pub fn kernel_user_pread64(frame: &mut IrqFrame) -> i64 {
    let fd = u64::from(frame.rdi as u32);
    let state = fd_table::kernel_user_fd_state_impl(fd);
    if let Err(error) = pread64_target_result(state, frame.r10) {
        return error;
    }
    read_regular_file_at(fd, frame.rsi, frame.rdx, Some(frame.r10))
}

/// Host adapter that exercises the production pread64 dispatcher.
#[cfg(all(not(test), not(target_os = "none")))]
#[no_mangle]
pub extern "sysv64" fn kernel_user_pread64_host(
    fd: u64,
    buffer: u64,
    count: u64,
    offset: u64,
) -> i64 {
    let mut frame = IrqFrame {
        rax: super::nr::PREAD64,
        rdi: fd,
        rsi: buffer,
        rdx: count,
        r10: offset,
        ..IrqFrame::default()
    };
    if super::dispatch::kernel_user_dispatch(&mut frame) == 1 {
        frame.rax as i64
    } else {
        -38
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn regular_file_descriptor_rows_are_separate_from_directory_rows() {
        assert_eq!(regular_file_index(0), Err(ERRNO_EBADF));
        assert_eq!(regular_file_index(fd_table::FD_EXT4_READ | 3), Err(ERRNO_EBADF));
        assert_eq!(regular_file_index(fd_table::FD_EXT4_READ | 4), Ok(4));
        assert_eq!(regular_file_index(fd_table::FD_EXT4_READ | 7), Ok(7));
        assert_eq!(regular_file_index(fd_table::FD_EXT4_DIR | 2), Err(ERRNO_EBADF));
        assert_eq!(regular_file_index(fd_table::FD_PIPE_READ | 4), Err(ERRNO_EBADF));
    }

    #[test]
    fn read_access_mode_is_checked_before_zero_count_and_eof() {
        assert!(readable_open_flags(0));
        assert!(!readable_open_flags(1));
        assert!(readable_open_flags(2));
        assert!(!readable_open_flags(3));
        assert!(!readable_open_flags(0x800 | 1));
    }


    #[test]
    fn pread64_uses_an_explicit_nonnegative_offset_and_never_advances_shared_state() {
        assert_eq!(selected_read_offset(17, None), Ok(17));
        assert_eq!(selected_read_offset(17, Some(0)), Ok(0));
        assert_eq!(selected_read_offset(17, Some(23)), Ok(23));
        assert_eq!(selected_read_offset(17, Some(u64::MAX)), Err(ERRNO_EINVAL));
        assert_eq!(next_position_after_read(17, 8, false), Some(25));
        assert_eq!(next_position_after_read(17, 8, true), Some(17));
    }

    #[test]
    fn pread64_checks_signed_offset_before_descriptor_and_preserves_routing_errors() {
        assert_eq!(pread64_target_result(0, u64::MAX), Err(ERRNO_EINVAL));
        assert_eq!(pread64_target_result(0, 0), Err(ERRNO_EBADF));
        assert_eq!(
            pread64_target_result(fd_table::FD_PIPE_READ | 1, 0),
            Err(ERRNO_ESPIPE)
        );
        assert_eq!(
            pread64_target_result(fd_table::FD_PIPE_WRITE | 1, 0),
            Err(ERRNO_ESPIPE)
        );
        assert_eq!(
            pread64_target_result(fd_table::FD_EVENTFD | 1, 0),
            Err(ERRNO_ESPIPE)
        );
        assert_eq!(
            pread64_target_result(fd_table::FD_EXT4_DIR | 1, 0),
            Err(ERRNO_EISDIR)
        );
        assert_eq!(
            pread64_target_result(2, 0),
            Err(ERRNO_ESPIPE)
        );
        assert_eq!(
            pread64_target_result(fd_table::FD_EXT4_READ | 4, 0),
            Ok(())
        );
        // The legacy routing checks EXT4_READ before other resource bits.
        assert_eq!(
            pread64_target_result(fd_table::FD_EXT4_READ | fd_table::FD_EVENTFD | 4, 0),
            Ok(())
        );
    }

    #[test]
    fn reads_clip_to_eof_and_keep_empty_results_at_the_same_offset() {
        assert_eq!(clipped_read_length(0, 20, 8), 8);
        assert_eq!(clipped_read_length(4, 20, 100), 16);
        assert_eq!(clipped_read_length(20, 20, 100), 0);
        assert_eq!(clipped_read_length(21, 20, 100), 0);
        assert_eq!(clipped_read_length(0, 20, 0), 0);
        assert_eq!(next_read_offset(8, 12), Some(20));
        assert_eq!(next_read_offset(8, 0), Some(8));
        assert_eq!(next_read_offset(u64::MAX, 1), None);
    }
}
