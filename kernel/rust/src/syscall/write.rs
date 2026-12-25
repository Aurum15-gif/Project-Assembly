//! Linux write(2) and pwrite64(2) for the single-task kernel model.

use super::fd_table;

use super::{plan_query::kernel_user_range_readable, IrqFrame};

const ERRNO_EPERM: i64 = -1;
const ERRNO_EIO: i64 = -5;
const ERRNO_EBADF: i64 = -9;
const ERRNO_EFAULT: i64 = -14;
const ERRNO_EFBIG: i64 = -27;
const ERRNO_ENOSPC: i64 = -28;
const ERRNO_EINVAL: i64 = -22;
const ERRNO_ESPIPE: i64 = -29;

const FD_TYPE_MASK: u32 = super::fd_table::FD_TYPE_MASK;
const EXT4_FD_POSITION_OFFSET: usize = 0;
const EXT4_FD_NODE_OFFSET: usize = 24;
const NODE_SIZE_OFFSET: u64 = 20;
const NODE_DATA_OFFSET: u64 = 32;
const LONGEST_FILE: u64 = u32::MAX as u64;
const WRITE_MAX_BYTES: u64 = 4096;

const COMPLETED: u32 = 1;
const EXIT: u32 = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WriteKind {
    Console,
    Ext4,
    EventFd,
    PipeWrite,
    Device(u32),
}

fn classify_write_descriptor(state: u32) -> Result<WriteKind, i64> {
    if state == 0 {
        return Err(ERRNO_EBADF);
    }
    let kind = state & FD_TYPE_MASK;
    if fd_table::is_terminal(kind) {
        return Ok(WriteKind::Console);
    }
    if let Some(index) = fd_table::device_index(kind) {
        return Ok(WriteKind::Device(index));
    }
    if kind & (fd_table::FD_EPOLL | fd_table::FD_EVENT_FILE) != 0 {
        return Err(ERRNO_EINVAL);
    }
    if kind & fd_table::FD_EXT4_READ != 0 {
        return Ok(WriteKind::Ext4);
    }
    if kind & fd_table::FD_EVENTFD != 0 {
        return Ok(WriteKind::EventFd);
    }
    if kind & fd_table::FD_PIPE_WRITE != 0 {
        return Ok(WriteKind::PipeWrite);
    }
    Err(ERRNO_EBADF)
}

/// pwrite64 accepts only regular files; pipe and eventfd descriptors are
/// non-positional, while a directory descriptor is an invalid file handle.
fn classify_pwrite_descriptor(state: u32) -> Result<WriteKind, i64> {
    if state == 0 {
        return Err(ERRNO_EBADF);
    }
    let kind = state & FD_TYPE_MASK;
    if kind & fd_table::FD_EXT4_READ != 0 {
        return Ok(WriteKind::Ext4);
    }
    if kind & (fd_table::FD_EVENTFD | fd_table::FD_PIPE_READ | fd_table::FD_PIPE_WRITE) != 0 {
        return Err(ERRNO_ESPIPE);
    }
    if kind & fd_table::FD_EXT4_DIR != 0 {
        return Err(ERRNO_EBADF);
    }
    Err(ERRNO_ESPIPE)
}

fn regular_file_index(state: u32) -> Result<usize, i64> {
    if state == 0 || state & FD_TYPE_MASK & fd_table::FD_EXT4_READ == 0 {
        return Err(ERRNO_EBADF);
    }
    let index = fd_table::object_index(state);
    if index < fd_table::FILE_FD_BASE || index >= fd_table::FILE_FD_END {
        return Err(ERRNO_EBADF);
    }
    Ok(index)
}

/// How much of a write is within the longest file that there can be.
fn count_in_file(offset: u64, count: u64) -> Result<u64, i64> {
    match LONGEST_FILE.saturating_sub(offset) {
        0 => Err(ERRNO_EFBIG),
        room => Ok(count.min(room)),
    }
}

/// Whether a file with these seals of `memfd_create` can be written to.
const fn seals_allow(seals: u32, grows: bool) -> bool {
    const GROW: u32 = 4;
    const WRITE: u32 = 8;
    const FUTURE_WRITE: u32 = 0x10;
    seals & (WRITE | FUTURE_WRITE) == 0 && !(grows && seals & GROW != 0)
}

const fn console_write_length(count: u64) -> u64 {
    if count > WRITE_MAX_BYTES { WRITE_MAX_BYTES } else { count }
}

const fn explicit_write_offset_valid(offset: u64) -> bool {
    (offset as i64) >= 0
}

use crate::storage::kernel_user_ext4_files;
unsafe extern "C" {
    static mut kernel_user_write_count: u64;
}

use crate::fs::ext4_times::ext4_snapshot_touch_data_times;
use crate::fs::ext4_user::{
    ext4_user_mark_data_dirty, ext4_user_materialize_row, ext4_user_regular_file_size, ext4_user_resize_file,
    ext4_user_seals,
};

#[inline]
fn ext4_files_pointer() -> *mut u8 {
    address!(kernel_user_ext4_files, *mut u8)
}

#[inline]
fn write_count_pointer() -> *mut u64 {
    address!(kernel_user_write_count, *mut u64)
}

#[inline]
unsafe fn read_record_u32(record: *const u8, offset: usize) -> u32 {
    // SAFETY: the caller bounds offset to a field inside one fixed descriptor row.
    unsafe { core::ptr::read_unaligned(record.add(offset).cast::<u32>()) }
}

#[inline]
unsafe fn read_record_u64(record: *const u8, offset: usize) -> u64 {
    // SAFETY: the caller bounds offset to a field inside one fixed descriptor row.
    unsafe { core::ptr::read_unaligned(record.add(offset).cast::<u64>()) }
}

#[inline]
unsafe fn write_record_u64(record: *mut u8, offset: usize, value: u64) {
    // SAFETY: the caller bounds offset to the shared-position field in a fixed row.
    unsafe { core::ptr::write_unaligned(record.add(offset).cast::<u64>(), value) };
}

fn descriptor_record(state: u32) -> Result<*mut u8, i64> {
    let index = regular_file_index(state)?;
    let Some(offset) = index.checked_mul(fd_table::EXT4_FD_SIZE) else {
        return Err(ERRNO_EBADF);
    };
    // SAFETY: regular_file_index restricts the slot to one of the final four
    // records in the ext4 descriptor table.
    Ok(unsafe { ext4_files_pointer().add(offset) })
}

/// Write to a file that exists only in memory.
///
/// # Safety
/// The descriptor pins the row, whose file this is, and `buffer` is readable for
/// `count` bytes.
#[cfg(target_os = "none")]
unsafe fn write_memory_file(node: u64, file: u16, offset: u64, count: u64, buffer: u64) -> i64 {
    use crate::mm::user_memory::memory_files::kernel;
    let old_size = kernel::size(file).map_or(0, |(size, _)| size);
    // SAFETY: guaranteed by the caller.
    unsafe {
        if !seals_allow(ext4_user_seals(node), offset.saturating_add(count) > old_size) {
            return ERRNO_EPERM;
        }
        let written = kernel::write(file, offset, count, buffer);
        if written > 0 {
            ext4_snapshot_touch_data_times(node as *mut u8);
            super::inotify::about(node, super::inotify::MODIFY);
        }
        written
    }
}

/// Whether the system call that writes to a file is made again, because the disk has to take
/// some of what was written first. It has not done anything yet.
pub(super) fn waits_for_room() -> bool {
    #[cfg(target_os = "none")]
    // SAFETY: a system call of the running process, with no reference into the namespace.
    return unsafe { super::ext4_user::wait_for_room() };
    #[cfg(not(target_os = "none"))]
    false
}

pub(super) fn write_regular_file(
    state: u32,
    buffer: u64,
    count: u64,
    explicit_offset: Option<u64>,
) -> i64 {
    let record = match descriptor_record(state) {
        Ok(value) => value,
        Err(error) => return error,
    };
    // SAFETY: record points to one of the fixed 32-byte ext4 descriptor rows.
    let in_use = unsafe { read_record_u32(record, fd_table::EXT4_FD_IN_USE_OFFSET) };
    if in_use != 1 {
        return ERRNO_EBADF;
    }
    // SAFETY: the access-mode word is inside this same validated descriptor row.
    let flags = unsafe { read_record_u32(record, fd_table::EXT4_FD_FLAGS_OFFSET) };
    if flags & 3 == 0 {
        return ERRNO_EBADF;
    }
    if count == 0 {
        return 0;
    }

    let offset = match explicit_offset {
        // Every write goes to the end, on Linux even one with a position.
        _ if flags & fd_table::O_APPEND != 0 => {
            // SAFETY: the open description pins its complete published row.
            let node = unsafe { read_record_u64(record, EXT4_FD_NODE_OFFSET) };
            if node == 0 {
                return ERRNO_EIO;
            }
            // SAFETY: as above.
            match unsafe { ext4_user_regular_file_size(node) } {
                size if size >= 0 => size as u64,
                error => return error,
            }
        }
        Some(value) => value,
        None => {
            // SAFETY: the shared file position is the first qword of this row.
            unsafe { read_record_u64(record, EXT4_FD_POSITION_OFFSET) }
        }
    };
    if kernel_user_range_readable(buffer, count) == 0 {
        return ERRNO_EFAULT;
    }

    // SAFETY: this descriptor row is pinned by the open description and the
    // namespace is serialized for the duration of syscall entry.
    let node = unsafe { read_record_u64(record, EXT4_FD_NODE_OFFSET) };
    if node == 0 {
        return ERRNO_EIO;
    }
    #[cfg(target_os = "none")]
    // SAFETY: the row is pinned, and the source was just checked. The position is
    // the first word of the open description's row.
    unsafe {
        if let Some(file) = super::ext4_user::memory_file(node) {
            let written = write_memory_file(node, file, offset, count, buffer);
            if written > 0 && explicit_offset.is_none() {
                write_record_u64(record, EXT4_FD_POSITION_OFFSET, offset + written as u64);
            }
            return written;
        }
    }
    let count = match count_in_file(offset, count) {
        Ok(value) => value,
        Err(error) => return error,
    };
    // SAFETY: as above.
    if let Some(written) = unsafe { super::ext4_user::write_parts(node, offset, count, buffer) } {
        if written > 0 {
            // SAFETY: as above.
            unsafe {
                ext4_snapshot_touch_data_times(node as *mut u8);
                super::inotify::about(node, super::inotify::MODIFY);
                if explicit_offset.is_none() {
                    write_record_u64(record, EXT4_FD_POSITION_OFFSET, offset + written as u64);
                }
            }
        }
        return written;
    }
    let end = offset + count;
    // SAFETY: the user helper validates this row and restores the process root
    // if the original disk-backed contents need materializing.
    let materialized = unsafe { ext4_user_materialize_row(node) };
    if materialized != 0 {
        return materialized;
    }

    let Some(size_address) = node.checked_add(NODE_SIZE_OFFSET) else {
        return ERRNO_EIO;
    };
    // SAFETY: materialization validated the complete published EXT4_NODE row.
    let old_size = u64::from(unsafe {
        core::ptr::read_unaligned(size_address as *const u32)
    });
    // SAFETY: the row is pinned and published.
    if !seals_allow(unsafe { ext4_user_seals(node) }, end > old_size) {
        return ERRNO_EPERM;
    }
    if end > old_size {
        let Ok(target_size) = usize::try_from(end) else {
            return ERRNO_ENOSPC;
        };
        // SAFETY: the file row remains pinned; resize zero-fills newly exposed
        // bytes and publishes the changed size only after allocation succeeds.
        if unsafe { ext4_user_resize_file(node, target_size) } != 0 {
            return ERRNO_ENOSPC;
        }
    }

    let Some(data_address) = node.checked_add(NODE_DATA_OFFSET) else {
        return ERRNO_EIO;
    };
    // SAFETY: the materialized row owns a valid DATA qword at this fixed offset.
    let data = unsafe { core::ptr::read_unaligned(data_address as *const u64) };
    if data == 0 {
        return ERRNO_EIO;
    }
    let Some(destination) = data.checked_add(offset) else {
        return ERRNO_EIO;
    };
    if destination.checked_add(count).is_none() {
        return ERRNO_EIO;
    }
    let Ok(copy_count) = usize::try_from(count) else {
        return ERRNO_ENOSPC;
    };

    // SAFETY: the source range was validated as fully readable, the destination
    // lies inside the bounded materialized snapshot row, and ptr::copy is overlap-safe.
    unsafe {
        core::ptr::copy(buffer as *const u8, destination as *mut u8, copy_count);
    }
    // SAFETY: materialized/pinned row membership was established above; this
    // marks the same inode row used by every hard-link descriptor.
    let dirty = unsafe { ext4_user_mark_data_dirty(node, offset as usize, copy_count) };
    if dirty != 0 {
        return dirty;
    }
    // SAFETY: the complete published node remains pinned during this syscall.
    unsafe {
        ext4_snapshot_touch_data_times(node as *mut u8);
        super::inotify::about(node, super::inotify::MODIFY);
    }

    if explicit_offset.is_none() {
        // SAFETY: the open description is pinned and syscall mutation serialized.
        unsafe { write_record_u64(record, EXT4_FD_POSITION_OFFSET, end) };
    }
    i64::try_from(count).unwrap_or(ERRNO_ENOSPC)
}

fn write_console(buffer: u64, count: u64) -> i64 {
    let length = console_write_length(count);
    if length == 0 {
        return 0;
    }
    if kernel_user_range_readable(buffer, length) == 0 {
        return ERRNO_EFAULT;
    }
    // SAFETY: the complete counted user span was validated before serial output.
    unsafe { super::terminal::write(buffer, length) };
    let counter = write_count_pointer();
    // SAFETY: this kernel-owned counter remains resident for the process lifetime.
    unsafe {
        let value = core::ptr::read_volatile(counter);
        core::ptr::write_volatile(counter, value.wrapping_add(1));
    }
    length as i64
}

/// Run the Linux write(2) descriptor routing. The return value is the
/// syscall-dispatch outcome: COMPLETED or EXIT for default SIGPIPE handling.
pub fn kernel_user_write(frame: &mut IrqFrame) -> u32 {
    let fd = u64::from(frame.rdi as u32);
    let state = super::named_pipes::end(fd_table::kernel_user_fd_state_impl(fd), fd_table::FD_PIPE_WRITE);
    if super::event_files::system_file(state).is_some() {
        let vector = [frame.rsi, frame.rdx];
        let result = super::event_files::write_system_file(state, vector.as_ptr() as u64, 1);
        frame.rax = result as u64;
        return COMPLETED;
    }
    let kind = match classify_write_descriptor(state) {
        Ok(value) => value,
        Err(error) => {
            frame.rax = error as u64;
            return COMPLETED;
        }
    };

    match kind {
        WriteKind::Console => {
            frame.rax = write_console(frame.rsi, frame.rdx) as u64;
            COMPLETED
        }
        WriteKind::Device(index) => {
            frame.rax = super::devices::write(index, frame.rdx) as u64;
            COMPLETED
        }
        WriteKind::Ext4 => {
            if waits_for_room() {
                // `sendfile` and `copy_file_range` count what this says.
                frame.rax = 0;
                return COMPLETED;
            }
            frame.rax = write_regular_file(state, frame.rsi, frame.rdx, None) as u64;
            COMPLETED
        }
        WriteKind::EventFd => {
            // SAFETY: frame is the current mutable syscall frame; the eventfd
            // adapter validates the complete source before consuming it.
            unsafe {
                super::eventfd::kernel_user_eventfd_write_compat(frame as *mut IrqFrame);
            }
            COMPLETED
        }
        WriteKind::PipeWrite => {
            // SAFETY: frame is the current mutable syscall frame; the pipe
            // adapter validates the source before changing the ring buffer.
            let status = unsafe {
                super::pipe_io::kernel_user_pipe_write_compat(frame as *mut IrqFrame)
            };
            if status != 0 { EXIT } else { COMPLETED }
        }
    }
}

/// Linux pwrite64(fd, buffer, count, offset). Its signed offset is checked
/// before descriptor lookup, and a positional write never advances the OFD.
pub fn kernel_user_pwrite64(fd: u64, buffer: u64, count: u64, offset: u64) -> i64 {
    if !explicit_write_offset_valid(offset) {
        return ERRNO_EINVAL;
    }
    let descriptor = u64::from(fd as u32);
    let state = fd_table::kernel_user_fd_state_impl(descriptor);
    match classify_pwrite_descriptor(state) {
        Ok(WriteKind::Ext4) if waits_for_room() => 0,
        Ok(WriteKind::Ext4) => write_regular_file(state, buffer, count, Some(offset)),
        Ok(_) => ERRNO_ESPIPE,
        Err(error) => error,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn write_descriptor_precedence_matches_console_ext4_eventfd_and_pipe_routes() {
        assert_eq!(classify_write_descriptor(0), Err(ERRNO_EBADF));
        assert_eq!(
            classify_write_descriptor(u32::from(fd_table::FD_CONSOLE)),
            Ok(WriteKind::Console)
        );
        assert_eq!(
            classify_write_descriptor(fd_table::FD_EXT4_READ | 4),
            Ok(WriteKind::Ext4)
        );
        assert_eq!(
            classify_write_descriptor(fd_table::FD_EVENTFD | 2),
            Ok(WriteKind::EventFd)
        );
        assert_eq!(
            classify_write_descriptor(fd_table::FD_PIPE_WRITE | 3),
            Ok(WriteKind::PipeWrite)
        );
        assert_eq!(
            classify_write_descriptor(fd_table::FD_PIPE_READ | 3),
            Err(ERRNO_EBADF)
        );
        assert_eq!(
            classify_write_descriptor(fd_table::FD_EXT4_DIR),
            Err(ERRNO_EBADF)
        );
    }

    #[test]
    fn pwrite_rejects_negative_offset_before_descriptor_lookup_and_nonfiles() {
        assert!(!explicit_write_offset_valid(u64::MAX));
        assert!(!explicit_write_offset_valid(1u64 << 63));
        assert!(explicit_write_offset_valid(i64::MAX as u64));
        assert_eq!(classify_pwrite_descriptor(0), Err(ERRNO_EBADF));
        assert_eq!(
            classify_pwrite_descriptor(fd_table::FD_PIPE_READ | 1),
            Err(ERRNO_ESPIPE)
        );
        assert_eq!(
            classify_pwrite_descriptor(fd_table::FD_PIPE_WRITE | 1),
            Err(ERRNO_ESPIPE)
        );
        assert_eq!(
            classify_pwrite_descriptor(fd_table::FD_EVENTFD | 1),
            Err(ERRNO_ESPIPE)
        );
        assert_eq!(
            classify_pwrite_descriptor(fd_table::FD_EXT4_DIR),
            Err(ERRNO_EBADF)
        );
        assert_eq!(
            classify_pwrite_descriptor(fd_table::FD_EXT4_READ | 4),
            Ok(WriteKind::Ext4)
        );
    }

    #[test]
    fn ext4_descriptor_rows_are_bounded_to_regular_file_slots() {
        assert_eq!(regular_file_index(0), Err(ERRNO_EBADF));
        assert_eq!(
            regular_file_index(fd_table::FD_EXT4_READ | 3),
            Err(ERRNO_EBADF)
        );
        assert_eq!(regular_file_index(fd_table::FD_EXT4_READ | 4), Ok(4));
        assert_eq!(regular_file_index(fd_table::FD_EXT4_READ | 7), Ok(7));
        assert_eq!(
            regular_file_index(fd_table::FD_PIPE_WRITE | 4),
            Err(ERRNO_EBADF)
        );
    }

    #[test]
    fn writes_end_with_the_longest_file() {
        assert_eq!(count_in_file(12, 8), Ok(8));
        assert_eq!(count_in_file(LONGEST_FILE - 1, 8), Ok(1));
        for offset in [LONGEST_FILE, u64::MAX] {
            assert_eq!(count_in_file(offset, 1), Err(ERRNO_EFBIG));
        }
    }

    #[test]
    fn seals_stop_writes_and_growth() {
        assert!(seals_allow(0, true) && seals_allow(4, false));
        assert!(!seals_allow(4, true) && !seals_allow(8, false) && !seals_allow(16, false));
    }

    #[test]
    fn console_writes_keep_the_bounded_short_write_limit() {
        assert_eq!(console_write_length(0), 0);
        assert_eq!(console_write_length(1), 1);
        assert_eq!(console_write_length(WRITE_MAX_BYTES), WRITE_MAX_BYTES);
        assert_eq!(console_write_length(WRITE_MAX_BYTES + 1), WRITE_MAX_BYTES);
    }
}
