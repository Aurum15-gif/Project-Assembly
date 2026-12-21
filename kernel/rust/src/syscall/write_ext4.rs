//! Linux write(2) and pwrite64(2) for pinned regular-file descriptions.

use super::{
    fd_table,
    plan_query::kernel_user_range_readable,
    IrqFrame,
};
// Keep these ABI layout values in sync with ext4_directory.rs and ext4_rows.rs.
const EXT4_CACHE_BYTES: u64 = 1024 * 4096;
const MAX_NODES: u32 = 128;
const NODE_SIZE: u64 = 64;
const NAMESPACE_NODES: u64 = 56;

const ERRNO_EIO: i64 = -5;
const ERRNO_EBADF: i64 = -9;
const ERRNO_EFAULT: i64 = -14;
const ERRNO_EINVAL: i64 = -22;
const ERRNO_ENOSPC: i64 = -28;

const SYS_PWRITE64: u64 = 18;
const FD_TYPE_MASK: u32 = 0x7f;
const FILE_FD_BASE: usize = 4;
const FILE_FD_COUNT: usize = 4;
const FILE_OFFSET_OFFSET: usize = 0;
const FILE_NODE_OFFSET: usize = 24;
const NODE_SIZE_OFFSET: u64 = 20;
const NODE_DATA_OFFSET: u64 = 32;

/// Decode a pinned regular-file descriptor into its shared description row.
fn regular_file_index(state: u32) -> Result<usize, i64> {
    if state == 0 {
        return Err(ERRNO_EBADF);
    }
    let kind = state & FD_TYPE_MASK;
    if kind & fd_table::FD_EXT4_READ == 0 {
        return Err(ERRNO_EBADF);
    }
    let index = (kind & fd_table::FD_PIPE_INDEX_MASK) as usize;
    if index < FILE_FD_BASE || index >= FILE_FD_BASE + FILE_FD_COUNT {
        return Err(ERRNO_EBADF);
    }
    Ok(index)
}

/// O_WRONLY and O_RDWR descriptions can be written; O_RDONLY cannot.
const fn writable_open_flags(flags: u32) -> bool {
    flags & 3 != 0
}

/// Resolve write(2)'s shared offset or pwrite64(2)'s explicit signed offset.
fn write_offset(syscall: u64, current: u64, explicit: u64) -> Result<u64, i64> {
    if syscall == SYS_PWRITE64 {
        if (explicit as i64) < 0 {
            return Err(ERRNO_EINVAL);
        }
        Ok(explicit)
    } else {
        Ok(current)
    }
}

/// Calculate the end of a write without allowing arithmetic or cache overflow.
fn checked_write_end(offset: u64, count: u64) -> Result<u64, i64> {
    let Some(end) = offset.checked_add(count) else {
        return Err(ERRNO_ENOSPC);
    };
    if end > EXT4_CACHE_BYTES {
        return Err(ERRNO_ENOSPC);
    }
    Ok(end)
}

/// Map a pinned node row to its parallel dirty-row byte.
fn dirty_row_index(row: u64, namespace: u64) -> Option<usize> {
    let nodes = namespace.checked_add(NAMESPACE_NODES)?;
    let bytes = u64::from(MAX_NODES).checked_mul(NODE_SIZE)?;
    let end = nodes.checked_add(bytes)?;
    let row_end = row.checked_add(NODE_SIZE)?;
    if row < nodes || row_end > end || (row - nodes) % NODE_SIZE != 0 {
        return None;
    }
    usize::try_from((row - nodes) / NODE_SIZE).ok()
}

/// Preserve the distinction between write's shared offset and pwrite's fixed position.
fn next_shared_offset(syscall: u64, offset: u64, count: u64) -> Option<u64> {
    if syscall == SYS_PWRITE64 {
        Some(offset)
    } else {
        offset.checked_add(count)
    }
}

#[cfg(not(test))]
unsafe extern "C" {
    static mut kernel_user_ext4_files:
        [u8; fd_table::EXT4_FD_COUNT * fd_table::EXT4_FD_SIZE];
    static mut ext4_namespace: u8;
    static mut ext4_snapshot_dirty_rows: [u8; MAX_NODES as usize];
    static mut kernel_user_snapshot_dirty: u8;
}

#[cfg(not(test))]
unsafe extern "sysv64" {
    fn ext4_user_materialize_row(row: u64) -> i64;
    fn ext4_user_resize_file(row: u64, size: usize) -> i64;
    fn ext4_snapshot_touch_data_times(row: *mut u8);
}

#[cfg(target_os = "none")]
macro_rules! kernel_symbol_pointer {
    ($symbol:ident, $pointer:ty) => {{
        let address: u64;
        // SAFETY: RIP-relative LEA obtains a fixed kernel symbol without
        // introducing a GOT relocation into the flat kernel image.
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
        // SAFETY: the native harness exports the same fixed kernel records.
        unsafe { core::ptr::addr_of_mut!($symbol) as $pointer }
    }};
}

#[cfg(not(test))]
#[inline]
fn ext4_files_pointer() -> *mut u8 {
    kernel_symbol_pointer!(kernel_user_ext4_files, *mut u8)
}

#[cfg(not(test))]
#[inline]
fn namespace_pointer() -> *mut u8 {
    kernel_symbol_pointer!(ext4_namespace, *mut u8)
}

#[cfg(not(test))]
#[inline]
fn dirty_rows_pointer() -> *mut u8 {
    kernel_symbol_pointer!(ext4_snapshot_dirty_rows, *mut u8)
}

#[cfg(not(test))]
#[inline]
fn snapshot_dirty_pointer() -> *mut u8 {
    kernel_symbol_pointer!(kernel_user_snapshot_dirty, *mut u8)
}

#[cfg(not(test))]
#[inline]
unsafe fn read_u32(address: u64) -> u32 {
    // SAFETY: callers provide addresses within a validated descriptor or node row.
    unsafe { core::ptr::read_unaligned(address as *const u32) }
}

#[cfg(not(test))]
#[inline]
unsafe fn read_u64(address: u64) -> u64 {
    // SAFETY: callers provide addresses within a validated descriptor or node row.
    unsafe { core::ptr::read_unaligned(address as *const u64) }
}

#[cfg(not(test))]
#[inline]
unsafe fn write_u64(address: u64, value: u64) {
    // SAFETY: callers provide addresses within a validated writable descriptor row.
    unsafe { core::ptr::write_unaligned(address as *mut u64, value) };
}

#[cfg(not(test))]
fn descriptor_record(index: usize) -> Result<*mut u8, i64> {
    if !(FILE_FD_BASE..FILE_FD_BASE + FILE_FD_COUNT).contains(&index) {
        return Err(ERRNO_EBADF);
    }
    let Some(offset) = index.checked_mul(fd_table::EXT4_FD_SIZE) else {
        return Err(ERRNO_EIO);
    };
    // SAFETY: index is restricted to the four regular-file description rows.
    Ok(unsafe { ext4_files_pointer().add(offset) })
}

#[cfg(not(test))]
fn publish_file_data_dirty(index: Option<usize>) -> i64 {
    // The writeback-in-progress state has already claimed the dirty snapshot;
    // match the existing NASM path by leaving its per-row markers untouched.
    let state = snapshot_dirty_pointer();
    // SAFETY: the dirty-state byte is a fixed kernel-owned BSS symbol.
    if unsafe { core::ptr::read_volatile(state) } == 1 {
        return 0;
    }
    let Some(index) = index else {
        return ERRNO_EIO;
    };
    if index >= MAX_NODES as usize {
        return ERRNO_EIO;
    }
    // SAFETY: the index was derived from the pinned namespace row and is
    // bounded by the parallel MAX_NODES-byte dirty table.
    unsafe {
        let slot = dirty_rows_pointer().add(index);
        core::ptr::write_volatile(slot, core::ptr::read_volatile(slot) | 1);
        core::ptr::write_volatile(state, 2);
    }
    0
}

#[cfg(not(test))]
fn write_regular_file(
    fd: u64,
    buffer: u64,
    count: u64,
    syscall: u64,
    explicit_offset: u64,
) -> i64 {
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

    // SAFETY: record is one of the four fixed regular-file description rows.
    if unsafe { read_u32(record as u64 + fd_table::EXT4_FD_IN_USE_OFFSET as u64) } != 1 {
        return ERRNO_EBADF;
    }
    let flags = fd_table::get_status_flags(fd);
    if flags < 0 {
        return flags;
    }
    if !writable_open_flags(flags as u32) {
        return ERRNO_EBADF;
    }

    if count == 0 {
        return 0;
    }
    // SAFETY: both values are words inside the validated open description.
    let (current_offset, row) = unsafe {
        (
            read_u64(record as u64 + FILE_OFFSET_OFFSET as u64),
            read_u64(record as u64 + FILE_NODE_OFFSET as u64),
        )
    };
    if row == 0 {
        return ERRNO_EIO;
    }
    let offset = match write_offset(syscall, current_offset, explicit_offset) {
        Ok(offset) => offset,
        Err(error) => return error,
    };
    let end = match checked_write_end(offset, count) {
        Ok(end) => end,
        Err(error) => return error,
    };
    if kernel_user_range_readable(buffer, count) == 0 {
        return ERRNO_EFAULT;
    }

    // SAFETY: the descriptor keeps row pinned for this syscall. The user-root
    // adapter validates membership and performs any storage reads under kernel root.
    let status = unsafe { ext4_user_materialize_row(row) };
    if status != 0 {
        return if status < 0 { status } else { ERRNO_EIO };
    }

    // Read the current size after materialization and grow only when the
    // complete write extends the file, matching the existing write path.
    // SAFETY: materialization validated this node row and its 64-byte layout.
    let current_size = unsafe { read_u32(row + NODE_SIZE_OFFSET) } as u64;
    let new_size = core::cmp::max(current_size, end);
    if new_size > EXT4_CACHE_BYTES {
        return ERRNO_ENOSPC;
    }
    // SAFETY: the user-root resize helper validates the row and restores the
    // process paging root on both success and error.
    let resized = unsafe { ext4_user_resize_file(row, new_size as usize) };
    if resized != 0 {
        return ERRNO_ENOSPC;
    }

    let dirty_state = snapshot_dirty_pointer();
    // SAFETY: the snapshot state is fixed kernel BSS and the row remains pinned.
    let dirty_index = if unsafe { core::ptr::read_volatile(dirty_state) } == 1 {
        None
    } else {
        let Some(index) = dirty_row_index(row, namespace_pointer() as u64) else {
            return ERRNO_EIO;
        };
        Some(index)
    };

    // SAFETY: resize ensures a backing allocation through new_size and the
    // row remains pinned by this open descriptor; validate both pointer adds.
    let data = unsafe { read_u64(row + NODE_DATA_OFFSET) };
    if data == 0 {
        return ERRNO_EIO;
    }
    let Some(destination) = data.checked_add(offset) else {
        return ERRNO_EIO;
    };
    let Some(copy_len) = usize::try_from(count).ok() else {
        return ERRNO_ENOSPC;
    };
    // SAFETY: source buffer is readable for count bytes, destination is inside
    // the materialized/resized file backing, and source/destination do not overlap.
    unsafe {
        core::ptr::copy_nonoverlapping(
            buffer as *const u8,
            destination as *mut u8,
            copy_len,
        );
    }
    let dirty_status = publish_file_data_dirty(dirty_index);
    if dirty_status != 0 {
        return dirty_status;
    }
    // SAFETY: the row remains pinned and snapshot mutation is serialized.
    unsafe { ext4_snapshot_touch_data_times(row as *mut u8) };

    if syscall != SYS_PWRITE64 {
        let Some(next_offset) = next_shared_offset(syscall, offset, count) else {
            return ERRNO_EIO;
        };
        // SAFETY: record is the shared open-description row and syscall entry
        // serializes descriptor offset updates.
        unsafe { write_u64(record as u64 + FILE_OFFSET_OFFSET as u64, next_offset) };
    }
    count as i64
}

/// SysV adapter for the regular-file branch of write(2)/pwrite64(2).
///
/// # Safety
/// frame must point to the current writable, kernel-owned IRQ frame.
#[cfg(not(test))]
#[no_mangle]
pub unsafe extern "sysv64" fn kernel_user_write_ext4_compat(frame: *mut IrqFrame) -> u32 {
    if frame.is_null() {
        return 0;
    }
    // SAFETY: entry.asm passes the current mutable IRQ frame.
    let frame = unsafe { &mut *frame };
    frame.rax = write_regular_file(
        frame.rdi,
        frame.rsi,
        frame.rdx,
        frame.rax,
        frame.r10,
    ) as u64;
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn regular_file_descriptor_rows_exclude_directories_and_other_objects() {
        assert_eq!(regular_file_index(0), Err(ERRNO_EBADF));
        assert_eq!(regular_file_index(fd_table::FD_EXT4_READ | 3), Err(ERRNO_EBADF));
        assert_eq!(regular_file_index(fd_table::FD_EXT4_READ | 4), Ok(4));
        assert_eq!(regular_file_index(fd_table::FD_EXT4_READ | 7), Ok(7));
        assert_eq!(regular_file_index(fd_table::FD_EXT4_DIR | 2), Err(ERRNO_EBADF));
        assert_eq!(regular_file_index(fd_table::FD_PIPE_WRITE | 4), Err(ERRNO_EBADF));
    }

    #[test]
    fn write_access_rejects_read_only_descriptions() {
        assert!(!writable_open_flags(0));
        assert!(writable_open_flags(1));
        assert!(writable_open_flags(2));
        assert!(writable_open_flags(3));
        assert!(writable_open_flags(0x800 | 1));
    }

    #[test]
    fn pwrite_uses_a_nonnegative_explicit_offset_without_changing_shared_offset() {
        assert_eq!(write_offset(SYS_PWRITE64, 17, 0), Ok(0));
        assert_eq!(write_offset(SYS_PWRITE64, 17, 23), Ok(23));
        assert_eq!(write_offset(SYS_PWRITE64, 17, u64::MAX), Err(ERRNO_EINVAL));
        assert_eq!(write_offset(1, 17, u64::MAX), Ok(17));
        assert_eq!(next_shared_offset(SYS_PWRITE64, 23, 8), Some(23));
        assert_eq!(next_shared_offset(1, 23, 8), Some(31));
        assert_eq!(next_shared_offset(1, u64::MAX, 1), None);
    }

    #[test]
    fn write_end_checks_u64_overflow_and_ext4_cache_ceiling() {
        assert_eq!(checked_write_end(0, 0), Ok(0));
        assert_eq!(checked_write_end(10, 20), Ok(30));
        assert_eq!(checked_write_end(u64::MAX, 1), Err(ERRNO_ENOSPC));
        assert_eq!(
            checked_write_end(EXT4_CACHE_BYTES, 1),
            Err(ERRNO_ENOSPC)
        );
        assert_eq!(
            checked_write_end(EXT4_CACHE_BYTES - 4, 4),
            Ok(EXT4_CACHE_BYTES)
        );
    }

    #[test]
    fn dirty_row_index_accepts_only_aligned_rows_inside_the_namespace_table() {
        let namespace = 0x1000;
        let first = namespace + NAMESPACE_NODES;
        assert_eq!(dirty_row_index(first, namespace), Some(0));
        assert_eq!(
            dirty_row_index(first + 7 * NODE_SIZE, namespace),
            Some(7)
        );
        assert_eq!(
            dirty_row_index(first + u64::from(MAX_NODES - 1) * NODE_SIZE, namespace),
            Some(MAX_NODES as usize - 1)
        );
        assert_eq!(dirty_row_index(first - NODE_SIZE, namespace), None);
        assert_eq!(dirty_row_index(first + 1, namespace), None);
        assert_eq!(
            dirty_row_index(first + u64::from(MAX_NODES) * NODE_SIZE, namespace),
            None
        );
    }
}

