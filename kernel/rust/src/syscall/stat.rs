//! Linux stat and lstat path resolution and struct stat output.

use super::fd_table;

const AT_FDCWD: i32 = -100;
const AT_SYMLINK_NOFOLLOW: u32 = 0x100;
const AT_EMPTY_PATH: u32 = 0x1000;
const NEWFSTATAT_VALID_FLAGS: u32 = 0x1900;
const FD_TYPE_MASK: u32 = 0x7f;
const RDEV_OFFSET: usize = 40;
const TTY_RDEV: u64 = 0x8800;
const TTY_BLOCK_SIZE: u64 = 1024;
const TTY_MODE: u32 = 0o020620;
const FIFO_MODE: u32 = 0o010600;
const ANON_INODE_MODE: u32 = 0o600;
const PIPE_CAPACITY: u64 = 4096;
const EBADF: i64 = -9;
const ENOENT: i64 = -2;
const EINVAL: i64 = -22;
const STAT_SIZE: usize = 144;
const INO_OFFSET: usize = 8;
const NLINK_OFFSET: usize = 16;
const MODE_OFFSET: usize = 24;
const UID_OFFSET: usize = 28;
const GID_OFFSET: usize = 32;
const SIZE_OFFSET: usize = 48;
const BLKSIZE_OFFSET: usize = 56;
const BLOCKS_OFFSET: usize = 64;
const ATIME_SEC: usize = 72;
const ATIME_NSEC: usize = 80;
const MTIME_SEC: usize = 88;
const MTIME_NSEC: usize = 96;
const CTIME_SEC: usize = 104;
const CTIME_NSEC: usize = 112;
const TIMES_SIZE: u64 = 48;

const EIO: i64 = -5;
const EFAULT: i64 = -14;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct PathResult {
    value: i64,
    status: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct StatInfo {
    inode: u32,
    mode: u32,
    uid: u32,
    gid: u32,
    nlink: u32,
    size: u32,
    blocks: u64,
    block_size: u32,
    times: [u64; 6],
}

unsafe extern "sysv64" {
    static mut ext4_namespace: [u8; crate::fs::ext4_times::NAMESPACE_BYTES];
    static mut ext4_block_size: u32;
    static mut kernel_user_cwd_node: u64;
    static mut kernel_user_ext4_files: [u8; fd_table::EXT4_FD_COUNT * fd_table::EXT4_FD_SIZE];
    fn ext4_root_path_lookup(path: u64, dirfd: i32, follow_final: u32) -> PathResult;
    fn kernel_user_range_writable(address: u64, length: u64) -> u32;
    fn kernel_user_range_readable(address: u64, length: u64) -> u32;
}

#[cfg(target_os = "none")]
macro_rules! stat_symbol_pointer {
    ($symbol:ident, $pointer:ty) => {{
        let address: u64;
        // SAFETY: RIP-relative LEA obtains the flat-image address without a GOT relocation.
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
macro_rules! stat_symbol_pointer {
    ($symbol:ident, $pointer:ty) => {{
        // SAFETY: the host harness exports the matching fixed-size fixture.
        unsafe { core::ptr::addr_of_mut!($symbol) as $pointer }
    }};
}

fn put_bytes(record: &mut [u8; STAT_SIZE], offset: usize, bytes: &[u8]) -> bool {
    let Some(end) = offset.checked_add(bytes.len()) else { return false };
    let Some(destination) = record.get_mut(offset..end) else { return false };
    destination.copy_from_slice(bytes);
    true
}

fn put_u32(record: &mut [u8; STAT_SIZE], offset: usize, value: u32) -> bool {
    put_bytes(record, offset, &value.to_le_bytes())
}

fn put_u64(record: &mut [u8; STAT_SIZE], offset: usize, value: u64) -> bool {
    put_bytes(record, offset, &value.to_le_bytes())
}

fn fill_stat_record(record: &mut [u8; STAT_SIZE], info: StatInfo) -> bool {
    record.fill(0);
    let [atime_sec, atime_nsec, mtime_sec, mtime_nsec, ctime_sec, ctime_nsec] = info.times;
    put_u64(record, INO_OFFSET, u64::from(info.inode))
        && put_u64(record, NLINK_OFFSET, u64::from(info.nlink))
        && put_u32(record, MODE_OFFSET, info.mode)
        && put_u32(record, UID_OFFSET, info.uid)
        && put_u32(record, GID_OFFSET, info.gid)
        && put_u64(record, SIZE_OFFSET, u64::from(info.size))
        && put_u32(record, BLKSIZE_OFFSET, info.block_size)
        && put_u64(record, BLOCKS_OFFSET, info.blocks)
        && put_u64(record, ATIME_SEC, atime_sec)
        && put_u64(record, ATIME_NSEC, atime_nsec)
        && put_u64(record, MTIME_SEC, mtime_sec)
        && put_u64(record, MTIME_NSEC, mtime_nsec)
        && put_u64(record, CTIME_SEC, ctime_sec)
        && put_u64(record, CTIME_NSEC, ctime_nsec)
}

fn read_u32_at(base: u64, offset: u64) -> Option<u32> {
    let address = base.checked_add(offset)?;
    // SAFETY: row_info validates the complete row inside the fixed ext4 table.
    Some(unsafe { core::ptr::read_unaligned(address as *const u32) })
}

fn read_u64_at(base: u64, offset: u64) -> Option<u64> {
    let address = base.checked_add(offset)?;
    // SAFETY: row_info validates the complete row inside the fixed ext4 table.
    Some(unsafe { core::ptr::read_unaligned(address as *const u64) })
}

fn namespace_address() -> u64 {
    stat_symbol_pointer!(ext4_namespace, *const u8) as u64
}

fn row_info(row: u64) -> Option<StatInfo> {
    let namespace = namespace_address();
    let nodes = namespace.checked_add(crate::fs::ext4_rows::NAMESPACE_NODES)?;
    let node_bytes = (crate::fs::ext4_rows::MAX_NODES as u64)
        .checked_mul(crate::fs::ext4_rows::NODE_SIZE)?;
    let nodes_end = nodes.checked_add(node_bytes)?;
    let relative = row.checked_sub(nodes)?;
    if row >= nodes_end || relative % crate::fs::ext4_rows::NODE_SIZE != 0 {
        return None;
    }
    let index = relative / crate::fs::ext4_rows::NODE_SIZE;
    if index >= crate::fs::ext4_rows::MAX_NODES as u64 {
        return None;
    }

    let inode = read_u32_at(row, crate::fs::ext4_rows::node::INODE)?;
    let mode = read_u32_at(row, crate::fs::ext4_rows::node::MODE)?;
    let uid = read_u32_at(row, crate::fs::ext4_rows::node::UID)?;
    let gid = read_u32_at(row, crate::fs::ext4_rows::node::GID)?;
    let nlink = read_u32_at(row, crate::fs::ext4_rows::node::NLINK)?;
    let size = read_u32_at(row, crate::fs::ext4_rows::node::SIZE)?;
    let blocks = read_u64_at(row, crate::fs::ext4_rows::node::BLOCKS)?;

    let times = nodes_end.checked_add(index.checked_mul(TIMES_SIZE)?)?;
    let times_end = times.checked_add(TIMES_SIZE)?;
    let namespace_end = namespace.checked_add(crate::fs::ext4_times::NAMESPACE_BYTES as u64)?;
    if times_end > namespace_end {
        return None;
    }
    let timestamps = [
        read_u64_at(times, 0)?,
        read_u64_at(times, 8)?,
        read_u64_at(times, 16)?,
        read_u64_at(times, 24)?,
        read_u64_at(times, 32)?,
        read_u64_at(times, 40)?,
    ];
    let block_size_pointer = stat_symbol_pointer!(ext4_block_size, *const u32);
    // SAFETY: the mount owns this aligned global block-size word.
    let block_size = unsafe { core::ptr::read_volatile(block_size_pointer) };
    Some(StatInfo { inode, mode, uid, gid, nlink, size, blocks, block_size, times: timestamps })
}

fn path_error(result: PathResult) -> Option<i64> {
    match result.status {
        0 => None,
        1 => Some(EIO),
        2 => Some(result.value),
        _ => Some(EIO),
    }
}

/// Shared writer retained for newfstatat and fstat assembly adapters.
#[no_mangle]
pub extern "sysv64" fn kernel_user_stat_write(row: u64, output: u64) -> i64 {
    // SAFETY: range validation checks the complete output before any user copy.
    if unsafe { kernel_user_range_writable(output, STAT_SIZE as u64) } == 0 {
        return EFAULT;
    }
    let info = match row_info(row) {
        Some(value) => value,
        None => return EIO,
    };
    let mut record = [0u8; STAT_SIZE];
    if !fill_stat_record(&mut record, info) {
        return EIO;
    }
    // SAFETY: the complete output range was validated immediately above.
    unsafe {
        core::ptr::copy_nonoverlapping(record.as_ptr(), output as *mut u8, STAT_SIZE);
    }
    0
}

/// Linux stat/lstat. The final-component flag is 1 for stat and 0 for lstat.
#[no_mangle]
pub unsafe extern "sysv64" fn kernel_user_stat_path(
    path: u64,
    output: u64,
    follow_final: u64,
) -> i64 {
    // SAFETY: the resolver validates pathname access and pins its row result.
    let result = unsafe {
        ext4_root_path_lookup(path, AT_FDCWD, if follow_final != 0 { 1 } else { 0 })
    };
    if let Some(error) = path_error(result) {
        return error;
    }
    if result.value <= 0 {
        return EIO;
    }
    kernel_user_stat_write(result.value as u64, output)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StatTarget {
    Row(u64),
    CurrentDirectory,
    Ext4File(u32),
    Ext4Directory(u32),
    Special(u32),
}

fn cwd_row() -> Result<u64, i64> {
    let pointer = stat_symbol_pointer!(kernel_user_cwd_node, *const u64);
    // SAFETY: cwd is a kernel-owned row pointer or zero for root.
    let cwd = unsafe { core::ptr::read_volatile(pointer) };
    if cwd != 0 { return Ok(cwd); }
    namespace_address()
        .checked_add(crate::fs::ext4_rows::NAMESPACE_NODES)
        .ok_or(EIO)
}

fn row_for_descriptor(state: u32, directory: bool) -> Result<u64, i64> {
    let mask = if directory { fd_table::FD_EXT4_DIR_INDEX_MASK } else { fd_table::FD_PIPE_INDEX_MASK };
    let index = u64::from(state & mask);
    let offset = index.checked_mul(fd_table::EXT4_FD_SIZE as u64).ok_or(EIO)?;
    let files = stat_symbol_pointer!(kernel_user_ext4_files, *const u8) as u64;
    let in_use = read_u32_at(
        files,
        offset.checked_add(fd_table::EXT4_FD_IN_USE_OFFSET as u64).ok_or(EIO)?,
    ).ok_or(EIO)?;
    if in_use != 1 { return Err(EBADF); }
    let row_offset = if directory { 0 } else { 24 };
    let row = read_u64_at(files, offset.checked_add(row_offset).ok_or(EIO)?).ok_or(EIO)?;
    if row == 0 { return Err(EIO); }
    Ok(row)
}

fn descriptor_target_from_state(state: u32) -> Result<StatTarget, i64> {
    if state == 0 {
        return Err(EBADF);
    }
    let kind = state & FD_TYPE_MASK;
    if kind & u32::from(fd_table::FD_EXT4_READ) != 0 {
        return Ok(StatTarget::Ext4File(state));
    }
    if kind
        & u32::from(fd_table::FD_EVENTFD | fd_table::FD_PIPE_READ | fd_table::FD_PIPE_WRITE)
        != 0
    {
        return Ok(StatTarget::Special(kind));
    }
    if kind & u32::from(fd_table::FD_EXT4_DIR) != 0 {
        return Ok(StatTarget::Ext4Directory(state));
    }
    Ok(StatTarget::Special(kind))
}

fn empty_path_target(dirfd: i32) -> Result<StatTarget, i64> {
    if dirfd == AT_FDCWD { return Ok(StatTarget::CurrentDirectory); }
    let state = fd_table::kernel_user_fd_state_impl(u64::from(dirfd as u32));
    descriptor_target_from_state(state)
}

fn validate_newfstatat_flags(flags: u32) -> Result<(), i64> {
    if flags & !NEWFSTATAT_VALID_FLAGS != 0 {
        Err(EINVAL)
    } else {
        Ok(())
    }
}

fn resolve_newfstatat_target(dirfd: i32, path: u64, flags: u32) -> Result<StatTarget, i64> {
    if path == 0 {
        if flags & AT_EMPTY_PATH == 0 { return Err(EFAULT); }
        return empty_path_target(dirfd);
    }
    // SAFETY: validate the first pathname byte before reading it.
    if unsafe { kernel_user_range_readable(path, 1) } == 0 { return Err(EFAULT); }
    // SAFETY: the one-byte range was validated above.
    let first = unsafe { core::ptr::read_volatile(path as *const u8) };
    if first == 0 {
        if flags & AT_EMPTY_PATH == 0 { return Err(ENOENT); }
        return empty_path_target(dirfd);
    }
    // SAFETY: the resolver validates the remaining pathname and pins its row.
    let result = unsafe {
        ext4_root_path_lookup(path, dirfd, if flags & AT_SYMLINK_NOFOLLOW == 0 { 1 } else { 0 })
    };
    if let Some(error) = path_error(result) { return Err(error); }
    if result.value <= 0 { return Err(EIO); }
    Ok(StatTarget::Row(result.value as u64))
}

fn fill_special_stat(record: &mut [u8; STAT_SIZE], kind: u32) -> bool {
    record.fill(0);
    if !put_u64(record, NLINK_OFFSET, 1)
        || !put_u32(record, MODE_OFFSET, TTY_MODE)
        || !put_u64(record, RDEV_OFFSET, TTY_RDEV)
        || !put_u64(record, BLKSIZE_OFFSET, TTY_BLOCK_SIZE)
    { return false; }
    if kind == u32::from(fd_table::FD_CONSOLE) { return true; }
    if !put_u32(record, MODE_OFFSET, FIFO_MODE)
        || !put_u64(record, RDEV_OFFSET, 0)
        || !put_u64(record, BLKSIZE_OFFSET, PIPE_CAPACITY)
    { return false; }
    if kind & u32::from(fd_table::FD_EVENTFD) != 0
        && !put_u32(record, MODE_OFFSET, ANON_INODE_MODE)
    { return false; }
    true
}

fn copy_validated_record(output: u64, record: &[u8; STAT_SIZE]) -> i64 {
    // SAFETY: callers validate the entire output range before entering here.
    unsafe { core::ptr::copy_nonoverlapping(record.as_ptr(), output as *mut u8, STAT_SIZE); }
    0
}

fn write_stat_target(output: u64, target: StatTarget) -> i64 {
    // Preserve buffer-before-row-slot validation for empty descriptor paths.
    // SAFETY: validate all 144 bytes before touching the row or slot.
    if unsafe { kernel_user_range_writable(output, STAT_SIZE as u64) } == 0 { return EFAULT; }
    let row = match target {
        StatTarget::Row(row) => Some(row),
        StatTarget::CurrentDirectory => match cwd_row() {
            Ok(row) => Some(row), Err(error) => return error,
        },
        StatTarget::Ext4File(state) => match row_for_descriptor(state, false) {
            Ok(row) => Some(row), Err(error) => return error,
        },
        StatTarget::Ext4Directory(state) => match row_for_descriptor(state, true) {
            Ok(row) => Some(row), Err(error) => return error,
        },
        StatTarget::Special(kind) => {
            let mut record = [0u8; STAT_SIZE];
            if !fill_special_stat(&mut record, kind) { return EIO; }
            return copy_validated_record(output, &record);
        }
    };
    let Some(row) = row else { return EIO };
    let Some(info) = row_info(row) else { return EIO };
    let mut record = [0u8; STAT_SIZE];
    if !fill_stat_record(&mut record, info) { return EIO; }
    copy_validated_record(output, &record)
}

/// Linux fstat(2), including console, pipes, eventfd and ext4 descriptors.
#[no_mangle]
pub extern "sysv64" fn kernel_user_fstat(fd: u64, output: u64) -> i64 {
    let state = fd_table::kernel_user_fd_state_impl(u64::from(fd as u32));
    if state == 0 { return EBADF; }
    let target = match descriptor_target_from_state(state) {
        Ok(value) => value,
        Err(error) => return error,
    };
    write_stat_target(output, target)
}

/// Linux newfstatat(2), including dirfd lookup and AT_EMPTY_PATH semantics.
#[no_mangle]
pub extern "sysv64" fn kernel_user_newfstatat(dirfd: u64, path: u64, output: u64, flags: u64) -> i64 {
    let flags = flags as u32;
    if let Err(error) = validate_newfstatat_flags(flags) {
        return error;
    }
    let target = match resolve_newfstatat_target(dirfd as u32 as i32, path, flags) {
        Ok(value) => value, Err(error) => return error,
    };
    write_stat_target(output, target)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn descriptor_state_classification_matches_fstat_object_types() {
        assert_eq!(descriptor_target_from_state(0), Err(EBADF));
        assert_eq!(
            descriptor_target_from_state(u32::from(fd_table::FD_CONSOLE)),
            Ok(StatTarget::Special(u32::from(fd_table::FD_CONSOLE)))
        );
        assert_eq!(
            descriptor_target_from_state(u32::from(fd_table::FD_EXT4_READ) | 3),
            Ok(StatTarget::Ext4File(u32::from(fd_table::FD_EXT4_READ) | 3))
        );
        assert_eq!(
            descriptor_target_from_state(u32::from(fd_table::FD_EXT4_DIR) | 2),
            Ok(StatTarget::Ext4Directory(u32::from(fd_table::FD_EXT4_DIR) | 2))
        );
        assert_eq!(
            descriptor_target_from_state(fd_table::FD_EVENTFD),
            Ok(StatTarget::Special(fd_table::FD_EVENTFD))
        );
        assert_eq!(
            descriptor_target_from_state(fd_table::FD_PIPE_READ),
            Ok(StatTarget::Special(fd_table::FD_PIPE_READ))
        );
        assert_eq!(
            descriptor_target_from_state(fd_table::FD_PIPE_WRITE),
            Ok(StatTarget::Special(fd_table::FD_PIPE_WRITE))
        );
    }

    #[test]
    fn special_stat_records_match_console_pipe_and_eventfd() {
        let mut record = [0xa5u8; STAT_SIZE];
        assert!(fill_special_stat(&mut record, u32::from(fd_table::FD_CONSOLE)));
        assert_eq!(u64::from_le_bytes(record[16..24].try_into().unwrap()), 1);
        assert_eq!(u32::from_le_bytes(record[24..28].try_into().unwrap()), TTY_MODE);
        assert_eq!(u64::from_le_bytes(record[40..48].try_into().unwrap()), TTY_RDEV);
        assert_eq!(u64::from_le_bytes(record[56..64].try_into().unwrap()), TTY_BLOCK_SIZE);

        assert!(fill_special_stat(&mut record, u32::from(fd_table::FD_PIPE_READ)));
        assert_eq!(u32::from_le_bytes(record[24..28].try_into().unwrap()), FIFO_MODE);
        assert_eq!(u64::from_le_bytes(record[40..48].try_into().unwrap()), 0);
        assert_eq!(u64::from_le_bytes(record[56..64].try_into().unwrap()), PIPE_CAPACITY);

        assert!(fill_special_stat(&mut record, u32::from(fd_table::FD_EVENTFD)));
        assert_eq!(u32::from_le_bytes(record[24..28].try_into().unwrap()), ANON_INODE_MODE);
    }

    #[test]
    fn newfstatat_rejects_unknown_flags_and_accepts_supported_empty_path_flags() {
        assert_eq!(validate_newfstatat_flags(0), Ok(()));
        assert_eq!(validate_newfstatat_flags(AT_EMPTY_PATH | AT_SYMLINK_NOFOLLOW), Ok(()));
        assert_eq!(validate_newfstatat_flags(NEWFSTATAT_VALID_FLAGS), Ok(()));
        assert_eq!(validate_newfstatat_flags(0x8000), Err(EINVAL));
    }

    #[test]
    fn stat_record_uses_linux_offsets_and_zeroes_reserved_fields() {
        let info = StatInfo {
            inode: 17, mode: 0o100644, uid: 1000, gid: 1001, nlink: 2,
            size: 1234, blocks: 8, block_size: 4096,
            times: [11, 12, 21, 22, 31, 32],
        };
        let mut record = [0xa5u8; STAT_SIZE];
        assert!(fill_stat_record(&mut record, info));
        assert_eq!(u64::from_le_bytes(record[8..16].try_into().unwrap()), 17);
        assert_eq!(u64::from_le_bytes(record[16..24].try_into().unwrap()), 2);
        assert_eq!(u32::from_le_bytes(record[24..28].try_into().unwrap()), 0o100644);
        assert_eq!(u32::from_le_bytes(record[28..32].try_into().unwrap()), 1000);
        assert_eq!(u32::from_le_bytes(record[32..36].try_into().unwrap()), 1001);
        assert_eq!(u64::from_le_bytes(record[48..56].try_into().unwrap()), 1234);
        assert_eq!(u32::from_le_bytes(record[56..60].try_into().unwrap()), 4096);
        assert_eq!(u64::from_le_bytes(record[64..72].try_into().unwrap()), 8);
        assert_eq!(u64::from_le_bytes(record[72..80].try_into().unwrap()), 11);
        assert_eq!(u64::from_le_bytes(record[80..88].try_into().unwrap()), 12);
        assert_eq!(u64::from_le_bytes(record[88..96].try_into().unwrap()), 21);
        assert_eq!(u64::from_le_bytes(record[96..104].try_into().unwrap()), 22);
        assert_eq!(u64::from_le_bytes(record[104..112].try_into().unwrap()), 31);
        assert_eq!(u64::from_le_bytes(record[112..120].try_into().unwrap()), 32);
        assert!(record[120..].iter().all(|byte| *byte == 0));
    }

    #[test]
    fn resolver_errors_preserve_linux_error_mapping() {
        assert_eq!(path_error(PathResult { value: 0, status: 0 }), None);
        assert_eq!(path_error(PathResult { value: 0, status: 1 }), Some(EIO));
        assert_eq!(path_error(PathResult { value: -2, status: 2 }), Some(-2));
        assert_eq!(path_error(PathResult { value: 0, status: 99 }), Some(EIO));
    }
}
