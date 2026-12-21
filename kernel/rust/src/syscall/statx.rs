//! Linux statx(2) resolution and basic-stat record construction.

use super::fd_table;

const AT_FDCWD: i32 = -100;
const AT_SYMLINK_NOFOLLOW: u32 = 0x100;
const AT_EMPTY_PATH: u32 = 0x1000;
const VALID_FLAGS: u32 = 0x7900;
const SYNC_TYPE: u32 = 0x6000;
const RESERVED_MASK: u32 = 0x8000_0000;

const STATX_SIZE: usize = 256;
const BASIC_STATS: u32 = 0x7ff;
const TTY_RDEV_MAJOR: u32 = 136;
const TTY_BLOCK_SIZE: u32 = 1024;
const TTY_MODE: u16 = 0o020620;
const FIFO_MODE: u16 = 0o010600;
const ANON_INODE_MODE: u16 = 0o600;
const PIPE_CAPACITY: u32 = 4096;

const ATIME_SEC: usize = 64;
const ATIME_NSEC: usize = 72;
const CTIME_SEC: usize = 96;
const CTIME_NSEC: usize = 104;
const MTIME_SEC: usize = 112;
const MTIME_NSEC: usize = 120;
const RDEV_MAJOR: usize = 128;

const EXT4_FD_DIR_NODE: u64 = 0;
const EXT4_FD_NODE: u64 = 24;
const EXT4_FD_IN_USE: u64 = 12;
const EBADF: i64 = -9;
const ENOENT: i64 = -2;
const EIO: i64 = -5;
const EFAULT: i64 = -14;
const EINVAL: i64 = -22;

const NAMESPACE_TIMES_OFFSET: u64 =
    crate::fs::ext4_rows::NAMESPACE_NODES
    + crate::fs::ext4_rows::MAX_NODES as u64 * crate::fs::ext4_rows::NODE_SIZE;
const TIMES_SIZE: u64 = 48;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct PathResult {
    value: i64,
    status: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct StatxInfo {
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

enum Target {
    Row(u64),
    Special(u32),
}

unsafe extern "sysv64" {
    static mut ext4_namespace: [u8; crate::fs::ext4_times::NAMESPACE_BYTES];
    static mut kernel_user_cwd_node: u64;
    static mut kernel_user_ext4_files:
        [u8; fd_table::EXT4_FD_COUNT * fd_table::EXT4_FD_SIZE];
    static mut ext4_block_size: u32;
    fn ext4_root_path_lookup(address: u64, dirfd: i32, follow_final: u32) -> PathResult;
    fn kernel_user_range_readable(address: u64, length: u64) -> u32;
    fn kernel_user_range_writable(address: u64, length: u64) -> u32;
}

#[cfg(target_os = "none")]
macro_rules! statx_symbol_pointer {
    ($symbol:ident, $pointer:ty) => {{
        let address: u64;
        // SAFETY: RIP-relative LEA forms a flat-image address without a GOT relocation.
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
macro_rules! statx_symbol_pointer {
    ($symbol:ident, $pointer:ty) => {{
        // SAFETY: the host harness exports the matching fixed-size kernel fixture.
        unsafe { core::ptr::addr_of_mut!($symbol) as $pointer }
    }};
}

fn validate_request(flags: u32, mask: u32) -> Result<(), i64> {
    if flags & !VALID_FLAGS != 0 || flags & SYNC_TYPE == SYNC_TYPE {
        return Err(EINVAL);
    }
    if mask & RESERVED_MASK != 0 {
        return Err(EINVAL);
    }
    Ok(())
}

fn map_path_error(path: PathResult) -> Option<i64> {
    match path.status {
        0 => None,
        1 => Some(EIO),
        2 => Some(path.value),
        _ => Some(EIO),
    }
}

fn put_bytes(record: &mut [u8; STATX_SIZE], offset: usize, bytes: &[u8]) -> bool {
    let end = match offset.checked_add(bytes.len()) {
        Some(value) => value,
        None => return false,
    };
    let Some(destination) = record.get_mut(offset..end) else {
        return false;
    };
    destination.copy_from_slice(bytes);
    true
}

fn put_u16(record: &mut [u8; STATX_SIZE], offset: usize, value: u16) -> bool {
    put_bytes(record, offset, &value.to_le_bytes())
}

fn put_u32(record: &mut [u8; STATX_SIZE], offset: usize, value: u32) -> bool {
    put_bytes(record, offset, &value.to_le_bytes())
}

fn put_u64(record: &mut [u8; STATX_SIZE], offset: usize, value: u64) -> bool {
    put_bytes(record, offset, &value.to_le_bytes())
}

fn fill_special_record(record: &mut [u8; STATX_SIZE], descriptor_type: u32) -> bool {
    record.fill(0);
    if !put_u32(record, 0, BASIC_STATS)
        || !put_u32(record, 4, TTY_BLOCK_SIZE)
        || !put_u32(record, 16, 1)
        || !put_u16(record, 28, TTY_MODE)
        || !put_u32(record, RDEV_MAJOR, TTY_RDEV_MAJOR)
    {
        return false;
    }

    if descriptor_type == fd_table::FD_CONSOLE as u32 {
        return true;
    }

    if !put_u32(record, 4, PIPE_CAPACITY)
        || !put_u16(record, 28, FIFO_MODE)
        || !put_u32(record, RDEV_MAJOR, 0)
    {
        return false;
    }
    if descriptor_type & fd_table::FD_EVENTFD != 0
        && !put_u16(record, 28, ANON_INODE_MODE)
    {
        return false;
    }
    true
}

fn fill_ext4_record(record: &mut [u8; STATX_SIZE], info: StatxInfo) -> bool {
    record.fill(0);
    let [atime_sec, atime_nsec, mtime_sec, mtime_nsec, ctime_sec, ctime_nsec] = info.times;
    put_u32(record, 0, BASIC_STATS)
        && put_u32(record, 4, info.block_size)
        && put_u32(record, 16, info.nlink)
        && put_u32(record, 20, info.uid)
        && put_u32(record, 24, info.gid)
        && put_u16(record, 28, info.mode as u16)
        && put_u64(record, 32, u64::from(info.inode))
        && put_u64(record, 40, u64::from(info.size))
        && put_u64(record, 48, info.blocks)
        && put_u64(record, ATIME_SEC, atime_sec)
        && put_u64(record, ATIME_NSEC, atime_nsec)
        && put_u64(record, MTIME_SEC, mtime_sec)
        && put_u64(record, MTIME_NSEC, mtime_nsec)
        && put_u64(record, CTIME_SEC, ctime_sec)
        && put_u64(record, CTIME_NSEC, ctime_nsec)
}

fn read_u32_at(base: u64, offset: u64) -> Option<u32> {
    let address = base.checked_add(offset)?;
    // SAFETY: callers validate the owning kernel row/table range first.
    Some(unsafe { core::ptr::read_unaligned(address as *const u32) })
}

fn read_u64_at(base: u64, offset: u64) -> Option<u64> {
    let address = base.checked_add(offset)?;
    // SAFETY: callers validate the owning kernel row/table range first.
    Some(unsafe { core::ptr::read_unaligned(address as *const u64) })
}

fn namespace_address() -> u64 {
    statx_symbol_pointer!(ext4_namespace, *const u8) as u64
}

fn row_info(row: u64) -> Option<StatxInfo> {
    let namespace = namespace_address();
    let nodes = namespace.checked_add(crate::fs::ext4_rows::NAMESPACE_NODES)?;
    let nodes_length = (crate::fs::ext4_rows::MAX_NODES as u64)
        .checked_mul(crate::fs::ext4_rows::NODE_SIZE)?;
    let nodes_end = nodes.checked_add(nodes_length)?;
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
    let block_size_pointer = statx_symbol_pointer!(ext4_block_size, *const u32);
    // SAFETY: ext4 mount owns this aligned global block-size word.
    let block_size = unsafe { core::ptr::read_volatile(block_size_pointer) };
    Some(StatxInfo {
        inode, mode, uid, gid, nlink, size, blocks,
        block_size, times: timestamps,
    })
}

fn ext4_slot_row(state: u32, directory: bool) -> Result<u64, i64> {
    let mask = if directory {
        fd_table::FD_EXT4_DIR_INDEX_MASK
    } else {
        fd_table::FD_PIPE_INDEX_MASK
    };
    let index = u64::from(state & mask);
    let offset = index
        .checked_mul(fd_table::EXT4_FD_SIZE as u64)
        .ok_or(EIO)?;
    let files = statx_symbol_pointer!(kernel_user_ext4_files, *const u8) as u64;
    let in_use = read_u32_at(files, offset.checked_add(EXT4_FD_IN_USE).ok_or(EIO)?)
        .ok_or(EIO)?;
    if in_use != 1 {
        return Err(EBADF);
    }
    let row_offset = if directory { EXT4_FD_DIR_NODE } else { EXT4_FD_NODE };
    let row = read_u64_at(files, offset.checked_add(row_offset).ok_or(EIO)?)
        .ok_or(EIO)?;
    if row == 0 {
        return Err(EIO);
    }
    Ok(row)
}

fn cwd_or_root() -> Result<u64, i64> {
    let pointer = statx_symbol_pointer!(kernel_user_cwd_node, *const u64);
    // SAFETY: cwd is a kernel-owned row pointer or zero for the mount root.
    let cwd = unsafe { core::ptr::read_volatile(pointer) };
    if cwd != 0 {
        return Ok(cwd);
    }
    namespace_address()
        .checked_add(crate::fs::ext4_rows::NAMESPACE_NODES)
        .ok_or(EIO)
}

fn empty_path_target(dirfd: i32) -> Result<Target, i64> {
    if dirfd == AT_FDCWD {
        return cwd_or_root().map(Target::Row);
    }
    let fd = (dirfd as i64) as u64;
    let state = fd_table::kernel_user_fd_state_impl(fd);
    if state == 0 {
        return Err(EBADF);
    }
    let descriptor_type = state & 0x7f;
    if descriptor_type & fd_table::FD_EXT4_READ != 0 {
        return ext4_slot_row(state, false).map(Target::Row);
    }
    if descriptor_type & (
        fd_table::FD_EVENTFD | fd_table::FD_PIPE_READ | fd_table::FD_PIPE_WRITE
    ) != 0 {
        return Ok(Target::Special(descriptor_type));
    }
    if descriptor_type & fd_table::FD_EXT4_DIR != 0 {
        return ext4_slot_row(state, true).map(Target::Row);
    }
    Ok(Target::Special(descriptor_type))
}

fn nonempty_path_target(path: u64, dirfd: i32, follow_final: bool) -> Result<Target, i64> {
    // SAFETY: the pathname range is checked before this resolver dereferences it.
    let result = unsafe { ext4_root_path_lookup(path, dirfd, u32::from(follow_final)) };
    match result.status {
        0 if result.value > 0 => Ok(Target::Row(result.value as u64)),
        0 => Err(EIO),
        1 => Err(EIO),
        2 => Err(result.value),
        _ => Err(EIO),
    }
}

fn statx_target(
    dirfd: i32,
    path: u64,
    flags: u32,
) -> Result<Target, i64> {
    if unsafe { kernel_user_range_readable(path, 1) } == 0 {
        return Err(EFAULT);
    }
    // SAFETY: the complete one-byte range was validated above.
    let first = unsafe { core::ptr::read_volatile(path as *const u8) };
    if first == 0 {
        if flags & AT_EMPTY_PATH == 0 {
            return Err(ENOENT);
        }
        return empty_path_target(dirfd);
    }
    nonempty_path_target(path, dirfd, flags & AT_SYMLINK_NOFOLLOW == 0)
}

/// Linux statx(2): the requested mask is validated, while the current kernel
/// returns the complete basic-stat set for supported ext4 and special fds.
#[no_mangle]
pub extern "sysv64" fn kernel_user_statx(
    dirfd: u64,
    path: u64,
    flags: u64,
    mask: u64,
    output: u64,
) -> i64 {
    let flags = flags as u32;
    let mask = mask as u32;
    if let Err(error) = validate_request(flags, mask) {
        return error;
    }
    let target = match statx_target(dirfd as u32 as i32, path, flags) {
        Ok(value) => value,
        Err(error) => return error,
    };
    if unsafe { kernel_user_range_writable(output, STATX_SIZE as u64) } == 0 {
        return EFAULT;
    }

    let mut record = [0u8; STATX_SIZE];
    let filled = match target {
        Target::Row(row) => match row_info(row) {
            Some(info) => fill_ext4_record(&mut record, info),
            None => false,
        },
        Target::Special(kind) => fill_special_record(&mut record, kind),
    };
    if !filled {
        return EIO;
    }
    // SAFETY: the complete statx output range was validated immediately above.
    unsafe {
        core::ptr::copy_nonoverlapping(
            record.as_ptr(),
            output as *mut u8,
            STATX_SIZE,
        );
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn word32(record: &[u8; STATX_SIZE], offset: usize) -> u32 {
        u32::from_le_bytes([
            record[offset], record[offset + 1], record[offset + 2], record[offset + 3],
        ])
    }

    fn word64(record: &[u8; STATX_SIZE], offset: usize) -> u64 {
        u64::from_le_bytes([
            record[offset], record[offset + 1], record[offset + 2], record[offset + 3],
            record[offset + 4], record[offset + 5], record[offset + 6], record[offset + 7],
        ])
    }

    #[test]
    fn validates_sync_flags_and_reserved_mask() {
        assert_eq!(validate_request(0, 0), Ok(()));
        assert_eq!(validate_request(VALID_FLAGS, 0), Ok(()));
        assert_eq!(validate_request(1, 0), Err(EINVAL));
        assert_eq!(validate_request(SYNC_TYPE, 0), Err(EINVAL));
        assert_eq!(validate_request(0, RESERVED_MASK), Err(EINVAL));
    }

    #[test]
    fn maps_path_resolver_status_to_linux_errors() {
        assert_eq!(map_path_error(PathResult { value: 0, status: 0 }), None);
        assert_eq!(map_path_error(PathResult { value: 0, status: 1 }), Some(EIO));
        assert_eq!(map_path_error(PathResult { value: -2, status: 2 }), Some(-2));
        assert_eq!(map_path_error(PathResult { value: 0, status: 99 }), Some(EIO));
    }

    #[test]
    fn ext4_record_contains_basic_metadata_and_reordered_times() {
        let info = StatxInfo {
            inode: 17, mode: 0o100644, uid: 1000, gid: 1001, nlink: 2,
            size: 1234, blocks: 8, block_size: 4096,
            times: [11, 12, 21, 22, 31, 32],
        };
        let mut record = [0xa5u8; STATX_SIZE];
        assert!(fill_ext4_record(&mut record, info));
        assert_eq!(word32(&record, 0), BASIC_STATS);
        assert_eq!(word32(&record, 4), 4096);
        assert_eq!(word32(&record, 16), 2);
        assert_eq!(word32(&record, 20), 1000);
        assert_eq!(word32(&record, 24), 1001);
        assert_eq!(u16::from_le_bytes([record[28], record[29]]), 0o100644);
        assert_eq!(word64(&record, 32), 17);
        assert_eq!(word64(&record, 40), 1234);
        assert_eq!(word64(&record, 48), 8);
        assert_eq!(word64(&record, ATIME_SEC), 11);
        assert_eq!(word64(&record, ATIME_NSEC), 12);
        assert_eq!(word64(&record, MTIME_SEC), 21);
        assert_eq!(word64(&record, MTIME_NSEC), 22);
        assert_eq!(word64(&record, CTIME_SEC), 31);
        assert_eq!(word64(&record, CTIME_NSEC), 32);
        assert_eq!(word64(&record, 80), 0);
    }

    #[test]
    fn empty_descriptor_records_match_console_pipe_and_eventfd_modes() {
        let mut record = [0xa5u8; STATX_SIZE];
        assert!(fill_special_record(&mut record, u32::from(fd_table::FD_CONSOLE)));
        assert_eq!(word32(&record, 4), TTY_BLOCK_SIZE);
        assert_eq!(u16::from_le_bytes([record[28], record[29]]), TTY_MODE);
        assert_eq!(word32(&record, RDEV_MAJOR), TTY_RDEV_MAJOR);

        assert!(fill_special_record(&mut record, fd_table::FD_PIPE_READ));
        assert_eq!(word32(&record, 4), PIPE_CAPACITY);
        assert_eq!(u16::from_le_bytes([record[28], record[29]]), FIFO_MODE);
        assert_eq!(word32(&record, RDEV_MAJOR), 0);

        assert!(fill_special_record(&mut record, fd_table::FD_EVENTFD));
        assert_eq!(u16::from_le_bytes([record[28], record[29]]), ANON_INODE_MODE);
    }
}
