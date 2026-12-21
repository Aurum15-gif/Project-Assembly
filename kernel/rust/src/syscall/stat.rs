//! Linux stat and lstat path resolution and struct stat output.

const AT_FDCWD: i32 = -100;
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
    fn ext4_root_path_lookup(path: u64, dirfd: i32, follow_final: u32) -> PathResult;
    fn kernel_user_range_writable(address: u64, length: u64) -> u32;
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

#[cfg(test)]
mod tests {
    use super::*;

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
