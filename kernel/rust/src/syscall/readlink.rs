//! Linux readlink/readlinkat syscall wrapper over the ext4 namespace.

const SYMLINK_KIND: u32 = 7;
const PATH_MAX: usize = 4096;
const NODE_SIZE: u64 = 20;
const NODE_KIND: u64 = 56;
const EIO: i64 = -5;
const EINVAL: i64 = -22;
const EFAULT: i64 = -14;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct PathResult { value: i64, status: u64 }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SymlinkInfo { kind: u32, size: u32 }

unsafe extern "sysv64" {
    fn ext4_root_path_lookup(address: u64, dirfd: i32, flags: u32) -> PathResult;
    fn ext4_user_symlink_target(row: u64) -> u64;
    fn ext4_snapshot_touch_atime(row: *mut u8);
    fn kernel_user_range_writable(address: u64, length: u64) -> u32;
}

fn map_path_error(path: PathResult) -> Option<i64> {
    match path.status {
        0 => None,
        1 => Some(EIO),
        2 => Some(path.value),
        _ => Some(EIO),
    }
}

fn readlink_with_hooks<R, T, V, C, A>(
    path: PathResult,
    output: u64,
    bufsize: u64,
    mut row_info: R,
    mut copy_target: T,
    mut is_writable: V,
    mut copy_to_user: C,
    mut touch_atime: A,
) -> i64
where
    R: FnMut(u64) -> Option<SymlinkInfo>,
    T: FnMut(u64, &mut [u8; PATH_MAX], usize) -> bool,
    V: FnMut(u64, u64) -> bool,
    C: FnMut(u64, &[u8]) -> bool,
    A: FnMut(u64),
{
    let requested = bufsize as u32;
    if requested as i32 <= 0 { return EINVAL; }
    if let Some(error) = map_path_error(path) { return error; }
    if path.value <= 0 { return EIO; }

    let row = path.value as u64;
    let info = match row_info(row) { Some(value) => value, None => return EIO };
    if info.kind != SYMLINK_KIND { return EINVAL; }

    let length = core::cmp::min(requested, info.size) as usize;
    if length > PATH_MAX { return EIO; }
    if !is_writable(output, length as u64) { return EFAULT; }

    let mut target = [0u8; PATH_MAX];
    if !copy_target(row, &mut target, length) { return EIO; }
    let bytes = match target.get(..length) { Some(value) => value, None => return EIO };
    if !copy_to_user(output, bytes) { return EFAULT; }
    if length != 0 { touch_atime(row); }
    length as i64
}

fn kernel_symlink_info(row: u64) -> Option<SymlinkInfo> {
    if row == 0 { return None; }
    let kind_address = row.checked_add(NODE_KIND)?;
    let size_address = row.checked_add(NODE_SIZE)?;
    // SAFETY: ext4_root_path_lookup returns a pinned kernel namespace row.
    let (kind, size) = unsafe {
        (
            core::ptr::read_unaligned(kind_address as *const u32),
            core::ptr::read_unaligned(size_address as *const u32),
        )
    };
    Some(SymlinkInfo { kind, size })
}

fn kernel_copy_target(row: u64, output: &mut [u8; PATH_MAX], length: usize) -> bool {
    // SAFETY: the stream helper validates the pinned symlink and returns its
    // current target bytes; consume the page before another stream operation.
    let source = unsafe { ext4_user_symlink_target(row) };
    if source == 0 || length > PATH_MAX { return false; }
    // SAFETY: length is clamped to the ext4 node size and PATH_MAX, while
    // the helper guarantees target storage for the complete symlink.
    unsafe { core::ptr::copy_nonoverlapping(source as *const u8, output.as_mut_ptr(), length) };
    true
}

#[no_mangle]
pub extern "sysv64" fn kernel_user_readlink(
    path_address: u64,
    dirfd: i32,
    output: u64,
    bufsize: u64,
) -> i64 {
    // SAFETY: the path resolver validates user pathname bytes and pins the
    // resolved row for this serialized syscall.
    let resolved = unsafe { ext4_root_path_lookup(path_address, dirfd, 0) };
    readlink_with_hooks(
        resolved, output, bufsize, kernel_symlink_info, kernel_copy_target,
        |address, length| {
            // SAFETY: validate the full destination range before reading target bytes.
            unsafe { kernel_user_range_writable(address, length) != 0 }
        },
        |address, bytes| {
            if address == 0 && !bytes.is_empty() { return false; }
            // SAFETY: range validation immediately precedes this exact-length copy.
            unsafe {
                core::ptr::copy_nonoverlapping(bytes.as_ptr(), address as *mut u8, bytes.len());
            }
            true
        },
        |row| {
            // SAFETY: the row is still pinned after the output copy.
            unsafe { ext4_snapshot_touch_atime(row as *mut u8) };
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn symlink_row(row: u64) -> Option<SymlinkInfo> {
        match row {
            1 => Some(SymlinkInfo { kind: SYMLINK_KIND, size: 12 }),
            2 => Some(SymlinkInfo { kind: SYMLINK_KIND, size: 0 }),
            3 => Some(SymlinkInfo { kind: 2, size: 4 }),
            _ => None,
        }
    }

    fn target_bytes(_row: u64, output: &mut [u8; PATH_MAX], length: usize) -> bool {
        let value = b"target-value";
        if length > value.len() { return false; }
        match output.get_mut(..length) {
            Some(destination) => { destination.copy_from_slice(&value[..length]); true }
            None => false,
        }
    }

    #[test]
    fn positive_size_is_checked_before_path_errors() {
        assert_eq!(
            readlink_with_hooks(
                PathResult { value: -2, status: 2 }, 0x1000, 0,
                |_| None, |_, _, _| false, |_, _| false, |_, _| false, |_| {},
            ),
            EINVAL
        );
        assert_eq!(
            readlink_with_hooks(
                PathResult { value: 0, status: 1 }, 0x1000, 1,
                |_| None, |_, _, _| false, |_, _| false, |_, _| false, |_| {},
            ),
            EIO
        );
    }

    #[test]
    fn path_resolver_error_status_is_preserved() {
        assert_eq!(
            readlink_with_hooks(
                PathResult { value: -2, status: 2 }, 0x1000, 1,
                |_| None, |_, _, _| false, |_, _| false, |_, _| false, |_| {},
            ),
            -2
        );
        assert_eq!(map_path_error(PathResult { value: 0, status: 1 }), Some(EIO));
    }

    #[test]
    fn rejects_non_symlink_rows_and_missing_rows() {
        for (path, expected) in [
            (PathResult { value: 3, status: 0 }, EINVAL),
            (PathResult { value: 4, status: 0 }, EIO),
        ] {
            assert_eq!(
                readlink_with_hooks(
                    path, 0x1000, 8, symlink_row, target_bytes,
                    |_, _| true, |_, _| true, |_| {},
                ),
                expected
            );
        }
    }

    #[test]
    fn copies_shorter_buffer_without_appending_nul() {
        let mut copied = [0xa5u8; 8];
        let mut touched = 0;
        let result = readlink_with_hooks(
            PathResult { value: 1, status: 0 }, 0x2000, 5,
            symlink_row, target_bytes,
            |_, length| length == 5,
            |_, bytes| { copied[..bytes.len()].copy_from_slice(bytes); true },
            |_| touched += 1,
        );
        assert_eq!(result, 5);
        assert_eq!(&copied[..5], b"targe");
        assert_eq!(&copied[5..], &[0xa5; 3]);
        assert_eq!(touched, 1);
    }

    #[test]
    fn user_range_fault_prevents_copy_and_atime_update() {
        let mut copied = false;
        let mut touched = false;
        let result = readlink_with_hooks(
            PathResult { value: 1, status: 0 }, 0x2000, 12,
            symlink_row, target_bytes,
            |_, _| false,
            |_, _| { copied = true; true },
            |_| touched = true,
        );
        assert_eq!(result, EFAULT);
        assert!(!copied);
        assert!(!touched);
    }

    #[test]
    fn empty_target_reports_zero_and_does_not_touch_atime() {
        let mut touched = false;
        let result = readlink_with_hooks(
            PathResult { value: 2, status: 0 }, 0x2000, 12,
            symlink_row,
            |_, _, length| length == 0,
            |_, length| length == 0,
            |_, bytes| bytes.is_empty(),
            |_| touched = true,
        );
        assert_eq!(result, 0);
        assert!(!touched);
    }
}
