//! Linux mknod(2) and mknodat(2) validation for the current single-root model.

#[cfg(not(test))]
use super::plan_query::kernel_user_range_readable;

const ERRNO_EPERM: i64 = -1;
const ERRNO_ENOENT: i64 = -2;
const ERRNO_EFAULT: i64 = -14;
const ERRNO_EINVAL: i64 = -22;
const ERRNO_ENAMETOOLONG: i64 = -36;

const PATH_MAX: u64 = 4096;
const MODE_TYPE_MASK: u32 = 0o170000;
const MODE_DIRECTORY: u32 = 0o040000;
const MODE_REGULAR: u32 = 0o100000;
const MODE_CHARACTER: u32 = 0o020000;
const MODE_BLOCK: u32 = 0o060000;
const MODE_FIFO: u32 = 0o010000;
const MODE_SOCKET: u32 = 0o140000;

/// Preserve the legacy mknod type filter: directories are forbidden,
/// regular/character/block/FIFO/socket nodes and an unset type reach path lookup.
fn validate_mknod_mode(mode: u32) -> Result<(), i64> {
    match mode & MODE_TYPE_MASK {
        0 | MODE_REGULAR | MODE_CHARACTER | MODE_BLOCK | MODE_FIFO | MODE_SOCKET => Ok(()),
        MODE_DIRECTORY => Err(ERRNO_EPERM),
        _ => Err(ERRNO_EINVAL),
    }
}

/// Scan the complete non-NUL pathname, returning the historical -ENOENT
/// result after it is readable. A path that reaches PATH_MAX is too long.
fn path_scan_with_hooks<R, C>(path: u64, mut readable: R, mut read_byte: C) -> i64
where
    R: FnMut(u64) -> bool,
    C: FnMut(u64) -> Option<u8>,
{
    let mut index = 0u64;
    while index < PATH_MAX {
        let Some(address) = path.checked_add(index) else {
            return ERRNO_EFAULT;
        };
        if !readable(address) {
            return ERRNO_EFAULT;
        }
        let Some(byte) = read_byte(address) else {
            return ERRNO_EFAULT;
        };
        if byte == 0 {
            return ERRNO_ENOENT;
        }
        index += 1;
    }
    ERRNO_ENAMETOOLONG
}

/// Validate the mode before touching the user path, matching the assembly ABI.
fn mknod_with_path<M>(mode: u32, path: u64, scan_path: M) -> i64
where
    M: FnOnce(u64) -> i64,
{
    match validate_mknod_mode(mode) {
        Ok(()) => scan_path(path),
        Err(error) => error,
    }
}

#[cfg(not(test))]
fn scan_user_path(path: u64) -> i64 {
    path_scan_with_hooks(
        path,
        |address| kernel_user_range_readable(address, 1) != 0,
        |address| {
            // SAFETY: the byte-range checker immediately validated this single
            // user byte under the active process root.
            Some(unsafe { core::ptr::read_volatile(address as *const u8) })
        },
    )
}

/// Linux mknod(path, mode, dev). Device numbers are currently ignored because
/// this snapshot-only filesystem does not create device nodes.
#[cfg(not(test))]
#[no_mangle]
pub extern "sysv64" fn kernel_user_mknod(path: u64, mode: u64) -> i64 {
    mknod_with_path(mode as u32, path, scan_user_path)
}

/// Linux mknodat(dirfd, path, mode, dev). The current implementation has one
/// process root and preserves the existing behavior of scanning the path and
/// returning ENOENT after mode validation; dirfd and dev are unused.
#[cfg(not(test))]
#[no_mangle]
pub extern "sysv64" fn kernel_user_mknodat(_dirfd: u64, path: u64, mode: u64) -> i64 {
    mknod_with_path(mode as u32, path, scan_user_path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mknod_mode_filter_preserves_directory_and_unknown_type_errors() {
        for mode in [
            0,
            MODE_REGULAR,
            MODE_CHARACTER,
            MODE_BLOCK,
            MODE_FIFO,
            MODE_SOCKET,
        ] {
            assert_eq!(validate_mknod_mode(mode | 0o640), Ok(()));
        }
        assert_eq!(validate_mknod_mode(MODE_DIRECTORY | 0o755), Err(ERRNO_EPERM));
        assert_eq!(validate_mknod_mode(0o030000), Err(ERRNO_EINVAL));
        assert_eq!(validate_mknod_mode(0o150000), Err(ERRNO_EINVAL));
    }

    #[test]
    fn mknod_checks_mode_before_scanning_the_path() {
        let mut scans = 0;
        let result = mknod_with_path(MODE_DIRECTORY, 0x1000, |_| {
            scans += 1;
            ERRNO_ENOENT
        });
        assert_eq!(result, ERRNO_EPERM);
        assert_eq!(scans, 0);

        let result = mknod_with_path(MODE_REGULAR, 0x2000, |path| {
            scans += 1;
            assert_eq!(path, 0x2000);
            ERRNO_ENOENT
        });
        assert_eq!(result, ERRNO_ENOENT);
        assert_eq!(scans, 1);
    }

    #[test]
    fn path_scan_returns_enoent_only_after_reading_the_nul_terminator() {
        let result = path_scan_with_hooks(
            0x1000,
            |_| true,
            |address| Some(if address < 0x1004 { b'x' } else { 0 }),
        );
        assert_eq!(result, ERRNO_ENOENT);
    }

    #[test]
    fn path_scan_reports_unreadable_bytes_and_pointer_overflow_as_efault() {
        assert_eq!(
            path_scan_with_hooks(0x1000, |address| address != 0x1002, |_| Some(b'x')),
            ERRNO_EFAULT
        );
        assert_eq!(
            path_scan_with_hooks(u64::MAX, |_| true, |_| Some(b'x')),
            ERRNO_EFAULT
        );
    }

    #[test]
    fn path_scan_enforces_linux_path_max() {
        let mut reads = 0;
        let result = path_scan_with_hooks(
            0x4000,
            |_| true,
            |_| {
                reads += 1;
                Some(b'x')
            },
        );
        assert_eq!(result, ERRNO_ENAMETOOLONG);
        assert_eq!(reads, PATH_MAX as usize);
    }
}

