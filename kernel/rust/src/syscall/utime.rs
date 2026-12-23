//! Linux utimbuf, timeval and timespec decoding for snapshot timestamps.

#[cfg(any(target_os = "none", test))]
use crate::fs::ext4_times::RequestedTime;
#[cfg(all(not(target_os = "none"), not(test)))]
use crate::ext4_times::RequestedTime;

#[cfg(target_os = "none")]
use crate::fs::{ext4_path, ext4_times};
#[cfg(all(not(target_os = "none"), not(test)))]
use crate::{ext4_path, ext4_times};
#[cfg(not(test))]
use super::plan_query::kernel_user_range_readable;

const AT_FDCWD: i32 = -100;
const AT_SYMLINK_NOFOLLOW: u32 = 0x100;
const AT_EMPTY_PATH: u32 = 0x1000;
const UTIME_OMIT: u64 = 0x3fff_fffe;
const UTIME_NOW: u64 = 0x3fff_ffff;
const EINVAL: i64 = -22;
const EFAULT: i64 = -14;
const EOPNOTSUPP: i64 = -95;

#[derive(Clone, Copy)]
enum Layout {
    Seconds,
    Timeval,
    Timespec,
}

fn decode(layout: Layout, seconds: u64, fraction: u64) -> Result<RequestedTime, i64> {
    use RequestedTime::{Explicit, Now, Omit};
    match layout {
        Layout::Seconds => Ok(Explicit(seconds, 0)),
        Layout::Timeval if fraction < 1_000_000 => Ok(Explicit(seconds, fraction * 1_000)),
        Layout::Timespec => match fraction {
            0..=999_999_999 => Ok(Explicit(seconds, fraction)),
            UTIME_OMIT => Ok(Omit),
            UTIME_NOW => Ok(Now),
            _ => Err(EINVAL),
        },
        _ => Err(EINVAL),
    }
}

#[cfg(not(test))]
fn read_times(address: u64, layout: Layout) -> Result<[RequestedTime; 2], i64> {
    if address == 0 {
        return Ok([RequestedTime::Now; 2]);
    }
    let seconds_only = matches!(layout, Layout::Seconds);
    let bytes = if seconds_only { 16 } else { 32 };
    if kernel_user_range_readable(address, bytes) == 0 {
        return Err(EFAULT);
    }
    // SAFETY: the stable load plan covers both input records. Copy each
    // unaligned word once before path lookup or a possible root switch.
    let (a, af, m, mf) = unsafe {
        if seconds_only {
            let [a, m] = (address as *const [u64; 2]).read_unaligned();
            (a, 0, m, 0)
        } else {
            let [a, af, m, mf] = (address as *const [u64; 4]).read_unaligned();
            (a, af, m, mf)
        }
    };
    Ok([decode(layout, a, af)?, decode(layout, m, mf)?])
}

#[cfg(not(test))]
fn update(dirfd: i32, path: u64, address: u64, flags: u32, layout: Layout) -> i64 {
    if flags & !(AT_EMPTY_PATH | AT_SYMLINK_NOFOLLOW) != 0 {
        return EINVAL;
    }
    let times = match read_times(address, layout) {
        Ok([RequestedTime::Omit, RequestedTime::Omit]) => return 0,
        Ok(times) => times,
        Err(error) => return error,
    };
    if path == 0 && flags != 0 {
        return EINVAL;
    }
    let empty = if flags & AT_EMPTY_PATH != 0 {
        if kernel_user_range_readable(path, 1) == 0 {
            return EFAULT;
        }
        // SAFETY: the first path byte was just checked on the active root.
        unsafe { (path as *const u8).read() == 0 }
    } else {
        false
    };
    let follow = flags & AT_SYMLINK_NOFOLLOW == 0;
    let open_file = if path == 0 || empty || !follow { None } else { super::own_files::lookup(dirfd, path) };
    let target = match open_file {
        Some(Ok(super::own_files::Target::Disk(row))) => Ok(Some(row)),
        Some(Ok(_)) => Ok(None),
        Some(Err(error)) => Err(error),
        // SAFETY: the syscall gate serializes the descriptor table, namespace
        // and process credentials. The path walker validates user bytes.
        None => unsafe { ext4_path::metadata_target(dirfd, path, empty, follow) },
    };
    match target {
        // SAFETY: the resolved row remains pinned during this transaction.
        Ok(Some(row)) => unsafe {
            use super::inotify::{about, ACCESS, ATTRIB, MODIFY};
            let result = ext4_times::set_user_times(row, times);
            if result == 0 {
                about(row, match times {
                    [_, RequestedTime::Omit] => ACCESS,
                    [RequestedTime::Omit, _] => MODIFY,
                    _ => ATTRIB,
                });
            }
            result
        },
        Ok(None) if address == 0 => 0,
        Ok(None) => EOPNOTSUPP,
        Err(error) => error,
    }
}

#[cfg(not(test))]
#[no_mangle]
pub extern "sysv64" fn kernel_user_utime(path: u64, times: u64) -> i64 {
    if path == 0 { return EFAULT; }
    update(AT_FDCWD, path, times, 0, Layout::Seconds)
}

#[cfg(not(test))]
#[no_mangle]
pub extern "sysv64" fn kernel_user_utimes(path: u64, times: u64) -> i64 {
    if path == 0 { return EFAULT; }
    update(AT_FDCWD, path, times, 0, Layout::Timeval)
}

#[cfg(not(test))]
#[no_mangle]
pub extern "sysv64" fn kernel_user_futimesat(dirfd: u64, path: u64, times: u64) -> i64 {
    update(dirfd as i32, path, times, 0, Layout::Timeval)
}

#[cfg(not(test))]
#[no_mangle]
pub extern "sysv64" fn kernel_user_utimensat(
    dirfd: u64, path: u64, times: u64, flags: u64,
) -> i64 {
    update(dirfd as i32, path, times, flags as u32, Layout::Timespec)
}

#[cfg(test)]
mod tests {
    use super::*;
    use RequestedTime::{Explicit, Now, Omit};

    #[test]
    fn signed_seconds_and_precision_are_preserved() {
        assert_eq!(decode(Layout::Seconds, u64::MAX, 0), Ok(Explicit(u64::MAX, 0)));
        assert_eq!(decode(Layout::Timeval, 4, 999_999), Ok(Explicit(4, 999_999_000)));
        assert_eq!(decode(Layout::Timespec, 4, 999_999_999), Ok(Explicit(4, 999_999_999)));
        assert_eq!(decode(Layout::Timeval, 4, 1_000_000), Err(EINVAL));
        assert_eq!(decode(Layout::Timespec, 4, 1_000_000_000), Err(EINVAL));
        assert_eq!(decode(Layout::Timespec, 4, u64::MAX), Err(EINVAL));
    }

    #[test]
    fn only_timespec_accepts_now_and_omit() {
        assert_eq!(decode(Layout::Timespec, u64::MAX, UTIME_NOW), Ok(Now));
        assert_eq!(decode(Layout::Timespec, 1, UTIME_OMIT), Ok(Omit));
        assert_eq!(decode(Layout::Timeval, 1, UTIME_NOW), Err(EINVAL));
        assert_eq!(decode(Layout::Timeval, 1, UTIME_OMIT), Err(EINVAL));
    }
}
