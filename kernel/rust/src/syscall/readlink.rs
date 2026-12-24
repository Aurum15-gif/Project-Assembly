//! Linux readlink/readlinkat syscall adapter for the ext4 snapshot.

use super::plan_query::kernel_user_range_writable;

const NODE_SIZE_OFFSET: u64 = 20;
const NODE_KIND_OFFSET: u64 = 56;

const EINVAL: i64 = -22;
const EIO: i64 = -5;
const EFAULT: i64 = -14;
const KIND_SYMLINK: u32 = 7;

/// Linux takes the size as a signed 32-bit number.
fn requested_count(count: u64) -> Result<u32, i64> {
    let count = count as u32;
    if count as i32 <= 0 {
        Err(EINVAL)
    } else {
        Ok(count)
    }
}

fn target_length(requested: u32, size: u32) -> u32 {
    core::cmp::min(requested, size)
}

use crate::fs::ext4_path;
use crate::fs::ext4_stream::ext4_user_symlink_target;
use crate::fs::ext4_times::ext4_snapshot_touch_atime;

/// A link that a descriptor names (`O_PATH`).
enum Opened {
    System(usize),
    Disk(u64),
}

/// The link that `dirfd` names, if the path is empty.
fn opened_link(path: u64, dirfd: i32) -> Option<Opened> {
    const TYPE: u32 = 0o170000;
    const LINK: u32 = 0o120000;
    if super::plan_query::kernel_user_range_readable(path, 1) == 0 {
        return None;
    }
    // SAFETY: this byte was just checked, and system calls run one at a time.
    if unsafe { (path as *const u8).read_volatile() } != 0 {
        return None;
    }
    let state = super::fd_table::kernel_user_fd_state_impl(u64::from(dirfd as u32));
    if let Some((row, _)) = super::event_files::system_file(state) {
        return (super::system_files::mode(row) & TYPE == LINK).then_some(Opened::System(row));
    }
    let row = super::access::row_from_state(state).ok()?;
    // SAFETY: the descriptor holds a complete row.
    let kind = unsafe { ((row + NODE_KIND_OFFSET) as *const u32).read_unaligned() };
    (kind == KIND_SYMLINK).then_some(Opened::Disk(row))
}

/// Linux readlink/readlinkat implementation. The final component is not
/// followed, the result is never NUL-terminated, and a short buffer returns
/// the available prefix.
///
/// The path resolver pins the row for the syscall. ext4_user_symlink_target
/// returns either its materialized bytes or the serialized original-target
/// bounce page, which is consumed before the next filesystem operation.
fn readlink(path: u64, dirfd: i32, buffer: u64, count: u64) -> i64 {
    let requested = match requested_count(count) {
        Ok(value) => value,
        Err(error) => return error,
    };

    if super::devices::lookup(dirfd, path).is_some() {
        return EINVAL; // None of them is a link.
    }
    match opened_link(path, dirfd) {
        Some(Opened::System(row)) => return super::system_files::read_link(row, buffer, u64::from(requested)),
        Some(Opened::Disk(row)) => return read_target(row, buffer, requested),
        None => {}
    }
    if let Some(found) = super::system_files::lookup(dirfd, path, false) {
        return found.map_or_else(
            |error| error, |row| super::system_files::read_link(row, buffer, u64::from(requested)),
        );
    }
    // SAFETY: the resolver validates and copies the user path before
    // touching filesystem metadata. It pins the returned row for this call.
    let row = match unsafe { ext4_path::resolve(path, dirfd, 0) } {
        Ok(row) => row,
        Err(error) => return error,
    };
    read_target(row, buffer, requested)
}

/// Copy what a link on the disk holds. The caller found or holds its row.
fn read_target(row: u64, buffer: u64, requested: u32) -> i64 {
    let Some(kind_address) = row.checked_add(NODE_KIND_OFFSET) else {
        return EIO;
    };
    let Some(size_address) = row.checked_add(NODE_SIZE_OFFSET) else {
        return EIO;
    };
    // SAFETY: the successful path resolver returned a complete, live node row.
    let kind = unsafe { core::ptr::read_unaligned(kind_address as *const u32) };
    if kind != KIND_SYMLINK {
        return EINVAL;
    }
    // SAFETY: SIZE is a u32 field inside the same validated node row.
    let size = unsafe { core::ptr::read_unaligned(size_address as *const u32) };
    let length = target_length(requested, size);

    if kernel_user_range_writable(buffer, u64::from(length)) == 0 {
        return EFAULT;
    }

    // SAFETY: row remains pinned. The helper returns the materialized target
    // or a private page containing the verified original target bytes.
    let target = unsafe { ext4_user_symlink_target(row) };
    if target == 0 {
        return EIO;
    }

    if length != 0 {
        // SAFETY: the helper guarantees at least SIZE readable target bytes;
        // length is no greater than SIZE. The destination range was validated
        // writable above. The user and kernel target storage do not overlap.
        unsafe {
            core::ptr::copy_nonoverlapping(
                target as *const u8,
                buffer as *mut u8,
                length as usize,
            );
            ext4_snapshot_touch_atime(row as *mut u8);
        }
    }
    i64::from(length)
}

/// SysV adapter used by the syscall dispatcher for both readlink variants.
pub extern "sysv64" fn kernel_user_readlink_compat(
    path: u64,
    dirfd: i32,
    buffer: u64,
    count: u64,
) -> i64 {
    readlink(path, dirfd, buffer, count)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn readlink_count_keeps_the_legacy_signed_32_bit_validation() {
        assert_eq!(requested_count(1), Ok(1));
        assert_eq!(requested_count(u64::from(u32::MAX)), Err(EINVAL));
        assert_eq!(requested_count(0), Err(EINVAL));
        assert_eq!(requested_count(u64::MAX), Err(EINVAL));
        assert_eq!(requested_count(1u64 << 32 | 7), Ok(7));
    }

    #[test]
    fn returned_length_is_the_available_target_prefix() {
        assert_eq!(target_length(8, 4), 4);
        assert_eq!(target_length(4, 8), 4);
        assert_eq!(target_length(1, 0), 0);
    }
}
