//! Linux symlink(2) and symlinkat(2) path dispatch.

use super::plan_query::kernel_user_range_readable;

const ERRNO_ENOENT: i64 = -2;
const ERRNO_EIO: i64 = -5;
const ERRNO_EFAULT: i64 = -14;
const ERRNO_ENAMETOOLONG: i64 = -36;

const AT_FDCWD: i32 = -100;
const PATH_MAX: usize = 4096;
const PARENT_LOOKUP_FLAGS: u32 = 7;
const SYMLINK_MODE: u32 = 0o777;
const SYMLINK_KIND: u32 = 7;

#[repr(C)]
struct PathResult {
    value: i64,
    status: u64,
}

#[cfg(target_os = "none")]
unsafe extern "C" {
    static mut ext4_symlink_target: [u8; PATH_MAX];
    static mut ext4_symlink_target_length: u32;
    static mut ext4_create_trailing: u8;
}

#[cfg(target_os = "none")]
unsafe extern "sysv64" {
    fn ext4_root_path_lookup(address: u64, dirfd: i32, flags: u32) -> PathResult;
    fn ext4_snapshot_create(parent: u64, mode: u32, kind: u32) -> i64;
}

#[cfg(target_os = "none")]
macro_rules! kernel_symbol_pointer {
    ($symbol:ident, $pointer:ty) => {{
        let address: u64;
        // SAFETY: RIP-relative LEA forms a flat-image symbol address without
        // introducing a GOT relocation into kernel text.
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

#[cfg(target_os = "none")]
#[inline]
fn symlink_target_pointer() -> *mut u8 {
    kernel_symbol_pointer!(ext4_symlink_target, *mut u8)
}

#[cfg(target_os = "none")]
#[inline]
fn symlink_target_length_pointer() -> *mut u32 {
    kernel_symbol_pointer!(ext4_symlink_target_length, *mut u32)
}

#[cfg(target_os = "none")]
#[inline]
fn create_trailing_pointer() -> *const u8 {
    kernel_symbol_pointer!(ext4_create_trailing, *const u8)
}

/// Copy one opaque, NUL-terminated symlink target into kernel-owned storage.
///
/// The reader and writer hooks let the same byte loop be tested with bounded
/// buffers without duplicating the production length/error algorithm.
fn copy_target_with_hooks<R, W>(
    maximum: usize,
    mut read_byte: R,
    mut write_byte: W,
) -> Result<u32, i64>
where
    R: FnMut(usize) -> Result<u8, i64>,
    W: FnMut(usize, u8),
{
    for offset in 0..maximum {
        let byte = read_byte(offset)?;
        if byte == 0 {
            return if offset == 0 {
                Err(ERRNO_ENOENT)
            } else {
                Ok(offset as u32)
            };
        }
        write_byte(offset, byte);
    }
    Err(ERRNO_ENAMETOOLONG)
}

#[cfg(target_os = "none")]
fn copy_symlink_target(address: u64) -> Result<u32, i64> {
    let target = symlink_target_pointer();
    copy_target_with_hooks(
        PATH_MAX,
        |offset| {
            let source = address.checked_add(offset as u64).ok_or(ERRNO_EFAULT)?;
            if kernel_user_range_readable(source, 1) == 0 {
                return Err(ERRNO_EFAULT);
            }
            // SAFETY: the one-byte source span was checked immediately above.
            Ok(unsafe { core::ptr::read_volatile(source as *const u8) })
        },
        |offset, byte| {
            // SAFETY: offset is below PATH_MAX and the kernel-owned target
            // buffer has exactly PATH_MAX bytes.
            unsafe { core::ptr::write_volatile(target.add(offset), byte) };
        },
    )
}

fn path_lookup_result(result: PathResult) -> Result<u64, i64> {
    match result.status {
        0 if result.value != 0 => Ok(result.value as u64),
        0 | 1 => Err(ERRNO_EIO),
        2 => Err(result.value),
        _ => Err(ERRNO_EIO),
    }
}

#[inline]
fn creation_result(result: i64) -> i64 {
    if result < 0 { result } else { 0 }
}

#[cfg(target_os = "none")]
fn symlink_common(target: u64, dirfd: i32, link_path: u64) -> i64 {
    let target_length = match copy_symlink_target(target) {
        Ok(length) => length,
        Err(error) => return error,
    };
    // The assembly creator reads this length and copies exactly these bytes.
    // SAFETY: the fixed-width word is kernel-owned and the target has already
    // been copied completely into its bounded private buffer.
    unsafe {
        core::ptr::write_volatile(symlink_target_length_pointer(), target_length);
    }

    // SAFETY: the resolver copies and validates the link path, pins the
    // parent, and fills the shared private basename for the creator.
    let resolved = unsafe {
        ext4_root_path_lookup(link_path, dirfd, PARENT_LOOKUP_FLAGS)
    };
    let parent = match path_lookup_result(resolved) {
        Ok(parent) => parent,
        Err(error) => return error,
    };

    // A trailing separator refers to a directory, not a new symlink name.
    // SAFETY: the byte belongs to ext4_mutation's kernel-owned path state,
    // which was initialized by the resolver above.
    if unsafe { core::ptr::read_volatile(create_trailing_pointer()) } != 0 {
        return ERRNO_ENOENT;
    }

    // SAFETY: parent and basename are pinned by the preceding lookup. The
    // existing creator validates permission/conflicts and publishes the row.
    let created = unsafe { ext4_snapshot_create(parent, SYMLINK_MODE, SYMLINK_KIND) };
    creation_result(created)
}

/// Linux symlink(target, linkpath).
#[cfg(target_os = "none")]
#[no_mangle]
pub unsafe extern "sysv64" fn kernel_user_symlink(target: u64, link_path: u64) -> i64 {
    symlink_common(target, AT_FDCWD, link_path)
}

/// Linux symlinkat(target, dirfd, linkpath).
#[cfg(target_os = "none")]
#[no_mangle]
pub unsafe extern "sysv64" fn kernel_user_symlinkat(
    target: u64,
    dirfd: u64,
    link_path: u64,
) -> i64 {
    symlink_common(target, dirfd as i32, link_path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn target_copy_stops_at_the_first_nul_and_preserves_bytes() {
        let source = [b'a', b'/', b'b', 0, b'x'];
        let mut destination = [0u8; 5];
        let length = copy_target_with_hooks(
            source.len(),
            |offset| Ok(source[offset]),
            |offset, byte| destination[offset] = byte,
        );
        assert_eq!(length, Ok(3));
        assert_eq!(&destination[..3], b"a/b");
    }

    #[test]
    fn empty_target_is_enoent_and_target_without_terminator_is_too_long() {
        assert_eq!(
            copy_target_with_hooks(4, |offset| Ok([0, 1, 2, 3][offset]), |_, _| {}),
            Err(ERRNO_ENOENT)
        );
        assert_eq!(
            copy_target_with_hooks(3, |_| Ok(b'x'), |_, _| {}),
            Err(ERRNO_ENAMETOOLONG)
        );
    }

    #[test]
    fn inaccessible_target_byte_propagates_efault_without_reading_past_it() {
        let mut written = 0;
        let result = copy_target_with_hooks(
            8,
            |offset| if offset == 2 { Err(ERRNO_EFAULT) } else { Ok(b'a') },
            |_, _| written += 1,
        );
        assert_eq!(result, Err(ERRNO_EFAULT));
        assert_eq!(written, 2);
    }

    #[test]
    fn path_lookup_status_and_creator_results_preserve_linux_errors() {
        assert_eq!(
            path_lookup_result(PathResult { value: 0x1234, status: 0 }),
            Ok(0x1234)
        );
        assert_eq!(
            path_lookup_result(PathResult { value: 0, status: 1 }),
            Err(ERRNO_EIO)
        );
        assert_eq!(
            path_lookup_result(PathResult { value: -17, status: 2 }),
            Err(-17)
        );
        assert_eq!(creation_result(0x1234), 0);
        assert_eq!(creation_result(-17), -17);
    }
}
