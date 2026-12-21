//! Linux chdir(2) and fchdir(2) through the checked Rust ext4 path resolver.

use super::fd_table;

const AT_FDCWD: i32 = -100;
const FOLLOW_FINAL: u32 = 1;
const DIRECTORY_KIND: u32 = 2;
const NODE_KIND_OFFSET: u64 = 56;
const ERRNO_EIO: i64 = -5;
const ERRNO_ENOTDIR: i64 = -20;
const ERRNO_EBADF: i64 = -9;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct PathLookupResult {
    value: i64,
    status: u64,
}

fn chdir_with_hooks<R, K, P, U>(
    path: u64,
    resolve: R,
    mut node_kind: K,
    mut permission: P,
    update_cwd: U,
) -> i64
where
    R: FnOnce(u64, i32, u32) -> PathLookupResult,
    K: FnMut(u64) -> Option<u32>,
    P: FnMut(u64, u32, u32) -> i64,
    U: FnOnce(u64),
{
    let result = resolve(path, AT_FDCWD, FOLLOW_FINAL);
    if result.status != 0 {
        return if result.status == 1 { ERRNO_EIO } else { result.value };
    }

    let row = result.value as u64;
    if row == 0 {
        return ERRNO_EIO;
    }
    let Some(kind) = node_kind(row) else {
        return ERRNO_EIO;
    };
    if kind != DIRECTORY_KIND {
        return ERRNO_ENOTDIR;
    }

    let access = permission(row, 1, 0);
    if access < 0 {
        return access;
    }
    update_cwd(row);
    0
}

#[cfg(not(test))]
extern "sysv64" {
    static mut kernel_user_cwd_node: u64;
    static mut kernel_user_ext4_files:
        [u8; fd_table::EXT4_FD_COUNT * fd_table::EXT4_FD_SIZE];
    fn ext4_root_path_lookup(
        address: u64,
        dirfd: i32,
        flags: u32,
    ) -> PathLookupResult;
    fn ext4_node_permission(
        node: *const u8,
        requested: u32,
        real_ids: u32,
    ) -> i64;
}

#[cfg(target_os = "none")]
#[inline]
fn cwd_pointer() -> *mut u64 {
    let address: u64;
    // SAFETY: RIP-relative LEA obtains the assembly-owned BSS word without
    // introducing a GOT relocation into the flat kernel image.
    unsafe {
        core::arch::asm!(
            "lea {}, [rip + {}]",
            out(reg) address,
            sym kernel_user_cwd_node,
            options(nomem, nostack, preserves_flags)
        );
    }
    address as *mut u64
}

#[cfg(all(not(target_os = "none"), not(test)))]
#[inline]
fn cwd_pointer() -> *mut u64 {
    core::ptr::addr_of_mut!(kernel_user_cwd_node)
}

/// Linux chdir(2): resolve a final symlink, require a searchable directory,
/// then publish the new current-directory row.
#[cfg(not(test))]
#[no_mangle]
pub extern "sysv64" fn kernel_user_chdir(path: u64) -> i64 {
    chdir_with_hooks(
        path,
        |address, dirfd, flags| {
            // SAFETY: the ext4 resolver validates the complete user path before
            // accessing it and returns a pinned namespace row on success.
            unsafe { ext4_root_path_lookup(address, dirfd, flags) }
        },
        |row| {
            let Some(address) = row.checked_add(NODE_KIND_OFFSET) else {
                return None;
            };
            // SAFETY: successful path resolution returns a live, pinned row.
            Some(unsafe { core::ptr::read_unaligned(address as *const u32) })
        },
        |row, requested, real_ids| {
            // SAFETY: the resolver returns a pinned row and the permission
            // helper validates its metadata before evaluating access.
            unsafe { ext4_node_permission(row as *const u8, requested, real_ids) }
        },
        |row| {
            // SAFETY: the current-directory slot is kernel-owned and syscall
            // dispatch serializes updates to the single current process.
            unsafe { core::ptr::write_volatile(cwd_pointer(), row) };
        },
    )
}


#[cfg(target_os = "none")]
#[inline]
fn ext4_files_pointer() -> *mut u8 {
    let address: u64;
    // SAFETY: RIP-relative LEA obtains the kernel-owned descriptor array
    // without introducing a GOT relocation into the flat kernel image.
    unsafe {
        core::arch::asm!(
            "lea {}, [rip + {}]",
            out(reg) address,
            sym kernel_user_ext4_files,
            options(nomem, nostack, preserves_flags)
        );
    }
    address as *mut u8
}

#[cfg(all(not(target_os = "none"), not(test)))]
#[inline]
fn ext4_files_pointer() -> *mut u8 {
    // SAFETY: the native harness exports the same fixed descriptor records.
    unsafe { core::ptr::addr_of_mut!(kernel_user_ext4_files).cast::<u8>() }
}

#[inline]
fn fchdir_descriptor_index(state: u32) -> Result<usize, i64> {
    if state == 0 {
        return Err(ERRNO_EBADF);
    }
    let kind = state & 0x7f;
    if kind & fd_table::FD_EXT4_READ != 0
        || kind & fd_table::FD_EVENTFD != 0
        || kind & (fd_table::FD_PIPE_READ | fd_table::FD_PIPE_WRITE) != 0
        || kind & fd_table::FD_EXT4_DIR == 0
    {
        return Err(ERRNO_ENOTDIR);
    }
    Ok((kind & fd_table::FD_EXT4_DIR_INDEX_MASK) as usize)
}

fn fchdir_with_hooks<R, P, U>(
    state: u32,
    mut record: R,
    mut permission: P,
    update_cwd: U,
) -> i64
where
    R: FnMut(usize) -> Option<(bool, u64)>,
    P: FnMut(u64, u32, u32) -> i64,
    U: FnOnce(u64),
{
    let index = match fchdir_descriptor_index(state) {
        Ok(index) => index,
        Err(error) => return error,
    };
    let Some((in_use, row)) = record(index) else {
        return ERRNO_EIO;
    };
    if !in_use {
        return ERRNO_EBADF;
    }
    if row == 0 {
        return ERRNO_EIO;
    }
    let access = permission(row, 1, 0);
    if access < 0 {
        return access;
    }
    update_cwd(row);
    0
}

/// Linux fchdir(2): use the pinned directory row owned by the descriptor.
#[cfg(not(test))]
#[no_mangle]
pub extern "sysv64" fn kernel_user_fchdir(fd: u64) -> i64 {
    // The Linux syscall ABI declares fd as an unsigned int.
    let state = fd_table::kernel_user_fd_state_impl(u64::from(fd as u32));
    fchdir_with_hooks(
        state,
        |index| {
            let Some(offset) = index.checked_mul(fd_table::EXT4_FD_SIZE) else {
                return None;
            };
            // SAFETY: the descriptor-kind bits restrict index to 0..4 and
            // the resulting record lies within the fixed ext4 descriptor table.
            let record = unsafe { ext4_files_pointer().add(offset) };
            // SAFETY: the in-use word and node pointer are within this fixed
            // record and are read without alignment assumptions.
            let (in_use, row) = unsafe {
                (
                    core::ptr::read_unaligned(
                        record.add(fd_table::EXT4_FD_IN_USE_OFFSET) as *const u32,
                    ) == 1,
                    core::ptr::read_unaligned(record as *const u64),
                )
            };
            Some((in_use, row))
        },
        |row, requested, real_ids| {
            // SAFETY: the directory description retains this pinned row until
            // the syscall completes; the permission checker reads its metadata.
            unsafe { ext4_node_permission(row as *const u8, requested, real_ids) }
        },
        |row| {
            // SAFETY: syscall entry serializes updates to the process cwd slot.
            unsafe { core::ptr::write_volatile(cwd_pointer(), row) };
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;


    #[test]
    fn fchdir_requires_an_open_ext4_directory_descriptor() {
        assert_eq!(fchdir_descriptor_index(0), Err(ERRNO_EBADF));
        assert_eq!(
            fchdir_descriptor_index(fd_table::FD_EXT4_READ | 2),
            Err(ERRNO_ENOTDIR)
        );
        assert_eq!(fchdir_descriptor_index(fd_table::FD_EVENTFD), Err(ERRNO_ENOTDIR));
        assert_eq!(fchdir_descriptor_index(fd_table::FD_PIPE_READ), Err(ERRNO_ENOTDIR));
        assert_eq!(fchdir_descriptor_index(fd_table::FD_CONSOLE as u32), Err(ERRNO_ENOTDIR));
        assert_eq!(
            fchdir_descriptor_index(fd_table::FD_EXT4_DIR | 3),
            Ok(3)
        );
    }

    #[test]
    fn fchdir_checks_record_and_permission_before_updating_cwd() {
        let mut updates = 0;
        let mut seen_index = None;
        let result = fchdir_with_hooks(
            fd_table::FD_EXT4_DIR | 2,
            |index| {
                seen_index = Some(index);
                Some((true, 0x5000))
            },
            |row, requested, real_ids| {
                assert_eq!((row, requested, real_ids), (0x5000, 1, 0));
                0
            },
            |row| {
                assert_eq!(row, 0x5000);
                updates += 1;
            },
        );
        assert_eq!(result, 0);
        assert_eq!(seen_index, Some(2));
        assert_eq!(updates, 1);

        let missing = fchdir_with_hooks(
            fd_table::FD_EXT4_DIR,
            |_| Some((false, 0x5000)),
            |_, _, _| panic!("unused descriptor must not check permissions"),
            |_| updates += 1,
        );
        assert_eq!(missing, ERRNO_EBADF);

        let denied = fchdir_with_hooks(
            fd_table::FD_EXT4_DIR,
            |_| Some((true, 0x6000)),
            |_, _, _| -13,
            |_| updates += 1,
        );
        assert_eq!(denied, -13);
        assert_eq!(updates, 1);
    }

    #[test]
    fn resolves_relative_to_at_fdcwd_and_follows_the_final_component() {
        let mut current = 0;
        let result = chdir_with_hooks(
            0x1234,
            |path, dirfd, flags| {
                assert_eq!(path, 0x1234);
                assert_eq!(dirfd, AT_FDCWD);
                assert_eq!(flags, FOLLOW_FINAL);
                PathLookupResult { value: 0x2000, status: 0 }
            },
            |row| {
                assert_eq!(row, 0x2000);
                Some(DIRECTORY_KIND)
            },
            |row, requested, real_ids| {
                assert_eq!((row, requested, real_ids), (0x2000, 1, 0));
                0
            },
            |row| current = row,
        );
        assert_eq!(result, 0);
        assert_eq!(current, 0x2000);
    }

    #[test]
    fn path_lookup_errors_are_returned_before_node_or_permission_checks() {
        let mut updates = 0;
        let eio = chdir_with_hooks(
            1,
            |_, _, _| PathLookupResult { value: 0, status: 1 },
            |_| panic!("EIO lookup must not inspect a row"),
            |_, _, _| panic!("EIO lookup must not check permissions"),
            |_| updates += 1,
        );
        assert_eq!(eio, ERRNO_EIO);

        let enoent = chdir_with_hooks(
            1,
            |_, _, _| PathLookupResult { value: -2, status: 2 },
            |_| panic!("failed lookup must not inspect a row"),
            |_, _, _| panic!("failed lookup must not check permissions"),
            |_| updates += 1,
        );
        assert_eq!(enoent, -2);
        assert_eq!(updates, 0);
    }

    #[test]
    fn non_directory_and_permission_denial_do_not_change_cwd() {
        let mut updates = 0;
        let not_directory = chdir_with_hooks(
            1,
            |_, _, _| PathLookupResult { value: 0x3000, status: 0 },
            |_| Some(1),
            |_, _, _| panic!("non-directory must not pass permission checks"),
            |_| updates += 1,
        );
        assert_eq!(not_directory, ERRNO_ENOTDIR);

        let denied = chdir_with_hooks(
            1,
            |_, _, _| PathLookupResult { value: 0x4000, status: 0 },
            |_| Some(DIRECTORY_KIND),
            |_, _, _| -13,
            |_| updates += 1,
        );
        assert_eq!(denied, -13);
        assert_eq!(updates, 0);
    }
}

