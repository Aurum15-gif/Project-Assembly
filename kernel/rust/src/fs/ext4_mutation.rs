//! Kernel-owned path scratch and mutation of materialized snapshot records.
//! The BSP serializes these operations. Removing a name keeps the row and
//! backing alive for open descriptions and the current working directory.

use super::ext4_directory::{ext4_validate_fd_directory, records};
use super::ext4_growth::{has_backing, published_row};
use super::ext4_permissions::ext4_mutation_permission;
use super::ext4_rows::{
    ext4_namespace, kernel_symbol_pointer, kernel_user_snapshot_dirty, node, r32, r64, w32, w64,
    KIND_DIRECTORY,
};
use super::ext4_times::{ext4_snapshot_touch_ctime, ext4_snapshot_touch_data_times};
use super::ext4_user::{ext4_user_materialize_row, ext4_user_private_lookup};

#[cfg(target_os = "none")]
use crate::syscall::inotify;
#[cfg(not(target_os = "none"))]
use crate::inotify;

const ENOENT: i64 = -2;
const EIO: i64 = -5;
const EBUSY: i64 = -16;
const ENOTDIR: i64 = -20;
const EISDIR: i64 = -21;
const EINVAL: i64 = -22;
const ENOTEMPTY: i64 = -39;
const ROOT_INODE: u32 = 2;

#[allow(non_upper_case_globals)]
#[no_mangle]
pub static mut ext4_path_scratch: [u8; 8192] = [0; 8192];
#[allow(non_upper_case_globals)]
#[no_mangle]
pub static mut ext4_create_name: [u8; 256] = [0; 256];
#[allow(non_upper_case_globals)]
#[no_mangle]
pub static mut ext4_create_name_length: u32 = 0;
#[allow(non_upper_case_globals)]
#[no_mangle]
pub static mut ext4_create_trailing: u8 = 0;

/// # Safety
/// No other path resolution may overwrite the private basename while used.
pub(super) unsafe fn basename<'a>() -> Result<&'a [u8], i64> {
    let ptr = kernel_symbol_pointer!(ext4_create_name, *const u8);
    let len = kernel_symbol_pointer!(ext4_create_name_length, *const u32);
    // SAFETY: length and all 256 bytes belong to the private name buffer.
    let length = unsafe { len.read() } as usize;
    if !(1..=255).contains(&length) {
        return Err(EINVAL);
    }
    // SAFETY: length leaves room for the trailing NUL used by lookup.
    unsafe {
        if ptr.add(length).read() != 0 {
            return Err(EINVAL);
        }
        Ok(core::slice::from_raw_parts(ptr, length))
    }
}

/// # Safety
/// The caller pins the mount and the candidate row for a syscall.
pub(super) unsafe fn check_directory(row: u64) -> Result<(), i64> {
    // SAFETY: check table membership before reading the kind field.
    unsafe {
        if !published_row(row) {
            return Err(EIO);
        }
        if r32(row + node::KIND) != KIND_DIRECTORY {
            return Err(ENOTDIR);
        }
    }
    Ok(())
}

/// # Safety
/// The caller owns a checked directory on the process root. No mutation
/// or reallocation is allowed while the returned byte range is borrowed.
pub(super) unsafe fn directory<'a>(row: u64) -> Result<&'a [u8], i64> {
    // SAFETY: materialization restores the process root on all returns.
    let status = unsafe { ext4_user_materialize_row(row) };
    if status != 0 {
        return Err(status);
    }
    // SAFETY: validate the allocation before parsing any records. The
    // validator checks the complete chain including records after a match.
    unsafe {
        if !has_backing(row) || ext4_validate_fd_directory(0, row as *const u8) != 0 {
            return Err(EIO);
        }
        Ok(core::slice::from_raw_parts(
            r64(row + node::DATA) as *const u8, r32(row + node::SIZE) as usize,
        ))
    }
}

/// # Safety
/// The name is the private NUL-terminated buffer and parent is a pinned
/// directory. The caller owns the two path-expansion scratch halves.
pub(super) unsafe fn lookup(parent: u64) -> Result<u64, i64> {
    let ns = kernel_symbol_pointer!(ext4_namespace, *mut u8) as u64;
    let scratch = kernel_symbol_pointer!(ext4_path_scratch, *mut u8) as u64;
    let name = kernel_symbol_pointer!(ext4_create_name, *const u8) as u64;
    let mut target = 0u64;
    // SAFETY: all pointers refer to distinct kernel storage on both roots.
    let status = unsafe {
        ext4_user_private_lookup(ns, parent, name, 0, scratch,
                                 core::ptr::addr_of_mut!(target) as u64)
    };
    if status == 0 { Ok(target) } else { Err(-i64::from(status)) }
}

/// # Safety
/// The caller owns the mounted snapshot for mutation.
pub(super) unsafe fn mark_volatile() {
    let dirty = kernel_symbol_pointer!(kernel_user_snapshot_dirty, *mut u8);
    // SAFETY: this single-byte flag belongs to the serialized snapshot.
    unsafe { dirty.write_volatile(1) };
}

/// Return the byte offset of the active record with the private basename.
///
/// # Safety
/// The caller owns the private basename and pins the parent on the process
/// root.
pub(super) unsafe fn find_record(parent: u64) -> Result<Option<usize>, i64> {
    // SAFETY: the parent and private name remain stable while checking links
    // and validating the entire materialized directory.
    unsafe {
        check_directory(parent)?;
        if r32(parent + node::NLINK) == 0 {
            return Err(ENOENT);
        }
        let name = basename()?;
        let mut entries = records(directory(parent)?);
        Ok(entries.find(|r| r.inode != 0 && r.name == name).map(|r| r.offset))
    }
}

/// Host-test entry: the record's address, zero on a miss, or an errno.
///
/// # Safety
/// Same requirements as find_record.
#[cfg(not(target_os = "none"))]
#[no_mangle]
pub unsafe extern "sysv64" fn ext4_snapshot_rename_find(parent: u64) -> i64 {
    // SAFETY: a hit proves that the parent is a complete published row.
    unsafe {
        match find_record(parent) {
            Ok(Some(offset)) => (r64(parent + node::DATA) + offset as u64) as i64,
            Ok(None) => 0,
            Err(error) => error,
        }
    }
}

/// # Safety
/// The caller has checked both published rows, link counts, type and
/// permissions. The private name is stable until the change is complete.
unsafe fn detach(parent: u64, target: u64, name: &[u8], is_dir: bool) -> Result<(), i64> {
    // SAFETY: both rows are pinned and the validated range is only read
    // during the search. Match both name and inode to select the exact link.
    let (entry, cookie) = unsafe {
        let inode = r32(target + node::INODE);
        let data = directory(parent)?;
        let hit = records(data)
            .find(|r| r.inode != 0 && r.inode == inode && r.name == name)
            .ok_or(ENOENT)?;
        (data.as_ptr() as u64 + hit.offset as u64, hit.offset as u64 + 1)
    };

    // SAFETY: the selected record is at least eight bytes, with a checked
    // extent. No borrowed directory bytes or fallible operations remain.
    unsafe {
        w32(entry, 0);
        ((entry + 6) as *mut u16).write_unaligned(0);
        w32(target + node::NLINK, if is_dir { 0 } else { r32(target + node::NLINK) - 1 });
        w32(target + node::REFERENCES, r32(target + node::REFERENCES) - 1);
        if is_dir {
            w32(parent + node::NLINK, r32(parent + node::NLINK) - 1);
        }
        if r64(target + node::PARENT) == parent && r64(target + node::ENTRY_COOKIE) == cookie {
            w64(target + node::ENTRY_COOKIE, 0);
        }
        mark_volatile();
    }
    ext4_snapshot_touch_data_times(parent as *mut u8);
    ext4_snapshot_touch_ctime(target as *mut u8);
    // SAFETY: both rows are still published.
    unsafe {
        if !is_dir {
            inotify::entry(target, inotify::ATTRIB, 0, &[]);
        }
        let about = if is_dir { inotify::IS_DIRECTORY } else { 0 };
        inotify::entry(parent, inotify::DELETE | about, 0, name);
        inotify::settle(target);
    }
    Ok(())
}

/// The name of a file in its directory, if the entries of the directory are in
/// memory. Of several names it is the one that the file had first.
///
/// # Safety
/// Both rows are published. The name is only valid until the next change.
pub(crate) unsafe fn own_name<'a>(parent: u64, row: u64) -> Option<&'a [u8]> {
    // SAFETY: guaranteed by the caller; the entries are only read.
    unsafe {
        if r64(parent + node::DATA) == 0 || r32(parent + node::KIND) != KIND_DIRECTORY {
            return None;
        }
        let (inode, cookie) = (r32(row + node::INODE), r64(row + node::ENTRY_COOKIE));
        let entries = directory(parent).ok()?;
        let named = move || records(entries).filter(move |record| record.inode == inode);
        let first = named().find(|record| record.offset as u64 + 1 == cookie);
        first.or_else(|| named().next()).map(|record| record.name)
    }
}

/// # Safety
/// The caller holds both pinned rows on the process root. Directory removal
/// additionally requires a prior empty-directory check.
#[no_mangle]
pub unsafe extern "sysv64" fn ext4_snapshot_unlink(parent: u64, target: u64, kind: u32) -> i64 {
    // SAFETY: membership checks precede all row reads. The private
    // basename and pinned rows cannot change during this operation.
    let remove = || unsafe {
        check_directory(parent)?;
        if !published_row(target) {
            return Err(EIO);
        }
        let is_dir = r32(target + node::KIND) == KIND_DIRECTORY;
        if is_dir && kind != KIND_DIRECTORY {
            return Err(EISDIR);
        }
        if !is_dir && kind != 0 {
            return Err(ENOTDIR);
        }
        if r32(target + node::NLINK) == 0 || r32(target + node::REFERENCES) == 0
            || (is_dir && (target == parent || r32(parent + node::NLINK) == 0))
        {
            return Err(EIO);
        }
        let status = ext4_mutation_permission(parent as *const u8, target as *const u8);
        if status != 0 {
            return Err(status);
        }
        detach(parent, target, basename()?, is_dir)
    };
    remove().err().unwrap_or(0)
}

/// # Safety
/// The caller owns the private basename, scratch space and mounted snapshot
/// and pins the parent on the process root.
#[no_mangle]
pub unsafe extern "sysv64" fn ext4_snapshot_rmdir(parent: u64) -> i64 {
    // SAFETY: validate each published row before using its fields. No
    // directory borrow survives the update to the parent record.
    let remove = || unsafe {
        check_directory(parent)?;
        let name = basename()?;
        match name {
            b"." => return Err(EINVAL),
            b".." => return Err(ENOTEMPTY),
            _ => {}
        }
        let status = ext4_user_materialize_row(parent);
        if status != 0 {
            return Err(status);
        }
        let target = lookup(parent)?;
        check_directory(target)?;
        if r32(target + node::INODE) == ROOT_INODE {
            return Err(EBUSY);
        }
        if r32(parent + node::NLINK) == 0 {
            return Err(EIO);
        }
        let status = ext4_mutation_permission(parent as *const u8, target as *const u8);
        if status != 0 {
            return Err(status);
        }
        if records(directory(target)?)
            .any(|r| r.inode != 0 && r.name != b"." && r.name != b"..")
        {
            return Err(ENOTEMPTY);
        }
        Ok(ext4_snapshot_unlink(parent, target, KIND_DIRECTORY))
    };
    remove().unwrap_or_else(|error| error)
}
