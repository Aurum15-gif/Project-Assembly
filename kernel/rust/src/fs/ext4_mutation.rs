//! Kernel-owned path scratch and mutation of materialized snapshot records.
//! The BSP serializes these operations. Removing a name keeps the row and
//! backing alive for open descriptions and the current working directory.

use super::ext4_directory::{ext4_validate_fd_directory, records};
use super::ext4_growth::{has_backing, published_row};
use super::ext4_permissions::{ext4_mutation_permission, GROUPS_CAPACITY};
use super::ext4_rows::{
    ext4_namespace, ext4_snapshot_dirty_rows, kernel_symbol_pointer, kernel_user_snapshot_dirty,
    node, r32, r64, row_index, w32, w64, KIND_DIRECTORY, KIND_SYMLINK, MAX_NODES, NAMESPACE_NODES,
};
use super::ext4_times::{ext4_snapshot_touch_ctime, ext4_snapshot_touch_data_times};
use super::ext4_user::{ext4_user_materialize_row, ext4_user_private_lookup};

const ENOENT: i64 = -2;
const EIO: i64 = -5;
const EBUSY: i64 = -16;
const ENOTDIR: i64 = -20;
const EISDIR: i64 = -21;
const EINVAL: i64 = -22;
const ENOTEMPTY: i64 = -39;
const ROOT_INODE: u32 = 2;
const KIND_REGULAR: u32 = 1;
const CAP_FOWNER: u32 = 3;
const CAP_FSETID: u32 = 4;
const CHMOD_EIO: i64 = -5;
const CHMOD_EPERM: i64 = -1;
const CHMOD_EOPNOTSUPP: i64 = -95;

#[repr(C)]
#[derive(Clone, Copy)]
struct ChmodCapabilities {
    effective: u64,
    permitted: u64,
}

extern "C" {
    static mut kernel_user_fsids: [u32; 2];
    static mut kernel_user_group_count: u32;
    static mut kernel_user_groups: [u32; GROUPS_CAPACITY];
}

unsafe extern "sysv64" {
    fn kernel_user_caps_load() -> ChmodCapabilities;
}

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

fn chmod_mode_update(
    old_mode: u32,
    node_uid: u32,
    node_gid: u32,
    fsuid: u32,
    fsgid: u32,
    requested: u32,
    effective_caps: u64,
    groups: &[u32; GROUPS_CAPACITY],
    group_count: u32,
) -> Result<u32, i64> {
    if fsuid != node_uid && effective_caps & (1u64 << CAP_FOWNER) == 0 {
        return Err(CHMOD_EPERM);
    }

    let mut permissions = requested & 0o7777;
    if permissions & 0o2000 != 0
        && effective_caps & (1u64 << CAP_FSETID) == 0
        && node_gid != fsgid
    {
        let active_groups = groups.get(..group_count as usize).ok_or(CHMOD_EIO)?;
        if !active_groups.contains(&node_gid) {
            permissions &= !0o2000;
        }
    }
    Ok((old_mode & !0o7777) | permissions)
}

/// Update ext4 mode bits with the existing snapshot persistence policy.
///
/// # Safety
/// row must be a live, pinned row in the active ext4 namespace.
#[no_mangle]
pub unsafe extern "sysv64" fn ext4_snapshot_chmod(row: u64, requested_mode: u32) -> i64 {
    // SAFETY: published_row checks membership in the fixed namespace table.
    if !unsafe { published_row(row) } {
        return CHMOD_EIO;
    }
    // SAFETY: row is validated and pinned for this serialized syscall.
    let (kind, old_mode, uid, gid) = unsafe {
        (
            r32(row + node::KIND),
            r32(row + node::MODE),
            r32(row + node::UID),
            r32(row + node::GID),
        )
    };
    if kind == KIND_SYMLINK {
        return CHMOD_EOPNOTSUPP;
    }
    if kind != KIND_REGULAR && kind != KIND_DIRECTORY {
        return CHMOD_EIO;
    }

    let ids = kernel_symbol_pointer!(kernel_user_fsids, *const u32);
    // SAFETY: filesystem identity storage contains fsuid followed by fsgid.
    let (fsuid, fsgid) = unsafe {
        (ids.read_volatile(), ids.add(1).read_volatile())
    };
    // SAFETY: the capability ABI returns the current effective set.
    let capabilities = unsafe { kernel_user_caps_load() };
    let count_pointer = kernel_symbol_pointer!(kernel_user_group_count, *const u32);
    let groups_pointer = kernel_symbol_pointer!(kernel_user_groups, *const u32);
    // SAFETY: these symbols are fixed-size kernel-owned identity tables.
    let (group_count, groups) = unsafe {
        (
            count_pointer.read_volatile(),
            &*groups_pointer.cast::<[u32; GROUPS_CAPACITY]>(),
        )
    };
    let next_mode = match chmod_mode_update(
        old_mode,
        uid,
        gid,
        fsuid,
        fsgid,
        requested_mode,
        capabilities.effective,
        groups,
        group_count,
    ) {
        Ok(value) => value,
        Err(error) => return error,
    };
    if next_mode == old_mode {
        return 0;
    }

    let namespace = kernel_symbol_pointer!(ext4_namespace, *const u8) as u64;
    let Some(nodes) = namespace.checked_add(NAMESPACE_NODES) else {
        return CHMOD_EIO;
    };
    let Some(index) = row_index(nodes, row) else {
        return CHMOD_EIO;
    };
    if index >= MAX_NODES as usize {
        return CHMOD_EIO;
    }

    let snapshot_dirty_pointer = kernel_symbol_pointer!(kernel_user_snapshot_dirty, *const u8);
    // SAFETY: this byte records the serialized namespace persistence state.
    let already_volatile = unsafe { snapshot_dirty_pointer.read_volatile() == 1 };
    let persist_metadata = if already_volatile {
        false
    } else if kind == KIND_REGULAR {
        old_mode & 0o1000 == 0 && next_mode & 0o7000 == 0
    } else {
        (old_mode | next_mode) & 0o4000 == 0
    };

    // SAFETY: mode and dirty maps are kernel-owned and the row index is checked.
    unsafe {
        w32(row + node::MODE, next_mode);
        if persist_metadata {
            let dirty_rows = kernel_symbol_pointer!(ext4_snapshot_dirty_rows, *mut u8);
            let row_dirty = dirty_rows.add(index);
            row_dirty.write_volatile(row_dirty.read_volatile() | 2);
            kernel_symbol_pointer!(kernel_user_snapshot_dirty, *mut u8).write_volatile(2);
        } else {
            mark_volatile();
        }
        ext4_snapshot_touch_ctime(row as *mut u8);
    }
    0
}

#[cfg(test)]
mod chmod_tests {
    use super::*;

    #[test]
    fn chmod_requires_owner_or_cap_fowner() {
        let groups = [0u32; GROUPS_CAPACITY];
        assert_eq!(
            chmod_mode_update(0o100644, 1000, 1000, 1001, 1001, 0o600, 0, &groups, 0),
            Err(CHMOD_EPERM)
        );
        assert_eq!(
            chmod_mode_update(
                0o100644, 1000, 1000, 1001, 1001, 0o600,
                1u64 << CAP_FOWNER, &groups, 0,
            ),
            Ok(0o100600)
        );
    }

    #[test]
    fn chmod_masks_permissions_preserves_file_type_and_strips_unowned_sgid() {
        let groups = [3000u32; GROUPS_CAPACITY];
        assert_eq!(
            chmod_mode_update(0o100644, 1000, 2000, 1000, 1000, u32::MAX, 0, &groups, 1),
            Ok(0o105777)
        );
    }

    #[test]
    fn chmod_keeps_sgid_for_filesystem_group_members_or_capability() {
        let mut groups = [0u32; GROUPS_CAPACITY];
        groups[0] = 2000;
        assert_eq!(
            chmod_mode_update(0o100644, 1000, 2000, 1000, 1000, 0o2775, 0, &groups, 1),
            Ok(0o102775)
        );
        assert_eq!(
            chmod_mode_update(
                0o100644, 1000, 2000, 1000, 1000, 0o2775,
                1u64 << CAP_FSETID, &groups, 0,
            ),
            Ok(0o102775)
        );
    }

    #[test]
    fn chmod_rejects_bad_group_count_only_when_membership_is_needed() {
        let groups = [0u32; GROUPS_CAPACITY];
        assert_eq!(
            chmod_mode_update(0o100644, 1000, 2000, 1000, 1000, 0o0777, 0, &groups, u32::MAX),
            Ok(0o100777)
        );
        assert_eq!(
            chmod_mode_update(0o100644, 1000, 2000, 1000, 1000, 0o2777, 0, &groups, u32::MAX),
            Err(CHMOD_EIO)
        );
    }
}

/// Return the active record address, zero on a miss, or a negative errno.
///
/// # Safety
/// The caller owns the private basename and pins the parent on the process
/// root. The address stays valid only until the directory next grows.
#[no_mangle]
pub unsafe extern "sysv64" fn ext4_snapshot_rename_find(parent: u64) -> i64 {
    // SAFETY: the parent and private name remain stable while checking links
    // and validating the entire materialized directory.
    let search = || unsafe {
        check_directory(parent)?;
        if r32(parent + node::NLINK) == 0 {
            return Err(ENOENT);
        }
        let name = basename()?;
        let data = directory(parent)?;
        let hit = records(data).find(|r| r.inode != 0 && r.name == name);
        Ok(hit.map_or(0, |r| (data.as_ptr() as usize + r.offset) as i64))
    };
    search().unwrap_or_else(|error| error)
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
    Ok(())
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
