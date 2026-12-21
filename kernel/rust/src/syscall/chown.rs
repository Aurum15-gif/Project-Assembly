//! Linux chown(2), fchown(2), lchown(2), and fchownat(2).

use super::{credentials, fd_table, plan_query::kernel_user_range_readable};

const ERRNO_EIO: i64 = -5;
const ERRNO_EBADF: i64 = -9;
const ERRNO_EFAULT: i64 = -14;
const ERRNO_ENOENT: i64 = -2;
const ERRNO_EPERM: i64 = -1;
const ERRNO_EINVAL: i64 = -22;

const AT_FDCWD: i32 = -100;
const AT_SYMLINK_NOFOLLOW: u32 = 0x0100;
const AT_EMPTY_PATH: u32 = 0x1000;
const AT_FCHOWNAT_SUPPORTED_FLAGS: u32 = AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH;
const LOOKUP_FOLLOW_FINAL: u32 = 1;

const CAP_CHOWN: u32 = 0;
const INVALID_ID: u32 = u32::MAX;
const GROUPS_CAPACITY: u32 = 32;

const NAMESPACE_COUNT_OFFSET: u64 = 48;
const NAMESPACE_NODES_OFFSET: u64 = 56;
const NODE_SIZE: u64 = 64;
const MAX_NODES: u32 = 128;

const NODE_MODE_OFFSET: u64 = 4;
const NODE_UID_OFFSET: u64 = 8;
const NODE_GID_OFFSET: u64 = 12;
const NODE_KIND_OFFSET: u64 = 56;

const EXT4_FD_IN_USE_OFFSET: usize = 12;
const EXT4_FD_NODE_OFFSET: usize = 24;
const EXT4_FD_DIR_NODE_OFFSET: usize = 0;

const SUID: u32 = 0o4000;
const SGID: u32 = 0o2000;
const GROUP_EXECUTE: u32 = 0o010;
const KIND_REGULAR: u32 = 1;
const KIND_DIRECTORY: u32 = 2;
const KIND_SYMLINK: u32 = 7;

#[repr(C)]
struct PathResult { value: i64, status: u64 }

extern "sysv64" {
    fn ext4_root_path_lookup(address: u64, dirfd: i32, flags: u32) -> PathResult;
    fn ext4_snapshot_touch_ctime(row: *mut u8);
}
extern "C" {
    static mut ext4_namespace: u8;
    static mut kernel_user_cwd_node: u64;
    static mut kernel_user_fsids: [u32; 2];
    static mut kernel_user_group_count: u32;
    static mut kernel_user_groups: [u32; GROUPS_CAPACITY as usize];
    static mut kernel_user_ext4_files: [u8; fd_table::EXT4_FD_COUNT * fd_table::EXT4_FD_SIZE];
    static mut kernel_user_snapshot_dirty: u8;
    static mut ext4_snapshot_dirty_rows: [u8; MAX_NODES as usize];
}

#[cfg(target_os = "none")]
macro_rules! kernel_symbol_pointer {
    ($symbol:ident) => {{
        let address: u64;
        // SAFETY: RIP-relative LEA obtains a kernel-owned BSS symbol address
        // without introducing a GOT relocation into the flat kernel image.
        unsafe {
            core::arch::asm!(
                "lea {}, [rip + {}]",
                out(reg) address,
                sym $symbol,
                options(nomem, nostack, preserves_flags)
            );
        }
        address as *const u8
    }};
}

#[cfg(target_os = "none")]
#[inline]
fn namespace_pointer() -> *const u8 { kernel_symbol_pointer!(ext4_namespace) }
#[cfg(not(target_os = "none"))]
#[inline]
fn namespace_pointer() -> *const u8 {
    // SAFETY: taking the raw address does not read mutable namespace storage.
    unsafe { core::ptr::addr_of!(ext4_namespace).cast::<u8>() }
}

#[cfg(target_os = "none")]
#[inline]
fn cwd_pointer() -> *const u64 { kernel_symbol_pointer!(kernel_user_cwd_node).cast::<u64>() }
#[cfg(not(target_os = "none"))]
#[inline]
fn cwd_pointer() -> *const u64 {
    // SAFETY: taking the raw address does not read the mutable cwd value.
    unsafe { core::ptr::addr_of!(kernel_user_cwd_node) }
}

#[cfg(target_os = "none")]
#[inline]
fn fsids_pointer() -> *const u32 { kernel_symbol_pointer!(kernel_user_fsids).cast::<u32>() }
#[cfg(not(target_os = "none"))]
#[inline]
fn fsids_pointer() -> *const u32 {
    // SAFETY: taking the raw address does not read mutable filesystem IDs.
    unsafe { core::ptr::addr_of!(kernel_user_fsids).cast::<u32>() }
}

#[cfg(target_os = "none")]
#[inline]
fn group_count_pointer() -> *const u32 { kernel_symbol_pointer!(kernel_user_group_count).cast::<u32>() }
#[cfg(not(target_os = "none"))]
#[inline]
fn group_count_pointer() -> *const u32 {
    // SAFETY: taking the raw address does not read the mutable group count.
    unsafe { core::ptr::addr_of!(kernel_user_group_count) }
}

#[cfg(target_os = "none")]
#[inline]
fn groups_pointer() -> *const u32 { kernel_symbol_pointer!(kernel_user_groups).cast::<u32>() }
#[cfg(not(target_os = "none"))]
#[inline]
fn groups_pointer() -> *const u32 {
    // SAFETY: taking the raw address does not read the mutable group array.
    unsafe { core::ptr::addr_of!(kernel_user_groups).cast::<u32>() }
}

#[cfg(target_os = "none")]
#[inline]
fn files_pointer() -> *const u8 { kernel_symbol_pointer!(kernel_user_ext4_files) }
#[cfg(not(target_os = "none"))]
#[inline]
fn files_pointer() -> *const u8 {
    // SAFETY: host harness exports the same fixed descriptor table.
    unsafe { core::ptr::addr_of!(kernel_user_ext4_files).cast::<u8>() }
}

#[cfg(target_os = "none")]
#[inline]
fn snapshot_dirty_pointer() -> *const u8 { kernel_symbol_pointer!(kernel_user_snapshot_dirty) }
#[cfg(not(target_os = "none"))]
#[inline]
fn snapshot_dirty_pointer() -> *const u8 {
    // SAFETY: taking the raw address does not read the dirty flag.
    unsafe { core::ptr::addr_of!(kernel_user_snapshot_dirty) }
}

#[cfg(target_os = "none")]
#[inline]
fn dirty_rows_pointer() -> *mut u8 { kernel_symbol_pointer!(ext4_snapshot_dirty_rows).cast_mut() }
#[cfg(not(target_os = "none"))]
#[inline]
fn dirty_rows_pointer() -> *mut u8 {
    // SAFETY: taking the raw address does not read the dirty-row table.
    unsafe { core::ptr::addr_of_mut!(ext4_snapshot_dirty_rows).cast::<u8>() }
}

#[inline]
unsafe fn read_u32(address: u64) -> u32 {
    // SAFETY: callers validate the containing kernel-owned row or table.
    unsafe { core::ptr::read_unaligned(address as *const u32) }
}
#[inline]
unsafe fn read_u64(address: u64) -> u64 {
    // SAFETY: callers validate the containing kernel-owned row or table.
    unsafe { core::ptr::read_unaligned(address as *const u64) }
}
#[inline]
unsafe fn write_u32(address: u64, value: u32) {
    // SAFETY: callers validate the containing kernel-owned row or table.
    unsafe { core::ptr::write_unaligned(address as *mut u32, value) };
}

fn namespace_row_index(row: u64) -> Result<usize, i64> {
    let namespace = namespace_pointer() as u64;
    if namespace == 0 { return Err(ERRNO_EIO); }
    let Some(count_address) = namespace.checked_add(NAMESPACE_COUNT_OFFSET) else { return Err(ERRNO_EIO); };
    let Some(nodes) = namespace.checked_add(NAMESPACE_NODES_OFFSET) else { return Err(ERRNO_EIO); };
    // SAFETY: serialized syscall entry protects the kernel-owned namespace.
    let count = unsafe { read_u32(count_address) };
    if count == 0 || count > MAX_NODES { return Err(ERRNO_EIO); }
    let Some(bytes) = u64::from(count).checked_mul(NODE_SIZE) else { return Err(ERRNO_EIO); };
    let Some(end) = nodes.checked_add(bytes) else { return Err(ERRNO_EIO); };
    let Some(row_end) = row.checked_add(NODE_SIZE) else { return Err(ERRNO_EIO); };
    if row < nodes || row_end > end || (row - nodes) % NODE_SIZE != 0 { return Err(ERRNO_EIO); }
    Ok(((row - nodes) / NODE_SIZE) as usize)
}

fn current_directory_row() -> Result<u64, i64> {
    let namespace = namespace_pointer() as u64;
    if namespace == 0 { return Err(ERRNO_EIO); }
    let Some(count_address) = namespace.checked_add(NAMESPACE_COUNT_OFFSET) else { return Err(ERRNO_EIO); };
    let Some(nodes) = namespace.checked_add(NAMESPACE_NODES_OFFSET) else { return Err(ERRNO_EIO); };
    // SAFETY: syscall entry serializes cwd changes and namespace publication.
    let (count, cwd) = unsafe {
        (read_u32(count_address), core::ptr::read_volatile(cwd_pointer()))
    };
    if count == 0 { return Err(ERRNO_ENOENT); }
    if count > MAX_NODES { return Err(ERRNO_EIO); }
    let Some(bytes) = u64::from(count).checked_mul(NODE_SIZE) else { return Err(ERRNO_EIO); };
    let Some(end) = nodes.checked_add(bytes) else { return Err(ERRNO_EIO); };
    let row = if cwd == 0 { nodes } else { cwd };
    let Some(row_end) = row.checked_add(NODE_SIZE) else { return Err(ERRNO_EIO); };
    if row < nodes || row_end > end || (row - nodes) % NODE_SIZE != 0 { return Err(ERRNO_EIO); }
    Ok(row)
}

#[inline]
fn path_lookup_result(result: PathResult) -> Result<u64, i64> {
    match result.status {
        0 if result.value != 0 => Ok(result.value as u64),
        0 | 1 => Err(ERRNO_EIO),
        2 => Err(result.value),
        _ => Err(ERRNO_EIO),
    }
}

#[inline]
fn lookup_path(path: u64, dirfd: i32, follow_final: bool) -> Result<u64, i64> {
    // SAFETY: the ext4 helper validates and copies the user path before walking.
    let result = unsafe {
        ext4_root_path_lookup(path, dirfd, if follow_final { LOOKUP_FOLLOW_FINAL } else { 0 })
    };
    path_lookup_result(result)
}

fn non_ext4_fd_result(uid: u32, gid: u32) -> Result<Option<u64>, i64> {
    if uid == INVALID_ID && gid == INVALID_ID { Ok(None) } else { Err(ERRNO_EPERM) }
}

fn row_from_fd(fd: u32, uid: u32, gid: u32) -> Result<Option<u64>, i64> {
    let state = fd_table::kernel_user_fd_state_impl(u64::from(fd));
    if state == 0 { return Err(ERRNO_EBADF); }
    let (index, node_offset, limit) = if state & fd_table::FD_EXT4_READ != 0 {
        ((state & fd_table::FD_PIPE_INDEX_MASK) as usize, EXT4_FD_NODE_OFFSET, fd_table::EXT4_FD_COUNT)
    } else if state & (fd_table::FD_EVENTFD | fd_table::FD_PIPE_READ | fd_table::FD_PIPE_WRITE) != 0 {
        return non_ext4_fd_result(uid, gid);
    } else if state & fd_table::FD_EXT4_DIR != 0 {
        ((state & fd_table::FD_EXT4_DIR_INDEX_MASK) as usize, EXT4_FD_DIR_NODE_OFFSET, 4)
    } else {
        return non_ext4_fd_result(uid, gid);
    };
    if index >= limit { return Err(ERRNO_EBADF); }
    let Some(offset) = index.checked_mul(fd_table::EXT4_FD_SIZE) else { return Err(ERRNO_EBADF); };
    let Some(row_address) = (files_pointer() as u64).checked_add(offset as u64) else { return Err(ERRNO_EBADF); };
    // SAFETY: descriptor kind bits bound the index to the fixed row table.
    let (in_use, node) = unsafe {
        (read_u32(row_address + EXT4_FD_IN_USE_OFFSET as u64),
         read_u64(row_address + node_offset as u64))
    };
    if in_use != 1 { return Err(ERRNO_EBADF); }
    if node == 0 { return Err(ERRNO_EIO); }
    Ok(Some(node))
}

fn ownership_result<F>(
    node_uid:u32,node_gid:u32,requested_uid:u32,requested_gid:u32,
    filesystem_uid:u32,filesystem_gid:u32,group_count:u32,capabilities:u64,mut group_at:F
)->i64 where F:FnMut(u32)->u32 {
    if capabilities & (1u64 << CAP_CHOWN) != 0 { return 0; }
    if filesystem_uid != node_uid { return ERRNO_EPERM; }
    if requested_uid != INVALID_ID && requested_uid != node_uid { return ERRNO_EPERM; }
    if requested_gid == INVALID_ID || requested_gid == node_gid || requested_gid == filesystem_gid { return 0; }
    if group_count > GROUPS_CAPACITY { return ERRNO_EIO; }
    let mut index=0;
    while index<group_count {
        if group_at(index)==requested_gid { return 0; }
        index+=1;
    }
    ERRNO_EPERM
}

#[inline]
fn mode_after_chown(kind:u32,mode:u32)->u32 {
    if kind != KIND_REGULAR { return mode; }
    let next=mode & !SUID;
    if next & GROUP_EXECUTE != 0 { next & !SGID } else { next }
}

fn persistent_metadata_update(snapshot_dirty:u8,kind:u32,old_mode:u32,new_mode:u32)->bool {
    if snapshot_dirty==1 || !matches!(kind,KIND_REGULAR|KIND_DIRECTORY|KIND_SYMLINK) { return false; }
    if kind==KIND_REGULAR {
        if old_mode & 0o1000 != 0 || new_mode & 0o7000 != 0 { return false; }
    } else {
        let mask=if kind==KIND_DIRECTORY { 0o4000 } else { 0o7000 };
        if (old_mode|new_mode)&mask != 0 { return false; }
    }
    true
}

fn apply_chown(row:u64,requested_uid:u32,requested_gid:u32)->i64 {
    if row==0 { return ERRNO_EIO; }
    if requested_uid==INVALID_ID && requested_gid==INVALID_ID { return 0; }
    let index=match namespace_row_index(row) { Ok(i)=>i,Err(e)=>return e };
    let Some(uid_addr)=row.checked_add(NODE_UID_OFFSET) else { return ERRNO_EIO; };
    let Some(gid_addr)=row.checked_add(NODE_GID_OFFSET) else { return ERRNO_EIO; };
    let Some(mode_addr)=row.checked_add(NODE_MODE_OFFSET) else { return ERRNO_EIO; };
    let Some(kind_addr)=row.checked_add(NODE_KIND_OFFSET) else { return ERRNO_EIO; };
    // SAFETY: namespace_row_index validated this full published 64-byte row.
    let (old_uid,old_gid,old_mode,kind)=unsafe {
        (read_u32(uid_addr),read_u32(gid_addr),read_u32(mode_addr),read_u32(kind_addr))
    };
    // SAFETY: these process-owned records are stable during serialized syscall entry.
    let (fsuid,fsgid,group_count)=unsafe {
        (core::ptr::read_volatile(fsids_pointer()),
         core::ptr::read_volatile(fsids_pointer().add(1)),
         core::ptr::read_volatile(group_count_pointer()))
    };
    let caps=credentials::current_effective_capabilities();
    let groups=groups_pointer();
    let auth=ownership_result(old_uid,old_gid,requested_uid,requested_gid,fsuid,fsgid,group_count,caps,|i| {
        // SAFETY: ownership_result invokes this only for i < the checked capacity.
        unsafe { core::ptr::read_volatile(groups.add(i as usize)) }
    });
    if auth!=0 { return auth; }
    let new_uid=if requested_uid==INVALID_ID { old_uid } else { requested_uid };
    let new_gid=if requested_gid==INVALID_ID { old_gid } else { requested_gid };
    let new_mode=mode_after_chown(kind,old_mode);
    if new_uid==old_uid && new_gid==old_gid && new_mode==old_mode { return 0; }
    let dirty=snapshot_dirty_pointer();
    // SAFETY: namespace dirty state is a private serialized byte.
    let snapshot_dirty=unsafe { core::ptr::read_volatile(dirty) };
    let persistent=persistent_metadata_update(snapshot_dirty,kind,old_mode,new_mode);
    // SAFETY: all row and dirty-row addresses are bounded above.
    unsafe {
        write_u32(uid_addr,new_uid);
        write_u32(gid_addr,new_gid);
        write_u32(mode_addr,new_mode);
        if persistent {
            let flags=(if new_uid!=old_uid || new_gid!=old_gid {4} else {0})
                | if new_mode!=old_mode {2} else {0};
            let rows=dirty_rows_pointer();
            let slot=rows.add(index);
            let current=core::ptr::read_volatile(slot);
            core::ptr::write_volatile(slot,current|flags);
            core::ptr::write_volatile(dirty as *mut u8,2);
        } else {
            core::ptr::write_volatile(dirty as *mut u8,1);
        }
    }
    // SAFETY: row is a pinned published inode in the serialized namespace.
    unsafe { ext4_snapshot_touch_ctime(row as *mut u8) };
    0
}

fn apply_optional_row(row:Option<u64>,uid:u32,gid:u32)->i64 {
    match row { Some(row)=>apply_chown(row,uid,gid),None=>0 }
}

fn row_for_at_path(path:u64,dirfd:i32,uid:u32,gid:u32,flags:u32)->Result<Option<u64>,i64> {
    if flags & AT_EMPTY_PATH != 0 {
        if kernel_user_range_readable(path,1)==0 { return Err(ERRNO_EFAULT); }
        // SAFETY: one byte of the user path has been verified readable.
        let empty=unsafe { core::ptr::read_volatile(path as *const u8)==0 };
        if empty {
            return if dirfd==AT_FDCWD { current_directory_row().map(Some) }
            else { row_from_fd(dirfd as u32,uid,gid) };
        }
    }
    lookup_path(path,dirfd,flags & AT_SYMLINK_NOFOLLOW==0).map(Some)
}

#[no_mangle]
pub extern "sysv64" fn kernel_user_chown(path:u64,uid:u64,gid:u64)->i64 {
    match lookup_path(path,AT_FDCWD,true) { Ok(row)=>apply_chown(row,uid as u32,gid as u32),Err(e)=>e }
}
#[no_mangle]
pub extern "sysv64" fn kernel_user_lchown(path:u64,uid:u64,gid:u64)->i64 {
    match lookup_path(path,AT_FDCWD,false) { Ok(row)=>apply_chown(row,uid as u32,gid as u32),Err(e)=>e }
}
#[no_mangle]
pub extern "sysv64" fn kernel_user_fchown(fd:u64,uid:u64,gid:u64)->i64 {
    match row_from_fd(fd as u32,uid as u32,gid as u32) { Ok(row)=>apply_optional_row(row,uid as u32,gid as u32),Err(e)=>e }
}
#[no_mangle]
pub extern "sysv64" fn kernel_user_fchownat(dirfd:u64,path:u64,uid:u64,gid:u64,flags:u64)->i64 {
    let flags=flags as u32;
    if flags & !AT_FCHOWNAT_SUPPORTED_FLAGS != 0 { return ERRNO_EINVAL; }
    match row_for_at_path(path,dirfd as i32,uid as u32,gid as u32,flags) {
        Ok(row)=>apply_optional_row(row,uid as u32,gid as u32),Err(e)=>e
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn owner_can_keep_uid_and_choose_only_a_permitted_group() {
        assert_eq!(ownership_result(1000,100,INVALID_ID,INVALID_ID,1000,200,0,0,|_|0),0);
        assert_eq!(ownership_result(1000,100,1000,200,1000,200,0,0,|_|0),0);
        assert_eq!(ownership_result(1000,100,1001,100,1000,200,0,0,|_|0),ERRNO_EPERM);
        assert_eq!(ownership_result(1000,100,INVALID_ID,300,1000,200,2,0,|i|if i==0{100}else{300}),0);
        assert_eq!(ownership_result(1000,100,INVALID_ID,300,1000,200,1,0,|_|100),ERRNO_EPERM);
    }
    #[test]
    fn malformed_group_count_fails_only_when_scan_is_needed() {
        assert_eq!(ownership_result(1000,100,INVALID_ID,INVALID_ID,1000,200,99,0,|_|0),0);
        assert_eq!(ownership_result(1000,100,INVALID_ID,300,1000,200,99,0,|_|0),ERRNO_EIO);
        assert_eq!(ownership_result(1000,100,2000,300,9000,200,99,1,|_|0),0);
    }
    #[test]
    fn regular_file_chown_clears_setid_bits_without_changing_other_kinds() {
        assert_eq!(mode_after_chown(KIND_REGULAR,0o104755),0o100755);
        assert_eq!(mode_after_chown(KIND_REGULAR,0o102644),0o100644);
        assert_eq!(mode_after_chown(KIND_REGULAR,0o102655),0o100655);
        assert_eq!(mode_after_chown(KIND_DIRECTORY,0o042755),0o042755);
        assert_eq!(mode_after_chown(KIND_SYMLINK,0o120777),0o120777);
    }
    #[test]
    fn metadata_persistence_policy_matches_special_bits_and_dirty_state() {
        assert!(persistent_metadata_update(0,KIND_REGULAR,0o100644,0o100644));
        assert!(!persistent_metadata_update(1,KIND_REGULAR,0o100644,0o100644));
        assert!(!persistent_metadata_update(0,KIND_REGULAR,0o101644,0o100644));
        assert!(!persistent_metadata_update(0,KIND_REGULAR,0o100644,0o104755));
        assert!(persistent_metadata_update(0,KIND_DIRECTORY,0o040755,0o042755));
        assert!(!persistent_metadata_update(0,KIND_DIRECTORY,0o040755,0o044755));
        assert!(persistent_metadata_update(0,KIND_SYMLINK,0o120777,0o120777));
        assert!(!persistent_metadata_update(0,KIND_SYMLINK,0o120777,0o124777));
    }
}
