//! ext4 inode permission checks shared by path lookup and mutations.

pub const GROUPS_CAPACITY: usize = 32;
pub const LINUX_EACCES: i64 = 13;
pub const LINUX_EIO: i64 = 5;
pub const LINUX_EPERM: i64 = 1;
pub const LINUX_CAP_DAC_OVERRIDE: u32 = 1;
pub const LINUX_CAP_DAC_READ_SEARCH: u32 = 2;
pub const LINUX_CAP_FOWNER: u32 = 3;

/// The two integer return registers produced by kernel_user_caps_load.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct CapabilityRegisters {
    pub effective: u64,
    pub permitted: u64,
}

/// Evaluate the inode mode and Linux DAC capability rules.
///
/// A malformed supplementary-group count is an I/O error only when the
/// supplementary list must actually be searched, matching the NASM entry.
fn permission_result(
    requested: u32,
    node_mode: u32,
    node_uid: u32,
    node_gid: u32,
    node_kind: u32,
    current_uid: u32,
    current_gid: u32,
    groups: &[u32; GROUPS_CAPACITY],
    group_count: u32,
    capabilities: u64,
) -> i64 {
    if requested == 0 {
        return 0;
    }

    let shift = if current_uid == node_uid {
        6
    } else if current_gid == node_gid {
        3
    } else {
        let Some(active) = groups.get(..group_count as usize) else {
            return -LINUX_EIO;
        };
        if active.contains(&node_gid) { 3 } else { 0 }
    };

    let granted = node_mode >> shift;
    if requested & !granted == 0 {
        return 0;
    }

    if capabilities & (1_u64 << LINUX_CAP_DAC_OVERRIDE) != 0
        && (node_kind == 2 || requested & 1 == 0 || node_mode & 0o111 != 0)
    {
        return 0;
    }

    if capabilities & (1_u64 << LINUX_CAP_DAC_READ_SEARCH) != 0 {
        if (node_kind == 2 && requested & 2 == 0)
            || (node_kind != 2 && requested == 4)
        {
            return 0;
        }
    }

    -LINUX_EACCES
}

/// Apply the sticky-directory ownership rule after parent write/search succeeds.
fn sticky_mutation_result(
    parent_mode: u32,
    parent_uid: u32,
    victim_uid: u32,
    filesystem_uid: u32,
    effective_capabilities: u64,
) -> i64 {
    if parent_mode & 0o1000 == 0
        || filesystem_uid == parent_uid
        || filesystem_uid == victim_uid
        || effective_capabilities & (1_u64 << LINUX_CAP_FOWNER) != 0
    {
        0
    } else {
        -LINUX_EPERM
    }
}

#[cfg(not(test))]
extern "sysv64" {
    fn kernel_user_caps_load() -> CapabilityRegisters;
    static mut kernel_user_ids: [u32; 6];
    static mut kernel_user_group_count: u32;
    static mut kernel_user_groups: [u32; GROUPS_CAPACITY];
    static mut kernel_user_fsids: [u32; 2];
}

#[cfg(target_os = "none")]
macro_rules! kernel_symbol_pointer {
    ($symbol:ident, $pointer:ty) => {{
        let address: u64;
        // SAFETY: RIP-relative LEA forms a flat-image symbol address without a GOT relocation.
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

#[cfg(all(not(target_os = "none"), not(test)))]
macro_rules! kernel_symbol_pointer {
    ($symbol:ident, $pointer:ty) => {{
        // SAFETY: the host harness defines the matching record for this symbol.
        unsafe { core::ptr::addr_of!($symbol) as $pointer }
    }};
}

/// Read one 32-bit field from an already-validated ext4 namespace row.
///
/// # Safety
/// `node` must address a readable 64-byte EXT4_NODE record.
#[cfg(not(test))]
unsafe fn read_node_word(node: *const u8, offset: usize) -> u32 {
    // SAFETY: the caller guarantees that the complete EXT4_NODE record is readable.
    unsafe { node.wrapping_add(offset).cast::<u32>().read_unaligned() }
}

/// Preserve the legacy `ext4_node_permission(RDI, ESI, EDX)` System V ABI.
///
/// RDI is a validated 64-byte EXT4_NODE pointer; ESI is the requested
/// read/write/execute mask; nonzero EDX selects real rather than filesystem IDs.
#[cfg(not(test))]
unsafe extern "sysv64" fn ext4_node_permission_impl(
    node: *const u8,
    requested: u32,
    real_ids: u32,
) -> i64 {
    if node.is_null() {
        return -LINUX_EIO;
    }
    if requested == 0 {
        return 0;
    }

    // SAFETY: this existing kernel entry returns effective/permitted masks in RAX/RDX.
    let capability_registers = unsafe { kernel_user_caps_load() };
    let (current_uid, current_gid, capabilities) = if real_ids != 0 {
        // SAFETY: the exported identity record is a six-word kernel BSS array.
        let ids = kernel_symbol_pointer!(kernel_user_ids, *const u32);
        // SAFETY: indices 0 and 3 are the real UID and real GID in that array.
        let uid = unsafe { ids.read_volatile() };
        // SAFETY: the six-word identity array contains the real GID at index 3.
        let gid = unsafe { ids.add(3).read_volatile() };
        let caps = if uid == 0 {
            capability_registers.permitted
        } else {
            0
        };
        (uid, gid, caps)
    } else {
        // SAFETY: the exported filesystem-identity record contains UID and GID.
        let ids = kernel_symbol_pointer!(kernel_user_fsids, *const u32);
        // SAFETY: both words belong to the two-word filesystem-identity record.
        let uid = unsafe { ids.read_volatile() };
        // SAFETY: the second word is the filesystem GID.
        let gid = unsafe { ids.add(1).read_volatile() };
        (uid, gid, capability_registers.effective)
    };

    let count = kernel_symbol_pointer!(kernel_user_group_count, *const u32);
    // SAFETY: the current process owns the aligned count and fixed group
    // table throughout this serialized syscall. Borrow it only for the
    // lookup, so an owner or primary-group match never copies the list.
    let group_count = unsafe { count.read_volatile() };
    let groups = kernel_symbol_pointer!(kernel_user_groups, *const [u32; GROUPS_CAPACITY]);

    // SAFETY: callers pass rows returned by the validated ext4 namespace.
    let node_mode = unsafe { read_node_word(node, 4) };
    // SAFETY: uid is the third 32-bit field in EXT4_NODE.
    let node_uid = unsafe { read_node_word(node, 8) };
    // SAFETY: gid is the fourth 32-bit field in EXT4_NODE.
    let node_gid = unsafe { read_node_word(node, 12) };
    // SAFETY: kind is the 32-bit field at byte offset 56 in EXT4_NODE.
    let node_kind = unsafe { read_node_word(node, 56) };

    permission_result(
        requested,
        node_mode,
        node_uid,
        node_gid,
        node_kind,
        current_uid,
        current_gid,
        // SAFETY: this fixed-size BSS record is immutable during the lookup.
        unsafe { &*groups },
        group_count,
        capabilities,
    )
}

/// Preserve the legacy sticky-directory authorization ABI.
///
/// RDI is the parent directory row; RSI is the victim row or null. The parent
/// must first grant write and search permission under filesystem credentials.
#[cfg(not(test))]
unsafe extern "sysv64" fn ext4_mutation_permission_impl(
    parent: *const u8,
    victim: *const u8,
) -> i64 {
    // SAFETY: the NASM callers pass live namespace rows and the inode checker
    // performs the same parent write/search check as the original wrapper.
    let parent_permission = unsafe { ext4_node_permission_impl(parent, 3, 0) };
    if parent_permission != 0 {
        return parent_permission;
    }
    if victim.is_null() {
        return 0;
    }

    // SAFETY: successful parent permission establishes a readable parent row.
    let parent_mode = unsafe { read_node_word(parent, 4) };
    if parent_mode & 0o1000 == 0 {
        return 0;
    }
    // SAFETY: both row pointers refer to validated 64-byte namespace records.
    let parent_uid = unsafe { read_node_word(parent, 8) };
    // SAFETY: victim is non-null and is a validated namespace record.
    let victim_uid = unsafe { read_node_word(victim, 8) };

    // SAFETY: the exported filesystem identity record contains the fsuid at word 0.
    let filesystem_ids = kernel_symbol_pointer!(kernel_user_fsids, *const u32);
    // SAFETY: the first word is the filesystem UID.
    let filesystem_uid = unsafe { filesystem_ids.read_volatile() };
    if filesystem_uid == parent_uid || filesystem_uid == victim_uid {
        return 0;
    }

    // SAFETY: the established kernel capability loader returns effective and
    // permitted capability masks in the two integer return registers.
    let capabilities = unsafe { kernel_user_caps_load() }.effective;
    sticky_mutation_result(
        parent_mode,
        parent_uid,
        victim_uid,
        filesystem_uid,
        capabilities,
    )
}

/// The filesystem UID and GID given to a new inode.
#[cfg(not(test))]
pub(crate) fn filesystem_ids() -> (u32, u32) {
    let ids = kernel_symbol_pointer!(kernel_user_fsids, *const u32);
    // SAFETY: the process record holds both words, stable during a syscall.
    unsafe { (ids.read_volatile(), ids.add(1).read_volatile()) }
}

#[cfg(not(test))]
pub(crate) fn effective_capability(bit: u32) -> bool {
    // SAFETY: the capability loader only reads the current process record.
    let effective = unsafe { kernel_user_caps_load() }.effective;
    effective & (1 << bit) != 0
}

/// Caller owns the inode or holds CAP_FOWNER for the current operation.
#[cfg(not(test))]
pub(crate) fn owner_or_fowner(uid: u32) -> bool {
    let fsids = kernel_symbol_pointer!(kernel_user_fsids, *const u32);
    // SAFETY: the serialized syscall keeps the current filesystem IDs and
    // effective capability set stable until the operation completes.
    unsafe {
        fsids.read_volatile() == uid
            || kernel_user_caps_load().effective & (1 << LINUX_CAP_FOWNER) != 0
    }
}

#[cfg(not(test))]
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum AttributeChange {
    Mode(u32),
    Owner(u32, u32),
}

#[cfg(not(test))]
pub(crate) fn in_group(gid: u32) -> Result<bool, i64> {
    let ids = kernel_symbol_pointer!(kernel_user_fsids, *const u32);
    // SAFETY: the process has two filesystem IDs, stable during this syscall.
    if unsafe { ids.add(1).read_volatile() } == gid {
        return Ok(true);
    }
    let count = kernel_symbol_pointer!(kernel_user_group_count, *const u32);
    let groups = kernel_symbol_pointer!(kernel_user_groups, *const [u32; GROUPS_CAPACITY]);
    // SAFETY: the BSP owns the fixed group table. Only a bounded prefix is searched.
    let (groups, count) = unsafe { (&*groups, count.read_volatile() as usize) };
    Ok(groups.get(..count).ok_or(-LINUX_EIO)?.contains(&gid))
}

// The inode writer can remove set-id bits on a regular file and can store
// sticky/setgid directories. Other special-mode edits stay in the snapshot.
fn writable_mode(kind: u32, old: u32, new: u32) -> bool {
    match kind {
        1 => old & 0o1000 == 0 && new & 0o7000 == 0,
        2 => (old | new) & 0o4000 == 0,
        7 => (old | new) & 0o7000 == 0,
        _ => false,
    }
}

/// Authorize before changing any part of a shared inode. Both omitted IDs
/// still require a valid target but never strip set-id bits.
///
/// # Safety
/// The caller serializes changes to the namespace, credentials and dirty map.
#[cfg(not(test))]
pub(crate) unsafe fn change_attributes(row: u64, change: AttributeChange) -> Result<(), i64> {
    use super::ext4_rows::{
        ext4_namespace, ext4_snapshot_dirty_rows, kernel_user_snapshot_dirty,
        node, published_index, r32, w32, KIND_SYMLINK,
    };
    const CAP_CHOWN: u64 = 1;
    const CAP_FSETID: u64 = 1 << 4;
    const SEAL_EXEC: u8 = 0x20;
    const DIRTY_MODE: u8 = 2;
    const DIRTY_OWNER: u8 = 4;
    const OMIT: u32 = u32::MAX;

    let ns = kernel_symbol_pointer!(ext4_namespace, *const u8) as u64;
    // SAFETY: only the fixed header is read until the candidate is validated.
    let index = unsafe { published_index(ns, row) }.ok_or(-LINUX_EIO)?;
    if change == AttributeChange::Owner(OMIT, OMIT) {
        return Ok(());
    }
    // SAFETY: the published slot contains one complete EXT4_NODE.
    let (kind, mode, uid, gid) = unsafe {
        (r32(row + node::KIND), r32(row + node::MODE),
         r32(row + node::UID), r32(row + node::GID))
    };
    let ids = kernel_symbol_pointer!(kernel_user_fsids, *const u32);
    // SAFETY: filesystem IDs and capability registers belong to this caller.
    let (fsuid, caps) = unsafe { (ids.read_volatile(), kernel_user_caps_load().effective) };
    let (new_mode, new_uid, new_gid, dirty) = match change {
        AttributeChange::Mode(bits) => {
            if kind == KIND_SYMLINK {
                return Err(-95);
            }
            if uid != fsuid && caps & (1 << LINUX_CAP_FOWNER) == 0 {
                return Err(-LINUX_EPERM);
            }
            let mut new = (mode & !0o7777) | (bits & 0o7777);
            if new & 0o2000 != 0 && caps & CAP_FSETID == 0 && !in_group(gid)? {
                new &= !0o2000;
            }
            // SAFETY: the row is published, and the caller serializes changes.
            let sealed = unsafe { super::ext4_user::seals(row) } & SEAL_EXEC != 0;
            if sealed && (mode ^ new) & 0o111 != 0 {
                return Err(-LINUX_EPERM);
            }
            (new, uid, gid, DIRTY_MODE)
        }
        AttributeChange::Owner(owner, group) => {
            let owner = if owner == OMIT { uid } else { owner };
            let group = if group == OMIT { gid } else { group };
            if caps & CAP_CHOWN == 0
                && (uid != fsuid || uid != owner || (group != gid && !in_group(group)?))
            {
                return Err(-LINUX_EPERM);
            }
            let mut new = mode;
            if kind == 1 {
                new &= !0o4000;
                // Setgid without group execute is the mandatory-lock marker.
                if new & 0o010 != 0 {
                    new &= !0o2000;
                }
            }
            let mask = if new == mode { DIRTY_OWNER } else { DIRTY_OWNER | DIRTY_MODE };
            (new, owner, group, mask)
        }
    };
    if (mode, uid, gid) == (new_mode, new_uid, new_gid) {
        return Ok(());
    }
    let state = kernel_symbol_pointer!(kernel_user_snapshot_dirty, *mut u8);
    let rows = kernel_symbol_pointer!(ext4_snapshot_dirty_rows, *mut u8);
    // SAFETY: the slot and corresponding dirty byte were checked above.
    // Nothing can fail between publication and updating the writeback state.
    unsafe {
        w32(row + node::MODE, new_mode);
        w32(row + node::UID, new_uid);
        w32(row + node::GID, new_gid);
        if state.read_volatile() != 1 && writable_mode(kind, mode, new_mode) {
            let flags = rows.add(index);
            flags.write_volatile(flags.read_volatile() | dirty);
            state.write_volatile(2);
        } else {
            state.write_volatile(1);
        }
    }
    super::ext4_times::ext4_snapshot_touch_ctime(row as *mut u8);
    Ok(())
}

// Some NASM paths keep the row pointers in RDI and RSI across these calls.
// Three pushes preserve both registers and align RSP for the Rust body.
/// # Safety
/// A non-null node must point to a live EXT4_NODE for the duration of the call.
#[cfg(not(test))]
#[no_mangle]
#[unsafe(naked)]
pub unsafe extern "sysv64" fn ext4_node_permission(
    node: *const u8, requested: u32, real_ids: u32,
) -> i64 {
    core::arch::naked_asm!(
        "push rdi", "push rsi", "push rax",
        "call {body}",
        "add rsp, 8", "pop rsi", "pop rdi", "ret",
        body = sym ext4_node_permission_impl,
    )
}

/// # Safety
/// Parent and victim must each be null or a live EXT4_NODE. The calling
/// process must have exclusive access to its credential records.
#[cfg(not(test))]
#[no_mangle]
#[unsafe(naked)]
pub unsafe extern "sysv64" fn ext4_mutation_permission(
    parent: *const u8, victim: *const u8,
) -> i64 {
    core::arch::naked_asm!(
        "push rdi", "push rsi", "push rax",
        "call {body}",
        "add rsp, 8", "pop rsi", "pop rdi", "ret",
        body = sym ext4_mutation_permission_impl,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const EMPTY_GROUPS: [u32; GROUPS_CAPACITY] = [0; GROUPS_CAPACITY];

    #[test]
    fn inode_writeback_only_encodes_supported_special_modes() {
        assert!(writable_mode(1, 0o106755, 0o100755));
        assert!(!writable_mode(1, 0o101755, 0o100755));
        assert!(!writable_mode(1, 0o100755, 0o102755));
        assert!(writable_mode(2, 0o043755, 0o041700));
        assert!(!writable_mode(2, 0o044755, 0o040755));
        assert!(writable_mode(7, 0o120777, 0o120777));
        assert!(!writable_mode(7, 0o121777, 0o120777));
        assert!(!writable_mode(3, 0o600, 0o600));
    }

    #[test]
    fn owner_primary_and_supplementary_group_permissions_are_distinct() {
        assert_eq!(
            permission_result(7, 0o100700, 1000, 2000, 1, 1000, 3000,
                             &EMPTY_GROUPS, 0, 0),
            0
        );
        assert_eq!(
            permission_result(4, 0o100040, 3000, 2000, 1, 1000, 2000,
                             &EMPTY_GROUPS, 0, 0),
            0
        );
        let mut groups = EMPTY_GROUPS;
        groups[0] = 4000;
        assert_eq!(
            permission_result(4, 0o100040, 3000, 4000, 1, 1000, 2000,
                             &groups, 1, 0),
            0
        );
        assert_eq!(
            permission_result(2, 0o100040, 3000, 4000, 1, 1000, 2000,
                             &groups, 1, 0),
            -LINUX_EACCES
        );
    }

    #[test]
    fn malformed_group_count_fails_only_when_the_group_list_is_needed() {
        assert_eq!(
            permission_result(4, 0o100040, 3000, 2000, 1, 1000, 2000,
                             &EMPTY_GROUPS, 33, 0),
            0
        );
        assert_eq!(
            permission_result(4, 0o100040, 3000, 4000, 1, 1000, 2000,
                             &EMPTY_GROUPS, 33, 0),
            -LINUX_EIO
        );
    }

    #[test]
    fn dac_override_keeps_the_executable_file_exception() {
        let override_cap = 1_u64 << LINUX_CAP_DAC_OVERRIDE;
        assert_eq!(
            permission_result(2, 0o100600, 3000, 4000, 1, 1000, 2000,
                             &EMPTY_GROUPS, 0, override_cap),
            0
        );
        assert_eq!(
            permission_result(1, 0o100600, 3000, 4000, 1, 1000, 2000,
                             &EMPTY_GROUPS, 0, override_cap),
            -LINUX_EACCES
        );
        assert_eq!(
            permission_result(1, 0o100601, 3000, 4000, 1, 1000, 2000,
                             &EMPTY_GROUPS, 0, override_cap),
            0
        );
        assert_eq!(
            permission_result(3, 0o040000, 3000, 4000, 2, 1000, 2000,
                             &EMPTY_GROUPS, 0, override_cap),
            0
        );
    }

    #[test]
    fn dac_read_search_only_bypasses_read_and_directory_search() {
        let read_search = 1_u64 << LINUX_CAP_DAC_READ_SEARCH;
        assert_eq!(
            permission_result(4, 0o100000, 3000, 4000, 1, 1000, 2000,
                             &EMPTY_GROUPS, 0, read_search),
            0
        );
        assert_eq!(
            permission_result(5, 0o100000, 3000, 4000, 1, 1000, 2000,
                             &EMPTY_GROUPS, 0, read_search),
            -LINUX_EACCES
        );
        assert_eq!(
            permission_result(5, 0o040000, 3000, 4000, 2, 1000, 2000,
                             &EMPTY_GROUPS, 0, read_search),
            0
        );
        assert_eq!(
            permission_result(6, 0o040000, 3000, 4000, 2, 1000, 2000,
                             &EMPTY_GROUPS, 0, read_search),
            -LINUX_EACCES
        );
    }

    #[test]
    fn sticky_mutation_requires_parent_owner_victim_owner_or_fowner() {
        let no_caps = 0;
        assert_eq!(sticky_mutation_result(0o041777, 1000, 2000, 3000, no_caps), -LINUX_EPERM);
        assert_eq!(sticky_mutation_result(0o041777, 1000, 2000, 1000, no_caps), 0);
        assert_eq!(sticky_mutation_result(0o041777, 1000, 2000, 2000, no_caps), 0);
        assert_eq!(
            sticky_mutation_result(
                0o041777,
                1000,
                2000,
                3000,
                1_u64 << LINUX_CAP_FOWNER,
            ),
            0
        );
        assert_eq!(sticky_mutation_result(0o040777, 1000, 2000, 3000, no_caps), 0);
    }
}
