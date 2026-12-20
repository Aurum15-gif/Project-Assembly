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

    let shift: u32;
    if current_uid == node_uid {
        shift = 6;
    } else if current_gid == node_gid {
        shift = 3;
    } else {
        if group_count as usize > GROUPS_CAPACITY {
            return -LINUX_EIO;
        }
        let mut index = 0usize;
        let mut member = false;
        while index < group_count as usize {
            if groups.get(index).copied() == Some(node_gid) {
                member = true;
                break;
            }
            index += 1;
        }
        shift = if member { 3 } else { 0 };
    }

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

#[cfg(not(target_os = "none"))]
macro_rules! kernel_symbol_pointer {
    ($symbol:ident, $pointer:ty) => {{
        // SAFETY: the host harness exports the matching fixed-size test record.
        unsafe { core::ptr::addr_of_mut!($symbol) as $pointer }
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
#[no_mangle]
pub unsafe extern "sysv64" fn ext4_node_permission_impl(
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

    // Snapshot the bounded group list with volatile reads. A count above the
    // ABI capacity is reported by permission_result only if a group scan is needed.
    // SAFETY: this address names the fixed 32-entry kernel supplementary-group array.
    let group_count_pointer = kernel_symbol_pointer!(kernel_user_group_count, *const u32);
    // SAFETY: the count is a naturally aligned kernel BSS word.
    let group_count = unsafe { group_count_pointer.read_volatile() };
    let mut groups = [0_u32; GROUPS_CAPACITY];
    if group_count as usize <= GROUPS_CAPACITY {
        // SAFETY: this address names the fixed 32-entry kernel supplementary-group array.
        let group_pointer = kernel_symbol_pointer!(kernel_user_groups, *const u32);
        let mut index = 0usize;
        while index < group_count as usize {
            // SAFETY: index is bounded by the validated count and the 32-entry array.
            let group_id = unsafe { group_pointer.add(index).read_volatile() };
            if let Some(slot) = groups.get_mut(index) {
                *slot = group_id;
            }
            index += 1;
        }
    }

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
        &groups,
        group_count,
        capabilities,
    )
}


/// Preserve the legacy sticky-directory authorization ABI.
///
/// RDI is the parent directory row; RSI is the victim row or null. The parent
/// must first grant write and search permission under filesystem credentials.
#[cfg(not(test))]
#[no_mangle]
pub unsafe extern "sysv64" fn ext4_mutation_permission_impl(
    parent: *const u8,
    victim: *const u8,
) -> i64 {
    // SAFETY: the NASM callers pass live namespace rows and the inode checker
    // performs the same parent write/search check as the original wrapper.
    let parent_permission = unsafe { ext4_node_permission(parent, 3, 0) };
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


// Keep the legacy NASM register contract: these two leaf entries leave RDI
// and RSI unchanged in addition to returning their result in RAX. The Rust
// implementations use the ordinary SysV ABI internally, so save and restore
// those caller-saved input registers around each call.
#[cfg(not(test))]
core::arch::global_asm!(
    ".global ext4_node_permission",
    ".type ext4_node_permission,@function",
    "ext4_node_permission:",
    "push rdi",
    "push rsi",
    "sub rsp, 8",
    "call {node_impl}",
    "add rsp, 8",
    "pop rsi",
    "pop rdi",
    "ret",
    ".size ext4_node_permission, .-ext4_node_permission",
    ".global ext4_mutation_permission",
    ".type ext4_mutation_permission,@function",
    "ext4_mutation_permission:",
    "push rdi",
    "push rsi",
    "sub rsp, 8",
    "call {mutation_impl}",
    "add rsp, 8",
    "pop rsi",
    "pop rdi",
    "ret",
    ".size ext4_mutation_permission, .-ext4_mutation_permission",
    node_impl = sym ext4_node_permission_impl,
    mutation_impl = sym ext4_mutation_permission_impl,
);

#[cfg(all(not(target_os = "none"), not(test)))]
core::arch::global_asm!(
    ".global ext4_permissions_node_register_probe",
    ".type ext4_permissions_node_register_probe,@function",
    "ext4_permissions_node_register_probe:",
    "push r12",
    "push r13",
    "push rdi",
    "push rsi",
    "sub rsp, 8",
    "call ext4_node_permission",
    "add rsp, 8",
    "xor eax, eax",
    "cmp rdi, [rsp + 8]",
    "jne 1f",
    "cmp rsi, [rsp]",
    "jne 1f",
    "mov eax, 1",
    "1:",
    "add rsp, 16",
    "pop r13",
    "pop r12",
    "ret",
    ".size ext4_permissions_node_register_probe, .-ext4_permissions_node_register_probe",
    ".global ext4_permissions_mutation_register_probe",
    ".type ext4_permissions_mutation_register_probe,@function",
    "ext4_permissions_mutation_register_probe:",
    "push r12",
    "push r13",
    "push rdi",
    "push rsi",
    "sub rsp, 8",
    "call ext4_mutation_permission",
    "add rsp, 8",
    "xor eax, eax",
    "cmp rdi, [rsp + 8]",
    "jne 2f",
    "cmp rsi, [rsp]",
    "jne 2f",
    "mov eax, 1",
    "2:",
    "add rsp, 16",
    "pop r13",
    "pop r12",
    "ret",
    ".size ext4_permissions_mutation_register_probe, .-ext4_permissions_mutation_register_probe",
);

#[cfg(test)]
mod tests {
    use super::*;

    const EMPTY_GROUPS: [u32; GROUPS_CAPACITY] = [0; GROUPS_CAPACITY];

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
