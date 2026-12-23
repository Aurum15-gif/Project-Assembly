//! Linux setuid/setgid and filesystem credential updates for the current task.

const SYS_SETUID: u64 = 105;
const SYS_SETGID: u64 = 106;
const SYS_SETREUID: u64 = 113;
const SYS_SETREGID: u64 = 114;
const SYS_SETRESUID: u64 = 117;
const SYS_SETRESGID: u64 = 119;
const SYS_SETFSUID: u64 = 122;
const SYS_SETFSGID: u64 = 123;

const CAP_SETGID: u32 = 6;
const CAP_SETUID: u32 = 7;
const INVALID_ID: u32 = u32::MAX;
const ERRNO_EPERM: i64 = -1;
const ERRNO_EINVAL: i64 = -22;
const ALL_CAPABILITIES: u64 = (0x1ffu64 << 32) | 0xffff_ffff;

use super::IrqFrame;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CredentialCall {
    SingleId,
    IdPair,
    IdTriplet,
    FilesystemId,
}

#[inline]
fn credential_call(operation: u64) -> Option<CredentialCall> {
    match operation {
        SYS_SETUID | SYS_SETGID => Some(CredentialCall::SingleId),
        SYS_SETREUID | SYS_SETREGID => Some(CredentialCall::IdPair),
        SYS_SETRESUID | SYS_SETRESGID => Some(CredentialCall::IdTriplet),
        SYS_SETFSUID | SYS_SETFSGID => Some(CredentialCall::FilesystemId),
        _ => None,
    }
}

/// Route UID/GID mutation calls to the existing Rust credential transactions.
#[cfg(not(test))]
pub fn read_from_frame(frame: &IrqFrame) -> i64 {
    match credential_call(frame.rax) {
        Some(CredentialCall::SingleId) => kernel_user_setid(frame.rax, frame.rdi),
        Some(CredentialCall::IdPair) => kernel_user_setreid(frame.rax, frame.rdi, frame.rsi),
        Some(CredentialCall::IdTriplet) => {
            kernel_user_setresid(frame.rax, frame.rdi, frame.rsi, frame.rdx)
        }
        Some(CredentialCall::FilesystemId) => kernel_user_setfsid(frame.rax, frame.rdi),
        None => ERRNO_EINVAL,
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct CapabilityRegisters {
    effective: u64,
    permitted: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct CredentialState {
    ids: [u32; 6],
    fsids: [u32; 2],
    effective_capabilities: u64,
    permitted_capabilities: u64,
    keep_capabilities: bool,
}

impl CredentialState {
    fn triplet(&self, is_gid: bool) -> [u32; 3] {
        let base = if is_gid { 3 } else { 0 };
        [self.ids[base], self.ids[base + 1], self.ids[base + 2]]
    }

    fn set_triplet(&mut self, is_gid: bool, values: [u32; 3]) {
        let base = if is_gid { 3 } else { 0 };
        self.ids[base..base + 3].copy_from_slice(&values);
    }
}

#[inline]
fn operation_kind(operation: u64, uid_operation: u64, gid_operation: u64) -> Option<bool> {
    if operation == uid_operation {
        Some(false)
    } else if operation == gid_operation {
        Some(true)
    } else {
        None
    }
}

#[inline]
fn capability_bit(is_gid: bool) -> u64 {
    1u64 << if is_gid { CAP_SETGID } else { CAP_SETUID }
}

fn setfsid_state(state: &mut CredentialState, is_gid: bool, id: u32) -> i64 {
    let slot = if is_gid { 1 } else { 0 };
    let old_fs_id = state.fsids[slot];
    if id != INVALID_ID {
        let current = state.triplet(is_gid);
        let privileged = state.effective_capabilities & capability_bit(is_gid) != 0;
        if privileged || id == old_fs_id || current.contains(&id) {
            state.fsids[slot] = id;
        }
    }
    i64::from(old_fs_id)
}

fn finish_id_update(
    state: &mut CredentialState,
    is_gid: bool,
    old_ids: [u32; 3],
    new_ids: [u32; 3],
) {
    state.set_triplet(is_gid, new_ids);
    state.fsids[if is_gid { 1 } else { 0 }] = new_ids[1];
    if is_gid {
        return;
    }

    let old_had_root_id = old_ids.contains(&0);
    let new_has_root_id = new_ids.contains(&0);
    if old_had_root_id && !new_has_root_id {
        state.effective_capabilities = 0;
        if !state.keep_capabilities {
            state.permitted_capabilities = 0;
        }
    } else if old_ids[1] == 0 && new_ids[1] != 0 {
        state.effective_capabilities = 0;
    } else if old_ids[1] != 0 && new_ids[1] == 0 {
        state.effective_capabilities = state.permitted_capabilities;
    }
}

fn setreid_state(state: &mut CredentialState, is_gid: bool, real: u32, effective: u32) -> i64 {
    if real == INVALID_ID && effective == INVALID_ID {
        return 0;
    }

    let old_ids = state.triplet(is_gid);
    if state.effective_capabilities & capability_bit(is_gid) == 0 {
        if real != INVALID_ID && real != old_ids[0] && real != old_ids[1] {
            return ERRNO_EPERM;
        }
        if effective != INVALID_ID && !old_ids.contains(&effective) {
            return ERRNO_EPERM;
        }
    }

    let mut new_ids = old_ids;
    let mut saved_follows_effective = false;
    if real != INVALID_ID {
        new_ids[0] = real;
        saved_follows_effective = true;
    }
    if effective != INVALID_ID {
        new_ids[1] = effective;
        if effective != old_ids[0] {
            saved_follows_effective = true;
        }
    }
    if saved_follows_effective {
        new_ids[2] = new_ids[1];
    }
    finish_id_update(state, is_gid, old_ids, new_ids);
    0
}

fn setresid_state(
    state: &mut CredentialState,
    is_gid: bool,
    real: u32,
    effective: u32,
    saved: u32,
) -> i64 {
    if real == INVALID_ID && effective == INVALID_ID && saved == INVALID_ID {
        return 0;
    }

    let old_ids = state.triplet(is_gid);
    if state.effective_capabilities & capability_bit(is_gid) == 0 {
        for requested in [real, effective, saved] {
            if requested != INVALID_ID && !old_ids.contains(&requested) {
                return ERRNO_EPERM;
            }
        }
    }

    let mut new_ids = old_ids;
    if real != INVALID_ID {
        new_ids[0] = real;
    }
    if effective != INVALID_ID {
        new_ids[1] = effective;
    }
    if saved != INVALID_ID {
        new_ids[2] = saved;
    }
    finish_id_update(state, is_gid, old_ids, new_ids);
    0
}

fn setid_state(state: &mut CredentialState, is_gid: bool, id: u32) -> i64 {
    if id == INVALID_ID {
        return ERRNO_EINVAL;
    }

    let old_ids = state.triplet(is_gid);
    let mut new_ids = old_ids;
    if state.effective_capabilities & capability_bit(is_gid) != 0 {
        new_ids = [id; 3];
    } else if id == old_ids[0] || id == old_ids[2] {
        new_ids[1] = id;
    } else {
        return ERRNO_EPERM;
    }

    finish_id_update(state, is_gid, old_ids, new_ids);
    0
}

extern "C" {
    static mut kernel_user_ids: [u32; 6];
    static mut kernel_user_fsids: [u32; 2];
}

extern "sysv64" {
    fn kernel_user_caps_load() -> CapabilityRegisters;
    fn kernel_user_caps_store(effective: u64, permitted: u64);
}

#[cfg(not(test))]
pub fn current_effective_capabilities() -> u64 {
    // SAFETY: the capability ABI returns the current effective set and
    // does not access caller-controlled pointers.
    unsafe { kernel_user_caps_load().effective }
}

#[cfg(test)]
pub fn current_effective_capabilities() -> u64 {
    // Unit tests inject capability values into the syscall-specific helpers.
    0
}

/// Whether the process may use files as their owner could.
#[cfg(not(test))]
pub fn overrides_file_permissions() -> bool {
    const CAP_DAC_OVERRIDE: u32 = 1;
    current_effective_capabilities() & (1 << CAP_DAC_OVERRIDE) != 0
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

/// The effective user and group of the running process.
#[cfg(target_os = "none")]
pub(super) fn effective() -> [u32; 2] {
    let ids = kernel_symbol_pointer!(kernel_user_ids, *const [u32; 6]);
    // SAFETY: six words that belong to the running process.
    let [_, user, _, _, group, _] = unsafe { ids.read() };
    [user, group]
}

/// Where the kernel has the real, effective and saved user of the running
/// process, and then the same groups.
#[cfg(target_os = "none")]
pub(super) fn ids_address() -> u64 {
    kernel_symbol_pointer!(kernel_user_ids, u64)
}

/// The real, effective and saved user of the running process.
#[cfg(target_os = "none")]
pub(crate) fn users() -> [u32; 3] {
    let ids = kernel_symbol_pointer!(kernel_user_ids, *const [u32; 6]);
    // SAFETY: six words that belong to the running process.
    let [real, effective, saved, ..] = unsafe { ids.read() };
    [real, effective, saved]
}

#[cfg(all(not(target_os = "none"), not(test)))]
macro_rules! kernel_symbol_pointer {
    ($symbol:ident, $pointer:ty) => {{
        // SAFETY: the host harness defines the matching fixed state record.
        unsafe { core::ptr::addr_of_mut!($symbol) as $pointer }
    }};
}

#[cfg(not(test))]
unsafe fn load_current_state() -> CredentialState {
    let ids = kernel_symbol_pointer!(kernel_user_ids, *const u32);
    let fsids = kernel_symbol_pointer!(kernel_user_fsids, *const u32);
    // SAFETY: the serialized one-task syscall path owns these aligned BSS records.
    let identity = unsafe {
        [
            core::ptr::read_volatile(ids),
            core::ptr::read_volatile(ids.add(1)),
            core::ptr::read_volatile(ids.add(2)),
            core::ptr::read_volatile(ids.add(3)),
            core::ptr::read_volatile(ids.add(4)),
            core::ptr::read_volatile(ids.add(5)),
        ]
    };
    // SAFETY: these are the two kernel-owned filesystem IDs.
    let filesystem_ids = unsafe {
        [
            core::ptr::read_volatile(fsids),
            core::ptr::read_volatile(fsids.add(1)),
        ]
    };
    let capabilities = unsafe { kernel_user_caps_load() };
    let keep_capabilities = super::prctl::keep_caps();

    CredentialState {
        ids: identity,
        fsids: filesystem_ids,
        effective_capabilities: capabilities.effective,
        permitted_capabilities: capabilities.permitted,
        keep_capabilities,
    }
}

#[cfg(not(test))]
unsafe fn store_current_state(state: &CredentialState) {
    let ids = kernel_symbol_pointer!(kernel_user_ids, *mut u32);
    let fsids = kernel_symbol_pointer!(kernel_user_fsids, *mut u32);
    // SAFETY: the serialized one-task syscall path owns these aligned BSS records.
    unsafe {
        for index in 0..6 {
            core::ptr::write_volatile(ids.add(index), state.ids[index]);
        }
        core::ptr::write_volatile(fsids, state.fsids[0]);
        core::ptr::write_volatile(fsids.add(1), state.fsids[1]);
    }
    // SAFETY: this helper updates the kernel's dropped-capability masks.
    unsafe {
        kernel_user_caps_store(state.effective_capabilities, state.permitted_capabilities);
    }
}

#[cfg(not(test))]
#[no_mangle]
pub extern "sysv64" fn kernel_user_setfsid(operation: u64, id: u64) -> i64 {
    let Some(is_gid) = operation_kind(operation, SYS_SETFSUID, SYS_SETFSGID) else {
        return ERRNO_EINVAL;
    };
    // SAFETY: current task credential state is serialized by syscall entry.
    unsafe {
        let mut state = load_current_state();
        let result = setfsid_state(&mut state, is_gid, id as u32);
        store_current_state(&state);
        result
    }
}

#[cfg(not(test))]
#[no_mangle]
pub extern "sysv64" fn kernel_user_setreid(
    operation: u64,
    real: u64,
    effective: u64,
) -> i64 {
    let Some(is_gid) = operation_kind(operation, SYS_SETREUID, SYS_SETREGID) else {
        return ERRNO_EINVAL;
    };
    // SAFETY: current task credential state is serialized by syscall entry.
    unsafe {
        let mut state = load_current_state();
        let result = setreid_state(&mut state, is_gid, real as u32, effective as u32);
        if result == 0 {
            store_current_state(&state);
        }
        result
    }
}

#[cfg(not(test))]
#[no_mangle]
pub extern "sysv64" fn kernel_user_setresid(
    operation: u64,
    real: u64,
    effective: u64,
    saved: u64,
) -> i64 {
    let Some(is_gid) = operation_kind(operation, SYS_SETRESUID, SYS_SETRESGID) else {
        return ERRNO_EINVAL;
    };
    // SAFETY: current task credential state is serialized by syscall entry.
    unsafe {
        let mut state = load_current_state();
        let result = setresid_state(
            &mut state,
            is_gid,
            real as u32,
            effective as u32,
            saved as u32,
        );
        if result == 0 {
            store_current_state(&state);
        }
        result
    }
}

#[cfg(not(test))]
#[no_mangle]
pub extern "sysv64" fn kernel_user_setid(operation: u64, id: u64) -> i64 {
    let Some(is_gid) = operation_kind(operation, SYS_SETUID, SYS_SETGID) else {
        return ERRNO_EINVAL;
    };
    // SAFETY: current task credential state is serialized by syscall entry.
    unsafe {
        let mut state = load_current_state();
        let result = setid_state(&mut state, is_gid, id as u32);
        if result == 0 {
            store_current_state(&state);
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credential_dispatch_classifies_all_uid_and_gid_update_syscalls() {
        for (operation, expected) in [
            (SYS_SETUID, CredentialCall::SingleId),
            (SYS_SETGID, CredentialCall::SingleId),
            (SYS_SETREUID, CredentialCall::IdPair),
            (SYS_SETREGID, CredentialCall::IdPair),
            (SYS_SETRESUID, CredentialCall::IdTriplet),
            (SYS_SETRESGID, CredentialCall::IdTriplet),
            (SYS_SETFSUID, CredentialCall::FilesystemId),
            (SYS_SETFSGID, CredentialCall::FilesystemId),
        ] {
            assert_eq!(credential_call(operation), Some(expected));
        }
        assert_eq!(credential_call(u64::MAX), None);
    }

    fn root_state() -> CredentialState {
        CredentialState {
            ids: [0; 6],
            fsids: [0; 2],
            effective_capabilities: ALL_CAPABILITIES,
            permitted_capabilities: ALL_CAPABILITIES,
            keep_capabilities: false,
        }
    }

    #[test]
    fn setuid_drops_capabilities_when_all_root_ids_are_lost() {
        let mut state = root_state();
        assert_eq!(setid_state(&mut state, false, 1000), 0);
        assert_eq!(state.triplet(false), [1000; 3]);
        assert_eq!(state.fsids[0], 1000);
        assert_eq!((state.effective_capabilities, state.permitted_capabilities), (0, 0));
        assert_eq!(setid_state(&mut state, false, 0), ERRNO_EPERM);
    }

    #[test]
    fn keepcaps_preserves_permitted_but_drops_effective_capabilities() {
        let mut state = root_state();
        state.keep_capabilities = true;
        assert_eq!(setid_state(&mut state, false, 1000), 0);
        assert_eq!(state.effective_capabilities, 0);
        assert_eq!(state.permitted_capabilities, ALL_CAPABILITIES);
    }

    #[test]
    fn effective_uid_returning_to_root_restores_permitted_capabilities() {
        let mut state = root_state();
        state.ids = [1000, 1000, 0, 1000, 1000, 1000];
        state.effective_capabilities = 0;
        assert_eq!(setid_state(&mut state, false, 0), 0);
        assert_eq!(state.triplet(false), [1000, 0, 0]);
        assert_eq!(state.effective_capabilities, ALL_CAPABILITIES);
    }

    #[test]
    fn setreuid_saved_id_rules_and_unprivileged_validation() {
        let mut state = root_state();
        state.ids = [10, 11, 12, 20, 21, 22];
        state.effective_capabilities = 0;
        state.permitted_capabilities = 0;
        assert_eq!(setreid_state(&mut state, false, INVALID_ID, 10), 0);
        assert_eq!(state.triplet(false), [10, 10, 12]);
        state.ids = [10, 11, 12, 20, 21, 22];
        assert_eq!(setreid_state(&mut state, false, 11, INVALID_ID), 0);
        assert_eq!(state.triplet(false), [11, 11, 11]);
        let before = state;
        assert_eq!(setreid_state(&mut state, false, 13, INVALID_ID), ERRNO_EPERM);
        assert_eq!(state, before);
    }

    #[test]
    fn setresid_updates_atomically_and_syncs_filesystem_ids() {
        let mut state = root_state();
        state.ids = [10, 11, 12, 20, 21, 22];
        state.effective_capabilities = 0;
        assert_eq!(setresid_state(&mut state, false, 12, 10, INVALID_ID), 0);
        assert_eq!(state.triplet(false), [12, 10, 12]);
        assert_eq!(state.fsids[0], 10);
        let before = state;
        assert_eq!(setresid_state(&mut state, false, INVALID_ID, 99, INVALID_ID), ERRNO_EPERM);
        assert_eq!(state, before);
    }

    #[test]
    fn setfsid_returns_old_id_and_accepts_only_authorized_candidates() {
        let mut state = root_state();
        state.ids = [10, 11, 12, 20, 21, 22];
        state.fsids = [30, 40];
        state.effective_capabilities = 0;
        assert_eq!(setfsid_state(&mut state, false, 12), 30);
        assert_eq!(state.fsids[0], 12);
        assert_eq!(setfsid_state(&mut state, false, 99), 12);
        assert_eq!(state.fsids[0], 12);
        assert_eq!(setfsid_state(&mut state, true, 22), 40);
        assert_eq!(state.fsids[1], 22);
    }

    #[test]
    fn setfsid_capabilities_and_minus_one_keep_the_current_fs_id() {
        let mut state = root_state();
        state.ids = [1, 2, 3, 4, 5, 6];
        state.fsids = [7, 8];
        state.effective_capabilities = capability_bit(false) | capability_bit(true);
        assert_eq!(setfsid_state(&mut state, false, 9000), 7);
        assert_eq!(state.fsids[0], 9000);
        assert_eq!(setfsid_state(&mut state, false, INVALID_ID), 9000);
        assert_eq!(setfsid_state(&mut state, true, 9001), 8);
        assert_eq!(state.fsids[1], 9001);
    }

    #[test]
    fn all_minus_one_setreid_and_setresid_calls_are_true_no_ops() {
        let mut state = root_state();
        state.ids = [10, 11, 12, 20, 21, 22];
        state.fsids = [13, 23];
        state.effective_capabilities = 0;
        state.permitted_capabilities = 0;
        let before = state;
        assert_eq!(setreid_state(&mut state, false, INVALID_ID, INVALID_ID), 0);
        assert_eq!(setresid_state(&mut state, true, INVALID_ID, INVALID_ID, INVALID_ID), 0);
        assert_eq!(setid_state(&mut state, false, INVALID_ID), ERRNO_EINVAL);
        assert_eq!(state, before);
    }
}
