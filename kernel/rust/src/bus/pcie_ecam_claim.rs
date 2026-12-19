//! Check that the live token names this exact ECAM allocation.
//! Generic mapping authorization alone permits subranges and other kinds.

use crate::memory_ownership::aligned_record;
use core::mem::{offset_of, size_of};

const ACTIVE: u32 = 1;
const ECAM: u32 = 1;
const MAX_ENTRIES: u32 = 64;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Handle {
    slot: u32,
    reserved: u32,
    generation: u64,
    owner: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Entry {
    base: u64,
    length: u64,
    owner: u64,
    generation: u64,
    kind: u32,
    flags: u32,
    reserved: u64,
}

const _: () = {
    assert!(size_of::<Handle>() == 24);
    assert!(offset_of!(Handle, generation) == 8);
    assert!(offset_of!(Handle, owner) == 16);
    assert!(size_of::<Entry>() == 48);
    assert!(offset_of!(Entry, owner) == 16);
    assert!(offset_of!(Entry, generation) == 24);
    assert!(offset_of!(Entry, kind) == 32);
    assert!(offset_of!(Entry, flags) == 36);
};

/// # Safety
/// Under the paging mutation lock, the caller supplies a readable handle
/// and a stable registry array of the stated capacity. The generic mapping
/// authorization must have succeeded and the claim must remain live.
#[no_mangle]
pub unsafe extern "sysv64" fn pcie_ecam_matches_claim(
    entries: *const Entry,
    capacity: u32,
    handle: *const Handle,
    base: u64,
    length: u64,
) -> u64 {
    if capacity == 0 || capacity > MAX_ENTRIES || aligned_record(handle).is_none()
        || aligned_record(entries).is_none()
        || (entries as usize).checked_add(capacity as usize * size_of::<Entry>()).is_none()
    {
        return 0;
    }
    // SAFETY: the aligned handle is readable under the caller's contract.
    let token = unsafe { handle.read() };
    if token.reserved != 0 || token.slot >= capacity || token.owner == 0 {
        return 0;
    }
    // SAFETY: the slot is bounded by the verified capacity, and the caller
    // keeps the selected entry initialized and stable for this check.
    let entry = unsafe { &*entries.add(token.slot as usize) };
    u64::from(entry.flags == ACTIVE && entry.kind == ECAM
        && entry.generation == token.generation && entry.owner == token.owner
        && entry.base == base && entry.length == length)
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOKEN: Handle = Handle { slot: 1, reserved: 0, generation: 7, owner: 12 };
    const SLOT: Entry = Entry {
        base: 0xe000_0000, length: 0x1000_0000, owner: 12, generation: 7,
        kind: ECAM, flags: ACTIVE, reserved: 0,
    };

    fn check(token: Handle, selected: Entry) -> u64 {
        let entries = [Entry { flags: 0, ..SLOT }, selected];
        // SAFETY: both records and the complete two-slot registry are live.
        unsafe { pcie_ecam_matches_claim(entries.as_ptr(), 2, &token, SLOT.base, SLOT.length) }
    }

    #[test]
    fn requires_exact_active_ecam_extent() {
        assert_eq!(check(TOKEN, SLOT), 1);
        for entry in [
            Entry { flags: 3, ..SLOT },
            Entry { kind: 2, ..SLOT },
            Entry { base: SLOT.base - 4096, ..SLOT },
            Entry { length: SLOT.length + 4096, ..SLOT },
            Entry { length: SLOT.length - 4096, ..SLOT },
        ] {
            assert_eq!(check(TOKEN, entry), 0);
        }
    }

    #[test]
    fn stale_forged_and_out_of_bounds_tokens_fail() {
        for token in [
            Handle { slot: 0, ..TOKEN },
            Handle { slot: 2, ..TOKEN },
            Handle { slot: u32::MAX, ..TOKEN },
            Handle { generation: 6, ..TOKEN },
            Handle { reserved: 1, ..TOKEN },
            Handle { owner: 11, ..TOKEN },
        ] {
            assert_eq!(check(token, SLOT), 0);
        }
        assert_eq!(check(Handle { owner: 0, ..TOKEN }, Entry { owner: 0, ..SLOT }), 0);
    }
}
