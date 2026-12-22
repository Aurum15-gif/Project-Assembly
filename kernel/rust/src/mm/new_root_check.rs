//! Create the kernel's own page tables, and check the code that edits them.
//!
//! The new tables stay unused here. The kernel fills them in and switches to
//! them later.

use crate::mm::records::{PagingSpaceInfo, PagingSpaceMapping};

/// `PAGING_SPACE_ERROR_ACTIVE_ROOT` (include/paging.inc).
const ERROR_ACTIVE_ROOT: u32 = 28;

/// Values that a refused request must leave in place.
const UNTOUCHED: PagingSpaceMapping = PagingSpaceMapping {
    virtual_base: 0x101,
    physical_base: 0x202,
    page_count: 0x303,
    owner_id: 0x404,
    map_flags: 0x505,
    flags: 0x606,
    reserved: 0x707,
};

/// Whether a request to edit the page tables in use, at `active_root`, was
/// refused for that reason and changed nothing.
fn was_refused(status: u32, info: &PagingSpaceInfo, mapping: &PagingSpaceMapping, active_root: u64) -> bool {
    status == ERROR_ACTIVE_ROOT
        && info.last_error == ERROR_ACTIVE_ROOT
        && info.flags == 0
        && info.root_physical == active_root
        && *mapping == UNTOUCHED
}

#[cfg(target_os = "none")]
mod kernel;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_refusal_must_give_the_reason_and_change_nothing() {
        let info = PagingSpaceInfo { last_error: ERROR_ACTIVE_ROOT, root_physical: 0x5000, ..Default::default() };
        assert!(was_refused(ERROR_ACTIVE_ROOT, &info, &UNTOUCHED, 0x5000));
        assert!(!was_refused(0, &info, &UNTOUCHED, 0x5000));
        assert!(!was_refused(ERROR_ACTIVE_ROOT, &info, &UNTOUCHED, 0x6000));
        assert!(!was_refused(ERROR_ACTIVE_ROOT, &PagingSpaceInfo { flags: 1, ..info }, &UNTOUCHED, 0x5000));
        assert!(!was_refused(ERROR_ACTIVE_ROOT, &PagingSpaceInfo { last_error: 1, ..info }, &UNTOUCHED, 0x5000));
        let changed = PagingSpaceMapping { reserved: 0, ..UNTOUCHED };
        assert!(!was_refused(ERROR_ACTIVE_ROOT, &info, &changed, 0x5000));
    }
}
