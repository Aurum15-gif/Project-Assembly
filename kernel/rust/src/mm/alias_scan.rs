//! Bounded depth-first page-table scan for the physical alias guard.

use super::records::PagingInfo;
use core::mem::{offset_of, size_of};

const ALIAS: u32 = 1;
const BAD: u32 = 2;
const BUDGET: u32 = 3;
const OWNER: u32 = 4;
const RESOLVER: u32 = 5;
const MANIFEST: u32 = 6;
const NXE: u32 = 1 << 1;
const PAGE_1G: u32 = 1 << 6;
const FRAME: u64 = 0x000f_ffff_ffff_f000;

// Preserve the scan frame layout for the exported paging_alias_scan_table ABI.
#[repr(C)]
#[derive(Default)]
struct Scan {
    base: u64,
    end: u64,
    info: u64,
    resolver: u64,
    resolver_cookie: u64,
    owner: u64,
    owner_cookie: u64,
    visits: u32,
    limit: u32,
    manifest: u64,
    tolerate: u32,
    // Four bytes of alignment padding precede the ancestor chain.
    ancestors: [u64; 5],
}

const _: () = {
    assert!(size_of::<Scan>() == 120);
    assert!(offset_of!(Scan, visits) == 56);
    assert!(offset_of!(Scan, tolerate) == 72);
    assert!(offset_of!(Scan, ancestors) == 80);
};

trait Tables {
    fn record(&self, mode: u64, page: u64) -> bool;
    fn owned(&self, page: u64) -> bool;
    fn resolve(&self, page: u64) -> Option<&[u64; 512]>;
}

fn scan(
    state: &mut Scan, info: &PagingInfo, tables: &impl Tables, page: u64, level: u32,
) -> Result<(), u32> {
    if !(1..=5).contains(&level) || page & 4095 != 0
        || !(32..=52).contains(&info.physical_address_bits)
    {
        return Err(BAD);
    }
    let limit = 1u64 << info.physical_address_bits;
    if page >= limit || state.ancestors.iter().skip(level as usize).any(|&p| p == page) {
        return Err(BAD);
    }
    *state.ancestors.get_mut(level as usize - 1).ok_or(BAD)? = page;
    if state.visits >= state.limit {
        return Err(BUDGET);
    }
    state.visits += 1;
    if !tables.record(state.manifest, page) {
        return Err(MANIFEST);
    }
    if !tables.owned(page) {
        return Err(OWNER);
    }
    let table = tables.resolve(page).ok_or(RESOLVER)?;
    for slot in table {
        // SAFETY: the resolver supplies a live, aligned table. Read each slot
        // once since hardware can update accessed and dirty bits during a walk.
        let entry = unsafe { core::ptr::read_volatile(slot) };
        if entry & 1 == 0 {
            continue;
        }
        let frame = entry & FRAME;
        if frame >= limit || (entry >> 63 != 0 && info.flags & NXE == 0) {
            return Err(BAD);
        }
        if level > 1 && entry & 0x80 == 0 {
            if frame == 0 {
                return Err(BAD);
            }
            scan(state, info, tables, frame, level - 1)?;
            continue;
        }
        let size = match level {
            1 => 4096,
            2 => 1 << 21,
            3 if info.flags & PAGE_1G != 0 => 1 << 30,
            _ => return Err(BAD),
        };
        // Large leaves use bit 12 for PAT. Higher bits below the leaf
        // alignment are reserved, and cannot be silently rounded away.
        if frame & (size - 1) & !4096 != 0 {
            return Err(BAD);
        }
        let start = frame & !(size - 1);
        let end = start.checked_add(size).filter(|&v| v <= limit).ok_or(BAD)?;
        if start < state.end && state.base < end && state.tolerate != 1 {
            return Err(ALIAS);
        }
    }
    Ok(())
}

fn canonical_page(address: u64, width: u32) -> bool {
    let span = match width {
        48 => 1u64 << 47,
        57 => 1u64 << 56,
        _ => return false,
    };
    address != 0 && address & 4095 == 0 && (address < span || address >= span.wrapping_neg())
}

#[cfg(target_os = "none")]
struct KernelTables {
    resolver: unsafe extern "sysv64" fn(u64, u64) -> u64,
    resolver_cookie: u64,
    owner: unsafe extern "sysv64" fn(u64, u32, u64) -> u32,
    owner_cookie: u64,
    width: u32,
}

#[cfg(target_os = "none")]
impl Tables for KernelTables {
    fn record(&self, mode: u64, page: u64) -> bool {
        use super::manifest::{paging_alias_manifest_add, paging_alias_manifest_find};
        // SAFETY: the root scan holds the global mutation lock. Build mode
        // owns the unpublished manifest, verification only reads it.
        unsafe {
            match mode {
                1 => paging_alias_manifest_add(page) == 0,
                2 => paging_alias_manifest_find(page).success == 1,
                _ => true,
            }
        }
    }

    fn owned(&self, page: u64) -> bool {
        // SAFETY: the active root supplies this validator and matching cookie.
        unsafe { (self.owner)(page, 2, self.owner_cookie) == 1 }
    }

    fn resolve(&self, page: u64) -> Option<&[u64; 512]> {
        // SAFETY: ownership was established before invoking this root's resolver.
        let address = unsafe { (self.resolver)(page, self.resolver_cookie) };
        if !canonical_page(address, self.width) {
            return None;
        }
        // SAFETY: a successful resolver gives a stable read-only page for the
        // locked walk. The aligned alias contains exactly 512 64-bit entries.
        Some(unsafe { &*(address as *const [u64; 512]) })
    }
}

/// # Safety
/// The caller owns the scan frame, holds the mutation lock and supplies a
/// validated immutable paging record and matching owner and resolver functions.
/// Resolved tables must remain readable for the duration of the scan.
#[cfg(target_os = "none")]
pub unsafe extern "sysv64" fn paging_alias_scan_table(addr: u64, page: u64, level: u32) -> u32 {
    if addr == 0 || addr & 7 != 0 {
        return BAD;
    }
    // SAFETY: caller supplied an exclusive, initialized AG_LOCAL_STATE frame.
    let state = unsafe { &mut *(addr as *mut Scan) };
    if state.info == 0 || state.info & 7 != 0 || state.owner == 0 || state.resolver == 0 {
        return BAD;
    }
    // SAFETY: root validation supplies the aligned paging record.
    let info = unsafe { &*(state.info as *const PagingInfo) };
    let tables = KernelTables {
        // SAFETY: the root descriptor specifies this exact resolver ABI.
        resolver: unsafe { core::mem::transmute(state.resolver) },
        resolver_cookie: state.resolver_cookie,
        // SAFETY: the descriptor also specifies the owner predicate ABI.
        owner: unsafe { core::mem::transmute(state.owner) },
        owner_cookie: state.owner_cookie,
        width: info.virtual_address_bits,
    };
    scan(state, info, &tables, page, level).err().unwrap_or(0)
}

/// # Safety
/// Caller owns the global lock and a checked descriptor with live callbacks.
#[cfg(target_os = "none")]
pub(super) unsafe fn walk_root(
    info: &PagingInfo, row: &super::records::PagingRootDescriptor,
    base: u64, end: u64, limit: u32, manifest: u64, tolerate: bool,
) -> Result<u32, u32> {
    let mut state = Scan {
        base, end, limit, manifest, tolerate: u32::from(tolerate),
        info: info as *const _ as u64, owner: row.table_owner_validator,
        owner_cookie: row.owner_cookie, resolver: row.table_resolver,
        resolver_cookie: row.resolver_cookie, ..Scan::default()
    };
    // SAFETY: the local frame retains both validated callbacks and the live snapshot.
    let status = unsafe {
        paging_alias_scan_table(&mut state as *mut _ as u64, info.root_physical, info.level_count)
    };
    if status == 0 { Ok(state.visits) } else { Err(status) }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fixture {
        root: [u64; 512],
        child: [u64; 512],
        denied: u32,
    }

    impl Tables for Fixture {
        fn record(&self, mode: u64, _: u64) -> bool {
            mode == 0 || self.denied != MANIFEST
        }

        fn owned(&self, _: u64) -> bool { self.denied != OWNER }

        fn resolve(&self, page: u64) -> Option<&[u64; 512]> {
            if self.denied == RESOLVER {
                return None;
            }
            match page {
                4096 => Some(&self.root),
                8192 => Some(&self.child),
                _ => None,
            }
        }
    }

    fn fixture() -> (Scan, PagingInfo, Fixture) {
        (
            Scan { base: 0x400000, end: 0x401000, limit: 8, ..Scan::default() },
            PagingInfo { physical_address_bits: 36, virtual_address_bits: 48,
                         flags: NXE | PAGE_1G, ..PagingInfo::default() },
            Fixture { root: [0; 512], child: [0; 512], denied: 0 },
        )
    }

    #[test]
    fn scan_every_leaf_size_and_allow_only_the_firmware_exception() {
        for (level, leaf) in [(1, 0x400081), (2, 0x401081), (3, 0x1081)] {
            let (mut state, info, mut tables) = fixture();
            tables.root[511] = leaf;
            assert_eq!(scan(&mut state, &info, &tables, 4096, level), Err(ALIAS));
            state.tolerate = 1;
            assert_eq!(scan(&mut state, &info, &tables, 4096, level), Ok(()));
            state.tolerate = 2;
            assert_eq!(scan(&mut state, &info, &tables, 4096, level), Err(ALIAS));
        }
    }

    #[test]
    fn repeated_sibling_is_valid_but_ancestor_and_exhaustion_fail() {
        let (mut state, info, mut tables) = fixture();
        tables.root[0] = 8193;
        tables.root[1] = 8193;
        tables.child[0] = 0x200081; // adjacent to requested interval
        assert_eq!(scan(&mut state, &info, &tables, 4096, 3), Ok(()));
        assert_eq!(state.visits, 3);
        tables.child[0] = 4097;
        assert_eq!(scan(&mut state, &info, &tables, 4096, 3), Err(BAD));
        state.limit = state.visits;
        assert_eq!(scan(&mut state, &info, &tables, 4096, 3), Err(BUDGET));
    }

    #[test]
    fn malformed_entries_are_rejected_even_when_aliases_are_tolerated() {
        let (mut state, mut info, mut tables) = fixture();
        info.flags = 0;
        state.tolerate = 1;
        for (level, leaf) in [(1, (1u64 << 63) | 1), (1, (1u64 << 36) | 1),
                              (2, 0x2081), (3, 0x81), (4, 0x81), (5, 1)] {
            tables.root[0] = leaf;
            assert_eq!(scan(&mut state, &info, &tables, 4096, level), Err(BAD));
        }
    }

    #[test]
    fn preserve_callback_failure_status_and_check_resolver_alignment() {
        let (mut state, info, mut tables) = fixture();
        state.manifest = 2;
        for denied in [MANIFEST, OWNER, RESOLVER] {
            tables.denied = denied;
            assert_eq!(scan(&mut state, &info, &tables, 4096, 4), Err(denied));
        }
        assert!(!canonical_page(0, 48));
        assert!(!canonical_page(4097, 48));
        assert!(!canonical_page(1 << 47, 48));
        assert!(canonical_page(1 << 47, 57));
        assert!(canonical_page(u64::MAX - 4095, 48));
    }
}
