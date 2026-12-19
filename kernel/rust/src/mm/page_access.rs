//! Read-only allocator ledger checks for verified page access and release recovery.
//! Callers serialize allocator changes and recheck generation before use.

use core::mem::size_of;

const INPUT: u32 = 1;
const NOT_OWNED: u32 = 4;
const OWNER_MISMATCH: u32 = 5;
const LEDGER: u32 = 7;
const NOT_FREE: u32 = 8;
const PAGE: u64 = 4096;

#[repr(C)]
#[derive(Default)]
struct Allocator {
    flags: u32,
    last_error: u32,
    free_count: u32,
    free_capacity: u32,
    owner_count: u32,
    owner_capacity: u32,
    total_pages: u64,
    free_pages: u64,
    owned_pages: u64,
    free: u64,
    owners: u64,
    generation: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Range {
    base: u64,
    pages: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Owner {
    range: Range,
    id: u32,
    flags: u32,
}

const _: () = {
    assert!(size_of::<Allocator>() == 72);
    assert!(size_of::<Range>() == 16);
    assert!(size_of::<Owner>() == 24);
};

impl Range {
    fn end(self) -> Result<u64, u32> {
        if self.pages == 0 || self.base & (PAGE - 1) != 0 {
            return Err(LEDGER);
        }
        self.base.checked_add(self.pages.checked_mul(PAGE).ok_or(LEDGER)?).ok_or(LEDGER)
    }
}

fn fits<T>(addr: u64, capacity: u32) -> bool {
    addr != 0 && addr & 7 == 0
        && addr.checked_add(u64::from(capacity) * size_of::<T>() as u64).is_some()
}

impl Allocator {
    fn owners_valid(&self) -> bool {
        self.owner_count <= self.owner_capacity && self.owner_capacity <= 256
            && fits::<Owner>(self.owners, self.owner_capacity)
    }

    fn totals_valid(&self) -> bool {
        self.free_pages.checked_add(self.owned_pages) == Some(self.total_pages)
    }

    unsafe fn check(&self, start: u64, end: u64, owner: Option<u32>) -> Result<(), u32> {
        if self.flags != 1 || self.generation == 0 {
            return Err(LEDGER);
        }
        if let Some(id) = owner {
            // Ownership also covers a partial last page (e.g. a byte buffer).
            if start & (PAGE - 1) != 0 || end <= start || id == 0 {
                return Err(INPUT);
            }
            if !self.owners_valid() || !self.totals_valid() {
                return Err(LEDGER);
            }
        }
        if self.free_count > self.free_capacity || self.free_capacity > 1024
            || !fits::<Range>(self.free, self.free_capacity)
        {
            return Err(LEDGER);
        }
        // SAFETY: allocator supplies a resident initialized prefix, bounded above.
        let free = unsafe {
            core::slice::from_raw_parts(self.free as *const Range, self.free_count as usize)
        };
        let mut found_free = false;
        let mut sum = 0u64;
        let mut previous = None;
        for row in free {
            let limit = row.end()?;
            // Adjacent free rows should already have been coalesced.
            if previous.is_some_and(|last| row.base <= last) {
                return Err(LEDGER);
            }
            previous = Some(limit);
            sum = sum.checked_add(row.pages).ok_or(LEDGER)?;
            if row.base < end && start < limit {
                if owner.is_some() || start < row.base || end > limit {
                    return Err(LEDGER);
                }
                found_free = true;
            }
        }
        if sum != self.free_pages {
            return Err(LEDGER);
        }
        if owner.is_none() {
            // Preserve release recovery's NOT_FREE precedence over owner errors.
            if !found_free {
                return Err(NOT_FREE);
            }
            if !self.owners_valid() {
                return Err(LEDGER);
            }
        }
        // SAFETY: both paths checked the owner table layout. The caller keeps
        // the initialized prefix stable until the predicate returns.
        let owners = unsafe {
            core::slice::from_raw_parts(self.owners as *const Owner, self.owner_count as usize)
        };
        let mut found_owner = false;
        let mut last = 0;
        sum = 0;
        for row in owners {
            let range = row.range;
            let limit = range.end()?;
            if row.id == 0 || row.flags != 1 || (owner.is_none() && range.base < last) {
                return Err(LEDGER);
            }
            last = limit;
            sum = sum.checked_add(range.pages).ok_or(LEDGER)?;
            if range.base < end && start < limit {
                let Some(id) = owner else { return Err(LEDGER) };
                if start < range.base || end > limit {
                    return Err(NOT_OWNED);
                }
                if found_owner {
                    return Err(LEDGER);
                }
                if id != row.id {
                    return Err(OWNER_MISMATCH);
                }
                found_owner = true;
            }
        }
        if sum != self.owned_pages || !self.totals_valid() {
            return Err(LEDGER);
        }
        if owner.is_some() && !found_owner {
            return Err(NOT_OWNED);
        }
        Ok(())
    }
}

/// # Safety
/// The allocator and both ledger prefixes must be readable and stable.
#[no_mangle]
pub unsafe extern "sysv64" fn page_access_owner_contains(
    allocator: u64, start: u64, end: u64, owner: u32,
) -> u32 {
    if !fits::<Allocator>(allocator, 1) {
        return LEDGER;
    }
    // SAFETY: checked header layout and caller guarantees stable ledger storage.
    unsafe { (&*(allocator as *const Allocator)).check(start, end, Some(owner)) }.err().unwrap_or(0)
}

/// # Safety
/// The allocator and both ledger prefixes must be readable and stable.
#[no_mangle]
pub unsafe extern "sysv64" fn page_access_free_contains(
    allocator: u64, start: u64, end: u64,
) -> u32 {
    if !fits::<Allocator>(allocator, 1) {
        return LEDGER;
    }
    if (start | end) & (PAGE - 1) != 0 || end <= start {
        return INPUT;
    }
    // SAFETY: checked header layout and caller guarantees stable ledger storage.
    unsafe { (&*(allocator as *const Allocator)).check(start, end, None) }.err().unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(free: &[Range], owners: &[Owner]) -> Allocator {
        let free_pages = free.iter().map(|r| r.pages).sum::<u64>();
        let owned_pages = owners.iter().map(|r| r.range.pages).sum::<u64>();
        Allocator {
            flags: 1, generation: 1,
            free_count: free.len() as u32, free_capacity: free.len() as u32,
            owner_count: owners.len() as u32, owner_capacity: owners.len() as u32,
            free: free.as_ptr() as u64, owners: owners.as_ptr() as u64,
            free_pages, owned_pages, total_pages: free_pages + owned_pages,
            ..Allocator::default()
        }
    }

    const OWNED: Owner = Owner {
        range: Range { base: PAGE, pages: 2 }, id: 77, flags: 1,
    };
    const FREE: Range = Range { base: 3 * PAGE, pages: 2 };

    #[test]
    fn exclusive_end_and_partial_page_rules() {
        let a = fixture(&[FREE], &[OWNED]);
        let ptr = &a as *const Allocator as u64;
        // SAFETY: the fixture's constant backing arrays live throughout the calls.
        unsafe {
            assert_eq!(page_access_owner_contains(ptr, PAGE, 3 * PAGE, 77), 0);
            assert_eq!(page_access_owner_contains(ptr, PAGE, PAGE + 1, 77), 0);
            assert_eq!(page_access_owner_contains(ptr, PAGE, PAGE + 1, 78), OWNER_MISMATCH);
            assert_eq!(page_access_owner_contains(ptr, PAGE, 3 * PAGE + 1, 77), LEDGER);
            assert_eq!(page_access_free_contains(ptr, PAGE, 3 * PAGE), NOT_FREE);
            assert_eq!(page_access_free_contains(ptr, 3 * PAGE, 5 * PAGE), 0);
            assert_eq!(page_access_free_contains(ptr, 3 * PAGE, 5 * PAGE - 1), INPUT);
            assert_eq!(page_access_free_contains(ptr, 2 * PAGE, 4 * PAGE), LEDGER);
        }
    }

    #[test]
    fn malformed_ledgers_never_prove_ownership_or_recovery() {
        let duplicates = fixture(&[FREE], &[OWNED, OWNED]);
        let adjacent = fixture(&[FREE, Range { base: 5 * PAGE, pages: 1 }], &[OWNED]);
        let mut bad = fixture(&[FREE], &[OWNED]);
        // SAFETY: constant arrays are resident. Invalid capacities and wrapping
        // addresses must be rejected before reading the corresponding rows.
        unsafe {
            assert_eq!(duplicates.check(PAGE, 2 * PAGE, Some(77)), Err(LEDGER));
            assert_eq!(duplicates.check(3 * PAGE, 4 * PAGE, None), Err(LEDGER));
            assert_eq!(adjacent.check(3 * PAGE, 4 * PAGE, None), Err(LEDGER));
            bad.total_pages += 1;
            assert_eq!(bad.check(PAGE, 2 * PAGE, Some(77)), Err(LEDGER));
            bad.total_pages -= 1;
            bad.owner_capacity = 257;
            assert_eq!(bad.check(PAGE, 2 * PAGE, Some(77)), Err(LEDGER));
            bad.owner_capacity = 1;
            bad.owners = u64::MAX - 7;
            assert_eq!(bad.check(3 * PAGE, 4 * PAGE, None), Err(LEDGER));
            assert_eq!(bad.check(PAGE, 2 * PAGE, None), Err(NOT_FREE));
        }
        assert_eq!(Range { base: PAGE, pages: 1 << 52 }.end(), Err(LEDGER));
        assert_eq!(Range { base: u64::MAX - 4095, pages: 1 }.end(), Err(LEDGER));
    }
}
