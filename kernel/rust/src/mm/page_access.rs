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


const CAPACITY: u32 = 2;
const OVERFLOW: u32 = 3;
const NOT_MAPPED: u32 = 6;
const REQUIRED: u32 = 0x1f;

#[repr(C)]
#[derive(Default)]
struct Access {
    flags: u32,
    error: u32,
    count: u32,
    capacity: u32,
    mappings: u64,
    generation: u64,
    width: u32,
    reserved: u32,
}

#[repr(C)]
#[derive(Default, Clone, Copy)]
struct Mapping {
    virt: u64,
    phys: u64,
    pages: u64,
    owner: u32,
    flags: u32,
}

const _: () = {
    assert!(size_of::<Access>() == 40);
    assert!(size_of::<Mapping>() == 32);
};

/// # Safety
/// Supply unpublished, disjoint writable header and mapping storage and a
/// readable allocator header. Keep the table resident until retirement.
#[no_mangle]
pub unsafe extern "sysv64" fn page_access_init(
    addr: u64, mappings: u64, capacity: u32, allocator: u64, width: u32,
) -> u32 {
    if !fits::<Access>(addr, 1) {
        return 0;
    }
    let header = addr as *mut Access;
    let width = if width == 0 { 48 } else { width };
    if matches!(width, 48 | 57) && (1..=256).contains(&capacity)
        && fits::<Mapping>(mappings, capacity) && fits::<Allocator>(allocator, 1)
    {
        // SAFETY: the aligned allocator record is live throughout initialization.
        let a = unsafe { &*(allocator as *const Allocator) };
        if a.flags == 1 && a.generation != 0 {
            // SAFETY: checked capacity and alignment. Caller owns both buffers.
            unsafe {
                (mappings as *mut Mapping).write_bytes(0, capacity as usize);
                header.write(Access {
                    flags: 1, mappings, capacity, generation: a.generation, width,
                    ..Access::default()
                });
            }
            return 1;
        }
    }
    // SAFETY: only the two status fields of the writable header are initialized.
    unsafe {
        (*header).flags = 0;
        (*header).error = INPUT;
    }
    0
}

fn canonical(start: u64, end: u64, width: u32) -> bool {
    // Exclusive end may fall exactly at the start of the canonical hole.
    let half = match width {
        48 => 1u64 << 47,
        57 => 1u64 << 56,
        _ => return false,
    };
    start < end && (end <= half || start >= half.wrapping_neg())
}

impl Mapping {
    fn ends(self, width: u32) -> Result<(u64, u64), u32> {
        if self.pages == 0 || self.owner == 0 || (self.virt | self.phys) & (PAGE - 1) != 0 {
            return Err(INPUT);
        }
        let len = self.pages.checked_mul(PAGE).ok_or(OVERFLOW)?;
        let ve = self.virt.checked_add(len).ok_or(OVERFLOW)?;
        let pe = self.phys.checked_add(len).ok_or(OVERFLOW)?;
        if !canonical(self.virt, ve, width) {
            return Err(INPUT);
        }
        Ok((ve, pe))
    }
}

impl Access {
    fn layout(&self) -> Result<(), u32> {
        if !(1..=256).contains(&self.capacity) || self.count > self.capacity
            || self.mappings == 0 || self.mappings & 7 != 0
        {
            return Err(LEDGER);
        }
        if !fits::<Mapping>(self.mappings, self.capacity) {
            return Err(OVERFLOW);
        }
        Ok(())
    }

    unsafe fn apply(&mut self, allocator: u64, request: Mapping, register: bool) -> Result<(), u32> {
        if self.flags != 1 {
            return Err(INPUT);
        }
        if !matches!(self.width, 48 | 57) || self.reserved != 0 {
            return Err(LEDGER);
        }
        if !fits::<Allocator>(allocator, 1) {
            return Err(INPUT);
        }
        // SAFETY: supplied allocator header is readable and stable.
        let a = unsafe { &*(allocator as *const Allocator) };
        if a.flags != 1 || request.owner == 0 || request.pages == 0 || request.phys & (PAGE - 1) != 0 {
            return Err(INPUT);
        }
        let (ve, pe) = if register {
            request.ends(self.width)?
        } else {
            let len = request.pages.checked_mul(PAGE).ok_or(OVERFLOW)?;
            let pe = request.phys.checked_add(len).ok_or(OVERFLOW)?;
            if a.generation == 0 {
                return Err(LEDGER);
            }
            if self.generation != a.generation {
                return Err(NOT_MAPPED);
            }
            (0, pe)
        };
        // SAFETY: caller serializes mutations and keeps both ledgers resident.
        unsafe { a.check(request.phys, pe, Some(request.owner))? };
        self.layout()?;
        if self.generation != a.generation {
            // Only a verified registration may refresh stale windows.
            self.count = 0;
            self.generation = a.generation;
        }
        // SAFETY: initialized table is exclusive, bounded and disjoint from the header.
        let rows = unsafe {
            core::slice::from_raw_parts_mut(self.mappings as *mut Mapping, self.capacity as usize)
        };
        let mut previous = 0;
        let mut position = self.count as usize;
        let mut existing = false;
        let mut destination = None;
        for (i, row) in rows.iter().take(self.count as usize).enumerate() {
            let (vend, pend) = row.ends(self.width).map_err(|_| LEDGER)?;
            if row.flags != REQUIRED || row.virt < previous {
                return Err(LEDGER);
            }
            previous = vend;
            let physical_overlap = request.phys < pend && row.phys < pe;
            if register {
                if row.virt == request.virt && row.phys == request.phys {
                    if row.pages != request.pages {
                        return Err(INPUT);
                    }
                    if row.owner != request.owner {
                        return Err(OWNER_MISMATCH);
                    }
                    existing = true;
                } else if physical_overlap || (request.virt < vend && row.virt < ve) {
                    return Err(INPUT);
                }
                if row.virt >= request.virt {
                    position = position.min(i);
                }
            } else if physical_overlap {
                if request.phys < row.phys || pe > pend {
                    return Err(LEDGER);
                }
                if row.owner != request.owner {
                    record_mismatch(request.owner, row.owner, i as u32);
                    return Err(OWNER_MISMATCH);
                }
                if destination.is_some() {
                    return Err(LEDGER);
                }
                destination = row.virt.checked_add(request.phys - row.phys);
            }
        }
        if register {
            if existing {
                return Ok(());
            }
            if self.count == self.capacity {
                return Err(CAPACITY);
            }
            // Swap through the insertion suffix, including the unused final slot.
            let mut carry = request;
            for row in rows.iter_mut().take(self.count as usize + 1).skip(position) {
                core::mem::swap(&mut carry, row);
            }
            self.count += 1;
        } else {
            let addr = destination.filter(|v| *v != 0).ok_or(NOT_MAPPED)?;
            // SAFETY: exactly one trusted, writable WB window covers the full
            // owned interval. Its checked virtual span bounds this subrange.
            unsafe { (addr as *mut u8).write_bytes(0, (pe - request.phys) as usize) };
        }
        Ok(())
    }
}

#[cfg(target_os = "none")]
fn record_mismatch(expected: u32, actual: u32, index: u32) {
    extern "sysv64" {
        static mut ap_trampoline_resources_init_debug_zero_expected: u32;
        static mut ap_trampoline_resources_init_debug_zero_actual: u32;
        static mut ap_trampoline_resources_init_debug_zero_index: u32;
    }
    // SAFETY: serialized AP initialization owns the three diagnostic words.
    unsafe {
        // Direct RIP-relative stores keep external data out of the flat image's GOT.
        core::arch::asm!(
            "mov [rip + {want}], {expected:e}",
            "mov [rip + {got}], {actual:e}",
            "mov [rip + {slot}], {index:e}",
            want = sym ap_trampoline_resources_init_debug_zero_expected,
            got = sym ap_trampoline_resources_init_debug_zero_actual,
            slot = sym ap_trampoline_resources_init_debug_zero_index,
            expected = in(reg) expected,
            actual = in(reg) actual,
            index = in(reg) index,
            options(nostack, preserves_flags),
        );
    }
}

#[cfg(not(target_os = "none"))]
fn record_mismatch(_: u32, _: u32, _: u32) {}

unsafe fn access(addr: u64, allocator: u64, request: Mapping, register: bool) -> u32 {
    if !fits::<Access>(addr, 1) {
        return 0;
    }
    // SAFETY: caller exclusively owns the initialized, aligned registry.
    let header = unsafe { &mut *(addr as *mut Access) };
    // SAFETY: both entry points require stable ledger and verified window storage.
    let result = unsafe { header.apply(allocator, request, register) };
    header.error = result.err().unwrap_or(0);
    u32::from(result.is_ok())
}

/// # Safety
/// Caller provides an exclusive registry and a stable allocator. The window
/// must already be verified as writable supervisor NX write-back RAM, disjoint
/// from the registry and allocator, and remain so while the generation is live.
#[no_mangle]
pub unsafe extern "sysv64" fn page_access_register_verified(
    addr: u64, allocator: u64, virt: u64, phys: u64, pages: u64, owner: u32,
) -> u32 {
    let request = Mapping { virt, phys, pages, owner, flags: REQUIRED };
    // SAFETY: the trusted paging caller supplies the verified mapping.
    unsafe { access(addr, allocator, request, true) }
}

/// # Safety
/// Caller serializes allocator and registry mutations, keeps all registered
/// windows live for their generation and owns the target bytes exclusively.
#[no_mangle]
pub unsafe extern "sysv64" fn page_access_zero_owned(
    addr: u64, allocator: u64, phys: u64, pages: u64, owner: u32,
) -> u32 {
    let request = Mapping { phys, pages, owner, ..Mapping::default() };
    // SAFETY: caller upholds registry and destination lifetime requirements.
    unsafe { access(addr, allocator, request, false) }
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

    #[repr(align(4096))]
    struct Buffer([u8; 8192]);

    #[test]
    fn zero_only_the_verified_subrange_and_invalidate_on_generation_change() {
        let mut memory = Buffer([0x55; 8192]);
        let base = memory.0.as_mut_ptr() as u64;
        let mut a = fixture(&[FREE], &[OWNED]);
        let allocator = &mut a as *mut Allocator as u64;
        let mut registry = Access::default();
        let addr = &mut registry as *mut Access as u64;
        let mut mappings = [Mapping::default(); 2];
        let table = mappings.as_mut_ptr() as u64;
        // SAFETY: fixture holds disjoint resident records and aligned writable pages.
        unsafe {
            assert_eq!(page_access_init(addr, table, 2, allocator, 0), 1);
            assert_eq!(registry.width, 48);
            assert_eq!(page_access_zero_owned(addr, allocator, PAGE, 1, 77), 0);
            assert_eq!(registry.error, NOT_MAPPED);
            assert_eq!(page_access_register_verified(addr, allocator, base, PAGE, 2, 77), 1);
            assert_eq!(page_access_zero_owned(addr, allocator, 2 * PAGE, 1, 77), 1);
            assert!(memory.0.iter().take(4096).all(|&b| b == 0x55));
            assert!(memory.0.iter().skip(4096).all(|&b| b == 0));
            a.generation += 1;
            assert_eq!(page_access_zero_owned(addr, allocator, PAGE, 1, 77), 0);
            assert_eq!(registry.error, NOT_MAPPED);
            assert!(memory.0.iter().take(4096).all(|&b| b == 0x55));
            assert_eq!(page_access_register_verified(addr, allocator, base, PAGE, 1, 77), 1);
            assert_eq!(registry.count, 1);
            assert_eq!(registry.generation, a.generation);
            assert_eq!(page_access_zero_owned(addr, allocator, 2 * PAGE, 1, 77), 0);
            assert_eq!(registry.error, NOT_MAPPED);
        }
    }

    #[test]
    fn sorted_registration_rejects_aliases_and_validates_past_an_exact_match() {
        let mut memory = Buffer([0x55; 8192]);
        let base = memory.0.as_mut_ptr() as u64;
        let a = fixture(&[FREE], &[OWNED]);
        let allocator = &a as *const Allocator as u64;
        let mut registry = Access::default();
        let addr = &mut registry as *mut Access as u64;
        let mut mappings = [Mapping::default(); 2];
        let table = mappings.as_mut_ptr() as u64;
        // SAFETY: all candidate windows lie in the fixture's writable buffer.
        unsafe {
            assert_eq!(page_access_init(addr, table, 2, allocator, 56), 0);
            assert_eq!(registry.error, INPUT);
            assert_eq!(page_access_init(addr, table, 2, allocator, 57), 1);
            let register = |v, p| page_access_register_verified(addr, allocator, v, p, 1, 77);
            assert_eq!(register(base + PAGE, 2 * PAGE), 1);
            assert_eq!(register(base, 2 * PAGE), 0);
            assert_eq!(register(base + PAGE, PAGE), 0);
            assert_eq!(register(base, PAGE), 1);
            assert_eq!(register(base, PAGE), 1);
            assert_eq!(registry.count, 2);
            let [first, second] = &mut mappings;
            assert_eq!(first.virt, base);
            assert_eq!(second.virt, base + PAGE);
            second.flags = 0;
            assert_eq!(register(base, PAGE), 0);
            assert_eq!(registry.error, LEDGER);
            assert_eq!(page_access_zero_owned(addr, allocator, PAGE, 1, 77), 0);
            assert_eq!(registry.error, LEDGER);
            assert!(memory.0.iter().all(|&b| b == 0x55));
        }
    }

    #[test]
    fn windows_cannot_cross_the_canonical_hole() {
        for width in [48, 57] {
            let half = 1u64 << (width - 1);
            assert!(canonical(half - PAGE, half, width));
            assert!(!canonical(half - PAGE, half + PAGE, width));
            assert!(!canonical(PAGE, half.wrapping_neg() + PAGE, width));
            assert!(canonical(half.wrapping_neg(), half.wrapping_neg() + PAGE, width));
        }
    }
}
