//! Paging-space initialization and mapping-ledger validation (ported from
//! `paging_space_init` and `paging_space_validate_ledger` in
//! `kernel/mm/paging_space.asm`).
//!
//! A paging space describes one inactive, kernel-owned root and a bounded
//! ledger of verified 4-KiB mappings in it: sorted, non-overlapping, canonical,
//! page-aligned and inside the physical width. Both exports are naked shims
//! that preserve every register except RAX, as the NASM did for its callers.

use core::mem::size_of;

use super::records::{PagingInfo, PagingSpaceContext, PagingSpaceInfo, PagingSpaceMapping, PAGING_FLAG_VALID, PAGING_SPACE_FLAG_TLB_FLUSH_REQUIRED, PAGING_SPACE_FLAG_VALID};
use super::space_checks::{ranges_disjoint, ERROR_ACTIVE_ROOT, ERROR_CONTEXT, ERROR_NONE, ERROR_OWNER, SPACE_CONTEXT_VALID};

pub const ERROR_INPUT: u32 = 26;
pub const ERROR_IF_ENABLED: u32 = 29;
pub const ERROR_LOCKED: u32 = 30;
pub const ERROR_LEDGER: u32 = 38;

pub const MAX_MAPPINGS: u32 = 256;
pub const MAX_PAGES_PER_MAP: u64 = 65536;
pub const MAP_MASK: u32 = 0x7;
pub const MAP_FLAG_VALID: u32 = 1 << 0;

const PAGING_FLAG_NXE: u32 = 1 << 1;
const PAGING_FLAG_LA57: u32 = 1 << 2;
const PAGING_FLAG_PAGE_1G: u32 = 1 << 6;
const PAGE_OWNER_PAGE_TABLE: u32 = 2;
const INFO_SIZE: u64 = size_of::<PagingInfo>() as u64;
const SPACE_INFO_SIZE: u64 = size_of::<PagingSpaceInfo>() as u64;
const SPACE_CONTEXT_SIZE: u64 = size_of::<PagingSpaceContext>() as u64;
const MAPPING_SIZE: u64 = size_of::<PagingSpaceMapping>() as u64;

/// `paging_space_canonical_range`: `[start, start + length)` is nonempty,
/// does not overflow, is canonical at `bits` (48 or 57) and does not cross
/// the canonical hole.
pub fn canonical_range(start: u64, length: u64, bits: u32) -> bool {
    if length == 0 || !matches!(bits, 48 | 57) {
        return false;
    }
    let Some(last) = start.checked_add(length - 1) else { return false };
    let unused = 64 - bits;
    let canonical = |a: u64| (((a << unused) as i64) >> unused) as u64 == a;
    canonical(start) && canonical(last) && (start >> (bits - 1)) & 1 == (last >> (bits - 1)) & 1
}

fn overlaps(a: (u64, u64), b: (u64, u64)) -> bool {
    a.0 < b.1 && b.0 < a.1
}

/// Validate the mapping ledger of the space at `info`; returns zero or
/// `PAGING_SPACE_ERROR_LEDGER`.
///
/// # Safety
/// `info` names a readable `PAGING_SPACE_INFO`; `context`, once validated,
/// names a readable context; the ledger is readable for its capacity.
pub unsafe fn validate_ledger(info: u64, context: u64) -> u32 {
    // SAFETY: caller contract.
    let space: PagingSpaceInfo = unsafe { core::ptr::read_unaligned(info as *const PagingSpaceInfo) };
    let (count, capacity) = (space.mapping_count, space.mapping_capacity);
    if count > capacity || count > MAX_MAPPINGS || capacity == 0 || capacity > MAX_MAPPINGS {
        return ERROR_LEDGER;
    }
    if context == 0 || context & 7 != 0 || context.checked_add(SPACE_CONTEXT_SIZE).is_none() {
        return ERROR_LEDGER;
    }
    let rows = space.mappings_pointer;
    let length = u64::from(capacity) * MAPPING_SIZE;
    if rows == 0 || rows & 7 != 0 || rows.checked_add(length).is_none() {
        return ERROR_LEDGER;
    }
    let bits = match space.level_count {
        4 => 48,
        5 => 57,
        _ => return ERROR_LEDGER,
    };
    // SAFETY: the aligned context.
    let c: PagingSpaceContext = unsafe { core::ptr::read(context as *const PagingSpaceContext) };
    if !canonical_range(rows, length, bits)
        || !ranges_disjoint(info, SPACE_INFO_SIZE, rows, length)
        || !ranges_disjoint(context, SPACE_CONTEXT_SIZE, rows, length)
        || c.target_paging_info == 0
        || !ranges_disjoint(c.target_paging_info, INFO_SIZE, rows, length)
        || c.active_paging_info == 0
        || !ranges_disjoint(c.active_paging_info, INFO_SIZE, rows, length)
    {
        return ERROR_LEDGER;
    }
    let mut next_free = 0u64;
    for index in 0..u64::from(count) {
        // SAFETY: index < count <= capacity readable rows.
        let row: PagingSpaceMapping = unsafe { core::ptr::read((rows + index * MAPPING_SIZE) as *const PagingSpaceMapping) };
        let pages = row.page_count;
        if pages == 0
            || pages > MAX_PAGES_PER_MAP
            || row.virtual_base & 0xFFF != 0
            || row.physical_base & 0xFFF != 0
            || row.owner_id == 0
            || row.map_flags > MAP_MASK
            || row.flags != MAP_FLAG_VALID
            || row.reserved != 0
        {
            return ERROR_LEDGER;
        }
        let bytes = pages << 12;
        let Some(va_end) = row.virtual_base.checked_add(bytes) else { return ERROR_LEDGER };
        let Some(pa_end) = row.physical_base.checked_add(bytes) else { return ERROR_LEDGER };
        let physical_bits = space.physical_address_bits;
        if !(32..=52).contains(&physical_bits)
            || (pa_end - 1) >> physical_bits != 0
            || !canonical_range(row.virtual_base, bytes, bits)
            || row.virtual_base < next_free
        {
            return ERROR_LEDGER;
        }
        next_free = va_end;
    }
    ERROR_NONE
}

/// Services `init` needs from the running kernel.
pub trait InitPlatform {
    fn lock_address(&self) -> u64;
    /// `paging_space_check_active_snapshot`.
    fn check_snapshot(&mut self, info: u64) -> u32;
    fn interrupts_enabled(&self) -> bool;
    fn owner_valid(&mut self, validator: u64, physical: u64, owner: u32, cookie: u64) -> bool;
    fn lock_try_acquire(&mut self) -> bool;
    /// Store zero to the global mutation lock word (the NASM released it so).
    fn lock_clear(&mut self);
}

/// Initialize the space record at `info` with an empty ledger of `capacity`
/// rows at `rows`; returns a `PAGING_SPACE_ERROR_*`.
///
/// # Safety
/// Non-null, aligned pointers name a writable space record, writable ledger
/// storage and a readable context whose paging pointers, once validated, are
/// readable.
pub unsafe fn init(p: &mut impl InitPlatform, info: u64, rows: u64, capacity: u32, context: u64) -> u32 {
    let aligned = |a: u64| a != 0 && a & 7 == 0;
    if !aligned(info)
        || !aligned(rows)
        || !aligned(context)
        || info.checked_add(SPACE_INFO_SIZE).is_none()
        || context.checked_add(SPACE_CONTEXT_SIZE).is_none()
    {
        return ERROR_INPUT;
    }
    // SAFETY: forwarded caller contract.
    match unsafe { checks(p, info, rows, capacity, context) } {
        Ok(()) => ERROR_NONE,
        Err((status, record)) => {
            if record {
                let space = info as *mut PagingSpaceInfo;
                // SAFETY: the caller-owned space record.
                unsafe {
                    (*space).flags = 0;
                    (*space).last_error = status;
                }
            }
            status
        }
    }
}

unsafe fn checks(p: &mut impl InitPlatform, info: u64, rows: u64, capacity: u32, context: u64) -> Result<(), (u32, bool)> {
    let fail = |status| Err((status, true));
    if !ranges_disjoint(info, SPACE_INFO_SIZE, context, SPACE_CONTEXT_SIZE) {
        return fail(ERROR_CONTEXT);
    }
    // SAFETY: the aligned context.
    let c: PagingSpaceContext = unsafe { core::ptr::read(context as *const PagingSpaceContext) };
    if c.flags != SPACE_CONTEXT_VALID || c.reserved != 0 || capacity == 0 || capacity > MAX_MAPPINGS {
        return fail(ERROR_CONTEXT);
    }
    let Some(rows_end) = (u64::from(capacity) * MAPPING_SIZE).checked_add(rows) else { return fail(ERROR_CONTEXT) };
    let storage = (rows, rows_end);
    if overlaps(storage, (info, info + SPACE_INFO_SIZE)) || overlaps(storage, (context, context + SPACE_CONTEXT_SIZE)) {
        return fail(ERROR_CONTEXT);
    }
    let record_ok = |a: u64| a != 0 && a & 7 == 0 && a.checked_add(INFO_SIZE).is_some();
    let target_address = c.target_paging_info;
    if !record_ok(target_address)
        || !ranges_disjoint(info, SPACE_INFO_SIZE, target_address, INFO_SIZE)
        || !ranges_disjoint(context, SPACE_CONTEXT_SIZE, target_address, INFO_SIZE)
        || overlaps(storage, (target_address, target_address + INFO_SIZE))
    {
        return fail(ERROR_CONTEXT);
    }
    // SAFETY: the validated target paging record.
    let target: PagingInfo = unsafe { core::ptr::read(target_address as *const PagingInfo) };
    let bits = target.physical_address_bits;
    if target.flags & PAGING_FLAG_VALID == 0
        || target.reserved != 0
        || target.root_physical & 0xFFF != 0
        || !(32..=52).contains(&bits)
        || target.root_physical >= 1u64 << bits
    {
        return fail(ERROR_CONTEXT);
    }
    let space = info as *mut PagingSpaceInfo;
    // SAFETY: the disjoint, caller-owned space record.
    unsafe {
        (*space).root_physical = target.root_physical;
        (*space).level_count = target.level_count;
    }
    let active_address = c.active_paging_info;
    if !record_ok(active_address)
        || !ranges_disjoint(info, SPACE_INFO_SIZE, active_address, INFO_SIZE)
        || !ranges_disjoint(context, SPACE_CONTEXT_SIZE, active_address, INFO_SIZE)
        || !ranges_disjoint(target_address, INFO_SIZE, active_address, INFO_SIZE)
        || overlaps(storage, (active_address, active_address + INFO_SIZE))
    {
        return fail(ERROR_CONTEXT);
    }
    // SAFETY: the validated active paging record.
    let active: PagingInfo = unsafe { core::ptr::read(active_address as *const PagingInfo) };
    if target.level_count != active.level_count
        || target.virtual_address_bits != active.virtual_address_bits
        || target.physical_address_bits != active.physical_address_bits
        || (target.flags ^ active.flags) & (PAGING_FLAG_NXE | PAGING_FLAG_LA57 | PAGING_FLAG_PAGE_1G) != 0
        || !canonical_range(rows, rows_end - rows, active.virtual_address_bits)
        || c.table_resolver == 0
        || c.table_owner_validator == 0
        || c.target_validator == 0
        || c.serialization_lock != p.lock_address()
    {
        return fail(ERROR_CONTEXT);
    }
    if target.root_physical == active.root_physical {
        return fail(ERROR_ACTIVE_ROOT);
    }
    if p.check_snapshot(active_address) != 0 || target.cr0 != active.cr0 || target.cr4 != active.cr4 || target.efer != active.efer {
        return fail(ERROR_CONTEXT);
    }
    if p.interrupts_enabled() {
        return Err((ERROR_IF_ENABLED, false));
    }
    if !p.owner_valid(c.table_owner_validator, target.root_physical, PAGE_OWNER_PAGE_TABLE, c.table_owner_cookie) {
        return fail(ERROR_OWNER);
    }
    if p.check_snapshot(active_address) != 0 {
        return fail(ERROR_CONTEXT);
    }
    if p.interrupts_enabled() {
        return Err((ERROR_IF_ENABLED, false));
    }
    if !p.lock_try_acquire() {
        return Err((ERROR_LOCKED, false));
    }
    // SAFETY: the private ledger storage and the space record.
    unsafe {
        let ledger = rows as *mut PagingSpaceMapping;
        for row in 0..capacity as usize {
            ledger.add(row).write(PagingSpaceMapping::default());
        }
        (*space).mappings_pointer = rows;
        (*space).mapping_capacity = capacity;
        (*space).mapping_count = 0;
        (*space).pcid = 0;
        (*space).generation = 1;
        (*space).activation_generation = 0;
        (*space).table_page_release_failures = 0;
        (*space).physical_address_bits = bits;
        (*space).last_error = ERROR_NONE;
        (*space).flags = PAGING_SPACE_FLAG_VALID | PAGING_SPACE_FLAG_TLB_FLUSH_REQUIRED;
    }
    p.lock_clear();
    Ok(())
}

#[cfg(not(test))]
mod kernel {
    use core::arch::naked_asm;

    use super::InitPlatform;

    extern "sysv64" {
        static paging_global_mutation_lock: u64;
        fn paging_global_lock_try_acquire() -> u32;
        fn paging_space_check_active_snapshot(info: u64) -> u32;
    }

    type Validator = unsafe extern "sysv64" fn(u64, u32, u64) -> u32;

    struct Kernel;

    impl InitPlatform for Kernel {
        fn lock_address(&self) -> u64 {
            let address: u64;
            // SAFETY: computes a RIP-relative address; no memory access.
            unsafe {
                core::arch::asm!("lea {}, [rip + {}]", out(reg) address, sym paging_global_mutation_lock,
                    options(nomem, nostack, preserves_flags));
            }
            address
        }
        fn check_snapshot(&mut self, info: u64) -> u32 {
            // SAFETY: a validated, aligned paging record.
            unsafe { paging_space_check_active_snapshot(info) }
        }
        fn interrupts_enabled(&self) -> bool {
            let flags: u64;
            // SAFETY: reads RFLAGS only.
            unsafe { core::arch::asm!("pushfq", "pop {}", out(reg) flags, options(preserves_flags)) };
            flags & (1 << 9) != 0
        }
        fn owner_valid(&mut self, validator: u64, physical: u64, owner: u32, cookie: u64) -> bool {
            // SAFETY: a nonzero validator with the documented ABI.
            unsafe { core::mem::transmute::<u64, Validator>(validator)(physical, owner, cookie) == 1 }
        }
        fn lock_try_acquire(&mut self) -> bool {
            // SAFETY: the global paging lock's ABI.
            unsafe { paging_global_lock_try_acquire() != 0 }
        }
        fn lock_clear(&mut self) {
            let lock = self.lock_address() as *mut u64;
            // SAFETY: the global mutation lock word, owned by this CPU.
            unsafe { core::ptr::write_volatile(lock, 0) };
        }
    }

    unsafe extern "sysv64" fn init_body(info: u64, rows: u64, capacity: u32, context: u64) -> u32 {
        // SAFETY: forwarded caller contract.
        unsafe { super::init(&mut Kernel, info, rows, capacity, context) }
    }

    unsafe extern "sysv64" fn validate_ledger_body(info: u64, context: u64) -> u32 {
        // SAFETY: forwarded caller contract.
        unsafe { super::validate_ledger(info, context) }
    }

    macro_rules! preserving_shim {
        ($body:ident) => {
            naked_asm!(
                "push rcx", "push rdx", "push rsi", "push rdi",
                "push r8", "push r9", "push r10", "push r11",
                "sub rsp, 8",
                "call {body}",
                "add rsp, 8",
                "pop r11", "pop r10", "pop r9", "pop r8",
                "pop rdi", "pop rsi", "pop rdx", "pop rcx",
                "ret",
                body = sym $body,
            )
        };
    }

    /// Kernel ABI (unchanged): RDI = `PAGING_SPACE_INFO*`, RSI = ledger
    /// rows, EDX = capacity, RCX = `PAGING_SPACE_CONTEXT*`; EAX =
    /// `PAGING_SPACE_ERROR_*`. Preserves every register except RAX.
    ///
    /// # Safety
    /// As for [`super::init`].
    #[no_mangle]
    #[unsafe(naked)]
    pub unsafe extern "sysv64" fn paging_space_init(info: u64, rows: u64, capacity: u32, context: u64) -> u32 {
        preserving_shim!(init_body)
    }

    /// Kernel ABI (unchanged): RDI = `PAGING_SPACE_INFO*`, RSI =
    /// `PAGING_SPACE_CONTEXT*`; EAX = 0 or `PAGING_SPACE_ERROR_LEDGER`.
    /// Preserves every register except RAX.
    ///
    /// # Safety
    /// As for [`super::validate_ledger`].
    #[no_mangle]
    #[unsafe(naked)]
    pub unsafe extern "sysv64" fn paging_space_validate_ledger(info: u64, context: u64) -> u32 {
        preserving_shim!(validate_ledger_body)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOCK: u64 = 0x4000;

    #[derive(Default)]
    struct Fake {
        interrupts: bool,
        owner_bad: bool,
        busy: bool,
        cleared: bool,
    }

    impl InitPlatform for Fake {
        fn lock_address(&self) -> u64 {
            LOCK
        }
        fn check_snapshot(&mut self, _: u64) -> u32 {
            0
        }
        fn interrupts_enabled(&self) -> bool {
            self.interrupts
        }
        fn owner_valid(&mut self, _: u64, _: u64, owner: u32, _: u64) -> bool {
            assert_eq!(owner, PAGE_OWNER_PAGE_TABLE);
            !self.owner_bad
        }
        fn lock_try_acquire(&mut self) -> bool {
            !self.busy
        }
        fn lock_clear(&mut self) {
            self.cleared = true;
        }
    }

    fn mode(root: u64) -> Box<PagingInfo> {
        Box::new(PagingInfo { flags: PAGING_FLAG_VALID, root_physical: root, physical_address_bits: 39, virtual_address_bits: 48, level_count: 4, ..Default::default() })
    }

    #[test]
    fn canonical_ranges_stay_in_one_half() {
        assert!(canonical_range(0x1000, 0x1000, 48));
        assert!(canonical_range(0xFFFF_8000_0000_0000, 0x1000, 48));
        assert!(!canonical_range(0x7FFF_FFFF_F000, 0x2000, 48));
        assert!(!canonical_range(0x1000, 0, 48));
        assert!(!canonical_range(0x1000, 0x1000, 39));
        assert!(canonical_range(0x00FF_0000_0000_0000, 0x1000, 57));
        assert!(!canonical_range(0x00FF_0000_0000_0000, 0x1000, 48));
    }

    struct World {
        target: Box<PagingInfo>,
        active: Box<PagingInfo>,
        context: Box<PagingSpaceContext>,
        rows: Vec<PagingSpaceMapping>,
        space: Box<PagingSpaceInfo>,
    }

    impl World {
        fn new() -> Self {
            let target = mode(0x9000);
            let active = mode(0x1000);
            let context = Box::new(PagingSpaceContext {
                target_paging_info: &*target as *const _ as u64,
                active_paging_info: &*active as *const _ as u64,
                table_resolver: 1,
                table_owner_validator: 2,
                target_validator: 3,
                serialization_lock: LOCK,
                flags: SPACE_CONTEXT_VALID,
                ..Default::default()
            });
            let mut rows = vec![PagingSpaceMapping::default(); 4];
            rows[2].owner_id = 7;
            World { target, active, context, rows, space: Box::default() }
        }

        fn init(&mut self, p: &mut Fake) -> u32 {
            // SAFETY: test records.
            unsafe { init(p, &mut *self.space as *mut _ as u64, self.rows.as_mut_ptr() as u64, 4, &*self.context as *const _ as u64) }
        }

        fn ledger(&self) -> u32 {
            // SAFETY: test records.
            unsafe { validate_ledger(&*self.space as *const _ as u64, &*self.context as *const _ as u64) }
        }
    }

    #[test]
    fn initializes_an_empty_ledger_for_an_owned_inactive_root() {
        let mut w = World::new();
        let mut p = Fake::default();
        assert_eq!(w.init(&mut p), ERROR_NONE);
        assert!(p.cleared);
        assert_eq!((w.space.flags, w.space.root_physical, w.space.generation), (PAGING_SPACE_FLAG_VALID | PAGING_SPACE_FLAG_TLB_FLUSH_REQUIRED, 0x9000, 1));
        assert_eq!((w.space.mapping_capacity, w.space.physical_address_bits), (4, 39));
        assert_eq!(w.rows[2], PagingSpaceMapping::default());
        assert_eq!(w.ledger(), ERROR_NONE);

        let mut w = World::new();
        assert_eq!(w.init(&mut Fake { owner_bad: true, ..Default::default() }), ERROR_OWNER);
        assert_eq!((w.space.flags, w.space.last_error), (0, ERROR_OWNER));
        let mut w = World::new();
        assert_eq!(w.init(&mut Fake { interrupts: true, ..Default::default() }), ERROR_IF_ENABLED);
        assert_eq!(w.space.last_error, 0, "IF and lock failures leave the record alone");
        let mut w = World::new();
        assert_eq!(w.init(&mut Fake { busy: true, ..Default::default() }), ERROR_LOCKED);
        let mut w = World::new();
        w.target.root_physical = 0x1000;
        assert_eq!(w.init(&mut Fake::default()), ERROR_ACTIVE_ROOT);
        let mut w = World::new();
        w.active.flags |= PAGING_FLAG_NXE;
        assert_eq!(w.init(&mut Fake::default()), ERROR_CONTEXT);
    }

    #[test]
    fn ledgers_must_be_sorted_canonical_rows() {
        let mut w = World::new();
        assert_eq!(w.init(&mut Fake::default()), ERROR_NONE);
        let row = |va: u64, pages: u64| PagingSpaceMapping { virtual_base: va, physical_base: 0x20_0000, page_count: pages, owner_id: 1, map_flags: 1, flags: MAP_FLAG_VALID, reserved: 0 };
        w.rows[0] = row(0x40_0000, 2);
        w.rows[1] = row(0x40_2000, 1);
        w.space.mapping_count = 2;
        assert_eq!(w.ledger(), ERROR_NONE);
        w.rows[1].virtual_base = 0x40_1000;
        assert_eq!(w.ledger(), ERROR_LEDGER, "overlapping rows");
        w.rows[1] = row(0x40_2000, 1);
        w.rows[1].map_flags = 8;
        assert_eq!(w.ledger(), ERROR_LEDGER);
        w.rows[1] = row(0x40_2000, 1);
        w.rows[1].physical_base = 1 << 39;
        assert_eq!(w.ledger(), ERROR_LEDGER, "beyond the physical width");
        w.rows[1] = row(0x7FFF_FFFF_F000, 2);
        assert_eq!(w.ledger(), ERROR_LEDGER, "crosses the canonical hole");
    }
}
