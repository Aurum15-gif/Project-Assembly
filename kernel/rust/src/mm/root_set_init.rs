//! Firmware page-table ownership and the initial sealed root inventory
//! (ported from `paging_validate_uefi_table_owner` and
//! `paging_root_set_init_active` in `kernel/mm/paging_root_set.asm`).
//!
//! The initial set contains exactly the live firmware CR3 root, described by
//! the validated UEFI identity resolver and the firmware memory-map owner
//! check. A firmware table page must lie wholly inside exactly one reserved,
//! write-back loader- or boot-services-data descriptor.

use core::mem::size_of;

use super::records::{PagingInfo, PagingRootDescriptor, PagingRootSetInfo, PAGING_FLAG_VALID, PAGING_ROOT_SET_MAX_ROOTS};
use crate::memory_info::{
    MemoryMapInfo, MemoryRange, EFI_MEMORY_WB, EFI_MEMORY_WP, MEMORY_MAP_FLAG_VALID, MEMORY_MAP_MAX_RANGES,
    MEMORY_RANGE_FLAG_RESERVED, MEMORY_RANGE_FLAG_VALID,
};

pub const STATUS_OK: u32 = 0;
pub const STATUS_INVALID: u32 = 1;
pub const STATUS_STATE: u32 = 2;
pub const STATUS_LOCKED: u32 = 3;
pub const STATUS_OWNER: u32 = 9;

pub const INIT_CONTEXT_VALID: u32 = 1;
pub const ROOT_SET_FLAG_READY: u32 = 1 << 0;
pub const ROOT_FLAG_VALID: u32 = 1 << 0;
pub const ROOT_FLAG_ACTIVE: u32 = 1 << 1;
pub const ROOT_FLAG_FIRMWARE_COVERED: u32 = 1 << 3;
pub const PAGE_OWNER_PAGE_TABLE: u32 = 2;
/// `PAGING_FLAG_UEFI_IDENTITY_VALIDATED`.
pub const PAGING_FLAG_UEFI_IDENTITY_VALIDATED: u32 = 1 << 7;
/// VALID, NXE, LA57, PCID, WRITE_PROTECT, GLOBAL_PAGES, PAGE_1G and
/// UEFI_IDENTITY_VALIDATED.
const PAGING_KNOWN_FLAGS: u32 = 0xFF;

const EFI_LOADER_DATA: u32 = 2;
const EFI_BOOT_SERVICES_DATA: u32 = 4;
const EFI_MEMORY_RP: u64 = 1 << 9;
const EFI_MEMORY_NV: u64 = 1 << 11;
const EFI_MEMORY_RO: u64 = 1 << 13;
const EFI_MEMORY_SP: u64 = 1 << 14;
const EFI_MEMORY_CPU_CRYPTO: u64 = 1 << 15;
const EFI_MEMORY_HOT_PLUGGABLE: u64 = 1 << 16;
/// Attributes that disqualify a firmware table page, with the two
/// runtime/ISA-specific bits 62 and 63.
const EFI_FORBIDDEN: u64 = EFI_MEMORY_RP
    | EFI_MEMORY_WP
    | EFI_MEMORY_RO
    | EFI_MEMORY_NV
    | EFI_MEMORY_SP
    | EFI_MEMORY_CPU_CRYPTO
    | EFI_MEMORY_HOT_PLUGGABLE
    | (1 << 62)
    | (1 << 63);

/// `PAGING_ROOT_SET_INIT_CONTEXT` (64 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct InitContext {
    pub root_set: u64,
    pub roots_pointer: u64,
    pub paging_info: u64,
    pub table_resolver: u64,
    pub resolver_cookie: u64,
    pub table_owner_validator: u64,
    pub owner_cookie: u64,
    pub flags: u32,
    pub reserved: u32,
}

/// `PAGING_UEFI_RESOLVER_CONTEXT` (16 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct UefiResolverContext {
    pub boot_info: u64,
    pub paging_info: u64,
}

const _: () = {
    assert!(size_of::<InitContext>() == 64);
    assert!(size_of::<UefiResolverContext>() == 16);
};

const DESCRIPTORS_BYTES: u64 = PAGING_ROOT_SET_MAX_ROOTS as u64 * size_of::<PagingRootDescriptor>() as u64;

/// Whether the 4-KiB page-table page at `table` is firmware-owned per the
/// memory map at `map`.
///
/// # Safety
/// A non-null, aligned `map` names a readable `MEMORY_MAP_INFO` whose range
/// table, once validated, is readable for its stored count.
pub unsafe fn uefi_table_owner(table: u64, owner: u32, map: u64) -> bool {
    if owner != PAGE_OWNER_PAGE_TABLE || table == 0 || table & 0xFFF != 0 || map == 0 || map & 7 != 0 {
        return false;
    }
    let Some(table_end) = table.checked_add(4096) else { return false };
    // SAFETY: aligned, readable map record (caller contract).
    let info: MemoryMapInfo = unsafe { core::ptr::read(map as *const MemoryMapInfo) };
    let count = info.descriptor_count;
    if info.flags != MEMORY_MAP_FLAG_VALID
        || count == 0
        || count > MEMORY_MAP_MAX_RANGES
        || count != info.valid_count
        || count != info.stored_count
        || count > info.ranges_capacity
        || info.rejected_count != 0
        || info.truncated_count != 0
        || info.reserved0 != 0
        || info.ranges_pointer == 0
        || info.ranges_pointer & 7 != 0
        || (u64::from(info.stored_count) << 5).checked_add(info.ranges_pointer).is_none()
    {
        return false;
    }
    let mut covering = 0u32;
    for index in 0..u64::from(info.stored_count) {
        // SAFETY: index < stored count; the table is readable.
        let range: MemoryRange = unsafe { core::ptr::read((info.ranges_pointer + index * 32) as *const MemoryRange) };
        if range.flags & MEMORY_RANGE_FLAG_VALID == 0 || range.length == 0 {
            return false;
        }
        let Some(end) = range.base.checked_add(range.length) else { return false };
        if table >= end || table_end <= range.base {
            continue;
        }
        covering += 1;
        if covering != 1
            || table < range.base
            || table_end > end
            || !matches!(range.kind, EFI_LOADER_DATA | EFI_BOOT_SERVICES_DATA)
            || range.flags != MEMORY_RANGE_FLAG_VALID | MEMORY_RANGE_FLAG_RESERVED
            || range.attributes & EFI_MEMORY_WB == 0
            || range.attributes & EFI_FORBIDDEN != 0
        {
            return false;
        }
    }
    covering == 1
}

/// Services the initializer needs from the running kernel.
pub trait InitPlatform {
    /// `paging_space_check_active_snapshot`: zero when `info` matches the CPU.
    fn check_active_snapshot(&mut self, info: u64) -> u32;
    fn interrupts_enabled(&self) -> bool;
    fn mutation_lock_held(&self) -> bool;
    /// Address of `paging_resolve_uefi_identity`.
    fn uefi_resolver(&self) -> u64;
    /// Address of `paging_validate_uefi_table_owner`.
    fn uefi_owner_validator(&self) -> u64;
}

fn disjoint(a: (u64, u64), b: (u64, u64)) -> bool {
    a.0 >= b.1 || b.0 >= a.1
}

/// Seal the initial root inventory around the live firmware root. Returns a
/// `PAGING_ROOT_SET_STATUS_*`.
///
/// # Safety
/// A non-null, aligned `context` names a readable `InitContext` whose
/// pointers, once validated, name live records of their documented types;
/// the root set and descriptor array are writable.
pub unsafe fn init_active(p: &mut impl InitPlatform, context: u64) -> u32 {
    // SAFETY: forwarded caller contract.
    match unsafe { init(p, context) } {
        Ok(()) => STATUS_OK,
        Err(status) => status,
    }
}

unsafe fn init(p: &mut impl InitPlatform, context: u64) -> Result<(), u32> {
    let aligned = |a: u64| a != 0 && a & 7 == 0;
    if !aligned(context) {
        return Err(STATUS_INVALID);
    }
    // SAFETY: aligned context (caller contract).
    let c: InitContext = unsafe { core::ptr::read(context as *const InitContext) };
    if c.flags != INIT_CONTEXT_VALID
        || c.reserved != 0
        || ![c.root_set, c.roots_pointer, c.paging_info, c.resolver_cookie, c.owner_cookie].iter().all(|&a| aligned(a))
    {
        return Err(STATUS_INVALID);
    }
    let extent = |start: u64, size: u64| start.checked_add(size).map(|end| (start, end)).ok_or(STATUS_INVALID);
    let header = extent(c.root_set, size_of::<PagingRootSetInfo>() as u64)?;
    let array = extent(c.roots_pointer, DESCRIPTORS_BYTES)?;
    let own = extent(context, size_of::<InitContext>() as u64)?;
    let paging = extent(c.paging_info, size_of::<PagingInfo>() as u64)?;
    if !disjoint(header, array) || !disjoint(own, array) || !disjoint(own, header) || !disjoint(paging, array) || !disjoint(paging, header) {
        return Err(STATUS_INVALID);
    }
    if c.table_resolver != p.uefi_resolver() || c.table_owner_validator != p.uefi_owner_validator() {
        return Err(STATUS_INVALID);
    }
    // SAFETY: aligned resolver context.
    let resolver: UefiResolverContext = unsafe { core::ptr::read(c.resolver_cookie as *const UefiResolverContext) };
    if resolver.paging_info != c.paging_info || !aligned(resolver.boot_info) {
        return Err(STATUS_INVALID);
    }
    // SAFETY: aligned paging record.
    let info: PagingInfo = unsafe { core::ptr::read(c.paging_info as *const PagingInfo) };
    // SAFETY: the owner cookie is the firmware memory map (validated inside).
    if !unsafe { uefi_table_owner(info.root_physical, PAGE_OWNER_PAGE_TABLE, c.owner_cookie) } {
        return Err(STATUS_OWNER);
    }
    let required = PAGING_FLAG_VALID | PAGING_FLAG_UEFI_IDENTITY_VALIDATED;
    if info.flags & required != required || info.flags & !PAGING_KNOWN_FLAGS != 0 || info.reserved != 0 {
        return Err(STATUS_INVALID);
    }
    if p.check_active_snapshot(c.paging_info) != 0 {
        return Err(STATUS_INVALID);
    }
    // SAFETY: the disjoint header record.
    let set: PagingRootSetInfo = unsafe { core::ptr::read(c.root_set as *const PagingRootSetInfo) };
    if set != PagingRootSetInfo::default() {
        return Err(STATUS_STATE);
    }
    if p.interrupts_enabled() || p.mutation_lock_held() {
        return Err(STATUS_LOCKED);
    }
    let descriptors = c.roots_pointer as *mut PagingRootDescriptor;
    for index in 0..PAGING_ROOT_SET_MAX_ROOTS as usize {
        // SAFETY: index < MAX_ROOTS descriptors in the disjoint array.
        if unsafe { core::ptr::read(descriptors.add(index)) } != PagingRootDescriptor::default() {
            return Err(STATUS_STATE);
        }
    }
    // SAFETY: the validated, disjoint, writable header and first descriptor.
    unsafe {
        descriptors.write(PagingRootDescriptor {
            paging_info: c.paging_info,
            table_resolver: c.table_resolver,
            resolver_cookie: c.resolver_cookie,
            table_owner_validator: c.table_owner_validator,
            owner_cookie: c.owner_cookie,
            flags: ROOT_FLAG_VALID | ROOT_FLAG_ACTIVE | ROOT_FLAG_FIRMWARE_COVERED,
            reserved: 0,
        });
        (c.root_set as *mut PagingRootSetInfo).write(PagingRootSetInfo {
            flags: ROOT_SET_FLAG_READY,
            count: 1,
            capacity: PAGING_ROOT_SET_MAX_ROOTS,
            reserved0: 0,
            generation: 1,
            roots_pointer: c.roots_pointer,
            reserved1: 0,
        });
    }
    Ok(())
}

#[cfg(not(test))]
mod kernel {
    use super::InitPlatform;

    extern "sysv64" {
        static paging_global_mutation_lock: u64;
        fn paging_space_check_active_snapshot(active: u64) -> u32;
        fn paging_resolve_uefi_identity(page: u64, context: u64) -> u64;
        fn paging_validate_uefi_table_owner(table: u64, owner: u32, map: u64) -> u32;
    }

    macro_rules! address_of {
        ($symbol:ident) => {{
            let address: u64;
            // SAFETY: computes a RIP-relative address; no memory access.
            unsafe {
                core::arch::asm!("lea {}, [rip + {}]", out(reg) address, sym $symbol,
                    options(nomem, nostack, preserves_flags));
            }
            address
        }};
    }

    struct Kernel;

    impl InitPlatform for Kernel {
        fn check_active_snapshot(&mut self, info: u64) -> u32 {
            // SAFETY: a validated, aligned paging record.
            unsafe { paging_space_check_active_snapshot(info) }
        }

        fn interrupts_enabled(&self) -> bool {
            let flags: u64;
            // SAFETY: reads RFLAGS only.
            unsafe { core::arch::asm!("pushfq", "pop {}", out(reg) flags, options(preserves_flags)) };
            flags & (1 << 9) != 0
        }

        fn mutation_lock_held(&self) -> bool {
            let lock = address_of!(paging_global_mutation_lock) as *const u64;
            // SAFETY: the global mutation lock word.
            unsafe { core::ptr::read_volatile(lock) != 0 }
        }

        fn uefi_resolver(&self) -> u64 {
            address_of!(paging_resolve_uefi_identity)
        }

        fn uefi_owner_validator(&self) -> u64 {
            address_of!(paging_validate_uefi_table_owner)
        }
    }

    /// Kernel ABI (unchanged): RDI = table physical address, ESI = owner,
    /// RDX = `MEMORY_MAP_INFO*`; EAX = 1 when firmware-owned, else 0.
    ///
    /// # Safety
    /// As for [`super::uefi_table_owner`].
    #[no_mangle]
    pub unsafe extern "sysv64" fn paging_validate_uefi_table_owner(table: u64, owner: u32, map: u64) -> u32 {
        // SAFETY: forwarded caller contract.
        u32::from(unsafe { super::uefi_table_owner(table, owner, map) })
    }

    /// Kernel ABI (unchanged): RDI = `PAGING_ROOT_SET_INIT_CONTEXT*`; EAX =
    /// `PAGING_ROOT_SET_STATUS_*`.
    ///
    /// # Safety
    /// As for [`super::init_active`]; BSP-only, interrupts disabled.
    #[no_mangle]
    pub unsafe extern "sysv64" fn paging_root_set_init_active(context: u64) -> u32 {
        // SAFETY: forwarded caller contract.
        unsafe { super::init_active(&mut Kernel, context) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RESOLVER: u64 = 0x1111_0000;
    const VALIDATOR: u64 = 0x2222_0000;

    #[derive(Default)]
    struct Fake {
        snapshot_bad: bool,
        interrupts: bool,
        locked: bool,
    }

    impl InitPlatform for Fake {
        fn check_active_snapshot(&mut self, _: u64) -> u32 {
            u32::from(self.snapshot_bad)
        }
        fn interrupts_enabled(&self) -> bool {
            self.interrupts
        }
        fn mutation_lock_held(&self) -> bool {
            self.locked
        }
        fn uefi_resolver(&self) -> u64 {
            RESOLVER
        }
        fn uefi_owner_validator(&self) -> u64 {
            VALIDATOR
        }
    }

    fn range(kind: u32, base: u64, length: u64) -> MemoryRange {
        MemoryRange { kind, flags: MEMORY_RANGE_FLAG_VALID | MEMORY_RANGE_FLAG_RESERVED, base, length, attributes: EFI_MEMORY_WB }
    }

    fn map(ranges: &[MemoryRange]) -> Box<MemoryMapInfo> {
        let n = ranges.len() as u32;
        Box::new(MemoryMapInfo {
            flags: MEMORY_MAP_FLAG_VALID,
            descriptor_count: n,
            valid_count: n,
            stored_count: n,
            ranges_capacity: n,
            ranges_pointer: ranges.as_ptr() as u64,
            ..Default::default()
        })
    }

    fn owner(table: u64, m: &MemoryMapInfo) -> bool {
        // SAFETY: test records.
        unsafe { uefi_table_owner(table, PAGE_OWNER_PAGE_TABLE, m as *const _ as u64) }
    }

    #[test]
    fn firmware_tables_must_sit_in_one_reserved_wb_data_descriptor() {
        let rows = [range(EFI_BOOT_SERVICES_DATA, 0x10_0000, 0x4000), range(7, 0x20_0000, 0x1000)];
        let m = map(&rows);
        assert!(owner(0x10_1000, &m));
        assert!(!owner(0x20_0000, &m), "conventional memory is not firmware-owned");
        assert!(!owner(0x30_0000, &m), "uncovered");
        assert!(!owner(0x10_1001, &m));
        // SAFETY: test record.
        assert!(!unsafe { uefi_table_owner(0x10_1000, 1, &*m as *const _ as u64) });

        let mut ro = rows;
        ro[0].attributes |= EFI_MEMORY_RO;
        assert!(!owner(0x10_1000, &map(&ro)));
        let mut overlapping = [rows[0], range(EFI_LOADER_DATA, 0x10_1000, 0x1000)];
        assert!(!owner(0x10_1000, &map(&overlapping)), "two covering descriptors");
        overlapping[1].base = 0x10_8000;
        assert!(owner(0x10_1000, &map(&overlapping)));
        let mut m = map(&rows);
        m.rejected_count = 1;
        assert!(!owner(0x10_1000, &m));
    }

    #[allow(dead_code)]
    struct World {
        rows: Vec<MemoryRange>,
        map: Box<MemoryMapInfo>,
        paging: Box<PagingInfo>,
        resolver: Box<UefiResolverContext>,
        set: Box<PagingRootSetInfo>,
        roots: Vec<PagingRootDescriptor>,
        context: Box<InitContext>,
    }

    impl World {
        fn new() -> Self {
            let rows = vec![range(EFI_LOADER_DATA, 0x10_0000, 0x10_0000)];
            let map = map(&rows);
            let paging = Box::new(PagingInfo {
                flags: PAGING_FLAG_VALID | PAGING_FLAG_UEFI_IDENTITY_VALIDATED,
                root_physical: 0x10_5000,
                ..Default::default()
            });
            let resolver = Box::new(UefiResolverContext { boot_info: 8, paging_info: &*paging as *const _ as u64 });
            let set = Box::<PagingRootSetInfo>::default();
            let roots = vec![PagingRootDescriptor::default(); PAGING_ROOT_SET_MAX_ROOTS as usize];
            let context = Box::new(InitContext {
                root_set: &*set as *const _ as u64,
                roots_pointer: roots.as_ptr() as u64,
                paging_info: &*paging as *const _ as u64,
                table_resolver: RESOLVER,
                resolver_cookie: &*resolver as *const _ as u64,
                table_owner_validator: VALIDATOR,
                owner_cookie: &*map as *const _ as u64,
                flags: INIT_CONTEXT_VALID,
                reserved: 0,
            });
            World { rows, map, paging, resolver, set, roots, context }
        }

        fn run(&self, p: &mut Fake) -> u32 {
            // SAFETY: test records.
            unsafe { init_active(p, &*self.context as *const _ as u64) }
        }
    }

    #[test]
    fn seals_the_firmware_root_as_slot_zero() {
        let w = World::new();
        assert_eq!(w.run(&mut Fake::default()), STATUS_OK);
        assert_eq!((w.set.flags, w.set.count, w.set.capacity, w.set.generation), (ROOT_SET_FLAG_READY, 1, 64, 1));
        assert_eq!(w.set.roots_pointer, w.roots.as_ptr() as u64);
        assert_eq!(w.roots[0].flags, ROOT_FLAG_VALID | ROOT_FLAG_ACTIVE | ROOT_FLAG_FIRMWARE_COVERED);
        assert_eq!((w.roots[0].table_resolver, w.roots[0].table_owner_validator), (RESOLVER, VALIDATOR));
        assert_eq!(w.run(&mut Fake::default()), STATUS_STATE, "only an empty set is initialized");
    }

    #[test]
    fn rejects_bad_contexts_and_cpu_state() {
        let w = World::new();
        assert_eq!(w.run(&mut Fake { interrupts: true, ..Default::default() }), STATUS_LOCKED);
        assert_eq!(w.run(&mut Fake { locked: true, ..Default::default() }), STATUS_LOCKED);
        assert_eq!(w.run(&mut Fake { snapshot_bad: true, ..Default::default() }), STATUS_INVALID);
        assert_eq!(w.set.flags, 0);

        let mut w = World::new();
        w.paging.root_physical = 0x30_0000;
        assert_eq!(w.run(&mut Fake::default()), STATUS_OWNER);
        let mut w = World::new();
        w.paging.flags &= !PAGING_FLAG_UEFI_IDENTITY_VALIDATED;
        assert_eq!(w.run(&mut Fake::default()), STATUS_INVALID);
        let mut w = World::new();
        w.context.table_resolver = 1;
        assert_eq!(w.run(&mut Fake::default()), STATUS_INVALID);
        let mut w = World::new();
        w.roots[5].flags = 1;
        assert_eq!(w.run(&mut Fake::default()), STATUS_STATE);
        let mut w = World::new();
        w.context.paging_info = w.context.roots_pointer;
        assert_eq!(w.run(&mut Fake::default()), STATUS_INVALID, "paging record inside the descriptor array");
        // SAFETY: rejected before any access.
        assert_eq!(unsafe { init_active(&mut Fake::default(), 4) }, STATUS_INVALID);
    }
}
