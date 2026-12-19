//! Paging-space record checks shared by the space, guard, aperture and root
//! modules (ported from `paging_space_ranges_disjoint`,
//! `paging_space_check_active_snapshot`, `paging_space_validate_pair` and
//! `paging_space_checked_table_resolver` in `kernel/mm/paging_space.asm`).
//!
//! The NASM originals clobbered few registers and many NASM callers keep
//! values in caller-saved registers across these calls, so each export is a
//! naked shim that preserves every register except RAX around the Rust body.

use core::mem::size_of;

use super::records::{PagingInfo, PagingSpaceContext, PagingSpaceInfo, PAGING_FLAG_VALID, PAGING_SPACE_FLAG_VALID};

pub const ERROR_NONE: u32 = 0;
pub const ERROR_CONTEXT: u32 = 27;
pub const ERROR_ACTIVE_ROOT: u32 = 28;
pub const ERROR_STALE: u32 = 31;
pub const ERROR_OWNER: u32 = 32;

pub const SPACE_CONTEXT_VALID: u32 = 1 << 0;
const SPACE_FLAG_DESTROYED: u32 = 1 << 5;
/// VALID, SEALED, EVER_ACTIVATED, TLB_FLUSH_REQUIRED and RETIRING.
const SPACE_KNOWN_FLAGS: u32 = 0x1F;
const PAGING_FLAG_NXE: u32 = 1 << 1;
const PAGING_FLAG_LA57: u32 = 1 << 2;
const PAGING_FLAG_PAGE_1G: u32 = 1 << 6;
const PAGE_OWNER_PAGE_TABLE: u32 = 2;

/// `[a, a + a_len)` and `[b, b + b_len)` are nonempty, do not overflow and do
/// not overlap.
pub fn ranges_disjoint(a: u64, a_len: u64, b: u64, b_len: u64) -> bool {
    if a_len == 0 || b_len == 0 {
        return false;
    }
    match (a.checked_add(a_len), b.checked_add(b_len)) {
        (Some(a_end), Some(b_end)) => a >= b_end || b >= a_end,
        _ => false,
    }
}

/// Live control-register state of the running CPU.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ControlState {
    pub cr0: u64,
    pub cr3: u64,
    pub cr4: u64,
    pub efer: u64,
}

/// Whether the paging snapshot at `info` is well-formed and describes the
/// live CPU state; returns a `PAGING_SPACE_ERROR_*`.
///
/// # Safety
/// A non-null, aligned `info` names a readable `PAGING_INFO`.
pub unsafe fn check_active_snapshot(info: u64, live: impl FnOnce() -> ControlState) -> u32 {
    if info == 0 || info & 7 != 0 || info.checked_add(size_of::<PagingInfo>() as u64).is_none() {
        return ERROR_CONTEXT;
    }
    // SAFETY: aligned paging record (caller contract).
    let s: PagingInfo = unsafe { core::ptr::read(info as *const PagingInfo) };
    let la57 = s.flags & PAGING_FLAG_LA57 != 0;
    if s.flags & PAGING_FLAG_VALID == 0
        || s.reserved != 0
        || !matches!((s.level_count, s.virtual_address_bits, la57), (4, 48, false) | (5, 57, true))
        || !(32..=52).contains(&s.physical_address_bits)
    {
        return ERROR_CONTEXT;
    }
    let cpu = live();
    let mask = ((1u64 << s.physical_address_bits) - 1) & !0xFFF;
    if cpu.cr0 != s.cr0 || cpu.cr4 != s.cr4 || cpu.efer != s.efer || cpu.cr3 != s.cr3_raw || cpu.cr3 & mask != s.root_physical {
        return ERROR_STALE;
    }
    ERROR_NONE
}

/// Services `validate_pair` and the resolver call back into.
pub trait SpacePlatform {
    /// Address of `paging_global_mutation_lock`.
    fn lock_address(&self) -> u64;
    /// `paging_space_check_active_snapshot(info)`.
    fn check_snapshot(&mut self, info: u64) -> u32;
    /// `validator(physical, owner, cookie) == 1`.
    fn owner_valid(&mut self, validator: u64, physical: u64, owner: u32, cookie: u64) -> bool;
    /// `resolver(physical, cookie)`.
    fn resolve(&mut self, resolver: u64, physical: u64, cookie: u64) -> u64;
}

/// Validate a paging-space record and its context; returns a
/// `PAGING_SPACE_ERROR_*`.
///
/// # Safety
/// Non-null, aligned pointers name readable records whose paging pointers,
/// once validated, are readable.
pub unsafe fn validate_pair(p: &mut impl SpacePlatform, info: u64, context: u64) -> u32 {
    let aligned = |a: u64| a != 0 && a & 7 == 0;
    if !aligned(info)
        || !aligned(context)
        || info.checked_add(size_of::<PagingSpaceInfo>() as u64).is_none()
        || context.checked_add(size_of::<PagingSpaceContext>() as u64).is_none()
    {
        return ERROR_CONTEXT;
    }
    // SAFETY: aligned records (caller contract).
    let (space, c): (PagingSpaceInfo, PagingSpaceContext) =
        unsafe { (core::ptr::read(info as *const PagingSpaceInfo), core::ptr::read(context as *const PagingSpaceContext)) };
    let record_ok = |a: u64| aligned(a) && a.checked_add(size_of::<PagingInfo>() as u64).is_some();
    if space.flags == 0
        || space.flags & SPACE_FLAG_DESTROYED != 0
        || space.flags & !SPACE_KNOWN_FLAGS != 0
        || space.flags & PAGING_SPACE_FLAG_VALID == 0
        || space.pcid != 0
        || space.generation == 0
        || c.flags != SPACE_CONTEXT_VALID
        || c.reserved != 0
        || !record_ok(c.target_paging_info)
        || !record_ok(c.active_paging_info)
        || c.table_resolver == 0
        || c.table_owner_validator == 0
        || c.target_validator == 0
        || c.serialization_lock != p.lock_address()
    {
        return ERROR_CONTEXT;
    }
    // SAFETY: the validated paging records.
    let (target, active): (PagingInfo, PagingInfo) = unsafe {
        (core::ptr::read(c.target_paging_info as *const PagingInfo), core::ptr::read(c.active_paging_info as *const PagingInfo))
    };
    let root = target.root_physical;
    let bits = target.physical_address_bits;
    if target.flags & PAGING_FLAG_VALID == 0
        || target.reserved != 0
        || root & 0xFFF != 0
        || !(32..=52).contains(&bits)
        || root >= 1u64 << bits
        || root != space.root_physical
        || target.level_count != space.level_count
        || target.level_count != active.level_count
        || bits != space.physical_address_bits
        || bits != active.physical_address_bits
        || target.virtual_address_bits != active.virtual_address_bits
        || target.cr0 != active.cr0
        || target.cr4 != active.cr4
        || target.efer != active.efer
        || (target.flags ^ active.flags) & (PAGING_FLAG_NXE | PAGING_FLAG_LA57 | PAGING_FLAG_PAGE_1G) != 0
    {
        return ERROR_CONTEXT;
    }
    let status = p.check_snapshot(c.active_paging_info);
    if status != ERROR_NONE {
        return status;
    }
    if root == active.root_physical {
        return ERROR_ACTIVE_ROOT;
    }
    if !p.owner_valid(c.table_owner_validator, root, PAGE_OWNER_PAGE_TABLE, c.table_owner_cookie) {
        return ERROR_OWNER;
    }
    ERROR_NONE
}

/// The writable alias of `table` through the context's resolver, once the
/// context's owner validator accepts it as a page-table page; zero otherwise.
///
/// # Safety
/// `context` is null or names a readable `PAGING_SPACE_CONTEXT`.
pub unsafe fn checked_table_resolver(p: &mut impl SpacePlatform, table: u64, context: u64) -> u64 {
    if context == 0 {
        return 0;
    }
    // SAFETY: caller contract.
    let c: PagingSpaceContext = unsafe { core::ptr::read_unaligned(context as *const PagingSpaceContext) };
    if c.table_owner_validator == 0 || !p.owner_valid(c.table_owner_validator, table, PAGE_OWNER_PAGE_TABLE, c.table_owner_cookie) {
        return 0;
    }
    p.resolve(c.table_resolver, table, c.resolver_cookie)
}

#[cfg(not(test))]
mod kernel {
    use core::arch::naked_asm;

    use super::{ControlState, SpacePlatform};

    extern "sysv64" {
        static paging_global_mutation_lock: u64;
    }

    type Validator = unsafe extern "sysv64" fn(u64, u32, u64) -> u32;
    type Resolver = unsafe extern "sysv64" fn(u64, u64) -> u64;

    fn live() -> ControlState {
        let (cr0, cr3, cr4, low, high): (u64, u64, u64, u32, u32);
        // SAFETY: CPL0 reads of control registers and IA32_EFER.
        unsafe {
            core::arch::asm!("mov {}, cr0", out(reg) cr0, options(nomem, nostack, preserves_flags));
            core::arch::asm!("mov {}, cr3", out(reg) cr3, options(nomem, nostack, preserves_flags));
            core::arch::asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack, preserves_flags));
            core::arch::asm!("rdmsr", in("ecx") 0xC000_0080u32, out("eax") low, out("edx") high, options(nomem, nostack, preserves_flags));
        }
        ControlState { cr0, cr3, cr4, efer: (u64::from(high) << 32) | u64::from(low) }
    }

    struct Kernel;

    impl SpacePlatform for Kernel {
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
            unsafe { super::check_active_snapshot(info, live) }
        }
        fn owner_valid(&mut self, validator: u64, physical: u64, owner: u32, cookie: u64) -> bool {
            // SAFETY: a nonzero validator with the documented ABI.
            unsafe { core::mem::transmute::<u64, Validator>(validator)(physical, owner, cookie) == 1 }
        }
        fn resolve(&mut self, resolver: u64, physical: u64, cookie: u64) -> u64 {
            if resolver == 0 {
                return 0;
            }
            // SAFETY: a nonzero resolver with the documented ABI.
            unsafe { core::mem::transmute::<u64, Resolver>(resolver)(physical, cookie) }
        }
    }

    unsafe extern "sysv64" fn ranges_disjoint_body(a: u64, a_len: u64, b: u64, b_len: u64) -> u32 {
        u32::from(super::ranges_disjoint(a, a_len, b, b_len))
    }

    unsafe extern "sysv64" fn check_active_snapshot_body(info: u64) -> u32 {
        // SAFETY: forwarded caller contract.
        unsafe { super::check_active_snapshot(info, live) }
    }

    unsafe extern "sysv64" fn validate_pair_body(info: u64, context: u64) -> u32 {
        // SAFETY: forwarded caller contract.
        unsafe { super::validate_pair(&mut Kernel, info, context) }
    }

    unsafe extern "sysv64" fn checked_table_resolver_body(table: u64, context: u64) -> u64 {
        // SAFETY: forwarded caller contract.
        unsafe { super::checked_table_resolver(&mut Kernel, table, context) }
    }

    /// Calls `$body` with the incoming argument registers, preserving every
    /// general register except RAX (eight pushes plus 8 bytes keep the call
    /// 16-byte aligned).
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

    /// Kernel ABI (unchanged): RDI/RSI = first extent, RDX/RCX = second; EAX
    /// = 1 when both are nonempty, non-overflowing and disjoint. Preserves
    /// every register except RAX.
    ///
    /// # Safety
    /// Pure arithmetic; no memory is accessed.
    #[no_mangle]
    #[unsafe(naked)]
    pub unsafe extern "sysv64" fn paging_space_ranges_disjoint(a: u64, a_len: u64, b: u64, b_len: u64) -> u32 {
        preserving_shim!(ranges_disjoint_body)
    }

    /// Kernel ABI (unchanged): RDI = `PAGING_INFO*`; EAX =
    /// `PAGING_SPACE_ERROR_*`. Preserves every register except RAX.
    ///
    /// # Safety
    /// As for [`super::check_active_snapshot`]; CPL0.
    #[no_mangle]
    #[unsafe(naked)]
    pub unsafe extern "sysv64" fn paging_space_check_active_snapshot(info: u64) -> u32 {
        preserving_shim!(check_active_snapshot_body)
    }

    /// Kernel ABI (unchanged): RDI = `PAGING_SPACE_INFO*`, RSI =
    /// `PAGING_SPACE_CONTEXT*`; EAX = `PAGING_SPACE_ERROR_*`. Preserves every
    /// register except RAX.
    ///
    /// # Safety
    /// As for [`super::validate_pair`].
    #[no_mangle]
    #[unsafe(naked)]
    pub unsafe extern "sysv64" fn paging_space_validate_pair(info: u64, context: u64) -> u32 {
        preserving_shim!(validate_pair_body)
    }

    /// Kernel ABI (unchanged): RDI = table physical, RSI =
    /// `PAGING_SPACE_CONTEXT*`; RAX = writable alias or zero. Preserves every
    /// register except RAX.
    ///
    /// # Safety
    /// As for [`super::checked_table_resolver`].
    #[no_mangle]
    #[unsafe(naked)]
    pub unsafe extern "sysv64" fn paging_space_checked_table_resolver(table: u64, context: u64) -> u64 {
        preserving_shim!(checked_table_resolver_body)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOCK: u64 = 0x4000;

    #[derive(Default)]
    struct Fake {
        snapshot: u32,
        owner_bad: bool,
        resolved: Vec<u64>,
    }

    impl SpacePlatform for Fake {
        fn lock_address(&self) -> u64 {
            LOCK
        }
        fn check_snapshot(&mut self, _: u64) -> u32 {
            self.snapshot
        }
        fn owner_valid(&mut self, validator: u64, _: u64, owner: u32, _: u64) -> bool {
            assert_eq!((validator, owner), (3, PAGE_OWNER_PAGE_TABLE));
            !self.owner_bad
        }
        fn resolve(&mut self, resolver: u64, physical: u64, _: u64) -> u64 {
            assert_eq!(resolver, 1);
            self.resolved.push(physical);
            physical + 0x1000_0000
        }
    }

    fn mode(root: u64) -> Box<PagingInfo> {
        Box::new(PagingInfo {
            flags: PAGING_FLAG_VALID | PAGING_FLAG_NXE,
            cr0: 0x8000_0033,
            cr3_raw: root | 0x18,
            root_physical: root,
            cr4: 0x20,
            efer: 0xD00,
            physical_address_bits: 39,
            virtual_address_bits: 48,
            level_count: 4,
            ..Default::default()
        })
    }

    #[test]
    fn disjointness_rejects_empty_and_overflowing_extents() {
        assert!(ranges_disjoint(0, 8, 8, 8));
        assert!(!ranges_disjoint(0, 9, 8, 8));
        assert!(!ranges_disjoint(0, 0, 8, 8));
        assert!(!ranges_disjoint(u64::MAX, 2, 0, 1));
    }

    #[test]
    fn snapshot_must_match_the_live_cpu() {
        let m = mode(0x9000);
        let address = &*m as *const _ as u64;
        let live = ControlState { cr0: m.cr0, cr3: m.cr3_raw, cr4: m.cr4, efer: m.efer };
        // SAFETY: test records.
        unsafe {
            assert_eq!(check_active_snapshot(address, || live), ERROR_NONE);
            assert_eq!(check_active_snapshot(address, || ControlState { cr4: 0, ..live }), ERROR_STALE);
            assert_eq!(check_active_snapshot(address + 4, || live), ERROR_CONTEXT);
        }
        let mut bad = mode(0x9000);
        bad.virtual_address_bits = 57;
        // SAFETY: test record.
        assert_eq!(unsafe { check_active_snapshot(&*bad as *const _ as u64, || live) }, ERROR_CONTEXT);
    }

    struct Pair {
        target: Box<PagingInfo>,
        active: Box<PagingInfo>,
        space: Box<PagingSpaceInfo>,
        context: Box<PagingSpaceContext>,
    }

    impl Pair {
        fn new() -> Self {
            let target = mode(0x9000);
            let active = mode(0x1000);
            let space = Box::new(PagingSpaceInfo {
                flags: PAGING_SPACE_FLAG_VALID,
                root_physical: 0x9000,
                generation: 1,
                level_count: 4,
                physical_address_bits: 39,
                ..Default::default()
            });
            let context = Box::new(PagingSpaceContext {
                target_paging_info: &*target as *const _ as u64,
                active_paging_info: &*active as *const _ as u64,
                table_resolver: 1,
                resolver_cookie: 2,
                table_owner_validator: 3,
                table_owner_cookie: 4,
                target_validator: 5,
                serialization_lock: LOCK,
                flags: SPACE_CONTEXT_VALID,
                ..Default::default()
            });
            Pair { target, active, space, context }
        }

        fn check(&self, p: &mut Fake) -> u32 {
            // SAFETY: test records.
            unsafe { validate_pair(p, &*self.space as *const _ as u64, &*self.context as *const _ as u64) }
        }
    }

    #[test]
    fn pairs_must_describe_an_owned_inactive_root_in_the_live_mode() {
        let pair = Pair::new();
        assert_eq!(pair.check(&mut Fake::default()), ERROR_NONE);
        assert_eq!(pair.check(&mut Fake { snapshot: ERROR_STALE, ..Default::default() }), ERROR_STALE);
        assert_eq!(pair.check(&mut Fake { owner_bad: true, ..Default::default() }), ERROR_OWNER);

        let mut pair = Pair::new();
        pair.target.root_physical = 0x1000;
        pair.space.root_physical = 0x1000;
        assert_eq!(pair.check(&mut Fake::default()), ERROR_ACTIVE_ROOT);
        let mut pair = Pair::new();
        pair.active.flags |= PAGING_FLAG_PAGE_1G;
        assert_eq!(pair.check(&mut Fake::default()), ERROR_CONTEXT);
        let mut pair = Pair::new();
        pair.context.serialization_lock = 8;
        assert_eq!(pair.check(&mut Fake::default()), ERROR_CONTEXT);
        let mut pair = Pair::new();
        pair.space.flags |= SPACE_FLAG_DESTROYED;
        assert_eq!(pair.check(&mut Fake::default()), ERROR_CONTEXT);
    }

    #[test]
    fn resolver_requires_page_table_ownership() {
        let pair = Pair::new();
        let context = &*pair.context as *const _ as u64;
        let mut p = Fake::default();
        // SAFETY: test records.
        unsafe {
            assert_eq!(checked_table_resolver(&mut p, 0x9000, context), 0x1000_9000);
            assert_eq!(checked_table_resolver(&mut Fake { owner_bad: true, ..Default::default() }, 0x9000, context), 0);
            assert_eq!(checked_table_resolver(&mut p, 0x9000, 0), 0);
        }
        assert_eq!(p.resolved, vec![0x9000]);
    }
}
