//! Journaled mapping of one AP's stack and CPU-local extents.
//!
//! The four entry points share the ABI `(RDI=AP_TRAMPOLINE_MAP_TRANSACTION*,
//! RSI=AP_TRAMPOLINE_RESOURCE_RECORD*, RDX=AP_TRAMPOLINE_REQUEST*,
//! RCX=PAGING_SPACE_INFO*, R8=PAGING_SPACE_CONTEXT*,
//! R9=AP_TRAMPOLINE_MAP_ADAPTER_CONTEXT*) -> EAX=AP_TRAMPOLINE_RESOURCE_STATUS_*`
//! and differ only in mode:
//!
//! * `ap_trampoline_resources_map` starts (EMPTY) or continues (PREPARED).
//! * `ap_trampoline_resources_map_recover` resolves a page whose mapping
//!   outcome was uncertain (MAPPING_RECOVERY).
//! * `ap_trampoline_resources_ledger_recover` retries a ledger registration
//!   (COMMITTED_UNLEDGERED / LEDGER_PARTIAL).
//! * `ap_trampoline_resources_map_rollback_recover` retries a rollback
//!   (ROLLBACK_REQUIRED).
//!
//! Each page is journaled as pending before the adapter maps it, verified
//! present afterwards, and then registered in the paging-space ledger, so an
//! interruption at any point leaves enough state to finish or undo it. A
//! failed or conflicting map rolls back every ledgered page (CPU-local first,
//! newest first) and releases the stack guard reservation.

use crate::mm::space_checks::ranges_disjoint;

pub const STATUS_OK: u32 = 0;
pub const STATUS_INVALID: u32 = 1;
pub const STATUS_STATE: u32 = 2;
pub const STATUS_LOCK: u32 = 3;
pub const STATUS_CAPACITY: u32 = 4;
pub const STATUS_ROLLBACK: u32 = 6;
pub const STATUS_GENERATION: u32 = 7;
pub const STATUS_MAP_FAILED: u32 = 9;
pub const STATUS_MAP_CONFLICT: u32 = 10;
pub const STATUS_MAP_UNCERTAIN: u32 = 11;
pub const STATUS_LEDGER: u32 = 12;
pub const STATUS_GUARD: u32 = 15;

pub const MODE_INITIAL: u32 = 0;
pub const MODE_MAPPING_RECOVERY: u32 = 1;
pub const MODE_LEDGER_RECOVERY: u32 = 2;
pub const MODE_ROLLBACK: u32 = 3;

pub const TXN_EMPTY: u32 = 0;
pub const TXN_PREPARED: u32 = 1;
pub const TXN_MAPPING_STACK: u32 = 2;
pub const TXN_MAPPING_CPU_LOCAL: u32 = 3;
pub const TXN_MAPPING_RECOVERY: u32 = 4;
pub const TXN_COMMITTED_UNLEDGERED: u32 = 5;
pub const TXN_LEDGER_PARTIAL: u32 = 6;
pub const TXN_LEDGERED: u32 = 7;
pub const TXN_ROLLBACK_REQUIRED: u32 = 8;
const TXN_FLAG_VALID: u32 = 1;
pub const PENDING_NONE: u32 = 0;
pub const PENDING_STACK: u32 = 1;
pub const PENDING_CPU_LOCAL: u32 = 2;

const TXN_SIZE: u64 = 136;
pub mod txn {
    pub const STATE: u64 = 0;
    pub const FLAGS: u64 = 4;
    pub const LAST_ERROR: u64 = 8;
    pub const ROLLBACK_ERROR: u64 = 12;
    pub const RESOURCE_RECORD: u64 = 16;
    pub const SPACE_INFO: u64 = 24;
    pub const SPACE_CONTEXT: u64 = 32;
    pub const STACK_VIRTUAL_BASE: u64 = 40;
    pub const CPU_LOCAL_VIRTUAL_BASE: u64 = 48;
    pub const STACK_PAGE_COUNT: u64 = 56;
    pub const CPU_LOCAL_PAGE_COUNT: u64 = 64;
    pub const STACK_MAPPED: u64 = 72;
    pub const CPU_LOCAL_MAPPED: u64 = 80;
    pub const STACK_LEDGERED: u64 = 88;
    pub const CPU_LOCAL_LEDGERED: u64 = 96;
    pub const PENDING_VIRTUAL: u64 = 104;
    pub const PENDING_PHYSICAL: u64 = 112;
    pub const GENERATION: u64 = 120;
    pub const PENDING_KIND: u64 = 128;
    pub const RESERVED: u64 = 132;
}

pub(super) const STATE_READY: u32 = 2;
const RECORD_FLAG_VALID: u32 = 1;
const RECORD_SIZE: u64 = 96;
mod record {
    pub const STATE: u64 = 0;
    pub const FLAGS: u64 = 4;
    pub const APIC_ID: u64 = 8;
    pub const LAST_ERROR: u64 = 12;
    pub const LAUNCH_GENERATION: u64 = 16;
    pub const STACK_BASE: u64 = 40;
    pub const STACK_PAGE_COUNT: u64 = 48;
    pub const CPU_LOCAL_BASE: u64 = 56;
    pub const CPU_LOCAL_PAGE_COUNT: u64 = 64;
    pub const STACK_BYTES: u64 = 72;
    pub const CPU_LOCAL_BYTES: u64 = 80;
    pub const ROLLBACK_ERROR: u64 = 88;
    pub const RESERVED: u64 = 92;
}

const REQUEST_SIZE: u64 = 128;
mod request {
    pub const ROOT_PHYSICAL: u64 = 32;
    pub const STACK_TOP: u64 = 40;
    pub const CPU_LOCAL: u64 = 56;
    pub const LAUNCH_GENERATION: u64 = 64;
    pub const VIRTUAL_ADDRESS_BITS: u64 = 104;
    pub const FLAGS: u64 = 108;
    pub const RESERVED: u64 = 112;
    pub const RESERVED2: u64 = 120;
}

const SPACE_INFO_SIZE: u64 = 64;
mod space {
    pub const FLAGS: u64 = 0;
    pub const ROOT_PHYSICAL: u64 = 8;
    pub const MAPPING_COUNT: u64 = 24;
    pub const MAPPING_CAPACITY: u64 = 28;
    pub const MAPPINGS_POINTER: u64 = 32;
}
const SPACE_FLAG_SEALED: u32 = 1 << 1;
const SPACE_FLAG_EVER_ACTIVATED: u32 = 1 << 2;
const SPACE_FLAG_RETIRING: u32 = 1 << 4;
const SPACE_MAPPING_SIZE: u64 = 40;
const SPACE_MAX_MAPPINGS: u32 = 256;
const SPACE_ERROR_LEDGER: u32 = 38;

const SPACE_CONTEXT_SIZE: u64 = 80;
const CONTEXT_TARGET_PAGING_INFO: u64 = 0;
const CONTEXT_ACTIVE_PAGING_INFO: u64 = 8;

const UNMAP_CONTEXT_SIZE: u64 = 56;
const UNMAP_CONTEXT_VALID: u32 = 1;
mod unmap {
    pub const SPACE_CONTEXT: u64 = 0;
    pub const WRITABLE_ALIAS_RESOLVER: u64 = 8;
    pub const RELEASE_TABLE_PAGE: u64 = 24;
    pub const FLAGS: u64 = 48;
    pub const RESERVED: u64 = 52;
}

const ADAPTER_SIZE: u64 = 40;
const ADAPTER_VALID: u32 = 1;
mod adapter {
    pub const MAP_PAGE: u64 = 0;
    pub const VERIFY_PAGE: u64 = 8;
    pub const COOKIE: u64 = 16;
    pub const UNMAP_CONTEXT: u64 = 24;
    pub const FLAGS: u64 = 32;
    pub const RESERVED: u64 = 36;
}
pub const MAP_COMMITTED: u32 = 0;
pub const MAP_UNCERTAIN: u32 = 1;
pub const MAP_FAILED: u32 = 2;
pub const MAP_EXISTING: u32 = 3;
pub const VERIFY_ABSENT: u32 = 0;
pub const VERIFY_PRESENT: u32 = 1;
pub const VERIFY_CONFLICT: u32 = 2;

const PAGING_INFO_SIZE: u64 = 64;
mod paging {
    pub const FLAGS: u64 = 0;
    pub const ROOT_PHYSICAL: u64 = 24;
    pub const PHYSICAL_ADDRESS_BITS: u64 = 48;
    pub const VIRTUAL_ADDRESS_BITS: u64 = 52;
    pub const LEVEL_COUNT: u64 = 56;
}
const PAGING_FLAG_VALID: u32 = 1;
/// `PAGING_MAP_FLAG_WRITE | PAGING_MAP_FLAG_NX`.
pub const MAP_FLAGS: u32 = 1 | 4;

const PAGE: u64 = 4096;
const PAGE_SHIFT: u32 = 12;
const MIN_STACK_BYTES: u64 = 4096;
const MAX_STACK_BYTES: u64 = 65536;
const MAX_CPU_LOCAL_BYTES: u64 = 16384;
const MAX_STACK_PAGES: u64 = 16;
const MAX_CPU_LOCAL_PAGES: u64 = 5;
pub const PAGE_OWNER_AP_STACK: u32 = 6;
pub const PAGE_OWNER_AP_CPU_LOCAL: u32 = 7;
const GUARD_OWNER_AP_STACK: u32 = 1;
const GUARD_RESERVATION_VALID: u32 = 1;

/// `PAGING_GUARD_RESERVATION`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GuardReservation {
    pub guard_virtual_base: u64,
    pub stack_virtual_base: u64,
    pub stack_page_count: u64,
    pub launch_generation: u64,
    pub apic_id: u32,
    pub owner_id: u32,
    pub virtual_address_bits: u32,
    pub flags: u32,
    pub reserved: u32,
    pub reserved2: u32,
}
const _: () = assert!(core::mem::size_of::<GuardReservation>() == 56);

/// `PAGING_SPACE_MAP_REQUEST`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MapRequest {
    pub virtual_base: u64,
    pub physical_base: u64,
    pub page_count: u64,
    pub owner_id: u32,
    pub map_flags: u32,
}

/// Kernel services the mapping transaction depends on.
pub trait Platform {
    fn interrupts_enabled(&mut self) -> bool;
    fn validate_pair(&mut self, info: u64, context: u64) -> u32;
    fn validate_ledger(&mut self, info: u64, context: u64) -> u32;
    /// Call an adapter `map_page` or `verify_page` callback.
    fn adapter(&mut self, callback: u64, target: u64, virtual_address: u64, physical: u64, flags: u32, cookie: u64)
        -> u32;
    /// `paging_space_register_verified`.
    fn register(&mut self, info: u64, context: u64, request: &MapRequest) -> u32;
    /// `paging_space_unmap_page`.
    fn unmap(&mut self, info: u64, unmap_context: u64, virtual_address: u64, owner: u32) -> u32;
    fn guard_reserve(&mut self, info: u64, context: u64, reservation: &GuardReservation) -> u32;
    fn guard_release(&mut self, info: u64, context: u64, reservation: &GuardReservation) -> u32;
}

// SAFETY (all helpers): callers pass addresses inside records validated to
// be nonzero, aligned and non-wrapping, or guaranteed by the caller.
unsafe fn r32(address: u64) -> u32 {
    // SAFETY: see above.
    unsafe { core::ptr::read_volatile(address as *const u32) }
}
unsafe fn r64(address: u64) -> u64 {
    // SAFETY: see above.
    unsafe { core::ptr::read_volatile(address as *const u64) }
}
unsafe fn w32(address: u64, value: u32) {
    // SAFETY: see above.
    unsafe { core::ptr::write_volatile(address as *mut u32, value) }
}
unsafe fn w64(address: u64, value: u64) {
    // SAFETY: see above.
    unsafe { core::ptr::write_volatile(address as *mut u64, value) }
}

/// Canonical-form check for a 48- or 57-bit virtual address space.
pub fn canonical(address: u64, bits: u32) -> bool {
    let shift = match bits {
        48 => 16,
        57 => 7,
        _ => return false,
    };
    (((address << shift) as i64) >> shift) as u64 == address
}

fn check(condition: bool, status: u32) -> Result<(), u32> {
    if condition {
        Ok(())
    } else {
        Err(status)
    }
}

/// The validated inputs shared by every phase.
#[derive(Clone, Copy)]
struct Job {
    txn: u64,
    rec: u64,
    info: u64,
    ctx: u64,
    adapter: u64,
    target: u64,
    stack_virtual: u64,
    cpu_virtual: u64,
    stack_pages: u64,
    cpu_pages: u64,
}

/// Run one entry point. See the module documentation.
///
/// # Safety
/// Nonzero pointers with the documented alignment are live records; the
/// adapter callbacks honor their contracts.
#[allow(clippy::too_many_arguments)]
pub unsafe fn map(
    txn: u64, rec: u64, req: u64, info: u64, ctx: u64, adapter: u64, mode: u32, platform: &mut impl Platform,
) -> u32 {
    let aligned = txn & 15 == 0 && rec & 15 == 0 && req & 15 == 0 && info & 7 == 0 && ctx & 7 == 0 && adapter & 7 == 0;
    if [txn, rec, req, info, ctx, adapter].contains(&0) || !aligned {
        return STATUS_INVALID;
    }
    // SAFETY: forwarded caller contract.
    match unsafe { run(txn, rec, req, info, ctx, adapter, mode, platform) } {
        Ok(status) | Err(status) => status,
    }
}

#[allow(clippy::too_many_arguments)]
unsafe fn run(
    txn: u64, rec: u64, req: u64, info: u64, ctx: u64, adapter: u64, mode: u32, platform: &mut impl Platform,
) -> Result<u32, u32> {
    // SAFETY: the six caller records are live; every reachable record is
    // checked before it is read.
    unsafe {
        let callers = [
            (txn, TXN_SIZE),
            (rec, RECORD_SIZE),
            (req, REQUEST_SIZE),
            (info, SPACE_INFO_SIZE),
            (ctx, SPACE_CONTEXT_SIZE),
            (adapter, ADAPTER_SIZE),
        ];
        for &(base, size) in &callers {
            check(base.checked_add(size).is_some(), STATUS_INVALID)?;
        }
        let unmap_context = r64(adapter + adapter::UNMAP_CONTEXT);
        for (index, &(a, a_len)) in callers.iter().enumerate() {
            for &(b, b_len) in callers.iter().skip(index + 1) {
                check(ranges_disjoint(a, a_len, b, b_len), STATUS_INVALID)?;
            }
        }
        check(r32(adapter + adapter::FLAGS) == ADAPTER_VALID, STATUS_INVALID)?;
        check(r32(adapter + adapter::RESERVED) == 0, STATUS_INVALID)?;
        check(r64(adapter + adapter::MAP_PAGE) != 0, STATUS_INVALID)?;
        check(r64(adapter + adapter::VERIFY_PAGE) != 0, STATUS_INVALID)?;
        check(unmap_context != 0 && unmap_context & 7 == 0, STATUS_INVALID)?;
        check(unmap_context.checked_add(UNMAP_CONTEXT_SIZE).is_some(), STATUS_INVALID)?;
        for &(base, size) in &callers {
            check(ranges_disjoint(base, size, unmap_context, UNMAP_CONTEXT_SIZE), STATUS_INVALID)?;
        }
        check(r32(unmap_context + unmap::FLAGS) == UNMAP_CONTEXT_VALID, STATUS_INVALID)?;
        check(r32(unmap_context + unmap::RESERVED) == 0, STATUS_INVALID)?;
        check(r64(unmap_context + unmap::SPACE_CONTEXT) == ctx, STATUS_INVALID)?;
        check(r64(unmap_context + unmap::WRITABLE_ALIAS_RESOLVER) != 0, STATUS_INVALID)?;
        check(r64(unmap_context + unmap::RELEASE_TABLE_PAGE) != 0, STATUS_INVALID)?;

        check(!platform.interrupts_enabled(), STATUS_LOCK)?;
        check(platform.validate_pair(info, ctx) == 0, STATUS_INVALID)?;
        let space_flags = r32(info + space::FLAGS);
        check(space_flags & (SPACE_FLAG_SEALED | SPACE_FLAG_EVER_ACTIVATED | SPACE_FLAG_RETIRING) == 0, STATUS_STATE)?;
        check(platform.validate_ledger(info, ctx) == 0, STATUS_INVALID)?;

        let mappings_bytes = u64::from(r32(info + space::MAPPING_CAPACITY)) * SPACE_MAPPING_SIZE;
        let mappings = r64(info + space::MAPPINGS_POINTER);
        for (base, size) in [
            (txn, TXN_SIZE),
            (rec, RECORD_SIZE),
            (req, REQUEST_SIZE),
            (adapter, ADAPTER_SIZE),
            (unmap_context, UNMAP_CONTEXT_SIZE),
        ] {
            check(ranges_disjoint(base, size, mappings, mappings_bytes), STATUS_INVALID)?;
        }

        let target = r64(ctx + CONTEXT_TARGET_PAGING_INFO);
        check(target != 0, STATUS_INVALID)?;
        let active = r64(ctx + CONTEXT_ACTIVE_PAGING_INFO);
        let others = [
            (txn, TXN_SIZE),
            (rec, RECORD_SIZE),
            (info, SPACE_INFO_SIZE),
            (ctx, SPACE_CONTEXT_SIZE),
            (req, REQUEST_SIZE),
            (adapter, ADAPTER_SIZE),
            (unmap_context, UNMAP_CONTEXT_SIZE),
        ];
        for snapshot in [target, active] {
            for &(base, size) in &others {
                check(ranges_disjoint(base, size, snapshot, PAGING_INFO_SIZE), STATUS_INVALID)?;
            }
        }
        check(ranges_disjoint(target, PAGING_INFO_SIZE, active, PAGING_INFO_SIZE), STATUS_INVALID)?;

        check(r32(target + paging::FLAGS) & PAGING_FLAG_VALID != 0, STATUS_INVALID)?;
        let root = r64(req + request::ROOT_PHYSICAL);
        check(root & (PAGE - 1) == 0, STATUS_INVALID)?;
        check(root == r64(info + space::ROOT_PHYSICAL), STATUS_INVALID)?;
        check(root == r64(target + paging::ROOT_PHYSICAL), STATUS_INVALID)?;
        let bits = r32(target + paging::VIRTUAL_ADDRESS_BITS);
        check(bits == 48 || bits == 57, STATUS_INVALID)?;
        check(bits == r32(req + request::VIRTUAL_ADDRESS_BITS), STATUS_INVALID)?;
        let levels = if bits == 48 { 4 } else { 5 };
        check(r32(target + paging::LEVEL_COUNT) == levels, STATUS_INVALID)?;

        check(r32(rec + record::STATE) == STATE_READY, STATUS_STATE)?;
        check(r32(rec + record::FLAGS) == RECORD_FLAG_VALID, STATUS_INVALID)?;
        check(r32(rec + record::RESERVED) == 0, STATUS_INVALID)?;
        check(r32(rec + record::LAST_ERROR) == 0 && r32(rec + record::ROLLBACK_ERROR) == 0, STATUS_INVALID)?;
        let launch = r64(rec + record::LAUNCH_GENERATION);
        check(launch != 0, STATUS_INVALID)?;
        check(r64(req + request::LAUNCH_GENERATION) == launch, STATUS_GENERATION)?;
        check(r32(req + request::FLAGS) == 0, STATUS_INVALID)?;
        check(r64(req + request::RESERVED) == 0 && r64(req + request::RESERVED2) == 0, STATUS_INVALID)?;

        let job = plan_extents(txn, rec, req, info, ctx, adapter, target, bits)?;

        let resume = resume_checks(&job, mode, launch)?;
        if let Resume::Rollback = resume {
            return Ok(rollback(txn, info, adapter, STATUS_OK, platform));
        }
        let fresh = matches!(resume, Resume::Fresh);
        check_capacity(&job, fresh)?;
        reserve_guard(&job, req, platform)?;
        if let Resume::Pending(owner) = resume {
            return Ok(if mode == MODE_MAPPING_RECOVERY {
                recover_mapping(&job, owner, platform)
            } else {
                recover_ledger(&job, owner, platform)
            });
        }
        if fresh {
            let fields: [(u64, u64); 14] = [
                (txn::RESOURCE_RECORD, rec),
                (txn::SPACE_INFO, info),
                (txn::SPACE_CONTEXT, ctx),
                (txn::STACK_VIRTUAL_BASE, job.stack_virtual),
                (txn::CPU_LOCAL_VIRTUAL_BASE, job.cpu_virtual),
                (txn::STACK_PAGE_COUNT, job.stack_pages),
                (txn::CPU_LOCAL_PAGE_COUNT, job.cpu_pages),
                (txn::STACK_MAPPED, 0),
                (txn::CPU_LOCAL_MAPPED, 0),
                (txn::STACK_LEDGERED, 0),
                (txn::CPU_LOCAL_LEDGERED, 0),
                (txn::PENDING_VIRTUAL, 0),
                (txn::PENDING_PHYSICAL, 0),
                (txn::GENERATION, launch),
            ];
            w32(txn + txn::STATE, TXN_PREPARED);
            w32(txn + txn::FLAGS, TXN_FLAG_VALID);
            w32(txn + txn::LAST_ERROR, 0);
            w32(txn + txn::ROLLBACK_ERROR, 0);
            for (field, value) in fields {
                w64(txn + field, value);
            }
            w32(txn + txn::PENDING_KIND, PENDING_NONE);
            w32(txn + txn::RESERVED, 0);
        }
        Ok(map_remaining(&job, platform))
    }
}

/// Validate the stack and CPU-local extents in both address spaces.
#[allow(clippy::too_many_arguments)]
unsafe fn plan_extents(
    txn: u64, rec: u64, req: u64, info: u64, ctx: u64, adapter: u64, target: u64, bits: u32,
) -> Result<Job, u32> {
    // SAFETY: validated records.
    unsafe {
        let stack_bytes = r64(rec + record::STACK_BYTES);
        check(
            (MIN_STACK_BYTES..=MAX_STACK_BYTES).contains(&stack_bytes) && stack_bytes & (PAGE - 1) == 0,
            STATUS_INVALID,
        )?;
        let stack_pages = stack_bytes >> PAGE_SHIFT;
        check(stack_pages == r64(rec + record::STACK_PAGE_COUNT), STATUS_INVALID)?;
        check((1..=MAX_STACK_PAGES).contains(&stack_pages), STATUS_INVALID)?;
        let stack_top = r64(req + request::STACK_TOP);
        check(stack_top & (PAGE - 1) == 0 && stack_top >= stack_bytes, STATUS_INVALID)?;
        let stack_virtual = stack_top - stack_bytes;
        let stack_virtual_end = stack_virtual.checked_add(stack_pages << PAGE_SHIFT).ok_or(STATUS_INVALID)?;
        check(stack_virtual_end == stack_top, STATUS_INVALID)?;

        let cpu_bytes = r64(rec + record::CPU_LOCAL_BYTES);
        check(cpu_bytes != 0 && cpu_bytes <= MAX_CPU_LOCAL_BYTES, STATUS_INVALID)?;
        let cpu_local = r64(req + request::CPU_LOCAL);
        check(cpu_local != 0, STATUS_INVALID)?;
        let cpu_pages = (cpu_bytes + (cpu_local & (PAGE - 1)) + (PAGE - 1)) >> PAGE_SHIFT;
        check(cpu_pages == r64(rec + record::CPU_LOCAL_PAGE_COUNT), STATUS_INVALID)?;
        check((1..=MAX_CPU_LOCAL_PAGES).contains(&cpu_pages), STATUS_INVALID)?;
        let cpu_virtual = cpu_local & !(PAGE - 1);

        let physical_bits = r32(target + paging::PHYSICAL_ADDRESS_BITS);
        check((32..=52).contains(&physical_bits), STATUS_INVALID)?;
        let stack_base = r64(rec + record::STACK_BASE);
        check(stack_base != 0 && stack_base & (PAGE - 1) == 0, STATUS_INVALID)?;
        let stack_end = stack_base.checked_add(stack_pages << PAGE_SHIFT).ok_or(STATUS_INVALID)?;
        check((stack_end - 1) >> physical_bits == 0, STATUS_INVALID)?;
        let cpu_base = r64(rec + record::CPU_LOCAL_BASE);
        check(cpu_base != 0 && cpu_base & (PAGE - 1) == 0, STATUS_INVALID)?;
        let cpu_end = cpu_base.checked_add(cpu_pages << PAGE_SHIFT).ok_or(STATUS_INVALID)?;
        check((cpu_end - 1) >> physical_bits == 0, STATUS_INVALID)?;
        check(stack_base >= cpu_end || cpu_base >= stack_end, STATUS_INVALID)?;

        let cpu_virtual_end = cpu_virtual.checked_add(cpu_pages << PAGE_SHIFT).ok_or(STATUS_INVALID)?;
        for address in [stack_virtual, stack_top, stack_virtual_end - 1, cpu_virtual, cpu_virtual_end - 1] {
            check(canonical(address, bits), STATUS_INVALID)?;
        }
        check(stack_virtual_end <= cpu_virtual || cpu_virtual_end <= stack_virtual, STATUS_INVALID)?;

        Ok(Job { txn, rec, info, ctx, adapter, target, stack_virtual, cpu_virtual, stack_pages, cpu_pages })
    }
}

enum Resume {
    /// EMPTY, zeroed transaction: initialize after the guard reservation.
    Fresh,
    /// PREPARED with nothing mapped yet.
    Continue,
    /// A recovery mode whose journaled page belongs to this owner.
    Pending(u32),
    /// Retry a recorded rollback.
    Rollback,
}

unsafe fn resume_checks(job: &Job, mode: u32, launch: u64) -> Result<Resume, u32> {
    let t = job.txn;
    // SAFETY: validated transaction and record.
    unsafe {
        let state = r32(t + txn::STATE);
        if state == TXN_EMPTY {
            check(mode == MODE_INITIAL, STATUS_STATE)?;
            let zeroed = (0..TXN_SIZE / 8).all(|word| r64(t + word * 8) == 0);
            check(zeroed, STATUS_INVALID)?;
            return Ok(Resume::Fresh);
        }
        let expected = match mode {
            MODE_INITIAL => state == TXN_PREPARED,
            MODE_MAPPING_RECOVERY => state == TXN_MAPPING_RECOVERY,
            MODE_LEDGER_RECOVERY => state == TXN_COMMITTED_UNLEDGERED || state == TXN_LEDGER_PARTIAL,
            MODE_ROLLBACK => state == TXN_ROLLBACK_REQUIRED,
            _ => false,
        };
        check(expected, STATUS_STATE)?;
        check(r32(t + txn::FLAGS) == TXN_FLAG_VALID && r32(t + txn::RESERVED) == 0, STATUS_INVALID)?;
        check(r64(t + txn::RESOURCE_RECORD) == job.rec, STATUS_INVALID)?;
        check(r64(t + txn::SPACE_INFO) == job.info, STATUS_INVALID)?;
        check(r64(t + txn::SPACE_CONTEXT) == job.ctx, STATUS_INVALID)?;
        check(r64(t + txn::GENERATION) == launch, STATUS_GENERATION)?;
        check(r64(t + txn::STACK_VIRTUAL_BASE) == job.stack_virtual, STATUS_INVALID)?;
        check(r64(t + txn::CPU_LOCAL_VIRTUAL_BASE) == job.cpu_virtual, STATUS_INVALID)?;
        check(r64(t + txn::STACK_PAGE_COUNT) == job.stack_pages, STATUS_INVALID)?;
        check(r64(t + txn::CPU_LOCAL_PAGE_COUNT) == job.cpu_pages, STATUS_INVALID)?;
        let stack_mapped = r64(t + txn::STACK_MAPPED);
        let stack_ledgered = r64(t + txn::STACK_LEDGERED);
        let cpu_mapped = r64(t + txn::CPU_LOCAL_MAPPED);
        let cpu_ledgered = r64(t + txn::CPU_LOCAL_LEDGERED);
        check(stack_mapped <= job.stack_pages && stack_ledgered <= stack_mapped, STATUS_INVALID)?;
        check(cpu_mapped <= job.cpu_pages && cpu_ledgered <= cpu_mapped, STATUS_INVALID)?;
        let pending_virtual = r64(t + txn::PENDING_VIRTUAL);
        let pending_physical = r64(t + txn::PENDING_PHYSICAL);
        let kind = r32(t + txn::PENDING_KIND);
        let no_pending = pending_virtual == 0 && pending_physical == 0 && kind == PENDING_NONE;

        if mode == MODE_INITIAL {
            check(no_pending, STATUS_INVALID)?;
            check(stack_mapped == 0 && cpu_mapped == 0 && stack_ledgered == 0 && cpu_ledgered == 0, STATUS_STATE)?;
            return Ok(Resume::Continue);
        }
        if mode == MODE_ROLLBACK {
            check(no_pending, STATUS_INVALID)?;
            let rollback_error = r32(t + txn::ROLLBACK_ERROR);
            check(rollback_error != 0, STATUS_INVALID)?;
            check(stack_mapped == stack_ledgered && cpu_mapped == cpu_ledgered, STATUS_INVALID)?;
            // With nothing ledgered, only a failed guard release is left.
            if stack_ledgered + cpu_ledgered == 0 {
                check(rollback_error == STATUS_GUARD, STATUS_INVALID)?;
            }
            return Ok(Resume::Rollback);
        }

        let ledger = mode == MODE_LEDGER_RECOVERY;
        // In ledger recovery the pending page is mapped but not ledgered;
        // in mapping recovery it is neither.
        let next_index = |mapped: u64, ledgered: u64, pages: u64| -> Result<u64, u32> {
            if ledger {
                check(mapped != 0 && mapped == ledgered + 1, STATUS_INVALID)?;
                Ok(mapped - 1)
            } else {
                check(mapped < pages && mapped == ledgered, STATUS_INVALID)?;
                Ok(mapped)
            }
        };
        let (index, virtual_base, physical_base, owner) = match kind {
            PENDING_STACK => {
                check(cpu_mapped == 0 && cpu_ledgered == 0, STATUS_INVALID)?;
                let index = next_index(stack_mapped, stack_ledgered, job.stack_pages)?;
                (index, job.stack_virtual, r64(job.rec + record::STACK_BASE), PAGE_OWNER_AP_STACK)
            }
            PENDING_CPU_LOCAL => {
                check(stack_mapped == job.stack_pages && stack_ledgered == job.stack_pages, STATUS_INVALID)?;
                let index = next_index(cpu_mapped, cpu_ledgered, job.cpu_pages)?;
                (index, job.cpu_virtual, r64(job.rec + record::CPU_LOCAL_BASE), PAGE_OWNER_AP_CPU_LOCAL)
            }
            _ => return Err(STATUS_INVALID),
        };
        let offset = index << PAGE_SHIFT;
        check(virtual_base.checked_add(offset) == Some(pending_virtual), STATUS_INVALID)?;
        check(physical_base.checked_add(offset) == Some(pending_physical), STATUS_INVALID)?;
        check(pending_virtual != 0 && pending_virtual & (PAGE - 1) == 0, STATUS_INVALID)?;
        check(pending_physical != 0 && pending_physical & (PAGE - 1) == 0, STATUS_INVALID)?;
        Ok(Resume::Pending(owner))
    }
}

/// The ledger must have room for every page still to be registered.
unsafe fn check_capacity(job: &Job, fresh: bool) -> Result<(), u32> {
    // SAFETY: validated paging-space record and transaction.
    unsafe {
        let capacity = r32(job.info + space::MAPPING_CAPACITY);
        check(capacity != 0 && capacity <= SPACE_MAX_MAPPINGS, STATUS_CAPACITY)?;
        let count = r32(job.info + space::MAPPING_COUNT);
        check(count <= capacity, STATUS_CAPACITY)?;
        let mut remaining = job.stack_pages + job.cpu_pages;
        if !fresh {
            let ledgered = r64(job.txn + txn::STACK_LEDGERED)
                .checked_add(r64(job.txn + txn::CPU_LOCAL_LEDGERED))
                .ok_or(STATUS_CAPACITY)?;
            check(ledgered <= remaining, STATUS_CAPACITY)?;
            // A resumed transaction already holds its ledger rows.
            remaining = 0;
        }
        check(u64::from(count) + remaining <= u64::from(capacity), STATUS_CAPACITY)
    }
}

/// Reserve the unmapped guard page directly below the stack.
unsafe fn reserve_guard(job: &Job, req: u64, platform: &mut impl Platform) -> Result<(), u32> {
    let guard = job.stack_virtual.checked_sub(PAGE).ok_or(STATUS_GUARD)?;
    // SAFETY: validated record and request.
    let reservation = unsafe {
        GuardReservation {
            guard_virtual_base: guard,
            stack_virtual_base: job.stack_virtual,
            stack_page_count: job.stack_pages,
            launch_generation: r64(job.rec + record::LAUNCH_GENERATION),
            apic_id: r32(job.rec + record::APIC_ID),
            owner_id: GUARD_OWNER_AP_STACK,
            virtual_address_bits: r32(req + request::VIRTUAL_ADDRESS_BITS),
            flags: GUARD_RESERVATION_VALID,
            reserved: 0,
            reserved2: 0,
        }
    };
    check(platform.guard_reserve(job.info, job.ctx, &reservation) == 0, STATUS_GUARD)
}

fn map_page(job: &Job, platform: &mut impl Platform, virtual_address: u64, physical: u64) -> u32 {
    // SAFETY: validated adapter record.
    let (callback, cookie) = unsafe { (r64(job.adapter + adapter::MAP_PAGE), r64(job.adapter + adapter::COOKIE)) };
    platform.adapter(callback, job.target, virtual_address, physical, MAP_FLAGS, cookie)
}

fn verify_page(job: &Job, platform: &mut impl Platform, virtual_address: u64, physical: u64) -> u32 {
    // SAFETY: validated adapter record.
    let (callback, cookie) = unsafe { (r64(job.adapter + adapter::VERIFY_PAGE), r64(job.adapter + adapter::COOKIE)) };
    platform.adapter(callback, job.target, virtual_address, physical, MAP_FLAGS, cookie)
}

fn register(job: &Job, platform: &mut impl Platform, virtual_address: u64, physical: u64, owner: u32) -> u32 {
    let request =
        MapRequest { virtual_base: virtual_address, physical_base: physical, page_count: 1, owner_id: owner, map_flags: MAP_FLAGS };
    platform.register(job.info, job.ctx, &request)
}

unsafe fn bump(address: u64) {
    // SAFETY: a validated transaction counter.
    unsafe { w64(address, r64(address).wrapping_add(1)) };
}

unsafe fn clear_pending(t: u64) {
    // SAFETY: validated transaction.
    unsafe {
        w64(t + txn::PENDING_VIRTUAL, 0);
        w64(t + txn::PENDING_PHYSICAL, 0);
        w32(t + txn::PENDING_KIND, PENDING_NONE);
    }
}

fn counters(kind: u32) -> (u64, u64) {
    if kind == PENDING_STACK {
        (txn::STACK_MAPPED, txn::STACK_LEDGERED)
    } else {
        (txn::CPU_LOCAL_MAPPED, txn::CPU_LOCAL_LEDGERED)
    }
}

/// Settle the journaled page whose mapping outcome was not known.
fn recover_mapping(job: &Job, owner: u32, platform: &mut impl Platform) -> u32 {
    let t = job.txn;
    // SAFETY: validated transaction.
    let (pending_virtual, pending_physical, kind) =
        unsafe { (r64(t + txn::PENDING_VIRTUAL), r64(t + txn::PENDING_PHYSICAL), r32(t + txn::PENDING_KIND)) };
    let present = match verify_page(job, platform, pending_virtual, pending_physical) {
        VERIFY_PRESENT => true,
        VERIFY_ABSENT => match map_page(job, platform, pending_virtual, pending_physical) {
            MAP_COMMITTED => verify_page(job, platform, pending_virtual, pending_physical) == VERIFY_PRESENT,
            MAP_FAILED => {
                // SAFETY: validated transaction.
                unsafe {
                    clear_pending(t);
                    w32(t + txn::LAST_ERROR, STATUS_MAP_FAILED);
                }
                return rollback(t, job.info, job.adapter, STATUS_MAP_FAILED, platform);
            }
            MAP_EXISTING => return recovery_stuck(t, STATUS_MAP_CONFLICT),
            _ => false,
        },
        VERIFY_CONFLICT => return recovery_stuck(t, STATUS_MAP_CONFLICT),
        _ => false,
    };
    if !present {
        return recovery_stuck(t, STATUS_MAP_UNCERTAIN);
    }
    let (mapped, ledgered) = counters(kind);
    // SAFETY: validated transaction.
    unsafe { bump(t + mapped) };
    let error = register(job, platform, pending_virtual, pending_physical, owner);
    if error != 0 {
        return ledger_failed(t, error);
    }
    // SAFETY: validated transaction.
    unsafe {
        bump(t + ledgered);
        clear_pending(t);
    }
    map_remaining(job, platform)
}

fn recovery_stuck(t: u64, status: u32) -> u32 {
    // SAFETY: validated transaction.
    unsafe {
        w32(t + txn::STATE, TXN_MAPPING_RECOVERY);
        w32(t + txn::LAST_ERROR, status);
    }
    status
}

/// Retry registering the journaled page, which must still be mapped.
fn recover_ledger(job: &Job, owner: u32, platform: &mut impl Platform) -> u32 {
    let t = job.txn;
    // SAFETY: validated transaction.
    let (pending_virtual, pending_physical, kind) =
        unsafe { (r64(t + txn::PENDING_VIRTUAL), r64(t + txn::PENDING_PHYSICAL), r32(t + txn::PENDING_KIND)) };
    if verify_page(job, platform, pending_virtual, pending_physical) != VERIFY_PRESENT {
        // SAFETY: validated transaction.
        unsafe { w32(t + txn::LAST_ERROR, STATUS_MAP_UNCERTAIN) };
        return STATUS_MAP_UNCERTAIN;
    }
    let error = register(job, platform, pending_virtual, pending_physical, owner);
    if error != 0 {
        return ledger_failed(t, error);
    }
    // SAFETY: validated transaction.
    unsafe {
        bump(t + counters(kind).1);
        clear_pending(t);
    }
    map_remaining(job, platform)
}

fn ledger_failed(t: u64, error: u32) -> u32 {
    // SAFETY: validated transaction.
    unsafe {
        w32(t + txn::LAST_ERROR, error);
        let ledgered = r64(t + txn::STACK_LEDGERED).wrapping_add(r64(t + txn::CPU_LOCAL_LEDGERED));
        let state = if ledgered == 0 { TXN_COMMITTED_UNLEDGERED } else { TXN_LEDGER_PARTIAL };
        w32(t + txn::STATE, state);
    }
    STATUS_LEDGER
}

/// Map, verify and ledger every remaining stack page, then every remaining
/// CPU-local page.
fn map_remaining(job: &Job, platform: &mut impl Platform) -> u32 {
    let t = job.txn;
    // SAFETY: validated transaction and record.
    let (stack_base, cpu_base) = unsafe { (r64(job.rec + record::STACK_BASE), r64(job.rec + record::CPU_LOCAL_BASE)) };
    let phases = [
        (TXN_MAPPING_STACK, PENDING_STACK, job.stack_virtual, stack_base, job.stack_pages, PAGE_OWNER_AP_STACK),
        (TXN_MAPPING_CPU_LOCAL, PENDING_CPU_LOCAL, job.cpu_virtual, cpu_base, job.cpu_pages, PAGE_OWNER_AP_CPU_LOCAL),
    ];
    for (state, kind, virtual_base, physical_base, pages, owner) in phases {
        let (mapped, ledgered) = counters(kind);
        // SAFETY: validated transaction.
        unsafe { w32(t + txn::STATE, state) };
        loop {
            // SAFETY: validated transaction.
            let index = unsafe { r64(t + mapped) };
            if index >= pages {
                break;
            }
            let offset = index << PAGE_SHIFT;
            let (Some(virtual_address), Some(physical)) =
                (virtual_base.checked_add(offset), physical_base.checked_add(offset))
            else {
                // SAFETY: validated transaction.
                unsafe { w32(t + txn::LAST_ERROR, STATUS_INVALID) };
                return rollback(t, job.info, job.adapter, STATUS_INVALID, platform);
            };
            // SAFETY: validated transaction; journal before mapping.
            unsafe {
                w32(t + txn::PENDING_KIND, kind);
                w64(t + txn::PENDING_VIRTUAL, virtual_address);
                w64(t + txn::PENDING_PHYSICAL, physical);
            }
            core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
            let failure = match map_page(job, platform, virtual_address, physical) {
                MAP_COMMITTED => {
                    if verify_page(job, platform, virtual_address, physical) != VERIFY_PRESENT {
                        return recovery_stuck(t, STATUS_MAP_UNCERTAIN);
                    }
                    // SAFETY: validated transaction.
                    unsafe { bump(t + mapped) };
                    let error = register(job, platform, virtual_address, physical, owner);
                    if error != 0 {
                        return ledger_failed(t, error);
                    }
                    // SAFETY: validated transaction.
                    unsafe {
                        bump(t + ledgered);
                        clear_pending(t);
                    }
                    continue;
                }
                MAP_UNCERTAIN => return recovery_stuck(t, STATUS_MAP_UNCERTAIN),
                MAP_EXISTING => STATUS_MAP_CONFLICT,
                _ => STATUS_MAP_FAILED,
            };
            // SAFETY: validated transaction.
            unsafe {
                clear_pending(t);
                w32(t + txn::LAST_ERROR, failure);
            }
            return rollback(t, job.info, job.adapter, failure, platform);
        }
    }
    // SAFETY: validated transaction.
    unsafe {
        w32(t + txn::STATE, TXN_LEDGERED);
        w32(t + txn::LAST_ERROR, 0);
        w32(t + txn::ROLLBACK_ERROR, 0);
    }
    STATUS_OK
}

/// Unmap every ledgered page, CPU-local first and newest first, then
/// release the stack guard. On success the transaction returns to PREPARED
/// and `status` is reported; otherwise it is left ROLLBACK_REQUIRED.
fn rollback(t: u64, info: u64, adapter: u64, status: u32, platform: &mut impl Platform) -> u32 {
    // SAFETY: the transaction and adapter were validated by the caller; the
    // records it names are checked before use.
    unsafe {
        let unmap_context = r64(adapter + adapter::UNMAP_CONTEXT);
        let fail = |rollback_error: u32| {
            // SAFETY: validated transaction.
            unsafe {
                w32(t + txn::ROLLBACK_ERROR, rollback_error);
                w32(t + txn::STATE, TXN_ROLLBACK_REQUIRED);
            }
            STATUS_ROLLBACK
        };
        let extents = [
            (txn::CPU_LOCAL_LEDGERED, txn::CPU_LOCAL_MAPPED, txn::CPU_LOCAL_VIRTUAL_BASE, PAGE_OWNER_AP_CPU_LOCAL),
            (txn::STACK_LEDGERED, txn::STACK_MAPPED, txn::STACK_VIRTUAL_BASE, PAGE_OWNER_AP_STACK),
        ];
        for (ledgered, mapped, base, owner) in extents {
            loop {
                let count = r64(t + ledgered);
                if count == 0 {
                    break;
                }
                let Some(virtual_address) = r64(t + base).checked_add((count - 1) << PAGE_SHIFT) else {
                    return fail(SPACE_ERROR_LEDGER);
                };
                let error = platform.unmap(info, unmap_context, virtual_address, owner);
                if error != 0 {
                    return fail(error);
                }
                w64(t + mapped, r64(t + mapped).wrapping_sub(1));
                w64(t + ledgered, count - 1);
            }
        }
        let stack_virtual = r64(t + txn::STACK_VIRTUAL_BASE);
        let Some(guard) = stack_virtual.checked_sub(PAGE) else {
            return fail(SPACE_ERROR_LEDGER);
        };
        let rec = r64(t + txn::RESOURCE_RECORD);
        let ctx = r64(t + txn::SPACE_CONTEXT);
        if rec == 0 || ctx == 0 {
            return fail(SPACE_ERROR_LEDGER);
        }
        let target = r64(ctx + CONTEXT_TARGET_PAGING_INFO);
        if target == 0 {
            return fail(SPACE_ERROR_LEDGER);
        }
        let reservation = GuardReservation {
            guard_virtual_base: guard,
            stack_virtual_base: stack_virtual,
            stack_page_count: r64(t + txn::STACK_PAGE_COUNT),
            launch_generation: r64(t + txn::GENERATION),
            apic_id: r32(rec + record::APIC_ID),
            owner_id: GUARD_OWNER_AP_STACK,
            virtual_address_bits: r32(target + paging::VIRTUAL_ADDRESS_BITS),
            flags: GUARD_RESERVATION_VALID,
            reserved: 0,
            reserved2: 0,
        };
        let error = platform.guard_release(info, ctx, &reservation);
        if error != 0 {
            w32(t + txn::LAST_ERROR, error);
            return fail(STATUS_GUARD);
        }
        w32(t + txn::STATE, TXN_PREPARED);
        w32(t + txn::ROLLBACK_ERROR, 0);
        w32(t + txn::LAST_ERROR, 0);
    }
    status
}

#[cfg(not(test))]
mod kernel {
    use super::{
        map, GuardReservation, MapRequest, Platform, MODE_INITIAL, MODE_LEDGER_RECOVERY, MODE_MAPPING_RECOVERY,
        MODE_ROLLBACK,
    };

    extern "sysv64" {
        fn paging_space_validate_pair(info: u64, context: u64) -> u32;
        fn paging_space_validate_ledger(info: u64, context: u64) -> u32;
        fn paging_space_register_verified(info: u64, context: u64, request: *const MapRequest) -> u32;
        fn paging_space_unmap_page(info: u64, unmap: u64, virtual_address: u64, owner: u32) -> u32;
        fn paging_guard_reserve(info: u64, context: u64, reservation: *const GuardReservation) -> u32;
        fn paging_guard_release(info: u64, context: u64, reservation: *const GuardReservation) -> u32;
    }

    type Adapter = unsafe extern "sysv64" fn(u64, u64, u64, u32, u64) -> u32;

    struct Kernel;

    impl Platform for Kernel {
        fn interrupts_enabled(&mut self) -> bool {
            let flags: u64;
            // SAFETY: reads RFLAGS.
            unsafe { core::arch::asm!("pushfq", "pop {}", out(reg) flags, options(nomem, preserves_flags)) };
            flags & 0x200 != 0
        }
        fn validate_pair(&mut self, info: u64, context: u64) -> u32 {
            // SAFETY: read-only validation of caller records.
            unsafe { paging_space_validate_pair(info, context) }
        }
        fn validate_ledger(&mut self, info: u64, context: u64) -> u32 {
            // SAFETY: read-only validation of caller records.
            unsafe { paging_space_validate_ledger(info, context) }
        }
        fn adapter(&mut self, callback: u64, target: u64, va: u64, pa: u64, flags: u32, cookie: u64) -> u32 {
            // SAFETY: a nonzero adapter callback with the documented ABI.
            let function: Adapter = unsafe { core::mem::transmute(callback as usize) };
            // SAFETY: the adapter honors its contract.
            unsafe { function(target, va, pa, flags, cookie) }
        }
        fn register(&mut self, info: u64, context: u64, request: &MapRequest) -> u32 {
            // SAFETY: validated paging space; one verified page.
            unsafe { paging_space_register_verified(info, context, request) }
        }
        fn unmap(&mut self, info: u64, unmap: u64, va: u64, owner: u32) -> u32 {
            // SAFETY: validated paging space and unmap context.
            unsafe { paging_space_unmap_page(info, unmap, va, owner) }
        }
        fn guard_reserve(&mut self, info: u64, context: u64, reservation: &GuardReservation) -> u32 {
            // SAFETY: validated paging space.
            unsafe { paging_guard_reserve(info, context, reservation) }
        }
        fn guard_release(&mut self, info: u64, context: u64, reservation: &GuardReservation) -> u32 {
            // SAFETY: validated paging space.
            unsafe { paging_guard_release(info, context, reservation) }
        }
    }

    /// See the module documentation.
    ///
    /// # Safety
    /// See [`map`].
    #[no_mangle]
    pub unsafe extern "sysv64" fn ap_trampoline_resources_map(txn: u64, rec: u64, req: u64, info: u64, ctx: u64, adapter: u64) -> u32 {
        // SAFETY: forwarded caller contract.
        unsafe { map(txn, rec, req, info, ctx, adapter, MODE_INITIAL, &mut Kernel) }
    }

    /// See the module documentation.
    ///
    /// # Safety
    /// See [`map`].
    #[no_mangle]
    pub unsafe extern "sysv64" fn ap_trampoline_resources_map_recover(txn: u64, rec: u64, req: u64, info: u64, ctx: u64, adapter: u64) -> u32 {
        // SAFETY: forwarded caller contract.
        unsafe { map(txn, rec, req, info, ctx, adapter, MODE_MAPPING_RECOVERY, &mut Kernel) }
    }

    /// See the module documentation.
    ///
    /// # Safety
    /// See [`map`].
    #[no_mangle]
    pub unsafe extern "sysv64" fn ap_trampoline_resources_ledger_recover(txn: u64, rec: u64, req: u64, info: u64, ctx: u64, adapter: u64) -> u32 {
        // SAFETY: forwarded caller contract.
        unsafe { map(txn, rec, req, info, ctx, adapter, MODE_LEDGER_RECOVERY, &mut Kernel) }
    }

    /// See the module documentation.
    ///
    /// # Safety
    /// See [`map`].
    #[no_mangle]
    pub unsafe extern "sysv64" fn ap_trampoline_resources_map_rollback_recover(txn: u64, rec: u64, req: u64, info: u64, ctx: u64, adapter: u64) -> u32 {
        // SAFETY: forwarded caller contract.
        unsafe { map(txn, rec, req, info, ctx, adapter, MODE_ROLLBACK, &mut Kernel) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeSet, VecDeque};
    use std::vec::Vec;

    const MAP_FN: u64 = 0x1000;
    const VERIFY_FN: u64 = 0x2000;
    const STACK_TOP: u64 = 0xFFFF_9000_0001_0000;
    const CPU_LOCAL: u64 = 0xFFFF_9100_0000_0F00;
    const STACK_PHYS: u64 = 0x0300_0000;
    const CPU_PHYS: u64 = 0x0310_0000;
    const ROOT: u64 = 0x0020_0000;

    #[repr(C, align(16))]
    struct World {
        txn: [u64; 18],
        record: [u64; 12],
        _pad: [u64; 4],
        request: [u64; 16],
        info: [u64; 8],
        ctx: [u64; 10],
        adapter: [u64; 5],
        unmap: [u64; 7],
        target: [u64; 8],
        active: [u64; 8],
        mappings: [u64; 5 * 8],
    }

    fn set32(slot: &mut [u64], offset: u64, value: u32) {
        let word = &mut slot[(offset / 8) as usize];
        let shift = (offset % 8) * 8;
        *word = (*word & !(0xFFFF_FFFF << shift)) | (u64::from(value) << shift);
    }
    fn get32(slot: &[u64], offset: u64) -> u32 {
        (slot[(offset / 8) as usize] >> ((offset % 8) * 8)) as u32
    }
    fn set64(slot: &mut [u64], offset: u64, value: u64) {
        slot[(offset / 8) as usize] = value;
    }
    fn get64(slot: &[u64], offset: u64) -> u64 {
        slot[(offset / 8) as usize]
    }

    impl World {
        fn new() -> Box<Self> {
            let mut w = Box::new(World {
                txn: [0; 18],
                record: [0; 12],
                _pad: [0; 4],
                request: [0; 16],
                info: [0; 8],
                ctx: [0; 10],
                adapter: [0; 5],
                unmap: [0; 7],
                target: [0; 8],
                active: [0; 8],
                mappings: [0; 40],
            });
            let (ctx, unmap, target, active, mappings) = (
                w.ctx.as_ptr() as u64,
                w.unmap.as_ptr() as u64,
                w.target.as_ptr() as u64,
                w.active.as_ptr() as u64,
                w.mappings.as_ptr() as u64,
            );
            let r = &mut w.record;
            set32(r, record::STATE, STATE_READY);
            set32(r, record::FLAGS, RECORD_FLAG_VALID);
            set32(r, record::APIC_ID, 2);
            set64(r, record::LAUNCH_GENERATION, 5);
            set64(r, record::STACK_BASE, STACK_PHYS);
            set64(r, record::STACK_PAGE_COUNT, 2);
            set64(r, record::CPU_LOCAL_BASE, CPU_PHYS);
            set64(r, record::CPU_LOCAL_PAGE_COUNT, 2);
            set64(r, record::STACK_BYTES, 0x2000);
            set64(r, record::CPU_LOCAL_BYTES, 0x200);
            let q = &mut w.request;
            set64(q, request::ROOT_PHYSICAL, ROOT);
            set64(q, request::STACK_TOP, STACK_TOP);
            set64(q, request::CPU_LOCAL, CPU_LOCAL);
            set64(q, request::LAUNCH_GENERATION, 5);
            set32(q, request::VIRTUAL_ADDRESS_BITS, 48);
            set64(&mut w.info, space::ROOT_PHYSICAL, ROOT);
            set32(&mut w.info, space::MAPPING_COUNT, 1);
            set32(&mut w.info, space::MAPPING_CAPACITY, 8);
            set64(&mut w.info, space::MAPPINGS_POINTER, mappings);
            set64(&mut w.ctx, CONTEXT_TARGET_PAGING_INFO, target);
            set64(&mut w.ctx, CONTEXT_ACTIVE_PAGING_INFO, active);
            set64(&mut w.adapter, adapter::MAP_PAGE, MAP_FN);
            set64(&mut w.adapter, adapter::VERIFY_PAGE, VERIFY_FN);
            set64(&mut w.adapter, adapter::COOKIE, 0xC0);
            set64(&mut w.adapter, adapter::UNMAP_CONTEXT, unmap);
            set32(&mut w.adapter, adapter::FLAGS, ADAPTER_VALID);
            set64(&mut w.unmap, unmap::SPACE_CONTEXT, ctx);
            set64(&mut w.unmap, unmap::WRITABLE_ALIAS_RESOLVER, 1);
            set64(&mut w.unmap, unmap::RELEASE_TABLE_PAGE, 1);
            set32(&mut w.unmap, unmap::FLAGS, UNMAP_CONTEXT_VALID);
            let t = &mut w.target;
            set32(t, paging::FLAGS, PAGING_FLAG_VALID);
            set64(t, paging::ROOT_PHYSICAL, ROOT);
            set32(t, paging::PHYSICAL_ADDRESS_BITS, 40);
            set32(t, paging::VIRTUAL_ADDRESS_BITS, 48);
            set32(t, paging::LEVEL_COUNT, 4);
            w
        }
        fn run(&self, mode: u32, fake: &mut Fake) -> u32 {
            let p = |s: &[u64]| s.as_ptr() as u64;
            // SAFETY: the world holds live records.
            unsafe {
                map(p(&self.txn), p(&self.record), p(&self.request), p(&self.info), p(&self.ctx), p(&self.adapter), mode, fake)
            }
        }
        fn state(&self) -> u32 {
            get32(&self.txn, txn::STATE)
        }
    }

    #[derive(Default)]
    struct Fake {
        mapped: BTreeSet<u64>,
        map_results: VecDeque<u32>,
        verify_results: VecDeque<u32>,
        register_errors: VecDeque<u32>,
        unmap_error: u32,
        guard_release_error: u32,
        registered: Vec<MapRequest>,
        unmapped: Vec<(u64, u32)>,
        reserves: Vec<GuardReservation>,
        releases: Vec<GuardReservation>,
        interrupts: bool,
    }

    impl Platform for Fake {
        fn interrupts_enabled(&mut self) -> bool {
            self.interrupts
        }
        fn validate_pair(&mut self, _: u64, _: u64) -> u32 {
            0
        }
        fn validate_ledger(&mut self, _: u64, _: u64) -> u32 {
            0
        }
        fn adapter(&mut self, callback: u64, _: u64, va: u64, pa: u64, flags: u32, cookie: u64) -> u32 {
            assert_eq!((flags, cookie), (MAP_FLAGS, 0xC0));
            assert!(pa & (PAGE - 1) == 0);
            match callback {
                MAP_FN => {
                    let result = self.map_results.pop_front().unwrap_or(MAP_COMMITTED);
                    if result == MAP_COMMITTED || result == MAP_UNCERTAIN {
                        self.mapped.insert(va);
                    }
                    result
                }
                VERIFY_FN => self.verify_results.pop_front().unwrap_or_else(|| u32::from(self.mapped.contains(&va))),
                _ => panic!("unknown callback"),
            }
        }
        fn register(&mut self, _: u64, _: u64, request: &MapRequest) -> u32 {
            let error = self.register_errors.pop_front().unwrap_or(0);
            if error == 0 {
                self.registered.push(*request);
            }
            error
        }
        fn unmap(&mut self, _: u64, _: u64, va: u64, owner: u32) -> u32 {
            if self.unmap_error != 0 {
                return self.unmap_error;
            }
            self.mapped.remove(&va);
            self.unmapped.push((va, owner));
            0
        }
        fn guard_reserve(&mut self, _: u64, _: u64, reservation: &GuardReservation) -> u32 {
            self.reserves.push(*reservation);
            0
        }
        fn guard_release(&mut self, _: u64, _: u64, reservation: &GuardReservation) -> u32 {
            self.releases.push(*reservation);
            self.guard_release_error
        }
    }

    const STACK_VA: u64 = STACK_TOP - 0x2000;
    const CPU_VA: u64 = CPU_LOCAL & !(PAGE - 1);

    #[test]
    fn maps_stack_then_cpu_local_and_ledgers_every_page() {
        let world = World::new();
        let mut fake = Fake::default();
        assert_eq!(world.run(MODE_INITIAL, &mut fake), STATUS_OK);
        assert_eq!(world.state(), TXN_LEDGERED);
        let pages: Vec<(u64, u64, u32)> = fake.registered.iter().map(|r| (r.virtual_base, r.physical_base, r.owner_id)).collect();
        assert_eq!(
            pages,
            [
                (STACK_VA, STACK_PHYS, PAGE_OWNER_AP_STACK),
                (STACK_VA + PAGE, STACK_PHYS + PAGE, PAGE_OWNER_AP_STACK),
                (CPU_VA, CPU_PHYS, PAGE_OWNER_AP_CPU_LOCAL),
                (CPU_VA + PAGE, CPU_PHYS + PAGE, PAGE_OWNER_AP_CPU_LOCAL),
            ]
        );
        assert!(fake.registered.iter().all(|r| r.page_count == 1 && r.map_flags == MAP_FLAGS));
        let guard = fake.reserves[0];
        assert_eq!((guard.guard_virtual_base, guard.stack_virtual_base, guard.stack_page_count), (STACK_VA - PAGE, STACK_VA, 2));
        assert_eq!((guard.launch_generation, guard.apic_id, guard.virtual_address_bits), (5, 2, 48));
        let t = &world.txn;
        assert_eq!(get64(t, txn::STACK_LEDGERED) + get64(t, txn::CPU_LOCAL_LEDGERED), 4);
        assert_eq!(get64(t, txn::PENDING_VIRTUAL), 0);
        assert_eq!(get64(t, txn::GENERATION), 5);
    }

    #[test]
    fn uncertain_map_is_journaled_and_recovered() {
        let world = World::new();
        let mut fake = Fake::default();
        fake.map_results = [MAP_COMMITTED, MAP_COMMITTED, MAP_UNCERTAIN].into();
        assert_eq!(world.run(MODE_INITIAL, &mut fake), STATUS_MAP_UNCERTAIN);
        assert_eq!(world.state(), TXN_MAPPING_RECOVERY);
        assert_eq!(get64(&world.txn, txn::PENDING_VIRTUAL), CPU_VA);
        assert_eq!(get32(&world.txn, txn::PENDING_KIND), PENDING_CPU_LOCAL);

        // The uncertain map did land: recovery verifies and ledgers it.
        assert_eq!(world.run(MODE_INITIAL, &mut fake), STATUS_STATE);
        assert_eq!(world.run(MODE_MAPPING_RECOVERY, &mut fake), STATUS_OK);
        assert_eq!(world.state(), TXN_LEDGERED);
        assert_eq!(fake.registered.len(), 4);
    }

    #[test]
    fn absent_pending_page_is_mapped_during_recovery() {
        let world = World::new();
        let mut fake = Fake::default();
        fake.map_results = [MAP_UNCERTAIN].into();
        assert_eq!(world.run(MODE_INITIAL, &mut fake), STATUS_MAP_UNCERTAIN);
        fake.mapped.clear();
        assert_eq!(world.run(MODE_MAPPING_RECOVERY, &mut fake), STATUS_OK);
        assert_eq!(fake.registered.len(), 4);

        // A conflicting page blocks recovery without rolling back.
        let world = World::new();
        let mut fake = Fake::default();
        fake.map_results = [MAP_UNCERTAIN].into();
        world.run(MODE_INITIAL, &mut fake);
        fake.verify_results = [VERIFY_CONFLICT].into();
        assert_eq!(world.run(MODE_MAPPING_RECOVERY, &mut fake), STATUS_MAP_CONFLICT);
        assert_eq!(world.state(), TXN_MAPPING_RECOVERY);
        assert!(fake.unmapped.is_empty());
    }

    #[test]
    fn ledger_failure_is_retried_by_ledger_recovery() {
        let world = World::new();
        let mut fake = Fake::default();
        fake.register_errors = [0, 0, 33].into();
        assert_eq!(world.run(MODE_INITIAL, &mut fake), STATUS_LEDGER);
        assert_eq!(world.state(), TXN_LEDGER_PARTIAL);
        assert_eq!(get32(&world.txn, txn::LAST_ERROR), 33);
        assert_eq!(get64(&world.txn, txn::CPU_LOCAL_MAPPED), 1);
        assert_eq!(get64(&world.txn, txn::CPU_LOCAL_LEDGERED), 0);
        assert_eq!(world.run(MODE_LEDGER_RECOVERY, &mut fake), STATUS_OK);
        assert_eq!(world.state(), TXN_LEDGERED);
        assert_eq!(fake.registered.len(), 4);

        let world = World::new();
        let mut fake = Fake::default();
        fake.register_errors = [7].into();
        assert_eq!(world.run(MODE_INITIAL, &mut fake), STATUS_LEDGER);
        assert_eq!(world.state(), TXN_COMMITTED_UNLEDGERED);
    }

    #[test]
    fn failed_or_conflicting_map_rolls_back_ledgered_pages_and_guard() {
        for (result, status) in [(MAP_FAILED, STATUS_MAP_FAILED), (MAP_EXISTING, STATUS_MAP_CONFLICT)] {
            let world = World::new();
            let mut fake = Fake::default();
            fake.map_results = [MAP_COMMITTED, MAP_COMMITTED, MAP_COMMITTED, result].into();
            assert_eq!(world.run(MODE_INITIAL, &mut fake), status);
            assert_eq!(world.state(), TXN_PREPARED);
            assert_eq!(
                fake.unmapped,
                [(CPU_VA, PAGE_OWNER_AP_CPU_LOCAL), (STACK_VA + PAGE, PAGE_OWNER_AP_STACK), (STACK_VA, PAGE_OWNER_AP_STACK)]
            );
            assert_eq!(fake.releases.len(), 1);
            assert_eq!(fake.releases[0].guard_virtual_base, STACK_VA - PAGE);
            let t = &world.txn;
            assert_eq!(get64(t, txn::STACK_MAPPED) + get64(t, txn::CPU_LOCAL_LEDGERED), 0);
            // PREPARED transactions can be started again from scratch.
            assert_eq!(world.run(MODE_INITIAL, &mut fake), STATUS_OK);
        }
    }

    #[test]
    fn refused_rollback_requires_rollback_recovery() {
        let world = World::new();
        let mut fake = Fake::default();
        fake.map_results = [MAP_COMMITTED, MAP_FAILED].into();
        fake.unmap_error = 41;
        assert_eq!(world.run(MODE_INITIAL, &mut fake), STATUS_ROLLBACK);
        assert_eq!(world.state(), TXN_ROLLBACK_REQUIRED);
        assert_eq!(get32(&world.txn, txn::ROLLBACK_ERROR), 41);
        fake.unmap_error = 0;
        fake.guard_release_error = 3;
        assert_eq!(world.run(MODE_ROLLBACK, &mut fake), STATUS_ROLLBACK);
        assert_eq!(get32(&world.txn, txn::ROLLBACK_ERROR), STATUS_GUARD);
        assert_eq!(get32(&world.txn, txn::LAST_ERROR), 3);
        fake.guard_release_error = 0;
        assert_eq!(world.run(MODE_ROLLBACK, &mut fake), STATUS_OK);
        assert_eq!(world.state(), TXN_PREPARED);
    }

    #[test]
    fn rejects_bad_inputs_before_journaling() {
        let cases: [(fn(&mut World, &mut Fake), u32); 10] = [
            (|_, f| f.interrupts = true, STATUS_LOCK),
            (|w, _| set32(&mut w.record, record::STATE, 1), STATUS_STATE),
            (|w, _| set64(&mut w.request, request::LAUNCH_GENERATION, 6), STATUS_GENERATION),
            (|w, _| set32(&mut w.info, space::FLAGS, SPACE_FLAG_SEALED), STATUS_STATE),
            (|w, _| set32(&mut w.info, space::MAPPING_COUNT, 5), STATUS_CAPACITY),
            (|w, _| set64(&mut w.request, request::STACK_TOP, STACK_TOP + 8), STATUS_INVALID),
            (|w, _| set64(&mut w.record, record::CPU_LOCAL_BASE, STACK_PHYS + PAGE), STATUS_INVALID),
            (|w, _| set64(&mut w.request, request::CPU_LOCAL, STACK_VA + 0x10), STATUS_INVALID),
            (|w, _| set32(&mut w.target, paging::LEVEL_COUNT, 5), STATUS_INVALID),
            (|w, _| set64(&mut w.txn, txn::GENERATION, 1), STATUS_INVALID),
        ];
        for (index, (edit, status)) in cases.iter().enumerate() {
            let mut world = World::new();
            let mut fake = Fake::default();
            edit(&mut world, &mut fake);
            assert_eq!(world.run(MODE_INITIAL, &mut fake), *status, "case {index}");
            assert!(fake.registered.is_empty() && fake.reserves.is_empty(), "case {index}");
        }
        // Recovery modes need a transaction in the matching state.
        let world = World::new();
        assert_eq!(world.run(MODE_MAPPING_RECOVERY, &mut Fake::default()), STATUS_STATE);
    }
}
