//! Open an AP resource lifecycle, and switch a READY one to teardown.
//!
//! * `ap_trampoline_resources_lifecycle_begin(RDI=lifecycle,
//!   RSI=resource record, RDX=request, RCX=map transaction, R8=paging space)`
//!   checks that the five records are pairwise disjoint, that the record and
//!   map transaction are untouched, and that the request describes canonical
//!   stack and CPU-local extents in an inactive paging space whose root is the
//!   request's root. It then initializes the lifecycle in ALLOCATE with
//!   generation 1.
//! * `ap_trampoline_resources_lifecycle_begin_teardown(RDI=lifecycle,
//!   RSI=lifecycle context)` requires a quiesced AP context and a READY
//!   lifecycle whose record, request, fully ledgered map transaction and
//!   paging space still agree with it, then moves it to RETIRE_ROOT.
//!
//! Both return `AP_TRAMPOLINE_LIFECYCLE_STATUS_*` in EAX.

use crate::mm::space_checks::ranges_disjoint;
use crate::mm::records::{PagingResult, PAGING_RESULT_PRESENT, PAGING_RESULT_WRITABLE, PAGING_RESULT_USER, PAGING_RESULT_NO_EXECUTE};

pub const STATUS_OK: u32 = 0;
pub const STATUS_INVALID: u32 = 1;
pub const STATUS_STATE: u32 = 2;
pub const STATUS_CONTEXT: u32 = 3;
pub const STATUS_GENERATION: u32 = 7;
pub const STATUS_RETRY: u32 = 4;
pub const STATUS_UNCERTAIN: u32 = 5;
pub const STATUS_FATAL: u32 = 6;

pub const LIFE_EMPTY: u32 = 0;
pub const LIFE_ALLOCATE: u32 = 1;
pub const LIFE_READY: u32 = 5;
pub const LIFE_RETIRE_ROOT: u32 = 6;
const CALLBACK_DONE: u32 = 0;
const CALLBACK_ALREADY: u32 = 1;
const CALLBACK_RETRY: u32 = 2;
const CALLBACK_UNCERTAIN: u32 = 3;
const CALLBACK_FATAL: u32 = 4;
pub const LIFE_MAP: u32 = 2;
pub const LIFE_BIND: u32 = 3;
pub const LIFE_INITIALIZE: u32 = 4;
pub const LIFE_UNMAP_CPU_LOCAL: u32 = 7;
pub const LIFE_UNMAP_STACK: u32 = 8;
pub const LIFE_FINALIZE_ROOT: u32 = 9;
pub const LIFE_RELEASE_CPU_LOCAL: u32 = 10;
pub const LIFE_RELEASE_STACK: u32 = 11;
pub const LIFE_COMPLETE: u32 = 12;
const LIFE_FAILED: u32 = 0x8000_0000;
const RECORD_RELEASED: u32 = 4;
pub const LIFE_FLAG_VALID: u32 = 1;
pub const LIFE_FLAG_TEARDOWN: u32 = 2;
const CONTEXT_VALID_QUIESCED: u32 = 1 | 2;
const ALL_STEPS_DONE: u32 = 0x0F;

const LIFE_SIZE: u64 = 128;
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct LifecycleJournalSnapshot {
    completed_mask: u32,
    flags: u32,
    apic_id: u32,
    reserved: u32,
    launch_generation: u64,
    root_physical: u64,
    stack_page_count: u64,
    cpu_local_page_count: u64,
    cpu_local_unmap_index: u64,
    stack_unmap_index: u64,
    last_status: u32,
    last_error: u32,
}

const _: () = {
    assert!(core::mem::size_of::<LifecycleJournalSnapshot>() == 72);
};

pub mod life {
    pub const STATE: u64 = 0;
    pub const FLAGS: u64 = 4;
    pub const LAST_STATUS: u64 = 8;
    pub const LAST_ERROR: u64 = 12;
    pub const APIC_ID: u64 = 16;
    pub const RESERVED: u64 = 20;
    pub const LAUNCH_GENERATION: u64 = 24;
    pub const ROOT_PHYSICAL: u64 = 32;
    pub const RESOURCE_RECORD: u64 = 40;
    pub const REQUEST: u64 = 48;
    pub const MAP_TRANSACTION: u64 = 56;
    pub const SPACE_INFO: u64 = 64;
    pub const STACK_PAGE_COUNT: u64 = 72;
    pub const CPU_LOCAL_PAGE_COUNT: u64 = 80;
    pub const CPU_LOCAL_UNMAP_INDEX: u64 = 88;
    pub const STACK_UNMAP_INDEX: u64 = 96;
    pub const PENDING_INDEX: u64 = 104;
    pub const COMPLETED_MASK: u64 = 112;
    pub const PENDING_OPERATION: u64 = 116;
    pub const GENERATION: u64 = 120;
}

const CONTEXT_SIZE: u64 = 24;
const CONTEXT_STEP_CALLBACK: u64 = 0;
const CONTEXT_COOKIE: u64 = 8;
const CONTEXT_FLAGS: u64 = 16;
const CONTEXT_RESERVED: u64 = 20;

const RECORD_SIZE: u64 = 96;
const RECORD_EMPTY: u32 = 0;
const RECORD_READY: u32 = 2;
const RECORD_FLAG_VALID: u32 = 1;
mod record {
    pub const STATE: u64 = 0;
    pub const FLAGS: u64 = 4;
    pub const APIC_ID: u64 = 8;
    pub const LAST_ERROR: u64 = 12;
    pub const LAUNCH_GENERATION: u64 = 16;
    pub const ALLOCATOR_INFO: u64 = 24;
    pub const ALLOCATOR_GENERATION: u64 = 32;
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
    pub const APIC_INFO: u64 = 16;
    pub const ROOT_PHYSICAL: u64 = 32;
    pub const STACK_TOP: u64 = 40;
    pub const CPU_LOCAL: u64 = 56;
    pub const LAUNCH_GENERATION: u64 = 64;
    pub const ROOT_GENERATION: u64 = 72;
    pub const VIRTUAL_ADDRESS_BITS: u64 = 104;
    pub const FLAGS: u64 = 108;
    pub const RESERVED: u64 = 112;
    pub const RESERVED2: u64 = 120;
}

const TXN_SIZE: u64 = 136;
const TXN_PREPARED: u32 = 1;
const TXN_MAPPING_STACK: u32 = 2;
const TXN_MAPPING_CPU_LOCAL: u32 = 3;
const TXN_MAPPING_RECOVERY: u32 = 4;
const TXN_COMMITTED_UNLEDGERED: u32 = 5;
const TXN_LEDGER_PARTIAL: u32 = 6;
const TXN_ACTION_VERIFY: u32 = 0;
const TXN_ACTION_UNCERTAIN: u32 = 1;
const TXN_ACTION_RETRY: u32 = 2;
const TXN_ACTION_FATAL: u32 = 3;
const TXN_EMPTY: u32 = 0;
const TXN_LEDGERED: u32 = 7;
const TXN_ROLLBACK_REQUIRED: u32 = 8;
const TXN_PENDING_CPU_LOCAL: u32 = 2;
const TXN_FLAG_VALID: u32 = 1;
mod txn {
    pub const STATE: u64 = 0;
    pub const FLAGS: u64 = 4;
    /// `last_error` and `rollback_error` read as one quadword.
    pub const ERRORS: u64 = 8;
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

const SPACE_SIZE: u64 = 64;
const SPACE_FLAGS: u64 = 0;
const SPACE_ROOT_PHYSICAL: u64 = 8;
const SPACE_PCID: u64 = 40;
const SPACE_MAPPING_COUNT: u64 = 24;
const SPACE_TABLE_RELEASE_FAILURES: u64 = 56;
const SPACE_FLAG_RETIRING: u32 = 1 << 4;
const SPACE_FLAG_DESTROYED: u32 = 1 << 5;
const SPACE_FLAG_VALID: u32 = 1 << 0;
const SPACE_FLAG_TLB_FLUSH_REQUIRED: u32 = 1 << 3;
/// SEALED | EVER_ACTIVATED | RETIRING | DESTROYED.
const SPACE_FLAGS_LIVE: u32 = (1 << 1) | (1 << 2) | (1 << 4) | (1 << 5);


const DISPATCH_ADAPTER_SIZE: u64 = 112;
const DISPATCH_MAP_ADAPTER_SIZE: u64 = 40;
const DISPATCH_APIC_INFO_SIZE: u64 = 48;
const DISPATCH_CONTEXT_CALLBACK: u64 = 0;
const DISPATCH_CONTEXT_FLAGS: u64 = 16;
const DISPATCH_CONTEXT_RESERVED: u64 = 20;
const DISPATCH_CONTEXT_VALID: u32 = 1;
const DISPATCH_CONTEXT_VALID_QUIESCED: u32 = 3;
const DISPATCH_CONTEXT_COOKIE: u64 = 8;
const DISPATCH_ADAPTER_VALID: u32 = 1;
const DISPATCH_MAP_ADAPTER_VALID: u32 = 1;
const DISPATCH_INIT_CONTEXT_VALID: u32 = 1;
const DISPATCH_UNMAP_CONTEXT_VALID: u32 = 1;
const DISPATCH_TEARDOWN_CONTEXT_VALID: u32 = 1;
const DISPATCH_FINALIZE_CONTEXT_VALID: u32 = 1;
const DISPATCH_TEARDOWN_STATE_COMPLETE: u32 = 3;

const DISPATCH_TEARDOWN_STATUS_COMPLETE: u32 = 0;
const DISPATCH_TEARDOWN_STATUS_IN_PROGRESS: u32 = 1;
const DISPATCH_TEARDOWN_STATUS_INVALID: u32 = 2;
const DISPATCH_TEARDOWN_STATUS_STATE: u32 = 3;
const DISPATCH_TEARDOWN_STATUS_LOCKED: u32 = 4;
const DISPATCH_TEARDOWN_STATUS_UNMAP: u32 = 5;
const DISPATCH_TEARDOWN_STATUS_LEAKED: u32 = 6;
const DISPATCH_TEARDOWN_STATUS_RESIDUAL: u32 = 7;
const DISPATCH_TEARDOWN_STATUS_FINALIZE: u32 = 8;
const DISPATCH_TEARDOWN_STATUS_OVERFLOW: u32 = 9;
const DISPATCH_TEARDOWN_STATUS_METADATA: u32 = 10;
const DISPATCH_TEARDOWN_STATUS_UNSUPPORTED: u32 = 11;

const DISPATCH_TEARDOWN_ACTION_COMPLETE: u32 = 0;
const DISPATCH_TEARDOWN_ACTION_RETRY: u32 = 1;
const DISPATCH_TEARDOWN_ACTION_FATAL: u32 = 2;

const DISPATCH_RESOURCE_ACTION_COMPLETE: u32 = 0;
const DISPATCH_RESOURCE_ACTION_RETRY: u32 = 1;
const DISPATCH_RESOURCE_ACTION_FATAL: u32 = 2;
const DISPATCH_RESOURCE_STATUS_OK: u32 = 0;
const DISPATCH_RESOURCE_STATUS_LOCK: u32 = 3;
const DISPATCH_RESOURCE_STATUS_NO_SPACE: u32 = 5;

/// Classify ALLOCATE/INITIALIZE result codes after the mutation lock is released.
///
/// NO_SPACE is retryable only for ALLOCATE. INITIALIZE can retry on LOCK only.
fn classify_resource_operation_status(status: u32, no_space_retryable: u32) -> u32 {
    match status {
        DISPATCH_RESOURCE_STATUS_OK => DISPATCH_RESOURCE_ACTION_COMPLETE,
        DISPATCH_RESOURCE_STATUS_LOCK => DISPATCH_RESOURCE_ACTION_RETRY,
        DISPATCH_RESOURCE_STATUS_NO_SPACE if no_space_retryable == 1 => {
            DISPATCH_RESOURCE_ACTION_RETRY
        }
        _ => DISPATCH_RESOURCE_ACTION_FATAL,
    }
}

/// BIND is a predicate-style API: exactly one denotes success.
fn classify_bind_result(result: u32) -> u32 {
    if result == 1 {
        DISPATCH_RESOURCE_ACTION_COMPLETE
    } else {
        DISPATCH_RESOURCE_ACTION_FATAL
    }
}

/// Classify the ALLOCATE phase after the shared mutation lock and owner proof.
fn classify_allocate_dispatch_result(
    record_state: u32,
    owner_valid: u32,
    operation_action: u32,
    raw_result: u32,
    lock_acquired: bool,
    lock_released: bool,
) -> u64 {
    if !lock_acquired {
        return packed_resource_callback_result(CALLBACK_RETRY, STATUS_LOCK);
    }
    if !lock_released {
        return packed_resource_callback_result(CALLBACK_FATAL, STATUS_LOCK);
    }

    match record_state {
        RECORD_READY if owner_valid == 1 => {
            packed_resource_callback_result(CALLBACK_ALREADY, 0)
        }
        RECORD_READY => packed_resource_callback_result(CALLBACK_FATAL, STATUS_INVALID),
        RECORD_EMPTY => match operation_action {
            DISPATCH_RESOURCE_ACTION_COMPLETE => {
                packed_resource_callback_result(CALLBACK_DONE, 0)
            }
            DISPATCH_RESOURCE_ACTION_RETRY => {
                packed_resource_callback_result(CALLBACK_RETRY, raw_result)
            }
            _ => packed_resource_callback_result(CALLBACK_FATAL, raw_result),
        },
        _ => packed_resource_callback_result(CALLBACK_FATAL, STATUS_INVALID),
    }
}

/// Pack a dispatcher callback outcome in EAX and its diagnostic in EDX.
fn packed_resource_callback_result(outcome: u32, diagnostic: u32) -> u64 {
    (u64::from(diagnostic) << 32) | u64::from(outcome)
}

/// Preserve lock and low-level operation outcomes in the lifecycle callback ABI.
fn classify_locked_resource_callback_result(
    action: u32,
    raw_result: u32,
    lock_acquired: bool,
    lock_released: bool,
) -> u64 {
    if !lock_acquired {
        return packed_resource_callback_result(CALLBACK_RETRY, STATUS_LOCK);
    }
    if !lock_released {
        return packed_resource_callback_result(CALLBACK_FATAL, STATUS_LOCK);
    }
    match action {
        DISPATCH_RESOURCE_ACTION_COMPLETE => {
            packed_resource_callback_result(CALLBACK_DONE, 0)
        }
        DISPATCH_RESOURCE_ACTION_RETRY => {
            packed_resource_callback_result(CALLBACK_RETRY, raw_result)
        }
        _ => packed_resource_callback_result(CALLBACK_FATAL, raw_result),
    }
}


/// Classify a bounded paging-space teardown result for the lifecycle dispatcher.
///
/// COMPLETE advances to the destroyed-space proof. Resumable progress and
/// transient lock/unmap/leak/finalize failures return RETRY. Residual,
/// unsupported, malformed, overflow and metadata failures are fatal.
const DISPATCH_TEARDOWN_CONTEXT_SIZE: u64 = 72;

fn finalize_dispatch_outcome(
    teardown_action: u32,
    destroyed_status: u32,
    root_absent_status: u32,
) -> u32 {
    if teardown_action == DISPATCH_TEARDOWN_ACTION_RETRY {
        return CALLBACK_RETRY;
    }
    if teardown_action != DISPATCH_TEARDOWN_ACTION_COMPLETE
        || destroyed_status != 1
        || root_absent_status != 1
    {
        return CALLBACK_FATAL;
    }
    CALLBACK_ALREADY
}

fn classify_teardown_status(status: u32) -> u32 {
    match status {
        DISPATCH_TEARDOWN_STATUS_COMPLETE => DISPATCH_TEARDOWN_ACTION_COMPLETE,
        DISPATCH_TEARDOWN_STATUS_IN_PROGRESS
        | DISPATCH_TEARDOWN_STATUS_LOCKED
        | DISPATCH_TEARDOWN_STATUS_UNMAP
        | DISPATCH_TEARDOWN_STATUS_LEAKED
        | DISPATCH_TEARDOWN_STATUS_FINALIZE => DISPATCH_TEARDOWN_ACTION_RETRY,
        DISPATCH_TEARDOWN_STATUS_INVALID
        | DISPATCH_TEARDOWN_STATUS_STATE
        | DISPATCH_TEARDOWN_STATUS_RESIDUAL
        | DISPATCH_TEARDOWN_STATUS_OVERFLOW
        | DISPATCH_TEARDOWN_STATUS_METADATA
        | DISPATCH_TEARDOWN_STATUS_UNSUPPORTED
        | _ => DISPATCH_TEARDOWN_ACTION_FATAL,
    }
}

const DISPATCH_TEARDOWN_MAX_PAGES: u32 = 256;
const DISPATCH_APIC_FLAGS_MASK: u32 = 0x1F;

const DISPATCH_ROOT_SET_INFO_SIZE: u64 = 40;
const DISPATCH_ROOT_DESCRIPTOR_SIZE: u64 = 48;
const DISPATCH_PAGING_INFO_SIZE: u64 = 64;
const DISPATCH_ROOT_SET_MAX_ROOTS: u32 = 64;
const DISPATCH_ROOT_SET_FLAGS_REQUIRED: u32 = 0x07;
const DISPATCH_ROOT_FLAGS_RETIRING: u32 = 0x15;
const DISPATCH_SPACE_FLAGS_RETIRING: u32 = 0x19;

mod dispatch_root_set {
    pub const FLAGS: u64 = 0;
    pub const COUNT: u64 = 4;
    pub const CAPACITY: u64 = 8;
    pub const RESERVED0: u64 = 12;
    pub const GENERATION: u64 = 16;
    pub const ROOTS_POINTER: u64 = 24;
    pub const RESERVED1: u64 = 32;
}

mod dispatch_root_descriptor {
    pub const PAGING_INFO: u64 = 0;
    pub const FLAGS: u64 = 40;
    pub const RESERVED: u64 = 44;
}

mod dispatch_space_info {
    pub const FLAGS: u64 = 0;
}

mod dispatch_space_context {
    pub const TARGET_PAGING_INFO: u64 = 0;
}

mod dispatch_paging_info {
    pub const ROOT_PHYSICAL: u64 = 24;
}

const DISPATCH_APIC_FLAGS_REQUIRED: u32 = 0x17;
const DISPATCH_SPACE_MAPPING_COUNT: u64 = 24;
const DISPATCH_SPACE_MAPPING_CAPACITY: u64 = 28;
const DISPATCH_SPACE_MAPPINGS_POINTER: u64 = 32;
const DISPATCH_SPACE_CONTEXT_TARGET_PAGING_INFO: u64 = 0;
const DISPATCH_SPACE_CONTEXT_TABLE_RESOLVER: u64 = 16;
const DISPATCH_SPACE_CONTEXT_RESOLVER_COOKIE: u64 = 24;
const DISPATCH_SPACE_CONTEXT_SIZE: u64 = 80;
const DISPATCH_SPACE_MAPPING_SIZE: u64 = 40;
const DISPATCH_SPACE_MAX_MAPPINGS: u32 = 256;
const DISPATCH_MAP_VERIFY_FLAGS: u32 = 5; // WRITE | NX
const DISPATCH_UNMAP_ACTION_DONE: u32 = 0;
const DISPATCH_UNMAP_ACTION_ALREADY: u32 = 1;
const DISPATCH_UNMAP_ACTION_RETRY: u32 = 2;
const DISPATCH_UNMAP_ACTION_FATAL: u32 = 3;
const DISPATCH_MAX_STACK_PAGES: u64 = 16;
const DISPATCH_MAX_CPU_LOCAL_PAGES: u64 = 5;
const DISPATCH_PAGING_ERROR_NOT_PRESENT: u32 = 7;
const DISPATCH_PAGE_OWNER_AP_STACK: u32 = 6;
const DISPATCH_PAGE_OWNER_AP_CPU_LOCAL: u32 = 7;


mod dispatch_adapter {
    pub const RESOURCE_RECORD: u64 = 0;
    pub const REQUEST: u64 = 8;
    pub const MAP_TRANSACTION: u64 = 16;
    pub const SPACE_INFO: u64 = 24;
    pub const SPACE_CONTEXT: u64 = 32;
    pub const VALIDATE_CONTEXT: u64 = 40;
    pub const MAP_ADAPTER_CONTEXT: u64 = 48;
    pub const INITIALIZE_CONTEXT: u64 = 56;
    pub const UNMAP_CONTEXT: u64 = 64;
    pub const ROOT_SET: u64 = 72;
    pub const TEARDOWN_CONTEXT: u64 = 80;
    pub const LAUNCH_STATE_VALIDATE: u64 = 88;
    pub const LAUNCH_COOKIE: u64 = 96;
    pub const FLAGS: u64 = 104;
    pub const RESERVED: u64 = 108;
}

mod dispatch_map_adapter {
    pub const MAP_PAGE: u64 = 0;
    pub const VERIFY_PAGE: u64 = 8;
    pub const COOKIE: u64 = 16;
    pub const UNMAP_CONTEXT: u64 = 24;
    pub const FLAGS: u64 = 32;
    pub const RESERVED: u64 = 36;
}

mod dispatch_init_context {
    pub const FLAGS: u64 = 64;
    pub const RESERVED: u64 = 68;
}

mod dispatch_unmap_context {
    pub const SPACE_CONTEXT: u64 = 0;
    pub const FLAGS: u64 = 48;
    pub const RESERVED: u64 = 52;
}

mod dispatch_teardown_context {
    pub const SPACE_INFO: u64 = 0;
    pub const SPACE_CONTEXT: u64 = 8;
    pub const UNMAP_CONTEXT: u64 = 16;
    pub const FINALIZE_CONTEXT: u64 = 24;
    pub const PAGE_BUDGET: u64 = 32;
    pub const FLAGS: u64 = 36;
    pub const STATE: u64 = 64;
    pub const RESERVED: u64 = 68;
}

mod dispatch_finalize_context {
    pub const ROOT_SET: u64 = 0;
    pub const ROOT_PHYSICAL: u64 = 8;
    pub const SPACE_INFO: u64 = 16;
    pub const SPACE_CONTEXT: u64 = 24;
    pub const RELEASE_ROOT_PAGE: u64 = 32;
    pub const FLAGS: u64 = 48;
    pub const RESERVED: u64 = 52;
}

const PAGE: u64 = 4096;
const PAGE_SHIFT: u32 = 12;
const MIN_STACK_BYTES: u64 = 4096;
const MAX_STACK_BYTES: u64 = 65536;
const MAX_CPU_LOCAL_BYTES: u64 = 16384;
const MAX_CPU_LOCAL_PAGES: u64 = 5;

// SAFETY (all helpers): callers pass addresses inside live records.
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

fn pairwise_disjoint(spans: &[(u64, u64)], status: u32) -> Result<(), u32> {
    for (index, &(a, a_len)) in spans.iter().enumerate() {
        for &(b, b_len) in spans.iter().skip(index + 1) {
            check(ranges_disjoint(a, a_len, b, b_len), status)?;
        }
    }
    Ok(())
}

/// The paging space must be valid, never activated and still awaiting its
/// first TLB flush, with no PCID.
unsafe fn space_is_inactive(space: u64) -> Result<(), (u32, u32)> {
    // SAFETY: live paging-space record.
    let flags = unsafe { r32(space + SPACE_FLAGS) };
    if flags & SPACE_FLAG_VALID == 0 {
        return Err((STATUS_INVALID, STATUS_STATE));
    }
    if flags & SPACE_FLAGS_LIVE != 0 {
        return Err((STATUS_STATE, STATUS_STATE));
    }
    // SAFETY: live paging-space record.
    if flags & SPACE_FLAG_TLB_FLUSH_REQUIRED == 0 || unsafe { r32(space + SPACE_PCID) } != 0 {
        return Err((STATUS_INVALID, STATUS_STATE));
    }
    Ok(())
}

/// `ap_trampoline_resources_lifecycle_begin`. See the module documentation.
///
/// # Safety
/// Nonzero pointers with the documented alignment are live records.
pub unsafe fn begin(lifecycle: u64, rec: u64, req: u64, txn: u64, space: u64) -> u32 {
    if [lifecycle, rec, req, txn, space].contains(&0)
        || lifecycle & 15 != 0
        || rec & 15 != 0
        || req & 15 != 0
        || txn & 15 != 0
        || space & 7 != 0
    {
        return STATUS_INVALID;
    }
    // SAFETY: forwarded caller contract.
    match unsafe { begin_checked(lifecycle, rec, req, txn, space) } {
        Ok(()) => STATUS_OK,
        Err(status) => status,
    }
}

unsafe fn begin_checked(lifecycle: u64, rec: u64, req: u64, txn: u64, space: u64) -> Result<(), u32> {
    // SAFETY: the five records are live.
    unsafe {
        check(r32(lifecycle + life::STATE) == LIFE_EMPTY, STATUS_STATE)?;
        check(r32(lifecycle + life::FLAGS) == 0, STATUS_STATE)?;
        check(r64(lifecycle + life::GENERATION) == 0, STATUS_STATE)?;
        pairwise_disjoint(
            &[(lifecycle, LIFE_SIZE), (rec, RECORD_SIZE), (req, REQUEST_SIZE), (txn, TXN_SIZE), (space, SPACE_SIZE)],
            STATUS_INVALID,
        )?;

        check(r32(rec + record::STATE) == RECORD_EMPTY, STATUS_STATE)?;
        check(r32(rec + record::FLAGS) == RECORD_FLAG_VALID, STATUS_INVALID)?;
        check(r32(rec + record::LAST_ERROR) == 0 && r32(rec + record::ROLLBACK_ERROR) == 0, STATUS_INVALID)?;
        check(r32(rec + record::RESERVED) == 0, STATUS_INVALID)?;
        let launch = r64(rec + record::LAUNCH_GENERATION);
        check(launch != 0, STATUS_INVALID)?;
        let allocator = r64(rec + record::ALLOCATOR_INFO);
        check(allocator != 0 && allocator & 7 == 0, STATUS_INVALID)?;
        let claimed = r64(rec + record::ALLOCATOR_GENERATION)
            | r64(rec + record::STACK_BASE)
            | r64(rec + record::STACK_PAGE_COUNT)
            | r64(rec + record::CPU_LOCAL_BASE)
            | r64(rec + record::CPU_LOCAL_PAGE_COUNT);
        check(claimed == 0, STATUS_STATE)?;

        check(r32(txn + txn::STATE) == 0 && r32(txn + txn::FLAGS) == 0, STATUS_STATE)?;
        check(r64(txn + txn::GENERATION) == 0, STATUS_STATE)?;
        check((1..TXN_SIZE / 8).all(|word| r64(txn + word * 8) == 0), STATUS_STATE)?;

        let request_launch = r64(req + request::LAUNCH_GENERATION);
        check(request_launch != 0 && request_launch == launch, STATUS_INVALID)?;
        check(r64(req + request::ROOT_GENERATION) != 0, STATUS_INVALID)?;
        check(r32(req + request::FLAGS) == 0, STATUS_INVALID)?;
        check(r64(req + request::RESERVED) == 0 && r64(req + request::RESERVED2) == 0, STATUS_INVALID)?;
        let bits = r32(req + request::VIRTUAL_ADDRESS_BITS);
        check(bits == 48 || bits == 57, STATUS_INVALID)?;

        let stack_bytes = r64(rec + record::STACK_BYTES);
        check(
            (MIN_STACK_BYTES..=MAX_STACK_BYTES).contains(&stack_bytes) && stack_bytes & (PAGE - 1) == 0,
            STATUS_INVALID,
        )?;
        let stack_pages = stack_bytes >> PAGE_SHIFT;
        let stack_top = r64(req + request::STACK_TOP);
        check(stack_top & (PAGE - 1) == 0 && canonical(stack_top, bits), STATUS_INVALID)?;
        let stack_base = stack_top.checked_sub(stack_bytes).ok_or(STATUS_INVALID)?;
        check(canonical(stack_base, bits), STATUS_INVALID)?;

        let cpu_local = r64(req + request::CPU_LOCAL);
        check(cpu_local != 0 && canonical(cpu_local, bits), STATUS_INVALID)?;
        let cpu_bytes = r64(rec + record::CPU_LOCAL_BYTES);
        check(cpu_bytes != 0 && cpu_bytes <= MAX_CPU_LOCAL_BYTES, STATUS_INVALID)?;
        let cpu_pages = (cpu_bytes + (cpu_local & (PAGE - 1)) + (PAGE - 1)) >> PAGE_SHIFT;
        check((1..=MAX_CPU_LOCAL_PAGES).contains(&cpu_pages), STATUS_INVALID)?;
        let cpu_end = cpu_local.checked_add(cpu_bytes).ok_or(STATUS_INVALID)?;
        check(canonical(cpu_end - 1, bits), STATUS_INVALID)?;

        space_is_inactive(space).map_err(|(begin_status, _)| begin_status)?;
        let root = r64(space + SPACE_ROOT_PHYSICAL);
        check(root != 0 && root & (PAGE - 1) == 0, STATUS_INVALID)?;
        check(root == r64(req + request::ROOT_PHYSICAL), STATUS_INVALID)?;

        for word in 0..LIFE_SIZE / 8 {
            w64(lifecycle + word * 8, 0);
        }
        w32(lifecycle + life::STATE, LIFE_ALLOCATE);
        w32(lifecycle + life::FLAGS, LIFE_FLAG_VALID);
        w32(lifecycle + life::APIC_ID, r32(rec + record::APIC_ID));
        w64(lifecycle + life::LAUNCH_GENERATION, launch);
        w64(lifecycle + life::ROOT_PHYSICAL, root);
        w64(lifecycle + life::RESOURCE_RECORD, rec);
        w64(lifecycle + life::REQUEST, req);
        w64(lifecycle + life::MAP_TRANSACTION, txn);
        w64(lifecycle + life::SPACE_INFO, space);
        w64(lifecycle + life::STACK_PAGE_COUNT, stack_pages);
        w64(lifecycle + life::CPU_LOCAL_PAGE_COUNT, cpu_pages);
        w64(lifecycle + life::CPU_LOCAL_UNMAP_INDEX, cpu_pages - 1);
        w64(lifecycle + life::STACK_UNMAP_INDEX, stack_pages - 1);
        w32(lifecycle + life::PENDING_OPERATION, LIFE_ALLOCATE);
        w64(lifecycle + life::GENERATION, 1);
    }
    Ok(())
}



/// Validate the lifecycle/context phase gate before invoking a callback.
///
/// This checks exact creation/teardown context flags, callback identity,
/// phase/completion-bitmap agreement, pending operation and generation bounds.
/// The coordinator retains the deeper record, map-journal and postcondition
/// checks after this gate.
///
/// # Safety
/// Both addresses must refer to stable, resident kernel records.
pub unsafe fn validate_step_entry(lifecycle: u64, context: u64) -> u32 {
    if lifecycle == 0
        || context == 0
        || lifecycle & 15 != 0
        || context & 7 != 0
        || lifecycle.checked_add(LIFE_SIZE).is_none()
        || context.checked_add(CONTEXT_SIZE).is_none()
    {
        return STATUS_INVALID;
    }
    if !ranges_disjoint(lifecycle, LIFE_SIZE, context, CONTEXT_SIZE) {
        return STATUS_CONTEXT;
    }

    // SAFETY: both records passed alignment, extent-overflow and disjointness
    // checks; their storage remains live under the caller's kernel contract.
    unsafe {
        let context_flags = r32(context + CONTEXT_FLAGS);
        if (context_flags != 1 && context_flags != CONTEXT_VALID_QUIESCED)
            || r32(context + CONTEXT_RESERVED) != 0
            || r64(context + CONTEXT_STEP_CALLBACK) == 0
            || r64(context + CONTEXT_COOKIE) == 0
        {
            return STATUS_CONTEXT;
        }

        let lifecycle_flags = r32(lifecycle + life::FLAGS);
        let teardown = lifecycle_flags == (LIFE_FLAG_VALID | LIFE_FLAG_TEARDOWN);
        if lifecycle_flags != LIFE_FLAG_VALID && !teardown {
            return STATUS_STATE;
        }
        if (teardown && context_flags != CONTEXT_VALID_QUIESCED)
            || (!teardown && context_flags != LIFE_FLAG_VALID)
        {
            return STATUS_CONTEXT;
        }

        // The coordinator owns these control pointers. Reject any callback
        // context that aliases one before the assembly caller reads or passes
        // the referenced records to the transaction validator.
        let (record_address, request_address, transaction, space) = (
            r64(lifecycle + life::RESOURCE_RECORD),
            r64(lifecycle + life::REQUEST),
            r64(lifecycle + life::MAP_TRANSACTION),
            r64(lifecycle + life::SPACE_INFO),
        );
        if !ranges_disjoint(context, CONTEXT_SIZE, record_address, RECORD_SIZE)
            || !ranges_disjoint(context, CONTEXT_SIZE, request_address, REQUEST_SIZE)
            || !ranges_disjoint(context, CONTEXT_SIZE, transaction, TXN_SIZE)
            || !ranges_disjoint(context, CONTEXT_SIZE, space, SPACE_SIZE)
        {
            return STATUS_STATE;
        }
        if r32(lifecycle + life::RESERVED) != 0
            || r32(lifecycle + life::STATE) >= LIFE_FAILED
        {
            return STATUS_STATE;
        }

        let operation = r32(lifecycle + life::STATE);
        let required_mask = if teardown {
            match operation {
                LIFE_RETIRE_ROOT => 0x0F,
                LIFE_UNMAP_CPU_LOCAL => 0x1F,
                LIFE_UNMAP_STACK => 0x3F,
                LIFE_FINALIZE_ROOT => 0x7F,
                LIFE_RELEASE_CPU_LOCAL => 0xFF,
                LIFE_RELEASE_STACK => 0x1FF,
                _ => return STATUS_STATE,
            }
        } else {
            match operation {
                LIFE_ALLOCATE => 0,
                LIFE_MAP => 1,
                LIFE_BIND => 3,
                LIFE_INITIALIZE => 7,
                _ => return STATUS_STATE,
            }
        };
        if r32(lifecycle + life::COMPLETED_MASK) != required_mask
            || r32(lifecycle + life::PENDING_OPERATION) != operation
        {
            return STATUS_STATE;
        }

        let generation = r64(lifecycle + life::GENERATION);
        if generation == 0 || generation >= u64::MAX - 31 {
            return STATUS_GENERATION;
        }
    }
    STATUS_OK
}


/// Validate the resource identities and map-transaction journal for one
/// lifecycle operation. This covers empty allocation journals, recoverable
/// partial MAP prefixes, rollback-required journals and fully ledgered phases.
///
/// # Safety
/// The five records must be resident and stable for this synchronous check.
pub unsafe fn validate_step_map_transaction(
    lifecycle: u64,
    record_address: u64,
    request_address: u64,
    transaction: u64,
    space: u64,
    operation: u32,
) -> u32 {
    if lifecycle == 0
        || record_address == 0
        || request_address == 0
        || transaction == 0
        || space == 0
        || lifecycle & 15 != 0
        || record_address & 15 != 0
        || request_address & 15 != 0
        || transaction & 15 != 0
        || space & 7 != 0
        || lifecycle.checked_add(LIFE_SIZE).is_none()
        || record_address.checked_add(RECORD_SIZE).is_none()
        || request_address.checked_add(REQUEST_SIZE).is_none()
        || transaction.checked_add(TXN_SIZE).is_none()
        || space.checked_add(SPACE_SIZE).is_none()
    {
        return STATUS_INVALID;
    }
    if pairwise_disjoint(
        &[
            (lifecycle, LIFE_SIZE),
            (record_address, RECORD_SIZE),
            (request_address, REQUEST_SIZE),
            (transaction, TXN_SIZE),
            (space, SPACE_SIZE),
        ],
        STATUS_STATE,
    ).is_err()
    {
        return STATUS_STATE;
    }

    // SAFETY: every record passed alignment, extent-overflow and pairwise
    // disjointness checks above; storage remains live under caller contract.
    unsafe {
        if r32(lifecycle + life::STATE) != operation
            || r64(lifecycle + life::RESOURCE_RECORD) != record_address
            || r64(lifecycle + life::REQUEST) != request_address
            || r64(lifecycle + life::MAP_TRANSACTION) != transaction
            || r64(lifecycle + life::SPACE_INFO) != space
        {
            return STATUS_STATE;
        }

        let launch = r64(lifecycle + life::LAUNCH_GENERATION);
        if launch == 0
            || r64(record_address + record::LAUNCH_GENERATION) != launch
            || r64(request_address + request::LAUNCH_GENERATION) != launch
        {
            return STATUS_STATE;
        }

        let stack_pages = r64(lifecycle + life::STACK_PAGE_COUNT);
        let local_pages = r64(lifecycle + life::CPU_LOCAL_PAGE_COUNT);
        let state = r32(transaction + txn::STATE);

        if operation == LIFE_ALLOCATE || (operation == LIFE_MAP && state == TXN_EMPTY) {
            if state != TXN_EMPTY
                || r32(transaction + txn::FLAGS) != 0
                || r64(transaction + txn::GENERATION) != 0
            {
                return STATUS_STATE;
            }
            let mut word = 1;
            while word < TXN_SIZE / 8 {
                if r64(transaction + word * 8) != 0 {
                    return STATUS_STATE;
                }
                word += 1;
            }
            return STATUS_OK;
        }

        if operation == LIFE_MAP && state == TXN_ROLLBACK_REQUIRED {
            if r32(transaction + txn::FLAGS) != TXN_FLAG_VALID
                || r64(transaction + txn::GENERATION) != launch
                || r64(transaction + txn::RESOURCE_RECORD) != record_address
                || r64(transaction + txn::SPACE_INFO) != space
                || r64(transaction + txn::STACK_PAGE_COUNT) != stack_pages
                || r64(transaction + txn::CPU_LOCAL_PAGE_COUNT) != local_pages
            {
                return STATUS_STATE;
            }

            let stack_mapped = r64(transaction + txn::STACK_MAPPED);
            let local_mapped = r64(transaction + txn::CPU_LOCAL_MAPPED);
            if stack_mapped > stack_pages
                || stack_mapped != r64(transaction + txn::STACK_LEDGERED)
                || local_mapped > local_pages
                || local_mapped != r64(transaction + txn::CPU_LOCAL_LEDGERED)
                || r32(transaction + txn::PENDING_KIND) != 0
                || r64(transaction + txn::PENDING_VIRTUAL) != 0
                || r64(transaction + txn::PENDING_PHYSICAL) != 0
                || r32(transaction + txn::ERRORS + 4) == 0
                || r32(transaction + txn::RESERVED) != 0
            {
                return STATUS_STATE;
            }
            return STATUS_OK;
        }

        if operation == LIFE_MAP {
            if state == TXN_EMPTY || state > TXN_LEDGERED
                || r32(transaction + txn::FLAGS) != TXN_FLAG_VALID
                || r64(transaction + txn::GENERATION) != launch
                || r64(transaction + txn::RESOURCE_RECORD) != record_address
                || r64(transaction + txn::SPACE_INFO) != space
                || r64(transaction + txn::STACK_PAGE_COUNT) != stack_pages
                || r64(transaction + txn::CPU_LOCAL_PAGE_COUNT) != local_pages
            {
                return STATUS_STATE;
            }
            let stack_mapped = r64(transaction + txn::STACK_MAPPED);
            let local_mapped = r64(transaction + txn::CPU_LOCAL_MAPPED);
            if stack_mapped > stack_pages
                || r64(transaction + txn::STACK_LEDGERED) > stack_mapped
                || local_mapped > local_pages
                || r64(transaction + txn::CPU_LOCAL_LEDGERED) > local_mapped
                || r32(transaction + txn::PENDING_KIND) > TXN_PENDING_CPU_LOCAL
            {
                return STATUS_STATE;
            }
            if state == TXN_LEDGERED
                && (stack_mapped != stack_pages
                    || r64(transaction + txn::STACK_LEDGERED) != stack_pages
                    || local_mapped != local_pages
                    || r64(transaction + txn::CPU_LOCAL_LEDGERED) != local_pages
                    || r32(transaction + txn::PENDING_KIND) != 0
                    || r64(transaction + txn::PENDING_VIRTUAL) != 0
                    || r64(transaction + txn::PENDING_PHYSICAL) != 0
                    || r64(transaction + txn::ERRORS) != 0
                    || r32(transaction + txn::RESERVED) != 0)
            {
                return STATUS_STATE;
            }
            return STATUS_OK;
        }

        if state != TXN_LEDGERED
            || r32(transaction + txn::FLAGS) != TXN_FLAG_VALID
            || r64(transaction + txn::GENERATION) != launch
            || r64(transaction + txn::RESOURCE_RECORD) != record_address
            || r64(transaction + txn::SPACE_INFO) != space
            || r64(transaction + txn::STACK_PAGE_COUNT) != stack_pages
            || r64(transaction + txn::CPU_LOCAL_PAGE_COUNT) != local_pages
            || r64(transaction + txn::STACK_MAPPED) != stack_pages
            || r64(transaction + txn::STACK_LEDGERED) != stack_pages
            || r64(transaction + txn::CPU_LOCAL_MAPPED) != local_pages
            || r64(transaction + txn::CPU_LOCAL_LEDGERED) != local_pages
            || r32(transaction + txn::PENDING_KIND) != 0
            || r64(transaction + txn::PENDING_VIRTUAL) != 0
            || r64(transaction + txn::PENDING_PHYSICAL) != 0
            || r64(transaction + txn::ERRORS) != 0
            || r32(transaction + txn::RESERVED) != 0
        {
            return STATUS_STATE;
        }
    }
    STATUS_OK
}


/// Validate that the lifecycle still names the expected live/destroyed root
/// and that reverse-order teardown cursors match the next pending page.
///
/// # Safety
/// The lifecycle, resource record and paging-space record must remain live.
pub unsafe fn validate_step_space_cursor(
    lifecycle: u64,
    record_address: u64,
    space: u64,
    operation: u32,
    pending_index: u64,
) -> u32 {
    if lifecycle == 0
        || record_address == 0
        || space == 0
        || lifecycle & 15 != 0
        || record_address & 15 != 0
        || space & 7 != 0
        || lifecycle.checked_add(LIFE_SIZE).is_none()
        || record_address.checked_add(RECORD_SIZE).is_none()
        || space.checked_add(SPACE_SIZE).is_none()
    {
        return STATUS_STATE;
    }
    if pairwise_disjoint(
        &[
            (lifecycle, LIFE_SIZE),
            (record_address, RECORD_SIZE),
            (space, SPACE_SIZE),
        ],
        STATUS_STATE,
    ).is_err()
    {
        return STATUS_STATE;
    }

    // SAFETY: all three records passed alignment, extent-overflow and range
    // disjointness checks; storage remains live under caller contract.
    unsafe {
        if r32(lifecycle + life::STATE) != operation
            || r32(lifecycle + life::PENDING_OPERATION) != operation
            || r64(lifecycle + life::PENDING_INDEX) != pending_index
            || r64(lifecycle + life::RESOURCE_RECORD) != record_address
            || r64(lifecycle + life::SPACE_INFO) != space
            || r32(record_address + record::APIC_ID) != r32(lifecycle + life::APIC_ID)
        {
            return STATUS_STATE;
        }

        let stack_pages = r64(lifecycle + life::STACK_PAGE_COUNT);
        let local_pages = r64(lifecycle + life::CPU_LOCAL_PAGE_COUNT);
        match operation {
            LIFE_UNMAP_CPU_LOCAL => {
                if pending_index >= local_pages
                    || r64(lifecycle + life::CPU_LOCAL_UNMAP_INDEX) != pending_index
                {
                    return STATUS_STATE;
                }
            }
            LIFE_UNMAP_STACK => {
                if pending_index >= stack_pages
                    || r64(lifecycle + life::STACK_UNMAP_INDEX) != pending_index
                {
                    return STATUS_STATE;
                }
            }
            _ if pending_index != 0 => return STATUS_STATE,
            _ => {}
        }

        if operation >= LIFE_RELEASE_CPU_LOCAL {
            if r32(space + SPACE_FLAGS) != SPACE_FLAG_DESTROYED
                || r64(space + SPACE_ROOT_PHYSICAL) != 0
                || r32(space + SPACE_MAPPING_COUNT) != 0
                || r32(space + SPACE_TABLE_RELEASE_FAILURES) != 0
            {
                return STATUS_STATE;
            }
        } else {
            let root = r64(lifecycle + life::ROOT_PHYSICAL);
            if root == 0 || r64(space + SPACE_ROOT_PHYSICAL) != root {
                return STATUS_STATE;
            }
        }
    }
    STATUS_OK
}



/// Capture the coordinator-owned lifecycle fields before invoking the callback.
///
/// # Safety
/// The lifecycle and snapshot must be stable, writable kernel records.
pub unsafe fn capture_step_journal(lifecycle: u64, snapshot: u64) -> u32 {
    if lifecycle == 0
        || snapshot == 0
        || lifecycle & 15 != 0
        || snapshot & 7 != 0
        || lifecycle.checked_add(LIFE_SIZE).is_none()
        || snapshot.checked_add(core::mem::size_of::<LifecycleJournalSnapshot>() as u64).is_none()
    {
        return STATUS_INVALID;
    }
    if !ranges_disjoint(
        lifecycle,
        LIFE_SIZE,
        snapshot,
        core::mem::size_of::<LifecycleJournalSnapshot>() as u64,
    ) {
        return STATUS_STATE;
    }

    // SAFETY: both aligned extents are disjoint and remain live under caller contract.
    unsafe {
        core::ptr::write(
            snapshot as *mut LifecycleJournalSnapshot,
            LifecycleJournalSnapshot {
                completed_mask: r32(lifecycle + life::COMPLETED_MASK),
                flags: r32(lifecycle + life::FLAGS),
                apic_id: r32(lifecycle + life::APIC_ID),
                reserved: r32(lifecycle + life::RESERVED),
                launch_generation: r64(lifecycle + life::LAUNCH_GENERATION),
                root_physical: r64(lifecycle + life::ROOT_PHYSICAL),
                stack_page_count: r64(lifecycle + life::STACK_PAGE_COUNT),
                cpu_local_page_count: r64(lifecycle + life::CPU_LOCAL_PAGE_COUNT),
                cpu_local_unmap_index: r64(lifecycle + life::CPU_LOCAL_UNMAP_INDEX),
                stack_unmap_index: r64(lifecycle + life::STACK_UNMAP_INDEX),
                last_status: r32(lifecycle + life::LAST_STATUS),
                last_error: r32(lifecycle + life::LAST_ERROR),
            },
        );
    }
    STATUS_OK
}

/// Verify the callback did not mutate coordinator-owned lifecycle fields.
///
/// # Safety
/// The lifecycle and snapshot must remain stable and readable for the check.
pub unsafe fn verify_step_journal(lifecycle: u64, snapshot: u64) -> u32 {
    if lifecycle == 0
        || snapshot == 0
        || lifecycle & 15 != 0
        || snapshot & 7 != 0
        || lifecycle.checked_add(LIFE_SIZE).is_none()
        || snapshot.checked_add(core::mem::size_of::<LifecycleJournalSnapshot>() as u64).is_none()
    {
        return STATUS_INVALID;
    }
    if !ranges_disjoint(
        lifecycle,
        LIFE_SIZE,
        snapshot,
        core::mem::size_of::<LifecycleJournalSnapshot>() as u64,
    ) {
        return STATUS_STATE;
    }

    // SAFETY: both aligned extents are disjoint and remain live under caller contract.
    unsafe {
        let before = core::ptr::read(snapshot as *const LifecycleJournalSnapshot);
        if r32(lifecycle + life::COMPLETED_MASK) != before.completed_mask
            || r32(lifecycle + life::FLAGS) != before.flags
            || r32(lifecycle + life::APIC_ID) != before.apic_id
            || r32(lifecycle + life::RESERVED) != before.reserved
            || r64(lifecycle + life::LAUNCH_GENERATION) != before.launch_generation
            || r64(lifecycle + life::ROOT_PHYSICAL) != before.root_physical
            || r64(lifecycle + life::STACK_PAGE_COUNT) != before.stack_page_count
            || r64(lifecycle + life::CPU_LOCAL_PAGE_COUNT) != before.cpu_local_page_count
            || r64(lifecycle + life::CPU_LOCAL_UNMAP_INDEX) != before.cpu_local_unmap_index
            || r64(lifecycle + life::STACK_UNMAP_INDEX) != before.stack_unmap_index
            || r32(lifecycle + life::LAST_STATUS) != before.last_status
            || r32(lifecycle + life::LAST_ERROR) != before.last_error
        {
            return STATUS_STATE;
        }
    }
    STATUS_OK
}



/// Verify the durable effects of a callback that reported DONE or ALREADY.
///
/// Retry and uncertain outcomes do not call this helper. It validates the
/// empty allocation journal, complete mapping journal, allocated resource
/// record, retirement flag and destroyed-root state for the corresponding
/// successful operation.
///
/// # Safety
/// All five records must remain resident and stable during this call.
pub unsafe fn verify_step_success_postconditions(
    lifecycle: u64,
    record_address: u64,
    request_address: u64,
    transaction: u64,
    space: u64,
    operation: u32,
) -> u32 {
    if lifecycle == 0
        || record_address == 0
        || request_address == 0
        || transaction == 0
        || space == 0
        || lifecycle & 15 != 0
        || record_address & 15 != 0
        || request_address & 15 != 0
        || transaction & 15 != 0
        || space & 7 != 0
        || lifecycle.checked_add(LIFE_SIZE).is_none()
        || record_address.checked_add(RECORD_SIZE).is_none()
        || request_address.checked_add(REQUEST_SIZE).is_none()
        || transaction.checked_add(TXN_SIZE).is_none()
        || space.checked_add(SPACE_SIZE).is_none()
    {
        return STATUS_INVALID;
    }
    if pairwise_disjoint(
        &[
            (lifecycle, LIFE_SIZE),
            (record_address, RECORD_SIZE),
            (request_address, REQUEST_SIZE),
            (transaction, TXN_SIZE),
            (space, SPACE_SIZE),
        ],
        STATUS_STATE,
    )
    .is_err()
    {
        return STATUS_STATE;
    }

    // SAFETY: all five records passed aligned extent and pairwise
    // disjointness checks; the caller guarantees stable kernel storage.
    unsafe {
        if r32(lifecycle + life::STATE) != operation
            || r32(lifecycle + life::PENDING_OPERATION) != operation
            || r64(lifecycle + life::RESOURCE_RECORD) != record_address
            || r64(lifecycle + life::REQUEST) != request_address
            || r64(lifecycle + life::MAP_TRANSACTION) != transaction
            || r64(lifecycle + life::SPACE_INFO) != space
        {
            return STATUS_STATE;
        }

        let stack_pages = r64(lifecycle + life::STACK_PAGE_COUNT);
        let local_pages = r64(lifecycle + life::CPU_LOCAL_PAGE_COUNT);
        if operation == LIFE_ALLOCATE {
            if r32(transaction + txn::STATE) != TXN_EMPTY
                || r32(transaction + txn::FLAGS) != 0
                || r64(transaction + txn::GENERATION) != 0
            {
                return STATUS_STATE;
            }
            let mut word = 1;
            while word < TXN_SIZE / 8 {
                if r64(transaction + word * 8) != 0 {
                    return STATUS_STATE;
                }
                word += 1;
            }
            if r32(record_address + record::STATE) != RECORD_READY
                || r64(record_address + record::STACK_PAGE_COUNT) != stack_pages
                || r64(record_address + record::CPU_LOCAL_PAGE_COUNT) != local_pages
                || r64(record_address + record::ALLOCATOR_GENERATION) == 0
                || r64(record_address + record::STACK_BASE) == 0
                || r64(record_address + record::CPU_LOCAL_BASE) == 0
            {
                return STATUS_STATE;
            }
            return STATUS_OK;
        }

        // Every successful operation after ALLOCATE must preserve the entire
        // ledgered mapping journal, not just its state tag.
        let launch = r64(lifecycle + life::LAUNCH_GENERATION);
        if r32(transaction + txn::STATE) != TXN_LEDGERED
            || r32(transaction + txn::FLAGS) != TXN_FLAG_VALID
            || r32(transaction + txn::RESERVED) != 0
            || r64(transaction + txn::RESOURCE_RECORD) != record_address
            || r64(transaction + txn::SPACE_INFO) != space
            || launch == 0
            || r64(transaction + txn::GENERATION) != launch
            || r64(transaction + txn::STACK_PAGE_COUNT) != stack_pages
            || r64(transaction + txn::STACK_MAPPED) != stack_pages
            || r64(transaction + txn::STACK_LEDGERED) != stack_pages
            || r64(transaction + txn::CPU_LOCAL_PAGE_COUNT) != local_pages
            || r64(transaction + txn::CPU_LOCAL_MAPPED) != local_pages
            || r64(transaction + txn::CPU_LOCAL_LEDGERED) != local_pages
            || r32(transaction + txn::PENDING_KIND) != 0
            || r64(transaction + txn::PENDING_VIRTUAL) != 0
            || r64(transaction + txn::PENDING_PHYSICAL) != 0
            || r64(transaction + txn::ERRORS) != 0
        {
            return STATUS_STATE;
        }

        match operation {
            LIFE_MAP => {}
            LIFE_BIND | LIFE_INITIALIZE => {
                if r32(record_address + record::STATE) != RECORD_READY {
                    return STATUS_STATE;
                }
            }
            LIFE_RETIRE_ROOT => {
                if r32(space + SPACE_FLAGS) & SPACE_FLAG_RETIRING == 0 {
                    return STATUS_STATE;
                }
            }
            LIFE_FINALIZE_ROOT => {
                if r32(space + SPACE_FLAGS) != SPACE_FLAG_DESTROYED
                    || r64(space + SPACE_ROOT_PHYSICAL) != 0
                    || r32(space + SPACE_MAPPING_COUNT) != 0
                    || r32(space + SPACE_TABLE_RELEASE_FAILURES) != 0
                {
                    return STATUS_STATE;
                }
            }
            LIFE_UNMAP_CPU_LOCAL
            | LIFE_UNMAP_STACK
            | LIFE_RELEASE_CPU_LOCAL
            | LIFE_RELEASE_STACK => {}
            _ => return STATUS_STATE,
        }
    }
    STATUS_OK
}


/// Validate the concrete dispatcher bundle before entering any resource callback.
///
/// This verifies the callback cookie, phase identity, every child-record extent,
/// adapter disjointness, launch/APIC binding, and teardown/finalizer linkage.
/// The dispatcher retains operation routing, mutation locking and all low-level
/// callbacks after this read-only preflight.
///
/// # Safety
/// All supplied objects and every object referenced by the adapter must remain
/// resident and stable for this synchronous validation.
pub unsafe fn validate_dispatch_adapter(
    lifecycle: u64,
    context: u64,
    adapter: u64,
    operation: u32,
    page_index: u64,
    dispatcher_address: u64,
) -> u32 {
    let extent_valid = |address: u64, size: u64, alignment: u64| {
        address != 0
            && alignment.is_power_of_two()
            && address & (alignment - 1) == 0
            && address.checked_add(size).is_some()
    };

    if !extent_valid(lifecycle, LIFE_SIZE, 16)
        || !extent_valid(context, CONTEXT_SIZE, 8)
        || !extent_valid(adapter, DISPATCH_ADAPTER_SIZE, 16)
        || dispatcher_address == 0
    {
        return STATUS_INVALID;
    }
    if !ranges_disjoint(lifecycle, LIFE_SIZE, context, CONTEXT_SIZE)
        || !ranges_disjoint(lifecycle, LIFE_SIZE, adapter, DISPATCH_ADAPTER_SIZE)
        || !ranges_disjoint(context, CONTEXT_SIZE, adapter, DISPATCH_ADAPTER_SIZE)
    {
        return STATUS_INVALID;
    }

    // SAFETY: lifecycle, context and adapter have aligned, complete extents and
    // are pairwise disjoint. Their storage remains live by caller contract.
    unsafe {
        if r64(context + DISPATCH_CONTEXT_COOKIE) != adapter
            || r64(context + DISPATCH_CONTEXT_CALLBACK) != dispatcher_address
        {
            return STATUS_INVALID;
        }
        let expected_context_flags = match operation {
            LIFE_ALLOCATE | LIFE_MAP | LIFE_BIND | LIFE_INITIALIZE => DISPATCH_CONTEXT_VALID,
            LIFE_RETIRE_ROOT | LIFE_UNMAP_CPU_LOCAL | LIFE_UNMAP_STACK
            | LIFE_FINALIZE_ROOT | LIFE_RELEASE_CPU_LOCAL | LIFE_RELEASE_STACK => {
                DISPATCH_CONTEXT_VALID_QUIESCED
            }
            _ => return STATUS_STATE,
        };
        if r32(context + DISPATCH_CONTEXT_FLAGS) != expected_context_flags
            || r32(context + DISPATCH_CONTEXT_RESERVED) != 0
        {
            return STATUS_INVALID;
        }
        if r32(adapter + dispatch_adapter::FLAGS) != DISPATCH_ADAPTER_VALID
            || r32(adapter + dispatch_adapter::RESERVED) != 0
        {
            return STATUS_INVALID;
        }
        if r32(lifecycle + life::STATE) != operation
            || r32(lifecycle + life::PENDING_OPERATION) != operation
            || r64(lifecycle + life::PENDING_INDEX) != page_index
        {
            return STATUS_STATE;
        }
        if r32(lifecycle + life::RESERVED) != 0 {
            return STATUS_INVALID;
        }

        let record = r64(adapter + dispatch_adapter::RESOURCE_RECORD);
        let request_address = r64(adapter + dispatch_adapter::REQUEST);
        let transaction = r64(adapter + dispatch_adapter::MAP_TRANSACTION);
        let space = r64(adapter + dispatch_adapter::SPACE_INFO);
        let space_context = r64(adapter + dispatch_adapter::SPACE_CONTEXT);
        let validate_context = r64(adapter + dispatch_adapter::VALIDATE_CONTEXT);
        let map_adapter = r64(adapter + dispatch_adapter::MAP_ADAPTER_CONTEXT);
        let initialize_context = r64(adapter + dispatch_adapter::INITIALIZE_CONTEXT);
        let unmap_context = r64(adapter + dispatch_adapter::UNMAP_CONTEXT);
        let root_set = r64(adapter + dispatch_adapter::ROOT_SET);
        let teardown_context = r64(adapter + dispatch_adapter::TEARDOWN_CONTEXT);

        if record != r64(lifecycle + life::RESOURCE_RECORD)
            || request_address != r64(lifecycle + life::REQUEST)
            || transaction != r64(lifecycle + life::MAP_TRANSACTION)
            || space != r64(lifecycle + life::SPACE_INFO)
            || r64(adapter + dispatch_adapter::LAUNCH_STATE_VALIDATE) == 0
            || r64(adapter + dispatch_adapter::LAUNCH_COOKIE) == 0
        {
            return STATUS_INVALID;
        }

        let child_extents = [
            (record, RECORD_SIZE, 16),
            (request_address, REQUEST_SIZE, 16),
            (transaction, TXN_SIZE, 16),
            (space, SPACE_SIZE, 8),
            (space_context, 80, 8),
            (validate_context, 128, 8),
            (map_adapter, 40, 8),
            (initialize_context, 88, 16),
            (unmap_context, 56, 8),
            (root_set, 40, 8),
            (teardown_context, 72, 8),
        ];
        for (address, size, alignment) in child_extents {
            if !extent_valid(address, size, alignment)
                || !ranges_disjoint(adapter, DISPATCH_ADAPTER_SIZE, address, size)
            {
                return STATUS_INVALID;
            }
        }

        if r64(lifecycle + life::LAUNCH_GENERATION) == 0
            || r64(lifecycle + life::LAUNCH_GENERATION)
                != r64(record + record::LAUNCH_GENERATION)
            || r64(lifecycle + life::LAUNCH_GENERATION)
                != r64(request_address + request::LAUNCH_GENERATION)
            || r32(record + record::APIC_ID) != r32(lifecycle + life::APIC_ID)
        {
            return STATUS_INVALID;
        }

        let apic_info = r64(request_address + request::APIC_INFO);
        if !extent_valid(apic_info, DISPATCH_APIC_INFO_SIZE, 8) {
            return STATUS_INVALID;
        }
        let apic_flags = r32(apic_info);
        if apic_flags & !DISPATCH_APIC_FLAGS_MASK != 0
            || apic_flags & DISPATCH_APIC_FLAGS_REQUIRED != DISPATCH_APIC_FLAGS_REQUIRED
            || r32(apic_info + 16) == r32(lifecycle + life::APIC_ID)
        {
            return STATUS_INVALID;
        }

        if transaction == map_adapter
            || r32(map_adapter + dispatch_map_adapter::FLAGS) != DISPATCH_MAP_ADAPTER_VALID
            || r32(map_adapter + dispatch_map_adapter::RESERVED) != 0
            || r64(map_adapter + dispatch_map_adapter::MAP_PAGE) == 0
            || r64(map_adapter + dispatch_map_adapter::VERIFY_PAGE) == 0
            || r64(map_adapter + dispatch_map_adapter::COOKIE) == 0
            || r64(map_adapter + dispatch_map_adapter::UNMAP_CONTEXT) != unmap_context
        {
            return STATUS_INVALID;
        }

        if r32(unmap_context + dispatch_unmap_context::FLAGS) != DISPATCH_UNMAP_CONTEXT_VALID
            || r32(unmap_context + dispatch_unmap_context::RESERVED) != 0
            || r64(unmap_context + dispatch_unmap_context::SPACE_CONTEXT) != space_context
        {
            return STATUS_INVALID;
        }

        if r32(teardown_context + dispatch_teardown_context::FLAGS)
            != DISPATCH_TEARDOWN_CONTEXT_VALID
            || r32(teardown_context + dispatch_teardown_context::RESERVED) != 0
            || r64(teardown_context + dispatch_teardown_context::SPACE_INFO) != space
            || r64(teardown_context + dispatch_teardown_context::SPACE_CONTEXT) != space_context
            || r64(teardown_context + dispatch_teardown_context::UNMAP_CONTEXT) != unmap_context
        {
            return STATUS_INVALID;
        }
        let page_budget = r32(teardown_context + dispatch_teardown_context::PAGE_BUDGET);
        if page_budget == 0 || page_budget > DISPATCH_TEARDOWN_MAX_PAGES
            || r32(teardown_context + dispatch_teardown_context::STATE)
                > DISPATCH_TEARDOWN_STATE_COMPLETE
        {
            return STATUS_INVALID;
        }

        let finalize_context = r64(teardown_context + dispatch_teardown_context::FINALIZE_CONTEXT);
        if !extent_valid(finalize_context, 56, 8)
            || !ranges_disjoint(adapter, DISPATCH_ADAPTER_SIZE, finalize_context, 56)
        {
            return STATUS_INVALID;
        }
        if r32(finalize_context + dispatch_finalize_context::FLAGS)
            != DISPATCH_FINALIZE_CONTEXT_VALID
            || r32(finalize_context + dispatch_finalize_context::RESERVED) != 0
            || r64(finalize_context + dispatch_finalize_context::ROOT_SET) != root_set
            || r64(finalize_context + dispatch_finalize_context::SPACE_INFO) != space
            || r64(finalize_context + dispatch_finalize_context::SPACE_CONTEXT) != space_context
            || r64(finalize_context + dispatch_finalize_context::ROOT_PHYSICAL)
                != r64(lifecycle + life::ROOT_PHYSICAL)
            || r64(finalize_context + dispatch_finalize_context::RELEASE_ROOT_PAGE) == 0
        {
            return STATUS_INVALID;
        }

        if r32(initialize_context + dispatch_init_context::FLAGS) != DISPATCH_INIT_CONTEXT_VALID
            || r32(initialize_context + dispatch_init_context::RESERVED) != 0
        {
            return STATUS_INVALID;
        }
    }

    STATUS_OK
}




/// Compare a page-table walk with the exact single-page mapping-ledger row.
///
/// Returns 0 when the ledger and PTE are both absent, 1 when both are present
/// and agree, and 2 for malformed state or any disagreement.
///
/// # Safety
/// The space-info record and its mapping storage must be resident and stable.
/// The caller must have validated the paging-space pair and mapping ledger.


/// Invoke the adapter's independent post-commit page verifier.
///
/// The callback ABI is (target PAGING_INFO, VA, PA, map flags, cookie).
///
/// # Safety
/// The adapter callback must be a valid executable kernel function with the
/// documented SysV64 ABI and must remain resident throughout this call.
pub unsafe fn invoke_map_verify_page(
    adapter: u64,
    target: u64,
    virtual_address: u64,
    physical_address: u64,
    map_flags: u32,
) -> u32 {
    const REQUIRED_MAP_FLAGS: u32 = 5; // WRITE | NX
    if adapter == 0
        || adapter & 15 != 0
        || adapter.checked_add(DISPATCH_ADAPTER_SIZE).is_none()
        || target == 0
        || target & 7 != 0
        || target.checked_add(64).is_none()
        || virtual_address & (PAGE - 1) != 0
        || physical_address == 0
        || physical_address & (PAGE - 1) != 0
        || map_flags != REQUIRED_MAP_FLAGS
    {
        return 2;
    }

    // SAFETY: the adapter is a trusted live record. Validate its map callback
    // context and confirm that the target is the same root bound by space_context.
    unsafe {
        let map_adapter = r64(adapter + dispatch_adapter::MAP_ADAPTER_CONTEXT);
        let space_info = r64(adapter + dispatch_adapter::SPACE_INFO);
        let space_context = r64(adapter + dispatch_adapter::SPACE_CONTEXT);
        if map_adapter == 0
            || map_adapter & 7 != 0
            || map_adapter.checked_add(40).is_none()
            || space_info == 0
            || space_info & 7 != 0
            || space_info.checked_add(SPACE_SIZE).is_none()
            || space_context == 0
            || space_context & 7 != 0
            || space_context.checked_add(DISPATCH_SPACE_CONTEXT_SIZE).is_none()
            || !ranges_disjoint(adapter, DISPATCH_ADAPTER_SIZE, map_adapter, 40)
            || !ranges_disjoint(adapter, DISPATCH_ADAPTER_SIZE, target, 64)
            || !ranges_disjoint(adapter, DISPATCH_ADAPTER_SIZE, space_info, SPACE_SIZE)
            || !ranges_disjoint(adapter, DISPATCH_ADAPTER_SIZE, space_context, DISPATCH_SPACE_CONTEXT_SIZE)
            || !ranges_disjoint(target, 64, map_adapter, 40)
            || !ranges_disjoint(target, 64, space_info, SPACE_SIZE)
            || !ranges_disjoint(target, 64, space_context, DISPATCH_SPACE_CONTEXT_SIZE)
            || !ranges_disjoint(space_info, SPACE_SIZE, space_context, DISPATCH_SPACE_CONTEXT_SIZE)
            || r64(space_context + DISPATCH_SPACE_CONTEXT_TARGET_PAGING_INFO) != target
        {
            return 2;
        }

        let callback_address = r64(map_adapter + dispatch_map_adapter::VERIFY_PAGE);
        let cookie = r64(map_adapter + dispatch_map_adapter::COOKIE);
        if callback_address == 0 || cookie == 0 {
            return 2;
        }

        // SAFETY: dispatch preflight binds this callback to the trusted adapter.
        let callback: unsafe extern "sysv64" fn(u64, u64, u64, u32, u64) -> u32 =
            core::mem::transmute(callback_address as usize);
        callback(target, virtual_address, physical_address, map_flags, cookie)
    }
}

/// Prove one exact single-page AP mapping row in a previously validated ledger.
///
/// Returns 0 for an absent or nonmatching key, 1 for exactly one matching row,
/// and 2 for malformed bounds, rows, or duplicate exact keys.
///
/// # Safety
/// The space-info record and mapping storage must be resident and stable.
pub unsafe fn verify_mapping_ledger_page_from_rows(
    space_info: u64,
    virtual_address: u64,
    physical_address: u64,
    owner: u32,
) -> u32 {
    if space_info == 0
        || space_info & 7 != 0
        || space_info.checked_add(SPACE_SIZE).is_none()
        || virtual_address & (PAGE - 1) != 0
        || physical_address == 0
        || physical_address & (PAGE - 1) != 0
        || (owner != DISPATCH_PAGE_OWNER_AP_STACK
            && owner != DISPATCH_PAGE_OWNER_AP_CPU_LOCAL)
    {
        return 2;
    }

    // SAFETY: the caller guarantees the space-info record is live. Validate
    // the entire row-array extent before using volatile row reads.
    unsafe {
        let count = r32(space_info + DISPATCH_SPACE_MAPPING_COUNT);
        let capacity = r32(space_info + DISPATCH_SPACE_MAPPING_CAPACITY);
        let mappings = r64(space_info + DISPATCH_SPACE_MAPPINGS_POINTER);
        if count > capacity || count > DISPATCH_SPACE_MAX_MAPPINGS {
            return 2;
        }
        if count == 0 {
            return 0;
        }
        if mappings == 0 || mappings & 7 != 0 {
            return 2;
        }
        let Some(bytes) = u64::from(count).checked_mul(DISPATCH_SPACE_MAPPING_SIZE) else {
            return 2;
        };
        if mappings.checked_add(bytes).is_none()
            || !ranges_disjoint(space_info, SPACE_SIZE, mappings, bytes)
        {
            return 2;
        }

        let mut matches = 0u32;
        let mut index = 0u32;
        while index < count {
            let Some(offset) = u64::from(index).checked_mul(DISPATCH_SPACE_MAPPING_SIZE) else {
                return 2;
            };
            let Some(row) = mappings.checked_add(offset) else {
                return 2;
            };
            let virtual_base = r64(row);
            let physical_base = r64(row + 8);
            let page_count = r64(row + 16);
            let row_owner = r32(row + 24);
            let Some(length) = page_count.checked_mul(PAGE) else {
                return 2;
            };
            if page_count == 0 || virtual_base.checked_add(length).is_none() {
                return 2;
            }
            if virtual_base == virtual_address {
                matches = matches.saturating_add(1);
                if matches != 1
                    || page_count != 1
                    || physical_base != physical_address
                    || row_owner != owner
                {
                    return 2;
                }
            }
            index += 1;
        }
        if matches == 1 { 1 } else { 0 }
    }
}


/// Verify the complete committed AP mapping transaction before reporting DONE.
///
/// The dispatcher has already validated the paging-space pair and mapping
/// ledger while holding the global mutation lock. This routine independently
/// checks the journal/record bindings, then verifies each stack and CPU-local
/// page against one exact ledger row and the adapter's independent PTE probe.
///
/// # Safety
/// The lifecycle, adapter and all adapter-referenced records must be resident
/// and stable for this synchronous read-only operation.
pub unsafe fn verify_map_completion_pages(adapter: u64, lifecycle: u64) -> u32 {
    let extent_valid = |address: u64, size: u64, alignment: u64| {
        address != 0
            && address & (alignment - 1) == 0
            && address.checked_add(size).is_some()
    };
    if !extent_valid(adapter, DISPATCH_ADAPTER_SIZE, 16)
        || !extent_valid(lifecycle, LIFE_SIZE, 16)
    {
        return 0;
    }

    // SAFETY: the top-level records are live under the dispatcher contract.
    unsafe {
        let record = r64(adapter + dispatch_adapter::RESOURCE_RECORD);
        let request_address = r64(adapter + dispatch_adapter::REQUEST);
        let transaction = r64(adapter + dispatch_adapter::MAP_TRANSACTION);
        let space_info = r64(adapter + dispatch_adapter::SPACE_INFO);
        let space_context = r64(adapter + dispatch_adapter::SPACE_CONTEXT);
        let map_adapter = r64(adapter + dispatch_adapter::MAP_ADAPTER_CONTEXT);
        if !extent_valid(record, RECORD_SIZE, 16)
            || !extent_valid(request_address, REQUEST_SIZE, 16)
            || !extent_valid(transaction, TXN_SIZE, 16)
            || !extent_valid(space_info, SPACE_SIZE, 8)
            || !extent_valid(space_context, DISPATCH_SPACE_CONTEXT_SIZE, 8)
            || !extent_valid(map_adapter, 40, 8)
        {
            return 0;
        }
        if pairwise_disjoint(
            &[
                (adapter, DISPATCH_ADAPTER_SIZE),
                (lifecycle, LIFE_SIZE),
                (record, RECORD_SIZE),
                (request_address, REQUEST_SIZE),
                (transaction, TXN_SIZE),
                (space_info, SPACE_SIZE),
                (space_context, DISPATCH_SPACE_CONTEXT_SIZE),
                (map_adapter, 40),
            ],
            0,
        )
        .is_err()
        {
            return 0;
        }

        let launch = r64(lifecycle + life::LAUNCH_GENERATION);
        let stack_pages = r64(lifecycle + life::STACK_PAGE_COUNT);
        let local_pages = r64(lifecycle + life::CPU_LOCAL_PAGE_COUNT);
        let stack_virtual = r64(transaction + txn::STACK_VIRTUAL_BASE);
        let local_virtual = r64(transaction + txn::CPU_LOCAL_VIRTUAL_BASE);
        let stack_physical = r64(record + record::STACK_BASE);
        let local_physical = r64(record + record::CPU_LOCAL_BASE);
        let target = r64(space_context + DISPATCH_SPACE_CONTEXT_TARGET_PAGING_INFO);

        if r32(lifecycle + life::STATE) != LIFE_MAP
            || r32(lifecycle + life::PENDING_OPERATION) != LIFE_MAP
            || r64(lifecycle + life::RESOURCE_RECORD) != record
            || r64(lifecycle + life::REQUEST) != request_address
            || r64(lifecycle + life::MAP_TRANSACTION) != transaction
            || r64(lifecycle + life::SPACE_INFO) != space_info
            || r32(record + record::STATE) != RECORD_READY
            || r64(record + record::LAUNCH_GENERATION) != launch
            || launch == 0
            || r64(request_address + request::LAUNCH_GENERATION) != launch
            || r64(transaction + txn::GENERATION) != launch
            || r64(transaction + txn::RESOURCE_RECORD) != record
            || r64(transaction + txn::SPACE_INFO) != space_info
            || r64(transaction + txn::SPACE_CONTEXT) != space_context
            || r32(transaction + txn::STATE) != TXN_LEDGERED
            || r32(transaction + txn::FLAGS) != TXN_FLAG_VALID
            || r64(transaction + txn::ERRORS) != 0
            || r32(transaction + txn::PENDING_KIND) != 0
            || r64(transaction + txn::PENDING_VIRTUAL) != 0
            || r64(transaction + txn::PENDING_PHYSICAL) != 0
            || r32(transaction + txn::RESERVED) != 0
            || stack_pages == 0
            || stack_pages > DISPATCH_MAX_STACK_PAGES
            || local_pages == 0
            || local_pages > DISPATCH_MAX_CPU_LOCAL_PAGES
            || r64(transaction + txn::STACK_PAGE_COUNT) != stack_pages
            || r64(transaction + txn::STACK_MAPPED) != stack_pages
            || r64(transaction + txn::STACK_LEDGERED) != stack_pages
            || r64(transaction + txn::CPU_LOCAL_PAGE_COUNT) != local_pages
            || r64(transaction + txn::CPU_LOCAL_MAPPED) != local_pages
            || r64(transaction + txn::CPU_LOCAL_LEDGERED) != local_pages
            || r64(record + record::STACK_PAGE_COUNT) != stack_pages
            || r64(record + record::CPU_LOCAL_PAGE_COUNT) != local_pages
            || stack_virtual == 0
            || stack_virtual & (PAGE - 1) != 0
            || local_virtual == 0
            || local_virtual & (PAGE - 1) != 0
            || stack_physical == 0
            || stack_physical & (PAGE - 1) != 0
            || local_physical == 0
            || local_physical & (PAGE - 1) != 0
            || target == 0
            || target & 7 != 0
            || target.checked_add(64).is_none()
            || r64(target + 24) != r64(lifecycle + life::ROOT_PHYSICAL)
            || r64(space_info + SPACE_ROOT_PHYSICAL) != r64(lifecycle + life::ROOT_PHYSICAL)
            || r32(space_info + SPACE_FLAGS) & SPACE_FLAG_DESTROYED != 0
            || r32(map_adapter + dispatch_map_adapter::FLAGS) != DISPATCH_MAP_ADAPTER_VALID
            || r32(map_adapter + dispatch_map_adapter::RESERVED) != 0
            || r64(map_adapter + dispatch_map_adapter::MAP_PAGE) == 0
            || r64(map_adapter + dispatch_map_adapter::VERIFY_PAGE) == 0
            || r64(map_adapter + dispatch_map_adapter::COOKIE) == 0
        {
            return 0;
        }

        let Some(stack_bytes) = stack_pages.checked_mul(PAGE) else {
            return 0;
        };
        let Some(local_bytes) = local_pages.checked_mul(PAGE) else {
            return 0;
        };
        if stack_virtual.checked_add(stack_bytes).is_none()
            || local_virtual.checked_add(local_bytes).is_none()
            || stack_physical.checked_add(stack_bytes).is_none()
            || local_physical.checked_add(local_bytes).is_none()
        {
            return 0;
        }

        let row_count = r32(space_info + DISPATCH_SPACE_MAPPING_COUNT);
        let row_capacity = r32(space_info + DISPATCH_SPACE_MAPPING_CAPACITY);
        let rows = r64(space_info + DISPATCH_SPACE_MAPPINGS_POINTER);
        if row_count == 0 || row_count > row_capacity || row_count > DISPATCH_SPACE_MAX_MAPPINGS
            || !extent_valid(rows, 8, 8)
        {
            return 0;
        }
        let Some(row_bytes) = u64::from(row_count).checked_mul(DISPATCH_SPACE_MAPPING_SIZE) else {
            return 0;
        };
        if !extent_valid(rows, row_bytes, 8)
            || pairwise_disjoint(
                &[
                    (adapter, DISPATCH_ADAPTER_SIZE),
                    (lifecycle, LIFE_SIZE),
                    (record, RECORD_SIZE),
                    (request_address, REQUEST_SIZE),
                    (transaction, TXN_SIZE),
                    (space_info, SPACE_SIZE),
                    (space_context, DISPATCH_SPACE_CONTEXT_SIZE),
                    (map_adapter, 40),
                    (target, 64),
                    (rows, row_bytes),
                ],
                0,
            )
            .is_err()
        {
            return 0;
        }

        let mut index = 0u64;
        while index < stack_pages {
            let Some(offset) = index.checked_mul(PAGE) else {
                return 0;
            };
            let Some(virtual_address) = stack_virtual.checked_add(offset) else {
                return 0;
            };
            let Some(physical_address) = stack_physical.checked_add(offset) else {
                return 0;
            };
            if unsafe {
                verify_mapping_ledger_page_from_rows(
                    space_info,
                    virtual_address,
                    physical_address,
                    DISPATCH_PAGE_OWNER_AP_STACK,
                )
            } != 1
                || unsafe {
                    invoke_map_verify_page(
                        adapter,
                        target,
                        virtual_address,
                        physical_address,
                        DISPATCH_MAP_VERIFY_FLAGS,
                    )
                } != 1
            {
                return 0;
            }
            index += 1;
        }

        index = 0;
        while index < local_pages {
            let Some(offset) = index.checked_mul(PAGE) else {
                return 0;
            };
            let Some(virtual_address) = local_virtual.checked_add(offset) else {
                return 0;
            };
            let Some(physical_address) = local_physical.checked_add(offset) else {
                return 0;
            };
            if unsafe {
                verify_mapping_ledger_page_from_rows(
                    space_info,
                    virtual_address,
                    physical_address,
                    DISPATCH_PAGE_OWNER_AP_CPU_LOCAL,
                )
            } != 1
                || unsafe {
                    invoke_map_verify_page(
                        adapter,
                        target,
                        virtual_address,
                        physical_address,
                        DISPATCH_MAP_VERIFY_FLAGS,
                    )
                } != 1
            {
                return 0;
            }
            index += 1;
        }
    }
    1
}

/// Check the exact ledger key for one map-completion page.
///
/// The caller has already validated the paging-space pair and mapping ledger.
/// This adapter verifies pointer separation before reading the rows.
///
/// # Safety
/// The adapter and referenced paging-space records must remain resident.
#[cfg(not(test))]
pub unsafe fn verify_mapping_ledger_page(
    adapter: u64,
    virtual_address: u64,
    physical_address: u64,
    owner: u32,
) -> u32 {
    if adapter == 0
        || adapter & 15 != 0
        || adapter.checked_add(DISPATCH_ADAPTER_SIZE).is_none()
    {
        return 0;
    }

    // SAFETY: the adapter is a trusted live kernel record; child ranges are
    // validated and then passed to the ledger evidence helper.
    unsafe {
        let space_info = r64(adapter + dispatch_adapter::SPACE_INFO);
        let space_context = r64(adapter + dispatch_adapter::SPACE_CONTEXT);
        if space_info == 0
            || space_info & 7 != 0
            || space_info.checked_add(SPACE_SIZE).is_none()
            || space_context == 0
            || space_context & 7 != 0
            || space_context.checked_add(DISPATCH_SPACE_CONTEXT_SIZE).is_none()
            || !ranges_disjoint(adapter, DISPATCH_ADAPTER_SIZE, space_info, SPACE_SIZE)
            || !ranges_disjoint(adapter, DISPATCH_ADAPTER_SIZE, space_context, DISPATCH_SPACE_CONTEXT_SIZE)
            || !ranges_disjoint(space_info, SPACE_SIZE, space_context, DISPATCH_SPACE_CONTEXT_SIZE)
        {
            return 0;
        }

        let count = r32(space_info + DISPATCH_SPACE_MAPPING_COUNT);
        let capacity = r32(space_info + DISPATCH_SPACE_MAPPING_CAPACITY);
        let mappings = r64(space_info + DISPATCH_SPACE_MAPPINGS_POINTER);
        if count > capacity || count > DISPATCH_SPACE_MAX_MAPPINGS {
            return 0;
        }
        if count != 0 {
            if mappings == 0 || mappings & 7 != 0 {
                return 0;
            }
            let Some(bytes) = u64::from(count).checked_mul(DISPATCH_SPACE_MAPPING_SIZE) else {
                return 0;
            };
            if mappings.checked_add(bytes).is_none()
                || !ranges_disjoint(adapter, DISPATCH_ADAPTER_SIZE, mappings, bytes)
                || !ranges_disjoint(space_context, DISPATCH_SPACE_CONTEXT_SIZE, mappings, bytes)
            {
                return 0;
            }
        }
        u32::from(
            verify_mapping_ledger_page_from_rows(
                space_info, virtual_address, physical_address, owner,
            ) == 1,
        )
    }
}

/// Compare a page-table walk with the exact single-page mapping-ledger row.
///
/// Returns 0 when the ledger and PTE are both absent, 1 when both are present
/// and agree, and 2 for malformed state or any disagreement.
///
/// # Safety
/// The space-info record and mapping storage must be resident and stable. The
/// caller must have validated the paging-space pair and mapping ledger.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct DispatchUnmapPageTarget {
    physical_address: u64,
    virtual_address: u64,
    owner: u32,
    reserved: u32,
}

/// Derive the exact page tuple for one reverse-unmap cursor without unchecked
/// shifts or wrapping base-plus-offset arithmetic.
fn derive_dispatch_unmap_page_target(
    virtual_base: u64,
    physical_base: u64,
    page_count: u64,
    page_index: u64,
    owner: u32,
) -> Option<DispatchUnmapPageTarget> {
    let maximum = match owner {
        DISPATCH_PAGE_OWNER_AP_STACK => DISPATCH_MAX_STACK_PAGES,
        DISPATCH_PAGE_OWNER_AP_CPU_LOCAL => MAX_CPU_LOCAL_PAGES,
        _ => return None,
    };
    if virtual_base == 0
        || physical_base == 0
        || page_count == 0
        || page_count > maximum
        || page_index >= page_count
        || virtual_base & (PAGE - 1) != 0
        || physical_base & (PAGE - 1) != 0
    {
        return None;
    }

    let extent_bytes = page_count.checked_mul(PAGE)?;
    let virtual_end = virtual_base.checked_add(extent_bytes)?;
    let physical_end = physical_base.checked_add(extent_bytes)?;
    let offset = page_index.checked_mul(PAGE)?;
    let virtual_address = virtual_base.checked_add(offset)?;
    let physical_address = physical_base.checked_add(offset)?;
    let virtual_page_end = virtual_address.checked_add(PAGE)?;
    let physical_page_end = physical_address.checked_add(PAGE)?;
    if virtual_page_end > virtual_end || physical_page_end > physical_end {
        return None;
    }

    Some(DispatchUnmapPageTarget {
        physical_address,
        virtual_address,
        owner,
        reserved: 0,
    })
}

pub unsafe fn verify_unmap_page_state_from_evidence(
    space_info: u64,
    virtual_address: u64,
    physical_address: u64,
    owner: u32,
    walk_status: u32,
    result: &PagingResult,
) -> u32 {
    if space_info == 0
        || space_info & 7 != 0
        || space_info.checked_add(SPACE_SIZE).is_none()
        || virtual_address & (PAGE - 1) != 0
        || physical_address == 0
        || physical_address & (PAGE - 1) != 0
        || (owner != DISPATCH_PAGE_OWNER_AP_STACK
            && owner != DISPATCH_PAGE_OWNER_AP_CPU_LOCAL)
    {
        return 2;
    }

    // SAFETY: the caller has validated the paging-space pair and ledger.
    let ledger_state = unsafe {
        verify_mapping_ledger_page_from_rows(
            space_info, virtual_address, physical_address, owner,
        )
    };
    if ledger_state == 2 {
        return 2;
    }
    if walk_status == DISPATCH_PAGING_ERROR_NOT_PRESENT {
        return if ledger_state == 0 { 0 } else { 2 };
    }
    if walk_status != STATUS_OK
        || ledger_state != 1
        || result.page_size != PAGE
        || result.physical_address & !(PAGE - 1) != physical_address
    {
        return 2;
    }
    let required = PAGING_RESULT_PRESENT | PAGING_RESULT_WRITABLE | PAGING_RESULT_NO_EXECUTE;
    if result.effective_flags & required != required
        || result.effective_flags & PAGING_RESULT_USER != 0
    {
        return 2;
    }
    1
}

/// Validate the fixed paging-space records before invoking their authoritative validators.
fn dispatch_space_pair_extents_valid(space_info: u64, space_context: u64) -> bool {
    space_info != 0
        && space_info & 7 == 0
        && space_info.checked_add(SPACE_SIZE).is_some()
        && space_context != 0
        && space_context & 7 == 0
        && space_context.checked_add(DISPATCH_SPACE_CONTEXT_SIZE).is_some()
        && ranges_disjoint(space_info, SPACE_SIZE, space_context, DISPATCH_SPACE_CONTEXT_SIZE)
}

/// Revalidate the target paging-space pair and complete mapping ledger.
#[cfg(not(test))]
#[no_mangle]
pub unsafe extern "sysv64" fn ap_trampoline_resources_lifecycle_validate_space_pair_ledger(
    space_info: u64,
    space_context: u64,
) -> u32 {
    if !dispatch_space_pair_extents_valid(space_info, space_context) {
        return STATUS_INVALID;
    }
    unsafe extern "sysv64" {
        fn paging_space_validate_pair(space_info: u64, space_context: u64) -> u32;
        fn paging_space_validate_ledger(space_info: u64, space_context: u64) -> u32;
    }
    // SAFETY: both records have checked extents and the paging APIs validate
    // their complete root/context identity and mapping ledger.
    unsafe {
        if paging_space_validate_pair(space_info, space_context) != STATUS_OK
            || paging_space_validate_ledger(space_info, space_context) != STATUS_OK
        {
            return STATUS_STATE;
        }
    }
    STATUS_OK
}

/// Validate the paging-space pair and ledger, then walk the requested page.
///
/// # Safety
/// The adapter, paging-space info/context and referenced records must remain
/// resident and stable throughout this synchronous read-only operation.
#[cfg(not(test))]
pub unsafe fn verify_unmap_page_state(
    adapter: u64,
    virtual_address: u64,
    physical_address: u64,
    owner: u32,
) -> u32 {
    if adapter == 0
        || adapter & 15 != 0
        || adapter.checked_add(DISPATCH_ADAPTER_SIZE).is_none()
        || virtual_address & (PAGE - 1) != 0
        || physical_address == 0
        || physical_address & (PAGE - 1) != 0
        || (owner != DISPATCH_PAGE_OWNER_AP_STACK
            && owner != DISPATCH_PAGE_OWNER_AP_CPU_LOCAL)
    {
        return 2;
    }

    // SAFETY: the adapter is a trusted, live record. Its nested records are
    // validated before use and the paging-space APIs check their invariants.
    unsafe {
        let space_info = r64(adapter + dispatch_adapter::SPACE_INFO);
        let space_context = r64(adapter + dispatch_adapter::SPACE_CONTEXT);
        if space_info == 0
            || space_info & 7 != 0
            || space_info.checked_add(SPACE_SIZE).is_none()
            || space_context == 0
            || space_context & 7 != 0
            || space_context.checked_add(DISPATCH_SPACE_CONTEXT_SIZE).is_none()
            || !ranges_disjoint(adapter, DISPATCH_ADAPTER_SIZE, space_info, SPACE_SIZE)
            || !ranges_disjoint(adapter, DISPATCH_ADAPTER_SIZE, space_context, DISPATCH_SPACE_CONTEXT_SIZE)
            || !ranges_disjoint(space_info, SPACE_SIZE, space_context, DISPATCH_SPACE_CONTEXT_SIZE)
        {
            return 2;
        }

        extern "sysv64" {
            fn paging_space_validate_pair(space_info: u64, space_context: u64) -> u32;
            fn paging_space_validate_ledger(space_info: u64, space_context: u64) -> u32;
            fn paging_walk_virtual(
                paging_info: u64,
                address: u64,
                resolver: u64,
                cookie: u64,
                result: *mut PagingResult,
            ) -> u32;
        }

        if paging_space_validate_pair(space_info, space_context) != STATUS_OK
            || paging_space_validate_ledger(space_info, space_context) != STATUS_OK
        {
            return 2;
        }

        let count = r32(space_info + DISPATCH_SPACE_MAPPING_COUNT);
        let capacity = r32(space_info + DISPATCH_SPACE_MAPPING_CAPACITY);
        let mappings = r64(space_info + DISPATCH_SPACE_MAPPINGS_POINTER);
        if count > capacity || count > DISPATCH_SPACE_MAX_MAPPINGS {
            return 2;
        }
        if count != 0 {
            if mappings == 0 || mappings & 7 != 0 {
                return 2;
            }
            let Some(bytes) = u64::from(count).checked_mul(DISPATCH_SPACE_MAPPING_SIZE) else {
                return 2;
            };
            if mappings.checked_add(bytes).is_none()
                || !ranges_disjoint(adapter, DISPATCH_ADAPTER_SIZE, mappings, bytes)
                || !ranges_disjoint(space_context, DISPATCH_SPACE_CONTEXT_SIZE, mappings, bytes)
            {
                return 2;
            }
        }

        let paging_info = r64(space_context + DISPATCH_SPACE_CONTEXT_TARGET_PAGING_INFO);
        let resolver = r64(space_context + DISPATCH_SPACE_CONTEXT_TABLE_RESOLVER);
        let resolver_cookie = r64(space_context + DISPATCH_SPACE_CONTEXT_RESOLVER_COOKIE);
        if paging_info == 0
            || paging_info & 7 != 0
            || paging_info.checked_add(64).is_none()
            || resolver == 0
            || !ranges_disjoint(adapter, DISPATCH_ADAPTER_SIZE, paging_info, 64)
            || !ranges_disjoint(space_info, SPACE_SIZE, paging_info, 64)
            || !ranges_disjoint(space_context, DISPATCH_SPACE_CONTEXT_SIZE, paging_info, 64)
        {
            return 2;
        }

        let mut result = PagingResult::default();
        let walk_status = paging_walk_virtual(
            paging_info,
            virtual_address,
            resolver,
            resolver_cookie,
            &mut result,
        );
        verify_unmap_page_state_from_evidence(
            space_info,
            virtual_address,
            physical_address,
            owner,
            walk_status,
            &result,
        )
    }
}

/// Invoke the adapter's authoritative never-launched proof callback.
///
/// The callback has the existing SysV64 contract:
/// (APIC ID, launch generation, root physical address, cookie) -> 1 on proof.
/// A missing or rejected callback returns zero. The callback pointer is supplied
/// by the trusted lifecycle adapter and must remain executable and resident.
///
/// # Safety
/// The lifecycle and adapter must be live. The adapter callback must be a valid
/// executable kernel function with the declared SysV64 ABI.
pub unsafe fn invoke_launch_state_proof(lifecycle: u64, adapter: u64) -> u32 {
    if lifecycle == 0
        || adapter == 0
        || lifecycle & 15 != 0
        || adapter & 15 != 0
        || lifecycle.checked_add(LIFE_SIZE).is_none()
        || adapter.checked_add(DISPATCH_ADAPTER_SIZE).is_none()
        || !ranges_disjoint(lifecycle, LIFE_SIZE, adapter, DISPATCH_ADAPTER_SIZE)
    {
        return 0;
    }

    // SAFETY: the caller guarantees a live lifecycle record and trusted adapter.
    unsafe {
        let apic_id = r32(lifecycle + life::APIC_ID);
        let generation = r64(lifecycle + life::LAUNCH_GENERATION);
        let root_physical = r64(lifecycle + life::ROOT_PHYSICAL);
        let callback_address = r64(adapter + dispatch_adapter::LAUNCH_STATE_VALIDATE);
        let cookie = r64(adapter + dispatch_adapter::LAUNCH_COOKIE);
        if generation == 0 || root_physical == 0 || callback_address == 0 || cookie == 0 {
            return 0;
        }

        // SAFETY: the adapter owns this callback pointer and its ABI/lifetime
        // are part of the trusted kernel integration contract.
        let callback: unsafe extern "sysv64" fn(u32, u64, u64, u64) -> u32 =
            core::mem::transmute(callback_address as usize);
        u32::from(callback(apic_id, generation, root_physical, cookie) == 1)
    }
}

/// Verify that a root already marked RETIRING has exactly one matching
/// inactive descriptor in the sealed root inventory and the exact space flags.
///
/// The caller has already validated the paging-space pair and ledger while
/// holding the global mutation lock. This helper is read-only and repeats the
/// cross-record identity checks before returning ALREADY.
///
/// # Safety
/// Lifecycle, adapter, root-set, space and referenced paging-info records
/// must remain resident and stable for the duration of the check.

/// Verify that the finalized root no longer appears in the sealed root inventory.
///
/// This check is used after finalization and again, under the mutation lock,
/// immediately before releasing the AP resource data pages.
///
/// # Safety
/// Lifecycle, adapter, root-set storage and referenced PagingInfo records must
/// remain resident and stable throughout this read-only check.

const RELEASE_EXTENT_FREE: u32 = 0;
const RELEASE_EXTENT_OWNED: u32 = 1;
const RELEASE_EXTENT_CONFLICT: u32 = 2;

/// Preserve the release reconciliation precedence of the AP dispatcher.
///
/// Before release, an exact owner match takes precedence. After a failed
/// release, a full free-range match takes precedence.

/// Validate the allocator release arguments for one AP-owned physical extent.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct DispatchReleaseExtent {
    allocator: u64,
    base: u64,
    pages: u64,
    end: u64,
}

/// Derive a complete physical release extent using checked page arithmetic.
fn derive_dispatch_release_extent(
    allocator: u64,
    base: u64,
    pages: u64,
    owner: u32,
) -> Option<DispatchReleaseExtent> {
    let maximum = match owner {
        DISPATCH_PAGE_OWNER_AP_STACK => DISPATCH_MAX_STACK_PAGES,
        DISPATCH_PAGE_OWNER_AP_CPU_LOCAL => MAX_CPU_LOCAL_PAGES,
        _ => return None,
    };
    if allocator == 0
        || allocator & 7 != 0
        || allocator.checked_add(72).is_none()
        || base == 0
        || base & (PAGE - 1) != 0
        || pages == 0
        || pages > maximum
    {
        return None;
    }
    let bytes = pages.checked_mul(PAGE)?;
    let end = base.checked_add(bytes)?;
    if end <= base || end & (PAGE - 1) != 0 {
        return None;
    }
    Some(DispatchReleaseExtent { allocator, base, pages, end })
}

fn release_ap_extent_is_valid(
    allocator: u64,
    base: u64,
    pages: u64,
    owner: u32,
) -> bool {
    if allocator == 0
        || allocator & 7 != 0
        || allocator.checked_add(72).is_none()
        || base == 0
        || base & (PAGE - 1) != 0
        || pages == 0
        || (owner != DISPATCH_PAGE_OWNER_AP_STACK
            && owner != DISPATCH_PAGE_OWNER_AP_CPU_LOCAL)
    {
        return false;
    }
    let Some(bytes) = pages.checked_mul(PAGE) else {
        return false;
    };
    let Some(end) = base.checked_add(bytes) else {
        return false;
    };
    end > base && end & (PAGE - 1) == 0
}

/// Release an AP-owned extent through the existing page allocator.
///
/// The caller must first prove the complete extent remains owner-ledgered and
/// hold the shared paging mutation lock with IF clear.
///
/// # Safety
/// allocator and its owner/free ledgers must remain live and stable.
#[cfg(not(test))]
pub unsafe fn release_ap_owned_extent(
    allocator: u64,
    base: u64,
    pages: u64,
    owner: u32,
) -> u32 {
    if !release_ap_extent_is_valid(allocator, base, pages, owner) {
        return 0;
    }
    // SAFETY: the dispatcher has validated exact ownership and holds the lock;
    // this helper independently validates the record and physical extent.
    unsafe {
        extern "sysv64" {
            fn page_allocator_release(
                allocator: u64, base: u64, pages: u64, owner: u32,
            ) -> u32;
        }
        page_allocator_release(allocator, base, pages, owner)
    }
}

fn release_dispatch_outcome(
    before_status: u32,
    release_status: u32,
    after_status: u32,
    lock_released: u32,
) -> u32 {
    if lock_released != 1 {
        return CALLBACK_FATAL;
    }
    match before_status {
        RELEASE_EXTENT_FREE => CALLBACK_ALREADY,
        RELEASE_EXTENT_OWNED if release_status != 0 => CALLBACK_DONE,
        RELEASE_EXTENT_OWNED => match after_status {
            RELEASE_EXTENT_FREE => CALLBACK_ALREADY,
            RELEASE_EXTENT_OWNED => CALLBACK_RETRY,
            _ => CALLBACK_FATAL,
        },
        _ => CALLBACK_FATAL,
    }
}

fn release_extent_decision(owner_status: u32, free_status: u32, after_release: u32) -> u32 {
    match after_release {
        0 => {
            if owner_status == 0 {
                RELEASE_EXTENT_OWNED
            } else if free_status == 0 {
                RELEASE_EXTENT_FREE
            } else {
                RELEASE_EXTENT_CONFLICT
            }
        }
        1 => {
            if free_status == 0 {
                RELEASE_EXTENT_FREE
            } else if owner_status == 0 {
                RELEASE_EXTENT_OWNED
            } else {
                RELEASE_EXTENT_CONFLICT
            }
        }
        _ => RELEASE_EXTENT_CONFLICT,
    }
}

/// Classify a complete AP resource extent against the allocator owner/free ledgers.
///
/// # Safety
/// The allocator record and owner/free ledgers must remain live and stable
/// throughout the read-only calls.
#[cfg(not(test))]
pub unsafe fn classify_release_extent(
    allocator: u64,
    start: u64,
    end: u64,
    owner: u32,
    after_release: u32,
) -> u32 {
    const ALLOCATOR_SIZE: u64 = 72;
    if allocator == 0
        || allocator & 7 != 0
        || allocator.checked_add(ALLOCATOR_SIZE).is_none()
        || start == 0
        || start & (PAGE - 1) != 0
        || end <= start
        || end & (PAGE - 1) != 0
        || (owner != DISPATCH_PAGE_OWNER_AP_STACK
            && owner != DISPATCH_PAGE_OWNER_AP_CPU_LOCAL)
        || after_release > 1
    {
        return RELEASE_EXTENT_CONFLICT;
    }

    // SAFETY: the external page-access APIs validate allocator ledger headers;
    // caller guarantees that allocator storage remains stable.
    unsafe {
        extern "sysv64" {
            fn page_access_owner_contains(
                allocator: u64, start: u64, end: u64, owner: u32,
            ) -> u32;
            fn page_access_free_contains(
                allocator: u64, start: u64, end: u64,
            ) -> u32;
        }

        let (owner_status, free_status) = if after_release == 0 {
            let owner_status = page_access_owner_contains(allocator, start, end, owner);
            if owner_status == 0 {
                return RELEASE_EXTENT_OWNED;
            }
            let free_status = page_access_free_contains(allocator, start, end);
            (owner_status, free_status)
        } else {
            let free_status = page_access_free_contains(allocator, start, end);
            if free_status == 0 {
                return RELEASE_EXTENT_FREE;
            }
            let owner_status = page_access_owner_contains(allocator, start, end, owner);
            (owner_status, free_status)
        };
        release_extent_decision(owner_status, free_status, after_release)
    }
}


/// Decide whether a paging space is in the exact terminal destroyed state.
fn destroyed_space_state_valid(
    flags: u32,
    root_physical: u64,
    mapping_count: u32,
    table_release_failures: u32,
) -> bool {
    flags == SPACE_FLAG_DESTROYED
        && root_physical == 0
        && mapping_count == 0
        && table_release_failures == 0
}

/// Verify the terminal paging-space state before or after AP resource release.
///
/// # Safety
/// The space-info pointer must refer to a live, resident PAGING_SPACE_INFO record.
#[cfg(not(test))]
pub unsafe fn verify_destroyed_space_state(space_info: u64) -> u32 {
    if space_info == 0
        || space_info & 7 != 0
        || space_info.checked_add(SPACE_SIZE).is_none()
    {
        return 0;
    }

    // SAFETY: caller supplies a live aligned paging-space record with full extent.
    unsafe {
        u32::from(destroyed_space_state_valid(
            r32(space_info + SPACE_FLAGS),
            r64(space_info + SPACE_ROOT_PHYSICAL),
            r32(space_info + SPACE_MAPPING_COUNT),
            r32(space_info + SPACE_TABLE_RELEASE_FAILURES),
        ))
    }
}


/// Validate the immutable identity and physical extents of a READY AP allocation.
///
/// Physical intervals are half-open. Both must be nonempty, page-aligned,
/// non-wrapping, disjoint, and bound to the same APIC/launch/page-count tuple.
fn allocated_resource_fields_valid(
    record_state: u32,
    record_apic_id: u32,
    lifecycle_apic_id: u32,
    record_launch_generation: u64,
    lifecycle_launch_generation: u64,
    record_stack_pages: u64,
    lifecycle_stack_pages: u64,
    record_cpu_local_pages: u64,
    lifecycle_cpu_local_pages: u64,
    allocator_info: u64,
    stack_base: u64,
    cpu_local_base: u64,
) -> bool {
    if record_state != RECORD_READY
        || record_apic_id != lifecycle_apic_id
        || lifecycle_launch_generation == 0
        || record_launch_generation != lifecycle_launch_generation
        || record_stack_pages == 0
        || record_stack_pages != lifecycle_stack_pages
        || record_cpu_local_pages == 0
        || record_cpu_local_pages != lifecycle_cpu_local_pages
        || allocator_info == 0
        || allocator_info & 7 != 0
        || stack_base == 0
        || stack_base & (PAGE - 1) != 0
        || cpu_local_base == 0
        || cpu_local_base & (PAGE - 1) != 0
    {
        return false;
    }
    let Some(stack_bytes) = record_stack_pages.checked_mul(PAGE) else {
        return false;
    };
    let Some(cpu_local_bytes) = record_cpu_local_pages.checked_mul(PAGE) else {
        return false;
    };
    let Some(stack_end) = stack_base.checked_add(stack_bytes) else {
        return false;
    };
    let Some(cpu_local_end) = cpu_local_base.checked_add(cpu_local_bytes) else {
        return false;
    };
    stack_end > stack_base
        && cpu_local_end > cpu_local_base
        && ranges_disjoint(stack_base, stack_bytes, cpu_local_base, cpu_local_bytes)
}

/// Verify a replayed ALLOCATE result against the exact page allocator owners.
///
/// The dispatcher must hold the global mutation lock before calling this. Both
/// physical intervals must still be fully owned by their corresponding AP owner.
///
/// # Safety
/// Lifecycle, resource record, allocator and owner-ledger storage must remain
/// resident and stable for this synchronous check.
/// The dispatcher acquires the shared mutation lock only with IF clear.

const DISPATCH_MAP_ACTION_INITIAL: u32 = 0;
const DISPATCH_MAP_ACTION_MAPPING_RECOVERY: u32 = 1;
const DISPATCH_MAP_ACTION_LEDGER_RECOVERY: u32 = 2;
const DISPATCH_MAP_ACTION_ROLLBACK: u32 = 3;
const DISPATCH_MAP_ACTION_VERIFY: u32 = 4;
const DISPATCH_MAP_ACTION_FATAL: u32 = u32::MAX;

/// Convert a durable map transaction result into the lifecycle callback ABI.
fn map_dispatch_callback_result(
    action: u32,
    verification_succeeded: bool,
    raw_result: u32,
) -> u64 {
    match action {
        TXN_ACTION_VERIFY if verification_succeeded => {
            packed_resource_callback_result(CALLBACK_ALREADY, 0)
        }
        TXN_ACTION_VERIFY => {
            packed_resource_callback_result(CALLBACK_FATAL, STATUS_INVALID)
        }
        TXN_ACTION_UNCERTAIN => packed_resource_callback_result(
            CALLBACK_UNCERTAIN,
            if raw_result == 0 { STATUS_MAP_UNCERTAIN } else { raw_result },
        ),
        TXN_ACTION_RETRY => packed_resource_callback_result(CALLBACK_RETRY, raw_result),
        _ => packed_resource_callback_result(
            CALLBACK_FATAL,
            if raw_result == 0 { STATUS_INVALID } else { raw_result },
        ),
    }
}

/// Select the only legal map/recovery entry point for a durable transaction
/// state. The dispatcher consumes this result rather than reinterpreting the
/// journal tags in assembly.
fn select_map_dispatch_action(state: u32) -> u32 {
    match state {
        TXN_EMPTY | TXN_PREPARED => DISPATCH_MAP_ACTION_INITIAL,
        TXN_MAPPING_STACK | TXN_MAPPING_CPU_LOCAL | TXN_MAPPING_RECOVERY => {
            DISPATCH_MAP_ACTION_MAPPING_RECOVERY
        }
        TXN_COMMITTED_UNLEDGERED | TXN_LEDGER_PARTIAL => {
            DISPATCH_MAP_ACTION_LEDGER_RECOVERY
        }
        TXN_ROLLBACK_REQUIRED => DISPATCH_MAP_ACTION_ROLLBACK,
        TXN_LEDGERED => DISPATCH_MAP_ACTION_VERIFY,
        _ => DISPATCH_MAP_ACTION_FATAL,
    }
}

/// Classify the durable journal state after one map/recovery API returns.
fn classify_map_transaction_result_state(state: u32) -> u32 {
    match state {
        TXN_LEDGERED => TXN_ACTION_VERIFY,
        TXN_MAPPING_RECOVERY => TXN_ACTION_UNCERTAIN,
        TXN_PREPARED
        | TXN_COMMITTED_UNLEDGERED
        | TXN_LEDGER_PARTIAL
        | TXN_ROLLBACK_REQUIRED => TXN_ACTION_RETRY,
        _ => TXN_ACTION_FATAL,
    }
}

/// Read and classify the durable transaction state for dispatcher routing.
///
/// # Safety
/// transaction must point to a live, resident, 16-byte-aligned map transaction.
#[cfg(not(test))]
pub unsafe fn classify_map_transaction_result(transaction: u64) -> u32 {
    if transaction == 0
        || transaction & 15 != 0
        || transaction.checked_add(TXN_SIZE).is_none()
    {
        return TXN_ACTION_FATAL;
    }
    // SAFETY: transaction has a full checked extent and is aligned.
    unsafe { classify_map_transaction_result_state(r32(transaction + txn::STATE)) }
}


const DISPATCH_ROOT_RETIRE_STATUS_LOCKED: u32 = 3;
const DISPATCH_ROOT_RETIRE_ACTION_RETRY: u32 = 1;
const DISPATCH_ROOT_RETIRE_ACTION_FATAL: u32 = 2;

/// A busy root inventory is retryable; all other retirement errors are fatal.
fn retire_dispatch_outcome(
    already_retiring: bool,
    retire_status: u32,
    lock_acquired: u32,
    pair_ledger_status: u32,
    inventory_status: u32,
    lock_released: u32,
) -> u32 {
    if !already_retiring && retire_status != STATUS_OK {
        return if classify_root_retire_failure(retire_status)
            == DISPATCH_ROOT_RETIRE_ACTION_RETRY
        {
            CALLBACK_RETRY
        } else {
            CALLBACK_FATAL
        };
    }
    if lock_acquired == 0 {
        return CALLBACK_RETRY;
    }
    if pair_ledger_status != STATUS_OK || inventory_status != 1 || lock_released != 1 {
        return CALLBACK_FATAL;
    }
    if already_retiring {
        CALLBACK_ALREADY
    } else {
        CALLBACK_DONE
    }
}

fn classify_root_retire_failure(status: u32) -> u32 {
    if status == DISPATCH_ROOT_RETIRE_STATUS_LOCKED {
        DISPATCH_ROOT_RETIRE_ACTION_RETRY
    } else {
        DISPATCH_ROOT_RETIRE_ACTION_FATAL
    }
}

fn dispatch_interrupts_disabled(rflags: u64) -> bool {
    rflags & (1 << 9) == 0
}

/// The dispatcher stack slot records whether this invocation owns the lock.
fn dispatch_lock_flag_is_set(flag: u64) -> bool {
    flag != 0
}

/// Acquire the shared paging mutation lock only when interrupts are disabled.
#[cfg(not(test))]
unsafe fn try_acquire_global_mutation_lock() -> u32 {
    let rflags: u64;
    // SAFETY: pushfq/pop read RFLAGS and balance the temporary stack use.
    unsafe {
        core::arch::asm!(
            "pushfq",
            "pop {}",
            out(reg) rflags,
        );
    }
    if !dispatch_interrupts_disabled(rflags) {
        return 0;
    }

    // SAFETY: this is the existing BSP/IF=0 global mutation-lock API.
    unsafe {
        extern "sysv64" {
            fn paging_global_lock_try_acquire() -> u32;
        }
        u32::from(paging_global_lock_try_acquire() != 0)
    }
}

/// Release the shared mutation lock only when the caller reports ownership.
#[cfg(not(test))]
unsafe fn release_global_mutation_lock_if_owned(owned: u32) -> u32 {
    if !dispatch_lock_flag_is_set(u64::from(owned)) {
        return 0;
    }
    // SAFETY: callers set the ownership flag only after successful acquisition.
    unsafe {
        extern "sysv64" {
            fn paging_global_lock_release();
        }
        paging_global_lock_release();
    }
    1
}

/// Acquire the shared paging mutation lock and publish ownership in the caller
/// supplied dispatcher stack slot.
///
/// # Safety
/// lock_flag_address must refer to a live writable 8-byte-aligned stack slot.
#[cfg(not(test))]
pub unsafe fn dispatch_try_acquire_lock(lock_flag_address: u64) -> u32 {
    if lock_flag_address == 0
        || lock_flag_address & 7 != 0
        || lock_flag_address.checked_add(8).is_none()
    {
        return 0;
    }

    // SAFETY: the stack slot is writable and fully checked above.
    unsafe {
        if try_acquire_global_mutation_lock() == 0 {
            return 0;
        }
        core::ptr::write_volatile(lock_flag_address as *mut u64, 1);
    }
    1
}

/// Release the dispatcher-owned global lock exactly once.
///
/// # Safety
/// lock_flag_address must refer to the same live stack slot supplied to acquire.
#[cfg(not(test))]
pub unsafe fn dispatch_release_lock(lock_flag_address: u64) -> u32 {
    if lock_flag_address == 0
        || lock_flag_address & 7 != 0
        || lock_flag_address.checked_add(8).is_none()
    {
        return 0;
    }

    // SAFETY: caller owns a live stack slot of exactly eight bytes.
    unsafe {
        let flag = core::ptr::read_volatile(lock_flag_address as *const u64);
        if !dispatch_lock_flag_is_set(flag) {
            return 0;
        }
        core::ptr::write_volatile(lock_flag_address as *mut u64, 0);
        release_global_mutation_lock_if_owned(1)
    }
}

/// Runtime smoke-test acquisition shares the exact BSP/IF=0 policy.
#[cfg(not(test))]
#[no_mangle]
pub extern "sysv64" fn ap_trampoline_resources_runtime_smoke_try_acquire_lock() -> u32 {
    // SAFETY: no caller-owned state is accessed; the helper checks IF before acquisition.
    unsafe { try_acquire_global_mutation_lock() }
}

/// Runtime smoke-test release is a no-op unless the caller owns the lock.
#[cfg(not(test))]
#[no_mangle]
pub extern "sysv64" fn ap_trampoline_resources_runtime_smoke_release_lock(
    owned: u32,
) -> u32 {
    // SAFETY: the smoke-test flag records the successful acquisition result.
    unsafe { release_global_mutation_lock_if_owned(owned) }
}

pub unsafe fn verify_allocated_resource_ownership(
    lifecycle: u64,
    record_address: u64,
) -> u32 {
    const ALLOCATOR_SIZE: u64 = 72;
    if lifecycle == 0
        || record_address == 0
        || lifecycle & 15 != 0
        || record_address & 15 != 0
        || lifecycle.checked_add(LIFE_SIZE).is_none()
        || record_address.checked_add(RECORD_SIZE).is_none()
        || !ranges_disjoint(lifecycle, LIFE_SIZE, record_address, RECORD_SIZE)
    {
        return 0;
    }

    // SAFETY: lifecycle and resource record extents are aligned and disjoint.
    unsafe {
        let allocator = r64(record_address + record::ALLOCATOR_INFO);
        let stack_base = r64(record_address + record::STACK_BASE);
        let stack_pages = r64(record_address + record::STACK_PAGE_COUNT);
        let cpu_local_base = r64(record_address + record::CPU_LOCAL_BASE);
        let cpu_local_pages = r64(record_address + record::CPU_LOCAL_PAGE_COUNT);
        if allocator == 0
            || allocator & 7 != 0
            || allocator.checked_add(ALLOCATOR_SIZE).is_none()
            || !ranges_disjoint(lifecycle, LIFE_SIZE, allocator, ALLOCATOR_SIZE)
            || !ranges_disjoint(record_address, RECORD_SIZE, allocator, ALLOCATOR_SIZE)
            || !allocated_resource_fields_valid(
                r32(record_address + record::STATE),
                r32(record_address + record::APIC_ID),
                r32(lifecycle + life::APIC_ID),
                r64(record_address + record::LAUNCH_GENERATION),
                r64(lifecycle + life::LAUNCH_GENERATION),
                stack_pages,
                r64(lifecycle + life::STACK_PAGE_COUNT),
                cpu_local_pages,
                r64(lifecycle + life::CPU_LOCAL_PAGE_COUNT),
                allocator,
                stack_base,
                cpu_local_base,
            )
        {
            return 0;
        }

        let Some(stack_bytes) = stack_pages.checked_mul(PAGE) else {
            return 0;
        };
        let Some(stack_end) = stack_base.checked_add(stack_bytes) else {
            return 0;
        };
        let Some(cpu_local_bytes) = cpu_local_pages.checked_mul(PAGE) else {
            return 0;
        };
        let Some(cpu_local_end) = cpu_local_base.checked_add(cpu_local_bytes) else {
            return 0;
        };

        extern "sysv64" {
            fn page_access_owner_contains(
                allocator: u64, start: u64, end: u64, owner: u32,
            ) -> u32;
        }
        if page_access_owner_contains(
            allocator, stack_base, stack_end, DISPATCH_PAGE_OWNER_AP_STACK,
        ) != 0
            || page_access_owner_contains(
                allocator, cpu_local_base, cpu_local_end, DISPATCH_PAGE_OWNER_AP_CPU_LOCAL,
            ) != 0
        {
            return 0;
        }
    }
    1
}

pub unsafe fn verify_root_absent_from_inventory(lifecycle: u64, adapter: u64) -> u32 {
    let extent_valid = |address: u64, size: u64, alignment: u64| {
        address != 0
            && alignment.is_power_of_two()
            && address & (alignment - 1) == 0
            && address.checked_add(size).is_some()
    };
    if !extent_valid(lifecycle, LIFE_SIZE, 16)
        || !extent_valid(adapter, DISPATCH_ADAPTER_SIZE, 16)
        || !ranges_disjoint(lifecycle, LIFE_SIZE, adapter, DISPATCH_ADAPTER_SIZE)
    {
        return 0;
    }

    // SAFETY: lifecycle and adapter are valid, aligned and disjoint. Each
    // nested structure is range-checked before its fields are read.
    unsafe {
        let root_physical = r64(lifecycle + life::ROOT_PHYSICAL);
        let root_set = r64(adapter + dispatch_adapter::ROOT_SET);
        if root_physical == 0
            || !extent_valid(root_set, DISPATCH_ROOT_SET_INFO_SIZE, 8)
            || !ranges_disjoint(lifecycle, LIFE_SIZE, root_set, DISPATCH_ROOT_SET_INFO_SIZE)
            || !ranges_disjoint(adapter, DISPATCH_ADAPTER_SIZE, root_set, DISPATCH_ROOT_SET_INFO_SIZE)
            || r32(root_set + dispatch_root_set::FLAGS) != DISPATCH_ROOT_SET_FLAGS_REQUIRED
            || r32(root_set + dispatch_root_set::RESERVED0) != 0
            || r64(root_set + dispatch_root_set::RESERVED1) != 0
        {
            return 0;
        }

        let count = r32(root_set + dispatch_root_set::COUNT);
        let capacity = r32(root_set + dispatch_root_set::CAPACITY);
        let roots = r64(root_set + dispatch_root_set::ROOTS_POINTER);
        if count == 0 || count > capacity || count > DISPATCH_ROOT_SET_MAX_ROOTS
            || !extent_valid(roots, u64::from(count) * DISPATCH_ROOT_DESCRIPTOR_SIZE, 8)
        {
            return 0;
        }
        let roots_bytes = u64::from(count) * DISPATCH_ROOT_DESCRIPTOR_SIZE;
        if !ranges_disjoint(root_set, DISPATCH_ROOT_SET_INFO_SIZE, roots, roots_bytes)
            || !ranges_disjoint(lifecycle, LIFE_SIZE, roots, roots_bytes)
            || !ranges_disjoint(adapter, DISPATCH_ADAPTER_SIZE, roots, roots_bytes)
        {
            return 0;
        }

        let mut index = 0u32;
        while index < count {
            let Some(offset) = u64::from(index).checked_mul(DISPATCH_ROOT_DESCRIPTOR_SIZE) else {
                return 0;
            };
            let Some(descriptor) = roots.checked_add(offset) else {
                return 0;
            };
            if !extent_valid(descriptor, DISPATCH_ROOT_DESCRIPTOR_SIZE, 8) {
                return 0;
            }
            let paging_info = r64(descriptor + dispatch_root_descriptor::PAGING_INFO);
            if !extent_valid(paging_info, DISPATCH_PAGING_INFO_SIZE, 8)
                || !ranges_disjoint(paging_info, DISPATCH_PAGING_INFO_SIZE, lifecycle, LIFE_SIZE)
                || !ranges_disjoint(paging_info, DISPATCH_PAGING_INFO_SIZE, adapter, DISPATCH_ADAPTER_SIZE)
                || !ranges_disjoint(paging_info, DISPATCH_PAGING_INFO_SIZE, root_set, DISPATCH_ROOT_SET_INFO_SIZE)
                || !ranges_disjoint(paging_info, DISPATCH_PAGING_INFO_SIZE, roots, roots_bytes)
            {
                return 0;
            }
            if r64(paging_info + dispatch_paging_info::ROOT_PHYSICAL) == root_physical {
                return 0;
            }
            index += 1;
        }
    }
    1
}

pub unsafe fn verify_retiring_root_inventory(lifecycle: u64, adapter: u64) -> u32 {
    let extent_valid = |address: u64, size: u64, alignment: u64| {
        address != 0
            && address & (alignment - 1) == 0
            && address.checked_add(size).is_some()
    };
    if !extent_valid(lifecycle, LIFE_SIZE, 16)
        || !extent_valid(adapter, DISPATCH_ADAPTER_SIZE, 16)
        || !ranges_disjoint(lifecycle, LIFE_SIZE, adapter, DISPATCH_ADAPTER_SIZE)
    {
        return 0;
    }

    // SAFETY: the lifecycle and adapter passed their aligned complete-extent
    // checks and are disjoint. The nested records are validated before access.
    unsafe {
        let root_physical = r64(lifecycle + life::ROOT_PHYSICAL);
        let root_set = r64(adapter + dispatch_adapter::ROOT_SET);
        let space = r64(adapter + dispatch_adapter::SPACE_INFO);
        let space_context = r64(adapter + dispatch_adapter::SPACE_CONTEXT);
        if root_physical == 0
            || !extent_valid(root_set, DISPATCH_ROOT_SET_INFO_SIZE, 8)
            || !extent_valid(space, SPACE_SIZE, 8)
            || !extent_valid(space_context, 80, 8)
        {
            return 0;
        }

        if r32(root_set + dispatch_root_set::FLAGS) != DISPATCH_ROOT_SET_FLAGS_REQUIRED
            || r32(root_set + dispatch_root_set::RESERVED0) != 0
            || r64(root_set + dispatch_root_set::RESERVED1) != 0
        {
            return 0;
        }
        let count = r32(root_set + dispatch_root_set::COUNT);
        let capacity = r32(root_set + dispatch_root_set::CAPACITY);
        let roots = r64(root_set + dispatch_root_set::ROOTS_POINTER);
        if count == 0
            || count > capacity
            || count > DISPATCH_ROOT_SET_MAX_ROOTS
            || !extent_valid(
                roots,
                u64::from(count).saturating_mul(DISPATCH_ROOT_DESCRIPTOR_SIZE),
                8,
            )
        {
            return 0;
        }

        let target_paging = r64(space_context + dispatch_space_context::TARGET_PAGING_INFO);
        if !extent_valid(target_paging, DISPATCH_PAGING_INFO_SIZE, 8) {
            return 0;
        }

        let mut index = 0u32;
        let mut exact_matches = 0u32;
        while index < count {
            let Some(offset) = u64::from(index).checked_mul(DISPATCH_ROOT_DESCRIPTOR_SIZE) else {
                return 0;
            };
            let Some(descriptor) = roots.checked_add(offset) else {
                return 0;
            };
            if !extent_valid(descriptor, DISPATCH_ROOT_DESCRIPTOR_SIZE, 8) {
                return 0;
            }
            let paging_info = r64(descriptor + dispatch_root_descriptor::PAGING_INFO);
            if !extent_valid(paging_info, DISPATCH_PAGING_INFO_SIZE, 8) {
                return 0;
            }
            let candidate_root = r64(paging_info + dispatch_paging_info::ROOT_PHYSICAL);
            if candidate_root == root_physical {
                exact_matches = exact_matches.saturating_add(1);
                if exact_matches != 1
                    || paging_info != target_paging
                    || r32(descriptor + dispatch_root_descriptor::FLAGS)
                        != DISPATCH_ROOT_FLAGS_RETIRING
                    || r32(descriptor + dispatch_root_descriptor::RESERVED) != 0
                {
                    return 0;
                }
            }
            index += 1;
        }

        if exact_matches != 1
            || r32(space + dispatch_space_info::FLAGS) != DISPATCH_SPACE_FLAGS_RETIRING
        {
            return 0;
        }
    }
    1
}


/// Verify the lifecycle callback context is unchanged after callback execution.
///
/// # Safety
/// The context address must refer to a live, resident context record.
pub unsafe fn verify_step_context_snapshot(
    context: u64,
    expected_callback: u64,
    expected_cookie: u64,
    expected_flags: u32,
    expected_reserved: u32,
) -> u32 {
    if context == 0
        || context & 7 != 0
        || context.checked_add(CONTEXT_SIZE).is_none()
        || expected_callback == 0
        || expected_cookie == 0
    {
        return STATUS_INVALID;
    }

    // SAFETY: the complete aligned context extent is validated; its liveness
    // and readability are guaranteed by the synchronous caller contract.
    unsafe {
        if r64(context + CONTEXT_STEP_CALLBACK) != expected_callback
            || r64(context + CONTEXT_COOKIE) != expected_cookie
            || r32(context + CONTEXT_FLAGS) != expected_flags
            || r32(context + CONTEXT_RESERVED) != expected_reserved
        {
            return STATUS_CONTEXT;
        }
    }
    STATUS_OK
}

/// Verify callback-side object identity, launch binding and paging-space state.
///
/// The coordinator calls this only after the callback returns and before it
/// classifies the callback result. FINALIZE_ROOT must have destroyed the root;
/// earlier operations must still reference the same live inactive root.
///
/// # Safety
/// All five records must remain live and stable for this synchronous check.
pub unsafe fn verify_step_post_identity(
    lifecycle: u64,
    record_address: u64,
    request_address: u64,
    transaction: u64,
    space: u64,
    operation: u32,
) -> u32 {
    if lifecycle == 0
        || record_address == 0
        || request_address == 0
        || transaction == 0
        || space == 0
        || lifecycle & 15 != 0
        || record_address & 15 != 0
        || request_address & 15 != 0
        || transaction & 15 != 0
        || space & 7 != 0
        || lifecycle.checked_add(LIFE_SIZE).is_none()
        || record_address.checked_add(RECORD_SIZE).is_none()
        || request_address.checked_add(REQUEST_SIZE).is_none()
        || transaction.checked_add(TXN_SIZE).is_none()
        || space.checked_add(SPACE_SIZE).is_none()
    {
        return STATUS_STATE;
    }
    if pairwise_disjoint(
        &[
            (lifecycle, LIFE_SIZE),
            (record_address, RECORD_SIZE),
            (request_address, REQUEST_SIZE),
            (transaction, TXN_SIZE),
            (space, SPACE_SIZE),
        ],
        STATUS_STATE,
    )
    .is_err()
    {
        return STATUS_STATE;
    }

    // SAFETY: every record passed alignment, extent-overflow and pairwise
    // disjointness validation; caller guarantees the storage remains live.
    unsafe {
        if r32(lifecycle + life::STATE) != operation
            || r32(lifecycle + life::PENDING_OPERATION) != operation
            || r64(lifecycle + life::RESOURCE_RECORD) != record_address
            || r64(lifecycle + life::REQUEST) != request_address
            || r64(lifecycle + life::MAP_TRANSACTION) != transaction
            || r64(lifecycle + life::SPACE_INFO) != space
        {
            return STATUS_STATE;
        }

        let launch = r64(lifecycle + life::LAUNCH_GENERATION);
        if launch == 0
            || r64(record_address + record::LAUNCH_GENERATION) != launch
            || r64(request_address + request::LAUNCH_GENERATION) != launch
            || r32(record_address + record::APIC_ID) != r32(lifecycle + life::APIC_ID)
        {
            return STATUS_STATE;
        }

        if operation != LIFE_ALLOCATE
            && (r64(transaction + txn::GENERATION) != launch
                || r64(transaction + txn::RESOURCE_RECORD) != record_address
                || r64(transaction + txn::SPACE_INFO) != space)
        {
            return STATUS_STATE;
        }

        if operation >= LIFE_FINALIZE_ROOT {
            if r32(space + SPACE_FLAGS) != SPACE_FLAG_DESTROYED
                || r64(space + SPACE_ROOT_PHYSICAL) != 0
                || r32(space + SPACE_MAPPING_COUNT) != 0
                || r32(space + SPACE_TABLE_RELEASE_FAILURES) != 0
            {
                return STATUS_STATE;
            }
        } else {
            let root = r64(lifecycle + life::ROOT_PHYSICAL);
            if root == 0 || r64(space + SPACE_ROOT_PHYSICAL) != root {
                return STATUS_STATE;
            }
        }
    }
    STATUS_OK
}

/// Apply the coordinator policy for one callback result.
///
/// Postcondition and journal-immutability checks are performed by the caller
/// before invoking this helper. A successful result leaves the lifecycle
/// untouched; retry/uncertain results record their diagnostics; fatal or
/// malformed results move the lifecycle to FAILED.
///
/// # Safety
/// The pointer must name a live writable lifecycle record.
pub unsafe fn apply_callback_result(
    lifecycle: u64,
    outcome: u32,
    callback_error: u32,
) -> u32 {
    if lifecycle == 0
        || lifecycle & 15 != 0
        || lifecycle.checked_add(LIFE_SIZE).is_none()
    {
        return STATUS_INVALID;
    }

    // SAFETY: the lifecycle passed alignment and complete-extent validation;
    // its liveness and writable storage are part of the caller contract.
    unsafe {
        match outcome {
            CALLBACK_DONE | CALLBACK_ALREADY => {
                if callback_error == 0 {
                    STATUS_OK
                } else {
                    w32(lifecycle + life::STATE, LIFE_FAILED);
                    w32(lifecycle + life::LAST_STATUS, CALLBACK_FATAL);
                    w32(lifecycle + life::LAST_ERROR, callback_error);
                    STATUS_FATAL
                }
            }
            CALLBACK_RETRY => {
                w32(lifecycle + life::LAST_STATUS, CALLBACK_RETRY);
                w32(lifecycle + life::LAST_ERROR, callback_error);
                STATUS_RETRY
            }
            CALLBACK_UNCERTAIN => {
                w32(lifecycle + life::LAST_STATUS, CALLBACK_UNCERTAIN);
                w32(lifecycle + life::LAST_ERROR, callback_error);
                STATUS_UNCERTAIN
            }
            _ => {
                w32(lifecycle + life::STATE, LIFE_FAILED);
                w32(lifecycle + life::LAST_STATUS, CALLBACK_FATAL);
                w32(lifecycle + life::LAST_ERROR, callback_error);
                STATUS_FATAL
            }
        }
    }
}

/// Advance one successful lifecycle callback to the next durable phase.
///
/// The assembly coordinator performs callback invocation and the full
/// pre/postcondition audit. This routine owns phase advancement, including
/// completion bits and reverse-order unmap cursors.
///
/// # Safety
/// Both arguments must name writable, live, aligned kernel records.
pub unsafe fn advance(
    lifecycle: u64,
    record_address: u64,
    operation: u32,
    page_index: u64,
) -> u32 {
    if lifecycle == 0
        || record_address == 0
        || lifecycle & 15 != 0
        || record_address & 15 != 0
        || lifecycle.checked_add(LIFE_SIZE).is_none()
        || record_address.checked_add(RECORD_SIZE).is_none()
    {
        return STATUS_INVALID;
    }
    if !ranges_disjoint(lifecycle, LIFE_SIZE, record_address, RECORD_SIZE) {
        return STATUS_STATE;
    }

    // SAFETY: both records passed alignment, extent-overflow and disjointness
    // checks; their liveness is the caller's documented kernel contract.
    unsafe {
        if r64(lifecycle + life::RESOURCE_RECORD) != record_address
            || r32(lifecycle + life::STATE) != operation
            || r32(lifecycle + life::PENDING_OPERATION) != operation
            || r64(lifecycle + life::PENDING_INDEX) != page_index
            || r32(lifecycle + life::RESERVED) != 0
        {
            return STATUS_STATE;
        }

        let generation = r64(lifecycle + life::GENERATION);
        if generation == 0 || generation >= u64::MAX - 31 {
            return STATUS_GENERATION;
        }
        let (required_mask, teardown) = match operation {
            LIFE_ALLOCATE => (0, false),
            LIFE_MAP => (1, false),
            LIFE_BIND => (3, false),
            LIFE_INITIALIZE => (7, false),
            LIFE_RETIRE_ROOT => (0x0F, true),
            LIFE_UNMAP_CPU_LOCAL => (0x1F, true),
            LIFE_UNMAP_STACK => (0x3F, true),
            LIFE_FINALIZE_ROOT => (0x7F, true),
            LIFE_RELEASE_CPU_LOCAL => (0xFF, true),
            LIFE_RELEASE_STACK => (0x1FF, true),
            _ => return STATUS_STATE,
        };
        let expected_flags = if teardown {
            LIFE_FLAG_VALID | LIFE_FLAG_TEARDOWN
        } else {
            LIFE_FLAG_VALID
        };
        if r32(lifecycle + life::FLAGS) != expected_flags
            || r32(lifecycle + life::COMPLETED_MASK) != required_mask
        {
            return STATUS_STATE;
        }

        let stack_pages = r64(lifecycle + life::STACK_PAGE_COUNT);
        let local_pages = r64(lifecycle + life::CPU_LOCAL_PAGE_COUNT);
        if teardown && (stack_pages == 0 || local_pages == 0) {
            return STATUS_STATE;
        }
        if !teardown && page_index != 0 {
            return STATUS_STATE;
        }
        if operation == LIFE_UNMAP_CPU_LOCAL {
            if page_index >= local_pages
                || r64(lifecycle + life::CPU_LOCAL_UNMAP_INDEX) != page_index
            {
                return STATUS_STATE;
            }
        } else if operation == LIFE_UNMAP_STACK {
            if page_index >= stack_pages
                || r64(lifecycle + life::STACK_UNMAP_INDEX) != page_index
            {
                return STATUS_STATE;
            }
        } else if teardown && page_index != 0 {
            return STATUS_STATE;
        }

        let Some(next_generation) = generation.checked_add(1) else {
            return STATUS_GENERATION;
        };
        w64(lifecycle + life::GENERATION, next_generation);
        w32(lifecycle + life::LAST_STATUS, 0);
        w32(lifecycle + life::LAST_ERROR, 0);

        match operation {
            LIFE_ALLOCATE => {
                w32(lifecycle + life::COMPLETED_MASK, required_mask | (1 << 0));
                w32(lifecycle + life::STATE, LIFE_MAP);
                w32(lifecycle + life::PENDING_OPERATION, LIFE_MAP);
            }
            LIFE_MAP => {
                w32(lifecycle + life::COMPLETED_MASK, required_mask | (1 << 1));
                w32(lifecycle + life::STATE, LIFE_BIND);
                w32(lifecycle + life::PENDING_OPERATION, LIFE_BIND);
            }
            LIFE_BIND => {
                w32(lifecycle + life::COMPLETED_MASK, required_mask | (1 << 2));
                w32(lifecycle + life::STATE, LIFE_INITIALIZE);
                w32(lifecycle + life::PENDING_OPERATION, LIFE_INITIALIZE);
            }
            LIFE_INITIALIZE => {
                w32(lifecycle + life::COMPLETED_MASK, required_mask | (1 << 3));
                w32(lifecycle + life::STATE, LIFE_READY);
                w32(lifecycle + life::PENDING_OPERATION, 0);
            }
            LIFE_RETIRE_ROOT => {
                let next_index = local_pages - 1;
                w32(lifecycle + life::COMPLETED_MASK, required_mask | (1 << 4));
                w64(lifecycle + life::CPU_LOCAL_UNMAP_INDEX, next_index);
                w64(lifecycle + life::PENDING_INDEX, next_index);
                w32(lifecycle + life::STATE, LIFE_UNMAP_CPU_LOCAL);
                w32(lifecycle + life::PENDING_OPERATION, LIFE_UNMAP_CPU_LOCAL);
            }
            LIFE_UNMAP_CPU_LOCAL => {
                if page_index != 0 {
                    let next_index = page_index - 1;
                    w64(lifecycle + life::CPU_LOCAL_UNMAP_INDEX, next_index);
                    w64(lifecycle + life::PENDING_INDEX, next_index);
                } else {
                    let next_index = stack_pages - 1;
                    w32(lifecycle + life::COMPLETED_MASK, required_mask | (1 << 5));
                    w64(lifecycle + life::STACK_UNMAP_INDEX, next_index);
                    w64(lifecycle + life::PENDING_INDEX, next_index);
                    w32(lifecycle + life::STATE, LIFE_UNMAP_STACK);
                    w32(lifecycle + life::PENDING_OPERATION, LIFE_UNMAP_STACK);
                }
            }
            LIFE_UNMAP_STACK => {
                if page_index != 0 {
                    let next_index = page_index - 1;
                    w64(lifecycle + life::STACK_UNMAP_INDEX, next_index);
                    w64(lifecycle + life::PENDING_INDEX, next_index);
                } else {
                    w32(lifecycle + life::COMPLETED_MASK, required_mask | (1 << 6));
                    w64(lifecycle + life::PENDING_INDEX, 0);
                    w32(lifecycle + life::STATE, LIFE_FINALIZE_ROOT);
                    w32(lifecycle + life::PENDING_OPERATION, LIFE_FINALIZE_ROOT);
                }
            }
            LIFE_FINALIZE_ROOT => {
                w32(lifecycle + life::COMPLETED_MASK, required_mask | (1 << 7));
                w32(lifecycle + life::STATE, LIFE_RELEASE_CPU_LOCAL);
                w32(lifecycle + life::PENDING_OPERATION, LIFE_RELEASE_CPU_LOCAL);
            }
            LIFE_RELEASE_CPU_LOCAL => {
                w32(lifecycle + life::COMPLETED_MASK, required_mask | (1 << 8));
                w32(lifecycle + life::STATE, LIFE_RELEASE_STACK);
                w32(lifecycle + life::PENDING_OPERATION, LIFE_RELEASE_STACK);
            }
            LIFE_RELEASE_STACK => {
                w32(lifecycle + life::COMPLETED_MASK, required_mask | (1 << 9));
                w32(record_address + record::STATE, RECORD_RELEASED);
                w32(lifecycle + life::STATE, LIFE_COMPLETE);
                w32(lifecycle + life::PENDING_OPERATION, 0);
            }
            _ => return STATUS_STATE,
        }
    }
    STATUS_OK
}

/// `ap_trampoline_resources_lifecycle_begin_teardown`. See the module
/// documentation.
///
/// # Safety
/// A nonzero 16-byte-aligned `lifecycle` and 8-byte-aligned `context` are
/// live; the record pointers a READY lifecycle holds are live.
pub unsafe fn begin_teardown(lifecycle: u64, context: u64) -> u32 {
    if lifecycle == 0 || context == 0 || lifecycle & 15 != 0 || context & 7 != 0 {
        return STATUS_INVALID;
    }
    // SAFETY: forwarded caller contract.
    match unsafe { teardown_checked(lifecycle, context) } {
        Ok(()) => STATUS_OK,
        Err(status) => status,
    }
}

unsafe fn teardown_checked(lifecycle: u64, context: u64) -> Result<(), u32> {
    // SAFETY: the lifecycle and context are live; the records it names are
    // read only after their alignment and disjointness are checked.
    unsafe {
        check(ranges_disjoint(lifecycle, LIFE_SIZE, context, CONTEXT_SIZE), STATUS_CONTEXT)?;
        check(r32(context + CONTEXT_FLAGS) == CONTEXT_VALID_QUIESCED, STATUS_CONTEXT)?;
        check(r32(context + CONTEXT_RESERVED) == 0, STATUS_CONTEXT)?;
        check(r64(context + CONTEXT_STEP_CALLBACK) != 0 && r64(context + CONTEXT_COOKIE) != 0, STATUS_CONTEXT)?;

        check(r32(lifecycle + life::STATE) == LIFE_READY, STATUS_STATE)?;
        check(r32(lifecycle + life::FLAGS) == LIFE_FLAG_VALID, STATUS_STATE)?;
        check(r32(lifecycle + life::COMPLETED_MASK) == ALL_STEPS_DONE, STATUS_STATE)?;
        check(r32(lifecycle + life::PENDING_OPERATION) == 0, STATUS_STATE)?;
        let stack_pages = r64(lifecycle + life::STACK_PAGE_COUNT);
        let cpu_pages = r64(lifecycle + life::CPU_LOCAL_PAGE_COUNT);
        check(stack_pages != 0 && cpu_pages != 0, STATUS_STATE)?;
        let rec = r64(lifecycle + life::RESOURCE_RECORD);
        let req = r64(lifecycle + life::REQUEST);
        let txn = r64(lifecycle + life::MAP_TRANSACTION);
        let space = r64(lifecycle + life::SPACE_INFO);
        check(![rec, req, txn, space].contains(&0), STATUS_STATE)?;
        check(rec & 15 == 0 && req & 15 == 0 && txn & 15 == 0 && space & 7 == 0, STATUS_STATE)?;
        pairwise_disjoint(
            &[(lifecycle, LIFE_SIZE), (context, CONTEXT_SIZE), (rec, RECORD_SIZE), (req, REQUEST_SIZE), (txn, TXN_SIZE), (space, SPACE_SIZE)],
            STATUS_STATE,
        )?;

        check(r32(lifecycle + life::RESERVED) == 0, STATUS_STATE)?;
        let generation = r64(lifecycle + life::GENERATION);
        check(generation != 0, STATUS_GENERATION)?;
        check(r32(lifecycle + life::APIC_ID) == r32(rec + record::APIC_ID), STATUS_STATE)?;
        check(r32(rec + record::STATE) == RECORD_READY, STATUS_STATE)?;
        check(r32(txn + txn::STATE) == TXN_LEDGERED, STATUS_STATE)?;
        check(r32(txn + txn::FLAGS) == TXN_FLAG_VALID && r32(txn + txn::RESERVED) == 0, STATUS_STATE)?;
        let launch = r64(lifecycle + life::LAUNCH_GENERATION);
        check(launch == r64(rec + record::LAUNCH_GENERATION), STATUS_STATE)?;
        check(launch == r64(req + request::LAUNCH_GENERATION), STATUS_STATE)?;
        check(r32(rec + record::FLAGS) == RECORD_FLAG_VALID, STATUS_STATE)?;
        check(r64(req + request::ROOT_GENERATION) != 0, STATUS_STATE)?;
        let root = r64(lifecycle + life::ROOT_PHYSICAL);
        check(r64(req + request::ROOT_PHYSICAL) == root, STATUS_STATE)?;
        check(r64(txn + txn::GENERATION) == launch, STATUS_STATE)?;
        check(r64(txn + txn::RESOURCE_RECORD) == rec && r64(txn + txn::SPACE_INFO) == space, STATUS_STATE)?;
        check(r64(txn + txn::STACK_PAGE_COUNT) == stack_pages, STATUS_STATE)?;
        check(r64(txn + txn::CPU_LOCAL_PAGE_COUNT) == cpu_pages, STATUS_STATE)?;
        check(r64(txn + txn::STACK_MAPPED) == stack_pages && r64(txn + txn::STACK_LEDGERED) == stack_pages, STATUS_STATE)?;
        check(r64(txn + txn::CPU_LOCAL_MAPPED) == cpu_pages && r64(txn + txn::CPU_LOCAL_LEDGERED) == cpu_pages, STATUS_STATE)?;
        check(r32(txn + txn::PENDING_KIND) == 0, STATUS_STATE)?;
        check(r64(txn + txn::PENDING_VIRTUAL) == 0 && r64(txn + txn::PENDING_PHYSICAL) == 0, STATUS_STATE)?;
        check(r64(txn + txn::ERRORS) == 0, STATUS_STATE)?;
        let space_root = r64(space + SPACE_ROOT_PHYSICAL);
        check(space_root != 0 && space_root == root, STATUS_STATE)?;
        space_is_inactive(space).map_err(|(_, teardown_status)| teardown_status)?;
        // Leave room for every teardown step's generation bump.
        check(generation < u64::MAX - 63, STATUS_GENERATION)?;

        w32(lifecycle + life::FLAGS, r32(lifecycle + life::FLAGS) | LIFE_FLAG_TEARDOWN);
        w32(lifecycle + life::STATE, LIFE_RETIRE_ROOT);
        w32(lifecycle + life::PENDING_OPERATION, LIFE_RETIRE_ROOT);
        w64(lifecycle + life::PENDING_INDEX, 0);
        w64(lifecycle + life::GENERATION, generation + 1);
        w32(lifecycle + life::LAST_STATUS, 0);
        w32(lifecycle + life::LAST_ERROR, 0);
    }
    Ok(())
}

/// Classify an unmap attempt from the exact pre-state, API result and post-state.
///
/// Page evidence is 0 when ledger and PTE are both absent, 1 when both are
/// present and match, and 2 for disagreement or malformed state. The
/// dispatcher invokes the unmap primitive only after observing pre-state 1.
/// Detached-table release failures make an otherwise absent result fatal.
/// Convert an unmap transition classification into the lifecycle callback ABI.
fn unmap_callback_result(action: u32, api_status: u32) -> u64 {
    match action {
        DISPATCH_UNMAP_ACTION_DONE => packed_resource_callback_result(CALLBACK_DONE, 0),
        DISPATCH_UNMAP_ACTION_ALREADY => packed_resource_callback_result(CALLBACK_ALREADY, 0),
        DISPATCH_UNMAP_ACTION_RETRY => packed_resource_callback_result(CALLBACK_RETRY, api_status),
        _ => packed_resource_callback_result(
            CALLBACK_FATAL,
            if api_status == 0 { STATUS_STATE } else { api_status },
        ),
    }
}

pub fn classify_unmap_page_transition(
    before_state: u32,
    api_status: u32,
    after_state: u32,
    table_release_failures: u32,
) -> u32 {
    if before_state == 0 {
        return DISPATCH_UNMAP_ACTION_ALREADY;
    }
    if before_state != 1 || (after_state != 0 && after_state != 1) {
        return DISPATCH_UNMAP_ACTION_FATAL;
    }
    if after_state == 1 {
        return if api_status == 0 {
            DISPATCH_UNMAP_ACTION_FATAL
        } else {
            DISPATCH_UNMAP_ACTION_RETRY
        };
    }
    if table_release_failures != 0 {
        return DISPATCH_UNMAP_ACTION_FATAL;
    }
    if api_status == 0 {
        DISPATCH_UNMAP_ACTION_DONE
    } else {
        DISPATCH_UNMAP_ACTION_ALREADY
    }
}


/// Invoke a lifecycle callback with its documented SysV register contract:
/// RDI=journal, RSI=context, EDX=operation, RCX=page index, R8=cookie.
/// EAX is the callback outcome and EDX is its optional diagnostic error.
///
/// # Safety
/// The caller has validated the callback pointer and the complete object bundle.
/// The callback must obey the SysV AMD64 ABI and preserve callee-saved registers.
unsafe fn invoke_step_callback(
    callback_address: u64,
    lifecycle: u64,
    context: u64,
    operation: u32,
    page_index: u64,
    cookie: u64,
) -> (u32, u32) {
    let mut outcome_word = callback_address;
    let mut callback_error = operation;
    // SAFETY: the callback was admitted by validate_step_entry. Preserve R12
    // around the indirect call, align RSP for the nested SysV call, and capture
    // both documented return registers before any compiler-generated code runs.
    unsafe {
        core::arch::asm!(
            "push r12",
            "mov r12, rsp",
            "and rsp, -16",
            "sub rsp, 16",
            "call rax",
            "mov rsp, r12",
            "pop r12",
            inlateout("rax") outcome_word,
            in("rdi") lifecycle,
            in("rsi") context,
            inlateout("edx") callback_error,
            in("rcx") page_index,
            in("r8") cookie,
            clobber_abi("sysv64"),
        );
    }
    (outcome_word as u32, callback_error)
}

/// Execute one durable lifecycle step around the caller's operation callback.
///
/// The callback may change only operation-specific resource, map, paging-space,
/// guard and allocator state. This function checks the callback context and
/// coordinator journal before trusting its outcome, verifies successful
/// side-effects, then advances exactly one phase or reverse-unmap cursor.
///
/// # Safety
/// lifecycle and context must identify live, resident, stable kernel records.
/// Every control record referenced by the lifecycle must remain resident for
/// the duration of the callback. The callback address must be executable and
/// use the documented SysV64 ABI.
pub unsafe fn lifecycle_step(lifecycle: u64, context: u64) -> u32 {
    // SAFETY: the entry gate validates complete extents, alignment, callback
    // identity, phase mask, pending operation and generation before reads.
    let entry_status = unsafe { validate_step_entry(lifecycle, context) };
    if entry_status != STATUS_OK {
        return match entry_status {
            STATUS_CONTEXT => STATUS_CONTEXT,
            STATUS_GENERATION => STATUS_GENERATION,
            STATUS_INVALID => STATUS_INVALID,
            _ => STATUS_STATE,
        };
    }

    // SAFETY: both lifecycle and context passed the complete entry gate.
    let (
        callback,
        cookie,
        operation,
        pending_index,
        record_address,
        request_address,
        transaction,
        space,
        context_flags,
        context_reserved,
    ) = unsafe {
        (
            r64(context + CONTEXT_STEP_CALLBACK),
            r64(context + CONTEXT_COOKIE),
            r32(lifecycle + life::STATE),
            r64(lifecycle + life::PENDING_INDEX),
            r64(lifecycle + life::RESOURCE_RECORD),
            r64(lifecycle + life::REQUEST),
            r64(lifecycle + life::MAP_TRANSACTION),
            r64(lifecycle + life::SPACE_INFO),
            r32(context + CONTEXT_FLAGS),
            r32(context + CONTEXT_RESERVED),
        )
    };

    // Keep the transaction and reverse-unmap cursor checks ahead of callback
    // execution, and preserve their existing externally visible status class.
    if unsafe {
        validate_step_map_transaction(
            lifecycle,
            record_address,
            request_address,
            transaction,
            space,
            operation,
        )
    } != STATUS_OK
    {
        return STATUS_STATE;
    }
    if unsafe {
        validate_step_space_cursor(
            lifecycle,
            record_address,
            space,
            operation,
            pending_index,
        )
    } != STATUS_OK
    {
        return STATUS_STATE;
    }

    let mut snapshot = LifecycleJournalSnapshot::default();
    let snapshot_address = core::ptr::addr_of_mut!(snapshot) as u64;
    if unsafe { capture_step_journal(lifecycle, snapshot_address) } != STATUS_OK {
        return STATUS_STATE;
    }

    let (outcome, callback_error) = unsafe {
        invoke_step_callback(
            callback,
            lifecycle,
            context,
            operation,
            pending_index,
            cookie,
        )
    };

    if unsafe {
        verify_step_context_snapshot(
            context,
            callback,
            cookie,
            context_flags,
            context_reserved,
        )
    } != STATUS_OK
    {
        return unsafe { apply_callback_result(lifecycle, CALLBACK_FATAL, callback_error) };
    }
    if unsafe { verify_step_journal(lifecycle, snapshot_address) } != STATUS_OK {
        return unsafe { apply_callback_result(lifecycle, CALLBACK_FATAL, callback_error) };
    }
    if unsafe {
        verify_step_post_identity(
            lifecycle,
            record_address,
            request_address,
            transaction,
            space,
            operation,
        )
    } != STATUS_OK
    {
        return unsafe { apply_callback_result(lifecycle, CALLBACK_FATAL, callback_error) };
    }

    let callback_status =
        unsafe { apply_callback_result(lifecycle, outcome, callback_error) };
    match callback_status {
        STATUS_OK => {
            if unsafe {
                verify_step_success_postconditions(
                    lifecycle,
                    record_address,
                    request_address,
                    transaction,
                    space,
                    operation,
                )
            } != STATUS_OK
            {
                return unsafe { apply_callback_result(lifecycle, CALLBACK_FATAL, callback_error) };
            }

            let advance_status =
                unsafe { advance(lifecycle, record_address, operation, pending_index) };
            if advance_status != STATUS_OK {
                return unsafe { apply_callback_result(lifecycle, CALLBACK_FATAL, advance_status) };
            }
            STATUS_OK
        }
        STATUS_RETRY | STATUS_UNCERTAIN | STATUS_FATAL => callback_status,
        _ => unsafe { apply_callback_result(lifecycle, CALLBACK_FATAL, callback_error) },
    }
}


/// The lifecycle callback ABI returns its outcome in EAX and diagnostic in EDX.
/// A two-eightbyte C aggregate is returned by SysV AMD64 in RAX:RDX.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ApLifecycleDispatchCallbackRegisters {
    pub outcome: u64,
    pub diagnostic: u64,
}

fn callback_registers(outcome: u32, diagnostic: u32) -> ApLifecycleDispatchCallbackRegisters {
    ApLifecycleDispatchCallbackRegisters {
        outcome: u64::from(outcome),
        diagnostic: u64::from(diagnostic),
    }
}

fn callback_registers_from_packed(value: u64) -> ApLifecycleDispatchCallbackRegisters {
    callback_registers(value as u32, (value >> 32) as u32)
}

/// Preserve the dispatcher's default lock diagnostic for retryable root
/// retirement, teardown and extent-release operations.
fn callback_registers_from_simple_status(
    outcome: u32,
) -> ApLifecycleDispatchCallbackRegisters {
    match outcome {
        CALLBACK_DONE | CALLBACK_ALREADY => callback_registers(outcome, 0),
        CALLBACK_RETRY => callback_registers(CALLBACK_RETRY, STATUS_LOCK),
        CALLBACK_UNCERTAIN => callback_registers(CALLBACK_UNCERTAIN, STATUS_MAP_UNCERTAIN),
        _ => callback_registers(CALLBACK_FATAL, STATUS_INVALID),
    }
}

#[cfg(not(test))]
mod kernel {
    use super::{advance, apply_callback_result, begin, begin_teardown, capture_step_journal, classify_bind_result, classify_resource_operation_status, classify_locked_resource_callback_result, classify_allocate_dispatch_result, dispatch_try_acquire_lock, dispatch_release_lock, lifecycle_step, select_map_dispatch_action, classify_map_transaction_result_state, map_dispatch_callback_result, verify_allocated_resource_ownership, invoke_launch_state_proof, verify_unmap_page_state, classify_unmap_page_transition, verify_step_journal, validate_dispatch_adapter, validate_step_entry, validate_step_map_transaction, validate_step_space_cursor, invoke_map_verify_page, verify_map_completion_pages, classify_release_extent, verify_destroyed_space_state, classify_teardown_status, verify_allocated_resource_ownership, dispatch_interrupts_disabled, dispatch_try_acquire_lock, dispatch_release_lock, classify_bind_result, classify_resource_operation_status, classify_map_transaction_result, classify_root_retire_failure, release_ap_owned_extent, verify_retiring_root_inventory, classify_unmap_page_transition, verify_mapping_ledger_page, verify_unmap_page_state, verify_step_post_identity, verify_step_success_postconditions, verify_root_absent_from_inventory, verify_step_context_snapshot, invoke_launch_state_proof};

    /// Concrete lifecycle callback for the durable coordinator.
    ///
    /// SysV64 inputs are RDI=lifecycle, RSI=context, EDX=operation,
    /// RCX=page index, R8=adapter cookie. The repr(C) return places the
    /// lifecycle outcome in EAX and the diagnostic status in EDX.
    ///
    /// # Safety
    /// The caller supplies the live lifecycle/context/adapter bundle and the
    /// callback's resident objects. validate_dispatch_adapter checks every
    /// complete extent and identity before any operation-specific backend runs.
    #[no_mangle]
    pub unsafe extern "sysv64" fn ap_trampoline_resources_lifecycle_dispatch(
        lifecycle: u64,
        context: u64,
        operation: u32,
        page_index: u64,
        adapter: u64,
    ) -> ApLifecycleDispatchCallbackRegisters {
        let dispatcher_address =
            ap_trampoline_resources_lifecycle_dispatch as usize as u64;
        // SAFETY: this is the dispatcher entry preflight; it validates every
        // control pointer and callback identity before operation dispatch.
        let validation = unsafe {
            super::validate_dispatch_adapter(
                lifecycle,
                context,
                adapter,
                operation,
                page_index,
                dispatcher_address,
            )
        };
        if validation != super::STATUS_OK {
            return callback_registers(
                super::CALLBACK_FATAL,
                if validation == super::STATUS_STATE {
                    super::STATUS_STATE
                } else {
                    super::STATUS_INVALID
                },
            );
        }

        // The old NASM entry checked IF before entering any resource callback.
        // Keep the same fail-closed lock retry when interrupts are enabled.
        if ap_trampoline_resources_lifecycle_validate_interrupts_disabled() != 0 {
            return callback_registers(super::CALLBACK_RETRY, super::STATUS_LOCK);
        }

        match operation {
            super::LIFE_ALLOCATE => {
                // SAFETY: the full adapter and its child records passed preflight.
                callback_registers_from_packed(unsafe {
                    ap_trampoline_resources_lifecycle_invoke_allocate_action(
                        lifecycle,
                        adapter,
                    )
                })
            }
            super::LIFE_MAP => {
                // SAFETY: the map executor owns recovery selection, invocation,
                // journal classification, and page/ledger verification.
                callback_registers_from_packed(unsafe {
                    ap_trampoline_resources_lifecycle_execute_map_operation(
                        lifecycle,
                        adapter,
                    )
                })
            }
            super::LIFE_BIND | super::LIFE_INITIALIZE => {
                // SAFETY: the Rust adapter acquires/releases the shared IF=0
                // mutation lock and preserves the low-level operation ABI.
                callback_registers_from_packed(unsafe {
                    ap_trampoline_resources_lifecycle_invoke_locked_resource_action(
                        operation,
                        adapter,
                    )
                })
            }
            super::LIFE_RETIRE_ROOT => {
                // SAFETY: the Rust root-retirement operation repeats launch,
                // paging-space and inventory proofs under the mutation lock.
                let outcome = unsafe {
                    ap_trampoline_resources_lifecycle_retire_root(lifecycle, adapter)
                };
                callback_registers_from_simple_status(outcome)
            }
            super::LIFE_UNMAP_CPU_LOCAL | super::LIFE_UNMAP_STACK => {
                // SAFETY: the Rust unmap executor proves launch quiescence,
                // derives the cursor target, verifies PTE/ledger state, unmaps,
                // and classifies the post-state before returning.
                callback_registers_from_packed(unsafe {
                    ap_trampoline_resources_lifecycle_execute_unmap_page(
                        lifecycle,
                        adapter,
                        page_index,
                    )
                })
            }
            super::LIFE_FINALIZE_ROOT => {
                // SAFETY: finalization is bounded and verifies DESTROYED plus
                // absence from the sealed root inventory before succeeding.
                let outcome = unsafe {
                    ap_trampoline_resources_lifecycle_finalize_root(lifecycle, adapter)
                };
                callback_registers_from_simple_status(outcome)
            }
            super::LIFE_RELEASE_CPU_LOCAL => {
                // SAFETY: Rust requires the terminal root proof and reconciles
                // exact owner/free ledger state before releasing this extent.
                let outcome = unsafe {
                    ap_trampoline_resources_lifecycle_release_operation(
                        lifecycle,
                        adapter,
                        super::DISPATCH_PAGE_OWNER_AP_CPU_LOCAL,
                    )
                };
                callback_registers_from_simple_status(outcome)
            }
            super::LIFE_RELEASE_STACK => {
                // SAFETY: stack release is the terminal resource operation and
                // uses the same exact owner/free reconciliation as CPU-local.
                let outcome = unsafe {
                    ap_trampoline_resources_lifecycle_release_operation(
                        lifecycle,
                        adapter,
                        super::DISPATCH_PAGE_OWNER_AP_STACK,
                    )
                };
                callback_registers_from_simple_status(outcome)
            }
            _ => callback_registers(super::CALLBACK_FATAL, super::STATUS_STATE),
        }
    }

    /// Execute one durable lifecycle step through the Rust coordinator.
    ///
    /// # Safety
    /// The lifecycle journal, callback context and every referenced control
    /// record must remain resident and stable for the synchronous callback.
    #[no_mangle]
    pub unsafe extern "sysv64" fn ap_trampoline_resources_lifecycle_step(
        lifecycle: u64,
        context: u64,
    ) -> u32 {
        // SAFETY: forwarded caller contract; lifecycle_step validates the complete bundle.
        unsafe { lifecycle_step(lifecycle, context) }
    }

    /// Select the map or recovery routine for the current durable transaction tag.
    #[no_mangle]
    pub extern "sysv64" fn ap_trampoline_resources_lifecycle_select_map_action(
        transaction_state: u32,
    ) -> u32 {
        select_map_dispatch_action(transaction_state)
    }

    /// Invoke the existing low-level map routine selected by the durable
    /// transaction action. This preserves the six-argument SysV64 mapper ABI
    /// while moving the recovery-call routing out of the NASM dispatcher.
    ///
    /// # Safety
    /// The adapter and all child records must remain resident and stable. The
    /// dispatcher must have completed its full adapter preflight before entry.
    #[no_mangle]
    pub unsafe extern "sysv64" fn ap_trampoline_resources_lifecycle_invoke_map_action(
        action: u32,
        adapter: u64,
    ) -> u64 {
        if adapter == 0
            || adapter & 15 != 0
            || adapter.checked_add(DISPATCH_ADAPTER_SIZE).is_none()
        {
            return u64::MAX;
        }

        // SAFETY: adapter is a complete aligned dispatcher bundle; the
        // preflight caller validates its child objects before invoking us.
        let (record, request, transaction, space, space_context, map_context) = unsafe {
            (
                r64(adapter + dispatch_adapter::RESOURCE_RECORD),
                r64(adapter + dispatch_adapter::REQUEST),
                r64(adapter + dispatch_adapter::MAP_TRANSACTION),
                r64(adapter + dispatch_adapter::SPACE_INFO),
                r64(adapter + dispatch_adapter::SPACE_CONTEXT),
                r64(adapter + dispatch_adapter::MAP_ADAPTER_CONTEXT),
            )
        };
        if record == 0
            || record & 15 != 0
            || record.checked_add(RECORD_SIZE).is_none()
            || request == 0
            || request & 15 != 0
            || request.checked_add(REQUEST_SIZE).is_none()
            || transaction == 0
            || transaction & 15 != 0
            || transaction.checked_add(TXN_SIZE).is_none()
            || space == 0
            || space & 7 != 0
            || space.checked_add(SPACE_SIZE).is_none()
            || space_context == 0
            || space_context & 7 != 0
            || space_context.checked_add(DISPATCH_SPACE_CONTEXT_SIZE).is_none()
            || map_context == 0
            || map_context & 7 != 0
            || map_context.checked_add(DISPATCH_MAP_ADAPTER_SIZE).is_none()
        {
            return u64::MAX;
        }

        unsafe extern "sysv64" {
            fn ap_trampoline_resources_map(
                transaction: u64,
                record: u64,
                request: u64,
                space: u64,
                space_context: u64,
                map_context: u64,
            ) -> u64;
            fn ap_trampoline_resources_map_recover(
                transaction: u64,
                record: u64,
                request: u64,
                space: u64,
                space_context: u64,
                map_context: u64,
            ) -> u64;
            fn ap_trampoline_resources_ledger_recover(
                transaction: u64,
                record: u64,
                request: u64,
                space: u64,
                space_context: u64,
                map_context: u64,
            ) -> u64;
            fn ap_trampoline_resources_map_rollback_recover(
                transaction: u64,
                record: u64,
                request: u64,
                space: u64,
                space_context: u64,
                map_context: u64,
            ) -> u64;
        }

        // SAFETY: the action came from select_map_dispatch_action and all
        // six exact mapper arguments have complete validated extents.
        unsafe {
            match action {
                DISPATCH_MAP_ACTION_INITIAL => ap_trampoline_resources_map(
                    transaction, record, request, space, space_context, map_context,
                ),
                DISPATCH_MAP_ACTION_MAPPING_RECOVERY => ap_trampoline_resources_map_recover(
                    transaction, record, request, space, space_context, map_context,
                ),
                DISPATCH_MAP_ACTION_LEDGER_RECOVERY => ap_trampoline_resources_ledger_recover(
                    transaction, record, request, space, space_context, map_context,
                ),
                DISPATCH_MAP_ACTION_ROLLBACK => ap_trampoline_resources_map_rollback_recover(
                    transaction, record, request, space, space_context, map_context,
                ),
                _ => u64::MAX,
            }
        }
    }

    /// Run BIND or INITIALIZE under the shared IF=0 paging mutation lock.
    ///
    /// The low-level APIs retain their original SysV64 argument lists. The
    /// returned u64 packs the lifecycle callback outcome in EAX and its
    /// operation diagnostic in EDX, matching the dispatcher's callback ABI.
    ///
    /// # Safety
    /// The dispatcher adapter and all referenced child records remain live and
    /// stable. validate_dispatch_adapter must pass before this entry is called.
    #[no_mangle]
    pub unsafe extern "sysv64" fn ap_trampoline_resources_lifecycle_invoke_locked_resource_action(
        operation: u32,
        adapter: u64,
    ) -> u64 {
        if adapter == 0
            || adapter & 15 != 0
            || adapter.checked_add(DISPATCH_ADAPTER_SIZE).is_none()
        {
            return classify_locked_resource_callback_result(
                DISPATCH_RESOURCE_ACTION_FATAL,
                STATUS_INVALID,
                true,
                true,
            );
        }

        // SAFETY: the complete adapter was checked above. Its nested pointers
        // were validated by the dispatcher's required adapter preflight.
        let (record, request, transaction, validate_context, initialize_context) = unsafe {
            (
                r64(adapter + dispatch_adapter::RESOURCE_RECORD),
                r64(adapter + dispatch_adapter::REQUEST),
                r64(adapter + dispatch_adapter::MAP_TRANSACTION),
                r64(adapter + dispatch_adapter::VALIDATE_CONTEXT),
                r64(adapter + dispatch_adapter::INITIALIZE_CONTEXT),
            )
        };
        if record == 0
            || record & 15 != 0
            || record.checked_add(RECORD_SIZE).is_none()
            || request == 0
            || request & 15 != 0
            || request.checked_add(REQUEST_SIZE).is_none()
        {
            return classify_locked_resource_callback_result(
                DISPATCH_RESOURCE_ACTION_FATAL,
                STATUS_INVALID,
                true,
                true,
            );
        }

        let mut lock_owned = 0u64;
        let lock_flag_address = core::ptr::addr_of_mut!(lock_owned) as u64;
        // SAFETY: lock flag is a live aligned local stack slot. The helper
        // checks IF before acquiring the shared global paging lock.
        if unsafe { dispatch_try_acquire_lock(lock_flag_address) } != 1 {
            return classify_locked_resource_callback_result(
                DISPATCH_RESOURCE_ACTION_RETRY,
                STATUS_LOCK,
                false,
                true,
            );
        }

        unsafe extern "sysv64" {
            fn ap_trampoline_resources_bind(record: u64, request: u64, validate_context: u64) -> u64;
            fn ap_trampoline_resources_initialize(
                record: u64,
                request: u64,
                transaction: u64,
                initialize_context: u64,
            ) -> u64;
        }

        let raw_result = match operation {
            LIFE_BIND if validate_context != 0
                && validate_context & 7 == 0
                && validate_context.checked_add(8).is_some() =>
            {
                // SAFETY: adapter preflight validates the bind context and its
                // child records; the mutation lock is held with interrupts off.
                unsafe { ap_trampoline_resources_bind(record, request, validate_context) }
            }
            LIFE_INITIALIZE
                if transaction != 0
                    && transaction & 15 == 0
                    && transaction.checked_add(TXN_SIZE).is_some()
                    && initialize_context != 0
                    && initialize_context & 15 == 0
                    && initialize_context.checked_add(88).is_some() =>
            {
                // SAFETY: adapter preflight validates the mapping transaction
                // and initializer context; the same global lock is still held.
                unsafe {
                    ap_trampoline_resources_initialize(
                        record,
                        request,
                        transaction,
                        initialize_context,
                    )
                }
            }
            _ => u64::from(STATUS_INVALID),
        };
        // SAFETY: the same live ownership slot records the lock acquired above.
        let lock_released = unsafe { dispatch_release_lock(lock_flag_address) } == 1;
        let raw_status = raw_result as u32;
        let classified = match operation {
            LIFE_BIND => classify_bind_result(raw_status),
            LIFE_INITIALIZE => {
                classify_resource_operation_status(raw_status, 0)
            }
            _ => DISPATCH_RESOURCE_ACTION_FATAL,
        };
        classify_locked_resource_callback_result(
            classified,
            raw_status,
            true,
            lock_released,
        )
    }

    /// Run ALLOCATE under the shared IF=0 mutation lock, preserving exact
    /// owner-ledger idempotence and the retryable NO_SPACE result.
    ///
    /// # Safety
    /// The dispatcher adapter, lifecycle and child records remain resident and
    /// stable. The full dispatch-adapter preflight must have passed.
    #[no_mangle]
    pub unsafe extern "sysv64" fn ap_trampoline_resources_lifecycle_invoke_allocate_action(
        lifecycle: u64,
        adapter: u64,
    ) -> u64 {
        if lifecycle == 0
            || lifecycle & 15 != 0
            || lifecycle.checked_add(LIFE_SIZE).is_none()
            || adapter == 0
            || adapter & 15 != 0
            || adapter.checked_add(DISPATCH_ADAPTER_SIZE).is_none()
            || !ranges_disjoint(lifecycle, LIFE_SIZE, adapter, DISPATCH_ADAPTER_SIZE)
        {
            return packed_resource_callback_result(CALLBACK_FATAL, STATUS_INVALID);
        }

        // SAFETY: the complete lifecycle and adapter extents are checked. The
        // adapter preflight validated the nested records before dispatch.
        let (record, request) = unsafe {
            (
                r64(adapter + dispatch_adapter::RESOURCE_RECORD),
                r64(adapter + dispatch_adapter::REQUEST),
            )
        };
        if record == 0
            || record & 15 != 0
            || record.checked_add(RECORD_SIZE).is_none()
            || request == 0
            || request & 15 != 0
            || request.checked_add(REQUEST_SIZE).is_none()
            || !ranges_disjoint(lifecycle, LIFE_SIZE, record, RECORD_SIZE)
            || !ranges_disjoint(lifecycle, LIFE_SIZE, request, REQUEST_SIZE)
            || !ranges_disjoint(record, RECORD_SIZE, request, REQUEST_SIZE)
        {
            return packed_resource_callback_result(CALLBACK_FATAL, STATUS_INVALID);
        }

        // SAFETY: the resource record has a complete aligned extent.
        let record_state = unsafe { r32(record + record::STATE) };
        if record_state != RECORD_EMPTY && record_state != RECORD_READY {
            return packed_resource_callback_result(CALLBACK_FATAL, STATUS_INVALID);
        }

        let mut lock_owned = 0u64;
        let lock_flag_address = core::ptr::addr_of_mut!(lock_owned) as u64;
        // SAFETY: this local slot is live, writable and 8-byte aligned.
        if unsafe { dispatch_try_acquire_lock(lock_flag_address) } != 1 {
            return classify_allocate_dispatch_result(
                record_state, 0, DISPATCH_RESOURCE_ACTION_RETRY, STATUS_LOCK, false, true,
            );
        }

        let (owner_valid, raw_result, action) = if record_state == RECORD_READY {
            // SAFETY: the global paging/allocator lock is held and all child
            // metadata was validated by dispatcher preflight.
            let valid = unsafe { verify_allocated_resource_ownership(lifecycle, record) };
            (valid, 0u32, DISPATCH_RESOURCE_ACTION_COMPLETE)
        } else {
            unsafe extern "sysv64" {
                fn ap_trampoline_resources_allocate(record: u64, request: u64) -> u64;
            }
            // SAFETY: the existing allocation API receives its unchanged ABI
            // arguments while the BSP owns the IF=0 mutation lock.
            let raw = unsafe { ap_trampoline_resources_allocate(record, request) } as u32;
            let action = classify_resource_operation_status(raw, 1);
            (0, raw, action)
        };

        // SAFETY: release uses the same ownership slot successfully acquired above.
        let released = unsafe { dispatch_release_lock(lock_flag_address) } == 1;
        classify_allocate_dispatch_result(
            record_state,
            owner_valid,
            action,
            raw_result,
            true,
            released,
        )
    }

    /// Execute one verified reverse-unmap page transition and return the
    /// lifecycle callback outcome/diagnostic pair in EAX:EDX.
    ///
    /// # Safety
    /// The lifecycle, dispatcher adapter and every child record remain live and
    /// stable for the call. The dispatcher has already validated the adapter.
    #[no_mangle]
    pub unsafe extern "sysv64" fn ap_trampoline_resources_lifecycle_execute_unmap_page(
        lifecycle: u64,
        adapter: u64,
        page_index: u64,
    ) -> u64 {
        if lifecycle == 0
            || lifecycle & 15 != 0
            || lifecycle.checked_add(super::LIFE_SIZE).is_none()
            || adapter == 0
            || adapter & 15 != 0
            || adapter.checked_add(super::DISPATCH_ADAPTER_SIZE).is_none()
            || !super::ranges_disjoint(
                lifecycle,
                super::LIFE_SIZE,
                adapter,
                super::DISPATCH_ADAPTER_SIZE,
            )
        {
            return super::packed_resource_callback_result(super::CALLBACK_FATAL, super::STATUS_INVALID);
        }

        // SAFETY: lifecycle and adapter have complete aligned extents; their
        // nested context pointers were validated by dispatcher preflight.
        let (space_info, unmap_context) = unsafe {
            (
                super::r64(adapter + super::dispatch_adapter::SPACE_INFO),
                super::r64(adapter + super::dispatch_adapter::UNMAP_CONTEXT),
            )
        };
        if space_info == 0
            || space_info & 7 != 0
            || space_info.checked_add(super::SPACE_SIZE).is_none()
            || unmap_context == 0
            || unmap_context & 7 != 0
            || unmap_context.checked_add(56).is_none()
        {
            return super::packed_resource_callback_result(super::CALLBACK_FATAL, super::STATUS_INVALID);
        }

        // The launch proof is authoritative and precedes any PTE mutation.
        if unsafe { invoke_launch_state_proof(lifecycle, adapter) } != 1 {
            return super::packed_resource_callback_result(super::CALLBACK_FATAL, super::STATUS_CONTEXT);
        }

        let mut target = core::mem::MaybeUninit::<super::DispatchUnmapPageTarget>::uninit();
        let output_address = core::ptr::addr_of_mut!(target) as u64;
        // SAFETY: target is a live aligned stack output slot, separate from the
        // validated lifecycle and adapter records.
        let derive_status = unsafe {
            ap_trampoline_resources_lifecycle_derive_unmap_page_target(
                lifecycle,
                adapter,
                page_index,
                output_address,
            )
        };
        if derive_status != super::STATUS_OK {
            return unmap_callback_result(super::DISPATCH_UNMAP_ACTION_FATAL, derive_status);
        }
        // SAFETY: the derivation API initialized the complete target on success.
        let target = unsafe { target.assume_init() };

        // Only a matching PRESENT PTE and ledger row may be passed to the unmapper.
        let before_state = unsafe {
            verify_unmap_page_state(
                adapter,
                target.virtual_address,
                target.physical_address,
                target.owner,
            )
        };
        if before_state == 0 {
            return unmap_callback_result(super::DISPATCH_UNMAP_ACTION_ALREADY, 0);
        }
        if before_state != 1 {
            return unmap_callback_result(super::DISPATCH_UNMAP_ACTION_FATAL, super::STATUS_STATE);
        }

        unsafe extern "sysv64" {
            fn paging_space_unmap_page(
                space_info: u64,
                unmap_context: u64,
                virtual_address: u64,
                owner: u32,
            ) -> u64;
        }
        // SAFETY: page evidence established the exact current mapping and the
        // launch proof succeeded; the unmap context is the validated child.
        let api_status = unsafe {
            paging_space_unmap_page(
                space_info,
                unmap_context,
                target.virtual_address,
                target.owner,
            )
        } as u32;

        // Re-read ledger/PTE state after the API and reject detached-table leaks.
        let after_state = unsafe {
            verify_unmap_page_state(
                adapter,
                target.virtual_address,
                target.physical_address,
                target.owner,
            )
        };
        let table_release_failures =
            unsafe { super::r32(space_info + super::SPACE_TABLE_RELEASE_FAILURES) };
        let action = classify_unmap_page_transition(
            before_state,
            api_status,
            after_state,
            table_release_failures,
        );
        unmap_callback_result(action, api_status)
    }

    /// Run MAP/recovery selection, invocation, durable-result classification,
    /// and full PTE/ledger verification as one Rust-owned dispatcher operation.
    ///
    /// # Safety
    /// The adapter and every child record remain live and stable. The complete
    /// dispatcher adapter preflight must have passed before entry.
    #[no_mangle]
    pub unsafe extern "sysv64" fn ap_trampoline_resources_lifecycle_execute_map_operation(
        lifecycle: u64,
        adapter: u64,
    ) -> u64 {
        if lifecycle == 0
            || lifecycle & 15 != 0
            || lifecycle.checked_add(super::LIFE_SIZE).is_none()
            || adapter == 0
            || adapter & 15 != 0
            || adapter.checked_add(super::DISPATCH_ADAPTER_SIZE).is_none()
            || !super::ranges_disjoint(
                lifecycle,
                super::LIFE_SIZE,
                adapter,
                super::DISPATCH_ADAPTER_SIZE,
            )
        {
            return super::packed_resource_callback_result(super::CALLBACK_FATAL, super::STATUS_INVALID);
        }

        // SAFETY: the complete adapter was validated by the dispatch preflight.
        let (transaction, space_info, space_context) = unsafe {
            (
                super::r64(adapter + super::dispatch_adapter::MAP_TRANSACTION),
                super::r64(adapter + super::dispatch_adapter::SPACE_INFO),
                super::r64(adapter + super::dispatch_adapter::SPACE_CONTEXT),
            )
        };
        if transaction == 0
            || transaction & 15 != 0
            || transaction.checked_add(super::TXN_SIZE).is_none()
            || space_info == 0
            || space_info & 7 != 0
            || space_info.checked_add(super::SPACE_SIZE).is_none()
            || space_context == 0
            || space_context & 7 != 0
            || space_context.checked_add(super::DISPATCH_SPACE_CONTEXT_SIZE).is_none()
        {
            return super::packed_resource_callback_result(super::CALLBACK_FATAL, super::STATUS_INVALID);
        }

        // SAFETY: the transaction has a complete aligned extent.
        let state = unsafe { super::r32(transaction + super::txn::STATE) };
        let dispatch_action = super::select_map_dispatch_action(state);
        if dispatch_action == super::DISPATCH_MAP_ACTION_FATAL {
            return super::packed_resource_callback_result(super::CALLBACK_FATAL, super::STATUS_STATE);
        }

        let mut raw_result = 0u32;
        let mut result_action = super::TXN_ACTION_VERIFY;
        if dispatch_action != super::DISPATCH_MAP_ACTION_VERIFY {
            // SAFETY: this action came from the checked journal state and the
            // adapter bundle remains stable for the synchronous map invocation.
            raw_result = unsafe {
                ap_trampoline_resources_lifecycle_invoke_map_action(
                    dispatch_action,
                    adapter,
                )
            } as u32;

            // SAFETY: the map transaction remains a validated aligned record.
            let after_state = unsafe { super::r32(transaction + super::txn::STATE) };
            result_action = super::classify_map_transaction_result_state(after_state);
        }

        if result_action == super::TXN_ACTION_VERIFY {
            // SAFETY: the two space records are complete child objects of the
            // validated adapter and the pair/ledger gate is read-only.
            if unsafe {
                ap_trampoline_resources_lifecycle_validate_space_pair_ledger(
                    space_info,
                    space_context,
                )
            } != super::STATUS_OK
            {
                return map_dispatch_callback_result(
                    super::TXN_ACTION_FATAL,
                    false,
                    super::STATUS_INVALID,
                );
            }
            // SAFETY: this routine independently proves every stack/local PTE
            // and exact ledger row after the pair/ledger gate has succeeded.
            let verified = unsafe {
                ap_trampoline_resources_lifecycle_verify_map_completion_pages(
                    adapter,
                    lifecycle,
                )
            } == 1;
            return map_dispatch_callback_result(
                super::TXN_ACTION_VERIFY,
                verified,
                raw_result,
            );
        }

        map_dispatch_callback_result(result_action, false, raw_result)
    }

    /// Report whether the lifecycle dispatcher is executing with IF clear.
    ///
    /// The caller uses this as a preflight gate before any callback or paging
    /// backend is invoked. Lock acquisition still performs its own IF check.
    #[no_mangle]
    pub extern "sysv64" fn ap_trampoline_resources_lifecycle_validate_interrupts_disabled() -> u32 {
        let rflags: u64;
        // SAFETY: PUSHFQ/POP reads the current flags and balances its stack use.
        unsafe {
            core::arch::asm!(
                "pushfq",
                "pop {}",
                out(reg) rflags,
            );
        }
        u32::from(!dispatch_interrupts_disabled(rflags))
    }

    /// Validate the concrete AP resource lifecycle dispatcher adapter bundle.
    ///
    /// # Safety
    /// Every referenced record must remain resident and stable for this call.
    #[no_mangle]
    pub unsafe extern "sysv64" fn ap_trampoline_resources_lifecycle_validate_dispatch_adapter(
        lifecycle: u64,
        context: u64,
        adapter: u64,
        operation: u32,
        page_index: u64,
        dispatcher_address: u64,
    ) -> u32 {
        // SAFETY: helper checks all record extents, identities and child bindings.
        unsafe {
            validate_dispatch_adapter(
                lifecycle, context, adapter, operation, page_index, dispatcher_address,
            )
        }
    }

    /// Derive the active unmap page from the lifecycle cursor and trusted records.
    ///
    /// # Safety
    /// The lifecycle, adapter, their resource/map children and the output slot
    /// must remain resident and stable for this synchronous read-only derivation.
    #[no_mangle]
    pub unsafe extern "sysv64" fn ap_trampoline_resources_lifecycle_derive_unmap_page_target(
        lifecycle: u64,
        adapter: u64,
        page_index: u64,
        output: u64,
    ) -> u32 {
        let extent_valid = |address: u64, size: u64, alignment: u64| {
            address != 0
                && alignment.is_power_of_two()
                && address & (alignment - 1) == 0
                && address.checked_add(size).is_some()
        };
        let output_bytes = core::mem::size_of::<super::DispatchUnmapPageTarget>() as u64;
        if !extent_valid(lifecycle, super::LIFE_SIZE, 16)
            || !extent_valid(adapter, super::DISPATCH_ADAPTER_SIZE, 16)
            || !extent_valid(output, output_bytes, 8)
            || !super::ranges_disjoint(lifecycle, super::LIFE_SIZE, adapter, super::DISPATCH_ADAPTER_SIZE)
            || !super::ranges_disjoint(lifecycle, super::LIFE_SIZE, output, output_bytes)
            || !super::ranges_disjoint(adapter, super::DISPATCH_ADAPTER_SIZE, output, output_bytes)
        {
            return super::STATUS_INVALID;
        }

        // SAFETY: the lifecycle and adapter have validated, aligned complete extents.
        let (record, transaction, operation, pending_index) = unsafe {
            (
                super::r64(adapter + super::dispatch_adapter::RESOURCE_RECORD),
                super::r64(adapter + super::dispatch_adapter::MAP_TRANSACTION),
                super::r32(lifecycle + super::life::STATE),
                super::r64(lifecycle + super::life::PENDING_INDEX),
            )
        };
        if !extent_valid(record, super::RECORD_SIZE, 16)
            || !extent_valid(transaction, super::TXN_SIZE, 16)
            || !super::ranges_disjoint(lifecycle, super::LIFE_SIZE, record, super::RECORD_SIZE)
            || !super::ranges_disjoint(lifecycle, super::LIFE_SIZE, transaction, super::TXN_SIZE)
            || !super::ranges_disjoint(adapter, super::DISPATCH_ADAPTER_SIZE, record, super::RECORD_SIZE)
            || !super::ranges_disjoint(adapter, super::DISPATCH_ADAPTER_SIZE, transaction, super::TXN_SIZE)
            || !super::ranges_disjoint(record, super::RECORD_SIZE, transaction, super::TXN_SIZE)
            || !super::ranges_disjoint(output, output_bytes, record, super::RECORD_SIZE)
            || !super::ranges_disjoint(output, output_bytes, transaction, super::TXN_SIZE)
        {
            return super::STATUS_INVALID;
        }
        if pending_index != page_index
            || unsafe { super::r32(lifecycle + super::life::PENDING_OPERATION) } != operation
        {
            return super::STATUS_STATE;
        }

        // SAFETY: fixed offsets are contained in complete validated records.
        let (virtual_base, physical_base, page_count, record_pages, transaction_pages, owner) =
            unsafe {
                match operation {
                    super::LIFE_UNMAP_CPU_LOCAL => (
                        super::r64(transaction + super::txn::CPU_LOCAL_VIRTUAL_BASE),
                        super::r64(record + super::record::CPU_LOCAL_BASE),
                        super::r64(lifecycle + super::life::CPU_LOCAL_PAGE_COUNT),
                        super::r64(record + super::record::CPU_LOCAL_PAGE_COUNT),
                        super::r64(transaction + super::txn::CPU_LOCAL_PAGE_COUNT),
                        super::DISPATCH_PAGE_OWNER_AP_CPU_LOCAL,
                    ),
                    super::LIFE_UNMAP_STACK => (
                        super::r64(transaction + super::txn::STACK_VIRTUAL_BASE),
                        super::r64(record + super::record::STACK_BASE),
                        super::r64(lifecycle + super::life::STACK_PAGE_COUNT),
                        super::r64(record + super::record::STACK_PAGE_COUNT),
                        super::r64(transaction + super::txn::STACK_PAGE_COUNT),
                        super::DISPATCH_PAGE_OWNER_AP_STACK,
                    ),
                    _ => return super::STATUS_STATE,
                }
            };
        if page_count != record_pages || page_count != transaction_pages {
            return super::STATUS_STATE;
        }

        let Some(target) = super::derive_dispatch_unmap_page_target(
            virtual_base,
            physical_base,
            page_count,
            page_index,
            owner,
        ) else {
            return super::STATUS_STATE;
        };

        // SAFETY: output is a complete, aligned, disjoint 24-byte caller slot.
        unsafe {
            core::ptr::write_volatile(output as *mut super::DispatchUnmapPageTarget, target);
        }
        super::STATUS_OK
    }

    /// Validate the active/destroyed paging-space identity and teardown cursor.
    ///
    /// # Safety
    /// The lifecycle, resource and paging-space records must remain resident.
    #[no_mangle]
    pub unsafe extern "sysv64" fn ap_trampoline_resources_lifecycle_validate_space_cursor(
        lifecycle: u64,
        record: u64,
        space: u64,
        operation: u32,
        pending_index: u64,
    ) -> u32 {
        // SAFETY: helper validates every referenced record before reading it.
        unsafe { validate_step_space_cursor(lifecycle, record, space, operation, pending_index) }
    }

    /// Validate resource identities and the current map-transaction journal.
    ///
    /// # Safety
    /// The five referenced records must remain live and stable until return.
    #[no_mangle]
    pub unsafe extern "sysv64" fn ap_trampoline_resources_lifecycle_validate_map_transaction(
        lifecycle: u64,
        record: u64,
        request: u64,
        transaction: u64,
        space: u64,
        operation: u32,
    ) -> u32 {
        // SAFETY: inner routine validates every address and record relationship.
        unsafe {
            validate_step_map_transaction(
                lifecycle, record, request, transaction, space, operation,
            )
        }
    }

    /// Validate the exact lifecycle phase and callback context before dispatch.
    ///
    /// # Safety
    /// Both records must be stable, live kernel objects for this synchronous call.
    #[no_mangle]
    pub unsafe extern "sysv64" fn ap_trampoline_resources_lifecycle_validate_step(
        lifecycle: u64,
        context: u64,
    ) -> u32 {
        // SAFETY: helper validates both record addresses before reading fields.
        unsafe { validate_step_entry(lifecycle, context) }
    }

    /// Capture coordinator-owned lifecycle fields before callback invocation.
    ///
    /// # Safety
    /// The lifecycle and snapshot records must remain live and writable.
    #[no_mangle]
    pub unsafe extern "sysv64" fn ap_trampoline_resources_lifecycle_capture_step_journal(
        lifecycle: u64,
        snapshot: u64,
    ) -> u32 {
        // SAFETY: helper validates the extents and disjointness.
        unsafe { capture_step_journal(lifecycle, snapshot) }
    }

    /// Verify callback-side immutability of coordinator-owned lifecycle fields.
    ///
    /// # Safety
    /// The lifecycle and snapshot records must remain live and readable.
    #[no_mangle]
    pub unsafe extern "sysv64" fn ap_trampoline_resources_lifecycle_verify_step_journal(
        lifecycle: u64,
        snapshot: u64,
    ) -> u32 {
        // SAFETY: helper validates the extents and disjointness.
        unsafe { verify_step_journal(lifecycle, snapshot) }
    }

    /// Verify durable side effects of a successful lifecycle callback.
    ///
    /// # Safety
    /// All five records must remain resident and stable for this call.
    #[no_mangle]
    pub unsafe extern "sysv64" fn ap_trampoline_resources_lifecycle_verify_step_success_postconditions(
        lifecycle: u64,
        record: u64,
        request: u64,
        transaction: u64,
        space: u64,
        operation: u32,
    ) -> u32 {
        // SAFETY: the helper validates every pointer and phase-specific postcondition.
        unsafe {
            verify_step_success_postconditions(
                lifecycle, record, request, transaction, space, operation,
            )
        }
    }

    /// Invoke the trusted AP map adapter's independent page verifier.
    ///
    /// # Safety
    /// The callback must be a valid executable SysV64 kernel function.
    #[no_mangle]
    pub unsafe extern "sysv64" fn ap_trampoline_resources_lifecycle_invoke_map_verify_page(
        adapter: u64,
        target: u64,
        virtual_address: u64,
        physical_address: u64,
        map_flags: u32,
    ) -> u32 {
        // SAFETY: the helper validates the adapter, context and target records.
        unsafe { invoke_map_verify_page(adapter, target, virtual_address, physical_address, map_flags) }
    }

    /// Verify the complete stack and CPU-local mapping transaction after MAP.
    ///
    /// # Safety
    /// The adapter, lifecycle, mapping ledger and all callback records must remain resident.
    #[no_mangle]
    pub unsafe extern "sysv64" fn ap_trampoline_resources_lifecycle_verify_map_completion_pages(
        adapter: u64,
        lifecycle: u64,
    ) -> u32 {
        // SAFETY: the inner verifier validates all extents and journal bindings.
        unsafe { verify_map_completion_pages(adapter, lifecycle) }
    }

    /// Verify exactly one AP resource page in the already-validated mapping ledger.
    ///
    /// # Safety
    /// The adapter and its paging-space children must remain resident.
    #[no_mangle]
    pub unsafe extern "sysv64" fn ap_trampoline_resources_lifecycle_verify_map_ledger_page(
        adapter: u64,
        virtual_address: u64,
        physical_address: u64,
        owner: u32,
    ) -> u32 {
        // SAFETY: helper validates child extents before reading the mapping rows.
        unsafe { verify_mapping_ledger_page(adapter, virtual_address, physical_address, owner) }
    }

    /// Verify that a finalized AP root is absent from the sealed root inventory.
    ///
    /// # Safety
    /// Lifecycle, adapter, root-set and referenced PagingInfo records remain live.
    #[no_mangle]
    /// Run the complete FINALIZE_ROOT operation and verify terminal state.
    ///
    /// The bounded paging-space teardown executor performs one drain/finalize
    /// step. Rust classifies COMPLETE/RETRY/FATAL, then confirms the space is
    /// exactly DESTROYED and the target root is absent from the sealed inventory.
    ///
    /// # Safety
    /// lifecycle, adapter, teardown context and referenced records must remain
    /// resident and stable for the synchronous operation.
    #[no_mangle]
    pub unsafe extern "sysv64" fn ap_trampoline_resources_lifecycle_finalize_root(
        lifecycle: u64,
        adapter: u64,
    ) -> u32 {
        let extent_valid = |address: u64, size: u64, alignment: u64| {
            address != 0
                && alignment.is_power_of_two()
                && address & (alignment - 1) == 0
                && address.checked_add(size).is_some()
        };
        if !extent_valid(lifecycle, super::LIFE_SIZE, 16)
            || !extent_valid(adapter, super::DISPATCH_ADAPTER_SIZE, 16)
            || !super::ranges_disjoint(lifecycle, super::LIFE_SIZE, adapter, super::DISPATCH_ADAPTER_SIZE)
        {
            return super::CALLBACK_FATAL;
        }

        // SAFETY: lifecycle and adapter have complete aligned extents.
        let (space_info, teardown_context) = unsafe {
            (
                super::r64(adapter + super::dispatch_adapter::SPACE_INFO),
                super::r64(adapter + super::dispatch_adapter::TEARDOWN_CONTEXT),
            )
        };
        if !extent_valid(space_info, super::SPACE_SIZE, 8)
            || !extent_valid(teardown_context, super::DISPATCH_TEARDOWN_CONTEXT_SIZE, 8)
            || !super::pairwise_disjoint(
                &[
                    (lifecycle, super::LIFE_SIZE),
                    (adapter, super::DISPATCH_ADAPTER_SIZE),
                    (space_info, super::SPACE_SIZE),
                    (teardown_context, super::DISPATCH_TEARDOWN_CONTEXT_SIZE),
                ],
                super::STATUS_INVALID,
            )
            .is_ok()
        {
            return super::CALLBACK_FATAL;
        }

        // SAFETY: the adapter contains the trusted never-launched proof callback.
        if unsafe { super::invoke_launch_state_proof(lifecycle, adapter) } != 1 {
            return super::CALLBACK_FATAL;
        }

        // SAFETY: space_info is a complete aligned paging-space record.
        let already_destroyed = unsafe {
            super::r32(space_info + super::SPACE_FLAGS) & super::SPACE_FLAG_DESTROYED != 0
        };
        let teardown_action = if already_destroyed {
            super::DISPATCH_TEARDOWN_ACTION_COMPLETE
        } else {
            // SAFETY: the teardown context has a complete aligned extent and
            // remains stable while the bounded executor performs one step.
            unsafe extern "sysv64" {
                fn paging_space_teardown_step(context: u64) -> u32;
            }
            // SAFETY: the pointer and context ABI were validated above.
            let raw_status = unsafe { paging_space_teardown_step(teardown_context) };
            super::classify_teardown_status(raw_status)
        };

        if teardown_action == super::DISPATCH_TEARDOWN_ACTION_RETRY {
            return super::CALLBACK_RETRY;
        }
        if teardown_action != super::DISPATCH_TEARDOWN_ACTION_COMPLETE {
            return super::CALLBACK_FATAL;
        }

        // SAFETY: the space record was validated and the executor returned
        // COMPLETE, or its terminal DESTROYED state was already observed.
        let destroyed_status = unsafe { super::verify_destroyed_space_state(space_info) };
        // SAFETY: the existing inventory validator checks every nested descriptor
        // and proves that this lifecycle's root is no longer in the inventory.
        let root_absent_status = if destroyed_status == 1 {
            unsafe { super::verify_root_absent_from_inventory(lifecycle, adapter) }
        } else {
            0
        };

        super::finalize_dispatch_outcome(
            teardown_action,
            destroyed_status,
            root_absent_status,
        )
    }

    pub unsafe extern "sysv64" fn ap_trampoline_resources_lifecycle_verify_root_absent_inventory(
        lifecycle: u64,
        adapter: u64,
    ) -> u32 {
        // SAFETY: helper validates the root set, descriptor array and every PagingInfo.
        unsafe { verify_root_absent_from_inventory(lifecycle, adapter) }
    }

    /// Derive the selected AP resource's exact allocator release extent.
    ///
    /// # Safety
    /// The lifecycle, adapter, resource record, allocator header and output slot
    /// must remain resident and stable throughout this bounded read-only call.
    #[no_mangle]
    /// Execute one AP physical-extent release under the shared mutation lock.
    ///
    /// RELEASE_STACK first proves the entire CPU-local extent is free, then
    /// repeats that proof while locked. Both operations revalidate the terminal
    /// space and absent-root inventory before changing allocator ownership.
    ///
    /// # Safety
    /// lifecycle, adapter, resource record, allocator and root inventory must
    /// remain resident and stable during this synchronous operation.
    #[no_mangle]
    pub unsafe extern "sysv64" fn ap_trampoline_resources_lifecycle_release_operation(
        lifecycle: u64,
        adapter: u64,
        owner: u32,
    ) -> u32 {
        let extent_valid = |address: u64, size: u64, alignment: u64| {
            address != 0
                && alignment.is_power_of_two()
                && address & (alignment - 1) == 0
                && address.checked_add(size).is_some()
        };
        if !extent_valid(lifecycle, super::LIFE_SIZE, 16)
            || !extent_valid(adapter, super::DISPATCH_ADAPTER_SIZE, 16)
            || !super::ranges_disjoint(lifecycle, super::LIFE_SIZE, adapter, super::DISPATCH_ADAPTER_SIZE)
        {
            return super::CALLBACK_FATAL;
        }

        // SAFETY: lifecycle and adapter have complete aligned extents.
        let (record, root_set, space_info, space_context, operation) = unsafe {
            (
                super::r64(adapter + super::dispatch_adapter::RESOURCE_RECORD),
                super::r64(adapter + super::dispatch_adapter::ROOT_SET),
                super::r64(adapter + super::dispatch_adapter::SPACE_INFO),
                super::r64(adapter + super::dispatch_adapter::SPACE_CONTEXT),
                super::r32(lifecycle + super::life::STATE),
            )
        };
        if !extent_valid(record, super::RECORD_SIZE, 16)
            || !extent_valid(root_set, super::DISPATCH_ROOT_SET_INFO_SIZE, 8)
            || !extent_valid(space_info, super::SPACE_SIZE, 8)
            || !extent_valid(space_context, super::DISPATCH_SPACE_CONTEXT_SIZE, 8)
            || !super::dispatch_space_pair_extents_valid(space_info, space_context)
            || super::pairwise_disjoint(
                &[
                    (lifecycle, super::LIFE_SIZE),
                    (adapter, super::DISPATCH_ADAPTER_SIZE),
                    (record, super::RECORD_SIZE),
                    (root_set, super::DISPATCH_ROOT_SET_INFO_SIZE),
                    (space_info, super::SPACE_SIZE),
                    (space_context, super::DISPATCH_SPACE_CONTEXT_SIZE),
                ],
                super::STATUS_INVALID,
            )
            .is_err()
        {
            return super::CALLBACK_FATAL;
        }

        let owner_matches_operation = match operation {
            super::LIFE_RELEASE_CPU_LOCAL => owner == super::DISPATCH_PAGE_OWNER_AP_CPU_LOCAL,
            super::LIFE_RELEASE_STACK => owner == super::DISPATCH_PAGE_OWNER_AP_STACK,
            _ => false,
        };
        if !owner_matches_operation
            || unsafe { super::r32(lifecycle + super::life::PENDING_OPERATION) } != operation
        {
            return super::CALLBACK_FATAL;
        }

        // SAFETY: the allocator pointer and resource fields are contained in
        // the complete resource record validated above.
        let (allocator, target_base, target_pages, lifecycle_pages) = unsafe {
            match owner {
                super::DISPATCH_PAGE_OWNER_AP_STACK => (
                    super::r64(record + super::record::ALLOCATOR_INFO),
                    super::r64(record + super::record::STACK_BASE),
                    super::r64(record + super::record::STACK_PAGE_COUNT),
                    super::r64(lifecycle + super::life::STACK_PAGE_COUNT),
                ),
                super::DISPATCH_PAGE_OWNER_AP_CPU_LOCAL => (
                    super::r64(record + super::record::ALLOCATOR_INFO),
                    super::r64(record + super::record::CPU_LOCAL_BASE),
                    super::r64(record + super::record::CPU_LOCAL_PAGE_COUNT),
                    super::r64(lifecycle + super::life::CPU_LOCAL_PAGE_COUNT),
                ),
                _ => return super::CALLBACK_FATAL,
            }
        };
        if !extent_valid(allocator, 72, 8)
            || !super::ranges_disjoint(allocator, 72, lifecycle, super::LIFE_SIZE)
            || !super::ranges_disjoint(allocator, 72, adapter, super::DISPATCH_ADAPTER_SIZE)
            || !super::ranges_disjoint(allocator, 72, record, super::RECORD_SIZE)
            || !super::ranges_disjoint(allocator, 72, root_set, super::DISPATCH_ROOT_SET_INFO_SIZE)
            || !super::ranges_disjoint(allocator, 72, space_info, super::SPACE_SIZE)
            || !super::ranges_disjoint(allocator, 72, space_context, super::DISPATCH_SPACE_CONTEXT_SIZE)
            || target_pages != lifecycle_pages
        {
            return super::CALLBACK_FATAL;
        }
        let Some(target) = super::derive_dispatch_release_extent(
            allocator,
            target_base,
            target_pages,
            owner,
        ) else {
            return super::CALLBACK_FATAL;
        };

        // The CPU-local range must be fully free before the stack can be
        // reclaimed. This first read is an optimistic preflight.
        let local_extent = if operation == super::LIFE_RELEASE_STACK {
            let (local_base, local_pages, lifecycle_local_pages) = unsafe {
                (
                    super::r64(record + super::record::CPU_LOCAL_BASE),
                    super::r64(record + super::record::CPU_LOCAL_PAGE_COUNT),
                    super::r64(lifecycle + super::life::CPU_LOCAL_PAGE_COUNT),
                )
            };
            if local_pages != lifecycle_local_pages {
                return super::CALLBACK_FATAL;
            }
            let Some(local) = super::derive_dispatch_release_extent(
                allocator,
                local_base,
                local_pages,
                super::DISPATCH_PAGE_OWNER_AP_CPU_LOCAL,
            ) else {
                return super::CALLBACK_FATAL;
            };
            // SAFETY: allocator and full local extent passed pointer/size checks.
            if unsafe {
                super::classify_release_extent(
                    allocator,
                    local.base,
                    local.end,
                    super::DISPATCH_PAGE_OWNER_AP_CPU_LOCAL,
                    1,
                )
            } != super::RELEASE_EXTENT_FREE
            {
                return super::CALLBACK_FATAL;
            }
            Some(local)
        } else {
            None
        };

        // SAFETY: full space_info extent was validated.
        if unsafe { super::verify_destroyed_space_state(space_info) } != 1 {
            return super::CALLBACK_FATAL;
        }
        // SAFETY: the trusted launch proof has already been validated in adapter preflight.
        if unsafe { super::invoke_launch_state_proof(lifecycle, adapter) } != 1 {
            return super::CALLBACK_FATAL;
        }

        let mut lock_flag = 0u64;
        let lock_flag_address = &mut lock_flag as *mut u64 as u64;
        // SAFETY: this local slot is live, writable, aligned and eight bytes.
        if unsafe { super::dispatch_try_acquire_lock(lock_flag_address) } == 0 {
            return super::CALLBACK_RETRY;
        }

        // Recheck RELEASE_STACK's CPU-local free precondition under the same
        // allocator lock that protects the subsequent stack release.
        if let Some(local) = local_extent {
            let local_free = unsafe {
                super::classify_release_extent(
                    allocator,
                    local.base,
                    local.end,
                    super::DISPATCH_PAGE_OWNER_AP_CPU_LOCAL,
                    1,
                )
            };
            if local_free != super::RELEASE_EXTENT_FREE {
                let released = unsafe { super::dispatch_release_lock(lock_flag_address) };
                return if released == 1 {
                    super::CALLBACK_FATAL
                } else {
                    super::CALLBACK_FATAL
                };
            }
        }

        // SAFETY: root_set is a complete aligned root-set descriptor.
        unsafe extern "sysv64" {
            fn paging_root_set_validate_locked(root_set: u64) -> u32;
        }
        let root_set_valid = unsafe { paging_root_set_validate_locked(root_set) };
        // SAFETY: inventory verification checks the full root set and all descriptors.
        let root_absent = if root_set_valid != 0 {
            unsafe { super::verify_root_absent_from_inventory(lifecycle, adapter) }
        } else {
            0
        };
        if root_absent != 1 {
            let released = unsafe { super::dispatch_release_lock(lock_flag_address) };
            return if released == 1 {
                super::CALLBACK_FATAL
            } else {
                super::CALLBACK_FATAL
            };
        }

        // Exact owner state wins before release; a free extent is idempotent.
        let before_status = unsafe {
            super::classify_release_extent(
                allocator,
                target.base,
                target.end,
                owner,
                0,
            )
        };
        let mut release_status = 0u32;
        let after_status;
        if before_status == super::RELEASE_EXTENT_OWNED {
            // SAFETY: full owner extent has been revalidated under the lock.
            release_status = unsafe {
                super::release_ap_owned_extent(
                    allocator,
                    target.base,
                    target.pages,
                    owner,
                )
            };
            after_status = if release_status != 0 {
                super::RELEASE_EXTENT_FREE
            } else {
                // SAFETY: still hold the mutation lock while classifying the retry.
                unsafe {
                    super::classify_release_extent(
                        allocator,
                        target.base,
                        target.end,
                        owner,
                        1,
                    )
                }
            };
        } else {
            after_status = before_status;
        }
        // SAFETY: release precisely the lock represented by the live local flag.
        let lock_released = unsafe { super::dispatch_release_lock(lock_flag_address) };
        super::release_dispatch_outcome(
            before_status,
            release_status,
            after_status,
            lock_released,
        )
    }

    pub unsafe extern "sysv64" fn ap_trampoline_resources_lifecycle_derive_release_extent(
        lifecycle: u64,
        adapter: u64,
        owner: u32,
        output: u64,
    ) -> u32 {
        let extent_valid = |address: u64, size: u64, alignment: u64| {
            address != 0
                && alignment.is_power_of_two()
                && address & (alignment - 1) == 0
                && address.checked_add(size).is_some()
        };
        let output_bytes = core::mem::size_of::<super::DispatchReleaseExtent>() as u64;
        if !extent_valid(lifecycle, super::LIFE_SIZE, 16)
            || !extent_valid(adapter, super::DISPATCH_ADAPTER_SIZE, 16)
            || !extent_valid(output, output_bytes, 8)
            || !super::ranges_disjoint(lifecycle, super::LIFE_SIZE, adapter, super::DISPATCH_ADAPTER_SIZE)
            || !super::ranges_disjoint(lifecycle, super::LIFE_SIZE, output, output_bytes)
            || !super::ranges_disjoint(adapter, super::DISPATCH_ADAPTER_SIZE, output, output_bytes)
        {
            return super::STATUS_INVALID;
        }

        // SAFETY: lifecycle and adapter have complete validated aligned extents.
        let (record, operation) = unsafe {
            (
                super::r64(adapter + super::dispatch_adapter::RESOURCE_RECORD),
                super::r32(lifecycle + super::life::STATE),
            )
        };
        if !extent_valid(record, super::RECORD_SIZE, 16)
            || !super::ranges_disjoint(lifecycle, super::LIFE_SIZE, record, super::RECORD_SIZE)
            || !super::ranges_disjoint(adapter, super::DISPATCH_ADAPTER_SIZE, record, super::RECORD_SIZE)
            || !super::ranges_disjoint(output, output_bytes, record, super::RECORD_SIZE)
        {
            return super::STATUS_INVALID;
        }

        let owner_allowed = match operation {
            super::LIFE_RELEASE_CPU_LOCAL => owner == super::DISPATCH_PAGE_OWNER_AP_CPU_LOCAL,
            // RELEASE_STACK first derives the CPU-local interval to prove it is
            // free, then derives the stack interval for the actual release.
            super::LIFE_RELEASE_STACK => owner == super::DISPATCH_PAGE_OWNER_AP_STACK
                || owner == super::DISPATCH_PAGE_OWNER_AP_CPU_LOCAL,
            _ => false,
        };
        if !owner_allowed {
            return super::STATUS_STATE;
        }

        // SAFETY: selected fields are contained in the validated resource record.
        let (allocator, base, pages, lifecycle_pages) = unsafe {
            match owner {
                super::DISPATCH_PAGE_OWNER_AP_STACK => (
                    super::r64(record + super::record::ALLOCATOR_INFO),
                    super::r64(record + super::record::STACK_BASE),
                    super::r64(record + super::record::STACK_PAGE_COUNT),
                    super::r64(lifecycle + super::life::STACK_PAGE_COUNT),
                ),
                super::DISPATCH_PAGE_OWNER_AP_CPU_LOCAL => (
                    super::r64(record + super::record::ALLOCATOR_INFO),
                    super::r64(record + super::record::CPU_LOCAL_BASE),
                    super::r64(record + super::record::CPU_LOCAL_PAGE_COUNT),
                    super::r64(lifecycle + super::life::CPU_LOCAL_PAGE_COUNT),
                ),
                _ => return super::STATUS_INVALID,
            }
        };
        if pages != lifecycle_pages {
            return super::STATUS_STATE;
        }
        if !extent_valid(allocator, 72, 8)
            || !super::ranges_disjoint(allocator, 72, lifecycle, super::LIFE_SIZE)
            || !super::ranges_disjoint(allocator, 72, adapter, super::DISPATCH_ADAPTER_SIZE)
            || !super::ranges_disjoint(allocator, 72, record, super::RECORD_SIZE)
            || !super::ranges_disjoint(allocator, 72, output, output_bytes)
        {
            return super::STATUS_INVALID;
        }

        let Some(extent) = super::derive_dispatch_release_extent(allocator, base, pages, owner) else {
            return super::STATUS_STATE;
        };
        // SAFETY: output is a complete aligned 32-byte record, disjoint from all inputs.
        unsafe {
            core::ptr::write_volatile(output as *mut super::DispatchReleaseExtent, extent);
        }
        super::STATUS_OK
    }

    /// Classify an AP data extent as owned, free, or conflicted in the allocator.
    ///
    /// # Safety
    /// Allocator and ledger storage must remain live and stable.
    #[no_mangle]
    pub unsafe extern "sysv64" fn ap_trampoline_resources_lifecycle_classify_release_extent(
        allocator: u64,
        start: u64,
        end: u64,
        owner: u32,
        after_release: u32,
    ) -> u32 {
        // SAFETY: helper validates the allocator header/range then checks the ledgers.
        unsafe { classify_release_extent(allocator, start, end, owner, after_release) }
    }

    /// Verify the exact DESTROYED paging-space terminal state.
    ///
    /// # Safety
    /// The paging-space record must remain live and resident.
    #[no_mangle]
    pub unsafe extern "sysv64" fn ap_trampoline_resources_lifecycle_verify_destroyed_space_state(
        space_info: u64,
    ) -> u32 {
        // SAFETY: helper validates the full record extent before reading fields.
        unsafe { verify_destroyed_space_state(space_info) }
    }

    /// Classify a paging-space teardown status for the AP lifecycle coordinator.
    #[no_mangle]
    pub extern "sysv64" fn ap_trampoline_resources_lifecycle_classify_teardown_status(
        status: u32,
    ) -> u32 {
        classify_teardown_status(status)
    }

    /// Verify a READY AP allocation and its exact stack/CPU-local owner records.
    ///
    /// # Safety
    /// Lifecycle, record and allocator owner-ledger storage must remain resident.
    #[no_mangle]
    pub unsafe extern "sysv64" fn ap_trampoline_resources_lifecycle_verify_allocated_resource_ownership(
        lifecycle: u64,
        record: u64,
    ) -> u32 {
        // SAFETY: the helper validates record extents before querying the allocator.
        unsafe { verify_allocated_resource_ownership(lifecycle, record) }
    }

    /// Classify ALLOCATE/INITIALIZE status codes after their mutation lock is released.
    #[no_mangle]
    pub extern "sysv64" fn ap_trampoline_resources_lifecycle_classify_resource_operation_status(
        status: u32,
        no_space_retryable: u32,
    ) -> u32 {
        classify_resource_operation_status(status, no_space_retryable)
    }

    /// Classify the predicate-style BIND result (exactly one is success).
    #[no_mangle]
    pub extern "sysv64" fn ap_trampoline_resources_lifecycle_classify_bind_result(
        result: u32,
    ) -> u32 {
        classify_bind_result(result)
    }

    /// Classify a map/recovery result from its durable transaction state.
    ///
    /// # Safety
    /// The transaction record must remain live and resident for this synchronous read.
    #[no_mangle]
    pub unsafe extern "sysv64" fn ap_trampoline_resources_lifecycle_classify_map_transaction_result(
        transaction: u64,
    ) -> u32 {
        // SAFETY: helper validates alignment and full transaction extent.
        unsafe { classify_map_transaction_result(transaction) }
    }

    /// Classify an inactive-root retirement result for lifecycle retry/fatal routing.
    #[no_mangle]
    pub extern "sysv64" fn ap_trampoline_resources_lifecycle_classify_root_retire_failure(
        status: u32,
    ) -> u32 {
        classify_root_retire_failure(status)
    }

    /// Release one AP-owned extent after the dispatcher proves exact ownership.
    ///
    /// # Safety
    /// The caller must hold the global mutation lock with IF clear.
    #[no_mangle]
    pub unsafe extern "sysv64" fn ap_trampoline_resources_lifecycle_release_ap_owned_extent(
        allocator: u64,
        base: u64,
        pages: u64,
        owner: u32,
    ) -> u32 {
        // SAFETY: helper validates the allocator header and range before release.
        unsafe { release_ap_owned_extent(allocator, base, pages, owner) }
    }

    /// Run the complete RETIRE_ROOT operation and verify its durable result.
    ///
    /// The root-set API owns its initial retirement lock. Rust then reacquires
    /// the shared mutation lock to revalidate the paging-space ledger and exact
    /// retiring-root inventory before returning DONE or ALREADY.
    ///
    /// # Safety
    /// lifecycle, adapter and all referenced records must remain resident and
    /// stable. The caller has passed the dispatcher adapter preflight.
    #[no_mangle]
    pub unsafe extern "sysv64" fn ap_trampoline_resources_lifecycle_retire_root(
        lifecycle: u64,
        adapter: u64,
    ) -> u32 {
        let extent_valid = |address: u64, size: u64, alignment: u64| {
            address != 0
                && alignment.is_power_of_two()
                && address & (alignment - 1) == 0
                && address.checked_add(size).is_some()
        };
        if !extent_valid(lifecycle, super::LIFE_SIZE, 16)
            || !extent_valid(adapter, super::DISPATCH_ADAPTER_SIZE, 16)
            || !super::ranges_disjoint(lifecycle, super::LIFE_SIZE, adapter, super::DISPATCH_ADAPTER_SIZE)
        {
            return super::CALLBACK_FATAL;
        }

        // SAFETY: lifecycle and adapter have complete aligned extents above.
        let (root_set, space_info, space_context, root_physical) = unsafe {
            (
                super::r64(adapter + super::dispatch_adapter::ROOT_SET),
                super::r64(adapter + super::dispatch_adapter::SPACE_INFO),
                super::r64(adapter + super::dispatch_adapter::SPACE_CONTEXT),
                super::r64(lifecycle + super::life::ROOT_PHYSICAL),
            )
        };
        if !extent_valid(root_set, super::DISPATCH_ROOT_SET_INFO_SIZE, 8)
            || !extent_valid(space_info, super::SPACE_SIZE, 8)
            || !extent_valid(space_context, super::DISPATCH_SPACE_CONTEXT_SIZE, 8)
            || root_physical == 0
            || root_physical & (super::PAGE - 1) != 0
            || !super::dispatch_space_pair_extents_valid(space_info, space_context)
            || super::pairwise_disjoint(
                &[
                    (lifecycle, super::LIFE_SIZE),
                    (adapter, super::DISPATCH_ADAPTER_SIZE),
                    (root_set, super::DISPATCH_ROOT_SET_INFO_SIZE),
                    (space_info, super::SPACE_SIZE),
                    (space_context, super::DISPATCH_SPACE_CONTEXT_SIZE),
                ],
                super::STATUS_INVALID,
            )
            .is_err()
        {
            return super::CALLBACK_FATAL;
        }

        // SAFETY: adapter bindings and callback generation/cookie identity are
        // validated before the trusted never-launched proof is invoked.
        if unsafe { super::invoke_launch_state_proof(lifecycle, adapter) } != 1 {
            return super::CALLBACK_FATAL;
        }

        // SAFETY: space_info is a complete, aligned 64-byte record.
        let already_retiring = unsafe {
            super::r32(space_info + super::SPACE_FLAGS) & super::SPACE_FLAG_RETIRING != 0
        };
        let mut retire_status = super::STATUS_OK;
        if !already_retiring {
            // SAFETY: the root set and paging-space records have complete,
            // aligned, disjoint extents. The root-set API owns its lock protocol.
            unsafe extern "sysv64" {
                fn paging_root_set_retire_inactive(
                    root_set: u64,
                    root_physical: u64,
                    space_info: u64,
                    space_context: u64,
                ) -> u32;
            }
            // SAFETY: arguments match the existing SysV64 root-set retirement ABI.
            retire_status = unsafe {
                paging_root_set_retire_inactive(
                    root_set,
                    root_physical,
                    space_info,
                    space_context,
                )
            };
            if retire_status != super::STATUS_OK {
                return super::retire_dispatch_outcome(
                    false,
                    retire_status,
                    0,
                    super::STATUS_STATE,
                    0,
                    0,
                );
            }
        }

        let mut lock_flag = 0u64;
        let lock_flag_address = &mut lock_flag as *mut u64 as u64;
        // SAFETY: this local slot is live, writable, aligned and eight bytes.
        let lock_acquired = unsafe { super::dispatch_try_acquire_lock(lock_flag_address) };
        if lock_acquired == 0 {
            return super::retire_dispatch_outcome(
                already_retiring,
                retire_status,
                0,
                super::STATUS_STATE,
                0,
                0,
            );
        }

        // SAFETY: the paging-space records have complete extents. Revalidate
        // their pair and the full mapping ledger while holding the mutation lock.
        let pair_ledger_status = unsafe {
            super::ap_trampoline_resources_lifecycle_validate_space_pair_ledger(
                space_info,
                space_context,
            )
        };
        // SAFETY: lifecycle, adapter, root-set and space records remain live
        // and stable while this invocation owns the mutation lock.
        let inventory_status = if pair_ledger_status == super::STATUS_OK {
            unsafe { super::verify_retiring_root_inventory(lifecycle, adapter) }
        } else {
            0
        };
        // SAFETY: release the same local lock-ownership slot used for acquisition.
        let lock_released = unsafe { super::dispatch_release_lock(lock_flag_address) };

        super::retire_dispatch_outcome(
            already_retiring,
            retire_status,
            lock_acquired,
            pair_ledger_status,
            inventory_status,
            lock_released,
        )
    }

    /// Verify the unique retiring root descriptor against its target space.
    ///
    /// # Safety
    /// Lifecycle, adapter and their referenced inventory records must remain live.
    #[no_mangle]
    pub unsafe extern "sysv64" fn ap_trampoline_resources_lifecycle_verify_retiring_root_inventory(
        lifecycle: u64,
        adapter: u64,
    ) -> u32 {
        // SAFETY: inner validation checks both supplied records and all nested extents.
        unsafe { verify_retiring_root_inventory(lifecycle, adapter) }
    }

    /// Verify callback context identity and immutable fields after invocation.
    ///
    /// # Safety
    /// The context must remain resident for this synchronous check.
    #[no_mangle]
    pub unsafe extern "sysv64" fn ap_trampoline_resources_lifecycle_verify_step_context_snapshot(
        context: u64,
        callback: u64,
        cookie: u64,
        flags: u32,
        reserved: u32,
    ) -> u32 {
        // SAFETY: helper validates the context extent before reading fields.
        unsafe { verify_step_context_snapshot(context, callback, cookie, flags, reserved) }
    }

    /// Verify callback-side launch, object and paging-space identity.
    ///
    /// # Safety
    /// All five objects must remain live and stable until this check returns.
    #[no_mangle]
    pub unsafe extern "sysv64" fn ap_trampoline_resources_lifecycle_verify_step_post_identity(
        lifecycle: u64,
        record: u64,
        request: u64,
        transaction: u64,
        space: u64,
        operation: u32,
    ) -> u32 {
        // SAFETY: the helper checks record extents and identity before reading them.
        unsafe {
            verify_step_post_identity(
                lifecycle, record, request, transaction, space, operation,
            )
        }
    }

    /// Apply a completed lifecycle callback outcome after postcondition audits.
    ///
    /// # Safety
    /// The lifecycle record must be live and writable for this synchronous call.
    #[no_mangle]
    pub unsafe extern "sysv64" fn ap_trampoline_resources_lifecycle_apply_callback_result(
        lifecycle: u64,
        outcome: u32,
        callback_error: u32,
    ) -> u32 {
        // SAFETY: helper validates alignment and full record extent.
        unsafe { apply_callback_result(lifecycle, outcome, callback_error) }
    }

    /// Advance a successful callback to the next durable phase.
    ///
    /// # Safety
    /// The lifecycle and resource records must be live, writable and aligned.
    #[no_mangle]
    pub unsafe extern "sysv64" fn ap_trampoline_resources_lifecycle_advance(
        lifecycle: u64,
        record: u64,
        operation: u32,
        page_index: u64,
    ) -> u32 {
        // SAFETY: forwarded caller contract; the helper validates addresses and state.
        unsafe { advance(lifecycle, record, operation, page_index) }
    }

    /// See [`begin`].
    ///
    /// # Safety
    /// See [`begin`].
    #[no_mangle]
    pub unsafe extern "sysv64" fn ap_trampoline_resources_lifecycle_begin(
        lifecycle: u64, record: u64, request: u64, transaction: u64, space: u64,
    ) -> u32 {
        // SAFETY: forwarded caller contract.
        unsafe { begin(lifecycle, record, request, transaction, space) }
    }

    /// See [`begin_teardown`].
    ///
    /// # Safety
    /// See [`begin_teardown`].
    #[no_mangle]
    pub unsafe extern "sysv64" fn ap_trampoline_resources_lifecycle_begin_teardown(lifecycle: u64, context: u64) -> u32 {
        // SAFETY: forwarded caller contract.
        unsafe { begin_teardown(lifecycle, context) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[repr(C, align(16))]
    struct World {
        lifecycle: [u64; 16],
        record: [u64; 12],
        _pad: [u64; 4],
        request: [u64; 16],
        txn: [u64; 18],
        space: [u64; 8],
        context: [u64; 3],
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
    fn addr(slot: &[u64]) -> u64 {
        slot.as_ptr() as u64
    }

    const ROOT: u64 = 0x0020_0000;

    impl World {
        fn new() -> Box<Self> {
            let mut w = Box::new(World {
                lifecycle: [0; 16],
                record: [0; 12],
                _pad: [0; 4],
                request: [0; 16],
                txn: [0; 18],
                space: [0; 8],
                context: [0; 3],
            });
            let r = &mut w.record;
            set32(r, record::FLAGS, RECORD_FLAG_VALID);
            set32(r, record::APIC_ID, 3);
            set64(r, record::LAUNCH_GENERATION, 9);
            set64(r, record::ALLOCATOR_INFO, 0x1000);
            set64(r, record::STACK_BYTES, 0x2000);
            set64(r, record::CPU_LOCAL_BYTES, 0x200);
            let q = &mut w.request;
            set64(q, request::ROOT_PHYSICAL, ROOT);
            set64(q, request::STACK_TOP, 0xFFFF_9000_0001_0000);
            set64(q, request::CPU_LOCAL, 0xFFFF_9100_0000_0F00);
            set64(q, request::LAUNCH_GENERATION, 9);
            set64(q, request::ROOT_GENERATION, 4);
            set32(q, request::VIRTUAL_ADDRESS_BITS, 48);
            set32(&mut w.space, SPACE_FLAGS, SPACE_FLAG_VALID | SPACE_FLAG_TLB_FLUSH_REQUIRED);
            set64(&mut w.space, SPACE_ROOT_PHYSICAL, ROOT);
            set64(&mut w.context, CONTEXT_STEP_CALLBACK, 0x10);
            set64(&mut w.context, CONTEXT_COOKIE, 0x20);
            set32(&mut w.context, CONTEXT_FLAGS, CONTEXT_VALID_QUIESCED);
            w
        }
        fn begin(&self) -> u32 {
            // SAFETY: live test records.
            unsafe { begin(addr(&self.lifecycle), addr(&self.record), addr(&self.request), addr(&self.txn), addr(&self.space)) }
        }
        fn validate_step(&self) -> u32 {
            // SAFETY: both addresses are live aligned test records.
            unsafe { validate_step_entry(addr(&self.lifecycle), addr(&self.context)) }
        }
        fn advance(&self, operation: u32, page_index: u64) -> u32 {
            // SAFETY: both addresses refer to live aligned test records.
            unsafe { advance(addr(&self.lifecycle), addr(&self.record), operation, page_index) }
        }
        fn teardown(&self) -> u32 {
            // SAFETY: live test records.
            unsafe { begin_teardown(addr(&self.lifecycle), addr(&self.context)) }
        }
        /// Make the world look like a finished allocate/map/bind/initialize.
        fn make_ready(&mut self) {
            assert_eq!(self.begin(), STATUS_OK);
            set32(&mut self.lifecycle, life::STATE, LIFE_READY);
            set32(&mut self.lifecycle, life::COMPLETED_MASK, ALL_STEPS_DONE);
            set32(&mut self.lifecycle, life::PENDING_OPERATION, 0);
            set32(&mut self.record, record::STATE, RECORD_READY);
            let (rec, space) = (addr(&self.record), addr(&self.space));
            let t = &mut self.txn;
            set32(t, txn::STATE, TXN_LEDGERED);
            set32(t, txn::FLAGS, TXN_FLAG_VALID);
            set64(t, txn::RESOURCE_RECORD, rec);
            set64(t, txn::SPACE_INFO, space);
            set64(t, txn::GENERATION, 9);
            for (field, value) in [
                (txn::STACK_PAGE_COUNT, 2),
                (txn::STACK_MAPPED, 2),
                (txn::STACK_LEDGERED, 2),
                (txn::CPU_LOCAL_PAGE_COUNT, 2),
                (txn::CPU_LOCAL_MAPPED, 2),
                (txn::CPU_LOCAL_LEDGERED, 2),
            ] {
                set64(t, field, value);
            }
        }
    }








    #[repr(align(16))]
    struct AlignedDispatchBlock<const N: usize>([u64; N]);

    struct DispatchFixture {
        root_descriptors: Box<AlignedDispatchBlock<12>>,
        paging_info: Box<AlignedDispatchBlock<8>>,
        mapping_rows: Box<AlignedDispatchBlock<15>>,

        lifecycle: Box<AlignedDispatchBlock<16>>,
        context: Box<AlignedDispatchBlock<3>>,
        adapter: Box<AlignedDispatchBlock<14>>,
        record: Box<AlignedDispatchBlock<12>>,
        request: Box<AlignedDispatchBlock<16>>,
        transaction: Box<AlignedDispatchBlock<17>>,
        space: Box<AlignedDispatchBlock<8>>,
        space_context: Box<AlignedDispatchBlock<10>>,
        validate_context: Box<AlignedDispatchBlock<16>>,
        map_adapter: Box<AlignedDispatchBlock<5>>,
        initialize_context: Box<AlignedDispatchBlock<11>>,
        unmap_context: Box<AlignedDispatchBlock<7>>,
        root_set: Box<AlignedDispatchBlock<5>>,
        teardown_context: Box<AlignedDispatchBlock<9>>,
        finalize_context: Box<AlignedDispatchBlock<7>>,
        apic_info: Box<AlignedDispatchBlock<6>>,
    }

    impl DispatchFixture {
        fn good() -> Self {
            let mut fixture = Self {
                lifecycle: Box::new(AlignedDispatchBlock([0; 16])),
                context: Box::new(AlignedDispatchBlock([0; 3])),
                adapter: Box::new(AlignedDispatchBlock([0; 14])),
                record: Box::new(AlignedDispatchBlock([0; 12])),
                request: Box::new(AlignedDispatchBlock([0; 16])),
                transaction: Box::new(AlignedDispatchBlock([0; 17])),
                space: Box::new(AlignedDispatchBlock([0; 8])),
                space_context: Box::new(AlignedDispatchBlock([0; 10])),
                validate_context: Box::new(AlignedDispatchBlock([0; 16])),
                map_adapter: Box::new(AlignedDispatchBlock([0; 5])),
                initialize_context: Box::new(AlignedDispatchBlock([0; 11])),
                unmap_context: Box::new(AlignedDispatchBlock([0; 7])),
                root_set: Box::new(AlignedDispatchBlock([0; 5])),
                teardown_context: Box::new(AlignedDispatchBlock([0; 9])),
                finalize_context: Box::new(AlignedDispatchBlock([0; 7])),
                apic_info: Box::new(AlignedDispatchBlock([0; 6])),
                root_descriptors: Box::new(AlignedDispatchBlock([0; 12])),
                paging_info: Box::new(AlignedDispatchBlock([0; 8])),
                mapping_rows: Box::new(AlignedDispatchBlock([0; 15])),

            };
            let lifecycle = addr(&fixture.lifecycle.0);
            let context = addr(&fixture.context.0);
            let adapter = addr(&fixture.adapter.0);
            let record = addr(&fixture.record.0);
            let request = addr(&fixture.request.0);
            let transaction = addr(&fixture.transaction.0);
            let space = addr(&fixture.space.0);
            let space_context = addr(&fixture.space_context.0);
            let validate_context = addr(&fixture.validate_context.0);
            let map_adapter = addr(&fixture.map_adapter.0);
            let initialize_context = addr(&fixture.initialize_context.0);
            let unmap_context = addr(&fixture.unmap_context.0);
            let root_set = addr(&fixture.root_set.0);
            let teardown_context = addr(&fixture.teardown_context.0);
            let finalize_context = addr(&fixture.finalize_context.0);
            let apic_info = addr(&fixture.apic_info.0);
            set64(&mut fixture.space_context.0, DISPATCH_SPACE_CONTEXT_TARGET_PAGING_INFO, 0x9000);
            let root_descriptors = addr(&fixture.root_descriptors.0);
            let paging_info = addr(&fixture.paging_info.0);


            set32(&mut fixture.lifecycle.0, life::STATE, LIFE_ALLOCATE);
            set32(&mut fixture.lifecycle.0, life::PENDING_OPERATION, LIFE_ALLOCATE);
            set32(&mut fixture.lifecycle.0, life::APIC_ID, 7);
            set64(&mut fixture.lifecycle.0, life::LAUNCH_GENERATION, 42);
            set64(&mut fixture.lifecycle.0, life::ROOT_PHYSICAL, 0x9000);
            set64(&mut fixture.lifecycle.0, life::RESOURCE_RECORD, record);
            set64(&mut fixture.lifecycle.0, life::REQUEST, request);
            set64(&mut fixture.lifecycle.0, life::MAP_TRANSACTION, transaction);
            set64(&mut fixture.lifecycle.0, life::SPACE_INFO, space);
            set64(&mut fixture.context.0, DISPATCH_CONTEXT_CALLBACK, 0x1234_5678);
            set64(&mut fixture.context.0, DISPATCH_CONTEXT_COOKIE, adapter);
            set32(&mut fixture.context.0, DISPATCH_CONTEXT_FLAGS, DISPATCH_CONTEXT_VALID);

            set64(&mut fixture.adapter.0, dispatch_adapter::RESOURCE_RECORD, record);
            set64(&mut fixture.adapter.0, dispatch_adapter::REQUEST, request);
            set64(&mut fixture.adapter.0, dispatch_adapter::MAP_TRANSACTION, transaction);
            set64(&mut fixture.adapter.0, dispatch_adapter::SPACE_INFO, space);
            set64(&mut fixture.adapter.0, dispatch_adapter::SPACE_CONTEXT, space_context);
            set64(&mut fixture.adapter.0, dispatch_adapter::VALIDATE_CONTEXT, validate_context);
            set64(&mut fixture.adapter.0, dispatch_adapter::MAP_ADAPTER_CONTEXT, map_adapter);
            set64(&mut fixture.adapter.0, dispatch_adapter::INITIALIZE_CONTEXT, initialize_context);
            set64(&mut fixture.adapter.0, dispatch_adapter::UNMAP_CONTEXT, unmap_context);
            set64(&mut fixture.adapter.0, dispatch_adapter::ROOT_SET, root_set);
            set64(&mut fixture.adapter.0, dispatch_adapter::TEARDOWN_CONTEXT, teardown_context);
            set64(&mut fixture.adapter.0, dispatch_adapter::LAUNCH_STATE_VALIDATE, 0x1111_0000);
            set64(&mut fixture.adapter.0, dispatch_adapter::LAUNCH_COOKIE, 0xCAFE_BABE);
            set32(&mut fixture.adapter.0, dispatch_adapter::FLAGS, DISPATCH_ADAPTER_VALID);

            set32(&mut fixture.record.0, record::APIC_ID, 7);
            set64(&mut fixture.record.0, record::LAUNCH_GENERATION, 42);
            set64(&mut fixture.request.0, request::APIC_INFO, apic_info);
            set64(&mut fixture.request.0, request::LAUNCH_GENERATION, 42);
            set32(&mut fixture.apic_info.0, 0, DISPATCH_APIC_FLAGS_REQUIRED);
            set32(&mut fixture.apic_info.0, 16, 3);
            set32(&mut fixture.root_set.0, dispatch_root_set::FLAGS, DISPATCH_ROOT_SET_FLAGS_REQUIRED);
            set32(&mut fixture.root_set.0, dispatch_root_set::COUNT, 1);
            set32(&mut fixture.root_set.0, dispatch_root_set::CAPACITY, 1);
            set64(&mut fixture.root_set.0, dispatch_root_set::GENERATION, 1);
            set64(&mut fixture.root_set.0, dispatch_root_set::ROOTS_POINTER, root_descriptors);
            set64(&mut fixture.root_descriptors.0, dispatch_root_descriptor::PAGING_INFO, paging_info);
            set32(&mut fixture.root_descriptors.0, dispatch_root_descriptor::FLAGS, DISPATCH_ROOT_FLAGS_RETIRING);
            set64(&mut fixture.paging_info.0, dispatch_paging_info::ROOT_PHYSICAL, 0x9000);
            set64(&mut fixture.space_context.0, dispatch_space_context::TARGET_PAGING_INFO, paging_info);
            set32(&mut fixture.space.0, dispatch_space_info::FLAGS, DISPATCH_SPACE_FLAGS_RETIRING);


            set64(&mut fixture.map_adapter.0, dispatch_map_adapter::MAP_PAGE, 0x1110);
            set64(&mut fixture.map_adapter.0, dispatch_map_adapter::VERIFY_PAGE, 0x2220);
            set64(&mut fixture.map_adapter.0, dispatch_map_adapter::UNMAP_CONTEXT, unmap_context);
            set32(&mut fixture.map_adapter.0, dispatch_map_adapter::FLAGS, DISPATCH_MAP_ADAPTER_VALID);
            set64(&mut fixture.map_adapter.0, dispatch_map_adapter::COOKIE, 0xCAFE_BABE);
            set32(&mut fixture.unmap_context.0, dispatch_unmap_context::SPACE_CONTEXT, 0);
            set64(&mut fixture.unmap_context.0, dispatch_unmap_context::SPACE_CONTEXT, space_context);
            set32(&mut fixture.unmap_context.0, dispatch_unmap_context::FLAGS, DISPATCH_UNMAP_CONTEXT_VALID);

            set64(&mut fixture.teardown_context.0, dispatch_teardown_context::SPACE_INFO, space);
            set64(&mut fixture.teardown_context.0, dispatch_teardown_context::SPACE_CONTEXT, space_context);
            set64(&mut fixture.teardown_context.0, dispatch_teardown_context::UNMAP_CONTEXT, unmap_context);
            set64(&mut fixture.teardown_context.0, dispatch_teardown_context::FINALIZE_CONTEXT, finalize_context);
            set32(&mut fixture.teardown_context.0, dispatch_teardown_context::PAGE_BUDGET, DISPATCH_TEARDOWN_MAX_PAGES);
            set32(&mut fixture.teardown_context.0, dispatch_teardown_context::FLAGS, DISPATCH_TEARDOWN_CONTEXT_VALID);
            set32(&mut fixture.teardown_context.0, dispatch_teardown_context::STATE, 0);

            set64(&mut fixture.finalize_context.0, dispatch_finalize_context::ROOT_SET, root_set);
            set64(&mut fixture.finalize_context.0, dispatch_finalize_context::ROOT_PHYSICAL, 0x9000);
            set64(&mut fixture.finalize_context.0, dispatch_finalize_context::SPACE_INFO, space);
            set64(&mut fixture.finalize_context.0, dispatch_finalize_context::SPACE_CONTEXT, space_context);
            set64(&mut fixture.finalize_context.0, dispatch_finalize_context::RELEASE_ROOT_PAGE, 0x3330);
            set32(&mut fixture.finalize_context.0, dispatch_finalize_context::FLAGS, DISPATCH_FINALIZE_CONTEXT_VALID);

            set32(&mut fixture.initialize_context.0, dispatch_init_context::FLAGS, DISPATCH_INIT_CONTEXT_VALID);
            fixture
        }

        fn prepare_map_completion(&mut self) {
            let stack_virtual = 0xFFFF_C000_0000_1000;
            let local_virtual = 0xFFFF_C000_0000_2000;
            let lifecycle = addr(&self.lifecycle.0);
            let record = addr(&self.record.0);
            let request = addr(&self.request.0);
            let transaction = addr(&self.transaction.0);
            let space = addr(&self.space.0);
            let space_context = addr(&self.space_context.0);
            let mapping_rows = addr(&self.mapping_rows.0);

            set32(&mut self.lifecycle.0, life::STATE, LIFE_MAP);
            set32(&mut self.lifecycle.0, life::PENDING_OPERATION, LIFE_MAP);
            set64(&mut self.lifecycle.0, life::STACK_PAGE_COUNT, 1);
            set64(&mut self.lifecycle.0, life::CPU_LOCAL_PAGE_COUNT, 2);
            set32(&mut self.record.0, record::STATE, RECORD_READY);
            set64(&mut self.record.0, record::STACK_BASE, 0xA000);
            set64(&mut self.record.0, record::STACK_PAGE_COUNT, 1);
            set64(&mut self.record.0, record::CPU_LOCAL_BASE, 0xC000);
            set64(&mut self.record.0, record::CPU_LOCAL_PAGE_COUNT, 2);

            set32(&mut self.transaction.0, txn::STATE, TXN_LEDGERED);
            set32(&mut self.transaction.0, txn::FLAGS, TXN_FLAG_VALID);
            set64(&mut self.transaction.0, txn::RESOURCE_RECORD, record);
            set64(&mut self.transaction.0, txn::SPACE_INFO, space);
            set64(&mut self.transaction.0, txn::SPACE_CONTEXT, space_context);
            set64(&mut self.transaction.0, txn::STACK_VIRTUAL_BASE, stack_virtual);
            set64(&mut self.transaction.0, txn::CPU_LOCAL_VIRTUAL_BASE, local_virtual);
            set64(&mut self.transaction.0, txn::STACK_PAGE_COUNT, 1);
            set64(&mut self.transaction.0, txn::CPU_LOCAL_PAGE_COUNT, 2);
            set64(&mut self.transaction.0, txn::STACK_MAPPED, 1);
            set64(&mut self.transaction.0, txn::CPU_LOCAL_MAPPED, 2);
            set64(&mut self.transaction.0, txn::STACK_LEDGERED, 1);
            set64(&mut self.transaction.0, txn::CPU_LOCAL_LEDGERED, 2);
            set64(&mut self.transaction.0, txn::GENERATION, 42);
            set32(&mut self.transaction.0, txn::PENDING_KIND, 0);
            set32(&mut self.transaction.0, txn::RESERVED, 0);

            set32(&mut self.space.0, SPACE_FLAGS, SPACE_FLAG_VALID | SPACE_FLAG_TLB_FLUSH_REQUIRED);
            set64(&mut self.space.0, SPACE_ROOT_PHYSICAL, 0x9000);
            set32(&mut self.space.0, DISPATCH_SPACE_MAPPING_COUNT, 3);
            set32(&mut self.space.0, DISPATCH_SPACE_MAPPING_CAPACITY, 3);
            set64(&mut self.space.0, DISPATCH_SPACE_MAPPINGS_POINTER, mapping_rows);
            set64(&mut self.space_context.0, DISPATCH_SPACE_CONTEXT_TARGET_PAGING_INFO, addr(&self.paging_info.0));
            set64(&mut self.paging_info.0, dispatch_paging_info::ROOT_PHYSICAL, 0x9000);

            for (offset, virtual_address, physical_address, owner) in [
                (0, stack_virtual, 0xA000, DISPATCH_PAGE_OWNER_AP_STACK),
                (40, local_virtual, 0xC000, DISPATCH_PAGE_OWNER_AP_CPU_LOCAL),
                (80, local_virtual + PAGE, 0xD000, DISPATCH_PAGE_OWNER_AP_CPU_LOCAL),
            ] {
                set64(&mut self.mapping_rows.0, offset, virtual_address);
                set64(&mut self.mapping_rows.0, offset + 8, physical_address);
                set64(&mut self.mapping_rows.0, offset + 16, 1);
                set32(&mut self.mapping_rows.0, offset + 24, owner);
            }

            set64(&mut self.map_adapter.0, dispatch_map_adapter::VERIFY_PAGE,
                map_verify_callback_ap_pages as usize as u64);
            set64(&mut self.map_adapter.0, dispatch_map_adapter::COOKIE, 0xCAFE_BABE);
            let _ = (lifecycle, request);
        }

        fn validate_operation(&self, operation: u32, page_index: u64) -> u32 {
            unsafe {
                validate_dispatch_adapter(
                    addr(&self.lifecycle.0),
                    addr(&self.context.0),
                    addr(&self.adapter.0),
                    operation,
                    page_index,
                    0x1234_5678,
                )
            }
        }

        fn validate(&self) -> u32 {
            self.validate_operation(LIFE_ALLOCATE, 0)
        }
    }



    unsafe extern "sysv64" fn launch_proof_accept_expected(
        apic_id: u32,
        generation: u64,
        root_physical: u64,
        cookie: u64,
    ) -> u32 {
        u32::from(
            apic_id == 7
                && generation == 42
                && root_physical == 0x9000
                && cookie == 0xCAFE_BABE,
        )
    }

    unsafe extern "sysv64" fn launch_proof_reject(
        _apic_id: u32,
        _generation: u64,
        _root_physical: u64,
        _cookie: u64,
    ) -> u32 {
        0
    }



    #[test]
    fn mapping_ledger_page_evidence_requires_exact_single_page_owner_and_physical_key() {
        let mut space_info = [0u64; 8];
        let mut rows = [0u64; 10];
        set32(&mut space_info, DISPATCH_SPACE_MAPPING_COUNT, 2);
        set32(&mut space_info, DISPATCH_SPACE_MAPPING_CAPACITY, 2);
        set64(&mut space_info, DISPATCH_SPACE_MAPPINGS_POINTER, addr(&rows));
        set64(&mut rows, 0, 0x4000);
        set64(&mut rows, 8, 0x9000);
        set64(&mut rows, 16, 1);
        set32(&mut rows, 24, DISPATCH_PAGE_OWNER_AP_STACK);
        set64(&mut rows, 40, 0x5000);
        set64(&mut rows, 48, 0xA000);
        set64(&mut rows, 56, 1);
        set32(&mut rows, 64, DISPATCH_PAGE_OWNER_AP_CPU_LOCAL);

        assert_eq!(
            unsafe {
                verify_mapping_ledger_page_from_rows(
                    addr(&space_info), 0x4000, 0x9000, DISPATCH_PAGE_OWNER_AP_STACK,
                )
            },
            1
        );
        assert_eq!(
            unsafe {
                verify_mapping_ledger_page_from_rows(
                    addr(&space_info), 0x5000, 0xA000, DISPATCH_PAGE_OWNER_AP_CPU_LOCAL,
                )
            },
            1
        );
        assert_eq!(
            unsafe {
                verify_mapping_ledger_page_from_rows(
                    addr(&space_info), 0x6000, 0xB000, DISPATCH_PAGE_OWNER_AP_CPU_LOCAL,
                )
            },
            0
        );
        assert_eq!(
            unsafe {
                verify_mapping_ledger_page_from_rows(
                    addr(&space_info), 0x4000, 0xA000, DISPATCH_PAGE_OWNER_AP_STACK,
                )
            },
            2
        );
        assert_eq!(
            unsafe {
                verify_mapping_ledger_page_from_rows(
                    addr(&space_info), 0x4000, 0x9000, DISPATCH_PAGE_OWNER_AP_CPU_LOCAL,
                )
            },
            2
        );
    }

    #[test]
    fn mapping_ledger_page_evidence_rejects_multpage_duplicate_and_bad_array_extents() {
        let mut space_info = [0u64; 8];
        let mut rows = [0u64; 10];
        set32(&mut space_info, DISPATCH_SPACE_MAPPING_COUNT, 1);
        set32(&mut space_info, DISPATCH_SPACE_MAPPING_CAPACITY, 1);
        set64(&mut space_info, DISPATCH_SPACE_MAPPINGS_POINTER, addr(&rows));
        set64(&mut rows, 0, 0x4000);
        set64(&mut rows, 8, 0x9000);
        set64(&mut rows, 16, 2);
        set32(&mut rows, 24, DISPATCH_PAGE_OWNER_AP_STACK);
        assert_eq!(
            unsafe {
                verify_mapping_ledger_page_from_rows(
                    addr(&space_info), 0x4000, 0x9000, DISPATCH_PAGE_OWNER_AP_STACK,
                )
            },
            2
        );
        set64(&mut rows, 16, 1);
        set32(&mut space_info, DISPATCH_SPACE_MAPPING_COUNT, 2);
        set32(&mut space_info, DISPATCH_SPACE_MAPPING_CAPACITY, 2);
        set64(&mut rows, 5, 0x4000);
        set64(&mut rows, 13, 0x9000);
        set64(&mut rows, 21, 1);
        set32(&mut rows, 45, DISPATCH_PAGE_OWNER_AP_STACK);
        assert_eq!(
            unsafe {
                verify_mapping_ledger_page_from_rows(
                    addr(&space_info), 0x4000, 0x9000, DISPATCH_PAGE_OWNER_AP_STACK,
                )
            },
            2
        );
        set32(&mut space_info, DISPATCH_SPACE_MAPPING_COUNT, u32::MAX);
        assert_eq!(
            unsafe {
                verify_mapping_ledger_page_from_rows(
                    addr(&space_info), 0x4000, 0x9000, DISPATCH_PAGE_OWNER_AP_STACK,
                )
            },
            2
        );
    }

    #[test]
    fn unmap_page_target_derives_exact_stack_and_cpu_local_page_tuples() {
        let stack = derive_dispatch_unmap_page_target(
            0xFFFF_9000_0000_0000,
            0x20_0000,
            16,
            15,
            DISPATCH_PAGE_OWNER_AP_STACK,
        )
        .unwrap();
        assert_eq!(stack.physical_address, 0x20_F000);
        assert_eq!(stack.virtual_address, 0xFFFF_9000_0000_F000);
        assert_eq!(stack.owner, DISPATCH_PAGE_OWNER_AP_STACK);
        assert_eq!(stack.reserved, 0);

        let local = derive_dispatch_unmap_page_target(
            0xFFFF_9100_0000_0000,
            0x30_0000,
            5,
            4,
            DISPATCH_PAGE_OWNER_AP_CPU_LOCAL,
        )
        .unwrap();
        assert_eq!(local.physical_address, 0x30_4000);
        assert_eq!(local.virtual_address, 0xFFFF_9100_0000_4000);
        assert_eq!(local.owner, DISPATCH_PAGE_OWNER_AP_CPU_LOCAL);
    }

    #[test]
    fn unmap_page_target_rejects_bad_owner_geometry_index_and_overflow() {
        for (virtual_base, physical_base, pages, index, owner) in [
            (0, 0x20_0000, 1, 0, DISPATCH_PAGE_OWNER_AP_STACK),
            (0xFFFF_9000_0000_0001, 0x20_0000, 1, 0, DISPATCH_PAGE_OWNER_AP_STACK),
            (0xFFFF_9000_0000_0000, 0x20_0001, 1, 0, DISPATCH_PAGE_OWNER_AP_STACK),
            (0xFFFF_9000_0000_0000, 0x20_0000, 0, 0, DISPATCH_PAGE_OWNER_AP_STACK),
            (0xFFFF_9000_0000_0000, 0x20_0000, DISPATCH_MAX_STACK_PAGES + 1, 0, DISPATCH_PAGE_OWNER_AP_STACK),
            (0xFFFF_9000_0000_0000, 0x20_0000, 2, 2, DISPATCH_PAGE_OWNER_AP_STACK),
            (0xFFFF_9000_0000_0000, 0x20_0000, 1, 0, 0),
            (u64::MAX - PAGE + 1, 0x20_0000, 1, 0, DISPATCH_PAGE_OWNER_AP_STACK),
            (0xFFFF_9000_0000_0000, u64::MAX - PAGE + 1, 1, 0, DISPATCH_PAGE_OWNER_AP_STACK),
            (0xFFFF_9000_0000_0000, 0x20_0000, MAX_CPU_LOCAL_PAGES + 1, 0, DISPATCH_PAGE_OWNER_AP_CPU_LOCAL),
        ] {
            assert_eq!(
                derive_dispatch_unmap_page_target(
                    virtual_base,
                    physical_base,
                    pages,
                    index,
                    owner,
                ),
                None
            );
        }
    }

    #[test]
    fn unmap_transition_classifier_distinguishes_done_already_retry_and_fatal() {
        assert_eq!(
            classify_unmap_page_transition(0, 0, 0, 0),
            DISPATCH_UNMAP_ACTION_ALREADY
        );
        assert_eq!(
            classify_unmap_page_transition(1, 0, 0, 0),
            DISPATCH_UNMAP_ACTION_DONE
        );
        assert_eq!(
            classify_unmap_page_transition(1, STATUS_STATE, 0, 0),
            DISPATCH_UNMAP_ACTION_ALREADY
        );
        assert_eq!(
            classify_unmap_page_transition(1, STATUS_STATE, 1, 0),
            DISPATCH_UNMAP_ACTION_RETRY
        );
        assert_eq!(
            classify_unmap_page_transition(1, 0, 1, 0),
            DISPATCH_UNMAP_ACTION_FATAL
        );
        for (before, after, release_failures) in [
            (2, 0, 0),
            (1, 2, 0),
            (1, 0, 1),
            (1, 0, u32::MAX),
            (u32::MAX, 1, 0),
        ] {
            assert_eq!(
                classify_unmap_page_transition(before, STATUS_STATE, after, release_failures),
                DISPATCH_UNMAP_ACTION_FATAL
            );
        }
    }

    #[test]
    fn unmap_state_evidence_accepts_matching_present_or_absent_page() {
        let mut space_info = [0u64; 8];
        let mut row = [0u64; 5];
        set32(&mut space_info, DISPATCH_SPACE_MAPPING_COUNT, 0);
        set32(&mut space_info, DISPATCH_SPACE_MAPPING_CAPACITY, 4);
        set64(&mut space_info, DISPATCH_SPACE_MAPPINGS_POINTER, addr(&row));
        let absent = PagingResult::default();
        assert_eq!(
            unsafe {
                verify_unmap_page_state_from_evidence(
                    addr(&space_info), 0x4000, 0x9000,
                    DISPATCH_PAGE_OWNER_AP_STACK,
                    DISPATCH_PAGING_ERROR_NOT_PRESENT, &absent,
                )
            },
            0
        );

        set32(&mut space_info, DISPATCH_SPACE_MAPPING_COUNT, 1);
        set32(&mut space_info, DISPATCH_SPACE_MAPPING_CAPACITY, 1);
        set64(&mut row, 0, 0x4000);
        set64(&mut row, 8, 0x9000);
        set64(&mut row, 16, 1);
        set32(&mut row, 24, DISPATCH_PAGE_OWNER_AP_STACK);
        let present = PagingResult {
            physical_address: 0x9000,
            page_size: PAGE,
            leaf_entry: 0x9000 | 0x803,
            effective_flags: PAGING_RESULT_PRESENT
                | PAGING_RESULT_WRITABLE
                | PAGING_RESULT_NO_EXECUTE,
        };
        assert_eq!(
            unsafe {
                verify_unmap_page_state_from_evidence(
                    addr(&space_info), 0x4000, 0x9000,
                    DISPATCH_PAGE_OWNER_AP_STACK, STATUS_OK, &present,
                )
            },
            1
        );
    }

    #[test]
    fn unmap_state_evidence_rejects_ledger_pte_owner_permission_and_extent_mismatch() {
        let mut space_info = [0u64; 8];
        let mut row = [0u64; 5];
        set32(&mut space_info, DISPATCH_SPACE_MAPPING_COUNT, 1);
        set32(&mut space_info, DISPATCH_SPACE_MAPPING_CAPACITY, 1);
        set64(&mut space_info, DISPATCH_SPACE_MAPPINGS_POINTER, addr(&row));
        set64(&mut row, 0, 0x4000);
        set64(&mut row, 8, 0x9000);
        set64(&mut row, 16, 1);
        set32(&mut row, 24, DISPATCH_PAGE_OWNER_AP_STACK);
        let mut result = PagingResult {
            physical_address: 0x9000,
            page_size: PAGE,
            leaf_entry: 0x9000 | 0x803,
            effective_flags: PAGING_RESULT_PRESENT
                | PAGING_RESULT_WRITABLE
                | PAGING_RESULT_NO_EXECUTE,
        };

        assert_eq!(
            unsafe {
                verify_unmap_page_state_from_evidence(
                    addr(&space_info), 0x4000, 0x9000,
                    DISPATCH_PAGE_OWNER_AP_STACK,
                    DISPATCH_PAGING_ERROR_NOT_PRESENT, &result,
                )
            },
            2
        );
        assert_eq!(
            unsafe {
                verify_unmap_page_state_from_evidence(
                    addr(&space_info), 0x4000, 0xA000,
                    DISPATCH_PAGE_OWNER_AP_STACK, STATUS_OK, &result,
                )
            },
            2
        );

        set32(&mut row, 24, DISPATCH_PAGE_OWNER_AP_CPU_LOCAL);
        assert_eq!(
            unsafe {
                verify_unmap_page_state_from_evidence(
                    addr(&space_info), 0x4000, 0x9000,
                    DISPATCH_PAGE_OWNER_AP_STACK, STATUS_OK, &result,
                )
            },
            2
        );
        set32(&mut row, 24, DISPATCH_PAGE_OWNER_AP_STACK);

        result.page_size = PAGE * 2;
        assert_eq!(
            unsafe {
                verify_unmap_page_state_from_evidence(
                    addr(&space_info), 0x4000, 0x9000,
                    DISPATCH_PAGE_OWNER_AP_STACK, STATUS_OK, &result,
                )
            },
            2
        );
        result.page_size = PAGE;
        result.effective_flags &= !PAGING_RESULT_NO_EXECUTE;
        assert_eq!(
            unsafe {
                verify_unmap_page_state_from_evidence(
                    addr(&space_info), 0x4000, 0x9000,
                    DISPATCH_PAGE_OWNER_AP_STACK, STATUS_OK, &result,
                )
            },
            2
        );
        result.effective_flags |= PAGING_RESULT_NO_EXECUTE | PAGING_RESULT_USER;
        assert_eq!(
            unsafe {
                verify_unmap_page_state_from_evidence(
                    addr(&space_info), 0x4000, 0x9000,
                    DISPATCH_PAGE_OWNER_AP_STACK, STATUS_OK, &result,
                )
            },
            2
        );
    }


    unsafe extern "sysv64" fn map_verify_callback_receives_expected(
        target: u64,
        virtual_address: u64,
        physical_address: u64,
        flags: u32,
        cookie: u64,
    ) -> u32 {
        u32::from(
            target != 0
                && virtual_address == 0xFFFF_C000_0000_1000
                && physical_address == 0xA000
                && flags == 5
                && cookie == 0xCAFE_BABE,
        )
    }

    unsafe extern "sysv64" fn map_verify_callback_conflict(
        _target: u64,
        _virtual_address: u64,
        _physical_address: u64,
        _flags: u32,
        _cookie: u64,
    ) -> u32 {
        2
    }


    unsafe extern "sysv64" fn map_verify_callback_ap_pages(
        target: u64,
        virtual_address: u64,
        physical_address: u64,
        flags: u32,
        cookie: u64,
    ) -> u32 {
        u32::from(
            target != 0
                && flags == DISPATCH_MAP_VERIFY_FLAGS
                && cookie == 0xCAFE_BABE
                && matches!(
                    (virtual_address, physical_address),
                    (0xFFFF_C000_0000_1000, 0xA000)
                        | (0xFFFF_C000_0000_2000, 0xC000)
                        | (0xFFFF_C000_0000_3000, 0xD000)
                ),
        )
    }


    #[test]
    fn dispatch_space_pair_extent_gate_accepts_only_complete_aligned_disjoint_records() {
        assert!(dispatch_space_pair_extents_valid(0x1000, 0x2000));
        assert!(!dispatch_space_pair_extents_valid(0, 0x2000));
        assert!(!dispatch_space_pair_extents_valid(0x1004, 0x2000));
        assert!(!dispatch_space_pair_extents_valid(0x1000, 0));
        assert!(!dispatch_space_pair_extents_valid(0x1000, 0x1008));
        assert!(!dispatch_space_pair_extents_valid(u64::MAX - 63, 0x2000));
        assert!(!dispatch_space_pair_extents_valid(0x1000, u64::MAX - 79));
    }

    #[test]
    fn map_completion_verifies_every_stack_and_cpu_local_page() {
        let mut fixture = DispatchFixture::good();
        fixture.prepare_map_completion();
        let adapter = addr(&fixture.adapter.0);
        let lifecycle = addr(&fixture.lifecycle.0);
        assert_eq!(unsafe { verify_map_completion_pages(adapter, lifecycle) }, 1);

        // A wrong owner on any exact page ledger key fails the whole commit proof.
        set32(&mut fixture.mapping_rows.0, 24 + 40, DISPATCH_PAGE_OWNER_AP_STACK);
        assert_eq!(unsafe { verify_map_completion_pages(adapter, lifecycle) }, 0);
        set32(&mut fixture.mapping_rows.0, 24 + 40, DISPATCH_PAGE_OWNER_AP_CPU_LOCAL);

        // A callback disagreement on one page also prevents DONE publication.
        set64(
            &mut fixture.map_adapter.0,
            dispatch_map_adapter::VERIFY_PAGE,
            map_verify_callback_conflict as usize as u64,
        );
        assert_eq!(unsafe { verify_map_completion_pages(adapter, lifecycle) }, 0);
    }

    #[test]
    fn map_completion_rejects_incomplete_journal_bad_virtual_extent_and_aliasing() {
        let mut fixture = DispatchFixture::good();
        fixture.prepare_map_completion();
        let adapter = addr(&fixture.adapter.0);
        let lifecycle = addr(&fixture.lifecycle.0);
        set64(&mut fixture.transaction.0, txn::CPU_LOCAL_LEDGERED, 1);
        assert_eq!(unsafe { verify_map_completion_pages(adapter, lifecycle) }, 0);

        set64(&mut fixture.transaction.0, txn::CPU_LOCAL_LEDGERED, 2);
        set64(&mut fixture.transaction.0, txn::STACK_VIRTUAL_BASE, u64::MAX - (PAGE - 1));
        assert_eq!(unsafe { verify_map_completion_pages(adapter, lifecycle) }, 0);

        set64(
            &mut fixture.transaction.0,
            txn::STACK_VIRTUAL_BASE,
            0xFFFF_C000_0000_1000,
        );
        set64(&mut fixture.space.0, DISPATCH_SPACE_MAPPINGS_POINTER, addr(&fixture.transaction.0));
        assert_eq!(unsafe { verify_map_completion_pages(adapter, lifecycle) }, 0);
    }

    #[test]
    fn map_verify_callback_receives_exact_target_virtual_physical_flags_and_cookie() {
        let mut fixture=DispatchFixture::good();
        let adapter=addr(&fixture.adapter.0);
        let target = addr(&fixture.paging_info.0);
        set64(&mut fixture.space_context.0, dispatch_space_context::TARGET_PAGING_INFO, target);
        set64(&mut fixture.map_adapter.0,
            dispatch_map_adapter::VERIFY_PAGE,
            map_verify_callback_receives_expected as usize as u64);
        assert_eq!(
            unsafe {
                invoke_map_verify_page(adapter, target, 0xFFFF_C000_0000_1000, 0xA000, 5)
            },
            1
        );
        set64(&mut fixture.map_adapter.0,
            dispatch_map_adapter::VERIFY_PAGE,
            map_verify_callback_conflict as usize as u64);
        assert_eq!(
            unsafe {
                invoke_map_verify_page(adapter, target, 0xFFFF_C000_0000_1000, 0xA000, 5)
            },
            2
        );
    }

    #[test]
    fn map_verify_callback_rejects_missing_context_callback_cookie_and_bad_extents() {
        let mut fixture=DispatchFixture::good();
        let adapter=addr(&fixture.adapter.0);
        set64(&mut fixture.map_adapter.0, dispatch_map_adapter::VERIFY_PAGE, 0);
        assert_eq!(unsafe { invoke_map_verify_page(adapter, 0x9000, 0x4000, 0xA000, 5) }, 2);
        set64(&mut fixture.map_adapter.0,
            dispatch_map_adapter::VERIFY_PAGE,
            map_verify_callback_receives_expected as usize as u64);
        set64(&mut fixture.map_adapter.0, dispatch_map_adapter::COOKIE, 0);
        assert_eq!(unsafe { invoke_map_verify_page(adapter, 0x9000, 0x4000, 0xA000, 5) }, 2);
        set64(&mut fixture.map_adapter.0, dispatch_map_adapter::COOKIE, 0xCAFE_BABE);
        assert_eq!(unsafe { invoke_map_verify_page(adapter, 0, 0x4000, 0xA000, 5) }, 2);
        assert_eq!(unsafe { invoke_map_verify_page(adapter, 0x9000, 0x4000, 0xA000, 1) }, 2);
    }

    #[test]
    fn launch_state_proof_invokes_the_exact_adapter_callback_and_arguments() {
        let mut fixture = DispatchFixture::good();
        let lifecycle = addr(&fixture.lifecycle.0);
        let adapter = addr(&fixture.adapter.0);
        set64(
            &mut fixture.adapter.0,
            dispatch_adapter::LAUNCH_STATE_VALIDATE,
            launch_proof_accept_expected as usize as u64,
        );
        set64(
            &mut fixture.adapter.0,
            dispatch_adapter::LAUNCH_COOKIE,
            0xCAFE_BABE,
        );
        assert_eq!(unsafe { invoke_launch_state_proof(lifecycle, adapter) }, 1);

        set64(
            &mut fixture.adapter.0,
            dispatch_adapter::LAUNCH_STATE_VALIDATE,
            launch_proof_reject as usize as u64,
        );
        assert_eq!(unsafe { invoke_launch_state_proof(lifecycle, adapter) }, 0);
    }

    #[test]
    fn launch_state_proof_rejects_missing_cookie_pointer_and_invalid_records() {
        let mut fixture = DispatchFixture::good();
        let lifecycle = addr(&fixture.lifecycle.0);
        let adapter = addr(&fixture.adapter.0);
        set64(
            &mut fixture.adapter.0,
            dispatch_adapter::LAUNCH_STATE_VALIDATE,
            launch_proof_accept_expected as usize as u64,
        );
        set64(&mut fixture.adapter.0, dispatch_adapter::LAUNCH_COOKIE, 0);
        assert_eq!(unsafe { invoke_launch_state_proof(lifecycle, adapter) }, 0);
        set64(&mut fixture.adapter.0, dispatch_adapter::LAUNCH_COOKIE, 0xCAFE_BABE);
        set64(&mut fixture.adapter.0, dispatch_adapter::LAUNCH_STATE_VALIDATE, 0);
        assert_eq!(unsafe { invoke_launch_state_proof(lifecycle, adapter) }, 0);
        set64(
            &mut fixture.adapter.0,
            dispatch_adapter::LAUNCH_STATE_VALIDATE,
            launch_proof_accept_expected as usize as u64,
        );
        assert_eq!(unsafe { invoke_launch_state_proof(17, adapter) }, 0);
    }

    #[test]
    fn retiring_root_inventory_requires_one_exact_descriptor_and_space_identity() {
        let mut fixture = DispatchFixture::good();
        assert_eq!(
            unsafe {
                verify_retiring_root_inventory(
                    addr(&fixture.lifecycle.0),
                    addr(&fixture.adapter.0),
                )
            },
            1
        );

        set32(&mut fixture.root_set.0, dispatch_root_set::FLAGS, 1);
        assert_eq!(
            unsafe {
                verify_retiring_root_inventory(
                    addr(&fixture.lifecycle.0),
                    addr(&fixture.adapter.0),
                )
            },
            0
        );
        set32(&mut fixture.root_set.0, dispatch_root_set::FLAGS, DISPATCH_ROOT_SET_FLAGS_REQUIRED);

        set32(&mut fixture.root_set.0, dispatch_root_set::COUNT, 2);
        set32(&mut fixture.root_set.0, dispatch_root_set::CAPACITY, 2);
        set64(&mut fixture.root_descriptors.0, 48 + dispatch_root_descriptor::PAGING_INFO, addr(&fixture.paging_info.0));
        set32(&mut fixture.root_descriptors.0, 48 + dispatch_root_descriptor::FLAGS, DISPATCH_ROOT_FLAGS_RETIRING);
        assert_eq!(
            unsafe {
                verify_retiring_root_inventory(
                    addr(&fixture.lifecycle.0),
                    addr(&fixture.adapter.0),
                )
            },
            0
        );
        set32(&mut fixture.root_set.0, dispatch_root_set::COUNT, 1);
        set32(&mut fixture.root_set.0, dispatch_root_set::CAPACITY, 1);

        set32(&mut fixture.space.0, dispatch_space_info::FLAGS, DISPATCH_SPACE_FLAGS_RETIRING & !1);
        assert_eq!(
            unsafe {
                verify_retiring_root_inventory(
                    addr(&fixture.lifecycle.0),
                    addr(&fixture.adapter.0),
                )
            },
            0
        );
    }

    #[test]
    fn retiring_root_inventory_rejects_mismatched_target_and_descriptor_flags() {
        let mut fixture = DispatchFixture::good();
        set64(&mut fixture.space_context.0, dispatch_space_context::TARGET_PAGING_INFO, addr(&fixture.paging_info.0) + 8);
        assert_eq!(
            unsafe {
                verify_retiring_root_inventory(
                    addr(&fixture.lifecycle.0),
                    addr(&fixture.adapter.0),
                )
            },
            0
        );
        set64(&mut fixture.space_context.0, dispatch_space_context::TARGET_PAGING_INFO, addr(&fixture.paging_info.0));
        set32(&mut fixture.root_descriptors.0, dispatch_root_descriptor::FLAGS, 1 | 4);
        assert_eq!(
            unsafe {
                verify_retiring_root_inventory(
                    addr(&fixture.lifecycle.0),
                    addr(&fixture.adapter.0),
                )
            },
            0
        );
    }





    #[test]
    fn finalize_dispatch_outcome_accepts_only_destroyed_space_and_absent_root() {
        assert_eq!(
            finalize_dispatch_outcome(DISPATCH_TEARDOWN_ACTION_COMPLETE, 1, 1),
            CALLBACK_ALREADY
        );
        assert_eq!(
            finalize_dispatch_outcome(DISPATCH_TEARDOWN_ACTION_RETRY, 0, 0),
            CALLBACK_RETRY
        );
        assert_eq!(
            finalize_dispatch_outcome(DISPATCH_TEARDOWN_ACTION_FATAL, 1, 1),
            CALLBACK_FATAL
        );
        assert_eq!(
            finalize_dispatch_outcome(DISPATCH_TEARDOWN_ACTION_COMPLETE, 0, 1),
            CALLBACK_FATAL
        );
        assert_eq!(
            finalize_dispatch_outcome(DISPATCH_TEARDOWN_ACTION_COMPLETE, 1, 0),
            CALLBACK_FATAL
        );
    }

    #[test]
    fn teardown_status_classifier_maps_complete_retry_and_fatal_states() {
        assert_eq!(
            classify_teardown_status(DISPATCH_TEARDOWN_STATUS_COMPLETE),
            DISPATCH_TEARDOWN_ACTION_COMPLETE
        );
        for status in [
            DISPATCH_TEARDOWN_STATUS_IN_PROGRESS,
            DISPATCH_TEARDOWN_STATUS_LOCKED,
            DISPATCH_TEARDOWN_STATUS_UNMAP,
            DISPATCH_TEARDOWN_STATUS_LEAKED,
            DISPATCH_TEARDOWN_STATUS_FINALIZE,
        ] {
            assert_eq!(classify_teardown_status(status), DISPATCH_TEARDOWN_ACTION_RETRY);
        }
        for status in [
            DISPATCH_TEARDOWN_STATUS_INVALID,
            DISPATCH_TEARDOWN_STATUS_STATE,
            DISPATCH_TEARDOWN_STATUS_RESIDUAL,
            DISPATCH_TEARDOWN_STATUS_OVERFLOW,
            DISPATCH_TEARDOWN_STATUS_METADATA,
            DISPATCH_TEARDOWN_STATUS_UNSUPPORTED,
            u32::MAX,
        ] {
            assert_eq!(classify_teardown_status(status), DISPATCH_TEARDOWN_ACTION_FATAL);
        }
    }






    #[test]
    fn retire_dispatch_outcome_preserves_done_already_retry_and_fatal_paths() {
        assert_eq!(
            retire_dispatch_outcome(false, STATUS_OK, 1, STATUS_OK, 1, 1),
            CALLBACK_DONE
        );
        assert_eq!(
            retire_dispatch_outcome(true, STATUS_OK, 1, STATUS_OK, 1, 1),
            CALLBACK_ALREADY
        );
        assert_eq!(
            retire_dispatch_outcome(
                false,
                DISPATCH_ROOT_RETIRE_STATUS_LOCKED,
                0,
                STATUS_STATE,
                0,
                0,
            ),
            CALLBACK_RETRY
        );
        assert_eq!(
            retire_dispatch_outcome(false, STATUS_OK, 0, STATUS_STATE, 0, 0),
            CALLBACK_RETRY
        );
        assert_eq!(
            retire_dispatch_outcome(false, 7, 0, STATUS_STATE, 0, 0),
            CALLBACK_FATAL
        );
        assert_eq!(
            retire_dispatch_outcome(false, STATUS_OK, 1, STATUS_STATE, 0, 1),
            CALLBACK_FATAL
        );
        assert_eq!(
            retire_dispatch_outcome(false, STATUS_OK, 1, STATUS_OK, 0, 1),
            CALLBACK_FATAL
        );
        assert_eq!(
            retire_dispatch_outcome(false, STATUS_OK, 1, STATUS_OK, 1, 0),
            CALLBACK_FATAL
        );
    }

    #[test]
    fn root_retire_failure_classifier_retries_only_locked_state() {
        assert_eq!(
            classify_root_retire_failure(DISPATCH_ROOT_RETIRE_STATUS_LOCKED),
            DISPATCH_ROOT_RETIRE_ACTION_RETRY
        );
        for status in [0, 1, 2, 4, 5, 6, 7, 8, 9, 10, 11, u32::MAX] {
            assert_eq!(
                classify_root_retire_failure(status),
                DISPATCH_ROOT_RETIRE_ACTION_FATAL
            );
        }
    }

    #[test]
    fn allocate_dispatch_reconciles_ready_owner_exactness_and_empty_state() {
        let ready = classify_allocate_dispatch_result(
            RECORD_READY, 1, DISPATCH_RESOURCE_ACTION_COMPLETE, 0, true, true,
        );
        assert_eq!(ready as u32, CALLBACK_ALREADY);
        assert_eq!((ready >> 32) as u32, 0);

        let owner_mismatch = classify_allocate_dispatch_result(
            RECORD_READY, 0, DISPATCH_RESOURCE_ACTION_COMPLETE, 0, true, true,
        );
        assert_eq!(owner_mismatch as u32, CALLBACK_FATAL);
        assert_eq!((owner_mismatch >> 32) as u32, STATUS_INVALID);

        let allocated = classify_allocate_dispatch_result(
            RECORD_EMPTY, 0, DISPATCH_RESOURCE_ACTION_COMPLETE, 0, true, true,
        );
        assert_eq!(allocated as u32, CALLBACK_DONE);

        let no_space = classify_allocate_dispatch_result(
            RECORD_EMPTY, 0, DISPATCH_RESOURCE_ACTION_RETRY, 5, true, true,
        );
        assert_eq!(no_space as u32, CALLBACK_RETRY);
        assert_eq!((no_space >> 32) as u32, 5);

        let malformed = classify_allocate_dispatch_result(
            9, 0, DISPATCH_RESOURCE_ACTION_FATAL, 17, true, true,
        );
        assert_eq!(malformed as u32, CALLBACK_FATAL);
        assert_eq!((malformed >> 32) as u32, STATUS_INVALID);
    }

    #[test]
    fn allocate_dispatch_preserves_lock_retry_and_unlock_failure() {
        let busy = classify_allocate_dispatch_result(
            RECORD_EMPTY, 0, DISPATCH_RESOURCE_ACTION_COMPLETE, 0, false, true,
        );
        assert_eq!(busy as u32, CALLBACK_RETRY);
        assert_eq!((busy >> 32) as u32, STATUS_LOCK);

        let unlock_failed = classify_allocate_dispatch_result(
            RECORD_EMPTY, 0, DISPATCH_RESOURCE_ACTION_COMPLETE, 0, true, false,
        );
        assert_eq!(unlock_failed as u32, CALLBACK_FATAL);
        assert_eq!((unlock_failed >> 32) as u32, STATUS_LOCK);
    }

    #[test]
    fn unmap_transition_outcome_maps_done_already_retry_and_fatal_to_callback_states() {
        let done = unmap_callback_result(DISPATCH_UNMAP_ACTION_DONE, 0);
        assert_eq!(done as u32, CALLBACK_DONE);
        assert_eq!((done >> 32) as u32, 0);

        let already = unmap_callback_result(DISPATCH_UNMAP_ACTION_ALREADY, 19);
        assert_eq!(already as u32, CALLBACK_ALREADY);
        assert_eq!((already >> 32) as u32, 0);

        let retry = unmap_callback_result(DISPATCH_UNMAP_ACTION_RETRY, 23);
        assert_eq!(retry as u32, CALLBACK_RETRY);
        assert_eq!((retry >> 32) as u32, 23);

        let fatal = unmap_callback_result(DISPATCH_UNMAP_ACTION_FATAL, 0);
        assert_eq!(fatal as u32, CALLBACK_FATAL);
        assert_eq!((fatal >> 32) as u32, STATUS_STATE);
    }

    #[test]
    fn packed_resource_callback_result_preserves_outcome_and_diagnostic_registers() {
        let packed = packed_resource_callback_result(CALLBACK_RETRY, STATUS_LOCK);
        assert_eq!(packed as u32, CALLBACK_RETRY);
        assert_eq!((packed >> 32) as u32, STATUS_LOCK);
    }

    #[test]
    fn locked_resource_callback_result_distinguishes_lock_bind_and_initialize_outcomes() {
        let lock_busy = classify_locked_resource_callback_result(
            DISPATCH_RESOURCE_ACTION_COMPLETE,
            0,
            false,
            true,
        );
        assert_eq!(lock_busy as u32, CALLBACK_RETRY);
        assert_eq!((lock_busy >> 32) as u32, STATUS_LOCK);

        let bind_ok = classify_locked_resource_callback_result(
            DISPATCH_RESOURCE_ACTION_COMPLETE,
            1,
            true,
            true,
        );
        assert_eq!(bind_ok as u32, CALLBACK_DONE);
        assert_eq!((bind_ok >> 32) as u32, 0);

        let bind_failed = classify_locked_resource_callback_result(
            DISPATCH_RESOURCE_ACTION_FATAL,
            17,
            true,
            true,
        );
        assert_eq!(bind_failed as u32, CALLBACK_FATAL);
        assert_eq!((bind_failed >> 32) as u32, 17);

        let initialize_retry = classify_locked_resource_callback_result(
            DISPATCH_RESOURCE_ACTION_RETRY,
            5,
            true,
            true,
        );
        assert_eq!(initialize_retry as u32, CALLBACK_RETRY);
        assert_eq!((initialize_retry >> 32) as u32, 5);

        let unlock_failed = classify_locked_resource_callback_result(
            DISPATCH_RESOURCE_ACTION_COMPLETE,
            1,
            true,
            false,
        );
        assert_eq!(unlock_failed as u32, CALLBACK_FATAL);
        assert_eq!((unlock_failed >> 32) as u32, STATUS_LOCK);
    }

    #[test]
    fn map_dispatch_callback_result_preserves_verify_uncertain_retry_and_fatal_outcomes() {
        let verified = map_dispatch_callback_result(TXN_ACTION_VERIFY, true, 0);
        assert_eq!(verified as u32, CALLBACK_ALREADY);
        assert_eq!((verified >> 32) as u32, 0);

        let failed_verify = map_dispatch_callback_result(TXN_ACTION_VERIFY, false, 0);
        assert_eq!(failed_verify as u32, CALLBACK_FATAL);
        assert_eq!((failed_verify >> 32) as u32, STATUS_INVALID);

        let uncertain = map_dispatch_callback_result(TXN_ACTION_UNCERTAIN, false, 27);
        assert_eq!(uncertain as u32, CALLBACK_UNCERTAIN);
        assert_eq!((uncertain >> 32) as u32, 27);

        let uncertain_default = map_dispatch_callback_result(TXN_ACTION_UNCERTAIN, false, 0);
        assert_eq!((uncertain_default >> 32) as u32, STATUS_MAP_UNCERTAIN);

        let retry = map_dispatch_callback_result(TXN_ACTION_RETRY, false, 31);
        assert_eq!(retry as u32, CALLBACK_RETRY);
        assert_eq!((retry >> 32) as u32, 31);

        let fatal = map_dispatch_callback_result(TXN_ACTION_FATAL, false, 0);
        assert_eq!(fatal as u32, CALLBACK_FATAL);
        assert_eq!((fatal >> 32) as u32, STATUS_INVALID);
    }

    #[test]
    fn dispatcher_callback_abi_keeps_outcome_and_diagnostic_in_separate_register_words() {
        let pair = callback_registers(CALLBACK_RETRY, STATUS_LOCK);
        assert_eq!(pair.outcome as u32, CALLBACK_RETRY);
        assert_eq!(pair.diagnostic as u32, STATUS_LOCK);
        assert_eq!(core::mem::size_of::<ApLifecycleDispatchCallbackRegisters>(), 16);

        let packed = callback_registers_from_packed(
            (u64::from(STATUS_MAP_UNCERTAIN) << 32) | u64::from(CALLBACK_UNCERTAIN),
        );
        assert_eq!(packed.outcome as u32, CALLBACK_UNCERTAIN);
        assert_eq!(packed.diagnostic as u32, STATUS_MAP_UNCERTAIN);
    }

    #[test]
    fn dispatcher_simple_operation_results_preserve_retry_and_failure_diagnostics() {
        let done = callback_registers_from_simple_status(CALLBACK_DONE);
        assert_eq!(done.outcome as u32, CALLBACK_DONE);
        assert_eq!(done.diagnostic as u32, 0);

        let already = callback_registers_from_simple_status(CALLBACK_ALREADY);
        assert_eq!(already.outcome as u32, CALLBACK_ALREADY);
        assert_eq!(already.diagnostic as u32, 0);

        let retry = callback_registers_from_simple_status(CALLBACK_RETRY);
        assert_eq!(retry.outcome as u32, CALLBACK_RETRY);
        assert_eq!(retry.diagnostic as u32, STATUS_LOCK);

        let fatal = callback_registers_from_simple_status(CALLBACK_FATAL);
        assert_eq!(fatal.outcome as u32, CALLBACK_FATAL);
        assert_eq!(fatal.diagnostic as u32, STATUS_INVALID);
    }

    #[test]
    fn map_dispatch_action_routes_every_durable_state_to_one_entry_point() {
        assert_eq!(select_map_dispatch_action(TXN_EMPTY), DISPATCH_MAP_ACTION_INITIAL);
        assert_eq!(select_map_dispatch_action(TXN_PREPARED), DISPATCH_MAP_ACTION_INITIAL);
        assert_eq!(
            select_map_dispatch_action(TXN_MAPPING_STACK),
            DISPATCH_MAP_ACTION_MAPPING_RECOVERY
        );
        assert_eq!(
            select_map_dispatch_action(TXN_MAPPING_CPU_LOCAL),
            DISPATCH_MAP_ACTION_MAPPING_RECOVERY
        );
        assert_eq!(
            select_map_dispatch_action(TXN_MAPPING_RECOVERY),
            DISPATCH_MAP_ACTION_MAPPING_RECOVERY
        );
        assert_eq!(
            select_map_dispatch_action(TXN_COMMITTED_UNLEDGERED),
            DISPATCH_MAP_ACTION_LEDGER_RECOVERY
        );
        assert_eq!(
            select_map_dispatch_action(TXN_LEDGER_PARTIAL),
            DISPATCH_MAP_ACTION_LEDGER_RECOVERY
        );
        assert_eq!(
            select_map_dispatch_action(TXN_ROLLBACK_REQUIRED),
            DISPATCH_MAP_ACTION_ROLLBACK
        );
        assert_eq!(select_map_dispatch_action(TXN_LEDGERED), DISPATCH_MAP_ACTION_VERIFY);
    }

    #[test]
    fn map_dispatch_action_rejects_unknown_transaction_states() {
        for state in [9, 10, u32::MAX] {
            assert_eq!(select_map_dispatch_action(state), DISPATCH_MAP_ACTION_FATAL);
        }
    }

    #[test]
    fn map_transaction_result_classifier_routes_every_durable_state() {
        assert_eq!(classify_map_transaction_result_state(TXN_LEDGERED), TXN_ACTION_VERIFY);
        assert_eq!(classify_map_transaction_result_state(TXN_MAPPING_RECOVERY), TXN_ACTION_UNCERTAIN);
        for state in [
            TXN_PREPARED,
            TXN_COMMITTED_UNLEDGERED,
            TXN_LEDGER_PARTIAL,
            TXN_ROLLBACK_REQUIRED,
        ] {
            assert_eq!(classify_map_transaction_result_state(state), TXN_ACTION_RETRY);
        }
        for state in [
            TXN_EMPTY,
            TXN_MAPPING_STACK,
            TXN_MAPPING_CPU_LOCAL,
            u32::MAX,
        ] {
            assert_eq!(classify_map_transaction_result_state(state), TXN_ACTION_FATAL);
        }
    }

    #[test]
    fn resource_operation_status_classifier_preserves_allocate_and_initialize_retries() {
        assert_eq!(
            classify_resource_operation_status(DISPATCH_RESOURCE_STATUS_OK, 1),
            DISPATCH_RESOURCE_ACTION_COMPLETE
        );
        assert_eq!(
            classify_resource_operation_status(DISPATCH_RESOURCE_STATUS_LOCK, 1),
            DISPATCH_RESOURCE_ACTION_RETRY
        );
        assert_eq!(
            classify_resource_operation_status(DISPATCH_RESOURCE_STATUS_NO_SPACE, 1),
            DISPATCH_RESOURCE_ACTION_RETRY
        );
        assert_eq!(
            classify_resource_operation_status(DISPATCH_RESOURCE_STATUS_NO_SPACE, 0),
            DISPATCH_RESOURCE_ACTION_FATAL
        );
        for status in [1, 2, 4, 6, 7, 8, u32::MAX] {
            assert_eq!(
                classify_resource_operation_status(status, 1),
                DISPATCH_RESOURCE_ACTION_FATAL
            );
            assert_eq!(
                classify_resource_operation_status(status, 0),
                DISPATCH_RESOURCE_ACTION_FATAL
            );
        }
    }

    #[test]
    fn bind_result_classifier_accepts_only_the_success_sentinel() {
        assert_eq!(classify_bind_result(1), DISPATCH_RESOURCE_ACTION_COMPLETE);
        for result in [0, 2, 3, u32::MAX] {
            assert_eq!(classify_bind_result(result), DISPATCH_RESOURCE_ACTION_FATAL);
        }
    }

    #[test]
    fn dispatcher_lock_policy_requires_interrupts_disabled_and_tracks_ownership() {
        assert!(dispatch_interrupts_disabled(0));
        assert!(dispatch_interrupts_disabled(1 << 8));
        assert!(!dispatch_interrupts_disabled(1 << 9));
        assert!(!dispatch_interrupts_disabled((1 << 9) | (1 << 2)));
        assert!(!dispatch_lock_flag_is_set(0));
        assert!(dispatch_lock_flag_is_set(1));
        assert!(dispatch_lock_flag_is_set(u64::MAX));
    }

    #[test]
    fn allocated_resource_fields_accepts_matching_ready_record_and_disjoint_extents() {
        assert!(allocated_resource_fields_valid(
            RECORD_READY, 7, 7, 42, 42, 4, 4, 2, 2,
            0x1000, 0x20_0000, 0x30_0000,
        ));
    }

    #[test]
    fn allocated_resource_fields_rejects_identity_size_overlap_and_overflow() {
        let valid = (
            RECORD_READY, 7, 7, 42, 42, 4, 4, 2, 2,
            0x1000, 0x20_0000, 0x30_0000,
        );
        assert!(!allocated_resource_fields_valid(
            RECORD_EMPTY, valid.1, valid.2, valid.3, valid.4, valid.5, valid.6,
            valid.7, valid.8, valid.9, valid.10, valid.11,
        ));
        assert!(!allocated_resource_fields_valid(
            valid.0, 8, valid.2, valid.3, valid.4, valid.5, valid.6,
            valid.7, valid.8, valid.9, valid.10, valid.11,
        ));
        assert!(!allocated_resource_fields_valid(
            valid.0, valid.1, valid.2, 41, valid.4, valid.5, valid.6,
            valid.7, valid.8, valid.9, valid.10, valid.11,
        ));
        assert!(!allocated_resource_fields_valid(
            valid.0, valid.1, valid.2, valid.3, valid.4, 5, valid.6,
            valid.7, valid.8, valid.9, valid.10, valid.11,
        ));
        assert!(!allocated_resource_fields_valid(
            valid.0, valid.1, valid.2, valid.3, valid.4, valid.5, valid.6,
            valid.7, valid.8, valid.9, valid.10, 0x20_1000,
        ));
        assert!(!allocated_resource_fields_valid(
            valid.0, valid.1, valid.2, valid.3, valid.4, u64::MAX, u64::MAX,
            valid.7, valid.8, valid.9, valid.10, valid.11,
        ));
    }

    #[test]
    fn destroyed_space_state_accepts_only_exact_terminal_record() {
        assert!(destroyed_space_state_valid(SPACE_FLAG_DESTROYED, 0, 0, 0));
        assert!(!destroyed_space_state_valid(SPACE_FLAG_DESTROYED | SPACE_FLAG_VALID, 0, 0, 0));
        assert!(!destroyed_space_state_valid(SPACE_FLAG_DESTROYED, PAGE, 0, 0));
        assert!(!destroyed_space_state_valid(SPACE_FLAG_DESTROYED, 0, 1, 0));
        assert!(!destroyed_space_state_valid(SPACE_FLAG_DESTROYED, 0, 0, 1));
        assert!(!destroyed_space_state_valid(SPACE_FLAG_VALID, 0, 0, 0));
    }


    #[test]
    fn release_dispatch_outcome_preserves_done_already_retry_and_fatal_paths() {
        assert_eq!(
            release_dispatch_outcome(
                RELEASE_EXTENT_OWNED,
                1,
                RELEASE_EXTENT_CONFLICT,
                1,
            ),
            CALLBACK_DONE
        );
        assert_eq!(
            release_dispatch_outcome(
                RELEASE_EXTENT_FREE,
                0,
                RELEASE_EXTENT_FREE,
                1,
            ),
            CALLBACK_ALREADY
        );
        assert_eq!(
            release_dispatch_outcome(
                RELEASE_EXTENT_OWNED,
                0,
                RELEASE_EXTENT_FREE,
                1,
            ),
            CALLBACK_ALREADY
        );
        assert_eq!(
            release_dispatch_outcome(
                RELEASE_EXTENT_OWNED,
                0,
                RELEASE_EXTENT_OWNED,
                1,
            ),
            CALLBACK_RETRY
        );
        assert_eq!(
            release_dispatch_outcome(
                RELEASE_EXTENT_OWNED,
                0,
                RELEASE_EXTENT_CONFLICT,
                1,
            ),
            CALLBACK_FATAL
        );
        assert_eq!(
            release_dispatch_outcome(
                RELEASE_EXTENT_CONFLICT,
                0,
                RELEASE_EXTENT_FREE,
                1,
            ),
            CALLBACK_FATAL
        );
        assert_eq!(
            release_dispatch_outcome(
                RELEASE_EXTENT_FREE,
                0,
                RELEASE_EXTENT_FREE,
                0,
            ),
            CALLBACK_FATAL
        );
    }

    #[test]
    fn release_extent_derivation_accepts_exact_stack_and_cpu_local_records() {
        assert_eq!(
            derive_dispatch_release_extent(
                0x1000,
                0x20_0000,
                16,
                DISPATCH_PAGE_OWNER_AP_STACK,
            ),
            Some(DispatchReleaseExtent {
                allocator: 0x1000,
                base: 0x20_0000,
                pages: 16,
                end: 0x21_0000,
            })
        );
        assert_eq!(
            derive_dispatch_release_extent(
                0x3000,
                0x30_0000,
                5,
                DISPATCH_PAGE_OWNER_AP_CPU_LOCAL,
            ),
            Some(DispatchReleaseExtent {
                allocator: 0x3000,
                base: 0x30_0000,
                pages: 5,
                end: 0x30_5000,
            })
        );
    }

    #[test]
    fn release_extent_derivation_rejects_bad_owner_alignment_limits_and_overflow() {
        for (allocator, base, pages, owner) in [
            (0, 0x20_0000, 1, DISPATCH_PAGE_OWNER_AP_STACK),
            (0x1001, 0x20_0000, 1, DISPATCH_PAGE_OWNER_AP_STACK),
            (0x1000, 0, 1, DISPATCH_PAGE_OWNER_AP_STACK),
            (0x1000, 0x20_0001, 1, DISPATCH_PAGE_OWNER_AP_STACK),
            (0x1000, 0x20_0000, 0, DISPATCH_PAGE_OWNER_AP_STACK),
            (0x1000, 0x20_0000, DISPATCH_MAX_STACK_PAGES + 1, DISPATCH_PAGE_OWNER_AP_STACK),
            (0x1000, 0x20_0000, MAX_CPU_LOCAL_PAGES + 1, DISPATCH_PAGE_OWNER_AP_CPU_LOCAL),
            (0x1000, u64::MAX - PAGE + 1, 1, DISPATCH_PAGE_OWNER_AP_STACK),
            (0x1000, 0x20_0000, 1, 0),
        ] {
            assert_eq!(derive_dispatch_release_extent(allocator, base, pages, owner), None);
        }
    }

    #[test]
    fn release_ap_extent_validation_accepts_stack_and_cpu_local_ranges() {
        assert!(release_ap_extent_is_valid(
            0x1000, 0x20_0000, 4, DISPATCH_PAGE_OWNER_AP_STACK,
        ));
        assert!(release_ap_extent_is_valid(
            0x1000, 0x30_0000, 2, DISPATCH_PAGE_OWNER_AP_CPU_LOCAL,
        ));
    }

    #[test]
    fn release_ap_extent_validation_rejects_bad_allocator_owner_and_overflow() {
        assert!(!release_ap_extent_is_valid(0, 0x20_0000, 4, DISPATCH_PAGE_OWNER_AP_STACK));
        assert!(!release_ap_extent_is_valid(0x1000, 0x20_0001, 4, DISPATCH_PAGE_OWNER_AP_STACK));
        assert!(!release_ap_extent_is_valid(0x1000, 0x20_0000, 0, DISPATCH_PAGE_OWNER_AP_STACK));
        assert!(!release_ap_extent_is_valid(0x1000, 0x20_0000, 4, 99));
        assert!(!release_ap_extent_is_valid(
            0x1000, u64::MAX - PAGE + 1, 2, DISPATCH_PAGE_OWNER_AP_STACK,
        ));
    }

    #[test]
    fn release_extent_decision_preserves_pre_release_owner_precedence() {
        assert_eq!(release_extent_decision(0, 0, 0), RELEASE_EXTENT_OWNED);
        assert_eq!(release_extent_decision(0, 17, 0), RELEASE_EXTENT_OWNED);
        assert_eq!(release_extent_decision(8, 0, 0), RELEASE_EXTENT_FREE);
        assert_eq!(release_extent_decision(8, 9, 0), RELEASE_EXTENT_CONFLICT);
        assert_eq!(release_extent_decision(0, 0, 7), RELEASE_EXTENT_CONFLICT);
    }

    #[test]
    fn release_extent_decision_preserves_post_release_free_precedence() {
        assert_eq!(release_extent_decision(0, 0, 1), RELEASE_EXTENT_FREE);
        assert_eq!(release_extent_decision(11, 0, 1), RELEASE_EXTENT_FREE);
        assert_eq!(release_extent_decision(0, 13, 1), RELEASE_EXTENT_OWNED);
        assert_eq!(release_extent_decision(11, 13, 1), RELEASE_EXTENT_CONFLICT);
        assert_eq!(release_extent_decision(0, 0, 2), RELEASE_EXTENT_CONFLICT);
    }

    #[test]
    fn root_absence_check_accepts_inventory_without_target_root() {
        let mut fixture = DispatchFixture::good();
        let mut roots = [0u64; 12];
        let mut active_paging = [0u64; 8];
        let mut other_paging = [0u64; 8];
        let lifecycle = addr(&fixture.lifecycle.0);
        let adapter = addr(&fixture.adapter.0);

        set32(&mut fixture.root_set.0, dispatch_root_set::FLAGS, DISPATCH_ROOT_SET_FLAGS_REQUIRED);
        set32(&mut fixture.root_set.0, dispatch_root_set::COUNT, 2);
        set32(&mut fixture.root_set.0, dispatch_root_set::CAPACITY, 2);
        set64(&mut fixture.root_set.0, dispatch_root_set::ROOTS_POINTER, addr(&roots));
        set64(&mut active_paging, dispatch_paging_info::ROOT_PHYSICAL, 0x1000);
        set64(&mut other_paging, dispatch_paging_info::ROOT_PHYSICAL, 0x2000);
        set64(&mut roots, dispatch_root_descriptor::PAGING_INFO, addr(&active_paging));
        set64(&mut roots, 48, addr(&other_paging));

        assert_eq!(
            unsafe { verify_root_absent_from_inventory(lifecycle, adapter) },
            1
        );
        set64(&mut other_paging, dispatch_paging_info::ROOT_PHYSICAL, 0x9000);
        assert_eq!(
            unsafe { verify_root_absent_from_inventory(lifecycle, adapter) },
            0
        );
    }

    #[test]
    fn root_absence_check_rejects_bad_header_storage_and_descriptor_pointers() {
        let mut fixture = DispatchFixture::good();
        let mut roots = [0u64; 6];
        let mut paging = [0u64; 8];
        let lifecycle = addr(&fixture.lifecycle.0);
        let adapter = addr(&fixture.adapter.0);
        set32(&mut fixture.root_set.0, dispatch_root_set::FLAGS, DISPATCH_ROOT_SET_FLAGS_REQUIRED);
        set32(&mut fixture.root_set.0, dispatch_root_set::COUNT, 1);
        set32(&mut fixture.root_set.0, dispatch_root_set::CAPACITY, 1);
        set64(&mut fixture.root_set.0, dispatch_root_set::ROOTS_POINTER, addr(&roots));
        set64(&mut roots, dispatch_root_descriptor::PAGING_INFO, addr(&paging));
        set64(&mut paging, dispatch_paging_info::ROOT_PHYSICAL, 0x1000);
        assert_eq!(
            unsafe { verify_root_absent_from_inventory(lifecycle, adapter) },
            1
        );

        set32(&mut fixture.root_set.0, dispatch_root_set::FLAGS, 0);
        assert_eq!(unsafe { verify_root_absent_from_inventory(lifecycle, adapter) }, 0);
        set32(&mut fixture.root_set.0, dispatch_root_set::FLAGS, DISPATCH_ROOT_SET_FLAGS_REQUIRED);
        set64(&mut fixture.root_set.0, dispatch_root_set::ROOTS_POINTER, adapter);
        assert_eq!(unsafe { verify_root_absent_from_inventory(lifecycle, adapter) }, 0);
        set64(&mut fixture.root_set.0, dispatch_root_set::ROOTS_POINTER, addr(&roots));
        set64(&mut roots, dispatch_root_descriptor::PAGING_INFO, 0);
        assert_eq!(unsafe { verify_root_absent_from_inventory(lifecycle, adapter) }, 0);
    }

    #[test]
    fn lifecycle_dispatch_adapter_preflight_accepts_exact_callback_bundle() {
        let fixture = DispatchFixture::good();
        assert_eq!(fixture.validate(), STATUS_OK);
    }


    #[test]
    fn lifecycle_dispatch_adapter_requires_creation_or_quiesced_context_mode() {
        let mut fixture = DispatchFixture::good();
        assert_eq!(fixture.validate(), STATUS_OK);
        set32(&mut fixture.context.0, DISPATCH_CONTEXT_FLAGS, DISPATCH_CONTEXT_VALID_QUIESCED);
        assert_eq!(fixture.validate(), STATUS_INVALID);

        set32(&mut fixture.lifecycle.0, life::STATE, LIFE_RETIRE_ROOT);
        set32(&mut fixture.lifecycle.0, life::PENDING_OPERATION, LIFE_RETIRE_ROOT);
        assert_eq!(
            fixture.validate_operation(LIFE_RETIRE_ROOT, 0),
            STATUS_OK
        );
        set32(&mut fixture.context.0, DISPATCH_CONTEXT_FLAGS, DISPATCH_CONTEXT_VALID);
        assert_eq!(
            fixture.validate_operation(LIFE_RETIRE_ROOT, 0),
            STATUS_INVALID
        );
        set32(&mut fixture.context.0, DISPATCH_CONTEXT_FLAGS, DISPATCH_CONTEXT_VALID_QUIESCED);
        set32(&mut fixture.context.0, DISPATCH_CONTEXT_RESERVED, 1);
        assert_eq!(
            fixture.validate_operation(LIFE_RETIRE_ROOT, 0),
            STATUS_INVALID
        );
    }

    #[test]
    fn lifecycle_dispatch_adapter_preflight_rejects_cookie_phase_apic_and_child_mismatches() {
        let mut fixture = DispatchFixture::good();
        set64(&mut fixture.context.0, DISPATCH_CONTEXT_COOKIE, 0x5555);
        assert_eq!(fixture.validate(), STATUS_INVALID);
        set64(&mut fixture.context.0, DISPATCH_CONTEXT_COOKIE, addr(&fixture.adapter.0));

        set64(&mut fixture.context.0, DISPATCH_CONTEXT_CALLBACK, 0x7777);
        assert_eq!(fixture.validate(), STATUS_INVALID);
        set64(&mut fixture.context.0, DISPATCH_CONTEXT_CALLBACK, 0x1234_5678);

        set32(&mut fixture.lifecycle.0, life::STATE, LIFE_MAP);
        assert_eq!(fixture.validate(), STATUS_STATE);
        set32(&mut fixture.lifecycle.0, life::STATE, LIFE_ALLOCATE);

        set32(&mut fixture.apic_info.0, 0, DISPATCH_APIC_FLAGS_REQUIRED | (1 << 7));
        assert_eq!(fixture.validate(), STATUS_INVALID);
        set32(&mut fixture.apic_info.0, 0, DISPATCH_APIC_FLAGS_REQUIRED);
        set32(&mut fixture.apic_info.0, 16, 7);
        assert_eq!(fixture.validate(), STATUS_INVALID);
        set32(&mut fixture.apic_info.0, 16, 3);

        set64(&mut fixture.map_adapter.0, dispatch_map_adapter::UNMAP_CONTEXT, 0x4444);
        assert_eq!(fixture.validate(), STATUS_INVALID);
        set64(&mut fixture.map_adapter.0, dispatch_map_adapter::UNMAP_CONTEXT, addr(&fixture.unmap_context.0));

        set32(&mut fixture.teardown_context.0, dispatch_teardown_context::PAGE_BUDGET, 257);
        assert_eq!(fixture.validate(), STATUS_INVALID);
        set32(&mut fixture.teardown_context.0, dispatch_teardown_context::PAGE_BUDGET, 256);

        set64(&mut fixture.finalize_context.0, dispatch_finalize_context::ROOT_PHYSICAL, 0xA000);
        assert_eq!(fixture.validate(), STATUS_INVALID);
    }


    #[test]
    fn callback_context_snapshot_accepts_exact_context_and_rejects_each_mutation() {
        let mut world = World::new();
        let context = addr(&world.context);
        let callback = get64(&world.context, CONTEXT_STEP_CALLBACK);
        let cookie = get64(&world.context, CONTEXT_COOKIE);
        let flags = get32(&world.context, CONTEXT_FLAGS);
        let reserved = get32(&world.context, CONTEXT_RESERVED);
        assert_eq!(
            unsafe { verify_step_context_snapshot(context, callback, cookie, flags, reserved) },
            STATUS_OK
        );

        set64(&mut world.context, CONTEXT_STEP_CALLBACK, callback + 8);
        assert_eq!(
            unsafe { verify_step_context_snapshot(context, callback, cookie, flags, reserved) },
            STATUS_CONTEXT
        );
        set64(&mut world.context, CONTEXT_STEP_CALLBACK, callback);
        set64(&mut world.context, CONTEXT_COOKIE, cookie + 8);
        assert_eq!(
            unsafe { verify_step_context_snapshot(context, callback, cookie, flags, reserved) },
            STATUS_CONTEXT
        );
        set64(&mut world.context, CONTEXT_COOKIE, cookie);
        set32(&mut world.context, CONTEXT_FLAGS, flags ^ 1);
        assert_eq!(
            unsafe { verify_step_context_snapshot(context, callback, cookie, flags, reserved) },
            STATUS_CONTEXT
        );
        set32(&mut world.context, CONTEXT_FLAGS, flags);
        set32(&mut world.context, CONTEXT_RESERVED, 1);
        assert_eq!(
            unsafe { verify_step_context_snapshot(context, callback, cookie, flags, reserved) },
            STATUS_CONTEXT
        );
        assert_eq!(
            unsafe { verify_step_context_snapshot(17, callback, cookie, flags, reserved) },
            STATUS_INVALID
        );
    }

    #[test]
    fn lifecycle_journal_snapshot_captures_exact_fields_and_detects_mutation() {
        let mut world = World::new();
        set32(&mut world.context, CONTEXT_FLAGS, LIFE_FLAG_VALID);
        assert_eq!(world.begin(), STATUS_OK);
        let mut snapshot = LifecycleJournalSnapshot::default();
        let life = addr(&world.lifecycle);
        let snapshot_address = &mut snapshot as *mut LifecycleJournalSnapshot as u64;
        assert_eq!(
            unsafe { capture_step_journal(life, snapshot_address) },
            STATUS_OK
        );
        assert_eq!(
            unsafe { verify_step_journal(life, snapshot_address) },
            STATUS_OK
        );
        assert_eq!(snapshot.completed_mask, 0);
        assert_eq!(snapshot.flags, LIFE_FLAG_VALID);
        assert_eq!(snapshot.apic_id, 3);
        assert_eq!(snapshot.launch_generation, 9);
        assert_eq!(snapshot.root_physical, ROOT);
        assert_eq!(snapshot.stack_page_count, 2);
        assert_eq!(snapshot.cpu_local_page_count, 2);

        set32(&mut world.lifecycle, life::LAST_ERROR, 17);
        assert_eq!(
            unsafe { verify_step_journal(life, snapshot_address) },
            STATUS_STATE
        );
        assert_eq!(
            unsafe { capture_step_journal(life, snapshot_address) },
            STATUS_OK
        );
        assert_eq!(
            unsafe { verify_step_journal(life, snapshot_address) },
            STATUS_OK
        );
        set64(&mut world.lifecycle, life::ROOT_PHYSICAL, ROOT + PAGE);
        assert_eq!(
            unsafe { verify_step_journal(life, snapshot_address) },
            STATUS_STATE
        );
    }

    #[test]
    fn lifecycle_journal_snapshot_rejects_overlap_misalignment_and_overflow() {
        let world = World::new();
        let life = addr(&world.lifecycle);
        assert_eq!(
            unsafe { capture_step_journal(life, life) },
            STATUS_STATE
        );
        assert_eq!(
            unsafe { verify_step_journal(life, life) },
            STATUS_STATE
        );
        assert_eq!(unsafe { capture_step_journal(17, 32) }, STATUS_INVALID);
        assert_eq!(unsafe { verify_step_journal(17, 32) }, STATUS_INVALID);
        assert_eq!(
            unsafe { capture_step_journal(life, u64::MAX - 7) },
            STATUS_INVALID
        );
    }



    fn prepare_ledgered_transaction(world: &mut World) {
        let rec = addr(&world.record);
        let space = addr(&world.space);
        set32(&mut world.txn, txn::STATE, TXN_LEDGERED);
        set32(&mut world.txn, txn::FLAGS, TXN_FLAG_VALID);
        set64(&mut world.txn, txn::RESOURCE_RECORD, rec);
        set64(&mut world.txn, txn::SPACE_INFO, space);
        set64(&mut world.txn, txn::GENERATION, 9);
        set64(&mut world.txn, txn::STACK_PAGE_COUNT, 2);
        set64(&mut world.txn, txn::CPU_LOCAL_PAGE_COUNT, 2);
        set64(&mut world.txn, txn::STACK_MAPPED, 2);
        set64(&mut world.txn, txn::CPU_LOCAL_MAPPED, 2);
        set64(&mut world.txn, txn::STACK_LEDGERED, 2);
        set64(&mut world.txn, txn::CPU_LOCAL_LEDGERED, 2);
    }

    #[test]
    fn lifecycle_success_postconditions_cover_allocate_map_bind_init_and_teardown() {
        let mut world = World::new();
        set32(&mut world.context, CONTEXT_FLAGS, LIFE_FLAG_VALID);
        assert_eq!(world.begin(), STATUS_OK);
        let args = (
            addr(&world.lifecycle), addr(&world.record), addr(&world.request),
            addr(&world.txn), addr(&world.space),
        );
        set32(&mut world.record, record::STATE, RECORD_READY);
        set64(&mut world.record, record::STACK_PAGE_COUNT, get64(&world.lifecycle, life::STACK_PAGE_COUNT));
        set64(&mut world.record, record::CPU_LOCAL_PAGE_COUNT, get64(&world.lifecycle, life::CPU_LOCAL_PAGE_COUNT));
        set64(&mut world.record, record::ALLOCATOR_GENERATION, 9);
        set64(&mut world.record, record::STACK_BASE, 0x8000);
        set64(&mut world.record, record::CPU_LOCAL_BASE, 0x9000);
        assert_eq!(
            unsafe {
                verify_step_success_postconditions(
                    args.0, args.1, args.2, args.3, args.4, LIFE_ALLOCATE,
                )
            },
            STATUS_OK
        );
        set64(&mut world.record, record::STACK_BASE, 0);
        assert_eq!(
            unsafe {
                verify_step_success_postconditions(
                    args.0, args.1, args.2, args.3, args.4, LIFE_ALLOCATE,
                )
            },
            STATUS_STATE
        );
        set64(&mut world.record, record::STACK_BASE, 0x8000);

        set32(&mut world.lifecycle, life::STATE, LIFE_MAP);
        set32(&mut world.lifecycle, life::PENDING_OPERATION, LIFE_MAP);
        prepare_ledgered_transaction(&mut world);
        assert_eq!(
            unsafe {
                verify_step_success_postconditions(
                    args.0, args.1, args.2, args.3, args.4, LIFE_MAP,
                )
            },
            STATUS_OK
        );
        set64(&mut world.txn, txn::CPU_LOCAL_LEDGERED, 1);
        assert_eq!(
            unsafe {
                verify_step_success_postconditions(
                    args.0, args.1, args.2, args.3, args.4, LIFE_MAP,
                )
            },
            STATUS_STATE
        );
        set64(&mut world.txn, txn::CPU_LOCAL_LEDGERED, 2);

        for operation in [LIFE_BIND, LIFE_INITIALIZE] {
            set32(&mut world.lifecycle, life::STATE, operation);
            set32(&mut world.lifecycle, life::PENDING_OPERATION, operation);
            assert_eq!(
                unsafe {
                    verify_step_success_postconditions(
                        args.0, args.1, args.2, args.3, args.4, operation,
                    )
                },
                STATUS_OK
            );
        }
        set32(&mut world.record, record::STATE, RECORD_EMPTY);
        assert_eq!(
            unsafe {
                verify_step_success_postconditions(
                    args.0, args.1, args.2, args.3, args.4, LIFE_INITIALIZE,
                )
            },
            STATUS_STATE
        );
    }

    #[test]
    fn lifecycle_success_postconditions_require_retiring_and_finalized_roots() {
        let mut world = World::new();
        world.make_ready();
        assert_eq!(world.teardown(), STATUS_OK);
        prepare_ledgered_transaction(&mut world);
        let args = (
            addr(&world.lifecycle), addr(&world.record), addr(&world.request),
            addr(&world.txn), addr(&world.space),
        );
        assert_eq!(
            unsafe {
                verify_step_success_postconditions(
                    args.0, args.1, args.2, args.3, args.4, LIFE_RETIRE_ROOT,
                )
            },
            STATUS_STATE
        );
        set32(&mut world.space, SPACE_FLAGS, SPACE_FLAG_VALID | SPACE_FLAG_RETIRING);
        set64(&mut world.txn, txn::STACK_LEDGERED, 1);
        assert_eq!(
            unsafe {
                verify_step_success_postconditions(
                    args.0, args.1, args.2, args.3, args.4, LIFE_RETIRE_ROOT,
                )
            },
            STATUS_STATE
        );
        set64(&mut world.txn, txn::STACK_LEDGERED, 2);
        assert_eq!(
            unsafe {
                verify_step_success_postconditions(
                    args.0, args.1, args.2, args.3, args.4, LIFE_RETIRE_ROOT,
                )
            },
            STATUS_OK
        );

        set32(&mut world.lifecycle, life::STATE, LIFE_FINALIZE_ROOT);
        set32(&mut world.lifecycle, life::PENDING_OPERATION, LIFE_FINALIZE_ROOT);
        set32(&mut world.space, SPACE_FLAGS, SPACE_FLAG_DESTROYED);
        set64(&mut world.space, SPACE_ROOT_PHYSICAL, 0);
        set32(&mut world.space, SPACE_MAPPING_COUNT, 0);
        set32(&mut world.space, SPACE_TABLE_RELEASE_FAILURES, 0);
        assert_eq!(
            unsafe {
                verify_step_success_postconditions(
                    args.0, args.1, args.2, args.3, args.4, LIFE_FINALIZE_ROOT,
                )
            },
            STATUS_OK
        );
        set32(&mut world.space, SPACE_TABLE_RELEASE_FAILURES, 1);
        assert_eq!(
            unsafe {
                verify_step_success_postconditions(
                    args.0, args.1, args.2, args.3, args.4, LIFE_FINALIZE_ROOT,
                )
            },
            STATUS_STATE
        );
    }

    #[test]
    fn lifecycle_post_callback_identity_accepts_live_and_destroyed_root_states() {
        let mut world = World::new();
        set32(&mut world.context, CONTEXT_FLAGS, LIFE_FLAG_VALID);
        assert_eq!(world.begin(), STATUS_OK);
        let life = addr(&world.lifecycle);
        let rec = addr(&world.record);
        let req = addr(&world.request);
        let txn_address = addr(&world.txn);
        let space = addr(&world.space);

        assert_eq!(
            unsafe {
                verify_step_post_identity(
                    life, rec, req, txn_address, space, LIFE_ALLOCATE,
                )
            },
            STATUS_OK
        );

        set32(&mut world.txn, txn::STATE, TXN_LEDGERED);
        set32(&mut world.txn, txn::FLAGS, TXN_FLAG_VALID);
        set64(&mut world.txn, txn::GENERATION, 9);
        set64(&mut world.txn, txn::RESOURCE_RECORD, rec);
        set64(&mut world.txn, txn::SPACE_INFO, space);
        assert_eq!(
            unsafe {
                verify_step_post_identity(
                    life, rec, req, txn_address, space, LIFE_MAP,
                )
            },
            STATUS_STATE
        );

        set32(&mut world.lifecycle, life::STATE, LIFE_MAP);
        set32(&mut world.lifecycle, life::PENDING_OPERATION, LIFE_MAP);
        assert_eq!(
            unsafe {
                verify_step_post_identity(
                    life, rec, req, txn_address, space, LIFE_MAP,
                )
            },
            STATUS_OK
        );

        set32(&mut world.space, SPACE_FLAGS, SPACE_FLAG_DESTROYED);
        set64(&mut world.space, SPACE_ROOT_PHYSICAL, 0);
        set32(&mut world.space, SPACE_MAPPING_COUNT, 0);
        set32(&mut world.space, SPACE_TABLE_RELEASE_FAILURES, 0);
        set32(&mut world.lifecycle, life::STATE, LIFE_FINALIZE_ROOT);
        set32(&mut world.lifecycle, life::PENDING_OPERATION, LIFE_FINALIZE_ROOT);
        assert_eq!(
            unsafe {
                verify_step_post_identity(
                    life, rec, req, txn_address, space, LIFE_FINALIZE_ROOT,
                )
            },
            STATUS_OK
        );
    }

    #[test]
    fn lifecycle_post_callback_identity_rejects_pointer_launch_apic_and_root_mutation() {
        let mut world = World::new();
        set32(&mut world.context, CONTEXT_FLAGS, LIFE_FLAG_VALID);
        assert_eq!(world.begin(), STATUS_OK);
        let life = addr(&world.lifecycle);
        let rec = addr(&world.record);
        let req = addr(&world.request);
        let txn_address = addr(&world.txn);
        let space = addr(&world.space);
        assert_eq!(
            unsafe {
                verify_step_post_identity(life, rec, req, txn_address, space, LIFE_ALLOCATE)
            },
            STATUS_OK
        );

        set64(&mut world.lifecycle, life::REQUEST, rec);
        assert_eq!(
            unsafe {
                verify_step_post_identity(life, rec, req, txn_address, space, LIFE_ALLOCATE)
            },
            STATUS_STATE
        );
        set64(&mut world.lifecycle, life::REQUEST, req);
        set64(&mut world.request, request::LAUNCH_GENERATION, 10);
        assert_eq!(
            unsafe {
                verify_step_post_identity(life, rec, req, txn_address, space, LIFE_ALLOCATE)
            },
            STATUS_STATE
        );
        set64(&mut world.request, request::LAUNCH_GENERATION, 9);
        set32(&mut world.record, record::APIC_ID, 7);
        assert_eq!(
            unsafe {
                verify_step_post_identity(life, rec, req, txn_address, space, LIFE_ALLOCATE)
            },
            STATUS_STATE
        );
        set32(&mut world.record, record::APIC_ID, 3);
        set64(&mut world.space, SPACE_ROOT_PHYSICAL, ROOT + PAGE);
        assert_eq!(
            unsafe {
                verify_step_post_identity(life, rec, req, txn_address, space, LIFE_ALLOCATE)
            },
            STATUS_STATE
        );
        assert_eq!(
            unsafe {
                verify_step_post_identity(life, rec, req, txn_address + 1, space, LIFE_ALLOCATE)
            },
            STATUS_STATE
        );
    }

    #[test]
    fn callback_result_policy_preserves_success_retry_uncertain_and_fatal_states() {
        let mut success = World::new();
        assert_eq!(success.begin(), STATUS_OK);
        let lifecycle = addr(&success.lifecycle);
        assert_eq!(unsafe { apply_callback_result(lifecycle, CALLBACK_DONE, 0) }, STATUS_OK);
        assert_eq!(unsafe { apply_callback_result(lifecycle, CALLBACK_ALREADY, 0) }, STATUS_OK);
        assert_eq!(get32(&success.lifecycle, life::STATE), LIFE_ALLOCATE);
        assert_eq!(get64(&success.lifecycle, life::GENERATION), 1);

        let mut retry = World::new();
        assert_eq!(retry.begin(), STATUS_OK);
        assert_eq!(
            unsafe { apply_callback_result(addr(&retry.lifecycle), CALLBACK_RETRY, 19) },
            STATUS_RETRY
        );
        assert_eq!(get32(&retry.lifecycle, life::STATE), LIFE_ALLOCATE);
        assert_eq!(get32(&retry.lifecycle, life::LAST_STATUS), CALLBACK_RETRY);
        assert_eq!(get32(&retry.lifecycle, life::LAST_ERROR), 19);
        assert_eq!(get64(&retry.lifecycle, life::GENERATION), 1);

        let mut uncertain = World::new();
        assert_eq!(uncertain.begin(), STATUS_OK);
        assert_eq!(
            unsafe { apply_callback_result(addr(&uncertain.lifecycle), CALLBACK_UNCERTAIN, 23) },
            STATUS_UNCERTAIN
        );
        assert_eq!(get32(&uncertain.lifecycle, life::STATE), LIFE_ALLOCATE);
        assert_eq!(get32(&uncertain.lifecycle, life::LAST_STATUS), CALLBACK_UNCERTAIN);
        assert_eq!(get32(&uncertain.lifecycle, life::LAST_ERROR), 23);

        let mut fatal = World::new();
        assert_eq!(fatal.begin(), STATUS_OK);
        assert_eq!(
            unsafe { apply_callback_result(addr(&fatal.lifecycle), CALLBACK_FATAL, 31) },
            STATUS_FATAL
        );
        assert_eq!(get32(&fatal.lifecycle, life::STATE), LIFE_FAILED);
        assert_eq!(get32(&fatal.lifecycle, life::LAST_STATUS), CALLBACK_FATAL);
        assert_eq!(get32(&fatal.lifecycle, life::LAST_ERROR), 31);

        let mut malformed = World::new();
        assert_eq!(malformed.begin(), STATUS_OK);
        assert_eq!(
            unsafe { apply_callback_result(addr(&malformed.lifecycle), u32::MAX, 37) },
            STATUS_FATAL
        );
        assert_eq!(get32(&malformed.lifecycle, life::STATE), LIFE_FAILED);
        assert_eq!(get32(&malformed.lifecycle, life::LAST_ERROR), 37);
    }

    #[test]
    fn callback_success_with_error_is_fatal_and_bad_record_is_rejected() {
        let mut world = World::new();
        assert_eq!(world.begin(), STATUS_OK);
        assert_eq!(
            unsafe { apply_callback_result(addr(&world.lifecycle), CALLBACK_DONE, 5) },
            STATUS_FATAL
        );
        assert_eq!(get32(&world.lifecycle, life::STATE), LIFE_FAILED);
        assert_eq!(get32(&world.lifecycle, life::LAST_STATUS), CALLBACK_FATAL);
        assert_eq!(get32(&world.lifecycle, life::LAST_ERROR), 5);
        assert_eq!(unsafe { apply_callback_result(17, CALLBACK_DONE, 0) }, STATUS_INVALID);
    }

    #[test]
    fn lifecycle_space_cursor_gate_checks_live_root_and_reverse_unmap_indices() {
        let mut world = World::new();
        set32(&mut world.context, CONTEXT_FLAGS, LIFE_FLAG_VALID);
        assert_eq!(world.begin(), STATUS_OK);
        let life = addr(&world.lifecycle);
        let rec = addr(&world.record);
        let space = addr(&world.space);

        assert_eq!(
            unsafe { validate_step_space_cursor(life, rec, space, LIFE_ALLOCATE, 0) },
            STATUS_OK
        );
        set64(&mut world.lifecycle, life::PENDING_INDEX, 1);
        assert_eq!(
            unsafe { validate_step_space_cursor(life, rec, space, LIFE_ALLOCATE, 1) },
            STATUS_STATE
        );
        set64(&mut world.lifecycle, life::PENDING_INDEX, 0);
        set32(&mut world.record, record::APIC_ID, 9);
        assert_eq!(
            unsafe { validate_step_space_cursor(life, rec, space, LIFE_ALLOCATE, 0) },
            STATUS_STATE
        );

        let mut teardown = World::new();
        teardown.make_ready();
        assert_eq!(teardown.teardown(), STATUS_OK);
        let life = addr(&teardown.lifecycle);
        let rec = addr(&teardown.record);
        let space = addr(&teardown.space);
        assert_eq!(
            unsafe { validate_step_space_cursor(life, rec, space, LIFE_RETIRE_ROOT, 0) },
            STATUS_OK
        );
        assert_eq!(teardown.advance(LIFE_RETIRE_ROOT, 0), STATUS_OK);
        assert_eq!(
            unsafe {
                validate_step_space_cursor(
                    life, rec, space, LIFE_UNMAP_CPU_LOCAL, 1,
                )
            },
            STATUS_OK
        );
        assert_eq!(teardown.advance(LIFE_UNMAP_CPU_LOCAL, 1), STATUS_OK);
        assert_eq!(
            unsafe {
                validate_step_space_cursor(
                    life, rec, space, LIFE_UNMAP_CPU_LOCAL, 0,
                )
            },
            STATUS_OK
        );
        assert_eq!(teardown.advance(LIFE_UNMAP_CPU_LOCAL, 0), STATUS_OK);
        assert_eq!(
            unsafe {
                validate_step_space_cursor(life, rec, space, LIFE_UNMAP_STACK, 1)
            },
            STATUS_OK
        );
        assert_eq!(teardown.advance(LIFE_UNMAP_STACK, 1), STATUS_OK);
        assert_eq!(
            unsafe {
                validate_step_space_cursor(life, rec, space, LIFE_UNMAP_STACK, 0)
            },
            STATUS_OK
        );
        assert_eq!(teardown.advance(LIFE_UNMAP_STACK, 0), STATUS_OK);
        assert_eq!(
            unsafe {
                validate_step_space_cursor(life, rec, space, LIFE_FINALIZE_ROOT, 0)
            },
            STATUS_OK
        );
        assert_eq!(teardown.advance(LIFE_FINALIZE_ROOT, 0), STATUS_OK);
        set32(&mut teardown.space, SPACE_FLAGS, SPACE_FLAG_DESTROYED);
        set64(&mut teardown.space, SPACE_ROOT_PHYSICAL, 0);
        set32(&mut teardown.space, SPACE_MAPPING_COUNT, 0);
        set32(&mut teardown.space, SPACE_TABLE_RELEASE_FAILURES, 0);
        assert_eq!(
            unsafe {
                validate_step_space_cursor(life, rec, space, LIFE_RELEASE_CPU_LOCAL, 0)
            },
            STATUS_OK
        );
    }

    #[test]
    fn lifecycle_space_cursor_gate_rejects_destroyed_root_and_wrong_unmap_cursor() {
        let mut world = World::new();
        world.make_ready();
        assert_eq!(world.teardown(), STATUS_OK);
        assert_eq!(world.advance(LIFE_RETIRE_ROOT, 0), STATUS_OK);
        let life = addr(&world.lifecycle);
        let rec = addr(&world.record);
        let space = addr(&world.space);
        assert_eq!(
            unsafe { validate_step_space_cursor(life, rec, space, LIFE_UNMAP_CPU_LOCAL, 0) },
            STATUS_STATE
        );
        assert_eq!(
            unsafe { validate_step_space_cursor(life, rec, space, LIFE_UNMAP_CPU_LOCAL, 1) },
            STATUS_OK
        );

        set32(&mut world.space, SPACE_FLAGS, SPACE_FLAG_DESTROYED);
        set64(&mut world.space, SPACE_ROOT_PHYSICAL, 0);
        assert_eq!(
            unsafe { validate_step_space_cursor(life, rec, space, LIFE_UNMAP_CPU_LOCAL, 1) },
            STATUS_STATE
        );
    }

    #[test]
    fn lifecycle_map_journal_gate_accepts_empty_partial_rollback_and_ledgered_states() {
        let mut world = World::new();
        set32(&mut world.context, CONTEXT_FLAGS, LIFE_FLAG_VALID);
        assert_eq!(world.begin(), STATUS_OK);
        let life = addr(&world.lifecycle);
        let rec = addr(&world.record);
        let req = addr(&world.request);
        let txn_address = addr(&world.txn);
        let space = addr(&world.space);
        assert_eq!(
            unsafe { validate_step_map_transaction(life, rec, req, txn_address, space, LIFE_ALLOCATE) },
            STATUS_OK
        );
        assert_eq!(world.advance(LIFE_ALLOCATE, 0), STATUS_OK);

        set32(&mut world.txn, txn::STATE, 1);
        set32(&mut world.txn, txn::FLAGS, TXN_FLAG_VALID);
        set64(&mut world.txn, txn::RESOURCE_RECORD, rec);
        set64(&mut world.txn, txn::SPACE_INFO, space);
        set64(&mut world.txn, txn::GENERATION, 9);
        set64(&mut world.txn, txn::STACK_PAGE_COUNT, 2);
        set64(&mut world.txn, txn::CPU_LOCAL_PAGE_COUNT, 2);
        set64(&mut world.txn, txn::STACK_MAPPED, 1);
        set64(&mut world.txn, txn::STACK_LEDGERED, 0);
        set64(&mut world.txn, txn::CPU_LOCAL_MAPPED, 0);
        set64(&mut world.txn, txn::CPU_LOCAL_LEDGERED, 0);
        assert_eq!(
            unsafe { validate_step_map_transaction(life, rec, req, txn_address, space, LIFE_MAP) },
            STATUS_OK
        );

        set32(&mut world.txn, txn::STATE, TXN_ROLLBACK_REQUIRED);
        set64(&mut world.txn, txn::STACK_LEDGERED, 1);
        set32(&mut world.txn, txn::ERRORS + 4, 27);
        assert_eq!(
            unsafe { validate_step_map_transaction(life, rec, req, txn_address, space, LIFE_MAP) },
            STATUS_OK
        );

        set32(&mut world.txn, txn::STATE, TXN_LEDGERED);
        set64(&mut world.txn, txn::STACK_MAPPED, 2);
        set64(&mut world.txn, txn::STACK_LEDGERED, 2);
        set64(&mut world.txn, txn::CPU_LOCAL_MAPPED, 2);
        set64(&mut world.txn, txn::CPU_LOCAL_LEDGERED, 2);
        set64(&mut world.txn, (txn::ERRORS + 4), 0);
        assert_eq!(
            unsafe { validate_step_map_transaction(life, rec, req, txn_address, space, LIFE_MAP) },
            STATUS_OK
        );

        assert_eq!(world.advance(LIFE_MAP, 0), STATUS_OK);
        assert_eq!(
            unsafe { validate_step_map_transaction(life, rec, req, txn_address, space, LIFE_BIND) },
            STATUS_OK
        );
    }

    #[test]
    fn lifecycle_map_journal_gate_rejects_extent_identity_and_pointer_corruption() {
        let mut world = World::new();
        set32(&mut world.context, CONTEXT_FLAGS, LIFE_FLAG_VALID);
        assert_eq!(world.begin(), STATUS_OK);
        let life = addr(&world.lifecycle);
        let rec = addr(&world.record);
        let req = addr(&world.request);
        let txn_address = addr(&world.txn);
        let space = addr(&world.space);

        assert_eq!(
            unsafe { validate_step_map_transaction(life, rec, req, txn_address, space, LIFE_ALLOCATE) },
            STATUS_OK
        );
        set64(&mut world.lifecycle, life::LAUNCH_GENERATION, 10);
        assert_eq!(
            unsafe { validate_step_map_transaction(life, rec, req, txn_address, space, LIFE_ALLOCATE) },
            STATUS_STATE
        );
        set64(&mut world.lifecycle, life::LAUNCH_GENERATION, 9);
        set64(&mut world.lifecycle, life::REQUEST, rec);
        assert_eq!(
            unsafe { validate_step_map_transaction(life, rec, req, txn_address, space, LIFE_ALLOCATE) },
            STATUS_STATE
        );
        set64(&mut world.lifecycle, life::REQUEST, req);
        assert_eq!(
            unsafe { validate_step_map_transaction(life, rec, req, req, space, LIFE_ALLOCATE) },
            STATUS_STATE
        );
        set32(&mut world.txn, txn::STATE, TXN_ROLLBACK_REQUIRED);
        set32(&mut world.txn, txn::FLAGS, TXN_FLAG_VALID);
        set64(&mut world.txn, txn::GENERATION, 9);
        set64(&mut world.txn, txn::RESOURCE_RECORD, rec);
        set64(&mut world.txn, txn::SPACE_INFO, space);
        set64(&mut world.txn, txn::STACK_PAGE_COUNT, 2);
        set64(&mut world.txn, txn::CPU_LOCAL_PAGE_COUNT, 2);
        set64(&mut world.txn, txn::STACK_MAPPED, 1);
        set64(&mut world.txn, txn::STACK_LEDGERED, 0);
        set64(&mut world.txn, (txn::ERRORS + 4), 1);
        assert_eq!(
            unsafe { validate_step_map_transaction(life, rec, req, txn_address, space, LIFE_MAP) },
            STATUS_STATE
        );
        assert_eq!(
            unsafe { validate_step_map_transaction(life, rec, req, txn_address, space, LIFE_BIND) },
            STATUS_STATE
        );
        assert_eq!(
            unsafe { validate_step_map_transaction(life, rec, req, txn_address + 1, space, LIFE_ALLOCATE) },
            STATUS_INVALID
        );
    }

    unsafe extern "sysv64" fn step_retry_callback(
        lifecycle: u64,
        context: u64,
        operation: u32,
        page_index: u64,
        cookie: u64,
    ) -> u32 {
        let valid = lifecycle != 0
            && context != 0
            && operation == LIFE_ALLOCATE
            && page_index == 0
            && cookie == 0x20;
        // EDX carries the optional callback error independently of EAX.
        unsafe {
            core::arch::asm!("xor edx, edx", options(nomem, nostack, preserves_flags));
        }
        if valid { CALLBACK_RETRY } else { CALLBACK_FATAL }
    }

    unsafe extern "sysv64" fn step_fatal_callback(
        _lifecycle: u64,
        _context: u64,
        _operation: u32,
        _page_index: u64,
        _cookie: u64,
    ) -> u32 {
        unsafe {
            core::arch::asm!("mov edx, 23", options(nomem, nostack));
        }
        CALLBACK_FATAL
    }

    unsafe extern "sysv64" fn step_allocate_callback(
        lifecycle: u64,
        _context: u64,
        operation: u32,
        page_index: u64,
        cookie: u64,
    ) -> u32 {
        if operation != LIFE_ALLOCATE || page_index != 0 || cookie != 0x20 {
            unsafe {
                core::arch::asm!("mov edx, 29", options(nomem, nostack));
            }
            return CALLBACK_FATAL;
        }
        // SAFETY: lifecycle_step validated the journal and the callback is
        // executing under the caller's stable-record contract.
        let record_address = unsafe { r64(lifecycle + life::RESOURCE_RECORD) };
        let stack_pages = unsafe { r64(lifecycle + life::STACK_PAGE_COUNT) };
        let local_pages = unsafe { r64(lifecycle + life::CPU_LOCAL_PAGE_COUNT) };
        unsafe {
            w32(record_address + record::STATE, RECORD_READY);
            w64(record_address + record::ALLOCATOR_GENERATION, 1);
            w64(record_address + record::STACK_BASE, 0x0040_0000);
            w64(record_address + record::STACK_PAGE_COUNT, stack_pages);
            w64(record_address + record::CPU_LOCAL_BASE, 0x0060_0000);
            w64(record_address + record::CPU_LOCAL_PAGE_COUNT, local_pages);
            core::arch::asm!("xor edx, edx", options(nomem, nostack, preserves_flags));
        }
        CALLBACK_DONE
    }

    #[test]
    fn lifecycle_step_retry_preserves_phase_and_records_callback_outcome() {
        let mut world = World::new();
        set32(&mut world.context, CONTEXT_FLAGS, LIFE_FLAG_VALID);
        assert_eq!(world.begin(), STATUS_OK);
        set64(
            &mut world.context,
            CONTEXT_STEP_CALLBACK,
            step_retry_callback as usize as u64,
        );
        let lifecycle = addr(&world.lifecycle);
        let context = addr(&world.context);
        assert_eq!(unsafe { lifecycle_step(lifecycle, context) }, STATUS_RETRY);
        assert_eq!(get32(&world.lifecycle, life::STATE), LIFE_ALLOCATE);
        assert_eq!(get32(&world.lifecycle, life::LAST_STATUS), CALLBACK_RETRY);
        assert_eq!(get32(&world.lifecycle, life::LAST_ERROR), 0);
        assert_eq!(get64(&world.lifecycle, life::GENERATION), 1);
    }

    #[test]
    fn lifecycle_step_success_verifies_record_then_advances_one_phase() {
        let mut world = World::new();
        set32(&mut world.context, CONTEXT_FLAGS, LIFE_FLAG_VALID);
        assert_eq!(world.begin(), STATUS_OK);
        set64(
            &mut world.context,
            CONTEXT_STEP_CALLBACK,
            step_allocate_callback as usize as u64,
        );
        let lifecycle = addr(&world.lifecycle);
        let context = addr(&world.context);
        assert_eq!(unsafe { lifecycle_step(lifecycle, context) }, STATUS_OK);
        assert_eq!(get32(&world.record, record::STATE), RECORD_READY);
        assert_eq!(get64(&world.record, record::STACK_PAGE_COUNT), 2);
        assert_eq!(get64(&world.record, record::CPU_LOCAL_PAGE_COUNT), 2);
        assert_eq!(get32(&world.lifecycle, life::STATE), LIFE_MAP);
        assert_eq!(get32(&world.lifecycle, life::COMPLETED_MASK), 1);
        assert_eq!(get32(&world.lifecycle, life::PENDING_OPERATION), LIFE_MAP);
        assert_eq!(get64(&world.lifecycle, life::GENERATION), 2);
    }

    #[test]
    fn lifecycle_step_fatal_callback_captures_edx_error_and_marks_failed() {
        let mut world = World::new();
        set32(&mut world.context, CONTEXT_FLAGS, LIFE_FLAG_VALID);
        assert_eq!(world.begin(), STATUS_OK);
        set64(
            &mut world.context,
            CONTEXT_STEP_CALLBACK,
            step_fatal_callback as usize as u64,
        );
        assert_eq!(
            unsafe { lifecycle_step(addr(&world.lifecycle), addr(&world.context)) },
            STATUS_FATAL
        );
        assert_eq!(get32(&world.lifecycle, life::STATE), LIFE_FAILED);
        assert_eq!(get32(&world.lifecycle, life::LAST_STATUS), CALLBACK_FATAL);
        assert_eq!(get32(&world.lifecycle, life::LAST_ERROR), 23);
    }

    #[test]
    fn lifecycle_step_entry_accepts_exact_creation_and_teardown_phases() {
        let mut world = World::new();
        set32(&mut world.context, CONTEXT_FLAGS, LIFE_FLAG_VALID);
        assert_eq!(world.begin(), STATUS_OK);
        assert_eq!(world.validate_step(), STATUS_OK);
        assert_eq!(world.advance(LIFE_ALLOCATE, 0), STATUS_OK);
        assert_eq!(world.validate_step(), STATUS_OK);
        assert_eq!(world.advance(LIFE_MAP, 0), STATUS_OK);
        assert_eq!(world.validate_step(), STATUS_OK);
        assert_eq!(world.advance(LIFE_BIND, 0), STATUS_OK);
        assert_eq!(world.validate_step(), STATUS_OK);
        assert_eq!(world.advance(LIFE_INITIALIZE, 0), STATUS_OK);
        assert_eq!(world.validate_step(), STATUS_STATE);

        let mut teardown = World::new();
        teardown.make_ready();
        assert_eq!(teardown.teardown(), STATUS_OK);
        assert_eq!(teardown.validate_step(), STATUS_OK);
    }

    #[test]
    fn lifecycle_step_entry_rejects_callback_context_aliases_with_control_records() {
        for offset in [
            life::RESOURCE_RECORD,
            life::REQUEST,
            life::MAP_TRANSACTION,
            life::SPACE_INFO,
        ] {
            let mut world = World::new();
            set32(&mut world.context, CONTEXT_FLAGS, LIFE_FLAG_VALID);
            assert_eq!(world.begin(), STATUS_OK);
            let context_address = addr(&world.context);
            set64(&mut world.lifecycle, offset, context_address);
            assert_eq!(world.validate_step(), STATUS_STATE);
        }
    }

    #[test]
    fn lifecycle_step_entry_rejects_context_mask_pending_and_generation_corruption() {
        let mut world = World::new();
        set32(&mut world.context, CONTEXT_FLAGS, LIFE_FLAG_VALID);
        assert_eq!(world.begin(), STATUS_OK);
        assert_eq!(world.validate_step(), STATUS_OK);

        set32(&mut world.context, CONTEXT_FLAGS, CONTEXT_VALID_QUIESCED);
        assert_eq!(world.validate_step(), STATUS_CONTEXT);
        set32(&mut world.context, CONTEXT_FLAGS, LIFE_FLAG_VALID);
        set32(&mut world.context, CONTEXT_RESERVED, 1);
        assert_eq!(world.validate_step(), STATUS_CONTEXT);
        set32(&mut world.context, CONTEXT_RESERVED, 0);
        set64(&mut world.context, CONTEXT_STEP_CALLBACK, 0);
        assert_eq!(world.validate_step(), STATUS_CONTEXT);
        set64(&mut world.context, CONTEXT_STEP_CALLBACK, 0x10);
        assert_eq!(unsafe { validate_step_entry(addr(&world.lifecycle), addr(&world.lifecycle)) }, STATUS_CONTEXT);

        set32(&mut world.lifecycle, life::COMPLETED_MASK, 1);
        assert_eq!(world.validate_step(), STATUS_STATE);
        set32(&mut world.lifecycle, life::COMPLETED_MASK, 0);
        set32(&mut world.lifecycle, life::PENDING_OPERATION, LIFE_MAP);
        assert_eq!(world.validate_step(), STATUS_STATE);
        set32(&mut world.lifecycle, life::PENDING_OPERATION, LIFE_ALLOCATE);
        set64(&mut world.lifecycle, life::GENERATION, u64::MAX - 31);
        assert_eq!(world.validate_step(), STATUS_GENERATION);
        assert_eq!(unsafe { validate_step_entry(17, 32) }, STATUS_INVALID);
    }

    #[test]
    fn advance_moves_creation_phases_and_commits_completion_bits() {
        let world = World::new();
        assert_eq!(world.begin(), STATUS_OK);
        assert_eq!(world.advance(LIFE_ALLOCATE, 0), STATUS_OK);
        assert_eq!(get32(&world.lifecycle, life::STATE), LIFE_MAP);
        assert_eq!(get32(&world.lifecycle, life::COMPLETED_MASK), 1);
        assert_eq!(get64(&world.lifecycle, life::GENERATION), 2);
        assert_eq!(world.advance(LIFE_MAP, 0), STATUS_OK);
        assert_eq!(get32(&world.lifecycle, life::STATE), LIFE_BIND);
        assert_eq!(get32(&world.lifecycle, life::COMPLETED_MASK), 3);
        assert_eq!(world.advance(LIFE_BIND, 0), STATUS_OK);
        assert_eq!(get32(&world.lifecycle, life::STATE), LIFE_INITIALIZE);
        assert_eq!(get32(&world.lifecycle, life::COMPLETED_MASK), 7);
        assert_eq!(world.advance(LIFE_INITIALIZE, 0), STATUS_OK);
        assert_eq!(get32(&world.lifecycle, life::STATE), LIFE_READY);
        assert_eq!(get32(&world.lifecycle, life::COMPLETED_MASK), 0x0F);
        assert_eq!(get32(&world.lifecycle, life::PENDING_OPERATION), 0);
        assert_eq!(get64(&world.lifecycle, life::GENERATION), 5);
    }

    #[test]
    fn advance_teardown_walks_page_indices_in_reverse_and_releases_last() {
        let mut world = World::new();
        world.make_ready();
        assert_eq!(world.teardown(), STATUS_OK);
        assert_eq!(world.advance(LIFE_RETIRE_ROOT, 0), STATUS_OK);
        assert_eq!(get32(&world.lifecycle, life::STATE), LIFE_UNMAP_CPU_LOCAL);
        assert_eq!(get64(&world.lifecycle, life::CPU_LOCAL_UNMAP_INDEX), 1);
        assert_eq!(world.advance(LIFE_UNMAP_CPU_LOCAL, 1), STATUS_OK);
        assert_eq!(get64(&world.lifecycle, life::PENDING_INDEX), 0);
        assert_eq!(get64(&world.lifecycle, life::GENERATION), 4);
        assert_eq!(world.advance(LIFE_UNMAP_CPU_LOCAL, 0), STATUS_OK);
        assert_eq!(get32(&world.lifecycle, life::STATE), LIFE_UNMAP_STACK);
        assert_eq!(get64(&world.lifecycle, life::STACK_UNMAP_INDEX), 1);
        assert_eq!(world.advance(LIFE_UNMAP_STACK, 1), STATUS_OK);
        assert_eq!(get64(&world.lifecycle, life::PENDING_INDEX), 0);
        assert_eq!(world.advance(LIFE_UNMAP_STACK, 0), STATUS_OK);
        assert_eq!(get32(&world.lifecycle, life::STATE), LIFE_FINALIZE_ROOT);
        assert_eq!(get32(&world.lifecycle, life::COMPLETED_MASK), 0x7F);
        assert_eq!(world.advance(LIFE_FINALIZE_ROOT, 0), STATUS_OK);
        assert_eq!(get32(&world.lifecycle, life::STATE), LIFE_RELEASE_CPU_LOCAL);
        assert_eq!(world.advance(LIFE_RELEASE_CPU_LOCAL, 0), STATUS_OK);
        assert_eq!(get32(&world.lifecycle, life::STATE), LIFE_RELEASE_STACK);
        assert_eq!(world.advance(LIFE_RELEASE_STACK, 0), STATUS_OK);
        assert_eq!(get32(&world.lifecycle, life::STATE), LIFE_COMPLETE);
        assert_eq!(get32(&world.lifecycle, life::COMPLETED_MASK), 0x3FF);
        assert_eq!(get32(&world.record, record::STATE), RECORD_RELEASED);
        assert_eq!(get64(&world.lifecycle, life::GENERATION), 10);
    }

    #[test]
    fn advance_rejects_phase_mask_index_and_generation_corruption() {
        let mut world = World::new();
        assert_eq!(world.begin(), STATUS_OK);
        assert_eq!(world.advance(LIFE_MAP, 0), STATUS_STATE);
        assert_eq!(get32(&world.lifecycle, life::STATE), LIFE_ALLOCATE);

        set32(&mut world.lifecycle, life::COMPLETED_MASK, 1);
        assert_eq!(world.advance(LIFE_ALLOCATE, 0), STATUS_STATE);
        set32(&mut world.lifecycle, life::COMPLETED_MASK, 0);
        set64(&mut world.lifecycle, life::GENERATION, u64::MAX - 31);
        assert_eq!(world.advance(LIFE_ALLOCATE, 0), STATUS_GENERATION);
        assert_eq!(get32(&world.lifecycle, life::STATE), LIFE_ALLOCATE);

        set64(&mut world.lifecycle, life::GENERATION, 1);
        set64(&mut world.lifecycle, life::PENDING_INDEX, 1);
        assert_eq!(world.advance(LIFE_ALLOCATE, 1), STATUS_STATE);
        assert_eq!(unsafe { advance(17, 32, LIFE_ALLOCATE, 0) }, STATUS_INVALID);
    }

    #[test]
    fn begin_initializes_allocate_state() {
        let world = World::new();
        assert_eq!(world.begin(), STATUS_OK);
        let l = &world.lifecycle;
        assert_eq!(get32(l, life::STATE), LIFE_ALLOCATE);
        assert_eq!(get32(l, life::FLAGS), LIFE_FLAG_VALID);
        assert_eq!(get32(l, life::APIC_ID), 3);
        assert_eq!(get64(l, life::LAUNCH_GENERATION), 9);
        assert_eq!(get64(l, life::ROOT_PHYSICAL), ROOT);
        assert_eq!(get64(l, life::REQUEST), addr(&world.request));
        assert_eq!((get64(l, life::STACK_PAGE_COUNT), get64(l, life::CPU_LOCAL_PAGE_COUNT)), (2, 2));
        assert_eq!((get64(l, life::STACK_UNMAP_INDEX), get64(l, life::CPU_LOCAL_UNMAP_INDEX)), (1, 1));
        assert_eq!(get32(l, life::PENDING_OPERATION), LIFE_ALLOCATE);
        assert_eq!(get64(l, life::GENERATION), 1);
        // A second begin is refused.
        assert_eq!(world.begin(), STATUS_STATE);
    }

    #[test]
    fn begin_rejections() {
        let cases: [(fn(&mut World), u32); 11] = [
            (|w| set64(&mut w.record, record::STACK_BASE, 0x5000), STATUS_STATE),
            (|w| set32(&mut w.record, record::STATE, RECORD_READY), STATUS_STATE),
            (|w| set64(&mut w.txn, 13 * 8, 1), STATUS_STATE),
            (|w| set64(&mut w.request, request::LAUNCH_GENERATION, 8), STATUS_INVALID),
            (|w| set64(&mut w.request, request::ROOT_GENERATION, 0), STATUS_INVALID),
            (|w| set64(&mut w.request, request::STACK_TOP, 0x1000), STATUS_INVALID),
            (|w| set64(&mut w.record, record::CPU_LOCAL_BYTES, 0x4F01), STATUS_INVALID),
            (|w| set32(&mut w.space, SPACE_FLAGS, SPACE_FLAG_VALID | SPACE_FLAG_TLB_FLUSH_REQUIRED | (1 << 2)), STATUS_STATE),
            (|w| set32(&mut w.space, SPACE_FLAGS, SPACE_FLAG_VALID), STATUS_INVALID),
            (|w| set64(&mut w.space, SPACE_ROOT_PHYSICAL, ROOT + PAGE), STATUS_INVALID),
            (|w| set64(&mut w.record, record::ALLOCATOR_INFO, 0), STATUS_INVALID),
        ];
        for (index, (edit, status)) in cases.iter().enumerate() {
            let mut world = World::new();
            edit(&mut world);
            assert_eq!(world.begin(), *status, "case {index}");
            assert_eq!(get32(&world.lifecycle, life::STATE), LIFE_EMPTY, "case {index}");
        }
        // SAFETY: rejected before any access.
        assert_eq!(unsafe { begin(16, 32, 48, 0, 8) }, STATUS_INVALID);
    }

    #[test]
    fn teardown_moves_ready_lifecycle_to_retire_root() {
        let mut world = World::new();
        world.make_ready();
        assert_eq!(world.teardown(), STATUS_OK);
        let l = &world.lifecycle;
        assert_eq!(get32(l, life::STATE), LIFE_RETIRE_ROOT);
        assert_eq!(get32(l, life::FLAGS), LIFE_FLAG_VALID | LIFE_FLAG_TEARDOWN);
        assert_eq!(get32(l, life::PENDING_OPERATION), LIFE_RETIRE_ROOT);
        assert_eq!(get64(l, life::GENERATION), 2);
        assert_eq!(world.teardown(), STATUS_STATE);
    }

    #[test]
    fn teardown_rejections() {
        let cases: [(fn(&mut World), u32); 9] = [
            (|w| set32(&mut w.context, CONTEXT_FLAGS, 1), STATUS_CONTEXT),
            (|w| set64(&mut w.context, CONTEXT_COOKIE, 0), STATUS_CONTEXT),
            (|w| set32(&mut w.lifecycle, life::COMPLETED_MASK, 7), STATUS_STATE),
            (|w| set64(&mut w.txn, txn::CPU_LOCAL_LEDGERED, 1), STATUS_STATE),
            (|w| set32(&mut w.txn, txn::ERRORS + 4, 1), STATUS_STATE),
            (|w| set32(&mut w.record, record::APIC_ID, 4), STATUS_STATE),
            (|w| set32(&mut w.space, SPACE_FLAGS, SPACE_FLAG_VALID | SPACE_FLAG_TLB_FLUSH_REQUIRED | (1 << 1)), STATUS_STATE),
            (|w| set64(&mut w.lifecycle, life::GENERATION, u64::MAX - 63), STATUS_GENERATION),
            (|w| set64(&mut w.lifecycle, life::GENERATION, 0), STATUS_GENERATION),
        ];
        for (index, (edit, status)) in cases.iter().enumerate() {
            let mut world = World::new();
            world.make_ready();
            edit(&mut world);
            assert_eq!(world.teardown(), *status, "case {index}");
            assert_eq!(get32(&world.lifecycle, life::STATE), LIFE_READY, "case {index}");
        }
    }
}
