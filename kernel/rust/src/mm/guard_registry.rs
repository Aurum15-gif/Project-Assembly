//! AP stack guard registry storage, validation, reservation, and release.
//!
//! The NASM paging module retains its existing callers and resolves these
//! stable System V exports and registry statics. The static layouts match
//! include/paging_guard.inc.

use core::mem::size_of;
use core::ptr::{read, read_volatile, write_volatile};
use core::sync::atomic::{fence, Ordering};

use super::records::{PagingInfo, PagingResult, PagingSpaceContext, PagingSpaceInfo, PAGING_FLAG_VALID};

const PAGE_SIZE: u64 = 4096;
const MAX_RANGES: u32 = 256;
const REGISTRY_VALID: u32 = 1;
const OWNER_AP_STACK: u32 = 1;
const RESERVATION_VALID: u32 = 1;

#[repr(C, align(16))]
#[derive(Clone, Copy)]
pub struct PagingGuardRange {
    pub root_physical: u64,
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

impl PagingGuardRange {
    const EMPTY: Self = Self {
        root_physical: 0,
        guard_virtual_base: 0,
        stack_virtual_base: 0,
        stack_page_count: 0,
        launch_generation: 0,
        apic_id: 0,
        owner_id: 0,
        virtual_address_bits: 0,
        flags: 0,
        reserved: 0,
        reserved2: 0,
    };
}

const _: () = assert!(core::mem::size_of::<PagingGuardRange>() == 64);

#[no_mangle]
pub static mut paging_guard_registry_state: u32 = 0;
#[no_mangle]
pub static mut paging_guard_registry_count: u32 = 0;
#[no_mangle]
pub static mut paging_guard_registry_generation: u64 = 0;
#[no_mangle]
pub static mut paging_guard_registry_rows: [PagingGuardRange; MAX_RANGES as usize] =
    [PagingGuardRange::EMPTY; MAX_RANGES as usize];

/// Compute permanent registry addresses with RIP-relative LEA instructions.
/// Direct Rust references to these exported globals can emit GOTPCREL
/// relocations, which are not valid in the flat kernel image.
// The freestanding kernel is PIE with a deliberately strict relocation
// audit: exported registry globals must be addressed with RIP-relative LEA.
// The Linux host harness is a shared library, where those same PC32 references
// are not linkable against preemptible exported symbols, so it uses PIC globals.
#[cfg(target_os = "none")]
#[inline(always)]
fn registry_storage() -> (
    *mut u32,
    *mut u32,
    *mut u64,
    *mut PagingGuardRange,
) {
    let state: *mut u32;
    let count: *mut u32;
    let generation: *mut u64;
    let rows: *mut PagingGuardRange;
    // SAFETY: LEA computes symbol addresses without dereferencing memory.
    // These operands produce supported image-relative PC32 relocations.
    unsafe {
        core::arch::asm!(
            "lea {}, [rip + {}]",
            "lea {}, [rip + {}]",
            "lea {}, [rip + {}]",
            "lea {}, [rip + {}]",
            out(reg) state, sym paging_guard_registry_state,
            out(reg) count, sym paging_guard_registry_count,
            out(reg) generation, sym paging_guard_registry_generation,
            out(reg) rows, sym paging_guard_registry_rows,
            options(nomem, nostack, preserves_flags),
        );
    }
    (state, count, generation, rows)
}

#[cfg(not(target_os = "none"))]
#[inline(always)]
fn registry_storage() -> (
    *mut u32,
    *mut u32,
    *mut u64,
    *mut PagingGuardRange,
) {
    (
        core::ptr::addr_of_mut!(paging_guard_registry_state),
        core::ptr::addr_of_mut!(paging_guard_registry_count),
        core::ptr::addr_of_mut!(paging_guard_registry_generation),
        core::ptr::addr_of_mut!(paging_guard_registry_rows) as *mut PagingGuardRange,
    )
}

extern "sysv64" {
    fn paging_guard_canonical_range(base: u64, length: u64, virtual_address_bits: u32) -> u32;
}

/// Validate registry state and all stored rows.
/// EAX = 1 for a valid empty or populated registry, otherwise EAX = 0.
///
/// This keeps the no-argument internal ABI used by paging_space.asm.
///
/// # Safety
/// Readers may call this while a registry writer is active: the state marker
/// is published as 2 before mutation and the validator fails closed for that
/// marker. The registry statics must remain resident for the kernel lifetime.
#[no_mangle]
pub extern "sysv64" fn paging_guard_registry_validate_internal() -> u32 {
    let (state_ptr, count_ptr, generation_ptr, rows_ptr) = registry_storage();
    // SAFETY: these are fixed kernel statics. Volatile reads observe the
    // published writer state marker and the same ABI-compatible storage.
    let state = unsafe { read_volatile(state_ptr) };
    let count = unsafe { read_volatile(count_ptr) };
    let generation = unsafe { read_volatile(generation_ptr) };

    if state == 0 {
        return u32::from(count == 0 && generation == 0);
    }
    if state != REGISTRY_VALID || count > MAX_RANGES || generation == 0 {
        return 0;
    }

    let rows = rows_ptr as *const PagingGuardRange;
    for index in 0..count {
        // SAFETY: count is bounded by the static 256-row table.
        let row = unsafe { read_volatile(rows.add(index as usize)) };
        if row.root_physical == 0
            || row.root_physical & (PAGE_SIZE - 1) != 0
            || row.guard_virtual_base & (PAGE_SIZE - 1) != 0
            || row.stack_virtual_base & (PAGE_SIZE - 1) != 0
        {
            return 0;
        }
        let Some(stack_base) = row.guard_virtual_base.checked_add(PAGE_SIZE) else {
            return 0;
        };
        if stack_base != row.stack_virtual_base
            || !(1..=16).contains(&row.stack_page_count)
            || row.launch_generation == 0
            || row.owner_id != OWNER_AP_STACK
            || !matches!(row.virtual_address_bits, 48 | 57)
            || row.flags != RESERVATION_VALID
            || row.reserved != 0
            || row.reserved2 != 0
        {
            return 0;
        }
        let Some(interval_pages) = row.stack_page_count.checked_add(1) else {
            return 0;
        };
        let Some(interval_bytes) = interval_pages.checked_mul(PAGE_SIZE) else {
            return 0;
        };
        let Some(interval_end) = row.guard_virtual_base.checked_add(interval_bytes) else {
            return 0;
        };

        // SAFETY: width was restricted to 48 or 57; this is the same
        // side-effect-free predicate used by registry validation and reserve.
        let canonical = unsafe {
            paging_guard_canonical_range(
                row.guard_virtual_base,
                interval_bytes,
                row.virtual_address_bits,
            )
        };
        if canonical == 0 {
            return 0;
        }

        for other_index in (index + 1)..count {
            // SAFETY: both indices are within the validated static table.
            let other = unsafe { read_volatile(rows.add(other_index as usize)) };
            if row.root_physical != other.root_physical {
                continue;
            }
            if !(1..=16).contains(&other.stack_page_count) {
                return 0;
            }
            let Some(other_pages) = other.stack_page_count.checked_add(1) else {
                return 0;
            };
            let Some(other_bytes) = other_pages.checked_mul(PAGE_SIZE) else {
                return 0;
            };
            let Some(other_end) = other.guard_virtual_base.checked_add(other_bytes) else {
                return 0;
            };
            if row.guard_virtual_base < other_end
                && other.guard_virtual_base < interval_end
            {
                return 0;
            }
        }
    }
    1
}


const ERROR_GUARD_RESERVED: u32 = 27;
const ERROR_GUARD_REGISTRY: u32 = 28;

/// Check a virtual interval against the one-page AP guard reservations.
///
/// RDI = root physical, RSI = page-aligned virtual base, RDX = byte length.
/// EAX = 0 when clear, 27 when a guard page overlaps, or 28 for invalid
/// input or a corrupt/busy registry.
#[no_mangle]
pub extern "sysv64" fn paging_guard_check_range(
    root_physical: u64,
    virtual_base: u64,
    byte_length: u64,
) -> u32 {
    if root_physical == 0
        || root_physical & (PAGE_SIZE - 1) != 0
        || virtual_base & (PAGE_SIZE - 1) != 0
        || byte_length == 0
    {
        return ERROR_GUARD_REGISTRY;
    }
    let Some(range_end) = virtual_base.checked_add(byte_length) else {
        return ERROR_GUARD_REGISTRY;
    };
    if paging_guard_registry_validate_internal() == 0 {
        return ERROR_GUARD_REGISTRY;
    }

    let (state_ptr, count_ptr, _, rows_ptr) = registry_storage();
    // SAFETY: these fixed statics remain resident; volatile access preserves
    // the busy marker/count observation used by the assembly reader.
    let state = unsafe { read_volatile(state_ptr) };
    if state == 0 {
        return 0;
    }
    let count = unsafe { read_volatile(count_ptr) };
    let rows = rows_ptr as *const PagingGuardRange;
    for index in 0..count {
        // SAFETY: the validator just bounded count to the 256-row static array.
        let row = unsafe { read_volatile(rows.add(index as usize)) };
        if row.root_physical != root_physical {
            continue;
        }
        let Some(guard_end) = row.guard_virtual_base.checked_add(PAGE_SIZE) else {
            return ERROR_GUARD_REGISTRY;
        };
        if row.guard_virtual_base < range_end && virtual_base < guard_end {
            return ERROR_GUARD_RESERVED;
        }
    }
    0
}


/// Public registry-validation entry point used by AP setup and diagnostics.
///
/// Preserves the original no-argument System V AMD64 ABI and result of the
/// assembly trampoline.
#[no_mangle]
pub extern "sysv64" fn paging_guard_validate_registry() -> u32 {
    paging_guard_registry_validate_internal()
}


extern "sysv64" {
    fn paging_global_lock_is_owned() -> u32;
    fn paging_global_lock_try_acquire() -> u32;
    fn paging_global_lock_release();
    fn paging_space_validate_pair(space_info: u64, context: u64) -> u32;
    fn paging_space_validate_ledger(space_info: u64, context: u64) -> u32;
    fn paging_aperture_check_range(root: u64, virtual_base: u64, length: u64) -> u32;
    fn paging_walk_virtual(
        paging_info: u64,
        virtual_address: u64,
        resolver: u64,
        resolver_cookie: u64,
        result: *mut PagingResult,
    ) -> u32;
    fn paging_space_checked_table_resolver(table: u64, context: u64) -> u64;
}

/// Remove all reservations belonging to a fully retired address-space root.
///
/// The caller must already own the shared page-table mutation lock. The root
/// must be RETIRING, empty, and quiescent before this API is called; those
/// retirement proofs remain the responsibility of the root-set finalizer.
///
/// RDI = root physical; EAX = 1 on success, otherwise 0.
#[no_mangle]
pub extern "sysv64" fn paging_guard_forget_root(root_physical: u64) -> u32 {
    if root_physical == 0 || root_physical & (PAGE_SIZE - 1) != 0 {
        return 0;
    }
    // SAFETY: the kernel lock API is a no-argument ABI predicate. It checks
    // that IF is clear and the current CPU owns the shared mutation lock.
    if unsafe { paging_global_lock_is_owned() } == 0 {
        return 0;
    }
    if paging_guard_registry_validate_internal() == 0 {
        return 0;
    }

    let (state_ptr, count_ptr, generation_ptr, rows_ptr) = registry_storage();
    // SAFETY: these are fixed registry statics. Mutation is serialized by the
    // ownership check above; volatile accesses preserve the assembly ABI.
    let count = unsafe { read_volatile(count_ptr) };
    let generation = unsafe { read_volatile(generation_ptr) };
    let rows = rows_ptr;

    let mut removed = 0u32;
    for index in 0..count {
        // SAFETY: the validator bounded count to the 256-row static table.
        let row = unsafe { read_volatile(rows.add(index as usize)) };
        if row.root_physical == root_physical {
            let Some(next) = removed.checked_add(1) else {
                return 0;
            };
            removed = next;
        }
    }
    if removed == 0 {
        return 1;
    }
    if generation.checked_add(u64::from(removed)).is_none() {
        return 0;
    }

    // Publish the busy marker before changing any row, then fence the marker
    // ahead of the compacted data just as the former NASM implementation did.
    unsafe {
        write_volatile(state_ptr, 2);
    }
    fence(Ordering::SeqCst);

    let mut current_count = count;
    let mut current_generation = generation;
    let mut index = 0u32;
    while index < current_count {
        // SAFETY: current_count remains bounded by the fixed registry capacity.
        let row = unsafe { read_volatile(rows.add(index as usize)) };
        if row.root_physical != root_physical {
            index += 1;
            continue;
        }

        let last_index = current_count - 1;
        if index != last_index {
            // SAFETY: both indices are within the bounded table and distinct.
            let replacement = unsafe { read_volatile(rows.add(last_index as usize)) };
            unsafe {
                write_volatile(rows.add(index as usize), replacement);
            }
        }
        current_count -= 1;
        current_generation = current_generation.wrapping_add(1);
        unsafe {
            write_volatile(count_ptr, current_count);
            write_volatile(generation_ptr, current_generation);
            write_volatile(rows.add(current_count as usize), PagingGuardRange::EMPTY);
        }
    }

    // The preflight addition guarantees the incremental generation updates
    // cannot wrap, and every row for this root has now been removed.
    fence(Ordering::SeqCst);
    unsafe {
        write_volatile(
            state_ptr,
            REGISTRY_VALID,
        );
    }
    1
}


// AP guard reservation request. This is the fixed 56-byte include/paging_guard.inc ABI.
#[repr(C)]
#[derive(Clone, Copy)]
struct PagingGuardReservation {
    guard_virtual_base: u64,
    stack_virtual_base: u64,
    stack_page_count: u64,
    launch_generation: u64,
    apic_id: u32,
    owner_id: u32,
    virtual_address_bits: u32,
    flags: u32,
    reserved: u32,
    reserved2: u32,
}

const _: () = assert!(size_of::<PagingGuardReservation>() == 56);

const STATUS_OK: u32 = 0;
const STATUS_INVALID: u32 = 1;
const STATUS_LOCK: u32 = 2;
const STATUS_CAPACITY: u32 = 3;
const STATUS_CONFLICT: u32 = 4;
const STATUS_MAPPED: u32 = 5;
const STATUS_LEDGER: u32 = 6;
const STATUS_GENERATION: u32 = 7;
const STATUS_REGISTRY: u32 = 8;
const STATUS_STATE: u32 = 9;
const ERROR_NOT_PRESENT: u32 = 7;
const SPACE_FLAGS_REJECTED: u32 = (1 << 1) | (1 << 2) | (1 << 4) | (1 << 5);

fn aligned_record(address: u64, bytes: usize) -> bool {
    address != 0 && address & 7 == 0 && address.checked_add(bytes as u64).is_some()
}

/// Return the full guard-plus-stack interval and its byte length when the
/// request fields and canonical virtual range satisfy the AP guard contract.
fn reservation_extent(request: &PagingGuardReservation) -> Option<(u64, u64)> {
    if !(1..=16).contains(&request.stack_page_count)
        || request.owner_id != OWNER_AP_STACK
        || request.flags != RESERVATION_VALID
        || request.reserved != 0
        || request.reserved2 != 0
        || request.launch_generation == 0
        || request.guard_virtual_base & (PAGE_SIZE - 1) != 0
        || request.stack_virtual_base & (PAGE_SIZE - 1) != 0
    {
        return None;
    }
    if request.guard_virtual_base.checked_add(PAGE_SIZE)? != request.stack_virtual_base {
        return None;
    }
    let pages = request.stack_page_count.checked_add(1)?;
    let length = pages.checked_mul(PAGE_SIZE)?;
    let end = request.guard_virtual_base.checked_add(length)?;
    // SAFETY: this side-effect-free kernel predicate has no pointer arguments.
    let canonical = unsafe {
        paging_guard_canonical_range(
            request.guard_virtual_base,
            length,
            request.virtual_address_bits,
        )
    };
    if canonical == 0 {
        return None;
    }
    Some((end, length))
}

/// Read the target paging record through a previously aligned context pointer.
unsafe fn target_paging_record(context: u64) -> Option<(u64, PagingInfo)> {
    // SAFETY: callers validate the context header range before this helper.
    let context_record = unsafe { read(context as *const PagingSpaceContext) };
    let address = context_record.target_paging_info;
    if !aligned_record(address, size_of::<PagingInfo>()) {
        return None;
    }
    // SAFETY: paging_space_validate_pair establishes readable paging records.
    let target = unsafe { read(address as *const PagingInfo) };
    if target.flags == 0
        || target.flags & PAGING_FLAG_VALID == 0
        || target.root_physical == 0
        || target.root_physical & (PAGE_SIZE - 1) != 0
        || !matches!(target.virtual_address_bits, 48 | 57)
    {
        return None;
    }
    Some((address, target))
}

unsafe fn space_is_inactive(space_info: u64) -> bool {
    // SAFETY: paging_space_validate_pair established this record is readable.
    let space = unsafe { read(space_info as *const PagingSpaceInfo) };
    space.flags & SPACE_FLAGS_REJECTED == 0
}

#[cfg(target_os = "none")]
#[inline(always)]
fn checked_table_resolver_address() -> u64 {
    let address: u64;
    // SAFETY: LEA takes the address of the kernel's assembly resolver using
    // a supported image-relative relocation, without invoking or dereferencing it.
    unsafe {
        core::arch::asm!(
            "lea {}, [rip + {}]",
            out(reg) address,
            sym paging_space_checked_table_resolver,
            options(nomem, nostack, preserves_flags),
        );
    }
    address
}

#[cfg(not(target_os = "none"))]
#[inline(always)]
fn checked_table_resolver_address() -> u64 {
    paging_space_checked_table_resolver as *const () as usize as u64
}

unsafe fn leaf_is_absent(target_info: u64, context: u64, virtual_address: u64) -> bool {
    let mut result = PagingResult::default();
    let resolver = checked_table_resolver_address();
    // SAFETY: the target record, context, resolver, and result are live for
    // this synchronous read-only page-table walk.
    unsafe {
        paging_walk_virtual(
            target_info,
            virtual_address,
            resolver,
            context,
            &mut result,
        ) == ERROR_NOT_PRESENT
    }
}

unsafe fn ledger_interval_is_absent(space_info: u64, base: u64, length: u64) -> bool {
    // SAFETY: callers hold the global mutation lock and validate the ledger
    // before consulting this independent fail-closed overlap predicate.
    unsafe {
        super::guard_ledger::paging_guard_ledger_range_absent(space_info, base, length) != 0
    }
}

fn same_reservation(row: &PagingGuardRange, request: &PagingGuardReservation) -> bool {
    row.guard_virtual_base == request.guard_virtual_base
        && row.stack_virtual_base == request.stack_virtual_base
        && row.stack_page_count == request.stack_page_count
        && row.launch_generation == request.launch_generation
        && row.apic_id == request.apic_id
        && row.owner_id == request.owner_id
        && row.virtual_address_bits == request.virtual_address_bits
}

unsafe fn reserve_locked(
    space_info: u64,
    context: u64,
    request: &PagingGuardReservation,
    target_info: u64,
    target: PagingInfo,
    interval_end: u64,
    interval_length: u64,
) -> u32 {
    // Revalidate all mutable address-space state after acquiring the shared lock.
    // SAFETY: both ABI records were range-checked by the exported entry point.
    if unsafe { paging_space_validate_pair(space_info, context) } != 0
        || !unsafe { space_is_inactive(space_info) }
    {
        return STATUS_STATE;
    }
    // SAFETY: the same validated pair and its mapping table remain stable under
    // the global mutation lock.
    if unsafe { paging_space_validate_ledger(space_info, context) } != 0 {
        return STATUS_LEDGER;
    }
    if paging_guard_registry_validate_internal() == 0 {
        return STATUS_REGISTRY;
    }
    let (state_ptr, count_ptr, generation_ptr, rows_ptr) = registry_storage();
    // The first aperture check is only a preflight; repeat it while serialized.
    // SAFETY: the validated target root and checked request extent are scalar values.
    if unsafe {
        paging_aperture_check_range(
            target.root_physical,
            request.guard_virtual_base,
            interval_length,
        )
    } != 0
    {
        return STATUS_CONFLICT;
    }

    // Scan root-scoped reservations. An exact tuple is the only idempotent
    // re-registration; every other same-root interval must be disjoint.
    let count = unsafe { read_volatile(count_ptr) };
    let rows = rows_ptr as *const PagingGuardRange;
    let mut exact = false;
    for index in 0..count {
        // SAFETY: the registry validator bounded the row count and the lock
        // prevents concurrent mutation while this scan is in progress.
        let row = unsafe { read_volatile(rows.add(index as usize)) };
        if row.root_physical != target.root_physical {
            continue;
        }
        if row.guard_virtual_base == request.guard_virtual_base {
            if !same_reservation(&row, request) {
                return STATUS_CONFLICT;
            }
            exact = true;
            break;
        }
        let Some(existing_length) = row.stack_page_count.checked_add(1)
            .and_then(|pages| pages.checked_mul(PAGE_SIZE))
        else {
            return STATUS_REGISTRY;
        };
        let Some(existing_end) = row.guard_virtual_base.checked_add(existing_length) else {
            return STATUS_REGISTRY;
        };
        if request.guard_virtual_base < existing_end
            && row.guard_virtual_base < interval_end
        {
            return STATUS_CONFLICT;
        }
    }

    // Never adopt a mapped guard page, even for an exact recovery request.
    // SAFETY: the target page-table root and resolver context were validated.
    if !unsafe {
        leaf_is_absent(target_info, context, request.guard_virtual_base)
    } {
        return STATUS_MAPPED;
    }
    if exact {
        return STATUS_OK;
    }

    // New reservations additionally require the entire guard+stack extent to
    // be absent from the lifecycle ledger and every stack PTE to be absent.
    // SAFETY: the mapping ledger was validated under the same lock.
    if !unsafe {
        ledger_interval_is_absent(
            space_info,
            request.guard_virtual_base,
            interval_length,
        )
    } {
        return STATUS_LEDGER;
    }
    for page in 0..request.stack_page_count {
        let Some(offset) = page.checked_mul(PAGE_SIZE) else {
            return STATUS_REGISTRY;
        };
        let Some(virtual_address) = request.stack_virtual_base.checked_add(offset) else {
            return STATUS_REGISTRY;
        };
        // SAFETY: address lies inside the canonical request extent.
        if !unsafe { leaf_is_absent(target_info, context, virtual_address) } {
            return STATUS_MAPPED;
        }
    }

    let count = unsafe { read_volatile(count_ptr) };
    let generation = unsafe { read_volatile(generation_ptr) };
    if count >= MAX_RANGES {
        return STATUS_CAPACITY;
    }
    if generation == u64::MAX {
        return STATUS_GENERATION;
    }

    let row = PagingGuardRange {
        root_physical: target.root_physical,
        guard_virtual_base: request.guard_virtual_base,
        stack_virtual_base: request.stack_virtual_base,
        stack_page_count: request.stack_page_count,
        launch_generation: request.launch_generation,
        apic_id: request.apic_id,
        owner_id: request.owner_id,
        virtual_address_bits: request.virtual_address_bits,
        flags: RESERVATION_VALID,
        reserved: 0,
        reserved2: 0,
    };
    let rows = rows_ptr;
    // SAFETY: the shared lock is held, count is bounded, and the registry is
    // marked busy before the first row write becomes visible.
    unsafe {
        write_volatile(state_ptr, 2);
    }
    fence(Ordering::SeqCst);
    unsafe {
        write_volatile(rows.add(count as usize), row);
    }
    fence(Ordering::SeqCst);
    unsafe {
        write_volatile(count_ptr, count + 1);
        write_volatile(
            generation_ptr,
            generation + 1,
        );
        write_volatile(
            state_ptr,
            REGISTRY_VALID,
        );
    }
    STATUS_OK
}

/// Reserve the guard page immediately below an AP stack.
///
/// RDI = PAGING_SPACE_INFO *, RSI = PAGING_SPACE_CONTEXT *,
/// RDX = PAGING_GUARD_RESERVATION *; EAX = PAGING_GUARD_STATUS_*.
///
/// # Safety
/// The three aligned pointers must reference live ABI-compatible records.
#[no_mangle]
pub unsafe extern "sysv64" fn paging_guard_reserve(
    space_info: u64,
    context: u64,
    reservation: u64,
) -> u32 {
    if !aligned_record(space_info, size_of::<PagingSpaceInfo>())
        || !aligned_record(context, size_of::<PagingSpaceContext>())
        || !aligned_record(reservation, size_of::<PagingGuardReservation>())
    {
        return STATUS_INVALID;
    }
    // SAFETY: the caller supplies an aligned, readable request record.
    let request = unsafe { read(reservation as *const PagingGuardReservation) };
    let Some((interval_end, interval_length)) = reservation_extent(&request) else {
        return STATUS_INVALID;
    };
    // SAFETY: the context range was checked above. The target record is
    // checked by this helper and then again by paging_space_validate_pair.
    let Some((target_info, target)) = (unsafe { target_paging_record(context) }) else {
        return STATUS_INVALID;
    };
    if target.virtual_address_bits != request.virtual_address_bits {
        return STATUS_INVALID;
    }

    // Preserve the cheap preflight before the pair/lock checks.
    // SAFETY: root and interval are scalar values from validated records.
    if unsafe {
        paging_aperture_check_range(
            target.root_physical,
            request.guard_virtual_base,
            interval_length,
        )
    } != 0
    {
        return STATUS_CONFLICT;
    }
    // SAFETY: the two ABI records were checked for alignment and extent.
    if unsafe { paging_space_validate_pair(space_info, context) } != 0
        || !unsafe { space_is_inactive(space_info) }
    {
        return STATUS_STATE;
    }
    // SAFETY: the mutation lock enforces IF=0 and shared owner-aware exclusion.
    if unsafe { paging_global_lock_try_acquire() } == 0 {
        return STATUS_LOCK;
    }
    // SAFETY: all pointer records remain live; the lock now serializes their
    // ledgers, page tables, and the shared AP guard registry.
    let status = unsafe {
        reserve_locked(
            space_info,
            context,
            &request,
            target_info,
            target,
            interval_end,
            interval_length,
        )
    };
    // SAFETY: the successful acquisition above is held by this CPU.
    unsafe { paging_global_lock_release() };
    status
}

unsafe fn release_locked(
    space_info: u64,
    context: u64,
    request: &PagingGuardReservation,
    target_info: u64,
    target: PagingInfo,
    interval_length: u64,
) -> u32 {
    // SAFETY: both ABI records were validated by the exported entry point.
    if unsafe { paging_space_validate_pair(space_info, context) } != 0
        || !unsafe { space_is_inactive(space_info) }
    {
        return STATUS_STATE;
    }
    // SAFETY: lock-held mapping ledger validation.
    if unsafe { paging_space_validate_ledger(space_info, context) } != 0 {
        return STATUS_LEDGER;
    }
    if paging_guard_registry_validate_internal() == 0 {
        return STATUS_REGISTRY;
    }

    let (state_ptr, count_ptr, generation_ptr, rows_ptr) = registry_storage();
    let count = unsafe { read_volatile(count_ptr) };
    let rows = rows_ptr as *const PagingGuardRange;
    let mut found = None;
    for index in 0..count {
        // SAFETY: validated row count and lock-held stable storage.
        let row = unsafe { read_volatile(rows.add(index as usize)) };
        if row.root_physical != target.root_physical
            || row.guard_virtual_base != request.guard_virtual_base
        {
            continue;
        }
        if !same_reservation(&row, request) {
            return STATUS_CONFLICT;
        }
        found = Some(index);
        break;
    }
    let Some(index) = found else {
        return STATUS_CONFLICT;
    };

    // Refuse to drop policy metadata while any part of the reservation still
    // exists in the mapping ledger or in the target page tables.
    // SAFETY: the mapping ledger was validated under the shared lock.
    if !unsafe {
        ledger_interval_is_absent(
            space_info,
            request.guard_virtual_base,
            interval_length,
        )
    } {
        return STATUS_LEDGER;
    }
    // SAFETY: target root and checked resolver context are stable under lock.
    if !unsafe {
        leaf_is_absent(target_info, context, request.guard_virtual_base)
    } {
        return STATUS_MAPPED;
    }
    for page in 0..request.stack_page_count {
        let Some(offset) = page.checked_mul(PAGE_SIZE) else {
            return STATUS_REGISTRY;
        };
        let Some(virtual_address) = request.stack_virtual_base.checked_add(offset) else {
            return STATUS_REGISTRY;
        };
        // SAFETY: address is within the previously checked request interval.
        if !unsafe { leaf_is_absent(target_info, context, virtual_address) } {
            return STATUS_MAPPED;
        }
    }

    let generation = unsafe { read_volatile(generation_ptr) };
    if generation == u64::MAX {
        return STATUS_REGISTRY;
    }
    let current_count = count - 1;
    let rows = rows_ptr;
    // SAFETY: the lock is held, the row index is bounded, and state is
    // published busy before the table is compacted.
    unsafe {
        write_volatile(state_ptr, 2);
    }
    fence(Ordering::SeqCst);
    if index != current_count {
        let replacement = unsafe { read_volatile(rows.add(current_count as usize)) };
        unsafe {
            write_volatile(rows.add(index as usize), replacement);
        }
    }
    unsafe {
        write_volatile(count_ptr, current_count);
        write_volatile(
            generation_ptr,
            generation + 1,
        );
        write_volatile(rows.add(current_count as usize), PagingGuardRange::EMPTY);
    }
    fence(Ordering::SeqCst);
    unsafe {
        write_volatile(
            state_ptr,
            REGISTRY_VALID,
        );
    }
    STATUS_OK
}

/// Release an AP stack guard after the guard and every stack page are unmapped.
///
/// RDI = PAGING_SPACE_INFO *, RSI = PAGING_SPACE_CONTEXT *,
/// RDX = PAGING_GUARD_RESERVATION *; EAX = PAGING_GUARD_STATUS_*.
///
/// # Safety
/// The three aligned pointers must reference live ABI-compatible records.
#[no_mangle]
pub unsafe extern "sysv64" fn paging_guard_release(
    space_info: u64,
    context: u64,
    reservation: u64,
) -> u32 {
    if !aligned_record(space_info, size_of::<PagingSpaceInfo>())
        || !aligned_record(context, size_of::<PagingSpaceContext>())
        || !aligned_record(reservation, size_of::<PagingGuardReservation>())
    {
        return STATUS_INVALID;
    }
    // SAFETY: the caller supplies an aligned, readable request record.
    let request = unsafe { read(reservation as *const PagingGuardReservation) };
    let Some((_, interval_length)) = reservation_extent(&request) else {
        return STATUS_INVALID;
    };
    // SAFETY: the context range was checked above. The target record is
    // validated here and by paging_space_validate_pair.
    let Some((target_info, target)) = (unsafe { target_paging_record(context) }) else {
        return STATUS_INVALID;
    };
    if target.virtual_address_bits != request.virtual_address_bits {
        return STATUS_INVALID;
    }
    // SAFETY: the two ABI records were checked for alignment and extent.
    if unsafe { paging_space_validate_pair(space_info, context) } != 0 {
        return STATUS_STATE;
    }
    // SAFETY: the mutation lock enforces IF=0 and shared owner-aware exclusion.
    if unsafe { paging_global_lock_try_acquire() } == 0 {
        return STATUS_LOCK;
    }
    // SAFETY: all pointer records remain live; the lock now serializes their
    // ledgers, page tables, and the shared AP guard registry.
    let status = unsafe {
        release_locked(
            space_info,
            context,
            &request,
            target_info,
            target,
            interval_length,
        )
    };
    // SAFETY: the successful acquisition above is held by this CPU.
    unsafe { paging_global_lock_release() };
    status
}
