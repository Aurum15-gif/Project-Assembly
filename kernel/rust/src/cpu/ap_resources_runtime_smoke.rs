//! BSP runtime smoke for AP resource allocation and verified-access denial.

use core::mem::size_of;

const PAGE: u64 = 4096;
const RECORD_BYTES: u64 = 96;
const REQUEST_BYTES: u64 = 128;
const ALLOCATOR_BYTES: u64 = 72;
const ACCESS_BYTES: u64 = 40;
const RANGE_BYTES: u64 = 32;
const MAX_FREE: u32 = 1024;
const MAX_OWNERS: u32 = 256;
const MAX_MAPPINGS: u32 = 256;

const RESOURCE_EMPTY: u32 = 0;
const RESOURCE_READY: u32 = 2;
const RESOURCE_ROLLBACK: u32 = 3;
const RESOURCE_RELEASED: u32 = 4;
const RESOURCE_VALID: u32 = 1;
const OWNER_VALID: u32 = 1;
const OWNER_STACK: u32 = 6;
const OWNER_LOCAL: u32 = 7;
const ACCESS_VALID: u32 = 1;
const ACCESS_NOT_MAPPED: u32 = 6;
const ALLOC_INVALID: u32 = 1;
const ALLOC_ROLLBACK: u32 = 6;
const BAD_VA: u64 = 0x0000_8000_0000_0000;
const LOCAL_VA: u64 = 0xffff_8000_0000_1123;
const LAUNCH_GENERATION: u64 = 0x166;

const BAD_INPUT: u32 = 1;
const LOCK_FAILURE: u32 = 2;
const INVALID_REQUEST_ACCEPTED: u32 = 3;
const RECORD_MUTATED: u32 = 4;
const ALLOCATOR_MUTATED: u32 = 5;
const ALLOCATION_FAILED: u32 = 6;
const RECORD_INVALID: u32 = 7;
const ACCOUNTING_INVALID: u32 = 8;
const OWNER_INVALID: u32 = 9;
const RELEASE_LOCAL_FAILED: u32 = 10;
const RELEASE_STACK_FAILED: u32 = 11;
const FINAL_ACCOUNTING_INVALID: u32 = 12;
const ACCESS_INIT_FAILED: u32 = 13;
const ACCESS_REGISTRY_INVALID: u32 = 14;
const ZERO_WAS_ALLOWED: u32 = 15;
const ZERO_ERROR_INVALID: u32 = 16;
const ACCESS_REBASE_FAILED: u32 = 17;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct ResourceRecord {
    state: u32, flags: u32, apic_id: u32, last_error: u32,
    launch_generation: u64, allocator_info: u64, allocator_generation: u64,
    stack_base: u64, stack_page_count: u64, cpu_local_base: u64,
    cpu_local_page_count: u64, stack_bytes: u64, cpu_local_bytes: u64,
    rollback_error: u32, reserved: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Request {
    image_virtual: u64, image_physical: u64, apic_info: u64, sequence: u64,
    root_physical: u64, stack_top: u64, entry: u64, cpu_local: u64,
    launch_generation: u64, root_generation: u64, validate_page: u64,
    validate_root: u64, cookie: u64,
    virtual_address_bits: u32, flags: u32, reserved: u64, reserved2: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct AllocatorInfo {
    flags: u32, last_error: u32, free_range_count: u32, free_range_capacity: u32,
    owner_count: u32, owner_capacity: u32, total_pages: u64, free_pages: u64,
    owned_pages: u64, free_ranges_pointer: u64, owners_pointer: u64, generation: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct OwnerRange {
    base: u64, page_count: u64, owner_id: u32, flags: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct AccessInfo {
    flags: u32, last_error: u32, mapping_count: u32, mapping_capacity: u32,
    mappings_pointer: u64, allocator_generation: u64, virtual_address_bits: u32,
    reserved: u32,
}

const _: () = {
    assert!(size_of::<ResourceRecord>() == RECORD_BYTES as usize);
    assert!(size_of::<Request>() == REQUEST_BYTES as usize);
    assert!(size_of::<AllocatorInfo>() == ALLOCATOR_BYTES as usize);
    assert!(size_of::<OwnerRange>() == 24);
    assert!(size_of::<AccessInfo>() == ACCESS_BYTES as usize);
};

fn extent(address: u64, bytes: u64, alignment: u64) -> bool {
    address != 0 && bytes != 0 && alignment.is_power_of_two()
        && address & (alignment - 1) == 0 && address.checked_add(bytes).is_some()
}

fn disjoint(a: u64, a_bytes: u64, b: u64, b_bytes: u64) -> bool {
    match (a.checked_add(a_bytes), b.checked_add(b_bytes)) {
        (Some(a_end), Some(b_end)) => a_end <= b || b_end <= a,
        _ => false,
    }
}

fn all_disjoint(spans: &[(u64, u64)]) -> bool {
    for i in 0..spans.len() {
        if !extent(spans[i].0, spans[i].1, 1) { return false; }
        for j in (i + 1)..spans.len() {
            if !disjoint(spans[i].0, spans[i].1, spans[j].0, spans[j].1) {
                return false;
            }
        }
    }
    true
}

fn canonical(address: u64, bits: u32) -> bool {
    let shift = match bits { 48 => 16, 57 => 7, _ => return false };
    (((address << shift) as i64) >> shift) as u64 == address
}

unsafe fn read<T: Copy>(address: u64) -> T {
    // SAFETY: each caller validates the complete extent before the read.
    unsafe { core::ptr::read_volatile(address as *const T) }
}

unsafe fn write<T: Copy>(address: u64, value: T) {
    // SAFETY: each caller validates the complete writable extent before the write.
    unsafe { core::ptr::write_volatile(address as *mut T, value) }
}

fn totals_valid(info: &AllocatorInfo) -> bool {
    info.free_pages.checked_add(info.owned_pages) == Some(info.total_pages)
}

fn snapshot_unchanged(
    info: &AllocatorInfo, free: u64, owned: u64, total: u64, generation: u64,
    free_count: u32, owner_count: u32,
) -> bool {
    info.free_pages == free && info.owned_pages == owned && info.total_pages == total
        && info.generation == generation && info.free_range_count == free_count
        && info.owner_count == owner_count
}

unsafe fn owner_matches(
    owners: u64, index: u32, base: u64, pages: u64, owner_id: u32,
) -> bool {
    let Some(address) = owners.checked_add(u64::from(index) * 24) else { return false; };
    // SAFETY: allocator owner table was checked against its full capacity.
    let row: OwnerRange = unsafe { read(address) };
    row.base == base && row.page_count == pages
        && row.owner_id == owner_id && row.flags == OWNER_VALID
}

unsafe fn access_matches(address: u64, mappings: u64, generation: u64) -> bool {
    // SAFETY: the complete PAGE_ACCESS_INFO extent was checked by the caller.
    let info: AccessInfo = unsafe { read(address) };
    info.flags == ACCESS_VALID && info.last_error == 0 && info.mapping_count == 0
        && info.mapping_capacity == MAX_MAPPINGS && info.mappings_pointer == mappings
        && info.allocator_generation == generation
}

#[cfg(not(test))]
extern "sysv64" {
    fn ap_trampoline_resources_allocate(record: u64, request: u64) -> u32;
    fn ap_trampoline_resources_runtime_smoke_try_acquire_lock() -> u32;
    fn ap_trampoline_resources_runtime_smoke_release_lock(owned: u32) -> u32;
    fn arch_serial_write(data: *const u8);
}

#[cfg(not(test))]
fn serial(message: &'static [u8]) {
    // SAFETY: all call sites pass static NUL-terminated diagnostic strings.
    unsafe { arch_serial_write(message.as_ptr()) }
}

#[cfg(not(test))]
unsafe fn release_and_reconcile(
    allocator: u64, record_address: u64, access_address: u64, mappings: u64,
    width: u32, lock_owned: u32, ownership: &mut u32, result: &mut u32,
) {
    if *ownership & 2 != 0 {
        // SAFETY: the successful allocator call published these exact fields.
        let rec: ResourceRecord = unsafe { read(record_address) };
        let status = unsafe {
            crate::mm::allocator_claim::page_allocator_release(
                allocator, rec.cpu_local_base, rec.cpu_local_page_count, OWNER_LOCAL,
            )
        };
        if status != 0 { *ownership &= !2; }
    }
    if *ownership & 1 != 0 {
        // SAFETY: the successful allocator call published these exact fields.
        let rec: ResourceRecord = unsafe { read(record_address) };
        let status = unsafe {
            crate::mm::allocator_claim::page_allocator_release(
                allocator, rec.stack_base, rec.stack_page_count, OWNER_STACK,
            )
        };
        if status != 0 { *ownership &= !1; }
    }

    if *ownership & 3 != 0 {
        // SAFETY: record and allocator are stable while the mutation lock is held.
        let mut rec: ResourceRecord = unsafe { read(record_address) };
        let info: AllocatorInfo = unsafe { read(allocator) };
        rec.state = RESOURCE_ROLLBACK;
        rec.last_error = ALLOC_ROLLBACK;
        rec.rollback_error = info.last_error;
        unsafe { write(record_address, rec) };
    } else if *ownership & 8 != 0 {
        let initialized = unsafe {
            crate::mm::page_access::page_access_init(
                access_address, mappings, MAX_MAPPINGS, allocator, width,
            )
        };
        let info: AllocatorInfo = unsafe { read(allocator) };
        if initialized == 0
            || !unsafe { access_matches(access_address, mappings, info.generation) }
        {
            if *result == 0 { *result = ACCESS_REBASE_FAILED; }
        }
        *ownership &= !8;
    }

    if *ownership & 3 == 0 && *ownership & 4 != 0 {
        let mut rec: ResourceRecord = unsafe { read(record_address) };
        rec.state = RESOURCE_RELEASED;
        unsafe { write(record_address, rec) };
    }

    // Release is deliberately conditional on the successful acquisition bit.
    let _ = unsafe { ap_trampoline_resources_runtime_smoke_release_lock(lock_owned) };
}

/// Rust implementation of the BSP AP resource runtime smoke.
///
/// SysV64: RDI allocator, RSI resource record, RDX request, RCX access info,
/// R8 access mapping storage, R9D virtual-address width.
///
/// # Safety
/// Each pointer must reference resident writable storage of the ABI size.
/// The caller must be the BSP before the production page-access registry is
/// initialized; this routine obtains the global mutation lock itself.
#[cfg(not(test))]
#[no_mangle]
pub unsafe extern "sysv64" fn ap_trampoline_resources_runtime_smoke(
    allocator: u64, record_address: u64, request_address: u64,
    access_address: u64, mappings: u64, width: u32,
) -> u32 {
    if !extent(allocator, ALLOCATOR_BYTES, 8)
        || !extent(record_address, RECORD_BYTES, 16)
        || !extent(request_address, REQUEST_BYTES, 16)
        || !extent(access_address, ACCESS_BYTES, 8)
        || !extent(mappings, u64::from(MAX_MAPPINGS) * RANGE_BYTES, 8)
        || !matches!(width, 48 | 57)
    {
        return BAD_INPUT;
    }

    // SAFETY: allocator header is a complete aligned ABI object.
    let initial: AllocatorInfo = unsafe { read(allocator) };
    if initial.flags != 1 || initial.free_range_capacity == 0
        || initial.free_range_capacity > MAX_FREE
        || initial.free_range_count > initial.free_range_capacity
        || initial.owner_capacity == 0 || initial.owner_capacity > MAX_OWNERS
        || initial.owner_count > initial.owner_capacity
        || !extent(
            initial.free_ranges_pointer,
            u64::from(initial.free_range_capacity) * 16, 8,
        )
        || !extent(
            initial.owners_pointer,
            u64::from(initial.owner_capacity) * 24, 8,
        )
    {
        return BAD_INPUT;
    }

    let stack_pointer: u64;
    // SAFETY: reading RSP is a register-only observation; it does not touch
    // memory or alter flags. The bounded span covers this routine's locals.
    unsafe {
        core::arch::asm!(
            "mov {}, rsp",
            out(reg) stack_pointer,
            options(nomem, nostack, preserves_flags),
        );
    }
    let spans = [
        (allocator, ALLOCATOR_BYTES),
        (record_address, RECORD_BYTES),
        (request_address, REQUEST_BYTES),
        (access_address, ACCESS_BYTES),
        (mappings, u64::from(MAX_MAPPINGS) * RANGE_BYTES),
        (initial.free_ranges_pointer, u64::from(initial.free_range_capacity) * 16),
        (initial.owners_pointer, u64::from(initial.owner_capacity) * 24),
        (stack_pointer, 4096),
    ];
    if !all_disjoint(&spans) { return BAD_INPUT; }

    // Seed the exact test scenario used by the old assembly smoke.
    let mut rec = ResourceRecord {
        state: RESOURCE_EMPTY, flags: RESOURCE_VALID, apic_id: 0x7e,
        last_error: 0, launch_generation: LAUNCH_GENERATION,
        allocator_info: allocator, allocator_generation: 0,
        stack_base: 0, stack_page_count: 0, cpu_local_base: 0,
        cpu_local_page_count: 0, stack_bytes: PAGE, cpu_local_bytes: PAGE,
        rollback_error: 0, reserved: 0,
    };
    let mut req = Request {
        cpu_local: BAD_VA, launch_generation: LAUNCH_GENERATION,
        virtual_address_bits: 48, ..Request::default()
    };
    unsafe { write(record_address, rec); write(request_address, req); }

    // The helper enforces IF=0 and the shared BSP mutation-lock policy.
    let lock_owned = unsafe { ap_trampoline_resources_runtime_smoke_try_acquire_lock() };
    if lock_owned == 0 { return LOCK_FAILURE; }
    serial(b"Project Assembly: M166 AP smoke lock acquired\r\n\0");

    // Snapshot allocator counters only after serialization is established.
    let before: AllocatorInfo = unsafe { read(allocator) };
    let free_pages = before.free_pages;
    let owned_pages = before.owned_pages;
    let total_pages = before.total_pages;
    let generation = before.generation;
    let free_count = before.free_range_count;
    let owner_count = before.owner_count;

    let mut ownership = 0u32; // bit0 stack, bit1 local, bit2 READY, bit3 access init
    let mut result = 0u32;

    let invalid = unsafe { ap_trampoline_resources_allocate(record_address, request_address) };
    if invalid != ALLOC_INVALID {
        rec = unsafe { read(record_address) };
        if rec.state == RESOURCE_READY { ownership = 7; }
        result = INVALID_REQUEST_ACCEPTED;
    } else {
        rec = unsafe { read(record_address) };
        if rec.state != RESOURCE_EMPTY || rec.last_error != 0
            || rec.allocator_generation != 0
        {
            result = RECORD_MUTATED;
        } else {
            let after: AllocatorInfo = unsafe { read(allocator) };
            if !snapshot_unchanged(
                &after, free_pages, owned_pages, total_pages, generation, free_count, owner_count,
            ) { result = ALLOCATOR_MUTATED; }
        }
    }

    if result == 0 {
        req.cpu_local = LOCAL_VA;
        unsafe { write(request_address, req); }
        let status = unsafe { ap_trampoline_resources_allocate(record_address, request_address) };
        rec = unsafe { read(record_address) };
        if status == 0 {
            ownership = 7;
            serial(b"Project Assembly: M166 AP resources allocated\r\n\0");
        } else {
            if rec.state == RESOURCE_READY { ownership = 7; }
            result = ALLOCATION_FAILED;
        }
    }

    if result == 0 {
        rec = unsafe { read(record_address) };
        if rec.state != RESOURCE_READY || rec.flags != RESOURCE_VALID
            || rec.apic_id != 0x7e || rec.launch_generation != LAUNCH_GENERATION
            || rec.allocator_info != allocator || rec.stack_page_count != 1
            || rec.cpu_local_page_count != 2 || rec.stack_bytes != PAGE
            || rec.cpu_local_bytes != PAGE || rec.last_error != 0 || rec.rollback_error != 0
        { result = RECORD_INVALID; }
    }

    if result == 0 {
        rec = unsafe { read(record_address) };
        let current: AllocatorInfo = unsafe { read(allocator) };
        let Some(expected_generation) = generation.checked_add(2) else {
            result = ACCOUNTING_INVALID;
            return unsafe {
                finish(allocator, record_address, access_address, mappings,
                    width, lock_owned, &mut ownership, &mut result)
            };
        };
        if free_pages.checked_sub(3) != Some(current.free_pages)
            || owned_pages.checked_add(3) != Some(current.owned_pages)
            || current.total_pages != total_pages
            || current.generation != expected_generation
            || rec.allocator_generation != expected_generation
            || owner_count.checked_add(2) != Some(current.owner_count)
            || !totals_valid(&current)
        {
            result = ACCOUNTING_INVALID;
        } else if !unsafe {
            owner_matches(current.owners_pointer, owner_count,
                rec.stack_base, 1, OWNER_STACK)
                && owner_matches(current.owners_pointer, owner_count + 1,
                    rec.cpu_local_base, 2, OWNER_LOCAL)
        } {
            result = OWNER_INVALID;
        } else if rec.stack_base == 0 || rec.cpu_local_base == 0
            || rec.stack_base & (PAGE - 1) != 0
            || rec.cpu_local_base & (PAGE - 1) != 0
            || !disjoint(rec.stack_base, PAGE, rec.cpu_local_base, 2 * PAGE)
            || rec.stack_base.checked_add(PAGE).is_none()
            || rec.cpu_local_base.checked_add(2 * PAGE).is_none()
        {
            result = RECORD_INVALID;
        }
    }

    if result == 0 {
        let initialized = unsafe {
            crate::mm::page_access::page_access_init(
                access_address, mappings, MAX_MAPPINGS, allocator, width,
            )
        };
        if initialized == 0 {
            result = ACCESS_INIT_FAILED;
        } else {
            ownership |= 8;
            serial(b"Project Assembly: M166 empty access registry initialized\r\n\0");
            let current: AllocatorInfo = unsafe { read(allocator) };
            if !unsafe { access_matches(access_address, mappings, current.generation) } {
                result = ACCESS_REGISTRY_INVALID;
            }
        }
    }

    if result == 0 {
        rec = unsafe { read(record_address) };
        let denied = unsafe {
            crate::mm::page_access::page_access_zero_owned(
                access_address, allocator, rec.stack_base, rec.stack_page_count, OWNER_STACK,
            )
        };
        if denied != 0 {
            result = ZERO_WAS_ALLOWED;
        } else {
            let access: AccessInfo = unsafe { read(access_address) };
            if access.last_error != ACCESS_NOT_MAPPED || access.mapping_count != 0 {
                result = ZERO_ERROR_INVALID;
            } else {
                serial(b"Project Assembly: M166 stack zero request rejected as unmapped\r\n\0");
            }
        }
    }

    if result == 0 {
        rec = unsafe { read(record_address) };
        let denied = unsafe {
            crate::mm::page_access::page_access_zero_owned(
                access_address, allocator, rec.cpu_local_base,
                rec.cpu_local_page_count, OWNER_LOCAL,
            )
        };
        if denied != 0 {
            result = ZERO_WAS_ALLOWED;
        } else {
            let access: AccessInfo = unsafe { read(access_address) };
            if access.last_error != ACCESS_NOT_MAPPED || access.mapping_count != 0 {
                result = ZERO_ERROR_INVALID;
            } else {
                serial(b"Project Assembly: M166 CPU-local zero request rejected as unmapped\r\n\0");
            }
        }
    }

    if result == 0 {
        rec = unsafe { read(record_address) };
        let current: AllocatorInfo = unsafe { read(allocator) };
        if generation.checked_add(2) != Some(current.generation)
            || rec.allocator_generation != current.generation
            || owner_count.checked_add(2) != Some(current.owner_count)
        { result = ACCESS_REGISTRY_INVALID; }
    }

    if result == 0 {
        rec = unsafe { read(record_address) };
        let released = unsafe {
            crate::mm::allocator_claim::page_allocator_release(
                allocator, rec.cpu_local_base, rec.cpu_local_page_count, OWNER_LOCAL,
            )
        };
        if released == 0 { result = RELEASE_LOCAL_FAILED; }
        else { ownership &= !2; }
    }

    if result == 0 {
        rec = unsafe { read(record_address) };
        let released = unsafe {
            crate::mm::allocator_claim::page_allocator_release(
                allocator, rec.stack_base, rec.stack_page_count, OWNER_STACK,
            )
        };
        if released == 0 { result = RELEASE_STACK_FAILED; }
        else { ownership &= !1; }
    }

    if result == 0 {
        let current: AllocatorInfo = unsafe { read(allocator) };
        if current.free_pages != free_pages || current.owned_pages != owned_pages
            || current.total_pages != total_pages
            || generation.checked_add(4) != Some(current.generation)
            || current.free_range_count != free_count || current.owner_count != owner_count
        {
            result = FINAL_ACCOUNTING_INVALID;
        } else {
            rec = unsafe { read(record_address) };
            rec.state = RESOURCE_RELEASED;
            unsafe { write(record_address, rec); }
        }
    }

    unsafe {
        finish(allocator, record_address, access_address, mappings, width,
            lock_owned, &mut ownership, &mut result)
    }
}

#[cfg(not(test))]
unsafe fn finish(
    allocator: u64, record: u64, access: u64, mappings: u64, width: u32,
    lock_owned: u32, ownership: &mut u32, result: &mut u32,
) -> u32 {
    unsafe {
        release_and_reconcile(
            allocator, record, access, mappings, width, lock_owned, ownership, result,
        );
    }
    *result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runtime_smoke_extents_must_be_pairwise_disjoint_and_bounded() {
        let valid = [
            (0x1000, 72), (0x2000, 96), (0x3000, 128), (0x4000, 40),
            (0x5000, 256 * 32), (0x8000, 1024 * 16), (0x10000, 256 * 24),
        ];
        assert!(all_disjoint(&valid));
        let mut overlap = valid;
        overlap[3] = (0x2050, 40);
        assert!(!all_disjoint(&overlap));
        let mut wrap = valid;
        wrap[0] = (u64::MAX - 7, 72);
        assert!(!all_disjoint(&wrap));
    }

    #[test]
    fn runtime_smoke_uses_the_same_canonical_and_offset_page_rules() {
        assert!(!canonical(BAD_VA, 48));
        assert!(canonical(LOCAL_VA, 48));
        let offset = LOCAL_VA & (PAGE - 1);
        assert_eq!((PAGE + offset + PAGE - 1) / PAGE, 2);
        assert!(!canonical(LOCAL_VA, 52));
    }

    #[test]
    fn runtime_smoke_checks_allocator_aggregate_accounting() {
        let valid = AllocatorInfo {
            total_pages: 32, free_pages: 29, owned_pages: 3, ..AllocatorInfo::default()
        };
        assert!(totals_valid(&valid));
        let invalid = AllocatorInfo { owned_pages: 2, ..valid };
        assert!(!totals_valid(&invalid));
    }
}
