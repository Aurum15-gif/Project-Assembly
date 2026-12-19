//! Sparse firmware page-table aperture registry storage and validation.
//!
//! Reservation, release, verification, and resolver operations remain in the
//! NASM paging module and share these Rust-owned statics. Symbol names and row
//! layout preserve the existing assembly ABI.

use core::mem::{offset_of, size_of};
use core::ptr::read_volatile;
use super::records::{PagingCommitContext, PagingEditContext, PagingEditPlan, PagingInfo, PagingResult, PagingRootDescriptor, PagingRootSetInfo, PagingSpaceContext, PagingSpaceInfo, PAGING_RESULT_PRESENT, PAGING_RESULT_NO_EXECUTE};

const MAX_RESERVATIONS: u32 = 16;
const APERTURE_SIZE: u64 = 0x1000_0000;
const REGISTRY_VALID: u32 = 1;
const ROW_RESERVED: u32 = 1;
const ROW_BUILDING: u32 = 2;
const ROW_VERIFIED: u32 = 3;
const MAX_MANIFEST_TABLES: u32 = 32_768;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct PagingApertureRow {
    pub root_physical: u64,
    pub root_set_pointer: u64,
    pub root_generation: u64,
    pub root_set_generation: u64,
    pub manifest_generation: u64,
    pub manifest_fingerprint: u64,
    pub manifest_hash: u64,
    pub virtual_base: u64,
    pub virtual_end: u64,
    pub capability: u64,
    pub manifest_count: u32,
    pub virtual_address_bits: u32,
    pub flags: u32,
    pub reserved: u32,
}

impl PagingApertureRow {
    const EMPTY: Self = Self {
        root_physical: 0,
        root_set_pointer: 0,
        root_generation: 0,
        root_set_generation: 0,
        manifest_generation: 0,
        manifest_fingerprint: 0,
        manifest_hash: 0,
        virtual_base: 0,
        virtual_end: 0,
        capability: 0,
        manifest_count: 0,
        virtual_address_bits: 0,
        flags: 0,
        reserved: 0,
    };
}

#[repr(C, align(64))]
pub struct PagingApertureRows([PagingApertureRow; MAX_RESERVATIONS as usize]);

#[no_mangle]
pub static mut paging_aperture_registry_state: u32 = 0;
#[no_mangle]
pub static mut paging_aperture_registry_count: u32 = 0;
#[no_mangle]
pub static mut paging_aperture_token_counter: u64 = 0;
#[no_mangle]
pub static mut paging_aperture_registry_rows: PagingApertureRows =
    PagingApertureRows([PagingApertureRow::EMPTY; MAX_RESERVATIONS as usize]);

extern "C" {
    static mut paging_alias_manifest_hash: u8;
    static paging_alias_manifest_generation: u64;
    static paging_alias_manifest_count: u32;
}

extern "sysv64" {
    fn paging_global_lock_try_acquire() -> u32;
    fn paging_global_lock_release();
    fn paging_root_set_validate_locked(root_set_info: u64) -> u32;
    fn paging_global_lock_is_owned() -> u32;
    fn paging_space_validate_pair(space_info: u64, context: u64) -> u32;
    fn paging_space_validate_ledger(space_info: u64, context: u64) -> u32;
    fn paging_alias_manifest_validate() -> ApertureManifestResult;
    fn paging_alias_manifest_find(page: u64) -> ApertureManifestResult;
    fn paging_walk_virtual(
        paging_info: u64,
        virtual_address: u64,
        resolver: u64,
        resolver_cookie: u64,
        result: *mut PagingResult,
    ) -> u32;
    fn paging_space_checked_table_resolver(table: u64, context: u64) -> u64;
}

#[repr(C)]
#[derive(Clone, Copy)]
struct ApertureManifestResult {
    success: u64,
    value: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct PagingApertureReserveResult {
    pub status: u64,
    pub capability: u64,
}

const _: () = {
    assert!(size_of::<PagingApertureRow>() == 96);
    assert!(offset_of!(PagingApertureRow, root_set_pointer) == 8);
    assert!(offset_of!(PagingApertureRow, root_generation) == 16);
    assert!(offset_of!(PagingApertureRow, root_set_generation) == 24);
    assert!(offset_of!(PagingApertureRow, manifest_generation) == 32);
    assert!(offset_of!(PagingApertureRow, manifest_fingerprint) == 40);
    assert!(offset_of!(PagingApertureRow, manifest_hash) == 48);
    assert!(offset_of!(PagingApertureRow, virtual_base) == 56);
    assert!(offset_of!(PagingApertureRow, virtual_end) == 64);
    assert!(offset_of!(PagingApertureRow, capability) == 72);
    assert!(offset_of!(PagingApertureRow, manifest_count) == 80);
    assert!(offset_of!(PagingApertureRow, virtual_address_bits) == 84);
    assert!(offset_of!(PagingApertureRow, flags) == 88);
    assert!(offset_of!(PagingApertureRow, reserved) == 92);
};

#[cfg(target_os = "none")]
#[inline(always)]
fn registry_storage() -> (*mut u32, *mut u32, *mut u64, *mut PagingApertureRows) {
    let state: *mut u32;
    let count: *mut u32;
    let token: *mut u64;
    let rows: *mut PagingApertureRows;
    // SAFETY: LEA computes the four permanent symbol addresses without
    // dereferencing them and emits supported image-relative PC32 relocations.
    unsafe {
        core::arch::asm!(
            "lea {}, [rip + {}]",
            "lea {}, [rip + {}]",
            "lea {}, [rip + {}]",
            "lea {}, [rip + {}]",
            out(reg) state, sym paging_aperture_registry_state,
            out(reg) count, sym paging_aperture_registry_count,
            out(reg) token, sym paging_aperture_token_counter,
            out(reg) rows, sym paging_aperture_registry_rows,
            options(nomem, nostack, preserves_flags),
        );
    }
    (state, count, token, rows)
}

#[cfg(not(target_os = "none"))]
#[inline(always)]
fn registry_storage() -> (*mut u32, *mut u32, *mut u64, *mut PagingApertureRows) {
    (
        core::ptr::addr_of_mut!(paging_aperture_registry_state),
        core::ptr::addr_of_mut!(paging_aperture_registry_count),
        core::ptr::addr_of_mut!(paging_aperture_token_counter),
        core::ptr::addr_of_mut!(paging_aperture_registry_rows),
    )
}

#[cfg(target_os = "none")]
#[inline(always)]
fn manifest_metadata() -> (u64, u32) {
    let generation: *const u64;
    let count: *const u32;
    // SAFETY: LEA obtains the fixed manifest metadata addresses as PC-relative
    // references; volatile reads below observe their current published values.
    unsafe {
        core::arch::asm!(
            "lea {}, [rip + {}]",
            "lea {}, [rip + {}]",
            out(reg) generation, sym paging_alias_manifest_generation,
            out(reg) count, sym paging_alias_manifest_count,
            options(nomem, nostack, preserves_flags),
        );
        (read_volatile(generation), read_volatile(count))
    }
}

#[cfg(not(target_os = "none"))]
#[inline(always)]
fn manifest_metadata() -> (u64, u32) {
    // SAFETY: the host fixture exposes these ABI-compatible metadata symbols.
    unsafe {
        (
            read_volatile(core::ptr::addr_of!(paging_alias_manifest_generation)),
            read_volatile(core::ptr::addr_of!(paging_alias_manifest_count)),
        )
    }
}

#[cfg(target_os = "none")]
#[inline(always)]
fn checked_table_resolver_address() -> u64 {
    let address: u64;
    // SAFETY: LEA takes the address of the external resolver using a supported
    // image-relative relocation and does not invoke the function.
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

#[cfg(target_os = "none")]
#[inline(always)]
fn interrupts_enabled() -> bool {
    let flags: u64;
    // SAFETY: PUSHFQ/POP reads RFLAGS without changing interrupt state.
    unsafe {
        core::arch::asm!("pushfq", "pop {}", out(reg) flags, options(nomem));
    }
    flags & (1 << 9) != 0
}

#[cfg(not(target_os = "none"))]
extern "sysv64" {
    fn paging_aperture_host_interrupts_enabled() -> u32;
}

#[cfg(not(target_os = "none"))]
#[inline(always)]
fn interrupts_enabled() -> bool {
    // SAFETY: the host fixture supplies a deterministic IF-state query.
    unsafe { paging_aperture_host_interrupts_enabled() != 0 }
}

#[cfg(target_os = "none")]
#[inline(always)]
fn manifest_hash_address() -> u64 {
    let address: u64;
    // SAFETY: LEA obtains the existing Rust manifest table address with a
    // supported image-relative relocation. No table memory is dereferenced.
    unsafe {
        core::arch::asm!(
            "lea {}, [rip + {}]",
            out(reg) address,
            sym paging_alias_manifest_hash,
            options(nomem, nostack, preserves_flags),
        );
    }
    address
}

#[cfg(not(target_os = "none"))]
#[inline(always)]
fn manifest_hash_address() -> u64 {
    // SAFETY: the host harness supplies the same exported identity symbol.
    unsafe { core::ptr::addr_of_mut!(paging_alias_manifest_hash) as u64 }
}

/// Validate the aperture registry shared by sparse page-table reservation.
///
/// EAX is 1 for a valid empty or populated registry and 0 for any busy,
/// over-capacity, malformed, stale-token, or overlapping state.
#[no_mangle]
pub extern "sysv64" fn paging_aperture_registry_validate_internal() -> u32 {
    let (state_ptr, count_ptr, token_ptr, rows_ptr) = registry_storage();
    // SAFETY: all addresses refer to permanent, aligned registry statics.
    let state = unsafe { read_volatile(state_ptr) };
    let count = unsafe { read_volatile(count_ptr) };
    if state == 0 {
        return u32::from(count == 0);
    }
    if state != REGISTRY_VALID || count > MAX_RESERVATIONS {
        return 0;
    }
    let token_counter = unsafe { read_volatile(token_ptr) };
    let rows = rows_ptr as *const PagingApertureRow;
    let expected_manifest_hash = manifest_hash_address();

    for index in 0..count {
        // SAFETY: count is bounded by the 16-row, 64-byte-aligned static table.
        let row = unsafe { read_volatile(rows.add(index as usize)) };
        if row.root_set_pointer == 0
            || row.root_set_pointer & 7 != 0
            || row.root_physical == 0
            || row.root_physical & 0xFFF != 0
            || row.root_generation == 0
            || row.root_set_generation == 0
            || row.root_set_generation != row.manifest_generation
            || row.manifest_hash != expected_manifest_hash
            || row.virtual_base & (APERTURE_SIZE - 1) != 0
            || row.capability == 0
            || row.capability > token_counter
            || !(1..=MAX_MANIFEST_TABLES).contains(&row.manifest_count)
            || !matches!(row.flags, ROW_RESERVED | ROW_BUILDING | ROW_VERIFIED)
            || row.reserved != 0
        {
            return 0;
        }
        let Some(expected_end) = row.virtual_base.checked_add(APERTURE_SIZE) else {
            return 0;
        };
        if row.virtual_end != expected_end
            || !matches!(row.virtual_address_bits, 48 | 57)
            || super::guard_canonical::paging_guard_canonical_range(
                row.virtual_base,
                APERTURE_SIZE,
                row.virtual_address_bits,
            ) == 0
        {
            return 0;
        }

        for previous_index in 0..index {
            // SAFETY: previous_index is within the already validated prefix.
            let previous = unsafe { read_volatile(rows.add(previous_index as usize)) };
            if previous.capability == row.capability {
                return 0;
            }
            if previous.root_physical == row.root_physical
                && row.virtual_base < previous.virtual_end
                && previous.virtual_base < row.virtual_end
            {
                return 0;
            }
        }
    }
    1
}


const ERROR_INPUT: u32 = 45;
const ERROR_RESERVED: u32 = 53;
const ERROR_REGISTRY: u32 = 55;

/// Check whether a root-scoped virtual interval intersects a reserved aperture.
///
/// RDI = root physical, RSI = virtual base, RDX = nonzero byte length.
/// EAX = 0 when clear, 53 when reserved, 55 for corrupt registry, or 45
/// for malformed input.
#[no_mangle]
pub extern "sysv64" fn paging_aperture_check_range(
    root_physical: u64,
    virtual_base: u64,
    byte_length: u64,
) -> u32 {
    if root_physical == 0
        || root_physical & 0xFFF != 0
        || byte_length == 0
    {
        return ERROR_INPUT;
    }
    let Some(range_end) = virtual_base.checked_add(byte_length) else {
        return ERROR_INPUT;
    };

    let (state_ptr, count_ptr, _, rows_ptr) = registry_storage();
    // SAFETY: registry addresses refer to permanent, aligned statics. The
    // state marker and count are read with volatile semantics like the NASM
    // reader this function replaces.
    let state = unsafe { read_volatile(state_ptr) };
    if state == 0 {
        return if unsafe { read_volatile(count_ptr) } == 0 {
            0
        } else {
            ERROR_REGISTRY
        };
    }
    if paging_aperture_registry_validate_internal() == 0 {
        return ERROR_REGISTRY;
    }

    let count = unsafe { read_volatile(count_ptr) };
    let rows = rows_ptr as *const PagingApertureRow;
    for index in 0..count {
        // SAFETY: the registry validator bounded count and verified each row.
        let row = unsafe { read_volatile(rows.add(index as usize)) };
        if row.root_physical != root_physical {
            continue;
        }
        if range_end > row.virtual_base && virtual_base < row.virtual_end {
            return ERROR_RESERVED;
        }
    }
    0
}


const PAGE_SIZE: u64 = 4096;
const ERROR_NOT_PRESENT: u32 = 7;
const SPACE_VALID: u32 = 1;
const SPACE_SEALED: u32 = 1 << 1;
const SPACE_EVER_ACTIVATED: u32 = 1 << 2;
const SPACE_TLB_FLUSH_REQUIRED: u32 = 1 << 3;
const SPACE_RETIRING: u32 = 1 << 4;
const SPACE_DESTROYED: u32 = 1 << 5;
const SPACE_REJECTED: u32 = SPACE_EVER_ACTIVATED | SPACE_RETIRING | SPACE_DESTROYED;
const ROOT_DESCRIPTOR_VALID_INACTIVE: u32 = 1 | 4;

/// A lifecycle-ledger mapping row, matching PAGING_SPACE_MAPPING.
#[repr(C)]
#[derive(Clone, Copy)]
struct ApertureSpaceMapping {
    virtual_base: u64,
    physical_base: u64,
    page_count: u64,
    owner_id: u32,
    map_flags: u32,
    flags: u32,
    reserved: u32,
}

const _: () = assert!(size_of::<ApertureSpaceMapping>() == 40);

fn reserve_result(status: u32, capability: u64) -> PagingApertureReserveResult {
    PagingApertureReserveResult {
        status: u64::from(status),
        capability,
    }
}

fn aligned_record(address: u64, bytes: usize) -> bool {
    address != 0 && address & 7 == 0 && address.checked_add(bytes as u64).is_some()
}

unsafe fn reserve_locked(
    root_set_info: u64,
    space_info: u64,
    context: u64,
    virtual_base: u64,
) -> PagingApertureReserveResult {
    // SAFETY: exported entry validated these aligned records; the global lock
    // serializes root inventory, mappings, page tables, and registry mutations.
    if unsafe { paging_root_set_validate_locked(root_set_info) } != 1 {
        return reserve_result(49, 0);
    }
    if unsafe { paging_space_validate_pair(space_info, context) } != 0 {
        return reserve_result(48, 0);
    }
    let space = unsafe { core::ptr::read(space_info as *const PagingSpaceInfo) };
    if space.flags & SPACE_SEALED == 0 || space.flags & SPACE_REJECTED != 0 {
        return reserve_result(48, 0);
    }
    if unsafe { paging_space_validate_ledger(space_info, context) } != 0 {
        return reserve_result(48, 0);
    }
    if unsafe { paging_root_set_validate_locked(root_set_info) } != 1 {
        return reserve_result(49, 0);
    }

    // SAFETY: the root-set validator establishes a readable sealed descriptor
    // table; all subsequent reads occur while its mutation lock is held.
    let root_set = unsafe { core::ptr::read(root_set_info as *const PagingRootSetInfo) };
    let (manifest_generation, manifest_count) = manifest_metadata();
    if root_set.generation != manifest_generation || root_set.generation == 0 {
        return reserve_result(50, 0);
    }
    // SAFETY: the alias-manifest validator returns the established RAX/RDX
    // two-register result and the mutation lock prevents concurrent changes.
    let manifest = unsafe { paging_alias_manifest_validate() };
    if manifest.success != 1 || !(1..=MAX_MANIFEST_TABLES).contains(&manifest_count) {
        return reserve_result(50, 0);
    }

    // SAFETY: paging_space_validate_pair established this context and its
    // target PAGING_INFO are readable for the duration of the locked call.
    let space_context = unsafe { core::ptr::read(context as *const PagingSpaceContext) };
    let target_info_address = space_context.target_paging_info;
    if !aligned_record(target_info_address, size_of::<PagingInfo>()) {
        return reserve_result(48, 0);
    }
    let target = unsafe { core::ptr::read(target_info_address as *const PagingInfo) };
    if target.root_physical != space.root_physical
        || !matches!(target.virtual_address_bits, 48 | 57)
        || space.root_physical == 0
        || space.root_physical & (PAGE_SIZE - 1) != 0
    {
        return reserve_result(48, 0);
    }

    // The candidate must be a valid inactive descriptor in this sealed set.
    if root_set.count == 0
        || root_set.count > root_set.capacity
        || root_set.capacity > 64
        || !aligned_record(
            root_set.roots_pointer,
            usize::try_from(root_set.capacity)
                .ok()
                .and_then(|n| n.checked_mul(size_of::<PagingRootDescriptor>()))
                .unwrap_or(usize::MAX),
        )
    {
        return reserve_result(49, 0);
    }
    let descriptors = root_set.roots_pointer as *const PagingRootDescriptor;
    let mut target_found = false;
    for index in 0..root_set.count {
        let descriptor = unsafe { core::ptr::read(descriptors.add(index as usize)) };
        if descriptor.paging_info == target_info_address {
            target_found = descriptor.flags == ROOT_DESCRIPTOR_VALID_INACTIVE;
            break;
        }
    }
    if !target_found {
        return reserve_result(49, 0);
    }

    if super::guard_canonical::paging_guard_canonical_range(
        virtual_base,
        APERTURE_SIZE,
        target.virtual_address_bits,
    ) == 0
    {
        return reserve_result(51, 0);
    }
    if super::guard_registry::paging_guard_check_range(
        space.root_physical,
        virtual_base,
        APERTURE_SIZE,
    ) != 0
        || paging_aperture_check_range(space.root_physical, virtual_base, APERTURE_SIZE) != 0
    {
        return reserve_result(53, 0);
    }

    // Existing lifecycle-ledger rows may not intersect any aperture byte,
    // including sparse holes. Ledger validation above bounds the initialized
    // prefix and mapping table; arithmetic here remains checked as a second line.
    if space.mapping_count > space.mapping_capacity
        || space.mapping_capacity > 256
        || (space.mapping_count != 0 && !aligned_record(
            space.mappings_pointer,
            (space.mapping_count as usize).saturating_mul(size_of::<ApertureSpaceMapping>()),
        ))
    {
        return reserve_result(48, 0);
    }
    let mappings = space.mappings_pointer as *const ApertureSpaceMapping;
    for index in 0..space.mapping_count {
        let mapping = unsafe { core::ptr::read(mappings.add(index as usize)) };
        let Some(mapping_length) = mapping.page_count.checked_mul(PAGE_SIZE) else {
            return reserve_result(48, 0);
        };
        let Some(mapping_end) = mapping.virtual_base.checked_add(mapping_length) else {
            return reserve_result(48, 0);
        };
        let Some(aperture_end) = virtual_base.checked_add(APERTURE_SIZE) else {
            return reserve_result(51, 0);
        };
        if virtual_base < mapping_end && mapping.virtual_base < aperture_end {
            return reserve_result(53, 0);
        }
    }

    // Every one of the 65,536 4-KiB slots, including holes, must be absent
    // before the sparse 256-MiB aperture is published.
    let resolver = checked_table_resolver_address();
    for slot in 0..(APERTURE_SIZE / PAGE_SIZE) {
        let Some(offset) = slot.checked_mul(PAGE_SIZE) else {
            return reserve_result(51, 0);
        };
        let Some(virtual_address) = virtual_base.checked_add(offset) else {
            return reserve_result(51, 0);
        };
        let mut result = PagingResult::default();
        // SAFETY: target paging info, resolver context and output record are
        // valid for this synchronous read-only checked page-table walk.
        let status = unsafe {
            paging_walk_virtual(
                target_info_address,
                virtual_address,
                resolver,
                context,
                &mut result,
            )
        };
        if status != ERROR_NOT_PRESENT {
            return reserve_result(52, 0);
        }
    }

    // Revalidate sealed identities after all page-table walks.
    if unsafe { paging_root_set_validate_locked(root_set_info) } != 1 {
        return reserve_result(56, 0);
    }
    let current_root_set = unsafe { core::ptr::read(root_set_info as *const PagingRootSetInfo) };
    if current_root_set.generation != root_set.generation
        || unsafe { paging_space_validate_pair(space_info, context) } != 0
    {
        return reserve_result(56, 0);
    }
    let current_space = unsafe { core::ptr::read(space_info as *const PagingSpaceInfo) };
    if current_space.generation != space.generation {
        return reserve_result(56, 0);
    }

    let (state_ptr, count_ptr, token_ptr, rows_ptr) = registry_storage();
    let count = unsafe { read_volatile(count_ptr) };
    let token = unsafe { read_volatile(token_ptr) };
    if count >= MAX_RESERVATIONS || token == u64::MAX {
        return reserve_result(54, 0);
    }
    let Some(capability) = token.checked_add(1) else {
        return reserve_result(54, 0);
    };
    if capability == 0 {
        return reserve_result(54, 0);
    }

    let row = PagingApertureRow {
        root_physical: space.root_physical,
        root_set_pointer: root_set_info,
        root_generation: space.generation,
        root_set_generation: root_set.generation,
        manifest_generation: root_set.generation,
        manifest_fingerprint: manifest.value,
        manifest_hash: manifest_hash_address(),
        virtual_base,
        virtual_end: virtual_base + APERTURE_SIZE,
        capability,
        manifest_count,
        virtual_address_bits: target.virtual_address_bits,
        flags: ROW_RESERVED,
        reserved: 0,
    };
    let rows = rows_ptr as *mut PagingApertureRow;
    // Publish the token before the busy marker as the original NASM writer
    // did; no reader can accept new rows until the final valid-state store.
    unsafe {
        core::ptr::write_volatile(token_ptr, capability);
        core::ptr::write_volatile(state_ptr, 2);
    }
    core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
    unsafe {
        core::ptr::write_volatile(rows.add(count as usize), row);
        core::ptr::write_volatile(count_ptr, count + 1);
    }
    core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
    unsafe {
        core::ptr::write_volatile(state_ptr, REGISTRY_VALID);
    }
    reserve_result(0, capability)
}

/// Atomically reserve a 256-MiB sparse firmware page-table aperture.
///
/// RDI=root-set info, RSI=space info, RDX=space context, RCX=aligned VA.
/// Returns RAX=status and RDX=opaque capability under the SysV AMD64 ABI.
///
/// # Safety
/// The three pointers must remain readable, aligned ABI records throughout
/// the call. The root set, space, target page tables and ledgers must satisfy
/// their respective validators before and during the serialized operation.
#[no_mangle]
pub unsafe extern "sysv64" fn paging_aperture_reserve(
    root_set_info: u64,
    space_info: u64,
    context: u64,
    virtual_base: u64,
) -> PagingApertureReserveResult {
    if !aligned_record(root_set_info, size_of::<PagingRootSetInfo>())
        || !aligned_record(space_info, size_of::<PagingSpaceInfo>())
        || !aligned_record(context, size_of::<PagingSpaceContext>())
    {
        return reserve_result(45, 0);
    }
    if virtual_base & (APERTURE_SIZE - 1) != 0 {
        return reserve_result(51, 0);
    }
    if interrupts_enabled() {
        return reserve_result(46, 0);
    }
    // SAFETY: the kernel lock API enforces current-CPU ownership and IF=0.
    if unsafe { paging_global_lock_try_acquire() } == 0 {
        return reserve_result(47, 0);
    }
    // SAFETY: the lock remains owned until the status/capability tuple is final.
    let result = unsafe {
        reserve_locked(root_set_info, space_info, context, virtual_base)
    };
    // SAFETY: the successful try-acquire above is released exactly once.
    unsafe { paging_global_lock_release() };
    result
}


/// Release a sparse aperture only after its complete virtual extent is empty.
///
/// RDI=root-set info, RSI=space info, RDX=space context, RCX=exact capability.
/// Returns the existing PAGING_APERTURE_ERROR_* status in EAX.
///
/// # Safety
/// All three pointers must reference live aligned ABI records and the target
/// page tables and ledger must remain stable for the duration of the call.
#[no_mangle]
pub unsafe extern "sysv64" fn paging_aperture_release(
    root_set_info: u64,
    space_info: u64,
    context: u64,
    capability: u64,
) -> u32 {
    if !aligned_record(root_set_info, size_of::<PagingRootSetInfo>())
        || !aligned_record(space_info, size_of::<PagingSpaceInfo>())
        || !aligned_record(context, size_of::<PagingSpaceContext>())
        || capability == 0
    {
        return 45;
    }
    if interrupts_enabled() {
        return 46;
    }
    // SAFETY: the kernel lock enforces current-CPU ownership and IF=0.
    if unsafe { paging_global_lock_try_acquire() } == 0 {
        return 47;
    }

    // SAFETY: all referenced records stay live while this CPU owns the
    // mutation lock; release the lock after every status path.
    let status = unsafe {
        release_locked(root_set_info, space_info, context, capability)
    };
    // SAFETY: successful lock acquisition above is released exactly once.
    unsafe { paging_global_lock_release() };
    status
}

unsafe fn release_locked(
    root_set_info: u64,
    space_info: u64,
    context: u64,
    capability: u64,
) -> u32 {
    if unsafe { paging_root_set_validate_locked(root_set_info) } != 1 {
        return 49;
    }
    if unsafe { paging_space_validate_pair(space_info, context) } != 0
        || unsafe { paging_space_validate_ledger(space_info, context) } != 0
    {
        return 48;
    }

    // SAFETY: pair validation establishes the target record is readable.
    let space = unsafe { core::ptr::read(space_info as *const PagingSpaceInfo) };
    let space_context = unsafe { core::ptr::read(context as *const PagingSpaceContext) };
    if !aligned_record(space_context.target_paging_info, size_of::<PagingInfo>()) {
        return 48;
    }

    // The target root must still be a valid inactive member of this root set.
    let root_set = unsafe { core::ptr::read(root_set_info as *const PagingRootSetInfo) };
    if root_set.count == 0
        || root_set.count > root_set.capacity
        || root_set.capacity > 64
        || !aligned_record(
            root_set.roots_pointer,
            (root_set.capacity as usize).saturating_mul(size_of::<PagingRootDescriptor>()),
        )
    {
        return 49;
    }
    let descriptors = root_set.roots_pointer as *const PagingRootDescriptor;
    let mut target_found = false;
    for index in 0..root_set.count {
        let descriptor = unsafe { core::ptr::read(descriptors.add(index as usize)) };
        if descriptor.paging_info == space_context.target_paging_info {
            target_found = descriptor.flags == ROOT_DESCRIPTOR_VALID_INACTIVE;
            break;
        }
    }
    if !target_found {
        return 49;
    }

    if paging_aperture_registry_validate_internal() == 0 {
        return 55;
    }
    let (state_ptr, count_ptr, _, rows_ptr) = registry_storage();
    let count = unsafe { read_volatile(count_ptr) };
    let rows = rows_ptr as *const PagingApertureRow;
    let mut found_index = None;
    for index in 0..count {
        // SAFETY: the validator bounded count and verified every initialized row.
        let row = unsafe { read_volatile(rows.add(index as usize)) };
        if row.root_physical == space.root_physical
            && row.root_set_pointer == root_set_info
            && row.root_generation == space.generation
            && row.capability == capability
        {
            found_index = Some(index);
            break;
        }
    }
    let Some(index) = found_index else {
        return 56;
    };
    let row = unsafe { read_volatile(rows.add(index as usize)) };
    let virtual_base = row.virtual_base;

    // A stale ledger row still reserves the aperture; it must be explicitly
    // removed before the capability can be released.
    if space.mapping_count > space.mapping_capacity
        || space.mapping_capacity > 256
        || (space.mapping_count != 0 && !aligned_record(
            space.mappings_pointer,
            (space.mapping_count as usize).saturating_mul(size_of::<ApertureSpaceMapping>()),
        ))
    {
        return 48;
    }
    let mappings = space.mappings_pointer as *const ApertureSpaceMapping;
    let Some(aperture_end) = virtual_base.checked_add(APERTURE_SIZE) else {
        return 55;
    };
    for mapping_index in 0..space.mapping_count {
        let mapping = unsafe { core::ptr::read(mappings.add(mapping_index as usize)) };
        let Some(mapping_length) = mapping.page_count.checked_mul(PAGE_SIZE) else {
            return 48;
        };
        let Some(mapping_end) = mapping.virtual_base.checked_add(mapping_length) else {
            return 48;
        };
        if virtual_base < mapping_end && mapping.virtual_base < aperture_end {
            return 53;
        }
    }

    // Release only after all 65,536 leaves, including holes, are absent.
    let resolver = checked_table_resolver_address();
    for slot in 0..(APERTURE_SIZE / PAGE_SIZE) {
        let Some(offset) = slot.checked_mul(PAGE_SIZE) else {
            return 55;
        };
        let Some(virtual_address) = virtual_base.checked_add(offset) else {
            return 55;
        };
        let mut result = PagingResult::default();
        // SAFETY: the checked resolver and validated target remain live under
        // the global mutation lock for this read-only page-table walk.
        let status = unsafe {
            paging_walk_virtual(
                space_context.target_paging_info,
                virtual_address,
                resolver,
                context,
                &mut result,
            )
        };
        if status != ERROR_NOT_PRESENT {
            return 52;
        }
    }

    let (state_ptr, count_ptr, _, rows_mut_ptr) = registry_storage();
    unsafe { core::ptr::write_volatile(state_ptr, 2) };
    core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);

    let current_count = count;
    let last_index = current_count - 1;
    let rows_mut = rows_mut_ptr as *mut PagingApertureRow;
    if index != last_index {
        let replacement = unsafe { read_volatile(rows_mut.add(last_index as usize)) };
        unsafe {
            core::ptr::write_volatile(rows_mut.add(index as usize), replacement);
        }
    }
    let new_count = current_count - 1;
    unsafe {
        core::ptr::write_volatile(count_ptr, new_count);
        core::ptr::write_volatile(rows_mut.add(new_count as usize), PagingApertureRow::EMPTY);
    }
    core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
    unsafe {
        core::ptr::write_volatile(
            state_ptr,
            if new_count == 0 { 0 } else { REGISTRY_VALID },
        );
    }
    0
}


/// Query whether any sparse aperture capability belongs to a root.
///
/// RDI=root physical; EAX=0 clear, 1 reserved, 2 invalid/corrupt registry.
/// The caller holds the shared page-table mutation lock during teardown.
#[no_mangle]
pub extern "sysv64" fn paging_aperture_root_has_reservation(root_physical: u64) -> u32 {
    if root_physical == 0 || root_physical & 0xFFF != 0 {
        return 2;
    }
    if paging_aperture_registry_validate_internal() == 0 {
        return 2;
    }
    let (_, count_ptr, _, rows_ptr) = registry_storage();
    // SAFETY: validation bounded the count and the static row array remains
    // resident; callers serialize compaction with the shared mutation lock.
    let count = unsafe { read_volatile(count_ptr) };
    let rows = rows_ptr as *const PagingApertureRow;
    for index in 0..count {
        // SAFETY: index is within the bounded, validated registry prefix.
        let row = unsafe { read_volatile(rows.add(index as usize)) };
        if row.root_physical == root_physical {
            return 1;
        }
    }
    0
}


const MAP_FLAG_NX: u32 = 1 << 2;
const PAGE_OWNER_PAGE_TABLE: u32 = 2;
const MANIFEST_HASH_SLOTS: u64 = 65_536;

/// Authorize one page-table-owned 4-KiB leaf inside a reserved sparse aperture.
///
/// RDI=PAGING_EDIT_CONTEXT *, RSI=virtual address, RDX=physical address,
/// ECX=map flags, R8=byte length. EAX=0 only for the exact authorized
/// manifest page at its deterministic sparse slot, otherwise 53.
///
/// # Safety
/// The edit context must reference a live validated PAGING_INFO for the
/// duration of the call. The registry and manifest are stable under the
/// caller's existing shared page-table mutation lock.
#[no_mangle]
pub unsafe extern "sysv64" fn paging_aperture_authorize_plan(
    edit_context: u64,
    virtual_address: u64,
    physical_address: u64,
    map_flags: u32,
    byte_length: u64,
) -> u32 {
    if !aligned_record(edit_context, size_of::<PagingEditContext>())
        || byte_length != PAGE_SIZE
        || map_flags != MAP_FLAG_NX
        || virtual_address & (PAGE_SIZE - 1) != 0
        || physical_address == 0
        || physical_address & (PAGE_SIZE - 1) != 0
    {
        return ERROR_RESERVED;
    }

    // SAFETY: the caller provides a live aligned edit context.
    let edit = unsafe { core::ptr::read(edit_context as *const PagingEditContext) };
    if edit.target_owner_id != PAGE_OWNER_PAGE_TABLE
        || edit.reserved == 0
        || !aligned_record(edit.paging_info, size_of::<PagingInfo>())
    {
        return ERROR_RESERVED;
    }
    // SAFETY: the caller keeps the paging-info snapshot live through this check.
    let paging = unsafe { core::ptr::read(edit.paging_info as *const PagingInfo) };
    let root_physical = paging.root_physical;
    if root_physical == 0 || root_physical & (PAGE_SIZE - 1) != 0 {
        return ERROR_RESERVED;
    }

    if paging_aperture_registry_validate_internal() == 0 {
        return ERROR_RESERVED;
    }
    let (_, count_ptr, _, rows_ptr) = registry_storage();
    // SAFETY: validation bounds count and the caller holds the shared mutation
    // lock, so registry compaction cannot race this lookup.
    let count = unsafe { read_volatile(count_ptr) };
    let rows = rows_ptr as *const PagingApertureRow;
    let mut matched = None;
    for index in 0..count {
        // SAFETY: index is within the validated fixed-capacity registry.
        let row = unsafe { read_volatile(rows.add(index as usize)) };
        if row.root_physical == root_physical && row.capability == edit.reserved {
            matched = Some(row);
            break;
        }
    }
    let Some(row) = matched else {
        return ERROR_RESERVED;
    };
    if !matches!(row.flags, ROW_RESERVED | ROW_BUILDING)
        || row.virtual_address_bits != paging.virtual_address_bits
    {
        return ERROR_RESERVED;
    }

    let (manifest_generation, manifest_count) = manifest_metadata();
    if row.manifest_generation != manifest_generation
        || row.manifest_hash != manifest_hash_address()
        || row.manifest_count != manifest_count
    {
        return ERROR_RESERVED;
    }
    if virtual_address < row.virtual_base || virtual_address >= row.virtual_end {
        return ERROR_RESERVED;
    }
    let Some(offset) = virtual_address.checked_sub(row.virtual_base) else {
        return ERROR_RESERVED;
    };
    let slot = offset / PAGE_SIZE;
    if slot >= MANIFEST_HASH_SLOTS {
        return ERROR_RESERVED;
    }

    // SAFETY: caller serializes access to the immutable published manifest.
    let manifest = unsafe { paging_alias_manifest_find(physical_address) };
    if manifest.success != 1 || manifest.value != slot {
        return ERROR_RESERVED;
    }
    0
}


const ERROR_STALE: u32 = 56;

/// Revalidate an aperture capability immediately before publishing a PTE.
///
/// RDI=PAGING_COMMIT_CONTEXT *, RSI=PAGING_EDIT_PLAN *; EAX=0 if the commit
/// is unrestricted or exactly authorized, otherwise ERROR_STALE. The caller
/// owns the global mutation lock and has interrupts disabled.
///
/// # Safety
/// The commit and edit contexts, plan, target paging info, space record, root
/// set, and manifest must remain live for this synchronous call.
#[no_mangle]
pub unsafe extern "sysv64" fn paging_aperture_authorize_commit(
    commit_context: u64,
    plan: u64,
) -> u32 {
    if !aligned_record(commit_context, size_of::<PagingCommitContext>())
        || !aligned_record(plan, size_of::<PagingEditPlan>())
    {
        return ERROR_INPUT;
    }

    // SAFETY: caller supplies aligned, live commit and plan records.
    let commit = unsafe { core::ptr::read(commit_context as *const PagingCommitContext) };
    if !aligned_record(commit.edit_context, size_of::<PagingEditContext>()) {
        return ERROR_STALE;
    }
    // SAFETY: validated edit-context pointer remains live during this call.
    let edit = unsafe { core::ptr::read(commit.edit_context as *const PagingEditContext) };

    // Ordinary page-table commits carry neither an aperture capability nor a
    // space pointer and do not need aperture authorization.
    if edit.reserved == 0 {
        return if commit.reserved == 0 { 0 } else { ERROR_STALE };
    }
    if !aligned_record(commit.reserved, size_of::<PagingSpaceInfo>()) {
        return ERROR_STALE;
    }
    if interrupts_enabled() || unsafe { paging_global_lock_is_owned() } != 1 {
        return ERROR_STALE;
    }

    // SAFETY: a live immutable edit plan is supplied by the commit backend.
    let edit_plan = unsafe { core::ptr::read(plan as *const PagingEditPlan) };
    if edit_plan.root_physical == 0 || edit_plan.root_physical & (PAGE_SIZE - 1) != 0 {
        return ERROR_STALE;
    }
    // SAFETY: the context's reserved pointer is a caller-owned paging-space record.
    let space = unsafe { core::ptr::read(commit.reserved as *const PagingSpaceInfo) };
    if space.root_physical != edit_plan.root_physical
        || space.flags & SPACE_VALID == 0
        || space.flags & SPACE_SEALED == 0
        || space.flags & SPACE_REJECTED != 0
    {
        return ERROR_STALE;
    }

    if paging_aperture_registry_validate_internal() == 0 {
        return ERROR_STALE;
    }
    let (_, count_ptr, _, rows_ptr) = registry_storage();
    // SAFETY: registry validation bounds count; the caller's mutation lock
    // prevents row compaction or publication during this lookup.
    let count = unsafe { read_volatile(count_ptr) };
    let rows = rows_ptr as *const PagingApertureRow;
    let mut matched_index = None;
    let mut matched_row = None;
    for index in 0..count {
        // SAFETY: index lies within the validated fixed-capacity registry.
        let row = unsafe { read_volatile(rows.add(index as usize)) };
        if row.root_physical == space.root_physical && row.capability == edit.reserved {
            matched_index = Some(index);
            matched_row = Some(row);
            break;
        }
    }
    let Some(index) = matched_index else {
        return ERROR_STALE;
    };
    let Some(row) = matched_row else {
        return ERROR_STALE;
    };
    if row.root_generation != space.generation
        || row.root_set_pointer == 0
        || !aligned_record(row.root_set_pointer, size_of::<PagingRootSetInfo>())
    {
        return ERROR_STALE;
    }

    // SAFETY: the root-set validator checks the descriptor table and backing
    // records before they are traversed below.
    if unsafe { paging_root_set_validate_locked(row.root_set_pointer) } != 1 {
        return ERROR_STALE;
    }
    let root_set = unsafe {
        core::ptr::read(row.root_set_pointer as *const PagingRootSetInfo)
    };
    if root_set.generation != row.root_set_generation
        || root_set.generation != row.manifest_generation
        || root_set.count > root_set.capacity
        || root_set.capacity > 64
        || !aligned_record(
            root_set.roots_pointer,
            (root_set.capacity as usize).saturating_mul(size_of::<PagingRootDescriptor>()),
        )
    {
        return ERROR_STALE;
    }

    if !aligned_record(edit.paging_info, size_of::<PagingInfo>()) {
        return ERROR_STALE;
    }
    let descriptors = root_set.roots_pointer as *const PagingRootDescriptor;
    let mut target_is_inactive_member = false;
    for descriptor_index in 0..root_set.count {
        // SAFETY: root-set validation bounded and aligned the descriptor table.
        let descriptor = unsafe { core::ptr::read(descriptors.add(descriptor_index as usize)) };
        if descriptor.paging_info == edit.paging_info {
            target_is_inactive_member = descriptor.flags == ROOT_DESCRIPTOR_VALID_INACTIVE;
            break;
        }
    }
    if !target_is_inactive_member {
        return ERROR_STALE;
    }

    // RESERVED is the only state that can be promoted to BUILDING, and it
    // must still match the complete manifest fingerprint before first use.
    if row.flags == ROW_RESERVED {
        // SAFETY: the caller serializes manifest mutation with this lock.
        let manifest = unsafe { paging_alias_manifest_validate() };
        if manifest.success != 1 || manifest.value != row.manifest_fingerprint {
            return ERROR_STALE;
        }
    } else if row.flags != ROW_BUILDING {
        return ERROR_STALE;
    }

    let (manifest_generation, manifest_count) = manifest_metadata();
    if manifest_generation != row.manifest_generation
        || row.manifest_hash != manifest_hash_address()
        || row.manifest_count != manifest_count
    {
        return ERROR_STALE;
    }

    // Recheck the exact PA->slot authorization immediately before the PTE
    // commit, including physical owner policy and the NX-only map flags.
    if unsafe {
        paging_aperture_authorize_plan(
            commit.edit_context,
            edit_plan.virtual_address,
            edit_plan.physical_address,
            edit_plan.map_flags,
            PAGE_SIZE,
        )
    } != 0
    {
        return ERROR_STALE;
    }

    if row.flags == ROW_RESERVED {
        let state_ptr = registry_storage().0;
        let rows_mut = rows_ptr as *mut PagingApertureRow;
        // The caller's lock preserves the validated row index until publish.
        unsafe { core::ptr::write_volatile(state_ptr, 2) };
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
        let mut updated = row;
        updated.flags = ROW_BUILDING;
        unsafe {
            core::ptr::write_volatile(rows_mut.add(index as usize), updated);
        }
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
        unsafe { core::ptr::write_volatile(state_ptr, REGISTRY_VALID) };
    }
    0
}


const ERROR_IF_ENABLED: u32 = 46;
const ERROR_LOCKED: u32 = 47;
const ERROR_CONTEXT: u32 = 48;
const ERROR_ROOT_SET: u32 = 49;
const ERROR_MANIFEST: u32 = 50;
const ERROR_VERIFY: u32 = 57;

/// Validate every manifest slot against an inactive page-table root and
/// atomically transition BUILDING to VERIFIED.
///
/// RDI=root-set info, RSI=space info, RDX=space context, RCX=capability.
/// Returns the PAGING_APERTURE_ERROR_* status used by the existing NASM ABI.
///
/// # Safety
/// All three pointers must refer to live, aligned records and remain stable
/// while the function owns the shared page-table mutation lock.
#[no_mangle]
pub unsafe extern "sysv64" fn paging_aperture_verify(
    root_set_info: u64,
    space_info: u64,
    context: u64,
    capability: u64,
) -> u32 {
    if !aligned_record(root_set_info, size_of::<PagingRootSetInfo>())
        || !aligned_record(space_info, size_of::<PagingSpaceInfo>())
        || !aligned_record(context, size_of::<PagingSpaceContext>())
        || capability == 0
    {
        return ERROR_INPUT;
    }
    if interrupts_enabled() {
        return ERROR_IF_ENABLED;
    }
    // SAFETY: the shared page-table lock enforces IF=0 and owner-aware exclusion.
    if unsafe { paging_global_lock_try_acquire() } == 0 {
        return ERROR_LOCKED;
    }

    // SAFETY: all input records remain live until the lock is released below.
    let status = unsafe { verify_locked(root_set_info, space_info, context, capability) };
    // SAFETY: the successful try-acquire above is released exactly once.
    unsafe { paging_global_lock_release() };
    status
}

unsafe fn verify_locked(
    root_set_info: u64,
    space_info: u64,
    context: u64,
    capability: u64,
) -> u32 {
    // SAFETY: exported entry validated the root-set, space, and context spans.
    if unsafe { paging_root_set_validate_locked(root_set_info) } != 1 {
        return ERROR_ROOT_SET;
    }
    if unsafe { paging_space_validate_pair(space_info, context) } != 0
        || unsafe { paging_space_validate_ledger(space_info, context) } != 0
    {
        return ERROR_CONTEXT;
    }

    let space = unsafe { core::ptr::read(space_info as *const PagingSpaceInfo) };
    if space.flags & SPACE_VALID == 0
        || space.flags & SPACE_SEALED == 0
        || space.flags & SPACE_REJECTED != 0
        || space.root_physical == 0
        || space.root_physical & (PAGE_SIZE - 1) != 0
    {
        return ERROR_CONTEXT;
    }
    let space_generation = space.generation;
    let root_set = unsafe { core::ptr::read(root_set_info as *const PagingRootSetInfo) };
    let root_set_generation = root_set.generation;

    if paging_aperture_registry_validate_internal() == 0 {
        return ERROR_REGISTRY;
    }
    let (_, count_ptr, _, rows_ptr) = registry_storage();
    // SAFETY: registry validator bounded the initialized static prefix.
    let count = unsafe { read_volatile(count_ptr) };
    let rows = rows_ptr as *const PagingApertureRow;
    let mut matched_index = None;
    let mut matched_row = None;
    for index in 0..count {
        // SAFETY: index lies within the validated fixed-capacity registry.
        let row = unsafe { read_volatile(rows.add(index as usize)) };
        if row.root_physical == space.root_physical
            && row.root_set_pointer == root_set_info
            && row.capability == capability
        {
            matched_index = Some(index);
            matched_row = Some(row);
            break;
        }
    }
    let Some(index) = matched_index else {
        return ERROR_STALE;
    };
    let Some(row) = matched_row else {
        return ERROR_STALE;
    };
    if row.root_generation != space_generation
        || row.root_set_generation != root_set_generation
        || row.manifest_generation != root_set_generation
    {
        return ERROR_STALE;
    }

    let (manifest_generation, manifest_count) = manifest_metadata();
    if manifest_generation != row.manifest_generation
        || row.manifest_hash != manifest_hash_address()
        || row.manifest_count != manifest_count
    {
        return ERROR_MANIFEST;
    }
    if row.flags != ROW_BUILDING && row.flags != ROW_VERIFIED {
        return ERROR_STALE;
    }
    // Validate the full hash table and its fingerprint before inspecting slots.
    // SAFETY: manifest table is immutable under the held shared mutation lock.
    let manifest = unsafe { paging_alias_manifest_validate() };
    if manifest.success != 1 || manifest.value != row.manifest_fingerprint {
        return ERROR_MANIFEST;
    }

    // Confirm that the exact target PAGING_INFO is still a valid inactive
    // member of this sealed root set.
    let space_context = unsafe { core::ptr::read(context as *const PagingSpaceContext) };
    let target_info = space_context.target_paging_info;
    if !aligned_record(target_info, size_of::<PagingInfo>()) {
        return ERROR_STALE;
    }
    let target = unsafe { core::ptr::read(target_info as *const PagingInfo) };
    if target.virtual_address_bits != row.virtual_address_bits {
        return ERROR_STALE;
    }
    if root_set.count == 0
        || root_set.count > root_set.capacity
        || root_set.capacity > 64
        || !aligned_record(
            root_set.roots_pointer,
            (root_set.capacity as usize).saturating_mul(size_of::<PagingRootDescriptor>()),
        )
    {
        return ERROR_ROOT_SET;
    }
    let descriptors = root_set.roots_pointer as *const PagingRootDescriptor;
    let mut target_is_inactive_member = false;
    for descriptor_index in 0..root_set.count {
        // SAFETY: root-set validator bounded and aligned this descriptor array.
        let descriptor = unsafe { core::ptr::read(descriptors.add(descriptor_index as usize)) };
        if descriptor.paging_info == target_info {
            target_is_inactive_member = descriptor.flags == ROOT_DESCRIPTOR_VALID_INACTIVE;
            break;
        }
    }
    if !target_is_inactive_member {
        return ERROR_ROOT_SET;
    }

    let manifest_slots = row.manifest_hash as *const u64;
    let resolver = checked_table_resolver_address();
    for slot in 0..MANIFEST_HASH_SLOTS {
        // SAFETY: manifest validation proved this is the live 65,536-entry
        // hash table, immutable while the mutation lock is held.
        let entry = unsafe { read_volatile(manifest_slots.add(slot as usize)) };
        let expected_physical = if entry == 0 {
            None
        } else {
            if entry <= 1 {
                return ERROR_VERIFY;
            }
            let physical = entry - 1;
            if physical & (PAGE_SIZE - 1) != 0 {
                return ERROR_VERIFY;
            }
            Some(physical)
        };

        let Some(offset) = slot.checked_mul(PAGE_SIZE) else {
            return ERROR_VERIFY;
        };
        let Some(virtual_address) = row.virtual_base.checked_add(offset) else {
            return ERROR_VERIFY;
        };
        let mut result = PagingResult::default();
        // SAFETY: target paging info, resolver context, and output record stay
        // live for this synchronous read-only checked page-table walk.
        let walk_status = unsafe {
            paging_walk_virtual(
                target_info,
                virtual_address,
                resolver,
                context,
                &mut result,
            )
        };

        match expected_physical {
            Some(physical) => {
                if walk_status != 0
                    || result.physical_address != physical
                    || result.page_size != PAGE_SIZE
                    || result.effective_flags != (PAGING_RESULT_PRESENT | PAGING_RESULT_NO_EXECUTE)
                    || result.leaf_entry & 0x19E != 0
                    || result.leaf_entry & (1u64 << 63) == 0
                {
                    return ERROR_VERIFY;
                }
            }
            None => {
                if walk_status != ERROR_NOT_PRESENT {
                    return ERROR_VERIFY;
                }
            }
        }
    }

    // Revalidate root, space generation and complete manifest after all walks.
    if unsafe { paging_root_set_validate_locked(root_set_info) } != 1 {
        return ERROR_ROOT_SET;
    }
    let current_root_set = unsafe { core::ptr::read(root_set_info as *const PagingRootSetInfo) };
    if current_root_set.generation != root_set_generation
        || unsafe { paging_space_validate_pair(space_info, context) } != 0
    {
        return ERROR_STALE;
    }
    let current_space = unsafe { core::ptr::read(space_info as *const PagingSpaceInfo) };
    if current_space.generation != space_generation {
        return ERROR_STALE;
    }
    let final_manifest = unsafe { paging_alias_manifest_validate() };
    if final_manifest.success != 1 || final_manifest.value != row.manifest_fingerprint {
        return ERROR_MANIFEST;
    }

    if row.flags == ROW_BUILDING {
        let state_ptr = registry_storage().0;
        let rows_mut = rows_ptr as *mut PagingApertureRow;
        unsafe { core::ptr::write_volatile(state_ptr, 2) };
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
        let mut updated = row;
        updated.flags = ROW_VERIFIED;
        unsafe { core::ptr::write_volatile(rows_mut.add(index as usize), updated) };
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
        unsafe { core::ptr::write_volatile(state_ptr, REGISTRY_VALID) };
    }
    0
}


const RESOLVER_VERIFYING: u32 = 1;
const RESOLVER_BOUND: u32 = 2;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct PagingApertureResolverContext {
    pub root_set_info: u64,
    pub root_physical: u64,
    pub root_generation: u64,
    pub root_set_generation: u64,
    pub manifest_generation: u64,
    pub capability: u64,
    pub flags: u32,
    pub reserved: u32,
}
const _: () = assert!(size_of::<PagingApertureResolverContext>() == 56);

/// Resolve one page-table page into the exact verified sparse aperture slot.
///
/// RDI=aligned page-table PA, RSI=PAGING_APERTURE_RESOLVER_CONTEXT *.
/// Returns the virtual alias or zero on any stale/unverified state.
///
/// BOUND lookups may borrow a lock already owned by this CPU or acquire it;
/// VERIFYING is valid only while the caller already owns that lock.
///
/// # Safety
/// The context pointer must be readable and remain live for the duration of
/// this call. Its root and manifest identities are revalidated around lookup.
#[no_mangle]
pub unsafe extern "sysv64" fn paging_aperture_table_resolver(
    table_page_physical: u64,
    context_address: u64,
) -> u64 {
    if table_page_physical == 0
        || table_page_physical & (PAGE_SIZE - 1) != 0
        || !aligned_record(context_address, size_of::<PagingApertureResolverContext>())
        || interrupts_enabled()
    {
        return 0;
    }
    // SAFETY: the caller provides an aligned readable resolver context.
    let context = unsafe {
        core::ptr::read(context_address as *const PagingApertureResolverContext)
    };
    if context.reserved != 0
        || !aligned_record(context.root_set_info, size_of::<PagingRootSetInfo>())
        || context.root_physical == 0
        || context.root_physical & (PAGE_SIZE - 1) != 0
        || context.root_generation == 0
        || context.root_set_generation == 0
        || context.manifest_generation == 0
        || context.capability == 0
    {
        return 0;
    }

    let acquired = match context.flags {
        RESOLVER_BOUND => {
            // BOUND lookups borrow a lock already owned by this CPU; otherwise
            // acquire one so registry compaction cannot race the returned alias.
            if unsafe { paging_global_lock_is_owned() } == 1 {
                false
            } else {
                if unsafe { paging_global_lock_try_acquire() } == 0 {
                    return 0;
                }
                true
            }
        }
        RESOLVER_VERIFYING => {
            // VERIFYING is legal only inside the caller's atomic bind/scan transaction.
            if unsafe { paging_global_lock_is_owned() } != 1 {
                return 0;
            }
            false
        }
        _ => return 0,
    };

    let result = unsafe {
        resolve_aperture_table_locked(table_page_physical, &context)
    };
    if acquired {
        // SAFETY: this invocation acquired the lock above and is the sole releaser.
        unsafe { paging_global_lock_release() };
    }
    result
}

unsafe fn resolve_aperture_table_locked(
    table_page_physical: u64,
    context: &PagingApertureResolverContext,
) -> u64 {
    if paging_aperture_registry_validate_internal() == 0 {
        return 0;
    }
    // SAFETY: fixed root-set pointer was aligned/range-checked before entry.
    let root_set = unsafe {
        core::ptr::read(context.root_set_info as *const PagingRootSetInfo)
    };
    let (manifest_generation, manifest_count) = manifest_metadata();
    if root_set.generation != context.root_set_generation
        || root_set.generation != context.manifest_generation
        || root_set.generation != manifest_generation
    {
        return 0;
    }

    let (_, count_ptr, _, rows_ptr) = registry_storage();
    let count = unsafe { read_volatile(count_ptr) };
    let rows = rows_ptr as *const PagingApertureRow;
    let mut match_row = None;
    for index in 0..count {
        // SAFETY: registry validator bounded count; caller serializes compaction.
        let row = unsafe { read_volatile(rows.add(index as usize)) };
        if row.root_physical == context.root_physical
            && row.root_set_pointer == context.root_set_info
            && row.capability == context.capability
        {
            match_row = Some(row);
            break;
        }
    }
    let Some(row) = match_row else {
        return 0;
    };
    if row.flags != ROW_VERIFIED
        || row.root_generation != context.root_generation
        || row.root_set_generation != context.root_set_generation
        || row.manifest_generation != context.manifest_generation
        || row.manifest_hash != manifest_hash_address()
        || row.manifest_count != manifest_count
    {
        return 0;
    }

    // SAFETY: manifest is immutable under the held/borrowed global mutation lock.
    let found = unsafe { paging_alias_manifest_find(table_page_physical) };
    if found.success != 1 || found.value >= MANIFEST_HASH_SLOTS {
        return 0;
    }
    let Some(offset) = found.value.checked_mul(PAGE_SIZE) else {
        return 0;
    };
    let Some(virtual_address) = row.virtual_base.checked_add(offset) else {
        return 0;
    };
    if virtual_address >= row.virtual_end {
        return 0;
    }

    // Revalidate the registry and row after the manifest lookup before returning
    // the borrowed alias; another writer must never have compacted this entry.
    if paging_aperture_registry_validate_internal() == 0 {
        return 0;
    }
    let (_, current_count_ptr, _, current_rows_ptr) = registry_storage();
    let current_count = unsafe { read_volatile(current_count_ptr) };
    let current_rows = current_rows_ptr as *const PagingApertureRow;
    let mut current_row = None;
    for index in 0..current_count {
        // SAFETY: the second validator call bounded the current initialized prefix.
        let candidate = unsafe { read_volatile(current_rows.add(index as usize)) };
        if candidate.root_physical == context.root_physical
            && candidate.root_set_pointer == context.root_set_info
            && candidate.capability == context.capability
        {
            current_row = Some(candidate);
            break;
        }
    }
    let Some(current) = current_row else {
        return 0;
    };
    let (current_manifest_generation, current_manifest_count) = manifest_metadata();
    if current.flags != ROW_VERIFIED
        || current.root_generation != context.root_generation
        || current.root_set_generation != context.root_set_generation
        || current.manifest_generation != context.manifest_generation
        || current_manifest_generation != context.manifest_generation
        || current_manifest_count != current.manifest_count
        || current.manifest_hash != manifest_hash_address()
    {
        return 0;
    }
    // Recheck the root-set generation after the second registry read.
    let latest_root_set = unsafe {
        core::ptr::read(context.root_set_info as *const PagingRootSetInfo)
    };
    if latest_root_set.generation != context.root_set_generation {
        return 0;
    }
    virtual_address
}
