//! Sparse firmware page-table aperture registry storage and validation.
//!
//! Reservation, release, verification, and resolver operations remain in the
//! NASM paging module and share these Rust-owned statics. Symbol names and row
//! layout preserve the existing assembly ABI.

use core::mem::{offset_of, size_of};
use core::ptr::read_volatile;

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
