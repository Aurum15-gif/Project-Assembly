//! Physical-memory inventory filled by `memory_map_inventory`
//! (kernel/rust/src/firmware/inventory.rs).
//!
//! Mirrors `MEMORY_RANGE`, `MEMORY_RESERVATION` and `MEMORY_MAP_INFO` in
//! include/memory_info.inc; the compile-time assertions fail the build if the
//! layouts diverge.

use core::mem::{offset_of, size_of};

pub const MEMORY_MAP_MAX_RANGES: u32 = 512;
pub const MEMORY_MAP_MAX_RESERVATIONS: u32 = 5;

pub const MEMORY_MAP_FLAG_VALID: u32 = 1 << 0;
pub const MEMORY_MAP_FLAG_PARTIAL: u32 = 1 << 1;
pub const MEMORY_MAP_FLAG_TRUNCATED: u32 = 1 << 2;
pub const MEMORY_MAP_FLAG_ENTRY_REJECTED: u32 = 1 << 3;
pub const MEMORY_MAP_FLAG_COUNTER_OVERFLOW: u32 = 1 << 4;
pub const MEMORY_MAP_FLAG_RESERVATION_REJECTED: u32 = 1 << 5;

pub const MEMORY_RANGE_FLAG_VALID: u32 = 1 << 0;
pub const MEMORY_RANGE_FLAG_CONVENTIONAL: u32 = 1 << 1;
pub const MEMORY_RANGE_FLAG_RESERVED: u32 = 1 << 2;
pub const MEMORY_RANGE_FLAG_UNUSABLE: u32 = 1 << 3;
pub const MEMORY_RANGE_FLAG_MMIO: u32 = 1 << 4;
pub const MEMORY_RANGE_FLAG_ACPI: u32 = 1 << 5;
pub const MEMORY_RANGE_FLAG_PERSISTENT: u32 = 1 << 6;
pub const MEMORY_RANGE_FLAG_UNACCEPTED: u32 = 1 << 7;
pub const MEMORY_RANGE_FLAG_RUNTIME: u32 = 1 << 8;
pub const MEMORY_RANGE_FLAG_MAP_INELIGIBLE: u32 = 1 << 9;
/// Every defined `MEMORY_RANGE_FLAG_*` bit.
pub const MEMORY_RANGE_KNOWN_FLAGS: u32 = (1 << 10) - 1;

pub const MEMORY_RESERVATION_FLAG_VALID: u32 = 1 << 0;

pub const EFI_MEMORY_MAPPED_IO: u32 = 11;
pub const EFI_UNACCEPTED_MEMORY: u32 = 15;

pub const EFI_MEMORY_UC: u64 = 1 << 0;
pub const EFI_MEMORY_WC: u64 = 1 << 1;
pub const EFI_MEMORY_WT: u64 = 1 << 2;
pub const EFI_MEMORY_WB: u64 = 1 << 3;
pub const EFI_MEMORY_UCE: u64 = 1 << 4;
pub const EFI_MEMORY_WP: u64 = 1 << 8;
/// The mutually exclusive UEFI cacheability attributes.
pub const EFI_MEMORY_CACHE_TYPES: u64 =
    EFI_MEMORY_UC | EFI_MEMORY_WC | EFI_MEMORY_WT | EFI_MEMORY_WB | EFI_MEMORY_UCE | EFI_MEMORY_WP;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MemoryRange {
    pub kind: u32,
    pub flags: u32,
    pub base: u64,
    pub length: u64,
    pub attributes: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MemoryReservation {
    pub kind: u32,
    pub flags: u32,
    pub base: u64,
    pub length: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MemoryMapInfo {
    pub flags: u32,
    pub descriptor_count: u32,
    pub valid_count: u32,
    pub rejected_count: u32,
    pub stored_count: u32,
    pub truncated_count: u32,
    pub conventional_count: u32,
    pub reserved_count: u32,
    pub conventional_bytes: u64,
    pub reserved_bytes: u64,
    pub unusable_bytes: u64,
    pub mmio_bytes: u64,
    pub highest_physical_end: u64,
    pub ranges_pointer: u64,
    pub reservations_pointer: u64,
    pub ranges_capacity: u32,
    pub reservation_count: u32,
    pub reservations_capacity: u32,
    pub reserved0: u32,
}

const _: () = {
    assert!(size_of::<MemoryRange>() == 32);
    assert!(offset_of!(MemoryRange, base) == 8);
    assert!(offset_of!(MemoryRange, attributes) == 24);
    assert!(size_of::<MemoryReservation>() == 24);
    assert!(offset_of!(MemoryReservation, base) == 8);
    assert!(size_of::<MemoryMapInfo>() == 104);
    assert!(offset_of!(MemoryMapInfo, conventional_bytes) == 32);
    assert!(offset_of!(MemoryMapInfo, ranges_pointer) == 72);
    assert!(offset_of!(MemoryMapInfo, reservations_pointer) == 80);
    assert!(offset_of!(MemoryMapInfo, ranges_capacity) == 88);
    assert!(offset_of!(MemoryMapInfo, reserved0) == 100);
};
