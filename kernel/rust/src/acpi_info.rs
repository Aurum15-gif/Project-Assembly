//! ACPI discovery summary shared with NASM callers. Mirrors `ACPI_INFO` in
//! include/acpi_info.inc; compile-time assertions keep the layouts in step.

use core::mem::{offset_of, size_of};

pub const ACPI_FLAG_RSDP_VALID: u32 = 1 << 0;
pub const ACPI_FLAG_ROOT_VALID: u32 = 1 << 1;
pub const ACPI_FLAG_XSDT: u32 = 1 << 2;
pub const ACPI_FLAG_MADT_FOUND: u32 = 1 << 3;
pub const ACPI_FLAG_MCFG_FOUND: u32 = 1 << 4;
pub const ACPI_FLAG_HPET_FOUND: u32 = 1 << 5;
pub const ACPI_FLAG_FADT_FOUND: u32 = 1 << 6;
pub const ACPI_FLAG_SSDT_FOUND: u32 = 1 << 7;
pub const ACPI_FLAG_SSDT_TRUNCATED: u32 = 1 << 8;
pub const ACPI_FLAG_TABLE_REJECTED: u32 = 1 << 9;
pub const ACPI_FLAG_RSDP_RANGE_REJECTED: u32 = 1 << 10;
pub const ACPI_MAX_ROOT_ENTRIES: u32 = 256;
pub const ACPI_MAX_SSDT: usize = 32;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AcpiInfo {
    pub flags: u32,
    pub revision: u8,
    pub root_entry_width: u8,
    pub reserved0: u16,
    pub rsdp_address: u64,
    pub root_address: u64,
    pub root_length: u32,
    pub root_entry_count: u32,
    pub valid_table_count: u32,
    pub reserved1: u32,
    pub madt_address: u64,
    pub mcfg_address: u64,
    pub hpet_address: u64,
    pub fadt_address: u64,
    pub ssdt_count: u32,
    pub ssdt_truncated: u32,
    pub ssdt_addresses: [u64; ACPI_MAX_SSDT],
}

const _: () = {
    assert!(size_of::<AcpiInfo>() == 336);
    assert!(offset_of!(AcpiInfo, root_entry_width) == 5);
    assert!(offset_of!(AcpiInfo, rsdp_address) == 8);
    assert!(offset_of!(AcpiInfo, root_length) == 24);
    assert!(offset_of!(AcpiInfo, valid_table_count) == 32);
    assert!(offset_of!(AcpiInfo, madt_address) == 40);
    assert!(offset_of!(AcpiInfo, fadt_address) == 64);
    assert!(offset_of!(AcpiInfo, ssdt_count) == 72);
    assert!(offset_of!(AcpiInfo, ssdt_addresses) == 80);
};
