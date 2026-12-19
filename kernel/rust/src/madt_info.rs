//! ACPI MADT summary filled by `madt_parse` (kernel/firmware/madt.asm, still
//! NASM). Mirrors `MADT_INFO` in include/madt_info.inc; the record arrays are
//! kept as raw bytes until the parser is ported.

use core::mem::{offset_of, size_of};

pub const MADT_FLAG_VALID: u32 = 1 << 0;
pub const MADT_FLAG_PCAT_COMPAT: u32 = 1 << 1;
pub const MADT_FLAG_LAPIC_OVERRIDE: u32 = 1 << 2;
pub const MADT_FLAG_TRUNCATED: u32 = 1 << 3;
/// Every defined `MADT_FLAG_*` bit.
pub const MADT_KNOWN_FLAGS: u32 = 0xF;

pub const MADT_MAX_ENTRIES: u32 = 4096;
pub const MADT_MAX_PROCESSORS: u32 = 64;
pub const MADT_MAX_IOAPICS: usize = 16;
pub const MADT_MAX_ISO: usize = 32;
pub const MADT_MAX_NMI: usize = 64;

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MadtInfo {
    pub flags: u32,
    pub entry_count: u32,
    pub processor_count: u32,
    pub ioapic_count: u32,
    pub iso_count: u32,
    pub ignored_count: u32,
    pub local_apic_address: u64,
    pub nmi_count: u32,
    pub reserved: u32,
    pub processors: [[u8; 16]; MADT_MAX_PROCESSORS as usize],
    pub ioapics: [[u8; 16]; MADT_MAX_IOAPICS],
    pub interrupt_overrides: [[u8; 16]; MADT_MAX_ISO],
    pub nmi_records: [[u8; 16]; MADT_MAX_NMI],
}

impl Default for MadtInfo {
    fn default() -> Self {
        Self {
            flags: 0,
            entry_count: 0,
            processor_count: 0,
            ioapic_count: 0,
            iso_count: 0,
            ignored_count: 0,
            local_apic_address: 0,
            nmi_count: 0,
            reserved: 0,
            processors: [[0; 16]; MADT_MAX_PROCESSORS as usize],
            ioapics: [[0; 16]; MADT_MAX_IOAPICS],
            interrupt_overrides: [[0; 16]; MADT_MAX_ISO],
            nmi_records: [[0; 16]; MADT_MAX_NMI],
        }
    }
}

const _: () = {
    assert!(size_of::<MadtInfo>() == 2856);
    assert!(core::mem::align_of::<MadtInfo>() == 8);
    assert!(offset_of!(MadtInfo, local_apic_address) == 24);
    assert!(offset_of!(MadtInfo, nmi_count) == 32);
    assert!(offset_of!(MadtInfo, reserved) == 36);
    assert!(offset_of!(MadtInfo, processors) == 40);
    assert!(offset_of!(MadtInfo, ioapics) == 40 + 64 * 16);
    assert!(offset_of!(MadtInfo, interrupt_overrides) == 40 + 64 * 16 + 16 * 16);
    assert!(offset_of!(MadtInfo, nmi_records) == 40 + 64 * 16 + 16 * 16 + 32 * 16);
};
