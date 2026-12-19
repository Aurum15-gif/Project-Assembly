//! ACPI MCFG / PCIe ECAM inventory filled by `mcfg_parse`.
//!
//! Mirrors `MCFG_INFO` and `MCFG_ALLOCATION` in include/mcfg_info.inc; the
//! compile-time assertions fail the build if the layouts diverge.

use core::mem::{offset_of, size_of};

pub const MCFG_MAX_ALLOCATIONS: usize = 32;

pub const MCFG_FLAG_TABLE_VALID: u32 = 1 << 0;
pub const MCFG_FLAG_PARTIAL: u32 = 1 << 1;
pub const MCFG_FLAG_TRUNCATED: u32 = 1 << 2;
pub const MCFG_FLAG_HAS_ALLOCATIONS: u32 = 1 << 3;
pub const MCFG_FLAG_MALFORMED: u32 = 1 << 4;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct McfgAllocation {
    pub base_address: u64,
    pub segment_group: u16,
    pub start_bus: u8,
    pub end_bus: u8,
    pub reserved: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct McfgInfo {
    pub flags: u32,
    pub entry_count: u32,
    pub rejected_count: u32,
    pub source_count: u32,
    pub allocations: [McfgAllocation; MCFG_MAX_ALLOCATIONS],
}

impl Default for McfgInfo {
    fn default() -> Self {
        Self {
            flags: 0,
            entry_count: 0,
            rejected_count: 0,
            source_count: 0,
            allocations: [McfgAllocation::default(); MCFG_MAX_ALLOCATIONS],
        }
    }
}

const _: () = {
    assert!(size_of::<McfgAllocation>() == 16);
    assert!(offset_of!(McfgAllocation, segment_group) == 8);
    assert!(offset_of!(McfgAllocation, start_bus) == 10);
    assert!(offset_of!(McfgAllocation, end_bus) == 11);
    assert!(offset_of!(McfgAllocation, reserved) == 12);
    assert!(offset_of!(McfgInfo, entry_count) == 4);
    assert!(offset_of!(McfgInfo, rejected_count) == 8);
    assert!(offset_of!(McfgInfo, source_count) == 12);
    assert!(offset_of!(McfgInfo, allocations) == 16);
    assert!(size_of::<McfgInfo>() == 16 + MCFG_MAX_ALLOCATIONS * 16);
};
