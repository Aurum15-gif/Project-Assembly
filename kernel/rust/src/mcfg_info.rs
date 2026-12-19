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

impl McfgInfo {
    /// Return the selected base and byte length. Each consumer separately
    /// decides which inventory flags and completeness guarantees it needs.
    /// The UC proof checks the inclusive last byte, whereas claim and read
    /// callers also require a representable exclusive end.
    pub fn aperture(&self, index: u32) -> Option<(u64, u64)> {
        if self.entry_count as usize > MCFG_MAX_ALLOCATIONS || index >= self.entry_count {
            return None;
        }
        let row = self.allocations.get(index as usize)?;
        let base = row.base_address;
        if base == 0 || base & 0xf_ffff != 0 || row.reserved != 0 {
            return None;
        }
        let buses = u64::from(row.end_bus.checked_sub(row.start_bus)?) + 1;
        Some((base, buses << 20))
    }

    pub fn bounded_aperture(&self, index: u32) -> Option<(u64, u64)> {
        let (base, length) = self.aperture(index)?;
        base.checked_add(length)?;
        Some((base, length))
    }
}

#[repr(C)]
#[derive(Default, Debug, PartialEq, Eq)]
pub struct Aperture {
    base: u64,
    length: u64,
}

/// SysV pair in RAX/RDX. A zero base signals an invalid allocation.
///
/// # Safety
/// The checked MCFG pointer must reference a stable, readable inventory.
#[no_mangle]
pub unsafe extern "sysv64" fn pcie_ecam_aperture(info: *const McfgInfo, index: u32) -> Aperture {
    if crate::memory_ownership::aligned_record(info).is_none() {
        return Aperture::default();
    }
    // SAFETY: caller guarantees the aligned, non-wrapping inventory is live.
    let info = unsafe { &*info };
    match info.bounded_aperture(index) {
        Some((base, length)) => Aperture { base, length },
        None => Aperture::default(),
    }
}

#[cfg(test)]
mod aperture_tests {
    use super::*;

    fn read(info: &McfgInfo, index: u32) -> Aperture {
        // SAFETY: the reference is live throughout the synchronous call.
        unsafe { pcie_ecam_aperture(info, index) }
    }

    #[test]
    fn use_the_selected_row_and_count_both_bus_endpoints() {
        let mut info = McfgInfo { entry_count: 2, ..Default::default() };
        info.allocations[1] = McfgAllocation {
            base_address: 0xe000_0000, start_bus: 128, end_bus: 255, ..Default::default()
        };
        assert_eq!(read(&info, 1), Aperture { base: 0xe000_0000, length: 128 << 20 });
        info.allocations[1].start_bus = 255;
        assert_eq!(read(&info, 1).length, 1 << 20);
        assert_eq!(read(&info, 2), Aperture::default());
        info.entry_count = 33;
        assert_eq!(read(&info, 1), Aperture::default());
    }

    #[test]
    fn reject_wrapping_end_and_reversed_bus_range() {
        let mut info = McfgInfo { entry_count: 1, ..Default::default() };
        info.allocations[0].base_address = u64::MAX - 0xf_ffff;
        assert!(info.aperture(0).is_some());
        assert_eq!(read(&info, 0), Aperture::default());
        info.allocations[0].base_address = 0xe000_0000;
        info.allocations[0].start_bus = 1;
        assert_eq!(read(&info, 0), Aperture::default());
    }
}
