//! Checked PCIe ECAM physical-address calculation.
//!
//! Replaces kernel/bus/pcie_ecam_address.asm (M637). Arithmetic only: the
//! returned physical address is never mapped, dereferenced or accessed.
//! A caller must still establish a UC mapping and check the CPU's physical
//! address width before touching configuration space.

use crate::mcfg_info::{
    McfgInfo, MCFG_FLAG_HAS_ALLOCATIONS, MCFG_FLAG_TABLE_VALID, MCFG_MAX_ALLOCATIONS,
};

const BUS_SHIFT: u32 = 20;
const DEVICE_SHIFT: u32 = 15;
const FUNCTION_SHIFT: u32 = 12;

/// The configuration-space address of one dword register, or `None` when the
/// inventory is not a complete valid MCFG summary, an argument is out of
/// range, no allocation covers `segment`/`bus`, or the selected allocation
/// is damaged (zero or unaligned base, inverted bus range, nonzero reserved
/// field, or a window or address that would wrap past 2^64).
pub fn calculate_address(
    info: &McfgInfo,
    segment: u32,
    bus: u32,
    device: u32,
    function: u32,
    register_offset: u32,
) -> Option<u64> {
    if info.flags != MCFG_FLAG_TABLE_VALID | MCFG_FLAG_HAS_ALLOCATIONS {
        return None;
    }
    let count = info.entry_count;
    if count < 1 || count as usize > MCFG_MAX_ALLOCATIONS {
        return None;
    }
    if count != info.source_count || info.rejected_count != 0 {
        return None;
    }
    if segment > 0xFFFF || bus > 0xFF || device > 31 || function > 7 {
        return None;
    }
    if register_offset > 4092 || register_offset % 4 != 0 {
        return None;
    }

    // The first allocation covering segment/bus decides the result.
    let allocation = info.allocations.get(..count as usize)?.iter().find(|a| {
        u32::from(a.segment_group) == segment
            && u32::from(a.start_bus) <= bus
            && bus <= u32::from(a.end_bus)
    })?;

    // Recheck the selected record so a damaged summary cannot wrap.
    let base = allocation.base_address;
    if base == 0 || base & 0xF_FFFF != 0 || allocation.reserved != 0 {
        return None;
    }
    let start = u64::from(allocation.start_bus);
    let end = u64::from(allocation.end_bus);
    let window = (end - start + 1) << BUS_SHIFT;
    let end_exclusive = base.checked_add(window)?;

    let offset = ((u64::from(bus) - start) << BUS_SHIFT)
        + (u64::from(device) << DEVICE_SHIFT)
        + (u64::from(function) << FUNCTION_SHIFT)
        + u64::from(register_offset);
    let address = offset.checked_add(base)?;
    (address < end_exclusive).then_some(address)
}

/// Kernel ABI (unchanged from the NASM routine):
/// RDI = validated `MCFG_INFO*`, ESI = segment, EDX = bus, ECX = device,
/// R8D = function, R9D = dword-aligned register offset;
/// returns RAX = physical configuration-space address, or zero on failure.
/// A null, misaligned or address-wrapping record pointer is rejected
/// before it is read.
///
/// # Safety
/// A non-null, 8-byte-aligned `info` whose extent does not wrap must point
/// to a readable `MCFG_INFO` record.
#[no_mangle]
pub unsafe extern "sysv64" fn pcie_ecam_calculate_address(
    info: *const McfgInfo,
    segment: u32,
    bus: u32,
    device: u32,
    function: u32,
    register_offset: u32,
) -> u64 {
    let address = info as usize;
    if address == 0
        || address % 8 != 0
        || address.checked_add(core::mem::size_of::<McfgInfo>()).is_none()
    {
        return 0;
    }
    // SAFETY: non-null, aligned and non-wrapping; the caller guarantees the
    // record is readable.
    let info = unsafe { &*info };
    calculate_address(info, segment, bus, device, function, register_offset).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mcfg_info::{McfgAllocation, MCFG_FLAG_MALFORMED, MCFG_FLAG_PARTIAL, MCFG_FLAG_TRUNCATED};

    const VALID: u32 = MCFG_FLAG_TABLE_VALID | MCFG_FLAG_HAS_ALLOCATIONS;

    fn allocation(base: u64, segment: u16, start: u8, end: u8) -> McfgAllocation {
        McfgAllocation { base_address: base, segment_group: segment, start_bus: start, end_bus: end, reserved: 0 }
    }

    fn inventory(allocations: &[McfgAllocation]) -> McfgInfo {
        let mut info = McfgInfo {
            flags: VALID,
            entry_count: allocations.len() as u32,
            source_count: allocations.len() as u32,
            ..McfgInfo::default()
        };
        info.allocations[..allocations.len()].copy_from_slice(allocations);
        info
    }

    fn ffi(info: &McfgInfo, s: u32, b: u32, d: u32, f: u32, r: u32) -> u64 {
        // SAFETY: `info` is a live, aligned McfgInfo.
        unsafe { pcie_ecam_calculate_address(info, s, b, d, f, r) }
    }

    fn standard() -> McfgInfo {
        inventory(&[allocation(0xE000_0000, 0, 0, 0xFF), allocation(0xD000_0000, 1, 0x10, 0x1F)])
    }

    #[test]
    fn start_bus_address_is_allocation_base() {
        assert_eq!(ffi(&standard(), 0, 0, 0, 0, 0), 0xE000_0000);
        assert_eq!(ffi(&standard(), 1, 0x10, 0, 0, 0), 0xD000_0000);
    }

    #[test]
    fn bus_device_function_register_offsets() {
        let expected = 0xE000_0000 + (3 << 20) + (5 << 15) + (2 << 12) + 0x40;
        assert_eq!(ffi(&standard(), 0, 3, 5, 2, 0x40), expected);
        assert_eq!(ffi(&standard(), 1, 0x1F, 31, 7, 4092), 0xD000_0000 + (0xF << 20) + (31 << 15) + (7 << 12) + 4092);
    }

    #[test]
    fn wrong_segment_or_bus_outside_window_is_rejected() {
        assert_eq!(ffi(&standard(), 2, 0, 0, 0, 0), 0);
        assert_eq!(ffi(&standard(), 1, 0x0F, 0, 0, 0), 0);
        assert_eq!(ffi(&standard(), 1, 0x20, 0, 0, 0), 0);
    }

    #[test]
    fn out_of_range_arguments_are_rejected() {
        let info = standard();
        for (s, b, d, f, r) in [
            (0x1_0000, 0, 0, 0, 0), (0, 0x100, 0, 0, 0), (0, 0, 32, 0, 0),
            (0, 0, 0, 8, 0), (0, 0, 0, 0, 4096), (0, 0, 0, 0, 4093), (0, 0, 0, 0, 2),
        ] {
            assert_eq!(ffi(&info, s, b, d, f, r), 0);
        }
    }

    #[test]
    fn incomplete_inventories_are_rejected() {
        for flags in [0, MCFG_FLAG_TABLE_VALID, VALID | MCFG_FLAG_PARTIAL, VALID | MCFG_FLAG_TRUNCATED, VALID | MCFG_FLAG_MALFORMED] {
            let mut info = standard();
            info.flags = flags;
            assert_eq!(ffi(&info, 0, 0, 0, 0, 0), 0, "flags {flags:#x}");
        }
        let mut info = standard();
        info.rejected_count = 1;
        assert_eq!(ffi(&info, 0, 0, 0, 0, 0), 0);
        let mut info = standard();
        info.source_count = 3;
        assert_eq!(ffi(&info, 0, 0, 0, 0, 0), 0);
        let mut info = standard();
        info.entry_count = 0;
        info.source_count = 0;
        assert_eq!(ffi(&info, 0, 0, 0, 0, 0), 0);
        let mut info = standard();
        info.entry_count = 33;
        info.source_count = 33;
        assert_eq!(ffi(&info, 0, 0, 0, 0, 0), 0);
    }

    #[test]
    fn damaged_selected_allocation_is_rejected() {
        for damaged in [
            allocation(0, 0, 0, 0xFF),
            allocation(0xE008_0000, 0, 0, 0xFF),
            McfgAllocation { reserved: 1, ..allocation(0xE000_0000, 0, 0, 0xFF) },
            allocation(0xFFFF_FFFF_FFF0_0000, 0, 0, 1),
        ] {
            assert_eq!(ffi(&inventory(&[damaged]), 0, 0, 0, 0, 0), 0, "{damaged:?}");
        }
        // The last bus window ending exactly at 2^64 would wrap: rejected.
        assert_eq!(ffi(&inventory(&[allocation(0xFFFF_FFFF_FFF0_0000, 0, 0, 0)]), 0, 0, 0, 0, 0), 0);
    }

    #[test]
    fn first_matching_allocation_wins_even_if_damaged() {
        let info = inventory(&[allocation(0xE008_0000, 0, 0, 0xFF), allocation(0xE000_0000, 0, 0, 0xFF)]);
        assert_eq!(ffi(&info, 0, 0, 0, 0, 0), 0);
    }

    #[test]
    fn only_counted_allocations_are_searched() {
        let mut info = standard();
        info.allocations[2] = allocation(0xC000_0000, 5, 0, 0);
        assert_eq!(ffi(&info, 5, 0, 0, 0, 0), 0);
    }

    #[test]
    fn null_misaligned_and_wrapping_pointers_are_rejected() {
        // SAFETY: every pointer is rejected before it is read.
        unsafe {
            assert_eq!(pcie_ecam_calculate_address(core::ptr::null(), 0, 0, 0, 0, 0), 0);
            assert_eq!(pcie_ecam_calculate_address(4 as *const McfgInfo, 0, 0, 0, 0, 0), 0);
            assert_eq!(pcie_ecam_calculate_address((usize::MAX & !7) as *const McfgInfo, 0, 0, 0, 0, 0), 0);
        }
    }
}
