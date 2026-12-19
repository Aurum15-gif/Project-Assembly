//! Validate a PCIe ECAM physical address against the CPU's MAXPHYADDR.
//!
//! Replaces kernel/bus/pcie_ecam_width.asm (M636). This only checks the
//! numeric range: it creates no mapping, reads no page tables and never
//! touches ECAM MMIO or PCI configuration space.

use crate::cpu_info::{CpuInfo, MAXPHYADDR_LEAF};

/// Narrowest MAXPHYADDR accepted for a long-mode CPU.
pub const MIN_PHYSICAL_ADDRESS_BITS: u8 = 36;
/// Widest architectural MAXPHYADDR (52 bits).
pub const MAX_PHYSICAL_ADDRESS_BITS: u8 = 52;

/// Whether `address` lies in `[0, 2^MAXPHYADDR)` for a CPU record that
/// establishes a supported MAXPHYADDR. A missing record, a record without
/// CPUID leaf 0x80000008, or a width outside 36..=52 is rejected.
pub fn address_fits_physical_width(cpu: Option<&CpuInfo>, address: u64) -> bool {
    let Some(cpu) = cpu else { return false };
    if cpu.max_extended_leaf < MAXPHYADDR_LEAF {
        return false;
    }
    let width = cpu.physical_address_bits;
    if !(MIN_PHYSICAL_ADDRESS_BITS..=MAX_PHYSICAL_ADDRESS_BITS).contains(&width) {
        return false;
    }
    // width <= 52, so the shift is defined and cannot overflow.
    address < (1u64 << width)
}

/// Kernel ABI (unchanged from the NASM routine):
/// RDI = read-only `CPU_INFO` pointer populated by `cpu_detect` (may be null),
/// RSI = candidate physical address; returns RAX = 1 when representable,
/// otherwise 0.
///
/// # Safety
/// `cpu` must be null or point to a readable, initialized `CPU_INFO` record.
#[no_mangle]
pub unsafe extern "sysv64" fn pcie_ecam_validate_physical_address(
    cpu: *const CpuInfo,
    address: u64,
) -> u64 {
    if cpu.is_null() {
        return 0;
    }
    // SAFETY: the caller guarantees a non-null `cpu` is a readable CPU_INFO
    // record. NASM does not promise 4-byte alignment, so copy it unaligned.
    let cpu = unsafe { cpu.read_unaligned() };
    u64::from(address_fits_physical_width(Some(&cpu), address))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cpu(max_extended_leaf: u32, physical_address_bits: u8) -> CpuInfo {
        CpuInfo { max_extended_leaf, physical_address_bits, ..CpuInfo::default() }
    }

    fn check(cpu: Option<&CpuInfo>, address: u64) -> u64 {
        let pointer = cpu.map_or(core::ptr::null(), |c| c as *const CpuInfo);
        // SAFETY: `pointer` is null or borrows a live CpuInfo.
        unsafe { pcie_ecam_validate_physical_address(pointer, address) }
    }

    /// Reference model from tools/test_ecam_physical_width.py.
    fn reference(cpu: Option<&CpuInfo>, address: u64) -> u64 {
        match cpu {
            Some(c) if c.max_extended_leaf >= 0x8000_0008
                && (36..=52).contains(&c.physical_address_bits) =>
            {
                u64::from((address as u128) < (1u128 << c.physical_address_bits))
            }
            _ => 0,
        }
    }

    #[test]
    fn boundaries_of_minimum_and_maximum_widths() {
        let narrow = cpu(MAXPHYADDR_LEAF, 36);
        assert_eq!(check(Some(&narrow), (1 << 36) - 1), 1);
        assert_eq!(check(Some(&narrow), 1 << 36), 0);
        let wide = cpu(MAXPHYADDR_LEAF, 52);
        assert_eq!(check(Some(&wide), (1 << 52) - 1), 1);
        assert_eq!(check(Some(&wide), 1 << 52), 0);
        assert_eq!(check(Some(&wide), u64::MAX), 0);
    }

    #[test]
    fn missing_record_or_leaf_is_rejected() {
        assert_eq!(check(None, 0xE000_0000), 0);
        assert_eq!(check(Some(&cpu(0x8000_0007, 48)), 0xE000_0000), 0);
        assert_eq!(check(Some(&cpu(0, 48)), 0), 0);
    }

    #[test]
    fn unsupported_widths_are_rejected() {
        for width in [0u8, 31, 35, 53, 63, 64, 255] {
            assert_eq!(check(Some(&cpu(MAXPHYADDR_LEAF, width)), 0xE000_0000), 0, "{width}");
        }
    }

    #[test]
    fn low_ecam_address_fits_supported_widths() {
        for width in [36u8, 39, 46, 48, 52] {
            assert_eq!(check(Some(&cpu(MAXPHYADDR_LEAF, width)), 0xE000_0000), 1, "{width}");
        }
    }

    #[test]
    fn matches_reference_model_on_every_width_and_edge() {
        for leaf in [0u32, 0x8000_0007, 0x8000_0008, 0x8000_0021, u32::MAX] {
            for width in 0..=u8::MAX {
                let record = cpu(leaf, width);
                let mut addresses = vec![0u64, 1, 0xE000_0000, u64::MAX, u64::MAX - 1];
                for shift in 0..64u32 {
                    let edge = 1u64 << shift;
                    addresses.extend([edge - 1, edge, edge + 1]);
                }
                for address in addresses {
                    assert_eq!(
                        check(Some(&record), address),
                        reference(Some(&record), address),
                        "leaf {leaf:#x} width {width} address {address:#x}"
                    );
                }
            }
        }
    }
}
