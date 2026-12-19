//! Validate a page-walk result before authorizing the complete ECAM leaf.
//! The caller must still check the registry and live UC policy for that range.

const PRESENT: u64 = 1;
const WRITABLE: u64 = 1 << 1;
const USER: u64 = 1 << 2;
const NO_EXECUTE: u64 = 1 << 3;
const REQUIRED: u64 = PRESENT | WRITABLE | NO_EXECUTE;

// Raw x86 leaf bits, distinct from the normalized walk flags above.
const PWT: u64 = 1 << 3;
const PCD: u64 = 1 << 4;
const PAT_4K: u64 = 1 << 7;
const PAT_2M: u64 = 1 << 12;

#[repr(C)]
#[derive(Debug, PartialEq, Eq)]
pub struct LeafResult {
    status: u64,
    base: u64,
}

impl LeafResult {
    fn error(status: u64) -> Self {
        Self { status, base: 0 }
    }
}

/// Returns the ECAM status in RAX and the complete physical leaf base in RDX.
#[no_mangle]
pub extern "sysv64" fn pcie_ecam_check_leaf(
    expected: u64,
    translated: u64,
    flags: u64,
    size: u64,
    entry: u64,
) -> LeafResult {
    if translated != expected || flags & (REQUIRED | USER) != REQUIRED {
        return LeafResult::error(6); // MAPPING
    }
    let pat = match size {
        4096 => PAT_4K,
        2_097_152 => PAT_2M,
        _ => return LeafResult::error(8), // LEAF
    };
    if entry & (PWT | PCD | pat) != (PWT | PCD) {
        return LeafResult::error(7); // CACHE
    }
    LeafResult { status: 0, base: translated & !(size - 1) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_selector_for_both_leaf_sizes() {
        let address = 0xe01f_fffc;
        for (size, pat, other, base) in [
            (4096, PAT_4K, PAT_2M, 0xe01f_f000),
            (2_097_152, PAT_2M, PAT_4K, 0xe000_0000),
        ] {
            for selector in 0..8 {
                // Bit 12 can be address data on a small page. Bit 7 is PS
                // on a large page. Neither should affect the PAT index.
                let entry = other | ((selector & 3) << 3)
                    | if selector & 4 != 0 { pat } else { 0 };
                let result = pcie_ecam_check_leaf(address, address, REQUIRED | 0x70, size, entry);
                if selector == 3 {
                    assert_eq!(result, LeafResult { status: 0, base });
                } else {
                    assert_eq!(result, LeafResult::error(7));
                }
            }
        }
    }

    #[test]
    fn mapping_errors_precede_size_and_cache_errors() {
        for flags in 0..16 {
            if flags != REQUIRED {
                assert_eq!(pcie_ecam_check_leaf(4, 4, flags, 0, 0), LeafResult::error(6));
            }
        }
        assert_eq!(pcie_ecam_check_leaf(4, 8, REQUIRED, 4096, 24), LeafResult::error(6));
        for size in [0, 1, 8192, 1 << 30, u64::MAX] {
            assert_eq!(pcie_ecam_check_leaf(4, 4, REQUIRED, size, 0), LeafResult::error(8));
        }
    }
}
