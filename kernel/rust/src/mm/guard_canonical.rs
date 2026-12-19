//! Canonical virtual-range validation shared by AP stack guard reservations.
//!
//! The assembly registry calls this through the System V AMD64 ABI. A range
//! must be nonempty, not wrap, have canonical endpoints, and stay within one
//! canonical half (lower or upper).

/// RDI = base, RSI = nonzero byte length, EDX = 48/57 canonical width.
/// EAX = 1 only when the inclusive final byte and base are canonical and stay
/// in the same canonical half; otherwise EAX = 0.
#[no_mangle]
pub extern "sysv64" fn paging_guard_canonical_range(
    base: u64,
    length: u64,
    virtual_address_bits: u32,
) -> u32 {
    if length == 0 {
        return 0;
    }

    let shift = match virtual_address_bits {
        48 => 16,
        57 => 7,
        _ => return 0,
    };
    let Some(last) = base.checked_add(length - 1) else {
        return 0;
    };

    let is_canonical = |address: u64| {
        (((address << shift) as i64) >> shift) as u64 == address
    };

    if is_canonical(base)
        && is_canonical(last)
        && (base >> 63) == (last >> 63)
    {
        1
    } else {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::paging_guard_canonical_range;

    #[test]
    fn accepts_ranges_in_both_canonical_halves() {
        for (base, length, bits) in [
            (0x0000_0000_0040_0000, 0x1000, 48),
            (0x0000_7fff_ffff_f000, 0x1000, 48),
            (0xffff_8000_0000_0000, 0x1000, 48),
            (0x0000_0000_0040_0000, 0x1000, 57),
            (0x00ff_ffff_ffff_f000, 0x1000, 57),
            (0xff00_0000_0000_0000, 0x1000, 57),
            (u64::MAX, 1, 48),
        ] {
            assert_eq!(paging_guard_canonical_range(base, length, bits), 1);
        }
    }

    #[test]
    fn rejects_noncanonical_endpoints_and_ranges_crossing_the_hole() {
        for (base, length, bits) in [
            (0x0000_8000_0000_0000, 0x1000, 48),
            (0x0000_7fff_ffff_f000, 0x2000, 48),
            (0x00ff_ffff_ffff_f000, 0x2000, 57),
            (0x0100_0000_0000_0000, 0x1000, 57),
        ] {
            assert_eq!(paging_guard_canonical_range(base, length, bits), 0);
        }

        let lower = 0x0000_7fff_ffff_f000u64;
        let upper = 0xffff_8000_0000_0000u64;
        assert_eq!(paging_guard_canonical_range(lower, upper - lower + 1, 48), 0);
    }

    #[test]
    fn rejects_empty_invalid_width_and_overflowing_ranges() {
        assert_eq!(paging_guard_canonical_range(0x1000, 0, 48), 0);
        assert_eq!(paging_guard_canonical_range(0x1000, 0x1000, 39), 0);
        assert_eq!(paging_guard_canonical_range(u64::MAX - 0xfff, 0x2000, 57), 0);
    }
}
