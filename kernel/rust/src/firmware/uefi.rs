//! Validate the complete requested ACPI range against one UEFI descriptor.
//! Firmware may append fields and leave padding uninitialized. Read only
//! Type, PhysicalStart and NumberOfPages using the supplied byte stride.

const MAX_BYTES: u64 = 1 << 20;
const ACPI_RECLAIM: u32 = 9;
const ACPI_NVS: u32 = 10;

/// # Safety
/// A structurally valid map must be resident and stable, with the standard
/// descriptor fields initialized. No memory at the requested address is read.
#[no_mangle]
pub unsafe extern "sysv64" fn uefi_acpi_range_valid(
    map: u64, map_bytes: u64, stride: u64, address: u64, bytes: u64,
) -> u32 {
    if map == 0 || map_bytes == 0 || map_bytes > MAX_BYTES
        || !(40..=4096).contains(&stride) || stride & 7 != 0
        || map_bytes % stride != 0 || map.checked_add(map_bytes).is_none()
        || address == 0 || bytes == 0
    {
        return 0;
    }
    let Some(end) = address.checked_add(bytes) else { return 0 };
    let mut offset = 0;
    while offset < map_bytes {
        let row = (map + offset) as *const u8;
        offset += stride;
        // SAFETY: complete descriptor of at least 40 bytes, resident by
        // contract. The map base need not be naturally aligned.
        let kind = unsafe { row.cast::<u32>().read_unaligned() };
        if !matches!(kind, ACPI_RECLAIM | ACPI_NVS) {
            continue;
        }
        // SAFETY: offsets 8..16 and 24..32 lie inside this descriptor.
        let (base, pages) = unsafe {
            (row.add(8).cast::<u64>().read_unaligned(),
             row.add(24).cast::<u64>().read_unaligned())
        };
        if base & 4095 != 0 || pages == 0 || address < base {
            continue;
        }
        let Some(limit) = pages.checked_mul(4096).and_then(|size| base.checked_add(size)) else {
            continue;
        };
        if end <= limit {
            return 1;
        }
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn descriptor(kind: u32, base: u64, pages: u64, stride: usize) -> Vec<u8> {
        let mut row = vec![0xa5; stride];
        row[..4].copy_from_slice(&kind.to_le_bytes());
        row[8..16].copy_from_slice(&base.to_le_bytes());
        row[24..32].copy_from_slice(&pages.to_le_bytes());
        row
    }

    fn check(map: &[u8], stride: u64, address: u64, bytes: u64) -> u32 {
        // SAFETY: map is initialized and live for the whole call.
        unsafe { uefi_acpi_range_valid(map.as_ptr() as u64, map.len() as u64, stride, address, bytes) }
    }

    #[test]
    fn one_descriptor_must_cover_both_endpoints() {
        for stride in [40usize, 48, 4096] {
            let mut raw = vec![0];
            raw.extend(descriptor(9, 0x1000, 1, stride));
            raw.extend(descriptor(10, 0x2000, 1, stride));
            let map = &raw[1..];
            assert_eq!(check(map, stride as u64, 0x1000, 4096), 1);
            assert_eq!(check(map, stride as u64, 0x2fff, 1), 1);
            assert_eq!(check(map, stride as u64, 0x1fff, 2), 0);
            assert_eq!(check(map, stride as u64, 0x3000, 1), 0);
        }
    }

    #[test]
    fn malformed_records_do_not_hide_later_valid_rows() {
        let mut map = Vec::new();
        for (kind, base, pages) in [
            (7, 0x1000, 1), (9, 0x1001, 1), (10, 0x1000, 0),
            (9, 0x1000, (1 << 52) + 1), (10, 0x1000, (1 << 52) - 1),
        ] {
            map.extend(descriptor(kind, base, pages, 48));
            assert_eq!(check(&map, 48, 0x1010, 8), 0);
        }
        map.extend(descriptor(10, 0x1000, 1, 48));
        assert_eq!(check(&map, 48, 0x1010, 8), 1);
    }

    #[test]
    fn reject_invalid_map_and_request_extents_before_traversal() {
        let map = descriptor(9, 0, 2, 48);
        for stride in [0, 32, 40, 47, 4104] {
            assert_eq!(check(&map, stride, 1, 1), 0);
        }
        assert_eq!(check(&[], 48, 1, 1), 0);
        assert_eq!(check(&map, 48, 0, 1), 0);
        assert_eq!(check(&map, 48, 1, 0), 0);
        assert_eq!(check(&map, 48, u64::MAX, 1), 0);
        for (pointer, length) in [(0, 48), (u64::MAX - 47, 48), (1, MAX_BYTES + 32)] {
            // SAFETY: structurally invalid extents must fail before any read.
            assert_eq!(unsafe { uefi_acpi_range_valid(pointer, length, 48, 1, 1) }, 0);
        }
    }
}
