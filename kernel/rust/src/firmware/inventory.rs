//! Normalize the final UEFI descriptor array without allocating memory.
//! A full output buffer limits stored detail, never the summary totals.
use crate::memory_info::*;

const PARTIAL: u32 = 1 << 1;
const TRUNCATED: u32 = 1 << 2;
const REJECTED: u32 = 1 << 3;
const OVERFLOW: u32 = 1 << 4;
const CONVENTIONAL: u32 = 7;
const UNUSABLE: u32 = 8;
const MMIO_PORT: u32 = 12;
const RUNTIME: u64 = 1 << 63;
// WP, RP, NV, RO, SP, CPU_CRYPTO, HOT_PLUGGABLE and ISA_VALID.
const UNSUPPORTED: u64 = EFI_MEMORY_WP | (1 << 9) | (1 << 11) | (1 << 13)
    | (1 << 14) | (1 << 15) | (1 << 16) | (1 << 62);

fn classify(kind: u32, attributes: u64) -> u32 {
    let mut flags = MEMORY_RANGE_FLAG_VALID;
    if kind == CONVENTIONAL {
        flags |= MEMORY_RANGE_FLAG_CONVENTIONAL;
    } else {
        flags |= MEMORY_RANGE_FLAG_RESERVED;
        flags |= match kind {
            UNUSABLE => MEMORY_RANGE_FLAG_UNUSABLE,
            9 | 10 => MEMORY_RANGE_FLAG_ACPI,
            EFI_MEMORY_MAPPED_IO | MMIO_PORT => MEMORY_RANGE_FLAG_MMIO,
            14 => MEMORY_RANGE_FLAG_PERSISTENT,
            EFI_UNACCEPTED_MEMORY => MEMORY_RANGE_FLAG_UNACCEPTED,
            _ => 0,
        };
    }
    if attributes & RUNTIME != 0 {
        flags |= MEMORY_RANGE_FLAG_RUNTIME;
    }
    if attributes & EFI_MEMORY_WB == 0 || attributes & UNSUPPORTED != 0 {
        flags |= MEMORY_RANGE_FLAG_MAP_INELIGIBLE;
    }
    flags
}

fn add(total: &mut u64, bytes: u64, flags: &mut u32) {
    match total.checked_add(bytes) {
        Some(sum) => *total = sum,
        None => {
            *total = u64::MAX;
            *flags |= PARTIAL | OVERFLOW;
        }
    }
}

fn account(info: &mut MemoryMapInfo, kind: u32, base: u64, pages: u64, attributes: u64)
    -> Option<MemoryRange>
{
    info.descriptor_count += 1;
    let length = pages.checked_mul(4096)?;
    let end = base.checked_add(length)?;
    if length == 0 || base & 4095 != 0 {
        return None;
    }
    info.valid_count += 1;
    info.highest_physical_end = info.highest_physical_end.max(end);
    if kind == CONVENTIONAL {
        info.conventional_count += 1;
        add(&mut info.conventional_bytes, length, &mut info.flags);
    } else {
        info.reserved_count += 1;
        add(&mut info.reserved_bytes, length, &mut info.flags);
        match kind {
            UNUSABLE => add(&mut info.unusable_bytes, length, &mut info.flags),
            EFI_MEMORY_MAPPED_IO | MMIO_PORT => add(&mut info.mmio_bytes, length, &mut info.flags),
            _ => {}
        }
    }
    Some(MemoryRange { kind, flags: classify(kind, attributes), base, length, attributes })
}

/// # Safety
/// Called after the inventory entry point validates the map, initializes the
/// summary and checks output capacity. The map is resident with initialized
/// descriptor fields. Summary, map and writable range array must be disjoint.
#[no_mangle]
pub unsafe extern "sysv64" fn memory_map_collect(
    summary: *mut MemoryMapInfo, start: u64, end: u64, stride: u64,
) -> u32 {
    let Some(bytes) = end.checked_sub(start) else { return 0 };
    if crate::memory_ownership::aligned_record(summary).is_none()
        || start == 0 || start & 7 != 0 || bytes == 0 || bytes > 1 << 20
        || !(40..=4096).contains(&stride) || stride & 7 != 0 || bytes % stride != 0
    {
        return 0;
    }
    // SAFETY: the caller provides an exclusively writable, initialized summary.
    let info = unsafe { &mut *summary };
    let capacity = info.ranges_capacity;
    let out = info.ranges_pointer as *mut MemoryRange;
    if capacity == 0 || capacity > MEMORY_MAP_MAX_RANGES
        || crate::memory_ownership::aligned_record(out).is_none()
        || (out as usize).checked_add(capacity as usize * core::mem::size_of::<MemoryRange>()).is_none()
    {
        return 0;
    }
    let mut cursor = start;
    while cursor < end {
        let row = cursor as *const u8;
        cursor += stride;
        // SAFETY: complete aligned descriptor, at least 40 bytes. Skip padding
        // and extensions instead of creating a reference over firmware bytes.
        let (kind, base, pages, attributes) = unsafe {
            (row.cast::<u32>().read(), row.add(8).cast::<u64>().read(),
             row.add(24).cast::<u64>().read(), row.add(32).cast::<u64>().read())
        };
        let Some(range) = account(info, kind, base, pages, attributes) else {
            info.rejected_count += 1;
            info.flags |= PARTIAL | REJECTED;
            continue;
        };
        if info.stored_count >= capacity {
            info.truncated_count += 1;
            info.flags |= PARTIAL | TRUNCATED;
            continue;
        }
        // SAFETY: the checked index is inside the caller's writable output.
        unsafe { out.add(info.stored_count as usize).write(range) };
        info.stored_count += 1;
    }
    1
}

#[cfg(test)]
mod tests {
    use super::*;

    fn collect(rows: &[[u64; 6]], output: &mut [MemoryRange]) -> MemoryMapInfo {
        let mut info = MemoryMapInfo {
            ranges_capacity: output.len() as u32,
            ranges_pointer: output.as_mut_ptr() as u64,
            ..Default::default()
        };
        let start = rows.as_ptr() as u64;
        let end = start + core::mem::size_of_val(rows) as u64;
        // SAFETY: disjoint aligned arrays and initialized summary are live.
        assert_eq!(unsafe { memory_map_collect(&mut info, start, end, 48) }, 1);
        info
    }

    #[test]
    fn preserve_fields_count_damage_and_continue_past_capacity() {
        let mut out = [MemoryRange::default(); 1];
        let attrs = EFI_MEMORY_WB | EFI_MEMORY_UC | RUNTIME;
        let info = collect(&[
            [7, 0x1234_5000, 0, 3, attrs, 99],
            [8, 1, 0, 1, 0, 0],
            [7, 0, 0, 0, 0, 0],
            [7, 0, 0, 1 << 52, 0, 0],
            [7, u64::MAX - 4095, 0, 1, 0, 0],
            [12, 0xe000_0000, 0, 2, 0, 0],
            [8, 0x1000, 0, 1, 0, 0],
        ], &mut out);
        assert_eq!(out[0], MemoryRange {
            kind: 7, base: 0x1234_5000, length: 12288, attributes: attrs,
            flags: MEMORY_RANGE_FLAG_VALID | MEMORY_RANGE_FLAG_CONVENTIONAL | MEMORY_RANGE_FLAG_RUNTIME,
        });
        assert_eq!((info.descriptor_count, info.valid_count, info.rejected_count), (7, 3, 4));
        assert_eq!((info.stored_count, info.truncated_count), (1, 2));
        assert_eq!((info.conventional_count, info.reserved_count), (1, 2));
        assert_eq!((info.conventional_bytes, info.reserved_bytes), (12288, 12288));
        assert_eq!((info.mmio_bytes, info.unusable_bytes), (8192, 4096));
        assert_eq!(info.highest_physical_end, 0xe000_2000);
        assert_eq!(info.flags, PARTIAL | REJECTED | TRUNCATED);
    }

    #[test]
    fn overlapping_descriptors_saturate_byte_totals() {
        let mut out = [MemoryRange::default(); 2];
        let info = collect(&[[11, 0, 0, 1 << 51, 0, 0]; 2], &mut out);
        assert_eq!(info.flags, PARTIAL | OVERFLOW);
        assert_eq!((info.reserved_bytes, info.mmio_bytes), (u64::MAX, u64::MAX));
    }

    #[test]
    fn eligibility_and_reserved_subtypes_are_independent() {
        for bit in [8, 9, 11, 13, 14, 15, 16, 62] {
            assert_ne!(classify(7, EFI_MEMORY_WB | (1 << bit)) & MEMORY_RANGE_FLAG_MAP_INELIGIBLE, 0);
        }
        for (kind, extra) in [
            (8, MEMORY_RANGE_FLAG_UNUSABLE), (9, MEMORY_RANGE_FLAG_ACPI),
            (10, MEMORY_RANGE_FLAG_ACPI), (11, MEMORY_RANGE_FLAG_MMIO),
            (12, MEMORY_RANGE_FLAG_MMIO), (14, MEMORY_RANGE_FLAG_PERSISTENT),
            (15, MEMORY_RANGE_FLAG_UNACCEPTED), (u32::MAX, 0),
        ] {
            assert_eq!(classify(kind, 0), MEMORY_RANGE_FLAG_VALID | MEMORY_RANGE_FLAG_RESERVED
                | MEMORY_RANGE_FLAG_MAP_INELIGIBLE | extra);
        }
    }
}
