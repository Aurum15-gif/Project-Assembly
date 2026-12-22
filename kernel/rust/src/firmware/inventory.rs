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

    fn boot_info() -> BootInfo {
        BootInfo {
            prefix: [0x2D4A_5250, 0x314D_5341, 2],
            size: 176,
            flags: 4,
            map: 0,
            bytes: 0,
            stride: 0,
            version: 0,
            reserved: 0,
            framebuffer: 0,
            framebuffer_bytes: 0,
            display_and_rsdp: [0; 3],
            kernel: 0,
            kernel_bytes: 0,
            // The descriptor count, below the reserved half, may be anything.
            processor_and_totals: [0, 0, 0, 0, 0, 0xFFFF_FFFF],
            trampoline: 0x8000,
            trampoline_bytes: 4096,
        }
    }

    #[test]
    fn boot_information_for_this_kernel_is_accepted() {
        for page in [0x1000, 0x8000, 0xF_F000] {
            assert!(BootInfo { trampoline: page, ..boot_info() }.is_valid());
        }
    }

    #[test]
    fn unknown_or_damaged_boot_information_is_refused() {
        let damage: [fn(&mut BootInfo); 12] = [
            |b| b.prefix[0] ^= 1,
            |b| b.prefix[1] ^= 1,
            |b| b.prefix[2] = 1,
            |b| b.size = 175,
            |b| b.size = 177,
            |b| b.flags = 3,
            |b| b.processor_and_totals[5] |= 1 << 32,
            |b| b.trampoline = 0,
            |b| b.trampoline = 0x8001,
            |b| b.trampoline = 0x10_0000,
            |b| b.trampoline_bytes = 0,
            |b| b.trampoline_bytes = 8192,
        ];
        for change in damage {
            let mut boot = boot_info();
            change(&mut boot);
            assert!(!boot.is_valid());
        }
    }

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

const RESERVATION_REJECTED: u32 = 1 << 5;
const MAP_CAPACITY: u64 = 1 << 20;

// Offsets from boot/uefi/bootinfo.inc. Only fields used by inventory are read.
#[repr(C)]
pub struct BootInfo {
    prefix: [u32; 3],
    size: u32,
    flags: u64,
    pub(crate) map: u64,
    pub(crate) bytes: u64,
    pub(crate) stride: u64,
    version: u32,
    reserved: u32,
    pub(crate) framebuffer: u64,
    pub(crate) framebuffer_bytes: u64,
    display_and_rsdp: [u64; 3],
    kernel: u64,
    kernel_bytes: u64,
    processor_and_totals: [u64; 6],
    trampoline: u64,
    trampoline_bytes: u64,
}

/// `BOOTINFO_MAGIC`, "PRJ-ASM1", as two little-endian halves.
const BOOT_MAGIC: [u32; 2] = [0x2D4A_5250, 0x314D_5341];
const BOOT_VERSION: u32 = 2;
/// `BOOTINFO_FLAG_AP_TRAMPOLINE`.
const BOOT_FLAG_TRAMPOLINE: u64 = 1 << 2;
const PAGE: u64 = 4096;
/// The last page below 1 MiB that may hold the other processors' first code.
const TRAMPOLINE_LAST: u64 = 0xF_F000;

impl BootInfo {
    /// Whether the loader's block has the version and size this kernel knows,
    /// and names a usable low page for starting the other processors.
    pub(crate) fn is_valid(&self) -> bool {
        // The upper half of the last word is reserved.
        let reserved = self.processor_and_totals[5] >> 32;
        self.prefix == [BOOT_MAGIC[0], BOOT_MAGIC[1], BOOT_VERSION]
            && self.size as usize == core::mem::size_of::<BootInfo>()
            && reserved == 0
            && self.flags & BOOT_FLAG_TRAMPOLINE != 0
            && self.trampoline % PAGE == 0
            && (PAGE..=TRAMPOLINE_LAST).contains(&self.trampoline)
            && self.trampoline_bytes == PAGE
    }

    /// The firmware's root ACPI pointer, or 0.
    #[cfg(target_os = "none")]
    pub(crate) fn rsdp(&self) -> u64 {
        self.display_and_rsdp[2]
    }
}

const _: () = {
    use core::mem::{size_of, offset_of};
    assert!(size_of::<BootInfo>() == 176);
    assert!(offset_of!(BootInfo, size) == 12);
    assert!(offset_of!(BootInfo, map) == 24);
    assert!(offset_of!(BootInfo, version) == 48);
    assert!(offset_of!(BootInfo, framebuffer) == 56);
    assert!(offset_of!(BootInfo, kernel) == 96);
    assert!(offset_of!(BootInfo, processor_and_totals) == 112);
    assert!(offset_of!(BootInfo, trampoline) == 160);
};

/// # Safety
/// Valid pointers must designate a live boot record, resident saved map,
/// writable summary and writable arrays of the stated capacities. The output
/// regions must be mutually disjoint and separate from all firmware inputs.
#[no_mangle]
pub unsafe extern "sysv64" fn memory_map_inventory(
    boot: *const BootInfo, summary: *mut MemoryMapInfo,
    ranges: *mut MemoryRange, capacity: u32,
    reservations: *mut MemoryReservation, reservation_capacity: u32,
) -> u32 {
    use crate::memory_ownership::aligned_record;
    if aligned_record(boot).is_none() || aligned_record(summary).is_none()
        || aligned_record(ranges).is_none() || aligned_record(reservations).is_none()
        || capacity == 0 || capacity > MEMORY_MAP_MAX_RANGES
        || reservation_capacity == 0 || reservation_capacity > MEMORY_MAP_MAX_RESERVATIONS
        || (ranges as usize).checked_add(capacity as usize * core::mem::size_of::<MemoryRange>()).is_none()
        || (reservations as usize).checked_add(reservation_capacity as usize
                                              * core::mem::size_of::<MemoryReservation>()).is_none()
    {
        return 0;
    }
    // SAFETY: caller supplies the checked boot record. Read fields individually
    // so no reference spans any unused firmware padding.
    let (map, bytes, stride, version) = unsafe {
        ((*boot).map, (*boot).bytes, (*boot).stride, (*boot).version)
    };
    if version < 1 || map == 0 || map & 7 != 0 || bytes == 0 || bytes > MAP_CAPACITY
        || !(40..=4096).contains(&stride) || stride & 7 != 0 || bytes % stride != 0
    {
        return 0;
    }
    let Some(end) = map.checked_add(bytes) else { return 0 };
    let mut info = MemoryMapInfo {
        ranges_pointer: ranges as u64,
        ranges_capacity: capacity,
        reservations_pointer: reservations as u64,
        reservations_capacity: reservation_capacity,
        ..Default::default()
    };
    // SAFETY: checked map extent and resident, disjoint range storage.
    if unsafe { memory_map_collect(&mut info, map, end, stride) } != 1 {
        return 0;
    }
    // SAFETY: checked boot record remains resident. BI_SIZE is a u32.
    let overlays = unsafe {
        [
            (1, (*boot).kernel, (*boot).kernel_bytes),
            (2, boot as u64, u64::from((*boot).size)),
            (3, map, MAP_CAPACITY),
            (4, (*boot).framebuffer, (*boot).framebuffer_bytes),
            (5, (*boot).trampoline, (*boot).trampoline_bytes),
        ]
    };
    for (kind, base, length) in overlays {
        if base == 0 || length == 0 || base.checked_add(length).is_none() {
            info.flags |= PARTIAL | RESERVATION_REJECTED;
        } else if info.reservation_count == reservation_capacity {
            info.flags |= PARTIAL | TRUNCATED;
        } else {
            let record = MemoryReservation { kind, flags: MEMORY_RESERVATION_FLAG_VALID, base, length };
            // SAFETY: count starts at zero and advances only within capacity.
            unsafe { reservations.add(info.reservation_count as usize).write(record) };
            info.reservation_count += 1;
        }
    }
    info.flags |= MEMORY_MAP_FLAG_VALID;
    // SAFETY: validated summary output is writable by caller contract.
    unsafe { summary.write(info) };
    1
}

#[cfg(test)]
mod boot_tests {
    use super::*;

    fn boot(row: &[u64; 5]) -> BootInfo {
        BootInfo {
            prefix: [0; 3], size: 176, flags: u64::MAX,
            map: row.as_ptr() as u64, bytes: 40, stride: 40, version: 1, reserved: 0,
            framebuffer: 0xd000_0000, framebuffer_bytes: 8192, display_and_rsdp: [0; 3],
            kernel: 0x100000, kernel_bytes: 0x6000, processor_and_totals: [0; 6],
            trampoline: 0x8000, trampoline_bytes: 4096,
        }
    }

    #[test]
    fn preserve_boot_size_full_map_allocation_and_trampoline() {
        let row = [7, 0x1000, 0, 16, EFI_MEMORY_WB];
        let b = boot(&row);
        let mut info = MemoryMapInfo::default();
        let mut range = MemoryRange::default();
        let mut overlays = [MemoryReservation::default(); 5];
        // SAFETY: all records and backing arrays are live and separate.
        let ok = unsafe { memory_map_inventory(&b, &mut info, &mut range, 1, overlays.as_mut_ptr(), 5) };
        assert_eq!(ok, 1);
        assert_eq!(info.flags, MEMORY_MAP_FLAG_VALID);
        assert_eq!(info.reservation_count, 5);
        assert_eq!(range.length, 16 * 4096);
        assert_eq!(overlays.map(|r| r.kind), [1, 2, 3, 4, 5]);
        assert_eq!(overlays[1].length, 176);
        assert_eq!((overlays[2].base, overlays[2].length), (b.map, 1 << 20));
        assert_eq!((overlays[4].base, overlays[4].length), (0x8000, 4096));
    }

    #[test]
    fn distinguish_bad_map_metadata_from_partial_reservations() {
        let row = [7, 0x1000, 0, 16, EFI_MEMORY_WB];
        let mut b = boot(&row);
        let mut info = MemoryMapInfo { flags: 77, ..Default::default() };
        let mut range = MemoryRange::default();
        let mut overlay = MemoryReservation::default();
        b.version = 0;
        // SAFETY: resident input and independent single-record outputs.
        assert_eq!(unsafe { memory_map_inventory(&b, &mut info, &mut range, 1, &mut overlay, 1) }, 0);
        assert_eq!(info.flags, 77);
        b.version = 1;
        b.kernel = u64::MAX;
        // SAFETY: same live buffers. Overflowing reservation is never dereferenced.
        assert_eq!(unsafe { memory_map_inventory(&b, &mut info, &mut range, 1, &mut overlay, 1) }, 1);
        assert_eq!(overlay.kind, 2);
        assert_eq!(info.reservation_count, 1);
        assert_eq!(info.flags, MEMORY_MAP_FLAG_VALID | PARTIAL | TRUNCATED | RESERVATION_REJECTED);
    }
}
