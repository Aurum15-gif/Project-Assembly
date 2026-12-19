//! Bounded ACPI MCFG / PCIe ECAM aperture inventory.
//!
//! Replaces kernel/firmware/mcfg.asm (M641). Validates the table envelope
//! and checksum, then inventories non-overlapping ECAM windows; an invalid
//! allocation record is rejected while later records are still inspected.
//! Metadata only: no ECAM address is mapped or dereferenced.

use crate::mcfg_info::*;

const SIGNATURE: [u8; 4] = *b"MCFG";
/// ACPI header (36 bytes) plus the 8-byte reserved field.
const PREFIX_BYTES: usize = 44;
const MAX_TABLE_BYTES: usize = 0x0010_0000;
const ALLOCATION_BYTES: usize = 16;

fn read_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_le_bytes(bytes.get(offset..offset + 2)?.try_into().ok()?))
}

fn read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.get(offset..offset + 4)?.try_into().ok()?))
}

fn read_u64(bytes: &[u8], offset: usize) -> Option<u64> {
    Some(u64::from_le_bytes(bytes.get(offset..offset + 8)?.try_into().ok()?))
}

/// Exclusive physical end of an allocation's ECAM window, if it does not wrap.
fn window_end(allocation: &McfgAllocation) -> Option<u64> {
    let buses = u64::from(allocation.end_bus) - u64::from(allocation.start_bus) + 1;
    allocation.base_address.checked_add(buses << 20)
}

/// Whether `candidate` conflicts with an accepted window: physical ECAM
/// windows may never overlap, and within one segment the bus ranges may not
/// overlap either.
fn conflicts(candidate: &McfgAllocation, candidate_end: u64, accepted: &McfgAllocation) -> bool {
    let accepted_base = accepted.base_address;
    if candidate_end <= accepted_base {
        return false;
    }
    // Accepted windows were checked not to wrap when they were stored.
    let accepted_end = window_end(accepted).unwrap_or(u64::MAX);
    if candidate.base_address < accepted_end {
        return true;
    }
    accepted.segment_group == candidate.segment_group
        && candidate.start_bus <= accepted.end_bus
        && accepted.start_bus <= candidate.end_bus
}

/// The table's length if `header` (at least 8 bytes) starts a plausible
/// MCFG: the signature matches and the length is within 44..=1 MiB.
pub fn table_length(header: &[u8]) -> Option<usize> {
    if header.get(..4)? != SIGNATURE {
        return None;
    }
    let length = read_u32(header, 4)? as usize;
    (PREFIX_BYTES..=MAX_TABLE_BYTES).contains(&length).then_some(length)
}

/// Fill `info` from a complete MCFG table. Returns `false` (and marks the
/// summary MALFORMED) when the envelope, reserved field, checksum or
/// allocation-array size is invalid. `info` is fully overwritten either way.
pub fn parse(table: &[u8], info: &mut McfgInfo) -> bool {
    *info = McfgInfo::default();
    let valid = parse_into(table, info);
    if !valid {
        *info = McfgInfo { flags: MCFG_FLAG_MALFORMED, ..McfgInfo::default() };
    }
    valid
}

fn parse_into(table: &[u8], info: &mut McfgInfo) -> bool {
    let Some(length) = table_length(table) else { return false };
    let Some(table) = table.get(..length) else { return false };
    if read_u64(table, 36) != Some(0) {
        return false;
    }
    if table.iter().fold(0u8, |sum, &byte| sum.wrapping_add(byte)) != 0 {
        return false;
    }
    let Some(records) = table.get(PREFIX_BYTES..) else { return false };
    if records.len() % ALLOCATION_BYTES != 0 {
        return false;
    }
    info.source_count = (records.len() / ALLOCATION_BYTES) as u32;
    info.flags = MCFG_FLAG_TABLE_VALID;

    let mut accepted = 0usize;
    for record in records.chunks_exact(ALLOCATION_BYTES) {
        let candidate = McfgAllocation {
            base_address: read_u64(record, 0).unwrap_or(0),
            segment_group: read_u16(record, 8).unwrap_or(0),
            start_bus: record.get(10).copied().unwrap_or(1),
            end_bus: record.get(11).copied().unwrap_or(0),
            reserved: read_u32(record, 12).unwrap_or(1),
        };
        let well_formed = candidate.base_address != 0
            && candidate.base_address & 0xF_FFFF == 0
            && candidate.start_bus <= candidate.end_bus
            && candidate.reserved == 0;
        let end = if well_formed { window_end(&candidate) } else { None };
        let Some(end) = end else {
            info.rejected_count += 1;
            info.flags |= MCFG_FLAG_PARTIAL;
            continue;
        };
        let stored = info.allocations.get(..accepted).unwrap_or(&[]);
        if stored.iter().any(|old| conflicts(&candidate, end, old)) {
            info.rejected_count += 1;
            info.flags |= MCFG_FLAG_PARTIAL;
            continue;
        }
        let Some(slot) = info.allocations.get_mut(accepted) else {
            info.flags |= MCFG_FLAG_TRUNCATED | MCFG_FLAG_PARTIAL;
            continue;
        };
        *slot = candidate;
        accepted += 1;
        info.entry_count = accepted as u32;
        info.flags |= MCFG_FLAG_HAS_ALLOCATIONS;
    }
    true
}

/// Kernel ABI (unchanged): RDI = MCFG physical address (already range-checked
/// against ACPI memory by acpi_discover), RSI = `MCFG_INFO*`;
/// returns RAX = 0 on success, 1 on failure. With a null `info` nothing is
/// written.
///
/// # Safety
/// A non-null `info` must be writable; a non-null `table` must be readable
/// for 8 bytes and, when those name a plausible MCFG, for its full length.
#[no_mangle]
pub unsafe extern "sysv64" fn mcfg_parse(table: *const u8, info: *mut McfgInfo) -> u64 {
    // SAFETY: the caller guarantees a non-null `info` is writable.
    let Some(info) = (unsafe { info.as_mut() }) else { return 1 };
    let bytes: &[u8] = if table.is_null() {
        &[]
    } else {
        // SAFETY: the caller guarantees the 8-byte header is readable.
        let header = unsafe { core::slice::from_raw_parts(table, 8) };
        match table_length(header) {
            // SAFETY: a plausible table is readable for its stated length,
            // which does not wrap (checked below).
            Some(length) if (table as usize).checked_add(length).is_some() => unsafe {
                core::slice::from_raw_parts(table, length)
            },
            _ => header,
        }
    };
    u64::from(!parse(bytes, info))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn table(records: &[(u64, u16, u8, u8, u32)], reserved: u64) -> Vec<u8> {
        let mut bytes = vec![0u8; PREFIX_BYTES];
        bytes[..4].copy_from_slice(b"MCFG");
        bytes[36..44].copy_from_slice(&reserved.to_le_bytes());
        for &(base, segment, start, end, reserved) in records {
            bytes.extend_from_slice(&base.to_le_bytes());
            bytes.extend_from_slice(&segment.to_le_bytes());
            bytes.extend_from_slice(&[start, end]);
            bytes.extend_from_slice(&reserved.to_le_bytes());
        }
        let length = bytes.len() as u32;
        bytes[4..8].copy_from_slice(&length.to_le_bytes());
        fix_checksum(&mut bytes);
        bytes
    }

    fn fix_checksum(bytes: &mut [u8]) {
        bytes[9] = 0;
        let sum = bytes.iter().fold(0u8, |s, &b| s.wrapping_add(b));
        bytes[9] = sum.wrapping_neg();
    }

    fn parsed(bytes: &[u8]) -> (bool, McfgInfo) {
        let mut info = McfgInfo { flags: 0xFFFF, entry_count: 9, ..McfgInfo::default() };
        // SAFETY: `bytes` and `info` are live.
        let failed = unsafe { mcfg_parse(bytes.as_ptr(), &mut info) };
        (failed == 0, info)
    }

    #[test]
    fn single_window_is_inventoried() {
        let (ok, info) = parsed(&table(&[(0xE000_0000, 0, 0, 0xFF, 0)], 0));
        assert!(ok);
        assert_eq!(info.flags, MCFG_FLAG_TABLE_VALID | MCFG_FLAG_HAS_ALLOCATIONS);
        assert_eq!((info.entry_count, info.source_count, info.rejected_count), (1, 1, 0));
        assert_eq!(info.allocations[0].base_address, 0xE000_0000);
        assert_eq!(info.allocations[0].end_bus, 0xFF);
    }

    #[test]
    fn empty_allocation_list_is_valid_without_allocations() {
        let (ok, info) = parsed(&table(&[], 0));
        assert!(ok);
        assert_eq!(info.flags, MCFG_FLAG_TABLE_VALID);
        assert_eq!(info.entry_count, 0);
    }

    #[test]
    fn malformed_envelopes_are_rejected() {
        let good = table(&[(0xE000_0000, 0, 0, 0, 0)], 0);
        let mut bad_signature = good.clone();
        bad_signature[0] = b'X';
        let mut bad_checksum = good.clone();
        bad_checksum[9] ^= 1;
        let mut short = good.clone();
        short[4..8].copy_from_slice(&43u32.to_le_bytes());
        fix_checksum(&mut short);
        let mut ragged = good.clone();
        ragged.push(0);
        let ragged_length = ragged.len() as u32;
        ragged[4..8].copy_from_slice(&ragged_length.to_le_bytes());
        fix_checksum(&mut ragged);
        for bytes in [bad_signature, bad_checksum, short, ragged, table(&[], 1)] {
            let (ok, info) = parsed(&bytes);
            assert!(!ok);
            assert_eq!(info, McfgInfo { flags: MCFG_FLAG_MALFORMED, ..McfgInfo::default() });
        }
        let mut info = McfgInfo::default();
        // SAFETY: null pointers are handled without access.
        unsafe {
            assert_eq!(mcfg_parse(core::ptr::null(), &mut info), 1);
            assert_eq!(info.flags, MCFG_FLAG_MALFORMED);
            assert_eq!(mcfg_parse(good.as_ptr(), core::ptr::null_mut()), 1);
        }
    }

    #[test]
    fn bad_records_are_rejected_and_later_records_still_read() {
        let (ok, info) = parsed(&table(
            &[
                (0, 0, 0, 0, 0),
                (0xE008_0000, 0, 0, 0, 0),
                (0xE000_0000, 0, 2, 1, 0),
                (0xE000_0000, 0, 0, 0, 5),
                (0xFFFF_FFFF_FFF0_0000, 0, 0, 1, 0),
                (0xD000_0000, 1, 0, 0, 0),
            ],
            0,
        ));
        assert!(ok);
        assert_eq!(info.rejected_count, 5);
        assert_eq!(info.entry_count, 1);
        assert_eq!(info.flags, MCFG_FLAG_TABLE_VALID | MCFG_FLAG_PARTIAL | MCFG_FLAG_HAS_ALLOCATIONS);
        assert_eq!(info.allocations[0].segment_group, 1);
    }

    #[test]
    fn overlapping_windows_and_same_segment_buses_are_rejected() {
        let (_, info) = parsed(&table(
            &[
                (0xE000_0000, 0, 0, 0x0F, 0),
                (0xE0F0_0000, 1, 0, 0, 0),  // physical overlap, other segment
                (0xF000_0000, 0, 0x0F, 0x10, 0), // same segment, bus 0x0F reused
                (0xF000_0000, 1, 0, 0, 0),  // disjoint: accepted
                (0xE100_0000, 0, 0x10, 0x10, 0), // adjacent window, next bus: accepted
            ],
            0,
        ));
        assert_eq!(info.entry_count, 3);
        assert_eq!(info.rejected_count, 2);
        assert_eq!(info.allocations[1].base_address, 0xF000_0000);
        assert_eq!(info.allocations[2].base_address, 0xE100_0000);
    }

    #[test]
    fn more_than_capacity_truncates() {
        let records: Vec<_> = (0..33u64).map(|i| (0x1_0000_0000 + (i << 20), i as u16, 0, 0, 0)).collect();
        let (ok, info) = parsed(&table(&records, 0));
        assert!(ok);
        assert_eq!(info.entry_count, 32);
        assert_eq!(info.source_count, 33);
        assert_eq!(info.rejected_count, 0);
        assert_ne!(info.flags & MCFG_FLAG_TRUNCATED, 0);
        assert_ne!(info.flags & MCFG_FLAG_PARTIAL, 0);
    }
}
