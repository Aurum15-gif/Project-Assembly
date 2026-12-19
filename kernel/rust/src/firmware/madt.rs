//! Bounded ACPI MADT topology parser.
//!
//! Replaces kernel/firmware/madt.asm (M644). Records Local APIC and x2APIC
//! processors, I/O APICs, interrupt-source overrides, NMI records and the
//! optional 64-bit Local APIC address override. Discovery only: no MMIO is
//! mapped and no APIC is touched.
//!
//! As before, a malformed subtable fails the whole parse but leaves the
//! records already written in place (without MADT_FLAG_VALID).

use super::bytes::{checksum, sdt_length, u16_at, u32_at, u64_at, u8_at};
use crate::madt_info::*;

const MADT_FIXED_BYTES: usize = 44;
const ALL_PROCESSORS_UID: u32 = 0xFFFF_FFFF;
const NO_GSI: u32 = 0xFFFF_FFFF;
const NO_LINT: u32 = 0xFF;

/// One 16-byte output record from four little-endian dwords.
fn record(words: [u32; 4]) -> [u8; 16] {
    // SAFETY: [u32; 4] and [u8; 16] have the same size and no invalid
    // values; x86-64 is little-endian, matching the NASM record layout.
    unsafe { core::mem::transmute::<[u32; 4], [u8; 16]>(words) }
}

/// ACPI MPS INTI flags: only polarity (bits 0-1) and trigger mode (bits
/// 2-3) may be set, and neither may use the reserved encoding 2.
fn interrupt_flags_valid(flags: u32) -> bool {
    flags & !0xF == 0 && flags & 3 != 2 && (flags >> 2) & 3 != 2
}

/// Store `value` in the next free slot of `slots` (counted by `count`), or
/// mark the summary truncated when all slots are used.
fn push(slots: &mut [[u8; 16]], count: &mut u32, flags: &mut u32, value: [u8; 16]) {
    match slots.get_mut(*count as usize) {
        Some(slot) => {
            *slot = value;
            *count += 1;
        }
        None => *flags |= MADT_FLAG_TRUNCATED,
    }
}

/// Parse one subtable of `kind`; `None` means the subtable is malformed.
fn parse_entry(info: &mut MadtInfo, kind: u8, entry: &[u8]) -> Option<()> {
    let length = entry.len();
    let byte = |offset| u8_at(entry, offset).map(u32::from);
    let word = |offset| u16_at(entry, offset).map(u32::from);
    let dword = |offset| u32_at(entry, offset);
    match kind {
        0 => {
            // Processor Local APIC: UID, APIC ID, flags (bits 0-1 only).
            if length < 8 || dword(4)? & !3 != 0 {
                return None;
            }
            let value = record([byte(2)?, byte(3)?, dword(4)?, 0]);
            push(&mut info.processors, &mut info.processor_count, &mut info.flags, value);
        }
        9 => {
            // Processor Local x2APIC: reserved word, x2APIC ID, flags, UID.
            if length < 16 || word(2)? != 0 || dword(8)? & !3 != 0 {
                return None;
            }
            let value = record([dword(12)?, dword(4)?, dword(8)?, 9]);
            push(&mut info.processors, &mut info.processor_count, &mut info.flags, value);
        }
        1 => {
            // I/O APIC: ID, reserved byte, MMIO address, GSI base.
            if length < 12 || byte(3)? != 0 {
                return None;
            }
            let value = record([byte(2)?, dword(4)?, dword(8)?, 0]);
            push(&mut info.ioapics, &mut info.ioapic_count, &mut info.flags, value);
        }
        2 => {
            // Interrupt source override: bus, source IRQ, GSI, flags.
            if length < 10 || !interrupt_flags_valid(word(8)?) {
                return None;
            }
            let value = record([byte(2)?, byte(3)?, dword(4)?, word(8)?]);
            push(&mut info.interrupt_overrides, &mut info.iso_count, &mut info.flags, value);
        }
        3 => {
            // NMI source: flags, GSI; no processor or LINT pin.
            if length < 8 || !interrupt_flags_valid(word(2)?) {
                return None;
            }
            let value = record([3, ALL_PROCESSORS_UID, dword(4)?, word(2)? | NO_LINT << 16]);
            push(&mut info.nmi_records, &mut info.nmi_count, &mut info.flags, value);
        }
        4 => {
            // Local APIC NMI: UID (0xFF = all), flags, LINT 0 or 1.
            if length < 6 || !interrupt_flags_valid(word(3)?) || byte(5)? > 1 {
                return None;
            }
            let uid = match byte(2)? {
                0xFF => ALL_PROCESSORS_UID,
                uid => uid,
            };
            let value = record([4, uid, NO_GSI, word(3)? | byte(5)? << 16]);
            push(&mut info.nmi_records, &mut info.nmi_count, &mut info.flags, value);
        }
        10 => {
            // Local x2APIC NMI: flags, 32-bit UID, LINT 0 or 1, reserved zero.
            if length < 12 || !interrupt_flags_valid(word(2)?) || byte(8)? > 1 {
                return None;
            }
            if word(9)? != 0 || byte(11)? != 0 {
                return None;
            }
            let value = record([10, dword(4)?, NO_GSI, word(2)? | byte(8)? << 16]);
            push(&mut info.nmi_records, &mut info.nmi_count, &mut info.flags, value);
        }
        5 => {
            // Local APIC address override: reserved word, nonzero address.
            let address = u64_at(entry, 4).filter(|&address| address != 0);
            if length < 12 || word(2)? != 0 || address.is_none() {
                return None;
            }
            info.local_apic_address = address?;
            info.flags |= MADT_FLAG_LAPIC_OVERRIDE;
        }
        _ => info.ignored_count += 1,
    }
    Some(())
}

/// Parse a complete MADT into `info` (zeroed first). Returns `false` for an
/// invalid table or subtable.
pub fn parse(table: &[u8], info: &mut MadtInfo) -> bool {
    *info = MadtInfo::default();
    let Some(length) = sdt_length(table, b"APIC", MADT_FIXED_BYTES) else { return false };
    let Some(table) = table.get(..length) else { return false };
    if checksum(table) != 0 {
        return false;
    }
    // Only PCAT_COMPAT (bit 0) is defined in the fixed MADT flags.
    let (Some(lapic), Some(flags)) = (u32_at(table, 36), u32_at(table, 40)) else { return false };
    if flags & !1 != 0 {
        return false;
    }
    info.local_apic_address = u64::from(lapic);
    if flags & 1 != 0 {
        info.flags |= MADT_FLAG_PCAT_COMPAT;
    }

    let mut rest = table.get(MADT_FIXED_BYTES..).unwrap_or(&[]);
    while !rest.is_empty() {
        let (Some(kind), Some(entry_length)) = (u8_at(rest, 0), u8_at(rest, 1)) else { return false };
        let entry_length = usize::from(entry_length);
        if entry_length < 2 {
            return false;
        }
        let (Some(entry), Some(tail)) = (rest.get(..entry_length), rest.get(entry_length..)) else {
            return false;
        };
        // A hard entry cap bounds parsing time; the summary is then truncated.
        if info.entry_count >= MADT_MAX_ENTRIES {
            info.flags |= MADT_FLAG_TRUNCATED;
            break;
        }
        info.entry_count += 1;
        if parse_entry(info, kind, entry).is_none() {
            return false;
        }
        rest = tail;
    }
    info.flags |= MADT_FLAG_VALID;
    true
}

/// Kernel ABI (unchanged): RDI = MADT physical address, RSI = `MADT_INFO*`;
/// returns RAX = 0 on success, 1 on failure or a null output.
///
/// # Safety
/// A non-null `info` must be writable; a non-null `table` must be readable
/// for 8 bytes and, when those name a plausible MADT, for its full length.
#[no_mangle]
pub unsafe extern "sysv64" fn madt_parse(table: *const u8, info: *mut MadtInfo) -> u64 {
    // SAFETY: the caller guarantees a non-null `info` is writable.
    let Some(info) = (unsafe { info.as_mut() }) else { return 1 };
    // SAFETY: the caller's contract for `table`.
    let bytes = unsafe { super::table_bytes(table, b"APIC", MADT_FIXED_BYTES) };
    u64::from(!parse(bytes, info))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn madt(flags: u32, entries: &[&[u8]]) -> Vec<u8> {
        let mut t = vec![0u8; 44];
        t[..4].copy_from_slice(b"APIC");
        t[36..40].copy_from_slice(&0xFEE0_0000u32.to_le_bytes());
        t[40..44].copy_from_slice(&flags.to_le_bytes());
        for entry in entries {
            t.extend_from_slice(entry);
        }
        let length = t.len() as u32;
        t[4..8].copy_from_slice(&length.to_le_bytes());
        t[9] = checksum(&t).wrapping_neg();
        t
    }

    fn words(record: &[u8; 16]) -> [u32; 4] {
        core::array::from_fn(|i| u32::from_le_bytes(record[i * 4..i * 4 + 4].try_into().unwrap()))
    }

    fn parsed(table: &[u8]) -> (bool, MadtInfo) {
        let mut info = MadtInfo::default();
        info.flags = 0xFF;
        if table.len() < 8 {
            // The FFI reads an 8-byte header; slices shorter than that go
            // straight to the parser.
            return (parse(table, &mut info), info);
        }
        // SAFETY: `table` holds at least the 8-byte header and the full table.
        let failed = unsafe { madt_parse(table.as_ptr(), &mut info) };
        (failed == 0, info)
    }

    #[test]
    fn processors_ioapics_overrides_and_nmis_are_recorded() {
        let t = madt(1, &[
            &[0, 8, 1, 2, 1, 0, 0, 0],
            &[9, 16, 0, 0, 0x34, 0x12, 0, 0, 3, 0, 0, 0, 7, 0, 0, 0],
            &[1, 12, 5, 0, 0, 0, 0xC0, 0xFE, 24, 0, 0, 0],
            &[2, 10, 0, 9, 9, 0, 0, 0, 0x0D, 0],
            &[3, 8, 5, 0, 2, 0, 0, 0],
            &[4, 6, 0xFF, 5, 0, 1],
            &[10, 12, 1, 0, 0x78, 0, 0, 0, 0, 0, 0, 0],
            &[5, 12, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0],
            &[0x7F, 4, 0, 0],
        ]);
        let (ok, info) = parsed(&t);
        assert!(ok);
        assert_eq!(info.flags, MADT_FLAG_VALID | MADT_FLAG_PCAT_COMPAT | MADT_FLAG_LAPIC_OVERRIDE);
        assert_eq!((info.entry_count, info.processor_count, info.ioapic_count), (9, 2, 1));
        assert_eq!((info.iso_count, info.nmi_count, info.ignored_count), (1, 3, 1));
        assert_eq!(info.local_apic_address, 0x1_0000_0000);
        assert_eq!(words(&info.processors[0]), [1, 2, 1, 0]);
        assert_eq!(words(&info.processors[1]), [7, 0x1234, 3, 9]);
        assert_eq!(words(&info.ioapics[0]), [5, 0xFEC0_0000, 24, 0]);
        assert_eq!(words(&info.interrupt_overrides[0]), [0, 9, 9, 0x0D]);
        assert_eq!(words(&info.nmi_records[0]), [3, 0xFFFF_FFFF, 2, 5 | 0xFF << 16]);
        assert_eq!(words(&info.nmi_records[1]), [4, 0xFFFF_FFFF, 0xFFFF_FFFF, 5 | 1 << 16]);
        assert_eq!(words(&info.nmi_records[2]), [10, 0x78, 0xFFFF_FFFF, 1]);
    }

    #[test]
    fn malformed_subtables_fail_the_parse() {
        let bad: [&[u8]; 12] = [
            &[0, 1],
            &[0, 7, 0, 0, 0, 0, 0],
            &[0, 8, 0, 0, 4, 0, 0, 0],
            &[9, 16, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            &[1, 12, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0],
            &[2, 10, 0, 0, 0, 0, 0, 0, 2, 0],
            &[2, 10, 0, 0, 0, 0, 0, 0, 0x10, 0],
            &[3, 8, 8, 0, 0, 0, 0, 0],
            &[4, 6, 0, 0, 0, 2],
            &[10, 12, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0],
            &[5, 12, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            &[0, 9, 0, 0, 0, 0, 0, 0],
        ];
        for entry in bad {
            let (ok, info) = parsed(&madt(0, &[&[0, 8, 1, 1, 1, 0, 0, 0], entry]));
            assert!(!ok, "{entry:?}");
            assert_eq!(info.flags & MADT_FLAG_VALID, 0);
            assert_eq!(info.processor_count, 1, "earlier records stay recorded");
        }
    }

    #[test]
    fn envelope_rules() {
        let mut bad_sum = madt(0, &[]);
        bad_sum[20] ^= 1;
        let mut bad_flags = madt(2, &[]);
        bad_flags[9] = 0;
        bad_flags[9] = checksum(&bad_flags).wrapping_neg();
        let mut short = madt(0, &[]);
        short[4] = 43;
        short[9] = 0;
        short[9] = checksum(&short).wrapping_neg();
        for t in [bad_sum, bad_flags, short, Vec::new()] {
            let (ok, info) = parsed(&t);
            assert!(!ok);
            assert_eq!(info.flags, 0);
        }
        let (ok, info) = parsed(&madt(0, &[]));
        assert!(ok);
        assert_eq!((info.flags, info.local_apic_address), (MADT_FLAG_VALID, 0xFEE0_0000));
        let mut info = MadtInfo::default();
        // SAFETY: a null output is rejected without access.
        assert_eq!(unsafe { madt_parse(madt(0, &[]).as_ptr(), core::ptr::null_mut()) }, 1);
        // SAFETY: a null table is rejected without access.
        assert_eq!(unsafe { madt_parse(core::ptr::null(), &mut info) }, 1);
    }

    #[test]
    fn capacities_truncate_without_failing() {
        let processor: &[u8] = &[0, 8, 1, 1, 1, 0, 0, 0];
        let entries: Vec<&[u8]> = vec![processor; 65];
        let (ok, info) = parsed(&madt(0, &entries));
        assert!(ok);
        assert_eq!(info.processor_count, 64);
        assert_eq!(info.entry_count, 65);
        assert_ne!(info.flags & MADT_FLAG_TRUNCATED, 0);

        let ignored: &[u8] = &[0x7F, 2];
        let entries: Vec<&[u8]> = vec![ignored; 4097];
        let (ok, info) = parsed(&madt(0, &entries));
        assert!(ok);
        assert_eq!((info.entry_count, info.ignored_count), (4096, 4096));
        assert_eq!(info.flags, MADT_FLAG_VALID | MADT_FLAG_TRUNCATED);
    }

    #[test]
    fn interrupt_flag_encodings() {
        for flags in 0..16u32 {
            let expected = flags & 3 != 2 && (flags >> 2) != 2;
            assert_eq!(interrupt_flags_valid(flags), expected, "{flags:#x}");
        }
        assert!(!interrupt_flags_valid(0x10));
    }
}
