//! Bounded, read-only FADT metadata parser.
//!
//! Replaces kernel/firmware/fadt.asm (M642). Records selected legacy fixed
//! register metadata and the extended PM timer Generic Address Structure,
//! validates the complete FADT checksum and, when present, the referenced
//! DSDT's range, signature, length and checksum. The FACS pointer is kept as
//! an opaque physical address. No hardware I/O.

use super::bytes::{checksum, sdt_length, u16_at, u32_at, u64_at, u8_at};
use crate::fadt_info::*;

const SDT_HEADER_BYTES: usize = 36;
/// Fields through the FADT Flags dword (offset 112) are required.
const MIN_FADT_BYTES: usize = 116;
const HW_REDUCED_ACPI: u32 = 1 << 20;

/// Fill `info` from a complete FADT. `validate_dsdt(address)` must return the
/// length of a valid DSDT at `address`, or `None`. Returns `false` (with
/// `info` zeroed) for an invalid FADT; an invalid DSDT or PM timer GAS is
/// only recorded in the flags.
pub fn parse(table: &[u8], info: &mut FadtInfo, validate_dsdt: impl FnOnce(u64) -> Option<u32>) -> bool {
    *info = FadtInfo::default();
    let Some(length) = sdt_length(table, b"FACP", MIN_FADT_BYTES) else { return false };
    let Some(table) = table.get(..length) else { return false };
    if checksum(table) != 0 {
        return false;
    }
    let byte = |offset| u8_at(table, offset).unwrap_or(0);
    let dword = |offset| u32_at(table, offset).unwrap_or(0);
    let qword = |offset| u64_at(table, offset).unwrap_or(0);

    info.revision = byte(8);
    info.fadt_flags = dword(112);
    if info.fadt_flags & HW_REDUCED_ACPI != 0 {
        info.flags |= FADT_FLAG_HW_REDUCED;
    }
    // Recorded only; no I/O port is touched.
    info.sci_interrupt = u16_at(table, 46).unwrap_or(0);
    info.pm1a_event_block = dword(56);
    info.pm1b_event_block = dword(60);
    info.pm1a_control_block = dword(64);
    info.pm1b_control_block = dword(68);
    info.pm_timer_block = dword(76);
    info.pm1_event_length = byte(88);
    info.pm1_control_length = byte(89);
    info.pm_timer_length = byte(91);

    // Prefer X_FirmwareCtrl and X_DSDT when present and nonzero.
    info.facs_address = u64::from(dword(36));
    if length >= 140 && qword(132) != 0 {
        info.facs_address = qword(132);
    }
    let mut dsdt = u64::from(dword(40));
    if length >= 148 && qword(140) != 0 {
        dsdt = qword(140);
    }
    info.dsdt_address = dsdt;
    if dsdt != 0 {
        if let Some(dsdt_length) = validate_dsdt(dsdt) {
            info.dsdt_length = dsdt_length;
            info.dsdt_aml_address = dsdt.wrapping_add(SDT_HEADER_BYTES as u64);
            info.dsdt_aml_length = dsdt_length.wrapping_sub(SDT_HEADER_BYTES as u32);
            info.flags |= FADT_FLAG_DSDT_VALID;
        }
    }

    if length >= 132 {
        info.minor_version = byte(131);
    }
    // X_PM_TMR_BLK: a 12-byte GAS at offset 208, present when length >= 220.
    if length >= 220 {
        info.pm_timer_gas_space_id = byte(208);
        info.pm_timer_gas_bit_width = byte(209);
        info.pm_timer_gas_bit_offset = byte(210);
        info.pm_timer_gas_access_size = byte(211);
        info.pm_timer_gas_address = qword(212);
        if info.pm_timer_gas_address != 0 {
            // A 32-bit timer in System Memory (0) or System I/O (1) space;
            // access size 0 (unspecified) or 3 (DWORD).
            let valid = matches!(info.pm_timer_gas_space_id, 0 | 1)
                && info.pm_timer_gas_bit_width == 32
                && info.pm_timer_gas_bit_offset == 0
                && matches!(info.pm_timer_gas_access_size, 0 | 3);
            info.flags |= if valid { FADT_FLAG_PM_TIMER_GAS } else { FADT_FLAG_PM_TIMER_GAS_INVALID };
        }
    }
    info.flags |= FADT_FLAG_VALID;
    true
}

/// Length of a valid DSDT at physical `address`, reading it only after
/// `range_valid(address, bytes)` accepts first its 36-byte header and then
/// its full length.
///
/// # Safety
/// Any range that `range_valid` accepts must be readable memory.
pub unsafe fn validate_dsdt_at(address: u64, range_valid: impl Fn(u64, u64) -> bool) -> Option<u32> {
    let pointer = usize::try_from(address).ok()? as *const u8;
    if pointer.is_null() || !range_valid(address, SDT_HEADER_BYTES as u64) {
        return None;
    }
    // SAFETY: `range_valid` accepted the 36-byte header.
    let header = unsafe { core::slice::from_raw_parts(pointer, SDT_HEADER_BYTES) };
    let length = sdt_length(header, b"DSDT", SDT_HEADER_BYTES)?;
    if !range_valid(address, length as u64) {
        return None;
    }
    // SAFETY: `range_valid` accepted the full table.
    let table = unsafe { core::slice::from_raw_parts(pointer, length) };
    (checksum(table) == 0).then_some(length as u32)
}

#[cfg(not(test))]
extern "sysv64" {
    /// Whether `[address, address + bytes)` lies in ACPI-readable memory of
    /// the UEFI map (kernel/firmware/memory_map.asm). Returns EAX != 0.
    fn uefi_acpi_range_valid(map: u64, map_bytes: u64, descriptor_size: u64, address: u64, bytes: u64) -> u32;
}

/// Kernel ABI (unchanged): RDI = FADT physical address (range-checked by
/// ACPI discovery), RSI = `FADT_INFO*`, RDX = UEFI memory map, RCX = map
/// bytes, R8 = descriptor size; returns RAX = 0 on success, 1 for an invalid
/// FADT or a null output.
///
/// # Safety
/// A non-null `info` must be writable; a non-null `table` must be readable
/// for 8 bytes and, when those name a plausible FADT, for its full length.
#[cfg(not(test))]
#[no_mangle]
pub unsafe extern "sysv64" fn fadt_parse(
    table: *const u8,
    info: *mut FadtInfo,
    map: u64,
    map_bytes: u64,
    descriptor_size: u64,
) -> u64 {
    // SAFETY: the caller guarantees a non-null `info` is writable.
    let Some(info) = (unsafe { info.as_mut() }) else { return 1 };
    // SAFETY: the caller's contract for `table`.
    let bytes = unsafe { super::table_bytes(table, b"FACP", MIN_FADT_BYTES) };
    let range_valid = |address: u64, bytes: u64| {
        // SAFETY: a read-only query of the saved UEFI memory map.
        unsafe { uefi_acpi_range_valid(map, map_bytes, descriptor_size, address, bytes) != 0 }
    };
    // SAFETY: memory accepted by uefi_acpi_range_valid is readable ACPI memory.
    let valid = parse(bytes, info, |address| unsafe { validate_dsdt_at(address, range_valid) });
    u64::from(!valid)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fadt(length: usize) -> Vec<u8> {
        let mut t = vec![0u8; length];
        t[..4].copy_from_slice(b"FACP");
        t[4..8].copy_from_slice(&(length as u32).to_le_bytes());
        t[8] = 6;
        t
    }

    fn seal(t: &mut [u8]) {
        t[9] = 0;
        t[9] = checksum(t).wrapping_neg();
    }

    fn put32(t: &mut [u8], o: usize, v: u32) {
        t[o..o + 4].copy_from_slice(&v.to_le_bytes());
    }

    fn put64(t: &mut [u8], o: usize, v: u64) {
        t[o..o + 8].copy_from_slice(&v.to_le_bytes());
    }

    #[test]
    fn minimal_fadt_records_fixed_fields() {
        let mut t = fadt(116);
        t[46..48].copy_from_slice(&9u16.to_le_bytes());
        put32(&mut t, 56, 0x600);
        put32(&mut t, 64, 0x604);
        put32(&mut t, 76, 0x608);
        t[88] = 4;
        t[89] = 2;
        t[91] = 4;
        put32(&mut t, 36, 0x7FF0_0000);
        put32(&mut t, 112, HW_REDUCED_ACPI);
        seal(&mut t);
        let mut info = FadtInfo::default();
        assert!(parse(&t, &mut info, |_| panic!("no DSDT expected")));
        assert_eq!(info.flags, FADT_FLAG_VALID | FADT_FLAG_HW_REDUCED);
        assert_eq!((info.revision, info.sci_interrupt), (6, 9));
        assert_eq!((info.pm1a_event_block, info.pm1a_control_block, info.pm_timer_block), (0x600, 0x604, 0x608));
        assert_eq!((info.pm1_event_length, info.pm1_control_length, info.pm_timer_length), (4, 2, 4));
        assert_eq!(info.facs_address, 0x7FF0_0000);
        assert_eq!(info.minor_version, 0);
    }

    #[test]
    fn extended_pointers_win_when_present_and_nonzero() {
        let mut t = fadt(148);
        put32(&mut t, 36, 0x1000);
        put32(&mut t, 40, 0x2000);
        put64(&mut t, 132, 0x1_0000_1000);
        put64(&mut t, 140, 0x1_0000_2000);
        t[131] = 5;
        seal(&mut t);
        let mut info = FadtInfo::default();
        let mut seen = None;
        assert!(parse(&t, &mut info, |a| { seen = Some(a); Some(100) }));
        assert_eq!(seen, Some(0x1_0000_2000));
        assert_eq!(info.facs_address, 0x1_0000_1000);
        assert_eq!(info.minor_version, 5);
        assert_eq!(info.flags & FADT_FLAG_DSDT_VALID, FADT_FLAG_DSDT_VALID);
        assert_eq!((info.dsdt_length, info.dsdt_aml_length, info.dsdt_aml_address), (100, 64, 0x1_0000_2024));
        // A zero X_DSDT falls back to the legacy pointer; an invalid DSDT is not fatal.
        put64(&mut t, 140, 0);
        seal(&mut t);
        let mut seen = None;
        assert!(parse(&t, &mut info, |a| { seen = Some(a); None }));
        assert_eq!(seen, Some(0x2000));
        assert_eq!(info.dsdt_address, 0x2000);
        assert_eq!(info.flags & FADT_FLAG_DSDT_VALID, 0);
    }

    #[test]
    fn pm_timer_gas_is_classified() {
        let gas = |space: u8, width: u8, offset: u8, access: u8, address: u64| {
            let mut t = fadt(220);
            t[208..212].copy_from_slice(&[space, width, offset, access]);
            put64(&mut t, 212, address);
            seal(&mut t);
            let mut info = FadtInfo::default();
            assert!(parse(&t, &mut info, |_| None));
            info.flags & (FADT_FLAG_PM_TIMER_GAS | FADT_FLAG_PM_TIMER_GAS_INVALID)
        };
        assert_eq!(gas(1, 32, 0, 3, 0x608), FADT_FLAG_PM_TIMER_GAS);
        assert_eq!(gas(0, 32, 0, 0, 0xFED0_0000), FADT_FLAG_PM_TIMER_GAS);
        assert_eq!(gas(1, 24, 0, 3, 0x608), FADT_FLAG_PM_TIMER_GAS_INVALID);
        assert_eq!(gas(2, 32, 0, 3, 0x608), FADT_FLAG_PM_TIMER_GAS_INVALID);
        assert_eq!(gas(1, 32, 1, 3, 0x608), FADT_FLAG_PM_TIMER_GAS_INVALID);
        assert_eq!(gas(1, 32, 0, 2, 0x608), FADT_FLAG_PM_TIMER_GAS_INVALID);
        assert_eq!(gas(9, 9, 9, 9, 0), 0, "a zero address means no GAS");
    }

    #[test]
    fn invalid_fadts_are_rejected_with_zeroed_output() {
        let mut bad_sum = fadt(116);
        seal(&mut bad_sum);
        bad_sum[20] ^= 1;
        let mut short = fadt(115);
        seal(&mut short);
        let mut wrong = fadt(116);
        wrong[0] = b'X';
        seal(&mut wrong);
        for t in [bad_sum, short, wrong, Vec::new()] {
            let mut info = FadtInfo { flags: 7, ..FadtInfo::default() };
            assert!(!parse(&t, &mut info, |_| None));
            assert_eq!(info, FadtInfo::default());
        }
    }

    #[test]
    fn dsdt_is_read_only_after_each_range_check() {
        let mut dsdt = vec![0u8; 40];
        dsdt[..4].copy_from_slice(b"DSDT");
        dsdt[4..8].copy_from_slice(&40u32.to_le_bytes());
        seal(&mut dsdt);
        let address = dsdt.as_ptr() as u64;
        let calls = core::cell::RefCell::new(Vec::new());
        let ok = |a: u64, n: u64| { calls.borrow_mut().push((a, n)); true };
        // SAFETY: every accepted range lies inside `dsdt`.
        assert_eq!(unsafe { validate_dsdt_at(address, ok) }, Some(40));
        assert_eq!(*calls.borrow(), vec![(address, 36), (address, 40)]);
        // SAFETY: rejected ranges are never read.
        assert_eq!(unsafe { validate_dsdt_at(address, |_, n| n == 36) }, None);
        assert_eq!(unsafe { validate_dsdt_at(address, |_, _| false) }, None);
        assert_eq!(unsafe { validate_dsdt_at(0, |_, _| true) }, None);
        dsdt[20] ^= 1;
        // SAFETY: as above.
        assert_eq!(unsafe { validate_dsdt_at(dsdt.as_ptr() as u64, |_, _| true) }, None);
    }
}
