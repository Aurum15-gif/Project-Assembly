//! Bounded ACPI root-table discovery.
//!
//! Replaces kernel/firmware/acpi.asm (M643). Validates the RSDP, the RSDT or
//! XSDT and each referenced SDT (each must lie in ACPI memory, as judged by
//! `range_valid`, before any byte past the checked range is read, and must
//! checksum to zero), then records the MADT, MCFG, HPET and FADT pointers and
//! up to 32 distinct SSDTs. No AML runs and no device is touched.

use super::bytes::{checksum, u32_at, u64_at, u8_at};
use crate::acpi_info::*;

const SDT_HEADER_BYTES: u64 = 36;
const MAX_SDT_BYTES: u32 = 0x0010_0000;
const RSDP_V1_BYTES: u64 = 20;
const RSDP_V2_PREFIX_BYTES: u64 = 36;
const MAX_RSDP_BYTES: u32 = 4096;

/// Read `length` bytes at physical `address` once `range_valid` has
/// accepted exactly that range.
///
/// # Safety
/// Every range that `range_valid` accepts must be readable memory.
unsafe fn checked_bytes<'a>(address: u64, length: u64, range_valid: &impl Fn(u64, u64) -> bool) -> Option<&'a [u8]> {
    let pointer = usize::try_from(address).ok()? as *const u8;
    let length = usize::try_from(length).ok()?;
    if pointer.is_null() || (pointer as usize).checked_add(length).is_none() || !range_valid(address, length as u64) {
        return None;
    }
    // SAFETY: `range_valid` accepted the whole non-wrapping range.
    Some(unsafe { core::slice::from_raw_parts(pointer, length) })
}

/// A complete, checksum-valid SDT at `address`: its 36-byte header is range
/// checked before its length is read, then the declared 36..=1 MiB length is
/// range checked before the checksum.
///
/// # Safety
/// As for [`checked_bytes`].
pub unsafe fn sdt_at<'a>(address: u64, range_valid: &impl Fn(u64, u64) -> bool) -> Option<&'a [u8]> {
    // SAFETY: forwarded contract.
    let header = unsafe { checked_bytes(address, SDT_HEADER_BYTES, range_valid)? };
    let length = u32_at(header, 4)?;
    if !(SDT_HEADER_BYTES as u32..=MAX_SDT_BYTES).contains(&length) {
        return None;
    }
    // SAFETY: forwarded contract.
    let table = unsafe { checked_bytes(address, u64::from(length), range_valid)? };
    (checksum(table) == 0).then_some(table)
}

/// The root table pointer and its entry width (4 = RSDT, 8 = XSDT) named by
/// a valid RSDP, recording RSDP facts in `info`.
///
/// # Safety
/// As for [`checked_bytes`].
unsafe fn validate_rsdp(rsdp: u64, info: &mut AcpiInfo, range_valid: &impl Fn(u64, u64) -> bool) -> Option<(u64, u8)> {
    // SAFETY: forwarded contract.
    let Some(legacy) = (unsafe { checked_bytes(rsdp, RSDP_V1_BYTES, range_valid) }) else {
        info.flags |= ACPI_FLAG_RSDP_RANGE_REJECTED;
        return None;
    };
    if legacy.get(..8)? != b"RSD PTR " || checksum(legacy) != 0 {
        return None;
    }
    let rsdt = u64::from(u32_at(legacy, 16)?);
    let revision = u8_at(legacy, 15)?;
    info.revision = revision;
    info.root_entry_width = 4;
    let mut root = (rsdt, 4u8);
    if revision >= 2 {
        // SAFETY: forwarded contract.
        let Some(prefix) = (unsafe { checked_bytes(rsdp, RSDP_V2_PREFIX_BYTES, range_valid) }) else {
            info.flags |= ACPI_FLAG_RSDP_RANGE_REJECTED;
            return None;
        };
        let length = u32_at(prefix, 20)?;
        if !(RSDP_V2_PREFIX_BYTES as u32..=MAX_RSDP_BYTES).contains(&length) {
            return None;
        }
        // SAFETY: forwarded contract.
        let Some(extended) = (unsafe { checked_bytes(rsdp, u64::from(length), range_valid) }) else {
            info.flags |= ACPI_FLAG_RSDP_RANGE_REJECTED;
            return None;
        };
        if checksum(extended) != 0 {
            return None;
        }
        // Prefer the XSDT; a zero XSDT pointer falls back to the RSDT.
        let xsdt = u64_at(extended, 24)?;
        if xsdt != 0 {
            root = (xsdt, 8);
            info.root_entry_width = 8;
        }
    }
    info.flags |= ACPI_FLAG_RSDP_VALID;
    Some(root)
}

/// Record one valid child table by signature; SSDTs are kept once each.
fn record_table(info: &mut AcpiInfo, address: u64, signature: &[u8]) {
    match signature {
        b"APIC" => {
            info.madt_address = address;
            info.flags |= ACPI_FLAG_MADT_FOUND;
        }
        b"MCFG" => {
            info.mcfg_address = address;
            info.flags |= ACPI_FLAG_MCFG_FOUND;
        }
        b"HPET" => {
            info.hpet_address = address;
            info.flags |= ACPI_FLAG_HPET_FOUND;
        }
        b"FACP" => {
            info.fadt_address = address;
            info.flags |= ACPI_FLAG_FADT_FOUND;
        }
        b"SSDT" => {
            let count = (info.ssdt_count as usize).min(ACPI_MAX_SSDT);
            if info.ssdt_addresses.get(..count).unwrap_or(&[]).contains(&address) {
                return;
            }
            match info.ssdt_addresses.get_mut(count) {
                Some(slot) => {
                    *slot = address;
                    info.ssdt_count += 1;
                    info.flags |= ACPI_FLAG_SSDT_FOUND;
                }
                None => {
                    info.ssdt_truncated = 1;
                    info.flags |= ACPI_FLAG_SSDT_TRUNCATED;
                }
            }
        }
        _ => {}
    }
}

/// Discover the ACPI tables reachable from the RSDP at `rsdp`, overwriting
/// `info`. Invalid optional tables are flagged and skipped.
///
/// # Safety
/// Every range that `range_valid` accepts must be readable memory.
pub unsafe fn discover(rsdp: u64, info: &mut AcpiInfo, range_valid: impl Fn(u64, u64) -> bool) {
    *info = AcpiInfo::default();
    if rsdp == 0 {
        return;
    }
    info.rsdp_address = rsdp;
    // SAFETY: forwarded contract.
    let Some((root, width)) = (unsafe { validate_rsdp(rsdp, info, &range_valid) }) else { return };
    if root == 0 {
        return;
    }
    if width == 8 {
        info.flags |= ACPI_FLAG_XSDT;
    }
    // SAFETY: forwarded contract.
    let Some(table) = (unsafe { sdt_at(root, &range_valid) }) else {
        info.flags |= ACPI_FLAG_TABLE_REJECTED;
        return;
    };
    let expected: &[u8; 4] = if width == 8 { b"XSDT" } else { b"RSDT" };
    if table.get(..4) != Some(&expected[..]) {
        return;
    }
    info.flags |= ACPI_FLAG_ROOT_VALID;
    info.root_address = root;
    info.root_length = table.len() as u32;

    let Some(payload) = table.get(SDT_HEADER_BYTES as usize..) else { return };
    let width = usize::from(width);
    if payload.len() % width != 0 || payload.len() / width > ACPI_MAX_ROOT_ENTRIES as usize {
        return;
    }
    info.root_entry_count = (payload.len() / width) as u32;

    for entry in payload.chunks_exact(width) {
        let child = if width == 8 { u64_at(entry, 0) } else { u32_at(entry, 0).map(u64::from) };
        let Some(child) = child.filter(|&address| address != 0) else { continue };
        // SAFETY: forwarded contract.
        match unsafe { sdt_at(child, &range_valid) } {
            Some(child_table) => {
                info.valid_table_count += 1;
                record_table(info, child, child_table.get(..4).unwrap_or(&[]));
            }
            None => info.flags |= ACPI_FLAG_TABLE_REJECTED,
        }
    }
}

#[cfg(not(test))]
extern "sysv64" {
    /// Whether `[address, address + bytes)` lies within one ACPI Reclaim or
    /// ACPI NVS descriptor of the UEFI map (kernel/firmware/memory_map.asm).
    fn uefi_acpi_range_valid(map: u64, map_bytes: u64, descriptor_size: u64, address: u64, bytes: u64) -> u32;
}

/// Kernel ABI (unchanged): RDI = RSDP, RSI = `ACPI_INFO*`, RDX = UEFI memory
/// map, RCX = map bytes, R8 = descriptor size; always returns RAX = 0 (the
/// summary flags carry the outcome). Nothing is written for a null output.
///
/// # Safety
/// A non-null `info` must be writable, and memory that uefi_acpi_range_valid
/// accepts must be readable.
#[cfg(not(test))]
#[no_mangle]
pub unsafe extern "sysv64" fn acpi_discover(
    rsdp: u64,
    info: *mut AcpiInfo,
    map: u64,
    map_bytes: u64,
    descriptor_size: u64,
) -> u64 {
    // SAFETY: the caller guarantees a non-null `info` is writable.
    if let Some(info) = unsafe { info.as_mut() } {
        let range_valid = |address: u64, bytes: u64| {
            // SAFETY: a read-only query of the saved UEFI memory map.
            unsafe { uefi_acpi_range_valid(map, map_bytes, descriptor_size, address, bytes) != 0 }
        };
        // SAFETY: memory accepted by uefi_acpi_range_valid is readable ACPI memory.
        unsafe { discover(rsdp, info, range_valid) };
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    /// One heap buffer standing in for ACPI memory; tables live at offsets.
    struct Memory {
        bytes: Vec<u8>,
        allowed: RefCell<Vec<(u64, u64)>>,
    }

    impl Memory {
        fn new() -> Self {
            Self { bytes: vec![0; 0x4000], allowed: RefCell::new(Vec::new()) }
        }
        fn base(&self) -> u64 {
            self.bytes.as_ptr() as u64
        }
        fn at(&self, offset: usize) -> u64 {
            self.base() + offset as u64
        }
        fn put(&mut self, offset: usize, data: &[u8]) {
            self.bytes[offset..offset + data.len()].copy_from_slice(data);
        }
        fn table(&mut self, offset: usize, signature: &[u8; 4], payload: &[u8]) {
            let mut t = vec![0u8; 36];
            t[..4].copy_from_slice(signature);
            t.extend_from_slice(payload);
            let length = t.len() as u32;
            t[4..8].copy_from_slice(&length.to_le_bytes());
            t[9] = checksum(&t).wrapping_neg();
            self.put(offset, &t);
        }
        fn rsdp(&mut self, offset: usize, revision: u8, rsdt: u32, xsdt: u64) {
            let mut r = vec![0u8; 36];
            r[..8].copy_from_slice(b"RSD PTR ");
            r[15] = revision;
            r[16..20].copy_from_slice(&rsdt.to_le_bytes());
            r[20..24].copy_from_slice(&36u32.to_le_bytes());
            r[24..32].copy_from_slice(&xsdt.to_le_bytes());
            r[8] = checksum(&r[..20]).wrapping_neg();
            r[32] = checksum(&r).wrapping_neg();
            self.put(offset, &r);
        }
        fn discover(&self, rsdp_offset: usize) -> AcpiInfo {
            let mut info = AcpiInfo { flags: 0xFFFF_FFFF, ..AcpiInfo::default() };
            let (lo, hi) = (self.base(), self.base() + self.bytes.len() as u64);
            let range_valid = |a: u64, n: u64| {
                self.allowed.borrow_mut().push((a, n));
                a >= lo && a.checked_add(n).is_some_and(|end| end <= hi)
            };
            // SAFETY: only ranges inside `bytes` are accepted.
            unsafe { discover(self.at(rsdp_offset), &mut info, range_valid) };
            info
        }
    }

    fn pointers32(addresses: &[u64]) -> Vec<u8> {
        addresses.iter().flat_map(|&a| (a as u32).to_le_bytes()).collect()
    }

    fn pointers64(addresses: &[u64]) -> Vec<u8> {
        addresses.iter().flat_map(|&a| a.to_le_bytes()).collect()
    }

    #[test]
    fn xsdt_children_are_recorded_and_ssdts_deduplicated() {
        let mut m = Memory::new();
        m.table(0x1000, b"APIC", &[1, 2, 3]);
        m.table(0x1100, b"MCFG", &[0; 8]);
        m.table(0x1200, b"FACP", &[]);
        m.table(0x1300, b"SSDT", &[0x10]);
        m.table(0x1400, b"HPET", &[0; 20]);
        let children = [m.at(0x1000), m.at(0x1100), 0, m.at(0x1200), m.at(0x1300), m.at(0x1300), m.at(0x1400)];
        m.table(0x800, b"XSDT", &pointers64(&children));
        m.rsdp(0x40, 2, 0, m.at(0x800));
        let info = m.discover(0x40);
        assert_eq!(info.flags, ACPI_FLAG_RSDP_VALID | ACPI_FLAG_ROOT_VALID | ACPI_FLAG_XSDT
            | ACPI_FLAG_MADT_FOUND | ACPI_FLAG_MCFG_FOUND | ACPI_FLAG_HPET_FOUND
            | ACPI_FLAG_FADT_FOUND | ACPI_FLAG_SSDT_FOUND);
        assert_eq!((info.revision, info.root_entry_width, info.root_entry_count), (2, 8, 7));
        assert_eq!(info.valid_table_count, 6);
        assert_eq!((info.madt_address, info.fadt_address), (m.at(0x1000), m.at(0x1200)));
        assert_eq!((info.ssdt_count, info.ssdt_addresses[0]), (1, m.at(0x1300)));
        assert_eq!(info.root_length, 36 + 7 * 8);
    }

    #[test]
    fn revision_one_uses_rsdt_and_bad_children_are_flagged_not_fatal() {
        let mut m = Memory::new();
        // The ACPI memory buffer is below 4 GiB only by chance, so build the
        // RSDT test from 32-bit addresses relative to a fake range checker.
        m.table(0x1000, b"APIC", &[]);
        let mut bad = vec![0u8; 36];
        bad[..4].copy_from_slice(b"SSDT");
        bad[4..8].copy_from_slice(&36u32.to_le_bytes());
        bad[9] = 1; // wrong checksum
        m.put(0x1100, &bad);
        if m.at(0x2000) > u64::from(u32::MAX) {
            return; // the host allocator placed the buffer above 4 GiB
        }
        m.table(0x800, b"RSDT", &pointers32(&[m.at(0x1100), m.at(0x1000)]));
        m.rsdp(0x40, 0, m.at(0x800) as u32, 0);
        let info = m.discover(0x40);
        assert_eq!(info.root_entry_width, 4);
        assert_ne!(info.flags & ACPI_FLAG_TABLE_REJECTED, 0);
        assert_ne!(info.flags & ACPI_FLAG_MADT_FOUND, 0);
        assert_eq!(info.flags & ACPI_FLAG_XSDT, 0);
        assert_eq!(info.valid_table_count, 1);
    }

    #[test]
    fn zero_xsdt_falls_back_to_rsdt_pointer_and_signature_must_match() {
        let mut m = Memory::new();
        m.table(0x800, b"XSDT", &[]);
        if m.at(0x900) <= u64::from(u32::MAX) {
            m.rsdp(0x40, 2, m.at(0x800) as u32, 0);
            let info = m.discover(0x40);
            // RSDT pointer names an "XSDT": RSDP valid, root rejected by signature.
            assert_eq!(info.flags, ACPI_FLAG_RSDP_VALID);
            assert_eq!(info.root_entry_width, 4);
        }
    }

    #[test]
    fn ssdt_capacity_is_bounded() {
        let mut m = Memory::new();
        let mut children = Vec::new();
        for i in 0..33 {
            let offset = 0x1000 + i * 0x40;
            m.table(offset, b"SSDT", &[i as u8]);
            children.push(m.at(offset));
        }
        m.table(0x800, b"XSDT", &pointers64(&children));
        m.rsdp(0x40, 2, 0, m.at(0x800));
        let info = m.discover(0x40);
        assert_eq!(info.ssdt_count, 32);
        assert_eq!(info.ssdt_truncated, 1);
        assert_ne!(info.flags & ACPI_FLAG_SSDT_TRUNCATED, 0);
    }

    #[test]
    fn malformed_roots_and_rsdps() {
        let mut m = Memory::new();
        m.table(0x800, b"XSDT", &[0; 4]); // payload not a multiple of 8
        m.rsdp(0x40, 2, 0, m.at(0x800));
        let info = m.discover(0x40);
        assert_ne!(info.flags & ACPI_FLAG_ROOT_VALID, 0);
        assert_eq!(info.root_entry_count, 0);

        let mut m = Memory::new();
        m.rsdp(0x40, 2, 0, m.at(0x800));
        m.bytes[0x41] ^= 1; // signature
        assert_eq!(m.discover(0x40).flags, 0);

        let mut m = Memory::new();
        m.rsdp(0x40, 2, 0, m.at(0x800));
        m.bytes[0x40 + 30] ^= 1; // extended checksum
        assert_eq!(m.discover(0x40).flags, 0);

        let mut m = Memory::new();
        m.rsdp(0x40, 2, 0, m.at(0x800)); // XSDT pointer to zeroed memory
        assert_eq!(m.discover(0x40).flags, ACPI_FLAG_RSDP_VALID | ACPI_FLAG_XSDT | ACPI_FLAG_TABLE_REJECTED);

        // An RSDP outside ACPI memory is flagged before it is read.
        let m = Memory::new();
        let mut info = AcpiInfo::default();
        // SAFETY: the range checker rejects everything, so nothing is read.
        unsafe { discover(0x1000, &mut info, |_, _| false) };
        assert_eq!(info.flags, ACPI_FLAG_RSDP_RANGE_REJECTED);
        assert_eq!(info.rsdp_address, 0x1000);
        drop(m);
    }

    #[test]
    fn every_read_is_range_checked_first() {
        let mut m = Memory::new();
        m.table(0x1000, b"APIC", &[]);
        m.table(0x800, b"XSDT", &pointers64(&[m.at(0x1000)]));
        m.rsdp(0x40, 2, 0, m.at(0x800));
        m.discover(0x40);
        let calls = m.allowed.borrow().clone();
        assert_eq!(calls, vec![
            (m.at(0x40), 20), (m.at(0x40), 36), (m.at(0x40), 36),
            (m.at(0x800), 36), (m.at(0x800), 44),
            (m.at(0x1000), 36), (m.at(0x1000), 36),
        ]);
    }
}
