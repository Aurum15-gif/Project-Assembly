//! Bounds-checked little-endian reads from firmware tables (no panic paths).

pub fn u8_at(bytes: &[u8], offset: usize) -> Option<u8> {
    bytes.get(offset).copied()
}

pub fn u16_at(bytes: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_le_bytes(bytes.get(offset..offset.checked_add(2)?)?.try_into().ok()?))
}

pub fn u32_at(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?))
}

pub fn u64_at(bytes: &[u8], offset: usize) -> Option<u64> {
    Some(u64::from_le_bytes(bytes.get(offset..offset.checked_add(8)?)?.try_into().ok()?))
}

/// Sum of all bytes modulo 256; a valid ACPI table sums to zero.
pub fn checksum(bytes: &[u8]) -> u8 {
    bytes.iter().fold(0u8, |sum, &byte| sum.wrapping_add(byte))
}

/// The length of an ACPI SDT whose 8-byte header carries `signature` and a
/// length in `minimum..=1 MiB`.
pub fn sdt_length(header: &[u8], signature: &[u8; 4], minimum: usize) -> Option<usize> {
    if header.get(..4)? != signature {
        return None;
    }
    let length = u32_at(header, 4)? as usize;
    (minimum..=0x0010_0000).contains(&length).then_some(length)
}
