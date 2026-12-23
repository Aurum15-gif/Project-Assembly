//! ACPI and UEFI firmware table parsers.

pub mod acpi;
pub mod aml;
pub mod bytes;
pub mod fadt;
pub mod inventory;
pub mod madt;
pub mod mcfg;
pub mod power;
pub mod report;
pub mod uefi;
pub mod usable;

/// The bytes of an ACPI table at `table`: empty for null, the 8-byte header
/// when it does not name a plausible `signature` table of `minimum..=1 MiB`
/// bytes (or the extent would wrap), otherwise the whole table.
///
/// # Safety
/// A non-null `table` must be readable for 8 bytes and, when those name a
/// plausible table, for its full length.
pub unsafe fn table_bytes<'a>(table: *const u8, signature: &[u8; 4], minimum: usize) -> &'a [u8] {
    if table.is_null() {
        return &[];
    }
    // SAFETY: the caller guarantees the 8-byte header is readable.
    let header = unsafe { core::slice::from_raw_parts(table, 8) };
    match bytes::sdt_length(header, signature, minimum) {
        // SAFETY: a plausible table is readable for its stated length.
        Some(length) if (table as usize).checked_add(length).is_some() => unsafe {
            core::slice::from_raw_parts(table, length)
        },
        _ => header,
    }
}
