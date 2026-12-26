//! The table of partitions (GPT) of an installed disk. The firmware starts the loader from one
//! partition, and the system's files are in another, which has a type of its own. So the kernel
//! never takes the partition of another system for its own.

#[cfg(test)]
mod tests;

/// The type of the partition with the system's files, as the table stores it.
pub const SYSTEM: [u8; 16] = [
    0x52, 0x1E, 0x6B, 0x9D, 0x37, 0xC4, 0x0A, 0x4F, 0x8E, 0x51, 0x2D, 0xB8, 0x73, 0x06, 0xEA, 0x94,
];
pub const SIGNATURE: [u8; 8] = *b"EFI PART";
/// The bytes of the header that have a meaning, and where it has its own checksum.
pub const HEADER_BYTES: usize = 92;
pub const HEADER_SUM: usize = 16;
pub const ENTRY_BYTES: usize = 128;
const SECTOR: usize = 512;
/// Transfers are whole pages, so a partition has to begin and end with one.
const SECTORS_PER_PAGE: u64 = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Partition {
    pub first: u64,
    pub sectors: u64,
}

/// The CRC-32 of the table. It covers a few bytes only, so this needs no table of its own.
pub fn crc32(bytes: impl Iterator<Item = u8>) -> u32 {
    !bytes.fold(!0, |state, byte| {
        (0..8).fold(state ^ u32::from(byte), |state, _| state >> 1 ^ if state & 1 != 0 { 0xEDB8_8320 } else { 0 })
    })
}

/// Find the system's partition with the first page of a disk with this many sectors. The
/// installer makes it one of the first 24, whose entries are in this page.
pub fn find(page: &[u8; 4096], disk_sectors: u64) -> Option<Partition> {
    let header = page.get(SECTOR..)?.first_chunk::<HEADER_BYTES>()?;
    let word = |offset: usize| Some(u32::from_le_bytes(*header.get(offset..)?.first_chunk()?));
    let wide = |offset: usize| Some(u64::from_le_bytes(*header.get(offset..)?.first_chunk()?));
    let in_sum = |place: usize| place >= HEADER_SUM && place < HEADER_SUM + 4;
    let sum = crc32(header.iter().enumerate().map(|(place, byte)| if in_sum(place) { 0 } else { *byte }));
    let is_ours = *header.first_chunk::<8>()? == SIGNATURE
        && word(12)? == HEADER_BYTES as u32
        && word(HEADER_SUM)? == sum
        // The header is in sector 1, and the entries follow it.
        && (wide(24)?, wide(72)?) == (1, 2)
        && word(84)? == ENTRY_BYTES as u32;
    if !is_ours {
        return None;
    }
    let (first_usable, last_usable) = (wide(40)?, wide(48)?);
    let (entries, _) = page.get(2 * SECTOR..)?.as_chunks::<ENTRY_BYTES>();
    let entry = entries.iter().take(word(80)? as usize).find(|entry| entry.first_chunk() == Some(&SYSTEM))?;
    let wide = |offset: usize| Some(u64::from_le_bytes(*entry.get(offset..)?.first_chunk()?));
    let (first, last) = (wide(32)?, wide(40)?);
    let fits = first >= first_usable && first <= last && last <= last_usable && last_usable < disk_sectors;
    let sectors = last.checked_sub(first)?.checked_add(1)?;
    (fits && first % SECTORS_PER_PAGE == 0 && sectors % SECTORS_PER_PAGE == 0).then_some(Partition { first, sectors })
}
