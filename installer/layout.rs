//! Where everything is on an installed disk: the partition from which the firmware starts the
//! loader, and behind it the one with the system's files, up to the end of the disk.

use super::partitions::{crc32, Partition, ENTRY_BYTES, HEADER_BYTES, HEADER_SUM, SIGNATURE, SYSTEM};

const SECTOR: usize = 512;
/// The type of the partition that the firmware reads (EFI System Partition).
const START: [u8; 16] = [0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11, 0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B];
/// It begins after 1 MiB and has 512 MiB.
pub const START_FIRST: u64 = 2048;
pub const START_SECTORS: u64 = 1 << 20;
const ENTRIES: usize = 128;
/// The sectors of all entries, and the first one behind the table at the start of the disk.
const ENTRY_SECTORS: u64 = (ENTRIES * ENTRY_BYTES / SECTOR) as u64;
const FIRST_USABLE: u64 = 2 + ENTRY_SECTORS;

/// Both copies of the table: from sector 0 on, and at the end of the disk from sector `end_first` on.
pub struct Table {
    pub start: Vec<u8>,
    pub end: Vec<u8>,
    pub end_first: u64,
}

/// The partition with the system's files, in whole pages. `None` if the disk is too small.
pub fn system(sectors: u64) -> Option<Partition> {
    let first = START_FIRST + START_SECTORS;
    let end = sectors.checked_sub(ENTRY_SECTORS + 1)? & !7;
    Some(Partition { first, sectors: end.checked_sub(first).filter(|&sectors| sectors != 0)? })
}

/// The table for a disk with this many sectors. `number` makes random numbers that name the
/// disk and the partitions.
pub fn table(sectors: u64, mut number: impl FnMut(u8) -> [u8; 16]) -> Option<Table> {
    let system = system(sectors)?;
    let mut entries = Vec::new();
    let start = Partition { first: START_FIRST, sectors: START_SECTORS };
    for (place, (kind, partition, name)) in [(START, start, "Start"), (SYSTEM, system, "Project Rust")].into_iter().enumerate() {
        let from = entries.len();
        entries.extend(kind);
        entries.extend(number(place as u8 + 1));
        entries.extend(partition.first.to_le_bytes());
        entries.extend((partition.first + partition.sectors - 1).to_le_bytes());
        entries.extend(0u64.to_le_bytes());
        entries.extend(name.encode_utf16().flat_map(u16::to_le_bytes));
        entries.resize(from + ENTRY_BYTES, 0);
    }
    entries.resize(ENTRIES * ENTRY_BYTES, 0);

    let disk = number(0);
    let end_first = sectors - 1 - ENTRY_SECTORS;
    let header = |own: u64, other: u64, first_entry: u64| {
        let mut header = Vec::from(SIGNATURE);
        header.extend([0x0001_0000, HEADER_BYTES as u32, 0, 0].iter().flat_map(|word| word.to_le_bytes()));
        header.extend([own, other, FIRST_USABLE, end_first - 1].iter().flat_map(|word| word.to_le_bytes()));
        header.extend(disk);
        header.extend(first_entry.to_le_bytes());
        let words = [ENTRIES as u32, ENTRY_BYTES as u32, crc32(entries.iter().copied())];
        header.extend(words.iter().flat_map(|word| word.to_le_bytes()));
        let sum = crc32(header.iter().copied());
        header[HEADER_SUM..HEADER_SUM + 4].copy_from_slice(&sum.to_le_bytes());
        header.resize(SECTOR, 0);
        header
    };

    // An old kind of table covers the whole disk, so that old programs do not call it empty.
    let mut old = vec![0; SECTOR];
    old[446..462].copy_from_slice(&[0, 0, 2, 0, 0xEE, 0xFF, 0xFF, 0xFF, 1, 0, 0, 0, 0, 0, 0, 0]);
    old[458..462].copy_from_slice(&u32::try_from(sectors - 1).unwrap_or(u32::MAX).to_le_bytes());
    old[510..].copy_from_slice(&[0x55, 0xAA]);
    let start = [old, header(1, sectors - 1, 2), entries.clone()].concat();
    let end = [entries.clone(), header(sectors - 1, 1, end_first)].concat();
    Some(Table { start, end, end_first })
}
