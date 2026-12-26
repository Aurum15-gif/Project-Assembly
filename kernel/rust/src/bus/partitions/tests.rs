use super::*;
use crate::bus::partitions;

// What the installer writes is what the kernel has to find.
#[path = "../../../../../installer/layout.rs"]
mod layout;

/// The first page of a new disk with this many sectors.
fn first_page(sectors: u64) -> [u8; 4096] {
    let table = layout::table(sectors, |number| [number; 16]).unwrap();
    *table.start.first_chunk().unwrap()
}

/// Change the header or an entry, and make the header's checksum right again.
fn changed(mut page: [u8; 4096], offset: usize, bytes: &[u8]) -> [u8; 4096] {
    page[offset..offset + bytes.len()].copy_from_slice(bytes);
    page[512 + HEADER_SUM..][..4].fill(0);
    let sum = crc32(page[512..512 + HEADER_BYTES].iter().copied());
    page[512 + HEADER_SUM..][..4].copy_from_slice(&sum.to_le_bytes());
    page
}

const SECTORS: u64 = 500_118_192;
const SECOND: usize = 1024 + ENTRY_BYTES;

#[test]
fn the_kernel_finds_the_partition_that_the_installer_makes() {
    assert_eq!(crc32(b"123456789".iter().copied()), 0xCBF4_3926);
    let page = first_page(SECTORS);
    let system = find(&page, SECTORS).unwrap();
    assert_eq!(system, layout::system(SECTORS).unwrap());
    assert_eq!(system.first, layout::START_FIRST + layout::START_SECTORS);
    assert!(system.first + system.sectors <= SECTORS - 33 && system.sectors > SECTORS - system.first - 64);
    // A disk with a file system and no table, and one on which nothing was written.
    assert_eq!(find(&[0; 4096], SECTORS), None);
    assert!(layout::table(layout::START_SECTORS, |_| [0; 16]).is_none());
}

#[test]
fn partitions_of_other_systems_and_broken_tables_are_not_used() {
    let page = first_page(SECTORS);
    let wide = |value: u64| value.to_le_bytes();
    assert!(find(&changed(page, SECOND, &SYSTEM), SECTORS).is_some());
    // The type of Linux's file systems.
    let linux = [0xAF, 0x3D, 0xC6, 0x0F, 0x83, 0x84, 0x72, 0x47, 0x8E, 0x79, 0x3D, 0x69, 0xD8, 0x47, 0x7D, 0xE4];
    assert_eq!(find(&changed(page, SECOND, &linux), SECTORS), None);
    assert_eq!(find(&page, SECTORS - 34), None, "a table of a larger disk");
    for (offset, bytes) in [
        (512, wide(0)), (512 + 24, wide(2)), (512 + 72, wide(3)), (512 + 40, wide(SECTORS)),
        (SECOND + 32, wide(8)), (SECOND + 32, wide(1 << 21 | 1)), (SECOND + 32, wide(SECTORS)),
        (SECOND + 40, wide(SECTORS)), (SECOND + 40, wide(u64::MAX)),
    ] {
        assert_eq!(find(&changed(page, offset, &bytes), SECTORS), None, "{offset} {bytes:?}");
    }
    assert_eq!(find(&changed(page, 512 + 80, &1u32.to_le_bytes()), SECTORS), None, "only the first entry counts");
    let mut broken = page;
    broken[512 + 56] ^= 1;
    assert_eq!(find(&broken, SECTORS), None, "a wrong checksum");
}
