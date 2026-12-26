//! A new FAT32 file system with the loader and the kernel, which the firmware can read.

use std::io::{Result, Seek, SeekFrom, Write};

const SECTOR: u64 = 512;
const CLUSTER_SECTORS: u64 = 8;
const CLUSTER: usize = (CLUSTER_SECTORS * SECTOR) as usize;
/// The sectors in front of the first of both tables.
const RESERVED: u64 = 32;
const LAST: u32 = 0x0FFF_FFFF;
const DIRECTORY: u8 = 0x10;
const FILE: u8 = 0x20;
/// 1 January 2026, as FAT writes it.
const DATE: u16 = 46 << 9 | 1 << 5 | 1;

pub enum Entry {
    File(Vec<u8>),
    Directory(Vec<(String, Entry)>),
}

/// The 11 bytes of a name in upper case with at most 8 and 3 letters.
fn short_name(name: &str) -> Option<[u8; 11]> {
    let (stem, extension) = name.split_once('.').unwrap_or((name, ""));
    let fits = |part: &str, most| part.len() <= most && part.bytes().all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit());
    (!stem.is_empty() && fits(stem, 8) && fits(extension, 3))
        .then(|| format!("{stem:8}{extension:3}").into_bytes().try_into().ok())?
}

fn record(name: [u8; 11], kind: u8, cluster: u32, bytes: u32) -> [u8; 32] {
    let mut record = [0; 32];
    record[..11].copy_from_slice(&name);
    record[11] = kind;
    record[16..18].copy_from_slice(&DATE.to_le_bytes());
    record[18..20].copy_from_slice(&DATE.to_le_bytes());
    record[20..22].copy_from_slice(&((cluster >> 16) as u16).to_le_bytes());
    record[24..26].copy_from_slice(&DATE.to_le_bytes());
    record[26..28].copy_from_slice(&(cluster as u16).to_le_bytes());
    record[28..].copy_from_slice(&bytes.to_le_bytes());
    record
}

/// The contents of the clusters from number 2 on, and the table that chains them.
struct Clusters {
    data: Vec<u8>,
    table: Vec<u32>,
}

impl Clusters {
    /// Take clusters for so many bytes, one behind the other.
    fn take(&mut self, bytes: usize) -> u32 {
        let first = self.table.len() as u32;
        let count = bytes.div_ceil(CLUSTER).max(1) as u32;
        self.table.extend((first + 1..first + count).chain([LAST]));
        self.data.resize(self.data.len() + count as usize * CLUSTER, 0);
        first
    }

    fn put(&mut self, first: u32, bytes: &[u8]) {
        let from = (first as usize - 2) * CLUSTER;
        self.data[from..from + bytes.len()].copy_from_slice(bytes);
    }

    /// Write a directory into its own clusters. `None` if a name does not fit.
    fn directory(&mut self, entries: &[(String, Entry)], parent: Option<u32>) -> Option<u32> {
        let first = self.take((entries.len() + 2) * 32);
        let mut records = Vec::new();
        if let Some(parent) = parent {
            records.push(record(*b".          ", DIRECTORY, first, 0));
            // The first directory is called 0 here.
            records.push(record(*b"..         ", DIRECTORY, if parent == 2 { 0 } else { parent }, 0));
        }
        for (name, entry) in entries {
            let name = short_name(name)?;
            records.push(match entry {
                Entry::Directory(entries) => record(name, DIRECTORY, self.directory(entries, Some(first))?, 0),
                Entry::File(contents) if contents.is_empty() => record(name, FILE, 0, 0),
                Entry::File(contents) => {
                    let cluster = self.take(contents.len());
                    self.put(cluster, contents);
                    record(name, FILE, cluster, contents.len() as u32)
                }
            });
        }
        self.put(first, &records.concat());
        Some(first)
    }
}

/// Make a file system of `sectors` sectors behind the first `before` ones. Says `false` if the files do not
/// fit or have names that this cannot write.
pub fn write(disk: &mut (impl Write + Seek), before: u64, sectors: u64, files: &[(String, Entry)], number: [u8; 4]) -> Result<bool> {
    let table_sectors = ((sectors / CLUSTER_SECTORS + 2) * 4).div_ceil(SECTOR);
    let data = RESERVED + 2 * table_sectors;
    let count = sectors.saturating_sub(data) / CLUSTER_SECTORS;
    let mut clusters = Clusters { data: Vec::new(), table: vec![0x0FFF_FFF8, LAST] };
    let used = |clusters: &Clusters| clusters.table.len() as u64 - 2;
    // With fewer clusters it would not be FAT32.
    if count < 65525 || clusters.directory(files, None).is_none() || used(&clusters) > count {
        return Ok(false);
    }

    let mut first = vec![0; SECTOR as usize];
    let mut put = |offset: usize, bytes: &[u8]| first[offset..offset + bytes.len()].copy_from_slice(bytes);
    put(0, &[0xEB, 0x58, 0x90]);
    put(3, b"PROJRUST");
    put(11, &(SECTOR as u16).to_le_bytes());
    put(13, &[CLUSTER_SECTORS as u8]);
    put(14, &(RESERVED as u16).to_le_bytes());
    put(16, &[2]);
    put(21, &[0xF8]);
    put(24, &[63, 0, 255, 0]);
    put(28, &(before as u32).to_le_bytes());
    put(32, &(sectors as u32).to_le_bytes());
    put(36, &(table_sectors as u32).to_le_bytes());
    // The first directory, the sector with the free clusters, and that of the copies.
    put(44, &2u32.to_le_bytes());
    put(48, &[1, 0, 6, 0]);
    put(64, &[0x80, 0, 0x29]);
    put(67, &number);
    put(71, b"NO NAME    FAT32   ");
    put(510, &[0x55, 0xAA]);
    let mut free = vec![0; SECTOR as usize];
    free[..4].copy_from_slice(b"RRaA");
    free[484..488].copy_from_slice(b"rrAa");
    free[488..492].copy_from_slice(&((count - used(&clusters)) as u32).to_le_bytes());
    free[492..496].copy_from_slice(&(clusters.table.len() as u32).to_le_bytes());
    free[510..].copy_from_slice(&[0x55, 0xAA]);

    let mut reserved = [first, free].concat();
    reserved.resize(6 * SECTOR as usize, 0);
    reserved.extend_from_within(..2 * SECTOR as usize);
    reserved.resize((RESERVED * SECTOR) as usize, 0);
    let mut table: Vec<u8> = clusters.table.iter().flat_map(|word| word.to_le_bytes()).collect();
    table.resize((table_sectors * SECTOR) as usize, 0);
    disk.seek(SeekFrom::Start(before * SECTOR))?;
    for part in [&reserved, &table, &table, &clusters.data] {
        disk.write_all(part)?;
    }
    Ok(true)
}
