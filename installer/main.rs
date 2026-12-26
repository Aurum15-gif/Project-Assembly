//! Prepares a disk for Project Rust: `installer DISK EFI` replaces everything on DISK, a device
//! or a file, with two partitions. The first gets the files of the directory EFI, with which the
//! firmware starts the computer. The second is for the system's files, and the program prints where
//! it begins and how long it is, in bytes.

mod fat;
mod layout;
#[path = "../kernel/rust/src/bus/partitions.rs"]
mod partitions;

use std::error::Error;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

const SECTOR: u64 = 512;

fn read_directory(path: &Path) -> Result<Vec<(String, fat::Entry)>, Box<dyn Error>> {
    let mut entries = Vec::new();
    for entry in fs::read_dir(path)? {
        let entry = entry?;
        let name = entry.file_name().into_string().map_err(|_| "a file name is not Unicode")?;
        let contents = if entry.file_type()?.is_dir() {
            fat::Entry::Directory(read_directory(&entry.path())?)
        } else {
            fat::Entry::File(fs::read(entry.path())?)
        };
        entries.push((name, contents));
    }
    entries.sort_by(|(one, _), (other, _)| one.cmp(other));
    Ok(entries)
}

/// A random number that names something, as RFC 9562 wants it (version 4).
fn random_name() -> std::io::Result<[u8; 16]> {
    let mut name = [0; 16];
    File::open("/dev/urandom")?.read_exact(&mut name)?;
    // The table stores the first three parts with their last byte first.
    name[7] = name[7] & 0x0F | 0x40;
    name[8] = name[8] & 0x3F | 0x80;
    Ok(name)
}

fn main() -> Result<(), Box<dyn Error>> {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let [disk, files] = arguments.as_slice() else { return Err("usage: installer DISK EFI".into()) };
    let files = [("EFI".to_string(), fat::Entry::Directory(read_directory(Path::new(files))?))];
    let names = [random_name()?, random_name()?, random_name()?];
    let mut disk = OpenOptions::new().read(true).write(true).open(disk)?;
    let sectors = disk.seek(SeekFrom::End(0))? / SECTOR;
    let table = layout::table(sectors, |number| names[usize::from(number)]).ok_or("the disk is too small")?;
    let system = layout::system(sectors).ok_or("the disk is too small")?;

    // The old tables go first and the new ones come last, so a disk on which this was
    // interrupted does not look like one that can be used.
    let put = |disk: &mut File, bytes: [&[u8]; 2]| {
        for (sector, bytes) in [0, table.end_first].into_iter().zip(bytes) {
            disk.seek(SeekFrom::Start(sector * SECTOR))?;
            disk.write_all(bytes)?;
        }
        disk.sync_all()
    };
    put(&mut disk, [&vec![0; table.start.len()], &vec![0; table.end.len()]])?;
    let [number, ..] = names[0].as_chunks().0 else { unreachable!("a name has 16 bytes") };
    if !fat::write(&mut disk, layout::START_FIRST, layout::START_SECTORS, &files, *number)? {
        return Err("the files do not fit on the first partition".into());
    }
    // What was in the system's partition before must not look like its files.
    disk.seek(SeekFrom::Start(system.first * SECTOR))?;
    disk.write_all(&[0; 4096])?;
    disk.sync_all()?;
    put(&mut disk, [&table.start, &table.end])?;
    // The kernel will look in the same way.
    let mut page = [0; 4096];
    disk.seek(SeekFrom::Start(0))?;
    disk.read_exact(&mut page)?;
    if partitions::find(&page, sectors) != Some(system) {
        return Err("the disk did not keep its new table".into());
    }
    println!("{} {}", system.first * SECTOR, system.sectors * SECTOR);
    Ok(())
}
