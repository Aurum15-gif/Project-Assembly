//! /init of a start from a stick, which tries the computer's own disk and then installs a system
//! there. It turns the computer off in any case, and says before whether everything worked.
use std::error::Error;
use std::ffi::{c_int, c_ulong};
use std::fs::{File, OpenOptions};
use std::io::{self, IoSlice, Read, Seek, SeekFrom, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileExt, FileTypeExt, MetadataExt};
use std::process::Command;

const DISK: &str = "/dev/nvme0n1";

extern "C" {
    fn ioctl(fd: c_int, request: c_ulong, argument: *mut u64) -> c_int;
    fn reboot(command: c_int) -> c_int;
    fn sync();
}

fn check(is_right: bool, what: &str) -> Result<(), Box<dyn Error>> {
    if is_right { Ok(()) } else { Err(what.into()) }
}

/// The disk holds 0xFF at first. Writes that begin and end anywhere change only their bytes.
fn try_disk(disk: &mut File) -> Result<(), Box<dyn Error>> {
    let kind = std::fs::metadata(DISK)?;
    check(kind.file_type().is_block_device() && kind.rdev() == 259 << 8, "its kind")?;
    let listed = std::fs::read_dir("/dev")?.flatten().find(|entry| entry.path() == std::path::Path::new(DISK));
    check(listed.is_some_and(|entry| entry.file_type().is_ok_and(|kind| kind.is_block_device())), "its directory entry")?;
    let size = disk.seek(SeekFrom::End(0))?;
    let mut told = 0;
    const BLKGETSIZE64: c_ulong = 0x8008_1272;
    // SAFETY: the call stores one number.
    check(unsafe { ioctl(disk.as_raw_fd(), BLKGETSIZE64, &mut told) } == 0 && told == size, "its size")?;
    let full = disk.write(&[1]).err().and_then(|error| error.raw_os_error());
    check(size % 4096 != 0 && full == Some(28) && disk.read(&mut [0])? == 0, "its end")?;
    disk.write_all_at(&[7; 9], size - 9)?;
    let mut end = [0; 12];
    disk.read_exact_at(&mut end[..9], size - 9)?;
    check(disk.read_at(&mut end, size - 9)? == 9 && end[..9] == [7; 9], "its last bytes")?;

    let text: Vec<u8> = (0..20_000u32).map(|number| (number * 7 / 5) as u8).collect();
    disk.seek(SeekFrom::Start(4000))?;
    let written = disk.write_vectored(&[IoSlice::new(&text[..300]), IoSlice::new(&text[300..])])?;
    check(written == text.len() && disk.stream_position()? == 4000 + 20_000, "a write in parts")?;
    let mut back = vec![0; 28_000];
    disk.read_exact_at(&mut back, 0)?;
    check(back[4000..24_000] == text && back[..4000].iter().chain(&back[24_000..]).all(|&byte| byte == 0xFF), "its contents")?;
    check(File::open(DISK)?.write(&[1]).is_err(), "a file for reading")?;
    Ok(())
}

fn install() -> Result<(), Box<dyn Error>> {
    let mut disk = OpenOptions::new().read(true).write(true).open(DISK)?;
    try_disk(&mut disk)?;
    let output = Command::new("/installer").args([DISK, "/EFI"]).output()?;
    print!("{}", String::from_utf8_lossy(&output.stderr));
    check(output.status.success(), "the installer")?;
    let output = String::from_utf8(output.stdout)?;
    let place: u64 = output.split(' ').next().ok_or("no place")?.parse()?;
    disk.seek(SeekFrom::Start(place))?;
    let bytes = io::copy(&mut File::open("/system.img")?, &mut disk)?;
    disk.sync_all()?;
    let system = std::fs::read("/system.img")?;
    let mut back = vec![0; system.len()];
    disk.read_exact_at(&mut back, place)?;
    check(bytes == system.len() as u64 && back == system, "the copy")?;
    Ok(())
}

fn main() {
    match install() {
        Ok(()) => println!("PA_INSTALL_DONE"),
        Err(error) => println!("PA_INSTALL_FAILED: {error}"),
    }
    const POWER_OFF: c_int = 0x4321_FEDC;
    // SAFETY: the calls take no memory.
    unsafe {
        sync();
        reboot(POWER_OFF);
    }
}
