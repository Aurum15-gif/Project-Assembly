//! `/dev/nvme0n1`: the computer's own disk, for programs that prepare it. It exists only while the
//! system runs from a disk in memory, so programs never reach the disk that the system uses.
//!
//! Writes are on their way to the disk when a call returns, and `fsync` waits for them. Nothing is
//! cached. The kernel copies up to a page at a time, and a call keeps other calls waiting until
//! its last part has begun.

use super::plan_query::{kernel_user_range_readable, kernel_user_range_writable};
use super::{event_files, fd_table, nr, writev, IrqFrame};

const EIO: i64 = -5;
const EBADF: i64 = -9;
const EFAULT: i64 = -14;
const EINVAL: i64 = -22;
const ENOTTY: i64 = -25;
const ENOSPC: i64 = -28;

const SECTOR: u64 = 512;
const PAGE: u64 = 4096;
/// The most that one call moves, as on Linux.
const MOST: u64 = 0x7fff_f000;
const IOV_MAX: u64 = 1024;

/// What one open file knows.
#[derive(Clone, Copy)]
pub(super) struct Disk {
    pub position: u64,
    /// `O_RDONLY`, `O_WRONLY` or `O_RDWR`.
    pub access: u32,
}

/// A part of a transfer that one command can carry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Piece {
    lba: u64,
    /// How many sectors, less one.
    nlb: u32,
    /// Where the bytes begin in the first sector and its followers.
    offset: u64,
    bytes: u64,
}

impl Piece {
    /// The first piece of a transfer, or `None` at the end of the disk or without any bytes.
    const fn first(position: u64, length: u64, sectors: u64) -> Option<Self> {
        let lba = position / PAGE * (PAGE / SECTOR);
        if length == 0 || position / SECTOR >= sectors {
            return None;
        }
        let left = sectors - lba;
        let count = if left < PAGE / SECTOR { left } else { PAGE / SECTOR };
        let offset = position % PAGE;
        let room = count * SECTOR - offset;
        Some(Self { lba, nlb: count as u32 - 1, offset, bytes: if length < room { length } else { room } })
    }

    /// Whether its sectors keep some of what they hold.
    const fn is_partial(&self) -> bool {
        self.bytes != (self.nlb as u64 + 1) * SECTOR
    }
}

/// The driver, which needs the kernel's page root.
#[cfg(target_os = "none")]
mod driver {
    pub(super) use crate::bus::nvme::kernel::other_disk::{is_there, page, read, sectors, start, store, write};
    use crate::fs::ext4_user::with_kernel_root;

    pub(super) fn run<T>(operation: impl FnOnce() -> T) -> T {
        // SAFETY: only system calls of programs come here.
        unsafe { with_kernel_root(operation) }
    }
}

/// The tests have no disk.
#[cfg(not(target_os = "none"))]
mod driver {
    pub(super) fn is_there() -> bool { false }
    pub(super) fn sectors() -> u64 { 0 }
    pub(super) fn start() -> bool { false }
    pub(super) fn store() -> bool { false }
    pub(super) fn read(_: u64, _: u32) -> Option<*const u8> { None }
    pub(super) fn page(_: u64, _: u32, _: bool) -> Option<(usize, *mut u8)> { None }
    pub(super) fn write(_: usize, _: u64, _: u32) -> bool { false }
    pub(super) fn run<T>(operation: impl FnOnce() -> T) -> T { operation() }
}

pub(super) fn is_there() -> bool {
    driver::is_there()
}

pub(super) fn open(access: u32, flags: u32) -> i64 {
    if !driver::run(driver::start) {
        return EIO;
    }
    event_files::open_disk(Disk { position: 0, access }, flags)
}

/// How many bytes the open disk has.
pub(super) fn size() -> u64 {
    driver::sectors() * SECTOR
}

/// Move a checked buffer to or from the disk and `position` on. Says how much was moved.
fn transfer(position: &mut u64, mut buffer: u64, length: u64, is_write: bool) -> i64 {
    let length = length.min(MOST);
    let mut done = 0;
    while let Some(piece) = Piece::first(*position, length - done, driver::sectors()) {
        let Piece { lba, nlb, offset, bytes } = piece;
        let moved = if is_write {
            driver::run(|| driver::page(lba, nlb, piece.is_partial())).is_some_and(|(place, page)| {
                // SAFETY: the caller checked the buffer, and no command uses the page now.
                unsafe { core::ptr::copy_nonoverlapping(buffer as *const u8, page.add(offset as usize), bytes as usize) };
                driver::run(|| driver::write(place, lba, nlb))
            })
        } else {
            driver::run(|| driver::read(lba, nlb)).is_some_and(|page| {
                // SAFETY: as above.
                unsafe { core::ptr::copy_nonoverlapping(page.add(offset as usize), buffer as *mut u8, bytes as usize) };
                true
            })
        };
        if !moved {
            return if done == 0 { EIO } else { done as i64 };
        }
        done += bytes;
        buffer += bytes;
        *position += bytes;
    }
    if is_write && done == 0 && length != 0 { ENOSPC } else { done as i64 }
}

/// Check a buffer of the program and move it.
fn read_or_write(position: &mut u64, buffer: u64, length: u64, is_write: bool) -> i64 {
    let length = length.min(MOST);
    let is_mapped = match (length, is_write) {
        (0, _) => 1,
        (_, true) => kernel_user_range_readable(buffer, length),
        (_, false) => kernel_user_range_writable(buffer, length),
    };
    if is_mapped == 0 { EFAULT } else { transfer(position, buffer, length, is_write) }
}

/// The same for a list of buffers.
fn read_or_write_all(position: &mut u64, list: u64, count: u64, is_write: bool) -> i64 {
    if count > IOV_MAX {
        return EINVAL;
    }
    if count != 0 && kernel_user_range_readable(list, count * 16) == 0 {
        return EFAULT;
    }
    // SAFETY: just checked.
    let list = unsafe { writev::own_copy(list, count) };
    let mut done = 0;
    for index in 0..count {
        // SAFETY: the copy has `count` records.
        let Some(part) = (unsafe { writev::read_iovec(list, index) }) else { return EFAULT };
        let result = read_or_write(position, part.base, part.len, is_write);
        if result < 0 {
            return if done == 0 { result } else { done };
        }
        done += result;
        if (result as u64) < part.len {
            break;
        }
    }
    done
}

/// `write` on this descriptor, also for `sendfile`.
pub(super) fn write(disk: &mut Disk, buffer: u64, length: u64) -> i64 {
    if disk.access == 0 { EBADF } else { read_or_write(&mut disk.position, buffer, length, true) }
}

/// The calls that read, write or save the disk. `None` if the descriptor is of something else.
pub(super) fn call(frame: &IrqFrame) -> Option<i64> {
    let disk = event_files::disk(fd_table::kernel_user_fd_state_impl(u64::from(frame.rdi as u32)))?;
    let (buffer, length) = (frame.rsi, frame.rdx);
    let (is_write, is_list, has_position) = match frame.rax {
        nr::READ => (false, false, false),
        nr::WRITE => (true, false, false),
        nr::READV => (false, true, false),
        nr::WRITEV => (true, true, false),
        nr::PREAD64 => (false, false, true),
        nr::PWRITE64 => (true, false, true),
        // The flags of the second forms promise what is not done here.
        nr::PREADV2 | nr::PWRITEV2 if frame.r9 != 0 => return Some(-95),
        nr::PREADV | nr::PREADV2 => (false, true, true),
        nr::PWRITEV | nr::PWRITEV2 => (true, true, true),
        nr::FSYNC | nr::FDATASYNC => return Some(if driver::run(driver::store) { 0 } else { EIO }),
        _ => return None,
    };
    if disk.access == if is_write { 0 } else { 1 } {
        return Some(EBADF);
    }
    // The second forms go on from the file's own position when they are given -1.
    let own = !has_position || matches!(frame.rax, nr::PREADV2 | nr::PWRITEV2) && frame.r10 == u64::MAX;
    if !own && (frame.r10 as i64) < 0 {
        return Some(EINVAL);
    }
    let mut given = frame.r10;
    let position = if own { &mut disk.position } else { &mut given };
    Some(if is_list {
        read_or_write_all(position, buffer, length, is_write)
    } else {
        read_or_write(position, buffer, length, is_write)
    })
}

/// An ioctl that asks for the form of the disk.
pub(super) fn control(request: u32, argument: u64) -> i64 {
    const BLKROGET: u32 = 0x125E;
    const BLKGETSIZE: u32 = 0x1260;
    const BLKFLSBUF: u32 = 0x1261;
    const BLKSSZGET: u32 = 0x1268;
    const BLKPBSZGET: u32 = 0x127B;
    const BLKBSZGET: u32 = 0x8008_1270;
    const BLKGETSIZE64: u32 = 0x8008_1272;
    let (value, bytes) = match request {
        BLKROGET => (0, 4),
        BLKGETSIZE => (driver::sectors(), 8),
        BLKSSZGET | BLKPBSZGET => (SECTOR, 4),
        BLKBSZGET => (PAGE, 4),
        BLKGETSIZE64 => (size(), 8),
        BLKFLSBUF => return if driver::run(driver::store) { 0 } else { EIO },
        _ => return ENOTTY,
    };
    if kernel_user_range_writable(argument, bytes) == 0 {
        return EFAULT;
    }
    // SAFETY: just checked. The number is stored with its low byte first.
    unsafe { core::ptr::copy_nonoverlapping((&raw const value).cast::<u8>(), argument as *mut u8, bytes as usize) };
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pieces_cover_a_transfer_up_to_the_end_of_the_disk() {
        const SECTORS: u64 = 8 * 3 + 5;
        for (position, length) in [(0, 4096), (0, 1), (511, 2), (4095, 4098), (100, 1 << 20), (12288, 9999), (14847, 1)] {
            let mut at = position;
            while let Some(piece) = Piece::first(at, position + length - at, SECTORS) {
                assert_eq!(piece.lba * SECTOR + piece.offset, at);
                assert_eq!(piece.lba % 8, 0);
                let end = piece.lba + u64::from(piece.nlb) + 1;
                assert!(piece.nlb < 8 && end <= SECTORS && at + piece.bytes <= end * SECTOR);
                assert_eq!(piece.is_partial(), piece.offset != 0 || at + piece.bytes != end * SECTOR);
                assert_ne!(piece.bytes, 0);
                at += piece.bytes;
            }
            assert_eq!(at, (position + length).min(SECTORS * SECTOR));
        }
        assert_eq!(Piece::first(SECTORS * SECTOR, 1, SECTORS), None);
        assert_eq!(Piece::first(u64::MAX, 1, SECTORS), None);
        assert_eq!(Piece::first(0, 1, 0), None);
    }
}
