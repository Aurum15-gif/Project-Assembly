//! `statfs` and `fstatfs`: which filesystem a file is on, and its size.

use super::{devices, event_files, fd_table, plan_query::kernel_user_range_writable, system_files};
use super::ext4_path::{metadata_target, AT_FDCWD};
use crate::fs::ext4_writeback::volume::Space;

const EIO: i64 = -5;
const EBADF: i64 = -9;
const EFAULT: i64 = -14;
const NAME_MAX: u64 = 255;
const PAGE: u64 = 4096;

/// The numbers by which programs know the filesystems.
const DISK: u64 = 0xEF53;
const SYSTEM_FILES: u64 = 0x6265_6572;
const PROCESS_FILES: u64 = 0x9FA0;
const DEVICE_FILES: u64 = 0x0102_1994;
const PIPES: u64 = 0x5049_5045;
const SOCKETS: u64 = 0x534F_434B;
/// Files without a name, such as timers.
const ANONYMOUS: u64 = 0x0904_1934;

pub fn of_path(path: u64, output: u64) -> i64 {
    let kind = if path == 0 {
        Err(EFAULT)
    } else if let Some(found) = system_files::lookup(AT_FDCWD, path, true) {
        found.map(system_kind)
    } else if devices::lookup(AT_FDCWD, path).is_some() {
        Ok(DEVICE_FILES)
    } else {
        // SAFETY: the whole path is checked before it is used, and the caller's
        // descriptors and mount stay the same during this call.
        unsafe { metadata_target(AT_FDCWD, path, false, true) }.map(|_| DISK)
    };
    kind.and_then(|kind| store(kind, output)).err().unwrap_or(0)
}

/// `/sys` or `/proc`.
fn system_kind(row: usize) -> u64 {
    if system_files::file_system(row) == 2 { PROCESS_FILES } else { SYSTEM_FILES }
}

pub fn of_descriptor(fd: u32, output: u64) -> i64 {
    kind_of(fd).and_then(|kind| store(kind, output)).err().unwrap_or(0)
}

fn kind_of(fd: u32) -> Result<u64, i64> {
    let state = fd_table::kernel_user_fd_state_impl(u64::from(fd));
    if state == 0 {
        return Err(EBADF);
    }
    // SAFETY: as in `of_path`; a null path means the descriptor itself.
    if unsafe { metadata_target(fd as i32, 0, false, false) }?.is_some() {
        return Ok(DISK);
    }
    let has = |bits| state & bits != 0;
    let is_device = event_files::input_device(state).is_some()
        || event_files::directory(state).is_some()
        || event_files::is_screen(state)
        || event_files::is_render(state)
        || event_files::driver_file(state).is_some()
        || event_files::sound(state).is_some()
        || event_files::disk(state).is_some()
        || event_files::named_device(state).is_some();
    Ok(if let Some((row, _)) = event_files::system_file(state) {
        system_kind(row)
    } else if has(fd_table::FD_SOCKET) {
        SOCKETS
    } else if !is_device && has(fd_table::FD_EVENTFD) {
        ANONYMOUS
    } else if has(fd_table::FD_PIPE_READ | fd_table::FD_PIPE_WRITE) {
        PIPES
    } else {
        DEVICE_FILES
    })
}

/// Store a `struct statfs`.
fn store(kind: u64, output: u64) -> Result<(), i64> {
    const VALID: u64 = 0x20;
    let mut record = [0u64; 15];
    [record[0], record[1], record[8], record[9], record[10]] = [kind, PAGE, NAME_MAX, PAGE, VALID];
    if kind == DISK {
        let space = Space::now().map_err(|_| EIO)?;
        let size = u64::from(space.block_size);
        [record[1], record[9]] = [size, size];
        [record[2], record[3], record[4]] =
            [space.blocks, space.free, space.free.saturating_sub(space.reserved)];
        [record[5], record[6]] = [u64::from(space.inodes), u64::from(space.free_inodes)];
    }
    if kernel_user_range_writable(output, core::mem::size_of::<[u64; 15]>() as u64) == 0 {
        return Err(EFAULT);
    }
    // SAFETY: the whole record was just checked; it may be unaligned.
    unsafe { (output as *mut [u64; 15]).write_unaligned(record) };
    Ok(())
}
