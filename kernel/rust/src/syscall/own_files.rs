//! The links of `/proc` that lead to open files, such as `/proc/self/fd/N`.
//! Programs use them where a call takes only a path.
//!
//! Also links on the disk that lead to files which are not on it.

#[cfg(not(test))]
use super::{devices, event_files, ext4_path, system_files};

#[cfg(not(test))]
extern "sysv64" {
    fn ext4_user_symlink_target(row: u64) -> u64;
}

/// What such a path leads to.
#[cfg(not(test))]
pub enum Target {
    Device(&'static devices::Node),
    /// A row of `/sys`.
    System(usize),
    /// A row of the disk.
    Disk(u64),
}

/// `None` for every path that does not end with such a link.
#[cfg(not(test))]
pub fn lookup(dirfd: i32, path: u64) -> Option<Result<Target, i64>> {
    let row = system_files::lookup(dirfd, path, true)?.ok()?;
    system_files::is_opened(row).then(|| super::proc_files::link_target(row))
}

/// What a descriptor of the caller stands for.
#[cfg(not(test))]
pub(super) fn open_file(state: u32) -> Result<Target, i64> {
    const ENOENT: i64 = -2;
    const ENXIO: i64 = -6;
    if state == 0 {
        return Err(ENOENT);
    }
    if let Some((row, _)) = event_files::system_file(state) {
        return Ok(Target::System(row));
    }
    if let Some(node) = devices::of_descriptor(state) {
        return Ok(Target::Device(node));
    }
    super::access::row_from_state(state).map(Target::Disk).map_err(|_| ENXIO)
}

/// For a path that the disk could not follow to its end: what it leads to if its
/// last part is a link on the disk to a file in `/dev`, `/sys` or `/proc`. The
/// link has to hold an absolute path.
#[cfg(not(test))]
pub fn behind_link(dirfd: i32, path: u64) -> Option<Result<Target, i64>> {
    const SIZE: u64 = 20;
    const KIND: u64 = 56;
    const LINK: u32 = 7;
    const MOST_LINKS: usize = 40;
    // SAFETY: the disk's paths check the caller's memory.
    let mut row = unsafe { ext4_path::metadata_target(dirfd, path, false, false) }.ok()??;
    for _ in 0..MOST_LINKS {
        let mut text = [0; 256];
        // SAFETY: the row was just found and stays complete during this call. A
        // link has as many bytes as its size says.
        let target = unsafe {
            let size = ((row + SIZE) as *const u32).read() as usize;
            if ((row + KIND) as *const u32).read() != LINK || size >= text.len() {
                return None;
            }
            let source = ext4_user_symlink_target(row);
            if source == 0 {
                return None;
            }
            core::ptr::copy_nonoverlapping(source as *const u8, text.as_mut_ptr(), size);
            text.get(..size)?
        };
        if target.first() != Some(&b'/') {
            return None;
        }
        if let Some(node) = devices::named(target) {
            return Some(Ok(Target::Device(node)));
        }
        if let Some(found) = system_files::named(target) {
            return Some(found.and_then(|row| match system_files::is_opened(row) {
                true => super::proc_files::link_target(row),
                false => Ok(Target::System(row)),
            }));
        }
        row = next_link(target)?;
    }
    None
}

#[cfg(target_os = "none")]
fn next_link(path: &[u8]) -> Option<u64> {
    // SAFETY: as for every path of the disk during a system call.
    unsafe { ext4_path::resolve_kernel(path, ext4_path::AT_FDCWD, false) }.ok()
}

#[cfg(not(any(test, target_os = "none")))]
fn next_link(_: &[u8]) -> Option<u64> {
    None
}
