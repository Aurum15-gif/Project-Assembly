//! The paths `/proc/self/fd/N`, which lead to an open file. Programs use them
//! where a call takes only a path. The rest of `/proc` does not exist yet.
//!
//! Also links on the disk that lead to files which are not on it.

#[cfg(not(test))]
use super::{devices, event_files, ext4_path, fd_table, plan_query::kernel_user_range_readable, system_files};

#[cfg(not(test))]
extern "sysv64" {
    fn ext4_user_symlink_target(row: u64) -> u64;
}

const PREFIX: &[u8; 14] = b"/proc/self/fd/";

/// What such a path leads to.
#[cfg(not(test))]
pub enum Target {
    Device(&'static devices::Node),
    /// A row of `/sys`.
    System(usize),
    /// A row of the disk.
    Disk(u64),
}

/// The number at the end of such a path. `byte` gets the bytes of the path one
/// after another; nearly every other path ends this at its second one.
fn descriptor(mut byte: impl FnMut(u64) -> Option<u8>) -> Option<u32> {
    let mut place = 0;
    for &wanted in PREFIX {
        if byte(place)? != wanted {
            return None;
        }
        place += 1;
    }
    let mut number = None;
    loop {
        match byte(place)? {
            0 => return number,
            digit @ b'0'..=b'9' => {
                let digit = u32::from(digit - b'0');
                number = Some(number.unwrap_or(0u32).checked_mul(10)?.checked_add(digit)?);
            }
            _ => return None,
        }
        place += 1;
    }
}

/// `None` for every other path.
#[cfg(not(test))]
pub fn lookup(path: u64) -> Option<Result<Target, i64>> {
    let fd = descriptor(|place| {
        let address = path.checked_add(place)?;
        if kernel_user_range_readable(address, 1) == 0 {
            return None;
        }
        // SAFETY: this byte was just checked, and system calls run one at a time.
        Some(unsafe { (address as *const u8).read_volatile() })
    })?;
    Some(open_file(fd))
}

/// What a descriptor of the caller stands for.
#[cfg(not(test))]
fn open_file(fd: u32) -> Result<Target, i64> {
    const ENOENT: i64 = -2;
    const ENXIO: i64 = -6;
    let state = fd_table::kernel_user_fd_state_impl(u64::from(fd));
    if state == 0 {
        return Err(ENOENT);
    }
    if let Some((row, _)) = event_files::system_file(state) {
        return Ok(Target::System(row));
    }
    if let Some(node) = devices::of_descriptor(state) {
        return Ok(Target::Device(node));
    }
    // SAFETY: the descriptor is open and pins its row during this call.
    match unsafe { ext4_path::metadata_target(fd as i32, 0, false, false) } {
        Ok(Some(row)) => Ok(Target::Disk(row)),
        Ok(None) => Err(ENXIO),
        Err(error) => Err(error),
    }
}

/// For a path that the disk could not follow to its end: what it leads to if its
/// last part is a link on the disk to a file in `/dev`, `/sys`, `/proc/net` or
/// `/proc/self/fd`. The link has to hold an absolute path.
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
        if let Some(fd) = descriptor(|place| text.get(place as usize).copied()) {
            return Some(open_file(fd));
        }
        if let Some(node) = devices::named(target) {
            return Some(Ok(Target::Device(node)));
        }
        if let Some(found) = system_files::named(target) {
            return Some(found.map(Target::System));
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

#[cfg(test)]
mod tests {
    use super::descriptor;

    #[test]
    fn only_the_files_of_the_caller_are_found() {
        let find = |path: &[u8]| descriptor(|place| path.get(place as usize).copied());
        assert_eq!(find(b"/proc/self/fd/0\0"), Some(0));
        assert_eq!(find(b"/proc/self/fd/1023\0"), Some(1023));
        for path in [
            &b"/proc/self/fd/\0"[..], b"/proc/self/fd/3/\0", b"/proc/self/fd\0", b"/proc/self/fd/3",
            b"/proc/self/fd/4294967296\0", b"/proc/1/fd/3\0", b"proc/self/fd/3\0", b"\0", b"",
        ] {
            assert_eq!(find(path), None);
        }
    }
}
