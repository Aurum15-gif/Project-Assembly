//! Where the paths of a process begin: its working directory and its root.
//!
//! Each is a directory of the disk, or one that the kernel makes up in `/proc`,
//! `/sys` or `/dev`. A process whose root is not that of the disk finds only what
//! is below its root, so also none of those three.

use super::system_files::{self, Line};
use super::{access, devices, event_files, fd_table, own_files, proc_files};
use crate::fs::ext4_lookup::FLAG_FOLLOW_FINAL;
use crate::fs::ext4_path::{self, AT_FDCWD};
use crate::storage::{kernel_user_cwd_node, kernel_user_root_node};

const EPERM: i64 = -1;
const ENOENT: i64 = -2;
const EBADF: i64 = -9;
const ENOTDIR: i64 = -20;
const EXECUTE: u32 = 1;
const CAP_SYS_CHROOT: u32 = 18;

/// A place is kept in one word: the address of a row of the disk, or a number
/// with one of these above it, which no address has.
const KIND_SHIFT: u32 = 48;
const IN_SYSTEM: u64 = 0x4000;
const IN_DEVICES: u64 = 0x2000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Place {
    /// A row of the disk. Zero is its root directory.
    Disk(u64),
    /// A row of `/sys` or `/proc`.
    System(usize),
    /// The number of a directory of device files.
    Devices(usize),
}

impl Place {
    pub const TOP: Self = Self::Disk(0);

    pub const fn from_word(word: u64) -> Self {
        let number = (word & 0xffff_ffff) as usize;
        match word >> KIND_SHIFT {
            IN_SYSTEM => Self::System(number),
            IN_DEVICES => Self::Devices(number),
            _ => Self::Disk(word),
        }
    }

    pub const fn word(self) -> u64 {
        match self {
            Self::Disk(row) => row,
            Self::System(row) => IN_SYSTEM << KIND_SHIFT | row as u64,
            Self::Devices(number) => IN_DEVICES << KIND_SHIFT | number as u64,
        }
    }

    /// The number of the thread or process whose directory in `/proc` this is. It is
    /// not given to another one.
    pub fn thread(self) -> Option<u32> {
        match self {
            Self::System(row) => proc_files::subject(row),
            _ => None,
        }
    }

    /// The root directory of the disk has only one form.
    fn plain(self) -> Self {
        match self {
            Self::Disk(row) if row == ext4_path::top() => Self::TOP,
            place => place,
        }
    }

    /// What a link leads to that names this place.
    pub fn target(self) -> Result<own_files::Target, i64> {
        Ok(match self {
            Self::Disk(0) => own_files::Target::Disk(ext4_path::top()),
            Self::Disk(row) => own_files::Target::Disk(row),
            Self::System(row) => own_files::Target::System(row),
            Self::Devices(number) => own_files::Target::Device(devices::numbered(number).ok_or(ENOENT)?),
        })
    }

    pub(super) fn of_target(target: own_files::Target) -> Result<Self, i64> {
        Ok(match target {
            own_files::Target::Disk(row) => Self::Disk(row),
            own_files::Target::System(row) => Self::System(row),
            own_files::Target::Device(node) => Self::Devices(node.index().ok_or(ENOTDIR)?),
            own_files::Target::Unnamed(_) => return Err(ENOTDIR),
        })
    }

    /// Whether the caller may use this as a directory to start from.
    fn may_enter(self) -> Result<(), i64> {
        let denied = match self.target()? {
            // SAFETY: the row was found during this system call, or a process
            // or descriptor holds it.
            own_files::Target::Disk(row) => return unsafe { ext4_path::may_enter(row) },
            own_files::Target::System(row) if system_files::is_directory(row) => {
                system_files::permission(row, EXECUTE)
            }
            own_files::Target::Device(node) if node.is_directory() => node.permission(EXECUTE),
            _ => ENOTDIR,
        };
        if denied == 0 { Ok(()) } else { Err(denied) }
    }
}

/// The working directory.
pub fn current() -> Place {
    // SAFETY: the running process's own word.
    Place::from_word(unsafe { address!(kernel_user_cwd_node, *const u64).read_volatile() })
}

/// Where absolute paths start.
pub fn root() -> Place {
    // SAFETY: the running process's own word.
    Place::from_word(unsafe { address!(kernel_user_root_node, *const u64).read_volatile() })
}

/// The directory where paths relative to this descriptor start. `None` if it is
/// closed or on the disk.
pub fn made_up(dirfd: i32) -> Option<Place> {
    if dirfd == AT_FDCWD {
        return Some(current()).filter(|place| !matches!(place, Place::Disk(_)));
    }
    let state = u64::try_from(dirfd).map_or(0, |fd| fd_table::kernel_user_fd_state_impl(fd));
    if let Some((row, _)) = event_files::system_file(state) {
        return Some(Place::System(row));
    }
    devices::of_descriptor(state).filter(|node| node.is_directory())?.index().map(Place::Devices)
}

/// Whether paths relative to this descriptor start at the disk's root.
pub fn is_top(dirfd: i32) -> bool {
    if dirfd == AT_FDCWD {
        return current().plain() == Place::TOP;
    }
    access::row_from_fd(dirfd as u32).is_ok_and(|row| Place::Disk(row).plain() == Place::TOP)
}

/// For a path that starts in a directory which is not on the disk: the row of the
/// disk to which its first parts lead, and the length of those.
pub fn way_out(place: Place, path: &[u8]) -> Result<(u64, usize), i64> {
    let found = match place {
        Place::Disk(row) => Some((row, 0)),
        Place::System(row) if !system_files::is_directory(row) => return Err(ENOTDIR),
        Place::System(row) => system_files::way_out(row, path).map(|length| (0, length)),
        Place::Devices(number) => devices::way_out(number, path),
    };
    let (row, length) = found.ok_or(ENOENT)?;
    Ok((if row == 0 { ext4_path::top() } else { row }, length))
}

/// The directory that a path of the caller names.
fn find(path: u64) -> Result<Place, i64> {
    if let Some(found) = own_files::lookup(AT_FDCWD, path) {
        return Place::of_target(found?);
    }
    if let Some(node) = devices::lookup(AT_FDCWD, path) {
        return node.index().map(Place::Devices).ok_or(ENOTDIR);
    }
    if let Some(found) = system_files::lookup(AT_FDCWD, path, true) {
        return found.map(Place::System);
    }
    // SAFETY: system calls run one at a time with their process's descriptors
    // and mount, and the whole path is checked before it is used.
    match unsafe { ext4_path::resolve(path, AT_FDCWD, FLAG_FOLLOW_FINAL) } {
        Err(ENOENT) => own_files::behind_link(AT_FDCWD, path).unwrap_or(Err(ENOENT)).and_then(Place::of_target),
        found => found.map(Place::Disk),
    }
}

pub(super) fn change(word: *mut u64, place: Place) {
    // SAFETY: both callers name one of the running process's own words.
    unsafe { word.write_volatile(place.word()) };
    #[cfg(target_os = "none")]
    crate::process::kernel::tell_sharers();
}

fn result(done: Result<(), i64>) -> i64 {
    done.err().unwrap_or(0)
}

pub fn chdir(path: u64) -> i64 {
    result(find(path).and_then(|place| {
        place.may_enter()?;
        change(address!(kernel_user_cwd_node, *mut u64), place);
        Ok(())
    }))
}

/// The special numbers of other calls for the working directory mean nothing here.
pub fn fchdir(fd: u64) -> i64 {
    let state = fd_table::kernel_user_fd_state_impl(u64::from(fd as u32));
    if state == 0 {
        return EBADF;
    }
    let place = match made_up(fd as i32).filter(|_| fd as i32 >= 0) {
        Some(place) => Ok(place),
        None => ext4_path::directory_node(fd as u32).map(Place::Disk),
    };
    result(place.and_then(|place| {
        place.may_enter()?;
        change(address!(kernel_user_cwd_node, *mut u64), place);
        Ok(())
    }))
}

/// Make a directory the root of the caller. As on Linux, the working directory
/// stays, even if it is outside.
pub fn chroot(path: u64) -> i64 {
    result(find(path).and_then(|place| {
        place.may_enter()?;
        if super::credentials::own_effective_capabilities() & 1 << CAP_SYS_CHROOT == 0 {
            return Err(EPERM);
        }
        change(address!(kernel_user_root_node, *mut u64), place.plain());
        Ok(())
    }))
}

/// Add the absolute path of a place that is not on the disk.
pub(super) fn push_whole(line: &mut Line, place: Place) {
    match place {
        Place::Disk(_) => {}
        Place::System(row) => system_files::push_path(line, row),
        Place::Devices(number) => {
            line.push(b"/dev");
            if let Some(node) = devices::numbered(number).filter(|node| !node.path().is_empty()) {
                line.push(b"/");
                line.push(node.path());
            }
        }
    }
}

/// Add the path from the caller's root to a place that is not on the disk, or the
/// whole path if it is outside. Returns whether it is inside.
pub(super) fn push(line: &mut Line, place: Place) -> bool {
    if super::view::is_private() {
        let mut path = [0; ext4_path::PATH_MAX];
        let Some((path, is_inside)) = super::view::path_of(place, &mut path) else { return false };
        line.push(path);
        return is_inside;
    }
    let root = root();
    let mut whole = <Line>::EMPTY;
    push_whole(&mut whole, place);
    if root == Place::TOP {
        line.push(whole.text());
        return true;
    }
    let mut above = <Line>::EMPTY;
    push_whole(&mut above, root);
    let inside = Some(above.text()).filter(|above| !above.is_empty())
        .and_then(|above| whole.text().strip_prefix(above));
    match inside {
        Some([]) => line.push(b"/"),
        Some(rest @ [b'/', ..]) => line.push(rest),
        _ => {
            line.push(whole.text());
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_place_fits_into_a_word() {
        for place in [
            Place::TOP, Place::Disk(0xffff_ffff_8012_3440), Place::Disk(0x7f12_3456_7890), Place::System(0),
            Place::System(1 << 31 | 5), Place::Devices(17),
        ] {
            assert_eq!(Place::from_word(place.word()), place);
        }
    }
}
