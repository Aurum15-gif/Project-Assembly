//! Private views of the files: `mount`, `umount2` and `pivot_root`, and the paths
//! of processes that have such a view.
//!
//! Where `/proc`, `/sys` and `/dev` are is fixed for all others, and nothing here
//! looks at their paths. In a private view, the disk's walk goes on until it comes
//! to a place where something may be mounted; `crate::mounts` tells what.

use super::system_files::{self, Line, Output};
use super::{access, credentials, devices, fd_table, own_files, places::{self, Place}, plan_query::user_readable_span, proc_files};
use crate::fs::ext4_lookup::{Stop, Stops, FLAG_FOLLOW_FINAL};
use crate::fs::{ext4_entries, ext4_memory, ext4_path::{self, AT_FDCWD, PATH_MAX}};
use crate::mm::user_memory::FileSet;
use crate::mounts::{self, Mount, Table};
use crate::namespaces::{self, CAP_SYS_ADMIN};
use crate::storage::{kernel_user_cwd_node, kernel_user_root_node};

const EPERM: i64 = -1;
const ENOENT: i64 = -2;
const EBADF: i64 = -9;
const EFAULT: i64 = -14;
const ENODEV: i64 = -19;
const ENOTDIR: i64 = -20;
const EINVAL: i64 = -22;
const EROFS: i64 = -30;
const WRITE: u32 = 2;

/// The directory `/dev` with the devices, which hides that of the disk but for the
/// names that only the disk has.
const DEVICES: Place = Place::Devices(devices::ROOT);

/// The last path that was looked up. A system call looks for the same path among
/// the devices, in `/proc` and on the disk.
#[derive(Clone, Copy)]
struct Last {
    is_known: bool,
    dirfd: i32,
    flags: u32,
    path: u64,
    found: Result<Found, i64>,
}

struct Views {
    table: Table,
    /// The rows of the disk on which something is mounted.
    covered: FileSet,
    /// The rows of the disk that are the beginning of a mount.
    starts: FileSet,
    /// The row of `/dev` on the disk while there are mounts, or zero.
    devices: u64,
}

static mut VIEWS: Views =
    Views { table: Table::NEW, covered: FileSet::EMPTY, starts: FileSet::EMPTY, devices: 0 };
static mut LAST: Last = Last {
    is_known: false, dirfd: 0, flags: 0, path: 0, found: Ok(Found { mount: None, place: Place::TOP }),
};

fn views() -> &'static mut Views {
    // SAFETY: system calls run one at a time, and no caller keeps this while it
    // calls something that changes the views.
    unsafe { &mut *address!(VIEWS, *mut Views) }
}

/// Forget the last path, as it may lead elsewhere from now on.
pub fn forget_path() {
    // SAFETY: as above.
    unsafe { (*address!(LAST, *mut Last)).is_known = false };
}

/// Forget all views before the first program starts.
pub fn reset() {
    forget_path();
    let views = views();
    views.table.keep_views(|_| false);
    views.covered = FileSet::EMPTY;
    views.starts = FileSet::EMPTY;
    views.devices = 0;
}

/// The view of the running process. Zero is the one that needs no mounts.
fn own() -> u32 {
    namespaces::own().mounts.number
}

pub fn is_private() -> bool {
    own() != 0
}

/// A place, and the mount through which it is seen. It has none if it is outside of
/// all, such as a directory that was open when its mount was taken away.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Found {
    mount: Option<Mount>,
    place: Place,
}

fn row(place: Place) -> Option<u64> {
    match place {
        Place::Disk(row) => Some(row),
        _ => None,
    }
}

/// The form in which mounts have a place. The first `/dev` is that with the devices.
fn whole(place: Place) -> Place {
    match place {
        Place::Disk(0) => Place::Disk(ext4_path::top()),
        Place::Disk(row) if row == views().devices => DEVICES,
        place => place,
    }
}

/// The form in which the rest of the kernel has it: the disk's `/dev` shows both.
fn plain(place: Place) -> Place {
    match place {
        DEVICES if views().devices != 0 => Place::Disk(views().devices),
        Place::Disk(row) if row == ext4_path::top() => Place::TOP,
        place => place,
    }
}

/// The directory above, unless this is the highest one.
fn up(place: Place) -> Option<Place> {
    match place {
        Place::Disk(row) => ext4_path::parent(row).map(|row| whole(Place::Disk(row))),
        DEVICES => ext4_path::parent(views().devices).map(Place::Disk),
        Place::System(row) => system_files::above(row).map(Place::System),
        Place::Devices(number) => devices::above(number).map(Place::Devices),
    }
}

fn is_inside(mut place: Place, top: Place) -> bool {
    loop {
        if place == top {
            return true;
        }
        match up(place) {
            Some(above) => place = above,
            None => return false,
        }
    }
}

/// A place as a process sees it that did not come there by a path.
fn see(place: Place) -> Found {
    let place = whole(place);
    let views = views();
    let mut at = place;
    loop {
        if row(at).is_none_or(|row| ext4_path::is_in(&views.starts, row)) {
            if let Some(mount) = views.table.starting(own(), at) {
                return Found { mount: Some(mount), place };
            }
        }
        match up(at) {
            Some(above) => at = above,
            None => return Found { mount: None, place },
        }
    }
}

/// The same for the file of a descriptor, which knows its mount.
fn see_opened(state: u32) -> Result<Found, i64> {
    let place = Place::of_target(own_files::open_file(state)?)?;
    let mount = views().table.find(access::mount_from_state(state)).filter(|mount| mount.is_of(own()));
    let place = whole(place);
    Ok(match mount.filter(|mount| is_inside(place, mount.root)) {
        Some(mount) => Found { mount: Some(mount), place },
        None => see(place),
    })
}

/// What a link in `/proc` to an open file or directory leads to.
fn see_behind(link: usize) -> Result<Found, i64> {
    let place = Place::of_target(proc_files::link_target(link)?)?;
    proc_files::opened_state(link).map_or_else(|| Ok(see(place)), see_opened)
}

/// The number of the mount of what was just looked up for a descriptor. It is zero if
/// that is not known, or if this is not that row of the disk.
pub fn last_mount(row: Option<u64>) -> u32 {
    if !is_private() {
        return 0;
    }
    // SAFETY: as for `views`.
    let last = unsafe { *address!(LAST, *const Last) };
    let found = match last.found {
        Ok(Found { place: Place::System(link), .. }) if last.is_known && system_files::is_opened(link) => see_behind(link),
        found => found,
    };
    let is_it = |found: &Found| {
        last.is_known && row.is_none_or(|row| whole(found.place) == whole(Place::Disk(row)))
    };
    found.ok().filter(is_it).and_then(|found| found.mount).map_or(0, |mount| mount.number)
}

fn own_root() -> Found {
    see(places::root())
}

/// What is mounted on a place, or the place itself.
fn cross(mut at: Found) -> Found {
    while let Some(next) = at.mount.and_then(|mount| views().table.covering(mount.number, at.place)) {
        at = Found { mount: Some(next), place: next.root };
    }
    at
}

/// The place that a mount covers.
fn below(mount: Option<Mount>) -> Option<Found> {
    let mount = mount.filter(|mount| mount.above != 0)?;
    Some(Found { mount: views().table.find(mount.above), place: mount.covered })
}

/// `..`
fn above(mut at: Found) -> Found {
    let root = own_root();
    loop {
        if at.place == root.place && at.mount == root.mount {
            return at;
        }
        if at.mount.is_some_and(|mount| mount.root == at.place) {
            match below(at.mount) {
                Some(next) => at = next,
                None => return at,
            }
        } else {
            return up(at.place).map_or(at, |place| cross(Found { place, ..at }));
        }
    }
}

fn is_directory(place: Place) -> bool {
    match place {
        Place::Disk(row) => ext4_path::is_directory(row),
        Place::System(row) => system_files::is_directory(row),
        Place::Devices(number) => devices::numbered(number).is_some_and(|node| node.is_directory()),
    }
}

/// The rest of a path from a byte on.
fn rest(path: &[u8; PATH_MAX], begin: usize) -> &[u8] {
    path.get(begin..).and_then(|path| path.split(|&byte| byte == 0).next()).unwrap_or(&[])
}

/// Follow a path that ends with a NUL. Changes it.
fn walk(path: &mut [u8; PATH_MAX], dirfd: i32, flags: u32) -> Result<Found, i64> {
    let mut at = match path.first() {
        Some(b'/') => own_root(),
        _ => start(dirfd)?,
    };
    let mut begin = 0;
    let mut stops = Stops { covered: &views().covered, tops: [0; 2], links: 0, reason: Stop::End, rest: 0 };
    loop {
        let text = rest(path, begin);
        let slashes = text.iter().take_while(|&&byte| byte == b'/').count();
        let text = text.get(slashes..).unwrap_or(&[]);
        if text.is_empty() {
            return if slashes == 0 || is_directory(at.place) { Ok(at) } else { Err(ENOTDIR) };
        }
        if !is_directory(at.place) {
            return Err(ENOTDIR);
        }
        begin += slashes;
        let part = text.split(|&byte| byte == b'/').next().unwrap_or(&[]);
        let is_last = part.len() == text.len();
        let on_disk = match at.place {
            Place::Disk(row) => Some(row),
            _ if matches!(part, b"." | b"..") => {
                begin += part.len();
                if part == b".." {
                    at = above(at);
                }
                continue;
            }
            Place::System(row) => {
                begin += part.len();
                let child = system_files::step(row, part, !is_last || flags & FLAG_FOLLOW_FINAL != 0)?;
                at = if system_files::is_opened(child) && !is_last {
                    see_behind(child)?
                } else {
                    cross(Found { place: Place::System(child), ..at })
                };
                continue;
            }
            Place::Devices(number) => match devices::step(number, part) {
                Some(child) => {
                    begin += part.len();
                    at = cross(Found { place: Place::Devices(child), ..at });
                    continue;
                }
                None => Some(views().devices).filter(|&row| at.place == DEVICES && row != 0),
            },
        };
        let from = on_disk.ok_or(ENOENT)?;
        let root = own_root();
        let first = match at.mount.map(|mount| mount.root) {
            Some(DEVICES) => views().devices,
            Some(Place::Disk(row)) => row,
            _ => 0,
        };
        stops.tops = [first, if root.mount == at.mount { row(root.place).unwrap_or(0) } else { 0 }];
        // SAFETY: system calls run one at a time with their process's page tables, and
        // `begin` is inside of the path.
        let found = unsafe { ext4_path::walk_disk(path, begin, from, flags, &mut stops) }?;
        begin = 0;
        at.place = Place::Disk(found);
        match stops.reason {
            Stop::End => return Ok(Found { place: whole(at.place), ..at }),
            Stop::Covered => at = cross(Found { place: whole(at.place), ..at }),
            Stop::Absolute => at = own_root(),
            Stop::Top => {
                at = above(Found { place: whole(at.place), ..at });
                begin = 2;
            }
        }
    }
}

/// Where a relative path starts.
fn start(dirfd: i32) -> Result<Found, i64> {
    if dirfd == AT_FDCWD {
        return Ok(see(places::current()));
    }
    if let Some(place) = places::made_up(dirfd) {
        return Ok(see(place));
    }
    ext4_path::directory_node(dirfd as u32)?;
    see_opened(fd_table::kernel_user_fd_state_impl(u64::from(dirfd as u32)))
}

/// The row of the disk that a path in kernel memory leads to in a private view.
pub fn follow(path: &mut [u8; PATH_MAX], dirfd: i32, flags: u32) -> Result<u64, i64> {
    match walk(path, dirfd, flags)?.place {
        Place::Disk(row) => Ok(row),
        DEVICES if views().devices != 0 => Ok(views().devices),
        _ => Err(ENOENT),
    }
}

fn find(dirfd: i32, address: u64, flags: u32) -> Result<Found, i64> {
    // SAFETY: as for `views`.
    let last = unsafe { &mut *address!(LAST, *mut Last) };
    if last.is_known && (last.dirfd, last.path, last.flags) == (dirfd, address, flags) {
        return last.found;
    }
    // SAFETY: only this system call uses the kernel's buffer for paths now.
    let found = unsafe { ext4_path::copy_path(address) }.and_then(|path| walk(path, dirfd, flags));
    *last = Last { is_known: true, dirfd, flags, path: address, found };
    found
}

/// The file or directory that a path names for a change of the mounts. A path through
/// `/proc/self/fd` can end with a descriptor, which then stands for its file.
fn find_file(dirfd: i32, address: u64, flags: u32) -> Result<Found, i64> {
    let found = find(dirfd, address, flags)?;
    match found.place {
        Place::System(row) if flags & FLAG_FOLLOW_FINAL != 0 && system_files::is_opened(row) => {
            see_behind(row)
        }
        _ => Ok(found),
    }
}

/// What a path of the caller leads to in its private view.
pub fn lookup(dirfd: i32, address: u64, flags: u32) -> Result<Place, i64> {
    find(dirfd, address, flags).map(|found| plain(found.place))
}

/// Whether the caller may not change this row, because of a mount. Sockets and pipes
/// have nothing to change.
pub fn refuses(row: u64, requested: u32) -> Option<i64> {
    if requested & WRITE == 0 || !is_private() || ext4_path::has_no_contents(row) {
        return None;
    }
    see(Place::Disk(row)).mount.filter(|mount| mount.flags & mounts::READ_ONLY != 0).map(|_| EROFS)
}

/// Whether the caller has something mounted on this row.
pub fn is_covered(row: u64) -> bool {
    is_private() && ext4_path::is_in(&views().covered, row) && {
        let place = whole(Place::Disk(row));
        views().table.of(own()).any(|mount| mount.above != 0 && mount.covered == place)
    }
}

/// The places that mounts need, as words like those for working directories.
pub fn held() -> impl Iterator<Item = u64> {
    let views = views();
    views.table.all().iter().flat_map(|mount| [mount.covered.word(), mount.root.word()]).chain([views.devices])
}

/// Bring everything up to date after a change of the mounts.
fn changed() {
    forget_path();
    let views = views();
    views.covered = FileSet::EMPTY;
    views.starts = FileSet::EMPTY;
    if views.table.all().is_empty() {
        views.devices = 0;
    }
    for mount in views.table.all() {
        let covered = if mount.covered == DEVICES { views.devices } else { row(mount.covered).unwrap_or(0) };
        if mount.above != 0 {
            ext4_path::put_in(&mut views.covered, covered);
        }
        if let Some(row) = row(mount.root) {
            ext4_path::put_in(&mut views.starts, row);
        }
    }
    let is_needed = |top: u64| {
        views.table.all().iter().filter_map(|mount| row(mount.root)).any(|row| ext4_memory::top(row) == top)
    };
    // SAFETY: system calls run one at a time.
    unsafe { ext4_entries::remove_trees(is_needed) };
}

/// Forget the views without a process.
pub fn forget_unused(is_used: impl Fn(u32) -> bool) {
    let views = views();
    let before = views.table.all().len();
    views.table.keep_views(is_used);
    if views.table.all().len() != before {
        changed();
    }
}

/// Copy the caller's view to a new one.
pub fn copy(to: u32, other_users: bool, is_used: impl Fn(u32) -> bool) -> Result<(), i64> {
    let from = own();
    forget_unused(|space| space == from || is_used(space));
    let done = if from == 0 { first_mounts(to) } else { views().table.copy_view(from, to, other_users) };
    if done.is_err() {
        views().table.keep_views(|space| space != to);
    }
    changed();
    done
}

/// Give a view what processes without one have.
fn first_mounts(to: u32) -> Result<(), i64> {
    // SAFETY: only this system call uses the kernel's buffer for paths now.
    let on_disk = |path: &[u8]| unsafe { ext4_path::resolve_from_top(path) }.ok().filter(|&row| ext4_path::is_directory(row));
    let views = views();
    let disk = views.table.begin(to, Place::Disk(ext4_path::top()))?;
    let disk = views.table.find(disk).ok_or(EINVAL)?;
    if let Some(row) = on_disk(b"/dev") {
        views.devices = row;
        views.table.mount(disk, DEVICES, DEVICES, 0)?;
    }
    for (path, root) in [(&b"/sys"[..], system_files::ROOT), (b"/proc", proc_files::TOP)] {
        if let Some(row) = on_disk(path) {
            views.table.mount(disk, Place::Disk(row), Place::System(root), 0)?;
        }
    }
    Ok(())
}

/// Whether the caller sees all of its view, so that no other root can show it more.
pub fn has_whole_view() -> bool {
    let root = own_root();
    is_private() && root.mount.is_some_and(|mount| mount.above == 0 && mount.root == root.place)
}

fn may_mount() -> Result<(), i64> {
    let mounts = namespaces::own().mounts;
    let may = mounts.number != 0 && namespaces::has(&credentials::caller(), mounts.users, CAP_SYS_ADMIN);
    if may { Ok(()) } else { Err(EPERM) }
}

/// Copy a short text of the caller, such as the name of a file system.
fn read_word<const MOST: usize>(address: u64) -> Result<Line<MOST>, i64> {
    let mut line = Line::<MOST>::EMPTY;
    for address in (address..).take(MOST) {
        if user_readable_span(address) == 0 {
            return Err(EFAULT);
        }
        // SAFETY: just checked, and the caller's page tables are active.
        match unsafe { (address as *const u8).read_volatile() } {
            0 => return Ok(line),
            byte => line.push(&[byte]),
        }
    }
    Err(EINVAL)
}

/// The rights of the root of a file system in memory, as its options say.
fn tree_mode(options: &[u8]) -> Result<u32, i64> {
    let Some(mode) = options.split(|&byte| byte == b',').find_map(|option| option.strip_prefix(b"mode=")) else {
        return Ok(0o1777);
    };
    mode.iter().try_fold(0u32, |mode, &digit| match digit {
        b'0'..=b'7' if mode <= 0o777 => Ok(mode << 3 | u32::from(digit - b'0')),
        _ => Err(EINVAL),
    })
}

fn mount(source: u64, target: u64, kind: u64, flags: u64, options: u64) -> Result<(), i64> {
    const REMOUNT: u64 = 32;
    const BIND: u64 = 4096;
    const MOVE: u64 = 8192;
    const WITH_BELOW: u64 = 16384;
    /// Whether changes reach other views. They never do here.
    const SPREAD: u64 = 0xF << 17 & !(1 << 21);
    const MAGIC: u64 = 0xC0ED_0000;
    let flags = if flags & 0xFFFF_0000 == MAGIC { flags & 0xFFFF } else { flags };
    let rules = flags as u32 & mounts::RULES;
    let at = cross(find_file(AT_FDCWD, target, FLAG_FOLLOW_FINAL)?);
    may_mount()?;
    let mount = at.mount.ok_or(EINVAL)?;
    let is_start = mount.root == at.place;
    let table = &mut views().table;
    if flags & REMOUNT != 0 {
        return if is_start { table.set_rules(mount.number, rules) } else { Err(EINVAL) };
    }
    if flags & (BIND | MOVE) != 0 {
        let from = find_file(AT_FDCWD, source, FLAG_FOLLOW_FINAL)?;
        let old = from.mount.ok_or(EINVAL)?;
        if is_directory(from.place) != is_directory(at.place) {
            return Err(ENOTDIR);
        }
        return if flags & BIND != 0 {
            table.bind(old, from.place, mount, at.place, flags & WITH_BELOW != 0, is_inside)
        } else if old.root == from.place {
            table.move_to(old, mount, at.place)
        } else {
            Err(EINVAL)
        };
    }
    if flags & SPREAD != 0 {
        return if is_start { Ok(()) } else { Err(EINVAL) };
    }
    if !is_directory(at.place) {
        return Err(ENOTDIR);
    }
    let root = match read_word::<16>(kind)?.text() {
        b"proc" => Place::System(proc_files::TOP),
        b"sysfs" => Place::System(system_files::ROOT),
        b"tmpfs" => {
            let options = if options == 0 { Line::EMPTY } else { read_word::<256>(options)? };
            // SAFETY: system calls run one at a time and own the rows of the disk.
            Place::Disk(unsafe { ext4_entries::create_tree(tree_mode(options.text())?) }?)
        }
        _ => return Err(ENODEV),
    };
    table.mount(mount, at.place, root, rules).map(|_| ())
}

/// `mount`.
pub fn mount_call(source: u64, target: u64, kind: u64, flags: u64, options: u64) -> i64 {
    if !is_private() {
        return EPERM;
    }
    let done = mount(source, target, kind, flags, options);
    changed();
    done.err().unwrap_or(0)
}

/// `mount_setattr` in a private view, with flags that are valid and an argument of
/// `size` bytes that the caller may read.
pub fn set_attributes(dirfd: i32, path: u64, flags: u32, argument: u64, size: u64) -> Result<(), i64> {
    const E2BIG: i64 = -7;
    const NO_FOLLOW: u32 = 0x100;
    const EMPTY_PATH: u32 = 0x1000;
    const WITH_BELOW: u32 = 0x8000;
    /// How exactly the time of the last access is kept, which nothing here depends on.
    const ACCESS_TIME: u64 = 0x70;
    const NO_DIRECTORY_TIME: u64 = 0x80;
    const KNOWN: u64 = mounts::RULES as u64 | ACCESS_TIME | NO_DIRECTORY_TIME;
    // SAFETY: the caller's memory was checked for `size` bytes, which are at least 32.
    let [add, take, spread, _users] = unsafe { (argument as *const [u64; 4]).read_unaligned() };
    for byte in argument + 32..argument + size {
        // SAFETY: as above.
        if unsafe { (byte as *const u8).read_volatile() } != 0 {
            return Err(E2BIG);
        }
    }
    let time = (add & ACCESS_TIME, take & ACCESS_TIME);
    let is_spread = matches!(spread, 0 | 0x2_0000 | 0x4_0000 | 0x8_0000 | 0x10_0000);
    // A new time has to replace the old one as a whole.
    if (add | take) & !KNOWN != 0 || !is_spread || !matches!(time, (0, 0) | (_, ACCESS_TIME)) {
        return Err(EINVAL);
    }
    may_mount()?;
    let is_empty = user_readable_span(path) != 0 && {
        // SAFETY: just checked, and the caller's page tables are active.
        (unsafe { (path as *const u8).read_volatile() }) == 0
    };
    let at = if flags & EMPTY_PATH != 0 && is_empty {
        if dirfd == AT_FDCWD {
            see(places::current())
        } else {
            let state = u64::try_from(dirfd).map_or(0, |fd| fd_table::kernel_user_fd_state_impl(fd));
            if state == 0 {
                return Err(EBADF);
            }
            see_opened(state)?
        }
    } else {
        find_file(dirfd, path, if flags & NO_FOLLOW == 0 { FLAG_FOLLOW_FINAL } else { 0 })?
    };
    let mount = at.mount.filter(|mount| mount.root == at.place).ok_or(EINVAL)?;
    let rules = |bits: u64| bits as u32 & mounts::RULES;
    let done = views().table.change_rules(mount.number, rules(add), rules(take), flags & WITH_BELOW != 0);
    changed();
    done
}

/// `umount2`, with flags that are valid.
pub fn unmount(target: u64, flags: u64) -> Result<(), i64> {
    const DETACH: u64 = 2;
    const NO_FOLLOW: u64 = 8;
    may_mount()?;
    let at = find_file(AT_FDCWD, target, if flags & NO_FOLLOW == 0 { FLAG_FOLLOW_FINAL } else { 0 })?;
    // Of several on the same place it is the last one.
    let at = cross(at);
    let mount = at.mount.filter(|mount| mount.root == at.place).ok_or(EINVAL)?;
    let done = views().table.unmount(mount, flags & DETACH != 0);
    changed();
    done
}

/// `pivot_root`.
pub fn pivot(new: u64, put_old: u64) -> Result<(), i64> {
    may_mount()?;
    let new = find(AT_FDCWD, new, FLAG_FOLLOW_FINAL)?;
    let put_old = find(AT_FDCWD, put_old, FLAG_FOLLOW_FINAL)?;
    if !is_directory(new.place) || !is_directory(put_old.place) {
        return Err(ENOTDIR);
    }
    let old = own_root();
    let (Some(old_mount), Some(new_mount), Some(above)) = (old.mount, new.mount, put_old.mount) else {
        return Err(EINVAL);
    };
    if old_mount.root != old.place || new_mount.root != new.place {
        return Err(EINVAL);
    }
    views().table.pivot(old_mount, new_mount, above, put_old.place)?;
    changed();
    // Whoever was in the old root is in the new one now.
    let moved = |word| {
        let place = Place::from_word(word);
        if whole(place) == old.place { plain(new.place) } else { place }
    };
    for word in [address!(kernel_user_root_node, *mut u64), address!(kernel_user_cwd_node, *mut u64)] {
        // SAFETY: the running process's own words.
        places::change(word, moved(unsafe { word.read_volatile() }));
    }
    #[cfg(target_os = "none")]
    crate::process::kernel::move_viewers(|word| moved(word).word());
    Ok(())
}

/// A path that is written from its end.
struct Backwards<'a> {
    bytes: &'a mut [u8; PATH_MAX],
    start: usize,
}

impl Backwards<'_> {
    fn put(&mut self, text: &[u8]) -> Option<()> {
        let start = self.start.checked_sub(text.len())?;
        for (slot, byte) in self.bytes.get_mut(start..self.start)?.iter_mut().zip(text) {
            *slot = *byte;
        }
        self.start = start;
        Some(())
    }

    fn put_name(&mut self, place: Place) -> Option<()> {
        let mut line = Line::<256>::EMPTY;
        match place {
            DEVICES => line.push(b"dev"),
            Place::Disk(row) => {
                let mut name = [0; 255];
                let length = super::getcwd::name_of(row, &mut name)?;
                line.push(name.get(..length)?);
            }
            place => {
                let mut path = <Line>::EMPTY;
                places::push_whole(&mut path, place);
                line.push(path.text().rsplit(|&byte| byte == b'/').next()?);
            }
        }
        self.put(line.text())?;
        self.put(b"/")
    }

    /// Put the path of a place in front, and tell whether it is below the caller's
    /// root.
    fn put_path(&mut self, mut at: Found) -> Option<bool> {
        let root = own_root();
        let end = self.start;
        let is_inside = loop {
            if at == root {
                break true;
            }
            if at.mount.is_some_and(|mount| mount.root == at.place) {
                match below(at.mount) {
                    Some(next) => at = next,
                    None => break false,
                }
                continue;
            }
            let Some(next) = up(at.place) else { break false };
            self.put_name(at.place)?;
            at.place = next;
        };
        if self.start == end {
            self.put(b"/")?;
        }
        Some(is_inside)
    }
}

/// The path of a place in the caller's view, and whether it is below its root.
/// `None` if its name is gone.
pub(super) fn path_of(place: Place, bytes: &mut [u8; PATH_MAX]) -> Option<(&[u8], bool)> {
    path_to(see(place), bytes)
}

/// The path of an open file or directory.
#[cfg(target_os = "none")]
pub(super) fn path_of_opened(state: u32, bytes: &mut [u8; PATH_MAX]) -> Option<&[u8]> {
    path_to(see_opened(state).ok()?, bytes).map(|(path, _)| path)
}

fn path_to(found: Found, bytes: &mut [u8; PATH_MAX]) -> Option<(&[u8], bool)> {
    let mut path = Backwards { bytes, start: PATH_MAX };
    let is_inside = path.put_path(found)?;
    let start = path.start;
    Some((bytes.get(start..)?, is_inside))
}

/// The path of a mount's beginning in its own file system.
fn put_start<'a>(mount: &Mount, bytes: &'a mut [u8; PATH_MAX]) -> Option<&'a [u8]> {
    let mut path = Backwards { bytes, start: PATH_MAX };
    let mut place = mount.root;
    while let Some(next) = up(place).filter(|_| place != DEVICES) {
        path.put_name(place)?;
        place = next;
    }
    if path.start == PATH_MAX {
        path.put(b"/")?;
    }
    let start = path.start;
    bytes.get(start..)
}

/// `mounts` in `/proc`, or `mountinfo` with `details`.
pub(super) fn push_mounts(details: bool, output: &mut Output) {
    let mut path = [0; PATH_MAX];
    for mount in views().table.of(own()) {
        let mut line = <Line>::EMPTY;
        let (kind, source, number): (&[u8], &[u8], u64) = match mount.root {
            Place::Disk(row) if ext4_memory::top(row) != 0 => (b"tmpfs", b"tmpfs", 4),
            Place::Disk(_) => (b"ext4", b"/dev/root", 0),
            Place::Devices(_) => (b"devtmpfs", b"devtmpfs", 3),
            Place::System(row) if system_files::file_system(row) == 2 => (b"proc", b"proc", 2),
            Place::System(_) => (b"sysfs", b"sysfs", 1),
        };
        if details {
            for number in [mount.number, if mount.above == 0 { mount.number } else { mount.above }] {
                line.push_number(number.into(), 10);
                line.push(b" ");
            }
            line.push(b"0:");
            line.push_number(number, 10);
            line.push(b" ");
        }
        // The caller cannot see all of them.
        let mut way = Backwards { bytes: &mut path, start: PATH_MAX };
        if way.put_path(Found { mount: Some(*mount), place: mount.root }) != Some(true) {
            continue;
        }
        if details {
            output.push(line.text());
            line = Line::EMPTY;
            push_escaped(put_start(mount, &mut path).unwrap_or(b"/"), output);
        } else {
            line.push(source);
        }
        line.push(b" ");
        output.push(line.text());
        let mut way = Backwards { bytes: &mut path, start: PATH_MAX };
        way.put_path(Found { mount: Some(*mount), place: mount.root });
        let start = way.start;
        push_escaped(path.get(start..).unwrap_or(b"/"), output);
        line = Line::EMPTY;
        if !details {
            line.push(b" ");
            line.push(kind);
        }
        line.push(if mount.flags & mounts::READ_ONLY != 0 { b" ro" } else { b" rw" });
        for (flag, name) in [
            (mounts::NO_SET_ID, &b",nosuid"[..]), (mounts::NO_DEVICES, b",nodev"), (mounts::NO_EXECUTE, b",noexec"),
        ] {
            line.push(if mount.flags & flag != 0 { name } else { b"" });
        }
        line.push(b",relatime");
        if details {
            for part in [&b" - "[..], kind, b" ", source, b" rw\n"] {
                line.push(part);
            }
        } else {
            line.push(b" 0 0\n");
        }
        output.push(line.text());
    }
}

/// Characters that would end a path in these files have their number.
fn push_escaped(path: &[u8], output: &mut Output) {
    for byte in path {
        output.push(match byte {
            b' ' => b"\\040",
            b'\t' => b"\\011",
            b'\n' => b"\\012",
            b'\\' => b"\\134",
            byte => core::slice::from_ref(byte),
        });
    }
}
