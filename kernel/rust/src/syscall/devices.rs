//! The device files that exist without a file system: `/dev/console` and friends.
//!
//! These names come before files of the same name on the mounted disk. A path is
//! recognized when it is absolute, or relative to an open directory of devices.
//! `/dev` itself is the disk's directory, if there is one.

use super::fd_table::{FD_CONSOLE, FD_DEVICE};
use super::fd_table;
use super::{event_files, input::DEVICES, places::{self, Place}, screen};
use super::ext4_permissions;
use crate::fs::ext4_lookup::FLAG_FOLLOW_FINAL;

const ENOSPC: i64 = -28;
const EACCES: i64 = -13;
const NAME_BYTES: usize = 14;
/// The longest spelling of a path that is recognized, with its NUL.
const LONGEST: usize = 64;
const S_IFCHR: u32 = 0o020000;
const S_IFBLK: u32 = 0o060000;
const S_IFDIR: u32 = 0o040000;
/// Inode numbers of the device files, which no small disk has.
const FIRST_INODE: u32 = 0xFFFF_0000;
const EXECUTE: u32 = 1;

/// One device file. `state` is what a descriptor for it holds.
#[derive(Debug, PartialEq, Eq)]
pub struct Node {
    /// Padded with NULs. A pointer here would need an absolute relocation.
    name: [u8; NAME_BYTES],
    pub state: u32,
    major: u32,
    minor: u32,
    permissions: u32,
}

const NULL: u32 = 0;
const ZERO: u32 = 1;
const FULL: u32 = 2;

const TERMINAL: u32 = FD_CONSOLE as u32;

/// Keyboards and mice, with their number.
const INPUT: u32 = fd_table::FD_EVENT_FILE;

/// The first directory; the others follow. No device has these states.
const DIRECTORY: u32 = screen::NODE + 1;
const DIRECTORIES: u32 = 4;
/// The number of `/dev` itself.
pub const ROOT: usize = 9 + DEVICES;

/// The sound card, and the two ways of its sound.
pub const SOUND_CARD: u32 = DIRECTORY + DIRECTORIES;
pub const SPEAKER: u32 = SOUND_CARD + 1;
pub const MICROPHONE: u32 = SOUND_CARD + 2;
/// The graphics card, for programs that let it draw.
pub const RENDER: u32 = MICROPHONE + 1;
/// The driver of an NVIDIA card, and the card itself.
pub const DRIVER: u32 = RENDER + 1;
pub const DRIVER_CARD: u32 = DRIVER + 1;
pub const DRIVER_SCREENS: u32 = DRIVER_CARD + 1;
/// The computer's own disk, for a system that runs from memory.
const DISK: u32 = DRIVER_SCREENS + 1;

const fn directory(short: &[u8], number: u32) -> Node {
    Node { name: name(short), state: DIRECTORY + number, major: 0, minor: 0, permissions: 0o755 }
}

/// Pad a name with NULs.
const fn name(short: &[u8]) -> [u8; NAME_BYTES] {
    let mut padded = [0; NAME_BYTES];
    let mut index = 0;
    while index < short.len() {
        padded[index] = short[index];
        index += 1;
    }
    padded
}

const fn input(number: u32) -> Node {
    let mut name = name(b"input/event0");
    name[b"input/event".len()] += number as u8;
    Node { name, state: INPUT | number, major: 13, minor: 64 + number, permissions: 0o660 }
}

const COUNT: usize = 21 + DEVICES;

/// The first `FD_DEVICE` rows are in the order of their descriptor index.
static NODES: [Node; COUNT] = [
    Node { name: name(b"null"), state: FD_DEVICE | NULL, major: 1, minor: 3, permissions: 0o666 },
    Node { name: name(b"zero"), state: FD_DEVICE | ZERO, major: 1, minor: 5, permissions: 0o666 },
    Node { name: name(b"full"), state: FD_DEVICE | FULL, major: 1, minor: 7, permissions: 0o666 },
    Node { name: name(b"random"), state: FD_DEVICE | 3, major: 1, minor: 8, permissions: 0o666 },
    Node { name: name(b"urandom"), state: FD_DEVICE | 4, major: 1, minor: 9, permissions: 0o666 },
    // The serial port is the only terminal, so it backs all three names.
    Node { name: name(b"ttyS0"), state: TERMINAL, major: 4, minor: 64, permissions: 0o620 },
    Node { name: name(b"tty"), state: TERMINAL, major: 5, minor: 0, permissions: 0o666 },
    Node { name: name(b"console"), state: TERMINAL, major: 5, minor: 1, permissions: 0o600 },
    input(0), input(1), input(2), input(3), input(4), input(5), input(6), input(7),
    Node { name: name(b"dri/card0"), state: screen::NODE, major: 226, minor: 0, permissions: 0o660 },
    directory(b"", 0), directory(b"input", 1), directory(b"dri", 2), directory(b"snd", 3),
    Node { name: name(b"snd/controlC0"), state: SOUND_CARD, major: 116, minor: 0, permissions: 0o660 },
    Node { name: name(b"snd/pcmC0D0p"), state: SPEAKER, major: 116, minor: 16, permissions: 0o660 },
    Node { name: name(b"snd/pcmC0D0c"), state: MICROPHONE, major: 116, minor: 24, permissions: 0o660 },
    Node { name: name(b"dri/renderD128"), state: RENDER, major: 226, minor: 128, permissions: 0o660 },
    Node { name: name(b"nvidiactl"), state: DRIVER, major: 195, minor: 255, permissions: 0o660 },
    Node { name: name(b"nvidia0"), state: DRIVER_CARD, major: 195, minor: 0, permissions: 0o660 },
    Node { name: name(b"nvidia-modeset"), state: DRIVER_SCREENS, major: 195, minor: 254, permissions: 0o660 },
    Node { name: name(b"nvme0n1"), state: DISK, major: 259, minor: 0, permissions: 0o660 },
];

fn nodes() -> &'static [Node; COUNT] {
    // SAFETY: nothing changes this table.
    unsafe { &*address!(NODES, *const [Node; COUNT]) }
}

/// Who owns a device file, and its permission bits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Attributes {
    pub uid: u32,
    pub gid: u32,
    pub permissions: u32,
}

/// Changes made since the start; the files themselves are not on the disk.
static mut CHANGED: [Option<Attributes>; COUNT] = [None; COUNT];

impl Node {
    /// The number of this file, as for `numbered`.
    pub fn index(&self) -> Option<usize> {
        nodes().iter().position(|node| node == self)
    }

    fn changed(&self) -> Option<&'static mut Option<Attributes>> {
        let index = self.index()?;
        let table = address!(CHANGED, *mut [Option<Attributes>; COUNT]);
        // SAFETY: system calls run one at a time, and each use of the entry
        // ends before the next one starts.
        unsafe { (*table).get_mut(index) }
    }

    /// `/dev/tty`: the terminal that controls the caller, whichever it is.
    pub fn is_own_terminal(&self) -> bool {
        self.major == 5 && self.minor == 0
    }

    pub fn is_console(&self) -> bool {
        self.major == 5 && self.minor == 1
    }

    pub const fn is_screen(&self) -> bool {
        self.state == screen::NODE
    }

    pub const fn is_render(&self) -> bool {
        self.state == RENDER
    }

    /// The number that the graphics card's driver knows it by.
    pub const fn driver(&self) -> Option<u32> {
        if matches!(self.state, DRIVER | DRIVER_CARD | DRIVER_SCREENS) { Some(self.minor) } else { None }
    }

    /// The number of a keyboard or mouse.
    pub const fn input(&self) -> Option<usize> {
        let number = (self.state & !INPUT) as usize;
        if self.state & INPUT != 0 && number < DEVICES { Some(number) } else { None }
    }

    pub const fn is_disk(&self) -> bool {
        self.state == DISK
    }

    /// Whether it belongs to the sound card.
    pub const fn is_sound(&self) -> bool {
        matches!(self.state, SOUND_CARD | SPEAKER | MICROPHONE)
    }

    pub const fn is_directory(&self) -> bool {
        self.state >= DIRECTORY && self.state < DIRECTORY + DIRECTORIES
    }

    pub fn inode(&self) -> u32 {
        FIRST_INODE + self.index().unwrap_or(0) as u32
    }

    /// The name beneath `/dev`, which is empty for `/dev` itself.
    pub(super) fn path(&self) -> &[u8] {
        self.name.split(|&byte| byte == 0).next().unwrap_or(&[])
    }

    /// The name in this directory of a device or directory, if it is there.
    fn child<'a>(&self, node: &'a Node) -> Option<&'a [u8]> {
        let path = node.path();
        let name = match self.path() {
            b"" => path,
            own => path.strip_prefix(own)?.strip_prefix(b"/")?,
        };
        (!name.is_empty() && !has(name, b'/')).then_some(name)
    }

    /// Whether the computer has this device.
    fn is_there(&self) -> bool {
        self.input().is_none_or(|device| event_files::is_keyboard(device).is_some())
            && (!self.is_screen() || event_files::has_screen())
            && (!self.is_render() || event_files::has_render())
            && self.driver().is_none_or(event_files::has_driver)
            && (!self.is_disk() || super::disk_device::is_there())
            && (!self.is_sound() || event_files::has_sound(event_files::way(self.state)))
    }

    /// The entry of a directory at this position, with its name.
    pub fn entry(&'static self, position: usize) -> Option<Entry> {
        match position {
            0 => Some(Entry::Here(self, b".")),
            1 => Some(Entry::Here(root()?, b"..")),
            _ => {
                let node = nodes().get(position - 2)?;
                let name = self.child(node).filter(|_| node.is_there());
                Some(name.map_or(Entry::Skip, |name| Entry::Here(node, name)))
            }
        }
    }

    pub fn attributes(&self) -> Attributes {
        self.changed().and_then(|changed| *changed)
            .unwrap_or(Attributes { uid: 0, gid: 0, permissions: self.permissions })
    }

    pub fn mode(&self) -> u32 {
        (if self.is_directory() { S_IFDIR } else if self.is_disk() { S_IFBLK } else { S_IFCHR }) | self.attributes().permissions
    }

    /// The device number as `stat` reports it.
    pub const fn number(&self) -> u64 {
        ((self.major << 8) | self.minor) as u64
    }

    /// `chmod` and `chown`.
    pub(crate) fn change(&self, change: ext4_permissions::AttributeChange) -> Result<(), i64> {
        use ext4_permissions::AttributeChange::{Mode, Owner};
        const EPERM: i64 = -1;
        const CAP_CHOWN: u64 = 1;
        let old = self.attributes();
        let mut new = old;
        let allowed = match change {
            Mode(mode) => {
                new.permissions = mode & 0o7777;
                ext4_permissions::owner_or_fowner(new.uid)
            }
            Owner(uid, gid) => {
                if uid != u32::MAX {
                    new.uid = uid;
                }
                if gid != u32::MAX {
                    new.gid = gid;
                }
                new == old || ext4_permissions::capabilities_over(old.uid, old.gid) & CAP_CHOWN != 0
            }
        };
        if !allowed {
            return Err(EPERM);
        }
        if let Some(changed) = self.changed() {
            *changed = Some(new);
        }
        super::inotify::about_device(self);
        Ok(())
    }

    /// Check an access request of the calling process.
    pub fn permission(&self, requested: u32) -> i64 {
        let Attributes { uid, gid, .. } = self.attributes();
        let member = ext4_permissions::in_group(gid).unwrap_or(false);
        let privileged = ext4_permissions::capabilities_over(uid, gid) & 1 << ext4_permissions::LINUX_CAP_DAC_OVERRIDE != 0;
        self.check(requested, ext4_permissions::filesystem_ids().0 == uid, member, privileged)
    }

    fn check(&self, requested: u32, owner: bool, member: bool, privileged: bool) -> i64 {
        let permissions = self.attributes().permissions;
        let granted = permissions >> if owner { 6 } else if member { 3 } else { 0 };
        let denied = if privileged {
            requested & EXECUTE != 0 && permissions & 0o111 == 0
        } else {
            granted & requested != requested
        };
        if denied { EACCES } else { 0 }
    }
}

/// What a position in a directory holds.
pub enum Entry {
    /// Nothing that the directory shows.
    Skip,
    Here(&'static Node, &'static [u8]),
}

/// `/dev` itself.
pub fn root() -> Option<&'static Node> {
    nodes().iter().find(|node| node.state == DIRECTORY)
}

/// Whether this byte is in a name. `contains` would call a function of the
/// core library with a relocation that the kernel image cannot have.
fn has(name: &[u8], wanted: u8) -> bool {
    name.iter().any(|&byte| byte == wanted)
}

pub fn numbered(number: usize) -> Option<&'static Node> {
    nodes().get(number)
}

/// What has this name in a directory, for `view`.
pub fn step(directory: usize, name: &[u8]) -> Option<usize> {
    let directory = numbered(directory)?;
    nodes().iter().position(|node| directory.child(node) == Some(name) && node.is_there())
}

/// The directory that a device or directory is in, unless it is `/dev`.
pub fn above(number: usize) -> Option<usize> {
    let node = numbered(number)?;
    nodes().iter().position(|directory| directory.is_directory() && directory.child(node).is_some())
}

/// The device or directory that a path names, relative to `base`. An absolute path
/// has a base only if that is the root, which `..` does not leave.
fn find(path: &[u8], base: Option<&Node>) -> Option<&'static Node> {
    let mut parts = path.split(|&byte| byte == b'/').filter(|part| !matches!(*part, b"" | b"."));
    let mut name = [0; NAME_BYTES];
    let mut length = 0;
    let mut top = None;
    if path.first() == Some(&b'/') && base.is_none() {
        parts.next().filter(|part| *part == b"dev")?;
    } else {
        let start = base.filter(|_| !path.is_empty())?.path();
        name.get_mut(..start.len())?.copy_from_slice(start);
        length = start.len();
        top = match places::root() {
            _ if path.first() == Some(&b'/') => Some(name),
            Place::Devices(number) => numbered(number).map(|node| node.name),
            _ => None,
        };
    }
    for part in parts {
        if part == b".." {
            nodes().iter().find(|node| node.is_directory() && node.name == name).filter(|_| length != 0)?;
            while length != 0 && top != Some(name) {
                length -= 1;
                let letter = name.get_mut(length)?;
                let was = core::mem::take(letter);
                if was == b'/' {
                    break;
                }
            }
            continue;
        }
        if has(part, 0) {
            return None;
        }
        if length != 0 {
            *name.get_mut(length)? = b'/';
            length += 1;
        }
        name.get_mut(length..length + part.len())?.copy_from_slice(part);
        length += part.len();
    }
    // Only a directory can have a slash after its name.
    let slash = matches!(path, [.., b'/'] | [.., b'/', b'.']);
    nodes().iter().find(|node| node.name == name && (node.is_directory() || !slash))
}

/// The device an open descriptor stands for. A descriptor of the terminal
/// does not record the name it was opened by.
pub fn of_descriptor(state: u32) -> Option<&'static Node> {
    if let Some(number) = event_files::named_device(state) {
        return nodes().get(number);
    }
    let kind = match event_files::input_device(state) {
        Some(device) => INPUT | device as u32,
        None if event_files::directory(state).is_some() => event_files::directory(state)?,
        None if event_files::is_screen(state) => screen::NODE,
        None if event_files::is_render(state) => RENDER,
        None if event_files::driver_file(state).is_some() => {
            match event_files::driver_number(state) {
                Some(0) => DRIVER_CARD,
                Some(254) => DRIVER_SCREENS,
                _ => DRIVER,
            }
        }
        None if event_files::disk(state).is_some() => DISK,
        None if event_files::sound(state).is_some() => event_files::sound(state)?,
        None if fd_table::is_terminal(state) => TERMINAL,
        None => state & 0x7f,
    };
    nodes().iter().find(|node| node.state == kind)
}

/// The row of a file of the disk, whatever the caller's root is.
pub fn disk_file(path: &[u8]) -> Option<u64> {
    #[cfg(target_os = "none")]
    {
        // SAFETY: only system calls that walk paths come here, and they run one
        // at a time with their process's root, descriptors and mount.
        return unsafe { super::ext4_path::resolve_from_top(path) }.ok();
    }
    #[cfg(not(target_os = "none"))]
    {
        let _ = path;
        // The tests count what is read from the disk, so nobody looks there.
        Some(0)
    }
}

/// Whether an absolute path with this byte here can still name a device.
/// Repeated slashes and dots move the letters, so they are always allowed.
fn may_name_device(offset: usize, byte: u8) -> bool {
    matches!(byte, b'/' | b'.') || match offset {
        0 => false,
        1..=3 => matches!(byte, b'd' | b'e' | b'v'),
        _ => true,
    }
}

/// The device or directory of devices that an absolute path names.
pub fn named(path: &[u8]) -> Option<&'static Node> {
    if places::root() != Place::TOP {
        return None;
    }
    find(path, None).filter(|node| node.is_there())
}

/// For a path that starts in such a directory: the row of the disk to which its
/// first parts lead, or zero for the root, and their length.
pub fn way_out(number: usize, path: &[u8]) -> Option<(u64, usize)> {
    let mut depth = u32::from(!numbered(number)?.path().is_empty());
    if places::root() == Place::Devices(number) {
        return None;
    }
    let mut end = 0;
    for part in path.split(|&byte| byte == b'/') {
        end += part.len();
        match part {
            b"" | b"." => {}
            b".." if depth == 0 => return Some((0, end)),
            b".." => {
                depth -= 1;
                if let Some(row) = disk_file(b"/dev") {
                    return Some((row, end));
                }
            }
            _ => return None,
        }
        end += 1;
    }
    None
}

/// The device or directory of devices that a user path names, relative to an
/// open directory. Any other path, an unreadable one included, is left to the
/// file system.
pub fn lookup(dirfd: i32, path: u64) -> Option<&'static Node> {
    if super::view::is_private() {
        return match super::view::lookup(dirfd, path, FLAG_FOLLOW_FINAL) {
            Ok(Place::Devices(number)) => numbered(number),
            _ => None,
        };
    }
    let mut bytes = [0u8; LONGEST];
    let mut readable = 0;
    let mut base = None;
    for (offset, slot) in bytes.iter_mut().enumerate() {
        let address = path.checked_add(offset as u64)?;
        if readable == 0 {
            readable = super::plan_query::user_readable_span(address);
            if readable == 0 {
                return None;
            }
        }
        readable -= 1;
        // SAFETY: this byte was just checked, and system calls run one at a time.
        *slot = unsafe { (address as *const u8).read_volatile() };
        if *slot == 0 {
            let path = bytes.get(..offset)?;
            let node = find(path, base).filter(|node| node.is_there())?;
            // The disk does not know the directories from which `..` leads back.
            let on_disk = node.state == DIRECTORY && !path.ends_with(b"..") && disk_file(b"/dev").is_some();
            return (!on_disk).then_some(node);
        }
        if offset == 0 {
            base = match if *slot == b'/' { places::root() } else { places::made_up(dirfd)? } {
                Place::Devices(number) => Some(numbered(number)?),
                Place::TOP if *slot == b'/' => None,
                _ => return None,
            };
        }
        // Nearly every path is an ordinary one, so stop at its first letters.
        if base.is_none() && !may_name_device(offset, *slot) {
            return None;
        }
    }
    None
}

/// Read from the device with this index into a checked, writable range.
///
/// # Safety
/// The process may write all `count` bytes at `buffer`.
pub unsafe fn read(index: u32, buffer: u64, count: u64) -> i64 {
    match index {
        NULL => return 0,
        ZERO | FULL => {
            // SAFETY: the caller checked the whole range.
            unsafe { core::ptr::write_bytes(buffer as *mut u8, 0, count as usize) };
            return count as i64;
        }
        _ => {}
    }
    let mut done = 0;
    while done < count {
        // SAFETY: the rest of the checked range; the call fills at most a page.
        let filled = unsafe {
            super::getrandom::kernel_user_getrandom_fill(buffer.wrapping_add(done) as *mut u8, count - done)
        };
        if filled <= 0 {
            return if done == 0 { filled } else { done as i64 };
        }
        done += filled as u64;
    }
    done as i64
}

/// Writes are thrown away, except that `/dev/full` has no room for them.
pub const fn write(index: u32, count: u64) -> i64 {
    if index == FULL && count != 0 { ENOSPC } else { count as i64 }
}

/// Open the file with `O_PATH`: the descriptor names it, and the device does not
/// notice.
pub fn open_name(node: &Node, flags: u32) -> i64 {
    const ENXIO: i64 = -6;
    node.index().map_or(ENXIO, |number| event_files::name_device(number, flags))
}

/// Open the device: a new descriptor on the lowest free number.
pub fn open(node: &Node, close_on_exec: bool) -> i64 {
    const EMFILE: i64 = -24;
    let fd = fd_table::kernel_user_fd_lowest_free_impl(0);
    if fd == u64::MAX {
        return EMFILE;
    }
    fd_table::kernel_user_fd_store_impl(fd, node.state | if close_on_exec { 0x80 } else { 0 });
    fd as i64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_whole_device_paths_are_found() {
        assert_eq!(find(b"/dev/null", None).map(Node::number), Some(0x103));
        assert_eq!(find(b"/dev/ttyS0", None).map(Node::number), Some(0x440));
        assert_eq!(find(b"/dev/console", None).map(Node::mode), Some(0o020600));
        let mouse = find(b"/dev/input/event1", None).unwrap();
        assert_eq!((mouse.number(), mouse.mode(), mouse.input()), (0xD41, 0o020660, Some(1)));
        assert_eq!(find(b"/dev/null", None).unwrap().input(), None);
        let screen = find(b"/dev/dri/card0", None).unwrap();
        assert_eq!((screen.number(), screen.is_screen(), screen.input()), (0xE200, true, None));
        assert!(!mouse.is_screen());
        for path in [&b"/"[..], b"/dev/input/event8", b"/dev/null/", b"/dev/null/.", b"/dev/null/../null", b"/dev/../dev/null", b"/dev/input/event00", b"null", b"/dev/nul", b"/dev/nulls", b"dev/null", b"/etc/null", b""] {
            assert_eq!(find(path, None), None);
        }
    }

    #[test]
    fn ordinary_paths_are_given_up_early() {
        let read = |path: &[u8]| {
            path.iter().enumerate().take_while(|(offset, byte)| may_name_device(*offset, **byte)).count()
        };
        for path in [&b"/dev/null"[..], b"//dev/./input", b"/./dev/dri/card0", b"/dev"] {
            assert_eq!(read(path), path.len());
        }
        for path in [&b"/usr/lib"[..], b"/lib", b"/proc/self"] {
            assert_eq!(read(path), 1);
        }
        assert_eq!(read(b"/debian"), 3);
    }

    #[test]
    fn directories_have_names_and_entries() {
        assert_eq!(numbered(ROOT), root());
        let input = step(ROOT, b"input").unwrap();
        assert_eq!((above(input), above(ROOT)), (Some(ROOT), None));
        assert_eq!((step(ROOT, b"null"), step(ROOT, b"input/event0"), step(input, b"null")), (Some(0), None, None));
        let state = |path: &[u8], base| find(path, base).map(|node| node.state);
        let input = find(b"/dev/input", None);
        assert_eq!(input.map(Node::mode), Some(0o040755));
        for path in [&b"/dev/input/"[..], b"//dev/./input", b"/dev/input/."] {
            assert_eq!(find(path, None), input);
        }
        assert_eq!(state(b"/dev", None), Some(DIRECTORY));
        // An absolute path has a base only if that is the root.
        for path in [&b"/event1"[..], b"/../event1", b"//.././../event1"] {
            assert_eq!(state(path, input), Some(INPUT | 1));
        }
        assert_eq!((state(b"/dev", input), state(b"/", input)), (None, input.map(|node| node.state)));
        assert_eq!(state(b"/dev/dri/../null", None), state(b"../null", input));
        assert_eq!(state(b"../null", input), Some(FD_DEVICE | NULL));
        assert_eq!(state(b"event1", input), Some(INPUT | 1));
        assert_eq!(state(b".", input), input.map(|node| node.state));
        assert_eq!((state(b"", input), state(b"card0", input), state(b"../..", input)), (None, None, None));
        assert_eq!(state(b"..", input), Some(DIRECTORY));

        let names = |path: &[u8]| -> Vec<&'static [u8]> {
            let directory = find(path, None).unwrap();
            nodes().iter().filter_map(|node| directory.child(node)).collect()
        };
        assert_eq!(names(b"/dev/dri"), [&b"card0"[..], b"renderD128"]);
        assert_eq!(names(b"/dev/input").len(), DEVICES);
        assert_eq!(names(b"/dev/snd"), [&b"controlC0"[..], b"pcmC0D0p", b"pcmC0D0c"]);
        assert_eq!(find(b"/dev/snd/pcmC0D0p", None).map(Node::number), Some(0x7410));
        let all = names(b"/dev");
        assert!(all.contains(&&b"input"[..]) && all.contains(&&b"null"[..]));
        assert!(!all.iter().any(|name| name.is_empty() || name.contains(&b'/')));
    }

    #[test]
    fn descriptors_lead_back_to_their_device() {
        for (index, node) in nodes().iter().take(5).enumerate() {
            assert_eq!(fd_table::device_index(node.state | 0x80), Some(index as u32));
            assert_eq!(of_descriptor(node.state | 0x80), Some(node));
        }
        assert_eq!(of_descriptor(TERMINAL).map(|node| node.name), Some(name(b"ttyS0")));
        assert_eq!(of_descriptor(fd_table::FD_PIPE_READ), None);
        assert_eq!(fd_table::device_index(fd_table::FD_PIPE_WRITE | 1), None);
        assert_eq!(fd_table::device_index(fd_table::FD_EVENTFD | 0x30), None);
    }

    #[test]
    fn permissions_follow_the_owner_and_no_device_is_executable() {
        let console = find(b"/dev/console", None).unwrap();
        assert_eq!(console.check(6, false, false, true), 0);
        assert_eq!(console.check(6, true, false, false), 0);
        assert_eq!(console.check(4, false, true, false), EACCES);
        assert_eq!(find(b"/dev/null", None).unwrap().check(6, false, false, false), 0);
        assert_eq!(console.check(1, false, false, true), EACCES);
        // Only the group may write to a serial terminal.
        let serial = find(b"/dev/ttyS0", None).unwrap();
        assert_eq!(serial.check(2, false, true, false), 0);
        assert_eq!(serial.check(4, false, true, false), EACCES);
    }

    #[test]
    fn reads_and_writes_behave_like_the_linux_devices() {
        let mut buffer = [7u8; 8];
        let address = buffer.as_mut_ptr() as u64;
        // SAFETY: the buffer has eight writable bytes.
        unsafe {
            assert_eq!(read(NULL, address, 8), 0);
            assert_eq!(buffer, [7; 8]);
            assert_eq!(read(ZERO, address, 4), 4);
            assert_eq!(read(FULL, address + 4, 2), 2);
        }
        assert_eq!(buffer, [0, 0, 0, 0, 0, 0, 7, 7]);
        assert_eq!((write(NULL, 9), write(FULL, 9), write(FULL, 0)), (9, ENOSPC, 0));
    }
}
