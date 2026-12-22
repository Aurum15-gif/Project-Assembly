//! The device files that exist without a disk: `/dev/console` and friends.
//!
//! A path is recognized only when it is written as `/dev/<name>`. These names
//! come before files of the same name on the mounted disk.

use super::fd_table::{FD_CONSOLE, FD_DEVICE};
use super::fd_table;
use super::{event_files, input::DEVICES, screen};
#[cfg(not(test))]
use super::ext4_permissions;

const ENOSPC: i64 = -28;
const EACCES: i64 = -13;
const PREFIX: &[u8] = b"/dev/";
const NAME_BYTES: usize = 12;
/// The longest path in the table, with its NUL.
const LONGEST: usize = PREFIX.len() + NAME_BYTES + 1;
const S_IFCHR: u32 = 0o020000;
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
    name[NAME_BYTES - 1] += number as u8;
    Node { name, state: INPUT | number, major: 13, minor: 64 + number, permissions: 0o660 }
}

/// The first `FD_DEVICE` rows are in the order of their descriptor index.
static NODES: [Node; 9 + DEVICES] = [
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
];

/// Who owns a device file, and its permission bits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Attributes {
    pub uid: u32,
    pub gid: u32,
    pub permissions: u32,
}

/// Changes made since the start; the files themselves are not on the disk.
static mut CHANGED: [Option<Attributes>; NODES.len()] = [None; NODES.len()];

impl Node {
    fn changed(&self) -> Option<&'static mut Option<Attributes>> {
        let index = NODES.iter().position(|node| node == self)?;
        #[cfg(target_os = "none")]
        let table: *mut [Option<Attributes>; NODES.len()];
        #[cfg(target_os = "none")]
        // SAFETY: LEA only computes a resident symbol's address.
        unsafe {
            core::arch::asm!("lea {}, [rip + {}]", out(reg) table, sym CHANGED,
                options(nomem, nostack, preserves_flags));
        }
        #[cfg(not(target_os = "none"))]
        let table = core::ptr::addr_of_mut!(CHANGED);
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

    /// The number of a keyboard or mouse.
    pub const fn input(&self) -> Option<usize> {
        if self.state & INPUT != 0 && !self.is_screen() { Some((self.state & !INPUT) as usize) } else { None }
    }

    pub fn attributes(&self) -> Attributes {
        self.changed().and_then(|changed| *changed)
            .unwrap_or(Attributes { uid: 0, gid: 0, permissions: self.permissions })
    }

    pub fn mode(&self) -> u32 {
        S_IFCHR | self.attributes().permissions
    }

    /// The device number as `stat` reports it.
    pub const fn number(&self) -> u64 {
        ((self.major << 8) | self.minor) as u64
    }

    /// `chmod` and `chown`.
    #[cfg(not(test))]
    pub fn change(&self, change: ext4_permissions::AttributeChange) -> Result<(), i64> {
        use ext4_permissions::AttributeChange::{Mode, Owner};
        const EPERM: i64 = -1;
        let mut new = self.attributes();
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
                new == self.attributes() || ext4_permissions::effective_capability(0)
            }
        };
        if !allowed {
            return Err(EPERM);
        }
        if let Some(changed) = self.changed() {
            *changed = Some(new);
        }
        Ok(())
    }

    /// Check an access request of the calling process.
    #[cfg(not(test))]
    pub fn permission(&self, requested: u32) -> i64 {
        let Attributes { uid, gid, .. } = self.attributes();
        let member = ext4_permissions::in_group(gid).unwrap_or(false);
        let privileged = super::credentials::overrides_file_permissions();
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

fn find(path: &[u8]) -> Option<&'static Node> {
    let name = path.strip_prefix(PREFIX).filter(|name| !name.contains(&0))?;
    let mut padded = [0; NAME_BYTES];
    padded.get_mut(..name.len())?.copy_from_slice(name);
    NODES.iter().find(|node| node.name == padded)
}

/// The device an open descriptor stands for. A descriptor of the terminal
/// does not record the name it was opened by.
pub fn of_descriptor(state: u32) -> Option<&'static Node> {
    let kind = match event_files::input_device(state) {
        Some(device) => INPUT | device as u32,
        None if event_files::is_screen(state) => screen::NODE,
        None if fd_table::is_terminal(state) => TERMINAL,
        None => state & 0x7f,
    };
    NODES.iter().find(|node| node.state == kind)
}

/// The device that a user path names. Any other path, an unreadable one
/// included, is left to the file system.
#[cfg(not(test))]
pub fn lookup(path: u64) -> Option<&'static Node> {
    let mut bytes = [0u8; LONGEST];
    for (offset, slot) in bytes.iter_mut().enumerate() {
        let address = path.checked_add(offset as u64)?;
        if super::plan_query::kernel_user_range_readable(address, 1) == 0 {
            return None;
        }
        // SAFETY: this byte was just checked, and system calls run one at a time.
        *slot = unsafe { (address as *const u8).read_volatile() };
        if *slot == 0 {
            return bytes.get(..offset).and_then(find).filter(|node| {
                node.input().is_none_or(|device| event_files::is_keyboard(device).is_some())
                    && (!node.is_screen() || event_files::has_screen())
            });
        }
        if PREFIX.get(offset).is_some_and(|expected| expected != slot) {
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

/// Open the device: a new descriptor on the lowest free number.
#[cfg(not(test))]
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
        assert_eq!(find(b"/dev/null").map(Node::number), Some(0x103));
        assert_eq!(find(b"/dev/ttyS0").map(Node::number), Some(0x440));
        assert_eq!(find(b"/dev/console").map(Node::mode), Some(0o020600));
        let mouse = find(b"/dev/input/event1").unwrap();
        assert_eq!((mouse.number(), mouse.mode(), mouse.input()), (0xD41, 0o020660, Some(1)));
        assert_eq!(find(b"/dev/null").unwrap().input(), None);
        let screen = find(b"/dev/dri/card0").unwrap();
        assert_eq!((screen.number(), screen.is_screen(), screen.input()), (0xE200, true, None));
        assert!(!mouse.is_screen());
        for path in [&b"/dev/"[..], b"/dev/input", b"/dev/input/event8", b"/dev/nul", b"/dev/nulls", b"dev/null", b"/etc/null", b""] {
            assert_eq!(find(path), None);
        }
    }

    #[test]
    fn descriptors_lead_back_to_their_device() {
        for (index, node) in NODES.iter().take(5).enumerate() {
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
        let console = find(b"/dev/console").unwrap();
        assert_eq!(console.check(6, false, false, true), 0);
        assert_eq!(console.check(6, true, false, false), 0);
        assert_eq!(console.check(4, false, true, false), EACCES);
        assert_eq!(find(b"/dev/null").unwrap().check(6, false, false, false), 0);
        assert_eq!(console.check(1, false, false, true), EACCES);
        // Only the group may write to a serial terminal.
        let serial = find(b"/dev/ttyS0").unwrap();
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
