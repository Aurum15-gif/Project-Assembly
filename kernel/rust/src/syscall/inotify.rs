//! Linux `inotify`: programs learn about changes of files and directories.
//!
//! A watch names a file by its inode, so it stays when the file moves and when
//! its row in the snapshot is read again. Each instance keeps its unread
//! events, in the form that programs read, in a ring of pages.

#![cfg_attr(not(target_os = "none"), allow(dead_code))]

use super::sockets::{Queue, CAPACITY};

pub(super) const INSTANCES: usize = 16;
pub(super) const WATCHES: usize = 256;
/// The size of an event without its name. A name takes a multiple of this.
const HEADER: usize = 16;
const NAME: usize = 256;
/// The most events that can wait at one instance, if none has a name. The last
/// place is for the one that tells of an overflow.
pub(super) const MOST_EVENTS: usize = CAPACITY as usize / HEADER - 1;

pub(crate) const ACCESS: u32 = 0x1;
pub(crate) const MODIFY: u32 = 0x2;
pub(crate) const ATTRIB: u32 = 0x4;
const CLOSE_WRITE: u32 = 0x8;
const CLOSE_NOWRITE: u32 = 0x10;
pub(crate) const OPEN: u32 = 0x20;
pub(crate) const MOVED_FROM: u32 = 0x40;
pub(crate) const MOVED_TO: u32 = 0x80;
pub(crate) const CREATE: u32 = 0x100;
pub(crate) const DELETE: u32 = 0x200;
const DELETE_SELF: u32 = 0x400;
pub(crate) const MOVE_SELF: u32 = 0x800;
/// Everything that a program can ask for.
const ALL: u32 = 0xfff;
const OVERFLOW: u32 = 0x4000;
const IGNORED: u32 = 0x8000;
const MASK_CREATE: u32 = 0x1000_0000;
const MASK_ADD: u32 = 0x2000_0000;
/// The event is about a directory.
pub(crate) const IS_DIRECTORY: u32 = 0x4000_0000;
const ONE_SHOT: u32 = 0x8000_0000;

const EAGAIN: i64 = -11;
const ENOMEM: i64 = -12;
const EFAULT: i64 = -14;
const EEXIST: i64 = -17;
const EINVAL: i64 = -22;
const ENOSPC: i64 = -28;

#[derive(Clone, Copy)]
struct Watch {
    /// One more than the number of the instance, or zero if this is free.
    owner: u8,
    id: i32,
    mask: u32,
    /// The inode number of the file, or another number for something in `/sys`.
    place: u64,
}

impl Watch {
    const FREE: Self = Self { owner: 0, id: 0, mask: 0, place: 0 };
}

#[derive(Clone, Copy)]
struct Instance {
    used: bool,
    /// The number of the newest watch. Numbers are not used again.
    newest: i32,
    queue: Queue,
    /// The size of the newest event, or zero if it was read.
    last: u32,
    /// Counts everything that a waiting program could notice.
    changes: u32,
}

impl Instance {
    const FREE: Self = Self { used: false, newest: 0, queue: Queue::EMPTY, last: 0, changes: 0 };

    /// Append an event, unless it is the same as the one before.
    fn push(&mut self, id: i32, mask: u32, cookie: u32, name: &[u8]) {
        let mut event = [0u8; HEADER + NAME];
        let padded = if name.is_empty() { 0 } else { (name.len() + 1).next_multiple_of(HEADER) };
        let words = [id as u32, mask, cookie, padded as u32];
        let bytes = words.iter().flat_map(|word| word.to_le_bytes()).chain(name.iter().copied());
        for (slot, byte) in event.iter_mut().zip(bytes) {
            *slot = byte;
        }
        let size = (HEADER + padded) as u32;
        if self.is_last(&event, size) {
            return;
        }
        // The last place is for the news that something is missing.
        if mask != OVERFLOW && self.queue.used + size + HEADER as u32 > CAPACITY {
            return self.push(-1, OVERFLOW, 0, &[]);
        }
        self.queue.put(event.as_ptr(), size);
        self.last = size;
        self.changes = self.changes.wrapping_add(1);
    }

    fn is_last(&self, event: &[u8; HEADER + NAME], size: u32) -> bool {
        if self.last != size || self.queue.used < size {
            return false;
        }
        let mut old = [0u8; HEADER + NAME];
        self.queue.copy(self.queue.used - size, old.as_mut_ptr(), size);
        old == *event
    }

    /// The size of the event that is read next.
    fn next(&self) -> Option<u32> {
        if self.queue.used < HEADER as u32 {
            return None;
        }
        let mut words = [0u32; HEADER / 4];
        self.queue.copy(0, words.as_mut_ptr().cast(), HEADER as u32);
        let [_, _, _, name] = words;
        Some(HEADER as u32 + name)
    }

    /// Hand over whole events while there is room for them. `place` checks
    /// where one goes.
    fn read(&mut self, room: u64, mut place: impl FnMut(u64, u64) -> Option<*mut u8>) -> i64 {
        let mut stored = 0;
        while let Some(size) = self.next() {
            let failed = if u64::from(size) > room - stored {
                EINVAL
            } else if let Some(target) = place(stored, u64::from(size)) {
                self.queue.take(target, size);
                stored += u64::from(size);
                continue;
            } else {
                EFAULT
            };
            return if stored == 0 { failed } else { stored as i64 };
        }
        self.last = 0;
        if stored == 0 { EAGAIN } else { stored as i64 }
    }
}

struct Watcher {
    instances: [Instance; INSTANCES],
    watches: [Watch; WATCHES],
    /// How many watches there are. Usually none, and then nothing is reported.
    count: usize,
    /// Joins the two events of a move.
    cookie: u32,
}

impl Watcher {
    const NEW: Self = Self {
        instances: [Instance::FREE; INSTANCES], watches: [Watch::FREE; WATCHES], count: 0, cookie: 0,
    };

    fn open(&mut self) -> Option<usize> {
        let index = self.instances.iter().position(|instance| !instance.used)?;
        *self.instances.get_mut(index)? = Instance { used: true, ..Instance::FREE };
        Some(index)
    }

    fn close(&mut self, index: usize) {
        for watch in &mut self.watches {
            if usize::from(watch.owner) == index + 1 {
                *watch = Watch::FREE;
                self.count -= 1;
            }
        }
        if let Some(instance) = self.instances.get_mut(index) {
            instance.queue.free_pages();
            *instance = Instance::FREE;
        }
    }

    /// Watch a file, or change what is reported about it.
    fn add(&mut self, index: usize, place: u64, mask: u32) -> Result<i32, i64> {
        let owner = index as u8 + 1;
        let kept = mask & (ALL | ONE_SHOT);
        if let Some(watch) = self.watches.iter_mut().find(|w| w.owner == owner && w.place == place) {
            if mask & MASK_CREATE != 0 {
                return Err(EEXIST);
            }
            watch.mask = if mask & MASK_ADD != 0 { watch.mask | kept } else { kept };
            return Ok(watch.id);
        }
        let instance = self.instances.get_mut(index).ok_or(EINVAL)?;
        let free = self.watches.iter_mut().find(|watch| watch.owner == 0).ok_or(ENOSPC)?;
        if !instance.queue.add_pages() {
            return Err(ENOMEM);
        }
        instance.newest += 1;
        *free = Watch { owner, id: instance.newest, mask: kept, place };
        self.count += 1;
        Ok(instance.newest)
    }

    fn remove(&mut self, index: usize, id: i32) -> Result<(), i64> {
        let owner = index as u8 + 1;
        let found = self.watches.iter().position(|watch| watch.owner == owner && watch.id == id);
        self.end(found.ok_or(EINVAL)?);
        Ok(())
    }

    /// End a watch and tell its owner.
    fn end(&mut self, number: usize) {
        let Some(watch) = self.watches.get_mut(number) else { return };
        let Watch { owner, id, .. } = core::mem::replace(watch, Watch::FREE);
        self.count -= 1;
        if let Some(instance) = self.instances.get_mut(usize::from(owner) - 1) {
            instance.push(id, IGNORED, 0, &[]);
        }
    }

    fn is_watched(&self, place: u64) -> bool {
        self.count != 0 && self.watches.iter().any(|watch| watch.owner != 0 && watch.place == place)
    }

    /// Tell everyone who watches `place` and asked for this.
    fn report(&mut self, place: u64, mask: u32, cookie: u32, name: &[u8]) {
        for number in 0..WATCHES {
            let Some(&watch) = self.watches.get(number) else { return };
            if watch.owner == 0 || watch.place != place || watch.mask & mask & ALL == 0 {
                continue;
            }
            if let Some(instance) = self.instances.get_mut(usize::from(watch.owner) - 1) {
                instance.push(watch.id, mask, cookie, name);
            }
            if watch.mask & ONE_SHOT != 0 {
                self.end(number);
            }
        }
    }

    /// The file does not exist any more.
    fn gone(&mut self, place: u64) {
        if !self.is_watched(place) {
            return;
        }
        self.report(place, DELETE_SELF, 0, &[]);
        for number in 0..WATCHES {
            if self.watches.get(number).is_some_and(|watch| watch.owner != 0 && watch.place == place) {
                self.end(number);
            }
        }
    }
}

static mut TABLE: Watcher = Watcher::NEW;

fn watcher() -> &'static mut Watcher {
    // SAFETY: system calls run one at a time, and no caller keeps this
    // reference while it calls something that takes another one.
    unsafe { &mut *core::ptr::addr_of_mut!(TABLE) }
}

pub(super) fn is_ready(index: usize) -> bool {
    watcher().instances.get(index).is_some_and(|instance| instance.queue.used != 0)
}

pub(super) fn changes(index: usize) -> u32 {
    watcher().instances.get(index).map_or(0, |instance| instance.changes)
}

/// The bytes that wait to be read, for `FIONREAD`.
pub(super) fn waiting(index: usize) -> u32 {
    watcher().instances.get(index).map_or(0, |instance| instance.queue.used)
}

pub(super) fn close(index: usize) {
    watcher().close(index);
}

pub(super) use calls::{add_watch, closed, create, read, remove_watch};
pub(crate) use calls::{about, about_device, entry, gone, is_active, new_cookie, settle};

/// These tests have no files that could be watched.

/// The system calls, and what the file system reports. A row is the address of
/// a file's published record.
mod calls {
    use super::*;
    use super::super::{
        devices, event_files, ext4_growth::published_row, ext4_mutation, ext4_path, ext4_permissions::ext4_node_permission,
        ext4_rows::{in_use, node, r32, r64, KIND_DIRECTORY}, fd_table, open::O_PATH, own_files, plan_query::kernel_user_range_writable,
        system_files,
    };

    const EBADF: i64 = -9;
    const ENOTDIR: i64 = -20;
    const EMFILE: i64 = -24;
    /// What a watch of something in `/sys` has in front of its number. Inode
    /// numbers, which device files have as well, are smaller.
    const SYSTEM: u64 = 1 << 32;

    pub(crate) fn create(flags: u32) -> i64 {
        let Some(index) = watcher().open() else { return EMFILE };
        let fd = event_files::open_watcher(index, flags);
        if fd < 0 {
            close(index);
        }
        fd
    }

    fn instance(fd: u64) -> Result<usize, i64> {
        match fd_table::kernel_user_fd_state_impl(u64::from(fd as u32)) {
            0 => Err(EBADF),
            state => event_files::watcher(state).ok_or(EINVAL),
        }
    }

    /// `inotify_add_watch(fd, path, mask)`.
    pub(crate) fn add_watch(fd: u64, path: u64, mask: u32) -> Result<i64, i64> {
        const ONLY_DIRECTORY: u32 = 0x0100_0000;
        const DO_NOT_FOLLOW: u32 = 0x0200_0000;
        const EXCLUDE_UNLINKED: u32 = 0x0400_0000;
        const KNOWN: u32 = ALL | 0x2000 | OVERFLOW | IGNORED | ONLY_DIRECTORY | DO_NOT_FOLLOW
            | EXCLUDE_UNLINKED | MASK_CREATE | MASK_ADD | IS_DIRECTORY | ONE_SHOT;
        if mask & KNOWN == 0 {
            return Err(EINVAL);
        }
        let index = match instance(fd) {
            Err(EBADF) => return Err(EBADF),
            _ if mask & MASK_ADD != 0 && mask & MASK_CREATE != 0 => return Err(EINVAL),
            result => result?,
        };
        if path == 0 {
            return Err(EFAULT);
        }
        let follow = mask & DO_NOT_FOLLOW == 0;
        let open_file = if follow { own_files::lookup(ext4_path::AT_FDCWD, path).transpose()? } else { None };
        let (place, is_directory) = if let Some(file) = open_file {
            match file {
                own_files::Target::Device(node) => {
                    check(node.permission(4))?;
                    (u64::from(node.inode()), node.is_directory())
                }
                own_files::Target::System(row) => (SYSTEM + row as u64, system_files::is_directory(row)),
                // SAFETY: the open file pins its row.
                own_files::Target::Disk(row) => unsafe { watched_row(row) }?,
                own_files::Target::Unnamed(_) => return Err(EINVAL),
            }
        } else if let Some(node) = devices::lookup(ext4_path::AT_FDCWD, path) {
            check(node.permission(4))?;
            (u64::from(node.inode()), node.is_directory())
        } else if let Some(found) = system_files::lookup(ext4_path::AT_FDCWD, path, follow) {
            let row = found?;
            (SYSTEM + row as u64, system_files::is_directory(row))
        } else {
            // SAFETY: the path walker checks the caller's bytes and returns a
            // published row, which stays where it is during this call.
            unsafe {
                let row = ext4_path::metadata_target(ext4_path::AT_FDCWD, path, false, follow)?.ok_or(EINVAL)?;
                watched_row(row)?
            }
        };
        if mask & ONLY_DIRECTORY != 0 && !is_directory {
            return Err(ENOTDIR);
        }
        watcher().add(index, place, mask).map(i64::from)
    }

    /// The place of a file that the caller may watch, and whether it is a
    /// directory.
    ///
    /// # Safety
    /// The row is published.
    unsafe fn watched_row(row: u64) -> Result<(u64, bool), i64> {
        // SAFETY: guaranteed by the caller.
        unsafe {
            check(ext4_node_permission(row as *const u8, 4, 0))?;
            Ok((u64::from(r32(row + node::INODE)), r32(row + node::KIND) == KIND_DIRECTORY))
        }
    }

    fn check(result: i64) -> Result<(), i64> {
        if result < 0 { Err(result) } else { Ok(()) }
    }

    /// `inotify_rm_watch(fd, id)`.
    pub(crate) fn remove_watch(fd: u64, id: i32) -> Result<i64, i64> {
        let index = instance(fd)?;
        watcher().remove(index, id).map(|()| 0)
    }

    pub(crate) fn read(index: usize, buffer: u64, room: u64) -> i64 {
        let Some(instance) = watcher().instances.get_mut(index) else { return EBADF };
        instance.read(room, |offset, size| {
            let address = buffer.checked_add(offset)?;
            (kernel_user_range_writable(address, size) != 0).then_some(address as *mut u8)
        })
    }

    /// Whether anything is watched at all.
    pub(crate) fn is_active() -> bool {
        watcher().count != 0
    }

    pub(crate) fn new_cookie() -> u32 {
        let watcher = watcher();
        watcher.cookie = watcher.cookie.wrapping_add(1).max(1);
        watcher.cookie
    }

    /// Report what happened to a name in a directory, or without a name what
    /// happened to a file, only to those who watch it directly.
    ///
    /// # Safety
    /// The row is published.
    pub(crate) unsafe fn entry(directory: u64, mask: u32, cookie: u32, name: &[u8]) {
        if is_active() {
            // SAFETY: guaranteed by the caller.
            let place = u64::from(unsafe { r32(directory + node::INODE) });
            watcher().report(place, mask, cookie, name);
        }
    }

    /// Report what happened to a file, also to those who watch its directory.
    ///
    /// # Safety
    /// The row is published.
    pub(crate) unsafe fn about(row: u64, mask: u32) {
        if !is_active() {
            return;
        }
        // SAFETY: guaranteed by the caller. The name is copied at once.
        unsafe {
            let is_directory = r32(row + node::KIND) == KIND_DIRECTORY;
            let mask = mask | if is_directory { IS_DIRECTORY } else { 0 };
            let directory = r64(row + node::PARENT);
            if directory != row && published_row(directory)
                && watcher().is_watched(u64::from(r32(directory + node::INODE)))
            {
                // The name is only known while the entries are in memory. They
                // stay there as long as a file of the directory is open.
                if mask & (CLOSE_WRITE | CLOSE_NOWRITE) == 0 {
                    let _ = super::super::ext4_user::ext4_user_materialize_row(directory);
                }
                if let Some(name) = ext4_mutation::own_name(directory, row) {
                    entry(directory, mask, 0, name);
                }
            }
            entry(row, mask, 0, &[]);
        }
    }

    /// The owner or the permissions of a device file changed.
    pub(crate) fn about_device(node: &devices::Node) {
        watcher().report(u64::from(node.inode()), ATTRIB, 0, &[]);
    }

    /// The inode number is free for another file.
    pub(crate) fn gone(inode: u32) {
        watcher().gone(u64::from(inode));
    }

    /// A name or a descriptor of the file went away. Without any of them, the
    /// file is gone.
    ///
    /// # Safety
    /// The row is published.
    pub(crate) unsafe fn settle(row: u64) {
        // SAFETY: guaranteed by the caller.
        unsafe {
            if is_active() && r32(row + node::NLINK) == 0 && !in_use(row) {
                gone(r32(row + node::INODE));
            }
        }
    }

    /// The last descriptor of an open file or directory was closed.
    pub(crate) fn closed(row: u64, flags: u32) {
        const ACCESS_MODE: u32 = 3;
        if !is_active() || row == 0 {
            return;
        }
        // SAFETY: the row was in use until now, so it is still published.
        unsafe {
            // `O_PATH` descriptors only name a file.
            if flags & O_PATH == 0 {
                about(row, if flags & ACCESS_MODE == 0 { CLOSE_NOWRITE } else { CLOSE_WRITE });
            }
            settle(row);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{boxed::Box, vec, vec::Vec};

    fn new() -> (Box<Watcher>, usize) {
        let mut watcher = Box::new(Watcher::NEW);
        let index = watcher.open().unwrap();
        (watcher, index)
    }

    /// Read everything, as (watch, mask, cookie, name).
    fn events(watcher: &mut Watcher, index: usize) -> Vec<(i32, u32, u32, Vec<u8>)> {
        let mut buffer = vec![0u8; CAPACITY as usize];
        let start = buffer.as_mut_ptr();
        // SAFETY: the buffer is as large as everything that can wait.
        let place = |offset: u64, _: u64| Some(unsafe { start.add(offset as usize) });
        let length = watcher.instances[index].read(buffer.len() as u64, place);
        if length == EAGAIN {
            return Vec::new();
        }
        let mut rest = &buffer[..length as usize];
        let mut found = Vec::new();
        while !rest.is_empty() {
            let word = |at: usize| u32::from_le_bytes(rest[at..at + 4].try_into().unwrap());
            let end = HEADER + word(12) as usize;
            let name = rest[HEADER..end].split(|&byte| byte == 0).next().unwrap().to_vec();
            found.push((word(0) as i32, word(4), word(8), name));
            rest = &rest[end..];
        }
        found
    }

    #[test]
    fn a_watch_reports_what_was_asked_for() {
        let (mut watcher, index) = new();
        assert_eq!(watcher.add(index, 12, CREATE | DELETE), Ok(1));
        assert_eq!(watcher.add(index, 13, MODIFY), Ok(2));
        watcher.report(12, CREATE, 0, b"a file with a long name");
        watcher.report(12, OPEN, 0, b"other");
        watcher.report(13, MODIFY, 0, &[]);
        watcher.report(12, DELETE | IS_DIRECTORY, 7, b"x");
        assert_eq!(events(&mut watcher, index), [
            (1, CREATE, 0, b"a file with a long name".to_vec()),
            (2, MODIFY, 0, vec![]),
            (1, DELETE | IS_DIRECTORY, 7, b"x".to_vec()),
        ]);
        assert!(events(&mut watcher, index).is_empty());
        watcher.close(index);
        assert_eq!(watcher.count, 0);
    }

    #[test]
    fn a_second_watch_of_a_file_changes_the_first() {
        let (mut watcher, index) = new();
        assert_eq!(watcher.add(index, 12, CREATE), Ok(1));
        assert_eq!(watcher.add(index, 12, DELETE | MASK_ADD), Ok(1));
        watcher.report(12, CREATE, 0, b"a");
        assert_eq!(watcher.add(index, 12, DELETE), Ok(1));
        watcher.report(12, CREATE, 0, b"b");
        assert_eq!(watcher.add(index, 12, DELETE | MASK_CREATE), Err(EEXIST));
        assert_eq!(events(&mut watcher, index).len(), 1);
        assert_eq!(watcher.remove(index, 1), Ok(()));
        assert_eq!(watcher.remove(index, 1), Err(EINVAL));
        assert_eq!(events(&mut watcher, index), [(1, IGNORED, 0, vec![])]);
        assert_eq!(watcher.add(index, 12, DELETE), Ok(2));
        watcher.close(index);
    }

    #[test]
    fn watches_end_with_their_file_or_after_one_event() {
        let (mut watcher, index) = new();
        watcher.add(index, 12, DELETE_SELF).unwrap();
        watcher.add(index, 13, OPEN | ONE_SHOT).unwrap();
        watcher.add(index, 14, OPEN).unwrap();
        watcher.gone(12);
        watcher.gone(14);
        watcher.report(13, OPEN, 0, &[]);
        watcher.report(13, OPEN, 0, &[]);
        assert_eq!(events(&mut watcher, index), [
            (1, DELETE_SELF, 0, vec![]), (1, IGNORED, 0, vec![]), (3, IGNORED, 0, vec![]),
            (2, OPEN, 0, vec![]), (2, IGNORED, 0, vec![]),
        ]);
        assert_eq!(watcher.count, 0);
        watcher.close(index);
    }

    #[test]
    fn repeated_events_join_and_too_many_are_told() {
        let (mut watcher, index) = new();
        watcher.add(index, 12, MODIFY | CREATE).unwrap();
        for _ in 0..9 {
            watcher.report(12, MODIFY, 0, b"log");
        }
        assert_eq!(events(&mut watcher, index).len(), 1);
        for number in 0..2000u32 {
            watcher.report(12, CREATE, number, b"new");
        }
        let all = events(&mut watcher, index);
        assert_eq!(all.len(), (CAPACITY as usize - HEADER) / 32 + 1);
        assert_eq!(all.last(), Some(&(-1, OVERFLOW, 0, vec![])));
        watcher.report(12, CREATE, 0, b"new");
        assert_eq!(events(&mut watcher, index).len(), 1);
        watcher.close(index);
    }

    #[test]
    fn only_whole_events_are_read() {
        let (mut watcher, index) = new();
        watcher.add(index, 12, CREATE).unwrap();
        watcher.report(12, CREATE, 0, b"one");
        watcher.report(12, CREATE, 0, b"two");
        let mut buffer = [0u8; 64];
        let start = buffer.as_mut_ptr();
        // SAFETY: the calls below allow at most the size of the buffer.
        let place = |offset: u64, _: u64| Some(unsafe { start.add(offset as usize) });
        let instance = &mut watcher.instances[index];
        assert_eq!(instance.read(31, place), EINVAL);
        assert_eq!(instance.read(64, |_, _| None), EFAULT);
        assert_eq!(instance.read(63, place), 32);
        assert_eq!(instance.read(63, place), 32);
        assert_eq!(instance.read(63, place), EAGAIN);
        watcher.close(index);
    }
}
