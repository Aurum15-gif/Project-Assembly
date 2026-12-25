//! System V memory: segments that programs find by a key or a number and attach. A segment
//! stays after its programs have ended, until somebody removes it and nobody has it attached.
//!
//! Its pages are a file in memory (`mm/user_memory/memory_files.rs`), and to attach it is to
//! map that file. How many have it attached is counted from their mappings when it is asked for.

use super::ipc::{now, own_space, Object, Permissions, CHANGE, PLACES, READ};
use super::plan_query::{kernel_user_range_readable, kernel_user_range_writable};
use super::{nr, task_identity, IrqFrame};

const SEGMENTS: usize = 512;

const EACCES: i64 = -13;
const EFAULT: i64 = -14;
const EINVAL: i64 = -22;
const ENOMEM: i64 = -12;
const ENOSPC: i64 = -28;

/// Shown in the mode of a segment that goes when nobody has it attached any more.
const REMOVED: u32 = 0o1000;

#[derive(Clone, Copy)]
struct Segment {
    object: Object,
    /// The file with its pages.
    file: u16,
    size: u64,
    /// The processes that made it, and that attached or detached it last.
    creator: u32,
    last: u32,
    /// Seconds since 1970.
    attached: u64,
    detached: u64,
}

impl Segment {
    const FREE: Self = Self { object: Object::FREE, file: 0, size: 0, creator: 0, last: 0, attached: 0, detached: 0 };

    fn is_removed(&self) -> bool {
        self.object.exists && self.object.mode & REMOVED != 0
    }
}

struct Table {
    segments: [Segment; SEGMENTS],
    /// How many are removed but still attached.
    leaving: usize,
}

impl Table {
    const NEW: Self = Self { segments: [Segment::FREE; SEGMENTS], leaving: 0 };

    fn at(&mut self, number: u32, space: u32) -> Option<&mut Segment> {
        self.segments.get_mut((number % PLACES) as usize).filter(|segment| segment.object.has_number(number, space))
    }

    fn free_place(&self) -> Option<usize> {
        self.segments.iter().position(|segment| !segment.object.exists)
    }

    /// Its number.
    fn put(&mut self, place: usize, new: Segment) -> u32 {
        let Some(segment) = self.segments.get_mut(place) else { return 0 };
        let object = Object { sequence: segment.object.sequence, ..new.object };
        *segment = Segment { object, ..new };
        object.number(place)
    }

    fn of_file(&mut self, file: u16) -> Option<&mut Segment> {
        self.segments.iter_mut().find(|segment| segment.object.exists && segment.file == file)
    }

    /// Nobody finds these by their key any more.
    fn remove(&mut self, is_meant: impl Fn(&Segment) -> bool) {
        for segment in self.segments.iter_mut().filter(|segment| segment.object.exists && is_meant(segment)) {
            if !segment.is_removed() {
                (segment.object.key, segment.object.mode) = (0, segment.object.mode | REMOVED);
                self.leaving += 1;
            }
        }
    }

    /// Give up the removed segments whose file is not in use, and tell which files those are.
    fn free_unused(&mut self, is_used: impl Fn(u16) -> bool, mut close: impl FnMut(u16)) {
        if self.leaving == 0 {
            return;
        }
        for segment in self.segments.iter_mut().filter(|segment| segment.is_removed() && !is_used(segment.file)) {
            close(segment.file);
            *segment = Segment { object: segment.object.removed(), ..Segment::FREE };
            self.leaving -= 1;
        }
    }
}

static mut TABLE: Table = Table::NEW;

fn table() -> &'static mut Table {
    let table = address!(TABLE, *mut Table);
    // SAFETY: system calls run one at a time, and no caller keeps this reference while
    // it calls something that takes another one.
    unsafe { &mut *table }
}

/// Before the first program starts.
pub fn reset() {
    let table = table();
    table.segments.fill(Segment::FREE);
    table.leaving = 0;
}

/// Remove what is in namespaces that nobody uses any more.
#[cfg(target_os = "none")]
pub fn forget_unused(is_used: impl Fn(u32) -> bool) {
    table().remove(|segment| !is_used(segment.object.space));
}

/// Close the files of removed segments that nobody has attached any more.
#[cfg(target_os = "none")]
pub fn close_unused() {
    let table = table();
    if table.leaving != 0 {
        let used = crate::process::kernel::mapped_files();
        table.free_unused(|file| used.has(file.into()), memory::close);
    }
}

/// The memory behind the segments.
#[cfg(target_os = "none")]
mod memory {
    use crate::mm::user_memory::kernel::with_current;
    pub use crate::mm::user_memory::memory_files::LARGEST;
    pub use crate::process::kernel::attachments;
    pub use crate::syscall::mapping::{attach, detach};

    pub fn new(size: u64) -> Option<u16> {
        with_current(|space| space.new_open_area(size))
    }

    pub fn close(file: u16) {
        with_current(|space| space.close_memory_file(file));
    }

    pub fn free_closed() {
        crate::mm::user_memory::memory_files::kernel::free_closed();
    }
}

/// Outside the kernel there is none.
#[cfg(not(target_os = "none"))]
mod memory {
    pub use crate::mm::user_memory::memory_files::LARGEST;

    pub fn new(_size: u64) -> Option<u16> {
        None
    }

    pub fn attach(_file: u16, _size: u64, _place: Option<u64>, _replaces: bool, _access: [bool; 2]) -> i64 {
        super::ENOMEM
    }

    pub fn detach(_address: u64, _is_segment: impl Fn(u16) -> bool) -> Option<u16> {
        None
    }

    pub fn attachments(_file: u16) -> usize {
        0
    }

    pub fn free_closed() {}
}

fn get(key: u32, size: u64, flags: u32) -> Result<i64, i64> {
    const HUGE_PAGES: u32 = 0o4000;
    let table = table();
    for (place, segment) in table.segments.iter().enumerate() {
        if let Some(result) = segment.object.is_found(key, flags) {
            result?;
            if size > segment.size {
                return Err(EINVAL);
            }
            segment.object.check(flags & 0o777)?;
            return Ok(segment.object.number(place).into());
        }
    }
    Object::may_be_made(key, flags)?;
    if size == 0 || size > memory::LARGEST {
        return Err(EINVAL);
    }
    // There are none, as on a Linux system without any.
    if flags & HUGE_PAGES != 0 {
        return Err(ENOMEM);
    }
    let place = table.free_place().ok_or(ENOSPC)?;
    let pages = size.next_multiple_of(crate::mm::user_memory::PAGE);
    let file = memory::new(pages).ok_or(ENOSPC)?;
    let creator = task_identity::own_pid() as u32;
    let new = Segment { object: Object::new(key, flags), file, size, creator, ..Segment::FREE };
    Ok(table.put(place, new).into())
}

fn attach(number: u32, address: u64, flags: u32) -> Result<i64, i64> {
    const READ_ONLY: u32 = 0o10000;
    const ROUND_DOWN: u32 = 0o20000;
    const REPLACE: u32 = 0o40000;
    const EXECUTE: u32 = 0o100000;
    const PAGE: u64 = crate::mm::user_memory::PAGE;
    let has = |flag: u32| flags & flag != 0;
    let place = match address {
        0 if has(REPLACE) => return Err(EINVAL),
        0 => None,
        _ if address % PAGE == 0 => Some(address),
        _ if has(ROUND_DOWN) && (address >= PAGE || !has(REPLACE)) => Some(address - address % PAGE).filter(|&start| start != 0),
        _ => return Err(EINVAL),
    };
    let segment = table().at(number, own_space()).ok_or(EINVAL)?;
    segment.object.check(if has(READ_ONLY) { READ } else { READ | CHANGE })?;
    if has(EXECUTE) {
        segment.object.check(0o111).map_err(|_| EACCES)?;
    }
    let pages = segment.size.next_multiple_of(PAGE);
    match memory::attach(segment.file, pages, place, has(REPLACE), [!has(READ_ONLY), has(EXECUTE)]) {
        error @ ..0 => Err(error),
        start => {
            (segment.last, segment.attached) = (task_identity::own_pid() as u32, now());
            Ok(start)
        }
    }
}

fn detach(address: u64) -> Result<i64, i64> {
    let table = table();
    let is_segment = |file: u16| table.segments.iter().any(|segment| segment.object.exists && segment.file == file);
    let file = memory::detach(address, is_segment).ok_or(EINVAL)?;
    if let Some(segment) = table.of_file(file) {
        (segment.last, segment.detached) = (task_identity::own_pid() as u32, now());
    }
    memory::free_closed();
    Ok(0)
}

/// `struct shmid64_ds`.
#[repr(C)]
#[derive(Clone, Copy)]
struct Description {
    permissions: Permissions,
    size: u64,
    attached: u64,
    detached: u64,
    changed: u64,
    creator: u32,
    last: u32,
    attachments: u64,
    reserved: [u64; 2],
}

fn control(number: u32, command: u32, argument: u64) -> Result<i64, i64> {
    const REMOVE: u32 = 0;
    const SET: u32 = 1;
    const DESCRIBE: u32 = 2;
    const LOCK: u32 = 11;
    const UNLOCK: u32 = 12;
    const SIZE: u64 = size_of::<Description>() as u64;
    let table = table();
    let segment = table.at(number, own_space()).ok_or(EINVAL)?;
    match command {
        REMOVE => {
            segment.object.check_owner()?;
            let file = segment.file;
            table.remove(|segment| segment.file == file);
            memory::free_closed();
        }
        SET => {
            if kernel_user_range_readable(argument, SIZE) == 0 {
                return Err(EFAULT);
            }
            segment.object.check_owner()?;
            // SAFETY: just checked; user memory may be unaligned.
            let wanted = unsafe { (argument as *const Description).read_unaligned() };
            segment.object.set(&wanted.permissions)?;
        }
        DESCRIBE => {
            segment.object.check(READ)?;
            if kernel_user_range_writable(argument, SIZE) == 0 {
                return Err(EFAULT);
            }
            let Segment { size, attached, detached, creator, last, .. } = *segment;
            let description = Description {
                permissions: segment.object.permissions(), size, attached, detached, changed: segment.object.changed,
                creator: task_identity::shown(creator), last: task_identity::shown(last),
                attachments: memory::attachments(segment.file) as u64, reserved: [0; 2],
            };
            // SAFETY: as above.
            unsafe { (argument as *mut Description).write_unaligned(description) };
        }
        // All memory stays where it is anyway.
        LOCK | UNLOCK => segment.object.check_owner()?,
        _ => return Err(EINVAL),
    }
    Ok(0)
}

pub fn call(frame: &IrqFrame) -> i64 {
    let (a, b, c) = (frame.rdi, frame.rsi, frame.rdx);
    match frame.rax {
        nr::SHMGET => get(a as u32, b, c as u32),
        nr::SHMAT => attach(a as u32, b, c as u32),
        nr::SHMDT => detach(a),
        _ => control(a as u32, b as u32, c),
    }
    .unwrap_or_else(|error| error)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::boxed::Box;

    fn segment(key: u32, space: u32, file: u16) -> Segment {
        Segment { object: Object { exists: true, key, space, ..Object::FREE }, file, size: 1, ..Segment::FREE }
    }

    #[test]
    fn a_removed_segment_stays_until_nobody_has_it_attached() {
        let mut table = Box::new(Table::NEW);
        for (place, file) in [(0, 30), (1, 31)] {
            assert_eq!(table.free_place(), Some(place));
            assert_eq!(table.put(place, segment(5 + place as u32, 0, file)), place as u32);
        }
        table.remove(|segment| segment.file == 30);
        table.remove(|segment| segment.file == 30);
        assert_eq!(table.leaving, 1);
        let mut closed = vec![];
        table.free_unused(|file| file == 30, |file| closed.push(file));
        // It can still be attached by its number, but it has no key.
        assert_eq!((table.at(0, 0).map(|segment| segment.object.key), closed.len()), (Some(0), 0));
        table.free_unused(|_| false, |file| closed.push(file));
        assert_eq!((closed, table.leaving), (vec![30], 0));
        assert!(table.at(0, 0).is_none() && table.at(1, 0).is_some() && table.at(1, 1).is_none());
        // The next one there has another number.
        assert_eq!(table.put(0, segment(5, 0, 32)), PLACES);
        assert!(table.at(0, 0).is_none() && table.at(PLACES, 0).is_some());
    }

    #[test]
    fn a_namespace_takes_its_segments_along() {
        let mut table = Box::new(Table::NEW);
        table.put(0, segment(5, 0, 30));
        table.put(1, segment(5, 3, 31));
        table.remove(|segment| segment.object.space == 3);
        let mut closed = vec![];
        table.free_unused(|_| false, |file| closed.push(file));
        assert_eq!(closed, [31]);
    }

    #[test]
    fn the_description_has_the_size_that_programs_expect() {
        assert_eq!((size_of::<Permissions>(), size_of::<Description>()), (48, 112));
    }
}
