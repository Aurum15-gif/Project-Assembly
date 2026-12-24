//! Linux `epoll`: a set of descriptors that a program asks about at once.
//!
//! A watch belongs to an open file, not to a descriptor number, and ends when
//! the last descriptor of the file is closed. Instances may watch each other.
//! Readiness is looked up when a program asks. Files count what happens to
//! them, so that an edge-triggered watch also notices data that arrived after
//! the old data was read.

use super::fd_table::{self, FD_CONSOLE, FD_EPOLL, FD_EVENTFD, FD_PIPE_READ, FD_PIPE_WRITE, FD_TYPE_MASK};

const INSTANCES: usize = 256;
const WATCHES: usize = 2048;
/// How many instances may watch each other in a row, as on Linux. This also limits
/// how deep a look goes.
const NESTED: usize = 5;

const POLLIN: u16 = 0x001;
/// Errors and hang-ups are always reported.
const ALWAYS: u32 = 0x018;
const EXCLUSIVE: u32 = 1 << 28;
const ONE_SHOT: u32 = 1 << 30;
const EDGE: u32 = 1 << 31;
/// What is left of a one-shot watch after its report.
const MODES: u32 = 0xf << 28;

const ENOENT: i64 = -2;
const EBADF: i64 = -9;
const EFAULT: i64 = -14;
const EEXIST: i64 = -17;
const EINVAL: i64 = -22;
const ENFILE: i64 = -23;
const EMFILE: i64 = -24;
const ENOSPC: i64 = -28;
const ELOOP: i64 = -40;

#[derive(Clone, Copy)]
struct Watch {
    /// One more than the number of the instance, or zero if this is free.
    owner: u16,
    /// The next watch of the same instance, as in `Epolls::first`.
    next: u16,
    /// What the last look found, and how much had happened by then.
    last: u16,
    seen: u32,
    events: u32,
    /// The file and the descriptor number it was added with.
    file: u32,
    fd: u32,
    data: u64,
}

/// The files that instances watch.
trait Files {
    fn ready(&self, file: u32, events: u16) -> u16;
    fn activity(&self, file: u32) -> u32;
    /// The program hears that this file is ready.
    fn was_reported(&self, _file: u32) {}
}

struct Epolls {
    /// How many descriptors each instance has.
    users: [u32; INSTANCES],
    /// One more than the number of the first watch of each instance, or zero.
    first: [u16; INSTANCES],
    /// The watch at which its next look starts, in the same way.
    resume: [u16; INSTANCES],
    watches: [Watch; WATCHES],
    /// All watches from here on are free.
    end: usize,
}

const fn is_instance(file: u32) -> bool {
    file & FD_EPOLL != 0
}

/// Some of the instances.
#[derive(Clone, Copy)]
struct Instances([u64; INSTANCES / 64]);

impl Instances {
    const NONE: Self = Self([0; INSTANCES / 64]);

    fn has(&self, instance: usize) -> bool {
        self.0.get(instance / 64).is_some_and(|bits| bits >> (instance % 64) & 1 != 0)
    }

    /// Returns whether it was missing.
    fn add(&mut self, instance: usize) -> bool {
        let is_new = !self.has(instance);
        if let Some(bits) = self.0.get_mut(instance / 64) {
            *bits |= 1 << (instance % 64);
        }
        is_new
    }
}

/// What a look at the instances found so far, so that it looks at each only once.
#[derive(Clone, Copy)]
pub(super) struct Found {
    looked: Instances,
    ready: Instances,
}

impl Found {
    pub(super) const NOTHING: Self = Self { looked: Instances::NONE, ready: Instances::NONE };
}

impl Watch {
    const FREE: Self = Self { owner: 0, next: 0, last: 0, seen: 0, events: 0, file: 0, fd: 0, data: 0 };
}

/// The number of a watch in a list, if there is one.
const fn listed(place: u16) -> Option<usize> {
    (place as usize).checked_sub(1)
}

impl Epolls {
    const NEW: Self = Self {
        users: [0; INSTANCES], first: [0; INSTANCES], resume: [0; INSTANCES],
        watches: [Watch::FREE; WATCHES], end: 0,
    };

    /// The watches of an instance, with their numbers.
    fn watches_of(&self, instance: usize) -> impl Iterator<Item = (usize, &Watch)> {
        self.watches_from(self.first.get(instance).copied().unwrap_or(0))
    }

    fn watches_from(&self, place: u16) -> impl Iterator<Item = (usize, &Watch)> {
        let mut place = place;
        core::iter::from_fn(move || {
            let index = listed(place)?;
            let watch = self.watches.get(index)?;
            place = watch.next;
            Some((index, watch))
        })
    }

    /// All watches in use.
    fn all(&self) -> impl Iterator<Item = &Watch> {
        self.watches.iter().take(self.end).filter(|watch| watch.owner != 0)
    }

    /// Whether an instance is another one or watches it, directly or not.
    fn reaches(&self, instance: usize, other: usize) -> bool {
        instance == other || self.watches_of(instance).any(|(_, watch)| {
            is_instance(watch.file) && self.reaches(fd_table::object_index(watch.file), other)
        })
    }

    /// How many instances there are in the longest row that starts with this one.
    fn below(&self, instance: usize) -> usize {
        1 + self.watches_of(instance)
            .filter(|(_, watch)| is_instance(watch.file))
            .map(|(_, watch)| self.below(fd_table::object_index(watch.file)))
            .max().unwrap_or(0)
    }

    /// The same for the longest row that ends with it.
    fn above(&self, instance: usize) -> usize {
        1 + self.all()
            .filter(|watch| is_instance(watch.file) && fd_table::object_index(watch.file) == instance)
            .map(|watch| self.above(usize::from(watch.owner) - 1))
            .max().unwrap_or(0)
    }

    fn activity(&self, file: u32, files: &impl Files) -> u32 {
        if is_instance(file) {
            self.activity_of(fd_table::object_index(file), &mut { Instances::NONE }, files)
        } else {
            files.activity(file)
        }
    }

    /// What happened to the files of an instance and of all that it watches.
    fn activity_of(&self, instance: usize, counted: &mut Instances, files: &impl Files) -> u32 {
        if !counted.add(instance) {
            return 0;
        }
        let mut sum = 0u32;
        for (_, watch) in self.watches_of(instance) {
            sum = sum.wrapping_add(if is_instance(watch.file) {
                self.activity_of(fd_table::object_index(watch.file), counted, files)
            } else {
                files.activity(watch.file)
            });
        }
        sum
    }

    /// What this watch reports, and what it found.
    fn look(&self, watch: &Watch, found: &mut Found, files: &impl Files) -> (u16, u16) {
        let asked = watch.events as u16;
        let now = if asked == 0 {
            0
        } else if !is_instance(watch.file) {
            files.ready(watch.file, asked) & asked
        } else if self.is_ready(fd_table::object_index(watch.file), found, files) {
            POLLIN & asked
        } else {
            0
        };
        let old = watch.events & EDGE != 0
            && now & !watch.last == 0
            && self.activity(watch.file, files) == watch.seen;
        (if old { 0 } else { now }, now)
    }

    /// Whether an instance has something to report.
    fn is_ready(&self, instance: usize, found: &mut Found, files: &impl Files) -> bool {
        if found.looked.add(instance)
            && self.watches_of(instance).any(|(_, watch)| self.look(watch, found, files).0 != 0)
        {
            found.ready.add(instance);
        }
        found.ready.has(instance)
    }

    /// Hand up to `limit` reports to `store`, which returns false when the
    /// program's memory is not writable. That report is then kept.
    fn collect(
        &mut self, instance: usize, limit: usize, files: &impl Files,
        mut store: impl FnMut(usize, u32, u64) -> bool,
    ) -> Result<usize, usize> {
        let first = self.first.get(instance).copied().unwrap_or(0);
        let resume = match self.resume.get(instance) {
            Some(&resume) if resume != 0 => resume,
            _ => first,
        };
        let (mut found, mut count, mut place, mut wrapped) = (Found::NOTHING, 0, resume, false);
        loop {
            if place == 0 && !wrapped {
                (place, wrapped) = (first, true);
            }
            if wrapped && place == resume {
                break;
            }
            let Some(index) = listed(place) else { break };
            let Some(mut watch) = self.watches.get(index).copied() else { break };
            let (report, now) = self.look(&watch, &mut found, files);
            if now == 0 {
                watch.last = 0;
            } else if report != 0 {
                if count == limit {
                    // The others come first the next time.
                    if let Some(resume) = self.resume.get_mut(instance) {
                        *resume = place;
                    }
                    break;
                }
                if !store(count, u32::from(report), watch.data) {
                    return Err(count);
                }
                count += 1;
                files.was_reported(watch.file);
                watch.last = now;
                watch.seen = self.activity(watch.file, files);
                if watch.events & ONE_SHOT != 0 {
                    watch.events &= MODES;
                }
            }
            place = watch.next;
            if let Some(slot) = self.watches.get_mut(index) {
                *slot = watch;
            }
        }
        Ok(count)
    }

    /// `epoll_ctl` after its descriptors were checked.
    fn control(
        &mut self, instance: usize, operation: u32, file: u32, fd: u32, events: u32, data: u64,
    ) -> Result<(), i64> {
        const ADD: u32 = 1;
        const DELETE: u32 = 2;
        const MODIFY: u32 = 3;
        if is_instance(file) && fd_table::object_index(file) == instance {
            return Err(EINVAL);
        }
        if operation != DELETE && events & EXCLUSIVE != 0 && (operation == MODIFY || is_instance(file)) {
            return Err(EINVAL);
        }
        let known = self.watches_of(instance)
            .find(|(_, watch)| watch.file == file && watch.fd == fd)
            .map(|(index, watch)| (index, watch.next));
        let new = Watch { owner: instance as u16 + 1, events: events | ALWAYS, file, fd, data, ..Watch::FREE };
        match (operation, known) {
            (ADD, Some(_)) => return Err(EEXIST),
            (ADD, None) => {
                if is_instance(file) {
                    let other = fd_table::object_index(file);
                    if self.reaches(other, instance) || self.above(instance) + self.below(other) > NESTED {
                        return Err(ELOOP);
                    }
                }
                let index = self.watches.iter().take(self.end)
                    .position(|watch| watch.owner == 0).unwrap_or(self.end);
                *self.watches.get_mut(index).ok_or(ENOSPC)? = new;
                self.end = self.end.max(index + 1);
                self.append(instance, index as u16 + 1);
            }
            (DELETE, Some((index, _))) => self.remove(index),
            (MODIFY, Some((index, next))) => {
                if let Some(slot) = self.watches.get_mut(index) {
                    *slot = Watch { next, ..new };
                }
            }
            (DELETE | MODIFY, None) => return Err(ENOENT),
            _ => return Err(EINVAL),
        }
        Ok(())
    }

    /// Put a watch at the end of the list of its instance.
    fn append(&mut self, instance: usize, place: u16) {
        let last = self.watches_of(instance).last().map(|(index, _)| index);
        let link = match last {
            Some(index) => self.watches.get_mut(index).map(|watch| &mut watch.next),
            None => self.first.get_mut(instance),
        };
        if let Some(link) = link {
            *link = place;
        }
    }

    /// Free a watch and take it out of the list of its instance.
    fn remove(&mut self, index: usize) {
        let Some(watch) = self.watches.get(index).copied() else { return };
        let Some(instance) = listed(watch.owner) else { return };
        let before = self.watches_of(instance)
            .find(|(_, other)| listed(other.next) == Some(index)).map(|(before, _)| before);
        let link = match before {
            Some(before) => self.watches.get_mut(before).map(|watch| &mut watch.next),
            None => self.first.get_mut(instance),
        };
        if let Some(link) = link {
            *link = watch.next;
        }
        if let Some(resume) = self.resume.get_mut(instance) {
            if listed(*resume) == Some(index) {
                *resume = watch.next;
            }
        }
        if let Some(slot) = self.watches.get_mut(index) {
            *slot = Watch::FREE;
        }
        while self.end.checked_sub(1).and_then(|last| self.watches.get(last))
            .is_some_and(|watch| watch.owner == 0)
        {
            self.end -= 1;
        }
    }

    /// The last descriptor of a file was closed.
    fn forget(&mut self, file: u32) {
        for index in (0..self.end).rev() {
            if self.watches.get(index).is_some_and(|watch| watch.owner != 0 && watch.file == file) {
                self.remove(index);
            }
        }
    }

    fn release(&mut self, instance: usize) {
        let Some(users) = self.users.get_mut(instance) else { return };
        *users = users.saturating_sub(1);
        if *users != 0 {
            return;
        }
        while let Some(index) = self.first.get(instance).and_then(|&first| listed(first)) {
            self.remove(index);
        }
        self.forget(FD_EPOLL | FD_EVENTFD | fd_table::object_bits(instance));
    }
}

static mut EPOLLS: Epolls = Epolls::NEW;

fn epolls() -> &'static mut Epolls {
    // SAFETY: system calls run one at a time, and no caller keeps this
    // reference while it calls something that takes another one.
    unsafe { &mut *core::ptr::addr_of_mut!(EPOLLS) }
}

/// How often each file changed: what was written to and read from each pipe,
/// what happened to each event counter, and the input of the terminal.
struct Activity {
    written: [u32; fd_table::PIPE_COUNT],
    read: [u32; fd_table::PIPE_COUNT],
    counters: [u32; fd_table::EVENTFD_COUNT],
    terminal: u32,
}

static mut ACTIVITY: Activity = Activity {
    written: [0; fd_table::PIPE_COUNT],
    read: [0; fd_table::PIPE_COUNT],
    counters: [0; fd_table::EVENTFD_COUNT],
    terminal: 0,
};

/// The counter that the readers of a pipe look at if `readers`, else the one
/// for its writers. Other files have only one.
fn counter(state: u32, readers: bool) -> Option<&'static mut u32> {
    // SAFETY: as for `epolls`.
    let activity = unsafe { &mut *core::ptr::addr_of_mut!(ACTIVITY) };
    let index = fd_table::object_index(state);
    if fd_table::is_terminal(state) {
        Some(&mut activity.terminal)
    } else if state & FD_EVENTFD != 0 {
        activity.counters.get_mut(index)
    } else if readers {
        activity.written.get_mut(index)
    } else {
        activity.read.get_mut(index)
    }
}

/// Something was read or written through a descriptor with this state.
pub(super) fn note(state: u32) {
    if let Some(count) = counter(state, state & FD_PIPE_WRITE != 0) {
        *count = count.wrapping_add(1);
    }
}

struct Open;

impl Files for Open {
    fn was_reported(&self, file: u32) {
        super::event_files::was_reported(file);
    }

    fn ready(&self, file: u32, events: u16) -> u16 {
        super::poll::file_readiness(file, events)
    }

    fn activity(&self, file: u32) -> u32 {
        if file & fd_table::FD_SOCKET != 0 {
            return super::sockets::activity(file);
        }
        if file & fd_table::FD_EVENT_FILE != 0 {
            return super::event_files::activity(file);
        }
        if let Some(ends) = super::named_pipes::ends(file) {
            return ends.into_iter().flatten().fold(0, |sum, end| self.activity(end).wrapping_add(sum));
        }
        counter(file, file & FD_PIPE_READ != 0).map_or(0, |count| *count)
    }
}

/// The files as the kernel sees them when it looks at a waiting thread. Which signals
/// a `signalfd` would tell is known only while the thread runs. So this only says
/// whether there are any, and the thread looks itself.
struct FromOutside(bool);

impl Files for FromOutside {
    fn ready(&self, file: u32, events: u16) -> u16 {
        if super::event_files::is_about_signals(file) {
            if self.0 { events } else { 0 }
        } else {
            Open.ready(file, events)
        }
    }

    fn activity(&self, file: u32) -> u32 {
        Open.activity(file)
    }
}

/// Whether `epoll_wait` may return something in a thread that waits. `found` is only
/// for threads that are alike in `has_signals`.
#[cfg(target_os = "none")]
pub(super) fn is_ready_outside(state: u32, has_signals: bool, found: &mut Found) -> bool {
    epolls().is_ready(fd_table::object_index(state), found, &FromOutside(has_signals))
}

/// Whether `epoll_wait` would return something.
pub(super) fn is_ready(state: u32) -> bool {
    epolls().is_ready(fd_table::object_index(state), &mut { Found::NOTHING }, &Open)
}

pub(super) fn acquire(state: u32) {
    if let Some(users) = epolls().users.get_mut(fd_table::object_index(state)) {
        *users += 1;
    }
}

pub(super) fn release(state: u32) {
    epolls().release(fd_table::object_index(state));
}

/// Nobody has this file open any more.
pub(super) fn forget(state: u32) {
    epolls().forget(state & FD_TYPE_MASK);
}

/// The file behind a descriptor, or nothing if it cannot be waited for.
fn watchable(state: u32) -> Option<u32> {
    if fd_table::is_terminal(state) {
        return Some(u32::from(FD_CONSOLE));
    }
    if super::named_pipes::ends(state).is_some() {
        return Some(state & FD_TYPE_MASK);
    }
    let waits = FD_EVENTFD | FD_PIPE_READ | FD_PIPE_WRITE;
    let other = state & fd_table::FD_EXT4_READ != 0 || fd_table::device_index(state).is_some();
    (state & waits != 0 && !other).then_some(state & FD_TYPE_MASK)
}

fn open_file(fd: u64) -> Result<u32, i64> {
    match fd_table::kernel_user_fd_state_impl(u64::from(fd as u32)) {
        0 => Err(EBADF),
        state => Ok(state),
    }
}

/// `epoll_create1`.
pub(super) fn create(flags: u32) -> i64 {
    const O_CLOEXEC: u32 = 0x80000;
    if flags & !O_CLOEXEC != 0 {
        return EINVAL;
    }
    let fd = fd_table::kernel_user_fd_lowest_free_impl(0);
    if fd >= fd_table::NOFILE_LIMIT as u64 {
        return EMFILE;
    }
    let Some(instance) = epolls().users.iter().position(|&users| users == 0) else { return ENFILE };
    let state = FD_EPOLL | FD_EVENTFD | fd_table::object_bits(instance);
    acquire(state);
    fd_table::kernel_user_fd_store_impl(fd, state | if flags == 0 { 0 } else { !FD_TYPE_MASK & 0xff });
    fd as i64
}

/// `epoll_create`, whose size only has to be positive.
pub(super) fn create_sized(size: u64) -> i64 {
    if size as i32 <= 0 { EINVAL } else { create(0) }
}

/// The size of `struct epoll_event`, which is packed.
const EVENT: u64 = 12;

/// `epoll_ctl(epfd, operation, fd, event)`.
pub(super) fn control(epfd: u64, operation: u64, fd: u64, event: u64) -> i64 {
    const DELETE: u32 = 2;
    const EPERM: i64 = -1;
    let operation = operation as u32;
    let (mut events, mut data) = (0, 0);
    if operation != DELETE {
        if super::plan_query::kernel_user_range_readable(event, EVENT) == 0 {
            return EFAULT;
        }
        // SAFETY: the whole record was just checked; it may be unaligned.
        (events, data) = unsafe {
            ((event as *const u32).read_unaligned(), ((event + 4) as *const u64).read_unaligned())
        };
    }
    let checked = || {
        let epoll = open_file(epfd)?;
        let file = watchable(open_file(fd)?).ok_or(EPERM)?;
        if !is_instance(epoll) {
            return Err(EINVAL);
        }
        Ok((fd_table::object_index(epoll), file))
    };
    let result = checked().and_then(|(instance, file)| {
        epolls().control(instance, operation, file, fd as u32, events, data)
    });
    result.err().unwrap_or(0)
}

/// `epoll_wait`, `epoll_pwait` and `epoll_pwait2`.
pub(super) fn wait(frame: &super::IrqFrame) -> i64 {
    use super::{nr, poll};
    let checked = || {
        let limit = if frame.rax == nr::EPOLL_PWAIT2 {
            poll::time_limit(frame.r10, 1)?
        } else {
            u64::try_from(frame.r10 as i32).ok().map(|limit| limit * 1_000_000)
        };
        let count = frame.rdx as i32;
        if !(1..=i32::MAX / EVENT as i32).contains(&count) {
            return Err(EINVAL);
        }
        let epoll = open_file(frame.rdi)?;
        if !is_instance(epoll) {
            return Err(EINVAL);
        }
        if frame.rax != nr::EPOLL_WAIT {
            poll::use_mask(frame.r8, frame.r9)?;
        }
        Ok((limit, count as usize, fd_table::object_index(epoll)))
    };
    let (limit, count, instance) = match checked() {
        Ok(checked) => checked,
        Err(error) => return error,
    };
    let store = |index: usize, events: u32, data: u64| {
        let Some(address) = frame.rsi.checked_add(index as u64 * EVENT) else { return false };
        if super::plan_query::kernel_user_range_writable(address, EVENT) == 0 {
            return false;
        }
        // SAFETY: the whole record was just checked; it may be unaligned.
        unsafe {
            (address as *mut u32).write_unaligned(events);
            ((address + 4) as *mut u64).write_unaligned(data);
        }
        true
    };
    match epolls().collect(instance, count, &Open, store) {
        Err(0) => EFAULT,
        Ok(0) => {
            poll::await_file(frame.rdi, POLLIN);
            poll::wait(limit);
            0
        }
        Ok(count) | Err(count) => count as i64,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    const OUT: u32 = 4;
    const IN: u32 = 1;
    const ADD: u32 = 1;
    const DELETE: u32 = 2;
    const MODIFY: u32 = 3;

    /// Files 0 to 3: what is ready and how often it changed.
    #[derive(Default)]
    struct Mock([Cell<(u16, u32)>; 4]);

    impl Mock {
        fn set(&self, file: usize, ready: u32) {
            let (_, count) = self.0[file].get();
            self.0[file].set((ready as u16, count + 1));
        }
    }

    impl Files for Mock {
        fn ready(&self, file: u32, _events: u16) -> u16 {
            self.0[fd_table::object_index(file)].get().0
        }
        fn activity(&self, file: u32) -> u32 {
            self.0[fd_table::object_index(file)].get().1
        }
    }

    fn file(index: usize) -> u32 {
        FD_PIPE_READ | fd_table::object_bits(index)
    }

    fn instance(index: usize) -> u32 {
        FD_EPOLL | FD_EVENTFD | fd_table::object_bits(index)
    }

    fn new() -> Box<Epolls> {
        let mut epolls = Box::new(Epolls::NEW);
        epolls.users[..4].fill(1);
        epolls
    }

    fn look(epolls: &mut Epolls, instance: usize, limit: usize, files: &Mock) -> Vec<(u32, u64)> {
        let mut found = Vec::new();
        let count = epolls.collect(instance, limit, files, |index, events, data| {
            assert_eq!(index, found.len());
            found.push((events, data));
            true
        });
        assert_eq!(count, Ok(found.len()));
        found
    }

    #[test]
    fn a_level_is_reported_until_it_is_gone() {
        let (mut epolls, files) = (new(), Mock::default());
        epolls.control(0, ADD, file(1), 7, IN, 70).unwrap();
        assert_eq!(look(&mut epolls, 0, 8, &files), []);
        files.set(1, IN | OUT);
        assert_eq!(look(&mut epolls, 0, 8, &files), [(IN, 70)]);
        assert_eq!(look(&mut epolls, 0, 8, &files), [(IN, 70)]);
        // A hang-up needs no asking.
        files.set(1, 0x10);
        assert_eq!(look(&mut epolls, 0, 8, &files), [(0x10, 70)]);
        assert_eq!(look(&mut epolls, 1, 8, &files), []);
    }

    #[test]
    fn an_edge_is_reported_once_for_each_change() {
        let (mut epolls, files) = (new(), Mock::default());
        epolls.control(0, ADD, file(1), 7, IN | EDGE, 70).unwrap();
        files.set(1, IN);
        assert_eq!(look(&mut epolls, 0, 8, &files), [(IN, 70)]);
        assert_eq!(look(&mut epolls, 0, 8, &files), []);
        // It was read and written again before the next look.
        files.set(1, IN);
        assert_eq!(look(&mut epolls, 0, 8, &files), [(IN, 70)]);
        // The same without a count, but seen empty in between.
        files.0[1].set((0, 2));
        assert_eq!(look(&mut epolls, 0, 8, &files), []);
        files.0[1].set((IN as u16, 2));
        assert_eq!(look(&mut epolls, 0, 8, &files), [(IN, 70)]);
    }

    #[test]
    fn one_shot_watches_rest_until_they_are_changed() {
        let (mut epolls, files) = (new(), Mock::default());
        files.set(1, IN | 0x10);
        epolls.control(0, ADD, file(1), 7, IN | ONE_SHOT, 70).unwrap();
        assert_eq!(look(&mut epolls, 0, 8, &files), [(IN | 0x10, 70)]);
        assert_eq!(look(&mut epolls, 0, 8, &files), []);
        epolls.control(0, MODIFY, file(1), 7, IN | ONE_SHOT, 71).unwrap();
        assert_eq!(look(&mut epolls, 0, 8, &files), [(IN | 0x10, 71)]);
    }

    #[test]
    fn short_looks_take_turns() {
        let (mut epolls, files) = (new(), Mock::default());
        for index in 0..3 {
            files.set(index, IN);
            epolls.control(0, ADD, file(index), index as u32, IN, index as u64).unwrap();
        }
        let mut order = Vec::new();
        for _ in 0..3 {
            order.extend(look(&mut epolls, 0, 2, &files).iter().map(|&(_, data)| data));
        }
        assert_eq!(order, [0, 1, 2, 0, 1, 2]);
        // What could not be stored is reported again.
        assert_eq!(epolls.collect(0, 8, &files, |index, _, _| index < 2), Err(2));
    }

    #[test]
    fn instances_may_watch_each_other_but_not_in_a_circle() {
        let (mut epolls, files) = (new(), Mock::default());
        epolls.control(0, ADD, instance(1), 5, IN | EDGE, 1).unwrap();
        epolls.control(1, ADD, instance(2), 6, IN, 2).unwrap();
        epolls.control(2, ADD, file(3), 7, IN, 3).unwrap();
        assert_eq!(epolls.control(0, ADD, instance(0), 4, IN, 0), Err(EINVAL));
        assert_eq!(epolls.control(2, ADD, instance(0), 4, IN, 0), Err(ELOOP));
        let ready = |epolls: &Epolls, files: &Mock| {
            let mut found = Found::NOTHING;
            [0, 1, 2].map(|instance| epolls.is_ready(instance, &mut found, files))
        };
        assert_eq!(ready(&epolls, &files), [false; 3]);
        files.set(3, IN);
        assert_eq!(ready(&epolls, &files), [true; 3]);
        assert_eq!(look(&mut epolls, 0, 8, &files), [(IN, 1)]);
        assert_eq!(look(&mut epolls, 0, 8, &files), []);
        files.set(3, IN);
        assert_eq!(look(&mut epolls, 0, 8, &files), [(IN, 1)]);
        // The end of the instance in the middle ends both of its watches.
        epolls.release(1);
        assert_eq!(epolls.all().count(), 1);
    }

    #[test]
    fn only_five_instances_watch_each_other_in_a_row() {
        let mut epolls = new();
        for index in [0, 1, 3, 4] {
            epolls.control(index, ADD, instance(index + 1), 5, IN, 0).unwrap();
        }
        // 0, 1, 2 and 3, 4, 5 would be six.
        assert_eq!(epolls.control(2, ADD, instance(3), 5, IN, 0), Err(ELOOP));
        epolls.control(2, ADD, instance(4), 5, IN, 0).unwrap();
        assert_eq!(epolls.control(5, ADD, instance(6), 5, IN, 0), Err(ELOOP));
    }

    #[test]
    fn a_look_goes_on_after_the_watch_that_was_next_is_gone() {
        let (mut epolls, files) = (new(), Mock::default());
        for index in 0..4 {
            files.set(index, IN);
            epolls.control(0, ADD, file(index), index as u32, IN, index as u64).unwrap();
            epolls.control(INSTANCES - 1, ADD, file(index), index as u32, IN, 10 + index as u64).unwrap();
        }
        assert_eq!(look(&mut epolls, 0, 1, &files), [(IN, 0)]);
        epolls.control(0, DELETE, file(1), 1, 0, 0).unwrap();
        assert_eq!(look(&mut epolls, 0, 8, &files), [(IN, 2), (IN, 3), (IN, 0)]);
        // The last one is gone, so the next look starts at the first again.
        assert_eq!(look(&mut epolls, 0, 2, &files), [(IN, 2), (IN, 3)]);
        epolls.control(0, DELETE, file(0), 0, 0, 0).unwrap();
        assert_eq!(look(&mut epolls, 0, 8, &files), [(IN, 2), (IN, 3)]);
        // The other instance has kept all of its own.
        assert_eq!(look(&mut epolls, INSTANCES - 1, 8, &files).len(), 4);
        epolls.forget(file(2));
        epolls.release(0);
        assert_eq!(epolls.all().count(), 3);
        epolls.release(INSTANCES - 1);
        assert_eq!(epolls.end, 0);
    }

    #[test]
    fn a_watch_is_known_by_its_file_and_number() {
        let mut epolls = new();
        assert_eq!(epolls.control(0, DELETE, file(1), 7, 0, 0), Err(ENOENT));
        assert_eq!(epolls.control(0, MODIFY, file(1), 7, IN, 0), Err(ENOENT));
        assert_eq!(epolls.control(0, 9, file(1), 7, IN, 0), Err(EINVAL));
        epolls.control(0, ADD, file(1), 7, IN, 0).unwrap();
        assert_eq!(epolls.control(0, ADD, file(1), 7, IN, 0), Err(EEXIST));
        epolls.control(0, ADD, file(1), 8, IN, 0).unwrap();
        epolls.control(0, DELETE, file(1), 7, 0, 0).unwrap();
        epolls.forget(file(1));
        assert_eq!(epolls.control(0, DELETE, file(1), 8, 0, 0), Err(ENOENT));
        for fd in 0..WATCHES as u32 {
            epolls.control(0, ADD, file(1), fd, IN, 0).unwrap();
        }
        assert_eq!(epolls.control(0, ADD, file(2), 0, IN, 0), Err(ENOSPC));
    }

    #[test]
    fn regular_files_and_devices_cannot_be_watched() {
        assert_eq!(watchable(fd_table::FD_EXT4_READ | 5), None);
        assert_eq!(watchable(fd_table::FD_EXT4_DIR | 1), None);
        assert_eq!(watchable(fd_table::FD_DEVICE | 1), None);
        assert_eq!(watchable(fd_table::FD_CONSOLE_NONBLOCK | 0x80), Some(1));
        assert_eq!(watchable(file(9) | 0x80), Some(file(9)));
        assert_eq!(watchable(instance(2)), Some(instance(2)));
    }
}
