//! What the running system puts into `/proc`.

use super::super::{
    access, brk, clock_entry, credentials, devices, event_files, fd_table, getcwd, groups, own_files, places::{self, Place}, prctl, seccomp, signal_state, sysinfo, view,
    system_files::{Line, Output},
};
use super::{is_one_thread, descriptor, expendable, is_private, namespace_name, push_abilities, short, thread, what, Mapping, What, BEHIND};
use crate::elf64::plan::{Addresses, PROCESS_STACK_TOP};
use crate::syscall::i386::COPIES;
use crate::fs::ext4_permissions::{capabilities_over, filesystem_ids, LINUX_CAP_DAC_OVERRIDE};
use crate::mm::user_memory::{kernel as memory, Region, PAGE, USER_END};
use crate::namespaces::{self, Kind, Namespaces, CAP_SYS_ADMIN};
use crate::process::{kernel as processes, Held, Process, State, PROCESSES};
use crate::syscall::mapping::Records;
use crate::process::processors::kernel as processors;
use crate::syscall::{affinity, utsname};
use crate::user_capabilities::{self, Stored};

const ENOENT: i64 = -2;
const ESRCH: i64 = -3;
const EACCES: i64 = -13;
const CAP_SYS_RESOURCE: u32 = 24;
const EINVAL: i64 = -22;
/// What programs expect a clock tick to be.
const TICKS: u64 = 100;
/// Shown in place of the path of a file whose name is gone.
const DELETED: &[u8] = b"/ (deleted)";

pub fn caller() -> (u32, u32) {
    let own = processes::running();
    (own.pid, own.thread)
}

pub fn process_of(thread: u32) -> Option<u32> {
    processes::listed(thread).map(|process| process.pid)
}

pub fn thread_at(place: usize) -> Option<Option<u32>> {
    (place < PROCESSES).then(|| processes::entry(place).filter(Process::exists).map(|process| process.thread))
}

pub fn has_descriptor(thread: u32, descriptor: u32) -> bool {
    state_of(thread, descriptor) != 0
}

/// How far the descriptors of a process can go.
pub fn room(thread: u32) -> usize {
    processes::listed(thread).filter(Process::alive).map_or(0, |process| fd_table::whole::room(&process))
}

/// What a descriptor of a living process stands for, or zero.
fn state_of(thread: u32, descriptor: u32) -> u32 {
    let process = processes::listed(thread).filter(Process::alive);
    process.map_or(0, |process| fd_table::state_of(&process, descriptor))
}

/// A thread and one of its process that lives, or an error if all have ended.
struct Subject {
    shown: Process,
    living: Option<Process>,
}

impl Subject {
    fn of(row: usize) -> Result<Self, i64> {
        Self::of_thread(thread(row))
    }

    fn of_thread(thread: u32) -> Result<Self, i64> {
        let shown = processes::listed(thread).ok_or(ESRCH)?;
        let living = if shown.alive() {
            Some(shown)
        } else {
            (0..PROCESSES).filter_map(processes::entry).find(|process| process.alive() && process.pid == shown.pid)
        };
        Ok(Self { shown, living })
    }

    fn records(&self) -> Option<&'static Records> {
        processes::records_of(self.living.as_ref()?)
    }

    fn root(&self) -> Option<u64> {
        Some(match self.living?.root {
            0 => memory::current_root(),
            root => root,
        })
    }

    /// One of the kernel's variables for each process.
    fn variable<T: Copy>(&self, address: u64) -> Option<T> {
        // SAFETY: all callers name plain numbers, whose types are right.
        unsafe { processes::variable(self.living.as_ref()?, address) }
    }

    /// Real, effective, saved users and then groups.
    fn ids(&self) -> [u32; 6] {
        let user = self.shown.real_user;
        self.variable(credentials::ids_address()).unwrap_or([user, user, user, 0, 0, 0])
    }

    fn namespaces(&self) -> Namespaces {
        if self.shown.pid == processes::running().pid { namespaces::own() } else { self.shown.namespaces }
    }

    fn name(&self) -> [u8; 16] {
        // SAFETY: the name is plain bytes.
        let own = self.shown.alive().then(|| unsafe { processes::variable(&self.shown, prctl::name_address()) });
        own.flatten().unwrap_or([0; 16])
    }

    fn state(&self) -> u8 {
        match self.shown.state {
            _ if self.shown.alive() && self.shown.held != Held::No => b't',
            State::Zombie(_) | State::Ended(_) | State::Free => b'Z',
            State::Ready | State::Arrived(_) => b'R',
            State::Disk(..) => b'D',
            _ => b'S',
        }
    }

    fn threads(&self) -> u64 {
        (0..PROCESSES).filter_map(processes::entry)
            .filter(|process| process.exists() && process.pid == self.shown.pid).count() as u64
    }

    /// The next range of memory with equal rights.
    fn region(&self, from: u64) -> Option<Region> {
        let root = self.root()?;
        memory::with_current(|space| {
            space.root = root;
            space.region(from)
        })
    }

    /// How many pages the process has, and how many of them are in memory.
    fn pages(&self) -> (u64, u64) {
        self.root().map_or((0, 0), |root| memory::with_current(|space| {
            space.root = root;
            let sizes = space.sizes();
            (sizes.mapped, sizes.present)
        }))
    }
}

/// Like Linux, let only the same user look into a process, if it has no right
/// that the caller has not, and who has the right to look into others.
pub fn may_look_into(thread: u32) -> Result<(), i64> {
    const CAP_SYS_PTRACE: u32 = 19;
    let subject = Subject::of_thread(thread)?;
    if subject.shown.pid == processes::running().pid {
        return Ok(());
    }
    let caller = credentials::caller();
    let users = subject.namespaces().users;
    let [real, effective, saved, groups @ ..] = subject.ids();
    let is_same = [real, effective, saved] == [caller.user; 3]
        && (subject.living.is_none() || groups == [caller.group; 3]);
    let has_more = subject.variable::<Stored>(user_capabilities::address())
        .is_some_and(|stored| stored.sets().permitted & !caller.capabilities != 0);
    if is_same && users == caller.users && !has_more || namespaces::has(&caller, users, CAP_SYS_PTRACE) {
        Ok(())
    } else {
        Err(EACCES)
    }
}

fn may_look(row: usize) -> Result<(), i64> {
    may_look_into(thread(row))
}

/// Whether the caller may write to this file of a process.
pub fn may_write(row: usize) -> bool {
    if !matches!(what(row), What::UserMap | What::GroupMap | What::GroupRule | What::Expendable) {
        return false;
    }
    let (user, group) = owner(row);
    let is_owner = filesystem_ids().0 == user || capabilities_over(user, group) & 1 << LINUX_CAP_DAC_OVERRIDE != 0;
    // Linux checks this for the maps when they are written.
    is_owner && (what(row) != What::GroupRule || Subject::of(row).is_ok_and(|subject| {
        namespaces::has(&credentials::caller(), subject.namespaces().users, CAP_SYS_ADMIN)
    }))
}

pub fn write(row: usize, text: &[u8]) -> i64 {
    let subject = match Subject::of(row) {
        Ok(subject) => subject,
        Err(error) => return error,
    };
    let users = subject.namespaces().users;
    let result = match what(row) {
        What::UserMap => namespaces::set_map(users, Kind::User, text, &credentials::caller()),
        What::GroupMap => namespaces::set_map(users, Kind::Group, text, &credentials::caller()),
        What::GroupRule => namespaces::write_group_rule(users, text),
        What::Expendable => expendable(text).ok_or(EINVAL).and_then(|wanted| {
            let may_lower = namespaces::has(&credentials::caller(), 0, CAP_SYS_RESOURCE);
            processes::set_expendable(subject.shown.pid, wanted, may_lower)
        }),
        _ => Err(EACCES),
    };
    result.map_or_else(|error| error, |()| text.len() as i64)
}

/// The number of a namespace, as for a file. Those that exist from the start
/// have the numbers that they have on Linux.
fn namespace_number(row: usize) -> Option<u32> {
    const NEW: u32 = 0xF000_0100;
    let subject = Subject::of(row).ok()?;
    subject.living?;
    let own = subject.namespaces();
    let (number, first) = match namespace_name(row).as_ref() {
        b"user" => (own.users, 0xEFFF_FFFD),
        b"net" => (own.network.number, 0xEFFF_FFF9),
        b"ipc" => (own.ipc, 0xEFFF_FFFF),
        b"pid" => (subject.shown.space, 0xEFFF_FFFC),
        b"mnt" => (own.mounts.number, 0xEFFF_FFF8),
        _ => (0, 0xEFFF_FFFE),
    };
    Some(if number == 0 { first } else { NEW.wrapping_add(number) })
}

pub fn inode(row: usize) -> u32 {
    let namespace = if what(row) == What::Namespace && row & BEHIND != 0 { namespace_number(row) } else { None };
    namespace.unwrap_or_else(|| short(row))
}

pub fn permission(row: usize) -> i64 {
    if is_private(row) { may_look(row).err().unwrap_or(0) } else { 0 }
}

/// Everything about a process belongs to its user.
pub fn owner(row: usize) -> (u32, u32) {
    match (thread(row), Subject::of(row)) {
        (0, _) | (_, Err(_)) => (0, 0),
        (_, Ok(subject)) => {
            let [_, user, _, _, group, _] = subject.ids();
            (user, group)
        }
    }
}

/// The file that a process runs, or one of its directories.
fn place(row: usize) -> Result<Place, i64> {
    let subject = Subject::of(row)?;
    let is_own = subject.shown.pid == processes::running().pid;
    match what(row) {
        What::Program => {
            let file = subject.records().and_then(Records::program).ok_or(ENOENT)?;
            crate::syscall::ext4_user::mapping_row(file).map(Place::Disk).ok_or(ENOENT)
        }
        What::Directory if is_own => Ok(places::current()),
        What::Directory => Ok(Place::from_word(subject.living.ok_or(ENOENT)?.directory)),
        _ if is_own => Ok(places::root()),
        _ => Ok(Place::from_word(subject.living.ok_or(ENOENT)?.top)),
    }
}

/// What opening one of the links to open files leads to.
pub fn link_target(row: usize) -> Result<own_files::Target, i64> {
    may_look(row)?;
    match what(row) {
        What::Descriptor => own_files::open_file(state_of(thread(row), descriptor(row))),
        What::Namespace => Ok(own_files::Target::System(row | BEHIND)),
        _ => place(row)?.target(),
    }
}

/// The state of the descriptor that such a link is about.
pub fn opened_state(row: usize) -> Option<u32> {
    (what(row) == What::Descriptor).then(|| state_of(thread(row), descriptor(row)))
}

/// The text of such a link.
pub(in crate::syscall) fn push_opened(row: usize, output: &mut Output) -> Result<(), i64> {
    may_look(row)?;
    match what(row) {
        What::Descriptor => push_descriptor(state_of(thread(row), descriptor(row)), output),
        What::Namespace => {
            let mut line = <Line>::EMPTY;
            line.push(namespace_name(row).as_ref());
            line.push(b":[");
            line.push_number(namespace_number(row).ok_or(ENOENT)?.into(), 10);
            line.push(b"]");
            output.push(line.text());
        }
        _ => push_place(place(row)?, output),
    }
    Ok(())
}

fn push_place(place: Place, output: &mut Output) {
    if let Ok(own_files::Target::Disk(row)) = place.target() {
        return push_path(row, output);
    }
    let mut line = <Line>::EMPTY;
    places::push(&mut line, place);
    output.push(line.text());
}

/// The absolute path of a file on the disk.
fn push_path(row: u64, output: &mut Output) {
    let mut path = [0; getcwd::PATH_MAX];
    match getcwd::path_of(row, &mut path) {
        Some(path) => output.push(path),
        // Its name is gone.
        None => output.push(DELETED),
    }
}

fn push_descriptor(state: u32, output: &mut Output) {
    if view::is_private() && own_files::open_file(state).is_ok_and(|target| !matches!(target, own_files::Target::Unnamed(_))) {
        let mut path = [0; getcwd::PATH_MAX];
        return output.push(view::path_of_opened(state, &mut path).unwrap_or(DELETED));
    }
    let mut line = <Line>::EMPTY;
    if let Some((row, _)) = event_files::system_file(state) {
        places::push(&mut line, Place::System(row));
    } else if let Some(node) = devices::of_descriptor(state) {
        line.push(b"/dev/");
        line.push(node.path());
    } else if let Ok(row) = access::row_from_state(state) {
        return push_path(row, output);
    } else {
        let has = |bits| state & bits != 0;
        let mut is_numbered = false;
        if has(fd_table::FD_SOCKET) {
            line.push(b"socket:[");
            is_numbered = true;
        } else if has(fd_table::FD_EPOLL) {
            line.push(b"anon_inode:[eventpoll]");
        } else if has(fd_table::FD_EVENT_FILE) {
            event_files::push_kind(state, &mut line);
        } else if has(fd_table::FD_EVENTFD) {
            line.push(b"anon_inode:[eventfd]");
        } else {
            line.push(b"pipe:[");
            is_numbered = true;
        }
        if is_numbered {
            line.push_number(fd_table::object_number(state).into(), 10);
            line.push(b"]");
        }
    }
    output.push(line.text());
}

pub fn read(row: usize, position: &mut u64, buffer: u64, room: u64) -> i64 {
    let mut output = Output::new(*position, buffer, room);
    let result = match what(row) {
        What::Processor => {
            active_processors().for_each(|index| push_processor(index, &mut output));
            Ok(())
        }
        What::Memory => {
            push_memory(&mut output);
            Ok(())
        }
        What::FileSystems => {
            output.push(b"nodev\tsysfs\nnodev\ttmpfs\nnodev\tproc\n\text4\n");
            Ok(())
        }
        What::Uptime => {
            push_uptime(&mut output);
            Ok(())
        }
        What::Load => {
            push_load(&mut output);
            Ok(())
        }
        What::Version => {
            for text in [utsname::field(0), b" version ", utsname::field(2), b" ", utsname::field(3), b"\n"] {
                output.push(text);
            }
            Ok(())
        }
        What::Totals => {
            push_totals(&mut output);
            Ok(())
        }
        What::Namespace => Err(EINVAL),
        What::Contents => may_read(row).and_then(|()| push_contents(&Subject::of(row)?, &mut output)),
        What::Position => may_read(row).and_then(|()| push_position(state_of(thread(row), descriptor(row)), &mut output)),
        _ => may_read(row).and_then(|()| Subject::of(row)).map(|subject| push_process(row, &subject, &mut output)),
    };
    match result.and(output.finish()) {
        Ok(count) => {
            *position += count;
            count as i64
        }
        Err(error) => error,
    }
}

/// Where a program reads in an open file, and how it was opened.
fn push_position(state: u32, output: &mut Output) -> Result<(), i64> {
    if state == 0 {
        return Err(ENOENT);
    }
    let mut line = <Line>::EMPTY;
    line.push(b"pos:\t");
    line.push_number(event_files::directory_position(state).map_or_else(|| fd_table::position(state), |position| *position), 10);
    line.push(b"\nflags:\t0");
    line.push_number(fd_table::status_flags(state) as u64, 8);
    line.push(b"\n");
    output.push(line.text());
    Ok(())
}

fn may_read(row: usize) -> Result<(), i64> {
    if is_private(row) { may_look(row) } else { Ok(()) }
}

fn push_process(row: usize, subject: &Subject, output: &mut Output) {
    match what(row) {
        What::Arguments => push_text(subject, subject.records().map(|records| records.arguments), output),
        What::Environment => push_text(subject, subject.records().map(|records| records.environment), output),
        What::Vector => push_text(subject, subject.records().map(|records| records.vector), output),
        What::Name => {
            output.push(word(&subject.name()));
            output.push(b"\n");
        }
        What::Maps => push_maps(row, subject, output),
        What::Numbers => push_numbers(subject, !is_one_thread(row), output),
        What::Sizes => {
            let (all, present) = subject.pages();
            let mut line = <Line>::EMPTY;
            for number in [all, present, 0, 0, 0, all] {
                line.push_number(number, 10);
                line.push(b" ");
            }
            line.push(b"0\n");
            output.push(line.text());
        }
        What::Status => push_status(subject, output),
        What::ControlGroup => output.push(b"0::/\n"),
        What::UserMap => push_map(subject, Kind::User, output),
        What::GroupMap => push_map(subject, Kind::Group, output),
        What::GroupRule => output.push(namespaces::group_rule(subject.namespaces().users)),
        What::Expendable => {
            let [number, _] = subject.shown.expendable;
            let mut line = <Line>::EMPTY;
            line.push(if number < 0 { b"-" } else { b"" });
            line.push_number(number.unsigned_abs().into(), 10);
            line.push(b"\n");
            output.push(line.text());
        }
        What::Mounts | What::MountDetails if view::is_private() => {
            view::push_mounts(what(row) == What::MountDetails, output);
        }
        What::Mounts => output.push(
            b"/dev/root / ext4 rw,relatime 0 0\nsysfs /sys sysfs rw,relatime 0 0\nproc /proc proc rw,relatime 0 0\n",
        ),
        What::MountDetails => output.push(
            b"1 1 0:0 / / rw,relatime - ext4 /dev/root rw\n2 1 0:1 / /sys rw,relatime - sysfs sysfs rw\n\
              3 1 0:2 / /proc rw,relatime - proc proc rw\n",
        ),
        _ => {}
    }
}

/// The map of a namespace, in the columns that Linux has.
fn push_map(subject: &Subject, kind: Kind, output: &mut Output) {
    let users = subject.namespaces().users;
    for range in (0..).map_while(|index| namespaces::shown_range(users, kind, index)) {
        let mut line = <Line>::EMPTY;
        for (number, end) in [(range.inside, b" "), (range.outside, b" "), (range.count, b"\n")] {
            let mut digits = <Line>::EMPTY;
            digits.push_number(number.into(), 10);
            for _ in digits.text().len()..10 {
                line.push(b" ");
            }
            line.push(digits.text());
            line.push(end);
        }
        output.push(line.text());
    }
}

/// The text before the first NUL.
fn word(text: &[u8]) -> &[u8] {
    text.split(|&byte| byte == 0).next().unwrap_or(&[])
}

/// `mem`: the memory from the address that is the position in the file.
fn push_contents(subject: &Subject, output: &mut Output) -> Result<(), i64> {
    const EIO: i64 = -5;
    let Some(root) = subject.root() else { return Ok(()) };
    let mut from = output.pass(u64::MAX);
    let mut bytes = [0; 256];
    let mut any = output.is_full();
    while !output.is_full() {
        let count = memory::read(root, from, &mut bytes);
        output.push(bytes.get(..count).unwrap_or(&[]));
        any |= count != 0;
        from += count as u64;
        if count < bytes.len() {
            break;
        }
    }
    if any { Ok(()) } else { Err(EIO) }
}

/// A part of the process's own memory.
fn push_text(subject: &Subject, range: Option<(u64, u64)>, output: &mut Output) {
    let (Some((start, end)), Some(root)) = (range, subject.root()) else { return };
    let mut from = start + output.pass(end.saturating_sub(start));
    while from < end && !output.is_full() {
        let mut bytes = [0; 256];
        let wanted = (end - from).min(bytes.len() as u64) as usize;
        let Some(part) = bytes.get_mut(..wanted) else { return };
        let count = memory::read(root, from, part);
        if count == 0 {
            return;
        }
        output.push(part.get(..count).unwrap_or(&[]));
        from += count as u64;
    }
}

/// Where a program that reads `maps` in pieces has come to: the file, a position
/// in it where a line begins, and the address from which that line tells.
struct Reached {
    row: usize,
    position: u64,
    from: u64,
}

static mut REACHED: Reached = Reached { row: 0, position: 0, from: 0 };

fn reached() -> &'static mut Reached {
    let address = address!(REACHED);
    // SAFETY: only one system call at a time uses it.
    unsafe {
        &mut *(address as *mut Reached)
    }
}

fn push_maps(row: usize, subject: &Subject, output: &mut Output) {
    let Some(records) = subject.records() else { return };
    let heap: u64 = subject.variable(brk::heap_base_address()).unwrap_or(0);
    let reached = reached();
    let mut from = 0;
    // Do not look through all of the memory again for every piece.
    if reached.row == row && reached.position <= output.position() {
        from = reached.from;
        output.pass(reached.position);
    }
    while let Some(region) = subject.region(from) {
        from = region.start;
        if from == COPIES {
            // The program does not know of it.
            from = region.end;
            continue;
        }
        while from < region.end {
            (reached.row, reached.position, reached.from) = (row, output.told(), from);
            let (mut end, origin) = records.part(from, region.end);
            if from < heap && heap < end {
                end = heap;
            }
            let disk = origin.and_then(|(file, _)| crate::syscall::ext4_user::mapping_row(file));
            let is_stack = region.end == PROCESS_STACK_TOP || region.end == Addresses::of(1).stack_top;
            let is_library = origin.is_some_and(|(file, _)| crate::syscall::vdso::is_library(file));
            let is_heap = disk.is_none() && from == heap;
            let Region { access, shared, .. } = region;
            let mut line = <Line>::EMPTY;
            Mapping {
                start: from, end, rights: [access.read, access.write, access.execute], shared,
                offset: origin.map_or(0, |(_, offset)| offset), inode: disk.map_or(0, getcwd::inode_of),
            }.push(&mut line, disk.is_some() || is_stack || is_heap || is_library);
            output.push(line.text());
            if let Some(disk) = disk {
                push_path(disk, output);
            } else if is_heap {
                output.push(b"[heap]");
            } else if is_stack {
                output.push(b"[stack]");
            } else if is_library {
                output.push(b"[vdso]");
            }
            output.push(b"\n");
            if output.is_full() {
                return;
            }
            from = end;
        }
    }
    (reached.row, reached.position, reached.from) = (row, output.told(), USER_END);
}

/// Clock ticks from the start of the computer to this processor time.
fn ticks(time: u64) -> u64 {
    let (base, _, _) = clock_entry::clock_snapshot();
    length_in_ticks(time.saturating_sub(base))
}

fn length_in_ticks(passed: u64) -> u64 {
    let (_, hz, _) = clock_entry::clock_snapshot();
    if hz == 0 { 0 } else { passed / hz * TICKS + passed % hz * TICKS / hz }
}

/// How long the programs ran on this processor and how long it had nothing to do.
fn busy_and_idle(processor: usize) -> (u64, u64) {
    let busy = length_in_ticks(processes::busy_time(processor));
    (busy, ticks(processes::time()).saturating_sub(busy))
}

/// That of all processors together.
fn all_busy_and_idle() -> (u64, u64) {
    active_processors().map(busy_and_idle).fold((0, 0), |all, one| (all.0 + one.0, all.1 + one.1))
}

fn active_processors() -> impl Iterator<Item = usize> {
    let active = affinity::active();
    (0..u64::BITS as usize).filter(move |index| active >> index & 1 != 0)
}

/// How long the computer runs, and how long it had nothing to do.
fn push_uptime(output: &mut Output) {
    let ticks = ticks(processes::time());
    let mut line = <Line>::EMPTY;
    line.push_number(ticks / TICKS, 10);
    line.push(b".");
    line.push_padded(ticks % TICKS, 10, 2);
    let (_, idle) = all_busy_and_idle();
    line.push(b" ");
    line.push_number(idle / TICKS, 10);
    line.push(b".");
    line.push_padded(idle % TICKS, 10, 2);
    line.push(b"\n");
    output.push(line.text());
}

fn push_load(output: &mut Output) {
    use crate::process::load::BITS;
    let (averages, (busy, all, newest)) = processes::average_load();
    let mut line = <Line>::EMPTY;
    for average in averages {
        // Rounded to the hundredths.
        let hundredths = (u64::from(average) * 100 + (1 << (BITS - 1))) >> BITS;
        line.push_number(hundredths / 100, 10);
        line.push(b".");
        line.push_padded(hundredths % 100, 10, 2);
        line.push(b" ");
    }
    line.push_number(busy, 10);
    line.push(b"/");
    line.push_number(all, 10);
    line.push(b" ");
    line.push_number(newest.into(), 10);
    line.push(b"\n");
    output.push(line.text());
}

/// What `ps` and similar programs expect to find.
fn push_totals(output: &mut Output) {
    let (_, _, start) = clock_entry::clock_snapshot();
    let mut line = Line::<1024>::EMPTY;
    let mut push = |processor: Option<usize>| {
        line.push(b"cpu");
        match processor {
            Some(processor) => line.push_number(processor as u64, 10),
            None => line.push(b" "),
        }
        let (busy, idle) = processor.map_or_else(all_busy_and_idle, busy_and_idle);
        line.push(b" ");
        line.push_number(busy, 10);
        line.push(b" 0 0 ");
        line.push_number(idle, 10);
        line.push(b" 0 0 0 0 0 0\n");
    };
    push(None);
    active_processors().for_each(|processor| push(Some(processor)));
    line.push(b"intr 0\nctxt 0\nbtime ");
    line.push_number(start, 10);
    line.push(b"\nprocs_running ");
    let running = (0..PROCESSES).filter_map(processes::entry).filter(|process| process.state == State::Ready).count();
    line.push_number(running as u64, 10);
    line.push(b"\nprocs_blocked 0\n");
    output.push(line.text());
}

fn push_numbers(subject: &Subject, of_process: bool, output: &mut Output) {
    let shown = &subject.shown;
    let mut line = <Line>::EMPTY;
    line.push_number(shown.thread.into(), 10);
    line.push(b" (");
    line.push(word(&subject.name()));
    line.push(b") ");
    line.push(&[subject.state()]);
    let (all, present) = subject.pages();
    let (arguments, environment) =
        subject.records().map_or(((0, 0), (0, 0)), |records| (records.arguments, records.environment));
    for number in [shown.parent, shown.group, shown.session] {
        line.push(b" ");
        line.push_number(number.into(), 10);
    }
    // No terminal is told, and faults are not counted.
    line.push(b" 0 -1 0 0 0 0 0");
    let (used, used_by_children) = shown.used(of_process);
    for time in [used, 0, used_by_children, 0] {
        line.push(b" ");
        line.push_number(length_in_ticks(time), 10);
    }
    // Small numbers go first: above zero ordinary threads, below it real-time ones.
    let schedule = shown.schedule;
    let nice = i64::from(schedule.nice);
    let place = if schedule.is_real_time() { -1 - i64::from(schedule.priority) } else { 20 + nice };
    for number in [place, nice] {
        line.push(if number < 0 { b" -" } else { b" " });
        line.push_number(number.unsigned_abs(), 10);
    }
    line.push(b" ");
    line.push_number(subject.threads(), 10);
    line.push(b" 0 ");
    line.push_number(ticks(shown.started), 10);
    for number in [all * PAGE, present, u64::MAX, 0, 0, if all == 0 { 0 } else { PROCESS_STACK_TOP }] {
        line.push(b" ");
        line.push_number(number, 10);
    }
    line.push(b" 0 0 0 ");
    line.push_number(subject.variable(signal_state::mask_address()).unwrap_or(0u64) & 0x7fff_ffff, 10);
    line.push(b" 0 0 0 0 0 ");
    line.push_number(shown.exit_signal.into(), 10);
    line.push(b" ");
    line.push_number(shown.last_on.saturating_sub(1).into(), 10);
    line.push(b" ");
    line.push_number(schedule.priority.into(), 10);
    line.push(b" ");
    line.push_number(schedule.policy.into(), 10);
    line.push(b" 0 0 0 0 0 ");
    line.push_number(subject.variable(brk::heap_base_address()).unwrap_or(0u64), 10);
    for number in [arguments.0, arguments.1, environment.0, environment.1] {
        line.push(b" ");
        line.push_number(number, 10);
    }
    line.push(b" 0\n");
    output.push(line.text());
}

fn push_status(subject: &Subject, output: &mut Output) {
    let shown = &subject.shown;
    let mut line = <Line>::EMPTY;
    line.push(b"Name:\t");
    line.push(word(&subject.name()));
    line.push(b"\nState:\t");
    match subject.state() {
        b'R' => line.push(b"R (running)"),
        b'S' => line.push(b"S (sleeping)"),
        b't' => line.push(b"t (tracing stop)"),
        _ => line.push(b"Z (zombie)"),
    }
    line.push(b"\nTgid:\t");
    line.push_number(shown.pid.into(), 10);
    line.push(b"\nNgid:\t0\nPid:\t");
    line.push_number(shown.thread.into(), 10);
    line.push(b"\nPPid:\t");
    line.push_number(shown.parent.into(), 10);
    line.push(b"\nTracerPid:\t");
    line.push_number(shown.tracer.into(), 10);
    line.push(b"\nUid:");
    let ids = namespaces::shown_ids(subject.ids());
    let [user, effective_user, saved_user, group, effective_group, saved_group] = ids;
    for id in [user, effective_user, saved_user, effective_user] {
        line.push(b"\t");
        line.push_number(id.into(), 10);
    }
    line.push(b"\nGid:");
    for id in [group, effective_group, saved_group, effective_group] {
        line.push(b"\t");
        line.push_number(id.into(), 10);
    }
    line.push(b"\nFDSize:\t");
    line.push_number(subject.living.map_or(0, |process| fd_table::whole::room(&process)) as u64, 10);
    // As on Linux, there is a space behind each group, and one if there is none.
    output.push(line.text());
    line = <Line>::EMPTY;
    line.push(b"\nGroups:\t");
    let [count, list] = groups::addresses();
    let count = subject.variable::<u32>(count).unwrap_or(0) as usize;
    let list = subject.variable::<groups::List>(list).unwrap_or([0; _]);
    for &group in list.iter().take(count) {
        line.push_number(namespaces::shown(Kind::Group, group).into(), 10);
        line.push(b" ");
    }
    if count == 0 {
        line.push(b" ");
    }
    output.push(line.text());
    line = <Line>::EMPTY;
    if subject.living.is_some() {
        let (all, present) = subject.pages();
        for (label, pages) in [(b"\nVmSize:\t", all), (b"\nVmRSS: \t", present)] {
            line.push(label);
            line.push_number(pages * PAGE / 1024, 10);
            line.push(b" kB");
        }
    }
    line.push(b"\nThreads:\t");
    line.push_number(subject.threads(), 10);
    let [own, _] = shown.waiting_signals();
    let [_, shared] = processes::listed(shown.pid).map_or([0; 2], |leader| leader.waiting_signals());
    let actions = (0..signal_state::SIGNAL_COUNT).map_while(|signal| {
        let place = signal * size_of::<signal_state::SignalAction>();
        subject.variable(signal_state::actions_address() + place as u64)
    });
    let [ignored, caught] = signal_state::ignored_and_caught(actions);
    let blocked = subject.variable(signal_state::mask_address()).unwrap_or(0);
    let rights = subject.variable::<Stored>(user_capabilities::address()).map(|stored| stored.sets());
    let rights = rights.unwrap_or_default();
    for (label, set) in [
        (b"\nSigPnd:\t", own), (b"\nShdPnd:\t", shared), (b"\nSigBlk:\t", blocked), (b"\nSigIgn:\t", ignored),
        (b"\nSigCgt:\t", caught), (b"\nCapInh:\t", rights.inheritable), (b"\nCapPrm:\t", rights.permitted),
        (b"\nCapEff:\t", rights.effective), (b"\nCapBnd:\t", user_capabilities::ALL_CAPABILITIES), (b"\nCapAmb:\t", 0),
    ] {
        line.push(label);
        line.push_padded(set, 16, 16);
    }
    line.push(b"\nNoNewPrivs:\t");
    line.push_number(subject.shown.no_new_privs.into(), 10);
    line.push(b"\nSeccomp:\t");
    line.push_number(match subject.shown.filter { 0 => 0, seccomp::STRICT => 1, _ => 2 }, 10);
    let allowed = affinity::active() & !subject.shown.excluded;
    line.push(b"\nCpus_allowed:\t");
    line.push_number(allowed, 16);
    line.push(b"\nCpus_allowed_list:\t");
    line.push_ranges(allowed);
    line.push(b"\n");
    output.push(line.text());
}

fn push_memory(output: &mut Output) {
    let (all, free) = sysinfo::pages();
    let mut line = <Line>::EMPTY;
    let mut push = |label: &[u8], pages: u64| {
        line.push(label);
        line.push_number(pages * PAGE / 1024, 10);
        line.push(b" kB\n");
    };
    push(b"MemTotal:       ", all);
    push(b"MemFree:        ", free);
    push(b"MemAvailable:   ", free);
    push(b"Buffers:        ", 0);
    push(b"Cached:         ", 0);
    push(b"SwapTotal:      ", 0);
    push(b"SwapFree:       ", 0);
    output.push(line.text());
}

/// Tell about one of the processors, which are all of the same kind.
fn push_processor(index: usize, output: &mut Output) {
    use core::arch::x86_64::__cpuid_count;
    let leaf = |number, part| {
        // SAFETY: every x86-64 processor has this instruction, and the highest
        // numbers are asked for first.
        __cpuid_count(number, part)
    };
    let most = leaf(0, 0);
    let most_extended = leaf(0x8000_0000, 0).eax;
    let version = leaf(1, 0);
    let base_family = version.eax >> 8 & 15;
    let family = base_family + if base_family == 15 { version.eax >> 20 & 255 } else { 0 };
    let extended_model = if matches!(base_family, 6 | 15) { version.eax >> 16 & 15 } else { 0 };
    let (_, hz, _) = clock_entry::clock_snapshot();

    let mut line = <Line>::EMPTY;
    line.push(b"processor\t: ");
    line.push_number(index as u64, 10);
    line.push(b"\nvendor_id\t: ");
    for part in [most.ebx, most.edx, most.ecx] {
        line.push(&part.to_le_bytes());
    }
    line.push(b"\ncpu family\t: ");
    line.push_number(family.into(), 10);
    line.push(b"\nmodel\t\t: ");
    line.push_number((extended_model << 4 | version.eax >> 4 & 15).into(), 10);
    line.push(b"\nmodel name\t: ");
    let mut brand = [0; 48];
    if most_extended >= 0x8000_0004 {
        for (part, text) in (0x8000_0002..).zip(brand.chunks_exact_mut(16)) {
            let words = leaf(part, 0);
            for (slot, word) in text.chunks_exact_mut(4).zip([words.eax, words.ebx, words.ecx, words.edx]) {
                slot.copy_from_slice(&word.to_le_bytes());
            }
        }
    }
    line.push(word(&brand).trim_ascii());
    line.push(b"\nstepping\t: ");
    line.push_number((version.eax & 15).into(), 10);
    line.push(b"\ncpu MHz\t\t: ");
    line.push_number(hz / 1_000_000, 10);
    line.push(b".");
    line.push_padded(hz / 1000 % 1000, 10, 3);
    // Those that differ only in these lowest bits are one core.
    let shared_bits = if most.eax >= 11 { leaf(11, 0).eax & 31 } else { 0 };
    let core = |index| processors::hardware_number(index) >> shared_bits;
    let cores = active_processors()
        .filter(|&index| active_processors().take_while(|&other| other < index).all(|other| core(other) != core(index)))
        .count();
    line.push(b"\nphysical id\t: 0\nsiblings\t: ");
    line.push_number(active_processors().count() as u64, 10);
    line.push(b"\ncore id\t\t: ");
    line.push_number(core(index).into(), 10);
    line.push(b"\ncpu cores\t: ");
    line.push_number(cores as u64, 10);
    line.push(b"\nfpu\t\t: yes\ncpuid level\t: ");
    line.push_number(most.eax.into(), 10);
    line.push(b"\nflags\t\t:");
    output.push(line.text());

    let mut line = Line::<1024>::EMPTY;
    push_abilities(&mut line, version.edx, b"fpu vme de pse tsc msr pae mce cx8 apic - sep mtrr pge mca cmov pat \
        pse36 pn clflush - dts acpi mmx fxsr sse sse2 ss ht tm ia64 pbe");
    if most_extended >= 0x8000_0001 {
        let extended = leaf(0x8000_0001, 0);
        push_abilities(&mut line, extended.edx, b"- - - - - - - - - - - syscall - - - - - - - - nx - - - - - pdpe1gb \
            rdtscp - lm");
        push_abilities(&mut line, extended.ecx, b"lahf_lm - - - - abm - - 3dnowprefetch");
    }
    push_abilities(&mut line, version.ecx, b"pni pclmulqdq dtes64 monitor ds_cpl vmx smx est tm2 ssse3 cid sdbg fma \
        cx16 xtpr pdcm - pcid dca sse4_1 sse4_2 x2apic movbe popcnt tsc_deadline_timer aes xsave - avx f16c rdrand \
        hypervisor");
    if most.eax >= 7 {
        push_abilities(&mut line, leaf(7, 0).ebx, b"fsgsbase tsc_adjust sgx bmi1 hle avx2 - smep bmi2 erms invpcid \
            rtm cqm - mpx rdt_a avx512f avx512dq rdseed adx smap avx512ifma - clflushopt clwb intel_pt avx512pf \
            avx512er avx512cd sha_ni avx512bw avx512vl");
    }
    line.push(b"\nbogomips\t: ");
    line.push_number(hz / 500_000, 10);
    line.push(b".00\nclflush size\t: 64\ncache_alignment\t: 64\n\n");
    output.push(line.text());
}
