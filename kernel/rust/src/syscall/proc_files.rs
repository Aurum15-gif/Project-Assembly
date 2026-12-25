//! `/proc`: what programs can learn about themselves, about other programs, and
//! about the computer's memory and processor.
//!
//! Every file, directory and link has a number, which `system_files` uses like
//! those of its own rows. It holds a place in the table of names, a thread and a
//! descriptor. All text is made when it is read.

use super::system_files::{Body, Line, Name, Text, NAME_BYTES};

const THIS: usize = 1 << 33;
/// Below `task`, where a number stands for one thread.
const ONE_THREAD: usize = 1 << 32;
const PLACE_SHIFT: usize = 27;
const THREAD_SHIFT: usize = 12;
const DESCRIPTORS: usize = 1 << THREAD_SHIFT;
const THREADS: usize = 1 << (PLACE_SHIFT - THREAD_SHIFT);
const _: () = assert!(super::fd_table::NOFILE_LIMIT <= DESCRIPTORS && COMMON.len() <= 32 && OF_PROCESS.len() <= 32);
const _: () = assert!(crate::process::LAST_PID < THREADS as u32);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum What {
    Top,
    /// Links to the directories of the caller.
    Caller,
    CallingThread,
    CallersMounts,
    Processor,
    Memory,
    FileSystems,
    Uptime,
    Load,
    Version,
    Totals,
    Process,
    Threads,
    Descriptors,
    Descriptor,
    Positions,
    Position,
    Program,
    Directory,
    Root,
    Arguments,
    Environment,
    Name,
    Maps,
    Numbers,
    Sizes,
    Status,
    Mounts,
    MountDetails,
    Namespaces,
    Namespace,
    UserMap,
    GroupMap,
    GroupRule,
    /// The group of processes that share limits: there is only one.
    ControlGroup,
    /// How soon the process should end when memory runs out.
    Expendable,
    /// What the kernel has told the program at its start.
    Vector,
    /// The memory of the process, by address.
    Contents,
}

struct Item {
    /// Padded with NULs. A pointer here would need an absolute relocation.
    name: [u8; NAME_BYTES],
    what: What,
}

const fn item(short: &[u8], what: What) -> Item {
    let mut name = [0; NAME_BYTES];
    let mut index = 0;
    while index < short.len() {
        name[index] = short[index];
        index += 1;
    }
    Item { name, what }
}

/// What rows without a thread can be. Those that are found by a number have no name.
static COMMON: [Item; 11] = [
    item(b"", What::Top),
    item(b"self", What::Caller),
    item(b"thread-self", What::CallingThread),
    item(b"mounts", What::CallersMounts),
    item(b"cpuinfo", What::Processor),
    item(b"meminfo", What::Memory),
    item(b"filesystems", What::FileSystems),
    item(b"uptime", What::Uptime),
    item(b"stat", What::Totals),
    item(b"version", What::Version),
    item(b"loadavg", What::Load),
];
/// What rows with a thread can be.
static OF_PROCESS: [Item; 27] = [
    item(b"", What::Process),
    item(b"", What::Descriptor),
    item(b"", What::Position),
    item(b"", What::Namespace),
    item(b"task", What::Threads),
    item(b"fd", What::Descriptors),
    item(b"fdinfo", What::Positions),
    item(b"exe", What::Program),
    item(b"cwd", What::Directory),
    item(b"root", What::Root),
    item(b"cmdline", What::Arguments),
    item(b"environ", What::Environment),
    item(b"comm", What::Name),
    item(b"maps", What::Maps),
    item(b"stat", What::Numbers),
    item(b"statm", What::Sizes),
    item(b"status", What::Status),
    item(b"mounts", What::Mounts),
    item(b"mountinfo", What::MountDetails),
    item(b"ns", What::Namespaces),
    item(b"uid_map", What::UserMap),
    item(b"gid_map", What::GroupMap),
    item(b"setgroups", What::GroupRule),
    item(b"oom_score_adj", What::Expendable),
    item(b"auxv", What::Vector),
    item(b"mem", What::Contents),
    item(b"cgroup", What::ControlGroup),
];

/// The table that has the place of a row.
fn items(row: usize) -> &'static [Item] {
    if thread(row) == 0 { &COMMON } else { &OF_PROCESS }
}

/// The links in `ns`, by the number in the place of a descriptor.
const NAMESPACES: [[u8; 4]; 6] = [*b"user", *b"net\0", *b"ipc\0", *b"pid\0", *b"mnt\0", *b"uts\0"];
/// Added for what such a link leads to, which has no other name.
const BEHIND: usize = 8;

fn namespace_name(row: usize) -> Name {
    let bytes = NAMESPACES.get(descriptor(row) as usize % BEHIND).copied().unwrap_or([0; 4]);
    Name::new(bytes.split(|&byte| byte == 0).next().unwrap_or(&[]))
}

/// `/proc` itself.
pub const TOP: usize = THIS;

/// Whether a row of `system_files` is one of these.
pub const fn owns(row: usize) -> bool {
    row & THIS != 0
}

fn place(row: usize) -> usize {
    (row & (ONE_THREAD - 1)) >> PLACE_SHIFT
}

fn thread(row: usize) -> u32 {
    (row >> THREAD_SHIFT & (THREADS - 1)) as u32
}

/// The number that programs see for a row. It has fewer bits, and all rows that there
/// can be have different ones.
fn short(row: usize) -> u32 {
    let (thread, number) = (thread(row), descriptor(row));
    let one = u32::from(is_one_thread(row));
    if number < 1 << 10 {
        1 << 31 | one << 30 | (place(row) as u32) << 25 | thread << 10 | number
    } else {
        let is_position = u32::from(what(row) == What::Position);
        1 << 30 | one << 28 | is_position << 27 | thread << 12 | number
    }
}

/// Whether a row is about one thread, and not all of its process.
fn is_one_thread(row: usize) -> bool {
    row & ONE_THREAD != 0
}

/// The thread or process that a row is about.
pub fn subject(row: usize) -> Option<u32> {
    Some(thread(row)).filter(|&thread| owns(row) && thread != 0)
}

fn descriptor(row: usize) -> u32 {
    (row & (DESCRIPTORS - 1)) as u32
}

fn what(row: usize) -> What {
    items(row).get(place(row)).map_or(What::Top, |item| item.what)
}

/// The row for something in the same process or thread as `row`.
fn sibling(row: usize, wanted: What) -> usize {
    let place = items(row).iter().position(|item| item.what == wanted).unwrap_or(0);
    row & (THIS | ONE_THREAD | (THREADS - 1) << THREAD_SHIFT) | place << PLACE_SHIFT
}

fn of_thread(thread: u32) -> usize {
    sibling(THIS | thread as usize % THREADS << THREAD_SHIFT, What::Process)
}

/// The name at a place of the table, which is empty for a number.
fn name(items: &[Item], place: usize) -> Name {
    let bytes = items.get(place).map_or([0; NAME_BYTES], |item| item.name);
    Name::new(bytes.split(|&byte| byte == 0).next().unwrap_or(&[]))
}

pub(super) fn body(row: usize) -> Body {
    match what(row) {
        What::Top | What::Process | What::Threads | What::Descriptors | What::Positions | What::Namespaces => {
            Body::Directory
        }
        What::Caller => Body::Link(of_thread(system::caller().0)),
        What::CallingThread => Body::Link(of_thread(system::caller().1) | ONE_THREAD),
        What::CallersMounts => Body::Link(sibling(of_thread(system::caller().0), What::Mounts)),
        What::Descriptor | What::Program | What::Directory | What::Root => Body::Opened,
        What::Namespace if row & BEHIND == 0 => Body::Opened,
        _ => Body::File(Text::Process),
    }
}

/// The directory that has this row. `/proc` has itself.
pub fn parent(row: usize) -> usize {
    match what(row) {
        What::Process if row & ONE_THREAD != 0 => {
            let process = system::process_of(thread(row)).unwrap_or_else(|| thread(row));
            sibling(of_thread(process), What::Threads)
        }
        What::Descriptor => sibling(row, What::Descriptors),
        What::Position => sibling(row, What::Positions),
        What::Namespace => sibling(row, What::Namespaces),
        What::Process => TOP,
        _ if thread(row) != 0 => sibling(row, What::Process),
        _ => TOP,
    }
}

/// A number as it is written, without signs and zeros in front.
fn number(text: &[u8]) -> Option<u32> {
    if text.is_empty() || text.len() > 1 && text.first() == Some(&b'0') {
        return None;
    }
    text.iter().try_fold(0u32, |number, &byte| match byte {
        b'0'..=b'9' => number.checked_mul(10)?.checked_add(u32::from(byte - b'0')),
        _ => None,
    })
}

/// What has this name in a directory.
pub fn child(directory: usize, part: &[u8]) -> Option<usize> {
    match what(directory) {
        What::Top => {
            if let Some(process) = number(part) {
                return numbered(directory, process);
            }
        }
        What::Process => {}
        What::Threads | What::Descriptors | What::Positions => return numbered(directory, number(part)?),
        What::Namespaces => return (0..).map_while(|place| namespace(directory, place)).find(|&row| namespace_name(row).as_ref() == part),
        _ => return None,
    }
    let items = items(directory);
    (0..items.len()).find(|&place| !part.is_empty() && name(items, place).as_ref() == part)
        .and_then(|place| named(directory, place))
}

/// The row at this place of the table in a directory that has names.
fn named(directory: usize, place: usize) -> Option<usize> {
    let what = items(directory).get(place)?.what;
    // A thread has no threads of its own.
    let is_there = what != What::Threads || directory & ONE_THREAD == 0;
    is_there.then(|| sibling(directory, what))
}

/// One of the links in `ns`.
fn namespace(directory: usize, place: usize) -> Option<usize> {
    (place < NAMESPACES.len()).then(|| sibling(directory, What::Namespace) | place)
}

/// The row with this number in a directory of processes, threads or descriptors,
/// if there is such a thing.
fn numbered(directory: usize, number: u32) -> Option<usize> {
    if number as usize >= THREADS {
        return None;
    }
    match what(directory) {
        What::Top => (system::process_of(number)? == number).then(|| of_thread(number)),
        What::Threads => {
            (system::process_of(number)? == thread(directory)).then(|| of_thread(number) | ONE_THREAD)
        }
        shown @ (What::Descriptors | What::Positions) => {
            let entry = if shown == What::Positions { What::Position } else { What::Descriptor };
            system::has_descriptor(thread(directory), number).then(|| sibling(directory, entry) | number as usize)
        }
        _ => None,
    }
}

/// As `system_files::entry`.
pub fn entry(directory: usize, position: u64) -> Option<Option<(usize, Name)>> {
    let mut place = match position {
        0 => return Some(Some((directory, Name::new(b".")))),
        1 => return Some(Some((parent(directory), Name::new(b"..")))),
        _ => usize::try_from(position - 2).ok()?,
    };
    match what(directory) {
        What::Top | What::Process => {}
        What::Threads => return listed_thread(directory, place),
        What::Descriptors | What::Positions => {
            let number = u32::try_from(place).ok().filter(|_| place < system::room(thread(directory)))?;
            return Some(numbered(directory, number).map(|row| (row, Name::number(number))));
        }
        What::Namespaces => return Some(namespace(directory, place).map(|row| Some((row, namespace_name(row))))?),
        _ => return None,
    }
    let items = items(directory);
    if place < items.len() {
        let name = name(items, place);
        let row = if name.as_ref().is_empty() { None } else { named(directory, place) };
        return Some(row.map(|row| (row, name)));
    }
    if what(directory) != What::Top {
        return None;
    }
    place -= items.len();
    listed_thread(directory, place)
}

fn listed_thread(directory: usize, place: usize) -> Option<Option<(usize, Name)>> {
    let thread = system::thread_at(place)?;
    Some(thread.and_then(|thread| Some((numbered(directory, thread)?, Name::number(thread)))))
}

/// How many links a file has. Programs count threads by that of their directory, as
/// each directory in one links to it.
pub fn links(row: usize) -> u64 {
    if what(row) != What::Threads {
        return 1;
    }
    let threads = (0..).map_while(system::thread_at).flatten()
        .filter(|&number| system::process_of(number) == Some(thread(row)));
    2 + threads.count() as u64
}

/// The text of the links inside `/proc`.
pub(super) fn push_link(row: usize, line: &mut Line) {
    let (process, thread) = system::caller();
    match what(row) {
        What::CallersMounts => line.push(b"self/mounts"),
        What::CallingThread => {
            line.push_number(process.into(), 10);
            line.push(b"/task/");
            line.push_number(thread.into(), 10);
        }
        _ => line.push_number(process.into(), 10),
    }
}

/// Add the way from the root of the disk to a row.
pub(super) fn push_way(line: &mut Line, row: usize) {
    if row == TOP {
        line.push(b"/proc");
        return;
    }
    push_way(line, parent(row));
    line.push(b"/");
    match what(row) {
        What::Process => line.push_number(thread(row).into(), 10),
        What::Descriptor | What::Position => line.push_number(descriptor(row).into(), 10),
        What::Namespace => line.push(namespace_name(row).as_ref()),
        _ => line.push(name(items(row), place(row)).as_ref()),
    }
}

pub fn mode(row: usize) -> u32 {
    match what(row) {
        What::Descriptors => 0o040500,
        What::Descriptor | What::Program | What::Directory | What::Root | What::Caller | What::CallingThread
        | What::CallersMounts => 0o120777,
        What::Environment | What::Vector | What::Contents => 0o100400,
        What::Namespace if body(row) == Body::Opened => 0o120777,
        What::Namespaces => 0o040511,
        What::UserMap | What::GroupMap | What::GroupRule | What::Expendable => 0o100644,
        _ if body(row) == Body::Directory => 0o040555,
        _ => 0o100444,
    }
}

/// Whether only the owner of the process may use this, and not only its rights
/// decide.
fn is_private(row: usize) -> bool {
    matches!(
        what(row),
        What::Descriptors | What::Descriptor | What::Positions | What::Position | What::Program | What::Directory | What::Root | What::Environment
            | What::Maps | What::Namespace | What::Vector | What::Contents
    )
}

/// What a program writes into `oom_score_adj`: a number, with or without a sign.
#[cfg(any(test, target_os = "none"))]
fn expendable(text: &[u8]) -> Option<i16> {
    const MOST: u32 = 1000;
    let text = text.trim_ascii();
    let (digits, sign) = match text {
        [b'-', digits @ ..] => (digits, -1),
        [b'+', digits @ ..] => (digits, 1),
        _ => (text, 1),
    };
    let number = number(digits).filter(|&number| number <= MOST)?;
    Some(number as i16 * sign)
}

/// One line of `maps`, without the name of what is there.
struct Mapping {
    start: u64,
    end: u64,
    rights: [bool; 3],
    shared: bool,
    offset: u64,
    inode: u32,
}

impl Mapping {
    fn push(&self, line: &mut Line, named: bool) {
        /// Names begin here.
        const COLUMN: usize = 73;
        line.push_padded(self.start, 16, 8);
        line.push(b"-");
        line.push_padded(self.end, 16, 8);
        line.push(b" ");
        for (&right, letter) in self.rights.iter().zip(*b"rwx") {
            line.push(&[if right { letter } else { b'-' }]);
        }
        line.push(if self.shared { b"s " } else { b"p " });
        line.push_padded(self.offset, 16, 8);
        line.push(b" 00:00 ");
        line.push_number(self.inode.into(), 10);
        line.push(b" ");
        while named && line.text().len() < COLUMN {
            line.push(b" ");
        }
    }
}

/// Add the names of the bits that are set, from a list with spaces between them.
/// A bit without a name has a dash.
fn push_abilities<const MOST: usize>(line: &mut Line<MOST>, bits: u32, names: &[u8]) {
    for (bit, name) in names.split(|&byte| byte == b' ').enumerate() {
        if name != b"-" && bits.checked_shr(bit as u32).is_some_and(|rest| rest & 1 != 0) {
            line.push(b" ");
            line.push(name);
        }
    }
}

#[cfg(target_os = "none")]
use kernel as system;
#[cfg(target_os = "none")]
pub(super) use kernel::{inode, link_target, may_look_into, may_write, opened_state, owner, permission, push_opened, read, write};

#[cfg(target_os = "none")]
mod kernel;

/// For the host: one process with two threads and four descriptors.
#[cfg(not(target_os = "none"))]
mod system {
    pub fn caller() -> (u32, u32) {
        (1, 7)
    }

    pub fn process_of(thread: u32) -> Option<u32> {
        matches!(thread, 1 | 7).then_some(1)
    }

    pub fn thread_at(place: usize) -> Option<Option<u32>> {
        [Some(1), None, Some(7)].get(place).copied()
    }

    pub fn room(_: u32) -> usize {
        1024
    }

    pub fn has_descriptor(thread: u32, descriptor: u32) -> bool {
        process_of(thread).is_some() && descriptor < 4
    }
}

#[cfg(not(target_os = "none"))]
mod host {
    //! The tests in `tests/` read none of these files, but follow links.
    use super::super::{fd_table, own_files, places};
    use super::{descriptor, what, What};

    pub fn read(_: usize, _: &mut u64, _: u64, _: u64) -> i64 {
        -3
    }

    pub fn write(_: usize, _: &[u8]) -> i64 {
        -3
    }

    pub fn may_write(_: usize) -> bool {
        false
    }

    pub fn inode(row: usize) -> u32 {
        super::short(row)
    }

    pub fn permission(_: usize) -> i64 {
        0
    }

    pub fn owner(_: usize) -> (u32, u32) {
        (0, 0)
    }

    pub fn link_target(row: usize) -> Result<own_files::Target, i64> {
        match what(row) {
            What::Descriptor => own_files::open_file(fd_table::kernel_user_fd_state_impl(descriptor(row).into())),
            What::Directory => places::current().target(),
            What::Root => places::root().target(),
            _ => Err(-2),
        }
    }

    pub fn opened_state(row: usize) -> Option<u32> {
        (what(row) == What::Descriptor).then(|| fd_table::kernel_user_fd_state_impl(descriptor(row).into()))
    }

    pub fn push_opened(_: usize, _: &mut super::super::system_files::Output) -> Result<(), i64> {
        Err(-2)
    }
}
#[cfg(not(target_os = "none"))]
pub(super) use host::{inode, link_target, may_write, opened_state, owner, permission, push_opened, read, write};

#[cfg(test)]
mod tests {
    use super::*;

    fn walk(path: &[u8]) -> Option<usize> {
        path.split(|&byte| byte == b'/').filter(|part| !part.is_empty()).try_fold(TOP, |row, part| child(row, part))
    }

    fn way(row: usize) -> Vec<u8> {
        let mut line = <Line>::EMPTY;
        push_way(&mut line, row);
        line.text().to_vec()
    }

    #[test]
    fn every_entry_is_found_under_its_name_and_knows_its_directory() {
        let mut seen = 0;
        let mut numbers = std::collections::BTreeSet::new();
        let mut directories = vec![TOP];
        while let Some(directory) = directories.pop() {
            for position in 2.. {
                let Some(shown) = entry(directory, position) else { break };
                let Some((row, name)) = shown else { continue };
                assert_eq!(child(directory, name.as_ref()), Some(row));
                assert_eq!(parent(row), directory);
                let mut path = way(directory);
                path.push(b'/');
                path.extend_from_slice(name.as_ref());
                assert_eq!(way(row), path);
                assert!(row < 1 << 48 && numbers.insert(inode(row)));
                seen += 1;
                if body(row) == Body::Directory {
                    directories.push(row);
                }
            }
        }
        // The top, a process, its threads, what each has, and descriptors.
        // Three of these have six namespaces.
        assert_eq!(seen, 11 + 23 + 2 + 2 * 22 + 2 * 3 * 4 + 3 * 6);
    }

    #[test]
    fn high_descriptors_have_numbers_of_their_own() {
        let mut numbers = std::collections::BTreeSet::new();
        for path in [&b"/1/fd"[..], b"/1/fdinfo", b"/1/task/7/fd", b"/1/task/7/fdinfo"] {
            let entry = child(walk(path).unwrap(), b"3").unwrap();
            for number in [3, 1023, 1024, 1027, 4095] {
                let row = entry & !(DESCRIPTORS - 1) | number;
                assert_eq!(parent(row), walk(path).unwrap());
                assert!(numbers.insert(inode(row)));
            }
        }
    }

    #[test]
    fn the_links_of_a_directory_count_its_threads() {
        assert_eq!([&b"/1/task"[..], b"/1/fd", b"/1/stat"].map(|path| links(walk(path).unwrap())), [4, 1, 1]);
    }

    #[test]
    fn links_lead_to_the_caller() {
        let own = |name: &[u8]| match body(child(TOP, name).unwrap()) {
            Body::Link(row) => way(row),
            other => panic!("{other:?}"),
        };
        assert_eq!(own(b"self"), b"/proc/1");
        assert_eq!(own(b"thread-self"), b"/proc/1/task/7");
        assert_eq!(own(b"mounts"), b"/proc/1/mounts");
        let mut line = <Line>::EMPTY;
        push_link(child(TOP, b"thread-self").unwrap(), &mut line);
        assert_eq!(line.text(), b"1/task/7");
    }

    #[test]
    fn what_is_not_there_is_not_found() {
        for path in [
            &b"/7"[..], b"/2", b"/01", b"/99999999999", b"/1/task/2", b"/1/task/7/task", b"/1/fd/4", b"/1/fd/x",
            b"/cwd", b"/1/cpuinfo", b"/1/task/40961",
        ] {
            assert_eq!(walk(path), None);
        }
        assert_eq!(walk(b"/1/task/7/maps").map(what), Some(What::Maps));
        assert_eq!(walk(b"/1/fd/3").map(descriptor), Some(3));
    }

    #[test]
    fn only_numbers_up_to_a_thousand_are_taken() {
        for (text, wanted) in [
            (&b"300\n"[..], Some(300)), (b"-1000", Some(-1000)), (b"+7", Some(7)), (b"0", Some(0)),
            (b"1001", None), (b"-1001", None), (b"", None), (b"-", None), (b"--1", None), (b"1 2", None),
            (b"99999999999", None),
        ] {
            assert_eq!(expendable(text), wanted);
        }
    }

    #[test]
    fn a_mapping_looks_as_on_linux() {
        let mapping = Mapping {
            start: 0x40_0000, end: 0x7fff_0000_1000, rights: [true, false, true], shared: false, offset: 0x2000,
            inode: 12,
        };
        let mut line = <Line>::EMPTY;
        mapping.push(&mut line, false);
        assert_eq!(line.text(), b"00400000-7fff00001000 r-xp 00002000 00:00 12 ");
        let mut line = <Line>::EMPTY;
        mapping.push(&mut line, true);
        assert_eq!(line.text().len(), 73);
    }

    #[test]
    fn abilities_have_the_names_of_their_bits() {
        let mut line = <Line>::EMPTY;
        push_abilities(&mut line, 0b10_1101, b"fpu vme de - tsc msr");
        assert_eq!(line.text(), b" fpu de msr");
    }
}
