//! Named pipes (`mkfifo`): files that lead to a pipe while a program has them open.
//!
//! An open one has a record like any open file, so that `fstat` and `/proc/PID/fd` show
//! the file. In place of a position the record tells which pipe belongs to it.

use super::{
    fd_table::{self, FD_EXT4_READ, FD_PIPE_READ, FD_PIPE_WRITE, PIPE_COUNT},
    nr, open::{O_ACCMODE, O_NONBLOCK, O_PATH}, pipe_io, IrqFrame,
};
use crate::fs::ext4_path;

const ENXIO: i64 = -6;
const ENODEV: i64 = -19;
const EINVAL: i64 = -22;
const ENFILE: i64 = -23;
const ESPIPE: i64 = -29;

const O_WRONLY: u32 = 1;
const O_RDWR: u32 = 2;

/// Which file a pipe belongs to, or zero, and how often it was opened for reading and
/// for writing. Those numbers never start again, so that whoever waits sees the
/// difference.
#[derive(Clone, Copy)]
struct Name {
    row: u64,
    opened: [u32; 2],
}

static mut NAMES: [Name; PIPE_COUNT] = [Name { row: 0, opened: [0; 2] }; PIPE_COUNT];

fn names() -> &'static mut [Name; PIPE_COUNT] {
    // SAFETY: system calls run one at a time, and none keeps the reference.
    unsafe { &mut *(address!(NAMES, *mut [Name; PIPE_COUNT])) }
}

/// What the record of an open named pipe tells: the pipe, and for a reader who came
/// before any writer how often it had been opened for writing. `poll` does not tell such
/// a reader that the writers have left.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Place {
    pipe: usize,
    came_first: Option<u32>,
}

impl Place {
    const FIRST: u64 = 1 << 16;

    fn encode(self) -> u64 {
        self.pipe as u64 | self.came_first.map_or(0, |writers| Self::FIRST | u64::from(writers) << 32)
    }

    fn decode(word: u64) -> Self {
        Self {
            pipe: (word & 0xffff) as usize,
            came_first: (word & Self::FIRST != 0).then_some((word >> 32) as u32),
        }
    }
}

/// The place behind a descriptor and how it was opened, if it is a named pipe.
fn opened(state: u32) -> Option<(Place, u32)> {
    if state & FD_EXT4_READ == 0 || fd_table::is_terminal(state) || state & fd_table::FD_EVENT_FILE != 0 {
        return None;
    }
    let record = super::open::descriptor_record(fd_table::object_index(state))?;
    // SAFETY: an open file has a complete record, and its row stays while it is open.
    unsafe {
        let row = record.add(super::open::EXT4_FD_FILE_NODE_OFFSET).cast::<u64>().read();
        let flags = record.add(fd_table::EXT4_FD_FLAGS_OFFSET).cast::<u32>().read();
        (row != 0 && flags & O_PATH == 0 && ext4_path::is_fifo(row))
            .then(|| (Place::decode(record.cast::<u64>().read()), flags & O_ACCMODE))
    }
}

/// The end of the pipe that a descriptor stands for, as if it came from `pipe`. `wanted`
/// is chosen if the file was opened for that, else the other end. Any other
/// descriptor stays as it is.
pub(super) fn end(state: u32, wanted: u32) -> u32 {
    let Some((place, access)) = opened(state) else { return state };
    let has_it = access == O_RDWR || (access == O_WRONLY) == (wanted == FD_PIPE_WRITE);
    let end = if has_it { wanted } else { wanted ^ FD_PIPE_READ ^ FD_PIPE_WRITE };
    end | fd_table::object_bits(place.pipe)
}

/// Both ends of a named pipe, as far as this descriptor has them.
pub(super) fn ends(state: u32) -> Option<[Option<u32>; 2]> {
    let (place, access) = opened(state)?;
    let bits = fd_table::object_bits(place.pipe);
    Some([(access != O_WRONLY).then_some(FD_PIPE_READ | bits), (access != 0).then_some(FD_PIPE_WRITE | bits)])
}

/// Whether nobody has opened the pipe for writing since this reader came.
pub(super) fn never_had_writers(state: u32) -> bool {
    let place = opened(state).map(|(place, _)| place);
    let first = place.and_then(|place| place.came_first);
    first.is_some() && first == place.and_then(|place| names().get(place.pipe)).map(|name| name.opened[1])
}

/// What a system call answers that makes no sense for a named pipe.
pub(super) fn refusal(frame: &IrqFrame) -> Option<i64> {
    const MAP_ANONYMOUS: u64 = 0x20;
    let (fds, error) = match frame.rax {
        nr::LSEEK | nr::PREAD64 | nr::PWRITE64 | nr::PREADV | nr::PWRITEV | nr::FALLOCATE | nr::FADVISE64
        | nr::SYNC_FILE_RANGE => ([frame.rdi; 2], ESPIPE),
        // With the position -1 these two are `readv` and `writev`.
        nr::PREADV2 | nr::PWRITEV2 if frame.r10 != u64::MAX => ([frame.rdi; 2], ESPIPE),
        nr::FTRUNCATE | nr::READAHEAD | nr::FSYNC | nr::FDATASYNC => ([frame.rdi; 2], EINVAL),
        nr::COPY_FILE_RANGE => ([frame.rdi, frame.rdx], EINVAL),
        nr::SENDFILE => ([frame.rsi; 2], EINVAL),
        nr::MMAP if frame.r10 & MAP_ANONYMOUS == 0 => ([frame.r8; 2], ENODEV),
        _ => return None,
    };
    let is_named = |fd: u64| opened(fd_table::kernel_user_fd_state_impl(u64::from(fd as u32))).is_some();
    fds.into_iter().any(is_named).then_some(error)
}

/// What `open` waits for: that the pipe is opened for the other direction once more. It
/// is kept in the word that a thread has for the call in progress. The descriptor exists
/// already, so that the other side finds this one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Partner {
    fd: u16,
    pipe: u16,
    for_writer: bool,
    before: u32,
}

impl Partner {
    /// Later than any time, so that the word also says that the wait has no end.
    const WAITS: u64 = 1 << 62;
    const WRITER: u64 = 1 << 61;
    const COUNT: u32 = (1 << 29) - 1;

    fn encode(self) -> u64 {
        Self::WAITS | if self.for_writer { Self::WRITER } else { 0 }
            | u64::from(self.before & Self::COUNT) << 32 | u64::from(self.pipe) << 16 | u64::from(self.fd)
    }

    fn decode(word: u64) -> Option<Self> {
        (word & Self::WAITS != 0 && word >> 63 == 0).then_some(Self {
            fd: word as u16,
            pipe: (word >> 16) as u16,
            for_writer: word & Self::WRITER != 0,
            before: (word >> 32) as u32 & Self::COUNT,
        })
    }

    /// Whether the other side has come.
    pub fn came(&self) -> bool {
        names().get(usize::from(self.pipe)).is_none_or(|name| {
            name.opened[usize::from(self.for_writer)] & Self::COUNT != self.before
        })
    }
}

/// Go on with an `open` that waits for the other side.
#[cfg(target_os = "none")]
pub(super) fn go_on() -> Option<i64> {
    let partner = Partner::decode(*crate::process::kernel::wait_word())?;
    let fd = u64::from(partner.fd);
    // Another thread may have closed it.
    let is_same = opened(fd_table::kernel_user_fd_state_impl(fd))
        .is_some_and(|(place, _)| place.pipe == usize::from(partner.pipe));
    if !partner.came() && is_same {
        wait(partner);
    }
    Some(fd as i64)
}

/// Nothing waits outside the kernel.
#[cfg(not(target_os = "none"))]
pub(super) fn go_on() -> Option<i64> {
    None
}

#[cfg(target_os = "none")]
fn wait(partner: Partner) {
    use crate::process::{kernel, Awaited};
    *kernel::wait_word() = partner.encode();
    kernel::wait_only_for(Awaited::Partner(partner));
    kernel::wait_for(None);
}

#[cfg(not(target_os = "none"))]
fn wait(partner: Partner) {
    debug_assert_eq!(Partner::decode(partner.encode()), Some(partner));
}

/// A signal ends an `open` with this word.
#[cfg(target_os = "none")]
pub(crate) fn give_up(word: u64) {
    if let Some(partner) = Partner::decode(word) {
        fd_table::kernel_user_fd_release_impl(u64::from(partner.fd));
    }
}

/// Open the pipe of this file. `publish` gives the new record its descriptor.
pub(super) fn open(row: u64, flags: u32, publish: impl FnOnce(u64) -> i64) -> i64 {
    let access = flags & O_ACCMODE;
    let (reads, writes) = (access != O_WRONLY, access != 0);
    let known = (0..).zip(names().iter()).find_map(|(pipe, name)| {
        (name.row == row && pipe_io::users(pipe) != [0; 2]).then_some(pipe)
    });
    let [readers, writers] = known.map_or([0; 2], pipe_io::users);
    let may_wait = flags & O_NONBLOCK == 0;
    if access == O_WRONLY && readers == 0 && !may_wait {
        return ENXIO;
    }
    if reads && readers == u32::MAX || writes && writers == u32::MAX {
        return ENFILE;
    }
    let Some(pipe) = known.or_else(|| pipe_io::new_pipe(0)) else { return ENFILE };
    let Some(name) = names().get_mut(pipe) else { return ENFILE };
    let before = name.opened;
    let came_first = (access == 0 && writers == 0).then_some(before[1]);
    let fd = publish(Place { pipe, came_first }.encode());
    if fd < 0 {
        if known.is_none() {
            pipe_io::leave(pipe, [false; 2]);
        }
        return fd;
    }
    name.row = row;
    for (count, comes) in name.opened.iter_mut().zip([reads, writes]) {
        *count = count.wrapping_add(comes.into());
    }
    pipe_io::join(pipe, [reads, writes]);
    let is_alone = match access {
        0 => writers == 0,
        O_WRONLY => readers == 0,
        _ => false,
    };
    if is_alone && may_wait {
        let for_writer = access == 0;
        wait(Partner { fd: fd as u16, pipe: pipe as u16, for_writer, before: before[usize::from(for_writer)] & Partner::COUNT });
    }
    fd
}

/// The last descriptor of this open file is closed. Its record is still there.
pub(super) fn closed(state: u32) {
    let Some((place, access)) = opened(state) else { return };
    super::epoll::forget(state);
    if pipe_io::leave(place.pipe, [access != O_WRONLY, access != 0]) {
        if let Some(name) = names().get_mut(place.pipe) {
            name.row = 0;
        }
    }
}

/// The access that an open file needs, or why these flags cannot be used.
pub(super) fn wanted_access(flags: u32) -> Result<u32, i64> {
    match flags & O_ACCMODE {
        0 => Ok(4),
        O_WRONLY => Ok(2),
        O_RDWR => Ok(6),
        _ => Err(EINVAL),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_words_keep_what_they_are_made_of() {
        for came_first in [None, Some(0), Some(u32::MAX)] {
            let place = Place { pipe: PIPE_COUNT - 1, came_first };
            assert_eq!(Place::decode(place.encode()), place);
        }
        for (fd, pipe, for_writer, before) in [(0, 0, false, 0), (1023, 255, true, Partner::COUNT)] {
            let partner = Partner { fd, pipe, for_writer, before };
            assert_eq!(Partner::decode(partner.encode()), Some(partner));
        }
        // Other calls keep times in the word, or no end at all.
        for word in [0, 1 << 50, u64::MAX] {
            assert_eq!(Partner::decode(word), None);
        }
    }
}
