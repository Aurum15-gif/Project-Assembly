//! The single-process Linux descriptor-number table.
//!
//! Entries store the descriptor state XOR its initial state. A zero-filled
//! table therefore starts descriptors 0-2 open on the console and all other
//! descriptors closed.
//!
//! The low byte says what a descriptor is and whether it closes on `execve`.
//! Its low three bits also number the pipe, event counter or file, and the
//! next two bytes hold the rest of that number.
//!
//! The table consists of parts of one page each. A process gets a part when it
//! first needs a descriptor there. The addresses of the parts are among the
//! variables of each process, so the table itself is never copied when another
//! process runs.

/// How many descriptors a process can have.
pub const NOFILE_LIMIT: usize = 4096;
/// How many it can have before it raises its limit, because `select` in many
/// programs does not know higher ones.
pub const USUAL_LIMIT: usize = 1024;
const PART: usize = 1024;
pub const PARTS: usize = NOFILE_LIMIT / PART;
/// The tables outside of the pool: the first part of the first process. The host's
/// tests have only one process and no pool.
#[cfg(target_os = "none")]
pub const RESIDENT: usize = PART;
#[cfg(not(target_os = "none"))]
pub const RESIDENT: usize = NOFILE_LIMIT;
const _: () = assert!(PART * 4 == 4096 && PARTS <= 64);
pub const FD_CONSOLE: u8 = 1;

pub const FD_EXT4_READ: u32 = 0x08;
pub const FD_EXT4_DIR: u32 = 0x04;
pub const FD_PIPE_READ: u32 = 0x10;
pub const FD_PIPE_WRITE: u32 = 0x20;
pub const FD_PIPE_INDEX_MASK: u32 = 7;
/// An `epoll` instance. It also has the eventfd bit, because most calls treat
/// both alike: as files without a name, a size or a position.
pub const FD_EPOLL: u32 = 0x8000;
/// A `timerfd` or `signalfd`, which has the eventfd bit for the same reason.
pub const FD_EVENT_FILE: u32 = 0x4000;
/// A Unix socket, which also has the eventfd bit.
pub const FD_SOCKET: u32 = 0x2000;
/// Everything but the close-on-exec flag.
pub const FD_TYPE_MASK: u32 = 0xff_ff7f;
/// The next five bits of the number, and the eight after those.
const HIGH_INDEX_MASK: u32 = 0x1f00;
const TOP_INDEX_MASK: u32 = 0xff_0000;

/// Which pipe, event counter or regular file a descriptor stands for. Only
/// states of existing objects are stored, so this is inside its table.
pub const fn object_index(state: u32) -> usize {
    (state & FD_PIPE_INDEX_MASK | (state & HIGH_INDEX_MASK) >> 5 | (state & TOP_INDEX_MASK) >> 8) as usize
}

/// The number that programs see for a pipe or socket. Zero stands for none.
pub const fn object_number(state: u32) -> u32 {
    object_index(state) as u32 + 1
}

/// The bits of a descriptor state that hold this number.
pub const fn object_bits(index: usize) -> u32 {
    let index = index as u32;
    index & FD_PIPE_INDEX_MASK | index << 5 & HIGH_INDEX_MASK | index << 8 & TOP_INDEX_MASK
}

/// The row of an open directory. The directory bit takes one of the three low
/// index bits, so directories have a numbering of their own: the first four
/// have the first rows, and the others follow the regular files.
pub const fn directory_row(state: u32) -> usize {
    directory_row_of((state & 3 | (state & HIGH_INDEX_MASK) >> 6 | (state & TOP_INDEX_MASK) >> 9) as usize)
}

pub const fn directory_row_of(number: usize) -> usize {
    if number < FILE_FD_BASE { number } else { number - FILE_FD_BASE + FILE_FD_END }
}

/// The bits of a descriptor state that hold a directory's number.
pub const fn directory_bits(number: usize) -> u32 {
    let number = number as u32;
    number & 3 | number << 6 & HIGH_INDEX_MASK | number << 9 & TOP_INDEX_MASK
}

const _: () = assert!(PIPE_COUNT <= 1 << 16 && EVENTFD_COUNT <= 1 << 16 && FILE_FD_END <= 1 << 16);
const _: () = assert!(DIRECTORY_FD_COUNT >= FILE_FD_BASE && DIRECTORY_FD_COUNT <= 1 << 15);
pub const FD_EVENTFD: u32 = 0x40;
/// A device without a description of its own; the low bits say which one.
/// No pipe descriptor has both pipe bits, so this pattern is free.
pub const FD_DEVICE: u32 = FD_PIPE_READ | FD_PIPE_WRITE;

/// Which device a descriptor stands for. Check this before the pipe bits.
pub const fn device_index(state: u32) -> Option<u32> {
    if state & 0x78 == FD_DEVICE && !is_terminal(state) {
        Some(state & FD_PIPE_INDEX_MASK)
    } else {
        None
    }
}

/// A descriptor of the terminal opened with `O_NONBLOCK`. The flag belongs to
/// the descriptor here, not to the open file.
pub const FD_CONSOLE_NONBLOCK: u32 = FD_DEVICE | 7;

pub const fn is_terminal(state: u32) -> bool {
    matches!(state & 0x7f, 1 | FD_CONSOLE_NONBLOCK)
}

/// How many directories may be open at once in the whole system.
pub const DIRECTORY_FD_COUNT: usize = 256;
/// The rows of the regular files.
pub const FILE_FD_BASE: usize = 4;
pub const FILE_FD_END: usize = 2048;
pub const EXT4_FD_COUNT: usize = FILE_FD_END + DIRECTORY_FD_COUNT - FILE_FD_BASE;
pub const EXT4_FD_SIZE: usize = 32;
pub const EXT4_FD_REFS_OFFSET: usize = 8;
pub const EXT4_FD_IN_USE_OFFSET: usize = 12;

pub const PIPE_COUNT: usize = 1024;
/// What a pipe holds is in `pipe_io::ring_pointer`.
pub const PIPE_SIZE: usize = 24;
/// How many bytes fit in a pipe, as on Linux.
pub const PIPE_CAPACITY: u32 = 65536;
/// As many bytes are written to a pipe all at once or not at all.
pub const PIPE_BUF: u32 = 4096;
pub const PIPE_COUNT_OFFSET: usize = 4;
pub const PIPE_READERS_OFFSET: usize = 8;
pub const PIPE_WRITERS_OFFSET: usize = 12;
pub const PIPE_IN_USE_OFFSET: usize = 17;

pub const EVENTFD_COUNT: usize = 2048;
pub const EVENTFD_SIZE: usize = 16;
pub const EVENTFD_REFS_OFFSET: usize = 8;
pub const EVENTFD_FLAGS_OFFSET: usize = 12;
pub const EVENTFD_IN_USE_OFFSET: usize = 13;
pub const EVENTFD_SEMAPHORE_FLAG: u8 = 1;
pub const EVENTFD_NONBLOCK_FLAG: u8 = 2;

pub const EXT4_FD_FLAGS_OFFSET: usize = 16;
/// The mount through which a program with its own view of the files opened it.
pub const EXT4_FD_MOUNT_OFFSET: usize = 20;
pub const PIPE_FLAGS_OFFSET: usize = 16;
pub const PIPE_NONBLOCK_READ: u8 = 1;
pub const PIPE_NONBLOCK_WRITE: u8 = 2;
/// Made with `O_DIRECT`: every write stays a message of its own.
pub const PIPE_MESSAGES: u8 = 4;

pub const F_GETFL: u32 = 3;
pub const F_SETFL: u32 = 4;
pub const O_APPEND: u32 = 0x400;
pub const O_NONBLOCK: u32 = 0x800;
pub const O_DIRECT: u32 = 0x4000;
const O_WRONLY: i64 = 1;
const O_RDWR: i64 = 2;
const EBADF: i64 = -9;
const ENOTDIR: i64 = -20;

const fn initial_state(fd: u64) -> u32 {
    if fd < 3 { FD_CONSOLE as u32 } else { 0 }
}

/// Decode one stored word into the Linux descriptor state.
pub const fn decode_state(fd: u64, stored: u32) -> u32 {
    stored ^ initial_state(fd)
}

/// Encode one Linux descriptor state into its zero-default table word.
pub const fn encode_state(fd: u64, state: u32) -> u32 {
    state ^ initial_state(fd)
}

use crate::storage::{
    kernel_user_descriptor_parts, kernel_user_descriptors, kernel_user_eventfds, kernel_user_ext4_files, kernel_user_pipes,
};

/// Where each part of a table is, as the kernel sees it, or zero. The first process
/// has zero for the first part, which is resident.
pub(crate) type Parts = [u64; PARTS];

/// Where the running process keeps this.
fn parts_pointer() -> *mut Parts {
    address!(kernel_user_descriptor_parts, *mut Parts)
}

/// The word of a descriptor, if this table has the part with it.
fn word_in(parts: *const Parts, fd: u64) -> Option<*mut u32> {
    let fd = usize::try_from(fd).ok().filter(|&fd| fd < NOFILE_LIMIT)?;
    // SAFETY: the bound check above keeps the part inside the row.
    let part = unsafe { parts.cast::<u64>().add(fd / PART).read_volatile() };
    if part != 0 {
        return Some((part as *mut u32).wrapping_add(fd % PART));
    }
    (fd < RESIDENT).then(|| address!(kernel_user_descriptors, *mut u32).wrapping_add(fd))
}

fn read_in(parts: *const Parts, fd: u64) -> u32 {
    // SAFETY: a word inside a part that lives as long as its process.
    word_in(parts, fd).map_or(0, |word| decode_state(fd, unsafe { word.read_volatile() }))
}

/// The lowest open descriptor of the running process from this one on.
pub(crate) fn next_open(first: u64) -> Option<u64> {
    let mut fd = first;
    while fd < NOFILE_LIMIT as u64 {
        if word_in(parts_pointer(), fd).is_none() {
            fd = (fd / PART as u64 + 1) * PART as u64;
            continue;
        }
        if kernel_user_fd_state_impl(fd) != 0 {
            return Some(fd);
        }
        fd += 1;
    }
    None
}

/// Give the running process the part of the table that has this descriptor. False if
/// there is no memory for it.
pub(crate) fn make_room(fd: u64) -> bool {
    if word_in(parts_pointer(), fd).is_some() {
        return true;
    }
    #[cfg(target_os = "none")]
    if fd < NOFILE_LIMIT as u64 {
        use crate::mm::user_memory::kernel as memory;
        let frame = memory::zero_frame();
        if frame != 0 {
            // SAFETY: the bound check above keeps the part inside the row.
            unsafe { parts_pointer().cast::<u64>().add(fd as usize / PART).write_volatile(memory::alias(frame)) };
            return true;
        }
    }
    false
}

/// What `fork` and the end of a process do with whole tables.
#[cfg(target_os = "none")]
pub(crate) mod whole {
    use super::*;
    use crate::mm::user_memory::kernel as memory;
    use crate::process::{kernel as processes, Process};

    /// The table of any living process.
    pub fn of(process: &Process) -> Option<Parts> {
        // SAFETY: the row is one of the variables of each process.
        unsafe { processes::variable::<Parts>(process, parts_pointer() as u64) }
    }

    /// Put another table in place of that of the running process, and return the old one.
    pub fn replace(parts: Parts) -> Parts {
        // SAFETY: the running process's own variable.
        unsafe { parts_pointer().replace(parts) }
    }

    /// Copy the table of the running process, or nothing if there is not enough memory.
    pub fn copy() -> Option<Parts> {
        let mut copy = [0; PARTS];
        for (part, new) in copy.iter_mut().enumerate() {
            let Some(old) = word_in(parts_pointer(), (part * PART) as u64) else { continue };
            let frame = memory::zero_frame();
            if frame == 0 {
                free(copy);
                return None;
            }
            *new = memory::alias(frame);
            // SAFETY: both are whole parts, and the new one has no other user.
            unsafe { core::ptr::copy_nonoverlapping(old, *new as *mut u32, PART) };
        }
        Some(copy)
    }

    pub fn free(parts: Parts) {
        for part in parts.into_iter().filter(|&part| part != 0) {
            if let Some(frame) = memory::physical(part) {
                memory::free_frame(frame);
            }
        }
    }

    /// One more than the highest descriptor for which the process has room.
    pub fn room(process: &Process) -> usize {
        let parts = of(process).unwrap_or([0; PARTS]);
        parts.iter().rposition(|&part| part != 0).map_or(PART, |last| (last + 1) * PART)
    }
}

#[inline]
fn pipes_pointer() -> *mut u8 {
    address!(kernel_user_pipes, *mut u8)
}

#[inline]
pub(crate) fn eventfds_pointer() -> *mut u8 {
    address!(kernel_user_eventfds, *mut u8)
}

#[inline]
fn ext4_files_pointer() -> *mut u8 {
    address!(kernel_user_ext4_files, *mut u8)
}

/// Return a bounded row in the shared file and directory description table.
///
/// The index is derived from the validated descriptor type bits. Returning a
/// raw pointer keeps ownership of the descriptor row with the shared table.
fn ext4_descriptor_row(index: usize) -> Option<*mut u8> {
    if index >= EXT4_FD_COUNT {
        return None;
    }
    let offset = index.checked_mul(EXT4_FD_SIZE)?;
    // SAFETY: the index bound and fixed table dimensions prove that the
    // complete EXT4_FD_SIZE row lies inside the ext4 descriptor table.
    Some(unsafe { ext4_files_pointer().add(offset) })
}

/// Select a live directory description, ignoring close-on-exec. The directory
/// marker also occurs in the slot index of regular files, pipes and eventfds.
pub(crate) fn directory_description(fd: u32) -> Result<*mut u8, i64> {
    let state = kernel_user_fd_state_impl(u64::from(fd));
    if state == 0 {
        return Err(EBADF);
    }
    let other = FD_EXT4_READ | FD_EVENTFD | FD_PIPE_READ | FD_PIPE_WRITE;
    if state & other != 0 || state & FD_EXT4_DIR == 0 {
        return Err(ENOTDIR);
    }
    let row = ext4_descriptor_row(directory_row(state)).ok_or(EBADF)?;
    // SAFETY: row is a bounded, aligned description in the serialized table.
    if unsafe { read_u32(row, EXT4_FD_IN_USE_OFFSET) } != 1 {
        return Err(EBADF);
    }
    Ok(row)
}

/// `kernel_user_fd_state(RDI=fd) -> EAX=state`; out-of-range fds are closed.
#[no_mangle]
pub extern "sysv64" fn kernel_user_fd_state_impl(fd: u64) -> u32 {
    read_in(parts_pointer(), fd)
}

/// The same for a descriptor of any living process.
#[cfg(target_os = "none")]
pub(super) fn state_of(process: &crate::process::Process, fd: u32) -> u32 {
    whole::of(process).map_or(0, |parts| read_in(&parts, fd.into()))
}

/// `kernel_user_fd_store(RDI=fd, ESI=state)`. The number comes from
/// `kernel_user_fd_lowest_free`, `make_room` or an open descriptor; others are ignored.
#[no_mangle]
pub extern "sysv64" fn kernel_user_fd_store_impl(fd: u64, state: u32) {
    if let Some(word) = word_in(parts_pointer(), fd) {
        // SAFETY: a word inside a part of the running process's table.
        unsafe { word.write_volatile(encode_state(fd, state)) };
    }
}

#[inline]
unsafe fn read_u32(base: *mut u8, offset: usize) -> u32 {
    // SAFETY: the caller passes an aligned field inside one of the fixed-size
    // descriptor resource arrays.
    unsafe { core::ptr::read_volatile(base.add(offset).cast::<u32>()) }
}

#[inline]
unsafe fn write_u32(base: *mut u8, offset: usize, value: u32) {
    // SAFETY: the caller passes an aligned field inside one of the fixed-size
    // descriptor resource arrays.
    unsafe { core::ptr::write_volatile(base.add(offset).cast::<u32>(), value) }
}

#[inline]
unsafe fn read_u8(base: *mut u8, offset: usize) -> u8 {
    // SAFETY: the caller passes a byte inside one of the fixed-size resource arrays.
    unsafe { core::ptr::read_volatile(base.add(offset)) }
}

/// Read the buffered-byte count for an open pipe descriptor.
pub fn pipe_buffered_count(state: u32) -> Option<u32> {
    if state & (FD_PIPE_READ | FD_PIPE_WRITE) == 0 || (device_index(state).is_some() || is_terminal(state)) {
        return None;
    }
    let index = object_index(state);
    if index >= PIPE_COUNT {
        return None;
    }
    let base_offset = index.checked_mul(PIPE_SIZE)?;
    let count_offset = base_offset.checked_add(PIPE_COUNT_OFFSET)?;
    let in_use_offset = base_offset.checked_add(PIPE_IN_USE_OFFSET)?;
    // SAFETY: the masked slot index and fixed offsets stay inside the bounded
    // pipe table; the volatile reads observe the current resource state.
    unsafe {
        let base = pipes_pointer();
        if read_u8(base, in_use_offset) != 1 {
            return None;
        }
        if read_u8(base, base_offset + PIPE_FLAGS_OFFSET) & PIPE_MESSAGES != 0 {
            return Some(super::pipe_io::message_bytes(index, read_u32(base, base_offset), read_u32(base, count_offset)));
        }
        Some(read_u32(base, count_offset))
    }
}

#[inline]
unsafe fn write_u8(base: *mut u8, offset: usize, value: u8) {
    // SAFETY: the caller passes a byte inside one of the fixed-size resource arrays.
    unsafe { core::ptr::write_volatile(base.add(offset), value) }
}

/// Take a reference on the resource described by a descriptor state.
///
/// The first argument is not used; resource selection is encoded in the
/// second argument.
#[no_mangle]
pub extern "sysv64" fn kernel_user_fd_acquire_impl(_fd: u64, state: u32) {
    if device_index(state).is_some() || is_terminal(state) {
        return;
    }
    if state & FD_EPOLL != 0 {
        super::epoll::acquire(state);
        return;
    }
    if state & FD_EVENT_FILE != 0 {
        super::event_files::acquire(state);
        return;
    }
    if state & FD_SOCKET != 0 {
        super::sockets::acquire(state);
        return;
    }
    // Classify resource kinds before interpreting index bits: the ext4
    // directory marker overlaps low index bits used by other descriptor kinds.
    if state & FD_EXT4_READ != 0 {
        let index = object_index(state);
        let offset = index * EXT4_FD_SIZE;
        // SAFETY: the masked index is in 0..EXT4_FD_COUNT and the reference
        // field is aligned and contained in the exported ext4 descriptor array.
        unsafe {
            let base = ext4_files_pointer();
            let refs = read_u32(base, offset + EXT4_FD_REFS_OFFSET);
            write_u32(base, offset + EXT4_FD_REFS_OFFSET, refs.wrapping_add(1));
        }
        return;
    }

    if state & FD_EVENTFD != 0 {
        let index = object_index(state);
        let offset = index * EVENTFD_SIZE;
        // SAFETY: the masked index is in 0..EVENTFD_COUNT and the reference
        // field lies within the eventfd array.
        unsafe {
            let base = eventfds_pointer();
            let refs = read_u32(base, offset + EVENTFD_REFS_OFFSET);
            write_u32(base, offset + EVENTFD_REFS_OFFSET, refs.wrapping_add(1));
        }
        return;
    }

    if state & (FD_PIPE_READ | FD_PIPE_WRITE) != 0 {
        let index = object_index(state);
        let base_offset = index * PIPE_SIZE;
        // SAFETY: the masked index is in 0..PIPE_COUNT and both byte counters
        // lie inside the selected pipe record.
        unsafe {
            let base = pipes_pointer();
            let counter = if state & FD_PIPE_READ != 0 {
                PIPE_READERS_OFFSET
            } else {
                PIPE_WRITERS_OFFSET
            };
            let refs = read_u32(base, base_offset + counter);
            write_u32(base, base_offset + counter, refs.wrapping_add(1));
        }
        return;
    }

    if state & FD_EXT4_DIR != 0 {
        let index = directory_row(state);
        let offset = index * EXT4_FD_SIZE;
        // SAFETY: the number of an open directory is inside the ext4 records.
        unsafe {
            let base = ext4_files_pointer();
            let refs = read_u32(base, offset + EXT4_FD_REFS_OFFSET);
            write_u32(base, offset + EXT4_FD_REFS_OFFSET, refs.wrapping_add(1));
        }
    }
}

/// Close one descriptor, drop its resource reference, and free the last-use
/// backing slot. The descriptor is marked closed before resource bookkeeping.
#[no_mangle]
pub extern "sysv64" fn kernel_user_fd_release_impl(fd: u64) {
    if fd >= NOFILE_LIMIT as u64 {
        return;
    }
    let state = kernel_user_fd_state_impl(fd);
    if state == 0 {
        return;
    }
    kernel_user_fd_store_impl(fd, 0);
    release_state(state);
}

/// Drop one reference on the resource described by a descriptor state.
pub(super) fn release_state(state: u32) {
    #[cfg(target_os = "none")]
    super::locks::closed(state);
    if device_index(state).is_some() || is_terminal(state) {
        return;
    }
    if state & FD_EPOLL != 0 {
        super::epoll::release(state);
        return;
    }
    if state & FD_EVENT_FILE != 0 {
        super::event_files::release(state);
        return;
    }
    if state & FD_SOCKET != 0 {
        super::sockets::release(state);
        return;
    }

    if state & FD_EXT4_READ != 0 {
        let index = object_index(state);
        let offset = index * EXT4_FD_SIZE;
        // SAFETY: the masked index selects an ext4 file record; fields are
        // aligned and contained in the exported resource table.
        unsafe {
            let base = ext4_files_pointer();
            let refs = read_u32(base, offset + EXT4_FD_REFS_OFFSET).wrapping_sub(1);
            write_u32(base, offset + EXT4_FD_REFS_OFFSET, refs);
            if refs == 0 {
                super::named_pipes::closed(state);
                write_u32(base, offset + EXT4_FD_IN_USE_OFFSET, 0);
                let node = base.add(offset + 24).cast::<u64>().read_unaligned();
                super::inotify::closed(node, read_u32(base, offset + EXT4_FD_FLAGS_OFFSET));
                #[cfg(target_os = "none")]
                super::ext4_user::closed(node);
            }
        }
        return;
    }

    if state & FD_EVENTFD != 0 {
        let index = object_index(state);
        let offset = index * EVENTFD_SIZE;
        // SAFETY: the masked index selects a valid eventfd and its reference
        // and in-use fields lie inside the record.
        unsafe {
            let base = eventfds_pointer();
            let refs = read_u32(base, offset + EVENTFD_REFS_OFFSET).wrapping_sub(1);
            write_u32(base, offset + EVENTFD_REFS_OFFSET, refs);
            if refs == 0 {
                write_u8(base, offset + EVENTFD_IN_USE_OFFSET, 0);
                super::epoll::forget(state);
            }
        }
        return;
    }

    if state & (FD_PIPE_READ | FD_PIPE_WRITE) != 0 {
        let index = object_index(state);
        let offset = index * PIPE_SIZE;
        // SAFETY: the masked index selects one pipe; all fields are within it.
        unsafe {
            let base = pipes_pointer();
            let counter = if state & FD_PIPE_READ != 0 {
                PIPE_READERS_OFFSET
            } else {
                PIPE_WRITERS_OFFSET
            };
            let refs = read_u32(base, offset + counter).wrapping_sub(1);
            write_u32(base, offset + counter, refs);
            if refs == 0 {
                super::epoll::forget(state);
            }
            let readers = read_u32(base, offset + PIPE_READERS_OFFSET);
            let writers = read_u32(base, offset + PIPE_WRITERS_OFFSET);
            if readers == 0 && writers == 0 {
                write_u8(base, offset + PIPE_IN_USE_OFFSET, 0);
            }
        }
        return;
    }

    if state & FD_EXT4_DIR != 0 {
        let index = directory_row(state);
        let offset = index * EXT4_FD_SIZE;
        // SAFETY: the number of an open directory selects its record.
        unsafe {
            let base = ext4_files_pointer();
            let refs = read_u32(base, offset + EXT4_FD_REFS_OFFSET).wrapping_sub(1);
            write_u32(base, offset + EXT4_FD_REFS_OFFSET, refs);
            if refs == 0 {
                write_u32(base, offset + EXT4_FD_IN_USE_OFFSET, 0);
                let node = base.add(offset).cast::<u64>().read_unaligned();
                super::inotify::closed(node, read_u32(base, offset + EXT4_FD_FLAGS_OFFSET));
            }
        }
    }
}

/// Linux fcntl(F_GETFL): report open-file status flags for one descriptor.
pub fn get_status_flags(fd: u64) -> i64 {
    // The syscall ABI supplies an unsigned-int descriptor.
    let fd = u64::from(fd as u32);
    let state = kernel_user_fd_state_impl(fd);
    if state == 0 { EBADF } else { status_flags(state) }
}

/// Where the next read of an open file or directory of the disk begins, or zero.
#[cfg(target_os = "none")]
pub fn position(state: u32) -> u64 {
    const FILE: usize = 0;
    const DIRECTORY: usize = 24;
    let (row, offset) = if state & FD_EXT4_READ != 0 {
        (object_index(state), FILE)
    } else if state & (FD_EVENTFD | FD_PIPE_READ | FD_PIPE_WRITE) == 0 && state & FD_EXT4_DIR != 0 {
        (directory_row(state), DIRECTORY)
    } else {
        return 0;
    };
    // SAFETY: the number of an open file selects its record, which has aligned
    // words in these places.
    ext4_descriptor_row(row).map_or(0, |row| unsafe { row.add(offset).cast::<u64>().read() })
}

/// The same for what a descriptor of any process stands for.
pub fn status_flags(state: u32) -> i64 {
    let kind = state & FD_TYPE_MASK;
    if kind == FD_CONSOLE_NONBLOCK {
        return O_RDWR | i64::from(O_NONBLOCK);
    }
    if is_terminal(kind) || device_index(kind).is_some() || kind & FD_EPOLL != 0 {
        return O_RDWR;
    }
    if kind & FD_SOCKET != 0 {
        let nonblocking = super::sockets::is_nonblocking(kind);
        return O_RDWR | if nonblocking { i64::from(O_NONBLOCK) } else { 0 };
    }
    if kind & FD_EVENT_FILE != 0 {
        let nonblocking = super::event_files::is_nonblocking(kind);
        return i64::from(super::event_files::access_mode(kind)) | if nonblocking { i64::from(O_NONBLOCK) } else { 0 };
    }

    if kind & u32::from(FD_EXT4_READ) != 0 {
        let index = object_index(kind);
        let offset = index * EXT4_FD_SIZE + EXT4_FD_FLAGS_OFFSET;
        // SAFETY: FD_EXT4_READ encodes an index in 0..EXT4_FD_COUNT and the
        // flags word is aligned and contained in that fixed-size row.
        return unsafe { read_u32(ext4_files_pointer(), offset) } as i64;
    }

    if kind & u32::from(FD_EVENTFD) != 0 {
        let index = object_index(kind);
        let offset = index * EVENTFD_SIZE + EVENTFD_FLAGS_OFFSET;
        // SAFETY: FD_EVENTFD encodes an index in 0..EVENTFD_COUNT; the flags
        // byte is contained in the selected eventfd row.
        let flags = unsafe { read_u8(eventfds_pointer(), offset) };
        return O_RDWR
            | if flags & EVENTFD_NONBLOCK_FLAG != 0 {
                i64::from(O_NONBLOCK)
            } else {
                0
            };
    }

    if kind & (u32::from(FD_PIPE_READ) | u32::from(FD_PIPE_WRITE)) != 0 {
        let index = object_index(kind);
        let offset = index * PIPE_SIZE + PIPE_FLAGS_OFFSET;
        // SAFETY: pipe descriptors encode an index in 0..PIPE_COUNT and the
        // status byte is contained in the selected pipe row.
        let flags = unsafe { read_u8(pipes_pointer(), offset) };
        let (access, nonblock) = if kind & u32::from(FD_PIPE_READ) != 0 {
            (0, flags & PIPE_NONBLOCK_READ != 0)
        } else {
            (
                O_WRONLY,
                flags & PIPE_NONBLOCK_WRITE != 0,
            )
        };
        return access
            | if flags & PIPE_MESSAGES != 0 { i64::from(O_DIRECT) } else { 0 }
            | if nonblock {
                i64::from(O_NONBLOCK)
            } else {
                0
            };
    }

    if kind & u32::from(FD_EXT4_DIR) != 0 {
        let index = directory_row(kind);
        let offset = index * EXT4_FD_SIZE + EXT4_FD_FLAGS_OFFSET;
        // SAFETY: the number of an open directory selects its row; the flags word is
        // aligned and contained in the selected ext4 descriptor row.
        return unsafe { read_u32(ext4_files_pointer(), offset) } as i64;
    }

    O_RDWR
}

/// Finish a read or write that found a pipe or eventfd not ready: unless the
/// open file is non-blocking, the call is made again when another process has
/// done something.
pub(crate) fn wait_if_blocking(fd: u64, result: i64) -> i64 {
    wait_within(fd, None, result)
}

/// The same with a time limit in nanoseconds. The result counts once it has passed.
pub(crate) fn wait_within(fd: u64, limit: Option<u64>, result: i64) -> i64 {
    #[cfg(target_os = "none")]
    if result == -11 && get_status_flags(fd) & i64::from(O_NONBLOCK) == 0 {
        wait_for_others(limit);
    }
    let _ = (fd, limit);
    result
}

/// Make this call again after others have done something, unless the time is over.
#[cfg(target_os = "none")]
fn wait_for_others(limit: Option<u64>) {
    use crate::process::kernel;
    match limit {
        None => kernel::wait_for_others(),
        Some(0) => {}
        Some(limit) => {
            let (_, hz, _) = super::clock_entry::clock_snapshot();
            kernel::wait_within(super::sleep::ticks_for_nanoseconds(limit, hz));
        }
    }
}

/// The same for a call that can go on once `poll` says that the file can be read.
pub(crate) fn wait_to_read(fd: u64, result: i64) -> i64 {
    super::poll::await_file(fd, super::poll::POLLIN);
    wait_if_blocking(fd, result)
}

/// How much the running call has written before it was made again.
pub(crate) fn written_before() -> u64 {
    #[cfg(target_os = "none")]
    return *crate::process::kernel::wait_word();
    #[cfg(not(target_os = "none"))]
    0
}

/// Finish a call that had `before` bytes behind it, tried to write `wanted`
/// more and got this result. Like on Linux, it ends only when all are written,
/// unless the open file is non-blocking or something goes wrong. It is then
/// made again when another process has done something.
pub(crate) fn finish_write(fd: u64, before: u64, wanted: u64, result: i64, may_wait: bool) -> i64 {
    let written = before + result.max(0) as u64;
    #[cfg(target_os = "none")]
    if may_wait && (result == -11 || result > 0 && (result as u64) < wanted)
        && get_status_flags(fd) & i64::from(O_NONBLOCK) == 0
    {
        *crate::process::kernel::wait_word() = written;
        if result > 0 {
            // Someone may wait for these bytes.
            crate::process::kernel::note_change();
        }
        wait_for_others(super::sockets::time_to_send(kernel_user_fd_state_impl(fd)));
    }
    let _ = (fd, wanted, may_wait);
    if written != 0 { written as i64 } else { result }
}

/// Linux fcntl(F_SETFL): update only the mutable O_NONBLOCK status bit, and
/// O_APPEND of regular files.
pub fn set_status_flags(fd: u64, flags: u64) -> i64 {
    // The syscall ABI supplies an unsigned-int descriptor.
    let fd = u64::from(fd as u32);
    let state = kernel_user_fd_state_impl(fd);
    if state == 0 {
        return EBADF;
    }

    let kind = state & FD_TYPE_MASK;
    let set_nonblock = (flags as u32) & O_NONBLOCK != 0;

    if is_terminal(kind) {
        let kind = if set_nonblock { FD_CONSOLE_NONBLOCK } else { u32::from(FD_CONSOLE) };
        kernel_user_fd_store_impl(fd, state & !0x7f | kind);
        return 0;
    }
    if device_index(kind).is_some() || kind & FD_EPOLL != 0 {
        return 0;
    }
    if kind & FD_SOCKET != 0 {
        super::sockets::set_nonblocking(kind, set_nonblock);
        return 0;
    }
    if kind & FD_EVENT_FILE != 0 {
        super::event_files::set_nonblocking(kind, set_nonblock);
        return 0;
    }

    if kind & u32::from(FD_EXT4_READ) != 0 {
        let index = object_index(kind);
        let offset = index * EXT4_FD_SIZE + EXT4_FD_FLAGS_OFFSET;
        // SAFETY: FD_EXT4_READ encodes an index in 0..EXT4_FD_COUNT and the
        // flags word is aligned and contained in that fixed-size row.
        unsafe {
            let base = ext4_files_pointer();
            let current = read_u32(base, offset);
            let changeable = O_NONBLOCK | O_APPEND;
            let updated = (current & !changeable) | (flags as u32 & changeable);
            write_u32(base, offset, updated);
        }
        return 0;
    }

    if kind & u32::from(FD_EVENTFD) != 0 {
        let index = object_index(kind);
        let offset = index * EVENTFD_SIZE + EVENTFD_FLAGS_OFFSET;
        // SAFETY: FD_EVENTFD encodes an index in 0..EVENTFD_COUNT and the
        // flags byte is contained in the selected eventfd row.
        unsafe {
            let base = eventfds_pointer();
            let current = read_u8(base, offset);
            let updated = if set_nonblock {
                current | EVENTFD_NONBLOCK_FLAG
            } else {
                current & !EVENTFD_NONBLOCK_FLAG
            };
            write_u8(base, offset, updated);
        }
        return 0;
    }

    if kind & (u32::from(FD_PIPE_READ) | u32::from(FD_PIPE_WRITE)) != 0 {
        let index = object_index(kind);
        let offset = index * PIPE_SIZE + PIPE_FLAGS_OFFSET;
        let mask = if kind & u32::from(FD_PIPE_READ) != 0 {
            PIPE_NONBLOCK_READ
        } else {
            PIPE_NONBLOCK_WRITE
        };
        // SAFETY: pipe descriptors encode an index in 0..PIPE_COUNT and the
        // flags byte is contained in the selected pipe row.
        unsafe {
            let base = pipes_pointer();
            let current = read_u8(base, offset);
            let updated = if set_nonblock {
                current | mask
            } else {
                current & !mask
            };
            write_u8(base, offset, updated);
        }
        return 0;
    }

    if kind & u32::from(FD_EXT4_DIR) != 0 {
        let index = directory_row(kind);
        let offset = index * EXT4_FD_SIZE + EXT4_FD_FLAGS_OFFSET;
        // SAFETY: the number of an open directory selects its row; the flags word is
        // aligned and contained in the selected ext4 descriptor row.
        unsafe {
            let base = ext4_files_pointer();
            let current = read_u32(base, offset);
            let updated = (current & !O_NONBLOCK)
                | if set_nonblock { O_NONBLOCK } else { 0 };
            write_u32(base, offset, updated);
        }
    }

    0
}

/// `kernel_user_fd_lowest_free(RDI=first) -> RAX=fd|-1`. The process has room for the
/// result.
#[no_mangle]
pub extern "sysv64" fn kernel_user_fd_lowest_free_impl(first: u64) -> u64 {
    let mut fd = first;
    let end = super::rlimit::descriptors();
    while fd < end {
        if kernel_user_fd_state_impl(fd) == 0 {
            return if make_room(fd) { fd } else { u64::MAX };
        }
        fd += 1;
    }
    u64::MAX
}

// These wrappers keep several SysV caller-saved argument registers, which
// their callers rely on.
#[cfg(target_os = "none")]
core::arch::global_asm!(
    ".global kernel_user_fd_state",
    "kernel_user_fd_state:",
    "push rdi",
    "push rsi",
    "push rdx",
    "push r8",
    "push r9",
    "push r10",
    "push r11",
    "call kernel_user_fd_state_impl",
    "pop r11",
    "pop r10",
    "pop r9",
    "pop r8",
    "pop rdx",
    "pop rsi",
    "pop rdi",
    "ret",

    ".global kernel_user_fd_store",
    "kernel_user_fd_store:",
    "push rdi",
    "push rsi",
    "push rdx",
    "push r8",
    "push r9",
    "push r10",
    "push r11",
    "call kernel_user_fd_store_impl",
    "pop r11",
    "pop r10",
    "pop r9",
    "pop r8",
    "pop rdx",
    "pop rsi",
    "pop rdi",
    "ret",

    ".global kernel_user_fd_lowest_free",
    "kernel_user_fd_lowest_free:",
    "push rsi",
    "push r8",
    "push r9",
    "push r10",
    "push r11",
    "call kernel_user_fd_lowest_free_impl",
    "pop r11",
    "pop r10",
    "pop r9",
    "pop r8",
    "pop rsi",
    "ret",

    ".global kernel_user_fd_acquire",
    "kernel_user_fd_acquire:",
    "push rdi",
    "push rsi",
    "push r8",
    "push r9",
    "push r10",
    "push r11",
    "sub rsp, 8",
    "call kernel_user_fd_acquire_impl",
    "add rsp, 8",
    "pop r11",
    "pop r10",
    "pop r9",
    "pop r8",
    "pop rsi",
    "pop rdi",
    "ret",

    ".global kernel_user_fd_release",
    "kernel_user_fd_release:",
    "push rdi",
    "push rsi",
    "push r8",
    "push r9",
    "push r10",
    "push r11",
    "sub rsp, 8",
    "call kernel_user_fd_release_impl",
    "add rsp, 8",
    "pop r11",
    "pop r10",
    "pop r9",
    "pop r8",
    "pop rsi",
    "pop rdi",
    "ret",
);

#[cfg(test)]
mod tests {
    use super::*;

    fn reset_table() {
        // SAFETY: this test module is the only user of the test table.
        unsafe {
            core::ptr::write_bytes(
                core::ptr::addr_of_mut!(kernel_user_descriptors).cast::<u8>(),
                0,
                NOFILE_LIMIT * 4,
            );
            core::ptr::write_bytes(
                core::ptr::addr_of_mut!(kernel_user_pipes).cast::<u8>(),
                0,
                PIPE_COUNT * PIPE_SIZE,
            );
            core::ptr::write_bytes(
                core::ptr::addr_of_mut!(kernel_user_eventfds).cast::<u8>(),
                0,
                EVENTFD_COUNT * EVENTFD_SIZE,
            );
            core::ptr::write_bytes(
                core::ptr::addr_of_mut!(kernel_user_ext4_files).cast::<u8>(),
                0,
                EXT4_FD_COUNT * EXT4_FD_SIZE,
            );
        }
    }

    #[test]
    fn zero_filled_table_preserves_console_defaults() {
        let table = [0u32; NOFILE_LIMIT];
        assert_eq!(decode_state(0, table[0]), u32::from(FD_CONSOLE));
        assert_eq!(decode_state(1, table[1]), u32::from(FD_CONSOLE));
        assert_eq!(decode_state(2, table[2]), u32::from(FD_CONSOLE));
        assert_eq!(decode_state(3, table[3]), 0);
    }

    #[test]
    fn encoding_round_trips_console_and_general_descriptors() {
        for fd in [0, 1, 2, 3, 17, 1023] {
            for state in [0, 1, 0x80, 0x81, 0xff, 0x12_3456] {
                assert_eq!(decode_state(fd, encode_state(fd, state)), state);
            }
        }
    }

    #[test]
    fn object_numbers_beyond_the_low_byte_leave_the_kind_alone() {
        for index in [0, 7, 8, 31, 63, 255, 256, 2047, 65535] {
            for kind in [FD_EVENTFD, FD_PIPE_READ, FD_PIPE_WRITE, FD_EXT4_READ] {
                let state = kind | object_bits(index) | 0x80;
                assert_eq!(object_index(state), index);
                assert_eq!(state & 0x78, kind);
                assert_eq!(state & !FD_TYPE_MASK, 0x80);
            }
        }
    }

    #[test]
    fn directories_have_rows_apart_from_the_regular_files() {
        let mut taken = [false; EXT4_FD_COUNT];
        for number in 0..DIRECTORY_FD_COUNT {
            let state = FD_EXT4_DIR | directory_bits(number) | 0x80;
            assert_eq!(state & 0x7c, FD_EXT4_DIR);
            let row = directory_row(state);
            assert_eq!(row, directory_row_of(number));
            assert!(!(FILE_FD_BASE..FILE_FD_END).contains(&row));
            assert!(!core::mem::replace(&mut taken[row], true));
        }
        assert_eq!(directory_row(FD_EXT4_DIR | 3), 3);
    }

    #[test]
    fn exported_sysv64_entries_share_the_zero_default_table() {
        reset_table();
        assert_eq!(kernel_user_fd_state_impl(0), 1);
        assert_eq!(kernel_user_fd_state_impl(1), 1);
        assert_eq!(kernel_user_fd_state_impl(2), 1);
        assert_eq!(kernel_user_fd_state_impl(3), 0);
        assert_eq!(kernel_user_fd_lowest_free_impl(0), 3);

        kernel_user_fd_store_impl(0, 0);
        kernel_user_fd_store_impl(3, 0x81);
        assert_eq!(kernel_user_fd_state_impl(0), 0);
        assert_eq!(kernel_user_fd_state_impl(3), 0x81);
        assert_eq!(kernel_user_fd_lowest_free_impl(0), 0);

        let far = FD_PIPE_READ | object_bits(PIPE_COUNT - 1);
        kernel_user_fd_store_impl(3, far);
        assert_eq!(kernel_user_fd_state_impl(3), far);
        kernel_user_fd_store_impl(3, 0);
        assert_eq!(kernel_user_fd_state_impl(3), 0);

        kernel_user_fd_store_impl(4096, 1);
        assert_eq!(kernel_user_fd_state_impl(4096), 0);
        assert!(!make_room(4096) && make_room(4095));
        assert_eq!(kernel_user_fd_lowest_free_impl(1024), u64::MAX);

        assert_eq!([next_open(0), next_open(3)], [Some(1), None]);
        kernel_user_fd_store_impl(4095, far);
        assert_eq!([next_open(3), next_open(4096)], [Some(4095), None]);
        kernel_user_fd_store_impl(4095, 0);

        // ext4 file duplicates retain their slot until the final close.
        unsafe {
            let files = core::ptr::addr_of_mut!(kernel_user_ext4_files).cast::<u8>();
            write_u32(files, 2 * EXT4_FD_SIZE + EXT4_FD_IN_USE_OFFSET, 1);
        }
        kernel_user_fd_store_impl(20, FD_EXT4_READ | 2);
        kernel_user_fd_store_impl(21, FD_EXT4_READ | 2);
        kernel_user_fd_acquire_impl(20, FD_EXT4_READ | 2);
        kernel_user_fd_acquire_impl(21, FD_EXT4_READ | 2);
        unsafe {
            let files = core::ptr::addr_of_mut!(kernel_user_ext4_files).cast::<u8>();
            assert_eq!(read_u32(files, 2 * EXT4_FD_SIZE + EXT4_FD_REFS_OFFSET), 2);
        }
        kernel_user_fd_release_impl(20);
        unsafe {
            let files = core::ptr::addr_of_mut!(kernel_user_ext4_files).cast::<u8>();
            assert_eq!(read_u32(files, 2 * EXT4_FD_SIZE + EXT4_FD_REFS_OFFSET), 1);
            assert_eq!(read_u32(files, 2 * EXT4_FD_SIZE + EXT4_FD_IN_USE_OFFSET), 1);
        }
        kernel_user_fd_release_impl(21);
        unsafe {
            let files = core::ptr::addr_of_mut!(kernel_user_ext4_files).cast::<u8>();
            assert_eq!(read_u32(files, 2 * EXT4_FD_SIZE + EXT4_FD_REFS_OFFSET), 0);
            assert_eq!(read_u32(files, 2 * EXT4_FD_SIZE + EXT4_FD_IN_USE_OFFSET), 0);
        }

        // Directory descriptors use their smaller index mask.
        unsafe {
            let files = core::ptr::addr_of_mut!(kernel_user_ext4_files).cast::<u8>();
            write_u32(files, 3 * EXT4_FD_SIZE + EXT4_FD_IN_USE_OFFSET, 1);
        }
        kernel_user_fd_store_impl(22, FD_EXT4_DIR | 3);
        kernel_user_fd_acquire_impl(22, FD_EXT4_DIR | 3);
        kernel_user_fd_release_impl(22);
        unsafe {
            let files = core::ptr::addr_of_mut!(kernel_user_ext4_files).cast::<u8>();
            assert_eq!(read_u32(files, 3 * EXT4_FD_SIZE + EXT4_FD_REFS_OFFSET), 0);
            assert_eq!(read_u32(files, 3 * EXT4_FD_SIZE + EXT4_FD_IN_USE_OFFSET), 0);
        }

        // eventfd and pipe slots are freed only after their last references.
        unsafe {
            let eventfds = core::ptr::addr_of_mut!(kernel_user_eventfds).cast::<u8>();
            write_u8(eventfds, 5 * EVENTFD_SIZE + EVENTFD_IN_USE_OFFSET, 1);
            let pipes = core::ptr::addr_of_mut!(kernel_user_pipes).cast::<u8>();
            write_u8(pipes, 6 * PIPE_SIZE + PIPE_IN_USE_OFFSET, 1);
            write_u32(pipes, 6 * PIPE_SIZE + PIPE_COUNT_OFFSET, 29);
        }
        kernel_user_fd_store_impl(23, FD_EVENTFD | 5);
        kernel_user_fd_acquire_impl(23, FD_EVENTFD | 5);
        kernel_user_fd_release_impl(23);
        unsafe {
            let eventfds = core::ptr::addr_of_mut!(kernel_user_eventfds).cast::<u8>();
            assert_eq!(read_u32(eventfds, 5 * EVENTFD_SIZE + EVENTFD_REFS_OFFSET), 0);
            assert_eq!(read_u8(eventfds, 5 * EVENTFD_SIZE + EVENTFD_IN_USE_OFFSET), 0);
        }

        kernel_user_fd_store_impl(24, FD_PIPE_READ | 6);
        kernel_user_fd_store_impl(25, FD_PIPE_WRITE | 6);
        kernel_user_fd_acquire_impl(24, FD_PIPE_READ | 6);
        kernel_user_fd_acquire_impl(25, FD_PIPE_WRITE | 6);
        unsafe {
            let pipes = core::ptr::addr_of_mut!(kernel_user_pipes).cast::<u8>();
            assert_eq!(read_u32(pipes, 6 * PIPE_SIZE + PIPE_READERS_OFFSET), 1);
            assert_eq!(read_u32(pipes, 6 * PIPE_SIZE + PIPE_WRITERS_OFFSET), 1);
            assert_eq!(read_u8(pipes, 6 * PIPE_SIZE + PIPE_IN_USE_OFFSET), 1);
        }
        assert_eq!(pipe_buffered_count(FD_PIPE_READ | 6), Some(29));
        assert_eq!(pipe_buffered_count(FD_PIPE_WRITE | 6), Some(29));
        kernel_user_fd_release_impl(24);
        unsafe {
            let pipes = core::ptr::addr_of_mut!(kernel_user_pipes).cast::<u8>();
            assert_eq!(read_u32(pipes, 6 * PIPE_SIZE + PIPE_READERS_OFFSET), 0);
            assert_eq!(read_u32(pipes, 6 * PIPE_SIZE + PIPE_WRITERS_OFFSET), 1);
            assert_eq!(read_u8(pipes, 6 * PIPE_SIZE + PIPE_IN_USE_OFFSET), 1);
        }
        kernel_user_fd_release_impl(25);
        unsafe {
            let pipes = core::ptr::addr_of_mut!(kernel_user_pipes).cast::<u8>();
            assert_eq!(read_u32(pipes, 6 * PIPE_SIZE + PIPE_READERS_OFFSET), 0);
            assert_eq!(read_u32(pipes, 6 * PIPE_SIZE + PIPE_WRITERS_OFFSET), 0);
            assert_eq!(read_u8(pipes, 6 * PIPE_SIZE + PIPE_IN_USE_OFFSET), 0);
        }
        assert_eq!(pipe_buffered_count(FD_PIPE_READ | 6), None);

        // F_GETFL/F_SETFL cover console, shared ext4 rows, eventfd and each
        // independent pipe end. Only O_NONBLOCK changes for mutable resources.
        assert_eq!(get_status_flags(1), O_RDWR);
        assert_eq!(set_status_flags(1, u64::from(O_NONBLOCK)), 0);
        assert_eq!(get_status_flags(1), O_RDWR | i64::from(O_NONBLOCK));
        assert!(is_terminal(kernel_user_fd_state_impl(1)));
        assert_eq!(set_status_flags(1, 0), 0);
        assert_eq!(kernel_user_fd_state_impl(1), u32::from(FD_CONSOLE));
        assert_eq!(get_status_flags(1), O_RDWR);
        assert_eq!(get_status_flags((1u64 << 32) | 1), O_RDWR);
        assert_eq!(get_status_flags(4096), EBADF);
        assert_eq!(set_status_flags(4096, u64::from(O_NONBLOCK)), EBADF);

        unsafe {
            let files = core::ptr::addr_of_mut!(kernel_user_ext4_files).cast::<u8>();
            write_u32(files, 2 * EXT4_FD_SIZE + EXT4_FD_FLAGS_OFFSET, 0x4001);
            write_u32(files, 3 * EXT4_FD_SIZE + EXT4_FD_FLAGS_OFFSET, 0x10001);
            let eventfds = core::ptr::addr_of_mut!(kernel_user_eventfds).cast::<u8>();
            write_u8(eventfds, 5 * EVENTFD_SIZE + EVENTFD_FLAGS_OFFSET, EVENTFD_SEMAPHORE_FLAG);
        }
        kernel_user_fd_store_impl(30, FD_EXT4_READ | 2);
        kernel_user_fd_store_impl(31, FD_EXT4_DIR | 3);
        kernel_user_fd_store_impl(32, FD_EVENTFD | 5);
        assert_eq!(get_status_flags(30), 0x4001);
        assert_eq!(set_status_flags(30, u64::from(O_NONBLOCK)), 0);
        assert_eq!(get_status_flags(30), 0x4801);
        assert_eq!(set_status_flags(30, 0), 0);
        assert_eq!(get_status_flags(30), 0x4001);
        assert_eq!(get_status_flags(31), 0x10001);
        assert_eq!(set_status_flags(31, u64::from(O_NONBLOCK)), 0);
        assert_eq!(get_status_flags(31), 0x10801);
        assert_eq!(get_status_flags(32), O_RDWR);
        assert_eq!(set_status_flags(32, u64::from(O_NONBLOCK)), 0);
        assert_eq!(get_status_flags(32), O_RDWR | i64::from(O_NONBLOCK));
        assert_eq!(set_status_flags(32, 0), 0);
        unsafe {
            let eventfds = core::ptr::addr_of_mut!(kernel_user_eventfds).cast::<u8>();
            assert_eq!(
                read_u8(eventfds, 5 * EVENTFD_SIZE + EVENTFD_FLAGS_OFFSET),
                EVENTFD_SEMAPHORE_FLAG
            );
        }

        kernel_user_fd_store_impl(33, FD_PIPE_READ | 6);
        kernel_user_fd_store_impl(34, FD_PIPE_WRITE | 6);
        assert_eq!(get_status_flags(33), 0);
        assert_eq!(get_status_flags(34), O_WRONLY);
        assert_eq!(set_status_flags(33, u64::from(O_NONBLOCK)), 0);
        assert_eq!(get_status_flags(33), i64::from(O_NONBLOCK));
        assert_eq!(get_status_flags(34), O_WRONLY);
        assert_eq!(set_status_flags(34, u64::from(O_NONBLOCK)), 0);
        assert_eq!(get_status_flags(34), O_WRONLY | i64::from(O_NONBLOCK));
        assert_eq!(set_status_flags(33, 0), 0);
        assert_eq!(get_status_flags(33), 0);
        assert_eq!(get_status_flags(34), O_WRONLY | i64::from(O_NONBLOCK));
        unsafe {
            let pipes = core::ptr::addr_of_mut!(kernel_user_pipes).cast::<u8>();
            assert_eq!(
                read_u8(pipes, 6 * PIPE_SIZE + PIPE_FLAGS_OFFSET),
                PIPE_NONBLOCK_WRITE
            );
        }
        assert_eq!(set_status_flags(35, 0), EBADF);
    }
}
