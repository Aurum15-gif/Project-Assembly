//! Linux pipe read/write operations over the fixed kernel ring buffers.

use super::{
    fd_table,
    plan_query::{kernel_user_range_readable, kernel_user_range_writable},
    IrqFrame,
};

const ERRNO_EIO: i64 = -5;
const ERRNO_EBADF: i64 = -9;
const ERRNO_EFAULT: i64 = -14;
const ERRNO_EAGAIN: i64 = -11;
const ERRNO_EPIPE: i64 = -32;

const FD_TYPE_MASK: u32 = super::fd_table::FD_TYPE_MASK;
use fd_table::{PIPE_BUF, PIPE_CAPACITY, PIPE_COUNT_OFFSET};
const PIPE_HEAD_OFFSET: usize = 0;
/// How many pipes can hold something at once. The host's tests, which clear all of it
/// each time, need fewer.
const RING_COUNT: usize = if cfg!(target_os = "none") { fd_table::PIPE_COUNT } else { 64 };
/// The contents of all pipes.
pub const RINGS_BYTES: usize = RING_COUNT * PIPE_CAPACITY as usize;
const PIPE_READERS_OFFSET: usize = fd_table::PIPE_READERS_OFFSET;
const PIPE_WRITERS_OFFSET: usize = fd_table::PIPE_WRITERS_OFFSET;

const SIGPIPE: u64 = 13;
const SIGNAL_EXIT_BASE: u64 = 128;

const ERRNO_EINVAL: i64 = -22;
const ERRNO_EMFILE: i64 = -24;
const ERRNO_ENFILE: i64 = -23;
const FD_CLOEXEC_STATE: u32 = 0x80;
const O_NONBLOCK: u32 = 0x800;
const O_CLOEXEC: u32 = 0x80000;

/// How many messages fit in a pipe with `O_DIRECT`. Each takes `PIPE_BUF` bytes of the
/// ring, however short it is, so the head and count of such a pipe are multiples of that.
const MESSAGES: usize = (PIPE_CAPACITY / PIPE_BUF) as usize;

/// How long they are, by their places in the ring.
static mut MESSAGE_LENGTHS: [[u16; MESSAGES]; fd_table::PIPE_COUNT] = [[0; MESSAGES]; fd_table::PIPE_COUNT];

/// The length of the message that begins at this place of a pipe's ring.
fn message_length(index: usize, place: u32) -> Option<&'static mut u16> {
    let lengths = address!(MESSAGE_LENGTHS, *mut [[u16; MESSAGES]; fd_table::PIPE_COUNT]);
    // SAFETY: system calls run one at a time, and none keeps the reference.
    unsafe { &mut *lengths }.get_mut(index)?.get_mut((place / PIPE_BUF) as usize % MESSAGES)
}

/// The bytes in all messages of a pipe.
pub(super) fn message_bytes(index: usize, head: u32, queued: u32) -> u32 {
    (0..queued / PIPE_BUF)
        .filter_map(|number| message_length(index, head.wrapping_add(number * PIPE_BUF)))
        .map(|length| u32::from(*length))
        .sum()
}

/// Validate pipe2 flags and translate them into descriptor and ring-buffer bits.
fn pipe_creation_flags(flags: u32) -> Result<(u32, u8), i64> {
    if flags & !(O_CLOEXEC | O_NONBLOCK | fd_table::O_DIRECT) != 0 {
        return Err(ERRNO_EINVAL);
    }
    let descriptor_flags = if flags & O_CLOEXEC != 0 { FD_CLOEXEC_STATE } else { 0 };
    let mut pipe_flags = if flags & O_NONBLOCK != 0 {
        fd_table::PIPE_NONBLOCK_READ | fd_table::PIPE_NONBLOCK_WRITE
    } else {
        0
    };
    if flags & fd_table::O_DIRECT != 0 {
        pipe_flags |= fd_table::PIPE_MESSAGES;
    }
    Ok((descriptor_flags, pipe_flags))
}

fn first_unused_pipe_slot(mut is_in_use: impl FnMut(usize) -> bool) -> Option<usize> {
    let mut index = 0;
    while index < fd_table::PIPE_COUNT {
        if !is_in_use(index) {
            return Some(index);
        }
        index += 1;
    }
    None
}

/// Initialize the state fields of a newly allocated fixed pipe row.
///
/// # Safety
/// row points to a writable, aligned row of at least PIPE_SIZE bytes.
unsafe fn initialize_pipe_row(row: *mut u8, flags: u8) {
    // SAFETY: the caller guarantees a complete row in the fixed pipe table.
    unsafe {
        core::ptr::write_volatile(row.add(fd_table::PIPE_IN_USE_OFFSET), 1);
        core::ptr::write_volatile(row.add(PIPE_HEAD_OFFSET).cast::<u32>(), 0);
        core::ptr::write_volatile(row.add(PIPE_COUNT_OFFSET).cast::<u32>(), 0);
        core::ptr::write_volatile(row.add(PIPE_READERS_OFFSET).cast::<u32>(), 0);
        core::ptr::write_volatile(row.add(PIPE_WRITERS_OFFSET).cast::<u32>(), 0);
        core::ptr::write_volatile(row.add(fd_table::PIPE_FLAGS_OFFSET), flags);
    }
}

/// Take a free pipe that nobody has open yet.
pub(super) fn new_pipe(flags: u8) -> Option<usize> {
    let base = pipes_pointer();
    let index = first_unused_pipe_slot(|index| {
        let Some(offset) = pipe_row_offset(index).filter(|_| ring_pointer(index).is_some()) else { return true };
        // SAFETY: the bounded index selects a fixed pipe row, which has this byte.
        unsafe { read_u8(base.add(offset), fd_table::PIPE_IN_USE_OFFSET) != 0 }
    })?;
    // SAFETY: pipe_row_pointer accepts only indices in the fixed pipe table.
    unsafe { initialize_pipe_row(pipe_row_pointer(index)?, flags) };
    Some(index)
}

/// How many have a pipe open for reading and for writing.
pub(super) fn users(index: usize) -> [u32; 2] {
    // SAFETY: both words are inside the fixed resource row.
    pipe_row_pointer(index).map_or([0; 2], |row| unsafe {
        [read_u32(row, PIPE_READERS_OFFSET), read_u32(row, PIPE_WRITERS_OFFSET)]
    })
}

fn set_users(index: usize, users: [u32; 2]) {
    let Some(row) = pipe_row_pointer(index) else { return };
    // SAFETY: all three fields are inside the fixed resource row.
    unsafe {
        row.add(PIPE_READERS_OFFSET).cast::<u32>().write_volatile(users[0]);
        row.add(PIPE_WRITERS_OFFSET).cast::<u32>().write_volatile(users[1]);
        row.add(fd_table::PIPE_IN_USE_OFFSET).write_volatile((users != [0; 2]).into());
    }
}

/// Someone opens a named pipe for reading, writing or both.
pub(super) fn join(index: usize, ways: [bool; 2]) {
    let [readers, writers] = users(index);
    set_users(index, [readers.saturating_add(ways[0].into()), writers.saturating_add(ways[1].into())]);
}

/// The opposite. Returns whether the pipe is free now.
pub(super) fn leave(index: usize, ways: [bool; 2]) -> bool {
    let [readers, writers] = users(index);
    set_users(index, [readers.saturating_sub(ways[0].into()), writers.saturating_sub(ways[1].into())]);
    users(index) == [0; 2]
}

/// Allocate a pipe resource and its two lowest-free descriptor numbers.
fn create_pipe(fds_address: u64, flags: u32) -> i64 {
    let (descriptor_flags, pipe_flags) = match pipe_creation_flags(flags) {
        Ok(encoded) => encoded,
        Err(error) => return error,
    };
    let Some(writeback_address) = fds_address.checked_add(4) else {
        return ERRNO_EFAULT;
    };
    if kernel_user_range_writable(fds_address, 8) == 0 {
        return ERRNO_EFAULT;
    }

    let read_fd = fd_table::kernel_user_fd_lowest_free_impl(0);
    if read_fd == u64::MAX || read_fd >= fd_table::NOFILE_LIMIT as u64 {
        return ERRNO_EMFILE;
    }
    let Some(second_fd_start) = read_fd.checked_add(1) else {
        return ERRNO_EMFILE;
    };
    let write_fd = fd_table::kernel_user_fd_lowest_free_impl(second_fd_start);
    if write_fd == u64::MAX || write_fd >= fd_table::NOFILE_LIMIT as u64 {
        return ERRNO_EMFILE;
    }

    let Some(index) = new_pipe(pipe_flags) else {
        return ERRNO_ENFILE;
    };

    let shared_state = fd_table::object_bits(index) | descriptor_flags;
    let read_state = shared_state | fd_table::FD_PIPE_READ;
    let write_state = shared_state | fd_table::FD_PIPE_WRITE;
    fd_table::kernel_user_fd_acquire_impl(read_fd, read_state);
    fd_table::kernel_user_fd_store_impl(read_fd, read_state);
    fd_table::kernel_user_fd_acquire_impl(write_fd, write_state);
    fd_table::kernel_user_fd_store_impl(write_fd, write_state);

    // SAFETY: the full output range was validated before allocation; Linux fd_t
    // is two native-endian u32 values and the user pointer need not be aligned.
    unsafe {
        core::ptr::write_unaligned(fds_address as *mut u32, read_fd as u32);
        core::ptr::write_unaligned(writeback_address as *mut u32, write_fd as u32);
    }
    0
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum PipeDisposition {
    Return(i64),
    Exit(u64),
}

use crate::storage::kernel_user_pipes;

use crate::syscall::signal_state::kernel_user_signal_handler;

#[inline]
fn pipes_pointer() -> *mut u8 {
    address!(kernel_user_pipes, *mut u8)
}

/// Where the kernel keeps the contents of the pipes: the address of the first
/// ring and how many there are.
#[cfg(target_os = "none")]
static mut RINGS: [u64; 2] = [0; 2];

#[cfg(target_os = "none")]
#[inline]
fn rings_pointer() -> *mut [u64; 2] {
    let address = address!(RINGS);
    address as *mut [u64; 2]
}

/// Keep the contents of pipes here. No more pipes can exist than there is room
/// for.
///
/// # Safety
/// The range is mapped in every page root and belongs to the pipes from now on.
/// No process runs.
#[cfg(target_os = "none")]
pub unsafe fn give_memory(address: u64, bytes: u64) {
    // SAFETY: only the boot processor runs, outside any system call.
    unsafe { rings_pointer().write_volatile([address, bytes / u64::from(PIPE_CAPACITY)]) };
}

#[cfg(target_os = "none")]
fn ring_pointer(index: usize) -> Option<*mut u8> {
    // SAFETY: the resident record is changed only while no process runs.
    let [address, count] = unsafe { rings_pointer().read_volatile() };
    ((index as u64) < count).then(|| (address + index as u64 * u64::from(PIPE_CAPACITY)) as *mut u8)
}

#[cfg(not(target_os = "none"))]
unsafe extern "C" {
    static mut kernel_user_pipe_rings: [u8; RINGS_BYTES];
}

#[cfg(not(target_os = "none"))]
fn ring_pointer(index: usize) -> Option<*mut u8> {
    // SAFETY: the bounded index selects one ring.
    (index < RING_COUNT).then(|| unsafe {
        core::ptr::addr_of_mut!(kernel_user_pipe_rings).cast::<u8>().add(index * PIPE_CAPACITY as usize)
    })
}

/// The end of a pipe behind a descriptor, also if it was opened by its name.
fn open_end(fd: u64, end: u32) -> u32 {
    super::named_pipes::end(fd_table::kernel_user_fd_state_impl(u64::from(fd as u32)), end)
}

#[inline]
fn pipe_index(state: u32, expected_kind: u32) -> Result<usize, i64> {
    if state == 0 {
        return Err(ERRNO_EBADF);
    }
    let kind = state & FD_TYPE_MASK;
    if kind & expected_kind == 0 || kind & (expected_kind ^ fd_table::FD_PIPE_READ ^ fd_table::FD_PIPE_WRITE) != 0 {
        return Err(ERRNO_EBADF);
    }
    let index = fd_table::object_index(kind);
    if index >= fd_table::PIPE_COUNT {
        return Err(ERRNO_EBADF);
    }
    Ok(index)
}

#[inline]
fn pipe_row_offset(index: usize) -> Option<usize> {
    if index >= fd_table::PIPE_COUNT {
        return None;
    }
    index.checked_mul(fd_table::PIPE_SIZE)
}

#[inline]
fn pipe_row_pointer(index: usize) -> Option<*mut u8> {
    let offset = pipe_row_offset(index)?;
    // SAFETY: index is bounded by the fixed resource table and multiplication
    // is checked before pointer addition.
    Some(unsafe { pipes_pointer().add(offset) })
}

#[inline]
unsafe fn read_u32(row: *const u8, offset: usize) -> u32 {
    // SAFETY: the caller supplies a fixed pipe row and a known aligned field.
    unsafe { core::ptr::read_volatile(row.add(offset).cast::<u32>()) }
}

#[inline]
unsafe fn write_u32(row: *mut u8, offset: usize, value: u32) {
    // SAFETY: the caller supplies a fixed pipe row and a known aligned field.
    unsafe { core::ptr::write_volatile(row.add(offset).cast::<u32>(), value) };
}

#[inline]
unsafe fn read_u8(row: *const u8, offset: usize) -> u8 {
    // SAFETY: the caller supplies a byte field inside the fixed pipe row.
    unsafe { core::ptr::read_volatile(row.add(offset)) }
}

/// Empty pipe with no writer is EOF; with a live writer it would block here.
const fn empty_pipe_result(queued: u32, writers: u32) -> Option<i64> {
    if queued != 0 {
        None
    } else if writers == 0 {
        Some(0)
    } else {
        Some(ERRNO_EAGAIN)
    }
}

/// Bound a pipe read to the number of queued bytes.
fn pipe_read_length(queued: u32, requested: u64) -> Result<u32, i64> {
    if queued > PIPE_CAPACITY {
        return Err(ERRNO_EIO);
    }
    Ok(core::cmp::min(u64::from(queued), requested) as u32)
}

/// Up to `PIPE_BUF` bytes are written all at once or not yet; larger writes may
/// be short.
fn pipe_write_length(queued: u32, requested: u64) -> Result<u32, i64> {
    let free = PIPE_CAPACITY.checked_sub(queued).ok_or(ERRNO_EIO)?;
    if free == 0 || requested > u64::from(free) && requested <= u64::from(PIPE_BUF) {
        return Err(ERRNO_EAGAIN);
    }
    Ok(core::cmp::min(requested, u64::from(free)) as u32)
}

/// Return the ring-buffer split and next cursor for one bounded transfer.
fn ring_copy_plan(head: u32, length: u32) -> Option<(usize, usize, u32)> {
    if head >= PIPE_CAPACITY || length > PIPE_CAPACITY {
        return None;
    }
    let first = core::cmp::min(length, PIPE_CAPACITY - head);
    let wrapped = length - first;
    let next = head.wrapping_add(length) & (PIPE_CAPACITY - 1);
    Some((first as usize, wrapped as usize, next))
}

/// Copy a complete user buffer into the pipe ring.
/// # Safety
/// ring must be a complete pipe ring and source must be readable for length bytes.
unsafe fn copy_to_ring(
    ring: *mut u8,
    head: u32,
    source: u64,
    length: u32,
) -> Option<u32> {
    let (first, wrapped, next) = ring_copy_plan(head, length)?;
    let second_source = source.checked_add(first as u64)?;
    // SAFETY: the syscall preflight validated all source bytes and the ring
    // copy plan keeps both destinations inside the fixed capacity.
    unsafe {
        core::ptr::copy_nonoverlapping(source as *const u8, ring.add(head as usize), first);
        if wrapped != 0 {
            core::ptr::copy_nonoverlapping(second_source as *const u8, ring, wrapped);
        }
    }
    Some(next)
}

/// Copy a complete pipe-ring chunk into the validated user buffer.
/// # Safety
/// ring must be a complete pipe ring and destination must be writable for length bytes.
unsafe fn copy_from_ring(
    ring: *const u8,
    head: u32,
    destination: u64,
    length: u32,
) -> Option<u32> {
    let (first, wrapped, next) = ring_copy_plan(head, length)?;
    let second_destination = destination.checked_add(first as u64)?;
    // SAFETY: the syscall checked the complete destination range; the copy
    // plan bounds both source spans inside the fixed ring.
    unsafe {
        core::ptr::copy_nonoverlapping(
            ring.add(head as usize),
            destination as *mut u8,
            first,
        );
        if wrapped != 0 {
            core::ptr::copy_nonoverlapping(
                ring,
                second_destination as *mut u8,
                wrapped,
            );
        }
    }
    Some(next)
}

/// The pipe behind a descriptor, if it has this end of one.
pub(super) fn pipe_of(fd: u64, end: u32) -> Option<Result<usize, i64>> {
    const OTHERS: u32 = fd_table::FD_EPOLL | fd_table::FD_EVENT_FILE | fd_table::FD_SOCKET | fd_table::FD_EVENTFD
        | fd_table::FD_EXT4_READ;
    let state = open_end(fd, end);
    let is_pipe = state & OTHERS == 0 && state & (fd_table::FD_PIPE_READ | fd_table::FD_PIPE_WRITE) != 0
        && fd_table::device_index(state).is_none() && !fd_table::is_terminal(state);
    is_pipe.then(|| pipe_index(state, end))
}

/// How many bytes a write could put into this pipe now.
pub(super) fn free_bytes(index: usize) -> u64 {
    Contents::of(index).map_or(0, |contents| u64::from(PIPE_CAPACITY - contents.queued))
}

/// Copy up to `most` of the next bytes into the kernel's memory. They stay in the pipe.
/// Zero means that nobody can write any more.
pub(super) fn peek(index: usize, destination: u64, most: u64) -> Result<i64, i64> {
    let mut contents = Contents::of(index)?;
    if let Some(result) = empty_pipe_result(contents.queued, users(index)[1]) {
        return if result < 0 { Err(result) } else { Ok(result) };
    }
    let length = pipe_read_length(contents.ready, most)?;
    // SAFETY: the caller has room for this many bytes.
    unsafe { contents.take(destination, length)? };
    Ok(i64::from(length))
}

/// Take away the first bytes that `peek` has found.
pub(super) fn take_away(index: usize, length: u32) {
    let Ok(mut contents) = Contents::of(index) else { return };
    let length = length.min(contents.ready);
    match contents.message {
        Some(start) if length < contents.ready => {
            let rest = contents.ready - length;
            // What is left of a message moves to the start of its place, which does not
            // reach across the end of the ring.
            // SAFETY: a message has at most `PIPE_BUF` bytes, all inside its place.
            unsafe {
                let first = contents.ring.add(start as usize);
                core::ptr::copy(first.add(length as usize), first, rest as usize);
            }
            if let Some(left) = message_length(index, start) {
                *left = rest as u16;
            }
        }
        Some(_) => contents.finish_read(),
        None => {
            contents.head = (contents.head + length) & (PIPE_CAPACITY - 1);
            contents.queued -= length;
            contents.finish_read();
        }
    }
    super::epoll::note(fd_table::FD_PIPE_READ | fd_table::object_bits(index));
}

/// `F_GETPIPE_SZ` and `F_SETPIPE_SZ`. All pipes have the same size, which is also the
/// most that one can have. A program that wants less gets this one.
pub(super) fn size(fd: u64, wanted: Option<u64>) -> i64 {
    const EPERM: i64 = -1;
    let ends = [fd_table::FD_PIPE_READ, fd_table::FD_PIPE_WRITE];
    if !ends.into_iter().any(|end| matches!(pipe_of(fd, end), Some(Ok(_)))) {
        return ERRNO_EBADF;
    }
    match wanted.map(|wanted| wanted as u32) {
        Some(0) => ERRNO_EINVAL,
        Some(wanted) if wanted > 1 << 31 => ERRNO_EINVAL,
        Some(wanted) if wanted > PIPE_CAPACITY => EPERM,
        _ => i64::from(PIPE_CAPACITY),
    }
}

/// What an open pipe holds.
struct Contents {
    index: usize,
    row: *mut u8,
    ring: *mut u8,
    head: u32,
    queued: u32,
    /// How much one read can give: everything, or what is left of the first message.
    ready: u32,
    /// Where a pipe of messages has its first one.
    message: Option<u32>,
}

impl Contents {
    fn of(index: usize) -> Result<Self, i64> {
        let row = pipe_row_pointer(index).ok_or(ERRNO_EIO)?;
        let ring = ring_pointer(index).ok_or(ERRNO_EIO)?;
        // SAFETY: both words are inside one fixed resource row.
        let (head, queued) = unsafe { (read_u32(row, PIPE_HEAD_OFFSET), read_u32(row, PIPE_COUNT_OFFSET)) };
        if head >= PIPE_CAPACITY || queued > PIPE_CAPACITY {
            return Err(ERRNO_EIO);
        }
        // SAFETY: the byte is inside the same row.
        let has_messages = unsafe { read_u8(row, fd_table::PIPE_FLAGS_OFFSET) } & fd_table::PIPE_MESSAGES != 0;
        let ready = match message_length(index, head) {
            Some(length) if has_messages => queued.min(u32::from(*length)),
            _ => queued,
        };
        Ok(Self { index, row, ring, head, queued, ready, message: has_messages.then_some(head) })
    }

    /// Keep where the contents begin and how much there is.
    fn store(&self) {
        // SAFETY: both words are inside the row of an open pipe.
        unsafe {
            write_u32(self.row, PIPE_HEAD_OFFSET, self.head);
            write_u32(self.row, PIPE_COUNT_OFFSET, self.queued);
        }
    }

    /// Finish a read that took something. What it had no room for is lost with its message.
    fn finish_read(&mut self) {
        if let Some(start) = self.message {
            self.head = (start + PIPE_BUF) & (PIPE_CAPACITY - 1);
            self.queued = self.queued.saturating_sub(PIPE_BUF);
        }
        self.store();
    }

    /// Finish a write, which has put this many bytes behind the contents.
    fn finish_write(&mut self, length: u32) {
        if self.message.is_none() {
            self.queued += length;
            return self.store();
        }
        let mut rest = length;
        while rest != 0 {
            let part = rest.min(PIPE_BUF);
            if let Some(place) = message_length(self.index, self.head.wrapping_add(self.queued)) {
                *place = part as u16;
            }
            self.queued += PIPE_BUF;
            rest -= part;
        }
        self.store();
    }

    /// Copy the next bytes out of the pipe. `finish_read` then takes them away.
    ///
    /// # Safety
    /// The destination is writable for `length` bytes.
    unsafe fn take(&mut self, destination: u64, length: u32) -> Result<(), i64> {
        // SAFETY: the open descriptor keeps the pipe, and no other process can
        // change it while this system call runs.
        unsafe {
            self.head = copy_from_ring(self.ring, self.head, destination, length).ok_or(ERRNO_EIO)?;
        }
        self.ready -= length;
        if self.message.is_none() {
            self.queued -= length;
        }
        Ok(())
    }
}

/// Fill a program's buffers from a pipe. The caller has checked the table of
/// buffers, but not the buffers.
pub(super) fn read_pipe_vectored(index: usize, iovecs_address: u64, iovecs_count: u64) -> i64 {
    let mut contents = match Contents::of(index) {
        Ok(contents) => contents,
        Err(error) => return error,
    };
    // SAFETY: the byte is inside the fixed resource row.
    if let Some(result) = empty_pipe_result(contents.queued, unsafe { read_u32(contents.row, PIPE_WRITERS_OFFSET) }) {
        return result;
    }
    let mut done = 0u64;
    let mut outcome = Ok(());
    for number in 0..iovecs_count {
        // SAFETY: the caller has checked the whole table.
        let Some(iovec) = (unsafe { super::writev::read_iovec(iovecs_address, number) }) else {
            outcome = Err(ERRNO_EFAULT);
            break;
        };
        let length = core::cmp::min(iovec.len, u64::from(contents.ready)) as u32;
        if length == 0 {
            continue;
        }
        if kernel_user_range_writable(iovec.base, u64::from(length)) == 0 {
            outcome = Err(ERRNO_EFAULT);
            break;
        }
        // SAFETY: the buffer was just checked.
        outcome = unsafe { contents.take(iovec.base, length) };
        if outcome.is_err() {
            break;
        }
        done += u64::from(length);
    }
    if done != 0 {
        contents.finish_read();
        super::epoll::note(fd_table::FD_PIPE_READ | fd_table::object_bits(index));
        return done as i64;
    }
    outcome.err().unwrap_or(0)
}

/// Linux read(pipe): preserve zero-count, EOF/EAGAIN and destination-fault order.
fn read_pipe(fd: u64, buffer: u64, count: u64) -> i64 {
    let state = open_end(fd, fd_table::FD_PIPE_READ);
    let index = match pipe_index(state, fd_table::FD_PIPE_READ) {
        Ok(index) => index,
        Err(error) => return error,
    };
    if count == 0 {
        return 0;
    }
    let mut contents = match Contents::of(index) {
        Ok(contents) => contents,
        Err(error) => return error,
    };
    // SAFETY: the byte is inside the fixed resource row.
    if let Some(result) = empty_pipe_result(contents.queued, unsafe { read_u32(contents.row, PIPE_WRITERS_OFFSET) }) {
        return result;
    }
    let length = match pipe_read_length(contents.ready, count) {
        Ok(length) => length,
        Err(error) => return error,
    };
    if kernel_user_range_writable(buffer, u64::from(length)) == 0 {
        return ERRNO_EFAULT;
    }
    // SAFETY: the buffer was just checked.
    if let Err(error) = unsafe { contents.take(buffer, length) } {
        return error;
    }
    contents.finish_read();
    super::epoll::note(state);
    i64::from(length)
}

/// A program wrote although nobody can read it any more.
pub(super) fn broken_pipe() -> PipeDisposition {
    let handler = kernel_user_signal_handler(SIGPIPE);
    #[cfg(target_os = "none")]
    super::signal_state::raise_handled(SIGPIPE);
    sigpipe_disposition(handler)
}

fn sigpipe_disposition(handler: u64) -> PipeDisposition {
    if handler == 0 {
        PipeDisposition::Exit(SIGNAL_EXIT_BASE + SIGPIPE)
    } else {
        PipeDisposition::Return(ERRNO_EPIPE)
    }
}

/// Write a validated iovec stream into a pipe, preserving PIPE_BUF semantics.
///
/// # Safety
/// The complete iovec array and every non-empty source span must have been
/// validated by the caller. The current syscall keeps the user address space
/// stable until this synchronous copy completes.
///
/// `before` of the `total` bytes were written earlier.
pub(super) unsafe fn write_pipe_vectored(
    fd: u64,
    iovecs_address: u64,
    iovecs_count: u64,
    total: u64,
    before: u64,
) -> PipeDisposition {
    let state = open_end(fd, fd_table::FD_PIPE_WRITE);
    let index = match pipe_index(state, fd_table::FD_PIPE_WRITE) {
        Ok(index) => index,
        Err(error) => return PipeDisposition::Return(error),
    };
    let mut contents = match Contents::of(index) {
        Ok(contents) => contents,
        Err(error) => return PipeDisposition::Return(error),
    };
    let (ring, head, queued) = (contents.ring, contents.head, contents.queued);
    // SAFETY: the byte is inside the fixed resource row.
    if unsafe { read_u32(contents.row, PIPE_READERS_OFFSET) } == 0 {
        return broken_pipe();
    }
    let length = match pipe_write_length(queued, total.saturating_sub(before)) {
        Ok(value) => value,
        Err(error) => return PipeDisposition::Return(error),
    };
    if length == 0 {
        return PipeDisposition::Return(0);
    }

    let mut remaining = length;
    let mut skipped = before;
    let mut index = 0u64;
    let mut tail = (head + queued) & (PIPE_CAPACITY - 1);
    while index < iovecs_count && remaining != 0 {
        // SAFETY: the caller prevalidated the complete vector array.
        let Some(iovec) = (unsafe {
            super::writev::read_iovec(iovecs_address, index)
        }) else {
            return PipeDisposition::Return(ERRNO_EIO);
        };
        let start = skipped.min(iovec.len);
        skipped -= start;
        let transfer = core::cmp::min(iovec.len - start, u64::from(remaining)) as u32;
        if transfer != 0 {
            // SAFETY: the caller validated each non-empty source span and the
            // pipe copy helper confines both ring destinations to PIPE_CAPACITY.
            let Some(next_tail) = (unsafe { copy_to_ring(ring, tail, iovec.base + start, transfer) }) else {
                return PipeDisposition::Return(ERRNO_EIO);
            };
            tail = next_tail;
            remaining -= transfer;
        }
        index += 1;
    }
    if remaining != 0 {
        return PipeDisposition::Return(ERRNO_EIO);
    }

    contents.finish_write(length);
    super::epoll::note(state);
    PipeDisposition::Return(i64::from(length))
}

fn write_pipe(fd: u64, buffer: u64, count: u64) -> PipeDisposition {
    let state = open_end(fd, fd_table::FD_PIPE_WRITE);
    let index = match pipe_index(state, fd_table::FD_PIPE_WRITE) {
        Ok(index) => index,
        Err(error) => return PipeDisposition::Return(error),
    };
    if count == 0 {
        return PipeDisposition::Return(0);
    }
    let mut contents = match Contents::of(index) {
        Ok(contents) => contents,
        Err(error) => return PipeDisposition::Return(error),
    };
    let (ring, head, queued) = (contents.ring, contents.head, contents.queued);
    // SAFETY: the byte is inside the fixed resource row.
    if unsafe { read_u32(contents.row, PIPE_READERS_OFFSET) } == 0 {
        return broken_pipe();
    }
    let length = match pipe_write_length(queued, count) {
        Ok(length) => length,
        Err(error) => return PipeDisposition::Return(error),
    };
    if length == 0 {
        return PipeDisposition::Return(0);
    }
    if kernel_user_range_readable(buffer, u64::from(length)) == 0 {
        return PipeDisposition::Return(ERRNO_EFAULT);
    }
    // SAFETY: the entire input span was validated before any ring mutation.
    if unsafe { copy_to_ring(ring, (head + queued) & (PIPE_CAPACITY - 1), buffer, length) }.is_none() {
        return PipeDisposition::Return(ERRNO_EIO);
    }
    contents.finish_write(length);
    super::epoll::note(state);
    PipeDisposition::Return(i64::from(length))
}

/// SysV adapter for the pipe and pipe2 syscalls.
///
/// RDI points to the two-int output array and RSI contains pipe2 flags.
pub extern "sysv64" fn kernel_user_pipe_create_compat(fds_address: u64, flags: u32) -> i64 {
    create_pipe(fds_address, flags)
}

/// SysV adapter for the read syscall handler.
pub unsafe extern "sysv64" fn kernel_user_pipe_read_compat(frame: *mut IrqFrame) -> u32 {
    if frame.is_null() {
        return 0;
    }
    // SAFETY: the caller passes the current writable IRQ frame.
    let frame = unsafe { &mut *frame };
    let result = read_pipe(frame.rdi, frame.rsi, frame.rdx);
    frame.rax = fd_table::wait_to_read(frame.rdi, result) as u64;
    0
}

/// SysV adapter for the write syscall handler.
pub unsafe extern "sysv64" fn kernel_user_pipe_write_compat(frame: *mut IrqFrame) -> u32 {
    if frame.is_null() {
        return 0;
    }
    // SAFETY: the caller passes the current writable IRQ frame.
    let frame = unsafe { &mut *frame };
    // The most that Linux writes at once.
    let count = frame.rdx.min(0x7fff_f000);
    let before = fd_table::written_before().min(count);
    let outcome = write_pipe(frame.rdi, frame.rsi.wrapping_add(before), count - before);
    finish_pipe_write(frame, before, count, outcome)
}

/// Put the result of a write into the frame, or wait until the rest fits.
/// Returns 1 if the program ends.
pub(super) fn finish_pipe_write(frame: &mut IrqFrame, before: u64, total: u64, outcome: PipeDisposition) -> u32 {
    match outcome {
        PipeDisposition::Return(value) => {
            frame.rax = fd_table::finish_write(frame.rdi, before, total - before, value, true) as u64;
            0
        }
        PipeDisposition::Exit(status) => {
            frame.rdi = status;
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pipe_creation_flags_encode_cloexec_and_nonblocking_independently() {
        assert_eq!(pipe_creation_flags(0), Ok((0, 0)));
        assert_eq!(pipe_creation_flags(O_CLOEXEC), Ok((FD_CLOEXEC_STATE, 0)));
        assert_eq!(
            pipe_creation_flags(O_NONBLOCK),
            Ok((0, fd_table::PIPE_NONBLOCK_READ | fd_table::PIPE_NONBLOCK_WRITE))
        );
        assert_eq!(
            pipe_creation_flags(O_CLOEXEC | O_NONBLOCK),
            Ok((
                FD_CLOEXEC_STATE,
                fd_table::PIPE_NONBLOCK_READ | fd_table::PIPE_NONBLOCK_WRITE
            ))
        );
        assert_eq!(pipe_creation_flags(1), Err(ERRNO_EINVAL));
        assert_eq!(pipe_creation_flags(0x10), Err(ERRNO_EINVAL));
    }

    #[test]
    fn pipe_creation_slot_selection_and_row_initialization_are_bounded() {
        assert_eq!(first_unused_pipe_slot(|_| false), Some(0));
        assert_eq!(first_unused_pipe_slot(|index| index < 6), Some(6));
        assert_eq!(first_unused_pipe_slot(|_| true), None);

        #[repr(align(16))]
        struct AlignedPipe([u8; fd_table::PIPE_SIZE]);
        let mut row = AlignedPipe([0xA5u8; fd_table::PIPE_SIZE]);
        // SAFETY: row is one full, 16-byte-aligned pipe-sized byte array.
        unsafe {
            initialize_pipe_row(
                row.0.as_mut_ptr(),
                fd_table::PIPE_NONBLOCK_READ | fd_table::PIPE_NONBLOCK_WRITE,
            )
        };
        assert_eq!(row.0[fd_table::PIPE_IN_USE_OFFSET], 1);
        assert_eq!(
            u32::from_ne_bytes(
                row.0[PIPE_HEAD_OFFSET..PIPE_HEAD_OFFSET + 4]
                    .try_into()
                    .unwrap()
            ),
            0
        );
        assert_eq!(
            u32::from_ne_bytes(
                row.0[PIPE_COUNT_OFFSET..PIPE_COUNT_OFFSET + 4]
                    .try_into()
                    .unwrap()
            ),
            0
        );
        assert_eq!(row.0[PIPE_READERS_OFFSET], 0);
        assert_eq!(row.0[PIPE_WRITERS_OFFSET], 0);
        assert_eq!(
            row.0[fd_table::PIPE_FLAGS_OFFSET],
            fd_table::PIPE_NONBLOCK_READ | fd_table::PIPE_NONBLOCK_WRITE
        );
    }

    #[test]
    fn read_descriptor_and_empty_pipe_results_match_linux_single_task_behavior() {
        assert_eq!(pipe_index(0, fd_table::FD_PIPE_READ), Err(ERRNO_EBADF));
        assert_eq!(
            pipe_index(fd_table::FD_PIPE_WRITE | 2, fd_table::FD_PIPE_READ),
            Err(ERRNO_EBADF)
        );
        assert_eq!(
            pipe_index(fd_table::FD_PIPE_READ | 2, fd_table::FD_PIPE_READ),
            Ok(2)
        );
        assert_eq!(empty_pipe_result(0, 0), Some(0));
        assert_eq!(empty_pipe_result(0, 1), Some(ERRNO_EAGAIN));
        assert_eq!(empty_pipe_result(4, 1), None);
    }

    #[test]
    fn write_descriptor_and_sigpipe_disposition_are_preserved() {
        assert_eq!(
            pipe_index(fd_table::FD_PIPE_READ | 1, fd_table::FD_PIPE_WRITE),
            Err(ERRNO_EBADF)
        );
        assert_eq!(
            pipe_index(fd_table::FD_PIPE_WRITE | 1, fd_table::FD_PIPE_WRITE),
            Ok(1)
        );
        assert!(matches!(
            sigpipe_disposition(0),
            PipeDisposition::Exit(141)
        ));
        assert!(matches!(
            sigpipe_disposition(1),
            PipeDisposition::Return(ERRNO_EPIPE)
        ));
    }

    #[test]
    fn read_clamps_to_available_data_and_write_preserves_pipe_buf_atomicity() {
        assert_eq!(pipe_read_length(12, 5), Ok(5));
        assert_eq!(pipe_read_length(12, 100), Ok(12));
        assert_eq!(pipe_read_length(PIPE_CAPACITY + 1, 100), Err(ERRNO_EIO));
        assert_eq!(pipe_write_length(0, 0), Ok(0));
        assert_eq!(pipe_write_length(0, u64::from(PIPE_CAPACITY)), Ok(PIPE_CAPACITY));
        assert_eq!(pipe_write_length(3, u64::from(PIPE_CAPACITY)), Ok(PIPE_CAPACITY - 3));
        assert_eq!(pipe_write_length(PIPE_CAPACITY - PIPE_BUF, u64::from(PIPE_BUF)), Ok(PIPE_BUF));
        assert_eq!(pipe_write_length(PIPE_CAPACITY - PIPE_BUF + 1, u64::from(PIPE_BUF)), Err(ERRNO_EAGAIN));
        assert_eq!(pipe_write_length(PIPE_CAPACITY + 1, 1), Err(ERRNO_EIO));
        assert_eq!(pipe_write_length(PIPE_CAPACITY - 5, 20), Err(ERRNO_EAGAIN));
        assert_eq!(pipe_write_length(PIPE_CAPACITY, 1), Err(ERRNO_EAGAIN));
    }

    #[test]
    fn ring_plan_and_copy_helpers_wrap_inside_the_fixed_capacity() {
        assert_eq!(ring_copy_plan(PIPE_CAPACITY - 4, 8), Some((4, 4, 4)));
        assert_eq!(ring_copy_plan(PIPE_CAPACITY, 1), None);

        let mut row = std::vec![0u8; PIPE_CAPACITY as usize];
        for (index, byte) in row[..PIPE_CAPACITY as usize].iter_mut().enumerate() {
            *byte = index.wrapping_mul(13) as u8;
        }
        let mut copied = [0u8; 8];
        // SAFETY: row and copied have enough bytes for this ring-wrapped copy.
        let next = unsafe {
            copy_from_ring(
                row.as_ptr(),
                PIPE_CAPACITY - 4,
                copied.as_mut_ptr() as u64,
                8,
            )
        };
        assert_eq!(next, Some(4));
        assert_eq!(
            copied,
            [
                row[PIPE_CAPACITY as usize - 4],
                row[PIPE_CAPACITY as usize - 3],
                row[PIPE_CAPACITY as usize - 2],
                row[PIPE_CAPACITY as usize - 1],
                row[0], row[1], row[2], row[3],
            ]
        );

        let input = [21u8,22,23,24,25,26,27,28];
        let mut target = std::vec![0u8; PIPE_CAPACITY as usize];
        let next = unsafe {
            copy_to_ring(
                target.as_mut_ptr(),
                PIPE_CAPACITY - 4,
                input.as_ptr() as u64,
                8,
            )
        };
        assert_eq!(next, Some(4));
        assert_eq!(&target[PIPE_CAPACITY as usize - 4..PIPE_CAPACITY as usize], &[21,22,23,24]);
        assert_eq!(&target[..4], &[25,26,27,28]);
    }
}
