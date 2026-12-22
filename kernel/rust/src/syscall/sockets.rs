//! Linux Unix sockets: connected pairs, and servers with a name.
//!
//! Data waits at its receiver in a ring of records. Each record keeps who sent
//! it and may carry open files. A name is the inode of a file, or abstract.
//! Other address families do not exist yet.

use super::fd_table;

const SOCKETS: usize = 64;
const BATCHES: usize = 32;
/// The most files that one message may carry.
const BATCH: usize = 28;
/// The most connections that wait for one `accept`.
const WAITING: usize = 16;
const PAGE: u32 = 4096;
const PAGES: usize = 4;
const CAPACITY: u32 = PAGE * PAGES as u32;
/// The size of a record without its data.
const HEADER: u32 = 20;
/// A stream takes data when this much fits.
const PIECE: u32 = 4096;
const PATH: usize = 108;

const STREAM: u8 = 1;
const DATAGRAM: u8 = 2;
const SEQUENCE: u8 = 5;

const EAGAIN: i64 = -11;
const EINVAL: i64 = -22;
const EPIPE: i64 = -32;
const EMSGSIZE: i64 = -90;
const EADDRINUSE: i64 = -98;
const ENOBUFS: i64 = -105;
const EISCONN: i64 = -106;
const ENOTCONN: i64 = -107;
const ECONNREFUSED: i64 = -111;

/// The process, user and group that sent something.
type Sender = [u32; 3];

#[derive(Clone, Copy)]
struct Record {
    /// The bytes that have not been read.
    left: u32,
    /// One more than the number of the batch of files, or zero.
    batch: u32,
    sender: Sender,
}

#[derive(Clone, Copy)]
struct Queue {
    pages: [u64; PAGES],
    head: u32,
    used: u32,
    /// The record that is being read, without its header.
    front: Option<Record>,
}

impl Queue {
    const EMPTY: Self = Self { pages: [0; PAGES], head: 0, used: 0, front: None };

    fn has_data(&self) -> bool {
        self.used != 0 || self.front.is_some()
    }

    /// The most data that one more record can hold.
    fn room(&self) -> u32 {
        (CAPACITY - self.used).saturating_sub(HEADER)
    }

    /// Call `copy` with the places of `length` bytes from `position` on.
    fn each_place(&self, position: u32, length: u32, mut copy: impl FnMut(*mut u8, usize, usize)) {
        let mut done = 0;
        while done < length {
            let at = (position + done) % CAPACITY;
            let part = (PAGE - at % PAGE).min(length - done);
            let page = self.pages.get((at / PAGE) as usize).copied().unwrap_or(0);
            copy((page_address(page) + u64::from(at % PAGE)) as *mut u8, done as usize, part as usize);
            done += part;
        }
    }

    /// Append `length` readable bytes, which must fit.
    fn put(&mut self, source: *const u8, length: u32) {
        self.each_place(self.head + self.used, length, |place, done, part| {
            // SAFETY: the caller vouches for the source, and the place is in
            // a page of this queue.
            unsafe { core::ptr::copy_nonoverlapping(source.add(done), place, part) };
        });
        self.used += length;
    }

    /// Remove `length` bytes, which must be there, and store them.
    fn take(&mut self, target: *mut u8, length: u32) {
        self.each_place(self.head, length, |place, done, part| {
            // SAFETY: as for `put`.
            unsafe { core::ptr::copy_nonoverlapping(place, target.add(done), part) };
        });
        self.skip(length);
    }

    fn skip(&mut self, length: u32) {
        self.head = (self.head + length) % CAPACITY;
        self.used -= length;
    }

    fn put_header(&mut self, record: Record) {
        let [process, user, group] = record.sender;
        let words = [record.left, record.batch, process, user, group];
        self.put(words.as_ptr().cast(), HEADER);
    }

    /// The record that is read next.
    fn next(&mut self) -> Option<Record> {
        if self.front.is_none() && self.used >= HEADER {
            let mut words = [0u32; 5];
            self.take(words.as_mut_ptr().cast(), HEADER);
            let [left, batch, process, user, group] = words;
            self.front = Some(Record { left, batch, sender: [process, user, group] });
        }
        self.front
    }
}

#[derive(Clone, Copy)]
struct Name {
    length: usize,
    path: [u8; PATH],
}

impl Name {
    const NONE: Self = Self { length: 0, path: [0; PATH] };

    fn bytes(&self) -> &[u8] {
        self.path.get(..self.length).unwrap_or(&[])
    }
}

#[derive(Clone, Copy)]
struct Socket {
    used: bool,
    /// The descriptors, or zero while it waits for `accept`.
    users: u32,
    kind: u8,
    nonblocking: bool,
    listening: bool,
    /// Others can find it by its name.
    bound: bool,
    wants_senders: bool,
    /// Nothing more will arrive, or can be sent.
    ended_in: bool,
    ended_out: bool,
    /// It has or had a peer.
    connected: bool,
    /// One more than the number of the peer, or zero.
    peer: usize,
    owner: Sender,
    peer_owner: Sender,
    name: Name,
    /// The inode of its file, or zero if the name is abstract.
    file: u32,
    queue: Queue,
    waiting: [usize; WAITING],
    waiting_count: usize,
    backlog: usize,
    /// Counts everything that a waiting program could notice.
    changes: u32,
}

impl Socket {
    const FREE: Self = Self {
        used: false, users: 0, kind: 0, nonblocking: false, listening: false, bound: false,
        wants_senders: false, ended_in: false, ended_out: false, connected: false, peer: 0,
        owner: [0; 3], peer_owner: [0; 3], name: Name::NONE, file: 0, queue: Queue::EMPTY,
        waiting: [0; WAITING], waiting_count: 0, backlog: 0, changes: 0,
    };

    fn note(&mut self) {
        self.changes = self.changes.wrapping_add(1);
    }
}

/// Open files on their way.
#[derive(Clone, Copy)]
struct Batch {
    used: bool,
    /// Nobody will receive it.
    lost: bool,
    count: usize,
    states: [u32; BATCH],
}

impl Batch {
    const FREE: Self = Self { used: false, lost: false, count: 0, states: [0; BATCH] };
}

struct Received {
    bytes: u64,
    /// The whole length of the message.
    length: u64,
    batch: u32,
    sender: Sender,
}

struct Sockets {
    list: [Socket; SOCKETS],
    batches: [Batch; BATCHES],
}

const _: () = assert!(SOCKETS <= 256);

impl Sockets {
    const NEW: Self = Self { list: [Socket::FREE; SOCKETS], batches: [Batch::FREE; BATCHES] };

    fn at(&mut self, index: usize) -> &mut Socket {
        // Every index comes from `create` or a descriptor.
        &mut self.list[index % SOCKETS]
    }

    fn peer(&self, index: usize) -> Option<usize> {
        self.list.get(index)?.peer.checked_sub(1)
    }

    fn create(&mut self, kind: u8, owner: Sender) -> Result<usize, i64> {
        const ENFILE: i64 = -23;
        let index = self.list.iter().position(|socket| !socket.used).ok_or(ENFILE)?;
        *self.at(index) = Socket { used: true, users: 1, kind, owner, ..Socket::FREE };
        Ok(index)
    }

    fn add_pages(&mut self, index: usize) -> Result<(), i64> {
        for page in &mut self.at(index).queue.pages {
            if *page == 0 {
                *page = new_page();
            }
            if *page == 0 {
                return Err(ENOBUFS);
            }
        }
        Ok(())
    }

    fn join(&mut self, one: usize, other: usize) -> Result<(), i64> {
        self.add_pages(one)?;
        self.add_pages(other)?;
        for (index, peer) in [(one, other), (other, one)] {
            let peer_owner = self.at(peer).owner;
            let socket = self.at(index);
            (socket.peer, socket.peer_owner, socket.connected) = (peer + 1, peer_owner, true);
            socket.note();
        }
        Ok(())
    }

    /// Find a server by its file, or by its name if `file` is zero.
    fn find(&self, name: &[u8], file: u32) -> Option<usize> {
        self.list.iter().position(|socket| {
            socket.used && socket.bound && socket.file == file
                && (file != 0 || socket.name.bytes() == name)
        })
    }

    fn bind(&mut self, index: usize, name: Name, file: u32) -> Result<(), i64> {
        if self.at(index).name.length != 0 {
            return Err(EINVAL);
        }
        match self.find(name.bytes(), file) {
            Some(_) if file == 0 => return Err(EADDRINUSE),
            // The file is new, so the other's file is gone.
            Some(other) => self.at(other).bound = false,
            None => {}
        }
        let socket = self.at(index);
        (socket.name, socket.file, socket.bound) = (name, file, true);
        Ok(())
    }

    fn listen(&mut self, index: usize, backlog: usize, owner: Sender) -> Result<(), i64> {
        const EOPNOTSUPP: i64 = -95;
        let socket = self.at(index);
        if socket.kind == DATAGRAM {
            return Err(EOPNOTSUPP);
        }
        if socket.name.length == 0 || socket.connected {
            return Err(EINVAL);
        }
        (socket.listening, socket.backlog, socket.owner) = (true, backlog.clamp(1, WAITING), owner);
        Ok(())
    }

    fn connect(&mut self, index: usize, name: &[u8], file: u32, owner: Sender) -> Result<(), i64> {
        const EPROTOTYPE: i64 = -91;
        let target = self.find(name, file).ok_or(ECONNREFUSED)?;
        let kind = self.at(index).kind;
        if self.at(target).kind != kind {
            return Err(EPROTOTYPE);
        }
        if kind == DATAGRAM {
            self.at(index).peer = target + 1;
            return self.add_pages(target);
        }
        if self.at(index).listening {
            return Err(EINVAL);
        }
        if self.at(index).connected {
            return Err(EISCONN);
        }
        let Socket { listening, waiting_count, backlog, owner: server, name, .. } = *self.at(target);
        if !listening {
            return Err(ECONNREFUSED);
        }
        if waiting_count >= backlog {
            return Err(EAGAIN);
        }
        let other = self.create(kind, server)?;
        (self.at(other).users, self.at(other).name) = (0, name);
        self.at(index).owner = owner;
        if let Err(error) = self.join(index, other) {
            self.end(other);
            return Err(error);
        }
        let listener = self.at(target);
        if let Some(slot) = listener.waiting.get_mut(waiting_count) {
            *slot = other;
        }
        listener.waiting_count += 1;
        listener.note();
        Ok(())
    }

    /// Take the oldest waiting connection.
    fn accept(&mut self, index: usize) -> Result<usize, i64> {
        let listener = self.at(index);
        if !listener.listening {
            return Err(EINVAL);
        }
        if listener.waiting_count == 0 {
            return Err(EAGAIN);
        }
        let [first, ..] = listener.waiting;
        listener.waiting.rotate_left(1);
        listener.waiting_count -= 1;
        listener.note();
        self.at(first).users = 1;
        Ok(first)
    }

    /// Send `total` bytes, or a part of them on a stream. `fill` appends them.
    fn send(
        &mut self, index: usize, to: Option<usize>, total: u64, batch: u32, sender: Sender,
        fill: impl FnOnce(&mut Queue, u32),
    ) -> Result<u32, i64> {
        let own = *self.at(index);
        if own.ended_out {
            return Err(EPIPE);
        }
        let Some(target) = to.or(self.peer(index)) else {
            return Err(if own.connected { ECONNREFUSED } else { ENOTCONN });
        };
        self.add_pages(target)?;
        let receiver = self.at(target);
        if receiver.kind != own.kind {
            return Err(ENOTCONN);
        }
        let room = receiver.queue.room();
        let length = if own.kind == STREAM {
            if total == 0 {
                return Ok(0);
            }
            if u64::from(room) < total.min(u64::from(PIECE)) {
                return Err(EAGAIN);
            }
            total.min(u64::from(room)) as u32
        } else {
            if total > u64::from(CAPACITY - HEADER) {
                return Err(EMSGSIZE);
            }
            if receiver.ended_in {
                return Err(EPIPE);
            }
            if total > u64::from(room) || receiver.queue.used + HEADER > CAPACITY {
                return Err(EAGAIN);
            }
            total as u32
        };
        receiver.queue.put_header(Record { left: length, batch, sender });
        fill(&mut receiver.queue, length);
        receiver.note();
        Ok(length)
    }

    /// Receive up to `most` bytes. `store` takes that many from the queue.
    fn receive(
        &mut self, index: usize, most: u64, peek: bool, mut store: impl FnMut(&mut Queue, u32),
    ) -> Result<Received, i64> {
        let socket = *self.at(index);
        let mut queue = socket.queue;
        let mut result = Received { bytes: 0, length: 0, batch: 0, sender: [0; 3] };
        if !queue.has_data() {
            return match socket.kind {
                _ if socket.ended_in => Ok(result),
                STREAM if !socket.connected => Err(EINVAL),
                DATAGRAM => Err(EAGAIN),
                _ if !socket.connected => Err(ENOTCONN),
                _ => Err(EAGAIN),
            };
        }
        if socket.kind == STREAM {
            while result.bytes < most {
                let Some(mut record) = queue.next() else { break };
                // Files and other senders start a new result.
                if result.bytes != 0 && (record.batch != 0 || record.sender != result.sender) {
                    break;
                }
                let part = (most - result.bytes).min(u64::from(record.left)) as u32;
                store(&mut queue, part);
                result.bytes += u64::from(part);
                if record.batch != 0 {
                    result.batch = record.batch;
                }
                result.sender = record.sender;
                record.left -= part;
                record.batch = 0;
                queue.front = (record.left != 0).then_some(record);
                if result.batch != 0 && record.left == 0 {
                    break;
                }
            }
            result.length = result.bytes;
        } else if let Some(record) = queue.next() {
            let part = most.min(u64::from(record.left)) as u32;
            store(&mut queue, part);
            queue.skip(record.left - part);
            queue.front = None;
            result = Received {
                bytes: part.into(), length: record.left.into(), batch: record.batch, sender: record.sender,
            };
        }
        if peek {
            result.batch = 0;
            return Ok(result);
        }
        let socket = self.at(index);
        socket.queue = queue;
        socket.note();
        // There is room again.
        for sender in self.list.iter_mut().filter(|socket| socket.used && socket.peer == index + 1) {
            sender.note();
        }
        Ok(result)
    }

    fn shut_down(&mut self, index: usize, input: bool, output: bool) -> Result<(), i64> {
        if !self.at(index).connected {
            return Err(ENOTCONN);
        }
        let peer = self.peer(index);
        for (index, input, output) in [(Some(index), input, output), (peer, output, input)] {
            if let Some(index) = index {
                let socket = self.at(index);
                socket.ended_in |= input;
                socket.ended_out |= output;
                socket.note();
            }
        }
        Ok(())
    }

    /// Nobody has this socket open any more.
    fn end(&mut self, index: usize) {
        let socket = *self.at(index);
        let mut queue = socket.queue;
        while let Some(record) = queue.next() {
            self.lose(record.batch);
            queue.skip(record.left);
            queue.front = None;
        }
        for page in queue.pages {
            if page != 0 {
                free_page(page);
            }
        }
        *self.at(index) = Socket::FREE;
        for other in self.list.iter_mut().filter(|other| other.used && other.peer == index + 1) {
            other.peer = 0;
            if socket.kind != DATAGRAM {
                other.ended_in = true;
                other.ended_out = true;
            }
            other.note();
        }
        // A waiting connection is no listener, so this goes no deeper.
        for &waiting in socket.waiting.iter().take(socket.waiting_count) {
            self.end(waiting);
        }
    }

    fn readiness(&self, index: usize) -> u16 {
        const POLLIN: u16 = 0x001;
        const POLLOUT: u16 = 0x004;
        const POLLHUP: u16 = 0x010;
        const POLLRDHUP: u16 = 0x2000;
        let Some(socket) = self.list.get(index) else { return 0 };
        if socket.listening {
            return if socket.waiting_count != 0 { POLLIN } else { 0 };
        }
        let mut ready = 0;
        if socket.queue.has_data() || socket.ended_in {
            ready |= POLLIN;
        }
        if socket.ended_in {
            ready |= POLLRDHUP;
        }
        let ended = socket.ended_in && socket.ended_out;
        if ended || (socket.kind != DATAGRAM && !socket.connected) {
            ready |= POLLHUP;
        }
        let peer = self.peer(index).and_then(|peer| self.list.get(peer));
        if peer.is_none_or(|peer| peer.queue.room() >= PIECE) {
            ready |= POLLOUT;
        }
        ready
    }

    fn new_batch(&mut self, states: &[u32]) -> Option<u32> {
        let index = self.batches.iter().position(|batch| !batch.used)?;
        let batch = self.batches.get_mut(index)?;
        *batch = Batch { used: true, count: states.len(), ..Batch::FREE };
        batch.states.get_mut(..states.len())?.copy_from_slice(states);
        Some(index as u32 + 1)
    }

    /// Take the files of a batch.
    fn open_batch(&mut self, batch: u32) -> Batch {
        let Some(index) = (batch as usize).checked_sub(1) else { return Batch::FREE };
        self.batches.get_mut(index).map_or(Batch::FREE, |batch| core::mem::replace(batch, Batch::FREE))
    }

    fn lose(&mut self, batch: u32) {
        if let Some(batch) = (batch as usize).checked_sub(1).and_then(|index| self.batches.get_mut(index)) {
            batch.lost = true;
        }
    }

    fn lost_batch(&mut self) -> Option<Batch> {
        let batch = self.batches.iter_mut().find(|batch| batch.used && batch.lost)?;
        Some(core::mem::replace(batch, Batch::FREE))
    }
}

/// A page of memory, or zero.
fn new_page() -> u64 {
    #[cfg(target_os = "none")]
    return crate::mm::user_memory::kernel::zero_frame();
    #[cfg(test)]
    return std::boxed::Box::into_raw(std::boxed::Box::new([0u64; PAGE as usize / 8])) as u64;
    #[cfg(not(any(test, target_os = "none")))]
    0
}

fn free_page(page: u64) {
    #[cfg(target_os = "none")]
    crate::mm::user_memory::kernel::free_frame(page);
    #[cfg(test)]
    // SAFETY: `new_page` made it.
    drop(unsafe { std::boxed::Box::from_raw(page as *mut [u64; PAGE as usize / 8]) });
    #[cfg(not(any(test, target_os = "none")))]
    let _ = page;
}

/// Where the kernel sees a page.
fn page_address(page: u64) -> u64 {
    #[cfg(target_os = "none")]
    return crate::mm::user_memory::kernel::alias(page);
    #[cfg(not(target_os = "none"))]
    page
}

static mut TABLE: Sockets = Sockets::NEW;

fn sockets() -> &'static mut Sockets {
    // SAFETY: system calls run one at a time, and no caller keeps this
    // reference while it calls something that takes another one.
    unsafe { &mut *core::ptr::addr_of_mut!(TABLE) }
}

/// What `poll` reports, of the asked events and the ones that are always told.
pub(super) fn ready(state: u32, events: u16) -> u16 {
    const ALWAYS: u16 = 0x018;
    sockets().readiness(fd_table::object_index(state)) & (events | ALWAYS)
}

pub(super) fn activity(state: u32) -> u32 {
    sockets().at(fd_table::object_index(state)).changes
}

pub(super) fn is_nonblocking(state: u32) -> bool {
    sockets().at(fd_table::object_index(state)).nonblocking
}

pub(super) fn set_nonblocking(state: u32, nonblocking: bool) {
    sockets().at(fd_table::object_index(state)).nonblocking = nonblocking;
}

pub(super) fn acquire(state: u32) {
    sockets().at(fd_table::object_index(state)).users += 1;
}

pub(super) fn release(state: u32) {
    let index = fd_table::object_index(state);
    let socket = sockets().at(index);
    socket.users = socket.users.saturating_sub(1);
    if socket.users == 0 {
        super::epoll::forget(state);
        sockets().end(index);
        close_lost_files();
    }
}

/// Close files that nobody will receive. One of them may be a socket that
/// held others, which the first call then closes as well.
fn close_lost_files() {
    static mut BUSY: bool = false;
    // SAFETY: system calls run one at a time.
    unsafe {
        if core::ptr::addr_of!(BUSY).read() {
            return;
        }
        core::ptr::addr_of_mut!(BUSY).write(true);
    }
    while let Some(batch) = sockets().lost_batch() {
        for &state in batch.states.iter().take(batch.count) {
            fd_table::release_state(state);
        }
    }
    // SAFETY: as above.
    unsafe { core::ptr::addr_of_mut!(BUSY).write(false) };
}

/// The system calls.
#[cfg(not(test))]
mod calls {
    use super::*;
    use super::super::{nr, plan_query::{kernel_user_range_readable, kernel_user_range_writable}, pipe_io, writev, IrqFrame};
    use fd_table::{FD_EVENTFD, FD_SOCKET, FD_TYPE_MASK};

    const EPERM: i64 = -1;
    const EBADF: i64 = -9;
    const EEXIST: i64 = -17;
    const EFAULT: i64 = -14;
    const EMFILE: i64 = -24;
    const ENOTSOCK: i64 = -88;
    const ENOPROTOOPT: i64 = -92;
    const EOPNOTSUPP: i64 = -95;
    const ETOOMANYREFS: i64 = -109;
    const COMPLETED: u32 = 1;

    const MSG_PEEK: u32 = 0x2;
    const MSG_CTRUNC: u32 = 0x8;
    const MSG_TRUNC: u32 = 0x20;
    const MSG_DONTWAIT: u32 = 0x40;
    const MSG_NOSIGNAL: u32 = 0x4000;
    const MSG_CMSG_CLOEXEC: u32 = 0x4000_0000;
    const O_NONBLOCK: u32 = 0x800;
    const O_CLOEXEC: u32 = 0x80000;
    const CLOSE_ON_EXEC: u32 = !FD_TYPE_MASK & 0xff;
    const SOL_SOCKET: u32 = 1;
    const SCM_RIGHTS: u32 = 1;
    const SCM_CREDENTIALS: u32 = 2;

    fn readable(address: u64, length: u64) -> Result<(), i64> {
        if kernel_user_range_readable(address, length) != 0 { Ok(()) } else { Err(EFAULT) }
    }

    fn writable(address: u64, length: u64) -> Result<(), i64> {
        if kernel_user_range_writable(address, length) != 0 { Ok(()) } else { Err(EFAULT) }
    }

    /// Read a value of the program.
    fn load<T: Copy>(address: u64) -> Result<T, i64> {
        readable(address, core::mem::size_of::<T>() as u64)?;
        // SAFETY: the whole value was just checked; it may be unaligned. It
        // is only used with plain integers and arrays of them.
        Ok(unsafe { (address as *const T).read_unaligned() })
    }

    fn store<T: Copy>(address: u64, value: T) -> Result<(), i64> {
        writable(address, core::mem::size_of::<T>() as u64)?;
        // SAFETY: as for `load`.
        unsafe { (address as *mut T).write_unaligned(value) };
        Ok(())
    }

    fn caller() -> Sender {
        #[cfg(target_os = "none")]
        {
            let [user, group] = super::super::credentials::effective();
            [crate::process::kernel::current_pid(), user, group]
        }
        #[cfg(not(target_os = "none"))]
        [1, 0, 0]
    }

    /// The number of the socket behind a descriptor.
    fn socket_of(fd: u64) -> Result<usize, i64> {
        match fd_table::kernel_user_fd_state_impl(u64::from(fd as u32)) {
            0 => Err(EBADF),
            state if state & FD_SOCKET != 0 => Ok(fd_table::object_index(state)),
            _ => Err(ENOTSOCK),
        }
    }

    pub(crate) fn is_socket(fd: u64) -> bool {
        socket_of(fd).is_ok()
    }

    fn free_descriptor(from: u64) -> Result<u64, i64> {
        let fd = fd_table::kernel_user_fd_lowest_free_impl(from);
        if fd < fd_table::NOFILE_LIMIT as u64 { Ok(fd) } else { Err(EMFILE) }
    }

    /// Give a socket its first descriptor.
    fn open(fd: u64, index: usize, flags: u32) -> i64 {
        sockets().at(index).nonblocking = flags & O_NONBLOCK != 0;
        let close = if flags & O_CLOEXEC != 0 { CLOSE_ON_EXEC } else { 0 };
        let state = FD_SOCKET | FD_EVENTFD | fd_table::object_bits(index) | close;
        fd_table::kernel_user_fd_store_impl(fd, state);
        fd as i64
    }

    /// The kind of a new Unix socket. The flags were checked.
    fn kind(kind: u32, protocol: u32) -> Result<u8, i64> {
        const EPROTONOSUPPORT: i64 = -93;
        const ESOCKTNOSUPPORT: i64 = -94;
        if protocol > 1 {
            return Err(EPROTONOSUPPORT);
        }
        match kind & 0xf {
            1 => Ok(STREAM),
            2 | 3 => Ok(DATAGRAM),
            5 => Ok(SEQUENCE),
            _ => Err(ESOCKTNOSUPPORT),
        }
    }

    pub(crate) fn create(flags: u32, protocol: u32) -> Result<i64, i64> {
        let kind = kind(flags, protocol)?;
        let fd = free_descriptor(0)?;
        let index = sockets().create(kind, caller())?;
        Ok(open(fd, index, flags))
    }

    pub(crate) fn create_pair(flags: u32, protocol: u32, fds: u64) -> Result<i64, i64> {
        let kind = kind(flags, protocol)?;
        writable(fds, 8)?;
        let first = free_descriptor(0)?;
        let second = free_descriptor(first + 1)?;
        let sockets = sockets();
        let one = sockets.create(kind, caller())?;
        let result = sockets.create(kind, caller()).and_then(|other| {
            sockets.join(one, other).map(|()| other).inspect_err(|_| sockets.end(other))
        });
        let other = match result {
            Ok(other) => other,
            Err(error) => {
                sockets.end(one);
                return Err(error);
            }
        };
        open(first, one, flags);
        open(second, other, flags);
        store(fds, [first as u32, second as u32])?;
        Ok(0)
    }

    /// Read a Unix address: its name, or nothing if it has only a family.
    fn read_name(address: u64, length: u64) -> Result<Name, i64> {
        const FAMILY: u64 = 2;
        const EAFNOSUPPORT: i64 = -97;
        let length = u64::from(length as u32);
        if !(FAMILY..=FAMILY + PATH as u64).contains(&length) {
            return Err(EINVAL);
        }
        readable(address, length)?;
        if load::<u16>(address)? != 1 {
            return Err(EAFNOSUPPORT);
        }
        let mut name = Name { length: (length - FAMILY) as usize, ..Name::NONE };
        for (offset, byte) in name.path.iter_mut().take(name.length).enumerate() {
            *byte = load(address + FAMILY + offset as u64)?;
        }
        Ok(name)
    }

    /// The path of a name in the filesystem, or nothing if it is abstract.
    fn path(name: &Name) -> Option<&[u8]> {
        let path = name.bytes().split(|&byte| byte == 0).next()?;
        (!path.is_empty()).then_some(path)
    }

    /// The inode of a server's file, or zero for an abstract name.
    fn file_of(name: &Name) -> Result<u32, i64> {
        match path(name) {
            _ if name.length == 0 => Err(EINVAL),
            // SAFETY: the system call owns the mounted snapshot.
            Some(path) => unsafe { super::super::ext4_entries::find_socket(path) },
            None => Ok(0),
        }
    }

    /// Store an address and its whole length, as much as there is room for.
    fn write_name(name: &Name, address: u64, length_address: u64) -> Result<(), i64> {
        if address == 0 {
            return Ok(());
        }
        let room = u32::try_from(load::<i32>(length_address)?).map_err(|_| EINVAL)? as usize;
        let mut record = [0u8; PATH + 2];
        let whole = name.length + 2;
        for (slot, byte) in record.iter_mut().zip([1, 0].iter().chain(name.bytes())) {
            *slot = *byte;
        }
        let stored = whole.min(room);
        if stored != 0 {
            writable(address, stored as u64)?;
        }
        for (offset, byte) in record.iter().take(stored).enumerate() {
            store(address + offset as u64, *byte)?;
        }
        store(length_address, whole as u32)
    }

    /// The memory of the program that a message is copied from or to.
    struct Buffers {
        list: u64,
        count: u64,
        index: u64,
        offset: u64,
        total: u64,
    }

    impl Buffers {
        /// Check a list of `iovec` records and the memory they name.
        fn new(list: u64, count: u64, write: bool) -> Result<Self, i64> {
            const MOST: u64 = 0x7fff_f000;
            if count > 1024 {
                return Err(EMSGSIZE);
            }
            if count != 0 {
                readable(list, count * 16)?;
            }
            let mut buffers = Self { list, count, index: 0, offset: 0, total: 0 };
            for index in 0..count {
                let Some((base, length)) = buffers.vector(index) else { break };
                if length > i64::MAX as u64 {
                    return Err(EINVAL);
                }
                if length != 0 {
                    if write { writable(base, length)? } else { readable(base, length)? }
                }
                buffers.total = (buffers.total + length).min(MOST);
            }
            Ok(buffers)
        }

        /// One range, whose record is in the kernel.
        fn one(record: &[u64; 2], write: bool) -> Result<Self, i64> {
            let [base, length] = *record;
            if length != 0 {
                if write { writable(base, length)? } else { readable(base, length)? }
            }
            let list = record.as_ptr() as u64;
            Ok(Self { list, count: 1, index: 0, offset: 0, total: length.min(0x7fff_f000) })
        }

        fn vector(&self, index: u64) -> Option<(u64, u64)> {
            // SAFETY: both constructors know that the list is readable.
            unsafe { writev::read_iovec(self.list, index) }.map(|vector| (vector.base, vector.len))
        }

        /// Call `copy` with the next `length` bytes.
        fn advance(&mut self, mut length: u32, mut copy: impl FnMut(u64, u32)) {
            while length != 0 && self.index < self.count {
                let Some((base, size)) = self.vector(self.index) else { return };
                let part = (size - self.offset).min(u64::from(length)) as u32;
                if part != 0 {
                    copy(base + self.offset, part);
                }
                length -= part;
                self.offset += u64::from(part);
                if self.offset == size {
                    self.index += 1;
                    self.offset = 0;
                }
            }
        }
    }

    /// What `sendmsg` sends next to the data.
    struct Extra {
        files: [u32; BATCH],
        count: usize,
        sender: Sender,
    }

    fn read_control(address: u64, length: u64) -> Result<Extra, i64> {
        let own = caller();
        let mut extra = Extra { files: [0; BATCH], count: 0, sender: own };
        let mut offset = 0;
        while length.saturating_sub(offset) >= 16 {
            let place = address.checked_add(offset).ok_or(EFAULT)?;
            let size = load::<u64>(place)?;
            let [level, kind] = load::<[u32; 2]>(place + 8)?;
            if size < 16 || size > length - offset {
                return Err(EINVAL);
            }
            let data = place + 16;
            match (level, kind) {
                (SOL_SOCKET, SCM_RIGHTS) => {
                    for index in 0..(size - 16) / 4 {
                        let fd = load::<u32>(data + index * 4)?;
                        let state = fd_table::kernel_user_fd_state_impl(u64::from(fd));
                        if state == 0 {
                            return Err(EBADF);
                        }
                        *extra.files.get_mut(extra.count).ok_or(EINVAL)? = state & FD_TYPE_MASK;
                        extra.count += 1;
                    }
                }
                (SOL_SOCKET, SCM_CREDENTIALS) if size == 28 => {
                    extra.sender = load(data)?;
                    let [_, user, _] = own;
                    if extra.sender != own && user != 0 {
                        return Err(EPERM);
                    }
                }
                (SOL_SOCKET, _) => return Err(EINVAL),
                _ => {}
            }
            offset += size.next_multiple_of(8);
        }
        Ok(extra)
    }

    /// Send, wait for room if the socket and `flags` allow it, and tell the
    /// program when nobody can receive.
    fn finish_send(frame: &mut IrqFrame, flags: u32, result: Result<u32, i64>) -> u32 {
        let result = result.map_or_else(|error| error, i64::from);
        if result == EPIPE && flags & MSG_NOSIGNAL == 0 {
            if let pipe_io::PipeDisposition::Exit(status) = pipe_io::broken_pipe() {
                frame.rdi = status;
                return super::super::dispatch::EXIT;
            }
        }
        frame.rax = finish(frame.rdi, flags, result) as u64;
        COMPLETED
    }

    fn finish(fd: u64, flags: u32, result: i64) -> i64 {
        if flags & MSG_DONTWAIT != 0 { result } else { fd_table::wait_if_blocking(fd, result) }
    }

    fn send(
        index: usize, address: u64, address_length: u64, mut buffers: Buffers, extra: &Extra,
    ) -> Result<u32, i64> {
        let mut target = None;
        if address != 0 && address_length != 0 {
            let name = read_name(address, address_length)?;
            let Socket { kind, connected, .. } = *sockets().at(index);
            if kind != DATAGRAM {
                return Err(if connected { EISCONN } else { EOPNOTSUPP });
            }
            let file = file_of(&name)?;
            target = Some(sockets().find(name.bytes(), file).ok_or(ECONNREFUSED)?);
        }
        let files = extra.files.get(..extra.count).unwrap_or(&[]);
        let mut batch = 0;
        if !files.is_empty() {
            batch = sockets().new_batch(files).ok_or(ETOOMANYREFS)?;
            for &state in files {
                fd_table::kernel_user_fd_acquire_impl(0, state);
            }
        }
        let total = buffers.total;
        let result = sockets().send(index, target, total, batch, extra.sender, |queue, length| {
            buffers.advance(length, |base, part| queue.put(base as *const u8, part));
        });
        if !matches!(result, Ok(sent) if sent != 0 || total == 0 && sockets().at(index).kind != STREAM) {
            sockets().lose(batch);
            close_lost_files();
        }
        result
    }

    fn receive(index: usize, mut buffers: Buffers, flags: u32) -> Result<Received, i64> {
        sockets().receive(index, buffers.total, flags & MSG_PEEK != 0, |queue, length| {
            buffers.advance(length, |base, part| queue.take(base as *mut u8, part));
        })
    }

    /// `read`, `write`, `readv` and `writev` on a socket.
    pub(crate) fn read_or_write(frame: &mut IrqFrame) -> u32 {
        let write = matches!(frame.rax, nr::WRITE | nr::WRITEV);
        let one = [frame.rsi, frame.rdx];
        let buffers = if matches!(frame.rax, nr::READ | nr::WRITE) {
            Buffers::one(&one, !write)
        } else {
            Buffers::new(frame.rsi, frame.rdx, !write).map_err(|error| if error == EMSGSIZE { EINVAL } else { error })
        };
        let parts = socket_of(frame.rdi).and_then(|index| Ok((index, buffers?)));
        match parts {
            Ok((index, buffers)) if write => {
                let extra = Extra { files: [0; BATCH], count: 0, sender: caller() };
                finish_send(frame, 0, send(index, 0, 0, buffers, &extra))
            }
            Ok((index, buffers)) => {
                if buffers.total == 0 {
                    frame.rax = 0;
                    return COMPLETED;
                }
                let result = receive(index, buffers, 0);
                if let Ok(Received { batch, .. }) = result {
                    sockets().lose(batch);
                    close_lost_files();
                }
                let result = result.map_or_else(|error| error, |received| received.bytes as i64);
                frame.rax = finish(frame.rdi, 0, result) as u64;
                COMPLETED
            }
            Err(error) => {
                frame.rax = error as u64;
                COMPLETED
            }
        }
    }

    /// `sendto` and `sendmsg`.
    pub(crate) fn send_call(frame: &mut IrqFrame) -> u32 {
        let one = [frame.rsi, frame.rdx];
        let (to, flags) = (frame.rax == nr::SENDTO, if frame.rax == nr::SENDTO { frame.r10 } else { frame.rdx } as u32);
        let result = socket_of(frame.rdi).and_then(|index| {
            if to {
                let extra = Extra { files: [0; BATCH], count: 0, sender: caller() };
                return send(index, frame.r8, frame.r9, Buffers::one(&one, false)?, &extra);
            }
            let [name, name_length, list, count, control, control_length, _] = load::<[u64; 7]>(frame.rsi)?;
            let extra = read_control(control, control_length)?;
            send(index, name, u64::from(name_length as u32), Buffers::new(list, count, false)?, &extra)
        });
        finish_send(frame, flags, result)
    }

    pub(crate) fn receive_from(frame: &IrqFrame) -> Result<i64, i64> {
        let index = socket_of(frame.rdi)?;
        let flags = frame.r10 as u32;
        let one = [frame.rsi, frame.rdx];
        let received = match receive(index, Buffers::one(&one, true)?, flags) {
            Ok(received) => received,
            Err(error) => return Err(finish(frame.rdi, flags, error)),
        };
        sockets().lose(received.batch);
        close_lost_files();
        if frame.r8 != 0 {
            store(frame.r9, 0u32)?;
        }
        Ok(if flags & MSG_TRUNC != 0 { received.length } else { received.bytes } as i64)
    }

    /// Open the received files, as many as fit, and store their numbers.
    /// Returns the room that this used, and whether all of them fitted.
    fn open_files(batch: &Batch, address: u64, room: u64, close: u32) -> (u64, bool) {
        let fitting = room.saturating_sub(16) / 4;
        let mut count = 0;
        for &state in batch.states.iter().take(batch.count) {
            let place = address + 16 + count * 4;
            let fd = free_descriptor(0);
            match fd {
                Ok(fd) if count < fitting && store(place, fd as u32).is_ok() => {
                    fd_table::kernel_user_fd_store_impl(fd, state | close);
                    count += 1;
                }
                _ => fd_table::release_state(state),
            }
        }
        if count == 0 {
            return (0, false);
        }
        let length = 16 + count * 4;
        // The records before the numbers are in the checked range as well.
        let _ = store(address, length);
        let _ = store(address + 8, [SOL_SOCKET, SCM_RIGHTS]);
        (length.next_multiple_of(8).min(room), count == batch.count as u64)
    }

    pub(crate) fn receive_message(frame: &IrqFrame) -> Result<i64, i64> {
        let index = socket_of(frame.rdi)?;
        let (message, flags) = (frame.rsi, frame.rdx as u32);
        writable(message, 56)?;
        let [_, _, list, count, control, room, _] = load::<[u64; 7]>(message)?;
        let room = if control == 0 { 0 } else { room };
        if room != 0 {
            writable(control, room)?;
        }
        let received = match receive(index, Buffers::new(list, count, true)?, flags) {
            Ok(received) => received,
            Err(error) => return Err(finish(frame.rdi, flags, error)),
        };
        let Socket { wants_senders, kind, .. } = *sockets().at(index);
        let mut used = 0;
        let mut told = 0;
        if wants_senders {
            if room >= 28 {
                store(control, 28u64)?;
                store(control + 8, [SOL_SOCKET, SCM_CREDENTIALS])?;
                store(control + 16, received.sender)?;
                used = room.min(32);
            } else {
                told |= MSG_CTRUNC;
            }
        }
        if received.batch != 0 {
            let batch = sockets().open_batch(received.batch);
            let close = if flags & MSG_CMSG_CLOEXEC != 0 { CLOSE_ON_EXEC } else { 0 };
            let (more, all) = open_files(&batch, control + used, room - used, close);
            used += more;
            if !all {
                told |= MSG_CTRUNC;
            }
        }
        if kind != STREAM && received.length > received.bytes {
            told |= MSG_TRUNC;
        }
        store(message + 8, 0u32)?;
        store(message + 40, used)?;
        store(message + 48, told | flags & MSG_CMSG_CLOEXEC)?;
        Ok(if flags & MSG_TRUNC != 0 { received.length } else { received.bytes } as i64)
    }

    fn accept(frame: &IrqFrame, flags: u32) -> Result<i64, i64> {
        if flags & !(O_NONBLOCK | O_CLOEXEC) != 0 {
            return Err(EINVAL);
        }
        let index = socket_of(frame.rdi)?;
        let fd = free_descriptor(0)?;
        let new = match sockets().accept(index) {
            Ok(new) => new,
            Err(error) => return Err(finish(frame.rdi, 0, error)),
        };
        let name = sockets().peer(new).map_or(Name::NONE, |peer| sockets().at(peer).name);
        open(fd, new, flags);
        if let Err(error) = write_name(&name, frame.rsi, frame.rdx) {
            fd_table::kernel_user_fd_release_impl(fd);
            return Err(error);
        }
        Ok(fd as i64)
    }

    fn get_option(frame: &IrqFrame) -> Result<i64, i64> {
        let socket = *sockets().at(socket_of(frame.rdi)?);
        let (level, option, address, length_address) = (frame.rsi as u32, frame.rdx as u32, frame.r10, frame.r8);
        if level != SOL_SOCKET {
            return Err(EOPNOTSUPP);
        }
        let length = u32::try_from(load::<i32>(length_address)?).map_err(|_| EINVAL)?;
        let [process, user, group] = socket.peer_owner;
        let (words, size) = match option {
            3 => ([u32::from(socket.kind), 0, 0], 4),
            // No error waits, and there is no protocol.
            4 | 38 => ([0; 3], 4),
            7 | 8 => ([CAPACITY, 0, 0], 4),
            16 => ([u32::from(socket.wants_senders), 0, 0], 4),
            17 if socket.connected => ([process, user, group], 12),
            17 => ([0, u32::MAX, u32::MAX], 12),
            30 => ([u32::from(socket.listening), 0, 0], 4),
            39 => ([1, 0, 0], 4),
            _ => return Err(ENOPROTOOPT),
        };
        let stored = length.min(size);
        if stored != 0 {
            writable(address, u64::from(stored))?;
        }
        for (offset, byte) in words.iter().flat_map(|word| word.to_le_bytes()).take(stored as usize).enumerate() {
            store(address + offset as u64, byte)?;
        }
        store(length_address, stored)?;
        Ok(0)
    }

    fn set_option(frame: &IrqFrame) -> Result<i64, i64> {
        let index = socket_of(frame.rdi)?;
        if frame.rsi as u32 != SOL_SOCKET {
            return Err(EOPNOTSUPP);
        }
        if (frame.r8 as u32) < 4 {
            return Err(EINVAL);
        }
        let value = load::<u32>(frame.r10)?;
        match frame.rdx as u32 {
            16 => sockets().at(index).wants_senders = value != 0,
            // Sizes, priorities and reuse of addresses change nothing here.
            2 | 7 | 8 | 9 | 12 | 32 | 33 => {}
            _ => return Err(ENOPROTOOPT),
        }
        Ok(0)
    }

    /// The other calls on a socket.
    pub(crate) fn call(frame: &IrqFrame) -> Result<i64, i64> {
        let (address, length) = (frame.rsi, frame.rdx);
        match frame.rax {
            nr::ACCEPT => return accept(frame, 0),
            nr::ACCEPT4 => return accept(frame, frame.r10 as u32),
            nr::RECVFROM => return receive_from(frame),
            nr::RECVMSG => return receive_message(frame),
            nr::GETSOCKOPT => return get_option(frame),
            nr::SETSOCKOPT => return set_option(frame),
            _ => {}
        }
        let index = socket_of(frame.rdi)?;
        match frame.rax {
            nr::BIND => {
                let name = read_name(address, length)?;
                if name.length == 0 || sockets().at(index).name.length != 0 {
                    return Err(EINVAL);
                }
                let file = match path(&name) {
                    // SAFETY: as for `file_of`.
                    Some(path) => unsafe { super::super::ext4_entries::create_socket(path) }
                        .map_err(|error| if error == EEXIST { EADDRINUSE } else { error })?,
                    None => 0,
                };
                sockets().bind(index, name, file)?;
            }
            nr::LISTEN => sockets().listen(index, address as i32 as u32 as usize, caller())?,
            nr::CONNECT => {
                let name = read_name(address, length)?;
                let file = file_of(&name)?;
                if let Err(error) = sockets().connect(index, name.bytes(), file, caller()) {
                    return Err(finish(frame.rdi, 0, error));
                }
            }
            nr::SHUTDOWN => match address as u32 {
                how @ 0..=2 => sockets().shut_down(index, how != 1, how != 0)?,
                _ => return Err(EINVAL),
            },
            nr::GETSOCKNAME => write_name(&sockets().at(index).name, address, length)?,
            nr::GETPEERNAME => {
                let peer = sockets().peer(index).ok_or(ENOTCONN)?;
                write_name(&sockets().at(peer).name, address, length)?;
            }
            _ => return Err(EOPNOTSUPP),
        }
        Ok(0)
    }
}

#[cfg(not(test))]
pub(super) use calls::{call, create, create_pair, is_socket, read_or_write, send_call};

#[cfg(test)]
mod tests {
    use super::*;
    use std::{boxed::Box, vec, vec::Vec};

    const ME: Sender = [7, 1000, 100];

    fn new() -> Box<Sockets> {
        Box::new(Sockets::NEW)
    }

    fn pair(sockets: &mut Sockets, kind: u8) -> (usize, usize) {
        let one = sockets.create(kind, ME).unwrap();
        let other = sockets.create(kind, [8, 0, 0]).unwrap();
        sockets.join(one, other).unwrap();
        (one, other)
    }

    fn send(sockets: &mut Sockets, from: usize, bytes: &[u8], batch: u32) -> Result<u32, i64> {
        sockets.send(from, None, bytes.len() as u64, batch, ME, |queue, length| {
            queue.put(bytes.as_ptr(), length);
        })
    }

    fn receive(sockets: &mut Sockets, at: usize, most: usize) -> Result<(Vec<u8>, Received), i64> {
        let mut bytes = vec![0u8; most];
        let mut done = 0;
        let received = sockets.receive(at, most as u64, false, |queue, length| {
            queue.take(bytes[done..].as_mut_ptr(), length);
            done += length as usize;
        })?;
        bytes.truncate(done);
        Ok((bytes, received))
    }

    #[test]
    fn a_stream_joins_and_splits_what_was_sent() {
        let mut sockets = new();
        let (one, other) = pair(&mut sockets, STREAM);
        assert_eq!(receive(&mut sockets, other, 4).err(), Some(EAGAIN));
        send(&mut sockets, one, b"hello ", 0).unwrap();
        send(&mut sockets, one, b"world", 0).unwrap();
        assert_eq!(receive(&mut sockets, other, 8).unwrap().0, b"hello wo");
        assert_eq!(receive(&mut sockets, other, 8).unwrap().0, b"rld");
        assert_eq!(receive(&mut sockets, other, 8).err(), Some(EAGAIN));
        // Files arrive with the first byte that was sent with them.
        send(&mut sockets, one, b"a", 0).unwrap();
        send(&mut sockets, one, b"bc", 5).unwrap();
        send(&mut sockets, one, b"d", 0).unwrap();
        for (text, batch) in [(&b"a"[..], 0), (&b"bc"[..], 5), (&b"d"[..], 0)] {
            let (bytes, received) = receive(&mut sockets, other, 8).unwrap();
            assert_eq!((&bytes[..], received.batch, received.sender), (text, batch, ME));
        }
    }

    #[test]
    fn a_full_stream_takes_a_part_and_keeps_the_order() {
        let mut sockets = new();
        let (one, other) = pair(&mut sockets, STREAM);
        let data: Vec<u8> = (0..200_000u32).map(|value| (value % 251) as u8).collect();
        let (mut sent, mut got) = (0, Vec::new());
        while got.len() < data.len() {
            match send(&mut sockets, one, &data[sent..], 0) {
                Ok(count) => sent += count as usize,
                Err(error) => assert_eq!(error, EAGAIN),
            }
            got.extend(receive(&mut sockets, other, 3001).unwrap().0);
        }
        assert!(got == data);
    }

    #[test]
    fn messages_keep_their_bounds() {
        for kind in [DATAGRAM, SEQUENCE] {
            let mut sockets = new();
            let (one, other) = pair(&mut sockets, kind);
            send(&mut sockets, one, b"long message", 0).unwrap();
            send(&mut sockets, one, b"", 0).unwrap();
            send(&mut sockets, one, b"next", 0).unwrap();
            let (bytes, received) = receive(&mut sockets, other, 4).unwrap();
            assert_eq!((&bytes[..], received.length), (&b"long"[..], 12));
            assert_eq!(receive(&mut sockets, other, 4).unwrap().0, b"");
            assert_eq!(receive(&mut sockets, other, 9).unwrap().0, b"next");
            let large = vec![1; CAPACITY as usize];
            assert_eq!(send(&mut sockets, one, &large, 0), Err(EMSGSIZE));
            send(&mut sockets, one, &large[..10_000], 0).unwrap();
            assert_eq!(send(&mut sockets, one, &large[..10_000], 0), Err(EAGAIN));
        }
    }

    #[test]
    fn looking_at_data_leaves_it_there() {
        let mut sockets = new();
        let (one, other) = pair(&mut sockets, STREAM);
        send(&mut sockets, one, b"abc", 3).unwrap();
        let received = sockets.receive(other, 2, true, |queue, length| queue.skip(length)).unwrap();
        assert_eq!((received.bytes, received.batch), (2, 0));
        let (bytes, received) = receive(&mut sockets, other, 8).unwrap();
        assert_eq!((&bytes[..], received.batch), (&b"abc"[..], 3));
    }

    #[test]
    fn a_server_is_found_by_its_name() {
        let mut sockets = new();
        let mut name = Name::NONE;
        name.path[1] = b'x';
        name.length = 2;
        let server = sockets.create(STREAM, [1, 0, 0]).unwrap();
        let client = sockets.create(STREAM, ME).unwrap();
        assert_eq!(sockets.connect(client, name.bytes(), 0, ME), Err(ECONNREFUSED));
        sockets.bind(server, name, 0).unwrap();
        assert_eq!(sockets.bind(client, name, 0), Err(EADDRINUSE));
        assert_eq!(sockets.connect(client, name.bytes(), 0, ME), Err(ECONNREFUSED));
        sockets.listen(server, 1, [1, 0, 0]).unwrap();
        assert_eq!(sockets.accept(server), Err(EAGAIN));
        assert_eq!(sockets.readiness(server), 0);
        sockets.connect(client, name.bytes(), 0, ME).unwrap();
        assert_eq!(sockets.connect(client, name.bytes(), 0, ME), Err(EISCONN));
        let late = sockets.create(STREAM, ME).unwrap();
        assert_eq!(sockets.connect(late, name.bytes(), 0, ME), Err(EAGAIN));
        // Data may be sent before the server accepts.
        send(&mut sockets, client, b"hi", 0).unwrap();
        assert_eq!(sockets.readiness(server), 1);
        let connection = sockets.accept(server).unwrap();
        assert_eq!(receive(&mut sockets, connection, 8).unwrap().0, b"hi");
        assert_eq!(sockets.at(connection).peer_owner, ME);
        // The end of the server ends connections that it did not accept.
        sockets.connect(late, name.bytes(), 0, ME).unwrap();
        sockets.end(server);
        assert_eq!(receive(&mut sockets, late, 8).unwrap().0, b"");
        assert_eq!(receive(&mut sockets, client, 8).err(), Some(EAGAIN));
        assert_eq!(sockets.list.iter().filter(|socket| socket.used).count(), 3);
    }

    #[test]
    fn a_file_leads_to_the_socket_that_made_it_last() {
        let mut sockets = new();
        let mut name = Name::NONE;
        (name.path[0], name.length) = (b'x', 1);
        let old = sockets.create(DATAGRAM, ME).unwrap();
        let new = sockets.create(DATAGRAM, ME).unwrap();
        sockets.bind(old, name, 20).unwrap();
        assert_eq!(sockets.find(b"other name", 20), Some(old));
        assert_eq!((sockets.find(b"x", 0), sockets.find(b"x", 21)), (None, None));
        // The first file was removed, and its inode was used again.
        sockets.bind(new, name, 20).unwrap();
        assert_eq!(sockets.find(b"x", 20), Some(new));
    }

    #[test]
    fn the_end_of_a_peer_is_noticed_after_its_data() {
        const HANG_UP: u16 = 0x2010;
        let mut sockets = new();
        let (one, other) = pair(&mut sockets, STREAM);
        assert_eq!(sockets.readiness(other), 4);
        send(&mut sockets, one, b"bye", 0).unwrap();
        sockets.shut_down(one, false, true).unwrap();
        assert_eq!(send(&mut sockets, one, b"x", 0), Err(EPIPE));
        assert_eq!(sockets.readiness(other), 0x2005);
        send(&mut sockets, other, b"answer", 0).unwrap();
        sockets.end(one);
        assert_eq!(sockets.readiness(other) & HANG_UP, HANG_UP);
        assert_eq!(receive(&mut sockets, other, 8).unwrap().0, b"bye");
        assert_eq!(receive(&mut sockets, other, 8).unwrap().0, b"");
        assert_eq!(send(&mut sockets, other, b"x", 0), Err(EPIPE));
    }

    #[test]
    fn files_that_nobody_received_are_closed() {
        let mut sockets = new();
        let (one, other) = pair(&mut sockets, STREAM);
        let batch = sockets.new_batch(&[11, 12]).unwrap();
        send(&mut sockets, one, b"x", batch).unwrap();
        assert!(sockets.lost_batch().is_none());
        sockets.end(other);
        let lost = sockets.lost_batch().unwrap();
        assert_eq!(lost.states[..lost.count], [11, 12]);
        assert!(sockets.lost_batch().is_none());
        for _ in 0..BATCHES {
            sockets.new_batch(&[1]).unwrap();
        }
        assert_eq!(sockets.new_batch(&[1]), None);
        assert_eq!(sockets.open_batch(1).count, 1);
        assert!(sockets.new_batch(&[1]).is_some());
    }
}
