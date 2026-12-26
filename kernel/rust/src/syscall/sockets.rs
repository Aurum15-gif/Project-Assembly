//! Linux Unix sockets: connected pairs, and servers with a name. Netlink
//! sockets for news about devices, which the kernel and programs send, and for
//! questions and news about the network (`route.rs`). UDP and TCP sockets (`docs/NETWORK.md`); the connections are in `net/tcp`.
//!
//! Data waits at its receiver in a ring of records. Each record keeps who sent
//! it and may carry open files. A name is the inode of a file, or abstract.
//! Other address families do not exist yet.

use super::{fd_table, packet_filter::{self, Step}, route};
use crate::namespaces::Network;
use options::{Options, Transport, GROUP_ALL, REUSE_ADDRESS, REUSE_PORT};
use crate::net::{groups::{self, is_group}, kernel as network, packet::{End, LIFE}, sharing::{choose, Sharing}};
#[cfg(target_os = "none")]
use crate::net::stack::Arrival;

const SOCKETS: usize = 1024;
const BATCHES: usize = 1024;
/// The most files that one message may carry.
const BATCH: usize = 28;
/// The most connections that wait for one `accept`.
const WAITING: usize = 16;
const PAGE: u32 = 4096;
const PAGES: usize = 4;
pub(super) const CAPACITY: u32 = PAGE * PAGES as u32;
/// The size of a record without its data.
const HEADER: u32 = 28;
/// A stream takes data when this much fits.
const PIECE: u32 = 4096;
const PATH: usize = 108;

const STREAM: u8 = 1;
const DATAGRAM: u8 = 2;
const SEQUENCE: u8 = 5;

const EAGAIN: i64 = -11;
const EINPROGRESS: i64 = -115;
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

/// A netlink address: the number of one socket, and a bit for every group. For
/// UDP, `groups` is the IPv4 address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Address {
    port: u32,
    groups: u32,
}

impl Address {
    /// The kernel, and what a new socket has.
    const NONE: Self = Self { port: 0, groups: 0 };
}

/// What a netlink socket has besides its queue.
#[derive(Clone, Copy)]
struct Netlink {
    /// Who listens to one protocol hears nothing of the others.
    protocol: u32,
    own: Address,
    /// Where messages without an address go.
    to: Address,
    /// Made as `SOCK_RAW`, which makes no difference.
    raw: bool,
    /// A message did not fit. The next call tells.
    overrun: bool,
    /// The page of its filter, or zero.
    filter: u64,
    steps: usize,
}

/// What a UDP socket has besides its queue.
#[derive(Clone, Copy)]
struct Internet {
    /// Port zero if it has none yet, and address zero for all of this computer.
    own: Address,
    /// The only one that it talks to, or nothing.
    to: Address,
    /// It may send to everyone in the network.
    broadcast: bool,
    /// An error that the next call tells, or zero.
    error: i64,
    /// Of those that share a port, the last one that took it has the highest number.
    turn: u32,
    /// The number of the interface to groups that the program chose, or zero.
    way: u32,
}

impl Internet {
    const NEW: Self = Self { own: Address::NONE, to: Address::NONE, broadcast: false, error: 0, turn: 0, way: 0 };
}

#[derive(Clone, Copy)]
struct Record {
    /// The bytes that have not been read.
    left: u32,
    /// One more than the number of the batch of files, or zero.
    batch: u32,
    sender: Sender,
    from: Address,
}

#[derive(Clone, Copy)]
pub(super) struct Queue {
    pages: [u64; PAGES],
    head: u32,
    pub(super) used: u32,
    /// The record that is being read, without its header.
    front: Option<Record>,
}

impl Queue {
    pub(super) const EMPTY: Self = Self { pages: [0; PAGES], head: 0, used: 0, front: None };

    /// Get the memory that it still needs. False if there is not enough.
    pub(super) fn add_pages(&mut self) -> bool {
        for page in &mut self.pages {
            if *page == 0 {
                *page = new_page();
            }
            if *page == 0 {
                return false;
            }
        }
        true
    }

    pub(super) fn free_pages(&mut self) {
        for page in core::mem::take(&mut self.pages) {
            if page != 0 {
                free_page(page);
            }
        }
    }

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
    pub(super) fn put(&mut self, source: *const u8, length: u32) {
        self.each_place(self.head + self.used, length, |place, done, part| {
            // SAFETY: the caller vouches for the source, and the place is in
            // a page of this queue.
            unsafe { core::ptr::copy_nonoverlapping(source.add(done), place, part) };
        });
        self.used += length;
    }

    /// Store `length` bytes from `offset` on, which must be there.
    pub(super) fn copy(&self, offset: u32, target: *mut u8, length: u32) {
        self.each_place(self.head + offset, length, |place, done, part| {
            // SAFETY: as for `put`.
            unsafe { core::ptr::copy_nonoverlapping(place, target.add(done), part) };
        });
    }

    /// Remove `length` bytes, which must be there, and store them.
    pub(super) fn take(&mut self, target: *mut u8, length: u32) {
        self.copy(0, target, length);
        self.skip(length);
    }

    fn skip(&mut self, length: u32) {
        self.head = (self.head + length) % CAPACITY;
        self.used -= length;
    }

    fn put_header(&mut self, record: Record) {
        let [process, user, group] = record.sender;
        let Address { port, groups } = record.from;
        let words = [record.left, record.batch, process, user, group, port, groups];
        self.put(words.as_ptr().cast(), HEADER);
    }

    /// The bytes of the message that is read next, or of all for a stream.
    fn waiting(&self, is_stream: bool) -> u32 {
        let mut bytes = self.front.map_or(0, |record| record.left);
        let mut at = 0;
        let mut is_first = self.front.is_none();
        while self.used - at >= HEADER && (is_stream || is_first) {
            let mut length = 0u32;
            self.copy(at, core::ptr::addr_of_mut!(length).cast(), 4);
            bytes += length;
            at = (at + HEADER + length).min(self.used);
            is_first = false;
        }
        bytes
    }

    /// The record that is read next.
    fn next(&mut self) -> Option<Record> {
        if self.front.is_none() && self.used >= HEADER {
            let mut words = [0u32; 7];
            self.take(words.as_mut_ptr().cast(), HEADER);
            let [left, batch, process, user, group, port, groups] = words;
            let from = Address { port, groups };
            self.front = Some(Record { left, batch, sender: [process, user, group], from });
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
    /// Sockets in other networks cannot reach it, except through a file.
    network: Network,
    name: Name,
    /// The inode of its file, or zero if the name is abstract.
    file: u32,
    queue: Queue,
    waiting: [usize; WAITING],
    waiting_count: usize,
    backlog: usize,
    netlink: Option<Netlink>,
    internet: Option<Internet>,
    /// The number of its TCP connection. Then most of the above is unused.
    tcp: Option<usize>,
    /// End the connection at once when it is closed (`SO_LINGER`).
    ends_at_once: bool,
    /// How long to wait for data and for room, in microseconds; zero is forever.
    time_limits: [u64; 2],
    options: Options,
    /// Counts everything that a waiting program could notice.
    changes: u32,
}

impl Socket {
    fn transport(&self) -> Transport {
        match (self.tcp, self.internet) {
            (Some(_), _) => Transport::Tcp,
            (None, Some(_)) => Transport::Udp,
            (None, None) => Transport::Other,
        }
    }

    fn sharing(&self) -> Sharing {
        let is_on = |option| self.options.get(self.transport(), options::SOCKET, option) == Some(1);
        let [_, user, _] = self.owner;
        Sharing { address: is_on(REUSE_ADDRESS), port: is_on(REUSE_PORT).then_some(user) }
    }

    const FREE: Self = Self {
        used: false, users: 0, kind: 0, nonblocking: false, listening: false, bound: false,
        wants_senders: false, ended_in: false, ended_out: false, connected: false, peer: 0,
        owner: [0; 3], peer_owner: [0; 3], network: Network::FIRST, name: Name::NONE, file: 0, queue: Queue::EMPTY,
        waiting: [0; WAITING], waiting_count: 0, backlog: 0,
        netlink: None, internet: None, tcp: None, ends_at_once: false, time_limits: [0; 2],
        options: Options::FIRST, changes: 0,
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
    from: Address,
}

/// A socket that belongs to a group of receivers (multicast).
#[derive(Clone, Copy, PartialEq, Eq)]
struct Membership {
    /// One more than the number of the socket, or zero if this is free.
    member: usize,
    group: u32,
    interface: u32,
}

impl Membership {
    const FREE: Self = Self { member: 0, group: 0, interface: 0 };
}

struct Sockets {
    list: [Socket; SOCKETS],
    memberships: [Membership; groups::MOST],
    batches: [Batch; BATCHES],
    /// All batches before this one are in use.
    first_free: usize,
    /// How many batches are lost.
    lost: usize,
}

const _: () = assert!(SOCKETS <= 1 << 16);

impl Sockets {
    const NEW: Self = Self { list: [Socket::FREE; SOCKETS], memberships: [Membership::FREE; groups::MOST], batches: [Batch::FREE; BATCHES], first_free: 0, lost: 0 };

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
        if self.at(index).queue.add_pages() { Ok(()) } else { Err(ENOBUFS) }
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

    /// Find a server by its file, or by its name in a network if `file` is zero.
    fn find(&self, network: Network, name: &[u8], file: u32) -> Option<usize> {
        self.list.iter().position(|socket| {
            socket.used && socket.bound && socket.file == file
                && (file != 0 || socket.network == network && socket.name.bytes() == name)
        })
    }

    fn bind(&mut self, index: usize, name: Name, file: u32) -> Result<(), i64> {
        if self.at(index).name.length != 0 {
            return Err(EINVAL);
        }
        let network = self.at(index).network;
        match self.find(network, name.bytes(), file) {
            Some(_) if file == 0 => return Err(EADDRINUSE),
            // The file is new, so the other's file is gone.
            Some(other) => self.at(other).bound = false,
            None => {}
        }
        let socket = self.at(index);
        (socket.name, socket.file, socket.bound) = (name, file, true);
        Ok(())
    }

    /// Give a socket an abstract name that nobody has: five digits, as on Linux.
    fn bind_anywhere(&mut self, index: usize, random: u32) -> Result<(), i64> {
        let Socket { network, name, .. } = *self.at(index);
        if name.length != 0 {
            return Ok(());
        }
        // One of so many names is free.
        for number in (0..=SOCKETS as u32).map(|step| random.wrapping_add(step)) {
            let mut name = Name { length: 6, ..Name::NONE };
            for (slot, shift) in name.path.iter_mut().skip(1).zip([16, 12, 8, 4, 0]) {
                let digit = (number >> shift & 0xF) as u8;
                *slot = digit + if digit < 10 { b'0' } else { b'a' - 10 };
            }
            if self.find(network, name.bytes(), 0).is_none() {
                return self.bind(index, name, 0);
            }
        }
        Err(EADDRINUSE)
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
        let Socket { kind, network, .. } = *self.at(index);
        let target = self.find(network, name, file).ok_or(ECONNREFUSED)?;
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
        let new = self.at(other);
        (new.users, new.name, new.network) = (0, name, network);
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
        receiver.queue.put_header(Record { left: length, batch, sender, from: Address::NONE });
        fill(&mut receiver.queue, length);
        receiver.note();
        Ok(length)
    }

    /// Receive up to `most` bytes. `store` takes that many from the queue.
    fn receive(
        &mut self, index: usize, most: u64, peek: bool, mut store: impl FnMut(&mut Queue, u32),
    ) -> Result<Received, i64> {
        self.take_overrun(index)?;
        self.take_error(index)?;
        let socket = *self.at(index);
        let mut queue = socket.queue;
        let mut result = Received { bytes: 0, length: 0, batch: 0, sender: [0; 3], from: Address::NONE };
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
                bytes: part.into(), length: record.left.into(), batch: record.batch,
                sender: record.sender, from: record.from,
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
        queue.free_pages();
        if let Some(Netlink { filter: page @ 1.., .. }) = socket.netlink {
            free_page(page);
        }
        if socket.internet.is_some() {
            self.leave_groups(index, |_| true);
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
        const POLLERR: u16 = 0x008;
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
        if socket.netlink.is_some_and(|netlink| netlink.overrun) {
            ready |= POLLERR;
        }
        if socket.internet.is_some_and(|internet| internet.error != 0) {
            ready |= POLLERR | POLLIN;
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

    /// Give a netlink socket its number and groups. Number zero lets the kernel
    /// choose, preferably that of the process.
    fn bind_netlink(&mut self, index: usize, wanted: Address, process: u32) -> Result<(), i64> {
        let Socket { netlink: Some(mut netlink), network, .. } = *self.at(index) else { return Err(EINVAL) };
        let protocol = netlink.protocol;
        if netlink.own.port != 0 {
            if wanted.port != 0 && wanted.port != netlink.own.port {
                return Err(EINVAL);
            }
        } else if wanted.port != 0 {
            if self.find_netlink(protocol, network, wanted.port).is_some() {
                return Err(EADDRINUSE);
            }
            netlink.own.port = wanted.port;
        } else {
            const LAST: u32 = -4097i32 as u32;
            netlink.own.port = core::iter::once(process).chain((0..=LAST).rev())
                .find(|&port| self.find_netlink(protocol, network, port).is_none()).ok_or(EADDRINUSE)?;
        }
        netlink.own.groups = wanted.groups;
        self.at(index).netlink = Some(netlink);
        Ok(())
    }

    fn find_netlink(&self, protocol: u32, network: Network, port: u32) -> Option<usize> {
        self.list.iter().position(|socket| {
            socket.used && socket.network == network
                && socket.netlink.is_some_and(|netlink| netlink.protocol == protocol && netlink.own.port == port)
        })
    }

    /// Report once that a message was lost.
    fn take_overrun(&mut self, index: usize) -> Result<(), i64> {
        let socket = self.at(index);
        match &mut socket.netlink {
            Some(netlink) if netlink.overrun => {
                netlink.overrun = false;
                socket.note();
                Err(ENOBUFS)
            }
            _ => Ok(()),
        }
    }

    /// Put a message into the queue of one netlink socket, as much of it as its
    /// filter keeps. Returns false if there is no room.
    fn deliver(
        &mut self, index: usize, length: u32, sender: Sender, from: Address,
        fill: &impl Fn(&mut Queue, u32),
    ) -> bool {
        if self.add_pages(index).is_err() {
            return false;
        }
        let socket = self.at(index);
        let Some(netlink) = socket.netlink else { return true };
        if socket.queue.used + HEADER + length > CAPACITY {
            return false;
        }
        // Behind the used part nobody sees the message until it is counted.
        let mut queue = socket.queue;
        queue.put_header(Record { left: length, batch: 0, sender, from });
        let start = queue.head + queue.used;
        fill(&mut queue, length);
        let mut kept = length;
        if netlink.filter != 0 {
            let steps = page_address(netlink.filter) as *const Step;
            // SAFETY: the page holds this many valid steps, and it belongs to
            // the socket for as long as this call runs.
            let steps = unsafe { core::slice::from_raw_parts(steps, netlink.steps) };
            kept = length.min(packet_filter::run(steps, length, |place| {
                let mut byte = None;
                if place < length {
                    // SAFETY: `each_place` gives a byte in a page of the queue.
                    queue.each_place(start + place, 1, |at, _, _| byte = Some(unsafe { at.read() }));
                }
                byte
            }));
            if kept == 0 && length != 0 {
                return true;
            }
        }
        let mut queue = socket.queue;
        queue.put_header(Record { left: kept, batch: 0, sender, from });
        queue.used += kept;
        socket.queue = queue;
        socket.note();
        true
    }

    /// Give a message to everyone in these networks who listens to a group. Who
    /// has no room is told that something is missing.
    fn tell_group(
        &mut self, protocol: u32, except: Option<usize>, reaches: impl Fn(Network) -> bool, length: u32,
        sender: Sender, from: Address, fill: &impl Fn(&mut Queue, u32),
    ) {
        for index in (0..SOCKETS).filter(|&index| Some(index) != except) {
            if !reaches(self.at(index).network) {
                continue;
            }
            let listens = |netlink: Netlink| netlink.protocol == protocol && netlink.own.groups & from.groups != 0;
            if !self.at(index).netlink.is_some_and(listens) || self.deliver(index, length, sender, from, fill) {
                continue;
            }
            self.lose_message(index);
        }
    }

    /// A message for this socket did not fit.
    fn lose_message(&mut self, index: usize) {
        let socket = self.at(index);
        if let Some(netlink) = &mut socket.netlink {
            netlink.overrun = true;
        }
        socket.note();
    }

    /// Send from a netlink socket to a group, one socket, or both.
    fn send_netlink(
        &mut self, index: usize, to: Address, total: u64, sender: Sender, process: u32,
        fill: &impl Fn(&mut Queue, u32),
    ) -> Result<u32, i64> {
        if total > u64::from(CAPACITY - HEADER) {
            return Err(EMSGSIZE);
        }
        let length = total as u32;
        let protocol = self.at(index).netlink.ok_or(EINVAL)?.protocol;
        let own = |sockets: &mut Self| sockets.at(index).netlink.map_or(Address::NONE, |netlink| netlink.own);
        if own(self).port == 0 {
            let groups = own(self).groups;
            self.bind_netlink(index, Address { port: 0, groups }, process)?;
        }
        // Like Linux, use only the first of the groups.
        let from = Address { port: own(self).port, groups: to.groups & to.groups.wrapping_neg() };
        let network = self.at(index).network;
        if from.groups != 0 {
            self.tell_group(protocol, Some(index), |other| other == network, length, sender, from, fill);
        }
        // The kernel takes messages too, but `ask` has those that it knows.
        if to.port != 0 {
            let target = self.find_netlink(protocol, network, to.port).ok_or(ECONNREFUSED)?;
            if !self.deliver(target, length, sender, from, fill) {
                return Err(EAGAIN);
            }
        }
        Ok(length)
    }

    /// Report an error once.
    fn take_error(&mut self, index: usize) -> Result<(), i64> {
        let socket = self.at(index);
        match &mut socket.internet {
            Some(internet) if internet.error != 0 => {
                let error = core::mem::take(&mut internet.error);
                socket.note();
                Err(error)
            }
            _ => Ok(()),
        }
    }

    /// Give a UDP socket its port. Port zero takes a free one that others can
    /// hardly guess, so that nobody else can answer for a name server.
    fn bind_internet(&mut self, index: usize, wanted: Address, random: u32) -> Result<(), i64> {
        const FIRST: u32 = 32768;
        const COUNT: u32 = 28232;
        let network = self.at(index).network;
        let sharing = self.at(index).sharing();
        // The turns of those that have this port too.
        let others = |port: u32| {
            self.list.iter().filter(move |socket| socket.used && socket.network == network).filter_map(move |socket| {
                let Internet { own, turn, .. } = socket.internet?;
                let is_same = own.port == port && (own.groups == 0 || wanted.groups == 0 || own.groups == wanted.groups);
                is_same.then_some((socket.sharing(), turn))
            })
        };
        let is_free = |port: u32| others(port).next().is_none();
        let allows = |(other, _): (Sharing, u32)| other.shares_port(sharing) || other.shares_address(sharing);
        let port = if wanted.port != 0 {
            Some(wanted.port).filter(|&port| others(port).all(allows))
        } else {
            (0..COUNT).map(|step| FIRST + (random % COUNT + step) % COUNT).find(|&port| is_free(port))
        };
        let own = Address { port: port.ok_or(EADDRINUSE)?, ..wanted };
        let turn = others(own.port).map(|(_, turn)| turn + 1).max().unwrap_or(0);
        let internet = self.at(index).internet.as_mut().ok_or(EINVAL)?;
        if internet.own.port != 0 {
            return Err(EINVAL);
        }
        (internet.own, internet.turn) = (own, turn);
        Ok(())
    }

    /// Whether a UDP socket talks to one end, from another. Only the first
    /// network has anyone to talk to.
    fn talks(&self, index: usize, from: Address, to: Address, everyone: bool) -> bool {
        let Some(Socket { used: true, internet: Some(internet), network: Network::FIRST, .. }) = self.list.get(index) else {
            return false;
        };
        let is_for_it = internet.own.port == to.port
            && (internet.own.groups == 0 || everyone || internet.own.groups == to.groups);
        is_for_it && (internet.to == Address::NONE || internet.to == from)
    }

    /// Which socket gets a datagram for one end: rather one that talks to this sender only,
    /// then one that has taken just this address.
    fn receiver(&self, from: Address, to: Address) -> Option<usize> {
        let rank = |index: usize| {
            let socket = self.list.get(index).filter(|_| self.talks(index, from, to, false))?;
            let Internet { own, to: only, turn, .. } = socket.internet?;
            Some(((only != Address::NONE, own.groups != 0), turn, socket.sharing().port.is_some()))
        };
        let (index, best, is_shared) = (0..SOCKETS)
            .filter_map(|index| rank(index).map(|(rank, turn, is_shared)| (index, (rank, turn), is_shared)))
            .max_by_key(|&(_, best, _)| best)?;
        if !is_shared {
            return Some(index);
        }
        // They share the work, but each sender always reaches the same one.
        let all = || (0..SOCKETS).filter(|&index| {
            rank(index).is_some_and(|(rank, _, is_shared)| is_shared && rank == best.0)
        });
        all().nth(choose(End { address: from.groups, port: from.port as u16 }, all().count()))
    }

    /// Put a datagram into the queues that want it. Like Linux, drop it where it
    /// does not fit. False if nobody wants it.
    fn deliver_datagram(
        &mut self, from: Address, to: Address, everyone: bool, length: u32, fill: &impl Fn(&mut Queue, u32),
    ) -> bool {
        if !everyone {
            let Some(index) = self.receiver(from, to) else { return false };
            self.put_datagram(index, from, length, fill);
            return true;
        }
        let mut any = false;
        for index in 0..SOCKETS {
            if self.talks(index, from, to, true) {
                any = true;
                self.put_datagram(index, from, length, fill);
            }
        }
        any
    }

    fn has_member(&self, group: u32, interface: u32) -> bool {
        self.memberships.iter().any(|other| other.member != 0 && (other.group, other.interface) == (group, interface))
    }

    fn join_group(&mut self, index: usize, group: u32, interface: u32) -> Result<(), i64> {
        let new = Membership { member: index + 1, group, interface };
        if self.memberships.iter().any(|&other| other == new) {
            return Err(EADDRINUSE);
        }
        *self.memberships.iter_mut().find(|place| place.member == 0).ok_or(ENOBUFS)? = new;
        if interface == route::CARD_INDEX {
            network::change_group(group, true);
        }
        Ok(())
    }

    /// Leave the wanted ones of its groups. False if there are none.
    fn leave_groups(&mut self, index: usize, is_wanted: impl Fn(Membership) -> bool) -> bool {
        let mut any = false;
        for place in 0..groups::MOST {
            let Some(place) = self.memberships.get_mut(place) else { break };
            let old = *place;
            if old.member != index + 1 || !is_wanted(old) {
                continue;
            }
            *place = Membership::FREE;
            any = true;
            if old.interface == route::CARD_INDEX && !self.has_member(old.group, old.interface) {
                network::change_group(old.group, false);
            }
        }
        any
    }

    /// Put a datagram for a group into all queues that want it, if this computer belongs
    /// to the group there. False if nobody wants it.
    fn deliver_to_group(
        &mut self, from: Address, to: Address, interface: u32, length: u32, fill: &impl Fn(&mut Queue, u32),
    ) -> bool {
        if !self.has_member(to.groups, interface) {
            return false;
        }
        let mut any = false;
        for index in 0..SOCKETS {
            let own = Membership { member: index + 1, group: to.groups, interface };
            // Like Linux, give it to others too unless they have turned that off.
            if self.talks(index, from, to, false)
                && (self.at(index).options.get(Transport::Udp, options::IP, GROUP_ALL) == Some(1)
                    || self.memberships.iter().any(|&other| other == own))
            {
                any = true;
                self.put_datagram(index, from, length, fill);
            }
        }
        any
    }

    fn put_datagram(&mut self, index: usize, from: Address, length: u32, fill: &impl Fn(&mut Queue, u32)) {
        let socket = self.at(index);
        if socket.ended_in || length > socket.queue.room() || socket.queue.used + HEADER > CAPACITY
            || !socket.queue.add_pages()
        {
            return;
        }
        socket.queue.put_header(Record { left: length, batch: 0, sender: [0; 3], from });
        fill(&mut socket.queue, length);
        socket.note();
    }

    /// Tell the socket that sent from `to` that nobody receives at `from`.
    fn refuse(&mut self, from: Address, to: Address) -> bool {
        let is_sender = |&index: &usize| {
            self.talks(index, from, to, false)
                && self.list.get(index).and_then(|socket| socket.internet).is_some_and(|own| own.to == from)
        };
        let Some(index) = (0..SOCKETS).find(is_sender) else { return false };
        let socket = self.at(index);
        if let Some(internet) = &mut socket.internet {
            internet.error = ECONNREFUSED;
        }
        socket.note();
        true
    }

    fn new_batch(&mut self, states: &[u32]) -> Option<u32> {
        let free = self.batches.iter().skip(self.first_free).position(|batch| !batch.used);
        let index = free.map_or(BATCHES, |later| self.first_free + later);
        self.first_free = index;
        let batch = self.batches.get_mut(index)?;
        *batch = Batch { used: true, count: states.len(), ..Batch::FREE };
        batch.states.get_mut(..states.len())?.copy_from_slice(states);
        Some(index as u32 + 1)
    }

    /// Take the files of a batch.
    fn open_batch(&mut self, batch: u32) -> Batch {
        let Some(index) = (batch as usize).checked_sub(1) else { return Batch::FREE };
        self.first_free = self.first_free.min(index);
        self.batches.get_mut(index).map_or(Batch::FREE, |batch| core::mem::replace(batch, Batch::FREE))
    }

    fn lose(&mut self, batch: u32) {
        if let Some(batch) = (batch as usize).checked_sub(1).and_then(|index| self.batches.get_mut(index)) {
            self.lost += usize::from(batch.used && !batch.lost);
            batch.lost = true;
        }
    }

    fn lost_batch(&mut self) -> Option<Batch> {
        if self.lost == 0 {
            return None;
        }
        self.lost -= 1;
        let index = self.batches.iter().position(|batch| batch.used && batch.lost)?;
        Some(self.open_batch(index as u32 + 1))
    }
}

/// A page of memory, or zero.
fn new_page() -> u64 {
    #[cfg(target_os = "none")]
    return crate::mm::user_memory::kernel::zero_frame();
    #[cfg(not(target_os = "none"))]
    return std::boxed::Box::into_raw(std::boxed::Box::new([0u64; PAGE as usize / 8])) as u64;
}

fn free_page(page: u64) {
    #[cfg(target_os = "none")]
    crate::mm::user_memory::kernel::free_frame(page);
    #[cfg(not(target_os = "none"))]
    // SAFETY: `new_page` made it.
    drop(unsafe { std::boxed::Box::from_raw(page as *mut [u64; PAGE as usize / 8]) });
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

/// The number of a socket, as `fd_table::object_number` tells it.
fn number(index: usize) -> u32 {
    index as u32 + 1
}

pub(super) mod lists;
mod options;

const NETLINK_ROUTE: u32 = 0;
const NETLINK_KOBJECT_UEVENT: u32 = 15;

/// Send a message of the kernel about a device to everyone who listens.
pub(super) fn announce(message: &[u8]) {
    const KERNEL: Address = Address { port: 0, groups: 1 };
    // Those of an ordinary user hear nothing about devices.
    let reaches = |network: Network| network.users == 0;
    let length = message.len() as u32;
    sockets().tell_group(NETLINK_KOBJECT_UEVENT, None, reaches, length, [0; 3], KERNEL, &|queue, length| {
        queue.put(message.as_ptr(), length);
    });
}

/// Tell everyone who listens when the card has a new address. True if it has.
#[cfg(target_os = "none")]
pub(super) fn tell_about_network() -> bool {
    static mut BEFORE: Option<route::Card> = None;
    let now = route::card();
    // SAFETY: only this function uses it, and it does not run twice at once.
    let before = unsafe { &mut *address!(BEFORE, *mut Option<route::Card>) };
    if *before == now {
        return false;
    }
    if let (Some(before), Some(now)) = (core::mem::replace(before, now), now) {
        route::news(before, now, |groups, message| {
            let from = Address { port: 0, groups };
            let reaches = |network| network == Network::FIRST;
            sockets().tell_group(NETLINK_ROUTE, None, reaches, message.len() as u32, [0; 3], from, &|queue, length| {
                queue.put(message.as_ptr(), length);
            });
        });
    }
    true
}

/// Take in what the network has for a program. False if nobody wants it.
#[cfg(target_os = "none")]
pub(super) fn arrive(from: End, to: End, arrival: Arrival<'_>) -> bool {
    let everyone = network::lease().is_none_or(|lease| lease.address != to.address);
    let [from, to] = [from, to].map(|end| Address { port: end.port.into(), groups: end.address });
    match arrival {
        Arrival::Datagram(data) if is_group(to.groups) => {
            sockets().deliver_to_group(from, to, route::CARD_INDEX, data.len() as u32, &|queue, length| {
                queue.put(data.as_ptr(), length);
            })
        }
        Arrival::Datagram(data) => {
            sockets().deliver_datagram(from, to, everyone, data.len() as u32, &|queue, length| {
                queue.put(data.as_ptr(), length);
            })
        }
        Arrival::Refused => sockets().refuse(from, to),
        // The connections get these.
        Arrival::Segment(..) => false,
    }
}

/// What `poll` reports, of the asked events and the ones that are always told.
pub(super) fn ready(state: u32, events: u16) -> u16 {
    const ALWAYS: u16 = 0x018;
    let index = fd_table::object_index(state);
    let ready = match sockets().at(index).tcp {
        Some(connection) => network::tcp(|table, _, _| table.readiness(connection)),
        None => sockets().readiness(index),
    };
    ready & (events | ALWAYS)
}

/// How many bytes can be read (`FIONREAD`).
pub(super) fn waiting(state: u32) -> Result<u32, i64> {
    let socket = sockets().at(fd_table::object_index(state));
    match socket.tcp {
        Some(connection) => network::tcp(|table, _, _| table.waiting(connection)).ok_or(EINVAL),
        None if socket.listening => Err(EINVAL),
        None => Ok(socket.queue.waiting(socket.kind == STREAM)),
    }
}

pub(super) fn activity(state: u32) -> u32 {
    let socket = sockets().at(fd_table::object_index(state));
    match socket.tcp {
        Some(connection) => network::tcp(|table, _, _| table.changes(connection)),
        None => socket.changes,
    }
}

/// `SO_RCVTIMEO` and `SO_SNDTIMEO`: which limit an option is about. The later numbers
/// are the same for 64-bit programs.
fn limit_of_option(option: u32) -> Option<usize> {
    match option {
        20 | 66 => Some(0),
        21 | 67 => Some(1),
        _ => None,
    }
}

/// A time limit in microseconds from seconds and microseconds. One below zero is over
/// at once.
fn time_limit([seconds, rest]: [i64; 2]) -> Result<u64, i64> {
    const EDOM: i64 = -33;
    const MILLION: u64 = 1_000_000;
    let rest = u64::try_from(rest).ok().filter(|&rest| rest < MILLION).ok_or(EDOM)?;
    let Ok(seconds) = u64::try_from(seconds) else { return Ok(OVER_AT_ONCE) };
    Ok(seconds.checked_mul(MILLION).and_then(|limit| limit.checked_add(rest)).unwrap_or(0))
}

const OVER_AT_ONCE: u64 = u64::MAX;

/// The limit in nanoseconds.
fn nanoseconds(limit: u64) -> Option<u64> {
    match limit {
        0 => None,
        OVER_AT_ONCE => Some(0),
        limit => limit.checked_mul(1000),
    }
}

/// How long a write to this open file may wait for room.
#[cfg(target_os = "none")]
pub(super) fn time_to_send(state: u32) -> Option<u64> {
    if state & fd_table::FD_SOCKET == 0 {
        return None;
    }
    nanoseconds(sockets().at(fd_table::object_index(state)).time_limits[1])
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
        if let Some(connection) = socket.tcp {
            let at_once = socket.ends_at_once;
            network::tcp(|table, now, wires| table.leave(connection, now, at_once, wires));
        }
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
mod calls {
    use super::*;
    use super::super::{credentials, nr, plan_query::{kernel_user_range_readable, kernel_user_range_writable}, pipe_io, writev, IrqFrame};
    use crate::namespaces::{self, Kind};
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
    const SOL_SOCKET: u32 = options::SOCKET;
    const SOL_IP: u32 = options::IP;
    /// `IP_MULTICAST_IF`, `IP_ADD_MEMBERSHIP` and `IP_DROP_MEMBERSHIP`.
    const GROUP_WAY: u32 = 32;
    const JOIN_GROUP: u32 = 35;
    const LEAVE_GROUP: u32 = 36;
    const SCM_RIGHTS: u32 = 1;
    const SCM_CREDENTIALS: u32 = 2;
    const AF_NETLINK: u16 = 16;
    const NETLINK_ADDRESS: u64 = 12;
    const AF_INET: u16 = 2;
    const INTERNET_ADDRESS: u64 = 16;
    const PROTOCOL_TCP: u32 = options::TCP;
    const PROTOCOL_UDP: u32 = 17;
    const ENETUNREACH: i64 = -101;
    const LOOPBACK: u32 = 0x7F00_0001;
    const CAP_NET_ADMIN: u32 = 12;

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
        let [user, group] = credentials::effective();
        #[cfg(target_os = "none")]
        let process = crate::process::kernel::current_pid();
        #[cfg(not(target_os = "none"))]
        let process = 1;
        [process, user, group]
    }

    /// The same with the numbers that the program has for them.
    fn shown([process, user, group]: Sender) -> Sender {
        [crate::syscall::task_identity::shown(process), namespaces::shown(Kind::User, user), namespaces::shown(Kind::Group, group)]
    }

    /// A new socket of the program.
    fn new_socket(kind: u8) -> Result<usize, i64> {
        let index = sockets().create(kind, caller())?;
        sockets().at(index).network = namespaces::own().network;
        Ok(index)
    }

    /// Whether the program has a right over the network of a socket.
    fn rules(index: usize, capability: u32) -> bool {
        namespaces::has(&credentials::caller(), sockets().at(index).network.users, capability)
    }

    /// Whether the socket is in a network that leads nowhere.
    fn is_alone(index: usize) -> bool {
        sockets().at(index).network != Network::FIRST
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
        let index = new_socket(kind)?;
        Ok(open(fd, index, flags))
    }

    pub(crate) fn create_netlink(flags: u32, protocol: u32) -> Result<i64, i64> {
        const EPROTONOSUPPORT: i64 = -93;
        const ESOCKTNOSUPPORT: i64 = -94;
        let raw = match flags & 0xf {
            3 => true,
            2 => false,
            _ => return Err(ESOCKTNOSUPPORT),
        };
        if !matches!(protocol, NETLINK_ROUTE | NETLINK_KOBJECT_UEVENT) {
            return Err(EPROTONOSUPPORT);
        }
        let fd = free_descriptor(0)?;
        let index = new_socket(DATAGRAM)?;
        sockets().at(index).netlink = Some(Netlink {
            protocol, own: Address::NONE, to: Address::NONE, raw, overrun: false, filter: 0, steps: 0,
        });
        Ok(open(fd, index, flags))
    }

    pub(crate) fn create_internet(flags: u32, protocol: u32) -> Result<i64, i64> {
        const EPROTONOSUPPORT: i64 = -93;
        const ESOCKTNOSUPPORT: i64 = -94;
        let (kind, own_protocol) = match flags & 0xf {
            1 => (STREAM, PROTOCOL_TCP),
            2 => (DATAGRAM, PROTOCOL_UDP),
            _ => return Err(ESOCKTNOSUPPORT),
        };
        if protocol != 0 && protocol != own_protocol {
            return Err(EPROTONOSUPPORT);
        }
        let fd = free_descriptor(0)?;
        let index = new_socket(kind)?;
        if kind == DATAGRAM {
            sockets().at(index).internet = Some(Internet::NEW);
        } else {
            let number = sockets().at(index).network.number;
            match network::tcp(|table, _, _| table.create(number)) {
                Ok(connection) => sockets().at(index).tcp = Some(connection),
                Err(error) => {
                    sockets().end(index);
                    return Err(error);
                }
            }
        }
        Ok(open(fd, index, flags))
    }

    fn end_of(address: Address) -> End {
        End { address: address.groups, port: address.port as u16 }
    }

    fn address_of(end: End) -> Address {
        Address { port: end.port.into(), groups: end.address }
    }

    /// Whether this computer has the address and the program may use the port.
    fn check_own(index: usize, own: Address) -> Result<(), i64> {
        const EACCES: i64 = -13;
        const EADDRNOTAVAIL: i64 = -99;
        const CAP_NET_BIND_SERVICE: u32 = 10;
        if own.groups != 0 && (!is_local(own.groups) || is_alone(index) && own.groups >> 24 != 127) {
            return Err(EADDRNOTAVAIL);
        }
        if (1..1024).contains(&own.port) && !rules(index, CAP_NET_BIND_SERVICE) { Err(EACCES) } else { Ok(()) }
    }

    /// The calls about a TCP socket.
    fn tcp_call(index: usize, connection: usize, frame: &IrqFrame) -> Result<i64, i64> {
        let (address, length) = (frame.rsi, frame.rdx);
        match frame.rax {
            nr::BIND => {
                let own = read_internet(address, length)?;
                check_own(index, own)?;
                let random = random();
                network::tcp(|table, _, _| table.bind(connection, end_of(own), random))?;
            }
            nr::LISTEN => {
                let (most, random) = (address as i32 as u32 as usize, random());
                network::tcp(|table, _, _| table.listen(connection, most, random))?;
            }
            nr::CONNECT => {
                let mut to = read_internet(address, length)?;
                if to.groups == 0 {
                    to.groups = LOOPBACK;
                }
                if is_alone(index) || is_for_everyone(to.groups) || !is_local(to.groups) && own_address() == 0 {
                    return Err(ENETUNREACH);
                }
                let own = address_towards(Address::NONE, to).groups;
                let random = u64::from(random()) << 32 | u64::from(random());
                let nonblocking = sockets().at(index).nonblocking;
                let connect = || network::tcp(|table, _, _| table.connect(connection, own, end_of(to), random, nonblocking));
                let mut result = connect();
                // This computer has answered itself already, and nothing would wake
                // the program for that.
                if result == Err(EAGAIN) && is_local(to.groups) {
                    result = connect();
                }
                if let Err(error) = result {
                    return Err(wait_to_connect(frame.rdi, error, EINPROGRESS));
                }
            }
            nr::SHUTDOWN => match address as u32 {
                how @ 0..=2 => network::tcp(|table, _, _| table.shut_down(connection, how != 1, how != 0))?,
                _ => return Err(EINVAL),
            },
            nr::GETSOCKNAME => {
                write_internet(address_of(network::tcp(|table, _, _| table.own(connection))), address, length)?;
            }
            nr::GETPEERNAME => {
                let other = network::tcp(|table, _, _| table.other(connection)).ok_or(ENOTCONN)?;
                write_internet(address_of(other), address, length)?;
            }
            _ => return Err(EOPNOTSUPP),
        }
        Ok(0)
    }

    fn accept_tcp(listener: usize, connection: usize, frame: &IrqFrame, flags: u32) -> Result<i64, i64> {
        let fd = free_descriptor(0)?;
        let index = sockets().create(STREAM, caller())?;
        let new = match network::tcp(|table, _, _| table.accept(connection)) {
            Ok(new) => new,
            Err(error) => {
                sockets().end(index);
                return Err(finish_reading(frame.rdi, 0, error));
            }
        };
        sockets().at(index).tcp = Some(new);
        sockets().at(index).network = sockets().at(listener).network;
        sockets().at(index).time_limits = sockets().at(listener).time_limits;
        sockets().at(index).options = sockets().at(listener).options;
        open(fd, index, flags);
        let other = network::tcp(|table, _, _| table.other(new)).map_or(Address::NONE, address_of);
        if let Err(error) = write_internet(other, frame.rsi, frame.rdx) {
            fd_table::kernel_user_fd_release_impl(fd);
            return Err(error);
        }
        Ok(fd as i64)
    }

    /// The address that the network gave this computer, or zero.
    fn own_address() -> u32 {
        network::lease().map_or(0, |lease| lease.address)
    }

    fn is_for_everyone(address: u32) -> bool {
        network::is_for_everyone(address)
    }

    fn random() -> u32 {
        #[cfg(target_os = "none")]
        return super::super::getrandom::kernel_word() as u32;
        #[cfg(not(target_os = "none"))]
        0
    }

    fn is_local(address: u32) -> bool {
        address >> 24 == 127 || address != 0 && address == own_address()
    }

    /// The address that others see when this computer sends to `target`.
    fn address_towards(own: Address, target: Address) -> Address {
        let groups = match own.groups {
            0 if target.groups >> 24 == 127 => LOOPBACK,
            0 => own_address(),
            bound => bound,
        };
        Address { groups, ..own }
    }

    fn read_internet(address: u64, length: u64) -> Result<Address, i64> {
        const EAFNOSUPPORT: i64 = -97;
        if u64::from(length as u32) < INTERNET_ADDRESS {
            return Err(EINVAL);
        }
        readable(address, INTERNET_ADDRESS)?;
        let [a, b, port @ ..] = load::<[u8; 4]>(address)?;
        if u16::from_le_bytes([a, b]) != AF_INET {
            return Err(EAFNOSUPPORT);
        }
        Ok(Address { port: u16::from_be_bytes(port).into(), groups: u32::from_be(load(address + 4)?) })
    }

    fn write_internet(end: Address, address: u64, length_address: u64) -> Result<(), i64> {
        if address == 0 {
            return Ok(());
        }
        let [family, port] = [AF_INET.to_le_bytes(), (end.port as u16).to_be_bytes()];
        let mut record = [0u8; INTERNET_ADDRESS as usize];
        let parts = family.into_iter().chain(port).chain(end.groups.to_be_bytes());
        for (slot, byte) in record.iter_mut().zip(parts) {
            *slot = byte;
        }
        write_record(&record, address, length_address)
    }

    /// Give a UDP socket a port if it has none.
    fn need_port(index: usize) -> Result<Internet, i64> {
        let internet = sockets().at(index).internet.ok_or(EINVAL)?;
        if internet.own.port == 0 {
            sockets().bind_internet(index, internet.own, random())?;
        }
        sockets().at(index).internet.ok_or(EINVAL)
    }

    fn send_datagram(index: usize, to: Option<Address>, buffers: Buffers) -> Result<u32, i64> {
        const EDESTADDRREQ: i64 = -89;
        sockets().take_error(index)?;
        let mut internet = need_port(index)?;
        // Nobody can answer to these, so the usual address is used.
        if is_group(internet.own.groups) || is_for_everyone(internet.own.groups) {
            internet.own.groups = 0;
        }
        let to = to.or(Some(internet.to).filter(|&to| to != Address::NONE)).ok_or(EDESTADDRREQ)?;
        // Linux takes address zero for this computer.
        let to = if to.groups == 0 { Address { groups: LOOPBACK, ..to } } else { to };
        if to.port == 0 {
            return Err(EINVAL);
        }
        if sockets().at(index).ended_out {
            return Err(EPIPE);
        }
        if is_alone(index) {
            return Err(ENETUNREACH);
        }
        let everyone = is_for_everyone(to.groups);
        if everyone && !internet.broadcast {
            const EACCES: i64 = -13;
            return Err(EACCES);
        }
        if buffers.total > u64::from(CAPACITY - HEADER) {
            return Err(EMSGSIZE);
        }
        let length = buffers.total as u32;
        if is_local(to.groups) {
            let from = address_towards(internet.own, to);
            let wanted = sockets().deliver_datagram(from, to, false, length, &|queue, length| {
                let mut buffers = buffers;
                buffers.advance(length, |base, part| queue.put(base as *const u8, part));
            });
            if !wanted {
                sockets().refuse(to, from);
            }
            return Ok(length);
        }
        if is_group(to.groups) {
            return send_to_group(index, internet, to, buffers, length);
        }
        send_away(internet.own, to, LIFE, buffers, length)
    }

    fn send_to_group(index: usize, internet: Internet, to: Address, buffers: Buffers, length: u32) -> Result<u32, i64> {
        let options = sockets().at(index).options;
        let option = |option| options.get(Transport::Udp, SOL_IP, option).unwrap_or(1);
        let interface = match internet.way {
            0 if internet.own.groups >> 24 == 127 => route::LOOPBACK_INDEX,
            0 => route::CARD_INDEX,
            way => way,
        };
        let is_inside = interface == route::LOOPBACK_INDEX;
        let from = match internet.own.groups {
            0 if is_inside => LOOPBACK,
            0 => own_address(),
            own => own,
        };
        if from == 0 {
            return Err(ENETUNREACH);
        }
        if option(options::GROUP_LOOP) != 0 {
            let from = Address { groups: from, ..internet.own };
            sockets().deliver_to_group(from, to, interface, length, &|queue, length| {
                let mut buffers = buffers;
                buffers.advance(length, |base, part| queue.put(base as *const u8, part));
            });
        }
        let life = option(options::GROUP_LIFE) as u8;
        if is_inside || life == 0 {
            return Ok(length);
        }
        send_away(Address { groups: from, ..internet.own }, to, life, buffers, length)
    }

    /// The interface that a program names by its number or address. Without either, groups
    /// are reached through the card.
    fn interface_of(address: u32, number: u32) -> Option<u32> {
        let has_address = own_address() != 0;
        match (number, address) {
            (route::LOOPBACK_INDEX, _) => Some(number),
            (route::CARD_INDEX, _) => Some(number).filter(|_| has_address),
            (0, 0) => Some(route::CARD_INDEX).filter(|_| has_address),
            (0, _) if address >> 24 == 127 => Some(route::LOOPBACK_INDEX),
            (0, _) => Some(route::CARD_INDEX).filter(|_| is_local(address)),
            _ => None,
        }
    }

    /// The options about groups that name an interface.
    fn set_group(index: usize, option: u32, address: u64, length: u32) -> Result<i64, i64> {
        const EADDRNOTAVAIL: i64 = -99;
        const ENODEV: i64 = -19;
        let word = |place: u32| {
            if length < (place + 1) * 4 { Ok(0) } else { load::<u32>(address + u64::from(place) * 4) }
        };
        if is_alone(index) {
            return Err(ENODEV);
        }
        if option == GROUP_WAY {
            // An address alone, or with a group before it that means nothing.
            let (own, number) = match length {
                0..4 => return Err(EINVAL),
                4..8 => (word(0)?, 0),
                _ => (word(1)?, word(2)?),
            };
            let own = u32::from_be(own);
            let way = if (own, number) == (0, 0) { 0 } else { interface_of(own, number).ok_or(EADDRNOTAVAIL)? };
            if let Some(internet) = &mut sockets().at(index).internet {
                internet.way = way;
            }
            return Ok(0);
        }
        if length < 8 {
            return Err(EINVAL);
        }
        let (group, own, number) = (u32::from_be(word(0)?), u32::from_be(word(1)?), word(2)?);
        if !is_group(group) {
            return Err(EINVAL);
        }
        if option == JOIN_GROUP {
            sockets().join_group(index, group, interface_of(own, number).ok_or(ENODEV)?)?;
            return Ok(0);
        }
        let wanted = if (own, number) == (0, 0) { None } else { Some(interface_of(own, number).ok_or(EADDRNOTAVAIL)?) };
        let is_wanted = |old: Membership| old.group == group && wanted.is_none_or(|wanted| wanted == old.interface);
        if sockets().leave_groups(index, is_wanted) { Ok(0) } else { Err(EADDRNOTAVAIL) }
    }

    fn send_away(own: Address, to: Address, life: u8, mut buffers: Buffers, length: u32) -> Result<u32, i64> {
        // Only the address of the network leads out.
        if own.groups != 0 && own.groups != own_address() {
            return Err(EINVAL);
        }
        network::send(own.port as u16, end_of(to), life, length as usize, |data| {
            let mut place = data.as_mut_ptr();
            buffers.advance(length, |base, part| {
                // SAFETY: the program's memory was checked, and all parts
                // together are as long as `data`.
                unsafe {
                    core::ptr::copy_nonoverlapping(base as *const u8, place, part as usize);
                    place = place.add(part as usize);
                }
            });
        })?;
        Ok(length)
    }

    /// The calls about the addresses of a UDP socket.
    fn internet_call(index: usize, internet: Internet, frame: &IrqFrame) -> Result<i64, i64> {
        const EACCES: i64 = -13;
        let (address, length) = (frame.rsi, frame.rdx);
        match frame.rax {
            nr::BIND => {
                let own = read_internet(address, length)?;
                check_own(index, if is_for_everyone(own.groups) || is_group(own.groups) { Address { groups: 0, ..own } } else { own })?;
                sockets().bind_internet(index, own, random())?;
            }
            nr::CONNECT => {
                readable(address, 2)?;
                let to = if length >= 2 && load::<u16>(address)? == 0 {
                    Address::NONE
                } else {
                    let to = read_internet(address, length)?;
                    if to.groups == 0 { Address { groups: LOOPBACK, ..to } } else { to }
                };
                if to != Address::NONE && is_alone(index) {
                    return Err(ENETUNREACH);
                }
                if is_for_everyone(to.groups) && !internet.broadcast {
                    return Err(EACCES);
                }
                if to != Address::NONE && !is_local(to.groups) && own_address() == 0 {
                    return Err(ENETUNREACH);
                }
                need_port(index)?;
                let socket = sockets().at(index);
                socket.connected = to != Address::NONE;
                if let Some(internet) = &mut socket.internet {
                    (internet.to, internet.error) = (to, 0);
                }
            }
            nr::GETSOCKNAME => {
                let own = if internet.to == Address::NONE {
                    internet.own
                } else {
                    address_towards(internet.own, internet.to)
                };
                write_internet(own, address, length)?;
            }
            nr::GETPEERNAME if internet.to == Address::NONE => return Err(ENOTCONN),
            nr::GETPEERNAME => write_internet(internet.to, address, length)?,
            nr::SHUTDOWN if address as u32 <= 2 => {
                sockets().shut_down(index, address as u32 != 1, address as u32 != 0)?;
            }
            nr::SHUTDOWN => return Err(EINVAL),
            _ => return Err(EOPNOTSUPP),
        }
        Ok(0)
    }

    /// Say who sent something, in the way of the socket's family.
    fn write_sender(index: usize, from: Address, address: u64, length_address: u64) -> Result<(), i64> {
        let socket = sockets().at(index);
        if socket.internet.is_some() {
            write_internet(from, address, length_address)
        } else if socket.netlink.is_some() {
            write_address(from, address, length_address)
        } else if address != 0 {
            store(length_address, 0u32)
        } else {
            Ok(())
        }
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

    fn read_address(address: u64, length: u64) -> Result<Address, i64> {
        if u64::from(length as u32) < NETLINK_ADDRESS {
            return Err(EINVAL);
        }
        let [family, port, groups] = load::<[u32; 3]>(address)?;
        if family as u16 != AF_NETLINK {
            return Err(EINVAL);
        }
        Ok(Address { port, groups })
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
        let mut record = [0u8; PATH + 2];
        for (slot, byte) in record.iter_mut().zip([1, 0].iter().chain(name.bytes())) {
            *slot = *byte;
        }
        write_record(record.get(..name.length + 2).unwrap_or(&record), address, length_address)
    }

    fn write_record(record: &[u8], address: u64, length_address: u64) -> Result<(), i64> {
        let room = u32::try_from(load::<i32>(length_address)?).map_err(|_| EINVAL)? as usize;
        let stored = record.len().min(room);
        if stored != 0 {
            writable(address, stored as u64)?;
        }
        for (offset, byte) in record.iter().take(stored).enumerate() {
            store(address + offset as u64, *byte)?;
        }
        store(length_address, record.len() as u32)
    }

    fn write_address(from: Address, address: u64, length_address: u64) -> Result<(), i64> {
        if address == 0 {
            return Ok(());
        }
        let mut record = [0u8; NETLINK_ADDRESS as usize];
        let words = [u32::from(AF_NETLINK), from.port, from.groups];
        for (slot, byte) in record.iter_mut().zip(words.iter().flat_map(|word| word.to_le_bytes())) {
            *slot = byte;
        }
        write_record(&record, address, length_address)
    }

    /// The memory of the program that a message is copied from or to.
    #[derive(Clone, Copy)]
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
            // SAFETY: just checked.
            let list = unsafe { writev::own_copy(list, count) };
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

    /// Who a program says it is. Only some rights allow to name others.
    fn named_sender([process, ..]: Sender, [named, user, group]: Sender) -> Result<Sender, i64> {
        const CAP_SETGID: u32 = 6;
        const CAP_SETUID: u32 = 7;
        let named = crate::syscall::task_identity::known(named);
        let user = namespaces::outside(Kind::User, user).ok_or(EINVAL)?;
        let group = namespaces::outside(Kind::Group, group).ok_or(EINVAL)?;
        let may = |capability: u32| credentials::own_effective_capabilities() & 1 << capability != 0;
        let is_whole = credentials::current_effective_capabilities() & 1 << namespaces::CAP_SYS_ADMIN != 0;
        let [users @ .., _, _, _] = credentials::ids();
        let [_, _, _, groups @ ..] = credentials::ids();
        if (named == process || is_whole) && (users.contains(&user) || may(CAP_SETUID))
            && (groups.contains(&group) || may(CAP_SETGID))
        {
            Ok([named, user, group])
        } else {
            Err(EPERM)
        }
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
                    extra.sender = named_sender(own, load(data)?)?;
                }
                (SOL_SOCKET, _) => return Err(EINVAL),
                _ => {}
            }
            offset += size.next_multiple_of(8);
        }
        Ok(extra)
    }

    /// Send what the call has not sent before. Returns how much of how much was
    /// sent now.
    fn send_rest(
        index: usize, address: u64, address_length: u64, mut buffers: Buffers, extra: &mut Extra,
    ) -> Result<(u32, u64), i64> {
        let before = fd_table::written_before().min(buffers.total);
        if before != 0 {
            buffers.advance(before as u32, |_, _| {});
            buffers.total -= before;
            // These went with the first bytes.
            extra.count = 0;
        }
        let wanted = buffers.total;
        Ok((send(index, address, address_length, buffers, extra)?, wanted))
    }

    /// Finish a call after `send_rest`: wait for room if the socket and `flags`
    /// allow it, and tell the program when nobody can receive.
    fn finish_send(frame: &mut IrqFrame, flags: u32, result: Result<(u32, u64), i64>) -> u32 {
        let before = fd_table::written_before();
        let (result, wanted) = result.map_or_else(|error| (error, 0), |(sent, wanted)| (i64::from(sent), wanted));
        if result == EPIPE && before == 0 && flags & MSG_NOSIGNAL == 0 {
            if let pipe_io::PipeDisposition::Exit(status) = pipe_io::broken_pipe() {
                frame.rdi = status;
                return super::super::dispatch::EXIT;
            }
        }
        let may_wait = flags & MSG_DONTWAIT == 0;
        frame.rax = fd_table::finish_write(frame.rdi, before, wanted, result, may_wait) as u64;
        COMPLETED
    }

    /// `finish` for a call that can go on once there is something to read or accept.
    fn finish_reading(fd: u64, flags: u32, result: i64) -> i64 {
        super::super::poll::await_file(fd, super::super::poll::POLLIN);
        if flags & MSG_DONTWAIT != 0 { result } else { wait(fd, 0, result) }
    }

    /// Wait if the socket allows it, but no longer than this limit of it.
    fn wait(fd: u64, limit: usize, result: i64) -> i64 {
        let limit = socket_of(fd).ok().and_then(|index| sockets().at(index).time_limits.get(limit).copied());
        fd_table::wait_within(fd, nanoseconds(limit.unwrap_or(0)), result)
    }

    /// The same for a call that connects. `over` is the answer when the time is over.
    fn wait_to_connect(fd: u64, result: i64, over: i64) -> i64 {
        let result = wait(fd, 1, result);
        #[cfg(target_os = "none")]
        if crate::process::kernel::is_waiting() {
            return result;
        }
        if result == EAGAIN { over } else { result }
    }

    fn own_network(index: usize) -> route::Own {
        if is_alone(index) { route::Own::Alone } else { route::Own::With(route::card()) }
    }

    /// Ask the kernel about the network. The answers wait at the socket.
    fn ask(index: usize, netlink: Netlink, process: u32, mut buffers: Buffers) -> Result<u32, i64> {
        let mut requests = [0u8; route::LONGEST];
        let requests = requests.get_mut(..buffers.total as usize).ok_or(EMSGSIZE)?;
        let mut place = requests.as_mut_ptr();
        buffers.advance(requests.len() as u32, |base, part| {
            // SAFETY: the program's memory was checked, and all parts together
            // are as long as `requests`.
            unsafe {
                core::ptr::copy_nonoverlapping(base as *const u8, place, part as usize);
                place = place.add(part as usize);
            }
        });
        if netlink.own.port == 0 {
            sockets().bind_netlink(index, netlink.own, process)?;
        }
        let port = sockets().at(index).netlink.map_or(0, |netlink| netlink.own.port);
        route::answer(requests, port, own_network(index), rules(index, CAP_NET_ADMIN), |message| {
            let fits = sockets().deliver(index, message.len() as u32, [0; 3], Address::NONE, &|queue, length| {
                queue.put(message.as_ptr(), length);
            });
            if !fits {
                sockets().lose_message(index);
            }
        });
        Ok(requests.len() as u32)
    }

    /// `ioctl` about the network. `None` if it is about something else.
    pub(crate) fn control(state: u32, command: u32, address: u64) -> Option<Result<(), i64>> {
        const SIOCGIFCONF: u32 = 0x8912;
        let own = own_network(fd_table::object_index(state));
        if command == SIOCGIFCONF {
            return Some(list_interfaces(own, address));
        }
        route::is_known(command).then(|| {
            let mut request = load::<[u8; route::REQUEST]>(address)?;
            route::control(command, &mut request, own)?;
            store(address, request)
        })
    }

    /// Store as many interfaces as fit, or only the size of all of them if there
    /// is no place for them.
    fn list_interfaces(own: route::Own, address: u64) -> Result<(), i64> {
        const SIZE: u64 = route::REQUEST as u64;
        let room = load::<i32>(address)?;
        let place = load::<u64>(address.checked_add(8).ok_or(EFAULT)?)?;
        let mut length = 0;
        for record in route::configured(own) {
            if place != 0 {
                if length + SIZE > room.max(0) as u64 {
                    break;
                }
                store(place.checked_add(length).ok_or(EFAULT)?, record)?;
            }
            length += SIZE;
        }
        store(address, length as u32)
    }

    fn send(
        index: usize, address: u64, address_length: u64, mut buffers: Buffers, extra: &Extra,
    ) -> Result<u32, i64> {
        if let Some(netlink) = sockets().at(index).netlink {
            let to = if address == 0 || address_length == 0 {
                netlink.to
            } else {
                read_address(address, address_length)?
            };
            let [process, ..] = caller();
            if to != Address::NONE && !rules(index, CAP_NET_ADMIN) {
                return Err(EPERM);
            }
            if to == Address::NONE && netlink.protocol == NETLINK_ROUTE {
                return ask(index, netlink, process, buffers);
            }
            return sockets().send_netlink(index, to, buffers.total, extra.sender, process, &|queue, length| {
                // Everyone who listens gets a copy.
                let mut buffers = buffers;
                buffers.advance(length, |base, part| queue.put(base as *const u8, part));
            });
        }
        if let Some(connection) = sockets().at(index).tcp {
            let total = buffers.total;
            return network::tcp(|table, _, _| table.send(connection, total, |mut place, _, part| {
                buffers.advance(part as u32, |base, length| {
                    // SAFETY: the program's memory was checked, and all parts
                    // together are as long as the place.
                    unsafe {
                        core::ptr::copy_nonoverlapping(base as *const u8, place, length as usize);
                        place = place.add(length as usize);
                    }
                });
            }));
        }
        if sockets().at(index).internet.is_some() {
            let has_target = address != 0 && address_length != 0;
            let to = if has_target { Some(read_internet(address, address_length)?) } else { None };
            return send_datagram(index, to, buffers);
        }
        let mut target = None;
        if address != 0 && address_length != 0 {
            let name = read_name(address, address_length)?;
            let Socket { kind, connected, .. } = *sockets().at(index);
            if kind != DATAGRAM {
                return Err(if connected { EISCONN } else { EOPNOTSUPP });
            }
            let file = file_of(&name)?;
            let network = sockets().at(index).network;
            target = Some(sockets().find(network, name.bytes(), file).ok_or(ECONNREFUSED)?);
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
        if let Some(connection) = sockets().at(index).tcp {
            let total = buffers.total;
            let look = flags & MSG_PEEK != 0;
            let bytes = network::tcp(|table, _, _| table.receive(connection, total, look, |mut place, _, part| {
                buffers.advance(part as u32, |base, length| {
                    // SAFETY: as for sending.
                    unsafe {
                        core::ptr::copy_nonoverlapping(place, base as *mut u8, length as usize);
                        place = place.add(length as usize);
                    }
                });
            }))?.into();
            return Ok(Received { bytes, length: bytes, batch: 0, sender: [0; 3], from: Address::NONE });
        }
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
                let mut extra = Extra { files: [0; BATCH], count: 0, sender: caller() };
                finish_send(frame, 0, send_rest(index, 0, 0, buffers, &mut extra))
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
                frame.rax = finish_reading(frame.rdi, 0, result) as u64;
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
            if !to {
                return send_message(index, frame.rsi);
            }
            let mut extra = Extra { files: [0; BATCH], count: 0, sender: caller() };
            send_rest(index, frame.r8, frame.r9, Buffers::one(&one, false)?, &mut extra)
        });
        finish_send(frame, flags, result)
    }

    /// Send what a `msghdr` describes.
    fn send_message(index: usize, message: u64) -> Result<(u32, u64), i64> {
        let [name, name_length, list, count, control, control_length, _] = load::<[u64; 7]>(message)?;
        let mut extra = read_control(control, control_length)?;
        send_rest(index, name, u64::from(name_length as u32), Buffers::new(list, count, false)?, &mut extra)
    }

    /// `sendmmsg`: several messages, until one fails.
    pub(crate) fn send_many(frame: &mut IrqFrame) -> u32 {
        const MOST: u64 = 1024;
        const MESSAGE: u64 = 64;
        const SENT: u64 = 56;
        let mut count = 0;
        let socket = socket_of(frame.rdi);
        let mut result = socket.map(|_| (0, 0));
        while result.is_ok() && count < u64::from(frame.rdx as u32).min(MOST) {
            result = socket.and_then(|index| {
                let message = frame.rsi.checked_add(count * MESSAGE).ok_or(EFAULT)?;
                writable(message, MESSAGE)?;
                let sent = send_message(index, message)?;
                store(message + SENT, sent.0)?;
                count += 1;
                Ok(sent)
            });
        }
        let result = if count != 0 { Ok((count as u32, count)) } else { result };
        finish_send(frame, frame.r10 as u32, result)
    }

    pub(crate) fn receive_from(frame: &IrqFrame) -> Result<i64, i64> {
        let index = socket_of(frame.rdi)?;
        let flags = frame.r10 as u32;
        let one = [frame.rsi, frame.rdx];
        let received = match receive(index, Buffers::one(&one, true)?, flags) {
            Ok(received) => received,
            Err(error) => return Err(finish_reading(frame.rdi, flags, error)),
        };
        sockets().lose(received.batch);
        close_lost_files();
        write_sender(index, received.from, frame.r8, frame.r9)?;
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
        let [name, _, list, count, control, room, _] = load::<[u64; 7]>(message)?;
        let room = if control == 0 { 0 } else { room };
        if room != 0 {
            writable(control, room)?;
        }
        let received = match receive(index, Buffers::new(list, count, true)?, flags) {
            Ok(received) => received,
            Err(error) => return Err(finish_reading(frame.rdi, flags, error)),
        };
        let Socket { wants_senders, kind, .. } = *sockets().at(index);
        let mut used = 0;
        let mut told = 0;
        if wants_senders {
            if room >= 28 {
                store(control, 28u64)?;
                store(control + 8, [SOL_SOCKET, SCM_CREDENTIALS])?;
                store(control + 16, shown(received.sender))?;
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
        if name == 0 {
            store(message + 8, 0u32)?;
        } else {
            write_sender(index, received.from, name, message + 8)?;
        }
        store(message + 40, used)?;
        store(message + 48, told | flags & MSG_CMSG_CLOEXEC)?;
        Ok(if flags & MSG_TRUNC != 0 { received.length } else { received.bytes } as i64)
    }

    fn accept(frame: &IrqFrame, flags: u32) -> Result<i64, i64> {
        if flags & !(O_NONBLOCK | O_CLOEXEC) != 0 {
            return Err(EINVAL);
        }
        let index = socket_of(frame.rdi)?;
        if let Some(connection) = sockets().at(index).tcp {
            return accept_tcp(index, connection, frame, flags);
        }
        if sockets().at(index).netlink.is_some() || sockets().at(index).internet.is_some() {
            return Err(EOPNOTSUPP);
        }
        let fd = free_descriptor(0)?;
        let new = match sockets().accept(index) {
            Ok(new) => new,
            Err(error) => return Err(finish_reading(frame.rdi, 0, error)),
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
        let index = socket_of(frame.rdi)?;
        let socket = *sockets().at(index);
        let (level, option, address, length_address) = (frame.rsi as u32, frame.rdx as u32, frame.r10, frame.r8);
        const NO_DELAY: u32 = 1;
        const TIME_TO_LIVE: u32 = 2;
        let transport = socket.transport();
        if !(level == SOL_SOCKET
            || level == SOL_IP && transport != Transport::Other
            || level == PROTOCOL_TCP && transport == Transport::Tcp)
        {
            return Err(EOPNOTSUPP);
        }
        let remembered = match (level, option) {
            (SOL_IP, TIME_TO_LIVE) => Some(LIFE.into()),
            (SOL_IP, GROUP_WAY) => socket.internet.map(|internet| u32::to_be(match internet.way {
                route::LOOPBACK_INDEX => LOOPBACK,
                route::CARD_INDEX => own_address(),
                _ => 0,
            })),
            _ => socket.options.get(transport, level, option),
        };
        if remembered.is_none() && (level == SOL_IP || level == PROTOCOL_TCP && option != NO_DELAY) {
            return Err(ENOPROTOOPT);
        }
        let length = u32::try_from(load::<i32>(length_address)?).map_err(|_| EINVAL)?;
        if let Some(value) = remembered {
            return give_option(&value.to_le_bytes(), length, address, length_address);
        }
        if let Some(limit) = limit_of_option(option).and_then(|which| socket.time_limits.get(which)) {
            let limit = if *limit == OVER_AT_ONCE { 0 } else { *limit };
            let time = [limit / 1_000_000, limit % 1_000_000].map(u64::to_le_bytes);
            return give_option(time.as_flattened(), length, address, length_address);
        }
        let [process, user, group] = shown(socket.peer_owner);
        let (words, size) = match option {
            // Data is never held back to send more at once.
            _ if level == PROTOCOL_TCP => ([1, 0, 0], 4),
            4 if socket.tcp.is_some() => {
                let error = socket.tcp.map_or(0, |connection| network::tcp(|table, _, _| table.take_error(connection)));
                ([-error as u32, 0, 0], 4)
            }
            13 => ([u32::from(socket.ends_at_once), 0, 0], 8),
            30 if socket.tcp.is_some() => {
                let listens = |connection| network::tcp(|table, _, _| table.is_listening(connection));
                ([u32::from(socket.tcp.is_some_and(listens)), 0, 0], 4)
            }
            38 if socket.tcp.is_some() => ([PROTOCOL_TCP, 0, 0], 4),
            39 if socket.tcp.is_some() => ([AF_INET.into(), 0, 0], 4),
            3 if socket.netlink.is_some_and(|netlink| netlink.raw) => ([3, 0, 0], 4),
            3 => ([u32::from(socket.kind), 0, 0], 4),
            4 if sockets().take_overrun(index).is_err() => ([-ENOBUFS as u32, 0, 0], 4),
            38 if socket.netlink.is_some() => ([socket.netlink.map_or(0, |netlink| netlink.protocol), 0, 0], 4),
            39 if socket.netlink.is_some() => ([AF_NETLINK.into(), 0, 0], 4),
            4 => ([sockets().take_error(index).map_or_else(|error| -error as u32, |()| 0), 0, 0], 4),
            6 => ([u32::from(socket.internet.is_some_and(|internet| internet.broadcast)), 0, 0], 4),
            38 if socket.internet.is_some() => ([PROTOCOL_UDP, 0, 0], 4),
            39 if socket.internet.is_some() => ([AF_INET.into(), 0, 0], 4),
            // There is no protocol.
            38 => ([0; 3], 4),
            7 | 8 => ([CAPACITY, 0, 0], 4),
            16 => ([u32::from(socket.wants_senders), 0, 0], 4),
            17 if socket.connected => ([process, user, group], 12),
            17 => ([0, u32::MAX, u32::MAX], 12),
            30 => ([u32::from(socket.listening), 0, 0], 4),
            39 => ([1, 0, 0], 4),
            _ => return Err(ENOPROTOOPT),
        };
        let words = words.map(u32::to_le_bytes);
        give_option(words.as_flattened().get(..size).unwrap_or(&[]), length, address, length_address)
    }

    /// Store as much of an option as the program has room for.
    fn give_option(value: &[u8], length: u32, address: u64, length_address: u64) -> Result<i64, i64> {
        let stored = length.min(value.len() as u32);
        if stored != 0 {
            writable(address, u64::from(stored))?;
        }
        for (offset, &byte) in value.iter().take(stored as usize).enumerate() {
            store(address + offset as u64, byte)?;
        }
        store(length_address, stored)?;
        Ok(0)
    }

    fn set_option(frame: &IrqFrame) -> Result<i64, i64> {
        const SOL_NETLINK: u32 = 270;
        const SO_LINGER: u32 = 13;
        const QUICK_ANSWERS: u32 = 12;
        let index = socket_of(frame.rdi)?;
        let is_netlink = sockets().at(index).netlink.is_some();
        let transport = sockets().at(index).transport();
        match (frame.rsi as u32, frame.rdx as u32) {
            (SOL_SOCKET, 26) if is_netlink => return attach_filter(index, frame.r10, frame.r8 as u32),
            (SOL_SOCKET, 27) if is_netlink => return detach_filter(index),
            (SOL_NETLINK, option) if is_netlink => return change_group(index, option, frame),
            (SOL_SOCKET, SO_LINGER) => {
                if (frame.r8 as u32) < 8 {
                    return Err(EINVAL);
                }
                let [on, seconds] = load::<[u32; 2]>(frame.r10)?;
                sockets().at(index).ends_at_once = on != 0 && seconds == 0;
                return Ok(0);
            }
            (SOL_SOCKET, option) if let Some(which) = limit_of_option(option) => {
                if (frame.r8 as u32) < 16 {
                    return Err(EINVAL);
                }
                let limit = time_limit(load::<[i64; 2]>(frame.r10)?)?;
                if let Some(place) = sockets().at(index).time_limits.get_mut(which) {
                    *place = limit;
                }
                return Ok(0);
            }
            (SOL_SOCKET, _) => {}
            (SOL_IP, option @ (GROUP_WAY | JOIN_GROUP | LEAVE_GROUP)) if transport == Transport::Udp => {
                return set_group(index, option, frame.r10, frame.r8 as u32);
            }
            // Datagrams are never split, and a refused one is told as an error even without
            // asking. One byte is enough here.
            (SOL_IP, option) if transport != Transport::Other => {
                let value = match frame.r8 as u32 {
                    0 => return Err(EINVAL),
                    1..=3 => load::<u8>(frame.r10)?.into(),
                    _ => load::<u32>(frame.r10)?,
                };
                return remember(index, SOL_IP, option, value);
            }
            (PROTOCOL_TCP, _) if transport == Transport::Tcp => {}
            _ => return Err(EOPNOTSUPP),
        }
        if (frame.r8 as u32) < 4 {
            return Err(EINVAL);
        }
        let value = load::<u32>(frame.r10)?;
        match (frame.rsi as u32, frame.rdx as u32) {
            // Nothing is ever held back, and silent connections are not tested.
            (PROTOCOL_TCP, 1 | QUICK_ANSWERS) => {}
            (level @ PROTOCOL_TCP, option) => return remember(index, level, option, value),
            (_, 16) => sockets().at(index).wants_senders = value != 0,
            (_, 6) => {
                if let Some(internet) = &mut sockets().at(index).internet {
                    internet.broadcast = value != 0;
                }
            }
            // Sizes change nothing here.
            (_, 7 | 8 | 32 | 33) => {}
            (level, option) => return remember(index, level, option, value),
        }
        Ok(0)
    }

    /// Keep an option for whoever reads it.
    fn remember(index: usize, level: u32, option: u32, value: u32) -> Result<i64, i64> {
        let socket = sockets().at(index);
        let transport = socket.transport();
        socket.options.set(transport, level, option, value).unwrap_or(Err(ENOPROTOOPT))?;
        if let (SOL_SOCKET, REUSE_ADDRESS | REUSE_PORT, Some(connection)) = (level, option, socket.tcp) {
            let sharing = socket.sharing();
            network::tcp(|table, _, _| table.share(connection, sharing));
        }
        Ok(0)
    }

    /// Join or leave one group, counted from one.
    fn change_group(index: usize, option: u32, frame: &IrqFrame) -> Result<i64, i64> {
        if !matches!(option, 1 | 2) {
            return Err(ENOPROTOOPT);
        }
        if (frame.r8 as u32) < 4 {
            return Err(EINVAL);
        }
        let group = load::<u32>(frame.r10)?;
        if !(1..=32).contains(&group) {
            return Err(EINVAL);
        }
        if let Some(netlink) = &mut sockets().at(index).netlink {
            let bit = 1 << (group - 1);
            if option == 1 { netlink.own.groups |= bit } else { netlink.own.groups &= !bit }
        }
        Ok(0)
    }

    /// `SO_ATTACH_FILTER`: the count of steps, and where they are.
    fn attach_filter(index: usize, option: u64, length: u32) -> Result<i64, i64> {
        if length != 16 {
            return Err(EINVAL);
        }
        let [count, address] = load::<[u64; 2]>(option)?;
        let count = usize::from(count as u16);
        if !(1..=packet_filter::MOST).contains(&count) {
            return Err(EINVAL);
        }
        readable(address, (count * core::mem::size_of::<Step>()) as u64)?;
        let page = new_page();
        if page == 0 {
            return Err(ENOBUFS);
        }
        let place = page_address(page) as *mut Step;
        // SAFETY: the source was just checked, and the new page has room for
        // `MOST` steps. Every combination of bits is a step.
        let steps = unsafe {
            core::ptr::copy_nonoverlapping(
                address as *const u8, place.cast(), count * core::mem::size_of::<Step>(),
            );
            core::slice::from_raw_parts(place, count)
        };
        if !packet_filter::is_valid(steps) {
            free_page(page);
            return Err(EINVAL);
        }
        let _ = detach_filter(index);
        if let Some(netlink) = &mut sockets().at(index).netlink {
            (netlink.filter, netlink.steps) = (page, count);
        }
        Ok(0)
    }

    fn detach_filter(index: usize) -> Result<i64, i64> {
        const ENOENT: i64 = -2;
        match &mut sockets().at(index).netlink {
            Some(netlink) if netlink.filter != 0 => {
                free_page(core::mem::take(&mut netlink.filter));
                Ok(0)
            }
            _ => Err(ENOENT),
        }
    }

    /// The calls about the address of a netlink socket.
    fn netlink_call(index: usize, netlink: Netlink, frame: &IrqFrame) -> Result<i64, i64> {
        let (address, length) = (frame.rsi, frame.rdx);
        let [process, ..] = caller();
        match frame.rax {
            nr::BIND => sockets().bind_netlink(index, read_address(address, length)?, process)?,
            nr::CONNECT => {
                readable(address, 2)?;
                let to = if length >= 2 && load::<u16>(address)? == 0 {
                    Address::NONE
                } else {
                    read_address(address, length)?
                };
                if to != Address::NONE && !rules(index, CAP_NET_ADMIN) {
                    return Err(EPERM);
                }
                if netlink.own.port == 0 {
                    sockets().bind_netlink(index, netlink.own, process)?;
                }
                if let Some(netlink) = &mut sockets().at(index).netlink {
                    netlink.to = to;
                }
            }
            nr::GETSOCKNAME => write_address(netlink.own, address, length)?,
            nr::GETPEERNAME => write_address(netlink.to, address, length)?,
            _ => return Err(EOPNOTSUPP),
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
        if let Some(netlink) = sockets().at(index).netlink {
            return netlink_call(index, netlink, frame);
        }
        if let Some(internet) = sockets().at(index).internet {
            return internet_call(index, internet, frame);
        }
        if let Some(connection) = sockets().at(index).tcp {
            return tcp_call(index, connection, frame);
        }
        match frame.rax {
            nr::BIND => {
                let name = read_name(address, length)?;
                if name.length == 0 {
                    return sockets().bind_anywhere(index, random()).map(|()| 0);
                }
                if sockets().at(index).name.length != 0 {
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
                    return Err(wait_to_connect(frame.rdi, error, EAGAIN));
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

pub(super) use calls::{
    call, control, create, create_internet, create_netlink, create_pair, is_socket, read_or_write, send_call, send_many,
};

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
        assert_eq!(sockets.at(other).queue.waiting(true), 11);
        assert_eq!(sockets.at(other).queue.waiting(false), 6);
        assert_eq!(receive(&mut sockets, other, 8).unwrap().0, b"hello wo");
        assert_eq!(sockets.at(other).queue.waiting(true), 3);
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
    fn a_time_limit_can_be_forever_or_nothing() {
        const EDOM: i64 = -33;
        assert_eq!(time_limit([2, 500_000]).map(nanoseconds), Ok(Some(2_500_000_000)));
        assert_eq!(time_limit([0, 0]).map(nanoseconds), Ok(None));
        assert_eq!(time_limit([-1, 0]).map(nanoseconds), Ok(Some(0)));
        assert_eq!(time_limit([i64::MAX, 0]).map(nanoseconds), Ok(None));
        assert_eq!(time_limit([1, -1]), Err(EDOM));
        assert_eq!(time_limit([1, 1_000_000]), Err(EDOM));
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
            assert_eq!(sockets.at(other).queue.waiting(false), 0);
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
        assert_eq!(sockets.find(Network::FIRST, b"other name", 20), Some(old));
        assert_eq!((sockets.find(Network::FIRST, b"x", 0), sockets.find(Network::FIRST, b"x", 21)), (None, None));
        // The first file was removed, and its inode was used again.
        sockets.bind(new, name, 20).unwrap();
        assert_eq!(sockets.find(Network::FIRST, b"x", 20), Some(new));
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

    fn internet(sockets: &mut Sockets, own: Address, to: Address) -> usize {
        let index = sockets.create(DATAGRAM, ME).unwrap();
        sockets.at(index).internet = Some(Internet { to, ..Internet::NEW });
        sockets.bind_internet(index, own, 5).unwrap();
        index
    }

    fn arrive(sockets: &mut Sockets, from: Address, to: Address, everyone: bool, text: &[u8]) -> bool {
        sockets.deliver_datagram(from, to, everyone, text.len() as u32, &|queue, length| {
            queue.put(text.as_ptr(), length);
        })
    }

    #[test]
    fn a_datagram_goes_to_the_socket_that_talks_to_its_sender() {
        let (here, far, other) = (0x0A00_020F, Address { port: 53, groups: 9 }, Address { port: 54, groups: 9 });
        let any = Address { port: 1000, groups: 0 };
        let mut sockets = new();
        let open = internet(&mut sockets, any, Address::NONE);
        let late = sockets.create(DATAGRAM, ME).unwrap();
        sockets.at(late).internet = Some(Internet { to: far, ..Internet::NEW });
        assert_eq!(sockets.bind_internet(late, any, 0), Err(EADDRINUSE));
        assert_eq!(sockets.bind_internet(open, Address::NONE, 0), Err(EINVAL));
        sockets.bind_internet(late, Address::NONE, 28231).unwrap();
        assert_eq!(sockets.at(late).internet.unwrap().own.port, 60999);
        let next = internet(&mut sockets, Address::NONE, far);
        assert_eq!(sockets.at(next).internet.unwrap().own.port, 32773);

        let to = Address { port: 60999, groups: here };
        assert!(!arrive(&mut sockets, other, to, false, b"wrong"));
        assert!(arrive(&mut sockets, far, to, false, b"right"));
        assert!(arrive(&mut sockets, other, Address { groups: here, ..any }, false, b""));
        let (bytes, received) = receive(&mut sockets, late, 9).unwrap();
        assert_eq!((&bytes[..], received.from), (&b"right"[..], far));
        let (bytes, received) = receive(&mut sockets, open, 9).unwrap();
        assert_eq!((&bytes[..], received.from), (&b""[..], other));
        assert_eq!(receive(&mut sockets, open, 9).err(), Some(EAGAIN));

        // Only who sends to one end alone hears that nobody receives there.
        assert!(!sockets.refuse(far, any) && !sockets.refuse(other, to) && sockets.refuse(far, to));
        assert_eq!(sockets.readiness(late), 0xD);
        assert_eq!(receive(&mut sockets, late, 9).err(), Some(ECONNREFUSED));
        assert_eq!(receive(&mut sockets, late, 9).err(), Some(EAGAIN));
    }

    /// A UDP socket that has some options.
    fn sharing(sockets: &mut Sockets, wanted: &[u32], user: u32, own: Address) -> Result<usize, i64> {
        let index = sockets.create(DATAGRAM, [7, user, 0]).unwrap();
        sockets.at(index).internet = Some(Internet::NEW);
        for &option in wanted {
            sockets.at(index).options.set(Transport::Udp, options::SOCKET, option, 1).unwrap().unwrap();
        }
        sockets.bind_internet(index, own, 0).map(|()| index)
    }

    #[test]
    fn datagrams_go_to_one_of_those_who_share_a_port() {
        let (address, port) = (&[REUSE_ADDRESS][..], &[REUSE_PORT][..]);
        let [any, here] = [0, 0x0A00_020F].map(|groups| Address { port: 5353, groups });
        let sender = |port| Address { port, groups: 9 };
        let mut sockets = new();
        let old = sharing(&mut sockets, address, 1, any).unwrap();
        assert_eq!(sharing(&mut sockets, &[], 1, any), Err(EADDRINUSE));
        assert_eq!(sharing(&mut sockets, port, 1, here), Err(EADDRINUSE));
        // The last one of any user gets what is for one socket, and all of them the rest.
        let late = sharing(&mut sockets, address, 2, any).unwrap();
        assert!(arrive(&mut sockets, sender(1), here, false, b"one"));
        assert!(arrive(&mut sockets, sender(1), here, true, b"all"));
        for (index, text) in [(late, "one"), (late, "all"), (old, "all")] {
            assert_eq!(receive(&mut sockets, index, 9).unwrap().0, text.as_bytes());
        }
        // Who has taken just this address comes first.
        let exact = sharing(&mut sockets, address, 1, here).unwrap();
        sharing(&mut sockets, address, 1, any).unwrap();
        assert!(arrive(&mut sockets, sender(1), here, false, b"exact"));
        assert_eq!(receive(&mut sockets, exact, 9).unwrap().0, b"exact");

        let shared = Address { port: 6000, groups: 0 };
        let group = [(); 2].map(|()| sharing(&mut sockets, port, 1, shared).unwrap());
        assert_eq!(sharing(&mut sockets, port, 2, shared), Err(EADDRINUSE));
        for source in (1..=40).chain(1..=40) {
            assert!(arrive(&mut sockets, sender(source), shared, false, b""));
        }
        let mut served = group.map(|index| {
            let senders = core::iter::from_fn(|| receive(&mut sockets, index, 9).ok());
            senders.map(|(_, received)| received.from.port).collect::<Vec<_>>()
        });
        for senders in &mut served {
            // Both datagrams of a sender come to the same one.
            let (first, second) = senders.split_at(senders.len() / 2);
            assert!(!first.is_empty() && first == second);
        }
        assert_eq!(served.iter().map(Vec::len).sum::<usize>(), 80);
    }

    #[test]
    fn a_socket_gets_a_name_that_nobody_has() {
        let mut sockets = new();
        let names = [0xF_FFFF, 0xF_FFFF, 0xABC].map(|random| {
            let index = sockets.create(STREAM, ME).unwrap();
            sockets.bind_anywhere(index, random).unwrap();
            // It keeps the name.
            sockets.bind_anywhere(index, 5).unwrap();
            sockets.at(index).name.bytes().to_vec()
        });
        assert_eq!(names, [b"\0fffff", b"\x0000000", b"\x0000abc"]);
    }

    #[test]
    fn a_datagram_that_does_not_fit_is_lost_alone() {
        let mut sockets = new();
        let to = Address { port: 1000, groups: 0 };
        let index = internet(&mut sockets, to, Address::NONE);
        let large = vec![7; 10_000];
        for text in [&large[..], &large, b"small"] {
            assert!(arrive(&mut sockets, Address { port: 1, groups: 2 }, to, false, text));
        }
        assert_eq!(receive(&mut sockets, index, 20_000).unwrap().0, large);
        assert_eq!(receive(&mut sockets, index, 9).unwrap().0, b"small");
    }

    fn listener(sockets: &mut Sockets, port: u32, groups: u32) -> usize {
        listener_of(sockets, NETLINK_KOBJECT_UEVENT, port, groups)
    }

    fn listener_of(sockets: &mut Sockets, protocol: u32, port: u32, groups: u32) -> usize {
        let index = sockets.create(DATAGRAM, ME).unwrap();
        sockets.at(index).netlink = Some(Netlink {
            protocol, own: Address::NONE, to: Address::NONE, raw: true, overrun: false, filter: 0, steps: 0,
        });
        sockets.bind_netlink(index, Address { port, groups }, 7).unwrap();
        index
    }

    fn tell(sockets: &mut Sockets, from: usize, to: Address, text: &[u8]) -> Result<u32, i64> {
        sockets.send_netlink(from, to, text.len() as u64, ME, 7, &|queue, length| {
            queue.put(text.as_ptr(), length);
        })
    }

    #[test]
    fn news_reach_a_group_or_one_socket() {
        let mut sockets = new();
        let first = listener(&mut sockets, 0, 1);
        let second = listener(&mut sockets, 0, 3);
        let own = |sockets: &mut Sockets, index| sockets.at(index).netlink.unwrap().own;
        // The first gets the number of its process, the second another one.
        assert_eq!(own(&mut sockets, first).port, 7);
        let port = own(&mut sockets, second).port;
        assert!(port > i32::MAX as u32);
        assert_eq!(sockets.bind_netlink(first, Address { port, groups: 0 }, 7), Err(EINVAL));
        // Only the second listens to group 2, and nobody hears itself.
        tell(&mut sockets, first, Address { port: 0, groups: 2 }, b"group").unwrap();
        tell(&mut sockets, second, Address { port: 0, groups: 2 }, b"echo").unwrap();
        tell(&mut sockets, first, Address { port, groups: 0 }, b"you").unwrap();
        assert_eq!(receive(&mut sockets, first, 9).err(), Some(EAGAIN));
        for (text, groups) in [(&b"group"[..], 2), (b"you", 0)] {
            assert_eq!(sockets.readiness(second) & 1, 1);
            let (bytes, received) = receive(&mut sockets, second, 9).unwrap();
            assert_eq!((&bytes[..], received.sender), (text, ME));
            assert_eq!(received.from, Address { port: 7, groups });
        }
        let nobody = Address { port: 99, groups: 0 };
        assert_eq!(tell(&mut sockets, first, nobody, b"x"), Err(ECONNREFUSED));
        assert_eq!(tell(&mut sockets, first, Address::NONE, b"kernel"), Ok(6));
    }

    #[test]
    fn protocols_do_not_hear_each_other() {
        let mut sockets = new();
        let devices = listener(&mut sockets, 5, 0);
        // The same number is free for another protocol.
        let network = listener_of(&mut sockets, NETLINK_ROUTE, 5, 1);
        tell(&mut sockets, devices, Address { port: 0, groups: 1 }, b"news").unwrap();
        assert_eq!(receive(&mut sockets, network, 9).err(), Some(EAGAIN));
        assert_eq!(tell(&mut sockets, devices, Address { port: 6, groups: 0 }, b"x"), Err(ECONNREFUSED));
        let other = listener_of(&mut sockets, NETLINK_ROUTE, 6, 0);
        tell(&mut sockets, other, Address { port: 5, groups: 1 }, b"way").unwrap();
        assert_eq!(receive(&mut sockets, network, 9).unwrap().0, b"way");
        assert_eq!(receive(&mut sockets, devices, 9).err(), Some(EAGAIN));
    }

    #[test]
    fn a_slow_listener_learns_that_news_were_lost() {
        let mut sockets = new();
        let slow = listener(&mut sockets, 1, 1);
        let from = listener(&mut sockets, 2, 0);
        let news = Address { port: 0, groups: 1 };
        for _ in 0..3 {
            tell(&mut sockets, from, news, &[1; 7000]).unwrap();
        }
        assert_eq!(sockets.readiness(slow) & 9, 9);
        assert_eq!(receive(&mut sockets, slow, 9).err(), Some(ENOBUFS));
        assert_eq!(receive(&mut sockets, slow, 9).unwrap().1.length, 7000);
        assert_eq!(receive(&mut sockets, slow, 9).unwrap().1.length, 7000);
        assert_eq!(receive(&mut sockets, slow, 9).err(), Some(EAGAIN));
    }

    #[test]
    fn a_filter_drops_and_shortens_news() {
        let mut sockets = new();
        let picky = listener(&mut sockets, 1, 1);
        let from = listener(&mut sockets, 2, 0);
        // Keep three bytes of what starts with an "a".
        let steps = [(0x30, 0, 0, 0), (0x15, 0, 1, 0x61), (6, 0, 0, 3), (6, 0, 0, 0)]
            .map(|(code, yes, no, value)| Step { code, yes, no, value });
        assert!(packet_filter::is_valid(&steps));
        let page = new_page();
        // SAFETY: the page is new, aligned and larger than the steps.
        unsafe { (page as *mut [Step; 4]).write(steps) };
        let netlink = sockets.at(picky).netlink.as_mut().unwrap();
        (netlink.filter, netlink.steps) = (page, 4);
        // Enough to pass the end of the ring.
        for _ in 0..1000 {
            for text in [&b"add this"[..], b"remove", b"a"] {
                tell(&mut sockets, from, Address { port: 0, groups: 1 }, text).unwrap();
            }
            assert_eq!(receive(&mut sockets, picky, 9).unwrap().0, b"add");
            assert_eq!(receive(&mut sockets, picky, 9).unwrap().0, b"a");
            assert_eq!(receive(&mut sockets, picky, 9).err(), Some(EAGAIN));
        }
        sockets.end(picky);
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
