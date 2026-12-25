//! All TCP connections of this computer, and the programs that wait for calls.

use super::{Connection, Segment, State, ACK, RST, SYN};
use crate::net::bytes::Bytes;
use crate::net::packet::End;
use crate::net::sharing::{choose, Sharing};

pub const CONNECTIONS: usize = 256;
/// The most calls that wait for one program.
const MOST_WAITING: usize = 128;

const EAGAIN: i64 = -11;
const EINVAL: i64 = -22;
const ENFILE: i64 = -23;
const EPIPE: i64 = -32;
const EADDRINUSE: i64 = -98;
const EADDRNOTAVAIL: i64 = -99;
const ENOBUFS: i64 = -105;
const EISCONN: i64 = -106;
const ENOTCONN: i64 = -107;
const EALREADY: i64 = -114;
const EINPROGRESS: i64 = -115;

const NOBODY: End = End { address: 0, port: 0 };

/// Where segments go.
pub trait Wire {
    /// Send a segment with `length` stored bytes from `offset` on. False if
    /// there is no room now.
    fn send(&mut self, from: End, to: End, segment: &Segment, bytes: &Bytes, offset: u32, length: u32) -> bool;
}

struct Entry {
    used: bool,
    listening: bool,
    /// A program has called, and was not told yet how it ended.
    calling: bool,
    own: End,
    other: End,
    /// One more than the entry that listens for this call, or zero once it was
    /// accepted.
    waits_at: usize,
    most_waiting: usize,
    /// Counts up, so that the oldest call is accepted first.
    order: u64,
    /// The namespace that it belongs to. Only the first one has a network.
    network: u32,
    sharing: Sharing,
    connection: Connection,
}

impl Entry {
    const FREE: Self = Self {
        used: false, listening: false, calling: false, network: 0, own: NOBODY, other: NOBODY, waits_at: 0, most_waiting: 0,
        order: 0, sharing: Sharing::NONE, connection: Connection::CLOSED,
    };
}

/// Whether the call waits for the program that listens at this place.
fn is_waiting(entry: &Entry, listener: usize) -> bool {
    entry.used && entry.waits_at == listener + 1 && entry.connection.state != State::Answering
}

/// A connection as a list shows it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Shown {
    pub network: u32,
    pub own: End,
    pub other: End,
    /// The number that Linux has for the state.
    pub state: u8,
    /// The bytes that were not confirmed yet, and those that can be read. A server has
    /// the calls that wait.
    pub out: u32,
    pub ready: u32,
}

pub struct Table {
    entries: [Entry; CONNECTIONS],
    /// Entries from here on were never used, so nobody has to look at them.
    top: usize,
    order: u64,
    /// When the clock has something to do.
    next: u64,
    /// There may be something to send.
    has_work: bool,
}

impl Table {
    pub const NEW: Self = Self {
        entries: [const { Entry::FREE }; CONNECTIONS], top: 0, order: 0, next: u64::MAX, has_work: false,
    };

    fn at(&mut self, index: usize) -> &mut Entry {
        // Every index comes from `create` or a search.
        &mut self.entries[index % CONNECTIONS]
    }

    fn get(&self, index: usize) -> &Entry {
        &self.entries[index % CONNECTIONS]
    }

    fn used_ones(&self) -> impl Iterator<Item = &Entry> {
        self.entries.iter().take(self.top)
    }

    /// A new socket in a namespace.
    pub fn create(&mut self, network: u32) -> Result<usize, i64> {
        let free = self.entries.iter().position(|entry| !entry.used).or_else(|| {
            // The oldest of those that only wait for repeated segments.
            let lingers = |entry: &Entry| entry.connection.is_left && entry.connection.state == State::Lingering;
            let old = (0..CONNECTIONS).filter(|&index| lingers(self.get(index)));
            old.min_by_key(|&index| self.get(index).order)
        });
        let index = free.ok_or(ENFILE)?;
        self.top = self.top.max(index + 1);
        self.order += 1;
        let order = self.order;
        let entry = self.at(index);
        entry.connection.close(0);
        entry.connection.drop_input();
        *entry = Entry { used: true, network, order, ..Entry::FREE };
        Ok(index)
    }

    pub fn own(&self, index: usize) -> End {
        self.get(index).own
    }

    pub fn other(&self, index: usize) -> Option<End> {
        let entry = self.get(index);
        matches!(entry.connection.state, State::Open | State::Lingering).then_some(entry.other)
    }

    /// What a list of all connections tells about this one. `None` if it does not
    /// listen and has no other side.
    pub fn shown(&self, index: usize) -> Option<Shown> {
        const LISTENS: u8 = 10;
        let entry = self.entries.get(index).filter(|entry| entry.used)?;
        let Entry { network, own, other, connection, .. } = entry;
        let state = if entry.listening { LISTENS } else { connection.number()? };
        let (out, ready) = if entry.listening {
            (0, self.used_ones().filter(|entry| is_waiting(entry, index)).count() as u32)
        } else {
            (connection.outgoing_length, connection.ready)
        };
        Some(Shown { network: *network, own: *own, other: *other, state, out, ready })
    }

    pub fn is_listening(&self, index: usize) -> bool {
        self.get(index).listening
    }

    pub fn changes(&self, index: usize) -> u32 {
        self.get(index).connection.changes
    }

    /// Say with whom this socket shares its port.
    pub fn share(&mut self, index: usize, sharing: Sharing) {
        self.at(index).sharing = sharing;
    }

    /// Whether another program has taken this end and does not share it.
    fn is_taken(&self, network: u32, own: End, sharing: Sharing) -> bool {
        self.used_ones().any(|entry| {
            entry.used && entry.network == network && !entry.connection.is_left && entry.waits_at == 0 && entry.own.port == own.port
                // Accepted calls share the port of the program that listens.
                && (entry.listening || entry.other == NOBODY)
                && (entry.own.address == 0 || own.address == 0 || entry.own.address == own.address)
                && !entry.sharing.shares_port(sharing)
                && (entry.listening || !entry.sharing.shares_address(sharing))
        })
    }

    /// Take a port. Zero takes a free one, starting from a `random` place.
    pub fn bind(&mut self, index: usize, own: End, random: u32) -> Result<(), i64> {
        const FIRST: u32 = 32768;
        const COUNT: u32 = 28232;
        if self.get(index).own.port != 0 {
            return Err(EINVAL);
        }
        let Entry { network, sharing, .. } = *self.get(index);
        let port = if own.port != 0 {
            Some(own.port).filter(|_| !self.is_taken(network, own, sharing))
        } else {
            // No other entry has it, so no old connection is mistaken for this.
            (0..COUNT).map(|step| (FIRST + (random % COUNT + step) % COUNT) as u16)
                .find(|&port| !self.used_ones().any(|entry| entry.used && entry.own.port == port))
        };
        self.at(index).own = End { port: port.ok_or(EADDRINUSE)?, ..own };
        Ok(())
    }

    pub fn listen(&mut self, index: usize, most: usize, random: u32) -> Result<(), i64> {
        let Entry { own, other, listening, network, sharing, .. } = *self.get(index);
        if !listening && other != NOBODY {
            return Err(EINVAL);
        }
        if own.port == 0 {
            self.bind(index, own, random)?;
        } else if !listening {
            // Another one may have the same port, but not listen there too.
            let is_heard = self.used_ones().enumerate().any(|(place, entry)| {
                place != index && entry.used && entry.network == network && entry.listening && entry.own.port == own.port
                    && (entry.own.address == 0 || own.address == 0 || entry.own.address == own.address)
                    && !entry.sharing.shares_port(sharing)
            });
            if is_heard {
                return Err(EADDRINUSE);
            }
        }
        let entry = self.at(index);
        (entry.listening, entry.most_waiting) = (true, most.clamp(1, MOST_WAITING));
        entry.connection.changes = entry.connection.changes.wrapping_add(1);
        Ok(())
    }

    /// Call `other` from the address `own`, which is used if none was taken.
    /// Called again, this tells how the call goes: `EAGAIN` means to wait.
    pub fn connect(
        &mut self, index: usize, own: u32, other: End, random: u64, nonblocking: bool,
    ) -> Result<(), i64> {
        let (state, calling, listening) = {
            let entry = self.get(index);
            (entry.connection.state, entry.calling, entry.listening)
        };
        if listening {
            return Err(EINVAL);
        }
        if calling {
            match state {
                State::Calling => return Err(if nonblocking { EALREADY } else { EAGAIN }),
                State::Closed if self.get(index).connection.error != 0 => return Err(self.take_error(index)),
                _ => {}
            }
            self.at(index).calling = false;
            return Ok(());
        }
        if self.get(index).other != NOBODY {
            return Err(if state == State::Closed { EINVAL } else { EISCONN });
        }
        if other.port == 0 {
            return Err(EADDRNOTAVAIL);
        }
        if self.get(index).own.port == 0 {
            let address = self.get(index).own.address;
            self.bind(index, End { address, port: 0 }, random as u32)?;
        }
        if self.get(index).own.address == 0 {
            self.at(index).own.address = own;
        }
        let own = self.get(index).own;
        if self.used_ones().enumerate().any(|(place, entry)| {
            place != index && entry.used && (entry.own, entry.other) == (own, other)
        }) {
            return Err(EADDRNOTAVAIL);
        }
        let entry = self.at(index);
        (entry.other, entry.calling) = (other, true);
        entry.connection = Connection { changes: entry.connection.changes, ..Connection::CLOSED };
        entry.connection.call((random >> 32) as u32);
        self.has_work = true;
        Err(if nonblocking { EINPROGRESS } else { EAGAIN })
    }

    /// Return and clear the error, or zero. A failed socket can call again.
    pub fn take_error(&mut self, index: usize) -> i64 {
        let entry = self.at(index);
        let error = core::mem::take(&mut entry.connection.error);
        if error != 0 && core::mem::take(&mut entry.calling) {
            entry.other = NOBODY;
        }
        error
    }

    /// The oldest call that waits here and was answered.
    fn oldest(&self, index: usize) -> Option<usize> {
        let is_ready = |&place: &usize| {
            let entry = self.get(place);
            is_waiting(entry, index)
        };
        (0..self.top).filter(is_ready).min_by_key(|&place| self.get(place).order)
    }

    pub fn accept(&mut self, index: usize) -> Result<usize, i64> {
        if !self.get(index).listening {
            return Err(EINVAL);
        }
        let new = self.oldest(index).ok_or(EAGAIN)?;
        self.at(new).waits_at = 0;
        Ok(new)
    }

    /// Store up to `most` bytes to send, and return how many. `copy` works as
    /// for `Bytes::write`.
    pub fn send(&mut self, index: usize, most: u64, copy: impl FnMut(*mut u8, usize, usize)) -> Result<u32, i64> {
        let entry = self.at(index);
        let connection = &mut entry.connection;
        match connection.state {
            State::Calling => return Err(EAGAIN),
            _ if connection.error != 0 => return Err(self.take_error(index)),
            _ if connection.ended_out || entry.other == NOBODY => return Err(EPIPE),
            _ => {}
        }
        let length = most.min(connection.room().into()) as u32;
        if length == 0 && most != 0 {
            return Err(EAGAIN);
        }
        if !connection.write(length, copy) {
            return Err(ENOBUFS);
        }
        self.has_work = true;
        Ok(length)
    }

    /// Read up to `most` bytes. Zero is the end.
    pub fn receive(
        &mut self, index: usize, most: u64, look: bool, copy: impl FnMut(*const u8, usize, usize),
    ) -> Result<u32, i64> {
        let entry = self.at(index);
        let connection = &mut entry.connection;
        let length = most.min(connection.ready.into()) as u32;
        if length != 0 {
            connection.read(length, look, copy);
            self.has_work = true;
            return Ok(length);
        }
        if connection.error != 0 {
            return Err(self.take_error(index));
        }
        if entry.other == NOBODY || entry.listening {
            return Err(ENOTCONN);
        }
        if connection.ended_in || connection.deaf || most == 0 { Ok(0) } else { Err(EAGAIN) }
    }

    pub fn shut_down(&mut self, index: usize, input: bool, output: bool) -> Result<(), i64> {
        let entry = self.at(index);
        if entry.other == NOBODY {
            return Err(ENOTCONN);
        }
        if output {
            entry.connection.end_output();
        }
        if input {
            entry.connection.drop_input();
        }
        entry.connection.changes = entry.connection.changes.wrapping_add(1);
        self.has_work = true;
        Ok(())
    }

    /// The program closes the socket. What was sent still goes out.
    pub fn leave(&mut self, index: usize, now: u64, at_once: bool, wire: &mut impl Wire) {
        for place in 0..self.top {
            if self.get(place).used && self.get(place).waits_at == index + 1 {
                self.at(place).waits_at = 0;
                self.leave(place, now, true, wire);
            }
        }
        let entry = self.at(index);
        // The other side has to learn that nobody read what it sent.
        if at_once || entry.connection.ready != 0 {
            if let Some(segment) = entry.connection.reset() {
                wire.send(entry.own, entry.other, &segment, &Bytes::EMPTY, 0, 0);
            }
            entry.connection.close(0);
        }
        if entry.connection.state == State::Calling {
            entry.connection.close(0);
        }
        entry.listening = false;
        entry.connection.leave(now);
        self.has_work = true;
    }

    /// How many bytes wait to be read. `None` for a server.
    pub fn waiting(&self, index: usize) -> Option<u32> {
        let entry = self.get(index);
        (!entry.listening).then_some(entry.connection.ready)
    }

    /// What `poll` reports.
    pub fn readiness(&self, index: usize) -> u16 {
        const POLLIN: u16 = 0x001;
        const POLLOUT: u16 = 0x004;
        const POLLERR: u16 = 0x008;
        const POLLHUP: u16 = 0x010;
        const POLLRDHUP: u16 = 0x2000;
        /// Wait for so much room, so that a program does not write bit by bit.
        const ROOM: u32 = 16 * 1024;
        let Entry { connection, listening, other, .. } = self.get(index);
        if *listening {
            return if self.oldest(index).is_some() { POLLIN } else { 0 };
        }
        if connection.state == State::Calling {
            return 0;
        }
        if *other == NOBODY && connection.error == 0 {
            return POLLOUT | POLLHUP;
        }
        let mut ready = 0;
        let ended_in = connection.ended_in || connection.deaf;
        if connection.ready != 0 || ended_in {
            ready |= POLLIN;
        }
        if ended_in {
            ready |= POLLRDHUP;
        }
        if connection.error != 0 {
            ready |= POLLERR | POLLIN;
        }
        if ended_in && connection.ended_out {
            ready |= POLLHUP;
        }
        if connection.ended_out || connection.room() >= ROOM {
            ready |= POLLOUT;
        }
        ready
    }

    /// Take a segment in. True if a program could notice something.
    pub fn arrive(
        &mut self, now: u64, from: End, to: End, segment: &Segment, data: &[u8], random: u32, wire: &mut impl Wire,
    ) -> bool {
        let known = self.used_ones().position(|entry| {
            entry.used && !entry.listening && entry.connection.state != State::Closed
                && entry.own == to && entry.other == from
        });
        if let Some(index) = known {
            // A new call may use the ends of a connection that is over.
            let entry = self.at(index);
            let is_over = entry.connection.state == State::Lingering && entry.connection.is_left;
            if !(is_over && segment.flags & (SYN | ACK | RST) == SYN) {
                let before = entry.connection.changes;
                let is_right = entry.connection.receive(now, segment, data);
                let any = entry.connection.changes != before;
                if !is_right {
                    self.refuse(from, to, segment, data, wire);
                }
                self.has_work = true;
                let entry = self.get(index);
                if any && entry.waits_at != 0 {
                    // The program that listens is the one who waits.
                    let listener = entry.waits_at - 1;
                    let connection = &mut self.at(listener).connection;
                    connection.changes = connection.changes.wrapping_add(1);
                }
                // Losses are told as soon as they are seen.
                if self.get(index).connection.is_urgent() {
                    self.send_from(index, now, wire);
                }
                return any;
            }
            entry.connection.close(0);
            *entry = Entry::FREE;
        }
        match self.listener(from, to) {
            Some(listener) if segment.flags & (SYN | ACK | RST) == SYN => {
                let waiting = self.used_ones().filter(|entry| entry.used && entry.waits_at == listener + 1).count();
                // Who is not answered calls again.
                if waiting < self.get(listener).most_waiting {
                    if let Ok(index) = self.create(0) {
                        let entry = self.at(index);
                        (entry.own, entry.other, entry.waits_at) = (to, from, listener + 1);
                        entry.connection.answer(random, segment);
                        self.has_work = true;
                    }
                }
            }
            _ => self.refuse(from, to, segment, data, wire),
        }
        false
    }

    /// Who listens for a call. Those that share a port share the calls.
    fn listener(&self, from: End, to: End) -> Option<usize> {
        // Who has taken just this address comes first.
        [to.address, 0].into_iter().find_map(|address| {
            let own = End { address, ..to };
            let listens = |entry: &Entry| entry.used && entry.network == 0 && entry.listening && entry.own == own;
            let all = || self.used_ones().enumerate().filter(|(_, entry)| listens(entry));
            all().nth(choose(from, all().count())).map(|(place, _)| place)
        })
    }

    fn refuse(&self, from: End, to: End, segment: &Segment, data: &[u8], wire: &mut impl Wire) {
        if let Some(answer) = segment.reset(data.len()) {
            wire.send(to, from, &answer, &Bytes::EMPTY, 0, 0);
        }
    }

    fn send_from(&mut self, index: usize, now: u64, wire: &mut impl Wire) -> bool {
        let Entry { own, other, connection, .. } = self.at(index);
        connection.output(now, |segment, bytes, offset, length| wire.send(*own, *other, segment, bytes, offset, length))
    }

    /// Whether `poll` has something to do.
    pub fn is_due(&self, now: u64) -> bool {
        self.has_work || now >= self.next
    }

    /// Send what may be sent and do what the clock says. True if a program could
    /// notice something.
    pub fn poll(&mut self, now: u64, wire: &mut impl Wire) -> bool {
        if !self.is_due(now) {
            return false;
        }
        (self.has_work, self.next) = (false, u64::MAX);
        let mut any = false;
        for index in 0..self.top {
            let entry = self.at(index);
            if !entry.used || entry.listening {
                continue;
            }
            let before = entry.connection.changes;
            entry.connection.check_time(now);
            any |= entry.connection.changes != before;
            // Without room in the network, try again next time.
            let all = self.send_from(index, now, wire);
            self.has_work |= !all;
            let entry = self.at(index);
            // Calls that broke before anyone accepted them are forgotten too.
            let is_lost = entry.waits_at != 0 && entry.connection.error != 0;
            if entry.connection.state == State::Closed && (entry.connection.is_left || is_lost) {
                entry.connection.drop_input();
                *entry = Entry::FREE;
                continue;
            }
            self.next = self.next.min(self.get(index).connection.next());
        }
        any
    }
}

#[cfg(test)]
impl Table {
    pub fn used(&self) -> usize {
        self.used_ones().filter(|entry| entry.used).count()
    }
}
