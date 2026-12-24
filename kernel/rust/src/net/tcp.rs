//! One TCP connection (RFC 9293), without its addresses. Nothing here waits:
//! `receive` takes a segment in, `output` sends what may be sent now, and
//! `next` tells when the clock has something to do.
//!
//! Small pieces are sent at once (no Nagle algorithm), and what arrived is
//! confirmed as soon as the arrived segments were read.

pub mod table;

use super::bytes::{Bytes, MOST};
use super::packet::{put, read16, read32};

const MILLISECOND: u64 = 1_000_000;
const SECOND: u64 = 1000 * MILLISECOND;
const FIRST_WAIT: u64 = SECOND;
const SHORTEST_WAIT: u64 = 200 * MILLISECOND;
const LONGEST_WAIT: u64 = 60 * SECOND;
/// How often to repeat the first segment, and any other one.
const FIRST_TRIES: u8 = 6;
const TRIES: u8 = 12;
/// How long an ended connection keeps old segments away from new ones, and how
/// long to wait for the end of the other side.
const LINGER: u64 = 60 * SECOND;

pub const HEADER: usize = 20;
/// The header with the options of the first segment.
pub const LONGEST_HEADER: usize = 28;
/// The most data in one segment.
pub const SEGMENT_DATA: u32 = 1460;
/// What the other side takes if it says nothing.
const DEFAULT_DATA: u32 = 536;
/// Windows are counted in units of 1 << 3 bytes, so that `MOST` can be told.
const SCALE: u8 = 3;
const _: () = assert!(MOST >> SCALE <= u16::MAX as u32);

pub const FIN: u8 = 1;
pub const SYN: u8 = 2;
pub const RST: u8 = 4;
const PSH: u8 = 8;
pub const ACK: u8 = 16;

pub const ECONNREFUSED: i64 = -111;
const ECONNRESET: i64 = -104;
const ETIMEDOUT: i64 = -110;

/// The header of a segment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Segment {
    pub sequence: u32,
    pub confirmed: u32,
    pub flags: u8,
    pub window: u16,
    /// The most data that the sender takes in one segment.
    pub most: Option<u16>,
    pub scale: Option<u8>,
}

impl Segment {
    /// Read a segment: its ports, header and data.
    pub fn read(bytes: &[u8]) -> Option<(u16, u16, Self, &[u8])> {
        let start = usize::from(*bytes.get(12)? >> 4) * 4;
        let mut options = bytes.get(HEADER..start)?;
        let mut segment = Self {
            sequence: read32(bytes, 4)?, confirmed: read32(bytes, 8)?, flags: *bytes.get(13)?,
            window: read16(bytes, 14)?, most: None, scale: None,
        };
        loop {
            options = match options {
                [1, rest @ ..] => rest,
                [2, 4, a, b, rest @ ..] => {
                    segment.most = Some(u16::from_be_bytes([*a, *b]));
                    rest
                }
                [3, 3, scale, rest @ ..] => {
                    segment.scale = Some((*scale).min(14));
                    rest
                }
                [2..=255, length @ 2..=255, ..] => options.get(usize::from(*length)..).unwrap_or(&[]),
                _ => break,
            };
        }
        Some((read16(bytes, 0)?, read16(bytes, 2)?, segment, bytes.get(start..)?))
    }

    pub fn header_length(&self) -> usize {
        if self.most.is_some() { LONGEST_HEADER } else { HEADER }
    }

    /// Write the header, with an empty checksum.
    pub fn write(&self, source: u16, target: u16, bytes: &mut [u8]) {
        put(bytes, 0, &source.to_be_bytes());
        put(bytes, 2, &target.to_be_bytes());
        put(bytes, 4, &self.sequence.to_be_bytes());
        put(bytes, 8, &self.confirmed.to_be_bytes());
        put(bytes, 12, &[(self.header_length() / 4 << 4) as u8, self.flags]);
        put(bytes, 14, &self.window.to_be_bytes());
        put(bytes, 16, &[0; 4]);
        if let Some(most) = self.most {
            put(bytes, 20, &[2, 4]);
            put(bytes, 22, &most.to_be_bytes());
            put(bytes, 24, &match self.scale { Some(scale) => [1, 3, 3, scale], None => [1; 4] });
        }
    }

    /// The answer to a segment that belongs to no connection.
    pub fn reset(&self, length: usize) -> Option<Self> {
        if self.flags & RST != 0 {
            return None;
        }
        let ends = (self.flags & SYN != 0) as u32 + (self.flags & FIN != 0) as u32;
        let (sequence, confirmed, flags) = if self.flags & ACK != 0 {
            (self.confirmed, 0, RST)
        } else {
            (0, self.sequence.wrapping_add(length as u32 + ends), RST | ACK)
        };
        Some(Self { sequence, confirmed, flags, window: 0, most: None, scale: None })
    }
}

/// Whether one place in a stream comes after another.
fn after(one: u32, other: u32) -> bool {
    (one.wrapping_sub(other) as i32) > 0
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    /// Has sent the first segment, and waits for that of the other side.
    Calling,
    /// Has got the first segment and answers it.
    Answering,
    Open,
    /// Both sides have ended. Only repeated segments may still come.
    Lingering,
    Closed,
}

/// Data beyond a gap.
const PIECES: usize = 8;

pub struct Connection {
    pub state: State,
    /// Why it ended, until someone has heard it.
    pub error: i64,
    /// Counts everything that a waiting program could notice.
    pub changes: u32,

    /// What was not confirmed yet, from `confirmed` on.
    outgoing: Bytes,
    outgoing_length: u32,
    /// The first place that the other side has not confirmed.
    confirmed: u32,
    /// The next place to send, which goes back when segments are repeated.
    next: u32,
    /// The end of all that was sent.
    furthest: u32,
    /// The first segment was not confirmed.
    opens: bool,
    /// Nothing more will be sent after `outgoing`.
    pub ended_out: bool,
    end_confirmed: bool,
    /// This side ended first.
    was_first: bool,

    /// How much the other side takes, and the segment that said so.
    window: u32,
    window_from: (u32, u32),
    scale: u8,
    /// Whether both sides count windows in units.
    scales: bool,
    most: u32,
    /// How much may be on the way, from what the network seems to carry.
    allowed: u32,
    threshold: u32,
    repeats: u8,
    /// Until this is confirmed, more losses belong to the same event.
    recovering: Option<u32>,
    /// Send the first unconfirmed segment again.
    resend: bool,
    /// Ask about an empty window.
    probe: bool,

    /// When to repeat, and how long to wait for an answer.
    timer: u64,
    wait: u64,
    tries: u8,
    /// The smoothed time to the other side and back, and how much it varies.
    smooth: u64,
    varies: u64,
    /// The place whose confirmation is timed, and when it was sent.
    timed: Option<(u32, u64)>,
    /// When to forget the connection.
    expires: u64,

    incoming: Bytes,
    /// The bytes that can be read.
    pub ready: u32,
    /// The next place that is expected.
    expected: u32,
    /// The end of the window that was told.
    told: u32,
    pieces: [(u32, u32); PIECES],
    /// Where the other side ends.
    end_at: Option<u32>,
    /// Everything up to the end was received.
    pub ended_in: bool,
    /// The program does not want to read any more.
    deaf: bool,
    /// No program has it open.
    pub is_left: bool,
    /// Confirm now, or after the segments that have arrived already.
    confirm_now: bool,
    confirm: bool,
}

impl Connection {
    /// The number of its state on Linux, or `None` if there is no connection.
    fn number(&self) -> Option<u8> {
        Some(match (self.state, self.ended_out, self.ended_in) {
            (State::Closed, ..) => return None,
            (State::Calling, ..) => 2,
            (State::Answering, ..) => 3,
            (State::Lingering, ..) => 6,
            (State::Open, false, false) => 1,
            (State::Open, false, true) => 8,
            (State::Open, true, false) => if self.end_confirmed { 5 } else { 4 },
            (State::Open, true, true) => if self.was_first { 11 } else { 9 },
        })
    }

    pub const CLOSED: Self = Self {
        state: State::Closed, error: 0, changes: 0, outgoing: Bytes::EMPTY, outgoing_length: 0, confirmed: 0,
        next: 0, furthest: 0, opens: true, ended_out: false, end_confirmed: false, was_first: false, window: 0,
        window_from: (0, 0), scale: 0, scales: false, most: DEFAULT_DATA, allowed: 0, threshold: u32::MAX,
        repeats: 0, recovering: None, resend: false, probe: false, timer: u64::MAX, wait: FIRST_WAIT, tries: 0, smooth: 0,
        varies: 0, timed: None, expires: u64::MAX, incoming: Bytes::EMPTY, ready: 0, expected: 0, told: 0,
        pieces: [(0, 0); PIECES], end_at: None, ended_in: false, deaf: false, is_left: false, confirm_now: false, confirm: false,
    };

    /// Call another computer. `first` should be hard to guess.
    pub fn call(&mut self, first: u32) {
        (self.state, self.confirmed, self.next, self.furthest) = (State::Calling, first, first, first);
    }

    /// Answer a call.
    pub fn answer(&mut self, first: u32, segment: &Segment) {
        self.call(first);
        self.state = State::Answering;
        self.learn(segment);
    }

    /// Read the first segment of the other side.
    fn learn(&mut self, segment: &Segment) {
        self.expected = segment.sequence.wrapping_add(1);
        self.told = self.expected;
        self.most = segment.most.map_or(DEFAULT_DATA, |most| u32::from(most).clamp(64, SEGMENT_DATA));
        self.scales = segment.scale.is_some();
        self.scale = segment.scale.unwrap_or(0);
        self.window = segment.window.into();
        self.window_from = (segment.sequence, segment.confirmed);
        self.allowed = 10 * self.most;
    }

    fn note(&mut self) {
        self.changes = self.changes.wrapping_add(1);
    }

    fn give_back(&mut self) {
        self.outgoing.free();
        self.outgoing_length = 0;
        (self.timer, self.confirm, self.confirm_now, self.resend) = (u64::MAX, false, false, false);
    }

    /// End it at once. What arrived before can still be read, unless there was
    /// an error.
    pub fn close(&mut self, error: i64) {
        self.state = State::Closed;
        self.error = error;
        self.give_back();
        if error != 0 {
            self.drop_input();
        }
        (self.ended_in, self.ended_out, self.expires) = (true, true, u64::MAX);
        self.note();
    }

    /// Read nothing any more.
    pub fn drop_input(&mut self) {
        self.deaf = true;
        self.incoming.free();
        self.ready = 0;
        self.pieces = [(0, 0); PIECES];
    }

    /// The bytes that can be written now.
    pub fn room(&self) -> u32 {
        MOST - self.outgoing_length
    }

    /// Add bytes to send. False if there is not enough memory.
    pub fn write(&mut self, length: u32, copy: impl FnMut(*mut u8, usize, usize)) -> bool {
        let done = self.outgoing.write(self.outgoing_length, length, copy);
        if done {
            self.outgoing_length += length;
        }
        done
    }

    /// Read bytes that are ready, and drop them if this is not only a look.
    pub fn read(&mut self, length: u32, look: bool, copy: impl FnMut(*const u8, usize, usize)) {
        self.incoming.read(0, length, copy);
        if look {
            return;
        }
        self.incoming.skip(length);
        self.ready -= length;
        // Tell when there is much more room than the other side knows.
        if self.state == State::Open && !self.ended_in && self.window_end().wrapping_sub(self.told) >= MOST / 4 {
            self.confirm_now = true;
        }
    }

    /// Send nothing after what was written.
    pub fn end_output(&mut self) {
        if !self.ended_out {
            self.ended_out = true;
            self.note();
        }
    }

    /// The program is gone. Wait only so long for the other side.
    pub fn leave(&mut self, now: u64) {
        self.end_output();
        self.drop_input();
        self.is_left = true;
        if self.state == State::Open && self.end_confirmed {
            self.expires = now + LINGER;
        }
    }

    /// The end of what is held in `outgoing`.
    fn written(&self) -> u32 {
        self.confirmed.wrapping_add(self.outgoing_length)
    }

    fn window_end(&self) -> u32 {
        self.expected.wrapping_add(MOST - self.ready)
    }

    /// When the clock has something to do.
    pub fn next(&self) -> u64 {
        self.timer.min(self.expires)
    }

    /// Whether something is to be sent without waiting for more segments.
    pub fn is_urgent(&self) -> bool {
        self.confirm_now || self.resend
    }

    /// Take a segment in. False if it deserves a reset.
    pub fn receive(&mut self, now: u64, segment: &Segment, data: &[u8]) -> bool {
        match self.state {
            State::Calling => self.receive_answer(now, segment),
            State::Closed => false,
            _ => self.receive_more(now, segment, data),
        }
    }

    fn receive_answer(&mut self, now: u64, segment: &Segment) -> bool {
        let confirms = segment.flags & ACK != 0;
        if confirms && segment.confirmed != self.confirmed.wrapping_add(1) {
            return false;
        }
        if segment.flags & RST != 0 {
            if confirms {
                self.close(ECONNREFUSED);
            }
            return true;
        }
        // Two computers that call each other at once are not supported.
        if confirms && segment.flags & SYN != 0 {
            self.learn(segment);
            self.open(now, segment.confirmed);
            self.confirm_now = true;
        }
        true
    }

    /// The first segment was confirmed.
    fn open(&mut self, now: u64, confirmed: u32) {
        self.measure(now, confirmed);
        (self.state, self.opens, self.timer, self.tries) = (State::Open, false, u64::MAX, 0);
        (self.confirmed, self.next, self.furthest) = (confirmed, confirmed, confirmed);
        self.note();
    }

    fn receive_more(&mut self, now: u64, segment: &Segment, mut data: &[u8]) -> bool {
        let mut from = segment.sequence;
        let end = from.wrapping_add(data.len() as u32);
        let ends = segment.flags & FIN != 0;
        if segment.flags & SYN != 0 {
            // Repeated, or not from the other side.
            if self.state == State::Answering { self.next = self.confirmed } else { self.confirm_now = true }
            return true;
        }
        if after(from, self.told) || after(self.expected, end) {
            self.confirm_now |= segment.flags & RST == 0;
            return true;
        }
        if segment.flags & RST != 0 {
            if from == self.expected {
                self.close(if self.state == State::Lingering { 0 } else { ECONNRESET });
            } else {
                self.confirm_now = true;
            }
            return true;
        }
        if segment.flags & ACK == 0 {
            return true;
        }
        if self.state == State::Answering {
            if segment.confirmed != self.confirmed.wrapping_add(1) {
                return false;
            }
            self.open(now, segment.confirmed);
        }
        if after(segment.confirmed, self.furthest) {
            self.confirm_now = true;
            return true;
        }
        self.receive_confirmation(now, segment, data.is_empty() && !ends);
        if data.is_empty() && !ends {
            return true;
        }

        // Drop what came before, and what is too much.
        let known = self.expected.wrapping_sub(from);
        if known as i32 > 0 {
            data = data.get(known as usize..).unwrap_or(&[]);
            from = self.expected;
            // Whoever repeats has missed an answer.
            self.confirm_now = true;
        }
        if self.is_left && !data.is_empty() {
            self.close(0);
            return false;
        }
        let room = self.told.wrapping_sub(from) as usize;
        if ends && data.len() <= room && self.end_at.is_none() {
            self.end_at = Some(end);
        }
        data = data.get(..room.min(data.len())).unwrap_or(&[]);
        if self.ended_in {
            self.confirm_now = true;
            return true;
        }
        let offset = from.wrapping_sub(self.expected);
        let is_stored = self.deaf || self.incoming.write(self.ready + offset, data.len() as u32, |place, done, part| {
            if let Some(source) = data.get(done..done + part) {
                // SAFETY: the place has room for `part` bytes.
                unsafe { core::ptr::copy_nonoverlapping(source.as_ptr(), place, part) };
            }
        });
        if !is_stored {
            return true; // It will come again.
        }
        if offset != 0 {
            self.confirm_now = true;
        }
        self.confirm = true;
        self.add_piece(from, from.wrapping_add(data.len() as u32));
        if self.end_at == Some(self.expected) {
            self.expected = self.expected.wrapping_add(1);
            self.told = self.told.wrapping_add(1);
            self.ended_in = true;
            self.confirm_now = true;
            self.note();
            self.finish(now);
        }
        true
    }

    /// Remember that these places were received.
    fn add_piece(&mut self, mut from: u32, mut to: u32) {
        if from == to {
            return;
        }
        for piece in &mut self.pieces {
            let (start, end) = *piece;
            if start != end && !after(start, to) && !after(from, end) {
                from = if after(from, start) { start } else { from };
                to = if after(end, to) { end } else { to };
                *piece = (0, 0);
            }
        }
        if from == self.expected {
            let count = to.wrapping_sub(from);
            self.expected = to;
            if !self.deaf {
                self.ready += count;
            }
            self.note();
        } else if let Some(piece) = self.pieces.iter_mut().find(|(start, end)| start == end) {
            // Without a free place it is forgotten and comes again.
            *piece = (from, to);
        }
    }

    fn receive_confirmation(&mut self, now: u64, segment: &Segment, is_plain: bool) {
        let window = u32::from(segment.window) << self.scale;
        let from = (segment.sequence, segment.confirmed);
        let is_same = window == self.window;
        if after(from.0, self.window_from.0) || from.0 == self.window_from.0 && !after(self.window_from.1, from.1) {
            if window > self.window {
                self.tries = 0;
            }
            (self.window, self.window_from) = (window, from);
        }
        let count = segment.confirmed.wrapping_sub(self.confirmed);
        if count as i32 > 0 {
            self.confirm_output(now, segment.confirmed, count);
        } else if count == 0 && is_plain && is_same && self.furthest != self.confirmed {
            self.repeats = self.repeats.saturating_add(1);
            if self.recovering.is_some() {
                // Another segment has left the network.
                self.allowed = self.allowed.saturating_add(self.most);
            } else if self.repeats == 3 {
                self.lose();
                self.allowed = self.threshold + 3 * self.most;
                (self.recovering, self.resend) = (Some(self.furthest), true);
            }
        }
        // An empty window is asked about again even if this answers.
        if self.furthest == self.confirmed {
            self.tries = 0;
        }
    }

    /// The network could not carry what was on the way.
    fn lose(&mut self) {
        let on_the_way = self.furthest.wrapping_sub(self.confirmed);
        self.threshold = (on_the_way / 2).max(2 * self.most);
        self.timed = None;
    }

    fn confirm_output(&mut self, now: u64, confirmed: u32, count: u32) {
        self.measure(now, confirmed);
        let data = count.min(self.outgoing_length);
        self.end_confirmed |= count > data;
        self.outgoing.skip(data);
        self.outgoing_length -= data;
        self.confirmed = confirmed;
        if after(confirmed, self.next) {
            self.next = confirmed;
        }
        match self.recovering {
            Some(until) if after(until, confirmed) => {
                // The next segment is missing too.
                self.resend = true;
                self.allowed = self.allowed.saturating_sub(count).max(self.most) + self.most;
            }
            Some(_) => (self.allowed, self.recovering) = (self.threshold, None),
            None if self.allowed < self.threshold => self.allowed += count.min(2 * self.most),
            None => {
                let step = (u64::from(self.most) * u64::from(count) / u64::from(self.allowed.max(1))) as u32;
                self.allowed = self.allowed.saturating_add(step.max(1)).min(1 << 30);
            }
        }
        (self.repeats, self.tries) = (0, 0);
        self.timer = if self.furthest == confirmed { u64::MAX } else { now + self.wait };
        self.note();
        self.finish(now);
    }

    /// Look at whether both sides have ended.
    fn finish(&mut self, now: u64) {
        if !self.end_confirmed || self.state != State::Open {
            return;
        }
        if !self.ended_in {
            // A program may read on for as long as it likes.
            self.expires = if self.is_left { now + LINGER } else { u64::MAX };
        } else if self.was_first {
            self.give_back();
            (self.state, self.confirm_now, self.expires) = (State::Lingering, true, now + LINGER);
            self.note();
        } else {
            self.close(0);
        }
    }

    /// Learn from a confirmation how long the way is.
    fn measure(&mut self, now: u64, confirmed: u32) {
        let Some((_, sent)) = self.timed.filter(|&(place, _)| !after(place, confirmed)) else { return };
        self.timed = None;
        let time = now.saturating_sub(sent).max(1);
        if self.smooth == 0 {
            (self.smooth, self.varies) = (time, time / 2);
        } else {
            self.varies = (3 * self.varies + self.smooth.abs_diff(time)) / 4;
            self.smooth = (7 * self.smooth + time) / 8;
        }
        self.wait = (self.smooth + 4 * self.varies).clamp(SHORTEST_WAIT, LONGEST_WAIT);
    }

    /// Do what the clock says.
    pub fn check_time(&mut self, now: u64) {
        if now >= self.expires {
            return self.close(0);
        }
        if now < self.timer {
            return;
        }
        self.tries += 1;
        if self.tries > if self.opens { FIRST_TRIES } else { TRIES } {
            return self.close(ETIMEDOUT);
        }
        self.wait = (self.wait * 2).min(LONGEST_WAIT);
        self.timer = now + self.wait;
        if self.furthest == self.confirmed && !self.opens {
            // The window is empty. An old place makes the other side answer.
            self.probe = true;
            return;
        }
        if self.opens {
            (self.next, self.timed) = (self.confirmed, None);
            return;
        }
        self.lose();
        (self.allowed, self.next) = (self.most, self.confirmed);
        (self.recovering, self.repeats, self.resend) = (None, 0, false);
    }

    /// Send what may be sent now. `emit` gets each header, and the bytes to put
    /// after it: where they start in the stored ones, and how many. It returns
    /// false if the network has no room, and then this returns false too.
    pub fn output(&mut self, now: u64, mut emit: impl FnMut(&Segment, &Bytes, u32, u32) -> bool) -> bool {
        match self.state {
            State::Closed => return true,
            State::Calling | State::Answering => {
                if self.next != self.confirmed {
                    return true;
                }
                let is_answer = self.state == State::Answering;
                let segment = Segment {
                    sequence: self.confirmed, confirmed: self.expected,
                    flags: if is_answer { SYN | ACK } else { SYN },
                    window: MOST.min(u16::MAX.into()) as u16, most: Some(SEGMENT_DATA as u16),
                    scale: (!is_answer || self.scales).then_some(SCALE),
                };
                if !emit(&segment, &self.outgoing, 0, 0) {
                    return false;
                }
                if is_answer {
                    self.told = self.expected.wrapping_add(segment.window.into());
                }
                self.next = self.confirmed.wrapping_add(1);
                self.furthest = self.next;
                self.timed = (self.tries == 0).then_some((self.next, now));
                self.timer = now + self.wait;
                return true;
            }
            State::Open | State::Lingering => {}
        }
        if self.resend {
            let length = self.outgoing_length.min(self.most);
            if !self.send(self.confirmed, length, &mut emit) {
                return false;
            }
            (self.resend, self.timer) = (false, now + self.wait);
        }
        if self.probe {
            if !self.send_plain(self.confirmed.wrapping_sub(1), &mut emit) {
                return false;
            }
            self.probe = false;
        }
        while self.state == State::Open {
            let offset = self.next.wrapping_sub(self.confirmed);
            // After the end was sent, `next` is one further than the data.
            let Some(left) = self.outgoing_length.checked_sub(offset) else { break };
            let usable = self.window.min(self.allowed).saturating_sub(offset);
            let length = left.min(self.most).min(usable);
            let ends = self.ended_out && length == left && !self.end_confirmed;
            if length == 0 && !ends {
                break;
            }
            // Do not cut segments small only because the window is. More room
            // comes when something is confirmed.
            if length < left.min(self.most) && offset != 0 {
                break;
            }
            if !self.send(self.next, length, &mut emit) {
                return false;
            }
            self.next = self.next.wrapping_add(length + u32::from(ends));
            if after(self.next, self.furthest) {
                self.furthest = self.next;
                self.timed = self.timed.or(Some((self.next, now)));
                self.was_first |= ends && !self.ended_in;
            }
            if self.timer == u64::MAX {
                self.timer = now + self.wait;
            }
        }
        let waits = self.outgoing_length != 0 || self.furthest != self.confirmed;
        if waits && self.timer == u64::MAX && self.state == State::Open {
            self.timer = now + self.wait;
        }
        if (self.confirm || self.confirm_now) && !self.send_plain(self.furthest, &mut emit) {
            return false;
        }
        true
    }

    fn send_plain(&mut self, place: u32, emit: &mut impl FnMut(&Segment, &Bytes, u32, u32) -> bool) -> bool {
        let segment = self.header(place, ACK);
        let sent = emit(&segment, &self.outgoing, 0, 0);
        if sent {
            self.has_told(&segment);
        }
        sent
    }

    /// Send data from `place` on, with the end of the stream if it is reached.
    fn send(&mut self, place: u32, length: u32, emit: &mut impl FnMut(&Segment, &Bytes, u32, u32) -> bool) -> bool {
        let last = place.wrapping_add(length) == self.written();
        let mut flags = ACK;
        if last && length != 0 {
            flags |= PSH;
        }
        if last && self.ended_out && !self.end_confirmed {
            flags |= FIN;
        }
        let segment = self.header(place, flags);
        let sent = emit(&segment, &self.outgoing, place.wrapping_sub(self.confirmed), length);
        if sent {
            self.has_told(&segment);
        }
        sent
    }

    fn header(&self, sequence: u32, flags: u8) -> Segment {
        // A window never gets smaller at its end, only by what arrives.
        let end = if after(self.told, self.window_end()) { self.told } else { self.window_end() };
        let window = if self.ended_in { 0 } else { end.wrapping_sub(self.expected) };
        let window = (window >> if self.scales { SCALE } else { 0 }).min(u16::MAX.into()) as u16;
        Segment { sequence, confirmed: self.expected, flags, window, most: None, scale: None }
    }

    fn has_told(&mut self, segment: &Segment) {
        let window = u32::from(segment.window) << if self.scales { SCALE } else { 0 };
        let end = segment.confirmed.wrapping_add(window);
        if after(end, self.told) {
            self.told = end;
        }
        (self.confirm, self.confirm_now) = (false, false);
    }

    /// The segment that ends the connection for the other side at once.
    pub fn reset(&self) -> Option<Segment> {
        matches!(self.state, State::Answering | State::Open).then(|| self.header(self.furthest, RST | ACK))
    }
}

#[cfg(test)]
#[path = "tcp/tests.rs"]
mod tests;
