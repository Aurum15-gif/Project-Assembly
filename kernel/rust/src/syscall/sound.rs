//! `/dev/snd`: how programs play and record sound, in the format of ALSA.
//!
//! A program writes into one buffer, which the sound device reads directly. So
//! what is written is heard as soon as everything before it was played, and
//! nothing is copied or collected in between. What the microphone sends goes into
//! another buffer as soon as the kernel hears of it.

use crate::bus::xhci::audio::{CHANNELS, FRAME_BYTES, RATE};

/// The buffer, in frames. It lasts a third of a second.
pub const FRAMES: u64 = 16384;
pub const BUFFER_BYTES: usize = (FRAMES * FRAME_BYTES) as usize;

const EAGAIN: i64 = -11;
const EFAULT: i64 = -14;
const EBUSY: i64 = -16;
const EINVAL: i64 = -22;
const ENOTTY: i64 = -25;
const EPIPE: i64 = -32;
const EBADFD: i64 = -77;
const ENXIO: i64 = -6;
const ENOENT: i64 = -2;
const ENODEV: i64 = -19;
const SECOND: u64 = 1_000_000_000;

/// The way that sound goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Way {
    Play = 0,
    Record = 1,
}

/// The program's memory, the buffer and the sound device.
pub trait Machine {
    fn load(&self, address: u64, bytes: &mut [u8]) -> Option<()>;
    fn store(&mut self, address: u64, bytes: &[u8]) -> Option<()>;
    /// Copy sound of the program to this place in the buffer, or recorded sound from
    /// there to the program.
    fn copy(&mut self, way: Way, place: u64, address: u64, bytes: u64) -> Option<()>;
    fn clear(&mut self, place: u64, bytes: u64);
    /// Whether the device is still plugged in.
    fn is_there(&self) -> bool;
    /// Frames played or recorded since the last `silence`.
    fn played(&self) -> u64;
    /// Play a buffer of `size` frames up to this position. If more may follow, a
    /// packet that is not full can wait for it. A microphone just goes on recording.
    fn play(&mut self, size: u64, until: u64, is_last: bool);
    fn silence(&mut self);
    /// Whether the device may still read the buffer after `silence`.
    fn is_stopping(&self) -> bool;
    /// Nanoseconds since the start, and the wall clock at the start.
    fn time(&self) -> [u64; 2];
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
enum State {
    Open = 0,
    /// The size of the buffer is chosen.
    SetUp = 1,
    Prepared = 2,
    Running = 3,
    /// The program was too slow.
    Late = 4,
    /// Playing what is left, or stopped with a rest to read.
    Draining = 5,
    /// The device was unplugged.
    Gone = 8,
}

/// How a program wants to be told and when to start and stop, in frames.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Wishes {
    /// Whether to tell when something was played.
    tells_time: bool,
    wall_clock: bool,
    least_room: u64,
    start: u64,
    stop: u64,
    silence_below: u64,
    silence: u64,
}

impl Wishes {
    const NONE: Self = Self {
        tells_time: false, wall_clock: true, least_room: 1, start: 1, stop: 0, silence_below: 0, silence: 0,
    };
}

/// The one stream of sound for each way. Positions count frames since it was
/// prepared.
pub struct Stream {
    way: Way,
    /// The open file that has it.
    pub owner: Option<usize>,
    state: State,
    period: u64,
    size: u64,
    wishes: Wishes,
    /// How far the program is: what it has written, or read if it records.
    written: u64,
    /// How far the device is: what it has played or recorded.
    played: u64,
    /// When `played` was looked at, and when the state changed last.
    looked: u64,
    changed: u64,
    /// The most room that there was since the program asked last.
    most_room: u64,
}

/// The physical address of a part of the buffer that a program wants to map.
/// The other things to map are left out: programs then ask with an ioctl.
#[cfg(any(test, target_os = "none"))]
pub fn mapping(start: u64, offset: u64, bytes: u64) -> Option<u64> {
    (offset.checked_add(bytes)? <= BUFFER_BYTES as u64).then(|| start + offset)
}

/// Choosing the format, and getting ready to play.
pub const WAITING: [u32; 2] = [0xC260_4111, 0x4140];

/// `struct snd_pcm_hw_params` in words.
type Parameters = [u32; 152];

impl Stream {
    pub const fn new(way: Way) -> Self {
        Self {
            way, owner: None, state: State::Open, period: 0, size: 0, wishes: Wishes::NONE, written: 0, played: 0,
            looked: 0, changed: 0, most_room: 0,
        }
    }

    /// The state as `poll` and `epoll` compare it.
    pub fn activity(&self) -> u32 {
        (self.played as u32).wrapping_mul(16).wrapping_add(self.state as u32)
    }

    /// Give it to an open file.
    pub fn open(&mut self, file: usize) {
        *self = Self { owner: Some(file), ..Self::new(self.way) };
    }

    pub fn close(&mut self, file: usize, machine: &mut impl Machine) {
        if self.owner == Some(file) {
            machine.silence();
            *self = Self::new(self.way);
        }
    }

    /// Positions grow only up to here, as on Linux: a power of two times the
    /// size.
    fn boundary(&self) -> u64 {
        const MOST: u64 = i64::MAX as u64;
        let mut boundary = self.size.max(1);
        while boundary * 2 <= MOST - self.size {
            boundary *= 2;
        }
        boundary
    }

    /// The frames that the program can write or read now. More than the buffer has if
    /// it is late.
    fn room(&self) -> u64 {
        match self.way {
            Way::Play => (self.played + self.size).saturating_sub(self.written),
            Way::Record => self.played.saturating_sub(self.written),
        }
    }

    /// The frames that were written but not played, or recorded but not read.
    fn delay(&self) -> u64 {
        match self.way {
            Way::Play => self.written.wrapping_sub(self.played),
            Way::Record => self.room(),
        }
    }

    fn change(&mut self, state: State, machine: &impl Machine) {
        let [now, _] = machine.time();
        (self.state, self.changed) = (state, now);
    }

    /// See what was played, and let the device go on. True if a program may have
    /// waited for that.
    pub fn advance(&mut self, machine: &mut impl Machine) -> bool {
        if self.owner.is_some() && self.state != State::Gone && !machine.is_there() {
            self.change(State::Gone, machine);
            return true;
        }
        if !matches!(self.state, State::Running | State::Draining) {
            return false;
        }
        if (self.way, self.state) == (Way::Record, State::Draining) {
            if self.room() == 0 {
                self.change(State::SetUp, machine);
            }
            return false;
        }
        let played = machine.played().max(self.played);
        let any = played != self.played;
        if any {
            if self.way == Way::Play && self.wishes.silence >= self.boundary() {
                let bytes = self.size * FRAME_BYTES;
                let (from, length) = (self.played * FRAME_BYTES, (played - self.played) * FRAME_BYTES);
                if let Some(place) = from.checked_rem(bytes) {
                    let first = length.min(bytes - place);
                    machine.clear(place, first);
                    machine.clear(0, (length - first).min(bytes));
                }
            }
            self.played = played;
            [self.looked, _] = machine.time();
            self.most_room = self.most_room.max(self.room());
        }
        // The device tells nothing if it lost the very last packet.
        let [now, _] = machine.time();
        let is_silent = now.saturating_sub(self.looked.max(self.changed)) > SECOND;
        if self.state == State::Draining && (self.played >= self.written || is_silent) {
            machine.silence();
            self.change(State::SetUp, machine);
            return true;
        }
        if self.state == State::Running && self.room() >= self.wishes.stop {
            machine.silence();
            self.change(State::Late, machine);
            return true;
        }
        // Who never wants it to stop hears the buffer again and again.
        let until = if self.wishes.stop > self.size { self.played + self.size } else { self.written };
        machine.play(self.size, until, self.state == State::Draining);
        any && self.room() >= self.wishes.least_room
    }

    /// `poll`: whether there is room for more, and whether something is wrong.
    pub fn readiness(&self) -> [bool; 2] {
        match self.state {
            State::Prepared | State::Running => [self.room() >= self.wishes.least_room, false],
            State::Draining => [self.way == Way::Record, false],
            _ => [true, true],
        }
    }

    fn check_running(&self) -> Result<(), i64> {
        match self.state {
            State::Prepared | State::Running | State::Draining => Ok(()),
            State::Late => Err(EPIPE),
            State::Gone => Err(ENODEV),
            State::Open | State::SetUp => Err(EBADFD),
        }
    }

    fn start(&mut self, machine: &mut impl Machine) -> Result<(), i64> {
        if self.state != State::Prepared {
            return Err(EBADFD);
        }
        if self.way == Way::Play && self.written == self.played && self.wishes.stop <= self.size {
            return Err(EPIPE);
        }
        self.change(State::Running, machine);
        self.looked = self.changed;
        self.advance(machine);
        Ok(())
    }

    /// Take up to so many frames of the program, as far as there is room, or give it
    /// up to so many that were recorded.
    pub fn transfer(&mut self, address: u64, frames: u64, machine: &mut impl Machine) -> Result<u64, i64> {
        self.advance(machine);
        self.check_running()?;
        match (self.way, self.state) {
            (Way::Play, State::Draining) => return Err(EBADFD),
            (Way::Record, State::Prepared) if frames >= self.wishes.start => self.start(machine)?,
            _ => {}
        }
        let mut done = 0;
        while done < frames {
            let Some(place) = self.written.checked_rem(self.size) else { break };
            let part = (frames - done).min(self.room()).min(self.size - place);
            if part == 0 {
                break;
            }
            if machine.copy(self.way, place * FRAME_BYTES, address.wrapping_add(done * FRAME_BYTES), part * FRAME_BYTES).is_none() {
                if done == 0 {
                    return Err(EFAULT);
                }
                break;
            }
            self.written += part;
            done += part;
        }
        if self.way == Way::Play && self.state == State::Prepared && done != 0 && self.written - self.played >= self.wishes.start {
            self.start(machine)?;
        } else if self.state == State::Running {
            self.advance(machine);
        }
        if done == 0 && frames != 0 { Err(EAGAIN) } else { Ok(done) }
    }

    /// The program says how far it has written into the mapped buffer.
    fn set_written(&mut self, written: u64) -> Result<(), i64> {
        // Also before there is a buffer.
        if written == self.written {
            return Ok(());
        }
        let is_right = match self.way {
            Way::Play => written <= self.played + self.size,
            Way::Record => written <= self.played && self.played - written <= self.size,
        };
        if written >= self.boundary() || !is_right {
            return Err(EINVAL);
        }
        self.written = written;
        Ok(())
    }

    /// The time of an event, as the program wants it.
    fn stamp(&self, time: u64, machine: &impl Machine) -> [u64; 2] {
        let [_, epoch] = machine.time();
        let time = if self.wishes.wall_clock && time != 0 { time.saturating_add(epoch) } else { time };
        [time / SECOND, time % SECOND]
    }

    fn set_parameters(&mut self, parameters: &mut Parameters, machine: &mut impl Machine) -> Result<(), i64> {
        if !matches!(self.state, State::Open | State::SetUp | State::Prepared) {
            return Err(EBADFD);
        }
        let (period, size) = choose(parameters)?;
        self.stop(machine);
        machine.clear(0, BUFFER_BYTES as u64);
        (self.period, self.size) = (period, size);
        self.wishes = Wishes { least_room: period, stop: size, ..Wishes::NONE };
        self.change(State::SetUp, machine);
        Ok(())
    }

    fn stop(&mut self, machine: &mut impl Machine) {
        machine.silence();
        (self.written, self.played, self.most_room) = (0, 0, 0);
    }

    /// An ioctl of the program that has the stream, except for those that write
    /// sound. `EAGAIN` for the requests in `WAITING`, which a program may follow with new
    /// sound, until the device no longer reads the buffer: it would play that at once.
    pub fn control(&mut self, request: u32, argument: u64, machine: &mut impl Machine) -> Result<(), i64> {
        self.advance(machine);
        if self.state == State::Gone {
            return Err(ENODEV);
        }
        if WAITING.contains(&request) && machine.is_stopping() {
            return Err(EAGAIN);
        }
        match request {
            0x8004_4100 => put(machine, argument, &0x0002_000Fu32.to_le_bytes()),
            0x8120_4101 => put(machine, argument, &information(self.way)),
            // How to tell the time, and which version the program knows.
            0x4004_4102 | 0x4004_4104 => Ok(()),
            0x4004_4103 => {
                self.wishes.wall_clock = get::<4>(machine, argument)? == [0; 4];
                Ok(())
            }
            0xC260_4110 | 0xC260_4111 => {
                let mut parameters = [0; 152];
                read_words(machine, argument, &mut parameters)?;
                if request == 0xC260_4110 {
                    refine(&mut parameters)?;
                } else {
                    self.set_parameters(&mut parameters, machine)?;
                }
                write_words(machine, argument, &parameters)
            }
            0x4112 => {
                if !matches!(self.state, State::SetUp | State::Prepared) {
                    return Err(EBADFD);
                }
                self.stop(machine);
                self.change(State::Open, machine);
                Ok(())
            }
            0xC088_4113 => self.set_wishes(argument, machine),
            0x8098_4120 | 0xC098_4124 => self.tell_status(argument, machine),
            0x8008_4121 => {
                self.check_running()?;
                put(machine, argument, &self.delay().to_le_bytes())
            }
            0x4122 => self.check_running(),
            0xC088_4123 => self.synchronize(argument, machine),
            0x8018_4132 => {
                let [channel, ..] = get::<4>(machine, argument)?;
                if self.state == State::Open {
                    return Err(EBADFD);
                }
                if channel >= CHANNELS {
                    return Err(EINVAL);
                }
                // The place of its first sample and between two of them, in bits.
                let words = [channel.into(), 0, 0, 0, u32::from(channel) * 16, FRAME_BYTES as u32 * 8];
                write_words(machine, argument, &words)
            }
            0x4140 => match self.state {
                State::Open => Err(EBADFD),
                State::Running | State::Draining => Err(EBUSY),
                _ => {
                    self.stop(machine);
                    self.change(State::Prepared, machine);
                    Ok(())
                }
            },
            // Forget what was written but not played.
            0x4141 => {
                self.check_running()?;
                self.written = self.played;
                Ok(())
            }
            0x4142 => self.start(machine),
            0x4143 => {
                if self.state == State::Open {
                    return Err(EBADFD);
                }
                machine.silence();
                if self.state != State::SetUp {
                    self.change(State::SetUp, machine);
                }
                Ok(())
            }
            0x4144 => self.drain(machine),
            0x4008_4146 | 0x4008_4149 => {
                self.check_running()?;
                let wanted = u64::from_le_bytes(get(machine, argument)?);
                let moved = if request == 0x4008_4146 {
                    let most = match self.way {
                        Way::Play => self.written.saturating_sub(self.played),
                        Way::Record => self.size.saturating_sub(self.room()).min(self.written),
                    };
                    let moved = wanted.min(most);
                    self.written -= moved;
                    moved
                } else {
                    let moved = wanted.min(self.room());
                    self.written += moved;
                    moved
                };
                put(machine, argument, &moved.to_le_bytes())
            }
            // Pausing, and streams that start together.
            0x4004_4145 | 0x4147 | 0x4004_4160 | 0x4161 => Err(EINVAL),
            _ => Err(ENOTTY),
        }
    }

    /// Play the rest. `EAGAIN` until that is done.
    fn drain(&mut self, machine: &mut impl Machine) -> Result<(), i64> {
        match self.state {
            State::Open => Err(EBADFD),
            State::Gone => Err(ENODEV),
            State::SetUp => Ok(()),
            State::Late => {
                self.change(State::SetUp, machine);
                Ok(())
            }
            // What was recorded can still be read, and nothing has to be waited for.
            State::Prepared | State::Running | State::Draining if self.way == Way::Record => {
                machine.silence();
                let state = if self.room() == 0 { State::SetUp } else { State::Draining };
                self.change(state, machine);
                Ok(())
            }
            State::Draining => Err(EAGAIN),
            State::Prepared | State::Running if self.written <= self.played => {
                machine.silence();
                self.change(State::SetUp, machine);
                Ok(())
            }
            State::Prepared | State::Running => {
                self.change(State::Draining, machine);
                self.advance(machine);
                Err(EAGAIN)
            }
        }
    }

    /// `struct snd_pcm_sw_params`.
    fn set_wishes(&mut self, argument: u64, machine: &mut impl Machine) -> Result<(), i64> {
        const KNOWS_CLOCKS: u32 = 0x0002_000C;
        if self.state == State::Open {
            return Err(EBADFD);
        }
        let mut words = [0; 34];
        read_words(machine, argument, &mut words)?;
        let boundary = self.boundary();
        let long = |index: usize| {
            let [low, high] = [index, index + 1].map(|index| words.get(index).copied().unwrap_or(0));
            u64::from(high) << 32 | u64::from(low)
        };
        let [mode, ..] = words;
        let mut wishes = Wishes {
            tells_time: mode == 1, least_room: long(4), start: long(8), stop: long(10), silence_below: long(12),
            silence: long(14), ..self.wishes
        };
        let silence_is_right = if wishes.silence >= boundary {
            wishes.silence_below == 0
        } else {
            wishes.silence <= wishes.silence_below && wishes.silence_below <= self.size
        };
        if mode > 1 || wishes.least_room == 0 || !silence_is_right {
            return Err(EINVAL);
        }
        let [version, clock] = [18, 19].map(|index| words.get(index).copied().unwrap_or(0));
        if version >= KNOWS_CLOCKS {
            wishes.wall_clock = clock == 0;
        }
        self.wishes = wishes;
        if let Some([low, high]) = words.get_mut(16..18) {
            (*low, *high) = (boundary as u32, (boundary >> 32) as u32);
        }
        write_words(machine, argument, &words)
    }

    /// `struct snd_pcm_status`.
    fn tell_status(&mut self, argument: u64, machine: &mut impl Machine) -> Result<(), i64> {
        let mut words = [0u64; 19];
        let ([changed, a], [now, b]) = (self.stamp(self.changed, machine), self.stamp(self.looked, machine));
        let room = if self.state == State::Open { 0 } else { self.room() };
        let known = [
            u64::from(self.state as u32), changed, a, now, b, self.written, self.played,
            self.delay(), room, self.most_room.max(room),
        ];
        for (word, value) in words.iter_mut().zip(known) {
            *word = value;
        }
        self.most_room = 0;
        let mut bytes = [0; 152];
        for (place, word) in bytes.chunks_exact_mut(8).zip(words) {
            place.copy_from_slice(&word.to_le_bytes());
        }
        put(machine, argument, &bytes)
    }

    /// `struct snd_pcm_sync_ptr`: exchange the positions.
    fn synchronize(&mut self, argument: u64, machine: &mut impl Machine) -> Result<(), i64> {
        const LOOK: u32 = 1;
        const TELL_WRITTEN: u32 = 2;
        const TELL_LEAST_ROOM: u32 = 4;
        let [flags] = get::<4>(machine, argument).map(|bytes| [u32::from_le_bytes(bytes)])?;
        if flags & LOOK != 0 {
            self.check_running()?;
        }
        let (written, least_room) = (argument.wrapping_add(72), argument.wrapping_add(80));
        if flags & TELL_WRITTEN == 0 {
            self.set_written(u64::from_le_bytes(get(machine, written)?))?;
            self.advance(machine);
        }
        if flags & TELL_LEAST_ROOM == 0 {
            self.wishes.least_room = u64::from_le_bytes(get(machine, least_room)?).max(1);
        }
        let [seconds, rest] = if self.wishes.tells_time { self.stamp(self.looked, machine) } else { [0; 2] };
        let mut bytes = [0; 128];
        let words = [
            (0, u64::from(self.state as u32)), (8, self.played), (16, seconds), (24, rest), (64, self.written),
            (72, self.wishes.least_room),
        ];
        for (place, word) in words {
            if let Some(place) = bytes.get_mut(place..place + 8) {
                place.copy_from_slice(&word.to_le_bytes());
            }
        }
        put(machine, argument.wrapping_add(8), &bytes)
    }
}

fn put(machine: &mut impl Machine, address: u64, bytes: &[u8]) -> Result<(), i64> {
    machine.store(address, bytes).ok_or(EFAULT)
}

fn get<const LENGTH: usize>(machine: &impl Machine, address: u64) -> Result<[u8; LENGTH], i64> {
    let mut bytes = [0; LENGTH];
    machine.load(address, &mut bytes).ok_or(EFAULT)?;
    Ok(bytes)
}

fn read_words(machine: &impl Machine, address: u64, words: &mut [u32]) -> Result<(), i64> {
    for (index, word) in words.iter_mut().enumerate() {
        *word = u32::from_le_bytes(get(machine, address.wrapping_add(index as u64 * 4))?);
    }
    Ok(())
}

fn write_words(machine: &mut impl Machine, address: u64, words: &[u32]) -> Result<(), i64> {
    for (index, word) in words.iter().enumerate() {
        put(machine, address.wrapping_add(index as u64 * 4), &word.to_le_bytes())?;
    }
    Ok(())
}

/// Texts of the card, padded with NULs.
fn text(bytes: &mut [u8], at: usize, text: &[u8]) {
    if let Some(place) = bytes.get_mut(at..at + text.len()) {
        place.copy_from_slice(text);
    }
}

const NAME: &[u8] = b"USB sound";
/// What programs call the card.
pub const ID: &[u8] = b"Headset";

/// `struct snd_pcm_info`.
fn information(way: Way) -> [u8; 288] {
    let mut bytes = [0; 288];
    text(&mut bytes, 8, &[way as u8]);
    text(&mut bytes, 16, NAME);
    text(&mut bytes, 80, NAME);
    text(&mut bytes, 160, b"subdevice #0");
    // One stream.
    text(&mut bytes, 200, &[1]);
    bytes
}

/// An ioctl on `/dev/snd/controlC0`, which describes the card. It has nothing to
/// adjust. `has` says whether it plays and whether it records.
pub fn control_card(request: u32, argument: u64, machine: &mut impl Machine, has: [bool; 2]) -> Result<(), i64> {
    const NONE: [u8; 4] = (-1i32).to_le_bytes();
    match request {
        0x8004_5500 => put(machine, argument, &0x0002_0009u32.to_le_bytes()),
        0x8178_5501 => {
            let mut bytes = [0; 376];
            text(&mut bytes, 8, ID);
            text(&mut bytes, 24, b"USB-Audio");
            text(&mut bytes, 40, NAME);
            text(&mut bytes, 72, NAME);
            text(&mut bytes, 168, NAME);
            put(machine, argument, &bytes)
        }
        // The list of things to adjust, and news about them.
        0xC050_5510 => {
            put(machine, argument.wrapping_add(8), &[0; 8])
        }
        0xC004_5516 => Ok(()),
        // The next device after this one: only streams exist, and one of them.
        0x8004_5530 => {
            let device = i32::from_le_bytes(get(machine, argument)?);
            put(machine, argument, &if device < 0 { [0; 4] } else { NONE })
        }
        0xC004_5520 | 0xC004_5540 => put(machine, argument, &NONE),
        0xC120_5531 => {
            let mut words = [0; 3];
            read_words(machine, argument, &mut words)?;
            match words {
                [0, 0, 0] if has[0] => put(machine, argument, &information(Way::Play)),
                [0, 0, 1] if has[1] => put(machine, argument, &information(Way::Record)),
                [0, 0, 0 | 1] => Err(ENOENT),
                _ => Err(ENXIO),
            }
        }
        0x4004_5532 => Ok(()),
        _ => Err(ENOTTY),
    }
}

/// The possible values of one property, like `struct snd_interval`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Range {
    low: u32,
    high: u32,
    /// Whether the ends themselves are left out.
    above: bool,
    below: bool,
    whole: bool,
}

const LOW_OPEN: u32 = 1;
const HIGH_OPEN: u32 = 2;
const WHOLE: u32 = 4;

impl Range {
    const ANY: Self = Self { low: 0, high: u32::MAX, above: false, below: false, whole: false };

    const fn whole(low: u32, high: u32) -> Self {
        Self { low, high, above: false, below: false, whole: true }
    }

    fn from_words(low: u32, high: u32, flags: u32) -> Self {
        Self { low, high, above: flags & LOW_OPEN != 0, below: flags & HIGH_OPEN != 0, whole: flags & WHOLE != 0 }
    }

    fn flags(&self) -> u32 {
        let bit = |is_set, bit| if is_set { bit } else { 0 };
        bit(self.above, LOW_OPEN) | bit(self.below, HIGH_OPEN) | bit(self.whole, WHOLE)
    }

    /// What is in both.
    fn and(mut self, other: Self) -> Result<Self, i64> {
        if other.low > self.low {
            (self.low, self.above) = (other.low, other.above);
        } else if other.low == self.low {
            self.above |= other.above;
        }
        if other.high < self.high {
            (self.high, self.below) = (other.high, other.below);
        } else if other.high == self.high {
            self.below |= other.below;
        }
        self.whole |= other.whole;
        if self.whole {
            if core::mem::take(&mut self.above) {
                self.low = self.low.checked_add(1).ok_or(EINVAL)?;
            }
            if core::mem::take(&mut self.below) {
                self.high = self.high.checked_sub(1).ok_or(EINVAL)?;
            }
        }
        if self.low > self.high || self.low == self.high && (self.above || self.below) {
            return Err(EINVAL);
        }
        self.whole |= self.low == self.high;
        Ok(self)
    }

    /// `self * other / by`.
    fn times(self, other: Self, by: u32) -> Self {
        let (low, low_rest) = scaled(self.low, other.low, by);
        let (high, high_rest) = scaled(self.high, other.high, by);
        Self {
            low, high: high.saturating_add(high_rest.into()), above: low_rest || self.above || other.above,
            below: high_rest || self.below || other.below, whole: false,
        }
    }

    /// `self * by / other`.
    fn over(self, by: u32, other: Self) -> Self {
        let (low, low_rest) = scaled(self.low, by, other.high);
        let above = low_rest || self.above || other.below;
        if other.low == 0 {
            return Self { low, above, ..Self::ANY };
        }
        let (high, rest) = scaled(self.high, by, other.low);
        Self {
            low, above, high: high.saturating_add(rest.into()), below: rest || self.below || other.above, whole: false,
        }
    }
}

/// `a * b / by`, and whether something is left.
fn scaled(a: u32, b: u32, by: u32) -> (u32, bool) {
    let product = u64::from(a) * u64::from(b);
    match (product.checked_div(by.into()), product.checked_rem(by.into())) {
        (Some(result), Some(rest)) if result < u32::MAX.into() => (result as u32, rest != 0),
        _ => (u32::MAX, false),
    }
}

/// Places of the ranges.
const SAMPLE_BITS: usize = 0;
const FRAME_BITS: usize = 1;
const CHANNEL_COUNT: usize = 2;
const FRAME_RATE: usize = 3;
const PERIOD_TIME: usize = 4;
const PERIOD_SIZE: usize = 5;
const PERIOD_BYTES: usize = 6;
const PERIODS: usize = 7;
const BUFFER_TIME: usize = 8;
const BUFFER_SIZE: usize = 9;
const BUFFER_SIZE_BYTES: usize = 10;
const RANGES: usize = 12;
type Ranges = [Range; RANGES];

/// The shortest period: what the device takes in a millisecond.
const LEAST_PERIOD: u32 = RATE / 1000;
const MICROSECONDS: u32 = 1_000_000;

fn narrow(ranges: &mut Ranges, place: usize, by: Range) -> Result<bool, i64> {
    let range = ranges.get_mut(place).ok_or(EINVAL)?;
    let new = range.and(by)?;
    let changed = new != *range;
    *range = new;
    Ok(changed)
}

/// Apply what the device can do and how the properties depend on each other.
fn solve(ranges: &mut Ranges) -> Result<(), i64> {
    const FRAMES_AT_MOST: u32 = FRAMES as u32;
    let fixed = [
        (SAMPLE_BITS, 16, 16), (FRAME_BITS, 32, 32), (CHANNEL_COUNT, CHANNELS.into(), CHANNELS.into()),
        (FRAME_RATE, RATE, RATE), (PERIOD_SIZE, LEAST_PERIOD, FRAMES_AT_MOST / 2),
        (PERIODS, 2, FRAMES_AT_MOST / LEAST_PERIOD), (BUFFER_SIZE, 2 * LEAST_PERIOD, FRAMES_AT_MOST),
        (PERIOD_BYTES, 0, u32::MAX), (BUFFER_SIZE_BYTES, 0, u32::MAX),
    ];
    for (place, low, high) in fixed {
        narrow(ranges, place, Range::whole(low, high))?;
    }
    let bytes = Range::whole(FRAME_BYTES as u32, FRAME_BYTES as u32);
    let rate = Range::whole(RATE, RATE);
    // Every round makes a range smaller; most programs need two.
    for _ in 0..1000 {
        let mut any = false;
        for (size, in_bytes, time) in
            [(PERIOD_SIZE, PERIOD_BYTES, PERIOD_TIME), (BUFFER_SIZE, BUFFER_SIZE_BYTES, BUFFER_TIME)]
        {
            any |= narrow(ranges, in_bytes, at(ranges, size).times(bytes, 1))?;
            any |= narrow(ranges, size, at(ranges, in_bytes).over(1, bytes))?;
            any |= narrow(ranges, time, at(ranges, size).over(MICROSECONDS, rate))?;
            any |= narrow(ranges, size, at(ranges, time).times(rate, MICROSECONDS))?;
        }
        any |= narrow(ranges, BUFFER_SIZE, at(ranges, PERIOD_SIZE).times(at(ranges, PERIODS), 1))?;
        any |= narrow(ranges, PERIOD_SIZE, at(ranges, BUFFER_SIZE).over(1, at(ranges, PERIODS)))?;
        any |= narrow(ranges, PERIODS, at(ranges, BUFFER_SIZE).over(1, at(ranges, PERIOD_SIZE)))?;
        if !any {
            break;
        }
    }
    Ok(())
}

fn at(ranges: &Ranges, place: usize) -> Range {
    ranges.get(place).copied().unwrap_or(Range::ANY)
}

/// The first words of the ranges, and then of what the kernel tells.
const FIRST_RANGE: usize = 65;
const CHANGED: usize = 129;

fn ranges_of(parameters: &Parameters) -> Ranges {
    let mut ranges = [Range::ANY; RANGES];
    for (range, words) in ranges.iter_mut().zip(parameters.iter().skip(FIRST_RANGE).copied().collect_three()) {
        let [low, high, flags] = words;
        *range = Range::from_words(low, high, flags);
    }
    ranges
}

/// Three words at a time.
trait Threes: Iterator<Item = u32> + Sized {
    fn collect_three(mut self) -> impl Iterator<Item = [u32; 3]> {
        core::iter::from_fn(move || Some([self.next()?, self.next()?, self.next()?]))
    }
}
impl<I: Iterator<Item = u32>> Threes for I {}

/// Leave only what the device can do, or fail if nothing is left.
fn refine(parameters: &mut Parameters) -> Result<(), i64> {
    let mut ranges = ranges_of(parameters);
    solve(&mut ranges)?;
    keep(parameters, &ranges)
}

/// Write the ranges back, with the other facts.
fn keep(parameters: &mut Parameters, ranges: &Ranges) -> Result<(), i64> {
    const MAPPED: u32 = 1 << 0;
    const WRITTEN: u32 = 1 << 3;
    const SIGNED_16_BITS: u32 = 1 << 2;
    const PLAIN: u32 = 1;
    let mut changed = 0;
    // The ways to pass sound, its format and its subformat, each with 256 bits.
    for (kind, ours) in [MAPPED | WRITTEN, SIGNED_16_BITS, PLAIN].into_iter().enumerate() {
        let words = parameters.get_mut(1 + kind * 8..9 + kind * 8).ok_or(EINVAL)?;
        for (index, word) in words.iter_mut().enumerate() {
            let new = *word & if index == 0 { ours } else { 0 };
            if new != *word {
                changed |= 1 << kind;
            }
            if index == 0 && new == 0 {
                return Err(EINVAL);
            }
            *word = new;
        }
    }
    let words = parameters.get_mut(FIRST_RANGE..FIRST_RANGE + 3 * RANGES).ok_or(EINVAL)?;
    for (index, (place, range)) in words.chunks_exact_mut(3).zip(ranges).enumerate() {
        let new = [range.low, range.high, range.flags()];
        if *place != new {
            changed |= 1 << (8 + index);
        }
        place.copy_from_slice(&new);
    }
    /// The buffer can be mapped, its samples take turns, and it is handed over
    /// in blocks.
    const ABILITIES: u32 = 1 | 2 | 0x100 | 0x1_0000;
    if let Some([_, changes, abilities, bits, rate, per, fifo, more]) = parameters.get_mut(CHANGED - 1..CHANGED + 7) {
        (*changes, *abilities, *bits, *rate, *per, *fifo, *more) = (changed, ABILITIES, 16, RATE, 1, 0, 0);
    }
    Ok(())
}

/// Choose one value for everything that is still open, as Linux does: short
/// periods and a long buffer. Returns the sizes of both.
fn choose(parameters: &mut Parameters) -> Result<(u64, u64), i64> {
    let mut ranges = ranges_of(parameters);
    solve(&mut ranges)?;
    for (place, wants_most) in [(PERIOD_TIME, false), (PERIOD_SIZE, false), (BUFFER_SIZE, true), (PERIODS, false)] {
        let range = at(&ranges, place);
        let one = if wants_most {
            Range { low: if range.below { range.high - 1 } else { range.high }, above: range.below, ..range }
        } else {
            Range { high: if range.above { range.low + 1 } else { range.low }, below: range.above, ..range }
        };
        narrow(&mut ranges, place, one)?;
        solve(&mut ranges)?;
    }
    for word in parameters.iter_mut().take(9).skip(1) {
        // The first way to pass sound.
        *word &= word.wrapping_neg();
    }
    keep(parameters, &ranges)?;
    Ok((at(&ranges, PERIOD_SIZE).low.into(), at(&ranges, BUFFER_SIZE).low.into()))
}

/// The stream, its buffer and the device.
#[cfg(target_os = "none")]
pub mod kernel {
    use super::*;
    use crate::bus::xhci::kernel as usb;
    use crate::syscall::plan_query::{kernel_user_range_readable, kernel_user_range_writable};

    #[repr(C, align(65536))]
    struct Buffer([u8; BUFFER_BYTES]);

    static mut PLAYED: Buffer = Buffer([0; BUFFER_BYTES]);
    static mut RECORDED: Buffer = Buffer([0; BUFFER_BYTES]);
    static mut SPEAKER: Stream = Stream::new(Way::Play);
    static mut MICROPHONE: Stream = Stream::new(Way::Record);

    pub fn stream(way: Way) -> &'static mut Stream {
        // SAFETY: system calls and the work between them run one at a time, and
        // no caller keeps the reference while it takes another one.
        unsafe {
            match way {
                Way::Play => &mut *address!(SPEAKER, *mut Stream),
                Way::Record => &mut *address!(MICROPHONE, *mut Stream),
            }
        }
    }

    /// The buffer has the same address for the device and the kernel.
    pub fn buffer(way: Way) -> u64 {
        match way {
            Way::Play => address!(PLAYED),
            Way::Record => address!(RECORDED),
        }
    }

    /// Whether the computer can do this.
    pub fn has(way: Way) -> bool {
        match way {
            Way::Play => usb::has_speaker(),
            Way::Record => usb::has_microphone(),
        }
    }

    /// The program that makes the call, and the USB device for this way.
    pub struct Hardware(pub Way);

    impl Machine for Hardware {
        fn load(&self, address: u64, bytes: &mut [u8]) -> Option<()> {
            if kernel_user_range_readable(address, bytes.len() as u64) == 0 {
                return None;
            }
            // SAFETY: the whole source was just checked.
            unsafe { core::ptr::copy_nonoverlapping(address as *const u8, bytes.as_mut_ptr(), bytes.len()) };
            Some(())
        }

        fn store(&mut self, address: u64, bytes: &[u8]) -> Option<()> {
            if kernel_user_range_writable(address, bytes.len() as u64) == 0 {
                return None;
            }
            // SAFETY: the whole destination was just checked.
            unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), address as *mut u8, bytes.len()) };
            Some(())
        }

        fn copy(&mut self, way: Way, place: u64, address: u64, bytes: u64) -> Option<()> {
            let fits = place.checked_add(bytes)? <= BUFFER_BYTES as u64;
            let own = buffer(way) + place;
            let (is_right, from, to) = match way {
                Way::Play => (kernel_user_range_readable(address, bytes), address, own),
                Way::Record => (kernel_user_range_writable(address, bytes), own, address),
            };
            if !fits || is_right == 0 {
                return None;
            }
            // SAFETY: both ranges were just checked. A program that mapped the
            // buffer may pass that, so they can overlap.
            unsafe { core::ptr::copy(from as *const u8, to as *mut u8, bytes as usize) };
            Some(())
        }

        fn clear(&mut self, place: u64, bytes: u64) {
            if place.saturating_add(bytes) <= BUFFER_BYTES as u64 {
                // SAFETY: a part of the buffer.
                unsafe { ((buffer(self.0) + place) as *mut u8).write_bytes(0, bytes as usize) };
            }
        }

        fn is_there(&self) -> bool {
            has(self.0)
        }

        fn played(&self) -> u64 {
            match self.0 {
                Way::Play => usb::played(),
                Way::Record => usb::recorded(),
            }
        }

        fn play(&mut self, size: u64, until: u64, is_last: bool) {
            match self.0 {
                Way::Play => usb::play(buffer(self.0), size, until, is_last),
                Way::Record => usb::record(buffer(self.0), size),
            }
        }

        fn silence(&mut self) {
            match self.0 {
                Way::Play => usb::silence(),
                Way::Record => usb::stop_recording(),
            }
        }

        fn is_stopping(&self) -> bool {
            self.0 == Way::Play && usb::is_stopping()
        }

        fn time(&self) -> [u64; 2] {
            let (base, hz, epoch) = crate::syscall::clock_entry::clock_snapshot();
            [crate::syscall::adjtimex::elapsed_nanoseconds(base, hz), epoch.saturating_mul(SECOND)]
        }
    }
}

#[cfg(test)]
mod tests;
