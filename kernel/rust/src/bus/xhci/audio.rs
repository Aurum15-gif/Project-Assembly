//! USB sound (USB Audio Class 1): what a device can play and record, and the
//! transfers for that. The controller reads the sound to play straight from the
//! buffer of a program.
//!
//! Only one format is used, which every headset has: 48000 frames a second of
//! two samples with 16 bits. A microphone may have only one sample in each.

use super::device::{Context, Endpoint, Request};
use super::{Producer, Ring, Speed, Trb, RING_ENTRIES};

pub const RATE: u32 = 48_000;
pub const CHANNELS: u8 = 2;
pub const FRAME_BYTES: u64 = 4;
const SAMPLE_BYTES: usize = 2;

/// How a device plays or records sound.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Line {
    records: bool,
    pub channels: u8,
    interface: u8,
    /// The setting of the interface in which it takes or sends sound.
    setting: u8,
    endpoint: Endpoint,
    /// Whether it has to be told the rate.
    takes_rate: bool,
}

impl Line {
    /// Its place in the device's contexts and its doorbell value.
    pub fn context_index(&self) -> u8 {
        self.endpoint.number * 2 + u8::from(self.records)
    }

    pub fn select(&self) -> Request {
        Request { kind: 1, request: 11, value: self.setting.into(), index: self.interface.into(), length: 0, sends: [0; 3] }
    }

    pub fn set_rate(&self) -> Option<Request> {
        const SET_CURRENT: u8 = 1;
        const SAMPLING_FREQUENCY: u16 = 0x100;
        let [a, b, c, _] = RATE.to_le_bytes();
        let address = self.endpoint.number | if self.records { 0x80 } else { 0 };
        self.takes_rate.then_some(Request {
            kind: 0x22, request: SET_CURRENT, value: SAMPLING_FREQUENCY, index: address.into(), length: 3,
            sends: [a, b, c],
        })
    }

    fn exponent(&self) -> u32 {
        u32::from(self.endpoint.interval.clamp(1, 4)) - 1
    }

    /// The most bytes that it takes or sends at once.
    pub fn packet_bytes(&self) -> u16 {
        self.endpoint.packet & 0x7FF
    }

    /// The frames that it takes or sends at once, usually.
    pub fn packet_frames(&self, speed: Speed) -> u64 {
        // The slower speeds count milliseconds, and the others eighths of them.
        let unit = match speed {
            Speed::Low | Speed::Full => RATE / 1000,
            _ => RATE / 8000,
        };
        u64::from(unit << self.exponent())
    }

    /// The context of its endpoint. Lost packets are not repeated.
    pub fn context(&self, speed: Speed, ring: u64) -> Context {
        const ISOCHRONOUS_OUT: u32 = 1;
        const ISOCHRONOUS_IN: u32 = 5;
        let kind = if self.records { ISOCHRONOUS_IN } else { ISOCHRONOUS_OUT };
        let interval = self.exponent() + if matches!(speed, Speed::Low | Speed::Full) { 3 } else { 0 };
        // A microphone may send a little more now and then.
        let packet = u32::from(self.packet_bytes());
        let bytes = if self.records { packet } else { self.packet_frames(speed) as u32 * FRAME_BYTES as u32 };
        [interval << 16, packet << 16 | kind << 3, ring as u32 | 1,
         (ring >> 32) as u32, bytes << 16 | bytes, 0, 0, 0]
    }
}

/// How the device with this configuration descriptor plays sound, or records it, if
/// it does.
pub fn line(configuration: &[u8], speed: Speed, records: bool) -> Option<Line> {
    const INTERFACE: u8 = 4;
    const ENDPOINT: u8 = 5;
    const ABOUT_INTERFACE: u8 = 0x24;
    const ABOUT_ENDPOINT: u8 = 0x25;
    let mut rest = configuration;
    // The setting that is being read, and whether its format is the right one.
    let mut current = None;
    let mut fits = [false; 2];
    let mut channels = 0;
    let mut found: Option<Line> = None;
    while let Some((entry, after)) = rest.first().and_then(|&length| rest.split_at_checked(length.into())) {
        rest = after;
        match *entry {
            [_, INTERFACE, interface, setting, _, class, part, protocol, ..] => {
                if found.is_some() {
                    break;
                }
                current = ((class, part, protocol) == (1, 2, 0) && setting != 0).then_some((interface, setting));
                fits = [false; 2];
            }
            // Plain samples.
            [_, ABOUT_INTERFACE, 1, _, _, 1, 0, ..] => fits[0] = true,
            [_, ABOUT_INTERFACE, 2, 1, count_of_channels, 2, 16, count, ref rates @ ..] => {
                channels = count_of_channels;
                let mut rates = rates.chunks_exact(3).map(|rate| match *rate {
                    [a, b, c] => u32::from_le_bytes([a, b, c, 0]),
                    _ => 0,
                });
                let right_channels = channels == CHANNELS || records && channels == 1;
                fits[1] = right_channels && match count {
                    // Any rate from the first to the second.
                    0 => rates.next().is_some_and(|low| low <= RATE) && rates.next().is_some_and(|high| high >= RATE),
                    _ => rates.take(count.into()).any(|rate| rate == RATE),
                };
            }
            [_, ENDPOINT, address, attributes, low, high, interval, ..] => {
                let (Some((interface, setting)), [true, true]) = (current, fits) else { continue };
                if (address & 0x80 != 0) != records || attributes & 3 != 1 || address & 15 == 0 {
                    continue;
                }
                let endpoint = Endpoint { number: address & 15, packet: u16::from_le_bytes([low, high]), interval };
                let line = Line { records, channels, interface, setting, endpoint, takes_rate: false };
                let least = line.packet_frames(speed) * u64::from(channels) * SAMPLE_BYTES as u64;
                if (least..=PACKET_ROOM as u64).contains(&line.packet_bytes().into()) {
                    found = Some(line);
                }
            }
            [_, ABOUT_ENDPOINT, 1, attributes, ..] => {
                if let Some(line) = &mut found {
                    line.takes_rate = attributes & 1 != 0;
                }
            }
            [_, _, ..] => {}
            _ => break,
        }
    }
    found
}

/// The room for one recorded packet, and how many can arrive before the kernel
/// looks.
pub const PACKET_ROOM: usize = 1024;
pub const PACKETS: usize = 64;

/// Packets that wait in the ring at most. Each has up to three parts, and all
/// of them have to fit.
const MOST_PACKETS: u64 = 64;

/// What the controller has to play. Positions count frames since the last stop,
/// and the buffer is used round and round.
pub struct Player {
    producer: Producer,
    /// The position after the packet of each entry in the ring.
    ends: [u64; RING_ENTRIES],
    packet: u64,
    sent: u64,
    pub played: u64,
}

impl Player {
    pub fn new(packet: u64) -> Self {
        Self { producer: Producer::NEW, ends: [0; RING_ENTRIES], packet, sent: 0, played: 0 }
    }

    pub fn is_busy(&self) -> bool {
        self.sent != self.played
    }

    /// Let the controller read a buffer of `size` frames up to a position. A last
    /// packet that is not full waits, unless nothing else is left to play or
    /// nothing more will come. True if there is something new.
    pub fn send(&mut self, ring: &mut impl Ring, base: u64, buffer: u64, size: u64, until: u64, is_last: bool) -> bool {
        let before = self.sent;
        while self.sent < until && self.sent - self.played < MOST_PACKETS * self.packet {
            let frames = (until - self.sent).min(self.packet);
            if frames < self.packet && !is_last && self.is_busy() {
                break;
            }
            self.send_packet(ring, base, buffer, size * FRAME_BYTES, frames);
        }
        self.sent != before
    }

    fn send_packet(&mut self, ring: &mut impl Ring, base: u64, buffer: u64, size: u64, frames: u64) {
        const NORMAL: u32 = 1 << 10;
        const ISOCHRONOUS: u32 = 5 << 10;
        const GOES_ON: u32 = 1 << 4;
        const TELL_END: u32 = 1 << 5;
        /// In the next interval that is free.
        const SOON: u32 = 1 << 31;
        let Some(mut from) = (self.sent * FRAME_BYTES).checked_rem(size) else { return };
        let mut left = frames * FRAME_BYTES;
        let end = self.sent + frames;
        let mut kind = ISOCHRONOUS | SOON;
        while left != 0 {
            let address = buffer + from;
            // One entry may not cross a multiple of 64 KiB.
            let part = left.min(size - from).min(0x1_0000 - address % 0x1_0000);
            left -= part;
            from = if from + part == size { 0 } else { from + part };
            let more = if left != 0 { GOES_ON } else { TELL_END };
            // So many packets follow after this entry.
            let after = u32::from(left != 0) << 17;
            let at = self.producer.push(ring, base, [address as u32, (address >> 32) as u32, part as u32 | after, kind | more]);
            if let Some(place) = self.ends.get_mut((at - base) as usize / size_of::<Trb>()) {
                *place = end;
            }
            kind = NORMAL;
        }
        self.sent = end;
    }

    /// The controller is done with the packet of the entry at `address`.
    pub fn end(&mut self, base: u64, address: u64) {
        let index = address.wrapping_sub(base) / size_of::<Trb>() as u64;
        if let Some(&end) = self.ends.get(index as usize) {
            // One that was lost has no end of its own.
            if end <= self.sent {
                self.played = self.played.max(end);
            }
        }
    }

    /// Count from zero again. The controller has nothing left to play.
    pub fn rewind(&mut self) {
        (self.sent, self.played) = (0, 0);
    }

    /// The controller has stopped. Return where it has to go on, for its command.
    pub fn stopped(&mut self, base: u64) -> u64 {
        self.rewind();
        self.producer.next(base)
    }
}

/// What the controller records. Each packet has a place of its own, because the
/// device decides how much it sends in each.
pub struct Recorder {
    producer: Producer,
    /// The number of the packet of each entry in the ring, starting with 1.
    numbers: [u64; RING_ENTRIES],
    channels: u8,
    /// The most that the device sends at once.
    bytes: u16,
    /// Packets that the controller got, and the last one that has ended.
    asked: u64,
    ended: u64,
    is_wanted: bool,
    /// Frames since the start.
    pub recorded: u64,
}

impl Recorder {
    pub fn new(line: &Line) -> Self {
        Self {
            producer: Producer::NEW, numbers: [0; RING_ENTRIES], channels: line.channels, bytes: line.packet_bytes(),
            asked: 0, ended: 0, is_wanted: false, recorded: 0,
        }
    }

    /// Record from now on, and offer the controller the places at `packets` that
    /// are free. True if there is something new for it. Places that it still has from
    /// before a stop are filled from now on too.
    pub fn go_on(&mut self, ring: &mut impl Ring, base: u64, packets: u64) -> bool {
        const ISOCHRONOUS: u32 = 5 << 10;
        const TELL_END: u32 = 1 << 5;
        const TELL_SHORT: u32 = 1 << 2;
        const SOON: u32 = 1 << 31;
        if !self.is_wanted {
            (self.is_wanted, self.recorded) = (true, 0);
        }
        let before = self.asked;
        while self.asked - self.ended < PACKETS as u64 {
            let address = packets + self.asked % PACKETS as u64 * PACKET_ROOM as u64;
            self.asked += 1;
            let at = self.producer.push(ring, base, [
                address as u32, (address >> 32) as u32, self.bytes.into(), ISOCHRONOUS | TELL_END | TELL_SHORT | SOON,
            ]);
            if let Some(number) = self.numbers.get_mut((at - base) as usize / size_of::<Trb>()) {
                *number = self.asked;
            }
        }
        self.asked != before
    }

    /// The place of the packet of the entry at `address`, which has ended without its
    /// last `missing` bytes, or was lost, and its length. `None` if nobody wants it.
    pub fn end(&mut self, base: u64, address: u64, missing: Option<u32>) -> Option<(usize, usize)> {
        let index = address.wrapping_sub(base) / size_of::<Trb>() as u64;
        let number = *self.numbers.get(usize::try_from(index).ok()?)?;
        if number <= self.ended {
            return None;
        }
        // One that was lost has no end of its own.
        self.ended = number;
        let length = usize::from(self.bytes).checked_sub(missing? as usize)?;
        self.is_wanted.then_some(((number - 1) as usize % PACKETS, length))
    }

    /// Hand on each frame of a packet with its position.
    pub fn take(&mut self, packet: &[u8], mut hand_on: impl FnMut(u64, [u8; FRAME_BYTES as usize])) {
        for frame in packet.chunks_exact(usize::from(self.channels.max(1)) * SAMPLE_BYTES) {
            // One channel is heard on both sides.
            hand_on(self.recorded, match *frame {
                [a, b, c, d] => [a, b, c, d],
                [a, b] => [a, b, a, b],
                _ => return,
            });
            self.recorded += 1;
        }
    }

    pub fn is_wanted(&self) -> bool {
        self.is_wanted
    }

    /// Whatever still arrives is not wanted.
    pub fn stop(&mut self) {
        (self.is_wanted, self.recorded) = (false, 0);
    }
}

/// Stop the transfers of an endpoint.
pub fn stop_command(slot: u8, endpoint: u8) -> Trb {
    [0, 0, 0, u32::from(slot) << 24 | u32::from(endpoint) << 16 | 15 << 10]
}

/// Let a stopped endpoint go on at this place.
pub fn go_on_command(slot: u8, endpoint: u8, next: u64) -> Trb {
    [next as u32, (next >> 32) as u32, 0, u32::from(slot) << 24 | u32::from(endpoint) << 16 | 16 << 10]
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    /// The descriptor of QEMU's sound card, and settings before it that do not fit.
    pub fn configuration() -> Vec<u8> {
        let mut all = vec![9, 2, 0, 0, 2, 1, 0, 0xC0, 50, 9, 4, 0, 0, 0, 1, 1, 0, 4, 9, 4, 1, 0, 0, 1, 2, 0, 0];
        for (setting, channels, rate) in [(1, 6, [0x80, 0xBB, 0]), (2, 2, [0x44, 0xAC, 0]), (3, 2, [0x80, 0xBB, 0])] {
            all.extend([9, 4, 1, setting, 1, 1, 2, 0, 0, 7, 0x24, 1, 1, 0, 1, 0]);
            all.extend([11, 0x24, 2, 1, channels, 2, 16, 1]);
            all.extend(rate);
            all.extend([9, 5, 1, 0x0D, 192, 0, 1, 0, 0, 7, 0x25, 1, 1, 0, 0, 0]);
        }
        all[2] = all.len() as u8;
        all
    }

    #[test]
    fn the_setting_with_the_right_format_is_used() {
        let found = line(&configuration(), Speed::Full, false).unwrap();
        assert_eq!((found.interface, found.setting, found.context_index(), found.takes_rate), (1, 3, 2, true));
        assert_eq!(found.packet_frames(Speed::Full), 48);
        assert_eq!(found.packet_frames(Speed::High), 6);
        assert_eq!(found.context(Speed::Full, 0x1_0000_2000), [3 << 16, 192 << 16 | 8, 0x2001, 1, 192 << 16 | 192, 0, 0, 0]);
        let rate = found.set_rate().unwrap();
        assert_eq!((rate.index, rate.sends), (1, [0x80, 0xBB, 0]));
        assert_eq!(line(&configuration(), Speed::Full, true), None);
        // A microphone, and a packet that is too small.
        for (place, value) in [(2, 0x81), (4, 191)] {
            let mut other = configuration();
            let at = other.windows(3).rposition(|bytes| bytes == [9, 5, 1]).unwrap();
            other[at + place] = value;
            assert_eq!(line(&other, Speed::Full, false), None);
        }
        for length in 0..configuration().len() {
            line(&configuration()[..length], Speed::Full, length % 2 == 0);
        }
        assert_eq!(line(&[0; 40], Speed::Full, false), None);
    }

    /// The same device with a microphone that has one channel.
    pub fn headset() -> Vec<u8> {
        let mut all = configuration();
        all.extend([9, 4, 2, 1, 1, 1, 2, 0, 0, 7, 0x24, 1, 2, 1, 1, 0]);
        all.extend([11, 0x24, 2, 1, 1, 2, 16, 1, 0x80, 0xBB, 0]);
        all.extend([9, 5, 0x82, 5, 100, 0, 1, 0, 0, 7, 0x25, 1, 1, 0, 0, 0]);
        all[2] = all.len() as u8;
        all
    }

    fn microphone() -> Line {
        line(&headset(), Speed::Full, true).unwrap()
    }

    #[test]
    fn a_headset_has_two_lines() {
        assert_eq!(line(&headset(), Speed::Full, false), line(&configuration(), Speed::Full, false));
        let found = microphone();
        assert_eq!((found.interface, found.setting, found.context_index(), found.channels), (2, 1, 5, 1));
        assert_eq!(found.set_rate().unwrap().index, 0x82);
        assert_eq!(found.context(Speed::Full, 0x2000), [3 << 16, 100 << 16 | 5 << 3, 0x2001, 0, 100 << 16 | 100, 0, 0, 0]);
    }

    #[test]
    fn packets_of_any_length_make_one_recording() {
        let mut ring = Entries(vec![[0; 4]; RING_ENTRIES]);
        let mut recorder = Recorder::new(&microphone());
        let packets = 0x9_0000;
        assert!(recorder.go_on(&mut ring, BASE, packets));
        assert!(!recorder.go_on(&mut ring, BASE, packets));
        assert_eq!(ring.0[1], [0x9_0400, 0, 100, 0x8000_1425]);
        assert_eq!((ring.0[63][0], ring.0[64]), (0x9_FC00, [0; 4]));
        let mut heard = vec![];
        assert_eq!(recorder.end(BASE, BASE, Some(96)), Some((0, 4)));
        recorder.take(&[1, 2, 3, 4], |place, frame| heard.push((place, frame)));
        // The second one was lost, and the third one tells it. Half a sample is left out.
        assert_eq!(recorder.end(BASE, BASE + 32, Some(97)), Some((2, 3)));
        recorder.take(&[5, 6, 7], |place, frame| heard.push((place, frame)));
        assert_eq!(heard, [(0, [1, 2, 1, 2]), (1, [3, 4, 3, 4]), (2, [5, 6, 5, 6])]);
        // Old news, errors, and entries that do not exist.
        assert_eq!(recorder.end(BASE, BASE + 16, Some(0)), None);
        assert_eq!(recorder.end(BASE, BASE + 48, None), None);
        assert_eq!(recorder.end(BASE, BASE + 64, Some(101)), None);
        assert_eq!(recorder.end(BASE, 0, Some(0)), None);
        assert!(recorder.go_on(&mut ring, BASE, packets));
        assert_eq!((ring.0[64][0], ring.0[68][0], ring.0[69][0]), (0x9_0000, 0x9_1000, 0));
        // What arrives after a stop is not wanted, but its places serve the next recording.
        recorder.stop();
        assert_eq!(recorder.end(BASE, BASE + 5 * 16, Some(0)), None);
        assert!(recorder.go_on(&mut ring, BASE, packets));
        assert_eq!((recorder.recorded, recorder.end(BASE, BASE + 6 * 16, Some(4))), (0, Some((6, 96))));
    }

    struct Entries(Vec<Trb>);

    impl Ring for Entries {
        fn write(&mut self, index: usize, trb: Trb) {
            self.0[index] = trb;
        }
    }

    const BASE: u64 = 0x10_0000;

    #[test]
    fn packets_follow_the_buffer_and_are_split_at_its_end() {
        let mut ring = Entries(vec![[0; 4]; RING_ENTRIES]);
        let mut player = Player::new(48);
        // The buffer has 100 frames, and a boundary of 64 KiB after 60 of them.
        let buffer = 0x2_0000 - 240;
        assert!(player.send(&mut ring, BASE, buffer, 100, 100, false));
        let parts: Vec<_> = ring.0.iter().take(4).map(|trb| (trb[0], trb[2], trb[3])).collect();
        assert_eq!(parts, [
            (buffer as u32, 192, 0x8000_1421), (buffer as u32 + 192, 48 | 1 << 17, 0x8000_1411), (0x2_0000, 144, 0x421), (0, 0, 0),
        ]);
        // The rest waits until nothing else is left.
        assert!(!player.send(&mut ring, BASE, buffer, 100, 100, false));
        player.end(BASE, BASE + 32);
        assert_eq!(player.played, 96);
        assert!(player.send(&mut ring, BASE, buffer, 100, 100, false));
        assert_eq!((ring.0[3][2], player.is_busy()), (16, true));
        player.end(BASE, BASE + 48);
        assert_eq!((player.played, player.is_busy()), (100, false));
        assert!(player.send(&mut ring, BASE, buffer, 100, 101, true));
        assert_eq!((ring.0[4][0], ring.0[4][2]), (buffer as u32, 4));
        assert_eq!(player.stopped(BASE), BASE + 80 | 1);
        assert_eq!((player.played, player.is_busy()), (0, false));
        // An answer about a packet from before means nothing now.
        player.end(BASE, BASE + 64);
        player.end(BASE, 0);
        assert_eq!(player.played, 0);
    }

    #[test]
    fn the_ring_never_overflows() {
        let mut ring = Entries(vec![[0; 4]; RING_ENTRIES]);
        let mut player = Player::new(48);
        for round in 1..=100 {
            player.send(&mut ring, BASE, 0x3_0000, 96, u64::MAX, false);
            assert_eq!(player.sent - player.played, 64 * 48);
            let last = (0..RING_ENTRIES).find(|&index| player.ends[index] == player.sent).unwrap();
            player.end(BASE, BASE + last as u64 * 16);
            assert_eq!(player.played, round * 64 * 48);
        }
    }
}
