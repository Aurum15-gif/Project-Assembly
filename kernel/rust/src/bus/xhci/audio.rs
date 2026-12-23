//! USB sound (USB Audio Class 1): what a device can play, and the transfers
//! that let the controller read a program's sound straight from its buffer.
//!
//! Only one format is used, which every headset has: 48000 frames a second of
//! two samples with 16 bits.

use super::device::{Context, Endpoint, Request};
use super::{Producer, Ring, Speed, Trb, RING_ENTRIES};

pub const RATE: u32 = 48_000;
pub const CHANNELS: u8 = 2;
pub const FRAME_BYTES: u64 = 4;

/// How a device plays sound.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Output {
    interface: u8,
    /// The setting of the interface in which it takes sound.
    setting: u8,
    endpoint: Endpoint,
    /// Whether it has to be told the rate.
    takes_rate: bool,
}

impl Output {
    /// Its place in the device's contexts and its doorbell value.
    pub fn context_index(&self) -> u8 {
        self.endpoint.number * 2
    }

    pub fn select(&self) -> Request {
        Request { kind: 1, request: 11, value: self.setting.into(), index: self.interface.into(), length: 0, sends: [0; 3] }
    }

    pub fn set_rate(&self) -> Option<Request> {
        const SET_CURRENT: u8 = 1;
        const SAMPLING_FREQUENCY: u16 = 0x100;
        let [a, b, c, _] = RATE.to_le_bytes();
        self.takes_rate.then_some(Request {
            kind: 0x22, request: SET_CURRENT, value: SAMPLING_FREQUENCY, index: self.endpoint.number.into(), length: 3,
            sends: [a, b, c],
        })
    }

    fn exponent(&self) -> u32 {
        u32::from(self.endpoint.interval.clamp(1, 4)) - 1
    }

    /// The frames that it takes at once.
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
        let interval = self.exponent() + if matches!(speed, Speed::Low | Speed::Full) { 3 } else { 0 };
        let bytes = self.packet_frames(speed) as u32 * FRAME_BYTES as u32;
        [interval << 16, u32::from(self.endpoint.packet & 0x7FF) << 16 | ISOCHRONOUS_OUT << 3, ring as u32 | 1,
         (ring >> 32) as u32, bytes << 16 | bytes, 0, 0, 0]
    }
}

/// How the device with this configuration descriptor plays sound, if it does.
pub fn output(configuration: &[u8], speed: Speed) -> Option<Output> {
    const INTERFACE: u8 = 4;
    const ENDPOINT: u8 = 5;
    const ABOUT_INTERFACE: u8 = 0x24;
    const ABOUT_ENDPOINT: u8 = 0x25;
    let mut rest = configuration;
    // The setting that is being read, and whether its format is the right one.
    let mut current = None;
    let mut fits = [false; 2];
    let mut found: Option<Output> = None;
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
            [_, ABOUT_INTERFACE, 2, 1, CHANNELS, 2, 16, count, ref rates @ ..] => {
                let mut rates = rates.chunks_exact(3).map(|rate| match *rate {
                    [a, b, c] => u32::from_le_bytes([a, b, c, 0]),
                    _ => 0,
                });
                fits[1] = match count {
                    // Any rate from the first to the second.
                    0 => rates.next().is_some_and(|low| low <= RATE) && rates.next().is_some_and(|high| high >= RATE),
                    _ => rates.take(count.into()).any(|rate| rate == RATE),
                };
            }
            [_, ENDPOINT, address, attributes, low, high, interval, ..] => {
                let (Some((interface, setting)), [true, true]) = (current, fits) else { continue };
                if address & 0x80 != 0 || attributes & 3 != 1 || address & 15 == 0 {
                    continue;
                }
                let endpoint = Endpoint { number: address & 15, packet: u16::from_le_bytes([low, high]), interval };
                let output = Output { interface, setting, endpoint, takes_rate: false };
                if u64::from(endpoint.packet & 0x7FF) >= output.packet_frames(speed) * FRAME_BYTES {
                    found = Some(output);
                }
            }
            [_, ABOUT_ENDPOINT, 1, attributes, ..] => {
                if let Some(output) = &mut found {
                    output.takes_rate = attributes & 1 != 0;
                }
            }
            [_, _, ..] => {}
            _ => break,
        }
    }
    found
}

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
        let found = output(&configuration(), Speed::Full).unwrap();
        assert_eq!((found.interface, found.setting, found.context_index(), found.takes_rate), (1, 3, 2, true));
        assert_eq!(found.packet_frames(Speed::Full), 48);
        assert_eq!(found.packet_frames(Speed::High), 6);
        assert_eq!(found.context(Speed::Full, 0x1_0000_2000), [3 << 16, 192 << 16 | 8, 0x2001, 1, 192 << 16 | 192, 0, 0, 0]);
        let rate = found.set_rate().unwrap();
        assert_eq!((rate.index, rate.sends), (1, [0x80, 0xBB, 0]));
        // A microphone, and a packet that is too small.
        for (place, value) in [(2, 0x81), (4, 191)] {
            let mut other = configuration();
            let at = other.windows(3).rposition(|bytes| bytes == [9, 5, 1]).unwrap();
            other[at + place] = value;
            assert_eq!(output(&other, Speed::Full), None);
        }
        for length in 0..configuration().len() {
            output(&configuration()[..length], Speed::Full);
        }
        assert_eq!(output(&[0; 40], Speed::Full), None);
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
