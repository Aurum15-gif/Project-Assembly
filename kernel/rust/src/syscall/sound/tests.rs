use super::*;

/// A program whose memory starts at 0x1000, and a device that plays what it is
/// told to when the test lets time pass.
struct Desk {
    memory: Vec<u8>,
    buffer: Vec<u8>,
    heard: Vec<u8>,
    size: u64,
    until: u64,
    played: u64,
    now: u64,
    there: bool,
    stopping: bool,
    /// Whether it records. Then every sample is the number of its frame.
    records: bool,
}

const MEMORY: u64 = 0x1000;

impl Desk {
    fn new() -> Self {
        Self {
            memory: vec![0; 0x2_0000], buffer: vec![0; BUFFER_BYTES], heard: vec![], size: 1, until: 0, played: 0,
            now: 5, there: true, stopping: false, records: false,
        }
    }

    fn range(&self, address: u64, length: usize) -> Option<core::ops::Range<usize>> {
        let start = address.checked_sub(MEMORY)? as usize;
        (start + length <= self.memory.len()).then_some(start..start + length)
    }

    fn pass(&mut self, frames: u64) {
        self.now += frames * SECOND / 48_000;
        for _ in 0..frames.min(self.until - self.played) {
            let place = (self.played % self.size * 4) as usize;
            if self.records {
                self.buffer[place..place + 4].copy_from_slice(&(self.played as u32).to_le_bytes());
            }
            self.heard.extend_from_slice(&self.buffer[place..place + 4]);
            self.played += 1;
        }
    }

    fn words(&self, count: usize) -> Vec<u32> {
        self.memory[..count * 4].chunks_exact(4).map(|bytes| u32::from_le_bytes(bytes.try_into().unwrap())).collect()
    }

    fn put(&mut self, at: usize, word: u64, bytes: usize) {
        self.memory[at..at + bytes].copy_from_slice(&word.to_le_bytes()[..bytes]);
    }

    fn long(&self, at: usize) -> u64 {
        u64::from_le_bytes(self.memory[at..at + 8].try_into().unwrap())
    }
}

impl Machine for Desk {
    fn load(&self, address: u64, bytes: &mut [u8]) -> Option<()> {
        bytes.copy_from_slice(&self.memory[self.range(address, bytes.len())?]);
        Some(())
    }
    fn store(&mut self, address: u64, bytes: &[u8]) -> Option<()> {
        let range = self.range(address, bytes.len())?;
        self.memory[range].copy_from_slice(bytes);
        Some(())
    }
    fn copy(&mut self, way: Way, place: u64, address: u64, bytes: u64) -> Option<()> {
        let range = self.range(address, bytes as usize)?;
        let (own, program) = (&mut self.buffer[place as usize..][..bytes as usize], &mut self.memory[range]);
        match way {
            Way::Play => own.copy_from_slice(program),
            Way::Record => program.copy_from_slice(own),
        }
        Some(())
    }
    fn clear(&mut self, place: u64, bytes: u64) {
        self.buffer[place as usize..][..bytes as usize].fill(0);
    }
    fn is_there(&self) -> bool {
        self.there
    }
    fn played(&self) -> u64 {
        self.played
    }
    fn play(&mut self, size: u64, until: u64, _is_last: bool) {
        (self.size, self.until) = (size, if self.records { u64::MAX } else { self.until.max(until) });
    }
    fn silence(&mut self) {
        (self.until, self.played) = (0, 0);
    }
    fn is_stopping(&self) -> bool {
        self.stopping
    }
    fn time(&self) -> [u64; 2] {
        [self.now, 100 * SECOND]
    }
}

const HW_REFINE: u32 = 0xC260_4110;
const HW_PARAMS: u32 = 0xC260_4111;
const SW_PARAMS: u32 = 0xC088_4113;
const SYNC_PTR: u32 = 0xC088_4123;
const PREPARE: u32 = 0x4140;
const START: u32 = 0x4142;
const DROP: u32 = 0x4143;
const DRAIN: u32 = 0x4144;

/// Everything is possible, as alsa-lib asks first.
fn any() -> Parameters {
    let mut parameters = [0; 152];
    parameters[1..25].fill(u32::MAX);
    for range in parameters[FIRST_RANGE..FIRST_RANGE + 36].chunks_exact_mut(3) {
        range[1] = u32::MAX;
    }
    parameters[128] = u32::MAX;
    parameters
}

fn set(parameters: &mut Parameters, place: usize, low: u32, high: u32) {
    parameters[FIRST_RANGE + place * 3..][..2].copy_from_slice(&[low, high]);
}

fn range(parameters: &Parameters, place: usize) -> (u32, u32) {
    (parameters[FIRST_RANGE + place * 3], parameters[FIRST_RANGE + place * 3 + 1])
}

/// A stream with a buffer of 960 frames in periods of 240, ready to play.
fn ready(desk: &mut Desk) -> Stream {
    let mut stream = Stream::new(if desk.records { Way::Record } else { Way::Play });
    stream.open(3);
    let mut parameters = any();
    set(&mut parameters, PERIOD_SIZE, 240, 240);
    set(&mut parameters, BUFFER_SIZE, 960, 960);
    write_words(desk, MEMORY, &parameters).unwrap();
    assert_eq!(stream.control(PREPARE, 0, desk), Err(EBADFD));
    stream.control(HW_PARAMS, MEMORY, desk).unwrap();
    stream.control(PREPARE, 0, desk).unwrap();
    stream
}

/// Set the frames that start, stop and wake.
fn wish(stream: &mut Stream, desk: &mut Desk, start: u64, stop: u64, least_room: u64, silence: u64) {
    desk.memory[..136].fill(0);
    desk.put(0, 1, 4);
    for (at, value) in [(16, least_room), (32, start), (40, stop), (56, silence)] {
        desk.put(at, value, 8);
    }
    stream.control(SW_PARAMS, MEMORY, desk).unwrap();
}

fn sound(desk: &mut Desk, frames: usize, first: u8) -> Vec<u8> {
    let sound: Vec<u8> = (0..frames * 4).map(|index| first.wrapping_add((index * 7 / 5) as u8)).collect();
    desk.memory[0x1000..0x1000 + sound.len()].copy_from_slice(&sound);
    sound
}

const SOUND: u64 = MEMORY + 0x1000;

#[test]
fn only_what_the_device_can_do_is_left() {
    let mut parameters = any();
    refine(&mut parameters).unwrap();
    assert_eq!(parameters[1..10], [9, 0, 0, 0, 0, 0, 0, 0, 4]);
    assert_eq!(parameters[17], 1);
    assert_eq!((range(&parameters, FRAME_RATE), range(&parameters, CHANNEL_COUNT)), ((48000, 48000), (2, 2)));
    assert_eq!(range(&parameters, PERIOD_SIZE), (48, 8192));
    assert_eq!(range(&parameters, PERIOD_BYTES), (192, 32768));
    assert_eq!(range(&parameters, PERIOD_TIME), (1000, 170667));
    assert_eq!(range(&parameters, BUFFER_SIZE), (96, 16384));
    assert_eq!(range(&parameters, PERIODS), (2, 341));
    assert_eq!((parameters[131], parameters[132], parameters[133]), (16, 48000, 1));
    // A second look changes nothing more.
    let once = parameters;
    refine(&mut parameters).unwrap();
    assert_eq!((parameters[CHANGED], &parameters[..CHANGED]), (0, &once[..CHANGED]));

    for (place, low, high) in [(FRAME_RATE, 44100, 44100), (CHANNEL_COUNT, 1, 1), (PERIODS, 1, 1), (BUFFER_SIZE, 20000, 30000)] {
        let mut parameters = any();
        set(&mut parameters, place, low, high);
        assert_eq!(refine(&mut parameters), Err(EINVAL));
    }
    let mut parameters = any();
    parameters[9] = 1 << 10;
    assert_eq!(refine(&mut parameters), Err(EINVAL));
}

#[test]
fn sizes_follow_from_times() {
    let mut parameters = any();
    set(&mut parameters, PERIOD_TIME, 5000, 5000);
    set(&mut parameters, BUFFER_TIME, 10000, 10000);
    assert_eq!(choose(&mut parameters), Ok((240, 480)));
    assert_eq!(range(&parameters, PERIODS), (2, 2));
    // Whatever is open ends up as one value.
    let mut parameters = any();
    let (period, size) = choose(&mut parameters).unwrap();
    assert!(period >= 48 && size <= FRAMES && size % period == 0, "{period} {size}");
    assert_eq!(parameters[1], 1);
    // Every rate, wish and range keeps the invariants or fails.
    for low in (0..20000).step_by(37) {
        let mut parameters = any();
        set(&mut parameters, BUFFER_SIZE, low, low + 100);
        set(&mut parameters, PERIODS, 2, 4);
        if let Ok((period, size)) = choose(&mut parameters) {
            assert!((u64::from(low)..=u64::from(low) + 100).contains(&size) && size % period == 0 && size / period <= 4);
        }
    }
}

#[test]
fn what_is_written_is_heard_in_order() {
    let mut desk = Desk::new();
    let mut stream = ready(&mut desk);
    wish(&mut stream, &mut desk, 960, 960, 240, 0);
    assert_eq!(desk.long(64), 960 << 53);
    let mut all = sound(&mut desk, 960, 1);
    // It starts when the buffer is full.
    assert_eq!(stream.transfer(SOUND, 500, &mut desk), Ok(500));
    assert_eq!((stream.state, stream.readiness()), (State::Prepared, [true, false]));
    assert_eq!(stream.transfer(SOUND + 2000, 700, &mut desk), Ok(460));
    assert_eq!((stream.state, stream.readiness()), (State::Running, [false, false]));
    assert_eq!(stream.transfer(SOUND, 1, &mut desk), Err(EAGAIN));
    // Nobody is woken before there is room for a period.
    desk.pass(239);
    assert!(!stream.advance(&mut desk));
    desk.pass(1);
    assert!(stream.advance(&mut desk));
    assert!(!stream.advance(&mut desk));
    assert_eq!(stream.readiness(), [true, false]);
    let more = sound(&mut desk, 240, 99);
    assert_eq!(stream.transfer(SOUND, 240, &mut desk), Ok(240));
    all.extend(more);
    // The rest is played before the end.
    assert_eq!(stream.control(DRAIN, 0, &mut desk), Err(EAGAIN));
    assert_eq!(stream.transfer(SOUND, 1, &mut desk), Err(EBADFD));
    desk.pass(959);
    assert_eq!(stream.control(DRAIN, 0, &mut desk), Err(EAGAIN));
    desk.pass(1);
    assert_eq!(stream.control(DRAIN, 0, &mut desk), Ok(()));
    assert_eq!(stream.state, State::SetUp);
    assert!(desk.heard == all);
}

#[test]
fn a_lost_last_packet_does_not_keep_the_program() {
    let mut desk = Desk::new();
    let mut stream = ready(&mut desk);
    assert_eq!(stream.transfer(SOUND, 10, &mut desk), Ok(10));
    assert_eq!(stream.control(DRAIN, 0, &mut desk), Err(EAGAIN));
    desk.now += SECOND + 1;
    assert!(stream.advance(&mut desk));
    assert_eq!(stream.control(DRAIN, 0, &mut desk), Ok(()));
}

#[test]
fn new_sound_waits_until_the_device_has_stopped() {
    let mut desk = Desk::new();
    let mut stream = ready(&mut desk);
    let before = stream.state;
    desk.stopping = true;
    for request in [HW_PARAMS, PREPARE] {
        assert_eq!(stream.control(request, MEMORY, &mut desk), Err(EAGAIN));
        assert_eq!(stream.state, before);
    }
    desk.stopping = false;
    assert_eq!(stream.control(HW_PARAMS, MEMORY, &mut desk), Ok(()));
    assert_eq!(stream.control(PREPARE, 0, &mut desk), Ok(()));
}

#[test]
fn a_program_that_is_too_slow_learns_it() {
    let mut desk = Desk::new();
    let mut stream = ready(&mut desk);
    assert_eq!(stream.control(START, 0, &mut desk), Err(EPIPE));
    assert_eq!(stream.transfer(SOUND, 100, &mut desk), Ok(100));
    desk.pass(100);
    assert!(stream.advance(&mut desk));
    assert_eq!((stream.state, stream.readiness()), (State::Late, [true, true]));
    assert_eq!(stream.transfer(SOUND, 100, &mut desk), Err(EPIPE));
    stream.control(PREPARE, 0, &mut desk).unwrap();
    assert_eq!(stream.transfer(SOUND, 100, &mut desk), Ok(100));
    stream.control(DROP, 0, &mut desk).unwrap();
    assert_eq!(stream.transfer(SOUND, 100, &mut desk), Err(EBADFD));
}

#[test]
fn the_buffer_repeats_for_who_never_wants_to_stop() {
    let mut desk = Desk::new();
    let mut stream = ready(&mut desk);
    let boundary = stream.boundary();
    wish(&mut stream, &mut desk, boundary, boundary, 240, boundary);
    sound(&mut desk, 960, 3);
    assert_eq!(stream.transfer(SOUND, 240, &mut desk), Ok(240));
    stream.control(START, 0, &mut desk).unwrap();
    for _ in 0..10 {
        desk.pass(200);
        stream.advance(&mut desk);
    }
    assert_eq!((stream.state, desk.heard.len()), (State::Running, 2000 * 4));
    // What was played is silent afterwards.
    assert!(desk.heard[960..].iter().all(|&byte| byte == 0));
    // The program is behind, and is told how far it is.
    assert_eq!(stream.room(), 960 + 2000 - 240);
}

#[test]
fn positions_are_exchanged_for_a_mapped_buffer() {
    let mut desk = Desk::new();
    // alsa-lib asks as soon as it has opened the speaker.
    let mut early = Stream::new(Way::Play);
    early.open(3);
    assert_eq!(early.control(SYNC_PTR, MEMORY, &mut desk), Ok(()));
    assert_eq!((desk.words(3)[2], desk.long(72)), (0, 0));
    desk.put(72, 1, 8);
    assert_eq!(early.control(SYNC_PTR, MEMORY, &mut desk), Err(EINVAL));
    let mut stream = ready(&mut desk);
    wish(&mut stream, &mut desk, 1, 960, 1, 0);
    desk.buffer[..960].fill(9);
    desk.memory[..136].fill(0);
    desk.put(72, 240, 8);
    desk.put(80, 120, 8);
    stream.control(SYNC_PTR, MEMORY, &mut desk).unwrap();
    assert_eq!((stream.written, stream.wishes.least_room), (240, 120));
    stream.control(START, 0, &mut desk).unwrap();
    desk.pass(96);
    // Look, and write nothing.
    desk.put(0, 1 | 2 | 4, 4);
    stream.control(SYNC_PTR, MEMORY, &mut desk).unwrap();
    assert_eq!((desk.words(3)[2], desk.long(16), desk.long(72), desk.long(80)), (3, 96, 240, 120));
    assert_eq!((desk.long(24), desk.long(32)), (100, 5 + 2_000_000));
    assert_eq!(desk.heard, [9; 96 * 4]);
    desk.put(0, 0, 4);
    desk.put(72, 96 + 961, 8);
    assert_eq!(stream.control(SYNC_PTR, MEMORY, &mut desk), Err(EINVAL));
    assert_eq!(mapping(0x1000, 0, BUFFER_BYTES as u64), Some(0x1000));
    assert_eq!((mapping(0x1000, 4096, BUFFER_BYTES as u64), mapping(0, 0x8000_0000, 4096)), (None, None));
}

#[test]
fn the_state_is_told_until_the_device_is_gone() {
    let mut desk = Desk::new();
    let mut stream = ready(&mut desk);
    stream.close(4, &mut desk);
    stream.transfer(SOUND, 300, &mut desk).unwrap();
    desk.pass(48);
    stream.control(0x8098_4120, MEMORY, &mut desk).unwrap();
    assert_eq!(desk.words(1), [3]);
    let told: Vec<u64> = (5..10).map(|index| desk.long(index * 8)).collect();
    assert_eq!(told, [300, 48, 252, 708, 708]);
    stream.control(0x8008_4121, MEMORY, &mut desk).unwrap();
    assert_eq!(desk.long(0), 252);
    // Take back what is not played yet.
    desk.put(0, 1000, 8);
    stream.control(0x4008_4146, MEMORY, &mut desk).unwrap();
    assert_eq!((desk.long(0), stream.written), (252, 48));
    assert_eq!(stream.control(0x1234, 0, &mut desk), Err(ENOTTY));
    assert_eq!(stream.control(0x8008_4121, 0, &mut desk), Err(EPIPE));

    desk.there = false;
    assert!(stream.advance(&mut desk));
    assert!(!stream.advance(&mut desk));
    assert_eq!(stream.transfer(SOUND, 1, &mut desk), Err(ENODEV));
    assert_eq!((stream.control(DROP, 0, &mut desk), stream.readiness()), (Err(ENODEV), [true, true]));
    stream.close(3, &mut desk);
    assert_eq!((stream.owner, stream.state), (None, State::Open));
}

#[test]
fn the_card_has_a_stream_for_each_way() {
    let mut desk = Desk::new();
    let next = |desk: &mut Desk, request, value: i32| {
        desk.put(0, value as u32 as u64, 4);
        control_card(request, MEMORY, desk, [true, false]).unwrap();
        desk.words(1)[0] as i32
    };
    assert_eq!([-1, 0].map(|device| next(&mut desk, 0x8004_5530, device)), [0, -1]);
    assert_eq!(next(&mut desk, 0xC004_5520, -1), -1);
    control_card(0x8178_5501, MEMORY, &mut desk, [true, false]).unwrap();
    assert_eq!(&desk.memory[40..50], b"USB sound\0");
    for (words, result) in [([0, 0, 0], Ok(())), ([0, 0, 1], Err(ENOENT)), ([1, 0, 0], Err(ENXIO))] {
        write_words(&mut desk, MEMORY, &words).unwrap();
        assert_eq!(control_card(0xC120_5531, MEMORY, &mut desk, [true, false]), result);
    }
    write_words(&mut desk, MEMORY, &[0, 0, 1]).unwrap();
    control_card(0xC120_5531, MEMORY, &mut desk, [false, true]).unwrap();
    assert_eq!(desk.words(3), [0, 0, 1]);
    assert_eq!(control_card(0x8178_5501, 0, &mut desk, [true, false]), Err(EFAULT));
    assert_eq!(control_card(1, 0, &mut desk, [true, false]), Err(ENOTTY));
}

#[test]
fn a_recording_is_read_in_its_order() {
    let mut desk = Desk { records: true, ..Desk::new() };
    let mut stream = ready(&mut desk);
    assert_eq!(stream.readiness(), [false, false]);
    // Reading starts it.
    assert_eq!(stream.transfer(MEMORY, 100, &mut desk), Err(EAGAIN));
    assert_eq!(stream.state, State::Running);
    desk.pass(100);
    // A program is woken when there is as much as it asked for.
    assert!(!stream.advance(&mut desk));
    assert_eq!(stream.readiness(), [false, false]);
    desk.pass(140);
    assert!(stream.advance(&mut desk));
    assert_eq!(stream.readiness(), [true, false]);
    let mut next = 0;
    for _ in 0..10 {
        while let Ok(frames) = stream.transfer(MEMORY, 100, &mut desk) {
            assert!(desk.words(frames as usize).into_iter().eq(next..next + frames as u32));
            next += frames as u32;
        }
        desk.pass(700);
    }
    assert_eq!(next, 240 + 9 * 700);
    stream.control(0x8008_4121, MEMORY, &mut desk).unwrap();
    assert_eq!(desk.long(0), 700);
    // Some of it once more, as far as it is still in the buffer.
    desk.put(0, 200, 8);
    stream.control(0x4008_4146, MEMORY, &mut desk).unwrap();
    assert_eq!((desk.long(0), stream.room()), (200, 900));
    // The program can say itself how far it has read, but not more than there is.
    desk.put(0, 1, 4);
    desk.put(72, stream.played - 5, 8);
    stream.control(SYNC_PTR, MEMORY, &mut desk).unwrap();
    desk.put(72, stream.played + 1, 8);
    assert_eq!(stream.control(SYNC_PTR, MEMORY, &mut desk), Err(EINVAL));
    // After the end, the rest can be read.
    assert_eq!(stream.control(DRAIN, 0, &mut desk), Ok(()));
    assert_eq!((stream.readiness(), stream.transfer(MEMORY, 100, &mut desk)), ([true, false], Ok(5)));
    assert_eq!(stream.transfer(MEMORY, 100, &mut desk), Err(EBADFD));
}

#[test]
fn who_does_not_read_the_recording_in_time_learns_it() {
    let mut desk = Desk { records: true, ..Desk::new() };
    let mut stream = ready(&mut desk);
    stream.control(START, 0, &mut desk).unwrap();
    desk.pass(960);
    assert!(stream.advance(&mut desk));
    assert_eq!((stream.state, stream.transfer(MEMORY, 100, &mut desk)), (State::Late, Err(EPIPE)));
    stream.control(PREPARE, 0, &mut desk).unwrap();
    stream.control(START, 0, &mut desk).unwrap();
    desk.pass(240);
    assert_eq!((stream.transfer(MEMORY, 240, &mut desk), desk.words(2)), (Ok(240), vec![0, 1]));
}
