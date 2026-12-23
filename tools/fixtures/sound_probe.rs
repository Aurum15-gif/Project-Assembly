//! A program that plays and records sound, for the BusyBox disk: first by handing it
//! to the kernel or asking for it, then with the mapped buffer. The frames follow a
//! pattern, so the test can tell from QEMU's recording whether all of them were
//! heard, and this program whether the microphone was recorded as it is.
#![no_std]
#![no_main]

use core::arch::{asm, naked_asm};

const OPEN: u64 = 2;
const CLOSE: u64 = 3;
const POLL: u64 = 7;
const MMAP: u64 = 9;
const IOCTL: u64 = 16;
const EXIT: u64 = 60;
const EBUSY: i64 = -16;

/// Ioctls of the speaker.
const PARAMETERS: u64 = 0xC260_4111;
const WISHES: u64 = 0xC088_4113;
const SYNCHRONIZE: u64 = 0xC088_4123;
const PREPARE: u64 = 0x4140;
const DROP: u64 = 0x4143;
const DRAIN: u64 = 0x4144;
const WRITE: u64 = 0x4018_4150;
const READ: u64 = 0x8018_4151;
const START: u64 = 0x4142;

const PERIOD: u32 = 480;
const SIZE: u32 = 9600;
/// Frames in each half.
const FRAMES: u32 = 24000;

fn call(number: u64, arguments: [u64; 6]) -> i64 {
    let [a, b, c, d, e, f] = arguments;
    let result;
    // SAFETY: every caller passes live memory of this program.
    unsafe {
        asm!("syscall", inlateout("rax") number => result, in("rdi") a, in("rsi") b, in("rdx") c,
            in("r10") d, in("r8") e, in("r9") f, lateout("rcx") _, lateout("r11") _,
            options(nostack));
    }
    result
}

fn exit(code: u64) -> ! {
    loop {
        call(EXIT, [code, 0, 0, 0, 0, 0]);
    }
}

fn require(condition: bool, code: u64) {
    if !condition {
        exit(code);
    }
}

fn open(path: &core::ffi::CStr) -> i64 {
    call(OPEN, [path.as_ptr() as u64, 2, 0, 0, 0, 0])
}

/// An ioctl that may change its record.
fn control<T>(file: u64, request: u64, record: &mut T) -> i64 {
    call(IOCTL, [file, request, record as *mut T as u64, 0, 0, 0])
}

/// The samples of this frame for both ears, which differ much from those of its
/// neighbors.
fn frame(number: u32) -> u32 {
    let number = number * 25717 & 0xFFFF;
    number | (number ^ 0xFFFF) << 16
}

/// Choose the format and sizes, with sound handed over in this way. It starts when
/// so many frames are written or asked for.
fn set_up(file: u64, way: u32, start: u32) {
    const RANGES: usize = 65;
    let mut parameters = [0u32; 152];
    for (index, word) in parameters.iter_mut().enumerate().skip(1) {
        // Every format, and ranges from zero to the highest number.
        *word = match index {
            1 => way,
            2..=8 => 0,
            9..=24 => u32::MAX,
            RANGES..=100 if (index - RANGES) % 3 == 1 => u32::MAX,
            _ => 0,
        };
    }
    for (place, value) in [(5, PERIOD), (9, SIZE)] {
        parameters[RANGES + 3 * place] = value;
        parameters[RANGES + 3 * place + 1] = value;
    }
    require(control(file, PARAMETERS, &mut parameters) == 0, 11);
    // SAFETY: the kernel changed the live record.
    let rate = unsafe { (&raw const parameters[RANGES + 9]).read_volatile() };
    require(rate == 48000, 12);
    let mut wishes = [0u64; 17];
    [wishes[2], wishes[4], wishes[5]] = [PERIOD.into(), start.into(), SIZE.into()];
    require(control(file, WISHES, &mut wishes) == 0, 13);
    require(call(IOCTL, [file, PREPARE, 0, 0, 0, 0]) == 0, 14);
}

fn hand_over(file: u64) {
    set_up(file, 1 << 3, SIZE);
    let mut sound = [0u32; 1000];
    for first in (0..FRAMES).step_by(sound.len()) {
        for (number, slot) in (first..).zip(&mut sound) {
            *slot = frame(number);
        }
        let mut transfer = [0u64, sound.as_ptr() as u64, sound.len() as u64];
        require(control(file, WRITE, &mut transfer) == 0, 15);
        // SAFETY: the kernel changed the live record.
        require(unsafe { (&raw const transfer[0]).read_volatile() } == sound.len() as u64, 16);
    }
    require(call(IOCTL, [file, DRAIN, 0, 0, 0, 0]) == 0, 17);
}

/// Play silence, stop in the middle of it, and return the speaker opened again.
fn give_up(file: u64) -> u64 {
    set_up(file, 1 << 3, SIZE);
    let silence = [0u32; 1000];
    for _ in 0..12 {
        let mut transfer = [0u64, silence.as_ptr() as u64, silence.len() as u64];
        require(control(file, WRITE, &mut transfer) == 0, 32);
    }
    require(call(CLOSE, [file, 0, 0, 0, 0, 0]) == 0, 33);
    let file = open(c"/dev/snd/pcmC0D0p");
    require(file >= 0, 34);
    file as u64
}

/// Write into the buffer right after another program was stopped, and never play
/// that. Nobody may hear it, although the sound device was still at work.
fn write_early(mut file: u64) -> u64 {
    const LOUD: u32 = 0x4000_4000;
    const MUNMAP: u64 = 11;
    for _ in 0..10 {
        file = give_up(file);
        set_up(file, 1, SIZE);
        let buffer = map(file);
        for number in 0..SIZE {
            // SAFETY: a frame of the buffer that was just mapped.
            unsafe { (buffer as *mut u32).add(number as usize).write_volatile(LOUD) };
        }
        require(call(MUNMAP, [buffer, u64::from(SIZE) * 4, 0, 0, 0, 0]) == 0, 35);
    }
    file
}

fn map(file: u64) -> u64 {
    const SHARED: u64 = 1;
    let buffer = call(MMAP, [0, u64::from(SIZE) * 4, 3, SHARED, file, 0]);
    require(buffer > 0, 19);
    buffer as u64
}

/// Exchange positions: tell how much was written, and return how much was played.
fn synchronize(file: u64, written: u32) -> u64 {
    const LOOK: u64 = 1;
    let mut positions = [0u64; 17];
    [positions[0], positions[9], positions[10]] = [LOOK, written.into(), PERIOD.into()];
    require(control(file, SYNCHRONIZE, &mut positions) == 0, 18);
    // SAFETY: the kernel changed the live record.
    unsafe { (&raw const positions[2]).read_volatile() }
}

fn write_mapped(file: u64) {
    const POLLOUT: u64 = 4;
    set_up(file, 1, SIZE);
    let buffer = map(file);
    let mut written = 0;
    while written < FRAMES {
        let room = synchronize(file, written) + u64::from(SIZE) - u64::from(written);
        if room < PERIOD.into() {
            let mut wait = file | POLLOUT << 32;
            require(call(POLL, [&raw mut wait as u64, 1, 5000, 0, 0, 0]) == 1, 20);
            // SAFETY: the kernel changed the live record.
            require(unsafe { (&raw const wait).read_volatile() } >> 48 == POLLOUT, 21);
            continue;
        }
        for number in written..written + PERIOD {
            let place = buffer + u64::from(number % SIZE) * 4;
            // SAFETY: a frame of the buffer that was just mapped.
            unsafe { (place as *mut u32).write_volatile(frame(FRAMES + number)) };
        }
        written += PERIOD;
        if written == SIZE {
            synchronize(file, written);
            require(call(IOCTL, [file, START, 0, 0, 0, 0]) == 0, 22);
        }
    }
    synchronize(file, written);
    require(call(IOCTL, [file, DRAIN, 0, 0, 0, 0]) == 0, 23);
}

/// Follow the frames of the microphone, which say their numbers.
struct Listener {
    /// The number of the last frame, and packets that were lost.
    last: Option<u32>,
    lost: u32,
}

impl Listener {
    fn hear(&mut self, frame: u32) {
        /// The numbers repeat after so many, and a packet has so many.
        const NUMBERS: u32 = 65520;
        const PACKET: u32 = 48;
        // The number whose product with 25717 is this sample.
        let number = (frame & 0xFFFF) * 19421 & 0xFFFF;
        // One channel is heard on both sides.
        require(frame >> 16 == frame & 0xFFFF && number < NUMBERS, 40);
        let expected = self.last.map_or(number - number % PACKET, |last| (last + 1) % NUMBERS);
        if number != expected {
            // USB does not repeat what was lost, but only whole packets can be.
            require(number % PACKET == 0 && expected % PACKET == 0, 41);
            self.lost += (number + NUMBERS - expected) % NUMBERS / PACKET;
            require(self.lost < 300, 42);
        }
        self.last = Some(number);
    }
}

fn record() {
    const PAUSE: u64 = 10_000_000;
    const NANOSLEEP: u64 = 35;
    const POLLIN: u64 = 1;
    let mut file = -1;
    // It may still be getting ready.
    for _ in 0..500 {
        file = open(c"/dev/snd/pcmC0D0c");
        if file >= 0 {
            break;
        }
        call(NANOSLEEP, [&[0, PAUSE] as *const [u64; 2] as u64, 0, 0, 0, 0, 0]);
    }
    require(file >= 0, 43);
    let file = file as u64;
    let mut sound = [0u32; 1000];
    // Reading starts it if it asks for this much.
    set_up(file, 1 << 3, 1000);
    let mut listener = Listener { last: None, lost: 0 };
    for _ in 0..FRAMES as usize / sound.len() {
        let mut transfer = [0u64, sound.as_mut_ptr() as u64, sound.len() as u64];
        require(control(file, READ, &mut transfer) == 0, 44);
        for slot in &sound {
            // SAFETY: the kernel changed the live array.
            listener.hear(unsafe { (slot as *const u32).read_volatile() });
        }
    }
    require(call(IOCTL, [file, DROP, 0, 0, 0, 0]) == 0, 45);
    // Again, from the mapped buffer. Nothing from before may be in it.
    set_up(file, 1, SIZE);
    let buffer = map(file);
    require(call(IOCTL, [file, START, 0, 0, 0, 0]) == 0, 46);
    let mut read = 0;
    while read < FRAMES {
        let there = synchronize(file, read) as u32;
        if there - read < PERIOD {
            let mut wait = file | POLLIN << 32;
            require(call(POLL, [&raw mut wait as u64, 1, 5000, 0, 0, 0]) == 1, 47);
            // SAFETY: the kernel changed the live record.
            require(unsafe { (&raw const wait).read_volatile() } >> 48 == POLLIN, 48);
            continue;
        }
        for number in read..read + PERIOD {
            let place = buffer + u64::from(number % SIZE) * 4;
            // SAFETY: a frame of the mapped buffer.
            listener.hear(unsafe { (place as *const u32).read_volatile() });
        }
        read += PERIOD;
    }
    require(call(CLOSE, [file, 0, 0, 0, 0, 0]) == 0, 49);
}

extern "sysv64" fn run() -> ! {
    let card = open(c"/dev/snd/controlC0");
    require(card >= 0, 24);
    let mut device = -1i32;
    const NEXT_DEVICE: u64 = 0x8004_5530;
    require(control(card as u64, NEXT_DEVICE, &mut device) == 0, 25);
    // SAFETY: the kernel changed the live word.
    require(unsafe { (&raw const device).read_volatile() } == 0, 26);
    let file = open(c"/dev/snd/pcmC0D0p");
    require(file >= 0, 27);
    require(open(c"/dev/snd/pcmC0D0p") == EBUSY, 28);
    hand_over(file as u64);
    let file = give_up(write_early(file as u64));
    write_mapped(file);
    require(call(CLOSE, [file, 0, 0, 0, 0, 0]) == 0, 29);
    // It is free again.
    require(open(c"/dev/snd/pcmC0D0p") == file as i64, 30);
    record();
    exit(0)
}

#[unsafe(naked)]
#[no_mangle]
extern "sysv64" fn _start() -> ! {
    naked_asm!("and rsp, -16", "call {}", "ud2", sym run);
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    exit(31)
}
