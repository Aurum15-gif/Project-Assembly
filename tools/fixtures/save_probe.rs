//! /init whose child waits until its file is on the disk. Meanwhile, this
//! process measures the longest time between two of its own turns.
#![no_std]
#![no_main]

use core::arch::asm;

const WRITE: u64 = 1;
const OPEN: u64 = 2;
const SCHED_YIELD: u64 = 24;
const FORK: u64 = 57;
const WAIT4: u64 = 61;
const FSYNC: u64 = 74;
const REBOOT: u64 = 169;
const CLOCK_GETTIME: u64 = 228;
const EXIT_GROUP: u64 = 231;
const O_WRONLY_CREAT_EXCL: u64 = 0o301;
const MONOTONIC: u64 = 1;
const NO_HANG: u64 = 1;
const PIECE: &[u8] = b"slowlyslowlyslowlyslowlyslowlyslowlyslowlyslowlyslowlyslowly";
const PIECES: usize = 2000;

fn call(number: u64, arguments: [u64; 4]) -> i64 {
    let [a, b, c, d] = arguments;
    let result;
    // SAFETY: every caller passes live memory of this program.
    unsafe {
        asm!("syscall", inlateout("rax") number => result, in("rdi") a, in("rsi") b, in("rdx") c,
            in("r10") d, lateout("rcx") _, lateout("r11") _, options(nostack));
    }
    result
}

fn write(file: u64, text: &[u8]) -> bool {
    call(WRITE, [file, text.as_ptr() as u64, text.len() as u64, 0]) == text.len() as i64
}

fn milliseconds() -> u64 {
    let mut time = [0u64; 2];
    call(CLOCK_GETTIME, [MONOTONIC, time.as_mut_ptr() as u64, 0, 0]);
    let [seconds, nanoseconds] = time;
    seconds * 1000 + nanoseconds / 1_000_000
}

fn say_number(mut value: u64) {
    let mut digits = [b'0'; 20];
    let mut length = 0;
    for digit in digits.iter_mut().rev() {
        *digit = b'0' + (value % 10) as u8;
        value /= 10;
        length += 1;
        if value == 0 {
            break;
        }
    }
    write(1, digits.get(digits.len() - length..).unwrap_or(&[]));
}

fn exit(code: u64) -> ! {
    loop {
        call(EXIT_GROUP, [code, 0, 0, 0]);
    }
}

fn save() -> ! {
    let file = call(OPEN, [b"/slow\0".as_ptr() as u64, O_WRONLY_CREAT_EXCL, 0o600, 0]);
    let written = file >= 0 && (0..PIECES).all(|_| write(file as u64, PIECE));
    exit(u64::from(!written || call(FSYNC, [file as u64, 0, 0, 0]) != 0))
}

#[no_mangle]
extern "C" fn _start() -> ! {
    let child = call(FORK, [0; 4]);
    if child == 0 {
        save();
    }
    let start = milliseconds();
    let (mut last, mut longest) = (start, 0);
    let mut status = 0u32;
    while call(WAIT4, [child as u64, &raw mut status as u64, NO_HANG, 0]) == 0 {
        call(SCHED_YIELD, [0; 4]);
        let now = milliseconds();
        longest = longest.max(now - last);
        last = now;
    }
    // SAFETY: a live variable, which the kernel has written.
    if child < 0 || unsafe { (&raw const status).read_volatile() } != 0 {
        write(1, b"PA_SAVE_FAILED\n");
    } else {
        write(1, b"PA_SAVE_PAUSE ");
        say_number(longest);
        write(1, b" of ");
        say_number(last - start);
        write(1, b" ms\n");
    }
    call(REBOOT, [0xfee1_dead, 0x2812_1969, 0x4321_fedc, 0]);
    exit(1)
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    exit(5)
}
