//! /init that restarts the computer, and turns it off after the next start.
//! A file tells the two starts apart; the kernel must save it by itself.
#![no_std]
#![no_main]

use core::arch::asm;

const WRITE: u64 = 1;
const OPEN: u64 = 2;
const REBOOT: u64 = 169;
const EXIT_GROUP: u64 = 231;
const O_WRONLY_CREAT_EXCL: u64 = 0o301;
const EINVAL: i64 = -22;
const ENOENT: i64 = -2;
const O_RDWR: u64 = 2;
const EEXIST: i64 = -17;
const MAGIC: [u64; 2] = [0xfee1_dead, 0x2812_1969];
const RESTART: u64 = 0x0123_4567;
const POWER_OFF: u64 = 0x4321_fedc;

fn call(number: u64, arguments: [u64; 3]) -> i64 {
    let [a, b, c] = arguments;
    let result;
    // SAFETY: every caller passes live memory of this program.
    unsafe {
        asm!("syscall", inlateout("rax") number => result, in("rdi") a, in("rsi") b, in("rdx") c,
            lateout("rcx") _, lateout("r11") _, options(nostack));
    }
    result
}

fn write(file: u64, text: &[u8]) -> i64 {
    call(WRITE, [file, text.as_ptr() as u64, text.len() as u64])
}

fn exit(code: u64) -> ! {
    loop {
        call(EXIT_GROUP, [code, 0, 0]);
    }
}

#[no_mangle]
extern "C" fn _start() -> ! {
    let [first, second] = MAGIC;
    // Without the second number nothing may happen.
    if call(REBOOT, [first, 0, POWER_OFF]) != EINVAL {
        exit(1);
    }
    // Programs cannot reach the disk below the file system that the kernel uses.
    if call(OPEN, [b"/dev/nvme0n1\0".as_ptr() as u64, O_RDWR, 0]) != ENOENT {
        exit(6);
    }
    let file = call(OPEN, [b"/restarted\0".as_ptr() as u64, O_WRONLY_CREAT_EXCL, 0o600]);
    if file == EEXIST {
        write(1, b"PA_POWER_SECOND_START\n");
        call(REBOOT, [first, second, POWER_OFF]);
        exit(2);
    }
    if file < 0 || write(file as u64, b"saved without fsync\n") != 20 {
        exit(3);
    }
    write(1, b"PA_POWER_FIRST_START\n");
    call(REBOOT, [first, second, RESTART]);
    exit(4)
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    exit(5)
}
