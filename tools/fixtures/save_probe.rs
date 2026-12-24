//! /init whose children read files and wait until one is on the disk. Meanwhile,
//! this process measures the longest time between two of its own turns. Before, it
//! makes a file that must not get there.
#![no_std]
#![no_main]

use core::arch::asm;

const READ: u64 = 0;
const WRITE: u64 = 1;
const OPEN: u64 = 2;
const MMAP: u64 = 9;
const PREAD: u64 = 17;
const PWRITE: u64 = 18;
const SCHED_YIELD: u64 = 24;
const FORK: u64 = 57;
const WAIT4: u64 = 61;
const FSYNC: u64 = 74;
const FTRUNCATE: u64 = 77;
const RENAME: u64 = 82;
const MKDIR: u64 = 83;
const RMDIR: u64 = 84;
const REBOOT: u64 = 169;
const CLOCK_GETTIME: u64 = 228;
const EXIT_GROUP: u64 = 231;
const O_WRONLY_CREAT_EXCL: u64 = 0o301;
const O_RDWR_CREAT_EXCL: u64 = 0o302;
const EBUSY: i64 = -16;
const EXDEV: i64 = -18;
const MONOTONIC: u64 = 1;
const NO_HANG: u64 = 1;
const PIECE: &[u8] = b"slowlyslowlyslowlyslowlyslowlyslowlyslowlyslowlyslowlyslowly";
const PIECES: usize = 2000;
const PROT_READ: u64 = 1;
const PROT_WRITE: u64 = 2;
const MAP_SHARED: u64 = 1;
const PAGE: u64 = 4096;
const MAP_PRIVATE: u64 = 2;
/// The size of the files to read.
const SIZE: usize = 1 << 20;
static mut BUFFER: [u64; SIZE / 8] = [0; SIZE / 8];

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

fn save() -> bool {
    let file = call(OPEN, [b"/slow\0".as_ptr() as u64, O_WRONLY_CREAT_EXCL, 0o600, 0]);
    file >= 0 && (0..PIECES).all(|_| write(file as u64, PIECE)) && call(FSYNC, [file as u64, 0, 0, 0]) == 0
}

/// Files in `/dev/shm` exist only in memory. They can be longer than the 256 MiB
/// for those on the disk, and neither they nor their directory can move. Nor does
/// the disk get what is in a directory there.
fn use_memory() -> bool {
    const LONG: u64 = 1 << 30;
    const DIRECTORY: &[u8] = b"/dev/shm\0";
    const FILE: &[u8] = b"/dev/shm/lost\0";
    let path = |name: &[u8]| name.as_ptr() as u64;
    call(MKDIR, [path(b"/dev\0"), 0o755, 0, 0]);
    call(MKDIR, [path(DIRECTORY), 0o1777, 0, 0]);
    let file = call(OPEN, [path(FILE), O_RDWR_CREAT_EXCL, 0o600, 0]);
    let again = call(OPEN, [path(FILE), 0, 0, 0]);
    let mut found = [0u8; PIECE.len()];
    file >= 0
        && call(FTRUNCATE, [file as u64, LONG, 0, 0]) == 0
        && write(file as u64, PIECE)
        && call(READ, [again as u64, found.as_mut_ptr() as u64, found.len() as u64, 0]) == PIECE.len() as i64
        && found == PIECE
        && call(RENAME, [path(FILE), path(b"/lost\0"), 0, 0]) == EXDEV
        && call(RENAME, [path(DIRECTORY), path(b"/moved\0"), 0, 0]) == EBUSY
        && call(RMDIR, [path(DIRECTORY), 0, 0, 0]) == EBUSY
        && call(MKDIR, [path(b"/dev/shm/new\0"), 0o755, 0, 0]) == 0
        && call(MKDIR, [path(b"/dev/shm/new/below\0"), 0o755, 0, 0]) == 0
        && call(RENAME, [path(FILE), path(b"/dev/shm/new/below/lost\0"), 0, 0]) == 0
        && call(RENAME, [path(b"/dev/shm/new\0"), path(b"/dev/shm/old\0"), 0, 0]) == 0
        && call(OPEN, [path(b"/dev/shm/old/below/lost\0"), 0, 0, 0]) >= 0
        && call(RENAME, [path(b"/dev/shm/old/below\0"), path(b"/moved\0"), 0, 0]) == EXDEV
}

/// A file that two processes have mapped gets longer and shorter. Another file lies
/// behind it, so that its contents have to move.
fn grow_mapped() -> bool {
    const LONG: u64 = 200 * PAGE;
    let make = |name: &[u8]| call(OPEN, [name.as_ptr() as u64, O_RDWR_CREAT_EXCL, 0o600, 0]) as u64;
    let resize = |file: u64, size: u64| call(FTRUNCATE, [file, size, 0, 0]) == 0;
    let file = make(b"/grown\0");
    let behind = make(b"/behind\0");
    if !resize(file, 2 * PAGE) || !resize(behind, 2 * PAGE) {
        return false;
    }
    let start = map_file(file, 2 * PAGE, PROT_READ | PROT_WRITE, MAP_SHARED);
    if start <= 0 {
        return false;
    }
    let word = |place: u64| (start as u64 + place) as *mut u64;
    let read = |place: u64| {
        let mut found = 0u64;
        call(PREAD, [file, &raw mut found as u64, 8, place]);
        found
    };
    // SAFETY: both pages stay mapped until the process ends.
    unsafe {
        word(0).write_volatile(1);
        word(PAGE).write_volatile(2);
        let child = call(FORK, [0; 4]);
        if child == 0 {
            // The parent sees what the child writes after the file has moved.
            exit(u64::from(!(resize(file, LONG) && word(PAGE).read_volatile() == 2 && {
                word(0).write_volatile(3);
                read(0) == 3
            })));
        }
        let mut status = 1u32;
        if call(WAIT4, [child as u64, &raw mut status as u64, 0, 0]) != child
            || (&raw const status).read_volatile() != 0 || word(0).read_volatile() != 3
        {
            return false;
        }
        word(PAGE).write_volatile(4);
        let value = 5u64;
        let is_same = read(PAGE) == 4 && read(LONG - 8) == 0
            && call(PWRITE, [file, &raw const value as u64, 8, 8]) == 8 && word(8).read_volatile() == 5;
        // What was cut off is zero, also when the file grows again.
        is_same && resize(file, PAGE) && word(PAGE).read_volatile() == 0 && resize(file, LONG)
            && read(PAGE) == 0 && { word(PAGE).write_volatile(6); read(PAGE) == 6 }
    }
}

/// Read a file with one call.
fn read() -> bool {
    let file = call(OPEN, [b"/cold\0".as_ptr() as u64, 0, 0, 0]);
    let start = &raw mut BUFFER as u64;
    file >= 0 && call(READ, [file as u64, start, SIZE as u64, 0]) == SIZE as i64 && holds_words(start)
}

/// Use the pages of another file, which come from the disk one after the other.
fn map() -> bool {
    let file = call(OPEN, [b"/mapped\0".as_ptr() as u64, 0, 0, 0]);
    let start = map_file(file as u64, SIZE as u64, PROT_READ, MAP_PRIVATE);
    file >= 0 && start > 0 && holds_words(start as u64)
}

/// The file consists of numbers that count up.
fn holds_words(start: u64) -> bool {
    // SAFETY: the callers read or mapped this many bytes here.
    (0..SIZE as u64 / 8).all(|word| unsafe { ((start + word * 8) as *const u64).read_volatile() } == word)
}

fn map_file(file: u64, size: u64, rights: u64, kind: u64) -> i64 {
    let result;
    // SAFETY: maps new memory only.
    unsafe {
        asm!("syscall", inlateout("rax") MMAP => result, in("rdi") 0, in("rsi") size, in("rdx") rights,
            in("r10") kind, in("r8") file, in("r9") 0, lateout("rcx") _, lateout("r11") _, options(nostack));
    }
    result
}

/// Let a child do this, and measure the longest time between two turns of this
/// process meanwhile.
fn measure(name: &[u8], job: fn() -> bool) {
    let start = milliseconds();
    let child = call(FORK, [0; 4]);
    if child == 0 {
        exit(u64::from(!job()));
    }
    let (mut last, mut longest) = (start, 0);
    let mut status = 0u32;
    while call(WAIT4, [child as u64, &raw mut status as u64, NO_HANG, 0]) == 0 {
        call(SCHED_YIELD, [0; 4]);
        let now = milliseconds();
        longest = longest.max(now - last);
        last = now;
    }
    write(1, b"PA_");
    write(1, name);
    // SAFETY: a live variable, which the kernel has written.
    if child < 0 || unsafe { (&raw const status).read_volatile() } != 0 {
        write(1, b"_FAILED\n");
        return;
    }
    write(1, b"_PAUSE ");
    say_number(longest);
    write(1, b" of ");
    say_number(last - start);
    write(1, b" ms\n");
}

#[no_mangle]
extern "C" fn _start() -> ! {
    write(1, if use_memory() { b"PA_MEMORY_KEPT\n" } else { b"PA_MEMORY_FAILED\n" });
    write(1, if grow_mapped() { b"PA_GROWTH_KEPT\n" } else { b"PA_GROWTH_FAILED\n" });
    measure(b"READ", read);
    measure(b"MAP", map);
    measure(b"SAVE", save);
    call(REBOOT, [0xfee1_dead, 0x2812_1969, 0x4321_fedc, 0]);
    exit(1)
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    exit(5)
}
