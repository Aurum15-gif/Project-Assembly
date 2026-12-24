//! The code of a tiny dynamic loader, which checks what the kernel gave it. The
//! test puts it at 0x200 in an ELF file, so it must work at any address.
#![no_std]
#![no_main]

use core::arch::{asm, naked_asm};

const GETPID: u64 = 39;
const GETPPID: u64 = 110;
const GETPGRP: u64 = 111;
const GETPGID: u64 = 121;
const GETSID: u64 = 124;
const GETTID: u64 = 186;
const EXIT_GROUP: u64 = 231;
const ESRCH: i64 = -3;
const AT_BASE: u64 = 7;
const AT_ENTRY: u64 = 9;

fn call(number: u64, argument: u64) -> i64 {
    let result;
    // SAFETY: these calls take one number and touch no memory.
    unsafe {
        asm!("syscall", inlateout("rax") number => result, in("rdi") argument,
            lateout("rcx") _, lateout("r11") _, options(nostack));
    }
    result
}

fn require(condition: bool, code: u64) {
    if !condition {
        call(EXIT_GROUP, code);
    }
}

/// Both images list one relative relocation, for the zero word at 0x2040. The
/// kernel must leave it alone; applying it is this program's work, as it is
/// ld-linux's, so the word must also be writable.
fn relocate(base: u64, addend: u64, code: u64) {
    let word = (base + 0x2040) as *mut u64;
    // SAFETY: both images map this word, readable and writable.
    unsafe {
        require(word.read_volatile() == 0, code);
        word.write_volatile(base + addend);
        require(word.read_volatile() == base + addend, code);
    }
}

#[no_mangle]
#[link_section = ".start"]
#[unsafe(naked)]
unsafe extern "C" fn _start() -> ! {
    naked_asm!("mov rdi, rsp", "and rsp, -16", "call {run}", "ud2", run = sym run)
}

extern "C" fn run(stack: u64) {
    require(stack & 15 == 0, 42);
    // SAFETY: the kernel's stack for this test has one argument, two
    // environment entries and 19 auxiliary pairs.
    let word = |offset: u64| unsafe { ((stack + offset) as *const u64).read_volatile() };
    let (base, entry) = (word(152), word(184));
    require(word(144) == AT_BASE && base == 0x7FFD_0000_0000, 42);
    require(word(176) == AT_ENTRY && entry == 0x5555_4000_0200, 42);
    relocate(entry - 0x200, 0x1234, 43);
    relocate(base, 0x234, 44);
    require(call(GETPID, 0) == 1, 42);
    require(call(GETTID, 0) == 1, 42);
    require(call(GETPPID, 0) == 0, 42);
    require(call(GETPGRP, 0) == 1, 42);
    for number in [GETPGID, GETSID] {
        require(call(number, 0) == 1, 42);
        require(call(number, 1) == 1, 42);
        require(call(number, 2) == ESRCH, 42);
    }
    call(EXIT_GROUP, 0);
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {
        call(EXIT_GROUP, 45);
    }
}
