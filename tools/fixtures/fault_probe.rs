//! A program that causes processor exceptions or changes its memory, for the
//! BusyBox disk. The first letter of its argument selects what it does; the
//! shell checks how it ended.
#![no_std]
#![no_main]

use core::arch::{asm, naked_asm};
use core::sync::atomic::{AtomicU64, Ordering::Relaxed};

const MMAP: u64 = 9;
const MPROTECT: u64 = 10;
const RT_SIGACTION: u64 = 13;
const RT_SIGPROCMASK: u64 = 14;
const RT_SIGRETURN: u64 = 15;
const YIELD: u64 = 24;
const MREMAP: u64 = 25;
const MADVISE: u64 = 28;
const FORK: u64 = 57;
const EXIT: u64 = 60;
const WAIT4: u64 = 61;

const SIGSEGV: u64 = 11;
const READ: u64 = 1;
const READ_WRITE: u64 = 3;
const PAGE: u64 = 4096;

static AREA: AtomicU64 = AtomicU64::new(0);
static CAUGHT: AtomicU64 = AtomicU64::new(0);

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

fn read(address: u64) {
    // SAFETY: the access is meant to fault.
    unsafe { asm!("mov {0}, [{0}]", inout(reg) address => _, options(nostack)) };
}

fn write(address: u64, value: u64) {
    // SAFETY: the access is to this program's page or meant to fault.
    unsafe { asm!("mov [{}], {}", in(reg) address, in(reg) value, options(nostack)) };
}

fn protect(rights: u64) {
    require(call(MPROTECT, [AREA.load(Relaxed), PAGE, rights, 0, 0, 0]) == 0, 20);
}

/// Allow the write that faulted; it is then made again.
extern "sysv64" fn handler(signal: u64, info: *const u8, context: *const u8) {
    const SEGV_ACCERR: u32 = 2;
    const PAGE_FAULT: u64 = 14;
    // The first time nobody has used the page, so it is not present yet.
    const USER_WRITE: u64 = 6;
    let error = USER_WRITE | CAUGHT.load(Relaxed);
    let area = AREA.load(Relaxed);
    // SAFETY: the kernel passes complete `siginfo_t` and `ucontext_t` records.
    let (code, address, registers) = unsafe {
        (info.add(8).cast::<u32>().read(), info.add(16).cast::<u64>().read(),
            context.add(40).cast::<[u64; 23]>().read())
    };
    require(signal == SIGSEGV && code == SEGV_ACCERR && address == area, 21);
    require(registers[19] == error && registers[20] == PAGE_FAULT, 22);
    require(registers[22] == area, 23);
    CAUGHT.fetch_add(1, Relaxed);
    protect(READ_WRITE);
}

#[unsafe(naked)]
extern "sysv64" fn restorer() {
    naked_asm!("mov eax, {}", "syscall", "ud2", const RT_SIGRETURN);
}

fn handle_faults() {
    const SA_SIGINFO_AND_RESTORER: u64 = 0x0400_0004;
    const PRIVATE_ANONYMOUS: u64 = 0x22;
    let action = [
        handler as *const () as u64, SA_SIGINFO_AND_RESTORER, restorer as *const () as u64, 0,
    ];
    require(call(RT_SIGACTION, [SIGSEGV, action.as_ptr() as u64, 0, 8, 0, 0]) == 0, 24);
    let area = call(MMAP, [0, PAGE, READ_WRITE, PRIVATE_ANONYMOUS, u64::MAX, 0]);
    require(area > 0, 25);
    AREA.store(area as u64, Relaxed);
    // Twice: the signal must not stay blocked after the handler.
    for round in 1..=2 {
        protect(READ);
        write(area as u64, round);
        // SAFETY: the page is mapped and readable.
        let value = unsafe { (area as *const u64).read_volatile() };
        require(value == round && CAUGHT.load(Relaxed) == round, 26);
    }
    exit(0);
}

fn block_and_fault() {
    let set = 1u64 << (SIGSEGV - 1);
    require(call(RT_SIGPROCMASK, [0, &raw const set as u64, 0, 8, 0, 0]) == 0, 27);
    read(0);
}

/// After a fork neither process sees what the other one writes.
fn write_after_fork(area: u64) {
    let mut status = 0u32;
    // Used before the fork, so the processor remembers that it is writable.
    write(area, 5);
    let child = call(FORK, [0; 6]);
    require(child >= 0, 46);
    write(area, if child == 0 { 6 } else { 7 });
    if child == 0 {
        exit(0);
    }
    require(call(WAIT4, [child as u64, &raw mut status as u64, 0, 0, 0, 0]) == child, 47);
    // SAFETY: the page is mapped and readable.
    require(unsafe { (area as *const u64).read_volatile() } == 7, 48);
    let child = call(FORK, [0; 6]);
    if child == 0 {
        for _ in 0..3 {
            call(YIELD, [0; 6]);
        }
        // SAFETY: as above.
        exit(unsafe { (area as *const u64).read_volatile() });
    }
    write(area, 8);
    require(call(WAIT4, [child as u64, &raw mut status as u64, 0, 0, 0, 0]) == child, 49);
    // SAFETY: the kernel has changed it.
    require(unsafe { (&raw const status).read_volatile() } == 7 << 8, 50);
}

/// Move and grow a mapping, then discard its contents.
fn change_memory() {
    const PRIVATE_ANONYMOUS: u64 = 0x22;
    const FIXED: u64 = 0x10;
    const MAYMOVE: u64 = 1;
    const DONTNEED: u64 = 4;
    let value = |address: u64| {
        // SAFETY: only used for mapped, readable pages.
        unsafe { (address as *const u64).read_volatile() }
    };
    let map = |at, size, flags| call(MMAP, [at, size, READ_WRITE, PRIVATE_ANONYMOUS | flags, u64::MAX, 0]);
    let old = map(0, 3 * PAGE, 0);
    require(old > 0, 40);
    let old = old as u64;
    write(old, 1);
    write(old + PAGE, 2);
    // The third page stays in the way of the first two.
    let new = call(MREMAP, [old, 2 * PAGE, 600 * PAGE, MAYMOVE, 0, 0]);
    require(new > 0 && new as u64 != old, 41);
    let new = new as u64;
    require(value(new) == 1 && value(new + PAGE) == 2 && value(new + 599 * PAGE) == 0, 42);
    write(new + 599 * PAGE, 3);
    // The old place is free: a new mapping there is empty.
    require(map(old, PAGE, FIXED) == old as i64 && value(old) == 0, 43);
    require(call(MADVISE, [new + PAGE, 599 * PAGE, DONTNEED, 0, 0, 0]) == 0, 44);
    require(value(new) == 1 && value(new + PAGE) == 0 && value(new + 599 * PAGE) == 0, 45);
    write_after_fork(new);
    exit(0);
}

extern "sysv64" fn run(stack: *const u64) -> ! {
    // SAFETY: the kernel puts the argument count and pointers here.
    let kind = unsafe {
        require(stack.read() == 2, 28);
        (stack.add(2).read() as *const u8).read()
    };
    match kind {
        b'n' => read(0),
        b'k' => read(0xffff_8000_0000_0000),
        // Not canonical, which is a protection fault without an address.
        b'p' => read(0x8000_0000_0000_0000),
        // SAFETY: meant to fault.
        b'd' => unsafe {
            asm!("div {0:e}", in(reg) 0, inout("eax") 1 => _, inout("edx") 0 => _, options(nostack));
        },
        // SAFETY: meant to fault.
        b'i' => unsafe { asm!("ud2", options(nostack)) },
        b'b' => block_and_fault(),
        b'h' => handle_faults(),
        b'm' => change_memory(),
        _ => exit(29),
    }
    exit(30)
}

#[unsafe(naked)]
#[no_mangle]
extern "sysv64" fn _start() -> ! {
    naked_asm!("mov rdi, rsp", "and rsp, -16", "call {}", "ud2", sym run);
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    exit(31)
}
