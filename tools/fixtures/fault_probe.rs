//! A program that causes processor exceptions, for the BusyBox disk. The
//! first letter of its argument selects one; the shell checks how it ended.
#![no_std]
#![no_main]

use core::arch::{asm, naked_asm};
use core::sync::atomic::{AtomicU64, Ordering::Relaxed};

const MMAP: u64 = 9;
const MPROTECT: u64 = 10;
const RT_SIGACTION: u64 = 13;
const RT_SIGPROCMASK: u64 = 14;
const RT_SIGRETURN: u64 = 15;
const EXIT: u64 = 60;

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
    const USER_WRITE_TO_PRESENT_PAGE: u64 = 7;
    let area = AREA.load(Relaxed);
    // SAFETY: the kernel passes complete `siginfo_t` and `ucontext_t` records.
    let (code, address, registers) = unsafe {
        (info.add(8).cast::<u32>().read(), info.add(16).cast::<u64>().read(),
            context.add(40).cast::<[u64; 23]>().read())
    };
    require(signal == SIGSEGV && code == SEGV_ACCERR && address == area, 21);
    require(registers[19] == USER_WRITE_TO_PRESENT_PAGE && registers[20] == PAGE_FAULT, 22);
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
