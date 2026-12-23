//! /init probe: a static program started from the ext4 snapshot. It checks the
//! Linux entry stack, process memory calls, child processes, descriptors and
//! pidfds, starts itself again, prints PA_INIT_PROBE_OK and exits with status
//! 6 + argc. As /init, argv is {"/init"} (status 7); as a script interpreter,
//! argv is {"/init-link", "-x  y", "/init"} (status 9). A failed check prints
//! PA_INIT_PROBE_FAIL and exits with its check number.
#![no_std]
#![no_main]

use core::arch::{asm, global_asm, naked_asm};
use core::ptr::{addr_of, addr_of_mut};
use core::sync::atomic::{AtomicI32, AtomicU32, AtomicU64, Ordering::SeqCst};

const READ: u64 = 0;
const WRITE: u64 = 1;
const OPEN: u64 = 2;
const CLOSE: u64 = 3;
const POLL: u64 = 7;
const MMAP: u64 = 9;
const MPROTECT: u64 = 10;
const MUNMAP: u64 = 11;
const BRK: u64 = 12;
const IOCTL: u64 = 16;
const PIPE: u64 = 22;
const SCHED_YIELD: u64 = 24;
const GETPID: u64 = 39;
const FORK: u64 = 57;
const VFORK: u64 = 58;
const EXECVE: u64 = 59;
const WAIT4: u64 = 61;
const FCNTL: u64 = 72;
const GETPPID: u64 = 110;
const GETPGRP: u64 = 111;
const GETPGID: u64 = 121;
const GETSID: u64 = 124;
const ARCH_PRCTL: u64 = 158;
const GETTID: u64 = 186;
const EXIT_GROUP: u64 = 231;
const MOVE_PAGES: u64 = 279;
const DUP3: u64 = 292;
const PRLIMIT64: u64 = 302;
const PIDFD_SEND_SIGNAL: u64 = 424;
const PIDFD_OPEN: u64 = 434;
const PIDFD_GETFD: u64 = 438;
const PROCESS_MRELEASE: u64 = 448;

const ENOENT: i64 = -2;
const ESRCH: i64 = -3;
const EBADF: i64 = -9;
const ECHILD: i64 = -10;
const ENOMEM: i64 = -12;
const EFAULT: i64 = -14;
const EINVAL: i64 = -22;

const F_GETFD: u64 = 1;
const FD_CLOEXEC: i64 = 1;
const O_WRONLY: u64 = 1;
const O_CLOEXEC: u64 = 0x80000;
const PIDFD_NONBLOCK: u64 = 0x800;
const PIDFD_THREAD: u64 = 0x80;
const TIOCSCTTY: u64 = 0x540E;
const TIOCGSID: u64 = 0x5429;
const ARCH_SET_FS: u64 = 0x1002;
const RLIMIT_STACK: u64 = 3;
const PROT_READ: u64 = 1;
const PROT_READ_WRITE: u64 = 3;
const MAP_PRIVATE: u64 = 2;
const MAP_FIXED: u64 = 0x10;
const MAP_ANONYMOUS: u64 = 0x20;
const NO_FILE: u64 = u64::MAX;
const PAGE: u64 = 4096;
const CLOEXEC_FD: u64 = 100;
/// What the kernel reserves for the stack and the heap of a new program.
const STACK_BYTES: u64 = 0x40000;
const HEAP_BYTES: u64 = 0x100000;

// A thread-local template of 8 stored and 8 zero bytes, so that the program
// has a PT_TLS header. Nothing uses it.
global_asm!(
    ".section .tdata, \"awT\", @progbits",
    ".balign 8",
    ".global thread_template",
    "thread_template:",
    ".quad 0x1122334455667788",
    ".section .tbss, \"awT\", @nobits",
    ".balign 8",
    ".global thread_zeros",
    "thread_zeros:",
    ".quad 0",
    ".text",
);

#[repr(C)]
struct ProgramHeader {
    kind: u32,
    flags: u32,
    offset: u64,
    address: u64,
    physical: u64,
    file_size: u64,
    memory_size: u64,
    alignment: u64,
}

extern "C" {
    // The linker defines the start of the file's image and the end of memory.
    static __ehdr_start: [u8; 64];
    static _end: u8;
}

static PIPE_ENDS: [AtomicU32; 2] = [const { AtomicU32::new(0) }; 2];
static CHILD_STATUS: AtomicI32 = AtomicI32::new(0);
static SHARED_WORD: AtomicU32 = AtomicU32::new(0);
static THREAD_BLOCK: AtomicU64 = AtomicU64::new(0);
/// Zero memory that reaches past the page of the stored data.
static ZEROS: [AtomicU64; 0x300] = [const { AtomicU64::new(0) }; 0x300];

fn call<const N: usize>(number: u64, arguments: [u64; N]) -> i64 {
    let mut all = [0u64; 6];
    for (to, from) in all.iter_mut().zip(arguments) {
        *to = from;
    }
    let [a, b, c, d, e, f] = all;
    let result;
    // SAFETY: every caller passes live memory of this program, or addresses
    // that the kernel must refuse.
    unsafe {
        asm!("syscall", inlateout("rax") number => result, in("rdi") a, in("rsi") b, in("rdx") c,
            in("r10") d, in("r8") e, in("r9") f, lateout("rcx") _, lateout("r11") _,
            options(nostack));
    }
    result
}

fn exit(code: u64) -> ! {
    loop {
        call(EXIT_GROUP, [code]);
    }
}

fn print(text: &[u8]) -> i64 {
    call(WRITE, [1, text.as_ptr() as u64, text.len() as u64])
}

const FAILED: &[u8] = b"PA_INIT_PROBE_FAIL\n";

fn require(condition: bool, check: u64) {
    if !condition {
        print(FAILED);
        exit(check);
    }
}

/// Like `require`, in a child: only its exit status tells what went wrong.
fn child_require(condition: bool, status: u64) {
    if !condition {
        exit(status);
    }
}

fn load(address: u64) -> u64 {
    // SAFETY: callers pass mapped, aligned memory. The access is volatile,
    // because system calls change what is mapped.
    unsafe { (address as *const u64).read_volatile() }
}

fn store(address: u64, value: u64) {
    // SAFETY: as in `load`; the memory is this program's own and writable.
    unsafe { (address as *mut u64).write_volatile(value) }
}

/// Whether a string of the kernel is `text`, which ends with a zero.
fn is(string: u64, text: &[u8]) -> bool {
    string != 0
        && text.iter().enumerate().all(|(at, &byte)| {
            // SAFETY: the bytes before were equal and not zero, so the string
            // goes on at least up to here.
            unsafe { (string as *const u8).add(at).read_volatile() == byte }
        })
}

fn wait_child() -> i64 {
    call(WAIT4, [u64::MAX, CHILD_STATUS.as_ptr() as u64, 0, 0])
}

fn mapped(result: i64) -> bool {
    !(-4095..0).contains(&result)
}

#[no_mangle]
#[unsafe(naked)]
unsafe extern "C" fn _start() -> ! {
    naked_asm!("mov rdi, rsp", "and rsp, -16", "call {run}", "ud2", run = sym run)
}

extern "C" fn run(stack: u64) -> ! {
    require(stack & 15 == 0, 1);
    let argc = load(stack);
    let argument = |index: u64| load(stack + 8 + index * 8);
    // Checks near the end start this program again under these names.
    if is(argument(0), b"child\0") {
        started_by_vfork_child(stack);
    }
    if is(argument(0), b"last\0") {
        started_in_place(stack);
    }
    entry_stack(stack, argc);
    heap_and_mappings(stack, argc);
    device_files();
    process_identity();
    pidfds();
    children(stack);
    // Start this program again in place of itself, with one more argument.
    let program = argument(0);
    store(stack, b"last\0".as_ptr() as u64);
    call(EXECVE, [program, stack, stack + 16 + argc * 8]);
    require(false, 74);
    exit(74)
}

fn entry_stack(stack: u64, argc: u64) {
    let argument = |index: u64| load(stack + 8 + index * 8);
    require(argc == 1 || argc == 3, 2);
    if argc == 3 {
        require(is(argument(0), b"/init-link\0") && is(argument(1), b"-x  y\0")
            && is(argument(2), b"/init\0"), 3);
    } else {
        require(is(argument(0), b"/init\0"), 3);
    }
    require(argument(argc) == 0, 4);
    let environment = stack + 16 + argc * 8;
    require(is(load(environment), b"HOME=/\0"), 5);
    require(is(load(environment + 8), b"TERM=linux\0"), 6);
    require(load(environment + 16) == 0, 7);

    // Record every auxiliary entry; types must be small Linux AT_* values.
    let mut values = [0u64; 64];
    let mut seen = 0u64;
    let mut entry = environment + 24;
    while load(entry) != 0 {
        let kind = load(entry);
        require(kind < 64, 8);
        if let Some(value) = values.get_mut(kind as usize) {
            *value = load(entry + 8);
        }
        seen |= 1 << (kind & 63);
        entry += 16;
    }
    let [_, _, _, phdr, phent, phnum, pagesz, base, _, entry_point, _, uid, euid, gid, egid,
        platform, _, clktck, _, _, _, _, _, secure, _, random, _, _, _, _, _, execfn, ..] = values;
    require(base == 0, 33); // A static program has no interpreter.
    require(pagesz == PAGE, 9);
    require(entry_point == _start as *const () as u64, 10);
    let image = addr_of!(__ehdr_start) as u64;
    require(phdr == image + load(image + 32), 11);
    require(phent == 56 && phnum == load(image + 56) & 0xFFFF, 12);
    let expected = [3, 4, 5, 6, 9, 11, 12, 13, 14, 15, 17, 23, 25, 31];
    require(expected.iter().all(|kind| seen >> kind & 1 == 1), 13);
    require(uid | euid | gid | egid | secure == 0, 14);
    require(clktck == 100, 15);
    require(is(execfn, b"/init\0"), 16);
    require(is(platform, b"x86_64\0"), 17);
    require(random > entry, 18);
    // SAFETY: AT_RANDOM points to 16 bytes on the stack, of any alignment.
    let random = unsafe { (random as *const u128).read_unaligned() };
    require(random != 0, 18);
    require(ZEROS.iter().all(|word| word.load(SeqCst) == 0), 18);
}

fn heap_and_mappings(stack: u64, argc: u64) {
    // The break starts on the first page after the image and moves within
    // the 1 MiB heap reserve. Beyond it, pages come and go with the break.
    let start = call(BRK, [0]) as u64;
    require(start == (addr_of!(_end) as u64).next_multiple_of(PAGE), 19);
    let near = start + 0x21000;
    let far = start + HEAP_BYTES + PAGE;
    require(call(BRK, [near]) as u64 == near && load(near - 8) == 0, 20);
    store(near - 8, u64::MAX);
    require(call(BRK, [far]) as u64 == far && load(far - 8) == 0, 21);
    store(far - 8, u64::MAX);
    // The stack is in the way of this one, so the break stays.
    require(call(BRK, [0x7FFF_FFFF_F000]) as u64 == far, 21);
    require(call(BRK, [near]) as u64 == near, 21);

    // Anonymous private memory comes zeroed, below the stack.
    let map = |address, protection, flags, file| {
        call(MMAP, [address, 2 * PAGE, protection, flags, file, 0])
    };
    let memory = map(0, PROT_READ_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, NO_FILE);
    require(mapped(memory) && memory & 0xFFF == 0, 22);
    let memory = memory as u64;
    require(memory >= start + HEAP_BYTES && memory < stack, 23);
    require(load(memory + 2 * PAGE - 8) == 0, 23);
    store(memory + 2 * PAGE - 8, u64::MAX);
    require(call(MUNMAP, [memory, 2 * PAGE]) == 0, 24);

    // A file mapping holds the file.
    let file = call(OPEN, [b"/init\0".as_ptr() as u64, 0]);
    require(file >= 0, 53);
    let file = file as u64;
    let memory = map(0, PROT_READ, MAP_PRIVATE, file);
    require(mapped(memory), 54);
    let memory = memory as u64;
    // Its pages are read-only: read(2) into them fails with EFAULT.
    require(call(READ, [file, memory, 8]) == EFAULT, 55);
    let mut word = 0u64;
    require(call(READ, [file, addr_of_mut!(word) as u64, 8]) == 8, 56);
    // SAFETY: the kernel just wrote this local variable.
    let word = unsafe { addr_of!(word).read_volatile() };
    require(word == load(memory), 56);
    call(CLOSE, [file]);
    if argc == 1 {
        // /init is this program. Compare the segment at page two of the file.
        require(second_page_address().is_some_and(|at| load(at) == load(memory + PAGE)), 57);
    }
    // mprotect makes the private copy writable without touching the rest.
    require(call(MPROTECT, [memory + PAGE, PAGE, PROT_READ_WRITE]) == 0, 58);
    store(memory + PAGE, u64::MAX);
    require(word == load(memory), 58);
    // MAP_FIXED puts zero pages over the second one.
    let zeros = call(MMAP, [memory + PAGE, PAGE, PROT_READ_WRITE,
        MAP_PRIVATE | MAP_FIXED | MAP_ANONYMOUS, NO_FILE, 0]);
    require(zeros as u64 == memory + PAGE && load(memory + PAGE) == 0, 59);
    // Unmapped memory is gone, so mprotect fails with ENOMEM.
    require(call(MUNMAP, [memory, 2 * PAGE]) == 0, 60);
    require(call(MPROTECT, [memory, PAGE, PROT_READ]) == ENOMEM, 61);
}

/// Where the segment that starts at page two of the file is in memory.
fn second_page_address() -> Option<u64> {
    let image = addr_of!(__ehdr_start) as u64;
    let first = (image + load(image + 32)) as *const ProgramHeader;
    (0..(load(image + 56) & 0xFFFF) as usize).find_map(|index| {
        // SAFETY: the table is part of the loaded image.
        let header = unsafe { &*first.add(index) };
        (header.kind == 1 && header.offset == PAGE).then_some(header.address)
    })
}

fn device_files() {
    // /dev/zero reads as zeros and /dev/null accepts any write.
    let file = call(OPEN, [b"/dev/zero\0".as_ptr() as u64, 0]);
    require(file >= 0, 62);
    let word = AtomicU64::new(u64::MAX);
    require(call(READ, [file as u64, word.as_ptr() as u64, 8]) == 8 && word.load(SeqCst) == 0, 63);
    call(CLOSE, [file as u64]);
    let file = call(OPEN, [b"/dev/null\0".as_ptr() as u64, O_WRONLY]) as u64;
    let size = FAILED.len() as u64;
    require(call(WRITE, [file, FAILED.as_ptr() as u64, size]) == size as i64, 64);
    call(CLOSE, [file]);
}

fn process_identity() {
    // The thread pointer is the process's own: %fs:0 reads the thread block.
    let block = THREAD_BLOCK.as_ptr() as u64;
    THREAD_BLOCK.store(block, SeqCst);
    require(call(ARCH_PRCTL, [ARCH_SET_FS, block]) == 0, 25);
    let own: u64;
    // SAFETY: FS now points to the thread block.
    unsafe { asm!("mov {}, fs:[0]", out(reg) own, options(nostack, readonly)) };
    require(own == block, 26);

    // RLIMIT_STACK reports the stack reserve; the process is PID 1.
    let limits = [const { AtomicU64::new(0) }; 2];
    require(call(PRLIMIT64, [0, RLIMIT_STACK, 0, limits.as_ptr() as u64]) == 0, 27);
    require(limits.first().is_some_and(|soft| soft.load(SeqCst) == STACK_BYTES), 27);
    require(call(GETPID, []) == 1, 28);
    require(call(GETTID, []) == 1, 29);
    require(call(GETPPID, []) == 0, 30);
    require(call(GETPGRP, []) == 1, 31);
    require(call(GETPGID, [0]) == 1, 32);
    require(call(GETPGID, [1]) == 1, 33);
    require(call(GETPGID, [2]) == ESRCH, 34);
    require(call(GETSID, [0]) == 1, 35);
    require(call(GETSID, [1]) == 1, 36);
    require(call(GETSID, [2]) == ESRCH, 37);

    // Ask about one readable page and the unmapped null page. Both answers
    // start with a mark, so a skipped store cannot pass.
    let pages = [addr_of!(ZEROS) as u64, 0];
    let nodes = [const { AtomicI32::new(-1) }; 2];
    require(call(MOVE_PAGES, [0, 2, pages.as_ptr() as u64, 0, nodes.as_ptr() as u64, 0]) == 0, 38);
    let [readable, unmapped] = nodes;
    require(readable.load(SeqCst) == 0 && i64::from(unmapped.load(SeqCst)) == EFAULT, 38);
}

fn pidfds() {
    // Linux sets FD_CLOEXEC on a pidfd.
    let own = call(PIDFD_OPEN, [1, PIDFD_NONBLOCK | PIDFD_THREAD]);
    require(own >= 3, 39);
    let own = own as u64;
    require(call(FCNTL, [own, F_GETFD]) == FD_CLOEXEC, 40);
    // The process is not dying. Flags are checked before the descriptor.
    require(call(PROCESS_MRELEASE, [own, 0]) == EINVAL, 50);
    require(call(PROCESS_MRELEASE, [u64::MAX, 1]) == EINVAL, 51);
    require(call(PROCESS_MRELEASE, [u64::MAX, 0]) == EBADF, 52);
    // pidfd_getfd makes a second, close-on-exec descriptor of the terminal.
    let copy = call(PIDFD_GETFD, [own, 0, 0]);
    require(copy == 4, 41);
    require(call(FCNTL, [copy as u64, F_GETFD]) == FD_CLOEXEC, 42);
    // Signal zero only checks that the process still exists.
    require(call(PIDFD_SEND_SIGNAL, [own, 0, 0, 0]) == 0, 43);
    require(call(PIDFD_SEND_SIGNAL, [own, 0, 0, 1]) == EINVAL, 44);
    require(call(PIDFD_SEND_SIGNAL, [u64::MAX, 0, 0, 0]) == EBADF, 45);
    require(call(PIDFD_GETFD, [own, 1024, 0]) == EBADF, 46);
    require(call(PIDFD_OPEN, [2, 0]) == ESRCH, 47);
    require(call(PIDFD_OPEN, [1, 1]) == EINVAL, 48);
    require(call(PIDFD_GETFD, [own, 0, 1]) == EINVAL, 49);
}

fn children(stack: u64) {
    // A child has its own memory, waits for the pipe and reports its status.
    let [read_end, write_end] = &PIPE_ENDS;
    require(call(PIPE, [PIPE_ENDS.as_ptr() as u64]) == 0, 65);
    let child = call(FORK, []);
    if child == 0 {
        SHARED_WORD.fetch_add(1, SeqCst);
        child_require(call(GETPID, []) != 1, 1);
        child_require(call(GETPPID, []) == 1, 2);
        let status = CHILD_STATUS.as_ptr() as u64;
        child_require(call(READ, [read_end.load(SeqCst).into(), status, 1]) == 1, 3);
        child_require(CHILD_STATUS.load(SeqCst) & 0xFF == i32::from(b'H'), 4);
        exit(42);
    }
    require(child > 1, 66);
    call(SCHED_YIELD, []); // The child now waits for the pipe.
    require(call(WRITE, [write_end.load(SeqCst).into(), b"H".as_ptr() as u64, 1]) == 1, 67);
    require(wait_child() == child, 68);
    require(CHILD_STATUS.load(SeqCst) == 42 << 8, 69);
    require(SHARED_WORD.load(SeqCst) == 0, 70);

    // A vfork child borrows the memory until it starts a program. Only that
    // program ends with status 3, and it cannot change the word seen here.
    // SAFETY: the child runs below this frame and never returns, so what the
    // parent has on the stack stays as it was.
    unsafe {
        asm!("syscall", "test rax, rax", "jnz 2f", "mov rdi, {stack}", "call {child}", "ud2", "2:",
            stack = in(reg) stack, child = sym vfork_child, inlateout("rax") VFORK => _,
            clobber_abi("sysv64"));
    }
    require(SHARED_WORD.load(SeqCst) == 1, 71);
    wait_child();
    require(CHILD_STATUS.load(SeqCst) == 3 << 8, 72);
    require(wait_child() == ECHILD, 73);
}

extern "C" fn vfork_child(stack: u64) -> ! {
    SHARED_WORD.fetch_add(1, SeqCst);
    call(DUP3, [1, CLOEXEC_FD, O_CLOEXEC]);
    // No such file: the child goes on.
    let missing = b"TERM=linux\0".as_ptr() as u64;
    child_require(call(EXECVE, [missing, stack, 0]) == ENOENT, 5);
    let arguments = [b"child\0".as_ptr() as u64, 0];
    let environment = [0u64];
    call(EXECVE, [load(stack + 8), arguments.as_ptr() as u64, environment.as_ptr() as u64]);
    exit(6)
}

/// Started by the vfork child: new memory, the same process.
fn started_by_vfork_child(stack: u64) -> ! {
    child_require(load(stack) == 1 && load(stack + 24) == 0, 10);
    child_require(SHARED_WORD.load(SeqCst) == 0, 11);
    SHARED_WORD.fetch_add(1, SeqCst);
    child_require(call(GETPPID, []) == 1, 12);
    child_require(call(FCNTL, [CLOEXEC_FD, F_GETFD]) == EBADF, 13);
    exit(3)
}

/// The first process after it replaced its own program.
fn started_in_place(stack: u64) -> ! {
    let argc = load(stack);
    require(SHARED_WORD.load(SeqCst) == 0, 75);
    require(is(load(stack + 16 + argc * 8), b"HOME=/\0"), 75);
    require(call(GETPID, []) == 1, 76);
    // The new heap can grow and is zero.
    let start = call(BRK, [0]) as u64;
    call(BRK, [start + 8]);
    require(load(start) == 0, 77);
    store(start, u64::MAX);

    // Take the terminal, then wait in vain for input.
    require(call(IOCTL, [0, TIOCSCTTY, 0]) == 0, 78);
    let session = AtomicU32::new(0);
    require(call(IOCTL, [0, TIOCGSID, session.as_ptr() as u64]) == 0, 79);
    require(session.load(SeqCst) == 1, 79);
    let descriptors = [0u32, 1]; // The terminal, for POLLIN.
    require(call(POLL, [descriptors.as_ptr() as u64, 1, 20]) == 0, 80);

    print(b"PA_INIT_PROBE_OK\n");
    exit(argc + 5) // 7 as /init, 9 as an interpreter.
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    require(false, 99);
    exit(99)
}
