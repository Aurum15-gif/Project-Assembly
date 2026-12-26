//! A program with several threads, for the BusyBox disk. The first letter of
//! its argument selects what it does; the shell checks how it ended.
#![no_std]
#![no_main]

mod narrow_program;

use core::arch::{asm, naked_asm};
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering::SeqCst};

const READ: u64 = 0;
const WRITE: u64 = 1;
const MMAP: u64 = 9;
const MUNMAP: u64 = 11;
const PIPE: u64 = 22;
const PIPE2: u64 = 293;
const NONBLOCK: u64 = 0x800;
const RT_SIGACTION: u64 = 13;
const RT_SIGRETURN: u64 = 15;
const SCHED_YIELD: u64 = 24;
const GETPID: u64 = 39;
const CLONE: u64 = 56;
const FORK: u64 = 57;
const KILL: u64 = 62;
const WAIT4: u64 = 61;
const EXECVE: u64 = 59;
const EXIT: u64 = 60;
const UMASK: u64 = 95;
const ACCESS: u64 = 21;
const GETCWD: u64 = 79;
const CHDIR: u64 = 80;
const CHROOT: u64 = 161;
const READLINK: u64 = 89;
const GETUID: u64 = 102;
const GETGID: u64 = 104;
const SETGID: u64 = 106;
const SETGROUPS: u64 = 116;
const UNSHARE: u64 = 272;
/// Processes with the same working directory, root and mask for new files.
const CLONE_FS: u64 = 0x200;
const NEW_IPC: u64 = 0x0800_0000;
const NEW_USERS: u64 = 0x1000_0000;
const NEW_PROCESSES: u64 = 0x2000_0000;
const NEW_NETWORK: u64 = 0x4000_0000;
const ARCH_PRCTL: u64 = 158;
const GETTID: u64 = 186;
const FUTEX: u64 = 202;
const FUTEX_WAITV: u64 = 449;
const EXIT_GROUP: u64 = 231;
const SOCKET: u64 = 41;
const CONNECT: u64 = 42;
const ACCEPT: u64 = 43;
const SENDMSG: u64 = 46;
const RECVMSG: u64 = 47;
const BIND: u64 = 49;
const LISTEN: u64 = 50;
const SOCKETPAIR: u64 = 53;
const SIGNALFD: u64 = 282;
const TIMERFD_CREATE: u64 = 283;
const TIMERFD_SETTIME: u64 = 286;
const RT_SIGPROCMASK: u64 = 14;
const EPOLL_WAIT: u64 = 232;
const EPOLL_CTL: u64 = 233;
const TGKILL: u64 = 234;
const SET_ROBUST_LIST: u64 = 273;
const EPOLL_CREATE1: u64 = 291;
const OPEN: u64 = 2;
const POLL: u64 = 7;
const IOCTL: u64 = 16;
const CLOSE: u64 = 3;
const LSEEK: u64 = 8;
const PREAD: u64 = 17;
const PAUSE: u64 = 34;
const FSYNC: u64 = 74;
const FTRUNCATE: u64 = 77;
const UNLINK: u64 = 87;
const MEMFD_CREATE: u64 = 319;
const GETPPID: u64 = 110;
const TIMES: u64 = 100;
const SETUID: u64 = 105;
const PRCTL: u64 = 157;
const PTRACE: u64 = 101;
const RT_SIGQUEUEINFO: u64 = 129;
const RT_SIGTIMEDWAIT: u64 = 128;
const TIMER_CREATE: u64 = 222;
const TIMER_SETTIME: u64 = 223;
const TIMER_GETTIME: u64 = 224;
const TIMER_GETOVERRUN: u64 = 225;
const TIMER_DELETE: u64 = 226;
const RT_TGSIGQUEUEINFO: u64 = 297;
const NANOSLEEP: u64 = 35;
const PARENT_SIGNAL: u64 = 1;
const TAKE_ORPHANS: u64 = 36;
const SECCOMP: u64 = 317;
const MPROTECT: u64 = 10;
const PREAD64: u64 = 17;
const PWRITE64: u64 = 18;
const MREMAP: u64 = 25;
const CLOCK_GETTIME: u64 = 228;
const FCNTL: u64 = 72;
const FCHMOD: u64 = 91;
const CHMOD: u64 = 90;
const WRITEV: u64 = 20;
const FSTAT: u64 = 5;
const WAITID: u64 = 247;
const PIDFD_SEND_SIGNAL: u64 = 424;
const PIDFD_OPEN: u64 = 434;
const ALARM: u64 = 37;
const SETITIMER: u64 = 38;
const OPENAT: u64 = 257;
const O_DIRECTORY: u64 = 0x1_0000;

const SCHED_SETAFFINITY: u64 = 203;
const SCHED_GETAFFINITY: u64 = 204;
const GETCPU: u64 = 309;

const WAIT: u64 = 0;
const WAKE: u64 = 1;
const CMP_REQUEUE: u64 = 4;
const EINTR: i64 = -4;
const EAGAIN: i64 = -11;
const ETIMEDOUT: i64 = -110;
const SIGUSR1: u64 = 10;
const SA_RESTORER: u64 = 0x0400_0000;
/// What `pthread_create` asks for.
const THREAD: u64 = 0x3d_0f00;
const STACK: u64 = 16384;

/// The number of a running thread, which the kernel clears at its end.
static RUNNING: [AtomicU32; 4] = [const { AtomicU32::new(0) }; 4];
static LOCK: AtomicU32 = AtomicU32::new(0);
static GATE: AtomicU32 = AtomicU32::new(0);
static OTHER_GATE: AtomicU32 = AtomicU32::new(0);
static ARRIVED: AtomicU32 = AtomicU32::new(0);
static COUNT: AtomicU64 = AtomicU64::new(0);
static CAUGHT_BY: AtomicU64 = AtomicU64::new(0);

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
        call(EXIT_GROUP, [code, 0, 0, 0, 0, 0]);
    }
}

fn require(condition: bool, code: u64) {
    if !condition {
        exit(code);
    }
}

fn number(call_number: u64) -> u64 {
    call(call_number, [0; 6]) as u64
}

fn futex(word: &AtomicU32, operation: u64, value: u32, rest: [u64; 3]) -> i64 {
    let [a, b, c] = rest;
    call(FUTEX, [word.as_ptr() as u64, operation, u64::from(value), a, b, c])
}

/// The first word of the thread's own area, which holds its index.
fn own_index() -> u64 {
    let value;
    // SAFETY: every thread that asks has set FS to a live word.
    unsafe { asm!("mov {}, fs:[0]", out(reg) value, options(nostack, readonly)) };
    value
}

#[unsafe(naked)]
extern "sysv64" fn clone(
    _flags: u64, _stack: u64, _parent: *mut u32, _child: *mut u32, _tls: u64, _start: extern "sysv64" fn() -> !,
) -> i64 {
    naked_asm!(
        "mov r10, rcx", "mov eax, {}", "syscall", "test rax, rax", "jz 2f", "ret",
        "2:", "xor ebp, ebp", "call r9", "ud2", const CLONE,
    );
}

/// Start a thread and return its number. Its area lies above its stack.
fn start(index: usize, run: extern "sysv64" fn() -> !) -> u64 {
    const PRIVATE_ANONYMOUS: u64 = 0x22;
    let stack = call(MMAP, [0, STACK, 3, PRIVATE_ANONYMOUS, u64::MAX, 0]);
    require(stack > 0, 60);
    let area = stack as u64 + STACK - 64;
    // SAFETY: inside the new mapping.
    unsafe { (area as *mut u64).write(index as u64) };
    let word = RUNNING[index].as_ptr();
    let thread = clone(THREAD, area, word, word, area, run);
    require(thread > 0, 61);
    thread as u64
}

fn join(index: usize) {
    loop {
        let thread = RUNNING[index].load(SeqCst);
        if thread == 0 {
            return;
        }
        let result = futex(&RUNNING[index], WAIT, thread, [0; 3]);
        require(result == 0 || result == EAGAIN, 62);
    }
}

fn end_thread() -> ! {
    loop {
        call(EXIT, [99, 0, 0, 0, 0, 0]);
    }
}

fn lock() {
    if LOCK.compare_exchange(0, 1, SeqCst, SeqCst).is_ok() {
        return;
    }
    while LOCK.swap(2, SeqCst) != 0 {
        futex(&LOCK, WAIT, 2, [0; 3]);
    }
}

fn unlock() {
    if LOCK.swap(0, SeqCst) == 2 {
        futex(&LOCK, WAKE, 1, [0; 3]);
    }
}

/// Count under the lock, and let others run while it is held.
extern "sysv64" fn count() -> ! {
    let index = own_index();
    require(number(GETTID) == u64::from(RUNNING[index as usize].load(SeqCst)), 63);
    require(number(GETTID) != number(GETPID), 64);
    for _ in 0..50 {
        lock();
        let value = COUNT.load(SeqCst);
        number(SCHED_YIELD);
        COUNT.store(value + 1, SeqCst);
        unlock();
        require(own_index() == index, 65);
    }
    // The process has one umask; the main thread looks at it.
    call(UMASK, [0o27, 0, 0, 0, 0, 0]);
    end_thread()
}

extern "sysv64" fn wait_at_gate() -> ! {
    ARRIVED.fetch_add(1, SeqCst);
    require(futex(&GATE, WAIT, 0, [0; 3]) == 0, 66);
    COUNT.fetch_add(1, SeqCst);
    end_thread()
}

extern "sysv64" fn wait_for_signal() -> ! {
    ARRIVED.fetch_add(1, SeqCst);
    // The handler does not ask for the call to be made again.
    require(futex(&GATE, WAIT, 0, [0; 3]) == EINTR, 67);
    require(CAUGHT_BY.load(SeqCst) == number(GETTID), 68);
    end_thread()
}

extern "sysv64" fn handler(_signal: u64) {
    CAUGHT_BY.store(number(GETTID), SeqCst);
}

#[unsafe(naked)]
extern "sysv64" fn restorer() {
    naked_asm!("mov eax, {}", "syscall", "ud2", const RT_SIGRETURN);
}

/// End while holding a lock that is in the thread's robust list.
extern "sysv64" fn abandon_lock() -> ! {
    // The head, whose offset leads from a link to its lock, and one link.
    let mut list = [0u64; 5];
    let head = list.as_mut_ptr() as u64;
    let link = head + 24;
    list = [link, (LOCK.as_ptr() as u64).wrapping_sub(link), 0, head, 0];
    // SAFETY: the kernel reads the list later, so it has to be stored now.
    unsafe { (head as *mut [u64; 5]).write_volatile(list) };
    require(call(SET_ROBUST_LIST, [head, 24, 0, 0, 0, 0]) == 0, 69);
    LOCK.store(number(GETTID) as u32, SeqCst);
    end_thread()
}

/// The entries of `futex_waitv` for some words that have the value 0.
fn entries<const N: usize>(words: [&AtomicU32; N]) -> [[u64; 3]; N] {
    words.map(|word| [0, word.as_ptr() as u64, 2])
}

extern "sysv64" fn wait_at_any() -> ! {
    let list = entries([&LOCK, &OTHER_GATE, &GATE]);
    ARRIVED.fetch_add(1, SeqCst);
    let woken = call(FUTEX_WAITV, [list.as_ptr() as u64, 3, 0, 0, 0, 0]);
    require(woken >= 0, 85);
    COUNT.store(woken as u64, SeqCst);
    end_thread()
}

/// A thread waits for one of several words.
fn check_waiting_for_any() {
    const FUTEX_REQUEUE: u64 = 456;
    for (index, word) in [&LOCK, &OTHER_GATE, &GATE].into_iter().enumerate() {
        word.store(0, SeqCst);
        start(0, wait_at_any);
        wait_for_arrivals(1);
        while futex(word, WAKE, 1, [0; 3]) == 0 {
            number(SCHED_YIELD);
        }
        join(0);
        require(COUNT.load(SeqCst) == index as u64, 86);
    }
    // The wait goes on at another word.
    static NEW: AtomicU32 = AtomicU32::new(0);
    start(0, wait_at_any);
    wait_for_arrivals(1);
    let list = entries([&OTHER_GATE, &NEW]);
    while call(FUTEX_REQUEUE, [list.as_ptr() as u64, 0, 0, 1, 0, 0]) == 0 {
        number(SCHED_YIELD);
    }
    require(futex(&OTHER_GATE, WAKE, 9, [0; 3]) == 0 && futex(&NEW, WAKE, 9, [0; 3]) == 1, 87);
    join(0);
    require(COUNT.load(SeqCst) == 1, 88);

    let mut time = [0u64; 2];
    require(call(CLOCK_GETTIME, [1, time.as_mut_ptr() as u64, 0, 0, 0, 0]) == 0, 89);
    time[0] += 1;
    let many = entries([&GATE; 128]);
    let wait = |count, clock| call(FUTEX_WAITV, [many.as_ptr() as u64, count, 0, &raw const time as u64, clock, 0]);
    require(wait(128, 1) == ETIMEDOUT, 90);
    // On the other clock that was long ago.
    require(wait(1, 0) == ETIMEDOUT, 91);
    require(wait(129, 1) == -22, 92);
    GATE.store(1, SeqCst);
    require(wait(128, 1) == EAGAIN, 93);
    GATE.store(0, SeqCst);
}

const LOCK_PI: u64 = 6;
const UNLOCK_PI: u64 = 7;
const TRYLOCK_PI: u64 = 8;
const LOCK_PI2: u64 = 13;
const WAITERS: u32 = 0x8000_0000;
const OWNER_DIED: u32 = 0x4000_0000;

fn own_thread() -> u32 {
    number(GETTID) as u32
}

/// Get the lock, which the main thread has, then give it up.
extern "sysv64" fn wait_for_lock() -> ! {
    ARRIVED.fetch_add(1, SeqCst);
    require(futex(&LOCK, LOCK_PI, 0, [0; 3]) == 0, 10);
    require(LOCK.load(SeqCst) & !WAITERS == own_thread(), 11);
    COUNT.fetch_add(1, SeqCst);
    number(SCHED_YIELD);
    require(futex(&LOCK, UNLOCK_PI, 0, [0; 3]) == 0, 12);
    end_thread()
}

/// End with the lock, for which another thread waits.
extern "sysv64" fn keep_lock() -> ! {
    require(futex(&LOCK, TRYLOCK_PI, 0, [0; 3]) == 0, 13);
    ARRIVED.fetch_add(1, SeqCst);
    while LOCK.load(SeqCst) & WAITERS == 0 {
        number(SCHED_YIELD);
    }
    end_thread()
}

/// More than 1024 descriptors, which threads share and children copy.
fn check_many_descriptors() -> ! {
    const DUP: u64 = 32;
    const DUP2: u64 = 33;
    const PRLIMIT: u64 = 302;
    const CLOSE_RANGE: u64 = 436;
    const DESCRIPTORS: u64 = 7;
    const EBADF: i64 = -9;
    const EMFILE: i64 = -24;
    let mut limit = [0u64; 2];
    require(call(PRLIMIT, [0, DESCRIPTORS, 0, limit.as_mut_ptr() as u64, 0, 0]) == 0 && limit == [1024, 4096], 21);
    let mut ends = [0u32; 2];
    require(call(PIPE, [ends.as_mut_ptr() as u64, 0, 0, 0, 0, 0]) == 0, 22);
    let [from, to] = ends.map(u64::from);
    require(call(DUP2, [to, 1024, 0, 0, 0, 0]) == EBADF, 23);
    limit = [4096; 2];
    require(call(PRLIMIT, [0, DESCRIPTORS, limit.as_ptr() as u64, 0, 0, 0]) == 0, 24);
    fill_many_pipes();
    // Between the first ones and this, a part of the table is missing.
    require(call(DUP2, [from, 3000, 0, 0, 0, 0]) == 3000 && call(DUP2, [to, 4096, 0, 0, 0, 0]) == EBADF, 25);
    start(0, open_highest);
    join(0);
    require(call(CLOSE, [to, 0, 0, 0, 0, 0]) == 0, 26);
    let child = call(FORK, [0; 6]);
    if child == 0 {
        require(call(WRITE, [4095, b"x".as_ptr() as u64, 1, 0, 0, 0]) == 1, 27);
        require(call(CLOSE_RANGE, [3, u32::MAX.into(), 0, 0, 0, 0]) == 0, 28);
        require(call(READ, [3000, 0, 0, 0, 0, 0]) == EBADF, 29);
        exit(0);
    }
    let mut status = 0u32;
    require(call(WAIT4, [child as u64, &raw mut status as u64, 0, 0, 0, 0]) == child && status == 0, 30);
    // The child's own table is gone, but not that of its parent.
    let mut byte = [0u8];
    require(call(READ, [3000, byte.as_mut_ptr() as u64, 1, 0, 0, 0]) == 1 && byte == *b"x", 31);
    let mut opened = 0;
    let end = loop {
        match call(DUP, [from, 0, 0, 0, 0, 0]) {
            new if new < 0 => break new,
            _ => opened += 1,
        }
    };
    // All but the first three, the first end of the pipe and the two high ones.
    require(end == EMFILE && opened == 4096 - 3 - 1 - 2, 32);
    // The other end is known by its number alone.
    require(call(CLOSE, [4095, 0, 0, 0, 0, 0]) == 0, 33);
    require(call(READ, [2047, byte.as_mut_ptr() as u64, 1, 0, 0, 0]) == 0, 34);
    exit(0)
}

/// Pipes that all hold something at once, from descriptor 5 on.
fn fill_many_pipes() {
    const PIPES: u64 = 900;
    const CLOSE_RANGE: u64 = 436;
    const FCNTL: u64 = 72;
    const GET_SIZE: u64 = 1032;
    for number in 0..PIPES {
        let mut ends = [0u32; 2];
        require(call(PIPE, [ends.as_mut_ptr() as u64, 0, 0, 0, 0, 0]) == 0, 36);
        require(call(WRITE, [ends[1].into(), &raw const number as u64, 8, 0, 0, 0]) == 8, 37);
    }
    require(call(FCNTL, [5, GET_SIZE, 0, 0, 0, 0]) == 65536, 38);
    for number in 0..PIPES {
        let mut found = 0u64;
        let from = 5 + number * 2;
        require(call(READ, [from, &raw mut found as u64, 8, 0, 0, 0]) == 8 && found == number, 39);
    }
    require(call(CLOSE_RANGE, [5, 4 + PIPES * 2, 0, 0, 0, 0]) == 0, 40);
}

/// Make another descriptor for the end of a pipe that is written to.
extern "sysv64" fn open_highest() -> ! {
    const DUP2: u64 = 33;
    require(call(DUP2, [4, 4095, 0, 0, 0, 0]) == 4095, 35);
    end_thread()
}

/// Locks whose owner runs with the priority of those that wait for it.
fn check_inheriting_locks() -> ! {
    const NO_THREAD: u32 = 32766;
    const SIGKILL: u64 = 9;
    let own = own_thread();
    let lock = |word, operation| futex(word, operation, 0, [0; 3]);
    require(lock(&LOCK, UNLOCK_PI) == -1, 14);
    require(lock(&LOCK, LOCK_PI) == 0 && LOCK.load(SeqCst) == own, 15);
    require(lock(&LOCK, LOCK_PI) == -35 && lock(&LOCK, TRYLOCK_PI) == -35, 16);
    for index in 0..3 {
        start(index, wait_for_lock);
    }
    wait_for_arrivals(3);
    while LOCK.load(SeqCst) & WAITERS == 0 {
        number(SCHED_YIELD);
    }
    // A signal does not end the wait.
    let action = [handler as *const () as u64, SA_RESTORER, restorer as *const () as u64, 0];
    require(call(RT_SIGACTION, [SIGUSR1, action.as_ptr() as u64, 0, 8, 0, 0]) == 0, 17);
    let first = RUNNING[0].load(SeqCst);
    require(call(TGKILL, [number(GETPID), first.into(), SIGUSR1, 0, 0, 0]) == 0, 18);
    while CAUGHT_BY.load(SeqCst) != first.into() {
        number(SCHED_YIELD);
    }
    require(COUNT.load(SeqCst) == 0 && lock(&LOCK, UNLOCK_PI) == 0, 19);
    (0..3).for_each(join);
    require(COUNT.load(SeqCst) == 3 && LOCK.load(SeqCst) == 0, 20);

    start(0, keep_lock);
    wait_for_arrivals(1);
    require(lock(&LOCK, TRYLOCK_PI) == EAGAIN, 21);
    require(lock(&LOCK, LOCK_PI) == 0 && LOCK.load(SeqCst) == own | OWNER_DIED, 22);
    join(0);

    // Another process has the lock until it is killed.
    let shared = call(MMAP, [0, 0x1000, 3, 0x21, u64::MAX, 0]);
    require(shared > 0, 23);
    // SAFETY: the new page, which stays.
    let word = unsafe { &*(shared as *const AtomicU32) };
    let child = call(FORK, [0; 6]);
    if child == 0 {
        require(lock(word, LOCK_PI) == 0, 24);
        wait_forever()
    }
    while word.load(SeqCst) == 0 {
        number(SCHED_YIELD);
    }
    require(word.load(SeqCst) == child as u32, 25);
    let mut time = [0u64; 2];
    require(call(CLOCK_GETTIME, [1, time.as_mut_ptr() as u64, 0, 0, 0, 0]) == 0, 26);
    time[1] += 20_000_000;
    if time[1] >= 1_000_000_000 {
        time = [time[0] + 1, time[1] - 1_000_000_000];
    }
    let until = core::hint::black_box(&time).as_ptr() as u64;
    require(futex(word, LOCK_PI2, 0, [until, 0, 0]) == ETIMEDOUT, 27);
    // On the clock of the day, that was long ago.
    require(futex(word, LOCK_PI, 0, [until, 0, 0]) == ETIMEDOUT, 28);
    let killer = call(FORK, [0; 6]);
    if killer == 0 {
        let pause = [0u64, 50_000_000];
        call(NANOSLEEP, [core::hint::black_box(&pause).as_ptr() as u64, 0, 0, 0, 0, 0]);
        call(KILL, [child as u64, SIGKILL, 0, 0, 0, 0]);
        exit(0)
    }
    require(lock(word, LOCK_PI) == 0 && word.load(SeqCst) == own | OWNER_DIED, 29);
    require(lock(word, UNLOCK_PI) == 0 && word.load(SeqCst) == 0, 30);
    word.store(NO_THREAD, SeqCst);
    require(lock(word, LOCK_PI) == -3, 31);
    exit(0)
}

fn wait_for_arrivals(count: u32) {
    while ARRIVED.load(SeqCst) < count {
        number(SCHED_YIELD);
    }
    ARRIVED.store(0, SeqCst);
}

fn check_all() -> ! {
    const SET_FS: u64 = 0x1002;
    let own_area = [77u64];
    require(call(ARCH_PRCTL, [SET_FS, own_area.as_ptr() as u64, 0, 0, 0, 0]) == 0, 70);
    require(number(GETTID) == number(GETPID), 71);

    for index in 0..4 {
        start(index, count);
    }
    (0..4).for_each(join);
    require(COUNT.swap(0, SeqCst) == 200 && own_index() == 77, 72);
    require(call(UMASK, [0o22, 0, 0, 0, 0, 0]) == 0o27, 73);

    // One is woken, one moves to the other gate and is woken there.
    start(0, wait_at_gate);
    start(1, wait_at_gate);
    wait_for_arrivals(2);
    require(futex(&GATE, CMP_REQUEUE, 1, [1, OTHER_GATE.as_ptr() as u64, 1]) == EAGAIN, 74);
    require(futex(&GATE, CMP_REQUEUE, 1, [1, OTHER_GATE.as_ptr() as u64, 0]) == 2, 75);
    require(futex(&GATE, WAKE, 9, [0; 3]) == 0, 76);
    require(futex(&OTHER_GATE, WAKE, 9, [0; 3]) == 1, 77);
    join(0);
    join(1);
    require(COUNT.load(SeqCst) == 2, 78);

    let time = [0u64, 20_000_000];
    require(futex(&GATE, WAIT, 0, [time.as_ptr() as u64, 0, 0]) == ETIMEDOUT, 79);
    require(futex(&GATE, WAIT, 1, [0; 3]) == EAGAIN, 80);

    // A signal reaches the thread it was sent to.
    let action = [handler as *const () as u64, SA_RESTORER, restorer as *const () as u64, 0];
    require(call(RT_SIGACTION, [SIGUSR1, action.as_ptr() as u64, 0, 8, 0, 0]) == 0, 81);
    let thread = start(2, wait_for_signal);
    wait_for_arrivals(1);
    require(call(TGKILL, [number(GETPID), thread, SIGUSR1, 0, 0, 0]) == 0, 82);
    join(2);
    require(CAUGHT_BY.load(SeqCst) == thread, 83);

    const OWNER_DIED: u32 = 0x4000_0000;
    start(3, abandon_lock);
    join(3);
    require(LOCK.load(SeqCst) == OWNER_DIED, 84);
    check_waiting_for_any();
    exit(0)
}

/// Wait for a value without any system call, with a register that only the
/// timer's interrupt could damage. This ends only if other threads get to run.
fn spin_until(word: &AtomicU32, wanted: u32) {
    let kept = 0x1234_5678_0000_0000 | u64::from(wanted);
    let found: u64;
    // SAFETY: reads a live word. This target never uses vector registers itself.
    unsafe {
        asm!("movq xmm7, {kept}", "2:", "pause", "cmp dword ptr [{word}], {wanted:e}", "jne 2b",
            "movq {found}, xmm7", kept = in(reg) kept, word = in(reg) word.as_ptr(),
            wanted = in(reg) wanted, found = lateout(reg) found, options(nostack));
    }
    require(found == kept, 90);
}

extern "sysv64" fn answer() -> ! {
    for round in 0..5 {
        spin_until(&GATE, 2 * round + 1);
        GATE.store(2 * round + 2, SeqCst);
    }
    end_thread()
}

static BLOCK: [AtomicU64; 9000] = [const { AtomicU64::new(0) }; 9000];

/// A pipe holds 64 KiB, and small writes are not torn when it is full.
fn fill_pipe() {
    const SIZE: u64 = 65536;
    let mut pipe = [0u32; 2];
    require(call(PIPE2, [pipe.as_mut_ptr() as u64, NONBLOCK, 0, 0, 0, 0]) == 0, 240);
    let [reader, writer] = pipe.map(u64::from);
    let write = |bytes: u64| call(WRITE, [writer, BLOCK.as_ptr() as u64, bytes, 0, 0, 0]);
    let read = |bytes: u64| call(READ, [reader, BLOCK.as_ptr() as u64, bytes, 0, 0, 0]);
    require(write(8) == 8 && read(8) == 8, 241); // The contents now wrap.
    for (index, word) in BLOCK.iter().enumerate() {
        word.store(index as u64 * 0x9e37_79b9, SeqCst);
    }
    require(write(SIZE + 8) == SIZE as i64 && write(1) == EAGAIN, 242);
    BLOCK.iter().for_each(|word| word.store(0, SeqCst));
    require(read(SIZE - 8) == SIZE as i64 - 8, 243);
    for (index, word) in BLOCK.iter().take(SIZE as usize / 8 - 1).enumerate() {
        require(word.load(SeqCst) == index as u64 * 0x9e37_79b9, 244);
    }
    require(write(SIZE - 16) == SIZE as i64 - 16 && write(16) == EAGAIN && write(8) == 8, 245);
    require(call(CLOSE, [reader, 0, 0, 0, 0, 0]) == 0 && call(CLOSE, [writer, 0, 0, 0, 0, 0]) == 0, 246);
    // With `O_DIRECT`, every write stays apart.
    require(call(PIPE2, [pipe.as_mut_ptr() as u64, NONBLOCK | 0x4000, 0, 0, 0, 0]) == 0, 240);
    require(write(3) == 3 && write(5) == 5 && read(8) == 3 && read(2) == 2 && read(8) == EAGAIN, 247);
    require(call(CLOSE, [reader, 0, 0, 0, 0, 0]) == 0 && call(CLOSE, [writer, 0, 0, 0, 0, 0]) == 0, 246);
}

/// A write that does not fit waits until someone has read enough. The second
/// time it has two parts.
fn write_more_than_fits(reader: u64, writer: u64) {
    const HALF: u64 = 72000; // All of `BLOCK`.
    for (index, word) in BLOCK.iter().enumerate() {
        word.store(index as u64 * 0x9e37_79b9, SeqCst);
    }
    let block = BLOCK.as_ptr() as u64;
    let child = call(FORK, [0; 6]);
    if child == 0 {
        require(call(WRITE, [writer, block, HALF, 0, 0, 0]) == HALF as i64, 250);
        let parts = [block, HALF, block, HALF];
        require(call(WRITEV, [writer, parts.as_ptr() as u64, 2, 0, 0, 0]) == 2 * HALF as i64, 251);
        exit(0);
    }
    let mut place = 0;
    while place < 3 * HALF {
        // Odd sizes, so that the writer goes on in the middle of a word.
        let mut part = [0u8; 1001];
        let length = call(READ, [reader, part.as_mut_ptr() as u64, part.len() as u64, 0, 0, 0]);
        require(length > 0, 252);
        for byte in part.iter().take(length as usize) {
            let word = place % HALF / 8 * 0x9e37_79b9;
            require(*byte == word.to_le_bytes()[place as usize % 8], 253);
            place += 1;
        }
    }
    let mut status = 1u32;
    require(call(WAIT4, [child as u64, &raw mut status as u64, 0, 0, 0, 0]) == child && status == 0, 254);
}

/// A child finds in each of many pipes what its parent wrote there.
fn use_many_pipes() -> ! {
    fill_pipe();
    let mut ends = [0u32; 2];
    require(call(PIPE, [ends.as_mut_ptr() as u64, 0, 0, 0, 0, 0]) == 0, 247);
    write_more_than_fits(ends[0].into(), ends[1].into());
    require(call(SOCKETPAIR, [1, 1, 0, ends.as_mut_ptr() as u64, 0, 0]) == 0, 248);
    write_more_than_fits(ends[0].into(), ends[1].into());
    let mut pipes = [[0u32; 2]; 20];
    for (index, pipe) in pipes.iter_mut().enumerate() {
        require(call(PIPE, [pipe.as_mut_ptr() as u64, 0, 0, 0, 0, 0]) == 0, 91);
        let byte = index as u8;
        require(call(WRITE, [u64::from(pipe[1]), &raw const byte as u64, 1, 0, 0, 0]) == 1, 92);
    }
    let child = call(FORK, [0; 6]);
    require(child >= 0, 93);
    if child == 0 {
        for (index, pipe) in pipes.iter().enumerate() {
            let mut byte = 0xffu8;
            require(call(READ, [u64::from(pipe[0]), &raw mut byte as u64, 1, 0, 0, 0]) == 1, 94);
            require(usize::from(byte) == index, 95);
        }
        exit(0);
    }
    let mut status = 1u32;
    require(call(WAIT4, [child as u64, &raw mut status as u64, 0, 0, 0, 0]) == child, 96);
    require(status == 0, 97);
    // The child's copies are closed, and the pipes are empty but still open.
    for pipe in &pipes {
        let byte = 1u8;
        require(call(WRITE, [u64::from(pipe[1]), &raw const byte as u64, 1, 0, 0, 0]) == 1, 98);
    }
    exit(0)
}

/// Processes wait for each other with System V semaphores.
fn check_semaphores() -> ! {
    const SEMGET: u64 = 64;
    const SEMOP: u64 = 65;
    const SEMCTL: u64 = 66;
    const SEMTIMEDOP: u64 = 220;
    const REMOVE: u64 = 0;
    const GET_PROCESS: u64 = 11;
    const GET_VALUE: u64 = 12;
    const COUNT_WAITING: u64 = 14;
    const COUNT_WAITING_FOR_ZERO: u64 = 15;
    const SET_VALUE: u64 = 16;
    const UNDO: i16 = 0x1000;
    const EIDRM: i64 = -43;
    const SIGKILL: u64 = 9;
    let set = call(SEMGET, [0, 1, 0o600, 0, 0, 0]);
    require(set >= 0, 10);
    let set = set as u64;
    let control = |command, value| call(SEMCTL, [set, 0, command, value, 0, 0]);
    let change = |amount: i16, flags: i16| {
        let operation = [0, amount, flags];
        core::hint::black_box(&operation);
        call(SEMOP, [set, operation.as_ptr() as u64, 1, 0, 0, 0])
    };
    let child = |run: &dyn Fn() -> bool| {
        let child = call(FORK, [0; 6]);
        require(child >= 0, 11);
        if child == 0 {
            exit(!run() as u64);
        }
        child
    };
    let wait_until = |command| {
        while control(command, 0) != 1 {
            number(SCHED_YIELD);
        }
    };
    let end = |child: i64, wanted: u32, code| {
        let mut status = 1u32;
        require(call(WAIT4, [child as u64, &raw mut status as u64, 0, 0, 0, 0]) == child && status == wanted, code);
    };
    let one = child(&|| change(-2, UNDO) == 0 && control(GET_VALUE, 0) == 1);
    wait_until(COUNT_WAITING);
    // One is not enough for it.
    require(change(1, 0) == 0 && control(COUNT_WAITING, 0) == 1, 12);
    require(change(2, 0) == 0, 13);
    end(one, 0, 14);
    // Its end has undone what it did.
    require(control(GET_VALUE, 0) == 3 && control(GET_PROCESS, 0) == one, 15);
    let two = child(&|| change(0, 0) == 0);
    wait_until(COUNT_WAITING_FOR_ZERO);
    require(control(SET_VALUE, 0) == 0, 16);
    end(two, 0, 17);
    let three = child(&|| change(-1, UNDO) == 0);
    wait_until(COUNT_WAITING);
    require(call(KILL, [three as u64, SIGKILL, 0, 0, 0, 0]) == 0, 18);
    end(three, SIGKILL as u32, 19);
    require(control(COUNT_WAITING, 0) == 0 && control(GET_VALUE, 0) == 0, 20);
    let (time, operation) = ([0u64, 20_000_000], [0i16, -1, 0]);
    core::hint::black_box((&time, &operation));
    require(call(SEMTIMEDOP, [set, operation.as_ptr() as u64, 1, time.as_ptr() as u64, 0, 0]) == EAGAIN, 21);
    let four = child(&|| change(-1, 0) == EIDRM);
    wait_until(COUNT_WAITING);
    require(control(REMOVE, 0) == 0 && control(GET_VALUE, 0) == -22, 22);
    end(four, 0, 23);
    exit(0)
}

/// Processes share memory that they find by a key.
fn check_shared_memory() -> ! {
    const SHMGET: u64 = 29;
    const SHMAT: u64 = 30;
    const SHMCTL: u64 = 31;
    const SHMDT: u64 = 67;
    const MPROTECT: u64 = 10;
    const CREATE: u64 = 0o1000;
    const KEY: u64 = 77;
    const SIZE: u64 = 3 * 4096;
    const READ_ONLY: u64 = 0o10000;
    const INVALID: i64 = -22;
    let get = |key, size, flags| call(SHMGET, [key, size, flags, 0, 0, 0]);
    let attach = |segment: i64, place, flags| call(SHMAT, [segment as u64, place, flags, 0, 0, 0]);
    let detach = |place: i64| call(SHMDT, [place as u64, 0, 0, 0, 0, 0]);
    let segment = get(KEY, SIZE - 5, CREATE | 0o600);
    require(segment >= 0 && get(KEY, 0, 0) == segment && get(KEY, SIZE, 0) == INVALID, 24);
    // How many have it attached, and its size.
    let described = || {
        let mut record = [0u64; 14];
        require(call(SHMCTL, [segment as u64, 2, &raw mut record as u64, 0, 0, 0]) == 0, 25);
        core::hint::black_box(&mut record);
        (record[11], record[6])
    };
    require(described() == (0, SIZE - 5), 26);
    let first = attach(segment, 0, 0);
    require(first > 0, 27);
    let word = |place: i64, page: usize| {
        // SAFETY: only for a page of the segment that is attached there.
        unsafe { &*((place as usize + page * 4096) as *const AtomicU64) }
    };
    let child = call(FORK, [0; 6]);
    if child == 0 {
        // It has the memory of its parent, and attaches it once more.
        let own = attach(get(KEY, 0, 0), 0, 0);
        require(own > 0 && own != first && described().0 == 3, 28);
        word(own, 2).store(5, SeqCst);
        require(word(first, 2).load(SeqCst) == 5, 29);
        exit(0)
    }
    let mut status = 1u32;
    require(call(WAIT4, [child as u64, &raw mut status as u64, 0, 0, 0, 0]) == child && status == 0, 30);
    require(word(first, 2).load(SeqCst) == 5 && described().0 == 1, 31);
    // It can be somewhere on purpose, but not where something is.
    require(attach(segment, first as u64, 0) == INVALID, 32);
    let place = first as u64 - 0x100_0000;
    let second = attach(segment, place + 7, READ_ONLY | 0o20000);
    require(second == place as i64 && word(second, 2).load(SeqCst) == 5, 33);
    require(call(MPROTECT, [place, SIZE, 3, 0, 0, 0]) == -13, 34);
    // Both sides of a hole count, but belong together.
    require(call(MUNMAP, [place + 4096, 4096, 0, 0, 0, 0]) == 0 && described().0 == 3, 35);
    require(detach(second) == 0 && detach(second) == INVALID && described().0 == 1, 36);
    // It goes with the last one that has it.
    require(call(SHMCTL, [segment as u64, 0, 0, 0, 0, 0]) == 0 && get(KEY, 0, 0) == -2, 37);
    let third = attach(segment, 0, 0);
    require(third > 0 && detach(first) == 0 && word(third, 2).load(SeqCst) == 5, 38);
    require(detach(third) == 0 && attach(segment, 0, 0) == INVALID, 39);
    exit(0)
}

/// Programs map files on the disk that they can only read. That takes no memory for whole
/// files, but the programs see when somebody changes them.
fn follow_files() -> ! {
    const SHARED: u64 = 1;
    const SIZE: u64 = 200 << 20;
    const LAST: usize = SIZE as usize - 1;
    let open = |name: &core::ffi::CStr, how: u64| {
        let fd = call(OPEN, [name.as_ptr() as u64, how, 0, 0, 0, 0]);
        require(fd > 2, 40);
        fd as u64
    };
    let map = |fd: u64| {
        let start = call(MMAP, [0, SIZE, 1, SHARED, fd, 0]);
        require(start > 0 && call(CLOSE, [fd, 0, 0, 0, 0, 0]) == 0, 41);
        start as u64
    };
    // SAFETY: only for places in the mappings.
    let byte = |start: u64, at: usize| unsafe { &*((start as usize + at) as *const core::sync::atomic::AtomicU8) }.load(SeqCst);
    // The kernel's memory for files is smaller than both.
    let [first, second] = [c"/tests/large1", c"/tests/large2"].map(|name| map(open(name, 0)));
    require(byte(first, LAST) == b'1' && byte(second, LAST) == b'2' && byte(first, 0) == 0, 42);
    require(call(10, [first, 4096, 3, 0, 0, 0]) == -13, 43);
    let name = c"/tests/followed";
    let small = call(MMAP, [0, 12288, 1, SHARED, open(name, 0), 0]) as u64;
    require(byte(small, 0) == b'a', 44);
    // A file that is too long for that memory can change too.
    let write = |fd: u64, place: usize| call(PWRITE64, [fd, c"x".as_ptr() as u64, 1, place as u64, 0, 0]) == 1;
    const LONG: u64 = 5 << 30;
    let long = open(c"/tests/large1", 2);
    require(write(long, LAST) && write(long, 5000) && call(FTRUNCATE, [long, LONG, 0, 0, 0, 0]) == 0, 49);
    require(byte(first, LAST) == b'x' && byte(first, 5000) == b'x' && byte(first, 0) == 0, 50);
    require(write(long, LONG as usize - 1) && call(FSYNC, [long, 0, 0, 0, 0, 0]) == 0, 51);
    let end = call(MMAP, [0, 4096, 1, SHARED, open(c"/tests/large1", 0), LONG - 4096]);
    require(end > 0 && byte(end as u64, 4095) == b'x' && byte(end as u64, 0) == 0, 52);
    require(call(MMAP, [0, LONG, 3, SHARED, long, 0]) == -28 && byte(first, LAST) == b'x', 53);
    let child = call(FORK, [0; 6]);
    if child == 0 {
        while byte(small, 0) == b'a' {
            number(SCHED_YIELD);
        }
        require(byte(small, 0) == b'b' && byte(small, 8192) == b'c', 45);
        exit(0)
    }
    let writer = open(name, 2);
    // What it writes can come from the same file.
    require(call(PWRITE64, [writer, small + 4096, 1, 8192, 0, 0]) == 1 && byte(small, 8192) == b'a', 46);
    require(call(PWRITE64, [writer, c"c".as_ptr() as u64, 1, 8192, 0, 0]) == 1, 46);
    require(call(PWRITE64, [writer, c"b".as_ptr() as u64, 1, 0, 0, 0]) == 1, 46);
    require(byte(small, 0) == b'b' && byte(small, 8192) == b'c' && byte(small, 4096) == b'a', 47);
    let mut status = 1u32;
    require(call(WAIT4, [child as u64, &raw mut status as u64, 0, 0, 0, 0]) == child && status == 0, 48);
    exit(0)
}

/// A deleted file that is still mapped keeps its memory, and a child sees
/// what its parent writes there. Compositors get window contents this way.
fn share_deleted_file() -> ! {
    const READ_WRITE_CREATE: u64 = 0o102;
    const SHARED: u64 = 1;
    let create = |name: &core::ffi::CStr| {
        let fd = call(OPEN, [name.as_ptr() as u64, READ_WRITE_CREATE, 0o600, 0, 0, 0]);
        require(fd > 2, 190);
        require(call(FTRUNCATE, [fd as u64, 8192, 0, 0, 0, 0]) == 0, 191);
        fd as u64
    };
    let file = create(c"/window");
    let address = call(MMAP, [0, 8192, 3, SHARED, file, 0]);
    require(address > 0, 192);
    require(call(UNLINK, [c"/window".as_ptr() as u64, 0, 0, 0, 0, 0]) == 0, 193);
    require(call(CLOSE, [file, 0, 0, 0, 0, 0]) == 0, 194);
    // SAFETY: the mapping has two pages and stays until the end.
    let words = unsafe { core::slice::from_raw_parts(address as *const AtomicU32, 2048) };
    words[1025].store(7, SeqCst);
    let child = call(FORK, [0; 6]);
    require(child >= 0, 195);
    if child == 0 {
        // A new file must not get the memory of the deleted one.
        let other = create(c"/other");
        let text = [9u32; 2048];
        require(call(WRITE, [other, text.as_ptr() as u64, 8192, 0, 0, 0]) == 8192, 196);
        require(words[1025].load(SeqCst) == 7, 197);
        words[3].store(8, SeqCst);
        exit(0);
    }
    // A file that never had a name works the same way.
    let unnamed = call(MEMFD_CREATE, [c"window".as_ptr() as u64, 3, 0, 0, 0, 0]);
    require(unnamed > 2 && call(FTRUNCATE, [unnamed as u64, 4096, 0, 0, 0, 0]) == 0, 201);
    let shared = call(MMAP, [0, 4096, 3, SHARED, unnamed as u64, 0]);
    require(shared > 0, 202);
    let pieces = [c"\x01".as_ptr() as u64, 1, 0, 0, c"ab".as_ptr() as u64, 2];
    core::hint::black_box(&pieces);
    require(call(WRITEV, [unnamed as u64, pieces.as_ptr() as u64, 3, 0, 0, 0]) == 3, 239);
    // SAFETY: the mapping has one page and stays until the end.
    require(unsafe { &*(shared as *const AtomicU32) }.load(SeqCst) == 0x62_61_01, 203);
    // It can change its size while it is mapped, and have huge holes.
    const HUGE: u64 = 16 << 30;
    require(call(FTRUNCATE, [unnamed as u64, HUGE, 0, 0, 0, 0]) == 0, 205);
    let end = call(MMAP, [0, 4096, 3, SHARED, unnamed as u64, HUGE - 4096]);
    require(end > 0, 206);
    let mut read = [1u32; 2];
    let place = read.as_mut_ptr() as u64;
    // SAFETY: the mapping has one page and stays until the end.
    unsafe { &*((end as u64 + 4092) as *const AtomicU32) }.store(6, SeqCst);
    require(call(PREAD64, [unnamed as u64, place, 8, HUGE - 8, 0, 0]) == 8, 225);
    // SAFETY: the kernel wrote behind the compiler's back.
    require(unsafe { (&raw const read).read_volatile() } == [0, 6], 226);
    require(call(FTRUNCATE, [unnamed as u64, 2, 0, 0, 0, 0]) == 0, 227);
    // SAFETY: as for `shared` above.
    require(unsafe { &*(shared as *const AtomicU32) }.load(SeqCst) == 0x61_01, 228);
    // The mapping can grow with the file.
    const MAY_MOVE: u64 = 1;
    require(call(FTRUNCATE, [unnamed as u64, 12288, 0, 0, 0, 0]) == 0, 232);
    let shared = call(MREMAP, [shared as u64, 4096, 12288, MAY_MOVE, 0, 0]);
    require(shared > 0 && call(PWRITE64, [unnamed as u64, place + 4, 4, 8192, 0, 0]) == 4, 233);
    // SAFETY: the mapping has three pages and stays until the end.
    let grown = unsafe { core::slice::from_raw_parts(shared as *const AtomicU32, 3072) };
    require(grown[0].load(SeqCst) == 0x61_01 && grown[2048].load(SeqCst) == 6, 234);
    // Memory without a file is shared with a child as well.
    let area = call(MMAP, [0, 8192, 3, SHARED | 0x20, u64::MAX, 0]);
    require(area > 0, 229);
    let child_made = call(FORK, [0; 6]);
    // SAFETY: the mapping has two pages and stays until the end.
    let word = unsafe { &*((area as u64 + 4096) as *const AtomicU32) };
    if child_made == 0 {
        word.store(3, SeqCst);
        exit(0);
    }
    require(child_made > 0 && call(WAIT4, [child_made as u64, 0, 0, 0, 0, 0]) == child_made, 230);
    require(word.load(SeqCst) == 3, 231);
    // A sealed file keeps its size and cannot be mapped for writing.
    const SEALABLE: u64 = 2;
    let sealed = call(MEMFD_CREATE, [c"sealed".as_ptr() as u64, SEALABLE, 0, 0, 0, 0]) as u64;
    let seal = |command: u64, seals: u64| call(FCNTL, [sealed, command, seals, 0, 0, 0]);
    let resize = |size: u64| call(FTRUNCATE, [sealed, size, 0, 0, 0, 0]);
    let map = |access: u64| call(MMAP, [0, 4096, access, SHARED, sealed, 0]);
    require(resize(4096) == 0 && seal(1033, 2 | 4) == 0 && seal(1034, 0) == 6, 213);
    require(resize(0) == -1 && resize(8192) == -1, 214);
    let writable = map(3);
    require(writable > 0 && seal(1033, 8) == -16, 215);
    require(call(MUNMAP, [writable as u64, 4096, 0, 0, 0, 0]) == 0 && seal(1033, 8 | 1) == 0, 216);
    require(map(3) == -1 && seal(1033, 2) == -1, 217);
    require(call(WRITE, [sealed, address as u64, 4, 0, 0, 0]) == -1, 218);
    let readable = map(1);
    require(readable > 0 && call(MPROTECT, [readable as u64, 4096, 3, 0, 0, 0]) == -13, 219);
    require(call(MUNMAP, [readable as u64, 4096, 0, 0, 0, 0]) == 0, 220);
    require(call(CLOSE, [sealed, 0, 0, 0, 0, 0]) == 0, 221);
    require(call(FCNTL, [unnamed as u64, 1034, 0, 0, 0, 0]) == 0, 222);
    const NEVER_EXECUTABLE: u64 = 8;
    let data = call(MEMFD_CREATE, [c"data".as_ptr() as u64, NEVER_EXECUTABLE, 0, 0, 0, 0]) as u64;
    let change = |mode: u64| call(FCHMOD, [data, mode, 0, 0, 0, 0]);
    require(change(0o700) == -1 && change(0o600) == 0, 223);
    require(call(CLOSE, [data, 0, 0, 0, 0, 0]) == 0, 224);
    // Two full-HD pictures, and then the same memory again for other ones.
    const PICTURES: u64 = 2 * 1920 * 1088 * 4;
    let mut kept = [0u64; 2];
    for turn in 0..8 {
        // Closing this one a turn later gives each file another row.
        let old = core::mem::replace(&mut kept[turn % 2], 0);
        require(old == 0 || call(CLOSE, [old, 0, 0, 0, 0, 0]) == 0, 211);
        let small = call(MEMFD_CREATE, [c"small".as_ptr() as u64, 0, 0, 0, 0, 0]);
        require(small > 2, 212);
        kept[turn % 2] = small as u64;
        let fd = call(MEMFD_CREATE, [c"pictures".as_ptr() as u64, 0, 0, 0, 0, 0]);
        require(fd > 2 && call(FTRUNCATE, [fd as u64, PICTURES, 0, 0, 0, 0]) == 0, 207);
        let picture = call(MMAP, [0, PICTURES, 3, SHARED, fd as u64, 0]);
        require(picture > 0 && call(CLOSE, [fd as u64, 0, 0, 0, 0, 0]) == 0, 208);
        // SAFETY: the last word of the mapping, which is still there.
        let word = unsafe { &*((picture as u64 + PICTURES - 4) as *const AtomicU32) };
        require(word.swap(5, SeqCst) == 0, 209);
        require(call(MUNMAP, [picture as u64, PICTURES, 0, 0, 0, 0]) == 0, 210);
    }
    require(call(CLOSE, [unnamed as u64, 0, 0, 0, 0, 0]) == 0, 204);

    let mut status = 1u32;
    require(call(WAIT4, [child as u64, &raw mut status as u64, 0, 0, 0, 0]) == child, 198);
    require(status == 0 && words[3].load(SeqCst) == 8 && words[4].load(SeqCst) == 0, 199);
    require(call(UNLINK, [c"/other".as_ptr() as u64, 0, 0, 0, 0, 0]) == 0, 200);
    exit(0)
}

static ALARMS: AtomicU32 = AtomicU32::new(0);

extern "sysv64" fn count_alarm(signal: u32) {
    require(signal == 14, 180);
    ALARMS.fetch_add(1, SeqCst);
}

static NOTED: AtomicU32 = AtomicU32::new(0);

extern "sysv64" fn note_signal(signal: u32) {
    NOTED.store(signal, SeqCst);
}

/// The timers of `timer_create`, and signals that wait with their values.
fn check_timers() {
    const MILLISECOND: u64 = 1_000_000;
    let block = 1u64 << 39 | 1 << 40;
    require(call(RT_SIGPROCMASK, [0, &raw const block as u64, 0, 8, 0, 0]) == 0, 202);
    let own = call(GETTID, [0; 6]) as u64;
    let create = |clock: u64, kind: u32, signal: u32, value: u64| {
        let event = [value, u64::from(kind) << 32 | u64::from(signal), own, 0, 0, 0, 0, 0];
        let mut timer = 77u32;
        let result = call(TIMER_CREATE, [clock, event.as_ptr() as u64, &raw mut timer as u64, 0, 0, 0]);
        // SAFETY: the kernel wrote behind the compiler's back.
        if result == 0 { i64::from(unsafe { (&raw const timer).read_volatile() }) } else { result }
    };
    let set = |timer: i64, interval: u64, first: u64| {
        let time = [0, interval, 0, first];
        call(TIMER_SETTIME, [timer as u64, 0, time.as_ptr() as u64, 0, 0, 0])
    };
    // The next waiting signal: its number, the code, two numbers and the value.
    let take = |milliseconds: u64| {
        let (mut information, time) = ([0u32; 32], [0, milliseconds * MILLISECOND]);
        let place = information.as_mut_ptr() as u64;
        let result = call(RT_SIGTIMEDWAIT, [&raw const block as u64, place, time.as_ptr() as u64, 8, 0, 0]);
        // SAFETY: as above.
        let [_, _, code, _, first, second, low, high, ..] = unsafe { (&raw const information).read_volatile() };
        (result, code as i32, first, second, u64::from(high) << 32 | u64::from(low))
    };

    let (one, other) = (create(1, 0, 40, 0x1_2345_6789), create(0, 4, 40, 5));
    require(one >= 0 && other >= 0 && one != other, 203);
    require(set(one, 5 * MILLISECOND, 5 * MILLISECOND) == 0 && set(other, 0, 10 * MILLISECOND) == 0, 204);
    let time = [0u64, 40 * MILLISECOND];
    require(call(NANOSLEEP, [time.as_ptr() as u64, 0, 0, 0, 0, 0]) == 0, 205);
    // Those for the thread alone come first. Each keeps what is known about it.
    require(take(0) == (40, -2, other as u32, 0, 5), 206);
    let (signal, code, number, missed, value) = take(0);
    require((signal, code, number, value) == (40, -2, one as u32, 0x1_2345_6789) && missed >= 6, 207);
    require(call(TIMER_GETOVERRUN, [one as u64, 0, 0, 0, 0, 0]) == i64::from(missed), 208);
    require(take(900).0 == 40, 209);
    let mut left = [0u64; 4];
    let mut get = |timer: i64| {
        let result = call(TIMER_GETTIME, [timer as u64, left.as_mut_ptr() as u64, 0, 0, 0, 0]);
        // SAFETY: as above.
        (result, unsafe { (&raw const left).read_volatile() })
    };
    let (result, [_, interval, seconds, rest]) = get(one);
    require(result == 0 && interval == 5 * MILLISECOND && seconds == 0 && rest <= interval, 210);
    require(get(other) == (0, [0; 4]), 211);
    // One that is gone takes its signal back.
    require(call(NANOSLEEP, [time.as_ptr() as u64, 0, 0, 0, 0, 0]) == 0, 212);
    require(call(TIMER_DELETE, [one as u64, 0, 0, 0, 0, 0]) == 0 && take(0).0 == -11, 213);
    require(get(one).0 == -22 && call(TIMER_DELETE, [one as u64, 0, 0, 0, 0, 0]) == -22, 214);
    require(create(1, 4 | 1, 40, 0) == -22 && create(1, 0, 65, 0) == -22 && create(4, 0, 40, 0) == -95, 215);

    // Processor time passes only while the thread runs.
    let used = create(3, 0, 41, 9);
    require(used >= 0 && set(used, 0, 20 * MILLISECOND) == 0 && take(60).0 == -11, 216);
    let mut turns = 0u64;
    while take(0).0 != 41 {
        (0..100_000).for_each(|_| core::hint::spin_loop());
        turns += 1;
    }
    require(turns != 0 && call(TIMER_DELETE, [used as u64, 0, 0, 0, 0, 0]) == 0, 217);

    // Signals of this kind wait as often as they were sent.
    let process = call(GETPID, [0; 6]) as u64;
    for value in [3u32, 4] {
        let mut information = [0u32; 32];
        (information[2], information[6]) = (-1i32 as u32, value);
        require(call(RT_SIGQUEUEINFO, [process, 41, information.as_ptr() as u64, 0, 0, 0]) == 0, 218);
    }
    require(take(0).4 == 3 && take(0).4 == 4 && take(0).0 == -11, 219);
}

/// Timers interrupt a program that waits and one that only computes.
fn check_alarm() -> ! {
    check_timers();
    const MILLISECONDS: u64 = 1000;
    let action = [count_alarm as *const () as u64, SA_RESTORER, restorer as *const () as u64, 0];
    require(call(RT_SIGACTION, [14, action.as_ptr() as u64, 0, 8, 0, 0]) == 0, 181);
    require(call(ALARM, [100, 0, 0, 0, 0, 0]) == 0, 182);
    let mut old = [0u64; 4];
    let once = [0, 0, 0, 20 * MILLISECONDS];
    let place = &raw mut old as u64;
    require(call(SETITIMER, [0, once.as_ptr() as u64, place, 0, 0, 0]) == 0, 183);
    require(old[0] == 0 && old[1] == 0 && (90..=100).contains(&old[2]), 184);
    require(call(PAUSE, [0; 6]) == EINTR && ALARMS.load(SeqCst) == 1, 185);
    require(call(ALARM, [0; 6]) == 0, 186);
    let again = [0, 20 * MILLISECONDS, 0, 20 * MILLISECONDS];
    require(call(SETITIMER, [0, again.as_ptr() as u64, 0, 0, 0, 0]) == 0, 187);
    // Unlike waiting, this takes processor time.
    let used = |clock| {
        let mut time = [0u64; 2];
        require(call(CLOCK_GETTIME, [clock, time.as_mut_ptr() as u64, 0, 0, 0, 0]) == 0, 191);
        // SAFETY: the kernel wrote behind the compiler's back.
        let [seconds, nanoseconds] = unsafe { (&raw const time).read_volatile() };
        seconds * 1_000_000_000 + nanoseconds
    };
    let before = used(3);
    require(before < used(1) && before <= used(2), 192);
    while ALARMS.load(SeqCst) < 4 {
        core::hint::spin_loop();
    }
    require(used(3) - before > 20_000 * MILLISECONDS, 193);
    // The same clocks, named by the numbers of the process and the thread.
    let (process, thread) = (call(GETPID, [0; 6]) as u64, call(GETTID, [0; 6]) as u64);
    let (of_process, of_thread) = (!process << 3 | 2, !thread << 3 | 6);
    require(before < used(of_thread) && used(of_thread) <= used(3) && used(3) <= used(of_process), 194);
    require(call(CLOCK_GETTIME, [!0x7ffeu64 << 3 | 2, 0, 0, 0, 0, 0]) == -22, 195);
    // A write that has to wait tells how far it got.
    let mut pipe = [0u32; 2];
    require(call(PIPE, [pipe.as_mut_ptr() as u64, 0, 0, 0, 0, 0]) == 0, 189);
    require(call(WRITE, [pipe[1].into(), BLOCK.as_ptr() as u64, 72000, 0, 0, 0]) == 65536, 190);
    require(call(ALARM, [0; 6]) == 1, 188);
    // The other two timers count processor time, so they do not end while the program waits.
    for (which, signal) in [(1, 26), (2, 27)] {
        let action = [note_signal as *const () as u64, SA_RESTORER, restorer as *const () as u64, 0];
        require(call(RT_SIGACTION, [signal, action.as_ptr() as u64, 0, 8, 0, 0]) == 0, 196);
        let once = [0, 0, 0, 100 * MILLISECONDS];
        require(call(SETITIMER, [which, once.as_ptr() as u64, 0, 0, 0, 0]) == 0, 197);
        let time = [0u64, 150_000 * MILLISECONDS];
        require(call(NANOSLEEP, [time.as_ptr() as u64, 0, 0, 0, 0, 0]) == 0 && NOTED.load(SeqCst) == 0, 198);
        let before = used(2);
        while NOTED.load(SeqCst) == 0 {
            core::hint::spin_loop();
        }
        require(u64::from(NOTED.swap(0, SeqCst)) == signal && used(2) - before > 20_000 * MILLISECONDS, 199);
        require(call(SETITIMER, [which, 0, place, 0, 0, 0]) == 0, 200);
        // SAFETY: the kernel wrote behind the compiler's back.
        require(unsafe { (&raw const old).read_volatile() } == [0; 4], 201);
    }
    exit(0)
}

/// Many files and directories open at once, each with its own position.
fn open_many_files() -> ! {
    let mut files = [0u64; 100];
    let mut directories = [0u64; 40];
    for (index, file) in files.iter_mut().enumerate() {
        let fd = call(OPEN, [c"/tests/thread".as_ptr() as u64, 0, 0, 0, 0, 0]);
        require(fd > 2, 169);
        *file = fd as u64;
        require(call(LSEEK, [*file, index as u64, 0, 0, 0, 0]) == index as i64, 170);
    }
    for (index, directory) in directories.iter_mut().enumerate() {
        let path = if index % 2 == 0 { c"/tests" } else { c"/bin" };
        let fd = call(OPEN, [path.as_ptr() as u64, O_DIRECTORY, 0, 0, 0, 0]);
        require(fd > 2, 171);
        *directory = fd as u64;
    }
    for (index, file) in files.iter().enumerate() {
        require(call(LSEEK, [*file, 0, 1, 0, 0, 0]) == index as i64, 172);
        let (mut read, mut expected) = (0u8, 0u8);
        require(call(PREAD, [files[0], &raw mut expected as u64, 1, index as u64, 0, 0]) == 1, 173);
        require(call(READ, [*file, &raw mut read as u64, 1, 0, 0, 0]) == 1, 174);
        require(read == expected, 175);
    }
    for (index, directory) in directories.iter().enumerate() {
        // Only /tests has a file of this name.
        let fd = call(OPENAT, [*directory, c"thread".as_ptr() as u64, 0, 0, 0, 0]);
        require(if index % 2 == 0 { fd > 2 } else { fd == -2 }, 176);
        require(fd < 0 || call(CLOSE, [fd as u64, 0, 0, 0, 0, 0]) == 0, 177);
    }
    for fd in files.iter().chain(&directories) {
        require(call(CLOSE, [*fd, 0, 0, 0, 0, 0]) == 0, 178);
    }
    exit(0)
}

fn write_byte(fd: u64) {
    let byte = 1u8;
    require(call(WRITE, [fd, &raw const byte as u64, 1, 0, 0, 0]) == 1, 100);
}

/// What the only ready watch reports, or nothing after `limit` milliseconds.
fn look(epoll: u64, limit: i32) -> Option<(u32, u64)> {
    let mut events = [0u32; 6];
    let limit = i64::from(limit) as u64;
    match call(EPOLL_WAIT, [epoll, events.as_mut_ptr() as u64, 2, limit, 0, 0]) {
        0 => None,
        1 => Some((events[0], u64::from(events[1]) | u64::from(events[2]) << 32)),
        _ => exit(101),
    }
}

extern "sysv64" fn write_later() -> ! {
    // Give the main thread time to wait.
    for _ in 0..50 {
        call(SCHED_YIELD, [0; 6]);
    }
    write_byte(COUNT.load(SeqCst));
    end_thread()
}

/// The abstract name "check" with its family.
static SOCKET_NAME: [u8; 8] = [1, 0, 0, b'c', b'h', b'e', b'c', b'k'];

fn new_socket() -> u64 {
    let fd = call(SOCKET, [1, 1, 0, 0, 0, 0]);
    require(fd > 2, 140);
    fd as u64
}

/// Send or receive one byte together with an open file.
fn pass(number: u64, socket: u64, file: u32) -> (u8, u32) {
    let mut byte = b'!';
    let vector = [&raw mut byte as u64, 1];
    let mut control = [20, 1 | 1 << 32, u64::from(file)];
    let mut message = [0, 0, vector.as_ptr() as u64, 1, control.as_mut_ptr() as u64, 24, 0u64];
    if number == RECVMSG {
        (byte, control) = (0, [0; 3]);
    }
    // The kernel sees these through their addresses.
    core::hint::black_box((&mut byte, &mut control));
    require(call(number, [socket, message.as_mut_ptr() as u64, 0, 0, 0, 0]) == 1, 141);
    core::hint::black_box((&mut byte, &mut control));
    (byte, control[2] as u32)
}

/// Connect to the server and give it the write end of a pipe.
extern "sysv64" fn visit_server() -> ! {
    let socket = new_socket();
    let name = SOCKET_NAME.as_ptr() as u64;
    require(call(CONNECT, [socket, name, 8, 0, 0, 0]) == 0, 142);
    pass(SENDMSG, socket, COUNT.load(SeqCst) as u32);
    require(call(CLOSE, [socket, 0, 0, 0, 0, 0]) == 0, 143);
    end_thread()
}

fn check_sockets() -> ! {
    const IN: u32 = 1;
    const HANG_UP: u32 = 0x10;
    let server = new_socket();
    let name = SOCKET_NAME.as_ptr() as u64;
    require(call(CONNECT, [server, name, 8, 0, 0, 0]) == -111, 144);
    require(call(BIND, [server, name, 8, 0, 0, 0]) == 0, 145);
    require(call(LISTEN, [server, 4, 0, 0, 0, 0]) == 0, 146);
    let mut pipe = [0u32; 2];
    require(call(PIPE, [pipe.as_mut_ptr() as u64, 0, 0, 0, 0, 0]) == 0, 147);
    COUNT.store(u64::from(pipe[1]), SeqCst);
    let epoll = call(EPOLL_CREATE1, [0; 6]) as u64;
    let event = [IN, 9, 0];
    require(call(EPOLL_CTL, [epoll, 1, server, event.as_ptr() as u64, 0, 0]) == 0, 148);
    require(look(epoll, 0).is_none(), 149);
    start(0, visit_server);
    require(look(epoll, -1) == Some((IN, 9)), 150);
    let socket = call(ACCEPT, [server, 0, 0, 0, 0, 0]);
    require(socket > 2, 151);
    let (byte, writer) = pass(RECVMSG, socket as u64, 0);
    require(byte == b'!' && writer > 2 && writer != pipe[1], 152);
    write_byte(u64::from(writer));
    let mut buffer = [0u8; 8];
    let place = buffer.as_mut_ptr() as u64;
    require(call(READ, [u64::from(pipe[0]), place, 8, 0, 0, 0]) == 1, 153);
    join(0);
    require(call(READ, [socket as u64, place, 8, 0, 0, 0]) == 0, 154);

    // A name in the filesystem. The script looks at the file.
    let file = b"\x01\0/check.sock\0";
    let (name, length) = (file.as_ptr() as u64, file.len() as u64);
    let (server, client) = (new_socket(), new_socket());
    require(call(CONNECT, [client, name, length, 0, 0, 0]) == -2, 161);
    require(call(BIND, [server, name, length, 0, 0, 0]) == 0, 162);
    require(call(CONNECT, [client, name, length, 0, 0, 0]) == -111, 163);
    require(call(BIND, [client, name, length, 0, 0, 0]) == -98, 164);
    require(call(LISTEN, [server, 1, 0, 0, 0, 0]) == 0, 165);
    require(call(CONNECT, [client, name, length, 0, 0, 0]) == 0, 166);
    write_byte(client);
    let accepted = call(ACCEPT, [server, 0, 0, 0, 0, 0]);
    require(accepted > 2, 167);
    require(call(READ, [accepted as u64, place, 8, 0, 0, 0]) == 1, 168);

    let mut pair = [0u32; 2];
    require(call(SOCKETPAIR, [1, 1, 0, pair.as_mut_ptr() as u64, 0, 0]) == 0, 155);
    let [one, other] = pair.map(u64::from);
    let event = [IN, 10, 0];
    require(call(EPOLL_CTL, [epoll, 1, other, event.as_ptr() as u64, 0, 0]) == 0, 156);
    write_byte(one);
    require(look(epoll, 0) == Some((IN, 10)), 157);
    require(call(READ, [other, place, 8, 0, 0, 0]) == 1, 158);
    require(call(CLOSE, [one, 0, 0, 0, 0, 0]) == 0, 159);
    require(look(epoll, 0) == Some((IN | HANG_UP, 10)), 160);
    check_time_limits();
    check_options();
    check_sending_files();
    check_splicing();
    exit(0)
}

/// An accepted connection has the options of its listener.
fn check_options() {
    const SETSOCKOPT: u64 = 54;
    const GETSOCKOPT: u64 = 55;
    const TCP: u64 = 6;
    const REPEATS: u64 = 6;
    // 127.0.0.1, port 8192.
    let address: [u8; 16] = [2, 0, 0x20, 0, 127, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0];
    let place = &raw const address as u64;
    let option = |fd: i64| {
        let (mut value, mut length) = (0u32, 4u32);
        let result =
            call(GETSOCKOPT, [fd as u64, TCP, REPEATS, &raw mut value as u64, &raw mut length as u64, 0]);
        // SAFETY: the kernel wrote behind the compiler's back.
        (result, unsafe { (&raw const value).read_volatile() })
    };
    let listener = call(SOCKET, [2, 1, 0, 0, 0, 0]);
    let repeats = 3u32;
    require(call(SETSOCKOPT, [listener as u64, TCP, REPEATS, &raw const repeats as u64, 4, 0]) == 0, 90);
    require(call(BIND, [listener as u64, place, 16, 0, 0, 0]) == 0, 91);
    require(call(LISTEN, [listener as u64, 1, 0, 0, 0, 0]) == 0, 92);
    let client = call(SOCKET, [2, 1, 0, 0, 0, 0]);
    require(call(CONNECT, [client as u64, place, 16, 0, 0, 0]) == 0, 93);
    let accepted = call(ACCEPT, [listener as u64, 0, 0, 0, 0, 0]);
    require(accepted > 0, 94);
    require(option(client) == (0, 9) && option(accepted) == (0, 3), 95);
    for fd in [listener, client, accepted] {
        require(call(CLOSE, [fd as u64, 0, 0, 0, 0, 0]) == 0, 96);
    }
}

/// Read or write gives up when the time limit of a socket has passed.
fn check_time_limits() {
    const SETSOCKOPT: u64 = 54;
    const GETSOCKOPT: u64 = 55;
    const LIMIT: u64 = 60_000;
    static mut ROOM: [u8; 0x4_0000] = [0; 0x4_0000];
    let room = &raw mut ROOM as u64;
    let now = || {
        let mut time = [0u64; 2];
        call(CLOCK_GETTIME, [1, time.as_mut_ptr() as u64, 0, 0, 0, 0]);
        // SAFETY: the kernel wrote behind the compiler's back.
        let [seconds, nanoseconds] = unsafe { (&raw const time).read_volatile() };
        seconds * 1_000_000 + nanoseconds / 1000
    };
    let mut pair = [0u32; 2];
    require(call(SOCKETPAIR, [1, 1, 0, pair.as_mut_ptr() as u64, 0, 0]) == 0, 200);
    let [one, other] = pair.map(u64::from);
    let mut limit = [0, LIMIT];
    let mut length = 16u32;
    let place = limit.as_mut_ptr() as u64;
    for option in [20, 21] {
        require(call(SETSOCKOPT, [one, 1, option, place, 16, 0]) == 0, 201);
    }
    require(call(SETSOCKOPT, [one, 1, 20, place, 8, 0]) == -22, 202);
    limit = [1, 1];
    core::hint::black_box(&mut limit);
    require(call(GETSOCKOPT, [one, 1, 20, place, &raw mut length as u64, 0]) == 0, 203);
    require(*core::hint::black_box(&mut limit) == [0, LIMIT], 204);
    let start = now();
    require(call(READ, [one, room, 1, 0, 0, 0]) == EAGAIN, 205);
    let middle = now();
    require(middle - start >= LIMIT, 206);
    // Nobody reads, so a part stays with the writer.
    let written = call(WRITE, [one, room, 0x4_0000, 0, 0, 0]);
    require(written > 0 && written < 0x4_0000, 207);
    require(now() - middle >= LIMIT, 208);
    require(call(WRITE, [one, room, 0x4_0000, 0, 0, 0]) == EAGAIN, 209);
    // The other end has no limit, and what has arrived does not wait for one.
    require(call(READ, [other, room, 0x4_0000, 0, 0, 0]) > 0, 210);
    write_byte(other);
    require(call(READ, [one, room, 1, 0, 0, 0]) == 1, 211);
}

/// The value of this kind that the kernel gave the program at its start.
///
/// # Safety
/// `stack` is the stack as it was then.
unsafe fn start_value(stack: *const u64, wanted: u64) -> u64 {
    // SAFETY: the arguments and the environment end with a zero, and the values with kind zero.
    unsafe {
        let mut at = stack.add(stack.read() as usize + 2);
        while at.read() != 0 {
            at = at.add(1);
        }
        at = at.add(1);
        while at.read() != 0 {
            if at.read() == wanted {
                return at.add(1).read();
            }
            at = at.add(2);
        }
    }
    0
}

/// The library that the kernel gives every program tells the time as the system calls do.
fn check_library(stack: *const u64) -> ! {
    const CLOCK_SETTIME: u64 = 227;
    const REALTIME: u64 = 0;
    // SAFETY: this is the stack from the start.
    let library = unsafe { start_value(stack, 33) };
    require(library != 0 && library % 4096 == 0, 240);
    // SAFETY: the library is mapped, and its own tables lead to the function.
    let function = unsafe {
        let word = |at: u64| ((library + at) as *const u64).read_unaligned();
        require(word(0) as u32 == u32::from_le_bytes(*b"\x7fELF"), 241);
        let value = |wanted: u64| {
            let mut at = word(64 + 56 + 8);
            while word(at) != wanted {
                require(word(at) != 0, 242);
                at += 16;
            }
            word(at + 8)
        };
        let (names, symbols) = (value(5), value(6));
        let found = (1..4).map(|index| symbols + index * 24).find(|&symbol| {
            let name = library + names + (word(symbol) & 0xffff_ffff);
            core::ffi::CStr::from_ptr(name as *const _) == c"__vdso_clock_gettime"
        });
        require(found.is_some(), 243);
        library + word(found.unwrap_or(0) + 8)
    };
    let seconds = |time: [u64; 2]| time[0] * 1_000_000_000 + time[1];
    let told = |clock: u64| {
        let mut time = [0u64; 2];
        // SAFETY: the function takes these, and wrote behind the compiler's back.
        unsafe {
            let function: extern "sysv64" fn(u64, *mut u64) -> i64 = core::mem::transmute(function);
            require(function(clock, time.as_mut_ptr()) == 0, 244);
            seconds((&raw const time).read_volatile())
        }
    };
    let asked = |clock: u64| {
        let mut time = [0u64; 2];
        require(call(CLOCK_GETTIME, [clock, time.as_mut_ptr() as u64, 0, 0, 0, 0]) == 0, 245);
        // SAFETY: as above.
        seconds(unsafe { (&raw const time).read_volatile() })
    };
    let agrees = |clock: u64| {
        let [before, middle, after] = [asked(clock), told(clock), asked(clock)];
        require(before <= middle && middle <= after, 246);
    };
    (0..8).for_each(agrees);
    // A new time of day is there at once.
    let old = asked(REALTIME);
    for hours in [5, 0] {
        let new = [old / 1_000_000_000 + hours * 3600, 0];
        require(call(CLOCK_SETTIME, [REALTIME, new.as_ptr() as u64, 0, 0, 0, 0]) == 0, 247);
        agrees(REALTIME);
        require(told(REALTIME) / 1_000_000_000 - new[0] < 60, 248);
    }
    // Nobody can change what all programs use.
    require(call(MPROTECT, [library, 0x2000, 3, 0, 0, 0]) == -13, 249);
    exit(0)
}

const SUMMED: usize = 0x2000;

/// Read all from a file or socket. Returns how much it was, and its sum.
fn add_up(fd: u64) -> (u64, u64) {
    let mut buffer = [0u8; SUMMED];
    let (mut count, mut sum) = (0, 0u64);
    loop {
        let read = call(READ, [fd, buffer.as_mut_ptr() as u64, SUMMED as u64, 0, 0, 0]);
        require(read >= 0, 212);
        if read == 0 {
            return (count, sum);
        }
        for &byte in core::hint::black_box(&mut buffer).iter().take(read as usize) {
            count += 1;
            sum = sum.wrapping_mul(31).wrapping_add(u64::from(byte));
        }
    }
}

static RECEIVED: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];

extern "sysv64" fn receive_file() -> ! {
    let (count, sum) = add_up(COUNT.load(SeqCst));
    RECEIVED[0].store(count, SeqCst);
    RECEIVED[1].store(sum, SeqCst);
    end_thread()
}

static RELAY: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];

/// Move everything from one descriptor to another, as long as something comes.
fn splice_all(from: u64, to: u64) {
    const SPLICE: u64 = 275;
    loop {
        let moved = call(SPLICE, [from, 0, to, 0, 1 << 20, 0]);
        require(moved >= 0, 232);
        if moved == 0 {
            call(CLOSE, [to, 0, 0, 0, 0, 0]);
            return;
        }
    }
}

extern "sysv64" fn relay() -> ! {
    splice_all(RELAY[0].load(SeqCst), RELAY[1].load(SeqCst));
    end_thread()
}

/// A file goes through a pipe and a socket. Both are smaller, so each side waits for the
/// others.
fn check_splicing() {
    let file = call(OPEN, [c"/bin/busybox".as_ptr() as u64, 0, 0, 0, 0, 0]) as u64;
    let expected = add_up(file);
    require(call(8, [file, 0, 0, 0, 0, 0]) == 0, 233);
    let (mut pipe, mut pair) = ([0u32; 2], [0u32; 2]);
    require(call(PIPE, [pipe.as_mut_ptr() as u64, 0, 0, 0, 0, 0]) == 0, 234);
    require(call(SOCKETPAIR, [1, 1, 0, pair.as_mut_ptr() as u64, 0, 0]) == 0, 235);
    RELAY[0].store(u64::from(pipe[0]), SeqCst);
    RELAY[1].store(u64::from(pair[0]), SeqCst);
    COUNT.store(u64::from(pair[1]), SeqCst);
    start(0, relay);
    start(1, receive_file);
    splice_all(file, u64::from(pipe[1]));
    join(0);
    join(1);
    for fd in [u64::from(pipe[0]), u64::from(pair[1]), file] {
        call(CLOSE, [fd, 0, 0, 0, 0, 0]);
    }
    require((RECEIVED[0].load(SeqCst), RECEIVED[1].load(SeqCst)) == expected, 236);
}

/// `sendfile` waits for the reader and sends every byte once.
fn check_sending_files() {
    const SENDFILE: u64 = 40;
    const LSEEK: u64 = 8;
    const ALL: u64 = 1 << 30;
    let file = call(OPEN, [c"/bin/busybox".as_ptr() as u64, 0, 0, 0, 0, 0]) as u64;
    let expected = add_up(file);
    require(expected.0 > 0x4_0000, 213);
    for with_offset in [false, true] {
        let mut pair = [0u32; 2];
        require(call(SOCKETPAIR, [1, 1, 0, pair.as_mut_ptr() as u64, 0, 0]) == 0, 214);
        let [one, other] = pair.map(u64::from);
        COUNT.store(other, SeqCst);
        start(0, receive_file);
        let mut offset = 0u64;
        let place = if with_offset { &raw mut offset as u64 } else { 0 };
        require(call(LSEEK, [file, if with_offset { 5 } else { 0 }, 0, 0, 0, 0]) >= 0, 215);
        require(call(SENDFILE, [one, file, place, ALL, 0, 0]) as u64 == expected.0, 216);
        require(call(SENDFILE, [one, file, place, ALL, 0, 0]) == 0, 217);
        let position = call(LSEEK, [file, 0, 1, 0, 0, 0]) as u64;
        require(position == if with_offset { 5 } else { expected.0 }, 218);
        require(*core::hint::black_box(&mut offset) == if with_offset { expected.0 } else { 0 }, 219);
        call(CLOSE, [one, 0, 0, 0, 0, 0]);
        join(0);
        call(CLOSE, [other, 0, 0, 0, 0, 0]);
        require((RECEIVED[0].load(SeqCst), RECEIVED[1].load(SeqCst)) == expected, 220);
    }
}

/// News about devices: from the kernel when root asks for them, and from other
/// programs. A filter decides which arrive.
fn check_news() -> ! {
    const GETSOCKNAME: u64 = 51;
    const SETSOCKOPT: u64 = 54;
    const SENDTO: u64 = 44;
    const DO_NOT_WAIT: u64 = 0x40;
    let open = || {
        let socket = call(SOCKET, [16, 3, 15, 0, 0, 0]);
        require(socket > 2, 171);
        let mut address = [16u32, 0, 1];
        let place = address.as_mut_ptr() as u64;
        require(call(BIND, [socket as u64, place, 12, 0, 0, 0]) == 0, 172);
        let mut length = 12u32;
        require(call(GETSOCKNAME, [socket as u64, place, &raw mut length as u64, 0, 0, 0]) == 0, 173);
        core::hint::black_box(&mut address);
        (socket as u64, address[1])
    };
    let (listener, port) = open();
    let (other, other_port) = open();
    require(u64::from(port) == number(GETPID) && other_port != port && other_port != 0, 174);
    // Tell who sent something, and keep only what starts with a "c".
    let yes = 1u32;
    require(call(SETSOCKOPT, [listener, 1, 16, &raw const yes as u64, 4, 0]) == 0, 175);
    let steps = [0x30u64, 0x15 | 1 << 24 | 0x63 << 32, 6 | 512 << 32, 6];
    let filter = [4, steps.as_ptr() as u64];
    core::hint::black_box((&steps, &yes));
    require(call(SETSOCKOPT, [listener, 1, 26, filter.as_ptr() as u64, 16, 0]) == 0, 176);

    let mut text = [0u8; 600];
    let vector = [text.as_mut_ptr() as u64, 600];
    let mut from = [0u32; 3];
    let mut control = [0u64; 4];
    let mut receive = |flags| {
        let mut message = [
            from.as_mut_ptr() as u64, 12, vector.as_ptr() as u64, 1, control.as_mut_ptr() as u64, 32, 0u64,
        ];
        core::hint::black_box((&mut from, &mut control, &mut text, &vector));
        let length = call(RECVMSG, [listener, message.as_mut_ptr() as u64, flags, 0, 0, 0]);
        core::hint::black_box((&mut from, &mut control, &mut text));
        (length, from, [control[2], control[3] as u32 as u64], text)
    };
    require(receive(DO_NOT_WAIT).0 == EAGAIN, 177);
    let path = b"/sys/class/input/event0/uevent\0";
    let file = call(OPEN, [path.as_ptr() as u64, 1, 0, 0, 0, 0]);
    require(file > 2, 178);
    for asked in [&b"add"[..], b"change\n"] {
        let written = call(WRITE, [file as u64, asked.as_ptr() as u64, asked.len() as u64, 0, 0, 0]);
        require(written == asked.len() as i64, 179);
    }
    let (length, from, sender, text) = receive(0);
    let start = b"change@/devices/virtual/input/input0/event0\0ACTION=change\0";
    require(length > start.len() as i64 && text.starts_with(start), 180);
    require(from == [16, 0, 1] && sender == [0, 0], 181);
    require(receive(DO_NOT_WAIT).0 == EAGAIN, 182);
    // A program tells one other program, or a group.
    for to in [[16, port, 0], [16, 0, 1]] {
        let send = [other, b"can you hear me".as_ptr() as u64, 15, 0, to.as_ptr() as u64, 12];
        core::hint::black_box(&to);
        require(call(SENDTO, send) == 15, 183);
        let (length, from, sender, _) = receive(DO_NOT_WAIT);
        require(length == 15 && from == [16, other_port, to[2]] && sender == [number(GETPID), 0], 184);
    }
    exit(0)
}

/// A descriptor stands for a child, and another one names a device.
fn check_handles() -> ! {
    const IN: u32 = 1;
    const BY_HANDLE: u64 = 3;
    const ENDED: u64 = 4;
    const LOOK_ONLY: u64 = 0x0100_0000;
    const NO_WAIT: u64 = 1;
    const NO_SUCH_PROCESS: i64 = -3;
    let child = call(FORK, [0; 6]);
    require(child >= 0, 225);
    if child == 0 {
        loop {
            call(PAUSE, [0; 6]);
        }
    }
    let handle = call(PIDFD_OPEN, [child as u64, 0, 0, 0, 0, 0]);
    require(handle > 2, 226);
    let handle = handle as u64;
    let epoll = call(EPOLL_CREATE1, [0; 6]) as u64;
    let event = [IN, 7, 0];
    require(call(EPOLL_CTL, [epoll, 1, handle, event.as_ptr() as u64, 0, 0]) == 0, 227);
    let mut info = [0u32; 32];
    let mut wait = |options| {
        info = [0; 32];
        let result = call(WAITID, [BY_HANDLE, handle, info.as_mut_ptr() as u64, options, 0, 0]);
        core::hint::black_box(&mut info);
        (result, info[4], info[6])
    };
    require(look(epoll, 0).is_none() && wait(ENDED | NO_WAIT) == (0, 0, 0), 228);
    require(call(PIDFD_SEND_SIGNAL, [handle, 9, 0, 0, 0, 0]) == 0, 229);
    require(look(epoll, -1) == Some((IN, 7)), 230);
    require(wait(ENDED | LOOK_ONLY) == (0, child as u32, 9), 231);
    require(wait(ENDED) == (0, child as u32, 9) && wait(ENDED).0 == -10, 232);
    require(call(PIDFD_SEND_SIGNAL, [handle, 0, 0, 0, 0, 0]) == NO_SUCH_PROCESS, 233);
    require(call(PIDFD_OPEN, [child as u64, 0, 0, 0, 0, 0]) == NO_SUCH_PROCESS, 234);

    const ONLY_NAME: u64 = 0o10_000_000;
    let device = call(OPEN, [c"/dev/null".as_ptr() as u64, ONLY_NAME, 0, 0, 0, 0]);
    require((3..10).contains(&device) && call(READ, [device as u64, 0, 0, 0, 0, 0]) == -9, 235);
    let mut path = *b"/proc/self/fd/0\0";
    path[14] += device as u8;
    for mode in [0o600, 0o666] {
        let mut record = [0u64; 18];
        core::hint::black_box(&path);
        require(call(CHMOD, [path.as_ptr() as u64, mode, 0, 0, 0, 0]) == 0, 236);
        require(call(FSTAT, [device as u64, record.as_mut_ptr() as u64, 0, 0, 0, 0]) == 0, 237);
        core::hint::black_box(&mut record);
        require(record[3] as u32 as u64 == 0o020000 | mode && record[5] == 0x103, 238);
    }
    exit(0)
}

/// Two processes agree on who may use a file, and on parts of it.
fn check_locks() -> ! {
    const FLOCK: u64 = 73;
    const O_RDWR: u64 = 2;
    const ALONE: u64 = 2;
    const AT_ONCE: u64 = 4;
    const LOOK: u64 = 5;
    const SET: u64 = 6;
    const SET_AND_WAIT: u64 = 7;
    const SET_FOR_FILE: u64 = 37;
    const FOR_WRITING: u64 = 1;
    const FREE: u64 = 2;
    let path = c"/hello.txt".as_ptr() as u64;
    let open = || {
        let file = call(OPEN, [path, O_RDWR, 0, 0, 0, 0]);
        require(file > 2, 210);
        file as u64
    };
    let ask = |file: u64, command: u64, kind: u64, start: u64, length: u64| {
        let mut record = [kind, start, length, 0];
        let result = call(FCNTL, [file, command, record.as_mut_ptr() as u64, 0, 0, 0]);
        core::hint::black_box(&mut record);
        (result, record)
    };
    let lock = |file, command, kind, start, length| ask(file, command, kind, start, length).0;
    let whole = |file: u64, operation: u64| call(FLOCK, [file, operation, 0, 0, 0, 0]);
    let mut pipe = [0u32; 2];
    require(call(PIPE, [pipe.as_mut_ptr() as u64, 0, 0, 0, 0, 0]) == 0, 211);
    let [end, start] = pipe.map(u64::from);
    let (file, other) = (open(), open());
    require(lock(file, SET, FOR_WRITING, 0, 10) == 0, 212);
    require(lock(file, SET_FOR_FILE, FOR_WRITING, 20, 10) == 0, 213);
    require(lock(other, SET_FOR_FILE, FOR_WRITING, 25, 1) == EAGAIN, 214);
    require(whole(file, ALONE) == 0 && whole(other, ALONE | AT_ONCE) == EAGAIN, 215);
    let own = number(GETPID);
    let child = call(FORK, [0; 6]);
    require(child >= 0, 216);
    if child == 0 {
        // The child has the same open files, but none of the process's locks.
        require(whole(file, ALONE | AT_ONCE) == 0, 217);
        require(lock(file, SET, FOR_WRITING, 9, 1) == EAGAIN, 218);
        let (result, record) = ask(file, LOOK, FOR_WRITING, 5, 0);
        require(result == 0 && record == [1, 0, 10, own], 219);
        require(ask(file, LOOK, FOR_WRITING, 10, 5).1[0] & 0xffff == FREE, 220);
        require(call(WRITE, [start, path, 1, 0, 0, 0]) == 1, 221);
        // The parent frees the bytes while this waits.
        require(lock(file, SET_AND_WAIT, FOR_WRITING, 0, 10) == 0, 222);
        exit(0);
    }
    let mut byte = 0u8;
    require(call(READ, [end, &raw mut byte as u64, 1, 0, 0, 0]) == 1, 223);
    // Closing any descriptor of the file ends the process's locks.
    let third = open();
    require(call(CLOSE, [third, 0, 0, 0, 0, 0]) == 0, 224);
    let mut status = 0u32;
    require(call(WAIT4, [child as u64, &raw mut status as u64, 0, 0, 0, 0]) == child, 225);
    core::hint::black_box(&mut status);
    if status != 0 {
        exit(u64::from(status >> 8));
    }
    require(lock(file, SET, FOR_WRITING, 0, 10) == 0, 226);
    require(call(CLOSE, [file, 0, 0, 0, 0, 0]) == 0, 227);
    require(whole(other, ALONE | AT_ONCE) == 0, 228);
    require(lock(other, SET_FOR_FILE, FOR_WRITING, 25, 1) == 0, 229);
    exit(0)
}

/// A timer and a signal wake a program that waits for both.
fn check_event_files() -> ! {
    const IN: u32 = 1;
    const MILLISECOND: u64 = 1_000_000;
    let epoll = call(EPOLL_CREATE1, [0; 6]) as u64;
    let timer = call(TIMERFD_CREATE, [1, 0, 0, 0, 0, 0]) as u64;
    let mask = 1u64 << (SIGUSR1 - 1);
    let address = &raw const mask as u64;
    require(call(RT_SIGPROCMASK, [0, address, 0, 8, 0, 0]) == 0, 120);
    let signals = call(SIGNALFD, [u64::MAX, address, 8, 0, 0, 0]) as u64;
    for (fd, data) in [(timer, 1), (signals, 2)] {
        let event = [IN, data, 0];
        require(call(EPOLL_CTL, [epoll, 1, fd, event.as_ptr() as u64, 0, 0]) == 0, 121);
    }
    require(look(epoll, 0).is_none(), 122);
    let times = [0, 20 * MILLISECOND, 0, 20 * MILLISECOND];
    require(call(TIMERFD_SETTIME, [timer, 0, times.as_ptr() as u64, 0, 0, 0]) == 0, 123);
    require(look(epoll, -1) == Some((IN, 1)), 124);
    let mut count = 0u64;
    let place = &raw mut count as u64;
    require(call(READ, [timer, place, 8, 0, 0, 0]) == 8 && count >= 1, 125);
    // This read has to wait for the timer.
    require(call(READ, [timer, place, 8, 0, 0, 0]) == 8 && count >= 1, 126);
    let stop = [0u64; 4];
    require(call(TIMERFD_SETTIME, [timer, 0, stop.as_ptr() as u64, 0, 0, 0]) == 0, 127);
    let own = number(GETPID);
    require(call(TGKILL, [own, own, SIGUSR1, 0, 0, 0]) == 0, 128);
    require(look(epoll, -1) == Some((IN, 2)), 129);
    let mut record = [0u32; 32];
    require(call(READ, [signals, record.as_mut_ptr() as u64, 128, 0, 0, 0]) == 128, 130);
    require(u64::from(record[0]) == SIGUSR1 && u64::from(record[3]) == own, 131);
    require(look(epoll, 0).is_none(), 132);

    // A signal with a value, and one that speaks of something else than a sender.
    let queue = |call_number: u64, process: u64, code: i32| {
        let mut information = [0u32; 32];
        information[2] = code as u32;
        information[4..8].copy_from_slice(&[own as u32, 0, 0x5678, 0x1234]);
        let address = information.as_ptr() as u64;
        match call_number {
            RT_SIGQUEUEINFO => call(RT_SIGQUEUEINFO, [process, SIGUSR1, address, 0, 0, 0]),
            _ => call(RT_TGSIGQUEUEINFO, [process, process, SIGUSR1, address, 0, 0]),
        }
    };
    for (number, code) in [(RT_SIGQUEUEINFO, -1), (RT_TGSIGQUEUEINFO, -1), (RT_TGSIGQUEUEINFO, 1)] {
        require(queue(number, own, code) == 0, 133);
        require(call(READ, [signals, record.as_mut_ptr() as u64, 128, 0, 0, 0]) == 128, 134);
        require(record[2] == code as u32 && u64::from(record[3]) == own && record[10] == 0x5678, 135);
        require(code > 0 || record[12..14] == [0x5678, 0x1234], 136);
        require(queue(number, 1, 0) == -1 && queue(number, 99999, -1) == -3, 137);
    }
    exit(0)
}

fn check_epoll() -> ! {
    const ADD: u64 = 1;
    const MODIFY: u64 = 3;
    const IN: u32 = 1;
    const HANG_UP: u32 = 0x10;
    const EDGE: u32 = 1 << 31;
    let create = || {
        let epoll = call(EPOLL_CREATE1, [0; 6]);
        require(epoll > 2, 102);
        epoll as u64
    };
    let control = |epoll: u64, operation: u64, fd: u64, events: u32, data: u64| {
        let event = [events, data as u32, (data >> 32) as u32];
        require(call(EPOLL_CTL, [epoll, operation, fd, event.as_ptr() as u64, 0, 0]) == 0, 103);
    };
    let (inner, outer) = (create(), create());
    let mut pipe = [0u32; 2];
    require(call(PIPE, [pipe.as_mut_ptr() as u64, 0, 0, 0, 0, 0]) == 0, 104);
    let [reader, writer] = pipe.map(u64::from);
    let data = 0x1234_5678_9abc_def0;
    control(inner, ADD, reader, IN | EDGE, data);
    control(outer, ADD, inner, IN, 5);
    require(look(outer, 0).is_none(), 105);
    write_byte(writer);
    require(look(outer, 0) == Some((IN, 5)), 106);
    require(look(inner, -1) == Some((IN, data)), 107);
    require(look(inner, 20).is_none() && look(outer, 0).is_none(), 108);
    write_byte(writer);
    require(look(inner, 0) == Some((IN, data)), 109);
    control(inner, MODIFY, reader, IN, 6);
    require(look(inner, 0) == Some((IN, 6)) && look(inner, 0) == Some((IN, 6)), 110);
    let mut bytes = [0u8; 8];
    require(call(READ, [reader, bytes.as_mut_ptr() as u64, 8, 0, 0, 0]) == 2, 111);
    COUNT.store(writer, SeqCst);
    start(0, write_later);
    require(look(outer, -1) == Some((IN, 5)), 112);
    join(0);
    // The end of the writers is an event, the end of the readers no longer.
    require(call(CLOSE, [writer, 0, 0, 0, 0, 0]) == 0, 113);
    require(look(inner, 0) == Some((IN | HANG_UP, 6)), 114);
    require(call(CLOSE, [reader, 0, 0, 0, 0, 0]) == 0, 115);
    require(look(inner, 0).is_none(), 116);
    exit(0)
}

/// Two threads take turns although neither calls the kernel.
fn take_turns() -> ! {
    start(0, answer);
    for round in 0..5 {
        GATE.store(2 * round + 1, SeqCst);
        spin_until(&GATE, 2 * round + 2);
    }
    exit(0)
}

/// End the process while the main thread waits.
extern "sysv64" fn end_process() -> ! {
    exit(9)
}

extern "sysv64" fn start_program() -> ! {
    let path = c"/bin/busybox";
    let arguments = [path.as_ptr(), c"sh".as_ptr(), c"-c".as_ptr(), c"exit 8".as_ptr(), core::ptr::null()];
    call(EXECVE, [path.as_ptr() as u64, arguments.as_ptr() as u64, 0, 0, 0, 0]);
    exit(85)
}

/// Outlive the main thread.
extern "sysv64" fn go_on() -> ! {
    for _ in 0..20 {
        number(SCHED_YIELD);
    }
    end_thread()
}

/// An ioctl of a graphics device on a record of words.
fn card<const WORDS: usize>(file: u64, number: u64, words: &mut [u32; WORDS], code: u64) {
    let request = 0xC000_6400 | (WORDS as u64 * 4) << 16 | number;
    require(call(IOCTL, [file, request, words.as_mut_ptr() as u64, 0, 0, 0]) == 0, code);
}

/// Let the graphics card fill a buffer with a color, in the language of its OpenGL, and
/// look at the result. A child does it again while the first file is still open.
fn paint() -> ! {
    paint_with(0x3F80_0000, 0, 0xFFFF_0000);
    let child = number(FORK) as i64;
    if child == 0 {
        paint_with(0, 0x3F80_0000, 0xFF00_00FF);
        exit(0);
    }
    let mut status = 0u32;
    require(call(WAIT4, [child as u64, (&raw mut status) as u64, 0, 0, 0, 0]) == child, 21);
    // SAFETY: a live word of this function.
    exit(u64::from(unsafe { (&raw const status).read_volatile() } >> 8))
}

/// `red` and `blue` are the bits of floating point numbers.
fn paint_with(red: u32, blue: u32, expected: u32) {
    const SHARED: u64 = 1;
    const WIDTH: u32 = 640;
    const HEIGHT: u32 = 480;
    const BYTES: u32 = WIDTH * HEIGHT * 4;
    let file = call(OPEN, [c"/dev/dri/renderD128".as_ptr() as u64, 2, 0, 0, 0, 0]);
    require(file > 2, 2);
    let file = file as u64;
    let mut value = 0u32;
    let place = (&raw mut value) as u64;
    card(file, 0x43, &mut [1, 0, place as u32, (place >> 32) as u32], 3);
    // SAFETY: a live word of this function.
    require(unsafe { (&raw const value).read_volatile() } == 1, 4);
    let mut description = [0u32; 64];
    let place = description.as_mut_ptr() as u64;
    card(file, 0x49, &mut [2, 0, place as u32, (place >> 32) as u32, 256, 0], 5);
    // SAFETY: a live word of this function. The first one is the version.
    require(unsafe { description.as_ptr().read_volatile() } != 0, 6);

    // A picture with blue in the lowest byte, into which the card may draw.
    let mut buffer = [2, 1, 1 << 1, WIDTH, HEIGHT, 1, 1, 0, 0, 0, 0, 0, BYTES, 0];
    card(file, 0x44, &mut buffer, 7);
    let [.., handle, resource, _, _] = buffer;
    let mut place = [0, 0, handle, 0];
    card(file, 0x41, &mut place, 8);
    let offset = u64::from(place[0]) | u64::from(place[1]) << 32;
    let address = call(MMAP, [0, u64::from(BYTES), 3, SHARED, file, offset]);
    require(address > 0, 9);
    let pixels = address as *const u32;

    // Look at the buffer as a surface, draw into that, and fill it.
    let commands = [
        5 << 16 | 8 << 8 | 1, 1, resource, 1, 0, 0,
        3 << 16 | 5, 1, 0, 1,
        8 << 16 | 7, 1 << 2, red, 0, blue, 0x3F80_0000, 0, 0, 0,
    ];
    let (work, buffers) = (commands.as_ptr() as u64, (&raw const handle) as u64);
    let mut request = [0u32; 16];
    [request[1], request[2], request[3]] = [commands.len() as u32 * 4, work as u32, (work >> 32) as u32];
    [request[4], request[5], request[6]] = [buffers as u32, (buffers >> 32) as u32, 1];
    // A descriptor tells when the card has finished.
    request[0] = 2;
    card(file, 0x42, &mut request, 10);
    let done = request[7];
    let mut wanted = [done, 1];
    require(call(POLL, [wanted.as_mut_ptr() as u64, 1, 5000, 0, 0, 0]) == 1, 19);
    // SAFETY: a live array of this function.
    require(unsafe { (&raw const wanted).read_volatile() } == [done, 1 | 1 << 16], 20);
    require(call(CLOSE, [u64::from(done), 0, 0, 0, 0, 0]) == 0, 22);
    card(file, 0x46, &mut [handle, 0, 0, 0, WIDTH, HEIGHT, 1, 0, 0, 0, 0], 11);
    card(file, 0x48, &mut [handle, 0], 12);
    for index in 0..(WIDTH * HEIGHT) as usize {
        // SAFETY: a pixel of the buffer that was just mapped.
        require(unsafe { pixels.add(index).read_volatile() } == expected, 13);
    }

    share(c"/dev/dri/renderD128", file, handle, BYTES, expected);

    // The memory stays until it is not mapped any more.
    card(file, 0x09, &mut [handle, 0], 14);
    // SAFETY: as above.
    require(unsafe { pixels.read_volatile() } == expected, 15);
    require(call(MUNMAP, [address as u64, u64::from(BYTES), 0, 0, 0, 0]) == 0, 16);
    require(call(MMAP, [0, 4096, 3, SHARED, file, offset]) < 0, 17);
    // The end of the program takes the rest.
    for _ in 0..100 {
        card(file, 0x44, &mut [2, 1, 1 << 1, 64, 64, 1, 1, 0, 0, 0, 0, 0, 64 * 64 * 4, 0], 18);
    }
}

/// An ioctl on a file of NVIDIA's driver, whose argument holds these words.
fn ask_driver<const WORDS: usize>(file: u64, number: u64, words: &mut [u32; WORDS]) -> i64 {
    let request = 3 << 30 | (WORDS as u64 * 4) << 16 | (b'F' as u64) << 8 | number;
    let result = call(IOCTL, [file, request, words.as_mut_ptr() as u64, 0, 0, 0]);
    // The kernel wrote behind the compiler's back.
    // SAFETY: the caller's array.
    *words = unsafe { (&raw const *words).read_volatile() };
    result
}

/// Ask the part of NVIDIA's driver that shows pictures on monitors, which has no monitor here.
fn check_monitors() {
    const NEXT_EVENT: u32 = 32;
    const ONE_CARD: u32 = 0;
    const CARD_WORDS: usize = 378;
    /// Where the answer about a card starts.
    const ANSWER: usize = 156;
    let file = call(OPEN, [c"/dev/nvidia-modeset".as_ptr() as u64, 2, 0, 0, 0, 0]);
    require(file > 2, 30);
    let file = file as u64;
    // Its requests say where the real one is.
    let ask = |kind: u32, words: &mut [u32]| {
        let place = words.as_mut_ptr() as u64;
        let request = [kind, words.len() as u32 * 4, place as u32, (place >> 32) as u32];
        call(IOCTL, [file, 3 << 30 | 16 << 16 | (b'm' as u64) << 8, request.as_ptr() as u64, 0, 0, 0])
    };
    let mut event = [7u32; 12];
    let result = ask(NEXT_EVENT, &mut event);
    // SAFETY: the array above, which the kernel wrote behind the compiler's back.
    require(result == 0 && unsafe { (&raw const event[2]).read_volatile() } & 0xFF == 0, 31);
    require(ask(NEXT_EVENT, &mut event[..11]) == -1, 32);
    require(call(IOCTL, [file, 3 << 30 | 16 << 16 | (b'm' as u64) << 8, 8, 0, 0, 0]) == -14, 33);
    require(call(IOCTL, [file, 3 << 30 | 16 << 16 | (b'm' as u64) << 8 | 1, 8, 0, 0, 0]) == -25, 34);
    // Another version is refused with 1, and the right one finds no card.
    for (version, expected) in [(b"595.112.08", 1), (b"595.112.07", 4)] {
        let mut card = [0u32; CARD_WORDS];
        for (index, letter) in version.iter().enumerate() {
            card[index / 4] |= u32::from(*letter) << (index % 4 * 8);
        }
        let result = ask(ONE_CARD, &mut card);
        // SAFETY: as above.
        require(result == -1 && unsafe { (&raw const card[ANSWER]).read_volatile() } == expected, 35);
    }
    let mut waited = [file | 3 << 32];
    require(call(POLL, [waited.as_mut_ptr() as u64, 1, 0, 0, 0, 0]) == 0, 36);
    require(call(MMAP, [0, 4096, 3, 1, file, 0]) == -22, 37);
    // The rest of the driver does not take it for one of its own files.
    require(ask_driver(file, 0x2B, &mut [0u32; 8]) == -25, 38);
    require(call(CLOSE, [file, 0, 0, 0, 0, 0]) == 0, 39);
}

/// Do what NVIDIA's libraries do first: compare the version, become a client and ask
/// for the cards, of which the emulator has none.
fn check_driver() -> ! {
    const VERSION: u64 = 210;
    const CARDS: u64 = 200;
    const CONTROL: u64 = 0x2A;
    const ALLOCATE: u64 = 0x2B;
    const NO_CARD: u32 = u32::MAX;
    check_monitors();
    let path = c"/dev/nvidiactl".as_ptr() as u64;
    let file = call(OPEN, [path, 2, 0, 0, 0, 0]);
    require(file > 2, 1);
    let file = file as u64;
    let mut version = [0u32; 18];
    for (index, letter) in b"595.112.07".iter().enumerate() {
        version[2 + index / 4] |= u32::from(*letter) << (index % 4 * 8);
    }
    let mut other = version;
    other[2] += 1;
    require(ask_driver(file, VERSION, &mut version) == 0 && version[1] == 1, 2);
    require(ask_driver(file, VERSION, &mut other) == -22, 3);
    // One card, whose record has 18 words.
    let mut card = [7u32; 18];
    require(ask_driver(file, CARDS, &mut card) == 0 && card == [0; 18], 4);
    require(ask_driver(file, CARDS, &mut [0u32; 5]) == -22, 5);

    // The driver chooses the client's number.
    let mut client = [0u32; 8];
    require(ask_driver(file, ALLOCATE, &mut client) == 0 && client[7] == 0 && client[2] != 0, 6);
    let client = client[2];
    // The list is where the request says, on two pages.
    let area = call(MMAP, [0, 8192, 3, 0x22, u64::MAX, 0]);
    require(area > 0, 7);
    let list = (area as u64 + 4096 - 64) as *mut [u32; 32];
    let ask = |place: u64| {
        let mut request = [client, client, 0x201, 0, place as u32, (place >> 32) as u32, 128, 0];
        require(ask_driver(file, CONTROL, &mut request) == 0, 8);
        request[7]
    };
    require(ask(list as u64) == 0, 9);
    // SAFETY: a part of the pages that were just mapped.
    require(unsafe { list.read_volatile() } == [NO_CARD; 32], 10);
    // The driver finds out that a program may not write somewhere.
    require(ask(8) != 0, 11);
    require(call(IOCTL, [file, 3 << 30 | 32 << 16 | (b'F' as u64) << 8 | CONTROL, 8, 0, 0, 0]) == -14, 12);
    // The driver has not said that this file has memory or news.
    require(call(MMAP, [0, 4096, 3, 1, file, 0]) == -22, 17);
    let mut waited = [file | 3 << 32];
    require(call(POLL, [waited.as_mut_ptr() as u64, 1, 0, 0, 0, 0]) == 0, 18);
    // The driver takes the program's memory for a card before it finds out that there is none.
    const TAKE_MEMORY: u64 = 0x4A;
    const BAD_ADDRESS: u32 = 0x1E;
    const ONLY_READS: u32 = 1 << 22;
    const BYTES: u64 = 40 << 20;
    let take = |place: u64, bytes: u64, rights: u32| {
        let mut request = [0u32; 46];
        (request[0], request[1], request[2], request[14]) = (client, 7, 27, rights);
        (request[16], request[17]) = (place as u32, (place >> 32) as u32);
        (request[18], request[19]) = ((bytes - 1) as u32, ((bytes - 1) >> 32) as u32);
        require(ask_driver(file, TAKE_MEMORY, &mut request) == 0, 19);
        request[5]
    };
    let own = call(MMAP, [0, BYTES, 3, 0x22, u64::MAX, 0]);
    require(own > 0, 20);
    let own = own as u64;
    let last = (own + BYTES - 8) as *mut u64;
    // SAFETY: the last word of the area that was just mapped.
    unsafe { last.write_volatile(0x1234) };
    for _ in 0..3 {
        require(!matches!(take(own, BYTES, 0), 0 | BAD_ADDRESS), 21);
    }
    // SAFETY: as above.
    require(unsafe { last.read_volatile() } == 0x1234, 22);
    require(call(MPROTECT, [own + BYTES - 4096, 4096, 1, 0, 0, 0]) == 0, 23);
    require(take(own, BYTES, 0) == BAD_ADDRESS, 24);
    require(!matches!(take(own, BYTES, ONLY_READS), 0 | BAD_ADDRESS), 25);
    require(call(MUNMAP, [own + 4096, 4096, 0, 0, 0, 0]) == 0, 26);
    require(take(own, BYTES, ONLY_READS) == BAD_ADDRESS && take(own, 4096, 0) != BAD_ADDRESS, 27);
    // A client belongs to its file. Another one cannot use it, and it ends with its file.
    let second = call(OPEN, [path, 2, 0, 0, 0, 0]);
    require(second > 2, 13);
    let mut request = [client, client, 0x201, 0, area as u32, (area as u64 >> 32) as u32, 128, 0];
    require(call(CLOSE, [file, 0, 0, 0, 0, 0]) == 0, 14);
    require(ask_driver(second as u64, CONTROL, &mut request) == 0 && request[7] != 0, 15);
    // What stays open is closed with the program, again and again.
    for _ in 0..50 {
        let more = call(OPEN, [path, 2, 0, 0, 0, 0]);
        require(more > 2 && ask_driver(more as u64, ALLOCATE, &mut [0u32; 8]) == 0, 16);
    }
    exit(0)
}

/// Show a green picture, then flip to one with a red left and a blue right
/// half, which a child keeps on the screen.
fn draw() -> ! {
    const SHARED: u64 = 1;
    let file = call(OPEN, [c"/dev/dri/card0".as_ptr() as u64, 2, 0, 0, 0, 0]);
    require(file > 2, 210);
    let file = file as u64;
    let mut connector = [0u32; 1];
    let mut resources = [0u32; 16];
    let place = connector.as_mut_ptr() as u64;
    [resources[4], resources[5], resources[10]] = [place as u32, (place >> 32) as u32, 1];
    card(file, 0xA0, &mut resources, 211);
    // The kernel wrote behind the compiler's back.
    // SAFETY: a live word of this function.
    let connector_id = unsafe { connector.as_ptr().read_volatile() };
    let mut mode = [0u32; 17];
    let mut information = [0u32; 20];
    let place = mode.as_mut_ptr() as u64;
    [information[2], information[3], information[8]] = [place as u32, (place >> 32) as u32, 1];
    information[12] = connector_id;
    card(file, 0xA7, &mut information, 212);
    // SAFETY: a live array of this function.
    let mode = unsafe { (&raw const mode).read_volatile() };
    let (width, height) = (mode[1] & 0xFFFF, mode[3] >> 16);
    require(width >= 640 && height >= 480, 213);
    let mut frames = [0u32; 2];
    for (index, frame) in frames.iter_mut().enumerate() {
        let mut buffer = [height, width, 32, 0, 0, 0, 0, 0];
        card(file, 0xB2, &mut buffer, 214);
        let [.., handle, pitch, bytes, _] = buffer;
        let mut offset = [handle, 0, 0, 0];
        card(file, 0xB3, &mut offset, 215);
        let offset = u64::from(offset[2]) | u64::from(offset[3]) << 32;
        let address = call(MMAP, [0, u64::from(bytes), 3, SHARED, file, offset]);
        require(address > 0, 216);
        for y in 0..height {
            for x in 0..width {
                let color = match (index, x < width / 2) {
                    (0, _) => 0x00FF00,
                    (_, true) => 0xFF0000,
                    _ => 0x0000FF,
                };
                let place = address as u64 + u64::from(y) * u64::from(pitch) + u64::from(x) * 4;
                // SAFETY: a pixel of the buffer that was just mapped.
                unsafe { (place as *mut u32).write_volatile(color) };
            }
        }
        if index == 1 {
            share(c"/dev/dri/card0", file, handle, bytes, 0xFF0000);
        }
        let mut description = [0, width, height, pitch, 32, 24, handle];
        card(file, 0xAE, &mut description, 217);
        *frame = description[0];
    }
    let mut screen = [0u32; 26];
    let place = (&raw const connector_id) as u64;
    [screen[0], screen[1], screen[2]] = [place as u32, (place >> 32) as u32, 1];
    [screen[3], screen[4], screen[8]] = [resources_crtc(file), frames[0], 1];
    for (slot, word) in screen.iter_mut().skip(9).zip(mode) {
        *slot = word;
    }
    card(file, 0xA2, &mut screen, 218);
    let mut flip = [screen[3], frames[1], 1, 0, 77, 0];
    card(file, 0xB0, &mut flip, 219);
    let mut event = [0u32; 8];
    require(call(READ, [file, event.as_mut_ptr() as u64, 32, 0, 0, 0]) == 32, 220);
    // SAFETY: a live array of this function.
    let event = unsafe { (&raw const event).read_volatile() };
    require((event[0], event[1], event[2]) == (2, 32, 77), 221);
    find_plane(file, frames[1]);
    // Switched off and on again, the screen has to show the same picture.
    for state in [3, 0] {
        card(file, 0xAB, &mut [state, 0, power_property(file, connector_id), connector_id], 224);
    }
    let child = call(FORK, [0; 6]);
    require(child >= 0, 222);
    if child == 0 {
        loop {
            call(PAUSE, [0; 6]);
        }
    }
    exit(0)
}

/// Hand a buffer to another open file of a card through a descriptor, and find
/// its first pixel there.
fn share(name: &core::ffi::CStr, file: u64, handle: u32, bytes: u32, color: u32) {
    const READ_ONLY: u64 = 1;
    const SHARED: u64 = 1;
    let mut export = [handle, 0x80002, 0];
    card(file, 0x2D, &mut export, 230);
    let fd = u64::from(export[2]);
    let mut again = [0, 0, export[2]];
    card(file, 0x2E, &mut again, 231);
    require(again[0] == handle, 232);
    let other = call(OPEN, [name.as_ptr() as u64, 2, 0, 0, 0, 0]);
    require(other > 2, 233);
    card(other as u64, 0x2E, &mut [0, 0, export[2]], 234);
    let address = call(MMAP, [0, u64::from(bytes), READ_ONLY, SHARED, fd, 0]);
    require(address > 0, 235);
    // SAFETY: a pixel of the buffer that was just mapped.
    require(unsafe { (address as *const u32).read_volatile() } == color, 236);
    for fd in [fd, other as u64] {
        require(call(CLOSE, [fd, 0, 0, 0, 0, 0]) == 0, 237);
    }
}

/// Compositors look for a plane this way. It has to show this picture.
fn find_plane(file: u64, frame: u32) {
    card(file, 0x0D, &mut [2, 0, 1, 0], 225);
    let mut id = [0u32; 1];
    let place = id.as_mut_ptr() as u64;
    let mut planes = [place as u32, (place >> 32) as u32, 1, 0];
    card(file, 0xB5, &mut planes, 226);
    // SAFETY: a live word of this function.
    let id = unsafe { id.as_ptr().read_volatile() };
    let mut plane = [id, 0, 0, 0, 0, 0, 0, 0];
    card(file, 0xB6, &mut plane, 227);
    // SAFETY: a live array of this function.
    let plane = unsafe { (&raw const plane).read_volatile() };
    require(plane[2] == frame && plane[5] != 0, 228);
}

/// The id of the only property of the connector.
fn power_property(file: u64, connector: u32) -> u32 {
    let mut id = [0u32; 1];
    let mut value = [0u64; 1];
    let (place, values) = (id.as_mut_ptr() as u64, value.as_mut_ptr() as u64);
    let mut properties = [
        place as u32, (place >> 32) as u32, values as u32, (values >> 32) as u32, 1, connector, 0, 0,
    ];
    card(file, 0xB9, &mut properties, 229);
    // SAFETY: a live word of this function.
    unsafe { id.as_ptr().read_volatile() }
}

/// The id of the part of the card that reads pictures for the screen.
fn resources_crtc(file: u64) -> u32 {
    let mut id = [0u32; 1];
    let mut resources = [0u32; 16];
    let place = id.as_mut_ptr() as u64;
    [resources[2], resources[3], resources[9]] = [place as u32, (place >> 32) as u32, 1];
    card(file, 0xA0, &mut resources, 223);
    // SAFETY: a live word of this function.
    unsafe { id.as_ptr().read_volatile() }
}

fn wait_forever() -> ! {
    futex(&GATE, WAIT, 0, [0; 3]);
    exit(86)
}

/// One step of a filter: code, the steps to skip if true or not, and a value.
type Step = (u16, u8, u8, u32);

const ALLOWED: u32 = 0x7fff_0000;

/// Give the system call `number` this answer and allow all others.
fn restrict(number: u64, answer: u32, flags: u64) -> i64 {
    let steps: [Step; 4] =
        [(0x20, 0, 0, 0), (0x15, 0, 1, number as u32), (6, 0, 0, answer), (6, 0, 0, ALLOWED)];
    let program = [4, steps.as_ptr() as u64];
    call(SECCOMP, [1, flags, program.as_ptr() as u64, 0, 0, 0])
}

/// How a child ends that does this.
fn status_of(child: fn() -> !) -> u32 {
    let pid = call(FORK, [0; 6]);
    if pid == 0 {
        child();
    }
    let mut status = 1u32;
    require(call(WAIT4, [pid as u64, &raw mut status as u64, 0, 0, 0, 0]) == pid, 201);
    status
}

/// A filter stopped a call. Look at what the kernel says about it, and give
/// the call another result.
extern "sysv64" fn answer_call(signal: u64, info: *const i32, context: *mut u64) {
    // SAFETY: the kernel passes a `siginfo_t` and a `ucontext_t`, whose words
    // 18 and 21 are RAX and RIP.
    unsafe {
        let info = core::slice::from_raw_parts(info, 8);
        require(signal == 31 && info[..3] == [31, 5, 1], 202);
        require(info[6] == SCHED_YIELD as i32 && info[7] as u32 == 0xc000_003e, 203);
        let address = info[4] as u32 as u64 | (info[5] as u64) << 32;
        require(address == context.add(21).read() && context.add(18).read() == SCHED_YIELD, 204);
        context.add(18).write(4242);
    }
}

/// Whether the kernel makes the calls of a program that asked for signals instead, if it is
/// zero. If it is one, they become signals.
static SELECTOR: AtomicU64 = AtomicU64::new(0);

/// As `answer_call`, for a program that wants this signal.
extern "sysv64" fn answer_own_call(signal: u64, info: *const i32, context: *mut u64) {
    // The calls of the handler are for the kernel.
    SELECTOR.store(0, SeqCst);
    // SAFETY: as above.
    unsafe {
        let info = core::slice::from_raw_parts(info, 8);
        require(signal == 31 && info[..3] == [31, 0, 2], 224);
        require(info[6] == SCHED_YIELD as i32 && context.add(18).read() == SCHED_YIELD, 225);
        context.add(18).write(4343);
    }
}

/// Get the calls outside a range of addresses as signals.
fn catch_own_calls(length: u64) {
    const SYSCALL_USER_DISPATCH: u64 = 59;
    let start = u64::from(length != 0);
    require(call(PRCTL, [SYSCALL_USER_DISPATCH, 1, start, length, SELECTOR.as_ptr() as u64, 0]) == 0, 226);
}

/// What Wine does for Windows programs that make the system calls of Windows.
fn check_own_calls() -> ! {
    let action = [answer_own_call as *const () as u64, SA_RESTORER | 4, restorer as *const () as u64, 0];
    require(call(RT_SIGACTION, [31, action.as_ptr() as u64, 0, 8, 0, 0]) == 0, 226);
    let own = number(GETPID);
    catch_own_calls(1 << 46);
    SELECTOR.store(1, SeqCst);
    require(number(GETPID) == own, 227);
    SELECTOR.store(0, SeqCst);
    catch_own_calls(0);
    require(number(GETPID) == own, 227);
    for _ in 0..3 {
        SELECTOR.store(1, SeqCst);
        require(number(SCHED_YIELD) == 4343, 228);
    }
    // A new process starts without it.
    let child = status_of(|| {
        SELECTOR.store(1, SeqCst);
        require(number(SCHED_YIELD) == 0, 229);
        exit(0)
    });
    require(child == 0, 229);
    let confused = status_of(|| {
        catch_own_calls(0);
        SELECTOR.store(2, SeqCst);
        number(GETPID);
        exit(0)
    });
    require(confused == 31, 230);
    exit(0)
}

extern "sysv64" fn call_at_gate() -> ! {
    futex(&GATE, WAIT, 0, [0; 3]);
    require(call(GETPPID, [0; 6]) == -7, 205);
    end_thread()
}

/// The word that GS leads to.
fn word_at_gs() -> u64 {
    let value;
    // SAFETY: every thread that asks has set GS to a live word.
    unsafe { asm!("mov {}, gs:[0]", out(reg) value, options(nostack, readonly)) };
    value
}

fn set_gs(word: &AtomicU64) {
    const SET_GS: u64 = 0x1001;
    require(call(ARCH_PRCTL, [SET_GS, word.as_ptr() as u64, 0, 0, 0, 0]) == 0, 193);
}

extern "sysv64" fn use_own_gs() -> ! {
    static WORD: AtomicU64 = AtomicU64::new(22);
    // A new thread starts with that of the one that made it.
    require(word_at_gs() == 11, 194);
    set_gs(&WORD);
    for round in 0..5 {
        spin_until(&GATE, 2 * round + 1);
        require(word_at_gs() == 22, 195);
        GATE.store(2 * round + 2, SeqCst);
    }
    end_thread()
}

static BREAKPOINTS: AtomicU64 = AtomicU64::new(0);

/// A program has stopped at an `int3`. It goes on behind it.
extern "sysv64" fn pass_breakpoint(signal: u64, info: *const i32, context: *const u64) {
    // SAFETY: the kernel passes a `siginfo_t` and a `ucontext_t`, whose words 21 and 25
    // are RIP and the number of the exception.
    unsafe {
        let info = core::slice::from_raw_parts(info, 6);
        require(signal == 5 && info[..3] == [5, 0, 0x80] && info[4..] == [0, 0], 224);
        let next = context.add(21).read() as *const u8;
        require(next.sub(1).read() == 0xcc && context.add(25).read() == 3, 225);
    }
    BREAKPOINTS.fetch_add(1, SeqCst);
}

fn stop_here() {
    // SAFETY: a handler comes back here, or the program ends.
    unsafe { asm!("int3") };
}

/// What Wine needs for Windows programs.
fn check_windows() -> ! {
    require(status_of(|| {
        stop_here();
        exit(0)
    }) == 5, 226);
    let action = [pass_breakpoint as *const () as u64, SA_RESTORER | 4, restorer as *const () as u64, 0];
    require(call(RT_SIGACTION, [5, action.as_ptr() as u64, 0, 8, 0, 0]) == 0, 227);
    stop_here();
    stop_here();
    require(BREAKPOINTS.load(SeqCst) == 2, 228);
    static WORD: AtomicU64 = AtomicU64::new(11);
    const ANONYMOUS: u64 = 0x22;
    const FIXED: u64 = 0x10;
    const WITHOUT_REPLACING: u64 = 0x10_0000;
    const NO_MEMORY: i64 = -12;
    set_gs(&WORD);
    start(0, use_own_gs);
    for round in 0..5 {
        require(word_at_gs() == 11, 195);
        GATE.store(2 * round + 1, SeqCst);
        spin_until(&GATE, 2 * round + 2);
    }
    join(0);
    require(word_at_gs() == 11, 195);

    // The end of a Windows program's addresses.
    let (last, size) = (0x7FFF_FE00_0000, 0x1FF_0000);
    require(call(MMAP, [last, size, 0, ANONYMOUS | WITHOUT_REPLACING, u64::MAX, 0]) == last as i64, 196);
    require(call(MUNMAP, [last, size, 0, 0, 0, 0]) == 0, 196);
    // The kernel is somewhere here, and no program can put its own memory there.
    let (low, size) = (0x1000_0000, 0xF000_0000);
    require(call(MMAP, [low, size, 3, ANONYMOUS | FIXED | 0x4000, u64::MAX, 0]) < 0, 197);
    require(call(MMAP, [low, size, 0, ANONYMOUS | FIXED, u64::MAX, 0]) == NO_MEMORY, 197);
    require(call(MUNMAP, [low, size, 0, 0, 0, 0]) == 0, 198);
    require(number(GETPID) != 0, 199);
    exit(0)
}

/// A 32-bit program makes the system calls that it knows.
fn check_narrow_program() -> ! {
    const NARROW: &core::ffi::CStr = c"/tests/narrow";
    let path = NARROW.as_ptr() as u64;
    let file = narrow_program::file();
    let written = call(OPEN, [path, 0o1101, 0o755, 0, 0, 0]);
    require(call(WRITE, [written as u64, file.as_ptr() as u64, file.len() as u64, 0, 0, 0]) == file.len() as i64, 90);
    require(call(CLOSE, [written as u64, 0, 0, 0, 0, 0]) == 0, 90);
    let status = status_of(|| {
        let path = NARROW.as_ptr() as u64;
        let arguments = [path, c"n".as_ptr() as u64, 0];
        call(EXECVE, [path, arguments.as_ptr() as u64, 0, 0, 0, 0]);
        exit(91)
    });
    call(UNLINK, [path, 0, 0, 0, 0, 0]);
    require(status & 0x7f == 0, 92);
    exit(status as u64 >> 8)
}

/// Filters decide about the system calls of a program and of what it starts.
fn check_restrictions() -> ! {
    const DENY: u32 = 0x0005_0000;
    const TRAP: u32 = 0x0003_0000;
    const KILL_PROCESS: u32 = 0x8000_0000;
    const SA_SIGINFO: u64 = 4;
    const EVERY_THREAD: u64 = 1;
    const NO_NEW_PRIVS: u64 = 38;
    const GET_MODE: u64 = 21;
    require(status_of(|| check_own_calls()) == 0, 231);
    // An ordinary user first has to do without programs that give more rights.
    let ordinary = status_of(|| {
        require(call(SETUID, [1000, 0, 0, 0, 0, 0]) == 0, 206);
        require(restrict(GETPPID, DENY | 7, 0) == -13, 207);
        require(call(PRCTL, [NO_NEW_PRIVS, 1, 0, 0, 0, 0]) == 0, 208);
        require(restrict(GETPPID, DENY | 7, 0) == 0 && number(GETPPID) as i64 == -7, 209);
        exit(0)
    });
    require(ordinary == 0, 210);
    let strict = status_of(|| {
        require(call(PRCTL, [22, 1, 0, 0, 0, 0]) == 0, 211);
        call(WRITE, [1, 0, 0, 0, 0, 0]);
        end_thread()
    });
    require(strict == 99 << 8, 212);
    let too_much = status_of(|| {
        call(PRCTL, [22, 1, 0, 0, 0, 0]);
        number(GETPID);
        exit(0)
    });
    require(too_much == 9, 213);

    require(call(SECCOMP, [1, 0, 0, 0, 0, 0]) == -14, 214);
    require(call(PRCTL, [GET_MODE, 0, 0, 0, 0, 0]) == 0, 215);
    start(0, call_at_gate);
    require(restrict(GETPPID, DENY | 7, EVERY_THREAD) == 0, 216);
    require(call(PRCTL, [GET_MODE, 0, 0, 0, 0, 0]) == 2, 217);
    GATE.store(1, SeqCst);
    futex(&GATE, WAKE, 1, [0; 3]);
    join(0);
    require(status_of(|| exit(-call(GETPPID, [0; 6]) as u64)) == 7 << 8, 218);

    let action = [answer_call as *const () as u64, SA_RESTORER | SA_SIGINFO, restorer as *const () as u64, 0];
    require(call(RT_SIGACTION, [31, action.as_ptr() as u64, 0, 8, 0, 0]) == 0, 219);
    require(restrict(SCHED_YIELD, TRAP | 5, 0) == 0 && number(SCHED_YIELD) == 4242, 220);
    // A program that is started keeps the filters but not the handler.
    let started = status_of(|| {
        let path = c"/tests/thread".as_ptr();
        let arguments = [path, c"xenon".as_ptr(), core::ptr::null()];
        call(EXECVE, [path as u64, arguments.as_ptr() as u64, 0, 0, 0, 0]);
        exit(1)
    });
    require(started == 31, 221);
    require(restrict(TIMES, KILL_PROCESS, 0) == 0, 222);
    let ended = status_of(|| {
        number(TIMES);
        exit(0)
    });
    require(ended == 31, 223);
    exit(0)
}

/// A file that was opened only to name it can be looked at and opened again, but
/// not read. The kernel wrote this one when it started.
fn check_names() {
    const O_PATH: u64 = 0x20_0000;
    const EBADF: i64 = -9;
    const FSTAT: u64 = 5;
    const FCNTL: u64 = 72;
    const UTIMENSAT: u64 = 280;
    const EMPTY_PATH: u64 = 0x1000;
    const GET_FLAGS: u64 = 3;
    let empty = c"".as_ptr() as u64;
    let mut place = [0u64; 32];
    let buffer = place.as_mut_ptr() as u64;
    let named = call(OPEN, [c"/hello.txt".as_ptr() as u64, O_PATH, 0, 0, 0, 0]);
    require(named > 0, 240);
    let file = named as u64;
    require(call(READ, [file, buffer, 8, 0, 0, 0]) == EBADF, 241);
    require(call(MMAP, [0, 4096, 1, 2, file, 0]) == EBADF, 242);
    require(call(UTIMENSAT, [file, 0, 0, 0, 0, 0]) == EBADF, 243);
    require(call(UTIMENSAT, [file, empty, 0, EMPTY_PATH, 0, 0]) == 0, 244);
    require(call(FCNTL, [file, GET_FLAGS, 0, 0, 0, 0]) as u64 & (O_PATH | 3) == O_PATH, 245);
    require(call(FSTAT, [file, buffer, 0, 0, 0, 0]) == 0, 246);
    let mut link = *b"/proc/self/fd/0\0";
    link[14] += file as u8;
    let opened = call(OPEN, [link.as_ptr() as u64, 0, 0, 0, 0, 0]);
    require(opened > 0 && call(READ, [opened as u64, buffer, 8, 0, 0, 0]) == 8, 247);
    // SAFETY: the kernel changed the live array.
    require(unsafe { (&raw const place[0]).read_volatile() }.to_le_bytes() == *b"Overwrit", 248);
    for file in [file, opened as u64] {
        require(call(CLOSE, [file, 0, 0, 0, 0, 0]) == 0, 249);
    }
    // The other flags mean nothing, so this makes no file.
    require(call(OPEN, [c"/hello.new".as_ptr() as u64, O_PATH | 0o101, 0o600, 0, 0, 0]) == -2, 250);
    require(call(OPEN, [c"/hello.txt".as_ptr() as u64, O_PATH | 0o20_0000, 0, 0, 0, 0]) == -20, 251);
}

/// Browsers reserve far more addresses than there is memory, and use parts of them.
fn check_reservation() {
    const SIZE: u64 = 1 << 40;
    const NO_RESERVE: u64 = 0x4022;
    let start = call(MMAP, [0, SIZE, 0, NO_RESERVE, u64::MAX, 0]);
    require(start > 0, 252);
    let part = start as u64 + SIZE / 3 & !0xfff;
    require(call(MPROTECT, [part, 8192, 3, 0, 0, 0]) == 0, 253);
    let word = (part + 4096) as *mut u64;
    // SAFETY: this part of the program's own mapping can be written.
    require(unsafe { word.read_volatile() } == 0, 254);
    // SAFETY: as above.
    unsafe { word.write_volatile(7) };
    require(call(MUNMAP, [start as u64, SIZE, 0, 0, 0, 0]) == 0, 255);
}

/// What one process does to the directories that it shares holds for the others,
/// also after it has ended.
fn check_directories() -> ! {
    check_names();
    check_reservation();
    let with_child = |act: &dyn Fn()| {
        let child = call(CLONE, [CLONE_FS | 17, 0, 0, 0, 0, 0]);
        if child == 0 {
            act();
            exit(0);
        }
        let mut status = 1u32;
        require(child > 0 && call(WAIT4, [child as u64, &raw mut status as u64, 0, 0, 0, 0]) == child, 230);
        require(status == 0, status as u64 >> 8);
    };
    let change = |number, path: &core::ffi::CStr| call(number, [path.as_ptr() as u64, 0, 0, 0, 0, 0]);
    let is_here = |start: &[u8]| {
        let mut path = [0u8; 64];
        let length = call(GETCWD, [path.as_mut_ptr() as u64, 64, 0, 0, 0, 0]);
        length > 0 && path.iter().zip(start).all(|(is, should)| is == should)
    };
    with_child(&|| {
        require(change(CHDIR, c"/proc/self/task") == 0, 231);
        call(UMASK, [0o77, 0, 0, 0, 0, 0]);
    });
    require(is_here(b"/proc/") && call(UMASK, [0o22, 0, 0, 0, 0, 0]) == 0o77, 232);
    with_child(&|| {
        require(call(UNSHARE, [CLONE_FS, 0, 0, 0, 0, 0]) == 0 && change(CHDIR, c"/tests") == 0, 233);
    });
    require(is_here(b"/proc/") && change(ACCESS, c"/tests") == 0, 234);
    // The root in the child's directory of `/proc` stays when the child has ended, and
    // then nothing can be found. This is how Firefox hides all files.
    with_child(&|| require(change(CHROOT, c"/proc/self/fdinfo") == 0 && change(CHDIR, c"/") == 0, 235));
    require(is_here(b"/\0"), 236);
    for path in [c"/tests", c"/proc", c"/dev/null", c"../../tests", c"0"] {
        require(change(ACCESS, path) < 0, 237);
    }
    exit(0)
}

/// Do something in a new process with these flags of `clone`, and wait for it.
fn with_process(flags: u64, act: &dyn Fn()) {
    let child = call(CLONE, [flags | 17, 0, 0, 0, 0, 0]);
    if child == 0 {
        act();
        exit(0);
    }
    require(child > 0, 240);
    let mut status = 1u32;
    require(call(WAIT4, [child as u64, &raw mut status as u64, 0, 0, 0, 0]) == child && status & 0x7f == 0, 241);
    require(status == 0, status as u64 >> 8);
}

fn start_again(kind: &core::ffi::CStr) -> ! {
    let path = c"/tests/thread".as_ptr();
    let arguments = [path, kind.as_ptr(), core::ptr::null()];
    call(EXECVE, [path as u64, arguments.as_ptr() as u64, 0, 0, 0, 0]);
    exit(242)
}

fn write_file(path: &core::ffi::CStr, text: &[u8]) -> bool {
    let file = call(OPEN, [path.as_ptr() as u64, 1, 0, 0, 0, 0]);
    let written = file >= 0 && call(WRITE, [file as u64, text.as_ptr() as u64, text.len() as u64, 0, 0, 0]) == text.len() as i64;
    call(CLOSE, [file as u64, 0, 0, 0, 0, 0]);
    written
}

/// The text of a link, which has a number for each namespace.
fn read_link(path: &core::ffi::CStr) -> Option<[u8; 32]> {
    let mut text = [0; 32];
    (call(READLINK, [path.as_ptr() as u64, text.as_mut_ptr() as u64, 32, 0, 0, 0]) > 0).then_some(text)
}

fn keep_numbers() {
    require(number(GETUID) == 65534 && number(GETGID) == 65534, 243);
    require(!write_file(c"/proc/self/uid_map", b"1000 0 1") && write_file(c"/proc/self/uid_map", b"1000 1000 1"), 244);
    require(!write_file(c"/proc/self/gid_map", b"1000 1000 1") && write_file(c"/proc/self/setgroups", b"deny"), 245);
    require(write_file(c"/proc/self/gid_map", b"1000 1000 1"), 246);
    require(number(GETUID) == 1000 && number(GETGID) == 1000, 247);
}

/// A program that sees only the processes that it starts, as the browser in Discord
/// does it for its pages.
fn check_processes() {
    const CHILD_SETTID: u64 = 0x100_0000;
    const PARENT_SETTID: u64 = 0x10_0000;
    let hides = NEW_USERS | NEW_PROCESSES;
    let kill = |process: u64, signal: u64| call(KILL, [process, signal, 0, 0, 0, 0]);
    let wait = || {
        loop {
            call(PAUSE, [0; 6]);
        }
    };
    let mut ends = [0u32; 2];
    require(call(PIPE2, [ends.as_mut_ptr() as u64, NONBLOCK, 0, 0, 0, 0]) == 0, 230);
    let [read, write] = ends.map(u64::from);
    let outside = number(GETPID);
    let (parent_word, child_word) = (AtomicU32::new(0), AtomicU32::new(0));
    let first = call(CLONE, [
        hides | PARENT_SETTID | CHILD_SETTID | 17, 0, parent_word.as_ptr() as u64, child_word.as_ptr() as u64, 0, 0,
    ]);
    if first == 0 {
        require([GETPID, GETTID, GETPPID].map(number) == [1, 1, 0] && child_word.load(SeqCst) == 1, 231);
        require(kill(outside, 0) == -3 || outside < 9, 232);
        // It cannot be ended from inside, unless it ends itself.
        require(kill(1, 9) == 0 && kill(1, 15) == 0, 233);
        with_process(0, &|| {
            require(number(GETPID) > 1 && number(GETPPID) == 1 && kill(1, 9) == 0, 234);
        });
        // This one still runs when its parent ends.
        let last = call(FORK, [0; 6]);
        if last == 0 {
            wait();
        }
        require(last > 1 && kill(last as u64, 0) == 0, 235);
        exit(0);
    }
    call(CLOSE, [write, 0, 0, 0, 0, 0]);
    require(first > 1 && parent_word.load(SeqCst) == first as u32, 236);
    let mut status = 1u32;
    let mut collect = |process: i64| call(WAIT4, [process as u64, &raw mut status as u64, 0, 0, 0, 0]) == process;
    require(collect(first), 237);
    // Then all others in there have ended too, and nobody can write into the pipe.
    let mut byte = 0u8;
    require(call(READ, [read, &raw mut byte as u64, 1, 0, 0, 0]) == 0, 238);
    call(CLOSE, [read, 0, 0, 0, 0, 0]);
    let first = call(CLONE, [hides | 17, 0, 0, 0, 0, 0]);
    if first == 0 {
        wait();
    }
    require(kill(first as u64, 15) == 0 && kill(first as u64, 9) == 0 && collect(first), 239);
    require(status == 9, 240);
}

/// A process that takes orphans, and one that ends with its parent. The first is started
/// for this, so that it has no other children.
fn check_orphans() {
    with_process(0, &|| {
        require(call(PRCTL, [TAKE_ORPHANS, 1, 0, 0, 0, 0]) == 0, 230);
        let own = number(GETPID);
        let mut ends = [0u32; 2];
        require(call(PIPE, [ends.as_mut_ptr() as u64, 0, 0, 0, 0, 0]) == 0, 231);
        let [read, write] = ends.map(u64::from);
        let mut byte = 0u8;
        let between = call(FORK, [0; 6]);
        if between == 0 {
            let parent = number(GETPID);
            let last = call(FORK, [0; 6]);
            if last == 0 {
                require(call(PRCTL, [PARENT_SIGNAL, 9, 0, 0, 0, 0]) == 0 && number(GETPPID) == parent, 232);
                call(WRITE, [write, &raw const byte as u64, 1, 0, 0, 0]);
                loop {
                    call(PAUSE, [0; 6]);
                }
            }
            // It ends when the other one is ready.
            require(call(READ, [read, &raw mut byte as u64, 1, 0, 0, 0]) == 1 && own == number(GETPPID), 233);
            exit(0);
        }
        let mut statuses = [1u32; 2];
        let mut others = 0;
        for _ in 0..2 {
            let mut status = 1u32;
            let ended = call(WAIT4, [u64::MAX, &raw mut status as u64, 0, 0, 0, 0]);
            require(ended > 0, 234);
            if ended == between { statuses[0] = status } else { (statuses[1], others) = (status, others + 1) }
        }
        require(statuses == [0, 9] && others == 1, 235);
        require(call(WAIT4, [u64::MAX, 0, 0, 0, 0, 0]) == -10, 236);
    });
}

const KEPT: u64 = 0x5AFE_C0DE;

/// Count without any system call, with a known number in a register.
extern "sysv64" fn count_alone() -> ! {
    // SAFETY: both words are live, and the thread ends afterwards.
    unsafe {
        asm!("mov r12, {kept}", "2:", "inc qword ptr [{count}]", "cmp dword ptr [{gate}], 0", "je 2b",
            kept = in(reg) KEPT, count = in(reg) COUNT.as_ptr(), gate = in(reg) GATE.as_ptr(), out("r12") _,
            options(nostack));
    }
    end_thread()
}

/// Look into another program the way a crash reporter does: stop its threads, read
/// their registers and memory, and let them go on.
fn look_into_another() -> ! {
    const PEEK_DATA: u64 = 2;
    const GET_REGISTERS: u64 = 12;
    const ATTACH: u64 = 16;
    const DETACH: u64 = 17;
    const GET_SET: u64 = 0x4204;
    const ALL: u64 = 0x4000_0000;
    let trace = |request: u64, thread: u64, address: u64, data: u64| call(PTRACE, [request, thread, address, data, 0, 0]);
    let sleep = || call(NANOSLEEP, [[0u64, 20_000_000].as_ptr() as u64, 0, 0, 0, 0, 0]);
    let mut ends = [0u32; 2];
    require(call(PIPE, [ends.as_mut_ptr() as u64, 0, 0, 0, 0, 0]) == 0, 150);
    let [read, write] = ends.map(u64::from);
    let child = call(FORK, [0; 6]) as u64;
    if child == 0 {
        let thread = start(0, count_alone);
        call(WRITE, [write, &raw const thread as u64, 8, 0, 0, 0]);
        futex(&GATE, WAIT, 0, [0; 3]);
        exit(0);
    }
    let mut thread = 0u64;
    require(call(READ, [read, &raw mut thread as u64, 8, 0, 0, 0]) == 8 && thread != child, 151);
    sleep();
    require(trace(ATTACH, number(GETPID), 0, 0) == -1 && trace(ATTACH, 1, 0, 0) == -1, 152);
    require(trace(GET_REGISTERS, thread, 0, 0) == -3, 153);

    let stop = |thread: u64| {
        require(trace(ATTACH, thread, 0, 0) == 0 && trace(ATTACH, thread, 0, 0) == -1, 154);
        let mut status = 0u32;
        require(call(WAIT4, [thread, &raw mut status as u64, ALL, 0, 0, 0]) == thread as i64 && status == 0x137f, 155);
    };
    let look = |thread: u64| {
        let mut registers = [0u64; 27];
        require(trace(GET_REGISTERS, thread, 0, registers.as_mut_ptr() as u64) == 0, 156);
        let mut again = [0u64; 28];
        let mut vector = [again.as_mut_ptr() as u64, 224];
        require(trace(GET_SET, thread, 1, vector.as_mut_ptr() as u64) == 0 && vector[1] == 216, 157);
        require(again[..27] == registers, 157);
        registers
    };
    let counted = || {
        let mut value = 0u64;
        require(trace(PEEK_DATA, thread, COUNT.as_ptr() as u64, &raw mut value as u64) == 0, 158);
        value
    };
    stop(thread);
    let program = count_alone as *const () as u64;
    let registers = look(thread);
    // R12, the call and the place in the program.
    require(registers[3] == KEPT && registers[15] == u64::MAX && registers[16].wrapping_sub(program) < 256, 159);
    let before = counted();
    sleep();
    require(before > 0 && counted() == before, 160);
    require(trace(PEEK_DATA, thread, 8, &raw const before as u64) == -5, 161);

    // The main thread waits for the futex, and still does so afterwards.
    stop(child);
    require(look(child)[15] == FUTEX, 162);
    let mut path = *b"/proc/00000/mem\0";
    let mut rest = child;
    for digit in path[6..11].iter_mut().rev() {
        *digit = b'0' + (rest % 10) as u8;
        rest /= 10;
    }
    // A number has no zeros in front.
    let first = 6 + path[6..10].iter().take_while(|&&digit| digit == b'0').count();
    path.copy_within(first.., 6);
    let memory = call(OPEN, [path.as_ptr() as u64, 0, 0, 0, 0, 0]) as u64;
    let mut value = 0u64;
    require(call(PREAD, [memory, &raw mut value as u64, 8, COUNT.as_ptr() as u64, 0, 0]) == 8 && value == before, 163);
    require(call(PREAD, [memory, &raw mut value as u64, 8, 8, 0, 0]) == -5, 164);

    require(trace(DETACH, child, 0, 0) == 0 && trace(DETACH, thread, 0, 0) == 0, 165);
    sleep();
    require(call(PREAD, [memory, &raw mut value as u64, 8, COUNT.as_ptr() as u64, 0, 0]) == 8 && value > before, 166);
    // Nothing keeps a thread that is stopped from being ended.
    stop(thread);
    require(call(KILL, [child, 9, 0, 0, 0, 0]) == 0, 167);
    let mut status = 0u32;
    require(call(WAIT4, [child, &raw mut status as u64, 0, 0, 0, 0]) == child as i64 && status == 9, 168);
    exit(0)
}

/// An ordinary user hides the users, the network and the files of the computer
/// from a program, in the same steps as Firefox.
fn check_namespaces() -> ! {
    let change = |number, path: &core::ffi::CStr| call(number, [path.as_ptr() as u64, 0, 0, 0, 0, 0]);
    require(number(GETUID) == 1000 && change(CHROOT, c"/") == -1, 248);
    require(call(CLONE, [NEW_USERS | CLONE_FS | 17, 0, 0, 0, 0, 0]) == -22, 236);
    // This is how Firefox finds out that it may.
    with_process(NEW_USERS, &|| {
        let own = number(GETPID);
        require(call(UNSHARE, [NEW_PROCESSES, 0, 0, 0, 0, 0]) == 0 && number(GETPID) == own, 249);
        with_process(0, &|| require(number(GETPID) == 1 && number(GETPPID) == 0, 238));
        // Nobody can follow the first one, which has ended.
        require(call(FORK, [0; 6]) == -12, 237);
    });
    check_processes();
    check_orphans();

    let name = *b"\x01\0\0probe";
    let server = call(SOCKET, [1, 1, 0, 0, 0, 0]) as u64;
    require(call(BIND, [server, name.as_ptr() as u64, 8, 0, 0, 0]) == 0 && call(LISTEN, [server, 4, 0, 0, 0, 0]) == 0, 250);
    let connect = |family: u64, address: &[u8]| {
        let socket = call(SOCKET, [family, 1, 0, 0, 0, 0]) as u64;
        call(CONNECT, [socket, address.as_ptr() as u64, address.len() as u64, 0, 0, 0])
    };
    let web = [2u8, 0, 0, 80, 127, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0];
    require(connect(1, &name) == 0 && connect(2, &web) == -111, 251);
    let before = [c"/proc/self/ns/user", c"/proc/self/ns/net", c"/proc/self/ns/ipc"].map(read_link);
    with_process(NEW_USERS | NEW_NETWORK | NEW_IPC, &|| {
        let after = [c"/proc/self/ns/user", c"/proc/self/ns/net", c"/proc/self/ns/ipc"].map(read_link);
        require(before.iter().zip(&after).all(|(before, after)| after.is_some() && before != after), 252);
        keep_numbers();
        require(connect(1, &name) == -111 && connect(2, &web) == -101, 253);
        with_process(CLONE_FS, &|| {
            require(change(CHROOT, c"/proc/self/fdinfo") == 0 && change(CHDIR, c"/") == 0, 254);
        });
        require(change(ACCESS, c"/tests") < 0 && change(ACCESS, c"/proc") < 0, 255);
    });
    // The rights in a namespace end with the program that made it.
    with_process(NEW_USERS, &|| {
        keep_numbers();
        require(change(CHROOT, c"/") == 0, 239);
        start_again(c"y");
    });
    exit(0)
}

/// Run the calling thread only on this processor.
fn stay_on(processor: u32) {
    let mask = 1u64 << processor;
    require(call(SCHED_SETAFFINITY, [0, 8, &raw const mask as u64, 0, 0, 0]) == 0, 160);
    let mut own = u32::MAX;
    require(call(GETCPU, [&raw mut own as u64, 0, 0, 0, 0, 0]) == 0, 161);
    // SAFETY: a valid local that the kernel has changed.
    require(unsafe { (&raw const own).read_volatile() } == processor, 162);
}

/// Odd numbers are the other thread's turn.
static TURN: AtomicU32 = AtomicU32::new(0);
const TURNS: u32 = 20000;

extern "sysv64" fn take_odd_turns() -> ! {
    stay_on(1);
    loop {
        let turn = TURN.load(SeqCst);
        if turn % 2 == 1 {
            TURN.store(turn + 1, SeqCst);
        }
        core::hint::spin_loop();
    }
}

/// Two threads that wait for each other without any system call. On one processor each
/// answer would take a whole turn, and the alarm would end the program.
fn check_at_the_same_time() -> ! {
    call(ALARM, [60, 0, 0, 0, 0, 0]);
    let mut mask = 0u64;
    require(call(SCHED_GETAFFINITY, [0, 8, &raw mut mask as u64, 0, 0, 0]) == 8, 163);
    // SAFETY: a valid local that the kernel has changed.
    let processors = unsafe { (&raw const mask).read_volatile() }.count_ones();
    require(processors >= 2, 164);
    for processor in (0..processors).rev() {
        stay_on(processor);
    }
    let other = start(0, take_odd_turns);
    while TURN.load(SeqCst) < 2 * TURNS {
        let turn = TURN.load(SeqCst);
        if turn % 2 == 0 {
            if turn % 1000 == 0 {
                // Move the other one while it computes. It must keep its registers.
                let mask = 1u64 << if turn % 2000 == 0 { processors - 1 } else { 1 };
                require(call(SCHED_SETAFFINITY, [other, 8, &raw const mask as u64, 0, 0, 0]) == 0, 168);
            }
            TURN.store(turn + 1, SeqCst);
        }
        core::hint::spin_loop();
    }
    // A child gets a copy of memory that the other thread is using.
    let child = call(FORK, [0; 6]);
    if child == 0 {
        exit(0);
    }
    let mut status = u32::MAX;
    require(call(WAIT4, [child as u64, &raw mut status as u64, 0, 0, 0, 0]) == child, 165);
    // SAFETY: as above.
    require(unsafe { (&raw const status).read_volatile() } == 0, 166);
    // The other thread still computes, on its processor.
    call(EXIT_GROUP, [0; 6]);
    exit(167)
}

extern "sysv64" fn run(stack: *const u64) -> ! {
    // SAFETY: the kernel puts the argument count and pointers here.
    let kind = unsafe {
        require(stack.read() == 2, 87);
        (stack.add(2).read() as *const u8).read()
    };
    match kind {
        b'a' => check_all(),
        b't' => take_turns(),
        b'P' => check_at_the_same_time(),
        b'm' => use_many_pipes(),
        b'w' => check_epoll(),
        b'n' => check_event_files(),
        b's' => check_sockets(),
        b'i' => check_news(),
        b'h' => check_handles(),
        b'o' => open_many_files(),
        b'c' => check_alarm(),
        b'k' => check_locks(),
        b'g' => share_deleted_file(),
        b'S' => check_semaphores(),
        b'M' => check_shared_memory(),
        b'F' => follow_files(),
        b'T' => check_library(stack),
        b'L' => check_inheriting_locks(),
        b'D' => check_many_descriptors(),
        b'r' => check_restrictions(),
        b'v' => check_directories(),
        b'W' => check_windows(),
        b'3' => check_narrow_program(),
        b'u' => {
            require(call(SETGROUPS, [0; 6]) == 0 && call(SETGID, [1000, 0, 0, 0, 0, 0]) == 0, 238);
            require(call(SETUID, [1000, 0, 0, 0, 0, 0]) == 0, 238);
            start_again(c"z")
        }
        b'z' => check_namespaces(),
        b'y' => {
            require(call(CHROOT, [c"/".as_ptr() as u64, 0, 0, 0, 0, 0]) == -1, 237);
            require(call(UNSHARE, [NEW_NETWORK, 0, 0, 0, 0, 0]) == -1, 237);
            exit(0)
        }
        b'x' => {
            require(call(GETPPID, [0; 6]) == -7, 224);
            number(SCHED_YIELD);
            exit(225)
        }
        b'd' => draw(),
        b'b' => look_into_another(),
        b'q' => paint(),
        b'j' => check_driver(),
        b'f' => loop {
            core::hint::spin_loop();
        },
        b'e' => {
            start(0, end_process);
            wait_forever()
        }
        b'p' => {
            start(0, start_program);
            wait_forever()
        }
        b'l' => {
            start(0, go_on);
            loop {
                call(EXIT, [6, 0, 0, 0, 0, 0]);
            }
        }
        _ => exit(88),
    }
}

#[unsafe(naked)]
#[no_mangle]
extern "sysv64" fn _start() -> ! {
    naked_asm!("mov rdi, rsp", "and rsp, -16", "call {}", "ud2", sym run);
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    exit(89)
}
