//! The freestanding user program embedded by the ELF loader smoke test.
//! This is compiled separately from the kernel and runs only at CPL3.
//! Every unexpected result traps in user mode.
#![no_std]
#![deny(unsafe_op_in_unsafe_fn)]

use core::arch::{asm, global_asm};

// Both negative QEMU tests patch exact instructions. The first SYSCALL
// returns at 0x400016, the write check traps at 0x40001b, and the exit
// SYSCALL returns at 0x4005b5. The linker pins just these two short stubs.
global_asm!(
    ".pushsection .entry, \"ax\"",
    ".global _start",
    "_start:",
    "mov eax, 1",
    "mov edi, 1",
    "mov esi, 0x400800",
    "mov edx, 7",
    "syscall",
    "cmp eax, 7",
    "je 2f",
    "ud2",
    "2: call exercise",
    "jmp exit_fixture",
    ".popsection",
    ".pushsection .exit, \"ax\"",
    "exit_fixture:",
    "mov eax, 60",
    "mov edi, 42",
    "syscall",
    "ud2",
    ".popsection",
);

#[used]
#[link_section = ".messages"]
static MESSAGES: [u8; 127] = *b"hello\r\n\0/hello.txt\0Overwritten in place by the Project Assembly OS.\nProject Assembly: CPL3 ext4 open/read verified /hello.txt\r\n";

const HELLO: usize = 0x400800;
const PATH: usize = HELLO + 8;
const FILE: usize = PATH + 11;
const FILE_LEN: usize = 49;
const MARKER: usize = FILE + FILE_LEN;

const O_RDWR: i64 = 2;
const O_CREAT: i64 = 0x40;
const O_EXCL: i64 = 0x80;
const NONBLOCK: i64 = 0x800;
const LARGEFILE: i64 = 0x8000;
const DIRECTORY: i64 = 0x10000;
const AT_EMPTY_PATH: i64 = 0x1000;
const SEEK_CUR: i64 = 1;
const SEEK_END: i64 = 2;
const ENOENT: i64 = -2;
const EEXIST: i64 = -17;
const ENOTDIR: i64 = -20;
const ERANGE: i64 = -34;

const READ: i64 = 0;
const WRITE: i64 = 1;
const OPEN: i64 = 2;
const CLOSE: i64 = 3;
const STAT: i64 = 4;
const FSTAT: i64 = 5;
const LSTAT: i64 = 6;
const LSEEK: i64 = 8;
const MMAP: i64 = 9;
const BRK: i64 = 12;
const RT_SIGPROCMASK: i64 = 14;
const PREAD: i64 = 17;
const PWRITE: i64 = 18;
const WRITEV: i64 = 20;
const DUP: i64 = 32;
const NANOSLEEP: i64 = 35;
const GETPID: i64 = 39;
const UNAME: i64 = 63;
const FCNTL: i64 = 72;
const FSYNC: i64 = 74;
const FDATASYNC: i64 = 75;
const FTRUNCATE: i64 = 77;
const GETCWD: i64 = 79;
const CHDIR: i64 = 80;
const FCHDIR: i64 = 81;
const MKDIR: i64 = 83;
const RMDIR: i64 = 84;
const CREAT: i64 = 85;
const UNLINK: i64 = 87;
const ARCH_PRCTL: i64 = 158;
const GETDENTS64: i64 = 217;
const SET_TID_ADDRESS: i64 = 218;
const CLOCK_GETTIME: i64 = 228;
const OPENAT: i64 = 257;
const NEWFSTATAT: i64 = 262;
const GETRANDOM: i64 = 318;
const STATX: i64 = 332;

// The kernel follows the Linux x86-64 integer register convention. Pass
// only the used arguments. SYSCALL destroys RCX and R11 and can access
// memory through any of the argument registers.
macro_rules! sys {
    ($nr:expr $(, $a:expr $(, $b:expr $(, $c:expr $(, $d:expr $(, $e:expr $(, $f:expr)?)?)?)?)?)?) => {{
        let result: i64;
        // SAFETY: callers use resident user buffers and immediate ABI values.
        unsafe {
            asm!("syscall", inlateout("rax") $nr => result,
                $(in("rdi") $a as i64, $(in("rsi") $b as i64, $(in("rdx") $c as i64,
                $(in("r10") $d as i64, $(in("r8") $e as i64, $(in("r9") $f as i64,)?)?)?)?)?)?
                lateout("rcx") _, lateout("r11") _, options(nostack));
        }
        result
    }};
}

#[inline(always)]
fn check(condition: bool) {
    if !condition {
        // SAFETY: deliberate, non-returning user exception on a failed check.
        unsafe { asm!("ud2", options(noreturn, nostack)) }
    }
}

// The 512-byte stack buffer is large enough for uname, statx and a batch
// of directory entries. Unaligned reads also cover packed directory names.
struct Buffer([u8; 512]);

impl Buffer {
    #[inline(always)]
    fn ptr(&mut self) -> *mut u8 {
        self.0.as_mut_ptr()
    }

    #[inline(always)]
    fn word(&self, at: usize) -> u64 {
        check(at <= 512 - 8);
        // SAFETY: all bytes are initialized and the full word fits.
        unsafe { self.0.as_ptr().add(at).cast::<u64>().read_unaligned() }
    }

    #[inline(always)]
    fn dword(&self, at: usize) -> u32 {
        self.word(at) as u32
    }
}

#[inline(always)]
fn close(fd: i64) {
    check(sys!(CLOSE, fd) == 0);
}

#[inline(never)]
#[link_section = ".process"]
fn process(b: &mut Buffer) {
    check(sys!(GETPID) == 1);
    check(sys!(UNAME, b.ptr()) == 0);
    check(sys!(ARCH_PRCTL, 0x1002, b.ptr()) == 0);
    let fs: u64;
    // SAFETY: ARCH_SET_FS just installed our live buffer as the FS base.
    unsafe { asm!("mov {}, fs:[0]", out(reg) fs, options(readonly, nostack)) };
    check(fs == b.word(0));
    check(sys!(CLOCK_GETTIME, 1, b.ptr()) == 0 && b.word(8) < 1_000_000_000);
    check(sys!(CLOCK_GETTIME, 0, b.ptr()) == 0 && b.word(0) > 1_700_000_000);
    check(sys!(SET_TID_ADDRESS, b.ptr()) == 1);
    check(sys!(GETRANDOM, b.ptr(), 16, 0) == 16);
    let end = sys!(BRK, 0) + 4096;
    check(sys!(BRK, end) == end);
    // SAFETY: the successful brk extended the private heap by one page.
    unsafe { ((end - 1) as *mut u8).write_volatile(0x5a) };
    let page = sys!(MMAP, 0, 4096, 3, 0x22, -1, 0);
    check(page > 0);
    // SAFETY: this is the returned anonymous writable page.
    unsafe { (page as *mut u8).write_volatile(0x5a) };
    let iov = [HELLO, 0usize];
    check(sys!(WRITEV, 1, iov.as_ptr(), 1) == 0);
    check(sys!(RT_SIGPROCMASK, 0, 0, b.ptr(), 8) == 0);
    let delay = [0u64, 1_000_000];
    check(sys!(NANOSLEEP, delay.as_ptr(), 0) == 0);
}

const LOST: &[u8] = b"lost+found\0";
const NESTED: &[u8] = b"lost+found/nested/link\0";
const CWD: &[u8] = b"/lost+found\0";
const PARENT: &[u8] = b"..\0";

#[inline(never)]
#[link_section = ".root"]
fn root_directory(b: &mut Buffer) -> u64 {
    check(sys!(OPEN, b"/\0".as_ptr(), DIRECTORY | NONBLOCK) == 3);
    check(sys!(FCNTL, 3, 3) == LARGEFILE | DIRECTORY | NONBLOCK);
    check(sys!(DUP, 3) == 4);
    check(sys!(FCNTL, 4, 4, 0) == 0);
    check(sys!(FCNTL, 3, 3) == LARGEFILE | DIRECTORY);
    close(4);
    check(sys!(FSTAT, 3, b.ptr()) == 0);
    let links = b.word(16);
    check(b.word(8) == 2 && (3..=18).contains(&links) && b.dword(24) & 0xf000 == 0x4000);
    check(sys!(STATX, 3, b"\0".as_ptr(), AT_EMPTY_PATH, 0x7ff, b.ptr()) == 0);
    check(b.word(32) == 2 && b.dword(16) == links as u32 && b.dword(28) & 0xf000 == 0x4000);
    let size = b.word(40);
    check(sys!(STAT, LOST.as_ptr(), b.ptr()) == 0);
    check(b.dword(24) & 0xf000 == 0x4000 && b.word(8) > 2);
    check(sys!(LSTAT, b"lost+found/..\0".as_ptr(), b.ptr()) == 0 && b.word(8) == 2);
    check(sys!(STAT, b"hello.txt/\0".as_ptr(), b.ptr()) == ENOTDIR);
    check(sys!(GETDENTS64, 3, b.ptr(), 24) == 24);
    check(b.word(0) == 2 && b.word(8) == 12 && b.0[18] == 4 && b.dword(19) == b'.' as u32);
    size
}

#[inline(never)]
#[link_section = ".walk"]
fn walk_directory(b: &mut Buffer, size: u64) {
    check(sys!(DUP, 3) == 4);
    check(sys!(LSEEK, 4, 0, SEEK_CUR) == 12);
    let mut offset = 12;
    let mut matches = 0;
    loop {
        let end = sys!(GETDENTS64, 4, b.ptr(), 512) as usize;
        check(end <= 512);
        if end == 0 { break }
        let mut at = 0;
        while at < end {
            check(at + 24 <= end);
            let len = b.word(at + 16) as u16 as usize;
            check(len >= 24 && len & 7 == 0 && at + len <= end);
            let next = b.word(at + 8);
            check(next > offset && next <= size);
            offset = next;
            if len == 32 && b.word(at + 19) == u64::from_le_bytes(*b"hello.tx")
                && b.0.get(at + 27..at + 29) == Some(b"t\0")
            {
                matches += 1;
            }
            at += len;
        }
    }
    check(matches == 1 && offset == size);
    check(sys!(LSEEK, 3, 0, SEEK_CUR) as u64 == size);
    close(4);
}

#[inline(always)]
fn cwd(b: &mut Buffer) {
    check(sys!(GETCWD, b.ptr(), 12) == 12);
    check(b.word(0) == u64::from_le_bytes(*b"/lost+fo") && b.dword(8) == u32::from_le_bytes(*b"und\0"));
}

#[inline(never)]
#[link_section = ".paths"]
fn directory_fds(b: &mut Buffer) {
    check(sys!(OPEN, LOST.as_ptr(), DIRECTORY) == 4);
    check(sys!(FSTAT, 4, b.ptr()) == 0);
    let inode = b.word(8);
    check(inode > 2);
    check(sys!(GETDENTS64, 4, b.ptr(), 24) == 24);
    check(b.word(0) == inode && b.0[18] == 4 && b.word(19) as u16 == b'.' as u16);
    check(sys!(OPENAT, 4, PARENT.as_ptr(), DIRECTORY) == 5);
    check(sys!(FSTAT, 5, b.ptr()) == 0 && b.word(8) == 2);
    close(5);
    check(sys!(FCHDIR, 4) == 0);
    close(4);
    check(sys!(GETCWD, b.ptr(), 11) == ERANGE);
    cwd(b);
    check(sys!(NEWFSTATAT, -100, 0, b.ptr(), AT_EMPTY_PATH) == 0 && b.word(8) > 2);
    check(sys!(CHDIR, PARENT.as_ptr()) == 0);
    check(sys!(GETCWD, b.ptr(), 2) == 2 && b.word(0) as u16 == b'/' as u16);
}

#[inline(never)]
#[link_section = ".nested"]
fn nested(b: &mut Buffer) {
    check(sys!(STAT, LOST.as_ptr(), b.ptr()) == 0);
    if b.word(16) == 2 { return }
    let fd = sys!(OPENAT, 3, NESTED.as_ptr(), 0);
    check(fd >= 0 && sys!(FSTAT, fd, b.ptr()) == 0);
    let size = b.word(48);
    b.0[48..56].fill(0xff);
    check(sys!(NEWFSTATAT, fd, 0, b.ptr(), AT_EMPTY_PATH) == 0 && b.word(48) == size);
    check(sys!(LSEEK, fd, 0, SEEK_END) as u64 == size);
    check(sys!(READ, fd, b.ptr(), 8) == 0);
    close(fd);
}

// The ext4 writeback fixture exercises both mapped and sparse growth. The
// starting sector count decides which block boundary to truncate through.
#[inline(never)]
#[link_section = ".mapped"]
fn mapped_writeback(b: &mut Buffer) {
    let fd = sys!(OPEN, NESTED.as_ptr(), O_RDWR);
    if fd == ENOENT {
        check(sys!(FSYNC, 4) == 0);
        return;
    }
    check(fd >= 0 && sys!(FSTAT, fd, b.ptr()) == 0);
    let size = b.dword(48);
    let at = if size >= 339 * 4096 { size + 4094 } else { 20478 };
    check(sys!(PWRITE, fd, b"XY12".as_ptr(), 4, at) == 4);
    check(sys!(FSYNC, fd) == 0 && sys!(FSTAT, fd, b.ptr()) == 0);
    if b.dword(48) < 339 * 4096 {
        let mut length = match b.0[64] {
            40 | 64 => 0,
            48 => 4097,
            _ => 4098,
        };
        loop {
            check(sys!(FTRUNCATE, fd, length) == 0 && sys!(FSYNC, fd) == 0);
            if length < 4097 { break }
            length = if length == 4097 { 0 } else { 4096 };
        }
    }
    close(fd);
}

#[inline(never)]
#[link_section = ".writeback"]
fn writeback(b: &mut Buffer) {
    check(sys!(OPEN, PATH, O_RDWR) == 4 && sys!(OPEN, PATH, 0) == 5);
    check(sys!(WRITE, 4, b"X".as_ptr(), 1) == 1);
    check(sys!(READ, 5, b.ptr(), 1) == 1 && b.0[0] == b'X');
    check(sys!(FDATASYNC, 4) == 0);
    check(sys!(PWRITE, 4, b"O".as_ptr(), 1, 0) == 1);
    check(sys!(LSEEK, 4, 0, SEEK_CUR) == 1);
    check(sys!(PREAD, 5, b.ptr(), 1, 0) == 1 && b.0[0] == b'O');
    mapped_writeback(b);
    check(sys!(PWRITE, 4, b"X".as_ptr(), 1, 4097) == 1);
    check(sys!(PREAD, 5, b.ptr(), 4, 4094) == 4 && b.dword(0) == 0x5800_0000);
    check(sys!(FSTAT, 5, b.ptr()) == 0 && b.word(48) == 4098);
    check(sys!(FTRUNCATE, 4, FILE_LEN) == 0);
    check(sys!(LSEEK, 5, 0, SEEK_END) == FILE_LEN as i64);
    check(sys!(FSYNC, 4) == 0);
    close(5);
    close(4);
}

#[inline(never)]
#[link_section = ".create"]
fn create_unlink(b: &mut Buffer) {
    let path = b"/lost+found/m403\0".as_ptr();
    let fd = sys!(CREAT, path, 0o666);
    check(fd >= 0 && sys!(WRITE, fd, b"X".as_ptr(), 1) == 1);
    close(fd);
    check(sys!(OPEN, path, O_CREAT | O_EXCL, 0) == EEXIST);
    let fd = sys!(OPEN, path, 0);
    check(fd >= 0 && sys!(UNLINK, path) == 0 && sys!(OPEN, path, 0) == ENOENT);
    check(sys!(FSTAT, fd, b.ptr()) == 0 && b.word(16) == 0);
    check(sys!(READ, fd, b.ptr(), 1) == 1 && b.0[0] == b'X');
    close(fd);
}

#[inline(never)]
#[link_section = ".growth"]
fn directory_growth(b: &mut Buffer) {
    check(sys!(FSTAT, 3, b.ptr()) == 0);
    if b.word(48) == 4096 {
        b.0[..255].fill(b'g');
        b.0[255] = 0;
        for first in b'A'..=b'P' {
            b.0[0] = first;
            let fd = sys!(OPENAT, 3, b.ptr(), O_CREAT | O_EXCL | 1, 0o600);
            check(fd >= 0);
            close(fd);
        }
        check(sys!(FSTAT, 3, b.ptr()) == 0 && b.word(48) == 8192);
        check(sys!(LSEEK, 3, 0, SEEK_CUR) == 4096);
        check(sys!(GETDENTS64, 3, b.ptr(), 288) == 280 && b.word(16) as u16 == 280);
        check(sys!(CHDIR, CWD.as_ptr()) == 0);
        cwd(b);
        check(sys!(FCHDIR, 3) == 0);
    }
    let path = b"/m406\0".as_ptr();
    check(sys!(MKDIR, path, 0o755) == 0 && sys!(MKDIR, path, 0o755) == EEXIST);
    check(sys!(STAT, path, b.ptr()) == 0 && b.word(16) == 2 && b.dword(24) & 0o170000 == 0o040000);
    check(sys!(RMDIR, path) == 0 && sys!(STAT, path, b.ptr()) == ENOENT);
    for _ in 0..600 {
        let fd = sys!(CREAT, path, 0o600);
        check(fd >= 0 && sys!(FTRUNCATE, fd, 8192) == 0);
        close(fd);
        check(sys!(UNLINK, path) == 0);
    }
}

#[inline(never)]
#[link_section = ".regular"]
fn regular_file(b: &mut Buffer) {
    check(sys!(OPENAT, 3, b"./\0".as_ptr(), DIRECTORY) == 4);
    close(4);
    check(sys!(OPENAT, 3, b"./hello.txt\0".as_ptr(), NONBLOCK) == 4);
    check(sys!(FCNTL, 4, 3) == LARGEFILE | NONBLOCK);
    check(sys!(FCNTL, 4, 4, 0) == 0 && sys!(FCNTL, 4, 3) == LARGEFILE);
    close(3);
    check(sys!(FSTAT, 4, b.ptr()) == 0);
    check(b.word(8) != 0 && b.word(16) == 1 && b.dword(24) == 0x81a4);
    check(b.dword(28) == 0 && b.dword(32) == 0 && b.word(48) == FILE_LEN as u64);
    check(b.dword(56) == 4096 && b.word(64) == 8);
    for length in [FILE_LEN, 5] {
        if length == 5 { check(sys!(LSEEK, 4, 0, 0) == 0); }
        check(sys!(READ, 4, b.ptr(), length) == length as i64);
        for i in 0..length {
            // SAFETY: both ranges contain at least length bytes, bounded by
            // the fixed file data in .messages and the larger stack buffer.
            unsafe { check(b.ptr().add(i).read() == ((FILE + i) as *const u8).read()) };
        }
    }
    check(sys!(WRITE, 1, MARKER, 59) == 59);
    close(4);
}

#[no_mangle]
#[link_section = ".exercise"]
pub extern "C" fn exercise() {
    let mut b = Buffer([0; 512]);
    process(&mut b);
    let size = root_directory(&mut b);
    walk_directory(&mut b, size);
    directory_fds(&mut b);
    writeback(&mut b);
    create_unlink(&mut b);
    directory_growth(&mut b);
    nested(&mut b);
    regular_file(&mut b);
}

// The standalone object has no C runtime. LLVM can lower a fill to memset.
#[no_mangle]
pub unsafe extern "C" fn memset(dst: *mut u8, value: i32, n: usize) -> *mut u8 {
    // SAFETY: LLVM supplies a writable n-byte range and the user ABI clears DF.
    unsafe { asm!("rep stosb", inout("rdi") dst => _, inout("rcx") n => _, in("al") value as u8, options(nostack)) };
    dst
}
