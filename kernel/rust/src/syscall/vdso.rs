//! The library that every 64-bit program gets from the kernel, as on Linux ("vDSO"). With it
//! the C library asks for the time without a system call: the functions read the
//! processor's clock and the page behind the library, which says how to understand it.
//!
//! The library and that page are one file in memory, mapped in all programs. They
//! calculate exactly as `clock.rs` does, so that both can be used in turn.

// The addresses in the library count from its first byte. Everything is in one section, so
// the assembler knows all of them.
core::arch::global_asm!(
    ".pushsection .rodata.vdso, \"a\", @progbits",
    ".balign 16",
    ".global kernel_vdso_library",
    "kernel_vdso_library:",
    ".Lvdso:",
    // The header: x86-64, a library, with two parts.
    ".byte 0x7f, 'E', 'L', 'F', 2, 1, 1, 0",
    ".quad 0",
    ".short 3, 62",
    ".long 1",
    ".quad 0, 64, 0",
    ".long 0",
    ".short 64, 56, 2, 64, 0, 0",
    // All of it to load, readable and executable.
    ".long 1, 5",
    ".quad 0, 0, 0, .Lvdso_end - .Lvdso, .Lvdso_end - .Lvdso, 4096",
    // What the loader reads.
    ".long 2, 4",
    ".quad .Lvdso_dynamic - .Lvdso, .Lvdso_dynamic - .Lvdso, .Lvdso_dynamic - .Lvdso, .Lvdso_dynamic_end - .Lvdso_dynamic, .Lvdso_dynamic_end - .Lvdso_dynamic, 8",
    // The names have one list.
    ".Lvdso_hashes:",
    ".long 1, 4, 1, 0, 2, 3, 0",
    ".balign 8",
    ".Lvdso_symbols:",
    ".quad 0, 0, 0",
    ".long .Lvdso_name_clock - .Lvdso_names",
    ".byte 0x12, 0",
    ".short 1",
    ".quad .Lvdso_clock - .Lvdso, .Lvdso_day - .Lvdso_clock",
    ".long .Lvdso_name_day - .Lvdso_names",
    ".byte 0x12, 0",
    ".short 1",
    ".quad .Lvdso_day - .Lvdso, .Lvdso_time - .Lvdso_day",
    ".long .Lvdso_name_time - .Lvdso_names",
    ".byte 0x12, 0",
    ".short 1",
    ".quad .Lvdso_time - .Lvdso, .Lvdso_time_end - .Lvdso_time",
    ".Lvdso_names:",
    ".byte 0",
    ".Lvdso_name_clock: .asciz \"__vdso_clock_gettime\"",
    ".Lvdso_name_day: .asciz \"__vdso_gettimeofday\"",
    ".Lvdso_name_time: .asciz \"__vdso_time\"",
    ".Lvdso_name_library: .asciz \"linux-vdso.so.1\"",
    ".Lvdso_name_version: .asciz \"LINUX_2.6\"",
    ".Lvdso_names_end:",
    ".balign 2",
    ".Lvdso_versions:",
    ".short 0, 2, 2, 2",
    ".balign 8",
    // The versions, with the hashes of their names.
    ".Lvdso_definitions:",
    ".short 1, 1, 1, 1",
    ".long 0x0deebfa1, 20, 28, .Lvdso_name_library - .Lvdso_names, 0",
    ".short 1, 0, 2, 1",
    ".long 0x03ae75f6, 20, 0, .Lvdso_name_version - .Lvdso_names, 0",
    ".balign 8",
    ".Lvdso_dynamic:",
    ".quad 14, .Lvdso_name_library - .Lvdso_names",
    ".quad 4, .Lvdso_hashes - .Lvdso",
    ".quad 5, .Lvdso_names - .Lvdso",
    ".quad 6, .Lvdso_symbols - .Lvdso",
    ".quad 10, .Lvdso_names_end - .Lvdso_names",
    ".quad 11, 24",
    ".quad 0x6ffffff0, .Lvdso_versions - .Lvdso",
    ".quad 0x6ffffffc, .Lvdso_definitions - .Lvdso",
    ".quad 0x6ffffffd, 2",
    ".quad 0, 0",
    ".Lvdso_dynamic_end:",
    ".balign 16",
    // clock_gettime(clock, timespec)
    ".Lvdso_clock:",
    "cmp edi, 7",
    "ja 2f",
    "mov ecx, edi",
    "mov eax, 1",
    "shl eax, cl",
    "test al, 0xF3", // Not the processor time of a process or thread.
    "jz 2f",
    "xor r10d, r10d",
    "test al, 0x21", // The two that tell the time of day.
    "jz 3f",
    "mov r10, [rip + .Lvdso + 4096 + 16]",
    "test r10, r10",
    "jz 2f",
    "3:",
    "push rax", // The stack stays aligned, and `pop` keeps the carry.
    "call .Lvdso_passed",
    "pop rax",
    "jc 2f",
    "add rdx, r10",
    "mov [rsi], rdx",
    "mov [rsi + 8], rcx",
    "xor eax, eax",
    "ret",
    "2:",
    "mov eax, 228",
    "syscall",
    "ret",
    ".balign 16",
    // gettimeofday(timeval, timezone)
    ".Lvdso_day:",
    "test rsi, rsi",
    "jnz 2f",
    "test rdi, rdi",
    "jz 2f",
    "push rax",
    "call .Lvdso_passed",
    "pop rax",
    "jc 2f",
    "add rdx, [rip + .Lvdso + 4096 + 16]",
    "mov [rdi], rdx",
    "mov eax, ecx",
    "xor edx, edx",
    "mov ecx, 1000",
    "div ecx",
    "mov [rdi + 8], rax",
    "xor eax, eax",
    "ret",
    "2:",
    "mov eax, 96",
    "syscall",
    "ret",
    ".balign 16",
    // time(seconds)
    ".Lvdso_time:",
    "push rax",
    "call .Lvdso_passed",
    "pop rax",
    "jc 2f",
    "mov rax, rdx",
    "add rax, [rip + .Lvdso + 4096 + 16]",
    "test rdi, rdi",
    "jz 3f",
    "mov [rdi], rax",
    "3:",
    "ret",
    "2:",
    "mov eax, 201",
    "syscall",
    "ret",
    ".Lvdso_time_end:",
    ".balign 16",
    // The time since the start: RDX seconds and RCX nanoseconds, or carry if it is not known.
    ".Lvdso_passed:",
    "mov r9, [rip + .Lvdso + 4096 + 8]",
    "cmp r9, 1",
    "jb 3f",
    "lfence", // The clock is read after what the program did before.
    "rdtsc",
    "shl rdx, 32",
    "or rax, rdx",
    "sub rax, [rip + .Lvdso + 4096]",
    "mov ecx, 1000000000",
    "mul rcx",
    "div r9",
    // Divided by 1,000,000,000, with a multiplication that is exact for all numbers.
    "mov rcx, rax",
    "shr rax, 9",
    "movabs rdx, 0x44B82FA09B5A53",
    "mul rdx",
    "shr rdx, 11",
    "imul rax, rdx, 1000000000",
    "sub rcx, rax",
    "clc",
    "3:",
    "ret",
    ".Lvdso_end:",
    ".org .Lvdso + 4096, 0",
    ".popsection",
);

const PAGE: usize = 4096;

extern "C" {
    static kernel_vdso_library: [u8; PAGE];
}

/// What the page behind the library holds: the processor's clock at the start of the
/// computer, how fast it goes, and the seconds of the time of day at the start.
type Times = [u64; 3];

#[cfg(target_os = "none")]
pub use kernel::{attach, is_library, tell_time};

#[cfg(target_os = "none")]
mod kernel {
    use super::*;
    use crate::mm::user_memory::kernel::with_current;
    use crate::mm::user_memory::memory_files::kernel::write;
    use crate::syscall::{clock_entry, mapping};

    const SIZE: u64 = 2 * PAGE as u64;

    /// The file in memory, and zero before the first program needed it.
    static mut FILE: u16 = 0;

    fn file() -> u16 {
        // SAFETY: system calls run one at a time.
        unsafe { (address!(FILE, *const u16)).read_volatile() }
    }

    /// Whether this file in memory is the library.
    pub fn is_library(file: u16) -> bool {
        file != 0 && file == self::file()
    }

    /// Write the page with the times. After every change of the time of day.
    pub fn tell_time() -> bool {
        let (base, hz, epoch) = clock_entry::clock_snapshot();
        let times: Times = [base, hz, epoch];
        let size = size_of::<Times>() as u64;
        // SAFETY: the words are the kernel's own.
        file() != 0 && unsafe { write(file(), PAGE as u64, size, times.as_ptr() as u64) } == size as i64
    }

    fn create() -> Option<u16> {
        let new = with_current(|space| space.new_open_area(SIZE))?;
        // SAFETY: as for `file`; the library is a whole page of the kernel's.
        let is_written = unsafe {
            (address!(FILE, *mut u16)).write_volatile(new);
            write(new, 0, PAGE as u64, address!(kernel_vdso_library)) == PAGE as i64
        };
        if is_written && tell_time() {
            return Some(new);
        }
        // SAFETY: as above.
        unsafe { (address!(FILE, *mut u16)).write_volatile(0) };
        with_current(|space| space.close_memory_file(new));
        None
    }

    /// Map the library for the program that the process starts. Returns its address, or
    /// zero if there is no room: the program then uses system calls.
    pub fn attach() -> u64 {
        let file = match file() {
            0 => create(),
            file => Some(file),
        };
        let start = file.map_or(0, |file| mapping::attach(file, SIZE, None, false, [false, true]));
        start.max(0) as u64
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use crate::syscall::clock;
    use core::arch::asm;

    /// The library as a program has it, with the page behind it.
    struct Mapped(u64);

    impl Mapped {
        fn new(times: Times) -> Self {
            let start: u64;
            // SAFETY: new memory: mmap(0, 8192, all rights, private and anonymous, -1, 0).
            unsafe {
                asm!("syscall", inlateout("rax") 9_u64 => start, in("rdi") 0, in("rsi") 2 * PAGE, in("rdx") 7,
                    in("r10") 0x22, in("r8") -1_i64, in("r9") 0, lateout("rcx") _, lateout("r11") _);
                assert!(start < 1 << 47);
                core::ptr::copy_nonoverlapping(&raw const kernel_vdso_library as *const u8, start as *mut u8, PAGE);
                ((start as usize + PAGE) as *mut Times).write(times);
            }
            Self(start)
        }

        fn at<T: Copy>(&self, offset: u64) -> T {
            assert!(offset as usize + size_of::<T>() <= PAGE);
            // SAFETY: within the library.
            unsafe { ((self.0 + offset) as *const T).read_unaligned() }
        }

        fn text(&self, offset: u64) -> String {
            (offset..).map(|at| self.at::<u8>(at)).take_while(|&byte| byte != 0).map(char::from).collect()
        }

        /// The value of this kind that the loader reads.
        fn value(&self, wanted: u64) -> u64 {
            let part = |index: u64| 64 + index * 56;
            assert_eq!((self.at::<u32>(part(0)), self.at::<u32>(part(1))), (1, 2));
            let start: u64 = self.at(part(1) + 8);
            let entries = (0..).map(|index| self.at::<[u64; 2]>(start + index * 16));
            entries.take_while(|entry| entry[0] != 0).find(|entry| entry[0] == wanted).unwrap()[1]
        }

        /// The address of a function, found through the list of names as the C library does.
        fn function(&self, name: &str) -> u64 {
            let (hashes, symbols, names) = (self.value(4), self.value(6), self.value(5));
            assert_eq!(self.at::<u32>(hashes), 1);
            let mut index: u32 = self.at(hashes + 8);
            while index != 0 {
                let symbol = symbols + u64::from(index) * self.value(11);
                if self.text(names + u64::from(self.at::<u32>(symbol))) == name {
                    assert_eq!(self.at::<u16>(self.value(0x6fff_fff0) + u64::from(index) * 2), 2);
                    return self.0 + self.at::<u64>(symbol + 8);
                }
                index = self.at(hashes + 12 + u64::from(index) * 4);
            }
            panic!("{name} is missing");
        }

        fn clock(&self, clock: u32) -> (i64, [u64; 2]) {
            let mut time = [u64::MAX; 2];
            // SAFETY: the function has this form, and its memory is executable.
            let result = unsafe {
                let function: extern "sysv64" fn(u32, *mut u64) -> i64 =
                    core::mem::transmute(self.function("__vdso_clock_gettime"));
                function(clock, time.as_mut_ptr())
            };
            (result, time)
        }
    }

    impl Drop for Mapped {
        fn drop(&mut self) {
            // SAFETY: nothing uses the memory any more.
            unsafe {
                asm!("syscall", inlateout("rax") 11_u64 => _, in("rdi") self.0, in("rsi") 2 * PAGE,
                    lateout("rcx") _, lateout("r11") _);
            }
        }
    }

    fn hash(name: &str) -> u32 {
        name.bytes().fold(0, |hash: u32, byte| {
            let next = (hash << 4).wrapping_add(byte.into());
            (next ^ (next & 0xf000_0000) >> 24) & 0x0fff_ffff
        })
    }

    #[test]
    fn the_loader_finds_its_name_and_version() {
        let library = Mapped::new([0; 3]);
        assert_eq!(library.at::<[u8; 5]>(0), *b"\x7fELF\x02");
        let names = library.value(5);
        assert_eq!(library.text(names + library.value(14)), "linux-vdso.so.1");
        let mut version = library.value(0x6fff_fffc);
        for (index, name) in [(1, "linux-vdso.so.1"), (2, "LINUX_2.6")] {
            assert_eq!(library.at::<u16>(version + 4), index);
            assert_eq!(library.at::<u32>(version + 8), hash(name));
            let text = version + u64::from(library.at::<u32>(version + 12));
            assert_eq!(library.text(names + u64::from(library.at::<u32>(text))), name);
            version += u64::from(library.at::<u32>(version + 16));
        }
    }

    #[test]
    fn it_tells_the_time_as_the_system_call_does() {
        let (hz, epoch) = (2_994_373_000, 1_700_000_000);
        // The computer started half an hour ago.
        let base = clock::read_tsc().wrapping_sub(hz * 1800 + 12_345);
        let library = Mapped::new([base, hz, epoch]);
        let system_call = |offset| {
            let mut time = [0_u64; 2];
            // SAFETY: the record is writable.
            unsafe { clock::kernel_user_clock_gettime(time.as_mut_ptr().cast(), base, hz, offset) };
            time
        };
        for (number, offset) in [(0, epoch), (1, 0), (4, 0), (5, epoch), (6, 0), (7, 0)] {
            for _ in 0..1000 {
                let before = system_call(offset);
                let (result, time) = library.clock(number);
                assert_eq!(result, 0);
                assert!(before <= time && time <= system_call(offset) && time[1] < 1_000_000_000);
            }
        }
        let mut day = [0_u64; 2];
        // SAFETY: the functions have these forms.
        let (result, seconds) = unsafe {
            let ask: extern "sysv64" fn(*mut u64, u64) -> i64 = core::mem::transmute(library.function("__vdso_gettimeofday"));
            let time: extern "sysv64" fn(*mut u64) -> u64 = core::mem::transmute(library.function("__vdso_time"));
            (ask(day.as_mut_ptr(), 0), time(core::ptr::null_mut()))
        };
        let after = system_call(epoch);
        assert_eq!(result, 0);
        assert!([day[0], day[1] * 1000] <= after && day[0] >= epoch + 1800 && day[1] < 1_000_000);
        assert!(day[0] <= seconds && seconds <= after[0]);
    }

    #[test]
    fn the_nanoseconds_are_exact_long_after_the_start() {
        // One tick is a nanosecond, so the time is the processor's clock itself.
        let library = Mapped::new([0, 1_000_000_000, 1]);
        for past in [0, 999_999_999, 1_000_000_000, 1 << 40, (1 << 62) + 511, u64::MAX - (1 << 50)] {
            let base = clock::read_tsc().wrapping_sub(past);
            // SAFETY: the page behind the library.
            unsafe { ((library.0 as usize + PAGE) as *mut u64).write_volatile(base) };
            let [seconds, rest] = library.clock(1).1;
            let passed = clock::read_tsc().wrapping_sub(base);
            let told = seconds * 1_000_000_000 + rest;
            assert!(rest < 1_000_000_000 && past <= told && told <= passed, "{past}: {told}");
        }
    }

    #[test]
    fn other_clocks_and_unknown_times_go_to_the_system_call() {
        // This is the system that runs the test, whose clocks these are.
        let library = Mapped::new([0, 0, 0]);
        for number in [0, 1, 2, 3] {
            let (result, time) = library.clock(number);
            assert!(result == 0 && time[1] < 1_000_000_000);
        }
        assert_eq!(library.clock(1 << 20).0, -22);
    }
}
