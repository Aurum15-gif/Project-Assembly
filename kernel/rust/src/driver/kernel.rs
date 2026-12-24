//! Load a driver and call it. It has page tables of its own, which programs never see,
//! and its own stack.

use super::program::{Part, Program};
use super::{BASE, PAGE, POOL, POOL_END, STACK, STACK_PAGES};
use crate::mm::user_memory::kernel::{alias, with_current};
use crate::serial::hardware::arch_serial_write_bytes;
use core::arch::naked_asm;

const EIO: i64 = -5;
const ENOEXEC: i64 = -8;
const ENOMEM: i64 = -12;
const EEXIST: i64 = -17;

/// Goes up with every change of `Services`.
const VERSION: u64 = 1;
const CAP_SYS_ADMIN: u32 = 21;

/// What a driver gets from the kernel: addresses of functions. drivers/kernel.h has the
/// same record and says what they do.
#[repr(C)]
struct Services {
    version: u64,
    print: u64,
    stop: u64,
    now: u64,
    take_pages: u64,
    return_pages: u64,
    random: u64,
    caller: u64,
}

#[repr(C)]
struct Caller {
    process: u32,
    thread: u32,
    user: u32,
    is_administrator: u32,
}

/// The page tables of the driver, or zero. There is only one driver.
static mut ROOT: u64 = 0;
/// The driver keeps this address.
static mut SERVICES: Services = Services {
    version: VERSION, print: 0, stop: 0, now: 0, take_pages: 0, return_pages: 0, random: 0, caller: 0,
};

unsafe extern "C" fn print(text: *const u8, length: u64) {
    // SAFETY: the driver passes its own text.
    unsafe { arch_serial_write_bytes(text, length as usize) }
}

unsafe extern "C" fn stop(text: *const u8, length: u64) -> ! {
    // SAFETY: as above.
    unsafe {
        print(text, length);
        print(c"\r\nProject Rust: a driver has failed. The computer stops.\r\n".as_ptr().cast(), 58);
    }
    crate::firmware::power::kernel::halt()
}

extern "C" fn now() -> u64 {
    let (base, hz, _) = crate::syscall::clock_entry::clock_snapshot();
    crate::syscall::adjtimex::elapsed_nanoseconds(base, hz)
}

/// The driver's page tables are in use while it runs, so it gets its pages in them.
extern "C" fn take_pages(count: u64) -> u64 {
    with_current(|space| {
        let start = space.find_driver_pages(POOL, POOL_END, count)?;
        for page in 0..count {
            if space.add_driver_page(start + page * PAGE, true, false).is_err() {
                space.remove_driver_pages(start, page);
                return None;
            }
        }
        Some(start)
    }).unwrap_or(0)
}

extern "C" fn return_pages(start: u64, count: u64) {
    if start >= POOL && count <= (POOL_END - POOL) / PAGE && start <= POOL_END - count * PAGE {
        with_current(|space| space.remove_driver_pages(start, count));
    }
}

extern "C" fn random() -> u64 {
    crate::syscall::getrandom::kernel_word()
}

unsafe extern "C" fn caller(answer: *mut Caller) {
    use crate::syscall::{credentials, task_identity};
    let caller = Caller {
        process: crate::process::kernel::current_pid(),
        thread: task_identity::current(task_identity::TID_OFFSET, 0) as u32,
        user: credentials::effective()[0],
        is_administrator: u32::from(credentials::current_effective_capabilities() & (1 << CAP_SYS_ADMIN) != 0),
    };
    // SAFETY: the driver passes a record of its own.
    unsafe { answer.write(caller) }
}

/// Call a function of the driver with one argument, on its page tables and its stack.
///
/// # Safety
/// The function is part of the driver with the page tables `root`, which map the kernel
/// as the current ones do, and no other call into the driver runs.
#[unsafe(naked)]
unsafe extern "sysv64" fn enter(function: u64, argument: u64, root: u64, stack: u64) -> i64 {
    naked_asm!(
        "push rbx",
        "push r12",
        "push r13",
        "mov rbx, rsp",
        "mov r12, cr3",
        "mov rax, rdi",
        "mov rdi, rsi",
        "mov cr3, rdx",
        "mov rsp, rcx",
        "cld",
        "call rax",
        "mov cr3, r12",
        "mov rsp, rbx",
        "pop r13",
        "pop r12",
        "pop rbx",
        "ret",
    )
}

/// Where the driver's file is.
#[derive(Clone, Copy)]
pub enum Source {
    /// At this row of the namespace, which someone keeps in use.
    File(u64),
    /// In the memory of the running program from this address on. All of it was checked
    /// and can be read.
    Memory(u64),
}

impl Source {
    /// Copy a part of the file to a page of the kernel.
    ///
    /// # Safety
    /// Only the caller uses the page at `to`. `count` is not more than a page, and the
    /// part lies in the file. The page tables of the running program are in use.
    unsafe fn read(self, place: u64, count: u64, to: u64) -> Result<(), i64> {
        match self {
            // SAFETY: guaranteed by the caller.
            Self::File(node) => unsafe { crate::syscall::read_ext4::read_exact(node, place, count, to) },
            Self::Memory(start) => {
                // SAFETY: as above. Only this processor runs programs, so none changes
                // its memory now.
                unsafe { core::ptr::copy_nonoverlapping((start + place) as *const u8, to as *mut u8, count as usize) };
                Ok(())
            }
        }
    }
}

/// Bring one part of the program to its place.
fn load_part(root: u64, source: Source, part: &Part) -> Result<(), i64> {
    for offset in (0..part.bytes).step_by(PAGE as usize) {
        let frame = with_current(|space| {
            space.root = root;
            space.add_driver_page(part.start + offset, part.may_write, part.may_execute)
        }).map_err(|_| ENOMEM)?;
        let count = part.bytes_in_file.saturating_sub(offset).min(PAGE);
        if count != 0 {
            // SAFETY: nothing else uses the new page. The header was checked: all parts
            // lie in the file.
            unsafe { source.read(part.place_in_file + offset, count, alias(frame))? };
        }
    }
    Ok(())
}

fn load_all(root: u64, source: Source, program: &Program) -> Result<(), i64> {
    for part in &program.parts {
        load_part(root, source, part)?;
    }
    for page in 0..STACK_PAGES {
        with_current(|space| {
            space.root = root;
            space.add_driver_page(STACK + page * PAGE, true, false)
        }).map_err(|_| ENOMEM)?;
    }
    Ok(())
}

/// Load a driver whose file has this size, and start it.
pub fn load(source: Source, size: u64) -> Result<(), i64> {
    // SAFETY: only the boot processor runs system calls, one at a time.
    if unsafe { address!(ROOT, *const u64).read() } != 0 {
        return Err(EEXIST);
    }
    let program = read_program(source, size)?;
    let root = with_current(|space| {
        // The tables behind this place must belong to the driver alone.
        if space.levels != 4 || !space.is_unused(BASE) {
            return Err(EIO);
        }
        space.without_user_pages().map_err(|_| ENOMEM)
    })?;
    let loaded = load_all(root, source, &program).and_then(|()| {
        // SAFETY: as above. The addresses are those of the functions that the record names.
        let services = unsafe {
            let services = address!(SERVICES, *mut Services);
            services.write(Services {
                version: VERSION, print: address!(fn print), stop: address!(fn stop), now: address!(fn now),
                take_pages: address!(fn take_pages), return_pages: address!(fn return_pages),
                random: address!(fn random), caller: address!(fn caller),
            });
            services as u64
        };
        // SAFETY: the driver was loaded just now. An administrator chose it.
        match unsafe { enter(program.entry, services, root, STACK + STACK_PAGES * PAGE) } {
            0 => Ok(()),
            error => Err(error.clamp(-4095, -1)),
        }
    });
    match loaded {
        // SAFETY: as above.
        Ok(()) => unsafe { address!(ROOT, *mut u64).write(root) },
        Err(_) => with_current(|space| space.free_driver(root, BASE)),
    }
    loaded
}

fn read_program(source: Source, size: u64) -> Result<Program, i64> {
    let frame = with_current(|space| space.new_page()).ok_or(ENOMEM)?;
    let bytes = size.min(PAGE);
    // SAFETY: the page is new.
    let program = unsafe { source.read(0, bytes, alias(frame)) }.and_then(|()| {
        // SAFETY: as above, and it was just filled.
        let start = unsafe { core::slice::from_raw_parts(alias(frame) as *const u8, bytes as usize) };
        Program::read(start, size).ok_or(ENOEXEC)
    });
    crate::mm::user_memory::kernel::free_frame(frame);
    program
}
