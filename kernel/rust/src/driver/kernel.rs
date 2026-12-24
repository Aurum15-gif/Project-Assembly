//! Load a driver and call it. It has page tables of its own, which programs never see,
//! and its own stack.

use super::program::{Part, Program};
use super::{BASE, PAGE, POOL, POOL_END, SHARED, SHARED_END, Schedule, STACK, STACK_PAGES};
use crate::bus::pci::{self, DisplayCard};
use crate::pci_info::PciInfo;
use crate::storage::pci_info_record;
use crate::syscall::screen::Picture;
use crate::mm::user_memory::kernel::{alias, with_current};
use crate::mm::user_memory::{Access, CardMemory, Error};
use crate::serial::hardware::arch_serial_write_bytes;
use core::arch::naked_asm;

const EFAULT: i64 = -14;
const ENODEV: i64 = -19;
const EINVAL: i64 = -22;
const EIO: i64 = -5;
const ENOEXEC: i64 = -8;
const ENOMEM: i64 = -12;
const EEXIST: i64 = -17;

/// Goes up with every change of `Services`.
const VERSION: u64 = 8;
/// The size of the bridge.
const BRIDGE_PAGES: u64 = 16;
const BRIDGE_BYTES: u64 = BRIDGE_PAGES * PAGE;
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
    read_program: u64,
    write_program: u64,
    find_file: u64,
    find_card: u64,
    read_config: u64,
    write_config: u64,
    show_device: u64,
    take_card_pages: u64,
    find_physical: u64,
    schedule: u64,
    find_path: u64,
    read_file: u64,
    find_picture: u64,
    tell: u64,
    keep_pages: u64,
    leave_pages: u64,
}

/// What the kernel wants from the driver; also in drivers/kernel.h.
#[repr(C)]
struct Call {
    what: u32,
    number: u32,
    file: u64,
    argument: u64,
}

const START: u32 = 0;
const OPEN: u32 = 1;
const CLOSE: u32 = 2;
const CONTROL: u32 = 3;
const WORK: u32 = 4;
const MAP: u32 = 5;

/// What a program gets that maps the driver's file, before its parts, of which each has a real
/// address and bytes; also in drivers/kernel.h.
#[repr(C)]
struct Mapping {
    offset: u64,
    bytes: u64,
    caching: u32,
    is_device: u32,
    may_write: u32,
    count: u32,
}

const MOST_PARTS: usize = (BRIDGE_BYTES as usize - size_of::<Mapping>()) / size_of::<[u64; 2]>();

#[repr(C)]
struct Caller {
    process: u32,
    thread: u32,
    user: u32,
    is_administrator: u32,
}

/// The page tables of the driver, or zero. There is only one driver.
static mut ROOT: u64 = 0;
/// Where its code starts.
static mut ENTRY: u64 = 0;
/// Whether it has a card.
static mut HAS_CARD: bool = false;
/// Pages in a row through which the driver and programs pass bytes, because no page tables have
/// the memory of both.
static mut BRIDGE: u64 = 0;
/// The stack and the page tables that were in use before the driver was called.
static mut OUTSIDE: [u64; 2] = [0; 2];
static mut CALL: Call = Call { what: 0, number: 0, file: 0, argument: 0 };
/// The driver and its device write here.
static mut SCHEDULE: Schedule = Schedule::NOTHING;
/// The driver keeps this address.
static mut SERVICES: Services = Services {
    version: VERSION, print: 0, stop: 0, now: 0, take_pages: 0, return_pages: 0, random: 0, caller: 0,
    read_program: 0, write_program: 0, find_file: 0,
    find_card: 0, read_config: 0, write_config: 0, show_device: 0, take_card_pages: 0, find_physical: 0, schedule: 0,
    find_path: 0, read_file: 0, find_picture: 0, tell: 0, keep_pages: 0, leave_pages: 0,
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
    if (SHARED..SHARED_END).contains(&start) && count <= (SHARED_END - start) / PAGE {
        // What was written must be there before others get the pages.
        // SAFETY: this only waits.
        unsafe { core::arch::asm!("sfence", options(nostack, preserves_flags)) };
        with_current(|space| space.remove_driver_pages(start, count));
    } else if start >= POOL && count <= (POOL_END - POOL) / PAGE && start <= POOL_END - count * PAGE {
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

/// Copy from the running program to the bridge. Runs outside of the driver.
unsafe extern "C" fn fetch(from: u64, bridge: u64, count: u64) -> i64 {
    if crate::syscall::plan_query::kernel_user_range_readable(from, count) == 0 {
        return EFAULT;
    }
    // SAFETY: the range was just checked, and the bridge has room.
    unsafe { core::ptr::copy_nonoverlapping(from as *const u8, bridge as *mut u8, count as usize) };
    0
}

/// The way back.
unsafe extern "C" fn deliver(to: u64, bridge: u64, count: u64) -> i64 {
    if crate::syscall::plan_query::kernel_user_range_writable(to, count) == 0 {
        return EFAULT;
    }
    // SAFETY: as above.
    unsafe { core::ptr::copy_nonoverlapping(bridge as *const u8, to as *mut u8, count as usize) };
    0
}

/// Keep pages of the running program and write their real addresses to the bridge. The
/// highest bit of `count` says whether the card may write to them. Runs outside of the driver.
unsafe extern "C" fn keep_part(from: u64, bridge: u64, count: u64) -> i64 {
    let (count, write) = (count & !CARD_WRITES, count & CARD_WRITES != 0);
    let bridge = bridge as *mut u64;
    for number in 0..count {
        let kept = with_current(|space| space.keep_for_card(from.wrapping_add(number * PAGE), write));
        match kept {
            // SAFETY: the bridge has room for a part.
            Ok(address) => unsafe { bridge.add(number as usize).write(address) },
            Err(error) => {
                // SAFETY: these were just written.
                let kept = unsafe { core::slice::from_raw_parts(bridge, number as usize) };
                with_current(|space| space.leave_from_card(kept));
                return if error == Error::NoMemory { ENOMEM } else { EFAULT };
            }
        }
    }
    0
}

const CARD_WRITES: u64 = 1 << 63;

unsafe extern "C" fn keep_pages(from: u64, count: u64, may_write: i32, addresses: *mut u64) -> i64 {
    // SAFETY: only the boot processor calls the driver, one call at a time.
    let bridge = unsafe { address!(BRIDGE, *const u64).read() };
    let write = if may_write != 0 { CARD_WRITES } else { 0 };
    let mut done = 0;
    while done < count {
        let part = (count - done).min(BRIDGE_BYTES / 8);
        // SAFETY: the driver runs, and its list has room for all pages.
        unsafe {
            let result = leave(address!(fn keep_part), from.wrapping_add(done * PAGE), bridge, part | write);
            if result != 0 {
                leave_pages(addresses, done);
                return result;
            }
            core::ptr::copy_nonoverlapping(bridge as *const u64, addresses.add(done as usize), part as usize);
        }
        done += part;
    }
    0
}

unsafe extern "C" fn leave_pages(addresses: *const u64, count: u64) {
    // SAFETY: the driver passes a list that `keep_pages` filled.
    let addresses = unsafe { core::slice::from_raw_parts(addresses, count as usize) };
    with_current(|space| space.leave_from_card(addresses));
}

/// Call `fetch` or `deliver` for each part of a range that fits in the bridge. `each` runs
/// before or after it, with the bridge, the place in the range and the bytes.
fn cross(program: u64, count: u64, function: u64, before: impl Fn(u64, u64, u64), after: impl Fn(u64, u64, u64)) -> i64 {
    // SAFETY: only the boot processor calls the driver, one call at a time.
    let bridge = unsafe { address!(BRIDGE, *const u64).read() };
    let mut place = 0;
    while place < count {
        let part = (count - place).min(BRIDGE_BYTES);
        before(bridge, place, part);
        // SAFETY: the driver runs, so the stack and page tables of its caller are known.
        let result = unsafe { leave(function, program.wrapping_add(place), bridge, part) };
        if result != 0 {
            return result;
        }
        after(bridge, place, part);
        place += part;
    }
    0
}

unsafe extern "C" fn read_program(to: u64, from: u64, count: u64) -> i64 {
    cross(from, count, address!(fn fetch), |_, _, _| {}, |bridge, place, part| {
        // SAFETY: the driver passes memory of its own of this size.
        unsafe { core::ptr::copy_nonoverlapping(bridge as *const u8, (to + place) as *mut u8, part as usize) }
    })
}

unsafe extern "C" fn write_program(to: u64, from: u64, count: u64) -> i64 {
    cross(to, count, address!(fn deliver), |bridge, place, part| {
        // SAFETY: as above.
        unsafe { core::ptr::copy_nonoverlapping((from + place) as *const u8, bridge as *mut u8, part as usize) }
    }, |_, _, _| {})
}

extern "C" fn find_file(descriptor: u32) -> u64 {
    let state = crate::syscall::fd_table::kernel_user_fd_state_impl(u64::from(descriptor));
    crate::syscall::event_files::driver_file(state).unwrap_or(0)
}

extern "C" fn tell(file: u64, news: u32) {
    crate::syscall::event_files::tell_driver_file(file, news);
}

/// Find the file with the path in the bridge, and leave its size there. Runs outside of the
/// driver.
unsafe extern "C" fn resolve_outside(bridge: u64, length: u64) -> i64 {
    // SAFETY: the bridge has the path. Only the boot processor runs system calls, one at a
    // time, and it copies the path before it uses the disk.
    unsafe {
        let path = core::slice::from_raw_parts(bridge as *const u8, length as usize);
        match crate::fs::ext4_path::resolve_from_top(path) {
            Ok(node) => match crate::fs::ext4_user::ext4_user_regular_file_size(node) {
                size if size < 0 => size,
                size => {
                    (bridge as *mut i64).write(size);
                    node as i64
                }
            },
            Err(error) => error,
        }
    }
}

unsafe extern "C" fn find_path(path: *const u8, bytes: *mut u64) -> i64 {
    // SAFETY: the driver passes a text that ends with a zero, and a word of its own. The
    // bridge is longer than any path of the driver.
    unsafe {
        let bridge = address!(BRIDGE, *const u64).read();
        let length = core::ffi::CStr::from_ptr(path.cast()).count_bytes() as u64;
        if length > PAGE {
            return EINVAL;
        }
        core::ptr::copy_nonoverlapping(path, bridge as *mut u8, length as usize);
        let node = leave(address!(fn resolve_outside), bridge, length, 0);
        if node >= 0 {
            bytes.write((bridge as *const u64).read());
        }
        node
    }
}

/// Read a part of a file to the bridge. Runs outside of the driver.
unsafe extern "C" fn read_outside(place: u64, node: u64, count: u64) -> i64 {
    // SAFETY: the bridge has room for the part. The call in progress has found the file and
    // looks for no other one, so it is still at its row.
    unsafe {
        let bridge = address!(BRIDGE, *const u64).read();
        crate::syscall::read_ext4::read_exact(node, place, count, bridge).err().unwrap_or(0)
    }
}

unsafe extern "C" fn read_file(node: u64, to: u64, count: u64) -> i64 {
    // SAFETY: only the boot processor calls the driver, one call at a time.
    let bridge = unsafe { address!(BRIDGE, *const u64).read() };
    let mut place = 0;
    while place < count {
        let part = (count - place).min(BRIDGE_BYTES);
        // SAFETY: the driver runs, and it passes memory of its own of this size.
        let result = unsafe { leave(address!(fn read_outside), place, node, part) };
        if result != 0 {
            return result;
        }
        // SAFETY: as above.
        unsafe { core::ptr::copy_nonoverlapping(bridge as *const u8, (to + place) as *mut u8, part as usize) };
        place += part;
    }
    0
}

unsafe extern "C" fn find_picture(answer: *mut Picture) {
    // SAFETY: the driver passes a record of its own.
    unsafe { answer.write(crate::syscall::screen::kernel::picture()) }
}

unsafe extern "C" fn find_card(vendor: u32, answer: *mut DisplayCard) -> i64 {
    // SAFETY: startup has filled in this resident record. Nobody draws while the driver
    // runs. It passes a record of its own.
    unsafe {
        match pci::pci_find_display(&*(address!(pci_info_record, *const PciInfo)), vendor) {
            Some(card) => {
                answer.write(card);
                0
            }
            None => ENODEV,
        }
    }
}

unsafe extern "C" fn read_config(place: u32, offset: u32, answer: *mut u32) -> i64 {
    match pci::pci_read(place, offset) {
        Some(value) => {
            // SAFETY: the driver passes a word of its own.
            unsafe { answer.write(value) };
            0
        }
        None => EINVAL,
    }
}

unsafe extern "C" fn write_config(place: u32, offset: u32, value: u32) -> i64 {
    // SAFETY: the driver only changes its own device and the bridges before it.
    unsafe { pci::pci_write(place, offset, value) }.map_or(EINVAL, |()| 0)
}

/// How page tables say `enum caching`. The kernel has set up what the bits mean.
fn caching_bits(caching: u32) -> u64 {
    const WRITE_COMBINING: u64 = 1 << 3;
    const UNCACHED: u64 = 1 << 3 | 1 << 4;
    match caching {
        0 => UNCACHED,
        1 => WRITE_COMBINING,
        _ => 0,
    }
}

/// Pages of a device.
extern "C" fn show_device(physical: u64, count: u64, caching: u32) -> u64 {
    let bits = caching_bits(caching);
    let Some(end) = count.checked_mul(PAGE).and_then(|bytes| physical.checked_add(bytes)) else { return 0 };
    if physical == 0 || physical % PAGE != 0 || end > 1 << 52 {
        return 0;
    }
    with_current(|space| {
        let start = space.find_driver_pages(POOL, POOL_END, count)?;
        for page in 0..count {
            if space.add_device_page(start + page * PAGE, physical + page * PAGE, bits).is_err() {
                space.remove_driver_pages(start, page);
                return None;
            }
        }
        Some(start)
    }).unwrap_or(0)
}

/// Pages that a card uses too.
extern "C" fn take_card_pages(count: u64, group: u64, caching: u32) -> u64 {
    /// Where to look first. A search from the start would pass all pages in use.
    static mut NEXT: u64 = SHARED;
    let place = address!(NEXT, *mut u64);
    let bits = caching_bits(caching);
    let clean = |frame| {
        if bits != 0 {
            forget_copies(frame);
        }
    };
    with_current(|space| {
        // SAFETY: only the boot processor calls the driver, one call at a time.
        let next = unsafe { place.read() };
        let start = space.find_driver_pages(next, SHARED_END, count)
            .or_else(|| space.find_driver_pages(SHARED, SHARED_END, count))?;
        space.add_card_pages(start, count, group, bits, clean).ok()?;
        // SAFETY: as above.
        unsafe { place.write(start + count * PAGE) };
        Some(start)
    }).unwrap_or(0)
}

/// Write what the processor's caches have of a frame to memory. The kernel's own view of it
/// is cached: later guesses may read it into a cache again, but never write it back.
fn forget_copies(frame: u64) {
    for line in (0..PAGE).step_by(64) {
        // SAFETY: the kernel sees all frames of the pool; this changes no byte.
        unsafe { core::arch::asm!("clflush [{}]", in(reg) alias(frame) + line, options(nostack, preserves_flags)) };
    }
    // SAFETY: this only waits.
    unsafe { core::arch::asm!("mfence", options(nostack, preserves_flags)) };
}

extern "C" fn find_physical(address: u64) -> u64 {
    with_current(|space| space.driver_physical(address)).unwrap_or(0)
}

/// Call a function outside of the driver while it runs: on the stack and the page tables
/// that were in use before.
///
/// # Safety
/// The driver runs, and the function takes these arguments.
#[unsafe(naked)]
unsafe extern "sysv64" fn leave(function: u64, first: u64, second: u64, third: u64) -> i64 {
    naked_asm!(
        "push rbx",
        "push r12",
        "push r13",
        "mov rbx, rsp",
        "mov r12, cr3",
        "mov rax, rdi",
        "mov rdi, rsi",
        "mov rsi, rdx",
        "mov rdx, rcx",
        "mov rsp, [rip + {outside}]",
        "mov rcx, [rip + {outside} + 8]",
        "mov cr3, rcx",
        "call rax",
        "mov cr3, r12",
        "mov rsp, rbx",
        "pop r13",
        "pop r12",
        "pop rbx",
        "ret",
        outside = sym OUTSIDE,
    )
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
        "mov [rip + {outside}], rsp",
        "mov [rip + {outside} + 8], r12",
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
        outside = sym OUTSIDE,
    )
}

/// Call the driver at `entry`, and return its result and what it stored as the file.
///
/// # Safety
/// The driver is there with these page tables, and does not run.
unsafe fn call(entry: u64, root: u64, call: Call) -> Result<u64, i64> {
    let place = address!(CALL, *mut Call);
    // SAFETY: only the boot processor calls the driver, one call at a time. All page
    // tables have the record.
    let result = unsafe {
        place.write(call);
        enter(entry, place as u64, root, STACK + STACK_PAGES * PAGE)
    };
    match result {
        // SAFETY: as above.
        0 => Ok(unsafe { (*place).file }),
        error => Err(error.clamp(-4095, -1)),
    }
}

/// Call the driver that is loaded.
fn request(what: u32, number: u32, file: u64, argument: u64) -> Result<u64, i64> {
    // SAFETY: only the boot processor runs system calls, one at a time. The driver stays
    // after its start.
    unsafe {
        match address!(ROOT, *const u64).read() {
            0 => Err(ENODEV),
            root => call(address!(ENTRY, *const u64).read(), root, Call { what, number, file, argument }),
        }
    }
}

pub fn is_loaded() -> bool {
    // SAFETY: as above.
    unsafe { address!(ROOT, *const u64).read() != 0 }
}

/// Whether the device file with this number is there.
pub fn has(number: u32) -> bool {
    // SAFETY: as above.
    is_loaded() && (number != 0 || unsafe { address!(HAS_CARD, *const bool).read() })
}

/// Open the driver's device file with this number. Returns the driver's name for it.
pub fn open(number: u32) -> Result<u64, i64> {
    request(OPEN, number, 0, 0)
}

pub fn close(file: u64) {
    // It has nothing to say to that.
    let _ = request(CLOSE, 0, file, 0);
}

/// An ioctl.
pub fn control(file: u64, number: u32, argument: u64) -> i64 {
    request(CONTROL, number, file, argument).err().unwrap_or(0)
}

/// Map what the driver has for its file over `bytes` from `start` on, where the program has
/// a mapping of its own already.
pub fn map(file: u64, start: u64, bytes: u64, access: Access) -> Result<(), i64> {
    let mut offset = 0;
    while offset < bytes {
        offset += map_from(file, start, offset, bytes, access)?;
    }
    Ok(())
}

/// Whether the driver has as much for its file.
pub fn can_map(file: u64, bytes: u64) -> Result<(), i64> {
    ask_mapping(file, 0, bytes).map(|_| ())
}

/// Ask what lies from an offset on. The answer is in the bridge.
fn ask_mapping(file: u64, offset: u64, bytes: u64) -> Result<(Mapping, &'static [[u64; 2]]), i64> {
    // SAFETY: only the boot processor runs system calls, one at a time, and nothing else
    // uses the bridge until the caller is done with the answer. All page tables have it, and
    // the driver writes no more parts than fit.
    unsafe {
        let place = address!(BRIDGE, *const u64).read() as *mut Mapping;
        if place.is_null() {
            return Err(ENODEV);
        }
        place.write(Mapping { offset, bytes, caching: 0, is_device: 0, may_write: 0, count: 0 });
        request(MAP, 0, file, place as u64)?;
        let answer = place.read();
        let count = (answer.count as usize).min(MOST_PARTS);
        Ok((answer, core::slice::from_raw_parts(place.add(1).cast(), count)))
    }
}

/// Map as much as one answer has, and return how much that was.
fn map_from(file: u64, start: u64, offset: u64, bytes: u64, access: Access) -> Result<u64, i64> {
    let (answer, parts) = ask_mapping(file, offset, bytes)?;
    let kind = CardMemory {
        is_device: answer.is_device != 0, caching: caching_bits(answer.caching), may_write: answer.may_write != 0,
    };
    let mut done = 0;
    for &[physical, length] in parts {
        let length = length.min(bytes - offset - done);
        with_current(|space| space.map_card_memory(start + offset + done, physical, length, access, kind))
            .map_err(|_| ENOMEM)?;
        done += length;
    }
    if done == 0 { Err(EIO) } else { Ok(done) }
}

/// Let the driver do its own work, if it wants that now. Returns whether it did, as
/// programs may have waited for that.
pub fn work(now: u64) -> bool {
    if !is_loaded() {
        return false;
    }
    // SAFETY: the driver does not run now, and its device writes only whole words. Each
    // look has to read them again.
    let has_work = unsafe { address!(SCHEDULE, *const Schedule).read_volatile() }.has_work(now);
    has_work && request(WORK, 0, 0, 0).is_ok()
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
    if is_loaded() {
        return Err(EEXIST);
    }
    let program = read_header(source, size)?;
    let bridge = with_current(|space| space.new_row(BRIDGE_PAGES)).ok_or(ENOMEM)?;
    let loaded = load_program(source, &program, alias(bridge));
    if loaded.is_err() {
        for page in 0..BRIDGE_PAGES {
            crate::mm::user_memory::kernel::free_frame(bridge + page * PAGE);
        }
    }
    loaded
}

fn load_program(source: Source, program: &Program, bridge: u64) -> Result<(), i64> {
    let root = with_current(|space| {
        // The tables behind this place must belong to the driver alone.
        if space.levels != 4 || !space.is_unused(BASE) {
            return Err(EIO);
        }
        space.without_user_pages().map_err(|_| ENOMEM)
    })?;
    let loaded = load_all(root, source, program).and_then(|()| {
        // SAFETY: only the boot processor runs system calls, one at a time. The addresses are those of the functions that the record names.
        let services = unsafe {
            let services = address!(SERVICES, *mut Services);
            services.write(Services {
                version: VERSION, print: address!(fn print), stop: address!(fn stop), now: address!(fn now),
                take_pages: address!(fn take_pages), return_pages: address!(fn return_pages),
                random: address!(fn random), caller: address!(fn caller),
                read_program: address!(fn read_program), write_program: address!(fn write_program),
                find_file: address!(fn find_file), find_card: address!(fn find_card),
                read_config: address!(fn read_config), write_config: address!(fn write_config),
                show_device: address!(fn show_device), take_card_pages: address!(fn take_card_pages),
                find_physical: address!(fn find_physical), schedule: address!(SCHEDULE),
                find_path: address!(fn find_path), read_file: address!(fn read_file),
                find_picture: address!(fn find_picture), tell: address!(fn tell),
                keep_pages: address!(fn keep_pages), leave_pages: address!(fn leave_pages),
            });
            address!(BRIDGE, *mut u64).write(bridge);
            services as u64
        };
        // SAFETY: the driver was loaded just now. An administrator chose it.
        unsafe { call(program.entry, root, Call { what: START, number: 0, file: 0, argument: services }) }
    });
    match loaded {
        // SAFETY: as above.
        Ok(card) => unsafe {
            address!(HAS_CARD, *mut bool).write(card != 0);
            address!(ENTRY, *mut u64).write(program.entry);
            address!(ROOT, *mut u64).write(root);
        },
        Err(_) => with_current(|space| space.free_driver(root, BASE)),
    }
    loaded.map(|_| ())
}

fn read_header(source: Source, size: u64) -> Result<Program, i64> {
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
