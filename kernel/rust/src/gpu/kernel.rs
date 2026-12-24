//! The graphics card of the running kernel: its registers, its memory, its start, and
//! what `render` needs from the rest of the kernel.

use super::fence::{Fence, Machine as _};
use super::render::{Machine, Render, DESCRIPTIONS, EAGAIN, LONGEST_DESCRIPTION, PAGE};
use super::requests::{Letter, Letters};
use super::virtio::{self, Message, Offer, Registers, HEADER, LONGEST, MOST_OFFERS};
use crate::bus::virtio::{Queue, ENTRIES, FOR_CARD, QUEUE_BYTES};
use crate::mm::user_memory::kernel::{alias, current_root, free_frame, set_root, with_current};
use crate::mm::user_memory::memory_files;
use crate::pci_info::PciGraphics;
use crate::serial::hardware::{arch_serial_write, arch_serial_write_hex64};
use crate::syscall::drm::User;
use crate::storage::{graphics_info_record, graphics_mapping_status};
use core::arch::asm;
use core::ffi::CStr;

/// How long the card may take for one step of its start.
const PATIENCE: u64 = 1_000_000_000;

/// Memory that the card uses. Its addresses are also physical addresses.
#[repr(C, align(4096))]
struct Memory {
    queue: [u8; QUEUE_BYTES],
    /// The longest answer of the start: a header and the description of a language.
    answer: Answer,
    request: Message,
    letters: Letters,
}

#[repr(C)]
struct Answer {
    header: [u8; HEADER],
    rest: [u8; LONGEST_DESCRIPTION],
}

static mut MEMORY: Memory = Memory {
    queue: [0; QUEUE_BYTES], answer: Answer { header: [0; HEADER], rest: [0; LONGEST_DESCRIPTION] },
    request: [0; LONGEST / 4], letters: [Letter::EMPTY; ENTRIES],
};

static mut RENDER: Render = Render::NONE;

/// Where to tell the card about requests, and the kernel's own page tables, which map
/// that place. Those of programs need not.
#[derive(Clone, Copy)]
struct Notice {
    address: u64,
    root: u64,
}

static mut NOTICE: Notice = Notice { address: 0, root: 0 };

pub fn render() -> &'static mut Render {
    // SAFETY: only the boot processor uses the card, in system calls and between
    // them, and no caller keeps this while it calls another one.
    unsafe { &mut *address!(RENDER, *mut Render) }
}

fn print(text: &CStr) {
    // SAFETY: startup has initialized the port.
    unsafe { arch_serial_write(text.as_ptr().cast()) }
}

fn now() -> u64 {
    let (base, hz, _) = crate::syscall::clock_entry::clock_snapshot();
    crate::syscall::adjtimex::elapsed_nanoseconds(base, hz)
}

/// The mapped registers, and until when the card has to be done.
struct Window {
    base: u64,
    end: u64,
}

macro_rules! access {
    ($read:ident, $write:ident, $type:ty) => {
        fn $read(&mut self, offset: u32) -> $type {
            // SAFETY: the inventory checked that every part lies in the window.
            unsafe { ((self.base + u64::from(offset)) as *const $type).read_volatile() }
        }
        fn $write(&mut self, offset: u32, value: $type) {
            // The card sees all earlier writes to memory first.
            // SAFETY: as above.
            unsafe {
                asm!("mfence", options(nostack, preserves_flags));
                ((self.base + u64::from(offset)) as *mut $type).write_volatile(value);
            }
        }
    };
}

impl Registers for Window {
    access!(read8, write8, u8);
    access!(read16, write16, u16);
    access!(read32, write32, u32);

    fn wait(&mut self) -> bool {
        core::hint::spin_loop();
        now() < self.end
    }
}

struct Card {
    io: Window,
    queue: Queue,
    notice: u32,
}

impl Card {
    /// Send a request without more data and wait for its answer. Only for the start:
    /// nothing else runs meanwhile.
    fn ask(&mut self, request: &Message) -> Option<Message> {
        let memory = address!(MEMORY, *mut Memory);
        // SAFETY: the start-up code runs alone, and the card has answered the request
        // before, or it was given up.
        let (from, to) = unsafe {
            (&raw mut (*memory).request).write_volatile(*request);
            (&raw const (*memory).request as u64, &raw const (*memory).answer as u64)
        };
        self.queue.describe(0, from, virtio::length(request) as u32, 0, Some(1));
        self.queue.describe(1, to, PAGE as u32, FOR_CARD, None);
        self.queue.offer(0);
        self.io.end = now() + PATIENCE;
        self.io.write16(self.notice, 0);
        while self.queue.take().is_none() {
            if !self.io.wait() {
                return None;
            }
        }
        // SAFETY: the card has written the answer and does not use it any more. Its
        // start is as long as a message, and has the alignment of a page.
        Some(unsafe { (&raw const (*memory).answer).cast::<Message>().read_volatile() })
    }
}

fn start(info: &PciGraphics) -> Option<[Offer; MOST_OFFERS]> {
    // SAFETY: the inventory found the card.
    unsafe { crate::bus::pci::pci_device_enable_dma(&info.registers) };
    let mut io = Window { base: info.registers.base, end: now() + PATIENCE };
    let memory = address!(MEMORY, *mut Memory);
    let started = virtio::start(&mut io, info, memory as u64)?;
    // SAFETY: the zeroed memory belongs to this queue, and this runs once. The card
    // looks at it only after the first notice.
    let queue = unsafe { Queue::new(memory as u64) };
    let mut card = Card { io, queue, notice: started.notice };
    let mut offers = [Offer::default(); MOST_OFFERS];
    for (place, offer) in offers.iter_mut().enumerate().take(started.offers as usize) {
        *offer = virtio::read_offer(&card.ask(&virtio::ask_offer(place as u32))?)?;
        if place >= DESCRIPTIONS || offer.bytes as usize > LONGEST_DESCRIPTION {
            continue;
        }
        if !virtio::is_description(&card.ask(&virtio::ask_description(offer))?) {
            return None;
        }
        if let Some(description) = render().description(place) {
            // SAFETY: as in `ask`.
            *description = unsafe { (&raw const (*memory).answer.rest).read_volatile() };
        }
    }
    let notice = Notice { address: card.io.base + u64::from(card.notice), root: current_root() };
    let window = if started.shares_memory { (info.memory, info.memory_bytes) } else { (0, 0) };
    crate::mm::user_memory::kernel::set_window(window.0);
    // SAFETY: nothing else uses the letters or this record.
    unsafe {
        (address!(NOTICE, *mut Notice)).write(notice);
        render().begin(offers, started.has_languages, window).begin(card.queue, &raw mut (*memory).letters);
    }
    crate::syscall::system_files::set_graphics(info);
    Some(offers)
}

/// The rest of the kernel, for the running program.
pub struct Hardware;

impl User for Hardware {
    crate::syscall::drm::memory_of_the_caller!();
}

impl Machine for Hardware {
    fn make_memory(&mut self, bytes: u64) -> Option<u16> {
        let memory = with_current(|space| space.new_open_area(bytes))?;
        let is_complete = (0..bytes / PAGE)
            .all(|page| with_current(|space| matches!(space.memory_file_page(memory, page, true), Ok(Some(_)))));
        if !is_complete {
            self.free_memory(memory);
            return None;
        }
        Some(memory)
    }

    fn free_memory(&mut self, memory: u16) {
        with_current(|space| space.close_memory_file(memory));
        memory_files::kernel::free_closed();
    }

    fn page_of(&mut self, memory: u16, page: u64) -> Option<u64> {
        with_current(|space| space.memory_file_page(memory, page, false)).ok().flatten()
    }

    fn make_page(&mut self) -> Option<u64> {
        with_current(|space| space.new_page())
    }

    fn free_page(&mut self, page: u64) {
        free_frame(page);
    }

    fn write_page(&mut self, page: u64, at: usize, bytes: &[u8]) {
        let place = alias(page) as usize + at;
        // SAFETY: the page belongs to a request that was not sent, and `render` stays
        // within it.
        unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), place as *mut u8, bytes.len()) }
    }

    fn load_page(&mut self, page: u64, address: u64, bytes: usize) -> Option<()> {
        // SAFETY: as in `write_page`; the page was filled with zeros.
        self.load(address, unsafe { core::slice::from_raw_parts_mut(alias(page) as *mut u8, bytes) })
    }

    fn announce(&mut self) {
        // SAFETY: written once at the start.
        let notice = unsafe { (address!(NOTICE, *const Notice)).read() };
        let own = current_root();
        // SAFETY: the kernel's root maps this code, its stack and the card's registers,
        // and nothing of the program is used. The program's root is put back unchanged.
        unsafe {
            set_root(notice.root);
            // The card sees all earlier writes to memory first.
            asm!("mfence", options(nostack, preserves_flags));
            (notice.address as *mut u16).write_volatile(0);
            set_root(own);
        }
    }

    fn has_waited(&mut self, time: u64) -> bool {
        let (_, hz, _) = crate::syscall::clock_entry::clock_snapshot();
        !crate::process::kernel::wait_for(Some(time / 1_000_000_000 * hz))
    }

    fn share(&mut self, buffer: usize, flags: u32) -> i64 {
        crate::syscall::event_files::share_drawing(buffer, flags)
    }

    fn shared(&self, fd: u32) -> Option<usize> {
        let state = crate::syscall::fd_table::kernel_user_fd_state_impl(u64::from(fd));
        crate::syscall::event_files::drawing(state)
    }

    fn make_fence(&mut self, request: u64) -> i64 {
        self.make(Fence::new(request), crate::syscall::drm::CLOSE_ON_EXEC)
    }

    fn fence(&self, fd: u32) -> Option<Fence> {
        self.find(fd)
    }

    fn is_window_mapped(&self, start: u64, end: u64) -> bool {
        crate::mm::user_memory::kernel::is_window_mapped(start, end)
    }
}

impl super::fence::Machine for Hardware {
    fn is_pending(&self, request: u64) -> bool {
        render().is_pending(request)
    }

    fn find(&self, fd: u32) -> Option<Fence> {
        let state = crate::syscall::fd_table::kernel_user_fd_state_impl(u64::from(fd));
        crate::syscall::event_files::fence(state)
    }

    fn make(&mut self, fence: Fence, flags: u32) -> i64 {
        crate::syscall::event_files::open_fence(fence, flags)
    }
}

/// An ioctl on an open file of the card.
pub fn control(file: usize, request: u32, argument: u64) -> i64 {
    /// The request that waits for a buffer, without its size.
    const WAIT: u32 = 0x6448;
    let result = render().control(file, request, argument, &mut Hardware).err().unwrap_or(0);
    if result == EAGAIN && request & 0xFFFF != WAIT {
        // The card soon has room.
        crate::process::kernel::call_again();
    }
    result
}

/// Start the graphics card. The kernel also runs without one.
///
/// # Safety
/// Called once by the boot processor on the kernel's page tables, after the devices
/// were mapped.
pub unsafe fn kernel_graphics_start() {
    // SAFETY: a resident word and record that startup has filled in.
    let (mapped, info) = unsafe {
        ((address!(graphics_mapping_status, *const u32)).read(),
         &*(address!(graphics_info_record, *const PciGraphics)))
    };
    if mapped != 1 {
        return;
    }
    let Some(offers) = start(info) else {
        print(c"Project Rust: graphics card start failed\r\n");
        return;
    };
    let languages = offers.iter().fold(0, |all, offer| all | 1u64.checked_shl(offer.language).unwrap_or(0));
    print(c"Project Rust: graphics card started and draws in languages (hex): ");
    // Bit 0 stands for no offer.
    // SAFETY: as in `print`.
    unsafe { arch_serial_write_hex64(languages & !1) }
}
