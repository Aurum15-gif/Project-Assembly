//! The graphics card of the running kernel: its registers, its memory and its start.

use super::virtio::{self, Message, Offer, Registers, HEADER, LONGEST, MOST_OFFERS};
use crate::bus::virtio::{Queue, QUEUE_BYTES};
use crate::pci_info::PciGraphics;
use crate::serial::hardware::{arch_serial_write, arch_serial_write_hex64};
use crate::storage::{graphics_info_record, graphics_mapping_status};
use core::arch::asm;
use core::ffi::CStr;

/// How long the card may take for one step of its start.
const PATIENCE: u64 = 1_000_000_000;

/// Memory that the card uses. Its addresses are also physical addresses.
#[repr(C, align(4096))]
struct Memory {
    queue: [u8; QUEUE_BYTES],
    request: Message,
    answer: Message,
}

static mut MEMORY: Memory =
    Memory { queue: [0; QUEUE_BYTES], request: [0; LONGEST / 4], answer: [0; LONGEST / 4] };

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
    /// Send a short request and wait for its answer. Only for the start: nothing else
    /// runs meanwhile.
    fn ask(&mut self, request: &Message, bytes: usize) -> Option<Message> {
        let memory = address!(MEMORY, *mut Memory);
        // SAFETY: the start-up code runs alone, and the card has answered the request
        // before, or it was given up.
        let places = unsafe {
            (&raw mut (*memory).request).write_volatile(*request);
            (&raw mut (*memory).answer).write_volatile([0; LONGEST / 4]);
            [&raw const (*memory).request, &raw const (*memory).answer]
        };
        let [from, to] = places.map(|place| place as u64);
        self.queue.ask(0, (from, bytes as u32), (to, LONGEST as u32));
        self.io.end = now() + PATIENCE;
        self.io.write16(self.notice, 0);
        while self.queue.take().is_none() {
            if !self.io.wait() {
                return None;
            }
        }
        // SAFETY: the card has written the answer and does not use it any more.
        Some(unsafe { (&raw const (*memory).answer).read_volatile() })
    }
}

fn start(info: &PciGraphics) -> Option<[Offer; MOST_OFFERS]> {
    // SAFETY: the inventory found the card.
    unsafe { crate::bus::pci::pci_device_enable_dma(&info.registers) };
    let mut io = Window { base: info.registers.base, end: now() + PATIENCE };
    let memory = address!(MEMORY);
    let started = virtio::start(&mut io, info, memory)?;
    // SAFETY: the zeroed memory belongs to this queue, and this runs once. The card
    // looks at it only after the first notice.
    let queue = unsafe { Queue::new(memory) };
    let mut card = Card { io, queue, notice: started.notice };
    let mut offers = [Offer::default(); MOST_OFFERS];
    for (place, offer) in offers.iter_mut().enumerate().take(started.offers as usize) {
        *offer = virtio::read_offer(&card.ask(&virtio::ask_offer(place as u32), HEADER + 8)?)?;
    }
    Some(offers)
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
