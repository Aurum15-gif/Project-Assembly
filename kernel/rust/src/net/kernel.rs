//! The network of the running kernel. Everything here is in the kernel's image,
//! which every program's page tables map, and the card is reached through ports,
//! so no page tables are switched.

use super::dhcp::Lease;
use super::packet::{End, Mac, FRAME};
use super::stack::{Arrival, Link, Stack, ENETUNREACH};
use super::virtio::{Queue, ENTRIES, FOR_CARD, QUEUE_BYTES};
use crate::pci_info::PciInfo;
use crate::serial::hardware::arch_serial_write;
use crate::syscall::{adjtimex, clock_entry, getrandom};
use core::arch::asm;

extern "C" {
    static pci_info_record: u8;
}

macro_rules! address {
    ($symbol:path) => {{
        let value: u64;
        // SAFETY: LEA only computes a resident symbol's address.
        unsafe {
            asm!("lea {}, [rip + {}]", out(reg) value, sym $symbol,
                options(nomem, nostack, preserves_flags));
        }
        value
    }};
}

const SEND_BUFFERS: usize = 64;
const BUFFER: usize = 2048;
/// What the card wants before each frame. All zero means nothing special.
const HEADER: usize = 10;

/// Memory that the card uses.
#[repr(C, align(4096))]
struct Memory {
    queues: [[u8; QUEUE_BYTES]; 2],
    received: [[u8; BUFFER]; ENTRIES],
    sent: [[u8; BUFFER]; SEND_BUFFERS],
}

static mut MEMORY: Memory = Memory {
    queues: [[0; QUEUE_BYTES]; 2], received: [[0; BUFFER]; ENTRIES], sent: [[0; BUFFER]; SEND_BUFFERS],
};

struct Network {
    card: Card,
    stack: Stack,
}

static mut RUNNING: Option<Network> = None;

/// The ports of the card.
const FEATURES: u16 = 0;
const WANTED: u16 = 4;
const QUEUE_PAGE: u16 = 8;
const QUEUE_SIZE: u16 = 12;
const QUEUE: u16 = 14;
const NOTICE: u16 = 16;
const STATUS: u16 = 18;
const HARDWARE_ADDRESS: u16 = 20;

const RECEIVE: u16 = 0;
const SEND: u16 = 1;

struct Card {
    ports: u16,
    receive: Queue,
    send: Queue,
    /// A bit for each buffer that the card is not sending.
    free: u64,
}

/// # Safety
/// The port belongs to the card.
unsafe fn write16(port: u16, value: u16) {
    // SAFETY: guaranteed by the caller.
    unsafe { asm!("out dx, ax", in("dx") port, in("ax") value, options(nostack, preserves_flags)) }
}

/// # Safety
/// As for `write16`.
unsafe fn write32(port: u16, value: u32) {
    // SAFETY: guaranteed by the caller.
    unsafe { asm!("out dx, eax", in("dx") port, in("eax") value, options(nostack, preserves_flags)) }
}

/// # Safety
/// As for `write16`.
unsafe fn write8(port: u16, value: u8) {
    // SAFETY: guaranteed by the caller.
    unsafe { asm!("out dx, al", in("dx") port, in("al") value, options(nostack, preserves_flags)) }
}

/// # Safety
/// As for `write16`.
unsafe fn read8(port: u16) -> u8 {
    let value;
    // SAFETY: guaranteed by the caller.
    unsafe { asm!("in al, dx", in("dx") port, out("al") value, options(nostack, preserves_flags)) }
    value
}

/// # Safety
/// As for `write16`.
unsafe fn read16(port: u16) -> u16 {
    let value;
    // SAFETY: guaranteed by the caller.
    unsafe { asm!("in ax, dx", in("dx") port, out("ax") value, options(nostack, preserves_flags)) }
    value
}

/// # Safety
/// As for `write16`.
unsafe fn read32(port: u16) -> u32 {
    let value;
    // SAFETY: guaranteed by the caller.
    unsafe { asm!("in eax, dx", in("dx") port, out("eax") value, options(nostack, preserves_flags)) }
    value
}

/// Where a buffer starts.
fn received(number: u16) -> u64 {
    let memory = address!(MEMORY) as usize + core::mem::offset_of!(Memory, received);
    (memory + usize::from(number) % ENTRIES * BUFFER) as u64
}

fn sent(number: u16) -> u64 {
    let memory = address!(MEMORY) as usize + core::mem::offset_of!(Memory, sent);
    (memory + usize::from(number) % SEND_BUFFERS * BUFFER) as u64
}

impl Card {
    /// Start the card and return its hardware address.
    ///
    /// # Safety
    /// These ports belong to such a card that may use memory, and this runs
    /// once.
    unsafe fn start(ports: u16) -> Option<(Self, Mac)> {
        const HAS_ADDRESS: u32 = 1 << 5;
        /// The header and the frame may share one buffer.
        const ANY_LAYOUT: u32 = 1 << 27;
        const FOUND: u8 = 1;
        const DRIVER: u8 = 2;
        const READY: u8 = 4;
        let needed = HAS_ADDRESS | ANY_LAYOUT;
        // SAFETY: guaranteed by the caller. The queues get their own zeroed,
        // page-aligned memory below 4 GiB, where the kernel image is.
        unsafe {
            write8(ports + STATUS, 0);
            write8(ports + STATUS, FOUND);
            write8(ports + STATUS, FOUND | DRIVER);
            if read32(ports + FEATURES) & needed != needed {
                return None;
            }
            write32(ports + WANTED, needed);
            let memory = address!(MEMORY);
            let queues = [RECEIVE, SEND].map(|number| memory + u64::from(number) * QUEUE_BYTES as u64);
            for (number, queue) in [RECEIVE, SEND].into_iter().zip(queues) {
                write16(ports + QUEUE, number);
                if usize::from(read16(ports + QUEUE_SIZE)) != ENTRIES {
                    return None;
                }
                write32(ports + QUEUE_PAGE, u32::try_from(queue >> 12).ok()?);
            }
            let [receive, send] = queues.map(|queue| Queue::new(queue));
            let mut card = Self { ports, receive, send, free: u64::MAX >> (64 - SEND_BUFFERS) };
            for number in 0..ENTRIES as u16 {
                card.receive.give(number, received(number), BUFFER as u32, FOR_CARD);
            }
            let mut mac = [0; 6];
            for (port, byte) in (ports + HARDWARE_ADDRESS..).zip(&mut mac) {
                *byte = read8(port);
            }
            write8(ports + STATUS, FOUND | DRIVER | READY);
            write16(ports + NOTICE, RECEIVE);
            Some((card, mac))
        }
    }
}

impl Link for Card {
    fn room(&mut self) -> Option<&mut [u8]> {
        while let Some((number, _)) = self.send.take() {
            self.free |= 1 << (usize::from(number) % SEND_BUFFERS);
        }
        if self.free == 0 {
            return None;
        }
        let place = sent(self.free.trailing_zeros() as u16) as usize + HEADER;
        // SAFETY: the buffer is resident and longer than this, and the card does
        // not use it now.
        Some(unsafe { core::slice::from_raw_parts_mut(place as *mut u8, FRAME) })
    }

    fn send(&mut self, length: usize) {
        if self.free == 0 {
            return;
        }
        let number = self.free.trailing_zeros() as u16;
        self.free &= self.free - 1;
        self.send.give(number, sent(number), (HEADER + length.min(FRAME)) as u32, 0);
        if self.send.wants_notice() {
            // SAFETY: `start` got these ports.
            unsafe { write16(self.ports + NOTICE, SEND) };
        }
    }
}

fn network() -> Option<&'static mut Network> {
    // SAFETY: only the boot processor uses the network, in system calls and
    // between them, and no caller keeps this while it calls another one.
    unsafe { (*(address!(RUNNING) as *mut Option<Network>)).as_mut() }
}

fn now() -> u64 {
    let (base, hz, _) = clock_entry::clock_snapshot();
    adjtimex::elapsed_nanoseconds(base, hz)
}

/// Start the network card. The kernel also runs without one.
///
/// # Safety
/// Called once by the boot processor, after the devices were listed.
pub unsafe fn kernel_network_start() {
    // SAFETY: startup has filled in this resident record.
    let info = unsafe { &*(address!(pci_info_record) as *const PciInfo) };
    // SAFETY: no driver uses the card yet.
    let Some(ports) = (unsafe { crate::bus::pci::pci_start_virtio_net(info) }) else { return };
    // SAFETY: these are the ports of the card, and this runs once.
    let started = unsafe { Card::start(ports) };
    let text = match started {
        Some((card, mac)) => {
            // SAFETY: nothing uses the network yet.
            unsafe { (address!(RUNNING) as *mut Option<Network>).write(Some(Network { card, stack: Stack::new(mac) })) };
            c"Project Assembly: network card started\r\n"
        }
        None => c"Project Assembly: network card start failed\r\n",
    };
    // SAFETY: startup has initialized the port.
    unsafe { arch_serial_write(text.as_ptr().cast()) }
}

/// Take in what has arrived and send what is due. `deliver` gets what is for a
/// program, and may not use the network. True if anything reached a program.
pub fn poll(now: u64, mut deliver: impl FnMut(End, End, Arrival<'_>) -> bool) -> bool {
    let Some(Network { card, stack }) = network() else { return false };
    if now >= stack.next() {
        stack.poll(card, now, getrandom::kernel_word() as u32);
    }
    let mut any = false;
    // Whoever sends without end must not stop the programs.
    let mut count = 0;
    while count < ENTRIES {
        let Some((number, length)) = card.receive.take() else { break };
        let length = (length as usize).min(BUFFER).saturating_sub(HEADER);
        let place = received(number) as usize + HEADER;
        // SAFETY: the buffer is resident, and the card is done with it until it
        // is given back.
        let frame = unsafe { core::slice::from_raw_parts(place as *const u8, length) };
        stack.receive(card, now, frame, |from, to, arrival| {
            let wanted = deliver(from, to, arrival);
            any |= wanted;
            wanted
        });
        card.receive.give(number, received(number), BUFFER as u32, FOR_CARD);
        count += 1;
    }
    if count != 0 && card.receive.wants_notice() {
        // SAFETY: `start` got these ports.
        unsafe { write16(card.ports + NOTICE, RECEIVE) };
    }
    any
}

/// Send a datagram to another computer.
pub fn send(port: u16, to: End, length: usize, fill: impl FnOnce(&mut [u8])) -> Result<(), i64> {
    let Network { card, stack } = network().ok_or(ENETUNREACH)?;
    stack.send_datagram(card, now(), port, to, length, fill)
}

/// What the network lets this computer use.
pub fn lease() -> Option<&'static Lease> {
    network()?.stack.lease()
}

/// Whether everyone in the network gets what is sent to this address.
pub fn is_for_everyone(address: u32) -> bool {
    network().map_or(address == !0, |network| network.stack.is_for_everyone(address))
}
