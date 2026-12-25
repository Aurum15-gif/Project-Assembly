//! The network of the running kernel. Everything here is in the kernel's image,
//! which every program's page tables map, and the card is reached through ports,
//! so no page tables are switched.

use super::bytes::Bytes;
use super::dhcp::Lease;
use super::packet::{End, Mac, FRAME};
use super::stack::{write_segment, Arrival, Link, Stack, ENETUNREACH};
use super::tcp::{table::{Table, Wire}, Segment, LONGEST_HEADER, SEGMENT_DATA};
use super::ports::Ports;
use super::realtek::{self, Chip};
use super::virtio;
use crate::bus::virtio::{ENTRIES, QUEUE_BYTES};
use crate::pci_info::{NetworkCard, PciInfo};
use crate::serial::hardware::arch_serial_write;
use crate::syscall::{adjtimex, clock_entry, getrandom};

use crate::storage::pci_info_record;

const SEND_BUFFERS: usize = 64;
const BUFFER: usize = 2048;
const _: () = assert!(realtek::RECEIVE_ENTRIES == ENTRIES && realtek::SEND_ENTRIES == SEND_BUFFERS
    && realtek::BUFFER as usize == BUFFER);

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

static mut CONNECTIONS: Table = Table::NEW;

/// A segment from this computer to itself.
#[derive(Clone, Copy)]
struct Own {
    from: End,
    to: End,
    length: usize,
    bytes: [u8; LONGEST_HEADER + SEGMENT_DATA as usize],
}

const OWN_SEGMENTS: usize = 64;

/// Segments that this computer sends to itself. They are read before the system
/// call that made them returns.
struct OwnSegments {
    list: [Own; OWN_SEGMENTS],
    first: usize,
    count: usize,
}

static mut OWN: OwnSegments = OwnSegments {
    list: [Own {
        from: End { address: 0, port: 0 }, to: End { address: 0, port: 0 }, length: 0,
        bytes: [0; LONGEST_HEADER + SEGMENT_DATA as usize],
    }; OWN_SEGMENTS],
    first: 0,
    count: 0,
};

/// Where a buffer starts.
fn received(number: usize) -> u64 {
    let memory = address!(MEMORY) as usize + core::mem::offset_of!(Memory, received);
    (memory + number % ENTRIES * BUFFER) as u64
}

fn sent(number: usize) -> u64 {
    let memory = address!(MEMORY) as usize + core::mem::offset_of!(Memory, sent);
    (memory + number % SEND_BUFFERS * BUFFER) as u64
}

/// The one card of this computer.
enum Card {
    Realtek(realtek::Card<Ports>),
    Virtio(virtio::Card),
}

impl Card {
    /// The buffer of the next frame: its number, and where the frame starts and
    /// how long it is.
    fn take(&mut self) -> Option<(usize, u64, usize)> {
        let (number, before, length) = match self {
            Self::Realtek(card) => card.take().map(|(number, length)| (number, 0, length)),
            Self::Virtio(card) => card.take().map(|(number, length)| (number, virtio::HEADER, length)),
        }?;
        Some((number, received(number) + before as u64, length.min(BUFFER - before)))
    }

    /// Let the card use the buffer again.
    fn give_back(&mut self, number: usize) {
        match self {
            Self::Realtek(card) => card.give_back(number),
            Self::Virtio(card) => card.give_back(number, received(number), BUFFER),
        }
    }

    /// Where the next frame to send goes.
    fn place(&mut self) -> Option<u64> {
        match self {
            Self::Realtek(card) => card.room().map(sent),
            Self::Virtio(card) => card.room().map(|number| sent(number) + virtio::HEADER as u64),
        }
    }
}

impl Link for Card {
    fn room(&mut self) -> Option<&mut [u8]> {
        let place = self.place()?;
        // SAFETY: the buffer is resident and longer than this, and the card does
        // not use it now.
        Some(unsafe { core::slice::from_raw_parts_mut(place as *mut u8, FRAME) })
    }

    fn send(&mut self, length: usize) {
        let Some(place) = self.place() else { return };
        let length = length.min(FRAME);
        match self {
            Self::Realtek(card) => card.send(place, length),
            Self::Virtio(card) => card.send(place - virtio::HEADER as u64, length),
        }
    }

    fn hear_groups(&mut self, wanted: bool) {
        // The emulator's card always lets them in.
        if let Self::Realtek(card) = self {
            card.hear_groups(wanted);
        }
    }
}

fn network() -> Option<&'static mut Network> {
    // SAFETY: only the boot processor uses the network, in system calls and
    // between them, and no caller keeps this while it calls another one.
    unsafe { (*(address!(RUNNING) as *mut Option<Network>)).as_mut() }
}

pub(super) fn now() -> u64 {
    let (base, hz, _) = clock_entry::clock_snapshot();
    adjtimex::elapsed_nanoseconds(base, hz)
}

/// Start the network card. The kernel also runs without one.
///
/// # Safety
/// Called once by the boot processor, after the devices were listed.
pub unsafe fn kernel_network_start() {
    // SAFETY: startup has filled in this resident record.
    let info = unsafe { &*(address!(pci_info_record, *const PciInfo)) };
    // SAFETY: no driver uses the card yet.
    let Some((kind, ports)) = (unsafe { crate::bus::pci::pci_start_network(info) }) else { return };
    let queues = [0, QUEUE_BYTES as u64].map(|place| address!(MEMORY) + place);
    // SAFETY: these are the ports of the card, and this runs once. The queues
    // get their own zeroed, page-aligned memory below 4 GiB, where the kernel
    // image is. They are longer than the rings.
    let started = unsafe {
        let ports = Ports::new(ports);
        let [receive, send] = queues;
        match kind {
            NetworkCard::Realtek => realtek::Card::start(ports, Chip::Target, receive, send, received),
            NetworkCard::OldRealtek => realtek::Card::start(ports, Chip::Emulated, receive, send, received),
            NetworkCard::Virtio => {
                let started = virtio::Card::start(ports, queues, |number| (received(number), BUFFER));
                return report(started.map(|(card, mac)| (Card::Virtio(card), mac)));
            }
        }
    };
    report(started.map(|(card, mac)| (Card::Realtek(card), mac)));
}

fn report(started: Option<(Card, Mac)>) {
    let text = match started {
        Some((card, mac)) => {
            // SAFETY: nothing uses the network yet.
            unsafe { (address!(RUNNING) as *mut Option<Network>).write(Some(Network { card, stack: Stack::new(mac) })) };
            c"Project Rust: network card started\r\n"
        }
        None => c"Project Rust: network card start failed\r\n",
    };
    // SAFETY: startup has initialized the port.
    unsafe { arch_serial_write(text.as_ptr().cast()) }
}

/// The ways out of this computer, and back into it.
pub struct Wires {
    now: u64,
}

impl Wire for Wires {
    fn send(&mut self, from: End, to: End, segment: &Segment, bytes: &Bytes, offset: u32, length: u32) -> bool {
        let own = lease().map_or(0, |lease| lease.address);
        if to.address >> 24 != 127 && to.address != own {
            let Some(Network { card, stack }) = network() else { return true };
            return stack.send_segment(card, self.now, from, to, segment, bytes, offset, length);
        }
        // SAFETY: as for `network`; `deliver_own` holds only the first segment.
        let own = unsafe { &mut *(address!(OWN, *mut OwnSegments)) };
        if own.count == OWN_SEGMENTS {
            return false;
        }
        let Some(place) = own.list.get_mut((own.first + own.count) % OWN_SEGMENTS) else { return false };
        (place.from, place.to, place.length) = (from, to, segment.header_length() + length as usize);
        if let Some(bytes_place) = place.bytes.get_mut(..place.length) {
            write_segment(bytes_place, from, to, segment, bytes, offset, length);
            own.count += 1;
        }
        true
    }
}

/// Read the oldest segment of this computer to itself. False if there is none.
fn deliver_own(table: &mut Table, wires: &mut Wires, any: &mut bool) -> bool {
    let own = address!(OWN, *mut OwnSegments);
    // SAFETY: as for `network`. The segment is copied, so that answers can be
    // stored while it is read.
    let segment = unsafe {
        if (*own).count == 0 {
            return false;
        }
        let segment = (&(*own).list).get((*own).first).copied();
        (*own).first = ((*own).first + 1) % OWN_SEGMENTS;
        (*own).count -= 1;
        segment
    };
    let Some(Own { from, to, length, bytes }) = segment else { return false };
    if let Some((_, _, header, data)) = bytes.get(..length).and_then(Segment::read) {
        *any |= table.arrive(wires.now, from, to, &header, data, getrandom::kernel_word() as u32, wires);
    }
    true
}

/// Send what is due until nothing more happens inside this computer. True if a
/// program could notice something.
fn settle(table: &mut Table, wires: &mut Wires) -> bool {
    let mut any = false;
    loop {
        any |= table.poll(wires.now, wires);
        if !deliver_own(table, wires, &mut any) {
            return any;
        }
        while deliver_own(table, wires, &mut any) {}
    }
}

/// Do something with the TCP connections, and send what results from it.
pub fn tcp<R>(work: impl FnOnce(&mut Table, u64, &mut Wires) -> R) -> R {
    // SAFETY: as for `network`.
    let table = unsafe { &mut *(address!(CONNECTIONS, *mut Table)) };
    let mut wires = Wires { now: now() };
    let result = work(table, wires.now, &mut wires);
    settle(table, &mut wires);
    result
}

/// Take in what has arrived and send what is due. `deliver` gets datagrams for
/// programs, and may not use the network. True if anything reached a program.
pub fn poll(now: u64, deliver: impl FnMut(End, End, Arrival<'_>) -> bool) -> bool {
    // SAFETY: as for `network`.
    let table = unsafe { &mut *(address!(CONNECTIONS, *mut Table)) };
    let mut wires = Wires { now };
    let any = receive(now, table, &mut wires, deliver);
    any | settle(table, &mut wires)
}

fn receive(
    now: u64, table: &mut Table, wires: &mut Wires, mut deliver: impl FnMut(End, End, Arrival<'_>) -> bool,
) -> bool {
    let Some(Network { card, stack }) = network() else { return false };
    if now >= stack.next() {
        stack.poll(card, now, getrandom::kernel_word() as u32);
    }
    if let Card::Realtek(card) = card {
        card.poll(now);
    }
    let mut any = false;
    // Whoever sends without end must not stop the programs.
    let mut count = 0;
    while count < ENTRIES {
        // An answer to the last segment has used the network too.
        let Some(Network { card, stack }) = network() else { break };
        let Some((number, place, length)) = card.take() else { break };
        // SAFETY: the buffer is resident, and the card is done with it until it
        // is given back.
        let frame = unsafe { core::slice::from_raw_parts(place as *const u8, length) };
        let mut segment = None;
        stack.receive(card, now, frame, |from, to, arrival| {
            if let Arrival::Segment(header, data) = arrival {
                segment = Some((from, to, header, data));
                return true;
            }
            let wanted = deliver(from, to, arrival);
            any |= wanted;
            wanted
        });
        if let Some((from, to, header, data)) = segment {
            any |= table.arrive(now, from, to, &header, data, getrandom::kernel_word() as u32, wires);
        }
        let Some(Network { card, .. }) = network() else { break };
        card.give_back(number);
        count += 1;
    }
    let Some(Network { card, .. }) = network() else { return any };
    if let (Card::Virtio(card), 1..) = (card, count) {
        card.tell_about_received();
    }
    any
}

/// Send a datagram to another computer.
pub fn send(port: u16, to: End, life: u8, length: usize, fill: impl FnOnce(&mut [u8])) -> Result<(), i64> {
    let Network { card, stack } = network().ok_or(ENETUNREACH)?;
    stack.send_datagram(card, now(), port, to, life, length, fill)
}

/// Belong to a group from now on, or no longer.
pub fn change_group(group: u32, joins: bool) {
    let Some(Network { card, stack }) = network() else { return };
    if joins { stack.join(card, group) } else { stack.leave(card, group) }
}

/// The hardware address of the card, if there is one.
pub fn mac() -> Option<Mac> {
    Some(network()?.stack.mac())
}

/// What the network lets this computer use.
pub fn lease() -> Option<&'static Lease> {
    network()?.stack.lease()
}

/// Whether everyone in the network gets what is sent to this address.
pub fn is_for_everyone(address: u32) -> bool {
    network().map_or(address == !0, |network| network.stack.is_for_everyone(address))
}
