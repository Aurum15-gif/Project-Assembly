//! Start-up of a USB controller (xHCI), its command and event rings, and the
//! devices on its ports. The boot processor polls; no interrupts are used.

pub mod audio;
pub mod device;
pub mod reports;
pub mod setup;
#[cfg(target_os = "none")]
pub(crate) mod kernel;
#[cfg(test)]
mod tests;

/// Entries in each ring, which fills one page.
pub const RING_ENTRIES: usize = 256;

/// A transfer request block, the entry of every ring.
pub type Trb = [u32; 4];

const CYCLE: u32 = 1;
const TOGGLE_CYCLE: u32 = 1 << 1;
const GOES_ON: u32 = 1 << 4;
const TYPE_LINK: u32 = 6;
pub const TYPE_ENABLE_SLOT: u32 = 9;
pub const TYPE_DISABLE_SLOT: u32 = 10;
pub const TYPE_NO_OP: u32 = 23;
const TYPE_COMMAND_COMPLETION: u32 = 33;
const TYPE_PORT_CHANGE: u32 = 34;
const SUCCESS: u32 = 1;

pub trait Registers {
    fn read(&mut self, offset: u32) -> u32;
    fn write(&mut self, offset: u32, value: u32);
    fn pause(&mut self);

    /// Registers of 64 bits accept two writes, the low half first.
    fn write_wide(&mut self, offset: u32, value: u64) {
        self.write(offset, value as u32);
        self.write(offset + 4, (value >> 32) as u32);
    }
}

/// Where the register groups start and how large the controller is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Layout {
    pub operational: u32,
    pub runtime: u32,
    pub doorbells: u32,
    /// The first extended capability, or zero.
    pub extended: u32,
    pub slots: u8,
    pub ports: u8,
    /// Pages the controller needs for itself.
    pub scratchpads: u16,
    /// Bytes in one context: 32 or 64.
    pub context_bytes: u8,
}

const PORTS: u32 = 0x400;
const PORT_BYTES: u32 = 0x10;
/// Interrupter 0 within the runtime registers.
const INTERRUPTER: u32 = 0x20;

impl Layout {
    /// Read the capability registers. `length` is the size of the mapped
    /// window, which must hold every register used later.
    pub fn read(io: &mut impl Registers, length: u32) -> Option<Self> {
        let first = io.read(0x00);
        let (capability_bytes, version) = (first & 0xFF, first >> 16);
        let (sizes, more, features) = (io.read(0x04), io.read(0x08), io.read(0x10));
        let layout = Self {
            operational: capability_bytes,
            doorbells: io.read(0x14) & !3,
            runtime: io.read(0x18) & !31,
            extended: (features >> 16) * 4,
            slots: sizes as u8,
            ports: (sizes >> 24) as u8,
            scratchpads: ((more >> 21 & 31) << 5 | more >> 27) as u16,
            context_bytes: if features & 1 << 2 != 0 { 64 } else { 32 },
        };
        let fits = |start: u32, bytes: u32| start.checked_add(bytes).is_some_and(|end| end <= length);
        let usable = (0x90..0xFFFF).contains(&version)
            && capability_bytes >= 0x20 && capability_bytes % 4 == 0
            && layout.slots != 0 && layout.ports != 0
            && fits(layout.operational, PORTS + u32::from(layout.ports) * PORT_BYTES)
            && fits(layout.runtime, INTERRUPTER + 0x20)
            && fits(layout.doorbells, (u32::from(layout.slots) + 1) * 4);
        usable.then_some(layout)
    }

    fn port(&self, port: u8) -> Option<u32> {
        let index = u32::from(port.checked_sub(1)?);
        (port <= self.ports).then_some(self.operational + PORTS + index * PORT_BYTES)
    }
}

fn wait(io: &mut impl Registers, offset: u32, mask: u32, value: u32, budget: u32) -> bool {
    for _ in 0..budget {
        let word = io.read(offset);
        if word == !0 {
            return false; // the controller is gone
        }
        if word & mask == value {
            return true;
        }
        io.pause();
    }
    false
}

const LEGACY_SUPPORT: u32 = 1;
const FIRMWARE_OWNS: u32 = 1 << 16;
const SYSTEM_OWNS: u32 = 1 << 24;
/// The enable bits of the firmware's interrupts, and their status bits, which
/// are cleared by writing ones.
const FIRMWARE_INTERRUPTS: u32 = 0xE011;
const FIRMWARE_EVENTS: u32 = 0xE000_0000;

/// Take the controller from the firmware, which may still use it for its own
/// keyboard support. Returns false if the firmware does not let go.
pub fn take_from_firmware(io: &mut impl Registers, layout: &Layout, length: u32, budget: u32) -> bool {
    let mut at = layout.extended;
    // Each step moves forward, so the list ends at the end of the window.
    while at != 0 && at.checked_add(8).is_some_and(|end| end <= length) {
        let word = io.read(at);
        if word & 0xFF == LEGACY_SUPPORT {
            io.write(at, word | SYSTEM_OWNS);
            let released = wait(io, at, FIRMWARE_OWNS, 0, budget);
            let control = io.read(at + 4);
            io.write(at + 4, control & !FIRMWARE_INTERRUPTS | FIRMWARE_EVENTS);
            return released;
        }
        let next = (word >> 8 & 0xFF) * 4;
        if next == 0 {
            break;
        }
        at += next;
    }
    true
}

const COMMAND: u32 = 0x00;
const STATUS: u32 = 0x04;
const PAGE_SIZE: u32 = 0x08;
const COMMAND_RING: u32 = 0x18;
const CONTEXTS: u32 = 0x30;
const CONFIGURE: u32 = 0x38;
const RUN: u32 = 1;
const RESET: u32 = 1 << 1;
const HALTED: u32 = 1;
const NOT_READY: u32 = 1 << 11;
const BROKEN: u32 = 1 << 2 | 1 << 12;

/// Stop and reset the controller, so that its memory can be prepared.
pub fn reset(io: &mut impl Registers, layout: &Layout, budget: u32) -> bool {
    let base = layout.operational;
    let command = io.read(base + COMMAND);
    io.write(base + COMMAND, command & !RUN);
    if !wait(io, base + STATUS, HALTED, HALTED, budget) {
        return false;
    }
    io.write(base + COMMAND, RESET);
    wait(io, base + COMMAND, RESET, 0, budget)
        && wait(io, base + STATUS, NOT_READY, 0, budget)
        && io.read(base + PAGE_SIZE) & 1 != 0
}

/// Physical addresses of the prepared, page-aligned memory.
#[derive(Clone, Copy, Debug)]
pub struct Memory {
    pub contexts: u64,
    pub commands: u64,
    pub events: u64,
    /// The one-entry table that names the event ring.
    pub event_table: u64,
}

/// Give the reset controller its memory and let it run.
pub fn start(io: &mut impl Registers, layout: &Layout, memory: &Memory, budget: u32) -> bool {
    let base = layout.operational;
    let interrupter = layout.runtime + INTERRUPTER;
    io.write(base + CONFIGURE, u32::from(layout.slots));
    io.write_wide(base + CONTEXTS, memory.contexts);
    io.write_wide(base + COMMAND_RING, memory.commands | u64::from(CYCLE));
    io.write(interrupter + 0x08, 1);
    io.write_wide(interrupter + 0x18, memory.events);
    // Writing the table's address makes the controller read the table.
    io.write_wide(interrupter + 0x10, memory.event_table);
    io.write(base + COMMAND, RUN);
    wait(io, base + STATUS, HALTED, 0, budget) && io.read(base + STATUS) & BROKEN == 0
}

/// The position of the software in a ring that it fills. The last entry
/// links back to the first one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Producer {
    index: usize,
    cycle: u32,
}

/// Memory shared with the controller. A write to the last word of an entry
/// hands the entry over, so it comes after the others.
pub trait Ring {
    fn write(&mut self, index: usize, trb: Trb);
}

impl Producer {
    pub const NEW: Self = Self { index: 0, cycle: CYCLE };

    /// Add an entry to the ring at `base` and return its address.
    pub fn push(&mut self, ring: &mut impl Ring, base: u64, trb: Trb) -> u64 {
        let [a, b, c, d] = trb;
        ring.write(self.index, [a, b, c, d & !CYCLE | self.cycle]);
        let address = base + self.index as u64 * 16;
        self.index += 1;
        if self.index == RING_ENTRIES - 1 {
            // A transfer of several entries goes on after the link.
            let link = TYPE_LINK << 10 | TOGGLE_CYCLE | d & GOES_ON | self.cycle;
            ring.write(self.index, [base as u32, (base >> 32) as u32, 0, link]);
            self.index = 0;
            self.cycle ^= CYCLE;
        }
        address
    }

    /// The address of the next entry, with its cycle bit.
    pub fn next(&self, base: u64) -> u64 {
        base + self.index as u64 * 16 | u64::from(self.cycle)
    }
}

/// The position of the software in the event ring.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Consumer {
    index: usize,
    cycle: u32,
}

impl Consumer {
    pub const NEW: Self = Self { index: 0, cycle: CYCLE };

    /// The entry that the controller fills next.
    pub fn index(&self) -> usize {
        self.index
    }

    /// Whether the controller has filled the entry at `index` with this last
    /// word.
    pub fn is_filled(&self, last: u32) -> bool {
        last & CYCLE == self.cycle
    }

    /// Accept the entry at `index` if the controller has filled it.
    pub fn take(&mut self, trb: Trb) -> Option<Trb> {
        let [_, _, _, last] = trb;
        if !self.is_filled(last) {
            return None;
        }
        self.index += 1;
        if self.index == RING_ENTRIES {
            self.index = 0;
            self.cycle ^= CYCLE;
        }
        Some(trb)
    }
}

/// Tell the controller which events have been read.
pub fn acknowledge(io: &mut impl Registers, layout: &Layout, events: u64, consumer: &Consumer) {
    const HANDLER_BUSY: u64 = 1 << 3;
    let next = events + consumer.index() as u64 * 16;
    io.write_wide(layout.runtime + INTERRUPTER + 0x18, next | HANDLER_BUSY);
}

/// A command without parameters.
pub fn command(kind: u32) -> Trb {
    [0, 0, 0, kind << 10]
}

/// The outcome of the command at `address`: `None` if the event is about
/// something else, otherwise the slot number or the controller's error code.
pub fn command_result(event: Trb, address: u64) -> Option<Result<u8, u8>> {
    let [low, high, status, last] = event;
    if last >> 10 & 0x3F != TYPE_COMMAND_COMPLETION
        || u64::from(high) << 32 | u64::from(low) != address
    {
        return None;
    }
    let code = status >> 24;
    Some(if code == SUCCESS { Ok((last >> 24) as u8) } else { Err(code as u8) })
}

/// The port that an event says has changed, counted from one.
pub fn changed_port(event: Trb) -> Option<u8> {
    let [port, _, _, last] = event;
    (last >> 10 & 0x3F == TYPE_PORT_CHANGE).then_some((port >> 24) as u8)
}

const CONNECTED: u32 = 1;
const ENABLED: u32 = 1 << 1;
const PORT_RESET: u32 = 1 << 4;
const POWER: u32 = 1 << 9;
const CONNECTION_CHANGED: u32 = 1 << 17;
/// The change bits, which are cleared by writing ones.
const CHANGES: u32 = 0x7F << 17;
/// Bits that keep their value when it is written back. Writing back the
/// enable bit would disable the port, and the change bits would be lost.
const KEPT: u32 = 0x0E00_C200;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Speed { Full, Low, High, Super }

impl Speed {
    fn of(port: u32) -> Option<Self> {
        match port >> 10 & 15 {
            1 => Some(Self::Full),
            2 => Some(Self::Low),
            3 => Some(Self::High),
            4..=7 => Some(Self::Super),
            _ => None,
        }
    }
}

/// Supply power to every port. Devices need a moment before they show up.
pub fn power_ports(io: &mut impl Registers, layout: &Layout) {
    for at in (1..=layout.ports).filter_map(|port| layout.port(port)) {
        let word = io.read(at);
        if word & POWER == 0 {
            io.write(at, word & KEPT | POWER);
        }
    }
}

/// What a port, counted from one, is like.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Port {
    /// A plug was put in or pulled out since the last look.
    pub changed: bool,
    pub connected: bool,
    /// The speed of its device, once the port works.
    pub enabled: Option<Speed>,
}

/// Look at a port and clear its changes. The controller tells about the next
/// change only when all of them are cleared.
pub fn look_at_port(io: &mut impl Registers, layout: &Layout, port: u8) -> Option<Port> {
    let at = layout.port(port)?;
    let mut changes = 0;
    let mut word = io.read(at);
    for _ in 0..4 {
        if word == !0 {
            return None; // the controller is gone
        }
        if word & CHANGES == 0 {
            break;
        }
        changes |= word;
        io.write(at, word & (KEPT | CHANGES));
        word = io.read(at);
    }
    Some(Port {
        changed: changes & CONNECTION_CHANGED != 0,
        connected: word & CONNECTED != 0,
        enabled: if word & (ENABLED | PORT_RESET) == ENABLED { Speed::of(word) } else { None },
    })
}

/// Start to reset a port, which enables it. USB 3 ports enable themselves.
pub fn reset_port(io: &mut impl Registers, layout: &Layout, port: u8) {
    if let Some(at) = layout.port(port) {
        let word = io.read(at);
        io.write(at, word & KEPT | PORT_RESET);
    }
}
