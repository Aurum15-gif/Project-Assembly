//! What a USB device is, and the records and transfers that set it up.

use super::{Speed, Trb};

/// Keyboards and mice that are used within one device.
pub const MAX_INPUTS: usize = 2;

/// Words in one context. Controllers with 64-byte contexts leave the second
/// half of each one empty.
pub type Context = [u32; 8];

pub const TYPE_ADDRESS_DEVICE: u32 = 11;
pub const TYPE_CONFIGURE_ENDPOINT: u32 = 12;
pub const TYPE_EVALUATE_CONTEXT: u32 = 13;
const TYPE_NORMAL: u32 = 1;
const TYPE_SETUP: u32 = 2;
const TYPE_DATA: u32 = 3;
const TYPE_STATUS: u32 = 4;
const TYPE_TRANSFER_EVENT: u32 = 32;
const SUCCESS: u32 = 1;
const SHORT_PACKET: u32 = 13;

const INTERRUPT_ON_COMPLETION: u32 = 1 << 5;
const INTERRUPT_ON_SHORT: u32 = 1 << 2;
const IMMEDIATE: u32 = 1 << 6;
const DIRECTION_IN: u32 = 1 << 16;

impl Speed {
    fn id(self) -> u32 {
        match self {
            Self::Full => 1,
            Self::Low => 2,
            Self::High => 3,
            Self::Super => 4,
        }
    }

    /// The packet size of endpoint 0 before the device has named its own.
    pub fn first_packet(self) -> u16 {
        match self {
            Self::Low | Self::Full => 8,
            Self::High => 64,
            Self::Super => 512,
        }
    }
}

/// A command about the device in `slot`, with an input context.
pub fn slot_command(kind: u32, slot: u8, input: u64) -> Trb {
    [input as u32, (input >> 32) as u32, 0, u32::from(slot) << 24 | kind << 10]
}

/// The slot context of a device directly on a port. `last` is the highest
/// endpoint in use.
pub fn slot_context(speed: Speed, port: u8, last: u8) -> Context {
    [u32::from(last) << 27 | speed.id() << 20, u32::from(port) << 16, 0, 0, 0, 0, 0, 0]
}

/// The context of endpoint 0 with its transfer ring.
pub fn control_context(packet: u16, ring: u64) -> Context {
    const CONTROL: u32 = 4;
    [0, u32::from(packet) << 16 | CONTROL << 3 | 3 << 1, ring as u32 | 1, (ring >> 32) as u32, 8,
     0, 0, 0]
}

/// The context of an endpoint that delivers input reports.
pub fn interrupt_context(speed: Speed, endpoint: &Endpoint, ring: u64) -> Context {
    const INTERRUPT_IN: u32 = 7;
    let packet = u32::from(endpoint.packet & 0x7FF);
    // The low speeds count milliseconds, the others powers of two; the
    // controller wants a power of two of 125 microseconds.
    let interval = match speed {
        Speed::Low | Speed::Full => u32::from(endpoint.interval.max(1)).ilog2() + 3,
        _ => u32::from(endpoint.interval.clamp(1, 16)) - 1,
    };
    [interval << 16, packet << 16 | INTERRUPT_IN << 3 | 3 << 1, ring as u32 | 1,
     (ring >> 32) as u32, packet << 16 | packet, 0, 0, 0]
}

/// One request to endpoint 0.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Request {
    pub kind: u8,
    pub request: u8,
    pub value: u16,
    pub index: u16,
    pub length: u16,
    /// What goes to the device, if anything does.
    pub sends: [u8; 3],
}

impl Request {
    pub const DEVICE: u8 = 1;
    pub const CONFIGURATION: u8 = 2;

    pub fn descriptor(kind: u8, length: u16) -> Self {
        Self { kind: 0x80, request: 6, value: u16::from(kind) << 8, index: 0, length, sends: [0; 3] }
    }

    pub fn set_configuration(value: u8) -> Self {
        Self { kind: 0, request: 9, value: value.into(), index: 0, length: 0, sends: [0; 3] }
    }

    /// Ask a keyboard or mouse for the simple reports that every one has.
    pub fn set_boot_protocol(interface: u8) -> Self {
        Self { kind: 0x21, request: 11, value: 0, index: interface.into(), length: 0, sends: [0; 3] }
    }

    /// The entries of the transfer. `buffer` receives the data, if any.
    pub fn stages(&self, buffer: u64) -> [Option<Trb>; 3] {
        let reads = self.kind & 0x80 != 0;
        let transfer = match (self.length, reads) {
            (0, _) => 0,
            (_, false) => 2,
            (_, true) => 3,
        };
        let setup = [
            u32::from(self.value) << 16 | u32::from(self.request) << 8 | u32::from(self.kind),
            u32::from(self.length) << 16 | u32::from(self.index),
            8,
            transfer << 16 | TYPE_SETUP << 10 | IMMEDIATE,
        ];
        let data = (self.length != 0).then_some([
            buffer as u32, (buffer >> 32) as u32, self.length.into(),
            if reads { DIRECTION_IN } else { 0 } | TYPE_DATA << 10,
        ]);
        // The status goes the other way, or in if there was no data.
        let back = if self.length != 0 && reads { 0 } else { DIRECTION_IN };
        [Some(setup), data, Some([0, 0, 0, back | TYPE_STATUS << 10 | INTERRUPT_ON_COMPLETION])]
    }
}

/// Wait for one input report of up to `length` bytes.
pub fn report_transfer(buffer: u64, length: u16) -> Trb {
    [buffer as u32, (buffer >> 32) as u32, length.into(),
     TYPE_NORMAL << 10 | INTERRUPT_ON_COMPLETION | INTERRUPT_ON_SHORT]
}

/// The end of a transfer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Transfer {
    /// The address of its entry, or zero.
    pub entry: u64,
    pub slot: u8,
    pub endpoint: u8,
    /// Bytes that did not arrive, or the controller's error code.
    pub result: Result<u32, u8>,
}

pub fn transfer_result(event: Trb) -> Option<Transfer> {
    let [low, high, status, last] = event;
    if last >> 10 & 0x3F != TYPE_TRANSFER_EVENT {
        return None;
    }
    let code = status >> 24;
    Some(Transfer {
        entry: u64::from(high) << 32 | u64::from(low),
        slot: (last >> 24) as u8,
        endpoint: (last >> 16 & 31) as u8,
        result: if code == SUCCESS || code == SHORT_PACKET {
            Ok(status & 0xFF_FFFF)
        } else {
            Err(code as u8)
        },
    })
}

/// The packet size of endpoint 0 from the first eight bytes of the device
/// descriptor. USB 3 devices give a power of two.
pub fn control_packet(speed: Speed, descriptor: &[u8]) -> Option<u16> {
    let size = *descriptor.get(7)?;
    match speed {
        Speed::Super => (size == 9).then_some(512),
        _ => matches!(size, 8 | 16 | 32 | 64).then_some(size.into()),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Endpoint {
    /// 1 to 15; the device sends on it.
    pub number: u8,
    pub packet: u16,
    pub interval: u8,
}

impl Endpoint {
    /// Its place in the device's contexts and its doorbell value.
    pub fn context_index(&self) -> u8 {
        self.number * 2 + 1
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind { Keyboard, Mouse }

/// A keyboard or mouse within a device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Input {
    pub kind: Kind,
    pub interface: u8,
    pub endpoint: Endpoint,
}

/// The value that selects the configuration with this descriptor.
pub fn configuration_value(configuration: &[u8]) -> Option<u8> {
    configuration.get(5).copied().filter(|&value| value != 0)
}

/// The keyboards and mice in a configuration descriptor that can send simple
/// reports. A malformed rest is ignored.
pub fn inputs(configuration: &[u8]) -> impl Iterator<Item = Input> + '_ {
    const INTERFACE: u8 = 4;
    const ENDPOINT: u8 = 5;
    let mut rest = configuration;
    let mut current = None;
    core::iter::from_fn(move || loop {
        let length = usize::from(*rest.first()?);
        let (entry, after) = rest.split_at_checked(length)?;
        rest = after;
        match *entry {
            // The class is HID with the simple reports. Only the first
            // setting of an interface is active without a further request.
            [_, INTERFACE, interface, setting, _, class, simple, protocol, ..] => {
                current = match (setting, class, simple, protocol) {
                    (0, 3, 1, 1) => Some((interface, Kind::Keyboard)),
                    (0, 3, 1, 2) => Some((interface, Kind::Mouse)),
                    _ => None,
                };
            }
            [_, ENDPOINT, address, attributes, low, high, interval, ..] => {
                let number = address & 15;
                let sends = address & 0x80 != 0 && attributes & 3 == 3 && number != 0;
                if let (true, Some((interface, kind))) = (sends, current) {
                    current = None;
                    let packet = u16::from_le_bytes([low, high]);
                    return Some(Input { kind, interface, endpoint: Endpoint { number, packet, interval } });
                }
            }
            [_, _, ..] => {}
            // Shorter than its own header, so the next one cannot be found.
            _ => return None,
        }
    })
}
