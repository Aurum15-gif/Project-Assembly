//! How a device that was plugged in gets ready, one step at a time. Nothing
//! here waits: the kernel comes back when a step has ended, so the input of
//! other devices is not held up.

use super::audio::{self, Line};
use super::device::{
    self, control_context, control_packet, interrupt_context, slot_context, Context, Input, Request, MAX_INPUTS,
    TYPE_ADDRESS_DEVICE, TYPE_CONFIGURE_ENDPOINT, TYPE_EVALUATE_CONTEXT,
};
use super::Speed;

const MILLISECOND: u64 = 1_000_000;
/// A plug has to stay in for so long before its device is used.
pub const DEBOUNCE: u64 = 100 * MILLISECOND;
/// What a device may need after a reset or a new address.
const RECOVERY: u64 = 10 * MILLISECOND;
/// The longest configuration that is read, which fills the device's buffer.
const CONFIGURATION_BYTES: u16 = 4096;

/// The changed contexts of a command, each with its index. Index 0 is the slot.
pub type Contexts = [Option<(u8, Context)>; MAX_INPUTS + 3];

/// Where the controller finds the rings of a device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rings {
    pub control: u64,
    pub reports: [u64; MAX_INPUTS],
    /// For the sound to play, and that to record.
    pub sound: [u64; 2],
}

/// How the last action ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome<'a> {
    /// The wait or the command is over.
    Done,
    /// The port works, with a device of this speed.
    Enabled(Speed),
    /// The controller has a slot for the device, with these rings.
    Slot(Rings),
    /// The device has answered.
    Answer(&'a [u8]),
}

/// What to do next.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    /// Come back after this many nanoseconds.
    Wait(u64),
    /// Reset the port if it does not work yet.
    Enable,
    NewSlot,
    /// A command of this kind about the slot.
    Configure(u32, Contexts),
    Request(Request),
    /// It is ready. Its keyboards and mice send reports from now on.
    Listen,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    Plugged, Enabling, Recovering, NewSlot, Addressing, Addressed, FirstBytes, Packet, Head, Configuration,
    Endpoints, Selecting,
    /// Choosing the setting and the rate of the line with this number.
    Sound(usize), Rate(usize),
    /// Asking for simple reports from the input with this number.
    Simple(usize),
}

/// A device that is getting ready.
#[derive(Clone, Copy, Debug)]
pub struct Setup {
    pub port: u8,
    pub speed: Speed,
    /// Its keyboards and mice, once they are known.
    pub inputs: [Option<Input>; MAX_INPUTS],
    /// How it plays sound and how it records it, if it does.
    pub lines: [Option<Line>; 2],
    pub rings: Rings,
    /// The number of its configuration.
    configuration: u8,
    step: Step,
}

impl Setup {
    /// A device that has been in this port for `since` nanoseconds.
    pub fn new(port: u8, since: u64) -> (Self, Action) {
        let setup = Self {
            port, speed: Speed::Low, inputs: [None; MAX_INPUTS], lines: [None; 2],
            rings: Rings { control: 0, reports: [0; MAX_INPUTS], sound: [0; 2] }, configuration: 0, step: Step::Plugged,
        };
        (setup, Action::Wait(DEBOUNCE.saturating_sub(since)))
    }

    fn go(&mut self, step: Step, action: Action) -> Option<Action> {
        self.step = step;
        Some(action)
    }

    /// The step after one that ended like this. `None` if the device cannot be
    /// used.
    pub fn next(&mut self, outcome: Outcome<'_>) -> Option<Action> {
        match (self.step, outcome) {
            (Step::Plugged, Outcome::Done) => self.go(Step::Enabling, Action::Enable),
            (Step::Enabling, Outcome::Enabled(speed)) => {
                self.speed = speed;
                self.go(Step::Recovering, Action::Wait(RECOVERY))
            }
            (Step::Recovering, Outcome::Done) => self.go(Step::NewSlot, Action::NewSlot),
            (Step::NewSlot, Outcome::Slot(rings)) => {
                self.rings = rings;
                let control = control_context(self.speed.first_packet(), rings.control);
                self.go(Step::Addressing, Action::Configure(TYPE_ADDRESS_DEVICE, [
                    Some((0, slot_context(self.speed, self.port, 1))), Some((1, control)), None, None, None,
                ]))
            }
            (Step::Addressing, Outcome::Done) => self.go(Step::Addressed, Action::Wait(RECOVERY)),
            (Step::Addressed, Outcome::Done) => {
                self.go(Step::FirstBytes, Action::Request(Request::descriptor(Request::DEVICE, 8)))
            }
            (Step::FirstBytes, Outcome::Answer(bytes)) => {
                let packet = control_packet(self.speed, bytes)?;
                if packet == self.speed.first_packet() {
                    return self.read_head();
                }
                let control = control_context(packet, self.rings.control);
                self.go(Step::Packet, Action::Configure(TYPE_EVALUATE_CONTEXT, [Some((1, control)), None, None, None, None]))
            }
            (Step::Packet, Outcome::Done) => self.read_head(),
            (Step::Head, Outcome::Answer(bytes)) => {
                let length = u16::from_le_bytes([*bytes.get(2)?, *bytes.get(3)?]).min(CONFIGURATION_BYTES);
                let request = Request::descriptor(Request::CONFIGURATION, length);
                self.go(Step::Configuration, Action::Request(request))
            }
            (Step::Configuration, Outcome::Answer(bytes)) => {
                self.configuration = device::configuration_value(bytes)?;
                for (place, input) in self.inputs.iter_mut().zip(device::inputs(bytes)) {
                    *place = Some(input);
                }
                self.lines = [false, true].map(|records| audio::line(bytes, self.speed, records));
                if self.inputs.iter().all(Option::is_none) && self.lines.iter().all(Option::is_none) {
                    return None;
                }
                let contexts = self.endpoints();
                self.go(Step::Endpoints, Action::Configure(TYPE_CONFIGURE_ENDPOINT, contexts))
            }
            (Step::Endpoints, Outcome::Done) => {
                let request = Request::set_configuration(self.configuration);
                self.go(Step::Selecting, Action::Request(request))
            }
            (Step::Selecting, Outcome::Answer(_)) => self.select_line(0),
            (Step::Sound(place), Outcome::Answer(_)) => {
                match self.lines.get(place).copied().flatten().and_then(|line| line.set_rate()) {
                    Some(request) => self.go(Step::Rate(place), Action::Request(request)),
                    None => self.select_line(place + 1),
                }
            }
            (Step::Rate(place), Outcome::Answer(_)) => self.select_line(place + 1),
            (Step::Simple(place), Outcome::Answer(_)) => self.ask_for_simple_reports(place + 1),
            _ => None,
        }
    }

    fn read_head(&mut self) -> Option<Action> {
        self.go(Step::Head, Action::Request(Request::descriptor(Request::CONFIGURATION, 9)))
    }

    /// Let the next line from this one on take or send sound.
    fn select_line(&mut self, place: usize) -> Option<Action> {
        for (place, line) in self.lines.into_iter().enumerate().skip(place) {
            if let Some(line) = line {
                return self.go(Step::Sound(place), Action::Request(line.select()));
            }
        }
        self.ask_for_simple_reports(0)
    }

    fn ask_for_simple_reports(&mut self, place: usize) -> Option<Action> {
        // The inputs fill the places from the first one on.
        match self.inputs.get(place) {
            Some(Some(input)) => {
                let request = Request::set_boot_protocol(input.interface);
                self.go(Step::Simple(place), Action::Request(request))
            }
            _ => Some(Action::Listen),
        }
    }

    /// The slot, then one endpoint for each input and those for sound.
    fn endpoints(&self) -> Contexts {
        let mut contexts = [None; MAX_INPUTS + 3];
        let mut last = 1;
        for ((place, input), ring) in contexts.iter_mut().skip(1).zip(self.inputs).zip(self.rings.reports) {
            let Some(input) = input else { continue };
            let index = input.endpoint.context_index();
            *place = Some((index, interrupt_context(self.speed, &input.endpoint, ring)));
            last = last.max(index);
        }
        for ((place, line), ring) in contexts.iter_mut().skip(1 + MAX_INPUTS).zip(self.lines).zip(self.rings.sound) {
            let Some(line) = line else { continue };
            *place = Some((line.context_index(), line.context(self.speed, ring)));
            last = last.max(line.context_index());
        }
        if let Some(slot) = contexts.first_mut() {
            *slot = Some((0, slot_context(self.speed, self.port, last)));
        }
        contexts
    }
}
