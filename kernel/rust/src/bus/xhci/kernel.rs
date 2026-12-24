//! The controller's memory and registers, and its start during boot.

use super::audio::{self, Player, Recorder, FRAME_BYTES, PACKETS, PACKET_ROOM};
use super::device::{self, Kind, MAX_INPUTS};
use super::reports::{Event, Keyboard, Mouse};
use super::setup::{Action, Contexts, Outcome, Rings, Setup};
use super::*;
use crate::mm::user_memory::kernel::{current_root, set_root};
use crate::pci_info::PciRegisters;
use crate::serial::hardware::{arch_serial_write, arch_serial_write_hex64};
use core::arch::asm;
use core::ffi::CStr;
use core::ptr::addr_of_mut;
use core::sync::atomic::{fence, Ordering};

const BUDGET: u32 = 0x0100_0000;
const SECOND: u64 = 1_000_000_000;
/// How long the ports get to show their devices during boot.
const SETTLE: u64 = SECOND / 5;
/// How long a device or the controller may take for one step.
const PATIENCE: u64 = SECOND;
const PAGE: usize = 4096;
const MAX_DEVICES: usize = 8;
const MAX_SCRATCHPADS: usize = 64;

use crate::storage::{xhci_info_record, xhci_mapping_status};

/// The pages the controller uses. Their addresses are also their physical
/// addresses, and they are zero until the controller starts.
#[repr(C, align(4096))]
struct Dma {
    contexts: [u64; PAGE / 8],
    scratchpad_table: [u64; PAGE / 8],
    commands: [Trb; RING_ENTRIES],
    events: [Trb; RING_ENTRIES],
    event_table: [u64; PAGE / 8],
    scratchpads: [[u8; PAGE]; MAX_SCRATCHPADS],
    input: [u32; PAGE / 4],
    devices: [DevicePages; MAX_DEVICES],
}

/// The pages of one device.
#[repr(C, align(4096))]
struct DevicePages {
    contexts: [u8; PAGE],
    control: [Trb; RING_ENTRIES],
    reports: [[Trb; RING_ENTRIES]; MAX_INPUTS],
    sound: [[Trb; RING_ENTRIES]; 2],
    buffer: [u8; PAGE],
}

impl DevicePages {
    const ZERO: Self = Self {
        contexts: [0; PAGE],
        control: [[0; 4]; RING_ENTRIES],
        reports: [[[0; 4]; RING_ENTRIES]; MAX_INPUTS],
        sound: [[[0; 4]; RING_ENTRIES]; 2],
        buffer: [0; PAGE],
    };
}
static mut DMA: Dma = Dma {
    contexts: [0; PAGE / 8],
    scratchpad_table: [0; PAGE / 8],
    commands: [[0; 4]; RING_ENTRIES],
    events: [[0; 4]; RING_ENTRIES],
    event_table: [0; PAGE / 8],
    scratchpads: [[0; PAGE]; MAX_SCRATCHPADS],
    input: [0; PAGE / 4],
    devices: [DevicePages::ZERO; MAX_DEVICES],
};

/// What the microphone has just sent. No packet crosses a multiple of 64 KiB.
#[repr(C, align(65536))]
struct Recorded([[u8; PACKET_ROOM]; PACKETS]);

static mut RECORDED: Recorded = Recorded([[0; PACKET_ROOM]; PACKETS]);

fn print(text: &CStr) {
    // SAFETY: startup has initialized the port.
    unsafe { arch_serial_write(text.as_ptr().cast()) }
}

fn print_value(text: &CStr, value: u64) {
    print(text);
    // SAFETY: as above.
    unsafe { arch_serial_write_hex64(value) }
}

/// The mapped registers.
struct Window(u64);

impl Registers for Window {
    fn read(&mut self, offset: u32) -> u32 {
        // SAFETY: `Layout` checked that every register lies in the window.
        let value = unsafe { ((self.0 + u64::from(offset)) as *const u32).read_volatile() };
        // Read shared memory only after the register that announces it.
        fence(Ordering::Acquire);
        value
    }

    fn write(&mut self, offset: u32, value: u32) {
        // The controller sees all earlier memory writes first.
        // SAFETY: as above.
        unsafe {
            asm!("mfence", options(nostack, preserves_flags));
            ((self.0 + u64::from(offset)) as *mut u32).write_volatile(value);
        }
    }

    fn pause(&mut self) {
        core::hint::spin_loop();
    }
}

/// The entries of a ring that the software fills.
struct Entries(*mut Trb);

impl Ring for Entries {
    fn write(&mut self, index: usize, trb: Trb) {
        let [a, b, c, d] = trb;
        // SAFETY: the producer stays within its ring of `RING_ENTRIES`.
        unsafe {
            let entry = self.0.add(index).cast::<u32>();
            entry.write_volatile(a);
            entry.add(1).write_volatile(b);
            entry.add(2).write_volatile(c);
            fence(Ordering::Release);
            entry.add(3).write_volatile(d);
        }
    }
}

struct Controller {
    io: Window,
    layout: Layout,
    memory: Memory,
    commands: Producer,
    events: Consumer,
    sources: [Option<Source>; MAX_SOURCES],
    speaker: Option<Speaker>,
    microphone: Option<Microphone>,
    /// Since when a device waits in each port to get ready, or zero.
    plugged: [u64; PORTS_AND_ZERO],
    /// The port of the device in each slot, or zero. The first slot is 1.
    ports: [u8; MAX_DEVICES],
    /// Slots of devices that are gone or cannot be used.
    leaving: [bool; MAX_DEVICES],
    /// Whether the three above may have work to start.
    has_work: bool,
    job: Option<Job>,
    /// Whether to tell about devices. Later, the slow serial port would hold
    /// up the input.
    speaks: bool,
    /// The kernel's own page tables. Those of programs do not map the
    /// registers.
    root: u64,
}

const PORTS_AND_ZERO: usize = 256;

/// What the driver does for one device while everything else goes on.
struct Job {
    task: Task,
    waits_for: Awaited,
    /// The time when a wait ends or the driver gives up.
    until: u64,
}

enum Task {
    SetUp { setup: Setup, slot: u8, control: Producer, gone: bool },
    /// Free the slot of a device.
    Leave(u8),
    /// Stop the sound, and then, if true, forget what was not played.
    Silence(bool),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Awaited {
    Time,
    Port,
    /// The command at this address.
    Command(u64),
    /// So many bytes from the device.
    Answer(u16),
}

/// News for the rest of the kernel, with the number of a keyboard or mouse.
pub enum News {
    Input(usize, Event),
    Added(usize),
    /// Whether it was a keyboard.
    Removed(usize, bool),
}

/// Keyboards and mice in use at once.
pub const MAX_SOURCES: usize = 8;
/// Reports that one of them can deliver before the kernel looks, and the
/// room for each. Simple reports are much shorter.
const REPORTS: usize = 8;
const REPORT_BYTES: usize = 64;

enum Held {
    Keyboard(Keyboard),
    Mouse(Mouse),
}

/// The device that plays sound. Only the first one is used.
struct Speaker {
    slot: u8,
    endpoint: u8,
    ring: u64,
    player: Player,
    /// The sound has to stop, or is about to. Nothing new is played until then.
    stops: bool,
}

/// The device that records sound. Only the first one is used.
struct Microphone {
    slot: u8,
    endpoint: u8,
    ring: u64,
    recorder: Recorder,
    /// The buffer where the recording goes, and its size in frames.
    buffer: u64,
    size: u64,
}

impl Microphone {
    /// Record, and offer the places for packets that are free.
    fn go_on(&mut self) -> bool {
        self.recorder.go_on(&mut Entries(self.ring as *mut Trb), self.ring, address!(RECORDED))
    }

    /// Put a packet that has ended into the buffer. True if there are places to offer.
    fn receive(&mut self, end: &device::Transfer) -> bool {
        if let Some((place, length)) = self.recorder.end(self.ring, end.entry, end.result.ok()) {
            // SAFETY: the controller is done with this place, and gets it again only
            // after this.
            let packets = unsafe { &*address!(RECORDED, *const Recorded) };
            let packet = packets.0.get(place).and_then(|packet| packet.get(..length)).unwrap_or(&[]);
            let (buffer, size) = (self.buffer, self.size);
            self.recorder.take(packet, |position, frame| {
                let Some(place) = position.checked_rem(size) else { return };
                // SAFETY: the buffer has this many frames and belongs to the kernel. A
                // program that has mapped it may read at the same time.
                unsafe { ((buffer + place * FRAME_BYTES) as *mut [u8; FRAME_BYTES as usize]).write_volatile(frame) };
            });
        }
        self.recorder.is_wanted() && self.go_on()
    }
}

/// A keyboard or mouse that sends reports.
struct Source {
    slot: u8,
    endpoint: u8,
    ring: u64,
    producer: Producer,
    buffers: u64,
    length: u16,
    /// The buffer that is filled next. Transfers end in their order.
    next: usize,
    held: Held,
}

impl Source {
    fn buffer(&self, index: usize) -> u64 {
        self.buffers + (index * REPORT_BYTES) as u64
    }

    /// Let the controller fill this buffer.
    fn offer(&mut self, index: usize) {
        let transfer = device::report_transfer(self.buffer(index), self.length);
        self.producer.push(&mut Entries(self.ring as *mut Trb), self.ring, transfer);
    }

    /// Translate the report that has just arrived without its last `missing`
    /// bytes, and offer its buffer again.
    fn receive(&mut self, missing: u32, emit: impl FnMut(Event)) {
        let mut report = [0; REPORT_BYTES];
        // SAFETY: the transfer into this buffer has ended, and the next one
        // starts only below. The buffer lies in the device's own page.
        unsafe {
            core::ptr::copy_nonoverlapping(
                self.buffer(self.next) as *const u8, report.as_mut_ptr(), REPORT_BYTES);
        }
        let length = usize::from(self.length).saturating_sub(missing as usize);
        let report = report.get(..length).unwrap_or(&[]);
        match &mut self.held {
            Held::Keyboard(keyboard) => keyboard.report(report, emit),
            Held::Mouse(mouse) => mouse.report(report, emit),
        }
        self.offer(self.next);
        self.next = (self.next + 1) % REPORTS;
    }
}

impl Controller {
    fn ring_doorbell(&mut self, slot: u8, endpoint: u8) {
        self.io.write(self.layout.doorbells + u32::from(slot) * 4, endpoint.into());
    }

    /// Take everything in that has arrived, and go on with the job.
    fn collect(&mut self, now: u64, news: &mut impl FnMut(News)) {
        // A device that never stops sending must not stop the kernel.
        for _ in 0..RING_ENTRIES {
            let Some(event) = self.event() else { break };
            if let Some(port) = changed_port(event) {
                self.look_at(port, now, news);
            } else if let Some(end) = device::transfer_result(event) {
                self.end_transfer(end, now, news);
            } else if let Some(Awaited::Command(address)) = self.job.as_ref().map(|job| job.waits_for) {
                if let Some(result) = command_result(event, address) {
                    self.end_command(result, now, news);
                }
            }
        }
        match &self.job {
            Some(job) if now < job.until => {}
            Some(Job { waits_for: Awaited::Time, .. }) => self.go_on(Some(Outcome::Done), now, news),
            // It took too long.
            Some(_) => self.go_on(None, now, news),
            None if self.has_work => self.start_job(now),
            None => {}
        }
    }

    fn end_transfer(&mut self, end: device::Transfer, now: u64, news: &mut impl FnMut(News)) {
        if let Some(Job { task: Task::SetUp { slot, .. }, waits_for: Awaited::Answer(length), .. }) = self.job {
            if (slot, 1) == (end.slot, end.endpoint) {
                let missing = end.result.ok().map(|missing| usize::try_from(missing).unwrap_or(usize::MAX));
                let answer = missing.map(|missing| {
                    let bytes = usize::from(length).saturating_sub(missing);
                    // SAFETY: the transfer into this page has ended, and the
                    // next one starts only after the answer was used.
                    let buffer: &[u8; PAGE] = unsafe { &*pages_of(slot).cast::<u8>().add(BUFFER).cast() };
                    Outcome::Answer(buffer.get(..bytes).unwrap_or(&[]))
                });
                return self.go_on(answer, now, news);
            }
        }
        if let Some(speaker) = &mut self.speaker {
            if (speaker.slot, speaker.endpoint) == (end.slot, end.endpoint) {
                // A packet that was lost is over too.
                if !speaker.stops {
                    speaker.player.end(speaker.ring, end.entry);
                }
                return;
            }
        }
        if let Some(microphone) = &mut self.microphone {
            if (microphone.slot, microphone.endpoint) == (end.slot, end.endpoint) {
                if microphone.receive(&end) {
                    self.ring_doorbell(end.slot, end.endpoint);
                }
                return;
            }
        }
        let found = self.sources.iter_mut().enumerate().find(|(_, source)| {
            source.as_ref().is_some_and(|source| (source.slot, source.endpoint) == (end.slot, end.endpoint))
        });
        let Some((place, slot)) = found else { return };
        match (end.result, slot.as_mut()) {
            (Ok(missing), Some(source)) => {
                source.receive(missing, |event| news(News::Input(place, event)));
                self.ring_doorbell(end.slot, end.endpoint);
            }
            // Unplugged or broken; its endpoint has stopped.
            _ => self.remove_sources(end.slot, news),
        }
    }

    /// Forget the keyboards, mice and sound of a device.
    fn remove_sources(&mut self, slot: u8, news: &mut impl FnMut(News)) {
        self.speaker.take_if(|speaker| speaker.slot == slot);
        self.microphone.take_if(|microphone| microphone.slot == slot);
        for (place, source) in self.sources.iter_mut().enumerate() {
            if let Some(Source { held, .. }) = source.take_if(|source| source.slot == slot) {
                news(News::Removed(place, matches!(held, Held::Keyboard(_))));
            }
        }
    }

    /// A port has changed: a plug was put in or pulled out, or its reset is
    /// over.
    fn look_at(&mut self, port: u8, now: u64, news: &mut impl FnMut(News)) {
        let layout = self.layout;
        let Some(state) = look_at_port(&mut self.io, &layout, port) else { return };
        if state.changed || !state.connected {
            for index in 0..MAX_DEVICES {
                if self.ports.get(index) == Some(&port) {
                    self.remove_sources(index as u8 + 1, news);
                    if let Some(leaving) = self.leaving.get_mut(index) {
                        *leaving = true;
                    }
                }
            }
            if let Some(plugged) = self.plugged.get_mut(usize::from(port)) {
                *plugged = if state.connected { now.max(1) } else { 0 };
            }
            self.has_work = true;
            if let Some(Job { task: Task::SetUp { setup, gone, .. }, waits_for, .. }) = &mut self.job {
                if setup.port == port {
                    *gone = true;
                    // The end of a command tells whether there is a slot.
                    if !matches!(waits_for, Awaited::Command(_)) {
                        self.go_on(None, now, news);
                    }
                }
            }
        } else if let (Some(speed), Some(Job { task: Task::SetUp { setup, .. }, waits_for: Awaited::Port, .. })) =
            (state.enabled, &self.job)
        {
            if setup.port == port {
                self.go_on(Some(Outcome::Enabled(speed)), now, news);
            }
        }
    }

    fn end_command(&mut self, result: Result<u8, u8>, now: u64, news: &mut impl FnMut(News)) {
        let Some(job) = &mut self.job else { return };
        match &mut job.task {
            Task::Leave(slot) => {
                let index = usize::from(*slot).wrapping_sub(1);
                if let Some(port) = self.ports.get_mut(index) {
                    *port = 0;
                }
                self.job = None;
                self.has_work = true;
            }
            Task::Silence(is_stopped) => {
                let is_stopped = *is_stopped;
                self.job = None;
                self.has_work = true;
                let Some(speaker) = self.speaker.as_mut().filter(|speaker| speaker.stops) else { return };
                if is_stopped {
                    speaker.stops = false;
                    return;
                }
                let next = speaker.player.stopped(speaker.ring);
                let command = audio::go_on_command(speaker.slot, speaker.endpoint, next);
                self.silence(command, true, now);
            }
            Task::SetUp { setup, slot, .. } if *slot == 0 => {
                let rings = result.ok().and_then(|new| {
                    *slot = new;
                    let index = usize::from(new.checked_sub(1)?);
                    *self.ports.get_mut(index)? = setup.port;
                    // SAFETY: the index is in range, and the slot is new, so
                    // nothing uses its pages.
                    Some(unsafe { prepare_pages(new) })
                });
                self.go_on(rings.map(Outcome::Slot), now, news);
            }
            Task::SetUp { .. } => self.go_on(result.ok().map(|_| Outcome::Done), now, news),
        }
    }

    fn silence(&mut self, trb: Trb, is_stopped: bool, now: u64) {
        let address = self.command(trb);
        self.job = Some(Job {
            task: Task::Silence(is_stopped), waits_for: Awaited::Command(address), until: now + PATIENCE,
        });
    }

    /// Start to stop the sound, to free a slot, or else to set up a device.
    fn start_job(&mut self, now: u64) {
        if let Some(speaker) = self.speaker.as_ref().filter(|speaker| speaker.stops) {
            return self.silence(audio::stop_command(speaker.slot, speaker.endpoint), false, now);
        }
        if let Some(index) = self.leaving.iter().position(|&leaving| leaving) {
            if let Some(leaving) = self.leaving.get_mut(index) {
                *leaving = false;
            }
            let slot = index as u8 + 1;
            self.start_leaving(slot, now);
            return;
        }
        let Some(port) = self.plugged.iter().position(|&since| since != 0) else {
            self.has_work = false;
            return;
        };
        let Some(plugged) = self.plugged.get_mut(port) else { return };
        let since = core::mem::take(plugged);
        let (setup, action) = Setup::new(port as u8, now.saturating_sub(since));
        let task = Task::SetUp { setup, slot: 0, control: Producer::NEW, gone: false };
        self.job = Some(Job { task, waits_for: Awaited::Time, until: now });
        self.act(action, now, &mut |_| {});
    }

    fn start_leaving(&mut self, slot: u8, now: u64) {
        let address = self.command(device::slot_command(TYPE_DISABLE_SLOT, slot, 0));
        self.job = Some(Job {
            task: Task::Leave(slot), waits_for: Awaited::Command(address), until: now + PATIENCE,
        });
    }

    /// Do what comes after a step that ended like this, or give up.
    fn go_on(&mut self, outcome: Option<Outcome<'_>>, now: u64, news: &mut impl FnMut(News)) {
        let Some(job) = &mut self.job else { return };
        let Task::SetUp { setup, slot, gone, .. } = &mut job.task else {
            // The controller does not free the slot, so it stays unused. Or it
            // does not stop the sound.
            if matches!(job.task, Task::Silence(_)) {
                self.speaker = None;
            }
            self.job = None;
            self.has_work = true;
            return;
        };
        if let (Some(Outcome::Enabled(_)), true) = (outcome, self.speaks) {
            print_value(c"Project Rust: USB device on port (hex): ", setup.port.into());
        }
        let action = outcome.filter(|_| !*gone).and_then(|outcome| setup.next(outcome));
        let slot = *slot;
        match action {
            Some(action) => self.act(action, now, news),
            None => {
                if self.speaks {
                    print(c"Project Rust: this USB device is not used\r\n");
                }
                self.job = None;
                if let Some(leaving) = self.leaving.get_mut(usize::from(slot).wrapping_sub(1)) {
                    *leaving = true;
                }
                self.has_work = true;
            }
        }
    }

    fn act(&mut self, action: Action, now: u64, news: &mut impl FnMut(News)) {
        let layout = self.layout;
        let Some(Job { task: Task::SetUp { setup, slot, control, .. }, .. }) = &mut self.job else { return };
        let (port, slot) = (setup.port, *slot);
        let (waits_for, until) = match action {
            Action::Wait(time) => (Awaited::Time, now + time),
            Action::Enable => {
                let state = look_at_port(&mut self.io, &layout, port);
                if let Some(speed) = state.and_then(|state| state.enabled) {
                    return self.go_on(Some(Outcome::Enabled(speed)), now, news);
                }
                reset_port(&mut self.io, &layout, port);
                (Awaited::Port, now + PATIENCE)
            }
            Action::NewSlot => (Awaited::Command(self.command(command(TYPE_ENABLE_SLOT))), now + PATIENCE),
            Action::Configure(kind, contexts) => {
                (Awaited::Command(self.configure(kind, slot, &contexts)), now + PATIENCE)
            }
            Action::Request(request) => {
                let pages = pages_of(slot) as u64;
                let ring = pages + CONTROL as u64;
                if request.kind & 0x80 == 0 {
                    // SAFETY: the page belongs to the device, whose last
                    // transfer has ended.
                    unsafe { ((pages + BUFFER as u64) as *mut [u8; 3]).write_volatile(request.sends) };
                }
                for trb in request.stages(pages + BUFFER as u64).into_iter().flatten() {
                    control.push(&mut Entries(ring as *mut Trb), ring, trb);
                }
                self.ring_doorbell(slot, 1);
                (Awaited::Answer(request.length), now + PATIENCE)
            }
            Action::Listen => {
                let inputs = setup.inputs;
                let ([output, input], [ring, recording]) = (setup.lines, setup.rings.sound);
                if let (Some(line), None) = (input, &self.microphone) {
                    self.microphone = Some(Microphone {
                        slot, endpoint: line.context_index(), ring: recording, recorder: Recorder::new(&line), buffer: 0,
                        size: 0,
                    });
                    if self.speaks {
                        print(c"Project Rust: USB microphone is set up\r\n");
                    }
                }
                if let (Some(output), None) = (output, &self.speaker) {
                    self.speaker = Some(Speaker {
                        slot, endpoint: output.context_index(), ring,
                        player: Player::new(output.packet_frames(setup.speed)), stops: false,
                    });
                    if self.speaks {
                        print(c"Project Rust: USB sound is set up\r\n");
                    }
                }
                self.job = None;
                self.has_work = true;
                return self.listen(slot, inputs, news);
            }
        };
        if let Some(job) = &mut self.job {
            (job.waits_for, job.until) = (waits_for, until);
        }
    }

    /// Start to collect the reports of a device's keyboards and mice.
    fn listen(&mut self, slot: u8, inputs: [Option<device::Input>; MAX_INPUTS], news: &mut impl FnMut(News)) {
        let pages = pages_of(slot) as u64;
        for (place, input) in inputs.into_iter().enumerate() {
            let Some(input) = input else { continue };
            let Some((number, free)) = self.sources.iter_mut().enumerate().find(|(_, source)| source.is_none())
            else {
                return;
            };
            let endpoint = input.endpoint.context_index();
            let source = free.insert(Source {
                slot, endpoint,
                ring: pages + (REPORT_RINGS + place * PAGE) as u64,
                producer: Producer::NEW,
                buffers: pages + (BUFFER + place * REPORTS * REPORT_BYTES) as u64,
                length: (input.endpoint.packet & 0x7FF).min(REPORT_BYTES as u16),
                next: 0,
                held: match input.kind {
                    Kind::Keyboard => Held::Keyboard(Keyboard::default()),
                    Kind::Mouse => Held::Mouse(Mouse::default()),
                },
            });
            for index in 0..REPORTS {
                source.offer(index);
            }
            self.ring_doorbell(slot, endpoint);
            if self.speaks {
                print(match input.kind {
                    Kind::Keyboard => c"Project Rust: USB keyboard is set up\r\n",
                    Kind::Mouse => c"Project Rust: USB mouse is set up\r\n",
                });
            }
            news(News::Added(number));
        }
    }

    /// Whether there is anything to do. This reads only memory.
    fn is_due(&self, now: u64) -> bool {
        self.has_event() || self.job.as_ref().map_or(self.has_work, |job| now >= job.until)
    }

    /// Whether an event waits. This reads only memory.
    fn has_event(&self) -> bool {
        let entry = (self.memory.events as *const Trb).wrapping_add(self.events.index());
        // SAFETY: the index stays within the ring, and the last of the four
        // words exists.
        self.events.is_filled(unsafe { entry.cast::<u32>().add(3).read_volatile() })
    }

    /// The next event, if the controller has written one.
    fn event(&mut self) -> Option<Trb> {
        let entry = (self.memory.events as *const Trb).wrapping_add(self.events.index());
        // SAFETY: the index stays within the ring. The last word says whether
        // the others are complete, so it is read first.
        let trb = unsafe {
            let words = entry.cast::<u32>();
            let last = words.add(3).read_volatile();
            fence(Ordering::Acquire);
            [words.read_volatile(), words.add(1).read_volatile(), words.add(2).read_volatile(), last]
        };
        let event = self.events.take(trb)?;
        acknowledge(&mut self.io, &self.layout, self.memory.events, &self.events);
        Some(event)
    }

    /// Give the controller a command and return its address.
    fn command(&mut self, trb: Trb) -> u64 {
        let base = self.memory.commands;
        let address = self.commands.push(&mut Entries(base as *mut Trb), base, trb);
        self.ring_doorbell(0, 0);
        address
    }

    /// Give it a command about a device with these changed contexts.
    fn configure(&mut self, kind: u32, slot: u8, contexts: &Contexts) -> u64 {
        let words = usize::from(self.layout.context_bytes) / 4;
        // SAFETY: the page belongs to the driver, and the controller reads it
        // only during such a command. There is one at a time.
        let input = unsafe {
            let dma = address!(DMA, *mut Dma);
            &mut *addr_of_mut!((*dma).input)
        };
        input.fill(0);
        for (index, context) in contexts.iter().flatten() {
            // The second word says which contexts to use. They follow the
            // block that this word is in.
            if let Some(used) = input.get_mut(1) {
                *used |= 1u32 << *index;
            }
            let start = (usize::from(*index) + 1) * words;
            if let Some(place) = input.get_mut(start..start + context.len()) {
                place.copy_from_slice(context);
            }
        }
        self.command(device::slot_command(kind, slot, input.as_ptr() as u64))
    }
}

/// Where the parts of a device's pages start.
const CONTROL: usize = core::mem::offset_of!(DevicePages, control);
const REPORT_RINGS: usize = core::mem::offset_of!(DevicePages, reports);
const SOUND: usize = core::mem::offset_of!(DevicePages, sound);
const BUFFER: usize = core::mem::offset_of!(DevicePages, buffer);

/// The pages of the device in a slot. Slots without pages are never set up.
fn pages_of(slot: u8) -> *mut DevicePages {
    let index = usize::from(slot).saturating_sub(1).min(MAX_DEVICES - 1);
    let dma = address!(DMA, *mut Dma);
    // SAFETY: only the address of a resident page; the index is in range.
    unsafe { addr_of_mut!((*dma).devices).cast::<DevicePages>().add(index) }
}

/// Clear the pages of a new slot and give them to the controller.
///
/// # Safety
/// The slot has pages, and the controller does not use them.
unsafe fn prepare_pages(slot: u8) -> Rings {
    let pages = pages_of(slot);
    let start = pages as u64;
    // SAFETY: guaranteed by the caller. The context pointer is one of the 256
    // in its page.
    unsafe {
        core::ptr::write_bytes(pages, 0, 1);
        let dma = address!(DMA, *mut Dma);
        addr_of_mut!((*dma).contexts).cast::<u64>().add(usize::from(slot)).write_volatile(start);
    }
    let mut reports = [start + REPORT_RINGS as u64; MAX_INPUTS];
    for (place, ring) in reports.iter_mut().enumerate() {
        *ring += (place * PAGE) as u64;
    }
    Rings { control: start + CONTROL as u64, reports, sound: [start + SOUND as u64, start + (SOUND + PAGE) as u64] }
}

fn now() -> u64 {
    let (base, hz, _) = crate::syscall::clock_entry::clock_snapshot();
    crate::syscall::adjtimex::elapsed_nanoseconds(base, hz)
}

/// Fill in the tables that name the other pages.
fn prepare_memory(layout: &Layout) -> Option<Memory> {
    let count = usize::from(layout.scratchpads);
    if count > MAX_SCRATCHPADS {
        return None;
    }
    let dma = address!(DMA, *mut Dma);
    // SAFETY: the reset controller does not use these pages yet, and nothing
    // else refers to them.
    unsafe {
        let pages = addr_of_mut!((*dma).scratchpads) as u64;
        for (index, entry) in (&mut (*dma).scratchpad_table).iter_mut().take(count).enumerate() {
            *entry = pages + (index * PAGE) as u64;
        }
        let events = addr_of_mut!((*dma).events) as u64;
        let contexts = addr_of_mut!((*dma).contexts).cast::<u64>();
        if count != 0 {
            contexts.write(addr_of_mut!((*dma).scratchpad_table) as u64);
        }
        let table = addr_of_mut!((*dma).event_table).cast::<u64>();
        table.write(events);
        table.add(1).write(RING_ENTRIES as u64);
        Some(Memory {
            contexts: contexts as u64,
            commands: addr_of_mut!((*dma).commands) as u64,
            events,
            event_table: table as u64,
        })
    }
}

fn start_controller(info: &PciRegisters) -> Option<Controller> {
    let mut io = Window(info.base);
    // SAFETY: the published record names the claimed controller.
    if unsafe { crate::bus::pci::pci_device_enable_dma(info) } & 4 == 0 {
        return None; // not a bus master
    }
    let length = info.bytes as u32;
    let layout = Layout::read(&mut io, length)?;
    if !take_from_firmware(&mut io, &layout, length, BUDGET) {
        print(c"Project Rust: the firmware did not release the USB controller; taking it anyway\r\n");
    }
    if !reset(&mut io, &layout, BUDGET) {
        return None;
    }
    let memory = prepare_memory(&layout)?;
    if !start(&mut io, &layout, &memory, BUDGET) {
        return None;
    }
    let mut controller = Controller {
        io, layout, memory, commands: Producer::NEW, events: Consumer::NEW,
        sources: [const { None }; MAX_SOURCES], speaker: None, microphone: None, plugged: [0; PORTS_AND_ZERO], ports: [0; MAX_DEVICES],
        leaving: [false; MAX_DEVICES], has_work: false, job: None, speaks: true, root: current_root(),
    };
    // Both rings work if the controller answers.
    let address = controller.command(command(TYPE_NO_OP));
    for _ in 0..BUDGET {
        if let Some(result) = controller.event().and_then(|event| command_result(event, address)) {
            return result.ok().map(|_| controller);
        }
        controller.io.pause();
    }
    None
}

/// Set up the devices in all ports and return how many there are.
fn set_up_devices(controller: &mut Controller) -> u32 {
    let layout = controller.layout;
    power_ports(&mut controller.io, &layout);
    let start = now();
    // Every round reads a register, so this ends even without a clock.
    let mut rounds = 0..BUDGET;
    let mut wait = |controller: &mut Controller| {
        controller.io.read(layout.operational + STATUS);
        rounds.next().is_some()
    };
    while now().saturating_sub(start) < SETTLE && wait(controller) {}
    let mut devices = 0;
    for port in 1..=layout.ports {
        let state = look_at_port(&mut controller.io, &layout, port);
        if state.is_some_and(|state| state.connected) {
            devices += 1;
            if let Some(plugged) = controller.plugged.get_mut(usize::from(port)) {
                *plugged = start.max(1);
            }
        }
    }
    controller.has_work = true;
    while (controller.has_work || controller.job.is_some()) && wait(controller) {
        controller.collect(now(), &mut |_| {});
    }
    devices
}

/// Start the USB controller and list the devices on its ports. The kernel
/// also runs without one.
///
/// # Safety
/// Called once by the boot processor, on the kernel's own page tables, which
/// map the controller's registers and the kernel image.
pub unsafe fn kernel_usb_start() {
    // SAFETY: a resident word and record that startup has filled in.
    let (mapped, info) = unsafe {
        ((address!(xhci_mapping_status, *const u32)).read(),
         &*(address!(xhci_info_record, *const PciRegisters)))
    };
    if mapped != 1 {
        return;
    }
    let Some(mut controller) = start_controller(info) else {
        print(c"Project Rust: USB controller start failed\r\n");
        return;
    };
    print(c"Project Rust: USB controller started and answered a command\r\n");
    let devices = set_up_devices(&mut controller);
    print_value(c"Project Rust: USB devices found (hex): ", devices.into());
    controller.speaks = false;
    // SAFETY: the boot processor runs this once, before anything polls.
    unsafe { (address!(RUNNING) as *mut Option<Controller>).write(Some(controller)) };
}

static mut RUNNING: Option<Controller> = None;

/// Pass on the input that has arrived since the last call, and set up or forget
/// devices that were plugged in or out. `news` may not touch the memory of
/// programs or ask this module about devices.
pub fn poll(now: u64, mut news: impl FnMut(News)) {
    // SAFETY: only the boot processor polls, between system calls, and the
    // reference ends with this call.
    let running = unsafe { &mut *(address!(RUNNING) as *mut Option<Controller>) };
    let Some(controller) = running.as_mut().filter(|controller| controller.is_due(now)) else {
        return;
    };
    let own = current_root();
    // SAFETY: the kernel's root maps this code, its stack and its data at the
    // same addresses, and `news` uses only the kernel's data. The program's
    // root is put back unchanged.
    unsafe {
        set_root(controller.root);
        controller.collect(now, &mut news);
        set_root(own);
    }
}

/// Whether the keyboard or mouse with this number exists, and if so, whether
/// it is a keyboard.
pub fn is_keyboard(place: usize) -> Option<bool> {
    // SAFETY: as above.
    let running = unsafe { &*(address!(RUNNING) as *const Option<Controller>) };
    let source = running.as_ref()?.sources.get(place)?.as_ref()?;
    Some(matches!(source.held, Held::Keyboard(_)))
}

fn controller() -> Option<&'static mut Controller> {
    // SAFETY: only the boot processor uses this, in system calls and between
    // them, and no caller keeps the reference while it takes another one.
    unsafe { (*(address!(RUNNING) as *mut Option<Controller>)).as_mut() }
}

/// Whether a device plays sound.
pub fn has_speaker() -> bool {
    controller().is_some_and(|controller| controller.speaker.is_some())
}

/// Whether a device records sound.
pub fn has_microphone() -> bool {
    controller().is_some_and(|controller| controller.microphone.is_some())
}

/// The frames that were recorded since the start.
pub fn recorded() -> u64 {
    controller().and_then(|controller| controller.microphone.as_ref()).map_or(0, |microphone| microphone.recorder.recorded)
}

/// Record into the buffer with `size` frames at this address, from now on.
pub fn record(buffer: u64, size: u64) {
    let Some(controller) = controller() else { return };
    let Some(microphone) = &mut controller.microphone else { return };
    (microphone.buffer, microphone.size) = (buffer, size);
    if microphone.go_on() {
        let (slot, endpoint, own) = (microphone.slot, microphone.endpoint, current_root());
        // SAFETY: as in `poll`.
        unsafe {
            set_root(controller.root);
            controller.ring_doorbell(slot, endpoint);
            set_root(own);
        }
    }
}

/// Stop to record.
pub fn stop_recording() {
    if let Some(microphone) = controller().and_then(|controller| controller.microphone.as_mut()) {
        microphone.recorder.stop();
    }
}

/// The frames that were played since the last stop.
pub fn played() -> u64 {
    controller().and_then(|controller| controller.speaker.as_ref())
        .filter(|speaker| !speaker.stops).map_or(0, |speaker| speaker.player.played)
}

/// Play the buffer at this physical address, as `Player::send` does.
pub fn play(buffer: u64, size: u64, until: u64, is_last: bool) {
    let Some(controller) = controller() else { return };
    let Some(speaker) = controller.speaker.as_mut().filter(|speaker| !speaker.stops) else { return };
    let ring = speaker.ring;
    if speaker.player.send(&mut Entries(ring as *mut Trb), ring, buffer, size, until, is_last) {
        let (slot, endpoint, own) = (speaker.slot, speaker.endpoint, current_root());
        // SAFETY: as in `poll`.
        unsafe {
            set_root(controller.root);
            controller.ring_doorbell(slot, endpoint);
            set_root(own);
        }
    }
}

/// Whether the sound still has to stop.
pub fn is_stopping() -> bool {
    controller().and_then(|controller| controller.speaker.as_ref()).is_some_and(|speaker| speaker.stops)
}

/// Stop at once and forget what was not played.
pub fn silence() {
    let Some(controller) = controller() else { return };
    let Some(speaker) = &mut controller.speaker else { return };
    if speaker.player.is_busy() {
        speaker.stops = true;
        controller.has_work = true;
    } else if !speaker.stops {
        speaker.player.rewind();
    }
}
