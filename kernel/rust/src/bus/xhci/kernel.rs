//! The controller's memory and registers, and its start during boot.

use super::device::{self, Context, Input, Kind, Request, MAX_INPUTS};
use super::reports::{Event, Keyboard, Mouse};
use super::*;
use crate::mm::user_memory::kernel::{current_root, set_root};
use crate::pci_info::PciXhciInfo;
use crate::serial::hardware::{arch_serial_write, arch_serial_write_hex64};
use core::arch::asm;
use core::ffi::CStr;
use core::ptr::addr_of_mut;
use core::sync::atomic::{fence, Ordering};

const BUDGET: u32 = 0x0100_0000;
/// Register reads, each up to a microsecond, while devices show up.
const SETTLE_READS: u32 = 200_000;
/// The same for the 10 ms that a device may need after a reset or a new
/// address.
const RECOVERY_READS: u32 = 20_000;
const PAGE: usize = 4096;
const MAX_DEVICES: usize = 8;
const MAX_SCRATCHPADS: usize = 64;

extern "sysv64" {
    static xhci_info_record: PciXhciInfo;
    static xhci_mapping_status: u32;
}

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
    buffer: [u8; PAGE],
}

impl DevicePages {
    const ZERO: Self = Self {
        contexts: [0; PAGE],
        control: [[0; 4]; RING_ENTRIES],
        reports: [[[0; 4]; RING_ENTRIES]; MAX_INPUTS],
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

/// The address of a kernel symbol, without a load from the GOT.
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
    /// The kernel's own page tables. Those of programs do not map the
    /// registers.
    root: u64,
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

    /// Start to collect reports. Before this, events about them would be
    /// lost to a command that waits for its own.
    fn listen(&mut self) {
        for place in 0..MAX_SOURCES {
            let Some(Some(source)) = self.sources.get_mut(place) else { continue };
            for index in 0..REPORTS {
                source.offer(index);
            }
            let (slot, endpoint) = (source.slot, source.endpoint);
            self.ring_doorbell(slot, endpoint);
        }
    }

    /// Pass on everything that has arrived, with the number of its source.
    fn collect(&mut self, mut emit: impl FnMut(usize, Event)) {
        // A device that never stops sending must not stop the kernel.
        for _ in 0..RING_ENTRIES {
            let Some(event) = self.event() else { return };
            let Some(end) = device::transfer_result(event) else { continue };
            let found = self.sources.iter_mut().enumerate().find(|(_, source)| {
                source.as_ref().is_some_and(|source| (source.slot, source.endpoint) == (end.slot, end.endpoint))
            });
            let Some((place, slot)) = found else { continue };
            match (end.result, slot.as_mut()) {
                (Ok(missing), Some(source)) => {
                    source.receive(missing, |event| emit(place, event));
                    self.ring_doorbell(end.slot, end.endpoint);
                }
                // Unplugged or broken; its endpoint has stopped.
                _ => *slot = None,
            }
        }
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

    /// Run one command. Events about anything else are dropped.
    fn run(&mut self, trb: Trb) -> Option<Result<u8, u8>> {
        let base = self.memory.commands;
        let address = self.commands.push(&mut Entries(base as *mut Trb), base, trb);
        self.io.write(self.layout.doorbells, 0);
        for _ in 0..BUDGET {
            if let Some(result) = self.event().and_then(|event| command_result(event, address)) {
                return Some(result);
            }
            self.io.pause();
        }
        None
    }
}

/// A device while it is set up.
struct Device {
    slot: u8,
    speed: Speed,
    port: u8,
    pages: *mut DevicePages,
    control: Producer,
}

impl Controller {
    fn settle(&mut self, reads: u32) {
        for _ in 0..reads {
            self.io.read(self.layout.operational + STATUS);
        }
    }

    /// Run a command about a device whose changed contexts are `contexts`,
    /// each with its index. Index 0 is the slot.
    fn configure(&mut self, kind: u32, slot: u8, contexts: &[(u8, Context)]) -> Option<()> {
        let words = usize::from(self.layout.context_bytes) / 4;
        // SAFETY: the page belongs to the driver, and the controller reads it
        // only during the command below, which has ended when this returns.
        let input = unsafe {
            let dma = address!(DMA) as *mut Dma;
            &mut *addr_of_mut!((*dma).input)
        };
        input.fill(0);
        for (index, context) in contexts {
            // The second word says which contexts to use. They follow the
            // block that this word is in.
            *input.get_mut(1)? |= 1u32 << *index;
            let start = (usize::from(*index) + 1) * words;
            input.get_mut(start..start + context.len())?.copy_from_slice(context);
        }
        let command = device::slot_command(kind, slot, input.as_ptr() as u64);
        self.run(command)?.ok().map(|_| ())
    }

    /// Run one request on endpoint 0. Data arrives in the device's buffer.
    fn request(&mut self, device: &mut Device, request: Request) -> Option<()> {
        // SAFETY: only the addresses of the device's own pages.
        let (ring, buffer) = unsafe {
            (addr_of_mut!((*device.pages).control) as u64, addr_of_mut!((*device.pages).buffer) as u64)
        };
        for trb in request.stages(buffer).into_iter().flatten() {
            device.control.push(&mut Entries(ring as *mut Trb), ring, trb);
        }
        self.io.write(self.layout.doorbells + u32::from(device.slot) * 4, 1);
        for _ in 0..BUDGET {
            let ended = self.event().and_then(device::transfer_result)
                .filter(|end| end.slot == device.slot && end.endpoint == 1);
            if let Some(end) = ended {
                return end.result.ok().map(|_| ());
            }
            self.io.pause();
        }
        None
    }

    /// Read a descriptor of `length` bytes.
    fn descriptor<'a>(&mut self, device: &'a mut Device, kind: u8, length: u16) -> Option<&'a [u8]> {
        let length = length.min(PAGE as u16);
        self.request(device, Request::descriptor(kind, length))?;
        // SAFETY: the transfer into this page has ended, and the next one
        // needs the device that the result borrows.
        let buffer = unsafe { &*addr_of_mut!((*device.pages).buffer) };
        buffer.get(..usize::from(length))
    }

    /// Give the device on an enabled port an address, and make its keyboards
    /// and mice send their reports. Returns `None` if the device fails.
    fn set_up(&mut self, port: u8, speed: Speed) -> Option<()> {
        self.settle(RECOVERY_READS);
        let slot = self.run(command(TYPE_ENABLE_SLOT))?.ok()?;
        let index = usize::from(slot.checked_sub(1)?);
        if index >= MAX_DEVICES || slot > self.layout.slots {
            return None;
        }
        let dma = address!(DMA) as *mut Dma;
        // SAFETY: the index is in range, and the slot is new, so nothing uses
        // its pages. Its context pointer is one of the 256 in the page.
        let (pages, control) = unsafe {
            let pages = addr_of_mut!((*dma).devices).cast::<DevicePages>().add(index);
            let contexts = addr_of_mut!((*dma).contexts).cast::<u64>();
            contexts.add(usize::from(slot)).write_volatile(addr_of_mut!((*pages).contexts) as u64);
            (pages, addr_of_mut!((*pages).control) as u64)
        };
        let mut device = Device { slot, speed, port, pages, control: Producer::NEW };
        let first = speed.first_packet();
        self.configure(device::TYPE_ADDRESS_DEVICE, slot, &[
            (0, device::slot_context(speed, port, 1)),
            (1, device::control_context(first, control)),
        ])?;
        self.settle(RECOVERY_READS);

        let packet = device::control_packet(speed, self.descriptor(&mut device, Request::DEVICE, 8)?)?;
        if packet != first {
            self.configure(device::TYPE_EVALUATE_CONTEXT, slot, &[
                (1, device::control_context(packet, control)),
            ])?;
        }
        let head = self.descriptor(&mut device, Request::CONFIGURATION, 9)?;
        let length = u16::from_le_bytes([*head.get(2)?, *head.get(3)?]);
        let configuration = self.descriptor(&mut device, Request::CONFIGURATION, length)?;
        let value = device::configuration_value(configuration)?;
        let mut inputs = [None; MAX_INPUTS];
        for (place, input) in inputs.iter_mut().zip(device::inputs(configuration)) {
            *place = Some(input);
        }
        if inputs.iter().any(Option::is_some) {
            self.start_inputs(&mut device, value, &inputs)?;
        }
        Some(())
    }

    fn start_inputs(&mut self, device: &mut Device, value: u8, inputs: &[Option<Input>; MAX_INPUTS])
        -> Option<()> {
        // The slot, then one endpoint for each input.
        let mut contexts = [(0, [0; 8]); MAX_INPUTS + 1];
        let mut count = 1;
        let mut last = 1;
        let pages = device.pages;
        let ring = move |place: usize| {
            // SAFETY: only the address of the device's own page.
            let rings = unsafe { addr_of_mut!((*pages).reports) } as u64;
            rings + (place * size_of::<[Trb; RING_ENTRIES]>()) as u64
        };
        for (place, input) in inputs.iter().enumerate() {
            let Some(input) = input else { continue };
            let index = input.endpoint.context_index();
            let context = device::interrupt_context(device.speed, &input.endpoint, ring(place));
            *contexts.get_mut(count)? = (index, context);
            count += 1;
            last = last.max(index);
        }
        *contexts.first_mut()? = (0, device::slot_context(device.speed, device.port, last));
        self.configure(device::TYPE_CONFIGURE_ENDPOINT, device.slot, contexts.get(..count)?)?;
        self.request(device, Request::set_configuration(value))?;
        // SAFETY: only the address of the device's own page.
        let buffers = unsafe { addr_of_mut!((*pages).buffer) } as u64;
        for (place, input) in inputs.iter().enumerate() {
            let Some(input) = input else { continue };
            self.request(device, Request::set_boot_protocol(input.interface))?;
            let Some(free) = self.sources.iter_mut().find(|source| source.is_none()) else {
                break;
            };
            *free = Some(Source {
                slot: device.slot,
                endpoint: input.endpoint.context_index(),
                ring: ring(place),
                producer: Producer::NEW,
                buffers: buffers + (place * REPORTS * REPORT_BYTES) as u64,
                length: (input.endpoint.packet & 0x7FF).min(REPORT_BYTES as u16),
                next: 0,
                held: match input.kind {
                    Kind::Keyboard => Held::Keyboard(Keyboard::default()),
                    Kind::Mouse => Held::Mouse(Mouse::default()),
                },
            });
            print(match input.kind {
                Kind::Keyboard => c"Project Assembly: USB keyboard is set up\r\n",
                Kind::Mouse => c"Project Assembly: USB mouse is set up\r\n",
            });
        }
        Some(())
    }
}

/// Fill in the tables that name the other pages.
fn prepare_memory(layout: &Layout) -> Option<Memory> {
    let count = usize::from(layout.scratchpads);
    if count > MAX_SCRATCHPADS {
        return None;
    }
    let dma = address!(DMA) as *mut Dma;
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

fn start_controller(info: &PciXhciInfo) -> Option<Controller> {
    let mut io = Window(info.base);
    // SAFETY: the published record names the claimed controller.
    if unsafe { crate::bus::pci::pci_xhci_enable_dma(info) } & 4 == 0 {
        return None; // not a bus master
    }
    let length = info.bytes as u32;
    let layout = Layout::read(&mut io, length)?;
    if !take_from_firmware(&mut io, &layout, length, BUDGET) {
        print(c"Project Assembly: the firmware did not release the USB controller; taking it anyway\r\n");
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
        sources: [const { None }; MAX_SOURCES], root: current_root(),
    };
    // Both rings work if the controller answers.
    controller.run(command(TYPE_NO_OP))?.ok()?;
    Some(controller)
}

/// Enable every port with a device, set the devices up and return how many
/// there are.
fn enable_ports(controller: &mut Controller) -> u32 {
    let layout = controller.layout;
    power_ports(&mut controller.io, &layout);
    controller.settle(SETTLE_READS);
    let mut devices = 0;
    for port in 1..=layout.ports {
        if let Some(speed) = enable_port(&mut controller.io, &layout, port, BUDGET) {
            devices += 1;
            print(match speed {
                Speed::Low => c"Project Assembly: low-speed USB device",
                Speed::Full => c"Project Assembly: full-speed USB device",
                Speed::High => c"Project Assembly: high-speed USB device",
                Speed::Super => c"Project Assembly: SuperSpeed USB device",
            });
            print_value(c" on port (hex): ", port.into());
            if controller.set_up(port, speed).is_none() {
                print(c"Project Assembly: this USB device could not be set up\r\n");
            }
        }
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
        ((address!(xhci_mapping_status) as *const u32).read(),
         &*(address!(xhci_info_record) as *const PciXhciInfo))
    };
    if mapped != 1 {
        return;
    }
    let Some(mut controller) = start_controller(info) else {
        print(c"Project Assembly: USB controller start failed\r\n");
        return;
    };
    print(c"Project Assembly: USB controller started and answered a command\r\n");
    let devices = enable_ports(&mut controller);
    print_value(c"Project Assembly: USB devices found (hex): ", devices.into());
    controller.listen();
    // SAFETY: the boot processor runs this once, before anything polls.
    unsafe { (address!(RUNNING) as *mut Option<Controller>).write(Some(controller)) };
}

static mut RUNNING: Option<Controller> = None;

/// Pass on the input that has arrived since the last call, with the number of
/// the keyboard or mouse that it came from. `emit` may not touch the memory of
/// programs.
pub fn poll(emit: impl FnMut(usize, Event)) {
    // SAFETY: only the boot processor polls, between system calls, and the
    // reference ends with this call.
    let running = unsafe { &mut *(address!(RUNNING) as *mut Option<Controller>) };
    let Some(controller) = running.as_mut().filter(|controller| controller.has_event()) else {
        return;
    };
    let own = current_root();
    // SAFETY: the kernel's root maps this code, its stack and its data at the
    // same addresses, and `emit` uses only the kernel's data. The program's
    // root is put back unchanged.
    unsafe {
        set_root(controller.root);
        controller.collect(emit);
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
