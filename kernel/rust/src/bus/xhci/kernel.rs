//! The controller's memory and registers, and its start during boot.

use super::*;
use crate::pci_info::PciXhciInfo;
use crate::serial::hardware::{arch_serial_write, arch_serial_write_hex64};
use core::arch::asm;
use core::ffi::CStr;
use core::ptr::addr_of_mut;
use core::sync::atomic::{fence, Ordering};

const BUDGET: u32 = 0x0100_0000;
/// Register reads, each up to a microsecond, while devices show up.
const SETTLE_READS: u32 = 200_000;
const PAGE: usize = 4096;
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
}
static mut DMA: Dma = Dma {
    contexts: [0; PAGE / 8],
    scratchpad_table: [0; PAGE / 8],
    commands: [[0; 4]; RING_ENTRIES],
    events: [[0; 4]; RING_ENTRIES],
    event_table: [0; PAGE / 8],
    scratchpads: [[0; PAGE]; MAX_SCRATCHPADS],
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

/// The command ring's entries.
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
}

impl Controller {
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
    };
    // Both rings work if the controller answers.
    controller.run(command(TYPE_NO_OP))?.ok()?;
    Some(controller)
}

/// Enable every port with a device and return how many there are.
fn enable_ports(controller: &mut Controller) -> u32 {
    let layout = controller.layout;
    power_ports(&mut controller.io, &layout);
    for _ in 0..SETTLE_READS {
        controller.io.read(layout.operational + STATUS);
    }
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
}
