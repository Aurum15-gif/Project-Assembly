//! Early PCI inventory through Configuration Mechanism #1, plus the NVMe
//! discovery, BAR0 mapping-target callback and DMA enable used by storage.
//!
//! Enumeration is read-only; only
//! `pci_nvme_enable_dma` writes configuration space (the command register).

use crate::address_space::{MappingOwnerContext, ADDRESS_SPACE_MAPPING_OWNER_CONTEXT_VALID};
use crate::paging_flags::*;
use crate::pci_info::*;

/// Value read for an absent function (vendor ID 0xFFFF).
const NO_FUNCTION: u32 = 0xFFFF_FFFF;
/// Stable "NVME" lifecycle owner ID of the BAR0 register pages.
pub const NVME_OWNER_ID: u32 = 0x454D_564E;
/// "XHCI", the owner of the USB controller's registers.
pub const XHCI_OWNER_ID: u32 = 0x4943_4858;
/// "GRAP", the owner of the graphics card's registers.
pub const GRAPHICS_OWNER_ID: u32 = 0x5041_5247;
pub const NVME_MAP_FLAGS: u32 =
    PAGING_MAP_FLAG_WRITE | PAGING_MAP_FLAG_NX | PAGING_MAP_FLAG_PWT | PAGING_MAP_FLAG_PCD;
const COMMAND_STATUS: u32 = 0x04;
const COMMAND_MEMORY_SPACE_AND_BUS_MASTER: u32 = 0x6;

/// PCI configuration-space access.
pub trait ConfigSpace {
    /// The dword at a valid `(bus, device, function, offset)` address.
    fn read(&mut self, address: u32) -> u32;
    fn write(&mut self, address: u32, value: u32);
}

/// The Mechanism #1 address of a dword register, or `None` for bus > 255,
/// device > 31, function > 7, or an offset that is not an aligned dword
/// below 0x100. Invalid requests perform no access.
pub fn config_address(bus: u32, device: u32, function: u32, offset: u32) -> Option<u32> {
    if bus > 0xFF || device > 31 || function > 7 || offset > 0xFC || offset & 3 != 0 {
        return None;
    }
    Some(0x8000_0000 | bus << 16 | device << 11 | function << 8 | offset)
}

fn read32(config: &mut impl ConfigSpace, bus: u32, device: u32, function: u32, offset: u32) -> u32 {
    config_address(bus, device, function, offset).map_or(NO_FUNCTION, |address| config.read(address))
}

/// Inventory every present function on buses 0..=255 into `info` (zeroed
/// first, then mechanism and record size set). Function zero is probed
/// first and functions 1..=7 only on multifunction devices. Stops with
/// `truncated = 1` when the record array is full. Returns the record count.
pub fn enumerate(config: &mut impl ConfigSpace, info: &mut PciInfo) -> u32 {
    info.device_count = 0;
    info.truncated = 0;
    info.config_mechanism = PCI_CONFIG_MECHANISM_1;
    info.record_size = PCI_DEVICE_RECORD_SIZE;
    for bus in 0..=0xFF {
        for device in 0..32 {
            if read32(config, bus, device, 0, 0) & 0xFFFF == 0xFFFF {
                continue;
            }
            let multifunction = (read32(config, bus, device, 0, 0x0C) >> 16) & 0x80 != 0;
            let last_function = if multifunction { 7 } else { 0 };
            for function in 0..=last_function {
                let vendor_device = read32(config, bus, device, function, 0);
                if vendor_device & 0xFFFF == 0xFFFF {
                    continue;
                }
                let class_revision = read32(config, bus, device, function, 0x08);
                let header_type = (read32(config, bus, device, function, 0x0C) >> 16) as u8;
                let Some(slot) = info.records.get_mut(info.device_count as usize) else {
                    info.truncated = 1;
                    return info.device_count;
                };
                *slot = PciDeviceRecord {
                    vendor_device,
                    class_revision,
                    bus: bus as u8,
                    device: device as u8,
                    function: function as u8,
                    header_type,
                    segment: 0,
                    flags: PCI_DEVICE_FLAG_PRESENT,
                };
                info.device_count += 1;
            }
        }
    }
    info.device_count
}

/// The first inventoried NVMe controller whose BAR0 is a nonzero 64-bit
/// memory BAR. Read-only: BARs are not sized and decoding is not changed.
pub fn find_nvme(config: &mut impl ConfigSpace, info: &PciInfo) -> Option<PciNvmeInfo> {
    if info.device_count > PCI_MAX_FUNCTIONS {
        return None;
    }
    let records = info.records.get(..info.device_count as usize)?;
    let record = records.iter().find(|record| record.class_revision >> 8 == PCI_CLASS_NVME)?;
    let (bus, device, function) = (u32::from(record.bus), u32::from(record.device), u32::from(record.function));
    let bar0 = read32(config, bus, device, function, 0x10);
    if bar0 & 0x7 != 0x4 {
        return None;
    }
    let bar1 = read32(config, bus, device, function, 0x14);
    let base = u64::from(bar1) << 32 | u64::from(bar0 & 0xFFFF_FFF0);
    (base != 0).then_some(PciNvmeInfo {
        bar0_physical: base,
        vendor_device: record.vendor_device,
        bus: record.bus,
        device: record.device,
        function: record.function,
        reserved: 0,
    })
}

/// The memory window of a device that its register at `bar` describes, up to the size
/// `most`. Reading its size moves it for a moment and stops the device, so no
/// driver may use that yet.
fn find_window(config: &mut impl ConfigSpace, record: &PciDeviceRecord, bar: u32, most: u64) -> Option<PciRegisters> {
    let (bus, device, function) = (u32::from(record.bus), u32::from(record.device), u32::from(record.function));
    let low = read32(config, bus, device, function, bar);
    let wide = match low & 0x7 {
        0 => false,
        4 => true,
        _ => return None,
    };
    let high = if wide { read32(config, bus, device, function, bar + 4) } else { 0 };
    let base = u64::from(high) << 32 | u64::from(low & 0xFFFF_FFF0);

    let mut write = |offset: u32, value: u32| {
        let address = config_address(bus, device, function, offset)?;
        config.write(address, value);
        Some(config.read(address))
    };
    // The device must not answer while its window moves. Zeroes in the status
    // half leave its bits alone, and `enable_dma` turns the device on again.
    write(COMMAND_STATUS, 0)?;
    let mask = write(bar, !0)?;
    write(bar, low)?;
    let size = u64::from(!(mask & 0xFFFF_FFF0)) + 1;
    (base != 0 && base % 4096 == 0 && size >= 4096).then_some(PciRegisters {
        base,
        bytes: size.min(most),
        bus: record.bus,
        device: record.device,
        function: record.function,
        reserved: [0; 5],
    })
}

/// The first USB controller and its registers. No driver may use it yet.
pub fn find_xhci(config: &mut impl ConfigSpace, info: &PciInfo) -> Option<PciRegisters> {
    let records = info.records.get(..info.device_count as usize)?;
    let record = records.iter().find(|record| record.class_revision >> 8 == PCI_CLASS_XHCI)?;
    find_window(config, record, 0x10, DEVICE_CLAIM_BYTES)
}

/// The emulator's graphics card, if it is there with all registers in one window. No
/// driver may use it yet.
pub fn find_graphics(config: &mut impl ConfigSpace, info: &PciInfo) -> Option<PciGraphics> {
    const VIRTIO_GRAPHICS: u32 = 0x1050_1AF4;
    const HAS_LIST: u32 = 1 << 20;
    const LIST: u32 = 0x34;
    const VENDOR: u32 = 9;
    const MOST: usize = 48;
    // The kinds of entries that name a part of the registers.
    const COMMON: u32 = 1;
    const NOTICE: u32 = 2;
    const OWN: u32 = 4;
    const MEMORY: u32 = 8;
    let records = info.records.get(..info.device_count as usize)?;
    let record = records.iter().find(|record| record.vendor_device == VIRTIO_GRAPHICS)?;
    let (bus, device, function) = (u32::from(record.bus), u32::from(record.device), u32::from(record.function));
    let mut read = |offset| read32(config, bus, device, function, offset);
    if read(COMMAND_STATUS) & HAS_LIST == 0 {
        return None;
    }
    let mut parts = [None; 5];
    let mut step = 0;
    let mut memory = None;
    let mut place = read(LIST) & 0xFC;
    for _ in 0..MOST {
        if place == 0 {
            break;
        }
        let entry = read(place);
        let kind = entry >> 24;
        if entry & 0xFF == VENDOR {
            let what = read(place + 4);
            let part = (what & 0xFF, read(place + 8), read(place + 12));
            // Number 1 is what the card and programs share. Without a higher half its
            // start and size are short.
            if kind == MEMORY && what >> 8 & 0xFF == 1 && read(place + 16) == 0 {
                memory = Some(part);
            }
            // The first of a kind is the one that the device prefers.
            if let Some(slot @ None) = parts.get_mut(kind as usize) {
                *slot = Some(part);
                if kind == NOTICE {
                    step = read(place + 16);
                }
            }
        }
        place = entry >> 8 & 0xFC;
    }
    let part = |kind: u32| parts.get(kind as usize).copied().flatten();
    let ((bar, common, common_bytes), (notice_bar, notice, notice_bytes), (own_bar, own, own_bytes)) =
        (part(COMMON)?, part(NOTICE)?, part(OWN)?);
    if bar > 5 || notice_bar != bar || own_bar != bar || (common | own) % 4 != 0 || (notice | step) % 2 != 0 {
        return None;
    }
    let identity = PciIdentity {
        vendor_device: record.vendor_device, class_revision: record.class_revision, subsystem: read(0x2C),
    };
    let registers = find_window(config, record, 0x10 + bar * 4, DEVICE_CLAIM_BYTES)?;
    let (memory, memory_bytes) = memory
        .filter(|(other, start, _)| *other != bar && *other <= 5 && start % 4096 == 0)
        .and_then(|(other, start, bytes)| {
            let window = find_window(config, record, 0x10 + other * 4, u64::from(u32::MAX) + 1)?;
            let left = window.bytes.checked_sub(start.into())?;
            Some((window.base + u64::from(start), left.min(bytes.into())))
        })
        .unwrap_or((0, 0));
    let fits = |start: u32, bytes: u32, needed: u32| {
        bytes >= needed && u64::from(start) + u64::from(needed) <= registers.bytes
    };
    (fits(common, common_bytes, 56) && fits(own, own_bytes, 16) && fits(notice, notice_bytes, 2))
        .then_some(PciGraphics { registers, common, own, notice, notice_step: step, memory, memory_bytes, identity })
}

/// A graphics card of this vendor, for its driver. drivers/kernel.h has the same record.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DisplayCard {
    /// Its bus, device and function, as in `config_address`.
    pub place: u32,
    pub vendor_device: u32,
    pub class_revision: u32,
    pub subsystem: u32,
    /// Start and size of the memory behind each of its registers from 0x10 on, or zero.
    pub windows: [[u64; 2]; 6],
}

/// Find such a card. Nobody may use it meanwhile, not even its picture: reading the
/// sizes moves its windows for a moment.
pub fn find_display(config: &mut impl ConfigSpace, info: &PciInfo, vendor: u32) -> Option<DisplayCard> {
    const DISPLAY: u32 = 3;
    const PORTS: u32 = 1;
    const WIDE: u32 = 4;
    let records = info.records.get(..info.device_count as usize)?;
    let record = records.iter().find(|record| {
        record.vendor_device & 0xFFFF == vendor && record.class_revision >> 24 == DISPLAY && record.header_type & 0x7F == 0
    })?;
    let place = config_address(record.bus.into(), record.device.into(), record.function.into(), 0)?;
    let mut card = DisplayCard {
        place: place & 0xFF_FF00, vendor_device: record.vendor_device, class_revision: record.class_revision,
        subsystem: config.read(place | 0x2C), windows: [[0; 2]; 6],
    };
    let command = config.read(place | COMMAND_STATUS) & 0xFFFF;
    config.write(place | COMMAND_STATUS, 0);
    let mut number = 0;
    while let Some(window) = card.windows.get_mut(number as usize) {
        let mut half = |number: u32| {
            let register = place | (0x10 + number * 4);
            let value = config.read(register);
            config.write(register, !0);
            let mask = config.read(register);
            config.write(register, value);
            [value, mask].map(u64::from)
        };
        let [low, low_mask] = half(number);
        let is_wide = low as u32 & (PORTS | WIDE) == WIDE && number < 5;
        let [high, high_mask] = if is_wide { half(number + 1) } else { [0, 0xFFFF_FFFF] };
        let start = high << 32 | low & 0xFFFF_FFF0;
        if low as u32 & PORTS == 0 && start != 0 {
            *window = [start, (!(high_mask << 32 | low_mask & 0xFFFF_FFF0)).wrapping_add(1)];
        }
        number += 1 + u32::from(is_wide);
    }
    config.write(place | COMMAND_STATUS, command);
    Some(card)
}

/// The first network card: let it use memory, without interrupts, and return
/// where its ports start.
pub fn start_network(config: &mut impl ConfigSpace, info: &PciInfo) -> Option<(NetworkCard, u16)> {
    const PORTS: u32 = 1;
    const BUS_MASTER: u32 = 1 << 2;
    const NO_INTERRUPTS: u32 = 1 << 10;
    let records = info.records.get(..info.device_count as usize)?;
    let (kind, record) = records.iter().find_map(|record| {
        Some((NetworkCard::from_vendor_device(record.vendor_device)?, record))
    })?;
    let (bus, device, function) = (u32::from(record.bus), u32::from(record.device), u32::from(record.function));
    let bar0 = read32(config, bus, device, function, 0x10);
    let ports = u16::try_from(bar0 & !3).ok().filter(|&ports| bar0 & 3 == PORTS && ports != 0)?;
    let command = read32(config, bus, device, function, COMMAND_STATUS) & 0xFFFF;
    let address = config_address(bus, device, function, COMMAND_STATUS)?;
    config.write(address, command | PORTS | BUS_MASTER | NO_INTERRUPTS);
    Some((kind, ports))
}

/// See `find_display`.
///
/// # Safety
/// Nobody uses the card.
#[cfg(target_os = "none")]
pub unsafe fn pci_find_display(info: &PciInfo, vendor: u32) -> Option<DisplayCard> {
    find_display(&mut Mechanism1, info, vendor)
}

/// Read a register of a device: the place as in `DisplayCard`, and the offset. Those from
/// 256 on cannot be reached this way.
#[cfg(target_os = "none")]
pub fn pci_read(place: u32, offset: u32) -> Option<u32> {
    let address = config_address(place >> 16, place >> 11 & 31, place >> 8 & 7, offset)?;
    Some(Mechanism1.read(address))
}

/// # Safety
/// The caller drives the device.
#[cfg(target_os = "none")]
pub unsafe fn pci_write(place: u32, offset: u32, value: u32) -> Option<()> {
    let address = config_address(place >> 16, place >> 11 & 31, place >> 8 & 7, offset)?;
    Mechanism1.write(address, value);
    Some(())
}

/// Whether the planner may map `physical` for `owner` with `flags`: a page
/// inside the claimed window of a disk, USB controller or graphics card, supervisor RW/NX
/// with PAT index 3 (UC), under a valid owner context.
pub fn mapping_target_valid(
    physical: u64,
    owner: u32,
    flags: u32,
    context: Option<&MappingOwnerContext>,
) -> bool {
    if physical & 0xFFF != 0 || flags != NVME_MAP_FLAGS {
        return false;
    }
    let Some(context) = context else { return false };
    let (base, bytes) = match owner {
        NVME_OWNER_ID => (context.nvme_physical_base, NVME_CLAIM_BYTES),
        GRAPHICS_OWNER_ID => (context.graphics_physical_base, context.graphics_bytes),
        XHCI_OWNER_ID => (context.xhci_physical_base, context.xhci_bytes),
        _ => return false,
    };
    context.flags == ADDRESS_SPACE_MAPPING_OWNER_CONTEXT_VALID
        && base != 0
        && physical >= base
        && base.checked_add(bytes).is_some_and(|end| physical < end)
}

/// Set Memory Space and Bus Master in the controller's command register,
/// writing zero to the status half so no RW1C status bit is cleared.
/// Returns the command/status dword read back.
pub fn enable_dma(config: &mut impl ConfigSpace, bus: u8, device: u8, function: u8) -> u32 {
    let (bus, device, function) = (u32::from(bus), u32::from(device), u32::from(function));
    let command = read32(config, bus, device, function, COMMAND_STATUS) & 0xFFFF | COMMAND_MEMORY_SPACE_AND_BUS_MASTER;
    if let Some(address) = config_address(bus, device, function, COMMAND_STATUS) {
        config.write(address, command);
    }
    read32(config, bus, device, function, COMMAND_STATUS)
}

/// Mechanism #1 through I/O ports 0xCF8 (address) and 0xCFC (data).
#[cfg(target_os = "none")]
struct Mechanism1;

#[cfg(target_os = "none")]
impl ConfigSpace for Mechanism1 {
    fn read(&mut self, address: u32) -> u32 {
        let value: u32;
        // SAFETY: legacy PCI configuration ports; ring 0 only.
        unsafe {
            core::arch::asm!("out dx, eax", in("dx") 0x0CF8u16, in("eax") address, options(nomem, nostack, preserves_flags));
            core::arch::asm!("in eax, dx", in("dx") 0x0CFCu16, out("eax") value, options(nomem, nostack, preserves_flags));
        }
        value
    }

    fn write(&mut self, address: u32, value: u32) {
        // SAFETY: legacy PCI configuration ports; ring 0 only.
        unsafe {
            core::arch::asm!("out dx, eax", in("dx") 0x0CF8u16, in("eax") address, options(nomem, nostack, preserves_flags));
            core::arch::asm!("out dx, eax", in("dx") 0x0CFCu16, in("eax") value, options(nomem, nostack, preserves_flags));
        }
    }
}

/// Kernel ABI (unchanged): RDI = `PCI_INFO*`; returns RAX = record count.
/// A null, misaligned or address-wrapping record is left untouched (0).
///
/// # Safety
/// A non-null, 8-byte-aligned, non-wrapping `info` must be writable.
#[cfg(target_os = "none")]
pub unsafe extern "sysv64" fn pci_enumerate(info: *mut PciInfo) -> u64 {
    let address = info as usize;
    if address == 0 || address % 8 != 0 || address.checked_add(core::mem::size_of::<PciInfo>()).is_none() {
        return 0;
    }
    // SAFETY: valid per the caller's contract; zero the whole 1-MiB record in
    // place (never through a stack temporary).
    let info = unsafe {
        core::ptr::write_bytes(info, 0, 1);
        &mut *info
    };
    u64::from(enumerate(&mut Mechanism1, info))
}

/// Kernel ABI (unchanged): RDI = `PCI_INFO*`, RSI = `PCI_NVME_INFO*`;
/// returns RAX = 1 with the output filled, or 0 with the output zeroed.
/// With a null output nothing is written.
///
/// # Safety
/// A non-null `info` must be a readable PCI_INFO; a non-null `nvme` writable.
#[cfg(target_os = "none")]
pub unsafe extern "sysv64" fn pci_find_nvme(info: *const PciInfo, nvme: *mut PciNvmeInfo) -> u64 {
    // SAFETY: caller contract.
    let Some(nvme) = (unsafe { nvme.as_mut() }) else { return 0 };
    // SAFETY: caller contract.
    let found = unsafe { info.as_ref() }.and_then(|info| find_nvme(&mut Mechanism1, info));
    *nvme = found.unwrap_or_default();
    u64::from(found.is_some())
}

/// Find the USB controller and fill in `xhci`, or leave it unchanged.
///
/// # Safety
/// `info` is a complete inventory, `xhci` is writable, and nothing uses the
/// controller.
#[cfg(target_os = "none")]
pub unsafe fn pci_find_xhci(info: *const PciInfo, xhci: *mut PciRegisters) -> bool {
    // SAFETY: caller contract.
    let found = unsafe { info.as_ref() }.and_then(|info| find_xhci(&mut Mechanism1, info));
    if let Some(found) = found {
        // SAFETY: caller contract.
        unsafe { xhci.write(found) };
    }
    found.is_some()
}

/// Find the graphics card and fill in `graphics`, or leave it unchanged.
///
/// # Safety
/// As for `pci_find_xhci`.
#[cfg(target_os = "none")]
pub unsafe fn pci_find_graphics(info: *const PciInfo, graphics: *mut PciGraphics) -> bool {
    // SAFETY: caller contract.
    let found = unsafe { info.as_ref() }.and_then(|info| find_graphics(&mut Mechanism1, info));
    if let Some(found) = found {
        // SAFETY: caller contract.
        unsafe { graphics.write(found) };
    }
    found.is_some()
}

/// Prepare the emulator's network card and return where its ports start.
///
/// # Safety
/// `info` is a complete inventory, and nothing uses the card.
#[cfg(target_os = "none")]
pub unsafe fn pci_start_network(info: &PciInfo) -> Option<(NetworkCard, u16)> {
    start_network(&mut Mechanism1, info)
}

/// Let a device answer at its registers and use memory. Returns the command and status
/// word.
///
/// # Safety
/// `found` came from `pci_find_xhci` or `pci_find_graphics`.
#[cfg(target_os = "none")]
pub unsafe fn pci_device_enable_dma(found: &PciRegisters) -> u32 {
    enable_dma(&mut Mechanism1, found.bus, found.device, found.function)
}

/// Planner target callback ABI (unchanged): RDI = physical page,
/// ESI = owner ID, EDX = complete map flags,
/// RCX = `ADDRESS_SPACE_MAPPING_OWNER_CONTEXT*`; returns RAX = 1 to allow.
///
/// # Safety
/// A non-null, 8-byte-aligned `context` must point to a readable record.
pub unsafe extern "sysv64" fn nvme_mapping_target_validate(
    physical: u64,
    owner: u32,
    flags: u32,
    context: *const MappingOwnerContext,
) -> u64 {
    let address = context as usize;
    let context = if address == 0 || address % 8 != 0 {
        None
    } else {
        // SAFETY: non-null and aligned; the caller guarantees it is readable.
        Some(unsafe { &*context })
    };
    u64::from(mapping_target_valid(physical, owner, flags, context))
}

/// Kernel ABI (unchanged): RDI = `PCI_NVME_INFO*`; returns the command/status
/// dword read back after enabling Memory Space and Bus Master.
///
/// # Safety
/// `nvme` must point to a readable PCI_NVME_INFO from `pci_find_nvme`.
#[cfg(target_os = "none")]
pub unsafe extern "sysv64" fn pci_nvme_enable_dma(nvme: *const PciNvmeInfo) -> u64 {
    // SAFETY: caller contract.
    match unsafe { nvme.as_ref() } {
        Some(nvme) => u64::from(enable_dma(&mut Mechanism1, nvme.bus, nvme.device, nvme.function)),
        None => u64::from(NO_FUNCTION),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    /// A fake configuration space: absent registers read as all ones.
    #[derive(Default)]
    struct Fake {
        registers: BTreeMap<u32, u32>,
        writes: Vec<(u32, u32)>,
        reads: usize,
    }

    impl Fake {
        fn set(&mut self, bus: u32, device: u32, function: u32, offset: u32, value: u32) {
            self.registers.insert(config_address(bus, device, function, offset).unwrap(), value);
        }
        fn function(&mut self, bus: u32, device: u32, function: u32, id: u32, class: u32, header: u32) {
            self.set(bus, device, function, 0, id);
            self.set(bus, device, function, 8, class);
            self.set(bus, device, function, 0x0C, header << 16);
        }
    }

    impl ConfigSpace for Fake {
        fn read(&mut self, address: u32) -> u32 {
            self.reads += 1;
            self.registers.get(&address).copied().unwrap_or(NO_FUNCTION)
        }
        fn write(&mut self, address: u32, value: u32) {
            self.writes.push((address, value));
            self.registers.insert(address, value);
        }
    }

    fn zeroed_info() -> Box<PciInfo> {
        // SAFETY: all-zero is a valid PciInfo.
        unsafe { Box::new_zeroed().assume_init() }
    }

    #[test]
    fn config_addresses_and_invalid_requests() {
        assert_eq!(config_address(0, 0, 0, 0), Some(0x8000_0000));
        assert_eq!(config_address(0xFF, 31, 7, 0xFC), Some(0x80FF_FFFC));
        for (b, d, f, o) in [(0x100, 0, 0, 0), (0, 32, 0, 0), (0, 0, 8, 0), (0, 0, 0, 0x100), (0, 0, 0, 2)] {
            assert_eq!(config_address(b, d, f, o), None);
        }
        let mut fake = Fake::default();
        assert_eq!(read32(&mut fake, 0, 0, 0, 2), NO_FUNCTION);
        assert_eq!(fake.reads, 0, "invalid requests perform no access");
    }

    #[test]
    fn a_network_card_may_use_memory_and_tells_its_ports() {
        for (bar0, ports) in [(0xC041, Some(0xC040)), (0xFEB0_0000, None), (1, None)] {
            let mut fake = Fake::default();
            fake.function(0, 2, 0, 0x8168_10EC, 0x0200_0016, 0);
            fake.set(0, 2, 0, 0x10, bar0);
            fake.set(0, 2, 0, COMMAND_STATUS, 0x0010_0002);
            let mut info = zeroed_info();
            enumerate(&mut fake, &mut info);
            assert_eq!(start_network(&mut fake, &info), ports.map(|ports| (NetworkCard::Realtek, ports)));
            assert_eq!(fake.writes.pop().map(|(_, command)| command), ports.map(|_| 0x407));
        }
    }

    #[test]
    fn enumeration_respects_multifunction_and_records_fields() {
        let mut fake = Fake::default();
        fake.function(0, 0, 0, 0x1237_8086, 0x0600_0002, 0x00);
        fake.function(0, 1, 0, 0x7000_8086, 0x0601_0000, 0x80);
        fake.function(0, 1, 3, 0x7113_8086, 0x0680_0003, 0x00);
        fake.function(0, 2, 1, 0xDEAD_BEEF, 0, 0); // ignored: function 0 absent
        fake.function(0, 3, 0, 0x1111_2222, 0, 0x00);
        fake.function(0, 3, 1, 0x3333_4444, 0, 0); // ignored: not multifunction
        fake.function(5, 4, 0, 0x0001_8086, 0x0108_0200, 0x00);
        let mut info = zeroed_info();
        assert_eq!(enumerate(&mut fake, &mut info), 5);
        assert_eq!((info.truncated, info.config_mechanism, info.record_size), (0, 1, 16));
        let ids: Vec<_> = info.records[..5].iter().map(|r| (r.bus, r.device, r.function, r.vendor_device)).collect();
        assert_eq!(ids, vec![(0, 0, 0, 0x1237_8086), (0, 1, 0, 0x7000_8086), (0, 1, 3, 0x7113_8086),
                             (0, 3, 0, 0x1111_2222), (5, 4, 0, 0x0001_8086)]);
        assert_eq!(info.records[1].header_type, 0x80);
        assert_eq!((info.records[4].class_revision, info.records[4].flags), (0x0108_0200, PCI_DEVICE_FLAG_PRESENT));
    }

    #[test]
    fn nvme_bar0_must_be_nonzero_64bit_memory() {
        let mut fake = Fake::default();
        fake.function(0, 0, 0, 0x1237_8086, 0x0600_0000, 0);
        fake.function(1, 0, 0, 0x5007_144D, 0x0108_0200, 0);
        let mut info = zeroed_info();
        enumerate(&mut fake, &mut info);
        fake.set(1, 0, 0, 0x10, 0xFEB0_0004);
        fake.set(1, 0, 0, 0x14, 0x0000_0001);
        let found = find_nvme(&mut fake, &info).unwrap();
        assert_eq!(found, PciNvmeInfo { bar0_physical: 0x1_FEB0_0000, vendor_device: 0x5007_144D, bus: 1, device: 0, function: 0, reserved: 0 });
        fake.set(1, 0, 0, 0x10, 0xFEB0_0000); // 32-bit BAR
        assert_eq!(find_nvme(&mut fake, &info), None);
        fake.set(1, 0, 0, 0x10, 0x0000_0004);
        fake.set(1, 0, 0, 0x14, 0);
        assert_eq!(find_nvme(&mut fake, &info), None, "zero base");
        info.device_count = PCI_MAX_FUNCTIONS + 1;
        assert_eq!(find_nvme(&mut fake, &info), None);
    }

    /// A device with windows of a fixed size at this register and at 0x18.
    struct SizedAt(Fake, u32, u32);

    impl ConfigSpace for SizedAt {
        fn read(&mut self, address: u32) -> u32 {
            self.0.read(address)
        }
        fn write(&mut self, address: u32, value: u32) {
            let window = [self.2, 0x18].contains(&(address & 0xFF));
            let kind = self.0.read(address) & 0xF;
            self.0.write(address, if window { value & !(self.1 - 1) | kind } else { value });
        }
    }

    /// The registers of QEMU's graphics card.
    fn graphics() -> Fake {
        let mut fake = Fake::default();
        fake.function(0, 5, 0, 0x1050_1AF4, 0x0380_0001, 0x00);
        fake.set(0, 5, 0, 4, 0x0010_0007);
        fake.set(0, 5, 0, 0x20, 0x0000_400C);
        fake.set(0, 5, 0, 0x24, 0x38);
        fake.set(0, 5, 0, 0x2C, 0x1100_1AF4);
        fake.set(0, 5, 0, 0x34, 0x98);
        // MSI-X, then the parts of virtio: configuration access, notices, the card's
        // own registers, interrupts, and the common ones.
        let entries: [(u32, &[u32]); 6] = [
            (0x98, &[0x0001_8411]), (0x84, &[0x0514_7009, 0, 0, 0]), (0x70, &[0x0214_6009, 4, 0x3000, 0x1000, 4]),
            (0x60, &[0x0410_5009, 4, 0x2000, 0x1000]), (0x50, &[0x0310_4009, 4, 0x1000, 0x1000]),
            (0x40, &[0x0110_0009, 4, 0, 0x1000]),
        ];
        for (place, words) in entries {
            for (offset, &word) in (place..).step_by(4).zip(words) {
                fake.set(0, 5, 0, offset, word);
            }
        }
        fake
    }

    #[test]
    fn the_graphics_card_is_found_with_the_parts_of_its_registers() {
        let find = |change: &dyn Fn(&mut Fake)| {
            let mut fake = graphics();
            change(&mut fake);
            let mut info = zeroed_info();
            enumerate(&mut fake, &mut info);
            find_graphics(&mut SizedAt(fake, 0x4000, 0x20), &info)
        };
        let registers = PciRegisters { base: 0x38_0000_4000, bytes: 0x4000, device: 5, ..PciRegisters::default() };
        let identity =
            PciIdentity { vendor_device: 0x1050_1AF4, class_revision: 0x0380_0001, subsystem: 0x1100_1AF4 };
        let found = PciGraphics { registers, common: 0, own: 0x2000, notice: 0x3000, notice_step: 4, memory: 0, memory_bytes: 0, identity };
        assert_eq!(find(&|_| {}), Some(found));
        assert_eq!(find(&|fake| fake.set(0, 5, 0, 0, 0x1000_1AF4)), None, "another card");
        assert_eq!(find(&|fake| fake.set(0, 5, 0, 4, 7)), None, "no list");
        assert_eq!(find(&|fake| fake.set(0, 5, 0, 0x64, 2)), None, "parts in two windows");
        assert_eq!(find(&|fake| fake.set(0, 5, 0, 0x68, 0x4000)), None, "a part outside the window");
        assert_eq!(find(&|fake| fake.set(0, 5, 0, 0x40, 0x0110_9809)), Some(found), "a list without an end");
        assert_eq!(find(&|fake| fake.set(0, 5, 0, 0x50, 0x0310_0009)), None, "no common registers");

        // Memory that the card shares, in a window of its own.
        let share = |number: u32, bar: u32, bytes: u32| {
            find(&|fake| {
                for (offset, word) in [(0x98, 0x0001_A011), (0xA0, 0x0818_8409), (0xA4, number << 8 | bar),
                                       (0xA8, 0x1000), (0xAC, bytes), (0xB0, 0), (0xB4, 0),
                                       (0x18, 0x4000_000C), (0x1C, 0x39)] {
                    fake.set(0, 5, 0, offset, word);
                }
            })
        };
        let shared = |memory, memory_bytes| Some(PciGraphics { memory, memory_bytes, ..found });
        assert_eq!(share(1, 2, 0x2000), shared(0x39_4000_1000, 0x2000));
        for (number, bar) in [(2, 2), (1, 4), (1, 6)] {
            assert_eq!(share(number, bar, 0x2000), Some(found));
        }
    }

    /// The windows of a GTX 1660 SUPER: registers, memory, more registers, and ports.
    struct Card(Fake);

    impl ConfigSpace for Card {
        fn read(&mut self, address: u32) -> u32 {
            self.0.read(address)
        }
        fn write(&mut self, address: u32, value: u32) {
            let (fixed, kind) = match address & 0xFF {
                0x10 => (0x00FF_FFFF, 0),
                0x14 => (0x0FFF_FFFF, 0xC),
                0x1C => (0x01FF_FFFF, 0xC),
                0x24 => (0x7F, 1),
                _ => (0, 0),
            };
            // The windows must not move while the card answers.
            assert!(!(0x10..0x28).contains(&(address & 0xFF)) || self.0.registers[&(address & !0xFF | 4)] & 0xFFFF == 0);
            self.0.write(address, value & !fixed | kind);
        }
    }

    #[test]
    fn a_card_is_found_for_its_driver_with_all_windows() {
        let mut fake = Fake::default();
        fake.function(0, 2, 0, 0x3E98_8086, 0x0300_0002, 0x00);
        fake.function(1, 0, 0, 0x21C4_10DE, 0x0300_00A1, 0x80);
        fake.function(1, 0, 1, 0x1AEB_10DE, 0x0403_00A1, 0x80);
        let registers = [0xA300_0000, 0x9000_000C, 0x7F, 0xA000_000C, 0x7F, 0x3001];
        for (offset, value) in (0x10..).step_by(4).zip(registers) {
            fake.set(1, 0, 0, offset, value);
        }
        fake.set(1, 0, 0, 0x2C, 0x8C22_103C);
        fake.set(1, 0, 0, 4, 0x0010_0407);
        let before = fake.registers.clone();
        let mut fake = Card(fake);
        let mut info = zeroed_info();
        enumerate(&mut fake, &mut info);
        assert_eq!(find_display(&mut fake, &info, 0x1002), None);
        let card = find_display(&mut fake, &info, 0x10DE).unwrap();
        assert_eq!(card, DisplayCard {
            place: 0x1_0000, vendor_device: 0x21C4_10DE, class_revision: 0x0300_00A1, subsystem: 0x8C22_103C,
            windows: [[0xA300_0000, 16 << 20], [0x7F_9000_0000, 256 << 20], [0; 2], [0x7F_A000_0000, 32 << 20], [0; 2], [0; 2]],
        });
        // Everything is as before; zeroes leave the bits of the status alone.
        let mut after = fake.0.registers;
        *after.get_mut(&config_address(1, 0, 0, 4).unwrap()).unwrap() |= 0x0010_0000;
        assert_eq!(after, before);
    }

    #[test]
    fn the_usb_controller_is_found_with_the_size_of_its_window() {
        for (size, expected) in [(0x4000, 0x4000), (0x10_0000, DEVICE_CLAIM_BYTES)] {
            let mut fake = Fake::default();
            fake.function(0, 3, 0, 0x000D_1B36, 0x0C03_3001, 0x00);
            fake.set(0, 3, 0, 4, 0x0010_0007);
            fake.set(0, 3, 0, 0x10, 0xFEB0_0004);
            fake.set(0, 3, 0, 0x14, 0x8);
            let mut fake = SizedAt(fake, size, 0x10);
            let mut info = zeroed_info();
            enumerate(&mut fake, &mut info);
            assert_eq!(find_xhci(&mut fake, &info), Some(PciRegisters {
                base: 0x8_FEB0_0000, bytes: expected, device: 3, ..PciRegisters::default()
            }));
            // The window is back, and the device stays off until its driver starts.
            assert_eq!(read32(&mut fake, 0, 3, 0, 0x10), 0xFEB0_0004);
            assert_eq!(read32(&mut fake, 0, 3, 0, 4), 0);
        }
    }

    #[test]
    fn dma_enable_preserves_command_bits_and_zeroes_status() {
        let mut fake = Fake::default();
        fake.set(1, 0, 0, 4, 0x0010_0400);
        assert_eq!(enable_dma(&mut fake, 1, 0, 0), 0x0406);
        assert_eq!(fake.writes, vec![(config_address(1, 0, 0, 4).unwrap(), 0x0406)]);
    }

    #[test]
    fn nvme_mapping_target_rules() {
        let context = MappingOwnerContext {
            nvme_physical_base: 0xFEB0_0000,
            flags: ADDRESS_SPACE_MAPPING_OWNER_CONTEXT_VALID,
            ..MappingOwnerContext::default()
        };
        let ok = |p, o, f, c: Option<&MappingOwnerContext>| mapping_target_valid(p, o, f, c);
        assert!(ok(0xFEB0_0000, NVME_OWNER_ID, NVME_MAP_FLAGS, Some(&context)));
        assert!(ok(0xFEB0_1000, NVME_OWNER_ID, NVME_MAP_FLAGS, Some(&context)));
        assert!(!ok(0xFEB0_2000, NVME_OWNER_ID, NVME_MAP_FLAGS, Some(&context)));
        assert!(!ok(0xFEAF_F000, NVME_OWNER_ID, NVME_MAP_FLAGS, Some(&context)));
        assert!(!ok(0xFEB0_0800, NVME_OWNER_ID, NVME_MAP_FLAGS, Some(&context)));
        assert!(!ok(0xFEB0_0000, NVME_OWNER_ID + 1, NVME_MAP_FLAGS, Some(&context)));
        assert!(!ok(0xFEB0_0000, NVME_OWNER_ID, PAGING_MAP_FLAG_WRITE, Some(&context)));
        assert!(!ok(0xFEB0_0000, NVME_OWNER_ID, NVME_MAP_FLAGS, None));
        assert!(!ok(0xFEB0_0000, NVME_OWNER_ID, NVME_MAP_FLAGS, Some(&MappingOwnerContext { flags: 0, ..context })));
        let top = MappingOwnerContext { nvme_physical_base: 0xFFFF_FFFF_FFFF_F000, ..context };
        assert!(!ok(0xFFFF_FFFF_FFFF_F000, NVME_OWNER_ID, NVME_MAP_FLAGS, Some(&top)), "wrapping window");
        // SAFETY: a misaligned context is rejected unread.
        assert_eq!(unsafe { nvme_mapping_target_validate(0xFEB0_0000, NVME_OWNER_ID, NVME_MAP_FLAGS, 4 as *const _) }, 0);
    }
}
