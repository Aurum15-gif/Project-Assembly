//! Early PCI inventory records. Compile-time assertions fix the layouts.

use core::mem::{offset_of, size_of};

/// Far more than a PC has. The scan says if it finds more.
pub const PCI_MAX_FUNCTIONS: u32 = 1024;
pub const PCI_CONFIG_MECHANISM_1: u32 = 1;
pub const PCI_DEVICE_RECORD_SIZE: u32 = 16;
pub const PCI_DEVICE_FLAG_PRESENT: u16 = 1 << 0;
/// Class 01h (mass storage), subclass 08h (NVM), prog-IF 02h (NVMe).
pub const PCI_CLASS_NVME: u32 = 0x01_0802;
/// Class 0Ch (serial bus), subclass 03h (USB), prog-IF 30h (xHCI).
pub const PCI_CLASS_XHCI: u32 = 0x0C_0330;
/// The kinds of network cards.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetworkCard {
    /// The one in the target PC.
    Realtek,
    /// Its predecessor, which only the emulator has.
    OldRealtek,
    /// Only in the emulator.
    Virtio,
}

impl NetworkCard {
    pub fn from_vendor_device(vendor_device: u32) -> Option<Self> {
        match vendor_device {
            0x8168_10EC => Some(Self::Realtek),
            0x8139_10EC => Some(Self::OldRealtek),
            0x1000_1AF4 => Some(Self::Virtio),
            _ => None,
        }
    }
}
/// The most bytes of registers that are mapped for a USB controller or a graphics card.
pub const DEVICE_CLAIM_BYTES: u64 = 0x1_0000;
/// NVMe BAR0 bytes claimed: controller registers and admin doorbells.
pub const NVME_CLAIM_BYTES: u64 = 0x2000;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PciDeviceRecord {
    pub vendor_device: u32,
    pub class_revision: u32,
    pub bus: u8,
    pub device: u8,
    pub function: u8,
    pub header_type: u8,
    pub segment: u16,
    pub flags: u16,
}

#[repr(C)]
pub struct PciInfo {
    pub device_count: u32,
    pub truncated: u32,
    pub config_mechanism: u32,
    pub record_size: u32,
    pub records: [PciDeviceRecord; PCI_MAX_FUNCTIONS as usize],
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PciNvmeInfo {
    /// 64-bit memory BAR0 with its flag bits cleared.
    pub bar0_physical: u64,
    pub vendor_device: u32,
    pub bus: u8,
    pub device: u8,
    pub function: u8,
    pub reserved: u8,
}

/// A device and the size of its registers.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PciRegisters {
    pub base: u64,
    pub bytes: u64,
    pub bus: u8,
    pub device: u8,
    pub function: u8,
    pub reserved: [u8; 5],
}

/// The emulator's graphics card, and where the parts of its registers are.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PciGraphics {
    pub registers: PciRegisters,
    /// The registers that all such devices have, and those of a graphics card.
    pub common: u32,
    pub own: u32,
    /// Where the card is told about new buffers, and the distance between the places
    /// of two queues.
    pub notice: u32,
    pub notice_step: u32,
    /// The memory that the card shares with programs, or zeros.
    pub memory: u64,
    pub memory_bytes: u64,
    pub identity: PciIdentity,
}

/// What a card is, in the form of its configuration space: the higher half of the first
/// and the last is the device, and the lower half the vendor.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PciIdentity {
    pub vendor_device: u32,
    pub class_revision: u32,
    pub subsystem: u32,
}

const _: () = {
    assert!(size_of::<PciDeviceRecord>() == 16);
    assert!(offset_of!(PciDeviceRecord, bus) == 8);
    assert!(offset_of!(PciDeviceRecord, segment) == 12);
    assert!(offset_of!(PciDeviceRecord, flags) == 14);
    assert!(offset_of!(PciInfo, records) == 16);
    assert!(size_of::<PciInfo>() == 16 + PCI_MAX_FUNCTIONS as usize * 16);
    assert!(size_of::<PciNvmeInfo>() == 16);
    assert!(offset_of!(PciNvmeInfo, vendor_device) == 8);
    assert!(offset_of!(PciNvmeInfo, function) == 14);
};
