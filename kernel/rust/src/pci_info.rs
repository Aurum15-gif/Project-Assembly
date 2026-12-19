//! Early PCI inventory records shared with NASM callers. Mirrors
//! include/pci_info.inc; compile-time assertions keep the layouts in step.

use core::mem::{offset_of, size_of};

pub const PCI_MAX_FUNCTIONS: u32 = 65536;
pub const PCI_CONFIG_MECHANISM_1: u32 = 1;
pub const PCI_DEVICE_RECORD_SIZE: u32 = 16;
pub const PCI_DEVICE_FLAG_PRESENT: u16 = 1 << 0;
/// Class 01h (mass storage), subclass 08h (NVM), prog-IF 02h (NVMe).
pub const PCI_CLASS_NVME: u32 = 0x01_0802;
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

const _: () = {
    assert!(size_of::<PciDeviceRecord>() == 16);
    assert!(offset_of!(PciDeviceRecord, bus) == 8);
    assert!(offset_of!(PciDeviceRecord, segment) == 12);
    assert!(offset_of!(PciDeviceRecord, flags) == 14);
    assert!(offset_of!(PciInfo, records) == 16);
    assert!(size_of::<PciInfo>() == 16 + 65536 * 16);
    assert!(size_of::<PciNvmeInfo>() == 16);
    assert!(offset_of!(PciNvmeInfo, vendor_device) == 8);
    assert!(offset_of!(PciNvmeInfo, function) == 14);
};
