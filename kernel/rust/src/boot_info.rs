//! What the UEFI loader and the kernel agree on: the kernel image's header
//! and the block that the loader fills in and passes to the kernel. Both
//! programs compile this file.

/// "PRSKERN1".
pub const IMAGE_MAGIC: u64 = 0x314E_5245_4B53_5250;
pub const IMAGE_VERSION: u32 = 1;
pub const IMAGE_HEADER_BYTES: u32 = 32;
/// The most memory that the kernel image may use, cleared memory included.
pub const IMAGE_LIMIT: u64 = 8 << 20;

/// The first bytes of the kernel image.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ImageHeader {
    pub magic: u64,
    pub version: u32,
    pub header_bytes: u32,
    /// Where the first instruction lies, from the start of the image.
    pub entry: u64,
    /// The memory the kernel needs, including memory it clears itself.
    pub memory_bytes: u64,
}

/// "PRJ-RST1".
pub const BOOT_MAGIC: u64 = 0x3154_5352_2D4A_5250;
pub const BOOT_VERSION: u32 = 3;
pub const BOOT_FLAG_FRAMEBUFFER: u64 = 1 << 0;
pub const BOOT_FLAG_ACPI: u64 = 1 << 1;
pub const BOOT_FLAG_TRAMPOLINE: u64 = 1 << 2;
/// Size of the buffer that holds the firmware's memory map.
pub const MEMORY_MAP_CAPACITY: u64 = 1 << 20;
const PAGE: u64 = 4096;
/// The last page below 1 MiB that may hold the other processors' first code.
const TRAMPOLINE_LAST: u64 = 0xF_F000;

/// Whether the other processors can start at `address`.
pub fn is_trampoline_page(address: u64) -> bool {
    address % PAGE == 0 && (PAGE..=TRAMPOLINE_LAST).contains(&address)
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct BootInfo {
    pub magic: u64,
    pub version: u32,
    pub size: u32,
    pub flags: u64,
    /// The firmware's memory map: address, bytes, and bytes per entry.
    pub map: u64,
    pub bytes: u64,
    pub stride: u64,
    pub descriptor_version: u32,
    pub padding: u32,
    pub framebuffer: u64,
    pub framebuffer_bytes: u64,
    pub width: u32,
    pub height: u32,
    pub pixels_per_row: u32,
    pub pixel_format: u32,
    /// The firmware's root ACPI pointer, or 0.
    pub rsdp: u64,
    pub kernel: u64,
    pub kernel_bytes: u64,
    /// The loader leaves these at zero.
    pub processor: [u32; 8],
    pub conventional_bytes: u64,
    pub conventional_count: u32,
    pub reserved: u32,
    /// The low page on which the other processors start.
    pub trampoline: u64,
    pub trampoline_bytes: u64,
    /// A disk image that the loader found next to the kernel, in whole pages, or zeros.
    pub disk: u64,
    pub disk_bytes: u64,
}

impl BootInfo {
    /// Whether the loader's block has the version and size this kernel knows,
    /// and names a usable low page for starting the other processors.
    pub fn is_valid(&self) -> bool {
        self.magic == BOOT_MAGIC
            && self.version == BOOT_VERSION
            && self.size as usize == core::mem::size_of::<BootInfo>()
            && self.reserved == 0
            && self.flags & BOOT_FLAG_TRAMPOLINE != 0
            && is_trampoline_page(self.trampoline)
            && self.trampoline_bytes == PAGE
            && (self.disk | self.disk_bytes) % PAGE == 0
            && (self.disk == 0) == (self.disk_bytes == 0)
    }
}

const _: () = {
    use core::mem::{offset_of, size_of};
    assert!(size_of::<ImageHeader>() == IMAGE_HEADER_BYTES as usize);
    assert!(size_of::<BootInfo>() == 192);
    assert!(offset_of!(BootInfo, map) == 24);
    assert!(offset_of!(BootInfo, descriptor_version) == 48);
    assert!(offset_of!(BootInfo, framebuffer) == 56);
    assert!(offset_of!(BootInfo, rsdp) == 88);
    assert!(offset_of!(BootInfo, kernel) == 96);
    assert!(offset_of!(BootInfo, processor) == 112);
    assert!(offset_of!(BootInfo, conventional_bytes) == 144);
    assert!(offset_of!(BootInfo, trampoline) == 160);
    assert!(offset_of!(BootInfo, disk) == 176);
};

#[cfg(test)]
mod tests {
    use super::*;

    fn boot_info() -> BootInfo {
        BootInfo {
            magic: u64::from_le_bytes(*b"PRJ-RST1"),
            version: 3,
            size: 192,
            flags: 4,
            // The kernel does not care how many memory areas were counted.
            conventional_count: u32::MAX,
            trampoline: 0x8000,
            trampoline_bytes: 4096,
            ..Default::default()
        }
    }

    #[test]
    fn boot_information_for_this_kernel_is_accepted() {
        for page in [0x1000, 0x8000, 0xF_F000] {
            assert!(BootInfo { trampoline: page, ..boot_info() }.is_valid());
        }
        assert!(BootInfo { disk: 0x10_0000, disk_bytes: 0x10_0000, ..boot_info() }.is_valid());
    }

    #[test]
    fn unknown_or_damaged_boot_information_is_refused() {
        let damage: [fn(&mut BootInfo); 16] = [
            |b| b.magic ^= 1,
            |b| b.magic ^= 1 << 32,
            |b| b.version = 2,
            |b| b.size = 191,
            |b| b.size = 193,
            |b| b.flags = 3,
            |b| b.reserved = 1,
            |b| b.trampoline = 0,
            |b| b.trampoline = 0x8001,
            |b| b.trampoline = 0x10_0000,
            |b| b.trampoline_bytes = 0,
            |b| b.trampoline_bytes = 8192,
            |b| b.disk = 4096,
            |b| b.disk_bytes = 4096,
            |b| (b.disk, b.disk_bytes) = (4097, 4096),
            |b| (b.disk, b.disk_bytes) = (4096, 4095),
        ];
        for change in damage {
            let mut boot = boot_info();
            change(&mut boot);
            assert!(!boot.is_valid());
        }
    }
}
