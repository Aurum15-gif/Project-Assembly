//! Address-space build records shared with kernel/mm/address_space_build.asm
//! and its Rust owner callback. Mirrors include/address_space_build.inc.

mod owner;

use core::mem::{offset_of, size_of};

pub const ADDRESS_SPACE_MAPPING_OWNER_CONTEXT_VALID: u32 = 1 << 0;

/// Context handed to mapping-target callbacks by the address-space planner.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MappingOwnerContext {
    pub allocator_info: u64,
    pub boot_map_context: u64,
    /// Exact exclusive 4-KiB LAPIC owner page; zero when unavailable.
    pub lapic_physical_base: u64,
    pub flags: u32,
    pub reserved: u32,
    /// Exact claimed NVMe BAR0 register and doorbell window; zero when unavailable.
    pub nvme_physical_base: u64,
}

const _: () = {
    assert!(size_of::<MappingOwnerContext>() == 40);
    assert!(offset_of!(MappingOwnerContext, lapic_physical_base) == 16);
    assert!(offset_of!(MappingOwnerContext, flags) == 24);
    assert!(offset_of!(MappingOwnerContext, nvme_physical_base) == 32);
};
