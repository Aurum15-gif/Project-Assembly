//! Shared BSP resource and launch records from include/ap_trampoline.inc.

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(crate) struct ResourceRecord {
    pub state: u32,
    pub flags: u32,
    pub apic_id: u32,
    pub last_error: u32,
    pub launch_generation: u64,
    pub allocator_info: u64,
    pub allocator_generation: u64,
    pub stack_base: u64,
    pub stack_page_count: u64,
    pub cpu_local_base: u64,
    pub cpu_local_page_count: u64,
    pub stack_bytes: u64,
    pub cpu_local_bytes: u64,
    pub rollback_error: u32,
    pub reserved: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(crate) struct Request {
    pub image_virtual: u64,
    pub image_physical: u64,
    pub apic_info: u64,
    pub sequence: u64,
    pub root_physical: u64,
    pub stack_top: u64,
    pub entry: u64,
    pub cpu_local: u64,
    pub launch_generation: u64,
    pub root_generation: u64,
    pub validate_page: u64,
    pub validate_root: u64,
    pub cookie: u64,
    pub virtual_address_bits: u32,
    pub flags: u32,
    pub reserved: u64,
    pub reserved2: u64,
}

const _: () = {
    use core::mem::{offset_of, size_of};
    assert!(size_of::<ResourceRecord>() == 96);
    assert!(offset_of!(ResourceRecord, state) == 0);
    assert!(offset_of!(ResourceRecord, stack_base) == 40);
    assert!(offset_of!(ResourceRecord, cpu_local_base) == 56);
    assert!(offset_of!(ResourceRecord, cpu_local_page_count) == 64);
    assert!(offset_of!(ResourceRecord, stack_bytes) == 72);
    assert!(size_of::<Request>() == 128);
    assert!(offset_of!(Request, stack_top) == 40);
    assert!(offset_of!(Request, cpu_local) == 56);
    assert!(offset_of!(Request, flags) == 108);
};
