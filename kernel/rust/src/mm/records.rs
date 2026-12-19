//! Paging records shared with the NASM memory-management modules. Mirrors
//! include/paging.inc and include/paging_alias_guard.inc; compile-time
//! assertions keep the layouts in step.

use core::mem::{offset_of, size_of};

pub const PAGING_FLAG_VALID: u32 = 1 << 0;
pub const PAGING_COMMIT_CONTEXT_VALID: u32 = 1 << 0;
pub const PAGING_ERROR_COMMIT_CONTEXT: u32 = 22;
pub const PAGING_ERROR_COMMIT_POLICY: u32 = 26;
pub const PAGING_ROOT_FLAG_RETIRING: u32 = 1 << 4;
/// Sizes of NASM records that Rust only bounds-checks.
pub const MMIO_REGISTRY_INFO_SIZE: usize = 40;
pub const MMIO_REGISTRY_HANDLE_SIZE: usize = 24;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PagingInfo {
    pub flags: u32,
    pub last_error: u32,
    pub cr0: u64,
    pub cr3_raw: u64,
    pub root_physical: u64,
    pub cr4: u64,
    pub efer: u64,
    pub physical_address_bits: u32,
    pub virtual_address_bits: u32,
    pub level_count: u32,
    pub reserved: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PagingEditContext {
    pub paging_info: u64,
    pub table_resolver: u64,
    pub resolver_cookie: u64,
    pub target_validator: u64,
    pub target_cookie: u64,
    pub target_owner_id: u32,
    pub flags: u32,
    pub reserved: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PagingEditPlan {
    pub virtual_address: u64,
    pub physical_address: u64,
    pub leaf_entry: u64,
    pub parent_table_physical: u64,
    pub indices: [u64; 5],
    pub level_count: u32,
    pub missing_level: u32,
    pub map_flags: u32,
    pub owner_id: u32,
    pub plan_flags: u32,
    pub reserved: u32,
    pub root_physical: u64,
    pub cr3_raw: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PagingCommitContext {
    pub edit_context: u64,
    pub active_paging_info: u64,
    pub table_owner_validator: u64,
    pub table_owner_cookie: u64,
    pub writable_alias_resolver: u64,
    pub writable_cookie: u64,
    pub serialization_lock: u64,
    pub flags: u32,
    pub table_owner_id: u32,
    pub reserved: u64,
    pub mmio_registry: u64,
    pub mmio_handle: u64,
    pub cache_policy: u64,
    pub reserved2: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PagingRootSetInfo {
    pub flags: u32,
    pub count: u32,
    pub capacity: u32,
    pub reserved0: u32,
    pub generation: u64,
    pub roots_pointer: u64,
    pub reserved1: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PagingRootDescriptor {
    pub paging_info: u64,
    pub table_resolver: u64,
    pub resolver_cookie: u64,
    pub table_owner_validator: u64,
    pub owner_cookie: u64,
    pub flags: u32,
    pub reserved: u32,
}

const _: () = {
    assert!(size_of::<PagingInfo>() == 64);
    assert!(offset_of!(PagingInfo, root_physical) == 24);
    assert!(offset_of!(PagingInfo, physical_address_bits) == 48);
    assert!(offset_of!(PagingInfo, reserved) == 60);
    assert!(size_of::<PagingEditContext>() == 56);
    assert!(offset_of!(PagingEditContext, target_validator) == 24);
    assert!(offset_of!(PagingEditContext, target_owner_id) == 40);
    assert!(size_of::<PagingEditPlan>() == 112);
    assert!(offset_of!(PagingEditPlan, physical_address) == 8);
    assert!(offset_of!(PagingEditPlan, map_flags) == 80);
    assert!(offset_of!(PagingEditPlan, owner_id) == 84);
    assert!(size_of::<PagingCommitContext>() == 104);
    assert!(offset_of!(PagingCommitContext, serialization_lock) == 48);
    assert!(offset_of!(PagingCommitContext, flags) == 56);
    assert!(offset_of!(PagingCommitContext, reserved) == 64);
    assert!(offset_of!(PagingCommitContext, mmio_registry) == 72);
    assert!(offset_of!(PagingCommitContext, cache_policy) == 88);
    assert!(offset_of!(PagingCommitContext, reserved2) == 96);
    assert!(size_of::<PagingRootSetInfo>() == 40);
    assert!(offset_of!(PagingRootSetInfo, roots_pointer) == 24);
    assert!(size_of::<PagingRootDescriptor>() == 48);
    assert!(offset_of!(PagingRootDescriptor, flags) == 40);
};
