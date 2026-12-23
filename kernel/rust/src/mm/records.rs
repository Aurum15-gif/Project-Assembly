//! Paging records shared by the memory-management modules. Compile-time
//! assertions fix the layouts.

use core::mem::{offset_of, size_of};

pub const PAGING_FLAG_VALID: u32 = 1 << 0;
pub const PAGING_COMMIT_CONTEXT_VALID: u32 = 1 << 0;
pub const PAGING_ERROR_COMMIT_CONTEXT: u32 = 22;
pub const PAGING_ERROR_COMMIT_POLICY: u32 = 26;
pub const PAGING_ROOT_FLAG_RETIRING: u32 = 1 << 4;
/// Sizes of records that are only bounds-checked here.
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

/// `PAGING_SPACE_INFO` (64 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PagingSpaceInfo {
    pub flags: u32,
    pub last_error: u32,
    pub root_physical: u64,
    pub generation: u64,
    pub mapping_count: u32,
    pub mapping_capacity: u32,
    pub mappings_pointer: u64,
    pub pcid: u32,
    pub level_count: u32,
    pub activation_generation: u64,
    pub table_page_release_failures: u32,
    pub physical_address_bits: u32,
}

pub const PAGING_SPACE_FLAG_VALID: u32 = 1 << 0;
pub const PAGING_SPACE_FLAG_SEALED: u32 = 1 << 1;
pub const PAGING_SPACE_FLAG_EVER_ACTIVATED: u32 = 1 << 2;
pub const PAGING_SPACE_FLAG_TLB_FLUSH_REQUIRED: u32 = 1 << 3;
pub const PAGING_SPACE_FLAG_RETIRING: u32 = 1 << 4;

/// `PAGING_SPACE_CONTEXT` (80 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PagingSpaceContext {
    pub target_paging_info: u64,
    pub active_paging_info: u64,
    pub table_resolver: u64,
    pub resolver_cookie: u64,
    pub table_owner_validator: u64,
    pub table_owner_cookie: u64,
    pub target_validator: u64,
    pub target_cookie: u64,
    pub serialization_lock: u64,
    pub flags: u32,
    pub reserved: u32,
}

/// `PAGING_SPACE_MAPPING` (40 bytes), one ledger row.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PagingSpaceMapping {
    pub virtual_base: u64,
    pub physical_base: u64,
    pub page_count: u64,
    pub owner_id: u32,
    pub map_flags: u32,
    pub flags: u32,
    pub reserved: u32,
}

/// `PAGING_SPACE_UNMAP_CONTEXT` (56 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PagingSpaceUnmapContext {
    pub space_context: u64,
    pub writable_alias_resolver: u64,
    pub writable_cookie: u64,
    pub release_table_page: u64,
    pub release_cookie: u64,
    pub reclaimed_count: u32,
    pub leaked_count: u32,
    pub flags: u32,
    pub reserved: u32,
}

pub const PAGING_SPACE_UNMAP_CONTEXT_VALID: u32 = 1 << 0;
pub const PAGING_SPACE_ERROR_UNMAP_TABLE: u32 = 41;
pub const PAGING_SPACE_ERROR_UNMAP_POLICY: u32 = 42;

/// `PAGING_ROOT_SET_FINALIZE_CONTEXT` (56 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PagingRootSetFinalizeContext {
    pub root_set: u64,
    pub root_physical: u64,
    pub space_info: u64,
    pub space_context: u64,
    pub release_root_page: u64,
    pub release_cookie: u64,
    pub flags: u32,
    pub reserved: u32,
}

pub const PAGING_ROOT_SET_FINALIZE_CONTEXT_VALID: u32 = 1;
pub const PAGING_ROOT_SET_MAX_ROOTS: u32 = 64;
pub const PAGING_ROOT_SET_STATUS_NOT_EMPTY: u32 = 12;
pub const PAGING_ROOT_SET_STATUS_LEAKED: u32 = 13;

const _: () = {
    assert!(size_of::<PagingSpaceInfo>() == 64);
    assert!(offset_of!(PagingSpaceInfo, mappings_pointer) == 32);
    assert!(offset_of!(PagingSpaceInfo, table_page_release_failures) == 56);
    assert!(size_of::<PagingSpaceContext>() == 80);
    assert!(size_of::<PagingSpaceMapping>() == 40);
    assert!(offset_of!(PagingSpaceMapping, owner_id) == 24);
    assert!(size_of::<PagingSpaceUnmapContext>() == 56);
    assert!(offset_of!(PagingSpaceUnmapContext, reclaimed_count) == 40);
    assert!(size_of::<PagingRootSetFinalizeContext>() == 56);
    assert!(offset_of!(PagingRootSetFinalizeContext, flags) == 48);
};

/// `PAGING_RESULT` (32 bytes), filled by `paging_walk_virtual`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PagingResult {
    pub physical_address: u64,
    pub page_size: u64,
    pub leaf_entry: u64,
    pub effective_flags: u64,
}

pub const PAGING_RESULT_PRESENT: u64 = 1 << 0;
pub const PAGING_RESULT_WRITABLE: u64 = 1 << 1;
pub const PAGING_RESULT_USER: u64 = 1 << 2;
pub const PAGING_RESULT_NO_EXECUTE: u64 = 1 << 3;

const _: () = assert!(size_of::<PagingResult>() == 32);

/// The page allocator: its tables of free and owned ranges.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct PageAllocatorInfo {
    pub flags: u32,
    pub last_error: u32,
    pub free_range_count: u32,
    pub free_range_capacity: u32,
    pub owner_count: u32,
    pub owner_capacity: u32,
    pub total_pages: u64,
    pub free_pages: u64,
    pub owned_pages: u64,
    pub free_ranges_pointer: u64,
    pub owners_pointer: u64,
    pub generation: u64,
}

/// What maps the pages of the allocator so that the kernel can reach them.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct PageAccessInfo {
    pub flags: u32,
    pub last_error: u32,
    pub mapping_count: u32,
    pub mapping_capacity: u32,
    pub mappings_pointer: u64,
    pub allocator_generation: u64,
    pub virtual_address_bits: u32,
    pub reserved: u32,
}

/// Pages that belong to one owner.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct PageOwnerRange {
    pub base: u64,
    pub page_count: u64,
    pub owner_id: u32,
    pub flags: u32,
}

/// How to get and give back a page for a page table.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TableAllocContext {
    pub allocate_page: u64,
    pub allocate_cookie: u64,
    pub release_page: u64,
    pub release_cookie: u64,
    pub flags: u32,
    pub reserved: u32,
}

/// Where the page tables of a new root come from.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct TableAllocCookie {
    pub allocator_info: u64,
    pub table_pages_pointer: u64,
    pub table_capacity: u32,
    pub table_count: u32,
    pub flags: u32,
    pub reserved: u32,
}

/// `MEMORY_USABLE_INFO` (48 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct MemoryUsableInfo {
    pub flags: u32,
    pub candidate_count: u32,
    pub blocked_count: u32,
    pub output_count: u32,
    pub usable_bytes: u64,
    pub page_count: u64,
    pub ranges_pointer: u64,
    pub ranges_capacity: u32,
    pub reserved0: u32,
}

/// `PAGING_SPACE_MAP_REQUEST` (32 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MapRequest {
    pub virtual_base: u64,
    pub physical_base: u64,
    pub page_count: u64,
    pub owner_id: u32,
    pub map_flags: u32,
}

/// What finds a page table through the direct map.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct DirectMapResolverContext {
    pub plan_info: u64,
    pub install_info: u64,
    pub flags: u32,
    pub reserved: u32,
}

const _: () = {
    assert!(size_of::<PageAllocatorInfo>() == 72);
    assert!(size_of::<PageAccessInfo>() == 40);
    assert!(size_of::<TableAllocCookie>() == 32);
    assert!(size_of::<DirectMapResolverContext>() == 24);
    assert!(size_of::<TableAllocContext>() == 40);
    assert!(size_of::<MapRequest>() == 32);
    assert!(size_of::<MemoryUsableInfo>() == 48);
    assert!(size_of::<PageOwnerRange>() == 24);
    assert!(offset_of!(PageAllocatorInfo, generation) == 64);
    assert!(offset_of!(MemoryUsableInfo, usable_bytes) == 16);
    assert!(offset_of!(MemoryUsableInfo, ranges_pointer) == 32);
};
