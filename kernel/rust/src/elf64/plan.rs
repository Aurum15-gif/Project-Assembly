//! The byte-range load plan built by `kernel_elf64_build_plan`
//! (`ELF64_LOAD_PLAN` and `ELF64_LOAD_SEGMENT` in include/elf64.inc).

pub const MAX_LOAD_SEGMENTS: usize = 16;
pub const ET_DYN: u32 = 3;
pub const PLAN_FLAG_VALID: u32 = 1;

pub const STATUS_OK: u32 = 0;
pub const STATUS_INVALID: u32 = 1;
pub const STATUS_BOUNDS: u32 = 2;
pub const STATUS_UNSUPPORTED: u32 = 3;
pub const STATUS_CAPACITY: u32 = 4;

pub const EHDR_PHOFF: usize = 32;
pub const EHDR_PHNUM: usize = 56;
pub const PHDR_SIZE: u64 = 56;

/// `ELF64_LOAD_SEGMENT`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LoadSegment {
    pub file_offset: u64,
    pub virtual_address: u64,
    pub file_size: u64,
    pub memory_size: u64,
    pub flags: u32,
    pub reserved: u32,
    pub alignment: u64,
}

/// `ELF64_LOAD_PLAN`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LoadPlan {
    pub image_size: u64,
    pub entry_point: u64,
    pub segment_count: u32,
    pub flags: u32,
    pub image_type: u32,
    pub reserved: u32,
    pub load_bias: u64,
    pub interpreter_offset: u64,
    pub interpreter_size: u64,
    pub dynamic_offset: u64,
    pub dynamic_size: u64,
    pub dynamic_virtual_address: u64,
    pub segments: [LoadSegment; MAX_LOAD_SEGMENTS],
}

const _: () = assert!(core::mem::size_of::<LoadSegment>() == 48);
const _: () = assert!(core::mem::offset_of!(LoadPlan, segments) == 80);
const _: () = assert!(core::mem::size_of::<LoadPlan>() == 848);
