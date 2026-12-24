//! The byte-range load plan built by `kernel_elf64_build_plan`
//! (`ELF64_LOAD_PLAN` and `ELF64_LOAD_SEGMENT`).

pub const MAX_LOAD_SEGMENTS: usize = 16;
pub const ET_DYN: u32 = 3;
pub const PLAN_FLAG_VALID: u32 = 1;

pub const STATUS_OK: u32 = 0;
pub const STATUS_INVALID: u32 = 1;
pub const STATUS_BOUNDS: u32 = 2;
pub const STATUS_UNSUPPORTED: u32 = 3;
pub const STATUS_CAPACITY: u32 = 4;

pub const PHDR_SIZE: u64 = 56;
pub const PHDR32_SIZE: u64 = 32;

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

/// `ELF64_LOAD_PLAN`. Kernel plans are 16-byte aligned.
#[repr(C, align(16))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LoadPlan {
    pub image_size: u64,
    pub entry_point: u64,
    pub segment_count: u32,
    pub flags: u32,
    pub image_type: u32,
    /// Whether it is a 32-bit program.
    pub is_narrow: u32,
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

pub const PAGE_SIZE: u64 = 4096;
pub const PAGE_MASK: u64 = PAGE_SIZE - 1;
pub const USER_MIN_ADDRESS: u64 = 0x0000_0000_0001_0000;
pub const USER_ADDRESS_LIMIT: u64 = 0x0000_8000_0000_0000;
/// Fixed arena for a dynamic program's interpreter.
pub const INTERP_LOAD_BASE: u64 = 0x0000_7FFD_0000_0000;
pub const DYN_MAX_ALIGNMENT: u64 = 0x4000_0000;
/// Stack and brk heap follow the image segments in a plan.
pub const PROCESS_RESERVE_COUNT: u32 = 2;
pub const PROCESS_HEAP_PAGE_COUNT: u64 = 256;
/// Images and the heap stay below this address.
pub const PROCESS_IMAGE_LIMIT: u64 = 0x0000_7FFE_0000_0000;
/// `mmap` places mappings downwards from here.
pub const PROCESS_MMAP_LIMIT: u64 = 0x0000_7FFF_0000_0000;

/// Where the parts of a program go.
#[derive(Clone, Copy)]
pub struct Addresses {
    /// The lowest page of a relocated image.
    pub image: u64,
    pub interpreter: u64,
    /// Images, the interpreter and the heap stay below this address.
    pub image_limit: u64,
    pub mmap_limit: u64,
    pub stack_top: u64,
    /// The end of what the program can address.
    pub limit: u64,
}

impl Addresses {
    const WIDE: Self = Self {
        image: super::parse::DYN_LOAD_BASE, interpreter: INTERP_LOAD_BASE, image_limit: PROCESS_IMAGE_LIMIT,
        mmap_limit: PROCESS_MMAP_LIMIT, stack_top: PROCESS_STACK_TOP, limit: USER_ADDRESS_LIMIT,
    };
    /// Nearly as on Linux. The kernel lies just below `0x7E00_0000`, between the heap and the
    /// mappings.
    const NARROW: Self = Self {
        image: 0x5600_0000, interpreter: 0xF700_0000, image_limit: 0xF780_0000,
        mmap_limit: 0xF700_0000, stack_top: 0xFFFF_D000, limit: 0xFFFF_E000,
    };

    pub const fn of(is_narrow: u32) -> Self {
        if is_narrow != 0 { Self::NARROW } else { Self::WIDE }
    }
}

const _: () = assert!(INTERP_LOAD_BASE & (DYN_MAX_ALIGNMENT - 1) == 0);
const _: () = assert!(INTERP_LOAD_BASE + PROCESS_HEAP_PAGE_COUNT * PAGE_SIZE < PROCESS_IMAGE_LIMIT);

/// Round `value` up to a page, or `None` on overflow.
pub fn page_round_up(value: u64) -> Option<u64> {
    value.checked_add(PAGE_MASK).map(|end| end & !PAGE_MASK)
}

pub const PF_W: u32 = 2;
pub const PF_R: u32 = 4;
/// Wine takes the addresses from `0x7FFFFE000000` on for Windows programs.
pub const PROCESS_STACK_TOP: u64 = 0x0000_7FFF_F000_0000;
pub const PROCESS_STACK_PAGE_COUNT: u64 = 64;

/// `ELF64_PROCESS_LAYOUT`: where the reserves appended to a plan live.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ProcessLayout {
    pub image_segment_count: u32,
    pub stack_segment_index: u32,
    pub stack_base: u64,
    pub stack_top: u64,
    pub heap_base: u64,
    pub heap_limit: u64,
    /// Where `mmap` looks for free addresses; nothing is mapped there yet.
    pub mmap_base: u64,
    pub mmap_limit: u64,
}

const _: () = assert!(core::mem::size_of::<ProcessLayout>() == 56);

pub const ET_EXEC: u32 = 2;
pub const PF_X: u32 = 1;
pub const EHDR_SIZE: u64 = 64;
pub const MAX_USER_PAGES: u64 = 65536;
pub const PAGE_PLAN_FLAG_VALID: u32 = 1;
pub const PAGE_MAP_USER: u32 = 1 << 0;
pub const PAGE_MAP_WRITE: u32 = 1 << 1;
pub const PAGE_MAP_NX: u32 = 1 << 2;

/// `ELF64_PAGE_SEGMENT`: one `PT_LOAD` as whole 4-KiB user pages, keeping
/// its byte extents for the zero-then-copy loader.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PageSegment {
    pub virtual_page_base: u64,
    pub page_count: u64,
    pub file_offset: u64,
    pub file_size: u64,
    pub virtual_address: u64,
    pub memory_size: u64,
    pub first_page_offset: u32,
    pub map_flags: u32,
    /// Index into the backing source table; zero is the main executable.
    pub source_index: u32,
    pub reserved: u32,
}

/// `ELF64_PAGE_PLAN`. Kernel page plans are 16-byte aligned.
#[repr(C, align(16))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PagePlan {
    pub image_size: u64,
    pub entry_point: u64,
    pub total_page_count: u64,
    pub segment_count: u32,
    pub flags: u32,
    pub reserved: u64,
    pub reserved2: u64,
    pub segments: [PageSegment; MAX_LOAD_SEGMENTS],
}

const _: () = assert!(core::mem::size_of::<PageSegment>() == 64);
const _: () = assert!(core::mem::offset_of!(PagePlan, segments) == 48);
const _: () = assert!(core::mem::size_of::<PagePlan>() == 48 + 16 * 64);

/// `ELF64_BACKING_SEGMENT`: the physical extent behind one page segment.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BackingSegment {
    pub physical_base: u64,
    pub page_count: u64,
    pub virtual_page_base: u64,
    pub flags: u32,
    pub reserved: u32,
}

/// `ELF64_BACKING_PLAN`.
#[repr(C, align(16))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BackingPlan {
    pub image_size: u64,
    pub entry_point: u64,
    pub total_page_count: u64,
    pub segment_count: u32,
    pub flags: u32,
    pub reserved: u64,
    pub reserved2: u64,
    pub segments: [BackingSegment; MAX_LOAD_SEGMENTS],
}

/// `ELF64_BACKING_CONTEXT`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BackingContext {
    pub allocator_info: u64,
    pub page_access_info: u64,
    pub page_access_ranges: u64,
    pub direct_alias_context: u64,
    pub page_access_capacity: u32,
    pub flags: u32,
    pub reserved: u64,
}

pub const BACKING_PLAN_FLAG_VALID: u32 = 1;
pub const BACKING_SEGMENT_FLAG_VALID: u32 = 1;
pub const BACKING_CONTEXT_VALID: u32 = 1;

const _: () = assert!(core::mem::size_of::<BackingSegment>() == 32);
const _: () = assert!(core::mem::offset_of!(BackingPlan, segments) == 48);
const _: () = assert!(core::mem::size_of::<BackingPlan>() == 560);
const _: () = assert!(core::mem::size_of::<BackingContext>() == 48);

impl LoadSegment {
    pub const ZERO: Self = Self {
        file_offset: 0, virtual_address: 0, file_size: 0, memory_size: 0, flags: 0, reserved: 0, alignment: 0,
    };
}

impl LoadPlan {
    pub const ZERO: Self = Self {
        image_size: 0, entry_point: 0, segment_count: 0, flags: 0, image_type: 0, is_narrow: 0, load_bias: 0,
        interpreter_offset: 0, interpreter_size: 0, dynamic_offset: 0, dynamic_size: 0,
        dynamic_virtual_address: 0, segments: [LoadSegment::ZERO; MAX_LOAD_SEGMENTS],
    };
}

impl PageSegment {
    pub const ZERO: Self = Self {
        virtual_page_base: 0, page_count: 0, file_offset: 0, file_size: 0, virtual_address: 0, memory_size: 0,
        first_page_offset: 0, map_flags: 0, source_index: 0, reserved: 0,
    };
}

impl PagePlan {
    pub const ZERO: Self = Self {
        image_size: 0, entry_point: 0, total_page_count: 0, segment_count: 0, flags: 0, reserved: 0,
        reserved2: 0, segments: [PageSegment::ZERO; MAX_LOAD_SEGMENTS],
    };
}
