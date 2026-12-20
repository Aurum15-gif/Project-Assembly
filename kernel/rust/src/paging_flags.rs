//! Generic mapping flags from include/paging.inc (subset used by Rust code).

pub const PAGING_MAP_FLAG_WRITE: u32 = 1 << 0;
pub const PAGING_MAP_FLAG_USER: u32 = 1 << 1;
pub const PAGING_MAP_FLAG_NX: u32 = 1 << 2;
/// Request a 2-MiB PDE leaf.
pub const PAGING_MAP_FLAG_LARGE_2M: u32 = 1 << 3;
/// PAT index bit 0.
pub const PAGING_MAP_FLAG_PWT: u32 = 1 << 4;
/// PAT index bit 1.
pub const PAGING_MAP_FLAG_PCD: u32 = 1 << 5;
pub const PAGING_MAP_FLAG_CACHE_MASK: u32 = PAGING_MAP_FLAG_PWT | PAGING_MAP_FLAG_PCD;
/// Combined mask accepted by the paging map API.
pub const PAGING_MAP_FLAG_MASK: u32 = 0x3F;
