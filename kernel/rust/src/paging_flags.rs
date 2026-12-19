//! Generic mapping flags from include/paging.inc (subset used by Rust code).

pub const PAGING_MAP_FLAG_WRITE: u32 = 1 << 0;
pub const PAGING_MAP_FLAG_NX: u32 = 1 << 2;
/// PAT index bit 0.
pub const PAGING_MAP_FLAG_PWT: u32 = 1 << 4;
/// PAT index bit 1.
pub const PAGING_MAP_FLAG_PCD: u32 = 1 << 5;
