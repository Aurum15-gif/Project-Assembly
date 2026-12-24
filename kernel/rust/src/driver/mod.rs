//! Drivers that are files of their own. Only the one of the graphics card is: NVIDIA's
//! code is written in C and too large for the kernel image. See docs/GRAPHICS.md.

#[cfg(target_os = "none")]
pub mod kernel;
mod program;

/// Where drivers are linked. NVIDIA's code must lie in the last 2 GiB.
const BASE: u64 = 0xFFFF_FFFF_8000_0000;
/// The program itself.
const PROGRAM_END: u64 = BASE + (1 << 29);
/// Its stack. The page below stays empty, so that an overflow does not go unnoticed.
const STACK: u64 = PROGRAM_END + PAGE;
const STACK_PAGES: u64 = 16;
/// The memory that it asks for.
const POOL: u64 = BASE + (3 << 28);
const POOL_END: u64 = BASE + (7 << 28);

/// Memory that a card uses too. It may be far from the program, so it has the rest of its
/// entry in the top-level table, which only a driver uses.
const SHARED: u64 = BASE & !((1 << 39) - 1);
const SHARED_END: u64 = BASE - PAGE;

const PAGE: u64 = 4096;
