//! Tests that need more of the kernel than one module: system calls through
//! the real dispatcher, with the kernel's own tables behind them.
//!
//! Tests of a single function belong beside it in `kernel/rust/src`.

mod arguments;
mod capabilities;
mod clocks;
mod descriptors;
mod files;
mod identity;
mod machine;
mod memory;
mod paging_lock;
mod pipes;
mod process;
mod scheduling;
mod settings;
mod signals;
mod startup;
mod vectors;
