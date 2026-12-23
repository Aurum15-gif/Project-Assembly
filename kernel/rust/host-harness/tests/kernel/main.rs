//! Tests that need more of the kernel than one module: system calls through
//! the real dispatcher, with the kernel's own tables behind them.
//!
//! Tests of a single function belong beside it in `kernel/rust/src`.

mod capabilities;
mod files;
mod machine;
mod paging_lock;
mod pipes;
mod process;
mod vectors;
