//! Tests that need more of the kernel than one module: system calls through
//! the real dispatcher, with the kernel's own tables behind them.
//!
//! Tests of a single function belong beside it in `kernel/rust/src`.

mod allocator;
mod arguments;
mod capabilities;
mod clocks;
mod descriptors;
mod disk;
mod file_table;
mod files;
mod first_mappings;
mod identity;
mod machine;
mod memory;
mod page_aliases;
mod paging_lock;
mod paths;
mod pipes;
mod process;
mod scheduling;
mod settings;
mod signals;
mod stack_guards;
mod startup;
mod table_windows;
mod vectors;
