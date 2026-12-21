//! ELF64 program loading and the embedded CPL3 smoke program.

pub mod dynamic_self_test;
pub mod init;
pub mod first_program;
mod fixture;
pub mod initial_stack;
pub mod interpreter;
pub mod linux_stack;
pub mod materialize;
pub mod page_plan;
pub mod parse;
pub mod plan;
pub mod plan_query;
pub mod process_map;
#[cfg(target_os = "none")]
mod records;
pub mod relocate;
pub mod reserves;
pub mod script;
