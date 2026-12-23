//! Fixed records of the first process and `/init`. The two run one after the
//! other on the boot processor and share the main image's plans. Several
//! modules, some of them in `global_asm!`, reach these records by symbol name.

use super::linux_stack::ExecArgs;
use super::materialize::BackingSourceTable;
use super::plan::{BackingContext, BackingPlan, LoadPlan, PagePlan, ProcessLayout};
use super::script::BINPRM_BUF_SIZE;
use crate::mm::allocator_mapping::DirectAliasContext;
use core::mem::zeroed;

/// The loader checks that its records are 16-byte aligned.
#[repr(C, align(16))]
pub struct Aligned<T>(T);

macro_rules! records {
    ($($name:ident: $record:ty),* $(,)?) => {
        $(
            // SAFETY: the record holds only integers and integer arrays.
            #[no_mangle]
            pub static mut $name: Aligned<$record> = unsafe { zeroed() };
        )*
    };
}

records! {
    kernel_elf64_test_plan: LoadPlan,
    kernel_elf64_test_page_plan: PagePlan,
    kernel_elf64_test_backing_plan: BackingPlan,
    kernel_elf64_interpreter_plan: LoadPlan,
    kernel_elf64_interpreter_page_plan: PagePlan,
    kernel_elf64_combined_page_plan: PagePlan,
    kernel_elf64_combined_backing_plan: BackingPlan,
    kernel_elf64_backing_sources: BackingSourceTable,
    kernel_elf64_backing_context: BackingContext,
    kernel_elf64_direct_alias_context: DirectAliasContext,
    kernel_init_argv: [u64; 3],
    kernel_init_envp: [u64; 3],
    kernel_init_layout: ProcessLayout,
    kernel_init_exec_args: ExecArgs,
    kernel_init_script: [u8; BINPRM_BUF_SIZE],
    kernel_init_interp_name: u64,
    kernel_init_interp_arg: u64,
    kernel_user_return_rsp: u64,
    kernel_user_exit_status: u64,
    kernel_user_exit_count: u64,
    kernel_user_write_count: u64,
}

#[no_mangle]
pub static kernel_init_path: [u8; 6] = *b"/init\0";
#[no_mangle]
pub static kernel_init_env_home: [u8; 7] = *b"HOME=/\0";
#[no_mangle]
pub static kernel_init_env_term: [u8; 11] = *b"TERM=linux\0";
