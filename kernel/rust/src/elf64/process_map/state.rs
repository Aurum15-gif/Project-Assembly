//! Published ELF64 process state shared by the mapper and syscall adapters.

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct ProcessState {
    pub flags: u32,
    pub reserved: u32,
    pub root_physical: u64,
    pub root_set_generation: u64,
    pub entry_point: u64,
    pub initial_rsp: u64,
    pub stack_base: u64,
    pub stack_top: u64,
    pub paging_info: u64,
    pub root_set: u64,
    pub space_info: u64,
    pub space_context: u64,
    pub kernel_root_physical: u64,
    pub kernel_build_context: u64,
}
