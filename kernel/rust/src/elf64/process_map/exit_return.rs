//! Return from the one-shot CPL3 smoke to the retained kernel root.
//!
//! IRETQ enters this DPL0 continuation on TSS.RSP0 with interrupts clear.
//! It switches to the registered kernel root, verifies both paging-space
//! lifecycle records, publishes the completed user round trip, then restores
//! the kernel stack frame saved before entering user mode.

use core::mem::{offset_of, size_of};

use super::ProcessState;
use crate::mm::records::{
    PagingRootSetInfo, PagingSpaceInfo, PAGING_SPACE_FLAG_EVER_ACTIVATED,
    PAGING_SPACE_FLAG_SEALED, PAGING_SPACE_FLAG_TLB_FLUSH_REQUIRED,
    PAGING_SPACE_FLAG_VALID,
};

pub const PROCESS_STATE_FLAG_USER_ROUNDTRIP_VALID: u32 = 1 << 6;

const READY_SPACE_FLAGS: u32 =
    PAGING_SPACE_FLAG_VALID | PAGING_SPACE_FLAG_SEALED | PAGING_SPACE_FLAG_TLB_FLUSH_REQUIRED;
const ACTIVE_SPACE_FLAGS: u32 =
    PAGING_SPACE_FLAG_VALID | PAGING_SPACE_FLAG_SEALED | PAGING_SPACE_FLAG_EVER_ACTIVATED;

const PROCESS_STATE_FLAGS_OFFSET: usize = offset_of!(ProcessState, flags);
const PROCESS_STATE_ROOT_SET_OFFSET: usize = offset_of!(ProcessState, root_set);
const PROCESS_STATE_SPACE_INFO_OFFSET: usize = offset_of!(ProcessState, space_info);
const PROCESS_STATE_KERNEL_ROOT_OFFSET: usize = offset_of!(ProcessState, kernel_root_physical);
const ROOT_SET_GENERATION_OFFSET: usize = offset_of!(PagingRootSetInfo, generation);
const SPACE_FLAGS_OFFSET: usize = offset_of!(PagingSpaceInfo, flags);
const PROCESS_STATE_ROOT_PHYSICAL_OFFSET: usize = offset_of!(ProcessState, root_physical);
const PROCESS_STATE_ENTRY_POINT_OFFSET: usize = offset_of!(ProcessState, entry_point);
const PROCESS_STATE_INITIAL_RSP_OFFSET: usize = offset_of!(ProcessState, initial_rsp);
const USER_DATA_SELECTOR: u16 = crate::cpu::user_descriptors::USER_DS_SELECTOR;
const USER_CODE_SELECTOR: u16 = crate::cpu::user_descriptors::USER_CS_SELECTOR;

const _: () = {
    assert!(size_of::<ProcessState>() == 104);
    assert!(PROCESS_STATE_FLAGS_OFFSET == 0);
    assert!(PROCESS_STATE_ROOT_PHYSICAL_OFFSET == 8);
    assert!(PROCESS_STATE_ENTRY_POINT_OFFSET == 24);
    assert!(PROCESS_STATE_INITIAL_RSP_OFFSET == 32);
    assert!(PROCESS_STATE_ROOT_SET_OFFSET == 64);
    assert!(USER_DATA_SELECTOR == 0x1b);
    assert!(USER_CODE_SELECTOR == 0x23);
    assert!(PROCESS_STATE_SPACE_INFO_OFFSET == 72);
    assert!(PROCESS_STATE_KERNEL_ROOT_OFFSET == 88);
    assert!(size_of::<PagingRootSetInfo>() == 40);
    assert!(ROOT_SET_GENERATION_OFFSET == 16);
    assert!(size_of::<PagingSpaceInfo>() == 64);
    assert!(SPACE_FLAGS_OFFSET == 0);
};

extern "C" {
    static kernel_elf64_process_state: u8;
    static inactive_root_smoke_space_info: PagingSpaceInfo;
    static mut kernel_user_return_rsp: u64;
    static mut kernel_user_exit_status: u64;
    static mut kernel_user_exit_count: u64;

    fn kernel_halt() -> !;
}

extern "sysv64" {
    fn paging_root_set_switch_active_root(
        set: u64,
        root: u64,
        generation: u64,
        target_space: u64,
        current_space: u64,
    ) -> u32;
}


/// Enter the retained user root from the single BSP.
///
/// The SysV prologue is intentionally explicit: `kernel_user_exit_return`
/// restores this exact saved frame after the user process returns through the
/// vector-0x80 gate. The root switch and CR3 identity check are fail-closed.
core::arch::global_asm!(
    ".global kernel_enter_user_smoke",
    "kernel_enter_user_smoke:",
    "push rbx",
    "push rbp",
    "push r12",
    "push r13",
    "push r14",
    "push r15",
    "sub rsp, 8",
    "mov qword ptr [rip + {return_rsp}], rsp",
    "mov rdi, qword ptr [rip + {process_state} + {root_set_offset}]",
    "test rdi, rdi",
    "jz {kernel_halt}",
    "mov rsi, qword ptr [rip + {process_state} + {root_physical_offset}]",
    "test rsi, rsi",
    "jz {kernel_halt}",
    "mov rdx, qword ptr [rdi + {root_generation_offset}]",
    "mov rcx, qword ptr [rip + {process_state} + {space_info_offset}]",
    "lea r8, [rip + {inactive_space}]",
    "call {switch_active_root}",
    "test eax, eax",
    "jnz {kernel_halt}",
    "mov rax, cr3",
    "and rax, -4096",
    "cmp rax, qword ptr [rip + {process_state} + {root_physical_offset}]",
    "jne {kernel_halt}",
    "push {user_data_selector}",
    "push qword ptr [rip + {process_state} + {initial_rsp_offset}]",
    "push 0x202", // The timer may interrupt the program.
    "push {user_code_selector}",
    "push qword ptr [rip + {process_state} + {entry_point_offset}]",
    "iretq",
    process_state = sym kernel_elf64_process_state,
    inactive_space = sym inactive_root_smoke_space_info,
    return_rsp = sym kernel_user_return_rsp,
    switch_active_root = sym paging_root_set_switch_active_root,
    kernel_halt = sym kernel_halt,
    root_set_offset = const PROCESS_STATE_ROOT_SET_OFFSET,
    root_physical_offset = const PROCESS_STATE_ROOT_PHYSICAL_OFFSET,
    space_info_offset = const PROCESS_STATE_SPACE_INFO_OFFSET,
    initial_rsp_offset = const PROCESS_STATE_INITIAL_RSP_OFFSET,
    entry_point_offset = const PROCESS_STATE_ENTRY_POINT_OFFSET,
    root_generation_offset = const ROOT_SET_GENERATION_OFFSET,
    user_data_selector = const USER_DATA_SELECTOR,
    user_code_selector = const USER_CODE_SELECTOR,
);

core::arch::global_asm!(
    ".global kernel_user_exit_return",
    "kernel_user_exit_return:",
    "mov rdi, qword ptr [rip + {process_state} + {root_set_offset}]",
    "test rdi, rdi",
    "jz {kernel_halt}",
    "mov rsi, qword ptr [rip + {process_state} + {kernel_root_offset}]",
    "test rsi, rsi",
    "jz {kernel_halt}",
    "mov rdx, qword ptr [rdi + {root_generation_offset}]",
    "lea rcx, [rip + {inactive_space}]",
    "mov r8, qword ptr [rip + {process_state} + {space_info_offset}]",
    "test r8, r8",
    "jz {kernel_halt}",
    "sub rsp, 8",
    "call {switch_active_root}",
    "add rsp, 8",
    "test eax, eax",
    "jnz {kernel_halt}",

    "mov rax, cr3",
    "and rax, -4096",
    "cmp rax, qword ptr [rip + {process_state} + {kernel_root_offset}]",
    "jne {kernel_halt}",
    "mov r12, qword ptr [rip + {process_state} + {space_info_offset}]",
    "cmp dword ptr [r12 + {space_flags_offset}], {ready_space_flags}",
    "jne {kernel_halt}",
    "cmp dword ptr [rip + {inactive_space} + {space_flags_offset}], {active_space_flags}",
    "jne {kernel_halt}",

    "mov qword ptr [rip + {exit_count}], 1",
    "or dword ptr [rip + {process_state} + {state_flags_offset}], {roundtrip_flag}",
    "mov eax, dword ptr [rip + {exit_status}]",
    "mov rsp, qword ptr [rip + {return_rsp}]",
    "add rsp, 8",
    "pop r15",
    "pop r14",
    "pop r13",
    "pop r12",
    "pop rbp",
    "pop rbx",
    "ret",
    process_state = sym kernel_elf64_process_state,
    inactive_space = sym inactive_root_smoke_space_info,
    return_rsp = sym kernel_user_return_rsp,
    exit_status = sym kernel_user_exit_status,
    exit_count = sym kernel_user_exit_count,
    switch_active_root = sym paging_root_set_switch_active_root,
    kernel_halt = sym kernel_halt,
    root_set_offset = const PROCESS_STATE_ROOT_SET_OFFSET,
    kernel_root_offset = const PROCESS_STATE_KERNEL_ROOT_OFFSET,
    space_info_offset = const PROCESS_STATE_SPACE_INFO_OFFSET,
    state_flags_offset = const PROCESS_STATE_FLAGS_OFFSET,
    root_generation_offset = const ROOT_SET_GENERATION_OFFSET,
    space_flags_offset = const SPACE_FLAGS_OFFSET,
    ready_space_flags = const READY_SPACE_FLAGS,
    active_space_flags = const ACTIVE_SPACE_FLAGS,
    roundtrip_flag = const PROCESS_STATE_FLAG_USER_ROUNDTRIP_VALID,
);
