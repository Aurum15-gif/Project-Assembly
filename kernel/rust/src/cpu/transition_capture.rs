//! `arch_capture_transition_state(RDI=BSP_TRANSITION_STATE*) -> EAX`:
//! capture the caller's continuation and the live CPU descriptor, segment,
//! control-register and base-MSR state without changing any of it.
//!
//! The 144-byte record (`BspTransitionState` in address_space_build.rs, whose
//! layout is asserted there) must be 8-byte aligned
//! and writable. It is cleared, filled and only then marked VALID. RIP is the
//! return address (the continuation right after the CALL), RSP the caller's
//! stack pointer before the CALL and RFLAGS the flags at entry. Returns 0, or
//! `BSP_TRANSITION_CAPTURE_ERROR_INPUT` (1) for a null, misaligned or
//! wrapping record. A naked function keeps the exact call-boundary values.

/// `BSP_TRANSITION_STATE` size and field offsets.
pub const STATE_BYTES: u64 = 144;
pub const FLAG_VALID: u32 = 1;
pub const ERROR_INPUT: u32 = 1;

/// See the module documentation.
#[cfg(target_os = "none")]
#[no_mangle]
#[unsafe(naked)]
pub extern "sysv64" fn arch_capture_transition_state() {
    core::arch::naked_asm!(
        // Save flags before any test or arithmetic changes them.
        "pushfq",
        "pop r8",
        "mov r9, [rsp]",            // return address
        "lea rdx, [rsp + 8]",       // caller RSP before the CALL
        "mov r10, rdi",
        "test r10, r10",
        "jz 2f",
        "test r10, 7",
        "jnz 2f",
        "mov rax, r10",
        "add rax, 144",
        "jc 2f",
        // Clear the whole record; VALID is published last.
        "mov rdi, r10",
        "xor eax, eax",
        "mov ecx, 144 / 8",
        "cld",
        "rep stosq",
        "mov [r10 + 8], r9",
        "mov [r10 + 16], rdx",
        "mov [r10 + 24], r8",
        "sgdt [r10 + 32]",
        "sidt [r10 + 48]",
        "str ax",
        "mov [r10 + 64], ax",
        "mov ax, cs",
        "mov [r10 + 72], ax",
        "mov ax, ss",
        "mov [r10 + 74], ax",
        "mov ax, ds",
        "mov [r10 + 76], ax",
        "mov ax, es",
        "mov [r10 + 78], ax",
        "mov ax, fs",
        "mov [r10 + 80], ax",
        "mov ax, gs",
        "mov [r10 + 82], ax",
        // Control registers, read only.
        "mov rax, cr0",
        "mov [r10 + 88], rax",
        "mov rax, cr3",
        "mov [r10 + 96], rax",
        "mov rax, cr4",
        "mov [r10 + 104], rax",
        // IA32_EFER and the FS, GS and kernel GS base MSRs.
        "mov ecx, 0xC0000080",
        "rdmsr",
        "shl rdx, 32",
        "or rax, rdx",
        "mov [r10 + 112], rax",
        "mov ecx, 0xC0000100",
        "rdmsr",
        "shl rdx, 32",
        "or rax, rdx",
        "mov [r10 + 120], rax",
        "mov ecx, 0xC0000101",
        "rdmsr",
        "shl rdx, 32",
        "or rax, rdx",
        "mov [r10 + 128], rax",
        "mov ecx, 0xC0000102",
        "rdmsr",
        "shl rdx, 32",
        "or rax, rdx",
        "mov [r10 + 136], rax",
        "mov dword ptr [r10], 1",
        "xor eax, eax",
        "ret",
        "2:",
        "mov eax, 1",
        "ret",
    );
}
