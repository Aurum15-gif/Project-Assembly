/// `IRQ_FRAME` (176 bytes): pushed GPRs, vector, error code, then the
/// hardware interrupt frame.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IrqFrame {
    pub r15: u64,
    pub r14: u64,
    pub r13: u64,
    pub r12: u64,
    pub r11: u64,
    pub r10: u64,
    pub r9: u64,
    pub r8: u64,
    pub rdi: u64,
    pub rsi: u64,
    pub rbp: u64,
    pub rdx: u64,
    pub rcx: u64,
    pub rbx: u64,
    pub rax: u64,
    pub vector: u64,
    pub error: u64,
    pub rip: u64,
    pub cs: u64,
    pub rflags: u64,
    pub rsp: u64,
    pub ss: u64,
}

const _: () = assert!(core::mem::size_of::<IrqFrame>() == 176);

// Linux x86-64 syscall arguments and result in include/irq_dispatch.inc.
const _: () = {
    use core::mem::offset_of;
    assert!(offset_of!(IrqFrame, rdi) == 64);
    assert!(offset_of!(IrqFrame, rsi) == 72);
    assert!(offset_of!(IrqFrame, rdx) == 88);
    assert!(offset_of!(IrqFrame, r10) == 40);
    assert!(offset_of!(IrqFrame, r8) == 56);
    assert!(offset_of!(IrqFrame, r9) == 48);
    assert!(offset_of!(IrqFrame, rax) == 112);
};
