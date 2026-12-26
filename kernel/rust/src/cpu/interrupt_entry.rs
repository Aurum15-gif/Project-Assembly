//! Interrupt boundary for the shared IDT. Only the processor-specific stack
//! switch, register transfers and IRETQ live in `global_asm!`. Every path delivers
//! the same 176-byte scheduler frame, with a vector and one error word.

use crate::scheduler::local;

const fn cpu_pushes_error(vector: usize) -> bool {
    matches!(vector, 8 | 10..=14 | 17 | 21 | 29 | 30)
}

macro_rules! stubs {
    ($($name:ident => $vector:expr),+ $(,)?) => {
        $(
            /// # Safety
            /// Enter from the corresponding IDT gate with its hardware frame.
            #[unsafe(naked)]
            #[no_mangle]
            pub unsafe extern "sysv64" fn $name() -> ! {
                core::arch::naked_asm!(
                    ".if {synthetic}",
                    "push 0",
                    ".endif",
                    "push {vector}",
                    "jmp isr_common",
                    synthetic = const (!cpu_pushes_error($vector)) as u8,
                    vector = const $vector,
                );
            }
        )+

        #[cfg(test)]
        const STUBS: &[unsafe extern "sysv64" fn() -> !] = &[$($name),+];
    }
}

stubs! {
    isr_0 => 0, isr_1 => 1, isr_2 => 2, isr_3 => 3,
    isr_4 => 4, isr_5 => 5, isr_6 => 6, isr_7 => 7,
    isr_8 => 8, isr_9 => 9, isr_10 => 10, isr_11 => 11,
    isr_12 => 12, isr_13 => 13, isr_14 => 14, isr_15 => 15,
    isr_16 => 16, isr_17 => 17, isr_18 => 18, isr_19 => 19,
    isr_20 => 20, isr_21 => 21, isr_22 => 22, isr_23 => 23,
    isr_24 => 24, isr_25 => 25, isr_26 => 26, isr_27 => 27,
    isr_28 => 28, isr_29 => 29, isr_30 => 30, isr_31 => 31,
    isr_user_syscall => super::bsp_descriptors::USER_SYSCALL_VECTOR,
    isr_tlb_ipi => super::bsp_descriptors::TLB_IPI_VECTOR,
    isr_default => 255,
}

/// Consume a one-shot scheduler publication. With interrupts masked, the
/// interrupted CPU is the sole reader and writer of its own slot.
///
/// # Safety
/// A non-null slot is an aligned, resident scheduler word on this CPU.
#[inline(always)]
unsafe fn resume_frame(frame: u64, slot: *mut u64) -> u64 {
    if slot.is_null() {
        return frame;
    }
    // SAFETY: the slot belongs to the interrupted CPU.
    let next = unsafe { slot.read_volatile() };
    if next == 0 {
        return frame;
    }
    // SAFETY: the callback has returned and IF remains clear.
    unsafe { slot.write_volatile(0) };
    next
}

/// # Safety
/// On vector 33 R12 is zero or the interrupted AP's pinned CPU-local record.
#[inline(always)]
unsafe fn ap_resume_frame(frame: u64, r12: u64) -> u64 {
    if r12 == 0 {
        return frame;
    }
    let slot = (r12 + local::CURRENT_THREAD) as *mut u64;
    // SAFETY: this word is in the AP record, separate from the BSP slot.
    unsafe { resume_frame(frame, slot) }
}

#[cfg(target_os = "none")]
mod kernel {
    use super::*;
    use crate::cpu::{bsp_descriptors, user_descriptors};
    use crate::scheduler::IrqFrame;

    use crate::cpu::exception::kernel::kernel_exception_dispatch;
    use crate::cpu::timer_irq::kernel::kernel_timer_irq_dispatch;
    use crate::scheduler::kernel::KERNEL_SCHEDULER_SWITCH_FRAME;

    /// # Safety
    /// Called with IF clear and a complete vector-32 frame on the BSP stack.
    #[no_mangle]
    pub unsafe extern "sysv64" fn bsp_timer_return(frame: u64) -> u64 {
        // SAFETY: the saved code segment tells whom the tick interrupted. The
        // handler for user programs edits the live frame in place, and the
        // tick is acknowledged on the stack for interrupts from user mode.
        unsafe {
            if core::ptr::addr_of!((*(frame as *const IrqFrame)).cs).read_volatile() & 3 == 3 {
                crate::cpu::bsp_timer::kernel::acknowledge_user_tick();
                kernel_exception_dispatch(frame);
                return frame;
            }
            // The tick was already on its way when the processor went to sleep.
            if crate::process::processors::kernel::is_running() {
                crate::cpu::bsp_timer::kernel::acknowledge();
                return frame;
            }
        }
        let slot = address!(KERNEL_SCHEDULER_SWITCH_FRAME, *mut u64);
        // SAFETY: the BSP exclusively owns this switch slot.
        unsafe {
            kernel_timer_irq_dispatch(frame);
            resume_frame(frame, slot)
        }
    }

    /// Another processor wants something of this one, which runs a program or sleeps.
    ///
    /// # Safety
    /// Called with IF clear and a complete frame of the vector.
    #[no_mangle]
    pub unsafe extern "sysv64" fn program_ipi_return(frame: u64) {
        // SAFETY: as for the timer. A processor that sleeps is on the kernel's page tables.
        unsafe {
            if core::ptr::addr_of!((*(frame as *const IrqFrame)).cs).read_volatile() & 3 == 3 {
                crate::cpu::bsp_timer::kernel::acknowledge_user_tick();
                kernel_exception_dispatch(frame);
            } else {
                crate::cpu::bsp_timer::kernel::acknowledge();
            }
        }
    }

    /// # Safety
    /// Only vector 33 may enter here, with the AP's current R12 saved.
    #[no_mangle]
    pub unsafe extern "sysv64" fn ap_timer_return(frame: u64) -> u64 {
        // SAFETY: the pinned R12 and normalized frame stay live across the
        // callback. Only the interrupted CPU's pending frame is consumed.
        unsafe {
            kernel_timer_irq_dispatch(frame);
            let saved = core::ptr::addr_of!((*(frame as *const IrqFrame)).r12);
            ap_resume_frame(frame, saved.read_volatile())
        }
    }

    // SYSCALL leaves RSP unchanged. Only the BSP enters user mode, so it
    // owns the scratch word until the saved user RSP is on the kernel stack.
    #[no_mangle]
    static mut syscall_user_rsp_scratch: u64 = 0;

    core::arch::global_asm!(
        ".text",
        ".macro irq_save",
        "cld",
        "push rax", "push rbx", "push rcx", "push rdx", "push rbp",
        "push rsi", "push rdi", "push r8", "push r9", "push r10",
        "push r11", "push r12", "push r13", "push r14", "push r15",
        "mov rdi, rsp",
        ".endm",

        ".global isr_syscall_entry",
        "isr_syscall_entry:",
        "mov [rip + syscall_user_rsp_scratch], rsp",
        "mov rsp, [rip + tss64 + 4]",
        "push {user_ds}",
        "push qword ptr [rip + syscall_user_rsp_scratch]",
        "push r11", "push {user_cs}", "push rcx",
        "push 0", "push {syscall}",
        "jmp isr_common",

        // The same from a 32-bit program, for which there is no such instruction. RCX is behind it.
        ".global isr_syscall32_entry",
        "isr_syscall32_entry:",
        "mov [rip + syscall_user_rsp_scratch], rsp",
        "mov rsp, [rip + tss64 + 4]",
        "push {user_ds}",
        "push qword ptr [rip + syscall_user_rsp_scratch]",
        "push r11", "push {user32_cs}", "push rcx",
        "sub qword ptr [rsp], 2",
        "push 0", "push {invalid_opcode}",
        "jmp isr_common",

        ".global isr_timer_irq32",
        "isr_timer_irq32:",
        "push 0", "push {bsp_timer}",
        "irq_save",
        "and rsp, -16",
        "call bsp_timer_return",
        "mov rsp, rax",
        "jmp .Lirq_restore",

        ".global isr_program_ipi",
        "isr_program_ipi:",
        "push 0", "push {program_ipi}",
        "irq_save",
        "mov r12, rsp",
        "and rsp, -16",
        "call program_ipi_return",
        "mov rsp, r12",
        "jmp .Lirq_restore",

        ".global isr_ap_timer_irq33",
        "isr_ap_timer_irq33:",
        "push 0", "push {ap_timer}",
        "irq_save",
        "and rsp, -16",
        "call ap_timer_return",
        "mov rsp, rax",
        "jmp .Lirq_restore",

        ".global isr_common",
        "isr_common:",
        "irq_save",
        "mov r12, rsp",
        "and rsp, -16",
        "call kernel_exception_dispatch",
        "mov rsp, r12",
        ".Lirq_restore:",
        "pop r15", "pop r14", "pop r13", "pop r12", "pop r11",
        "pop r10", "pop r9", "pop r8", "pop rdi", "pop rsi",
        "pop rbp", "pop rdx", "pop rcx", "pop rbx", "pop rax",
        "add rsp, 16",
        "iretq",
        ".global isr_common_end",
        "isr_common_end:",
        ".purgem irq_save",

        // The entries of the processors after the first for `SYSCALL`, from 64-bit and 32-bit
        // code, 64 bytes each. The number of the processor is part of the code, so that the
        // entry finds its stack without any register.
        r".irp number, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15",
        ".balign 64",
        r".if \number == 1",
        ".global program_entries",
        "program_entries:",
        ".endif",
        r"mov [rip + {processors} + \number * 128], rsp",
        r"mov rsp, [rip + {processors} + \number * 128 + 8]",
        "push {user_ds}",
        r"push qword ptr [rip + {processors} + \number * 128]",
        "push r11", "push {user_cs}", "push rcx",
        "push 0", "push {syscall}",
        "jmp isr_common",
        ".balign 64",
        r"mov [rip + {processors} + \number * 128], rsp",
        r"mov rsp, [rip + {processors} + \number * 128 + 8]",
        "push {user_ds}",
        r"push qword ptr [rip + {processors} + \number * 128]",
        "push r11", "push {user32_cs}", "push rcx",
        "sub qword ptr [rsp], 2",
        "push 0", "push {invalid_opcode}",
        "jmp isr_common",
        ".endr",

        // Run programs on the stack that ends at RSI, until `leave_programs`. RDI is where to
        // keep this stack's pointer.
        ".global enter_programs",
        "enter_programs:",
        "push rbx", "push rbp", "push r12", "push r13", "push r14", "push r15",
        "mov [rdi], rsp",
        "lea rsp, [rsi - {frame}]",
        "mov rdi, rsp",
        "mov r12, rsp",
        "and rsp, -16",
        "call first_program_frame",
        "mov rsp, r12",
        "jmp .Lirq_restore",

        // Return from `enter_programs`, whose stack pointer was kept at RDI.
        ".global leave_programs",
        "leave_programs:",
        "mov rsp, [rdi]",
        "pop r15", "pop r14", "pop r13", "pop r12", "pop rbp", "pop rbx",
        "ret",

        // Isolated QEMU path. A non-canonical stack forces #SS and then
        // #DF via IST1 when the processor cannot push the #SS frame.
        ".global double_fault_test_trigger",
        "double_fault_test_trigger:",
        "mov rsp, 0x0200000000000008",
        "push rax",
        "ud2",
        ".global double_fault_test_trigger_end",
        "double_fault_test_trigger_end:",
        user_ds = const user_descriptors::USER_DS_SELECTOR,
        user_cs = const user_descriptors::USER_CS_SELECTOR,
        user32_cs = const user_descriptors::USER32_CS_SELECTOR,
        invalid_opcode = const 6,
        syscall = const bsp_descriptors::USER_SYSCALL_VECTOR,
        program_ipi = const bsp_descriptors::PROGRAM_IPI_VECTOR,
        processors = sym crate::process::processors::kernel::PROCESSORS,
        frame = const core::mem::size_of::<IrqFrame>(),
        bsp_timer = const bsp_descriptors::BSP_TIMER_VECTOR,
        ap_timer = const bsp_descriptors::AP_TIMER_VECTOR,
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    // Host landing pad for the actual IDT stubs. Capture both words and
    // return to the test without executing privileged instructions.
    #[unsafe(naked)]
    #[export_name = "isr_common"]
    unsafe extern "sysv64" fn host_landing() -> ! {
        core::arch::naked_asm!("pop rax", "pop rdx", "mov r9, rsp", "jmp rcx");
    }

    #[test]
    fn every_stub_delivers_exactly_two_normalized_words() {
        let vectors = (0..32).chain([0x80, 0xf1, 255]);
        assert_eq!(STUBS.len(), 35);
        for (&stub, vector) in STUBS.iter().zip(vectors) {
            let error = if [8, 10, 11, 12, 13, 14, 17, 21, 29, 30].contains(&vector) {
                0x1357u64
            } else {
                0
            };
            let (observed, code, before, after): (u64, u64, usize, usize);
            // SAFETY: the stub only pushes words and jumps to the above
            // landing pad. Save and restore RSP even on a bad word count.
            unsafe {
                core::arch::asm!(
                    "mov r8, rsp",
                    "lea rcx, [rip + 2f]",
                    "test {error}, {error}",
                    "jz 3f",
                    "push {error}",
                    "3: jmp {stub}",
                    "2: mov rsp, r8",
                    error = in(reg) error, stub = in(reg) stub,
                    out("rcx") _, out("rax") observed, out("rdx") code,
                    out("r8") before, out("r9") after,
                );
            }
            assert_eq!((observed, code, after), (vector, error, before));
        }
    }

    #[test]
    fn timers_consume_only_their_own_publication_once() {
        let mut bsp = 0x2000u64;
        let mut ap = [0u64; local::SIZE as usize / 8];
        let cpu = ap.as_mut_ptr() as u64;
        let index = local::CURRENT_THREAD as usize / 8;
        ap[index] = 0x3000;
        // SAFETY: both slots are live and owned by this test.
        unsafe {
            assert_eq!(ap_resume_frame(0x1000, 0), 0x1000);
            assert_eq!(ap_resume_frame(0x1000, cpu), 0x3000);
            assert_eq!((bsp, ap[index]), (0x2000, 0));
            assert_eq!(ap_resume_frame(0x1000, cpu), 0x1000);
            ap[index] = 0x4000;
            assert_eq!(resume_frame(0x1000, &mut bsp), 0x2000);
            assert_eq!((bsp, ap[index]), (0, 0x4000));
            assert_eq!(resume_frame(0x1000, &mut bsp), 0x1000);
        }
    }
}
