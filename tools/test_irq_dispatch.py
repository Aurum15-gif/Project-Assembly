#!/usr/bin/env python3
"""Source-contract tests for the BSP timer-vector dispatch foundation."""
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
ARCH = (ROOT / "kernel/arch/x86_64/descriptors.asm").read_text(encoding="utf-8")
IRQ_ABI = (ROOT / "include/irq_dispatch.inc").read_text(encoding="utf-8")
DESC_ABI = (ROOT / "include/x86_64_descriptor.inc").read_text(encoding="utf-8")
ENTRY = (ROOT / "kernel/entry.asm").read_text(encoding="utf-8")
BOOT = (ROOT / "tools/qemu_boot_test.py").read_text(encoding="utf-8")


class TimerVectorDispatchTests(unittest.TestCase):
    def test_vector_32_gate_targets_the_timer_stub(self):
        self.assertRegex(
            ARCH,
            r"lea rdi, \[rel idt_table \+ \(32 \* BSP_IDT_GATE_BYTES\)\]\s+"
            r"lea rsi, \[rel isr_timer_irq32\]\s+xor edx, edx\s+call idt_set_gate",
        )

    def test_vector_32_uses_a_ring_zero_interrupt_gate(self):
        self.assertIn("%define BSP_IDT_INTERRUPT_GATE_ATTR   0x8E", DESC_ABI)
        gate = ARCH.split("idt_set_gate:", 1)[1].split("ISR_ERROR_CODE", 1)[0]
        self.assertIn("mov byte [rdi + 5], BSP_IDT_INTERRUPT_GATE_ATTR", gate)
        self.assertIn("xor edx, edx", ARCH.split("lea rdi, [rel idt_table + (32 * BSP_IDT_GATE_BYTES)]", 1)[1].split("call idt_set_gate", 1)[0])

    def test_registration_requires_if_clear_and_an_empty_slot(self):
        register = ARCH.split("arch_register_timer_irq_handler:", 1)[1].split(
            ".timer_register_fail:", 1
        )[0]
        self.assertIn("pushfq", register)
        self.assertIn("test rax, 0x200", register)
        self.assertIn("cmp qword [rel timer_irq_handler_slot], 0", register)
        self.assertIn("mov [rel timer_irq_handler_slot], rdi", register)

    def test_stub_normalizes_frame_and_returns_with_iretq(self):
        stub = ARCH.split("isr_timer_irq32:", 1)[1].split("isr_common_end:", 1)[0]
        for token in ("push qword 0", "push qword 32", "jmp isr_timer_irq_common",
                      "mov rdi, rsp", "and rsp, -16",
                      "call kernel_timer_irq_dispatch", "add rsp, 16", "iretq"):
            self.assertIn(token, stub)
        for register in ("rax", "rbx", "rcx", "rdx", "rbp", "rsi", "rdi",
                         "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"):
            self.assertIn(f"push {register}", stub)
            self.assertIn(f"pop {register}", stub)

    def test_dispatch_uses_shared_frame_abi_and_rejects_invalid_vectors(self):
        dispatch = ARCH.split("kernel_timer_irq_dispatch:", 1)[1].split(
            "; RDI = IDT entry address", 1
        )[0]
        self.assertIn("cmp qword [rbx + IRQ_FRAME_VECTOR_OFFSET], 32", dispatch)
        self.assertIn('include "include/irq_dispatch.inc"', ARCH)
        self.assertIn("IRQ_FRAME_VECTOR_OFFSET       IRQ_FRAME.vector", IRQ_ABI)
        self.assertIn("IRQ_FRAME_size != 160", IRQ_ABI)
        self.assertIn("IRQ_FRAME_IST_RSP_OFFSET != 160", IRQ_ABI)
        self.assertIn("IRQ_FRAME_IST_SS_OFFSET != 168", IRQ_ABI)
        self.assertIn("kernel_irq_smoke_frame_error", ENTRY)
        self.assertIn("smoke_frame_bad_error", ENTRY)
        self.assertIn("smoke_frame_bad_if", ENTRY)
        for offset in (
            "IRQ_FRAME_R15_OFFSET          IRQ_FRAME.r15",
            "IRQ_FRAME_R14_OFFSET          IRQ_FRAME.r14",
            "IRQ_FRAME_R13_OFFSET          IRQ_FRAME.r13",
            "IRQ_FRAME_R12_OFFSET          IRQ_FRAME.r12",
            "IRQ_FRAME_R11_OFFSET          IRQ_FRAME.r11",
            "IRQ_FRAME_R10_OFFSET          IRQ_FRAME.r10",
            "IRQ_FRAME_R9_OFFSET           IRQ_FRAME.r9",
            "IRQ_FRAME_R8_OFFSET           IRQ_FRAME.r8",
            "IRQ_FRAME_RDI_OFFSET          IRQ_FRAME.rdi",
            "IRQ_FRAME_RSI_OFFSET          IRQ_FRAME.rsi",
            "IRQ_FRAME_RBP_OFFSET          IRQ_FRAME.rbp",
            "IRQ_FRAME_RDX_OFFSET          IRQ_FRAME.rdx",
            "IRQ_FRAME_RCX_OFFSET          IRQ_FRAME.rcx",
            "IRQ_FRAME_RBX_OFFSET          IRQ_FRAME.rbx",
            "IRQ_FRAME_RAX_OFFSET          IRQ_FRAME.rax",
            "IRQ_FRAME_VECTOR_OFFSET       IRQ_FRAME.vector",
            "IRQ_FRAME_ERROR_OFFSET        IRQ_FRAME.error",
            "IRQ_FRAME_RIP_OFFSET          IRQ_FRAME.rip",
            "IRQ_FRAME_CS_OFFSET           IRQ_FRAME.cs",
            "IRQ_FRAME_RFLAGS_OFFSET       IRQ_FRAME.rflags",
        ):
            self.assertIn(offset, IRQ_ABI)
        self.assertIn("Registration is one-shot on the BSP", IRQ_ABI)
        self.assertIn("must not use x87, MMX, SSE, AVX", IRQ_ABI)
        self.assertIn("mov rax, [rel timer_irq_handler_slot]", dispatch)
        self.assertIn("jmp kernel_exception_dispatch", dispatch)
        self.assertIn("call rax", dispatch)

    def test_runtime_smoke_executes_after_kernel_root_handoff(self):
        idle = ENTRY.split("kernel_idle:", 1)[1]
        self.assertLess(idle.index("call paging_root_set_activate_kernel_root"), idle.index("int 0x20"))
        self.assertIn("call arch_register_timer_irq_handler", idle)
        self.assertIn("cmp eax, 1", idle)
        self.assertIn("cmp qword [rel kernel_irq_smoke_count], 1", idle)
        self.assertIn("cmp qword [rel kernel_irq_smoke_frame_error], 0", idle)
        self.assertIn("IRQ_FRAME_VECTOR_OFFSET", ENTRY)
        self.assertIn("IRQ_FRAME_ERROR_OFFSET", ENTRY)
        self.assertIn("IRQ_FRAME_RFLAGS_OFFSET", ENTRY)
        self.assertIn("hardware IRQs remain disabled", ENTRY)

    def test_smoke_handler_validates_vector_before_counting(self):
        handler = ENTRY.split("kernel_irq_smoke_handler:", 1)[1].split(
            "section .rdata", 1
        )[0]
        instructions = [line.strip() for line in handler.splitlines()
                        if line.strip() and not line.lstrip().startswith(";")]
        self.assertEqual(instructions, [
            "cmp qword [rdi + IRQ_FRAME_VECTOR_OFFSET], 32",
            "jne .smoke_frame_bad_vector",
            "cmp qword [rdi + IRQ_FRAME_ERROR_OFFSET], 0",
            "jne .smoke_frame_bad_error",
            "test qword [rdi + IRQ_FRAME_RFLAGS_OFFSET], 0x200",
            "jnz .smoke_frame_bad_if",
            "inc qword [rel kernel_irq_smoke_count]",
            "ret",
            ".smoke_frame_bad_vector:",
            "mov qword [rel kernel_irq_smoke_frame_error], 1",
            "ret",
            ".smoke_frame_bad_error:",
            "mov qword [rel kernel_irq_smoke_frame_error], 2",
            "ret",
            ".smoke_frame_bad_if:",
            "mov qword [rel kernel_irq_smoke_frame_error], 3",
            "ret",
        ])

    def test_qemu_gate_requires_the_dispatch_marker(self):
        self.assertIn(
            "Project Assembly: software interrupt vector 32 frame, error-code, IF-clear, dispatch, duplicate-registration, and IRET smoke passed; hardware IRQs remain disabled",
            BOOT,
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
