#!/usr/bin/env python3
"""Source-contract tests for the BSP timer-vector dispatch foundation."""
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
IRQ_ABI = (ROOT / "include/irq_dispatch.inc").read_text(encoding="utf-8")
DESC_ABI = (ROOT / "include/x86_64_descriptor.inc").read_text(encoding="utf-8")
ENTRY = (ROOT / "kernel/entry.asm").read_text(encoding="utf-8")


def _code(text: str) -> str:
    """Return assembly with comments removed, one instruction per line.

    Counting or ordering instructions on raw source also matches comments
    (for example "ret" inside "returning"), so compare code only.
    """
    lines = (line.split(";", 1)[0].strip() for line in text.splitlines())
    return "\n".join(line for line in lines if line)


def _count_instruction(text: str, instruction: str) -> int:
    return sum(1 for line in _code(text).splitlines() if line == instruction)


def _instruction_index(text: str, instruction: str) -> int:
    lines = _code(text).splitlines()
    return lines.index(instruction)
BOOT = (ROOT / "tools/qemu_boot_test.py").read_text(encoding="utf-8")


class TimerVectorDispatchTests(unittest.TestCase):
    def test_user_syscall_vector_is_the_only_dpl3_interrupt_gate(self):
        self.assertIn("%define BSP_USER_SYSCALL_VECTOR        0x80", DESC_ABI)
        self.assertIn("%define BSP_IDT_USER_GATE_ATTR         0xEE", DESC_ABI)

    def test_dispatch_uses_shared_frame_abi_and_rejects_invalid_vectors(self):
        self.assertIn("IRQ_FRAME_VECTOR_OFFSET       IRQ_FRAME.vector", IRQ_ABI)
        self.assertIn("IRQ_FRAME_size != 176", IRQ_ABI)
        self.assertIn("IRQ_FRAME_RSP_OFFSET          IRQ_FRAME.rsp", IRQ_ABI)
        self.assertIn("IRQ_FRAME_SS_OFFSET           IRQ_FRAME.ss", IRQ_ABI)
        self.assertIn("IRQ_FRAME_IST_RSP_OFFSET      IRQ_FRAME_RSP_OFFSET", IRQ_ABI)
        self.assertIn("IRQ_FRAME_IST_SS_OFFSET       IRQ_FRAME_SS_OFFSET", IRQ_ABI)
        self.assertIn("kernel_irq_smoke_frame_error", ENTRY)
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

    def test_runtime_smoke_executes_after_kernel_root_handoff(self):
        idle = ENTRY.split("kernel_idle:", 1)[1]
        self.assertLess(idle.index("call paging_root_set_activate_kernel_root"), idle.index("int 0x20"))
        self.assertIn("call arch_register_timer_irq_handler", idle)
        self.assertIn("cmp eax, 1", idle)
        self.assertIn("cmp qword [rel kernel_irq_smoke_count], 1", idle)
        self.assertIn("cmp qword [rel kernel_irq_smoke_frame_error], 0", idle)
        self.assertIn("IRQ_FRAME_VECTOR_OFFSET", ENTRY)
        self.assertIn("IRQ_FRAME_RFLAGS_OFFSET", ENTRY)
        self.assertIn("call arch_register_timer_irq_handler", idle)
        self.assertIn("sti", idle)
        self.assertIn("APIC timer ticks counted on serial for 1 s", ENTRY)

    def test_timer_remains_active_as_scheduler_clock_after_measurement(self):
        idle = ENTRY.split("kernel_idle:", 1)[1]
        measured = idle.split(".apic_timer_measurement_complete:", 1)[1].split(
            ".scheduler_failed:", 1
        )[0]
        self.assertNotIn("0x10020", measured)
        self.assertIn("cmp qword [rel kernel_apic_timer_ticks], 0", measured)
        self.assertLess(measured.index("cmp qword [rel kernel_apic_timer_ticks], 0"), measured.index("serial_apic_timer_ready"))
        self.assertLess(measured.index("serial_apic_timer_ready"), measured.index("call arch_serial_write_hex64"))
        self.assertLess(measured.index("call arch_serial_write_hex64"), measured.index("call kernel_scheduler_init"))
        self.assertIn("test eax, eax", measured)
        self.assertIn("jnz .scheduler_failed", measured)
        idle_loop = idle.split(".idle_loop:", 1)[1]
        self.assertIn("sti", idle_loop)
        self.assertIn("hlt", idle_loop)

    def test_ap_scheduler_context_is_initialized_offline_before_arrival(self):
        entry = ENTRY[ENTRY.index("ap_entry:"):ENTRY.index("ap_entry_end:")]
        self.assertLess(entry.index("call ap_trampoline_validate_local_cache"),
                        entry.index("call kernel_scheduler_ap_init"))
        self.assertLess(entry.index("call kernel_scheduler_ap_init"),
                        entry.index("AP_TRAMPOLINE_CPU_LOCAL_STATE_ARRIVED"))
        self.assertIn("AP_TRAMPOLINE_CPU_LOCAL_SCHEDULER_FAILED", ENTRY)
        self.assertIn("AP_TRAMPOLINE_CPU_LOCAL_SCHEDULER_FLAG_OFFLINE", ENTRY)
        self.assertIn("AP_SCHEDULER_READY_MARKER", BOOT)
        self.assertIn("AP_SCHEDULER_IDLE_MARKER", BOOT)

    def test_ap_entry_iretq_starts_the_prepared_idle_thread(self):
        entry = ENTRY[ENTRY.index("ap_entry:"):ENTRY.index("ap_entry_end:")]
        ordered = (
            "AP_TRAMPOLINE_CPU_LOCAL_STATE_ARRIVED",
            "mov rsp, [r12 + AP_TRAMPOLINE_CPU_LOCAL.scheduler_current_thread]",
            "pop r15",
            "pop rax",
            "add rsp, 16",
            "iretq",
        )
        positions = [entry.index(token) for token in ordered]
        self.assertEqual(positions, sorted(positions))

    def test_scheduler_is_started_from_startup(self):
        self.assertIn("call kernel_scheduler_init", ENTRY)

    def test_instruction_helpers_ignore_comments(self):
        source = "    ; returning through IRETQ\n    wrmsr\n    ret ; done\n"
        self.assertEqual(source.count("ret"), 2)
        self.assertEqual(_count_instruction(source, "ret"), 1)
        self.assertLess(
            _instruction_index(source, "wrmsr"), _instruction_index(source, "ret")
        )

    def test_timer_failure_disables_interrupts_before_halt(self):
        idle = ENTRY.split("kernel_idle:", 1)[1]
        # A timeout must take the fatal path with IF cleared and must never
        # reach the success marker or the idle loop.
        failed = idle.split(".apic_timer_failed:", 1)[1].split(".idle_loop:", 1)[0]
        self.assertIn("cli", failed)
        self.assertIn("serial_apic_timer_failed", failed)
        self.assertIn("jmp kernel_halt", failed)
        self.assertNotIn("serial_apic_timer_ready", failed)

    def test_qemu_gate_requires_the_dispatch_marker(self):
        self.assertIn(
            "Project Assembly: software interrupt vector 32 frame, error-code, IF-clear, dispatch, duplicate-registration, and IRET smoke passed",
            BOOT,
        )
        self.assertIn(
            "Project Assembly: APIC timer ticks counted on serial for 1 s:",
            BOOT,
        )
        self.assertIn(
            "Project Assembly: two kernel threads alternated output A-B-A-B",
            BOOT,
        )
        self.assertIn("SCHEDULER_OUTPUT_SEQUENCE", BOOT)


    def test_breakpoint_exception_is_counted_and_returns(self):
        self.assertIn("int3", ENTRY)
        self.assertIn("cmp qword [rel kernel_breakpoint_count], 1", ENTRY)
        self.assertIn("mov [rel kernel_breakpoint_test_rsp], rsp", ENTRY)
        self.assertIn("std\n    int3\n    pushfq", ENTRY)
        self.assertIn("pop qword [rel kernel_breakpoint_test_rflags]", ENTRY)
        self.assertIn("cmp rsp, [rel kernel_breakpoint_test_rsp]", ENTRY)
        self.assertIn("test qword [rel kernel_breakpoint_test_rflags], 0x400", ENTRY)
        self.assertIn("test qword [rel kernel_breakpoint_test_rflags], 0x200", ENTRY)
        self.assertIn("recoverable breakpoint exception preserved all GPRs, RSP, and DF/IF RFLAGS through IRETQ", BOOT)


if __name__ == "__main__":
    unittest.main(verbosity=2)
