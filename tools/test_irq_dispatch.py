#!/usr/bin/env python3
"""Source-contract tests for the BSP timer-vector dispatch foundation."""
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
ARCH = (ROOT / "kernel/arch/x86_64/descriptors.asm").read_text(encoding="utf-8")
IRQ_ABI = (ROOT / "include/irq_dispatch.inc").read_text(encoding="utf-8")
DESC_ABI = (ROOT / "include/x86_64_descriptor.inc").read_text(encoding="utf-8")
ENTRY = (ROOT / "kernel/entry.asm").read_text(encoding="utf-8")
SCHEDULER = (ROOT / "kernel/scheduler.asm").read_text(encoding="utf-8")
APIC = (ROOT / "kernel/cpu/apic.asm").read_text(encoding="utf-8")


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

    def test_vector_33_ap_timer_uses_an_isolated_restore_path(self):
        self.assertIn("lea rdi, [rel idt_table + (33 * BSP_IDT_GATE_BYTES)]", ARCH)
        self.assertIn("lea rsi, [rel isr_ap_timer_irq33]", ARCH)
        stub = ARCH.split("isr_ap_timer_irq33:", 1)[1].split(
            "; Common stack at entry to kernel_exception_dispatch", 1
        )[0]
        for token in ("push qword 0", "push qword 33",
                      "call kernel_timer_irq_dispatch", "test rax, rax",
                      "mov rsp, rax", "add rsp, 16", "iretq"):
            self.assertIn(token, stub)
        self.assertNotIn("kernel_scheduler_switch_frame", stub)
        dispatch = ARCH.split("kernel_timer_irq_dispatch:", 1)[1].split(
            "; RDI = IDT entry address", 1
        )[0]
        self.assertIn("cmp qword [rbx + IRQ_FRAME_VECTOR_OFFSET], 33", dispatch)
        self.assertIn("je .timer_dispatch_valid", dispatch)
        self.assertIn("kernel_scheduler_ap_timer_tick", ENTRY)

    def test_registered_timer_callback_accepts_ap_vector_33(self):
        callback = ENTRY.split("kernel_irq_smoke_handler:", 1)[1].split(
            ".apic_timer_interrupt:", 1
        )[0]
        self.assertIn("cmp qword [rdi + IRQ_FRAME_VECTOR_OFFSET], 33", callback)
        self.assertIn("IRQ_FRAME_RFLAGS_OFFSET], 0x200", callback)
        self.assertIn("jmp .apic_timer_interrupt", callback)

    def test_ap_timer_preempts_only_between_cpu_local_thread_frames(self):
        scheduler = SCHEDULER.split("kernel_scheduler_ap_timer_tick:", 1)[1].split(
            "kernel_scheduler_ap_thread_a:", 1
        )[0]
        for token in ("scheduler_current_thread", "scheduler_idle_entry",
                      "scheduler_idle_stack_top", "IRQ_FRAME_R12_OFFSET",
                      "call apic_tlb_ipi_eoi"):
            self.assertIn(token, scheduler)
        self.assertNotIn("kernel_scheduler_switch_frame", scheduler)
        isr = ARCH.split("isr_ap_timer_irq33:", 1)[1].split(
            "; Common stack at entry to kernel_exception_dispatch", 1
        )[0]
        self.assertIn("test rax, rax", isr)
        self.assertIn("mov rsp, rax", isr)

    def test_ap_thread_frames_are_prepared_after_online_admission(self):
        idle = SCHEDULER.split("kernel_scheduler_ap_idle:", 1)[1].split(
            "kernel_scheduler_ap_prepare_threads:", 1
        )[0]
        self.assertLess(idle.index("call paging_smp_cpu_online"),
                        idle.index("call kernel_scheduler_ap_prepare_threads"))
        self.assertLess(idle.index("call kernel_scheduler_ap_prepare_threads"),
                        idle.index("call apic_start_local_timer"))
        prepare = SCHEDULER.split("kernel_scheduler_ap_prepare_threads:", 1)[1].split(
            "kernel_scheduler_ap_timer_tick:", 1
        )[0]
        self.assertIn("kernel_scheduler_ap_thread_a", prepare)
        self.assertIn("kernel_scheduler_ap_thread_b", prepare)
        self.assertIn("sub rsi, (5 * AP_TRAMPOLINE_STACK_SLICE_SIZE)", prepare)
        self.assertIn("sub rsi, (6 * AP_TRAMPOLINE_STACK_SLICE_SIZE)", prepare)
        self.assertIn("sub rax, (4 * AP_TRAMPOLINE_STACK_SLICE_SIZE)", prepare)
        self.assertIn("sub rax, (5 * AP_TRAMPOLINE_STACK_SLICE_SIZE)", prepare)
        self.assertIn("AP_TRAMPOLINE_CPU_LOCAL.cache_error", prepare)

    def test_ap_thread_stacks_are_below_the_three_ist_slices(self):
        self.assertIn(
            "AP_TRAMPOLINE_RESOURCE_RECORD.stack_bytes], 24576", ENTRY
        )
        self.assertIn(
            "AP_TRAMPOLINE_RESOURCE_RECORD.stack_page_count], 6", ENTRY
        )
        prepare = SCHEDULER.split("kernel_scheduler_ap_prepare_threads:", 1)[1].split(
            "kernel_scheduler_ap_timer_tick:", 1
        )[0]
        for instruction in (
            "sub rsi, (5 * AP_TRAMPOLINE_STACK_SLICE_SIZE)",
            "sub rsi, (6 * AP_TRAMPOLINE_STACK_SLICE_SIZE)",
            "sub rax, (4 * AP_TRAMPOLINE_STACK_SLICE_SIZE)",
            "sub rax, (5 * AP_TRAMPOLINE_STACK_SLICE_SIZE)",
        ):
            self.assertIn(instruction, prepare)

    def test_registration_requires_if_clear_and_an_empty_slot(self):
        register = ARCH.split("arch_register_timer_irq_handler:", 1)[1].split(
            ".timer_register_fail:", 1
        )[0]
        self.assertIn("test rdi, rdi", register)
        self.assertLess(register.index("test rdi, rdi"), register.index("pushfq"))
        self.assertLess(register.index("pushfq"), register.index("test rax, 0x200"))
        self.assertLess(register.index("test rax, 0x200"), register.index("cmp qword [rel timer_irq_handler_slot], 0"))
        self.assertLess(
            register.index("cmp qword [rel timer_irq_handler_slot], 0"),
            register.index("mov [rel timer_irq_handler_slot], rdi"),
        )
        self.assertIn("jz .timer_register_fail", register)
        self.assertIn("jnz .timer_register_fail", register)
        self.assertIn("jne .timer_register_fail", register)
        success = register.split("mov [rel timer_irq_handler_slot], rdi", 1)[1]
        self.assertIn("xor eax, eax", success)
        self.assertIn("ret", success)
        self.assertLess(success.index("xor eax, eax"), success.index("ret"))
        failure = ARCH.split(".timer_register_fail:", 1)[1].split(
            "; RDI points at the normalized interrupt frame", 1
        )[0]
        self.assertIn("mov eax, 1", failure)
        self.assertIn("ret", failure)
        self.assertNotIn("timer_irq_handler_slot", failure)

    def test_tlb_ipi_vector_is_installed_and_uses_common_frame(self):
        self.assertIn(
            "lea rdi, [rel idt_table + (PAGING_SMP_VECTOR_TLB * BSP_IDT_GATE_BYTES)]",
            ARCH,
        )
        self.assertIn("lea rsi, [rel isr_tlb_ipi]", ARCH)
        self.assertIn("xor edx, edx\n    call idt_set_gate", ARCH)
        stub = ARCH.split("isr_tlb_ipi:", 1)[1].split("isr_default:", 1)[0]
        self.assertIn("push qword 0", stub)
        self.assertIn("push qword PAGING_SMP_VECTOR_TLB", stub)
        self.assertIn("jmp isr_common", stub)

    def test_tlb_ipi_dispatch_validates_mailbox_and_sends_mode_specific_eoi(self):
        dispatch = ARCH.split("kernel_exception_dispatch:", 1)[1].split(
            "kernel_exception_dispatch_end:", 1
        )[0]
        for token in (
            "PAGING_SMP_VECTOR_TLB", "paging_smp_ipi_smoke_armed",
            "paging_smp_current_apic_id", "paging_smp_find_cpu",
            "paging_smp_handle_tlb_ipi", "call apic_tlb_ipi_eoi",
            "PAGING_SMP_STATUS_NOT_FOUND",
        ):
            self.assertIn(token, dispatch)
        self.assertNotIn("wrmsr", dispatch)
        self.assertLess(dispatch.index("paging_smp_handle_tlb_ipi"),
                        dispatch.index(".exception_tlb_ipi_eoi:"))
        eoi = APIC.split("apic_tlb_ipi_eoi:", 1)[1].split(
            "; paging_smp send_ipi callback:", 1
        )[0]
        self.assertIn("APIC_MSR_X2APIC_EOI", eoi)
        self.assertIn("wrmsr", eoi)
        self.assertIn("APIC_XAPIC_EOI_OFFSET", eoi)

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

    def test_timer_stub_preserves_callback_state_and_aligns_call_stack(self):
        stub = ARCH.split("isr_timer_irq_common:", 1)[1].split(
            "; Common stack at entry to kernel_exception_dispatch", 1
        )[0]
        ordered = (
            "push r8",
            "push r12",
            "mov rdi, rsp",
            "mov r12, rsp",
            "and rsp, -16",
            "call kernel_timer_irq_dispatch",
            "mov rsp, r12",
            "pop r12",
            "pop r8",
            "iretq",
        )
        positions = [stub.index(token) for token in ordered]
        self.assertEqual(positions, sorted(positions))
        saved_registers = (
            "rax", "rbx", "rcx", "rdx", "rbp", "rsi", "rdi",
            "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
        )
        pushes = [stub.index(f"push {register}") for register in saved_registers]
        pops = [stub.index(f"pop {register}") for register in reversed(saved_registers)]
        self.assertEqual(pushes, sorted(pushes))
        self.assertEqual(pops, sorted(pops))
        self.assertLess(stub.index("push r15"), stub.index("mov rdi, rsp"))
        self.assertLess(stub.index("pop r15"), stub.index("add rsp, 16"))
        self.assertIn("cld", stub)
        self.assertIn("add rsp, 16", stub)

    def test_dispatch_uses_shared_frame_abi_and_rejects_invalid_vectors(self):
        dispatch = ARCH.split("kernel_timer_irq_dispatch:", 1)[1].split(
            "; RDI = IDT entry address", 1
        )[0]
        self.assertIn("cmp qword [rbx + IRQ_FRAME_VECTOR_OFFSET], 32", dispatch)
        self.assertIn('include "include/irq_dispatch.inc"', ARCH)
        self.assertIn("IRQ_FRAME_VECTOR_OFFSET       IRQ_FRAME.vector", IRQ_ABI)
        self.assertIn("IRQ_FRAME_size != 176", IRQ_ABI)
        self.assertIn("IRQ_FRAME_RSP_OFFSET          IRQ_FRAME.rsp", IRQ_ABI)
        self.assertIn("IRQ_FRAME_SS_OFFSET           IRQ_FRAME.ss", IRQ_ABI)
        self.assertIn("IRQ_FRAME_IST_RSP_OFFSET      IRQ_FRAME_RSP_OFFSET", IRQ_ABI)
        self.assertIn("IRQ_FRAME_IST_SS_OFFSET       IRQ_FRAME_SS_OFFSET", IRQ_ABI)
        self.assertIn("kernel_irq_smoke_frame_error", ENTRY)
        self.assertIn("smoke_frame_bad_error", ENTRY)
        self.assertIn(".apic_timer_interrupt:", ENTRY)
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
        self.assertLess(dispatch.index("push rbx"), dispatch.index("mov rbx, rdi"))
        self.assertLess(
            dispatch.index("cmp qword [rbx + IRQ_FRAME_VECTOR_OFFSET], 32"),
            dispatch.index("mov rax, [rel timer_irq_handler_slot]"),
        )
        self.assertLess(
            dispatch.index("test rax, rax"),
            dispatch.index("mov rdi, rbx"),
        )
        self.assertLess(dispatch.index("mov rdi, rbx"), dispatch.index("call rax"))
        self.assertLess(dispatch.index("call rax"), dispatch.index("pop rbx"))
        self.assertNotIn("sti", dispatch)
        self.assertNotIn("wrmsr", dispatch)
        self.assertNotIn("0x0B0", dispatch)
        self.assertEqual(dispatch.count("call rax"), 1)
        self.assertEqual(_count_instruction(dispatch, "ret"), 1)
        self.assertLess(dispatch.index("push rbx"), dispatch.index("call rax"))
        self.assertLess(
            _instruction_index(dispatch, "pop rbx"), _instruction_index(dispatch, "ret")
        )
        # The stub aligns RSP before calling this dispatcher. Saving RBX
        # makes RSP call-aligned for the registered callback under SysV ABI.
        self.assertEqual(dispatch.count("push rbx"), 1)
        self.assertEqual(dispatch.count("pop rbx"), 2)
        fatal = dispatch.split(".timer_dispatch_fatal:", 1)[1]
        self.assertIn("mov rdi, rbx", fatal)
        self.assertIn("pop rbx", fatal)
        self.assertLess(fatal.index("pop rbx"), fatal.index("jmp kernel_exception_dispatch"))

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
        self.assertIn("call arch_register_timer_irq_handler", idle)
        self.assertIn("sti", idle)
        self.assertIn("APIC timer ticks counted on serial for 1 s", ENTRY)

    def test_handler_separates_software_smoke_from_hardware_timer_and_sends_eoi(self):
        handler = ENTRY.split("kernel_irq_smoke_handler:", 1)[1].split(
            "section .rdata", 1
        )[0]
        self.assertIn("cmp qword [rdi + IRQ_FRAME_VECTOR_OFFSET], 32", handler)
        self.assertIn("cmp qword [rdi + IRQ_FRAME_ERROR_OFFSET], 0", handler)
        self.assertIn("test qword [rdi + IRQ_FRAME_RFLAGS_OFFSET], 0x200", handler)
        self.assertIn("inc qword [rel kernel_irq_smoke_count]", handler)
        self.assertIn("inc qword [rel kernel_apic_timer_ticks]", handler)
        self.assertIn("mov ecx, 0x80B", handler)
        self.assertIn("wrmsr", handler)
        self.assertIn("mov dword [rax + 0x0B0], 0", handler)

    def test_startup_programs_both_apic_timer_modes_and_waits_one_second(self):
        idle = ENTRY.split("kernel_idle:", 1)[1]
        for token in (
            "mov dword [rbx + 0x080], 0",
            "mov dword [rbx + 0x0F0], 0x1FF",
            "mov ecx, 0x808",
            "mov dword [rbx + 0x320], 0x10020",
            "mov dword [rbx + 0x3E0], 0x3",
            "mov dword [rbx + 0x380], 100000",
            "mov dword [rbx + 0x320], 0x20020",
            "mov ecx, 0x80F",
            "mov ecx, 0x832",
            "mov ecx, 0x83E",
            "mov ecx, 0x838",
            "mov ecx, 100",
            "mov ax, 11932",
            "test al, 0x20",
            "sti",
            "cli",
            "kernel_apic_timer_ticks",
        ):
            self.assertIn(token, idle)
        self.assertIn("serial_apic_timer_ready", idle)
        self.assertIn("cmp dword [rel lapic_mapping_status], 1", idle)
        self.assertLess(idle.index("call paging_root_set_activate_kernel_root"), idle.index("mov dword [rbx + 0x080], 0"))
        self.assertLess(idle.index("out 0x21, al"), idle.index("sti"))
        self.assertLess(idle.index("sti"), idle.index("cli"))
        self.assertLess(idle.index("cli"), idle.index("serial_apic_timer_ready"))

        # Arm the periodic source while masked, clear accounting before IF
        # opens, and only then begin the PIT-referenced measurement window.
        self.assertLess(idle.index("mov dword [rbx + 0x320], 0x10020"), idle.index("mov dword [rbx + 0x320], 0x20020"))
        self.assertLess(idle.index("mov dword [rbx + 0x320], 0x20020"), idle.index("mov qword [rel kernel_apic_timer_ticks], 0"))
        self.assertLess(idle.index("mov ecx, 0x832\n    mov eax, 0x10020"), idle.index("mov ecx, 0x832\n    mov eax, 0x20020"))
        self.assertLess(idle.index("mov ecx, 0x832\n    mov eax, 0x20020"), idle.index("mov qword [rel kernel_apic_timer_ticks], 0"))
        self.assertLess(idle.index("mov qword [rel kernel_apic_timer_ticks], 0"), idle.index("sti"))
        self.assertLess(idle.index("mov ecx, 100"), idle.index(".apic_timer_second_loop:"))
        self.assertLess(idle.index(".apic_timer_pit_complete:"), idle.index("loop .apic_timer_second_loop"))
        self.assertLess(
            idle.index("loop .apic_timer_second_loop"),
            idle.index(".apic_timer_measurement_complete:"),
        )

    def test_pit_reference_uses_100_ten_millisecond_channel_two_intervals(self):
        idle = ENTRY.split("kernel_idle:", 1)[1]
        interval = idle.split(".apic_timer_second_loop:", 1)[1].split(
            ".apic_timer_pit_wait:", 1
        )[0]
        wait = idle.split(".apic_timer_pit_wait:", 1)[1].split(
            ".apic_timer_pit_complete:", 1
        )[0]

        self.assertIn("mov ecx, 100", idle)
        self.assertIn("and al, 0xFC", interval)
        gate_reset = interval.index("and al, 0xFC")
        mode_program = interval.index("mov al, 0xB0")
        reload_program = interval.index("mov ax, 11932")
        gate_enable = interval.index("or al, 0x01")
        self.assertLess(gate_reset, mode_program)
        self.assertLess(mode_program, reload_program)
        self.assertLess(reload_program, gate_enable)
        self.assertIn("mov dx, 0x43\n    mov al, 0xB0\n    out dx, al", interval)
        self.assertIn("mov dx, 0x42\n    mov ax, 11932", interval)
        self.assertIn("out dx, al\n    mov al, ah\n    out dx, al", interval)
        self.assertIn("mov dx, 0x61\n    in al, dx\n    or al, 0x01\n    out dx, al", interval)
        self.assertIn("test al, 0x20", wait)
        self.assertEqual(interval.count("out dx, al"), 5)
        self.assertEqual(interval.count("in al, dx"), 2)
        self.assertIn("loop .apic_timer_second_loop", idle)
        self.assertLess(
            idle.index("mov ecx, 100"),
            idle.index(".apic_timer_second_loop:"),
        )
        self.assertLess(
            idle.index("out dx, al", idle.index("mov ax, 11932")),
            idle.index(".apic_timer_pit_wait:"),
        )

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
        self.assertIn("kernel_scheduler_enabled", ENTRY)
        idle_loop = idle.split(".idle_loop:", 1)[1]
        self.assertIn("sti", idle_loop)
        self.assertIn("hlt", idle_loop)

    def test_timer_callback_only_counts_eois_then_schedules(self):
        handler = ENTRY.split("kernel_irq_smoke_handler:", 1)[1].split(
            ".smoke_frame_bad_vector:", 1
        )[0]
        software = handler.split(".apic_timer_interrupt:", 1)[0]
        hardware = handler.split(".apic_timer_interrupt:", 1)[1]
        self.assertIn("test qword [rdi + IRQ_FRAME_RFLAGS_OFFSET], 0x200", software)
        self.assertIn("jnz .apic_timer_interrupt", software)
        self.assertIn("inc qword [rel kernel_irq_smoke_count]", software)
        self.assertNotIn("kernel_apic_timer_ticks", software)
        self.assertNotIn("wrmsr", software)
        self.assertNotIn("0x0B0", software)

        self.assertIn("inc qword [rel kernel_apic_timer_ticks]", hardware)
        x2apic = hardware.split(".apic_timer_eoi_xapic:", 1)[0]
        xapic = hardware.split(".apic_timer_eoi_xapic:", 1)[1]
        xapic_eoi = xapic.split(".apic_timer_schedule:", 1)[0]
        schedule = xapic.split(".apic_timer_schedule:", 1)[1]
        bsp_schedule = schedule.split(".apic_timer_ap_interrupt:", 1)[0]
        ap_schedule = schedule.split(".apic_timer_ap_interrupt:", 1)[1].split(
            ".smoke_frame_bad_vector:", 1
        )[0]
        self.assertIn("cmp dword [rel apic_info_record + APIC_INFO.mode], APIC_MODE_X2APIC", x2apic)
        self.assertIn("mov ecx, 0x80B", x2apic)
        self.assertIn("wrmsr", x2apic)
        self.assertIn("jmp .apic_timer_schedule", x2apic)
        self.assertIn("mov rax, [rel apic_info_record + APIC_INFO.local_apic_base]", xapic_eoi)
        self.assertIn("mov dword [rax + 0x0B0], 0", xapic_eoi)
        self.assertEqual(_count_instruction(x2apic, "ret"), 0)
        self.assertEqual(_count_instruction(xapic_eoi, "ret"), 0)
        self.assertIn("call kernel_scheduler_tick", schedule)
        self.assertLess(schedule.index("sub rsp, 8"), schedule.index("call kernel_scheduler_tick"))
        self.assertLess(schedule.index("call kernel_scheduler_tick"), schedule.index("add rsp, 8"))
        self.assertEqual(_count_instruction(bsp_schedule, "ret"), 1)
        self.assertEqual(_count_instruction(ap_schedule, "ret"), 1)
        self.assertIn("call kernel_scheduler_ap_timer_tick", ap_schedule)
        self.assertLess(
            _instruction_index(x2apic, "inc qword [rel kernel_apic_timer_ticks]"),
            _instruction_index(x2apic, "wrmsr"),
        )
        self.assertLess(
            _instruction_index(x2apic, "wrmsr"),
            _instruction_index(x2apic, "jmp .apic_timer_schedule"),
        )
        self.assertLess(
            _instruction_index(hardware, "inc qword [rel kernel_apic_timer_ticks]"),
            _instruction_index(hardware, "mov dword [rax + 0x0B0], 0"),
        )
        self.assertLess(
            _instruction_index(xapic, "mov dword [rax + 0x0B0], 0"),
            _instruction_index(xapic, "call kernel_scheduler_tick"),
        )

    def test_timer_isr_restores_the_selected_thread_frame_after_dispatch(self):
        stub = ARCH.split("isr_timer_irq_common:", 1)[1].split(
            "; Common stack at entry", 1
        )[0]
        self.assertIn("extern kernel_scheduler_switch_frame", ARCH)
        ordered = (
            "call kernel_timer_irq_dispatch",
            "mov rsp, r12",
            "mov rax, [rel kernel_scheduler_switch_frame]",
            "test rax, rax",
            "mov rsp, rax",
            "pop r15",
        )
        positions = [_instruction_index(stub, instruction) for instruction in ordered]
        self.assertEqual(positions, sorted(positions))

    def test_ap_scheduler_context_is_initialized_offline_before_arrival(self):
        local = SCHEDULER.split("kernel_scheduler_ap_init:", 1)[1].split(
            "kernel_scheduler_ap_idle:", 1
        )[0]
        for token in (
            "pushfq",
            "test rax, 0x200",
            "AP_TRAMPOLINE_CPU_LOCAL_CACHE_READY",
            "AP_TRAMPOLINE_CPU_LOCAL_DESCRIPTOR_READY",
            "AP_TRAMPOLINE_CPU_LOCAL_SCHEDULER_EMPTY",
            "AP_TRAMPOLINE_CPU_LOCAL_SCHEDULER_BUSY",
            "AP_TRAMPOLINE_CPU_LOCAL_SCHEDULER_FLAG_OFFLINE",
            "kernel_scheduler_ap_idle",
            "scheduler_idle_stack_top",
            "scheduler_tick_count",
            "AP_TRAMPOLINE_CPU_LOCAL_SCHEDULER_READY",
        ):
            self.assertIn(token, local)
        self.assertLess(local.index("AP_TRAMPOLINE_CPU_LOCAL_SCHEDULER_BUSY"),
                        local.index("AP_TRAMPOLINE_CPU_LOCAL_SCHEDULER_READY"))
        entry = ENTRY[ENTRY.index("ap_entry:"):ENTRY.index("ap_entry_end:")]
        self.assertLess(entry.index("call ap_trampoline_validate_local_cache"),
                        entry.index("call kernel_scheduler_ap_init"))
        self.assertLess(entry.index("call kernel_scheduler_ap_init"),
                        entry.index("AP_TRAMPOLINE_CPU_LOCAL_STATE_ARRIVED"))
        self.assertIn("AP_TRAMPOLINE_CPU_LOCAL_SCHEDULER_FAILED", ENTRY)
        self.assertIn("AP_TRAMPOLINE_CPU_LOCAL_SCHEDULER_FLAG_OFFLINE", ENTRY)
        self.assertIn("AP_TRAMPOLINE_STACK_SLICE_SIZE", local)
        self.assertIn("IRQ_FRAME_size", local)
        self.assertIn("IRQ_FRAME_RIP_OFFSET", local)
        self.assertIn("IRQ_FRAME_RSP_OFFSET", local)
        self.assertIn("IRQ_FRAME_RDI_OFFSET", local)
        self.assertIn("scheduler_current_thread], rdi", local)
        self.assertIn("AP_TRAMPOLINE_CPU_LOCAL_SCHEDULER_RUNNING", SCHEDULER)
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
        idle = SCHEDULER.split("kernel_scheduler_ap_idle:", 1)[1].split(
            "; Synthetic IRQ frames", 1
        )[0]
        self.assertIn("AP_TRAMPOLINE_CPU_LOCAL_SCHEDULER_READY", idle)
        self.assertIn("AP_TRAMPOLINE_CPU_LOCAL_SCHEDULER_RUNNING", idle)
        self.assertLess(idle.index("call apic_enable_local"),
                        idle.index("AP_TRAMPOLINE_CPU_LOCAL_SCHEDULER_RUNNING"))
        self.assertLess(idle.index("AP_TRAMPOLINE_CPU_LOCAL_SCHEDULER_RUNNING"),
                        idle.index("call paging_smp_cpu_online"))
        self.assertIn("AP_TRAMPOLINE_CPU_LOCAL_SCHEDULER_FLAG_ADMIT_REQUEST", idle)
        self.assertIn("AP_TRAMPOLINE_CPU_LOCAL_SCHEDULER_FLAG_ONLINE", idle)
        self.assertIn("AP_TRAMPOLINE_CPU_LOCAL_SCHEDULER_FLAG_INTERRUPTS_ENABLED", idle)
        normal = idle.split(".ap_scheduler_admission_failed:", 1)[0]
        self.assertIn("\n    sti\n", normal)
        self.assertNotIn("cli", normal)
        self.assertLess(normal.index("call paging_smp_cpu_online"),
                        normal.index("\n    sti\n"))

    def test_scheduler_builds_two_private_thread_frames_and_stacks(self):
        for token in (
            "sub rdi, IRQ_FRAME_size",
            "IRQ_FRAME_RIP_OFFSET",
            "IRQ_FRAME_CS_OFFSET",
            "IRQ_FRAME_RFLAGS_OFFSET",
            "IRQ_FRAME_RSP_OFFSET",
            "IRQ_FRAME_SS_OFFSET",
            "mov qword [rdi + IRQ_FRAME_RFLAGS_OFFSET], 0x2",
            "mov [rdi + IRQ_FRAME_RSP_OFFSET], rax",
            "mov qword [rdi + IRQ_FRAME_SS_OFFSET], BSP_KERNEL_DS_SELECTOR",
            "kernel_thread_a_stack_bottom:",
            "kernel_thread_b_stack_bottom:",
            "lea rsp, [rel kernel_thread_a_stack_top]",
            "lea rsp, [rel kernel_thread_b_stack_top]",
            "mov [rel kernel_scheduler_switch_frame], rax",
        ):
            self.assertIn(token, SCHEDULER)
        self.assertIn("call kernel_scheduler_init", ENTRY)
        self.assertIn("call kernel_scheduler_tick", ENTRY)
        self.assertIn("kernel_scheduler_enabled", ENTRY)

    def test_instruction_helpers_ignore_comments(self):
        source = "    ; returning through IRETQ\n    wrmsr\n    ret ; done\n"
        self.assertEqual(source.count("ret"), 2)
        self.assertEqual(_count_instruction(source, "ret"), 1)
        self.assertLess(
            _instruction_index(source, "wrmsr"), _instruction_index(source, "ret")
        )

    def test_pit_reference_poll_is_bounded_and_fails_closed(self):
        idle = ENTRY.split("kernel_idle:", 1)[1]
        wait = idle.split(".apic_timer_pit_wait:", 1)[1].split(
            ".apic_timer_pit_complete:", 1
        )[0]
        for token in (
            "mov r8d, 0x01000000",
            ".apic_timer_pit_poll:",
            "in al, dx",
            "test al, 0x20",
            "dec r8d",
            "jnz .apic_timer_pit_poll",
            "jmp .apic_timer_failed",
        ):
            self.assertIn(token, wait)
        self.assertNotIn("jz .apic_timer_pit_wait", wait)
        self.assertLess(wait.index("mov r8d, 0x01000000"), wait.index(".apic_timer_pit_poll:"))
        self.assertLess(wait.index("dec r8d"), wait.index("jmp .apic_timer_failed"))
        # The normalized IRQ stub must preserve the timeout register while
        # hardware timer deliveries interrupt the PIT polling loop.
        stub = ARCH.split("isr_timer_irq32:", 1)[1].split("isr_common_end:", 1)[0]
        self.assertIn("push r8", stub)
        self.assertIn("pop r8", stub)
        self.assertLess(stub.index("push r8"), stub.index("pop r8"))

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
        dispatch = ARCH.split("kernel_exception_dispatch:", 1)[1].split(
            "kernel_exception_dispatch_end:", 1
        )[0]
        breakpoint = dispatch.split(".exception_check_test_nmi:", 1)[0]
        self.assertIn("cmp qword [rdi + IRQ_FRAME_VECTOR_OFFSET], 3", breakpoint)
        self.assertIn("inc qword [rel kernel_breakpoint_count]", breakpoint)
        self.assertIn("ret", breakpoint)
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
