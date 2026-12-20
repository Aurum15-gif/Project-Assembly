#!/usr/bin/env python3
"""Source-contract audit for the immediate BSP address-space transition footprint.

This deliberately does not authorize or execute a CR3 switch. It verifies that
known live transition resources are represented by the inactive boot-map plan
and that startup remains on the inherited firmware root.
"""
from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ENTRY = (ROOT / "kernel" / "entry.asm").read_text(encoding="utf-8")
LINKER = (ROOT / "kernel" / "linker.ld").read_text(encoding="utf-8")
BOOT_MAP = (ROOT / "kernel" / "mm" / "boot_map.asm").read_text(encoding="utf-8")
DESCRIPTORS = (ROOT / "kernel" / "arch" / "x86_64" / "descriptors.asm").read_text(encoding="utf-8")
SERIAL = (ROOT / "kernel" / "rust" / "src" / "serial.rs").read_text(encoding="utf-8")
BOOT_MAP_RUST = (ROOT / "kernel" / "rust" / "src" / "boot_map.rs").read_text(encoding="utf-8")
ACTIVATION_DOC = (ROOT / "docs" / "ADDRESS_SPACE_ACTIVATION.md").read_text(encoding="utf-8")
TRANSITION_DOC = (ROOT / "docs" / "ADDRESS_SPACE_TRANSITION_AUDIT.md").read_text(encoding="utf-8")


def code_only(source: str) -> str:
    return "\n".join(line.split(";", 1)[0] for line in source.splitlines()).lower()


class AddressSpaceTransitionContinuityTests(unittest.TestCase):
    def test_kernel_text_rodata_data_and_bss_have_separate_page_aligned_sections(self) -> None:
        for symbol in (
            "__kernel_header_start", "__kernel_text_start", "__kernel_rodata_start",
            "__kernel_data_start", "__bss_start", "__bss_end", "__kernel_memory_end",
        ):
            self.assertIn(symbol, LINKER)
        self.assertIn("__kernel_memory_end = __bss_end", LINKER)
        for section in (".kernel_header", ".text", ".rodata", ".data", ".bss"):
            self.assertRegex(LINKER, rf"(?m)^\s*{re.escape(section)}\s+ALIGN\(4096\)")
        self.assertIn("ASSERT(__bss_start % 4096 == 0", LINKER)

    def test_boot_map_covers_all_kernel_sections_through_live_bss(self) -> None:
        planner = BOOT_MAP_RUST.split('pub unsafe extern "sysv64" fn boot_map_plan_build', 1)[1].split("\n#[cfg(test)]\nmod tests", 1)[0]
        for symbol in (
            "image_start", "kernel_header_start", "kernel_header_end",
            "kernel_text_start", "kernel_text_end", "kernel_rodata_start",
            "kernel_rodata_end", "kernel_data_start", "kernel_memory_end",
        ):
            self.assertIn(symbol, BOOT_MAP_RUST)
        self.assertIn("linker.kernel_header_start", planner)
        self.assertIn("linker.kernel_header_end", planner)
        self.assertIn("linker.kernel_text_start", planner)
        self.assertIn("linker.kernel_text_end", planner)
        self.assertIn("linker.kernel_rodata_start", planner)
        self.assertIn("linker.kernel_rodata_end", planner)
        self.assertIn("linker.kernel_data_start", planner)
        self.assertIn("linker.kernel_memory_end", planner)
        for owner in (
            "BOOT_MAP_OWNER_KERNEL_HEADER", "BOOT_MAP_OWNER_KERNEL_TEXT",
            "BOOT_MAP_OWNER_KERNEL_RODATA", "BOOT_MAP_OWNER_KERNEL_DATA",
        ):
            self.assertIn(owner, planner)
        self.assertEqual(planner.count("boot_map_emit_kernel_section("), 4)

    def test_current_boot_stack_and_descriptor_state_are_inside_mapped_kernel_image(self) -> None:
        self.assertIn("lea rsp, [rel kernel_stack_top]", ENTRY)
        self.assertRegex(ENTRY, r"(?m)^kernel_stack_bottom:")
        self.assertRegex(ENTRY, r"(?m)^kernel_stack_top:")
        for symbol in ("gdt64:", "gdtr:", "idtr:"):
            self.assertIn(symbol, DESCRIPTORS)
        for symbol in ("idt_table:", "tss64:", "privilege_stack_bottom:", "double_fault_stack_bottom:", "nmi_stack_bottom:", "machine_check_stack_bottom:"):
            self.assertIn(symbol, DESCRIPTORS)
        self.assertIn("mov [rel tss64 + TSS_RSP0], rax", DESCRIPTORS)
        self.assertIn("mov [rel tss64 + TSS_IST1], rax", DESCRIPTORS)
        self.assertIn("mov [rel tss64 + TSS_IST2], rax", DESCRIPTORS)
        self.assertIn("mov [rel tss64 + TSS_IST3], rax", DESCRIPTORS)
        self.assertIn("lgdt [rel gdtr]", DESCRIPTORS)
        self.assertIn("ltr ax", DESCRIPTORS)
        self.assertIn("lidt [rel idtr]", DESCRIPTORS)
        self.assertIn("section .data", DESCRIPTORS)
        self.assertIn("section .bss", DESCRIPTORS)

    def test_boot_map_covers_boot_info_raw_memory_map_and_acpi_ram(self) -> None:
        planner = BOOT_MAP_RUST.split('pub unsafe extern "sysv64" fn boot_map_plan_build', 1)[1].split("\n#[cfg(test)]\nmod tests", 1)[0]
        self.assertIn("boot_info_u64(boot_info, 24)", BOOT_MAP_RUST)
        self.assertIn("boot_info_u64(boot_info, 32)", BOOT_MAP_RUST)
        self.assertIn("inputs.raw_memory_map", planner)
        self.assertIn("inputs.raw_memory_map_size", planner)
        self.assertIn("EFI_LOADER_DATA_TYPE", planner)
        self.assertIn("BOOT_MAP_OWNER_LOADER_DATA", planner)
        self.assertIn("boot_map_descriptor_find(", planner)
        self.assertIn("boot_map_require_wb(", planner)
        self.assertIn("boot_map_emit_acpi_ranges(context_address)", planner)
        self.assertIn("EFI_ACPI_RECLAIM_MEMORY_TYPE", BOOT_MAP_RUST)
        self.assertIn("EFI_ACPI_MEMORY_NVS_TYPE", BOOT_MAP_RUST)
        self.assertIn("BOOT_MAP_OWNER_ACPI", BOOT_MAP_RUST)
        self.assertIn("PAGING_MAP_FLAG_NX", BOOT_MAP_RUST)
        self.assertIn("fn acpi_range_emission_maps_only_valid_reclaim_and_nvs_descriptors", BOOT_MAP_RUST)

    def test_framebuffer_is_covered_only_by_explicit_uc_mapping_policy(self) -> None:
        planner = BOOT_MAP_RUST.split('pub unsafe extern "sysv64" fn boot_map_plan_build', 1)[1].split("\n#[cfg(test)]\nmod tests", 1)[0]
        self.assertIn("boot_map_emit_framebuffer(", planner)
        framebuffer = BOOT_MAP_RUST.split('pub unsafe extern "sysv64" fn boot_map_emit_framebuffer', 1)[1]
        framebuffer = framebuffer.split("\n#[no_mangle]", 1)[0]
        self.assertIn("EFI_MEMORY_MAPPED_IO", framebuffer)
        self.assertIn("BOOT_MAP_CACHE_TYPE_UC", framebuffer)
        self.assertIn("PAGING_MAP_FLAG_WRITE | PAGING_MAP_FLAG_NX | PAGING_MAP_FLAG_PWT | PAGING_MAP_FLAG_PCD", framebuffer)
        self.assertIn("BOOT_MAP_OWNER_FRAMEBUFFER", framebuffer)
        self.assertIn("fn framebuffer_emission_enforces_mmio_overlap_pat_and_undocumented_provenance", BOOT_MAP_RUST)

    def test_serial_diagnostics_use_port_io_not_a_missing_memory_mapping(self) -> None:
        self.assertIn("in al, dx", SERIAL.lower())
        self.assertIn("out dx, al", SERIAL.lower())

    def test_inactive_plan_maps_the_sipi_page_rw_executable_but_not_ecam(self) -> None:
        planner = BOOT_MAP_RUST.split('pub unsafe extern "sysv64" fn boot_map_plan_build', 1)[1].split("\n#[cfg(test)]\nmod tests", 1)[0]
        self.assertNotIn("MCFG", planner)
        self.assertNotIn("ECAM", planner)
        self.assertIn("boot_map_emit_ap_trampoline(context_address)", planner)
        ap_page = BOOT_MAP_RUST.split('pub unsafe extern "sysv64" fn boot_map_emit_ap_trampoline', 1)[1]
        ap_page = ap_page.split("\n#[no_mangle]", 1)[0]
        self.assertIn("BOOT_MAP_OWNER_LOADER_DATA", ap_page)
        self.assertIn("PAGING_MAP_FLAG_WRITE", ap_page)
        self.assertNotIn("PAGING_MAP_FLAG_NX", ap_page)
        self.assertIn("fn ap_trampoline_emission_checks_presence_bounds_descriptor_and_cache", BOOT_MAP_RUST)

    def test_startup_has_no_root_switch_or_tlb_mutation_instruction(self) -> None:
        code = code_only(ENTRY)
        for pattern in (r"\bmov\s+cr3\s*,", r"\binvlpg\b", r"\binvpcid\b"):
            with self.subTest(pattern=pattern):
                self.assertIsNone(re.search(pattern, code))
        # Stage 1 APIC timer MSR writes are allowed only after the kernel-root
        # handoff; nothing before it may write an MSR.
        handoff = code.index("call paging_root_set_activate_kernel_root")
        self.assertIsNone(re.search(r"\bwrmsr\b", code[:handoff]))
        self.assertEqual(code.count("call address_space_build_prepare_activation"), 1)
        self.assertNotIn("call paging_space_activate", code)
        self.assertLess(code.index("call address_space_build_seal"),
                        code.index("call address_space_build_prepare_activation"))
        self.assertIn("serial_address_space_activation_ready", ENTRY)
        self.assertIn("ADDRESS_SPACE_ACTIVATION_REPORT_READY", ENTRY)
        self.assertIn("ADDRESS_SPACE_ACTIVATION_CR3_FLUSH_PCID0", ENTRY)
        self.assertIn("candidate root remains inactive", ENTRY.lower())
        self.assertIn("not installed", ENTRY.lower())

    def test_documented_transition_gate_keeps_unproven_runtime_resources_explicit(self) -> None:
        normalized_transition_doc = " ".join(TRANSITION_DOC.lower().split())
        for phrase in ("immediate bsp transition footprint", "not a hardware activation proof", "ECAM", "AP trampoline", "active UEFI root", "CR3"):
            self.assertIn(phrase.lower(), normalized_transition_doc)
        self.assertIn("address_space_transition_audit.md", ACTIVATION_DOC.lower())


if __name__ == "__main__":
    unittest.main(verbosity=2)
