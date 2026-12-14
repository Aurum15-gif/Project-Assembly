#!/usr/bin/env python3
"""Source-contract tests for loading the AP SIPI image into reserved low memory.

These tests do not execute UEFI firmware or NASM machine code.
"""
from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BOOT = (ROOT / "boot/uefi/bootloader.asm").read_text(encoding="utf-8")
BOOTINFO = (ROOT / "boot/uefi/bootinfo.inc").read_text(encoding="utf-8")
KERNEL = (ROOT / "kernel/entry.asm").read_text(encoding="utf-8")
MEMORY_INFO = (ROOT / "include/memory_info.inc").read_text(encoding="utf-8")
MEMORY_MAP = (ROOT / "kernel/firmware/memory_map.asm").read_text(encoding="utf-8")
BUILD = (ROOT / "build.sh").read_text(encoding="utf-8")
TRAMPOLINE = (ROOT / "boot/ap_trampoline.asm").read_text(encoding="utf-8")


class BootloaderApTrampolineTests(unittest.TestCase):
    def test_bootinfo_v2_carries_low_trampoline_interval(self) -> None:
        self.assertRegex(BOOTINFO, r"(?m)^%define BOOTINFO_VERSION\s+2$")
        self.assertRegex(BOOTINFO, r"(?m)^%define BOOTINFO_SIZE\s+176$")
        self.assertRegex(BOOTINFO, r"(?m)^%define BI_AP_TRAMPOLINE_BASE\s+160\b")
        self.assertRegex(BOOTINFO, r"(?m)^%define BI_AP_TRAMPOLINE_SIZE\s+168\b")
        self.assertIn("BOOTINFO_FLAG_AP_TRAMPOLINE", BOOTINFO)

    def test_bootloader_opens_packaged_image_after_kernel_header_validation(self) -> None:
        header = BOOT.index("cmp rdx, KERNEL_MAX_BYTES")
        opened = BOOT.index("lea r8, [rel ap_trampoline_path]")
        gop = BOOT.index("EFI_BOOT_SERVICES.LocateProtocol")
        self.assertLess(header, opened)
        self.assertLess(opened, gop)
        self.assertIn("'A', 'P', 'T', 'R', 'A', 'M', 'P', '.', 'B', 'I', 'N'", BOOT)

    def test_allocation_is_one_loader_data_page_below_one_mib(self) -> None:
        section = BOOT.split("; AllocateMaxAddress returns", 1)[1].split("; Accumulate short successful reads", 1)[0]
        for token in (
            "EFI_ALLOCATE_MAX_ADDRESS", "EFI_LOADER_DATA", "mov r8d, 1",
            "0xFFFFF", "AP_TRAMPOLINE_PAGE_MIN", "AP_TRAMPOLINE_PAGE_MAX",
            "test rax, 0xFFF", ".fail_ap_trampoline_memory",
        ):
            self.assertIn(token, section)

    def test_exact_read_accumulates_short_chunks_and_rejects_truncation(self) -> None:
        section = BOOT.split(".read_ap_trampoline_chunk:", 1)[1].split(".ap_trampoline_read_complete:", 1)[0]
        for token in (
            "AP_TRAMPOLINE_IMAGE_SIZE", "g_ap_trampoline_read_size",
            "g_ap_trampoline_read_request", "g_ap_trampoline_read_chunk",
            "EFI_FILE_PROTOCOL.Read", "cmp rax, [rel g_ap_trampoline_read_request]",
            "ja .fail_ap_trampoline_read", "jz .fail_ap_trampoline_read",
            "add [rel g_ap_trampoline_read_size], rax",
        ):
            self.assertIn(token, section)

    def test_extra_byte_probe_rejects_oversized_file_without_overwriting_page(self) -> None:
        section = BOOT.split(".ap_trampoline_read_complete:", 1)[1].split("; Validate the immutable image header", 1)[0]
        self.assertIn("mov qword [rel g_ap_trampoline_read_request], 1", section)
        self.assertIn("mov qword [rel g_ap_trampoline_read_chunk], 1", section)
        self.assertIn("lea r8, [rel g_ap_trampoline_probe]", section)
        self.assertIn("cmp qword [rel g_ap_trampoline_read_chunk], 0", section)
        self.assertIn("jne .fail_ap_trampoline_read", section)

    def test_fixed_header_and_empty_mailbox_are_checked(self) -> None:
        section = BOOT.split("; Validate the immutable image header", 1)[1].split("; No application processor", 1)[0]
        for token in (
            "AP_TRAMPOLINE_IMAGE_HEADER.magic", "AP_TRAMPOLINE_IMAGE_HEADER.version",
            "AP_TRAMPOLINE_IMAGE_HEADER.header_size", "AP_TRAMPOLINE_IMAGE_HEADER.image_size",
            "AP_TRAMPOLINE_IMAGE_HEADER.mailbox_offset", "AP_TRAMPOLINE_IMAGE_HEADER.mailbox_size",
            "AP_TRAMPOLINE_IMAGE_HEADER.entry_offset", "AP_TRAMPOLINE_IMAGE_HEADER.flags",
            "AP_TRAMPOLINE_IMAGE_HEADER.reserved", "AP_TRAMPOLINE_MAILBOX.state",
            "AP_TRAMPOLINE_STATE_EMPTY", "AP_TRAMPOLINE_MAILBOX.error",
            "AP_TRAMPOLINE_MAILBOX.apic_id", "AP_TRAMPOLINE_MAILBOX.mode",
            "AP_TRAMPOLINE_MAILBOX.cr3_low", "AP_TRAMPOLINE_MAILBOX.virtual_address_bits",
            "AP_TRAMPOLINE_MAILBOX.flags", "AP_TRAMPOLINE_FLAG_NXE",
            "AP_TRAMPOLINE_MAILBOX.reserved", "AP_TRAMPOLINE_MAILBOX.stack_top",
            "AP_TRAMPOLINE_MAILBOX.entry", "AP_TRAMPOLINE_MAILBOX.cpu_local",
            "AP_TRAMPOLINE_MAILBOX.launch_generation", "AP_TRAMPOLINE_MAILBOX.root_generation",
            "AP_TRAMPOLINE_MAILBOX.local_apic_base", ".fail_ap_trampoline_read",
        ):
            self.assertIn(token, section)

    def test_ap_transition_enables_normal_cache_mode_before_kernel_entry(self) -> None:
        transition = TRAMPOLINE.split("mov ecx, 0xC0000080", 1)[1].split(".fail_apic_state32:", 1)[0]
        self.assertIn("wbinvd", transition)
        self.assertIn("and eax, ~((1 << 30) | (1 << 29))", transition)
        self.assertIn("or eax, (1 << 31) | 1", transition)
        self.assertLess(transition.index("wbinvd"), transition.index("mov cr0, eax"))
        self.assertLess(transition.index("and eax, ~((1 << 30) | (1 << 29))"),
                        transition.index("mov cr0, eax"))

    def test_trampoline_handle_is_closed_before_exit_boot_services(self) -> None:
        close = BOOT.index("mov rcx, [rel g_ap_trampoline_file]")
        exit_map = BOOT.index(".get_map_and_exit:")
        self.assertLess(close, exit_map)
        self.assertIn("mov qword [rel g_ap_trampoline_file], 0", BOOT[close:exit_map])

    def test_bootinfo_publishes_trampoline_metadata_and_kernel_checks_it(self) -> None:
        self.assertIn("mov [rdi + BI_AP_TRAMPOLINE_BASE], rax", BOOT)
        self.assertIn("mov qword [rdi + BI_AP_TRAMPOLINE_SIZE], AP_TRAMPOLINE_IMAGE_SIZE", BOOT)
        self.assertIn("or qword [rdi + BI_FLAGS], BOOTINFO_FLAG_AP_TRAMPOLINE", BOOT)
        for token in (
            "BOOTINFO_FLAG_AP_TRAMPOLINE", "BI_AP_TRAMPOLINE_BASE",
            "BI_AP_TRAMPOLINE_SIZE", "cmp rax, 0x1000", "cmp rax, 0xFF000",
            "cmp rax, 0x100000",
        ):
            self.assertIn(token, KERNEL)

    def test_low_page_is_an_explicit_memory_reservation(self) -> None:
        self.assertRegex(MEMORY_INFO, r"(?m)^%define MEMORY_MAP_MAX_RESERVATIONS\s+5$")
        self.assertIn("MEMORY_RESERVATION_AP_TRAMPOLINE", MEMORY_INFO)
        self.assertIn("ADD_MEMORY_RESERVATION MEMORY_RESERVATION_AP_TRAMPOLINE", MEMORY_MAP)

    def test_loader_does_not_send_sipi_or_write_apic_registers(self) -> None:
        code = "\n".join(line.split(";", 1)[0].lower() for line in BOOT.splitlines())
        for forbidden in ("wrmsr", "out dx", "out 0x", "mov dword [0xfee00000", "send_init", "send_sipi"):
            self.assertNotIn(forbidden, code)
        self.assertIn("not prepared or started here", BOOT.lower())

    def test_build_resolves_shared_ap_trampoline_abi_include(self) -> None:
        self.assertIn('-I "$ROOT/"', BUILD.split('bootloader.asm', 1)[0])
        self.assertIn('%include "include/ap_trampoline.inc"', BOOT)
        self.assertIn('"$BUILD/obj/ap-trampoline.bin" "$ESP/EFI/PROJECT/APTRAMP.BIN"', BUILD)


if __name__ == "__main__":
    unittest.main(verbosity=2)
