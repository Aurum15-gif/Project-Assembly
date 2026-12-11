#!/usr/bin/env python3
"""Source-level regression tests for bounded UEFI kernel-file reads."""
from __future__ import annotations

import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / "boot" / "uefi" / "bootloader.asm").read_text(encoding="utf-8")


class BootloaderFileReadTests(unittest.TestCase):
    def setUp(self) -> None:
        self.read_path = SOURCE.split(".read_kernel_chunk:", 1)[1].split(".kernel_read_complete:", 1)[0]

    def test_read_loop_tracks_total_and_remaining_capacity(self) -> None:
        self.assertIn("mov rax, KERNEL_MAX_BYTES", self.read_path)
        self.assertIn("sub rax, [rel g_kernel_read_size]", self.read_path)
        self.assertIn("add [rel g_kernel_read_size], rax", self.read_path)
        self.assertIn("jmp .read_kernel_chunk", self.read_path)

    def test_each_chunk_targets_the_next_unfilled_address(self) -> None:
        self.assertIn("mov r8, [rel g_kernel_base]", self.read_path)
        self.assertIn("add r8, [rel g_kernel_read_size]", self.read_path)

    def test_short_reads_are_accumulated_until_zero_byte_eof(self) -> None:
        self.assertIn("mov rax, [rel g_kernel_read_chunk]", self.read_path)
        self.assertIn("jz .kernel_read_complete", self.read_path)

    def test_firmware_cannot_report_more_bytes_than_requested(self) -> None:
        self.assertIn("cmp rax, [rel g_kernel_read_request]", self.read_path)
        self.assertIn("ja .fail_kernel_read", self.read_path)

    def test_capacity_exhaustion_is_rejected(self) -> None:
        self.assertIn("test rax, rax", self.read_path)
        self.assertIn("jz .fail_kernel_too_large", self.read_path)

    def test_empty_file_is_rejected_after_eof(self) -> None:
        completion = SOURCE.split(".kernel_read_complete:", 1)[1].split("; Validate the kernel image header", 1)[0]
        self.assertIn("cmp qword [rel g_kernel_read_size], 0", completion)
        self.assertIn("je .fail_kernel_empty", completion)


if __name__ == "__main__":
    unittest.main(verbosity=2)
