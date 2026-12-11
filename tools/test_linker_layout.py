#!/usr/bin/env python3
"""Regression tests for the flat-kernel linker-layout contract audit."""
from __future__ import annotations

import shutil
import tempfile
import unittest
from pathlib import Path

from check_linker_layout import ROOT, audit


class LinkerLayoutAuditTests(unittest.TestCase):
    def _fixture(self, temporary: str) -> Path:
        root = Path(temporary)
        for relative in ("kernel/linker.ld", "kernel/entry.asm", "boot/uefi/bootloader.asm", "build.sh"):
            target = root / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / relative, target)
        return root

    def test_repository_linker_contract_passes(self) -> None:
        self.assertEqual(audit(ROOT), [])

    def test_missing_header_retention_is_detected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = self._fixture(temporary)
            path = root / "kernel/linker.ld"
            path.write_text(path.read_text().replace("KEEP(*(.kernel_header))", "*(.kernel_header)"))
            self.assertTrue(any("retained image header" in error for error in audit(root)))

    def test_unaligned_text_section_is_detected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = self._fixture(temporary)
            path = root / "kernel/linker.ld"
            path.write_text(path.read_text().replace(".text ALIGN(4096)", ".text ALIGN(16)"))
            self.assertTrue(any("page-aligned executable text" in error for error in audit(root)))

    def test_wrong_kernel_entry_field_is_detected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = self._fixture(temporary)
            path = root / "kernel/entry.asm"
            path.write_text(path.read_text().replace("dq kernel_entry", "dq kernel_start"))
            self.assertTrue(any("dq kernel_entry" in error for error in audit(root)))

    def test_invalid_loader_entry_transfer_is_detected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = self._fixture(temporary)
            path = root / "boot/uefi/bootloader.asm"
            path.write_text(path.read_text().replace("jmp rax", "call rax", 1))
            self.assertTrue(any("transfer to allocated image base" in error for error in audit(root)))

    def test_non_flat_link_command_is_detected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = self._fixture(temporary)
            path = root / "build.sh"
            path.write_text(path.read_text().replace("--oformat=binary", "--oformat=elf"))
            self.assertTrue(any("flat binary output mode" in error for error in audit(root)))


if __name__ == "__main__":
    unittest.main(verbosity=2)
