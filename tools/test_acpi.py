#!/usr/bin/env python3
"""Reference-model and source-contract tests for ACPI root selection."""
from __future__ import annotations

import struct
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / "kernel/firmware/acpi.asm").read_text(encoding="utf-8")
MAKEFILE = (ROOT / "Makefile").read_text(encoding="utf-8")
DOC = (ROOT / "docs/ACPI_DISCOVERY.md").read_text(encoding="utf-8")


def make_rsdp(revision: int, rsdt: int, xsdt: int = 0) -> bytes:
    length = 36 if revision >= 2 else 20
    data = bytearray(length)
    data[:8] = b"RSD PTR "
    data[15] = revision
    struct.pack_into("<I", data, 16, rsdt)
    if revision >= 2:
        struct.pack_into("<I", data, 20, length)
        struct.pack_into("<Q", data, 24, xsdt)
        data[32] = (-sum(data)) & 0xFF
    data[8] = (-sum(data[:20])) & 0xFF
    if revision >= 2:
        data[32] = (-sum(data)) & 0xFF
    return bytes(data)


def select_root(rsdp: bytes) -> tuple[int | None, int]:
    """Return (root address, entry width); width is 4 for RSDT, 8 for XSDT."""
    if len(rsdp) < 20 or rsdp[:8] != b"RSD PTR " or sum(rsdp[:20]) & 0xFF:
        return None, 0
    revision = rsdp[15]
    rsdt = struct.unpack_from("<I", rsdp, 16)[0]
    if revision < 2:
        return (rsdt, 4) if rsdt else (None, 0)
    if len(rsdp) < 36:
        return None, 0
    length = struct.unpack_from("<I", rsdp, 20)[0]
    if length < 36 or length > 4096 or length > len(rsdp):
        return None, 0
    if sum(rsdp[:length]) & 0xFF:
        return None, 0
    xsdt = struct.unpack_from("<Q", rsdp, 24)[0]
    if xsdt:
        return xsdt, 8
    return (rsdt, 4) if rsdt else (None, 0)


class AcpiRootSelectionTests(unittest.TestCase):
    def test_revision_zero_uses_rsdt(self):
        self.assertEqual(select_root(make_rsdp(0, 0x12345000)), (0x12345000, 4))

    def test_extended_rsdp_prefers_nonzero_xsdt(self):
        self.assertEqual(
            select_root(make_rsdp(2, 0x12345000, 0x123456789000)),
            (0x123456789000, 8),
        )

    def test_extended_rsdp_falls_back_to_rsdt_when_xsdt_is_zero(self):
        self.assertEqual(select_root(make_rsdp(2, 0x12345000)), (0x12345000, 4))

    def test_extended_rsdp_with_both_root_pointers_zero_has_no_root(self):
        self.assertEqual(select_root(make_rsdp(2, 0)), (None, 0))

    def test_bad_legacy_or_extended_checksum_is_rejected(self):
        legacy = bytearray(make_rsdp(0, 0x12345000))
        legacy[8] ^= 1
        extended = bytearray(make_rsdp(2, 0x12345000))
        extended[32] ^= 1
        self.assertEqual(select_root(bytes(legacy)), (None, 0))
        self.assertEqual(select_root(bytes(extended)), (None, 0))

    def test_assembly_prefers_xsdt_and_falls_back_to_rsdt(self):
        self.assertIn("mov r14, [r12 + 24]             ; XSDT address", SOURCE)
        self.assertIn("test r14, r14\n    jz .extended_rsdt_fallback", SOURCE)
        fallback = SOURCE.split(".extended_rsdt_fallback:", 1)[1].split(".root_selected:", 1)[0]
        self.assertIn("mov eax, [r12 + 16]", fallback)
        self.assertIn("mov byte [r13 + ACPI_INFO.root_entry_width], 4", fallback)
        self.assertIn("xor r15d, r15d", fallback)
        self.assertIn("tools/test_acpi.py", MAKEFILE)
        self.assertIn("tools/test_acpi.py", DOC)


if __name__ == "__main__":
    unittest.main(verbosity=2)
