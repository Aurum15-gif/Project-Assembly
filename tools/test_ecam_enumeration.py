#!/usr/bin/env python3
"""Reference and source-contract tests for bounded PCI configuration enumeration."""
from __future__ import annotations

from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / "kernel/bus/pci.asm").read_text(encoding="utf-8")
ABI = (ROOT / "include/pci_info.inc").read_text(encoding="utf-8")
U64_MAX = (1 << 64) - 1
PCI_INFO_SIZE = 16 + 65536 * 16


def valid_output_extent(pointer: int) -> bool:
    return pointer > 0 and pointer % 8 == 0 and pointer + PCI_INFO_SIZE <= U64_MAX


def valid_config_request(bus: int, device: int, function: int, offset: int) -> bool:
    return (
        0 <= bus <= 0xFF
        and 0 <= device <= 31
        and 0 <= function <= 7
        and 0 <= offset <= 0xFC
        and offset % 4 == 0
    )


class PciEnumerationBoundsTests(unittest.TestCase):
    def test_inventory_capacity_covers_every_bdf_in_one_segment(self) -> None:
        self.assertEqual(PCI_INFO_SIZE, 16 + (256 * 32 * 8) * 16)
        self.assertTrue(valid_output_extent(0x100000))
        self.assertFalse(valid_output_extent(U64_MAX - 0x100))

    def test_output_extent_requires_alignment_and_no_wrap(self) -> None:
        self.assertTrue(valid_output_extent(0x100000))
        self.assertFalse(valid_output_extent(0))
        self.assertFalse(valid_output_extent(0x100001))
        self.assertFalse(valid_output_extent(U64_MAX - 0x100))

    def test_config_request_enforces_all_bdf_and_register_bounds(self) -> None:
        self.assertTrue(valid_config_request(255, 31, 7, 0xFC))
        for request in (
            (-1, 0, 0, 0), (256, 0, 0, 0),
            (0, -1, 0, 0), (0, 32, 0, 0),
            (0, 0, -1, 0), (0, 0, 8, 0),
            (0, 0, 0, -4), (0, 0, 0, 0x100),
            (0, 0, 0, 2),
        ):
            with self.subTest(request=request):
                self.assertFalse(valid_config_request(*request))

    def test_enumerator_checks_output_extent_before_zeroing(self) -> None:
        validation = SOURCE.index("add rax, PCI_INFO_size")
        clearing = SOURCE.index("rep stosq")
        self.assertLess(validation, clearing)
        for token in ("test rbx, 7", "jc .no_output"):
            self.assertIn(token, SOURCE)

    def test_config_helper_rejects_out_of_range_requests_before_io(self) -> None:
        helper = SOURCE[SOURCE.index("pci_config_read32:"):]
        validation = helper.index("cmp edi, 0xFF")
        first_io = helper.index("out dx, eax")
        self.assertLess(validation, first_io)
        for token in ("cmp esi, 31", "cmp edx, 7", "cmp ecx, 0xFC",
                      "test ecx, 3", ".invalid_request", "mov eax, 0xFFFFFFFF"):
            self.assertIn(token, helper)

    def test_named_function_record_fields_and_present_flag_are_fixed(self) -> None:
        self.assertIn("struc PCI_DEVICE_RECORD", ABI)
        for field in ("vendor_device", "class_revision", "bus", "device", "function", "header_type", "segment", "flags"):
            self.assertIn(f".{field}:", ABI)
        self.assertIn("PCI_DEVICE_FLAG_PRESENT", ABI)
        self.assertIn("PCI_DEVICE_RECORD.segment != 12", ABI)
        self.assertIn("PCI_DEVICE_RECORD.flags != 14", ABI)
        self.assertIn("mov word [r8 + PCI_DEVICE_RECORD.flags], PCI_DEVICE_FLAG_PRESENT", SOURCE)
        self.assertIn("mov word [r8 + PCI_DEVICE_RECORD.segment], 0", SOURCE)
        self.assertNotIn("mov dword [r8 + 12], 0", SOURCE)

    def test_inventory_abi_capacity_and_record_layout_are_fixed(self) -> None:
        self.assertIn("%define PCI_MAX_FUNCTIONS         65536", ABI)
        self.assertIn("%define PCI_DEVICE_RECORD_SIZE    16", ABI)
        self.assertIn("PCI_INFO_size != (16 + PCI_MAX_FUNCTIONS * PCI_DEVICE_RECORD_SIZE)", ABI)

    def test_enumerator_remains_read_only_and_bounded(self) -> None:
        self.assertIn("cmp eax, PCI_MAX_FUNCTIONS", SOURCE)
        self.assertIn("mov dword [rbx + PCI_INFO.truncated], 1", SOURCE)
        self.assertIn("test r15b, 0x80", SOURCE)
        self.assertNotIn("mov cr3", SOURCE.lower())
        self.assertNotIn("wrmsr", SOURCE.lower())


if __name__ == "__main__":
    unittest.main(verbosity=2)
