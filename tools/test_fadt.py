#!/usr/bin/env python3
"""Reference-model and source-contract tests for FADT PM timer GAS validation."""
from __future__ import annotations

import struct
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / "kernel/firmware/fadt.asm").read_text(encoding="utf-8")
INFO = (ROOT / "include/fadt_info.inc").read_text(encoding="utf-8")
MAKEFILE = (ROOT / "Makefile").read_text(encoding="utf-8")

GAS_PRESENT = 1 << 3
GAS_INVALID = 1 << 4


def pm_timer_gas_valid(space_id: int, bit_width: int, bit_offset: int,
                       access_size: int, address: int) -> bool:
    if address == 0:
        return False
    return (
        space_id in (0, 1)
        and bit_width == 32
        and bit_offset == 0
        and access_size in (0, 3)
    )


def make_fadt(gas: tuple[int, int, int, int, int]) -> bytes:
    table = bytearray(220)
    table[:4] = b"FACP"
    struct.pack_into("<I", table, 4, len(table))
    table[8] = 6
    space, width, offset, access, address = gas
    struct.pack_into("<BBBBQ", table, 208, space, width, offset, access, address)
    table[9] = (-sum(table)) & 0xFF
    return bytes(table)


class FadtGasReferenceTests(unittest.TestCase):
    def test_accepts_system_io_and_memory_with_unspecified_or_dword_access(self):
        for space in (0, 1):
            for access in (0, 3):
                with self.subTest(space=space, access=access):
                    self.assertTrue(pm_timer_gas_valid(space, 32, 0, access, 0x408))

    def test_rejects_unsupported_space_width_offset_and_access_size(self):
        invalid = [
            (2, 32, 0, 3, 0x408),
            (0x7F, 32, 0, 3, 0x408),
            (0, 24, 0, 3, 0x408),
            (1, 64, 0, 4, 0xFED00000),
            (0, 32, 1, 3, 0x408),
            (1, 32, 0, 2, 0xFED00000),
            (1, 32, 0, 4, 0xFED00000),
        ]
        for gas in invalid:
            with self.subTest(gas=gas):
                self.assertFalse(pm_timer_gas_valid(*gas))

    def test_zero_address_means_optional_gas_absent(self):
        self.assertFalse(pm_timer_gas_valid(0, 32, 0, 3, 0))

    def test_fixture_checksum_and_gas_offsets(self):
        table = make_fadt((1, 32, 0, 3, 0xFED00000))
        self.assertEqual(len(table), 220)
        self.assertEqual(sum(table) & 0xFF, 0)
        self.assertEqual(struct.unpack_from("<BBBBQ", table, 208),
                         (1, 32, 0, 3, 0xFED00000))

    def test_assembly_enforces_each_pm_timer_gas_constraint(self):
        for token in (
            "cmp al, 0", "cmp al, 1", "cmp byte [r13 + FADT_INFO.pm_timer_gas_bit_width], 32",
            "cmp byte [r13 + FADT_INFO.pm_timer_gas_bit_offset], 0",
            "cmp al, 3", "FADT_FLAG_PM_TIMER_GAS_INVALID",
            "FADT_FLAG_PM_TIMER_GAS",
        ):
            self.assertIn(token, SOURCE)
        self.assertIn("FADT_FLAG_PM_TIMER_GAS_INVALID 4", INFO)
        self.assertIn("tools/test_fadt.py", MAKEFILE)


if __name__ == "__main__":
    unittest.main(verbosity=2)
