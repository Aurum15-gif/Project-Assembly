#!/usr/bin/env python3
"""Reference checks for MADT reserved fields and defined flag encodings."""
from __future__ import annotations
import struct
import unittest
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / "kernel/firmware/madt.asm").read_text(encoding="utf-8")

def valid_flags(value: int) -> bool:
    return not (value & 0xFFF0) and (value & 3) != 2 and ((value >> 2) & 3) != 2

def make_table(entry: bytes, flags: int = 1) -> bytes:
    table = bytearray(44) + bytearray(entry)
    table[:4] = b"APIC"
    struct.pack_into("<I", table, 4, len(table))
    struct.pack_into("<I", table, 36, 0xFEE00000)
    struct.pack_into("<I", table, 40, flags)
    table[9] = (-sum(table)) & 0xFF
    return bytes(table)

def valid_table(table: bytes) -> bool:
    if len(table) < 44 or table[:4] != b"APIC": return False
    length = int.from_bytes(table[4:8], "little")
    if length < 44 or length > len(table) or length > 0x100000: return False
    if sum(table[:length]) & 0xFF: return False
    if int.from_bytes(table[40:44], "little") & 0xFFFFFFFE: return False
    pos = 44
    while pos < length:
        if length - pos < 2: return False
        kind, size = table[pos], table[pos + 1]
        if size < 2 or size > length - pos: return False
        e = table[pos:pos + size]
        if kind == 0 and (size < 8 or int.from_bytes(e[4:8], "little") & 0xFFFFFFFC): return False
        if kind == 1 and (size < 12 or e[3] != 0): return False
        if kind == 2 and (size < 10 or not valid_flags(int.from_bytes(e[8:10], "little"))): return False
        if kind == 3 and (size < 8 or not valid_flags(int.from_bytes(e[2:4], "little"))): return False
        if kind == 4 and (size < 6 or not valid_flags(int.from_bytes(e[3:5], "little")) or e[5] > 1): return False
        if kind == 5 and (size < 12 or e[2:4] != bytes(2)): return False
        if kind == 9 and (size < 16 or e[2:4] != bytes(2) or int.from_bytes(e[8:12], "little") & 0xFFFFFFFC): return False
        if kind == 10 and (size < 12 or not valid_flags(int.from_bytes(e[2:4], "little")) or e[8] > 1 or e[9:12] != bytes(3)): return False
        pos += size
    return pos == length

class MadtReservedTests(unittest.TestCase):
    def test_reserved_header_bits_rejected(self):
        self.assertFalse(valid_table(make_table(b"", flags=3)))

    def test_reserved_fields_rejected(self):
        vectors = [
            bytes([0, 8, 0, 0]) + struct.pack("<I", 4),
            bytes([1, 12, 0, 1]) + bytes(8),
            bytes([5, 12, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
            bytes([9, 16, 1, 0]) + bytes(12),
            bytes([10, 12, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0]),
        ]
        for vector in vectors:
            with self.subTest(kind=vector[0]): self.assertFalse(valid_table(make_table(vector)))

    def test_reserved_interrupt_encodings_and_lint_indices_rejected(self):
        vectors = [
            bytes([2, 10]) + bytes(6) + bytes([2, 0]),
            bytes([3, 8, 0x10, 0]) + bytes(4),
            bytes([4, 6, 0, 2, 0, 0]),
            bytes([4, 6, 0, 0, 0, 2]),
            bytes([10, 12, 0x20, 0]) + bytes(4) + bytes([0, 0, 0, 0]),
        ]
        for vector in vectors:
            with self.subTest(kind=vector[0]): self.assertFalse(valid_table(make_table(vector)))

    def test_accepts_zero_reserved_fields_and_valid_flags(self):
        self.assertTrue(valid_table(make_table(bytes([0, 8, 0, 0]) + struct.pack("<I", 3))))
        self.assertTrue(valid_table(make_table(bytes([2, 10]) + bytes(6) + bytes([5, 0]))))

    def test_assembly_contains_matching_validation(self):
        for token in ("test dword [r12 + 40], 0xFFFFFFFE", "test edx, 0xFFFFFFFC",
                      "cmp byte [rbx + 3], 0", "cmp word [rbx + 2], 0",
                      "call .validate_interrupt_flags", "cmp byte [rbx + 5], 1",
                      "cmp byte [rbx + 8], 1", "cmp word [rbx + 9], 0"):
            self.assertIn(token, SOURCE)

if __name__ == "__main__": unittest.main(verbosity=2)
