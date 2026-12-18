#!/usr/bin/env python3
"""Host tests for bounded Debian ELF dynamic-contract inspection."""
from __future__ import annotations

import struct
import unittest

from dynamic_elf_inspector import inspect_dynamic_contract

IMAGE_SIZE = 0x500
BASE = 0x400000
DYNAMIC_OFFSET = 0x200
DYNAMIC_VA = BASE + DYNAMIC_OFFSET
STRTAB_OFFSET = 0x300
RELA_OFFSET = 0x320
JMPREL_OFFSET = 0x338
SYMTAB_OFFSET = 0x380
HASH_OFFSET = 0x400

DT_NULL = 0
DT_NEEDED = 1
DT_HASH = 4
DT_STRTAB = 5
DT_SYMTAB = 6
DT_RELA = 7
DT_RELASZ = 8
DT_RELAENT = 9
DT_STRSZ = 10
DT_SYMENT = 11
DT_JMPREL = 23
DT_PLTRELSZ = 2
DT_PLTREL = 20
DT_TEXTREL = 22
DT_RELA_FORMAT = 7


def make_dynamic_elf(*, include_null: bool = True, include_tls: bool = False) -> bytearray:
    image = bytearray(IMAGE_SIZE)
    image[:8] = b"\x7fELF\x02\x01\x01\x00"
    struct.pack_into(
        "<HHIQQQIHHHHHH", image, 16,
        3, 62, 1, BASE + 0x100, 64, 0, 0, 64, 56, 3 if include_tls else 2, 0, 0, 0,
    )
    struct.pack_into("<IIQQQQQQ", image, 64, 1, 5, 0, BASE, 0, IMAGE_SIZE, 0x600, 0x1000)
    dynamic_entries = [
        (DT_NEEDED, 1), (DT_NEEDED, 11),
        (DT_STRTAB, BASE + STRTAB_OFFSET), (DT_STRSZ, 21),
        (DT_SYMTAB, BASE + SYMTAB_OFFSET), (DT_SYMENT, 24),
        (DT_HASH, BASE + HASH_OFFSET),
        (DT_RELA, BASE + RELA_OFFSET), (DT_RELASZ, 24), (DT_RELAENT, 24),
        (DT_JMPREL, BASE + JMPREL_OFFSET), (DT_PLTRELSZ, 24), (DT_PLTREL, DT_RELA_FORMAT),
        (DT_TEXTREL, 0),
    ]
    if include_null:
        dynamic_entries.append((DT_NULL, 0))
    for index, (tag, value) in enumerate(dynamic_entries):
        struct.pack_into("<qQ", image, DYNAMIC_OFFSET + index * 16, tag, value)
    dynamic_size = len(dynamic_entries) * 16
    struct.pack_into("<IIQQQQQQ", image, 64 + 56, 2, 4, DYNAMIC_OFFSET, DYNAMIC_VA, 0, dynamic_size, dynamic_size, 8)
    if include_tls:
        struct.pack_into("<IIQQQQQQ", image, 64 + 112, 7, 4, 0x480, BASE + 0x480, 0, 16, 32, 8)
    image[STRTAB_OFFSET:STRTAB_OFFSET + 21] = b"\0libc.so.6\0libm.so.6\0"
    struct.pack_into("<QQq", image, RELA_OFFSET, BASE + 0x450, (1 << 32) | 6, 0)
    struct.pack_into("<QQq", image, JMPREL_OFFSET, BASE + 0x458, (2 << 32) | 7, 0)
    struct.pack_into("<IIIII", image, HASH_OFFSET, 1, 3, 1, 0, 0)
    return image


class DynamicElfInspectorTests(unittest.TestCase):
    def test_reports_dependencies_relocation_types_and_symbol_metadata(self) -> None:
        contract = inspect_dynamic_contract(make_dynamic_elf())
        self.assertEqual(contract.needed, ("libc.so.6", "libm.so.6"))
        self.assertEqual(contract.rela_types, (("R_X86_64_GLOB_DAT", 1),))
        self.assertEqual(contract.plt_types, (("R_X86_64_JUMP_SLOT", 1),))
        self.assertEqual(contract.max_symbol_index, 2)
        self.assertTrue(contract.symbol_table)
        self.assertEqual(contract.symbol_entry_size, 24)
        self.assertEqual(contract.hash_tables, ("SYSV(nchain=3)",))
        self.assertTrue(contract.has_textrel)
        self.assertIn("DT_NEEDED=[libc.so.6,libm.so.6]", contract.report())
        self.assertIn("R_X86_64_JUMP_SLOT:1", contract.report())

    def test_reports_gnu_hash_and_tls_without_sysv_hash(self) -> None:
        image = make_dynamic_elf(include_tls=True)
        # Replace DT_HASH with a bounded GNU-hash header and its arrays.
        for index in range(14):
            tag, value = struct.unpack_from("<qQ", image, DYNAMIC_OFFSET + index * 16)
            if tag == DT_HASH:
                struct.pack_into("<qQ", image, DYNAMIC_OFFSET + index * 16, 0x6FFFFEF5, BASE + HASH_OFFSET)
        struct.pack_into("<IIII", image, HASH_OFFSET, 1, 1, 1, 5)
        contract = inspect_dynamic_contract(image)
        self.assertEqual(contract.hash_tables, ("GNU",))
        self.assertTrue(contract.has_tls)

    def test_rejects_missing_dynamic_terminator(self) -> None:
        with self.assertRaisesRegex(ValueError, "DT_NULL"):
            inspect_dynamic_contract(make_dynamic_elf(include_null=False))

    def test_rejects_unterminated_needed_string(self) -> None:
        image = make_dynamic_elf()
        image[STRTAB_OFFSET + 1:STRTAB_OFFSET + 21] = b"A" * 20
        with self.assertRaisesRegex(ValueError, "NUL terminated"):
            inspect_dynamic_contract(image)

    def test_rejects_out_of_range_dynamic_table_pointer(self) -> None:
        image = make_dynamic_elf()
        # Point DT_RELA beyond the file-backed PT_LOAD range.
        for index in range(15):
            tag, value = struct.unpack_from("<qQ", image, DYNAMIC_OFFSET + index * 16)
            if tag == DT_RELA:
                struct.pack_into("<Q", image, DYNAMIC_OFFSET + index * 16 + 8, BASE + 0x4F8)
        with self.assertRaisesRegex(ValueError, "DT_RELA"):
            inspect_dynamic_contract(image)

    def test_rejects_invalid_symbol_entry_size(self) -> None:
        image = make_dynamic_elf()
        for index in range(15):
            tag, _value = struct.unpack_from("<qQ", image, DYNAMIC_OFFSET + index * 16)
            if tag == DT_SYMENT:
                struct.pack_into("<Q", image, DYNAMIC_OFFSET + index * 16 + 8, 16)
        with self.assertRaisesRegex(ValueError, "DT_SYMENT"):
            inspect_dynamic_contract(image)

    def test_rejects_partial_plt_descriptor(self) -> None:
        image = make_dynamic_elf()
        # Remove DT_PLTREL by replacing it with DT_NULL.
        for index in range(15):
            tag, _value = struct.unpack_from("<qQ", image, DYNAMIC_OFFSET + index * 16)
            if tag == DT_PLTREL:
                struct.pack_into("<qQ", image, DYNAMIC_OFFSET + index * 16, DT_NULL, 0)
        with self.assertRaisesRegex(ValueError, "DT_JMPREL"):
            inspect_dynamic_contract(image)


if __name__ == "__main__":
    unittest.main()
