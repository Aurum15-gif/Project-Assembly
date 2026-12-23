#!/usr/bin/env python3
"""Unit tests for the finalized ELF relocation audit."""
from __future__ import annotations

import struct
import unittest

from check_relocations import RelocationAuditError, audit_elf


def _elf_fixture(
    *,
    header_relocations: list[tuple[int, int, int, int]] | None = None,
    text_relocations: list[tuple[int, int, int, int]] | None = None,
    entry_address: int = 0x1000,
    file_end: int = 0x2008,
    memory_size: int = 0x4000,
    machine: int = 62,
    symbol_entry_section: int = 2,
    header_entry_as_section_symbol: bool = False,
    header_entry_addend: int = 0,
    text_address: int = 0x1000,
    text_size: int = 16,
    rodata_address: int = 0x2000,
    rodata_size: int = 8,
    data_address: int = 0x3000,
    data_size: int = 0,
    bss_address: int = 0x3000,
    bss_size: int = 0x1000,
) -> bytes:
    """Build a linked ELF with configurable file-backed and BSS sections.

    Relocation tuples are (section_offset, symbol_index, type, addend).
    Symbol index 1 is kernel_entry and 2 is __kernel_memory_size.
    """
    entry_symbol_index = 2 if header_entry_as_section_symbol else 1
    memory_symbol_index = 3 if header_entry_as_section_symbol else 2
    if header_relocations is None:
        entry_relocation_index = 1 if header_entry_as_section_symbol else entry_symbol_index
        entry_addend = header_entry_addend if header_entry_as_section_symbol else 0
        header_relocations = [
            (0x10, entry_relocation_index, 1, entry_addend),
            (0x18, memory_symbol_index, 1, 0),
        ]
    if text_relocations is None:
        text_relocations = [(0x1001, entry_symbol_index, 2, -4)]

    section_names = [
        "", ".kernel_header", ".text", ".rodata", ".data", ".bss",
        ".rela.kernel_header", ".rela.text", ".symtab", ".strtab", ".shstrtab",
    ]
    shstrtab = b"\0" + b"".join(name.encode() + b"\0" for name in section_names[1:])
    name_offsets: dict[str, int] = {}
    cursor = 1
    for name in section_names[1:]:
        name_offsets[name] = cursor
        cursor += len(name.encode()) + 1

    strtab = b"\0kernel_entry\0__kernel_memory_size\0__image_file_end\0"
    entry_name = strtab.index(b"kernel_entry")
    memory_name = strtab.index(b"__kernel_memory_size")
    file_end_name = strtab.index(b"__image_file_end")

    def rela_bytes(records: list[tuple[int, int, int, int]]) -> bytes:
        return b"".join(
            struct.pack("<QQq", offset, (symbol_index << 32) | relocation_type, addend)
            for offset, symbol_index, relocation_type, addend in records
        )

    symtab = b"\0" * 24
    if header_entry_as_section_symbol:
        symtab += struct.pack("<IBBHQQ", 0, 0x03, 0, 2, 0x1000, 0)
    symtab += struct.pack("<IBBHQQ", entry_name, 0x12, 0, symbol_entry_section, entry_address, 1)
    symtab += struct.pack("<IBBHQQ", memory_name, 0x10, 0, 0xFFF1, memory_size, 0)
    symtab += struct.pack("<IBBHQQ", file_end_name, 0x10, 0, 3, file_end, 0)
    symtab_local_boundary = 2 if header_entry_as_section_symbol else 1

    payloads = {
        ".kernel_header": struct.pack("<QIIQQ", 0x314E52454B535250, 1, 32, entry_address, memory_size),
        ".text": b"\x48\x8d\x05\x00\x00\x00\x00\xc3" + b"\x90" * (text_size - 8),
        ".rodata": struct.pack("<Q", 7) + b"\0" * (rodata_size - 8),
        ".data": b"\0" * data_size,
        ".rela.kernel_header": rela_bytes(header_relocations),
        ".rela.text": rela_bytes(text_relocations),
        ".symtab": symtab,
        ".strtab": strtab,
        ".shstrtab": shstrtab,
    }

    section_specs = [
        # name, type, flags, address, payload, size, link, info, align, entsize
        ("", 0, 0, 0, b"", 0, 0, 0, 0, 0),
        (".kernel_header", 1, 0x2, 0, payloads[".kernel_header"], 32, 0, 0, 8, 0),
        (".text", 1, 0x6, text_address, payloads[".text"], text_size, 0, 0, 16, 0),
        (".rodata", 1, 0x2, rodata_address, payloads[".rodata"], rodata_size, 0, 0, 8, 0),
        (".data", 1, 0x3, data_address, payloads[".data"], data_size, 0, 0, 8, 0),
        (".bss", 8, 0x3, bss_address, b"", bss_size, 0, 0, 4096, 0),
        (".rela.kernel_header", 4, 0, 0, payloads[".rela.kernel_header"], len(payloads[".rela.kernel_header"]), 8, 1, 8, 24),
        (".rela.text", 4, 0, 0, payloads[".rela.text"], len(payloads[".rela.text"]), 8, 2, 8, 24),
        (".symtab", 2, 0, 0, symtab, len(symtab), 9, symtab_local_boundary, 8, 24),
        (".strtab", 3, 0, 0, strtab, len(strtab), 0, 0, 1, 0),
        (".shstrtab", 3, 0, 0, shstrtab, len(shstrtab), 0, 0, 1, 0),
    ]

    output = bytearray(b"\0" * 64)
    section_headers: list[bytes] = []
    for index, spec in enumerate(section_specs):
        name, section_type, flags, address, payload, size, link, info, alignment, entry_size = spec
        if index == 0:
            section_headers.append(struct.pack("<IIQQQQIIQQ", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0))
            continue
        alignment = max(1, alignment)
        while len(output) % alignment:
            output.append(0)
        section_offset = len(output)
        if section_type != 8:
            output.extend(payload)
        section_headers.append(struct.pack(
            "<IIQQQQIIQQ",
            name_offsets[name], section_type, flags, address, section_offset, size,
            link, info, alignment, entry_size,
        ))

    while len(output) % 8:
        output.append(0)
    section_header_offset = len(output)
    for section_header in section_headers:
        output.extend(section_header)

    ident = b"\x7fELF" + bytes([2, 1, 1, 0, 0]) + b"\0" * 7
    elf_header = struct.pack(
        "<16sHHIQQQIHHHHHH",
        ident, 2, machine, 1, entry_address, 0, section_header_offset, 0,
        64, 56, 0, 64, len(section_headers), 10,
    )
    output[:64] = elf_header
    return bytes(output)


class RelocationAuditTests(unittest.TestCase):
    def test_accepts_pc_relative_code_and_two_header_offsets(self) -> None:
        result = audit_elf(_elf_fixture())
        self.assertEqual(result.pc_relative_count, 1)
        self.assertEqual(result.absolute_header_count, 2)
        self.assertEqual(result.kernel_entry, 0x1000)
        self.assertEqual(result.file_end, 0x2008)
        self.assertEqual(result.memory_size, 0x4000)

    def test_accepts_text_section_symbol_when_addend_resolves_kernel_entry(self) -> None:
        data = _elf_fixture(
            header_entry_as_section_symbol=True,
            header_entry_addend=4,
            entry_address=0x1004,
        )
        result = audit_elf(data)
        self.assertEqual(result.kernel_entry, 0x1004)
        self.assertEqual(result.absolute_header_count, 2)

    def test_rejects_text_section_symbol_when_addend_does_not_resolve_kernel_entry(self) -> None:
        data = _elf_fixture(
            header_entry_as_section_symbol=True,
            header_entry_addend=8,
            entry_address=0x1004,
        )
        with self.assertRaisesRegex(RelocationAuditError, "unsupported absolute relocation"):
            audit_elf(data)

    def test_rejects_unapproved_absolute_relocation_in_text(self) -> None:
        data = _elf_fixture(text_relocations=[(0x1000, 1, 1, 0)])
        with self.assertRaisesRegex(RelocationAuditError, "unsupported absolute relocation"):
            audit_elf(data)

    def test_rejects_header_absolute_relocation_for_wrong_symbol(self) -> None:
        data = _elf_fixture(header_relocations=[(0x10, 2, 1, 0), (0x18, 2, 1, 0)])
        with self.assertRaisesRegex(RelocationAuditError, "unsupported absolute relocation"):
            audit_elf(data)

    def test_rejects_missing_header_relocation(self) -> None:
        data = _elf_fixture(header_relocations=[(0x10, 1, 1, 0)])
        with self.assertRaisesRegex(RelocationAuditError, "missing approved"):
            audit_elf(data)

    def test_rejects_nonzero_header_relocation_addend(self) -> None:
        data = _elf_fixture(header_relocations=[(0x10, 1, 1, 8), (0x18, 2, 1, 0)])
        with self.assertRaisesRegex(RelocationAuditError, "nonzero addend"):
            audit_elf(data)

    def test_rejects_non_pc_relative_relocation_type(self) -> None:
        data = _elf_fixture(text_relocations=[(0x1000, 1, 10, 0)])
        with self.assertRaisesRegex(RelocationAuditError, "unsupported relocation type"):
            audit_elf(data)

    def test_rejects_undefined_relocation_symbol(self) -> None:
        data = _elf_fixture(text_relocations=[(0x1000, 0, 2, 0)])
        with self.assertRaisesRegex(RelocationAuditError, "undefined symbol"):
            audit_elf(data)

    def test_rejects_file_end_that_ignores_last_populated_section(self) -> None:
        with self.assertRaisesRegex(RelocationAuditError, "last populated file-backed section end"):
            audit_elf(_elf_fixture(file_end=0x3000))

    def test_rejects_wrong_machine(self) -> None:
        with self.assertRaisesRegex(RelocationAuditError, "x86-64"):
            audit_elf(_elf_fixture(machine=3))

    def test_rejects_entry_outside_text(self) -> None:
        with self.assertRaisesRegex(RelocationAuditError, "not inside"):
            audit_elf(_elf_fixture(entry_address=0x2000))

    def test_rejects_memory_size_that_does_not_cover_bss(self) -> None:
        with self.assertRaisesRegex(RelocationAuditError, "BSS extent is inconsistent"):
            audit_elf(_elf_fixture(memory_size=0x2800))

    @staticmethod
    def _mutate_section_header(data: bytes, index: int, field_offset: int, value: int) -> bytes:
        changed = bytearray(data)
        section_table = struct.unpack_from("<Q", changed, 40)[0]
        struct.pack_into("<Q", changed, section_table + index * 64 + field_offset, value)
        return bytes(changed)

    def test_rejects_wrong_elf_header_size(self) -> None:
        data = bytearray(_elf_fixture())
        struct.pack_into("<H", data, 52, 63)
        with self.assertRaisesRegex(RelocationAuditError, "header size"):
            audit_elf(bytes(data))

    def test_rejects_misaligned_section_table(self) -> None:
        data = bytearray(_elf_fixture())
        section_table = struct.unpack_from("<Q", data, 40)[0]
        struct.pack_into("<Q", data, 40, section_table + 1)
        with self.assertRaisesRegex(RelocationAuditError, "offset is invalid or misaligned"):
            audit_elf(bytes(data))

    def test_rejects_non_null_section_zero(self) -> None:
        data = bytearray(_elf_fixture())
        section_table = struct.unpack_from("<Q", data, 40)[0]
        struct.pack_into("<I", data, section_table, 1)
        with self.assertRaisesRegex(RelocationAuditError, "section zero"):
            audit_elf(bytes(data))

    def test_rejects_duplicate_required_output_section(self) -> None:
        data = bytearray(_elf_fixture())
        section_table = struct.unpack_from("<Q", data, 40)[0]
        text_name = struct.unpack_from("<I", data, section_table + 2 * 64)[0]
        struct.pack_into("<I", data, section_table + 3 * 64, text_name)
        with self.assertRaisesRegex(RelocationAuditError, "duplicate required output section"):
            audit_elf(bytes(data))

    def test_rejects_non_power_of_two_section_alignment(self) -> None:
        data = self._mutate_section_header(_elf_fixture(), 2, 48, 3)
        with self.assertRaisesRegex(RelocationAuditError, "non-power-of-two alignment"):
            audit_elf(data)

    def test_rejects_symbol_with_invalid_section_index(self) -> None:
        data = bytearray(_elf_fixture())
        section_table = struct.unpack_from("<Q", data, 40)[0]
        symtab_offset = struct.unpack_from("<Q", data, section_table + 8 * 64 + 24)[0]
        struct.pack_into("<H", data, symtab_offset + 24 + 6, 0x1234)
        with self.assertRaisesRegex(RelocationAuditError, "invalid section index"):
            audit_elf(bytes(data))

    def test_rejects_non_null_first_symbol(self) -> None:
        data = bytearray(_elf_fixture())
        section_table = struct.unpack_from("<Q", data, 40)[0]
        symtab_offset = struct.unpack_from("<Q", data, section_table + 8 * 64 + 24)[0]
        struct.pack_into("<Q", data, symtab_offset + 16, 1)
        with self.assertRaisesRegex(RelocationAuditError, "required null symbol"):
            audit_elf(bytes(data))

    def test_rejects_symbol_table_local_boundary_past_end(self) -> None:
        data = bytearray(_elf_fixture())
        section_table = struct.unpack_from("<Q", data, 40)[0]
        struct.pack_into("<I", data, section_table + 8 * 64 + 44, 99)
        with self.assertRaisesRegex(RelocationAuditError, "local-symbol boundary"):
            audit_elf(bytes(data))


    def test_rejects_symbol_table_without_null_local_symbol_boundary(self) -> None:
        data = bytearray(_elf_fixture())
        section_table = struct.unpack_from("<Q", data, 40)[0]
        struct.pack_into("<I", data, section_table + 8 * 64 + 44, 0)
        with self.assertRaisesRegex(RelocationAuditError, "local-symbol boundary"):
            audit_elf(bytes(data))

    def test_rejects_global_symbol_before_local_boundary(self) -> None:
        data = bytearray(_elf_fixture())
        section_table = struct.unpack_from("<Q", data, 40)[0]
        struct.pack_into("<I", data, section_table + 8 * 64 + 44, 2)
        with self.assertRaisesRegex(RelocationAuditError, "violates its local-symbol boundary"):
            audit_elf(bytes(data))

    def test_rejects_local_symbol_after_local_boundary(self) -> None:
        data = bytearray(_elf_fixture())
        section_table = struct.unpack_from("<Q", data, 40)[0]
        symtab_offset = struct.unpack_from("<Q", data, section_table + 8 * 64 + 24)[0]
        struct.pack_into("<B", data, symtab_offset + 24 + 4, 0x00)
        with self.assertRaisesRegex(RelocationAuditError, "violates its local-symbol boundary"):
            audit_elf(bytes(data))

    def test_rejects_extended_symbol_section_index(self) -> None:
        data = bytearray(_elf_fixture())
        section_table = struct.unpack_from("<Q", data, 40)[0]
        symtab_offset = struct.unpack_from("<Q", data, section_table + 8 * 64 + 24)[0]
        struct.pack_into("<H", data, symtab_offset + 24 + 6, 0xFFFF)
        with self.assertRaisesRegex(RelocationAuditError, "reserved/extended"):
            audit_elf(bytes(data))

    def test_rejects_missing_section_name_table(self) -> None:
        data = bytearray(_elf_fixture())
        struct.pack_into("<H", data, 62, 0)
        with self.assertRaisesRegex(RelocationAuditError, "section-name table index"):
            audit_elf(bytes(data))

    def test_rejects_program_header_table_outside_file(self) -> None:
        data = bytearray(_elf_fixture())
        struct.pack_into("<Q", data, 32, len(data) - 8)
        struct.pack_into("<H", data, 56, 1)
        with self.assertRaisesRegex(RelocationAuditError, "program-header table"):
            audit_elf(bytes(data))


if __name__ == "__main__":
    unittest.main(verbosity=2)
