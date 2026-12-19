#!/usr/bin/env python3
"""Audit finalized ELF64 kernel relocation records for load-base safety.

The flat kernel format deliberately has two image-relative absolute fields in
its 32-byte transport header. All other retained relocations in allocated
sections must be PC-relative. This inspects an ELF linked with --emit-relocs;
it is not a substitute for executing the kernel at multiple load addresses.
"""
from __future__ import annotations

import argparse
import struct
import sys
from dataclasses import dataclass
from pathlib import Path

ELF_MAGIC = b"\x7fELF"
ELFCLASS64 = 2
ELFDATA2LSB = 1
ET_EXEC = 2
EM_X86_64 = 62
SHT_NULL = 0
SHT_SYMTAB = 2
SHT_STRTAB = 3
SHT_RELA = 4
SHT_REL = 9
SHT_NOBITS = 8
SHF_WRITE = 0x1
SHF_ALLOC = 0x2
SHF_EXECINSTR = 0x4
SHN_UNDEF = 0
SHN_LORESERVE = 0xFF00
SHN_ABS = 0xFFF1
SHN_XINDEX = 0xFFFF
STT_SECTION = 3
R_X86_64_64 = 1
R_X86_64_PC32 = 2
R_X86_64_PLT32 = 4
R_X86_64_PC64 = 24
MAX_KERNEL_BYTES = 4 * 1024 * 1024
PAGE_SIZE = 4096
EXPECTED_HEADER_ABSOLUTE = {
    (".kernel_header", 0x10, "kernel_entry"),
    (".kernel_header", 0x18, "__kernel_memory_size"),
}
PC_RELATIVE_TYPES = {
    R_X86_64_PC32: ("R_X86_64_PC32", 4),
    R_X86_64_PLT32: ("R_X86_64_PLT32", 4),
    R_X86_64_PC64: ("R_X86_64_PC64", 8),
}


class RelocationAuditError(ValueError):
    """Raised when an ELF image violates the kernel relocation contract."""


@dataclass(frozen=True)
class Section:
    index: int
    name: str
    section_type: int
    flags: int
    address: int
    offset: int
    size: int
    link: int
    info: int
    alignment: int
    entry_size: int


@dataclass(frozen=True)
class Symbol:
    name: str
    value: int
    section_index: int
    symbol_type: int


@dataclass(frozen=True)
class RelocationSummary:
    pc_relative_count: int
    absolute_header_count: int
    relocation_count: int
    kernel_entry: int
    file_end: int
    memory_size: int


def _bounded_slice(data: bytes, offset: int, size: int, label: str) -> bytes:
    if offset < 0 or size < 0 or offset > len(data) or size > len(data) - offset:
        raise RelocationAuditError(f"{label} extends outside the ELF file")
    return data[offset:offset + size]


def _cstring(data: bytes, offset: int, label: str) -> str:
    if offset < 0 or offset >= len(data):
        raise RelocationAuditError(f"{label} string offset is out of bounds")
    end = data.find(b"\0", offset)
    if end < 0:
        raise RelocationAuditError(f"{label} string is not NUL terminated")
    try:
        return data[offset:end].decode("utf-8")
    except UnicodeDecodeError as exc:
        raise RelocationAuditError(f"{label} is not valid UTF-8") from exc


def _parse_sections(data: bytes, header: tuple) -> list[Section]:
    (
        _ident, _etype, _machine, _version, _entry, _phoff, shoff, _flags,
        _ehsize, _phentsize, _phnum, shentsize, shnum, shstrndx,
    ) = header
    if shentsize != 64 or shnum == 0 or shstrndx >= shnum:
        raise RelocationAuditError("ELF section-header table is missing or uses unsupported extended numbering")
    raw_headers = _bounded_slice(data, shoff, shentsize * shnum, "ELF section-header table")
    unpacked = [struct.unpack_from("<IIQQQQIIQQ", raw_headers, index * shentsize) for index in range(shnum)]
    if any(unpacked[0]):
        raise RelocationAuditError("ELF section zero is not the required null section")
    if shstrndx == 0 or shstrndx == SHN_XINDEX:
        raise RelocationAuditError("ELF section-name table index is missing or uses unsupported extended numbering")
    names_header = unpacked[shstrndx]
    if names_header[1] != SHT_STRTAB or names_header[5] == 0:
        raise RelocationAuditError("ELF section-name table is not a non-empty string table")
    names = _bounded_slice(data, names_header[4], names_header[5], "ELF section-name table")
    if names[0] != 0:
        raise RelocationAuditError("ELF section-name string table does not begin with NUL")
    sections: list[Section] = []
    for index, raw in enumerate(unpacked):
        name_offset, section_type, flags, address, offset, size, link, info, alignment, entry_size = raw
        name = "" if index == 0 else _cstring(names, name_offset, "ELF section name")
        if alignment not in (0, 1) and alignment & (alignment - 1):
            raise RelocationAuditError(f"ELF section {name or index} has a non-power-of-two alignment")
        if section_type != SHT_NOBITS:
            _bounded_slice(data, offset, size, f"ELF section {name or index}")
            if alignment > 1 and offset % alignment:
                raise RelocationAuditError(f"ELF section {name or index} file offset is misaligned")
        sections.append(Section(index, name, section_type, flags, address, offset, size, link, info, alignment, entry_size))
    return sections


def _parse_symbol_tables(data: bytes, sections: list[Section]) -> dict[int, list[Symbol]]:
    tables: dict[int, list[Symbol]] = {}
    for section in sections:
        if section.section_type != SHT_SYMTAB:
            continue
        if (section.entry_size != 24 or section.size < 24 or section.size % 24
                or section.link == 0 or section.link >= len(sections)):
            raise RelocationAuditError(f"symbol table {section.name!r} has an invalid layout")
        strings_section = sections[section.link]
        if strings_section.section_type != SHT_STRTAB:
            raise RelocationAuditError(f"symbol table {section.name!r} does not link to a string table")
        strings = _bounded_slice(data, strings_section.offset, strings_section.size, "ELF symbol string table")
        if not strings or strings[0] != 0:
            raise RelocationAuditError(f"symbol table {section.name!r} links to a malformed string table")
        raw_symbols = _bounded_slice(data, section.offset, section.size, f"symbol table {section.name}")
        symbol_count = section.size // 24
        if section.info < 1 or section.info > symbol_count:
            raise RelocationAuditError(f"symbol table {section.name!r} has an invalid local-symbol boundary")
        symbols: list[Symbol] = []
        if section.offset % 8:
            raise RelocationAuditError(f"symbol table {section.name!r} is misaligned")
        for symbol_index, offset in enumerate(range(0, len(raw_symbols), 24)):
            name_offset, symbol_info, _other, shndx, value, _size = struct.unpack_from("<IBBHQQ", raw_symbols, offset)
            binding = symbol_info >> 4
            if (symbol_index < section.info and binding != 0) or (symbol_index >= section.info and binding == 0):
                raise RelocationAuditError(
                    f"symbol table {section.name!r} violates its local-symbol boundary at index {symbol_index}"
                )
            if shndx in (SHN_XINDEX,) or (shndx >= SHN_LORESERVE and shndx != SHN_ABS):
                raise RelocationAuditError(f"symbol table {section.name!r} uses an unsupported reserved/extended section index")
            if shndx not in (SHN_UNDEF, SHN_ABS) and shndx >= len(sections):
                raise RelocationAuditError(f"symbol table {section.name!r} contains an invalid section index")
            name = "" if name_offset == 0 else _cstring(strings, name_offset, "ELF symbol")
            if offset == 0 and (name_offset, symbol_info, _other, shndx, value, _size) != (0, 0, 0, 0, 0, 0):
                raise RelocationAuditError(f"symbol table {section.name!r} does not begin with the required null symbol")
            symbols.append(Symbol(name, value, shndx, symbol_info & 0x0F))
        tables[section.index] = symbols
    return tables


def audit_elf(data: bytes) -> RelocationSummary:
    """Validate retained relocation records in an x86-64 linked ELF image."""
    if len(data) < 64:
        raise RelocationAuditError("ELF file is shorter than its 64-byte header")
    header = struct.unpack_from("<16sHHIQQQIHHHHHH", data, 0)
    ident, elf_type, machine, version = header[:4]
    if ident[:4] != ELF_MAGIC or ident[4] != ELFCLASS64 or ident[5] != ELFDATA2LSB:
        raise RelocationAuditError("input is not a little-endian ELF64 file")
    if ident[6] != 1:
        raise RelocationAuditError("ELF identification version is unsupported")
    if elf_type != ET_EXEC or machine != EM_X86_64 or version != 1:
        raise RelocationAuditError("input is not a finalized x86-64 ELF executable")
    if header[8] != 64:
        raise RelocationAuditError("ELF header size is not 64 bytes")
    if header[9] not in (0, 56):
        raise RelocationAuditError("ELF program-header entry size is invalid")
    if header[10] and (header[9] != 56 or header[5] < 64 or header[5] % 8):
        raise RelocationAuditError("ELF program-header table has an invalid entry size or offset")
    if header[10]:
        _bounded_slice(data, header[5], header[9] * header[10], "ELF program-header table")
    elif header[5] != 0:
        raise RelocationAuditError("ELF has a program-header offset but no program-header entries")
    if header[11] != 64:
        raise RelocationAuditError("ELF section-header entry size is not 64 bytes")
    if header[6] < 64 or header[6] % 8:
        raise RelocationAuditError("ELF section-header table offset is invalid or misaligned")
    entry_address = header[4]
    sections = _parse_sections(data, header)
    section_by_name: dict[str, Section] = {}
    for section in sections:
        if section.name in (".kernel_header", ".text", ".rodata", ".data", ".bss"):
            if section.name in section_by_name:
                raise RelocationAuditError(f"linked ELF contains duplicate required output section {section.name}")
            section_by_name[section.name] = section
    for required in (".kernel_header", ".text", ".rodata", ".data", ".bss"):
        if required not in section_by_name:
            raise RelocationAuditError(f"linked ELF is missing required output section {required}")

    header_section = section_by_name[".kernel_header"]
    text_section = section_by_name[".text"]
    bss_section = section_by_name[".bss"]
    if header_section.address != 0 or header_section.size != 32:
        raise RelocationAuditError("linked ELF does not contain the exact 32-byte header at image offset zero")
    rodata_section = section_by_name[".rodata"]
    data_section = section_by_name[".data"]
    if not (header_section.flags & SHF_ALLOC) or header_section.flags & (SHF_WRITE | SHF_EXECINSTR):
        raise RelocationAuditError("kernel header is not allocated read-only, non-executable data")
    if not (text_section.flags & SHF_ALLOC and text_section.flags & SHF_EXECINSTR) or text_section.flags & SHF_WRITE:
        raise RelocationAuditError("kernel text is not allocated read-only executable data")
    if rodata_section.size and (not (rodata_section.flags & SHF_ALLOC) or rodata_section.flags & (SHF_WRITE | SHF_EXECINSTR)):
        raise RelocationAuditError("kernel rodata is not allocated read-only, non-executable data")
    if data_section.size and (not (data_section.flags & SHF_ALLOC and data_section.flags & SHF_WRITE) or data_section.flags & SHF_EXECINSTR):
        raise RelocationAuditError("kernel data is not allocated writable, non-executable data")
    if text_section.address % PAGE_SIZE:
        raise RelocationAuditError("kernel text is not page aligned")
    if bss_section.section_type != SHT_NOBITS or not (bss_section.flags & SHF_ALLOC and bss_section.flags & SHF_WRITE):
        raise RelocationAuditError("kernel BSS is not allocated writable NOBITS storage")
    if bss_section.address % PAGE_SIZE:
        raise RelocationAuditError("kernel BSS is not page aligned")

    symbol_tables = _parse_symbol_tables(data, sections)
    kernel_entry_symbols = [symbol for table in symbol_tables.values() for symbol in table if symbol.name == "kernel_entry"]
    file_end_symbols = [symbol for table in symbol_tables.values() for symbol in table if symbol.name == "__image_file_end"]
    memory_size_symbols = [symbol for table in symbol_tables.values() for symbol in table if symbol.name == "__kernel_memory_size"]
    if len(kernel_entry_symbols) != 1 or len(file_end_symbols) != 1 or len(memory_size_symbols) != 1:
        raise RelocationAuditError("linked ELF must define exactly one kernel_entry, __image_file_end, and __kernel_memory_size symbol")
    kernel_entry_symbol = kernel_entry_symbols[0]
    file_end_symbol = file_end_symbols[0]
    memory_size_symbol = memory_size_symbols[0]
    if kernel_entry_symbol.section_index != text_section.index or not (text_section.address <= kernel_entry_symbol.value < text_section.address + text_section.size):
        raise RelocationAuditError("kernel_entry symbol is not inside the executable text section")
    if entry_address != kernel_entry_symbol.value:
        raise RelocationAuditError("ELF entry point does not match kernel_entry")
    if memory_size_symbol.section_index != SHN_ABS:
        raise RelocationAuditError("__kernel_memory_size is not an absolute scalar linker symbol")
    memory_size = memory_size_symbol.value
    file_end = file_end_symbol.value
    file_backed_sections = [section for section in (header_section, text_section, rodata_section, data_section) if section.size > 0]
    expected_file_end = max(section.address + section.size for section in file_backed_sections)
    if file_end != expected_file_end:
        raise RelocationAuditError(
            f"__image_file_end 0x{file_end:X} does not match last populated file-backed section end 0x{expected_file_end:X}"
        )
    bss_end = bss_section.address + bss_section.size
    if not (file_end <= bss_section.address and bss_end <= memory_size <= MAX_KERNEL_BYTES):
        raise RelocationAuditError("image file end/BSS extent is inconsistent with the 4 MiB boot allocation")

    found_absolute: set[tuple[str, int, str]] = set()
    pc_relative_count = 0
    relocation_count = 0
    for relocation_section in sections:
        if relocation_section.section_type not in (SHT_RELA, SHT_REL):
            continue
        if relocation_section.info >= len(sections):
            raise RelocationAuditError(f"relocation section {relocation_section.name!r} has an invalid target section")
        target = sections[relocation_section.info]
        if not (target.flags & SHF_ALLOC):
            continue
        if relocation_section.section_type != SHT_RELA:
            raise RelocationAuditError(f"allocated target {target.name} uses unsupported REL relocations instead of RELA")
        if relocation_section.entry_size != 24 or relocation_section.size % 24:
            raise RelocationAuditError(f"relocation section {relocation_section.name!r} has an invalid RELA layout")
        if relocation_section.link not in symbol_tables:
            raise RelocationAuditError(f"relocation section {relocation_section.name!r} has no valid static symbol table")
        symbols = symbol_tables[relocation_section.link]
        raw_relocations = _bounded_slice(data, relocation_section.offset, relocation_section.size, f"relocation section {relocation_section.name}")
        for offset in range(0, len(raw_relocations), 24):
            relocation_count += 1
            relocation_offset, info, addend = struct.unpack_from("<QQq", raw_relocations, offset)
            symbol_index = info >> 32
            relocation_type = info & 0xFFFFFFFF
            if symbol_index >= len(symbols):
                raise RelocationAuditError(f"relocation at 0x{relocation_offset:X} references an invalid symbol index")
            symbol = symbols[symbol_index]
            if symbol.section_index == SHN_UNDEF:
                raise RelocationAuditError(f"relocation at 0x{relocation_offset:X} references undefined symbol {symbol.name!r}")

            if relocation_type in PC_RELATIVE_TYPES:
                relocation_name, width = PC_RELATIVE_TYPES[relocation_type]
                if not (target.address <= relocation_offset and relocation_offset + width <= target.address + target.size):
                    raise RelocationAuditError(f"{relocation_name} relocation at 0x{relocation_offset:X} lies outside {target.name}")
                if target.name == ".kernel_header":
                    raise RelocationAuditError("kernel header contains an unexpected PC-relative relocation")
                pc_relative_count += 1
                continue

            if relocation_type == R_X86_64_64:
                width = 8
                if not (target.address <= relocation_offset and relocation_offset + width <= target.address + target.size):
                    raise RelocationAuditError(f"R_X86_64_64 relocation at 0x{relocation_offset:X} lies outside {target.name}")
                record = (target.name, relocation_offset, symbol.name)
                # Some linkers retain an R_X86_64_64 reference to a local
                # STT_SECTION symbol instead of the named kernel_entry symbol.
                # Accept that representation only when the .text section symbol
                # plus its RELA addend resolves exactly to kernel_entry.
                entry_section_relocation = (
                    target.name == ".kernel_header"
                    and relocation_offset == 0x10
                    and symbol.name == ""
                    and symbol.symbol_type == STT_SECTION
                    and symbol.section_index == text_section.index
                    and symbol.value == text_section.address
                    and symbol.value + addend == kernel_entry_symbol.value
                )
                if entry_section_relocation:
                    record = (target.name, relocation_offset, "kernel_entry")
                if record not in EXPECTED_HEADER_ABSOLUTE:
                    raise RelocationAuditError(
                        f"unsupported absolute relocation: section={target.name} offset=0x{relocation_offset:X} symbol={symbol.name!r}"
                    )
                if record in found_absolute:
                    raise RelocationAuditError(f"duplicate approved header relocation for {record[2]}")
                if record == (".kernel_header", 0x10, "kernel_entry"):
                    if not entry_section_relocation:
                        if (symbol.name != "kernel_entry"
                                or symbol.section_index != text_section.index
                                or symbol.value != kernel_entry_symbol.value):
                            raise RelocationAuditError("kernel header entry relocation does not resolve to kernel_entry")
                        if addend != 0:
                            raise RelocationAuditError(
                                f"approved header relocation for kernel_entry has nonzero addend {addend}"
                            )
                elif record == (".kernel_header", 0x18, "__kernel_memory_size"):
                    if (symbol.name != "__kernel_memory_size"
                            or symbol.section_index != SHN_ABS
                            or symbol.value != memory_size):
                        raise RelocationAuditError("kernel header size relocation does not resolve to __kernel_memory_size")
                    if addend != 0:
                        raise RelocationAuditError(
                            f"approved header relocation for __kernel_memory_size has nonzero addend {addend}"
                        )
                found_absolute.add(record)
                continue

            name = {
                0: "R_X86_64_NONE",
                8: "R_X86_64_RELATIVE",
                9: "R_X86_64_GOTPCREL",
                10: "R_X86_64_32",
                11: "R_X86_64_32S",
            }.get(relocation_type, f"R_X86_64_{relocation_type}")
            raise RelocationAuditError(
                f"unsupported relocation type {name} in allocated section {target.name} at 0x{relocation_offset:X} for {symbol.name!r}"
            )

    missing = EXPECTED_HEADER_ABSOLUTE - found_absolute
    if missing:
        rendered = ", ".join(f"{section}+0x{offset:X}:{symbol}" for section, offset, symbol in sorted(missing))
        raise RelocationAuditError("linked ELF is missing approved image-header relocation records: " + rendered)
    if relocation_count < len(EXPECTED_HEADER_ABSOLUTE):
        raise RelocationAuditError("linked ELF does not retain the expected relocation records; link with --emit-relocs")

    return RelocationSummary(
        pc_relative_count=pc_relative_count,
        absolute_header_count=len(found_absolute),
        relocation_count=relocation_count,
        kernel_entry=kernel_entry_symbol.value,
        file_end=file_end,
        memory_size=memory_size,
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("elf", type=Path, help="linked ELF64 kernel image produced with --emit-relocs")
    args = parser.parse_args()
    try:
        summary = audit_elf(args.elf.read_bytes())
    except (OSError, struct.error, RelocationAuditError) as exc:
        print(f"[FAIL] ELF relocation audit: {exc}", file=sys.stderr)
        return 1
    print(
        "ELF relocation audit passed: "
        f"{summary.pc_relative_count} PC-relative relocations, "
        f"{summary.absolute_header_count} approved image-header absolute relocations, "
        f"{summary.relocation_count} total retained relocations; "
        f"kernel_entry=0x{summary.kernel_entry:X}, file_end=0x{summary.file_end:X}, "
        f"runtime_size=0x{summary.memory_size:X}."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
