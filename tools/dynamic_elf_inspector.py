#!/usr/bin/env python3
"""Bounded inventory of ELF64 dynamic dependencies and relocation formats."""
from __future__ import annotations

import struct
from collections import Counter
from dataclasses import dataclass
from typing import Iterable

from elf64_model import (
    ELF64_EHDR_SIZE, ELF64_ET_DYN, ELF64_ET_EXEC, ELF64_EM_X86_64,
    ELF64_EV_CURRENT, ELF64_PHDR_SIZE, ELF64_MAX_PHDRS,
)

PT_LOAD = 1
PT_DYNAMIC = 2
PT_TLS = 7

DT_NULL = 0
DT_NEEDED = 1
DT_PLTRELSZ = 2
DT_HASH = 4
DT_STRTAB = 5
DT_SYMTAB = 6
DT_RELA = 7
DT_RELASZ = 8
DT_RELAENT = 9
DT_STRSZ = 10
DT_SYMENT = 11
DT_REL = 17
DT_RELSZ = 18
DT_RELENT = 19
DT_PLTREL = 20
DT_TEXTREL = 22
DT_JMPREL = 23
DT_GNU_HASH = 0x6FFFFEF5
DT_RELRSZ = 35
DT_RELR = 36
DT_RELRENT = 37
DT_RELACOUNT = 0x6FFFFFF9
DT_RELA_FORMAT = 7
RELA_SIZE = 24
SYMBOL_SIZE = 24
MAX_DYNAMIC_ENTRIES = 4096
MAX_RELR_TARGETS = 4096
MAX_RELOCATIONS = 1_000_000
MAX_STRING_TABLE = 16 * 1024 * 1024
MAX_HASH_WORDS = 1_000_000

RELOCATION_NAMES = {
    0: "R_X86_64_NONE",
    1: "R_X86_64_64",
    2: "R_X86_64_PC32",
    6: "R_X86_64_GLOB_DAT",
    7: "R_X86_64_JUMP_SLOT",
    8: "R_X86_64_RELATIVE",
    16: "R_X86_64_DTPMOD64",
    17: "R_X86_64_DTPOFF64",
    18: "R_X86_64_TPOFF64",
    36: "R_X86_64_TLSDESC",
    37: "R_X86_64_IRELATIVE",
}


@dataclass(frozen=True)
class DynamicContract:
    needed: tuple[str, ...]
    rela_types: tuple[tuple[str, int], ...]
    plt_types: tuple[tuple[str, int], ...]
    max_symbol_index: int
    symbol_table: bool
    symbol_entry_size: int | None
    hash_tables: tuple[str, ...]
    has_rel: bool
    has_relr: bool
    relr_targets: tuple[int, ...]
    has_textrel: bool
    has_tls: bool
    plt_format: str
    dynamic_entries: int

    @staticmethod
    def _format_types(rows: tuple[tuple[str, int], ...]) -> str:
        return "none" if not rows else ",".join(f"{name}:{count}" for name, count in rows)

    def report(self) -> str:
        needed = "none" if not self.needed else ",".join(self.needed)
        hashes = "none" if not self.hash_tables else ",".join(self.hash_tables)
        symbols = "none" if not self.symbol_table else f"yes/{self.symbol_entry_size}"
        return (
            f"DT_NEEDED=[{needed}] "
            f"DT_RELA={self._format_types(self.rela_types)} "
            f"DT_JMPREL({self.plt_format})={self._format_types(self.plt_types)} "
            f"max_sym={self.max_symbol_index} SYMTAB={symbols} HASH={hashes} "
            f"REL={'yes' if self.has_rel else 'no'} "
            f"RELR={'yes' if self.has_relr else 'no'} "
            f"RELR_targets={len(self.relr_targets)} "
            f"TEXTREL={'yes' if self.has_textrel else 'no'} "
            f"PT_TLS={'yes' if self.has_tls else 'no'}"
        )


def _relocation_rows(data: memoryview, offset: int, size: int) -> tuple[tuple[tuple[str, int], ...], int]:
    if size % RELA_SIZE:
        raise ValueError("ELF64 RELA table size is not a whole number of entries")
    count = size // RELA_SIZE
    if count > MAX_RELOCATIONS:
        raise ValueError("ELF64 RELA table exceeds the inspection count bound")
    totals: Counter[str] = Counter()
    max_symbol = 0
    for index in range(count):
        _target, info, _addend = struct.unpack_from("<QQq", data, offset + index * RELA_SIZE)
        relocation_type = info & 0xFFFFFFFF
        symbol_index = info >> 32
        name = RELOCATION_NAMES.get(relocation_type, f"R_X86_64_{relocation_type}")
        totals[name] += 1
        max_symbol = max(max_symbol, symbol_index)
    return tuple(sorted(totals.items())), max_symbol


def _relr_targets(data: memoryview, offset: int, size: int,
                  loads: list[tuple[int, int, int, int]]) -> tuple[int, ...]:
    """Expand ELF64 address and bitmap entries without applying any writes."""
    targets: dict[int, None] = {}
    cursor = None

    def emit(address: int) -> None:
        if address % 8 or address + 8 > 1 << 64:
            raise ValueError("unaligned or overflowing RELR target")
        if address in targets:
            raise ValueError("duplicate RELR target")
        if len(targets) >= MAX_RELR_TARGETS:
            raise ValueError("expanded RELR target count exceeds inspection bound")
        if sum(start <= address and address + 8 <= start + length
               for _, start, _, length in loads) != 1:
            raise ValueError("RELR target requires exactly one PT_LOAD memory range")
        targets[address] = None

    for pos in range(offset, offset + size, 8):
        word, = struct.unpack_from("<Q", data, pos)
        if not word & 1:
            emit(word)
            cursor = word + 8
        else:
            if cursor is None:
                raise ValueError("RELR bitmap before initial address")
            if cursor + 63 * 8 > 1 << 64:
                raise ValueError("RELR bitmap cursor overflow")
            for bit in range(1, 64):
                if word & (1 << bit):
                    emit(cursor + (bit - 1) * 8)
            cursor += 63 * 8
    return tuple(targets)


def inspect_dynamic_contract(image: bytes | bytearray | memoryview) -> DynamicContract:
    """Inventory bounded PT_DYNAMIC metadata without authorizing execution."""
    data = memoryview(image)
    if len(data) < ELF64_EHDR_SIZE or bytes(data[:4]) != b"\x7fELF":
        raise ValueError("truncated or invalid ELF64 image")
    if bytes(data[4:7]) != bytes((2, 1, 1)):
        raise ValueError("unsupported ELF64 class, byte order or version")
    (
        elf_type, machine, version, _entry, phoff, _shoff, flags,
        ehsize, phentsize, phnum, _shentsize, _shnum, _shstrndx,
    ) = struct.unpack_from("<HHIQQQIHHHHHH", data, 16)
    if elf_type not in (ELF64_ET_DYN, ELF64_ET_EXEC) or machine != ELF64_EM_X86_64:
        raise ValueError("only x86-64 ET_EXEC/ET_DYN images can be inspected")
    if version != ELF64_EV_CURRENT or flags != 0 or ehsize != ELF64_EHDR_SIZE:
        raise ValueError("invalid ELF64 header fields")
    if phentsize != ELF64_PHDR_SIZE or phnum == 0 or phnum > ELF64_MAX_PHDRS:
        raise ValueError("invalid ELF64 program-header table")
    ph_end = phoff + phnum * ELF64_PHDR_SIZE
    if ph_end < phoff or ph_end > len(data):
        raise ValueError("ELF64 program-header table exceeds the image")

    loads: list[tuple[int, int, int, int]] = []
    dynamic: tuple[int, int, int] | None = None
    tls = False
    for index in range(phnum):
        off = phoff + index * ELF64_PHDR_SIZE
        p_type, _p_flags, p_offset, p_vaddr, _p_paddr, p_filesz, p_memsz, _p_align = (
            struct.unpack_from("<IIQQQQQQ", data, off)
        )
        if p_type == PT_LOAD:
            file_end = p_offset + p_filesz
            mem_end = p_vaddr + p_memsz
            if file_end < p_offset or file_end > len(data) or mem_end > 1 << 64 or p_filesz > p_memsz:
                raise ValueError("invalid PT_LOAD extent")
            loads.append((p_offset, p_vaddr, p_filesz, p_memsz))
        elif p_type == PT_DYNAMIC:
            if dynamic is not None or p_filesz > p_memsz or p_filesz == 0 or p_filesz % 16:
                raise ValueError("invalid or duplicate PT_DYNAMIC")
            end = p_offset + p_filesz
            if end < p_offset or end > len(data):
                raise ValueError("PT_DYNAMIC exceeds the image")
            dynamic = (p_offset, p_filesz, p_vaddr)
        elif p_type == PT_TLS:
            tls = True
    if not loads or dynamic is None:
        raise ValueError("ELF image lacks PT_LOAD or PT_DYNAMIC")

    def va_to_offset(address: int, size: int, what: str) -> int:
        end = address + size
        if end > 1 << 64:
            raise ValueError(f"{what} virtual range overflows")
        matches = [
            p_offset + (address - p_vaddr)
            for p_offset, p_vaddr, p_filesz, _p_memsz in loads
            if address >= p_vaddr and end <= p_vaddr + p_filesz
        ]
        if len(matches) != 1:
            raise ValueError(f"{what} is not covered by exactly one file-backed PT_LOAD")
        result = matches[0]
        if result + size < result or result + size > len(data):
            raise ValueError(f"{what} file range exceeds the image")
        return result

    dyn_offset, dyn_size, dyn_va = dynamic
    if va_to_offset(dyn_va, dyn_size, "PT_DYNAMIC") != dyn_offset:
        raise ValueError("PT_DYNAMIC file and virtual ranges disagree")
    entry_count = dyn_size // 16
    if entry_count > MAX_DYNAMIC_ENTRIES:
        raise ValueError("PT_DYNAMIC exceeds the inspection entry bound")
    values: dict[int, int] = {}
    needed_offsets: list[int] = []
    terminated = False
    known_singletons = {
        DT_PLTRELSZ, DT_HASH, DT_STRTAB, DT_SYMTAB, DT_RELA, DT_RELASZ,
        DT_RELAENT, DT_STRSZ, DT_SYMENT, DT_REL, DT_RELSZ, DT_RELENT,
        DT_PLTREL, DT_TEXTREL, DT_JMPREL, DT_GNU_HASH, DT_RELRSZ,
        DT_RELR, DT_RELRENT, DT_RELACOUNT,
    }
    for index in range(entry_count):
        tag, value = struct.unpack_from("<qQ", data, dyn_offset + index * 16)
        if tag == DT_NULL:
            terminated = True
            entry_count = index + 1
            break
        if tag == DT_NEEDED:
            needed_offsets.append(value)
            continue
        if tag in known_singletons:
            if tag in values:
                raise ValueError(f"duplicate dynamic tag {tag}")
            values[tag] = value
    if not terminated:
        raise ValueError("PT_DYNAMIC has no DT_NULL terminator")

    string_table = None
    if DT_STRTAB in values or DT_STRSZ in values or needed_offsets:
        if DT_STRTAB not in values or DT_STRSZ not in values:
            raise ValueError("DT_STRTAB and DT_STRSZ must appear together")
        string_size = values[DT_STRSZ]
        if string_size == 0 or string_size > MAX_STRING_TABLE:
            raise ValueError("DT_STRSZ is outside the inspection bound")
        string_offset = va_to_offset(values[DT_STRTAB], string_size, "DT_STRTAB")
        string_table = data[string_offset:string_offset + string_size]

    needed: list[str] = []
    for name_offset in needed_offsets:
        if string_table is None or name_offset >= len(string_table):
            raise ValueError("DT_NEEDED name offset exceeds DT_STRTAB")
        end = bytes(string_table).find(b"\0", name_offset)
        if end < 0:
            raise ValueError("DT_NEEDED name is not NUL terminated")
        raw = bytes(string_table[name_offset:end])
        if not raw:
            raise ValueError("DT_NEEDED name is empty")
        needed.append(raw.decode("ascii", "backslashreplace"))

    symbol_tags = (DT_SYMTAB, DT_SYMENT)
    if any(tag in values for tag in symbol_tags) and not all(tag in values for tag in symbol_tags):
        raise ValueError("DT_SYMTAB and DT_SYMENT must appear together")
    symbol_table = DT_SYMTAB in values
    symbol_entry_size = values.get(DT_SYMENT)
    if symbol_table:
        if symbol_entry_size != SYMBOL_SIZE:
            raise ValueError("DT_SYMENT is not the ELF64 symbol size")
        va_to_offset(values[DT_SYMTAB], SYMBOL_SIZE, "DT_SYMTAB")
    hashes: list[str] = []
    if DT_HASH in values:
        hash_offset = va_to_offset(values[DT_HASH], 8, "DT_HASH")
        buckets, chains = struct.unpack_from("<II", data, hash_offset)
        words = buckets + chains
        if buckets > MAX_HASH_WORDS or chains > MAX_HASH_WORDS or words > MAX_HASH_WORDS:
            raise ValueError("DT_HASH dimensions exceed the inspection bound")
        va_to_offset(values[DT_HASH], 8 + words * 4, "DT_HASH")
        hashes.append(f"SYSV(nchain={chains})")
    if DT_GNU_HASH in values:
        hash_offset = va_to_offset(values[DT_GNU_HASH], 16, "DT_GNU_HASH")
        buckets, _symoffset, bloom_words, _shift = struct.unpack_from("<IIII", data, hash_offset)
        if buckets > MAX_HASH_WORDS or bloom_words > MAX_HASH_WORDS or buckets == 0 or bloom_words == 0:
            raise ValueError("DT_GNU_HASH dimensions exceed the inspection bound")
        header_and_arrays = 16 + bloom_words * 8 + buckets * 4
        if header_and_arrays > 16 + MAX_HASH_WORDS * 12:
            raise ValueError("DT_GNU_HASH arrays exceed the inspection bound")
        va_to_offset(values[DT_GNU_HASH], header_and_arrays, "DT_GNU_HASH")
        hashes.append("GNU")

    def table_tags(tags: Iterable[int], label: str) -> bool:
        present = [tag in values for tag in tags]
        if any(present) and not all(present):
            raise ValueError(f"{label} dynamic descriptors are incomplete")
        return all(present)

    has_relr = table_tags((DT_RELR, DT_RELRSZ, DT_RELRENT), "DT_RELR")
    relr_targets = ()
    if has_relr:
        size = values[DT_RELRSZ]
        if values[DT_RELRENT] != 8 or size % 8:
            raise ValueError("invalid ELF64 RELR entry size or table length")
        if size // 8 > MAX_RELR_TARGETS:
            raise ValueError("RELR table exceeds inspection bound")
        if size:
            offset = va_to_offset(values[DT_RELR], size, "DT_RELR")
            relr_targets = _relr_targets(data, offset, size, loads)

    rela_rows: tuple[tuple[str, int], ...] = ()
    max_symbol_index = 0
    rela_tags = (DT_RELA, DT_RELASZ, DT_RELAENT)
    if table_tags(rela_tags, "DT_RELA"):
        if values[DT_RELAENT] != RELA_SIZE:
            raise ValueError("DT_RELAENT is not 24")
        size = values[DT_RELASZ]
        if size:
            rela_offset = va_to_offset(values[DT_RELA], size, "DT_RELA")
            rela_rows, max_symbol_index = _relocation_rows(data, rela_offset, size)
        if values.get(DT_RELACOUNT, 0) > size // RELA_SIZE:
            raise ValueError("DT_RELACOUNT exceeds the DT_RELA entry count")
    elif DT_RELACOUNT in values:
        raise ValueError("DT_RELACOUNT has no DT_RELA descriptor")

    plt_rows: tuple[tuple[str, int], ...] = ()
    plt_format = "none"
    plt_tags = (DT_JMPREL, DT_PLTRELSZ, DT_PLTREL)
    if table_tags(plt_tags, "DT_JMPREL"):
        plt_format = "RELA" if values[DT_PLTREL] == DT_RELA_FORMAT else (
            "REL" if values[DT_PLTREL] == DT_REL else f"tag-{values[DT_PLTREL]}"
        )
        if values[DT_PLTREL] == DT_RELA_FORMAT and values[DT_PLTRELSZ]:
            plt_offset = va_to_offset(values[DT_JMPREL], values[DT_PLTRELSZ], "DT_JMPREL")
            plt_rows, plt_max_symbol = _relocation_rows(data, plt_offset, values[DT_PLTRELSZ])
            max_symbol_index = max(max_symbol_index, plt_max_symbol)
        elif values[DT_PLTREL] == DT_REL and values[DT_PLTRELSZ] % 16:
            raise ValueError("DT_JMPREL REL table size is not a whole number of entries")

    if max_symbol_index:
        if not symbol_table:
            raise ValueError("relocation references symbols but DT_SYMTAB is absent")
        symbol_bytes = (max_symbol_index + 1) * SYMBOL_SIZE
        if symbol_bytes > MAX_RELOCATIONS * SYMBOL_SIZE:
            raise ValueError("referenced dynamic-symbol range exceeds the inspection bound")
        va_to_offset(values[DT_SYMTAB], symbol_bytes, "referenced DT_SYMTAB entries")

    return DynamicContract(
        needed=tuple(needed),
        rela_types=rela_rows,
        plt_types=plt_rows,
        max_symbol_index=max_symbol_index,
        symbol_table=symbol_table,
        symbol_entry_size=symbol_entry_size,
        hash_tables=tuple(hashes),
        has_rel=any(tag in values for tag in (DT_REL, DT_RELSZ, DT_RELENT)),
        has_relr=has_relr,
        relr_targets=relr_targets,
        has_textrel=DT_TEXTREL in values,
        has_tls=tls,
        plt_format=plt_format,
        dynamic_entries=entry_count,
    )
