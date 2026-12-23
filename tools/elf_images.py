"""Small ELF64 programs for the emulator tests."""
from __future__ import annotations

import struct

PT_LOAD = 1
PF_R = 4
PF_X = 1
ET_EXEC = 2
EM_X86_64 = 62
EV_CURRENT = 1
EHDR_SIZE = 64
PHDR_SIZE = 56
PF_W = 2
PT_INTERP = 3
PT_DYNAMIC = 2
ET_DYN = 3
DT_JMPREL = 23
DT_RELA = 7
DT_RELASZ = 8
RELA_ENTRY_SIZE = 24
DT_RELAENT = 9
DT_NULL = 0
R_X86_64_RELATIVE = 8

DEFAULT_LOAD = {
    "p_type": PT_LOAD,
    "p_flags": PF_R | PF_X,
    "p_offset": 0x1000,
    "p_vaddr": 0x400000,
    "p_filesz": 1,
    "p_memsz": 16,
    "p_align": 0x1000,
}


def make_elf(*, loads=None, entry=0x400000, phdr_types=None, phnum=None, image_size=0x1001) -> bytearray:
    """Build a compact ELF64 fixture with one file-backed page and a PHDR table."""
    rows = list(loads if loads is not None else [DEFAULT_LOAD])
    if phdr_types is not None:
        rows = [dict(DEFAULT_LOAD, p_type=t) for t in phdr_types]
    count = len(rows) if phnum is None else phnum
    image = bytearray(image_size)
    image[:16] = b"\x7fELF" + bytes((2, 1, 1, 0, 0)) + bytes(7)
    struct.pack_into(
        "<HHIQQQIHHHHHH", image, 16,
        ET_EXEC, EM_X86_64, EV_CURRENT,
        entry, EHDR_SIZE, 0, 0,
        EHDR_SIZE, PHDR_SIZE, count, EHDR_SIZE, 0, 0,
    )
    for index, row in enumerate(rows):
        struct.pack_into(
            "<IIQQQQQQ", image, EHDR_SIZE + index * PHDR_SIZE,
            row.get("p_type", PT_LOAD), row.get("p_flags", PF_R | PF_X),
            row.get("p_offset", 0x1000), row.get("p_vaddr", 0x400000), 0,
            row.get("p_filesz", 1), row.get("p_memsz", 16), row.get("p_align", 0x1000),
        )
    if len(image) > 0x1000:
        image[0x1000] = 0xC3
    if len(image) > 0x1001:
        image[0x1001] = 0x90
    return image


def make_dynamic_pie(*, interpreter=b"/lib64/ld-linux-x86-64.so.2\x00", include_dynamic=True, load_origin=0, relative_relocation=True, main_jmprel=False, addend=0x1234):
    text = dict(
        DEFAULT_LOAD, p_type=1, p_offset=0, p_vaddr=load_origin,
        p_filesz=0x1000, p_memsz=0x1000, p_align=0x1000,
        p_flags=PF_R | PF_X,
    )
    data = dict(
        DEFAULT_LOAD, p_type=1, p_offset=0x2000, p_vaddr=load_origin + 0x2000,
        p_filesz=0x100, p_memsz=0x100, p_align=0x1000,
        p_flags=PF_R | PF_W,
    )
    rows = [text, data]
    if interpreter is not None:
        rows.append(dict(
            DEFAULT_LOAD, p_type=PT_INTERP, p_flags=PF_R,
            p_offset=0x300, p_vaddr=load_origin + 0x300,
            p_filesz=len(interpreter), p_memsz=len(interpreter), p_align=1,
        ))
    if include_dynamic:
        dynamic_size = 64 if relative_relocation else 32
        dynamic_start = 0x2080
        if main_jmprel:
            dynamic_start -= 16
            dynamic_size += 16
        rows.append(dict(
            DEFAULT_LOAD, p_type=PT_DYNAMIC, p_flags=PF_R | PF_W,
            p_offset=dynamic_start, p_vaddr=load_origin + dynamic_start,
            p_filesz=dynamic_size, p_memsz=dynamic_size, p_align=8,
        ))
    image = make_elf(loads=rows, entry=load_origin + 0x200, image_size=0x3000)
    struct.pack_into("<H", image, 16, ET_DYN)
    if interpreter is not None:
        image[0x300:0x300 + len(interpreter)] = interpreter
    if main_jmprel:
        if not include_dynamic or not relative_relocation or interpreter is None:
            raise ValueError("JMPREL probe requires a dynamic main with RELA")
        # A table the kernel must leave alone.
        struct.pack_into("<QQ", image, 0x2070, DT_JMPREL, load_origin + 0x20E0)
    if include_dynamic and relative_relocation:
        struct.pack_into(
            "<QQQQ", image, 0x2080,
            DT_RELA, load_origin + 0x20C0,
            DT_RELASZ, RELA_ENTRY_SIZE,
        )
        struct.pack_into("<QQ", image, 0x20A0, DT_RELAENT, RELA_ENTRY_SIZE)
        struct.pack_into("<QQ", image, 0x20B0, DT_NULL, 0)
        struct.pack_into(
            "<QQq", image, 0x20C0,
            load_origin + 0x2040, R_X86_64_RELATIVE, addend,
        )
    return image
