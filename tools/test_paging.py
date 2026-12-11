#!/usr/bin/env python3
"""Reference tests for the read-only x86-64 page-table walker policy."""
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PAGING_ASM = (ROOT / "kernel/mm/paging.asm").read_text(encoding="utf-8")

PRESENT = 1 << 0
WRITABLE = 1 << 1
USER = 1 << 2
HUGE_OR_PAT = 1 << 7
NX = 1 << 63

RESULT_PRESENT = 1 << 0
RESULT_WRITABLE = 1 << 1
RESULT_USER = 1 << 2
RESULT_NX = 1 << 3

ADDR_FIELD_MASK = 0x000F_FFFF_FFFF_F000

ERR_NONE = 0
ERR_INPUT = 1
ERR_NONCANONICAL = 5
ERR_RESOLVER = 6
ERR_NOT_PRESENT = 7
ERR_RESERVED = 8
ERR_ALIGNMENT = 9
ERR_UNSUPPORTED = 4


@dataclass(frozen=True)
class Context:
    root: int
    levels: int = 4
    physical_bits: int = 48
    virtual_bits: int = 48
    nxe: bool = True
    page_1g: bool = True
    valid: bool = True


@dataclass(frozen=True)
class Result:
    physical_address: int
    page_size: int
    leaf_entry: int
    effective_flags: int


class WalkError(Exception):
    def __init__(self, code: int):
        super().__init__(f"paging walk error {code}")
        self.code = code


def canonical(address: int, width: int) -> bool:
    if address < 0 or address >= (1 << 64) or width not in (48, 57):
        return False
    sign = (address >> (width - 1)) & 1
    upper = address >> width
    return upper == ((1 << (64 - width)) - 1 if sign else 0)


def walk(context: Context, virtual: int, tables: dict[int, list[int]], aliases: dict[int, int]) -> Result:
    if not context.valid or context.levels not in (4, 5):
        raise WalkError(ERR_UNSUPPORTED)
    if context.physical_bits < 32 or context.physical_bits > 52:
        raise WalkError(ERR_UNSUPPORTED)
    if context.virtual_bits not in (48, 57) or context.levels != (5 if context.virtual_bits == 57 else 4):
        raise WalkError(ERR_UNSUPPORTED)
    if context.root & 0xFFF:
        raise WalkError(ERR_ALIGNMENT)
    if context.root >= (1 << context.physical_bits):
        raise WalkError(ERR_UNSUPPORTED)
    if not canonical(virtual, context.virtual_bits):
        raise WalkError(ERR_NONCANONICAL)

    physical_mask = ((1 << context.physical_bits) - 1) & ~0xFFF
    table_physical = context.root
    effective = RESULT_PRESENT | RESULT_WRITABLE | RESULT_USER

    for level in range(context.levels, 0, -1):
        alias = aliases.get(table_physical)
        if alias is None:
            raise WalkError(ERR_RESOLVER)
        if (alias == 0 or alias & 0xFFF or alias > (1 << 64) - 1 - 0xFFF
                or not canonical(alias, context.virtual_bits)
                or not canonical(alias + 0xFFF, context.virtual_bits)):
            raise WalkError(ERR_ALIGNMENT if alias and (alias & 0xFFF) else ERR_RESOLVER)
        entries = tables.get(alias)
        if entries is None or len(entries) != 512:
            raise WalkError(ERR_RESOLVER)
        shift = 12 + 9 * (level - 1)
        entry = entries[(virtual >> shift) & 0x1FF]
        if not (entry & PRESENT):
            raise WalkError(ERR_NOT_PRESENT)
        if entry & NX:
            if not context.nxe:
                raise WalkError(ERR_RESERVED)
            effective |= RESULT_NX
        if not (entry & WRITABLE):
            effective &= ~RESULT_WRITABLE
        if not (entry & USER):
            effective &= ~RESULT_USER

        address_field = entry & ADDR_FIELD_MASK
        if address_field & ~physical_mask:
            raise WalkError(ERR_RESERVED)

        huge = level > 1 and bool(entry & HUGE_OR_PAT)
        if huge:
            if level == 3 and not context.page_1g:
                raise WalkError(ERR_UNSUPPORTED)
            if level not in (2, 3):
                raise WalkError(ERR_RESERVED)
            page_size = 1 << shift
            reserved_alignment = (page_size - 1) & ~0x1FFF  # bit 12 is large-page PAT
            if entry & reserved_alignment:
                raise WalkError(ERR_RESERVED)
            base = address_field & ~(page_size - 1)
            return Result(base | (virtual & (page_size - 1)), page_size, entry, effective)

        if level == 1:
            page_size = 4096
            base = address_field
            return Result(base | (virtual & 0xFFF), page_size, entry, effective)

        table_physical = address_field

    raise WalkError(ERR_NOT_PRESENT)


def table() -> list[int]:
    return [0] * 512


def setup_path(virtual: int, levels: int = 4, first_phys: int = 0x1000):
    tables: dict[int, list[int]] = {}
    aliases: dict[int, int] = {}
    level_phys: dict[int, int] = {}
    current = first_phys
    next_phys = first_phys + 0x1000
    for level in range(levels, 1, -1):
        rows = table()
        alias = 0xFFFF_8000_0000_0000 + (current * 0x1000)
        tables[alias] = rows
        aliases[current] = alias
        level_phys[level] = current
        shift = 12 + 9 * (level - 1)
        index = (virtual >> shift) & 0x1FF
        rows[index] = next_phys | PRESENT | WRITABLE | USER
        current = next_phys
        next_phys += 0x1000
    rows = table()
    alias = 0xFFFF_8000_0000_0000 + (current * 0x1000)
    tables[alias] = rows
    aliases[current] = alias
    level_phys[1] = current
    return first_phys, tables, aliases, rows, (virtual >> 12) & 0x1FF, level_phys


def run() -> None:
    assert "and rax, -4096" in PAGING_ASM
    assert "mov r11, 0x000FFFFFFFFFF000" in PAGING_ASM
    assert "and rax, 0x000FFFFFFFFFF000" not in PAGING_ASM
    assert "and rdx, 0x000FFFFFFFFFF000" not in PAGING_ASM
    # Four-level 4 KiB translation and effective permission accumulation.
    virtual = 0x0000_1234_5678_9ABC
    root, tables, aliases, leaf_table, leaf_index, _levels = setup_path(virtual)
    leaf_table[leaf_index] = 0x345000 | PRESENT | WRITABLE | USER
    result = walk(Context(root=root), virtual, tables, aliases)
    assert result.physical_address == 0x345ABC
    assert result.page_size == 4096
    assert result.effective_flags == (RESULT_PRESENT | RESULT_WRITABLE | RESULT_USER)

    # An ancestor can remove write/user rights; a leaf NX bit is accumulated.
    root2, tables2, aliases2, leaf2, index2, _levels2 = setup_path(virtual)
    root_alias = aliases2[root2]
    tables2[root_alias][(virtual >> 39) & 0x1FF] &= ~USER
    leaf2[index2] = 0x456000 | PRESENT | NX
    result = walk(Context(root=root2), virtual, tables2, aliases2)
    assert not (result.effective_flags & RESULT_WRITABLE)
    assert not (result.effective_flags & RESULT_USER)
    assert result.effective_flags & RESULT_NX

    # Huge-page leaves at PD and PDPT levels, with address offsets preserved.
    v2m = 0x0000_0020_1234_5678
    root3, tables3, aliases3, _leaf3, _idx3, levels3 = setup_path(v2m)
    # Promote the PD entry to a 2 MiB leaf: remove PT from the walk.
    pd_phys = levels3[2]
    pd_alias = aliases3[pd_phys]
    pd_index = (v2m >> 21) & 0x1FF
    tables3[pd_alias][pd_index] = 0x800000 | PRESENT | WRITABLE | HUGE_OR_PAT
    result = walk(Context(root=root3), v2m, tables3, aliases3)
    assert result.page_size == (1 << 21)
    assert result.physical_address == 0x800000 | (v2m & ((1 << 21) - 1))

    v1g = 0x0000_0040_2345_6789
    root4, tables4, aliases4, _leaf4, _idx4, levels4 = setup_path(v1g)
    pdpt_phys = levels4[3]
    pdpt_alias = aliases4[pdpt_phys]
    pdpt_index = (v1g >> 30) & 0x1FF
    tables4[pdpt_alias][pdpt_index] = 0x40000000 | PRESENT | HUGE_OR_PAT
    result = walk(Context(root=root4), v1g, tables4, aliases4)
    assert result.page_size == (1 << 30)
    assert result.physical_address == 0x40000000 | (v1g & ((1 << 30) - 1))

    # Five-level canonical address walk.
    v5 = 0x0001_0000_1234_5000
    root5, tables5, aliases5, leaf5, idx5, _levels5 = setup_path(v5, levels=5, first_phys=0x9000)
    leaf5[idx5] = 0x900000 | PRESENT | WRITABLE
    result = walk(Context(root=root5, levels=5, virtual_bits=57), v5, tables5, aliases5)
    assert result.physical_address == 0x900000

    # Reject noncanonical addresses, absent PTEs, missing aliases, NX without
    # NXE, out-of-width physical bits, malformed large-page alignment, and
    # unsupported 1 GiB leaves.
    for address, width, levels in ((0x0000_8000_0000_0000, 48, 4),
                                   (0x0200_0000_0000_0000, 57, 5)):
        ctx = Context(root=0x1000, levels=levels, virtual_bits=width)
        try:
            walk(ctx, address, {}, {})
        except WalkError as exc:
            assert exc.code == ERR_NONCANONICAL
        else:
            raise AssertionError("noncanonical linear address was accepted")

    root6, tables6, aliases6, leaf6, idx6, _levels6 = setup_path(virtual)
    leaf6[idx6] = 0
    try:
        walk(Context(root=root6), virtual, tables6, aliases6)
    except WalkError as exc:
        assert exc.code == ERR_NOT_PRESENT
    else:
        raise AssertionError("non-present PTE was accepted")

    try:
        walk(Context(root=0x1000), virtual, {}, {})
    except WalkError as exc:
        assert exc.code == ERR_RESOLVER
    else:
        raise AssertionError("missing table resolver mapping was accepted")

    root7, tables7, aliases7, leaf7, idx7, _levels7 = setup_path(virtual)
    leaf7[idx7] = 0x123000 | PRESENT | NX
    try:
        walk(Context(root=root7, nxe=False), virtual, tables7, aliases7)
    except WalkError as exc:
        assert exc.code == ERR_RESERVED
    else:
        raise AssertionError("NX was accepted while NXE was disabled")

    root8, tables8, aliases8, leaf8, idx8, _levels8 = setup_path(virtual)
    leaf8[idx8] = (1 << 50) | PRESENT
    try:
        walk(Context(root=root8, physical_bits=36), virtual, tables8, aliases8)
    except WalkError as exc:
        assert exc.code == ERR_RESERVED
    else:
        raise AssertionError("out-of-width physical address bits were accepted")

    root9, tables9, aliases9, _leaf9, _idx9, levels9 = setup_path(v2m)
    pd_phys = levels9[2]
    pd_alias = aliases9[pd_phys]
    pd_index = (v2m >> 21) & 0x1FF
    tables9[pd_alias][pd_index] = 0x802000 | PRESENT | HUGE_OR_PAT
    try:
        walk(Context(root=root9), v2m, tables9, aliases9)
    except WalkError as exc:
        assert exc.code == ERR_RESERVED
    else:
        raise AssertionError("misaligned huge-page address was accepted")

    root10, tables10, aliases10, _leaf10, _idx10, levels10 = setup_path(v1g)
    pdpt_phys = levels10[3]
    pdpt_alias = aliases10[pdpt_phys]
    pdpt_index = (v1g >> 30) & 0x1FF
    tables10[pdpt_alias][pdpt_index] = 0x40000000 | PRESENT | HUGE_OR_PAT
    try:
        walk(Context(root=root10, page_1g=False), v1g, tables10, aliases10)
    except WalkError as exc:
        assert exc.code == ERR_UNSUPPORTED
    else:
        raise AssertionError("unsupported 1 GiB page was accepted")

    # Corrupt context metadata must not mix four-level and five-level widths.
    for bad_context in (Context(root=0x1000, levels=4, virtual_bits=57),
                        Context(root=0x1000, levels=5, virtual_bits=48),
                        Context(root=0x1000, physical_bits=53)):
        try:
            walk(bad_context, virtual, {}, {})
        except WalkError as exc:
            assert exc.code == ERR_UNSUPPORTED
        else:
            raise AssertionError("inconsistent paging context was accepted")
    try:
        walk(Context(root=0x1001), virtual, {}, {})
    except WalkError as exc:
        assert exc.code == ERR_ALIGNMENT
    else:
        raise AssertionError("unaligned CR3 root was accepted")
    try:
        walk(Context(root=1 << 40, physical_bits=36), virtual, {}, {})
    except WalkError as exc:
        assert exc.code == ERR_UNSUPPORTED
    else:
        raise AssertionError("out-of-range CR3 root was accepted")

    # A resolver alias must be canonical and page aligned.
    root11, tables11, aliases11, leaf11, idx11, _levels11 = setup_path(virtual)
    leaf11[idx11] = 0x777000 | PRESENT
    bad_aliases = dict(aliases11)
    bad_aliases[root11] = 0xFFFF_8000_0000_0001
    try:
        walk(Context(root=root11), virtual, tables11, bad_aliases)
    except WalkError as exc:
        assert exc.code == ERR_ALIGNMENT
    else:
        raise AssertionError("unaligned resolver alias was accepted")

    print("Paging reference tests passed: 4/5-level walks, permission aggregation, 4 KiB/2 MiB/1 GiB leaves, canonicality, resolver, NX, physical-width, and reserved-bit guards.")


if __name__ == "__main__":
    run()
