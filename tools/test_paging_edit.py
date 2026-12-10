#!/usr/bin/env python3
"""Reference tests for read-only x86-64 4-KiB page-map preflight planning."""
from dataclasses import dataclass
from typing import Callable

PRESENT = 1 << 0
WRITABLE = 1 << 1
USER = 1 << 2
HUGE = 1 << 7
NX = 1 << 63
ADDRESS_FIELD = 0x000F_FFFF_FFFF_F000
RESERVED_HIGH = 0x7FF0_0000_0000_0000

MAP_WRITE = 1 << 0
MAP_USER = 1 << 1
MAP_NX = 1 << 2
MAP_LARGE_2M = 1 << 3
MAP_MASK = MAP_WRITE | MAP_USER | MAP_NX | MAP_LARGE_2M

PLAN_VALID = 1 << 0
PLAN_MISSING = 1 << 1

ERR_INPUT = 1
ERR_NONCANONICAL = 5
ERR_RESOLVER = 6
ERR_RESERVED = 8
ERR_ALIGNMENT = 9
ERR_UNSUPPORTED = 4
ERR_MAP_CONFLICT = 11
ERR_MAP_PERMISSION = 12
ERR_MAP_TARGET = 13
ERR_MAP_CONTEXT = 14


@dataclass(frozen=True)
class Context:
    root: int
    levels: int = 4
    physical_bits: int = 48
    virtual_bits: int = 48
    nxe: bool = True
    valid: bool = True


@dataclass(frozen=True)
class Plan:
    virtual_address: int
    physical_address: int
    leaf_entry: int
    parent_table_physical: int
    indices: tuple[int, int, int, int, int]
    level_count: int
    missing_level: int
    map_flags: int
    owner_id: int
    plan_flags: int
    root_physical: int


class PlanError(Exception):
    def __init__(self, code: int):
        super().__init__(f"paging map preflight error {code}")
        self.code = code


def canonical(address: int, width: int) -> bool:
    if not (0 <= address < (1 << 64)) or width not in (48, 57):
        return False
    sign = (address >> (width - 1)) & 1
    upper = address >> width
    expected = (1 << (64 - width)) - 1 if sign else 0
    return upper == expected


def plan_map_4k(
    context: Context,
    virtual: int,
    physical: int,
    flags: int,
    owner_id: int,
    tables: dict[int, list[int]],
    aliases: dict[int, int],
    target_validator: Callable[[int, int, int], bool],
) -> Plan:
    """Validate a 4-KiB mapping and describe, but do not perform, its edits."""
    if not context.valid or context.levels not in (4, 5):
        raise PlanError(ERR_MAP_CONTEXT)
    if context.virtual_bits != (57 if context.levels == 5 else 48):
        raise PlanError(ERR_MAP_CONTEXT)
    if not (32 <= context.physical_bits <= 52):
        raise PlanError(ERR_MAP_CONTEXT)
    if context.root & 0xFFF:
        raise PlanError(ERR_ALIGNMENT)
    if context.root >= (1 << context.physical_bits):
        raise PlanError(ERR_MAP_CONTEXT)
    if flags & ~MAP_MASK or owner_id <= 0:
        raise PlanError(ERR_INPUT)
    leaf_level = 2 if flags & MAP_LARGE_2M else 1
    alignment_mask = 0x1F_FFFF if leaf_level == 2 else 0xFFF
    if (virtual & alignment_mask) or (physical & alignment_mask):
        raise PlanError(ERR_ALIGNMENT)
    if not canonical(virtual, context.virtual_bits):
        raise PlanError(ERR_NONCANONICAL)
    if physical >= (1 << context.physical_bits):
        raise PlanError(ERR_MAP_CONTEXT)
    if (flags & MAP_NX) and not context.nxe:
        raise PlanError(ERR_MAP_CONTEXT)
    if not target_validator(physical, owner_id, flags):
        raise PlanError(ERR_MAP_TARGET)

    physical_mask = ((1 << context.physical_bits) - 1) & ADDRESS_FIELD
    effective_write = True
    effective_user = True
    effective_nx = False
    current_table = context.root
    level_order = list(range(context.levels, 0, -1))
    indices = [(virtual >> (12 + 9 * (level - 1))) & 0x1FF for level in level_order]
    leaf_entry = physical | PRESENT
    if leaf_level == 2:
        leaf_entry |= HUGE
    if flags & MAP_WRITE:
        leaf_entry |= WRITABLE
    if flags & MAP_USER:
        leaf_entry |= USER
    if flags & MAP_NX:
        leaf_entry |= NX

    for ordinal, level in enumerate(level_order):
        alias = aliases.get(current_table)
        if alias is None or alias == 0 or alias & 0xFFF:
            raise PlanError(ERR_RESOLVER)
        if (alias > (1 << 64) - 1 - 0xFFF
                or not canonical(alias, context.virtual_bits)
                or not canonical(alias + 0xFFF, context.virtual_bits)):
            raise PlanError(ERR_RESOLVER)
        entries = tables.get(alias)
        if entries is None or len(entries) != 512:
            raise PlanError(ERR_RESOLVER)
        index = indices[ordinal]
        entry = entries[index]

        if level < leaf_level:
            break
        if not (entry & PRESENT):
            if entry != 0:
                raise PlanError(ERR_RESERVED)
            if (flags & MAP_WRITE) and not effective_write:
                raise PlanError(ERR_MAP_PERMISSION)
            if (flags & MAP_USER) and not effective_user:
                raise PlanError(ERR_MAP_PERMISSION)
            if not (flags & MAP_NX) and effective_nx:
                raise PlanError(ERR_MAP_PERMISSION)
            padded_indices = tuple(indices + [0] * (5 - len(indices)))
            # A 2-MiB request must go through the full commit path even when
            # the PD already exists (missing_level=2, zero new tables).
            missing_level = level if level > leaf_level or leaf_level == 2 else 0
            plan_flags = PLAN_VALID | (PLAN_MISSING if missing_level else 0)
            return Plan(
                virtual, physical, leaf_entry, current_table, padded_indices,
                context.levels, missing_level, flags, owner_id, plan_flags,
                context.root,
            )

        if entry & NX:
            if not context.nxe:
                raise PlanError(ERR_RESERVED)
            effective_nx = True
        if entry & RESERVED_HIGH:
            raise PlanError(ERR_RESERVED)
        address_bits = entry & ADDRESS_FIELD
        if address_bits & ~physical_mask:
            raise PlanError(ERR_RESERVED)

        if level == leaf_level:
            raise PlanError(ERR_MAP_CONFLICT)
        if entry & HUGE:
            if level in (2, 3):
                raise PlanError(ERR_UNSUPPORTED)
            raise PlanError(ERR_RESERVED)

        if not (entry & WRITABLE):
            effective_write = False
        if not (entry & USER):
            effective_user = False
        current_table = address_bits

    raise PlanError(ERR_MAP_CONTEXT)


def table() -> list[int]:
    return [0] * 512


def build_path(virtual: int, levels: int = 4, root: int = 0x1000):
    tables: dict[int, list[int]] = {}
    aliases: dict[int, int] = {}
    level_phys: dict[int, int] = {}
    current = root
    next_phys = root + 0x1000
    for level in range(levels, 1, -1):
        entries = table()
        alias = 0xFFFF_8000_0000_0000 + current
        tables[alias] = entries
        aliases[current] = alias
        level_phys[level] = current
        index = (virtual >> (12 + 9 * (level - 1))) & 0x1FF
        entries[index] = next_phys | PRESENT | WRITABLE | USER
        current = next_phys
        next_phys += 0x1000
    entries = table()
    alias = 0xFFFF_8000_0000_0000 + current
    tables[alias] = entries
    aliases[current] = alias
    level_phys[1] = current
    return tables, aliases, entries, level_phys


def expect(code: int, *args, **kwargs) -> None:
    try:
        plan_map_4k(*args, **kwargs)
    except PlanError as exc:
        assert exc.code == code, (exc.code, code)
    else:
        raise AssertionError(f"expected paging planner error {code}")


def run() -> None:
    virtual = 0x0000_1234_5678_9000
    physical = 0x0045_6000
    owner = 2
    validate = lambda pa, own, flags: pa == physical and own == owner
    context = Context(root=0x1000)

    # A completely absent root entry yields a plan requiring three lower tables.
    empty_root = table()
    root_alias = 0xFFFF_8000_0000_1000
    plan = plan_map_4k(
        context, virtual, physical, MAP_WRITE | MAP_NX, owner,
        {root_alias: empty_root}, {context.root: root_alias}, validate,
    )
    assert plan.plan_flags == (PLAN_VALID | PLAN_MISSING)
    assert plan.missing_level == 4
    assert plan.parent_table_physical == context.root
    assert plan.leaf_entry == physical | PRESENT | WRITABLE | NX
    expected = tuple((virtual >> shift) & 0x1FF for shift in (39, 30, 21, 12))
    assert plan.indices[:4] == expected and plan.indices[4] == 0

    # Fully present ancestor path with a zero PTE needs no intermediate tables.
    tables, aliases, leaf, levels = build_path(virtual)
    plan = plan_map_4k(
        context, virtual, physical, MAP_WRITE, owner, tables, aliases, validate
    )
    assert plan.plan_flags == PLAN_VALID
    assert plan.missing_level == 0
    assert plan.parent_table_physical == levels[1]
    assert plan.indices[3] == ((virtual >> 12) & 0x1FF)
    assert plan.leaf_entry == (physical | PRESENT | WRITABLE)

    # A missing lower table reports the precise first absent level.
    root = table()
    root_alias = 0xFFFF_8000_0000_1000
    pdpt_phys = 0x2000
    pdpt_alias = 0xFFFF_8000_0000_2000
    root[(virtual >> 39) & 0x1FF] = pdpt_phys | PRESENT | WRITABLE
    tables2 = {root_alias: root, pdpt_alias: table()}
    aliases2 = {0x1000: root_alias, pdpt_phys: pdpt_alias}
    plan = plan_map_4k(
        context, virtual, physical, 0, owner, tables2, aliases2, validate
    )
    assert plan.missing_level == 3
    assert plan.parent_table_physical == pdpt_phys

    # Existing nonzero software slots are never overwritten.
    tables, aliases, leaf, levels = build_path(virtual)
    leaf[(virtual >> 12) & 0x1FF] = 0x200
    expect(ERR_RESERVED, context, virtual, physical, 0, owner,
           tables, aliases, validate)

    # Present 4-KiB leaves conflict; 2-MiB/1-GiB huge leaves need demotion.
    tables, aliases, leaf, levels = build_path(virtual)
    leaf[(virtual >> 12) & 0x1FF] = 0x900000 | PRESENT
    expect(ERR_MAP_CONFLICT, context, virtual, physical, 0, owner,
           tables, aliases, validate)
    tables, aliases, _leaf, levels = build_path(virtual)
    pd_alias = aliases[levels[2]]
    tables[pd_alias][(virtual >> 21) & 0x1FF] = 0x800000 | PRESENT | HUGE
    expect(ERR_UNSUPPORTED, context, virtual, physical, 0, owner,
           tables, aliases, validate)

    # Existing ancestors cannot have their permissions widened implicitly.
    tables, aliases, _leaf, levels = build_path(virtual)
    root_alias = aliases[context.root]
    tables[root_alias][(virtual >> 39) & 0x1FF] &= ~WRITABLE
    expect(ERR_MAP_PERMISSION, context, virtual, physical, MAP_WRITE, owner,
           tables, aliases, validate)
    tables, aliases, _leaf, levels = build_path(virtual)
    tables[aliases[context.root]][(virtual >> 39) & 0x1FF] &= ~USER
    expect(ERR_MAP_PERMISSION, context, virtual, physical, MAP_USER, owner,
           tables, aliases, validate)
    tables, aliases, _leaf, levels = build_path(virtual)
    tables[aliases[context.root]][(virtual >> 39) & 0x1FF] |= NX
    expect(ERR_MAP_PERMISSION, context, virtual, physical, 0, owner,
           tables, aliases, validate)

    # Owner and target-policy callback are mandatory.
    tables, aliases, _leaf, _levels = build_path(virtual)
    expect(ERR_MAP_TARGET, context, virtual, physical, 0, owner,
           tables, aliases, lambda *_: False)
    expect(ERR_INPUT, context, virtual, physical, 16, owner,
           tables, aliases, validate)

    # Canonicality, alignment, MAXPHYADDR, NXE, and resolver failures.
    expect(ERR_ALIGNMENT, context, virtual + 1, physical, 0, owner,
           tables, aliases, validate)
    expect(ERR_ALIGNMENT, context, virtual, physical + 1, 0, owner,
           tables, aliases, validate)
    expect(ERR_NONCANONICAL, context, 1 << 47, physical, 0, owner,
           tables, aliases, validate)
    expect(ERR_MAP_CONTEXT, Context(root=0x1000, nxe=False), virtual, physical,
           MAP_NX, owner, tables, aliases, validate)
    expect(ERR_RESOLVER, context, virtual, physical, 0, owner,
           tables, {}, validate)
    noncanonical_alias = 0x0000_8000_0000_0000
    expect(ERR_RESOLVER, context, virtual, physical, 0, owner,
           {noncanonical_alias: table()}, {context.root: noncanonical_alias}, validate)
    expect(ERR_MAP_CONTEXT, Context(root=1 << 48), virtual, physical, 0, owner,
           tables, aliases, validate)

    # Five-level mapping keeps root-to-leaf index order and reports missing PML5.
    virtual5 = 0x0001_0000_1234_5000
    context5 = Context(root=0x9000, levels=5, virtual_bits=57)
    root5 = table()
    alias5 = 0xFFFF_8000_0000_9000
    plan5 = plan_map_4k(
        context5, virtual5, physical, 0, owner,
        {alias5: root5}, {context5.root: alias5}, validate,
    )
    assert plan5.level_count == 5 and plan5.missing_level == 5
    expected5 = tuple((virtual5 >> shift) & 0x1FF for shift in (48, 39, 30, 21, 12))
    assert plan5.indices == expected5

    # 2-MiB PDE leaf planning: aligned address, PS bit, and level-2 path.
    large_virtual = 0x0000_0000_4000_0000
    large_physical = 0x0080_0000
    large_owner = 9
    large_context = Context(root=0x1000)
    large_validate = lambda pa, own, flags: (
        pa == large_physical and own == large_owner and (flags & MAP_LARGE_2M)
    )
    root_pa, pdpt_pa, pd_pa = 0x1000, 0x2000, 0x3000
    root_alias = 0xFFFF_8000_0000_1000
    pdpt_alias = 0xFFFF_8000_0000_2000
    pd_alias = 0xFFFF_8000_0000_3000
    root_entries = table()
    pdpt_entries = table()
    pd_entries = table()
    root_entries[(large_virtual >> 39) & 0x1FF] = pdpt_pa | PRESENT | WRITABLE
    pdpt_entries[(large_virtual >> 30) & 0x1FF] = pd_pa | PRESENT | WRITABLE
    large_tables = {root_alias: root_entries, pdpt_alias: pdpt_entries, pd_alias: pd_entries}
    large_aliases = {root_pa: root_alias, pdpt_pa: pdpt_alias, pd_pa: pd_alias}
    large_plan = plan_map_4k(
        large_context, large_virtual, large_physical,
        MAP_LARGE_2M | MAP_WRITE | MAP_NX, large_owner,
        large_tables, large_aliases, large_validate,
    )
    assert large_plan.plan_flags == (PLAN_VALID | PLAN_MISSING)
    assert large_plan.missing_level == 2
    assert large_plan.parent_table_physical == pd_pa
    assert large_plan.leaf_entry == (large_physical | PRESENT | WRITABLE | HUGE | NX)
    assert large_plan.indices[2] == ((large_virtual >> 21) & 0x1FF)

    # If the PD itself is missing, exactly one PD page must be constructed.
    missing_pd_entries = table()
    missing_pdpt_entries = table()
    missing_pdpt_entries[(large_virtual >> 30) & 0x1FF] = 0
    missing_pdpt_tables = {root_alias: root_entries, pdpt_alias: missing_pdpt_entries}
    missing_pdpt_aliases = {root_pa: root_alias, pdpt_pa: pdpt_alias}
    large_plan_missing = plan_map_4k(
        large_context, large_virtual, large_physical, MAP_LARGE_2M,
        large_owner, missing_pdpt_tables, missing_pdpt_aliases, large_validate,
    )
    assert large_plan_missing.missing_level == 3
    assert large_plan_missing.parent_table_physical == pdpt_pa

    # A 2-MiB request must not demote a present PT pointer or a 1-GiB leaf.
    pd_entries[(large_virtual >> 21) & 0x1FF] = 0x4000 | PRESENT | WRITABLE
    expect(ERR_MAP_CONFLICT, large_context, large_virtual, large_physical,
           MAP_LARGE_2M, large_owner, large_tables, large_aliases, large_validate)
    pd_entries[(large_virtual >> 21) & 0x1FF] = 0
    pdpt_entries[(large_virtual >> 30) & 0x1FF] = 0x4000 | PRESENT | HUGE
    expect(ERR_UNSUPPORTED, large_context, large_virtual, large_physical,
           MAP_LARGE_2M, large_owner, large_tables, large_aliases, large_validate)
    expect(ERR_ALIGNMENT, large_context, large_virtual + 0x1000, large_physical,
           MAP_LARGE_2M, large_owner, large_tables, large_aliases, large_validate)
    expect(ERR_ALIGNMENT, large_context, large_virtual, large_physical + 0x1000,
           MAP_LARGE_2M, large_owner, large_tables, large_aliases, large_validate)

    print(
        "Paging edit reference tests passed: 4/5-level 4-KiB and 2-MiB map preflight, "
        "missing-table depth, 2-MiB PDE leaf construction, owner policy, conflict/huge-page rejection, "
        "ancestor permissions, canonicality, alignment, MAXPHYADDR, NXE, resolver."
    )


if __name__ == "__main__":
    run()
