#!/usr/bin/env python3
"""Reference tests for transactional construction of missing 4-KiB page tables."""
from dataclasses import replace
from typing import Callable

from test_paging_edit import (
    Context, Plan, plan_map_4k, table,
    MAP_WRITE, MAP_USER, MAP_NX, MAP_LARGE_2M, PRESENT, WRITABLE, USER, HUGE, NX,
    PLAN_VALID, PLAN_MISSING,
)

PLAN_COMMITTED = 1 << 2
ERR_INPUT = 1
ERR_ACTIVE_ROOT = 15
ERR_IF_ENABLED = 16
ERR_LOCKED = 17
ERR_STALE = 18
ERR_OWNER = 19
ERR_ALIAS = 20
ERR_ALLOC = 23
ERR_ROLLBACK = 24
ERR_TABLE = 25


class FullCommitError(Exception):
    def __init__(self, code: int):
        super().__init__(f"full paging commit error {code}")
        self.code = code


class Lock:
    def __init__(self):
        self.held = False


class State:
    def __init__(self, plan: Plan, tables_by_pa: dict[int, list[int]]):
        self.plan = plan
        self.tables = tables_by_pa
        self.allocated: set[int] = set()
        self.released: list[int] = []
        self.writes = 0
        self.tlb_invalidations = 0
        self.lock = Lock()
        self.next_pages = [0xA000 + 0x1000 * i for i in range(8)]
        self.fail_allocate_at: int | None = None
        self.fail_release: set[int] = set()
        self.fail_alias_for: set[int] = set()
        self.allocate_calls = 0

    def allocate(self, owner_id: int) -> int | None:
        assert owner_id == 2
        self.allocate_calls += 1
        if self.fail_allocate_at == self.allocate_calls:
            return None
        if not self.next_pages:
            return None
        physical = self.next_pages.pop(0)
        self.allocated.add(physical)
        # Deliberately nonzero until the backend has validated its writable alias.
        self.tables[physical] = [0xDEAD_BEEF] * 512
        return physical

    def release(self, physical: int, owner_id: int) -> bool:
        assert owner_id == 2
        if physical in self.fail_release:
            return False
        if physical not in self.allocated:
            return False
        self.allocated.remove(physical)
        self.tables.pop(physical, None)
        self.released.append(physical)
        return True


def make_plan(
    levels: int = 4,
    missing_level: int = 4,
    map_flags: int = MAP_WRITE | MAP_NX,
    *,
    large_2m: bool = False,
):
    if large_2m:
        virtual = 0x0000_0000_4000_0000 if levels == 4 else 0x0001_0000_4000_0000
        physical = 0x0080_0000
    else:
        virtual = 0x0000_1234_5678_9000 if levels == 4 else 0x0001_0000_1234_5000
        physical = 0x0045_6000
    virtual_bits = 48 if levels == 4 else 57
    owner = 5
    context = Context(root=0x1000, levels=levels, virtual_bits=virtual_bits)
    tables: dict[int, list[int]] = {}
    aliases: dict[int, int] = {}
    current = context.root
    next_phys = 0x2000

    # Populate every ancestor above the first missing level. The table at
    # missing_level exists and its indexed entry is zero.
    for level in range(levels, missing_level - 1, -1):
        alias = 0xFFFF_8000_0000_0000 + current
        entries = table()
        tables[alias] = entries
        aliases[current] = alias
        if level == missing_level:
            break
        index = (virtual >> (12 + 9 * (level - 1))) & 0x1FF
        entries[index] = next_phys | PRESENT | WRITABLE | USER
        current = next_phys
        next_phys += 0x1000

    def target_validator(pa: int, owner_id: int, flags: int) -> bool:
        return pa == physical and owner_id == owner and flags == map_flags

    plan = plan_map_4k(
        context, virtual, physical, map_flags, owner, tables, aliases,
        target_validator,
    )
    assert plan.plan_flags == (PLAN_VALID | PLAN_MISSING)
    assert plan.missing_level == missing_level
    parent_arrays = {physical_address: tables[alias] for physical_address, alias in aliases.items()}
    state = State(plan, parent_arrays)
    return plan, state, context, aliases


def commit_full(
    plan: Plan,
    state: State,
    *,
    fresh_plan: Plan | None = None,
    fresh_plan_after: Plan | None = None,
    active_cr3: int = 0x9000,
    active_cr3_after: int | None = None,
    active_context_unchanged: bool = True,
    interrupts_enabled: bool = False,
    owner_validator: Callable[[int, int], bool] | None = None,
    alias_resolver: Callable[[int], int] | None = None,
    alias_walker: Callable[[int], tuple[int, int, bool]] | None = None,
) -> Plan:
    """Model the two-phase prepare/publish contract of the assembly backend."""
    if plan.plan_flags != (PLAN_VALID | PLAN_MISSING):
        raise FullCommitError(ERR_TABLE)
    leaf_level = 2 if plan.map_flags & MAP_LARGE_2M else 1
    if plan.level_count not in (4, 5) or not (leaf_level <= plan.missing_level <= plan.level_count):
        raise FullCommitError(ERR_TABLE)
    if not plan.root_physical or not plan.parent_table_physical or not plan.owner_id:
        raise FullCommitError(ERR_TABLE)
    if (active_cr3 & 0x000F_FFFF_FFFF_F000) == plan.root_physical:
        raise FullCommitError(ERR_ACTIVE_ROOT)
    if interrupts_enabled:
        raise FullCommitError(ERR_IF_ENABLED)
    if state.lock.held:
        raise FullCommitError(ERR_LOCKED)

    root_and_parent = {plan.root_physical, plan.parent_table_physical}
    if owner_validator is None:
        owner_validator = lambda pa, owner: owner == 2 and (pa in root_and_parent or pa in state.allocated)
    if alias_resolver is None:
        alias_resolver = lambda pa: 0xFFFF_9000_0000_0000 + pa
    if alias_walker is None:
        alias_walker = lambda alias: (
            alias - 0xFFFF_9000_0000_0000,
            PRESENT | WRITABLE,
            True,
        )

    alignment_mask = 0x1F_FFFF if leaf_level == 2 else 0xFFF
    if (plan.virtual_address & alignment_mask) or (plan.physical_address & alignment_mask):
        raise FullCommitError(ERR_TABLE)
    if bool(plan.leaf_entry & HUGE) != (leaf_level == 2):
        raise FullCommitError(ERR_TABLE)
    parent_before = list(state.tables[plan.parent_table_physical])
    writes_before = state.writes
    allocated_this_call: list[int] = []
    state.lock.held = True
    try:
        if fresh_plan is not None and fresh_plan != plan:
            raise FullCommitError(ERR_STALE)
        if not owner_validator(plan.root_physical, 2) or not owner_validator(plan.parent_table_physical, 2):
            raise FullCommitError(ERR_OWNER)

        def verify_alias(pa: int) -> tuple[int, list[int]]:
            alias = alias_resolver(pa)
            if alias == 0 or alias & 0xFFF or not canonical_alias(alias, 48):
                raise FullCommitError(ERR_ALIAS)
            translated, flags, write_back = alias_walker(alias)
            if translated != pa or not write_back:
                raise FullCommitError(ERR_ALIAS)
            if not (flags & PRESENT) or not (flags & WRITABLE) or (flags & USER):
                raise FullCommitError(ERR_ALIAS)
            return alias, state.tables[pa]

        verify_alias(plan.parent_table_physical)
        table_count = plan.missing_level - leaf_level
        for _ in range(table_count):
            physical = state.allocate(2)
            if physical is None:
                raise FullCommitError(ERR_ALLOC)
            # Allocator callback contract: one fresh, page-aligned page.
            if physical & 0xFFF or physical in root_and_parent or physical == plan.physical_address or physical in allocated_this_call:
                raise FullCommitError(ERR_TABLE)
            allocated_this_call.append(physical)
            if not owner_validator(physical, 2):
                raise FullCommitError(ERR_OWNER)
            verify_alias(physical)
            state.tables[physical] = [0] * 512

        # Revalidate the plan after allocation callbacks and before publication.
        final_plan = fresh_plan_after if fresh_plan_after is not None else plan
        if final_plan != plan:
            raise FullCommitError(ERR_STALE)
        if active_cr3_after is not None and active_cr3_after != active_cr3:
            raise FullCommitError(ERR_STALE)
        if not active_context_unchanged:
            raise FullCommitError(ERR_STALE)
        if not owner_validator(plan.root_physical, 2) or not owner_validator(plan.parent_table_physical, 2):
            raise FullCommitError(ERR_OWNER)
        verify_alias(plan.parent_table_physical)
        for physical in allocated_this_call:
            if not owner_validator(physical, 2):
                raise FullCommitError(ERR_OWNER)
            verify_alias(physical)

        start = plan.level_count - plan.missing_level
        for i in range(table_count):
            parent_pa = plan.parent_table_physical if i == 0 else allocated_this_call[i - 1]
            index = plan.indices[start + i]
            if state.tables[parent_pa][index] != 0:
                raise FullCommitError(ERR_STALE)
        leaf_index = plan.indices[plan.level_count - leaf_level]
        leaf_table_pa = allocated_this_call[-1] if allocated_this_call else plan.parent_table_physical
        if state.tables[leaf_table_pa][leaf_index] != 0:
            raise FullCommitError(ERR_STALE)

        # Non-leaf entries stay permissive. Effective permissions are
        # determined by the leaf, allowing adjacent W^X sections to coexist.
        link_flags = PRESENT | WRITABLE | USER

        # No callback or failure-capable operation after the first link store.
        for i, child_pa in enumerate(allocated_this_call):
            parent_pa = plan.parent_table_physical if i == 0 else allocated_this_call[i - 1]
            index = plan.indices[start + i]
            state.tables[parent_pa][index] = child_pa | link_flags
            state.writes += 1
        state.tables[leaf_table_pa][leaf_index] = plan.leaf_entry
        state.writes += 1
        state.tlb_invalidations += 0
        return replace(
            plan,
            parent_table_physical=leaf_table_pa,
            missing_level=0,
            plan_flags=PLAN_VALID | PLAN_COMMITTED,
        )
    except FullCommitError as exc:
        rollback_failed = False
        for physical in reversed(allocated_this_call):
            if not state.release(physical, 2):
                rollback_failed = True
        # Failure must not have published any entry into the original tree.
        assert state.tables[plan.parent_table_physical] == parent_before
        assert state.writes == writes_before
        if rollback_failed:
            raise FullCommitError(ERR_ROLLBACK) from exc
        raise
    finally:
        state.lock.held = False


def canonical_alias(address: int, width: int) -> bool:
    sign = (address >> (width - 1)) & 1
    upper = address >> width
    expected = (1 << (64 - width)) - 1 if sign else 0
    return upper == expected


def expect(code: int, plan: Plan, state: State, *, expected_lock: bool = False, **kwargs) -> None:
    before = list(state.tables[plan.parent_table_physical])
    writes = state.writes
    try:
        commit_full(plan, state, **kwargs)
    except FullCommitError as exc:
        assert exc.code == code, (exc.code, code)
        assert state.tables[plan.parent_table_physical] == before
        assert state.writes == writes
        assert state.lock.held is expected_lock
    else:
        raise AssertionError(f"expected full paging commit error {code}")


def run() -> None:
    # Full four-level path creation from an absent PML4 child: three new tables.
    plan, state, _context, _aliases = make_plan(4, 4)
    completed = commit_full(plan, state)
    assert completed.plan_flags == (PLAN_VALID | PLAN_COMMITTED)
    assert completed.missing_level == 0
    assert len(state.allocated) == 3
    start = plan.level_count - plan.missing_level
    parent_pa = plan.parent_table_physical
    for i, child_pa in enumerate(sorted(state.allocated, key=lambda pa: pa)):
        assert state.tables[parent_pa][plan.indices[start + i]] == child_pa | (PRESENT | WRITABLE | USER)
        parent_pa = child_pa
    assert state.tables[parent_pa][plan.indices[plan.level_count - 1]] == plan.leaf_entry
    assert state.writes == 4 and state.tlb_invalidations == 0 and not state.lock.held

    # Newly created parents must not inherit one leaf's NX/RO policy. A
    # later executable sibling shares those ancestors while its own leaf
    # retains executable, supervisor, read-only policy.
    plan_nx, state_nx, *_ = make_plan(4, 4, MAP_NX)
    done_nx = commit_full(plan_nx, state_nx)
    parent_nx = plan_nx.parent_table_physical
    for i, child_pa in enumerate(sorted(state_nx.allocated)):
        entry = state_nx.tables[parent_nx][plan_nx.indices[plan_nx.level_count - plan_nx.missing_level + i]]
        assert entry == child_pa | (PRESENT | WRITABLE | USER)
        assert not (entry & NX)
        parent_nx = child_pa
    assert done_nx.leaf_entry & NX

    plan_exec, state_exec, *_ = make_plan(4, 4, 0)
    done_exec = commit_full(plan_exec, state_exec)
    parent_exec = plan_exec.parent_table_physical
    for i, child_pa in enumerate(sorted(state_exec.allocated)):
        entry = state_exec.tables[parent_exec][plan_exec.indices[plan_exec.level_count - plan_exec.missing_level + i]]
        assert entry == child_pa | (PRESENT | WRITABLE | USER)
        assert not (entry & NX)
        parent_exec = child_pa
    assert not (done_exec.leaf_entry & NX)
    assert not (done_exec.leaf_entry & WRITABLE)
    assert not (done_exec.leaf_entry & USER)

    # Five-level high-root absence constructs four tables; a near-leaf absence
    # needs only one PT page.
    plan5, state5, *_ = make_plan(5, 5, MAP_WRITE | MAP_USER)
    done5 = commit_full(plan5, state5)
    assert done5.missing_level == 0 and len(state5.allocated) == 4
    assert state5.writes == 5
    start5 = plan5.level_count - plan5.missing_level
    parent5 = plan5.parent_table_physical
    child_flags5 = PRESENT | WRITABLE | USER
    for i, child_pa in enumerate(sorted(state5.allocated)):
        assert state5.tables[parent5][plan5.indices[start5 + i]] == (child_pa | child_flags5)
        parent5 = child_pa
    assert state5.tables[parent5][plan5.indices[plan5.level_count - 1]] == plan5.leaf_entry
    plan3, state3, *_ = make_plan(4, 3, MAP_WRITE)
    done3 = commit_full(plan3, state3)
    assert done3.missing_level == 0 and len(state3.allocated) == 2 and state3.writes == 3
    plan2, state2, *_ = make_plan(4, 2, MAP_NX)
    done2 = commit_full(plan2, state2)
    assert done2.missing_level == 0 and len(state2.allocated) == 1 and state2.writes == 2

    # 2-MiB leaves: an existing PD needs no allocation; a missing PD needs
    # one table page, and a missing high-level path allocates only the required
    # intermediate pages (three maximum in a five-level tree).
    large_flags = MAP_LARGE_2M | MAP_WRITE | MAP_NX
    plan2m, state2m, *_ = make_plan(4, 2, large_flags, large_2m=True)
    done2m = commit_full(plan2m, state2m)
    assert done2m.missing_level == 0 and not state2m.allocated
    assert state2m.writes == 1 and state2m.tlb_invalidations == 0
    assert state2m.tables[plan2m.parent_table_physical][plan2m.indices[2]] == plan2m.leaf_entry

    plan2m_pd, state2m_pd, *_ = make_plan(4, 3, MAP_LARGE_2M | MAP_WRITE, large_2m=True)
    done2m_pd = commit_full(plan2m_pd, state2m_pd)
    assert done2m_pd.missing_level == 0 and len(state2m_pd.allocated) == 1
    assert state2m_pd.writes == 2
    new_pd = next(iter(state2m_pd.allocated))
    assert state2m_pd.tables[new_pd][plan2m_pd.indices[2]] == plan2m_pd.leaf_entry

    plan2m_high, state2m_high, *_ = make_plan(4, 4, MAP_LARGE_2M, large_2m=True)
    done2m_high = commit_full(plan2m_high, state2m_high)
    assert done2m_high.missing_level == 0
    assert len(state2m_high.allocated) == 2 and state2m_high.writes == 3
    assert sum(
        state2m_high.tables[pa][plan2m_high.indices[2]] == plan2m_high.leaf_entry
        for pa in state2m_high.allocated
    ) == 1

    plan2m_5, state2m_5, *_ = make_plan(5, 5, MAP_LARGE_2M | MAP_USER, large_2m=True)
    done2m_5 = commit_full(plan2m_5, state2m_5)
    assert done2m_5.missing_level == 0
    assert len(state2m_5.allocated) == 3 and state2m_5.writes == 4
    assert sum(
        state2m_5.tables[pa][plan2m_5.indices[plan2m_5.level_count - 2]] == plan2m_5.leaf_entry
        for pa in state2m_5.allocated
    ) == 1

    # Preparation failures release every successfully claimed table page.
    plan, state, *_ = make_plan(4, 4)
    state.fail_allocate_at = 2
    expect(ERR_ALLOC, plan, state)
    assert not state.allocated and len(state.released) == 1

    plan, state, *_ = make_plan(4, 4)
    expect(ERR_ALIAS, plan, state, alias_resolver=lambda _pa: 0)
    assert not state.allocated

    plan, state, *_ = make_plan(4, 4)
    state.fail_alias_for.add(0xB000)
    expect(
        ERR_ALIAS, plan, state,
        alias_resolver=lambda pa: 0 if pa in state.fail_alias_for else 0xFFFF_9000_0000_0000 + pa,
    )
    assert not state.allocated

    plan, state, *_ = make_plan(4, 4)
    expect(ERR_OWNER, plan, state, owner_validator=lambda pa, owner: owner == 2 and pa in {plan.root_physical, plan.parent_table_physical})
    assert not state.allocated

    plan, state, *_ = make_plan(4, 4)
    expect(ERR_ALIAS, plan, state, alias_walker=lambda _alias: (0xDEAD000, PRESENT | WRITABLE, True))
    assert not state.allocated

    plan, state, *_ = make_plan(4, 4)
    expect(ERR_STALE, plan, state, fresh_plan=replace(plan, leaf_entry=plan.leaf_entry ^ 0x200))
    assert not state.allocated

    plan, state, *_ = make_plan(4, 4)
    expect(ERR_STALE, plan, state, fresh_plan_after=replace(plan, root_physical=plan.root_physical ^ 0x1000))
    assert not state.allocated

    plan, state, *_ = make_plan(4, 4)
    expect(ERR_STALE, plan, state, active_context_unchanged=False)
    assert not state.allocated

    # A parent slot that becomes occupied before publication is not overwritten.
    plan, state, *_ = make_plan(4, 4)
    parent = state.tables[plan.parent_table_physical]
    parent[plan.indices[0]] = 0x9000 | PRESENT
    expect(ERR_STALE, plan, state)

    # Active-root, interrupt, and lock guards remain in force.
    plan, state, *_ = make_plan(4, 4)
    expect(ERR_ACTIVE_ROOT, plan, state, active_cr3=plan.root_physical | 3)
    expect(ERR_IF_ENABLED, plan, state, interrupts_enabled=True)
    state.lock.held = True
    expect(ERR_LOCKED, plan, state, expected_lock=True)
    state.lock.held = False

    # A failed rollback is reported as a leak; no hierarchy links are published.
    plan, state, *_ = make_plan(4, 4)
    state.fail_allocate_at = 2
    # Allocate once successfully, then make its release fail.
    state.fail_release.add(0xA000)
    expect(ERR_ROLLBACK, plan, state)
    assert 0xA000 in state.allocated

    print(
        "Full paging commit reference tests passed: 4/5-level 4-KiB and 2-MiB leaves, "
        "page allocation/zeroing, owner and writable-alias validation, final plan/slot "
        "revalidation, top-down publication, rollback/release failure, inactive-root "
        "guard, and no TLB operation."
    )


if __name__ == "__main__":
    run()
