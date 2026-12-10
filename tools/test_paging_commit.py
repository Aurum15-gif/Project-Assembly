#!/usr/bin/env python3
"""Reference tests for the inactive-root 4-KiB page-table commit contract."""
from dataclasses import dataclass, replace
from typing import Callable

from test_paging_edit import (
    Context, Plan, PlanError, plan_map_4k, build_path, table, canonical,
    MAP_WRITE, MAP_NX, PRESENT, WRITABLE, USER, NX,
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
ERR_UNSUPPORTED = 21
ERR_CONTEXT = 22


@dataclass
class CommitState:
    lock: bool = False
    writes: int = 0
    tlb_invalidations: int = 0


class CommitError(Exception):
    def __init__(self, code: int):
        super().__init__(f"paging commit error {code}")
        self.code = code


def commit_map_4k(
    plan: Plan,
    *,
    fresh_plan: Plan,
    active_cr3: int,
    active_cr3_after: int | None = None,
    active_context_unchanged: bool = True,
    interrupts_enabled: bool = False,
    lock: CommitState,
    owner_validator: Callable[[int, int], bool],
    writable_alias_resolver: Callable[[int], int],
    alias_walker: Callable[[int], tuple[int, int, bool]],
    parent_entries: list[int],
) -> int:
    """Commit one leaf into a private inactive tree; return updated plan flags."""
    if plan.plan_flags != PLAN_VALID or plan.missing_level != 0:
        raise CommitError(ERR_UNSUPPORTED)
    if plan.level_count not in (4, 5) or not plan.root_physical or not plan.parent_table_physical:
        raise CommitError(ERR_CONTEXT)
    if plan.owner_id == 0:
        raise CommitError(ERR_CONTEXT)
    if (active_cr3 & 0x000F_FFFF_FFFF_F000) == plan.root_physical:
        raise CommitError(ERR_ACTIVE_ROOT)
    if interrupts_enabled:
        raise CommitError(ERR_IF_ENABLED)
    if lock.lock:
        raise CommitError(ERR_LOCKED)

    lock.lock = True
    try:
        if fresh_plan != plan:
            raise CommitError(ERR_STALE)
        if not owner_validator(plan.root_physical, 2):
            raise CommitError(ERR_OWNER)
        if not owner_validator(plan.parent_table_physical, 2):
            raise CommitError(ERR_OWNER)
        alias = writable_alias_resolver(plan.parent_table_physical)
        if alias == 0 or alias & 0xFFF or not canonical(alias, 48):
            raise CommitError(ERR_ALIAS)
        translated, flags, wb = alias_walker(alias)
        if translated != plan.parent_table_physical or not wb:
            raise CommitError(ERR_ALIAS)
        if not (flags & PRESENT) or not (flags & WRITABLE) or (flags & USER):
            raise CommitError(ERR_ALIAS)
        if active_cr3_after is not None and active_cr3_after != active_cr3:
            raise CommitError(ERR_STALE)
        if not active_context_unchanged:
            raise CommitError(ERR_STALE)
        leaf_index = plan.indices[plan.level_count - 1]
        if not 0 <= leaf_index < 512 or parent_entries[leaf_index] != 0:
            raise CommitError(ERR_STALE)
        # The actual backend has exactly one failure-free, aligned qword store.
        parent_entries[leaf_index] = plan.leaf_entry
        lock.writes += 1
        return plan.plan_flags | PLAN_COMMITTED
    finally:
        lock.lock = False


def expect(code: int, *args, lock_expected: bool = False, **kwargs) -> None:
    before = list(kwargs["parent_entries"])
    state = kwargs["lock"]
    writes_before = state.writes
    try:
        commit_map_4k(*args, **kwargs)
    except CommitError as exc:
        assert exc.code == code, (exc.code, code)
        assert kwargs["parent_entries"] == before
        assert state.writes == writes_before
        assert state.lock is lock_expected
    else:
        raise AssertionError(f"expected paging commit error {code}")


def setup():
    virtual = 0x0000_1234_5678_9000
    physical = 0x0045_6000
    owner = 5
    context = Context(root=0x1000)
    tables, aliases, leaf, levels = build_path(virtual)
    validate = lambda pa, own, flags: pa == physical and own == owner
    plan = plan_map_4k(
        context, virtual, physical, MAP_WRITE | MAP_NX, owner,
        tables, aliases, validate,
    )
    parent = levels[1]
    active_cr3 = 0x9000
    writable_alias = 0xFFFF_9000_0000_3000
    state = CommitState()
    args = dict(
        fresh_plan=plan,
        active_cr3=active_cr3,
        interrupts_enabled=False,
        lock=state,
        owner_validator=lambda pa, owner_id: pa in (context.root, parent) and owner_id == 2,
        writable_alias_resolver=lambda pa: writable_alias,
        alias_walker=lambda alias: (parent, PRESENT | WRITABLE, True),
        parent_entries=leaf,
    )
    return plan, args, state, leaf, (virtual >> 12) & 0x1FF


def run() -> None:
    plan, args, state, leaf, index = setup()
    flags = commit_map_4k(plan, **args)
    assert flags == (PLAN_VALID | PLAN_COMMITTED)
    expect(ERR_UNSUPPORTED, replace(plan, plan_flags=PLAN_VALID | PLAN_COMMITTED), **args)
    assert leaf[index] == plan.leaf_entry
    assert state.writes == 1 and state.tlb_invalidations == 0 and not state.lock

    # No commit may alter the active root; different PCID bits do not make it safe.
    plan, args, state, leaf, _ = setup()
    expect(ERR_ACTIVE_ROOT, plan, **(args | {"active_cr3": plan.root_physical | 7}))
    expect(ERR_IF_ENABLED, plan, **(args | {"interrupts_enabled": True}))
    args["lock"].lock = True
    expect(ERR_LOCKED, plan, lock_expected=True, **args)
    args["lock"].lock = False

    # A plan requiring intermediate tables is explicitly outside this stage.
    empty_root = table()
    root_alias = 0xFFFF_8000_0000_1000
    missing_plan = plan_map_4k(
        Context(root=0x1000), 0x0000_1234_5678_9000, 0x0045_6000,
        0, 5, {root_alias: empty_root}, {0x1000: root_alias},
        lambda *_: True,
    )
    expect(ERR_UNSUPPORTED, missing_plan, **args)

    plan, args, state, leaf, _ = setup()
    expect(ERR_STALE, plan, **(args | {"fresh_plan": replace(plan, root_physical=plan.root_physical ^ 0x1000)}))
    expect(ERR_STALE, plan, **(args | {"active_cr3_after": 0xA000}))
    expect(ERR_STALE, plan, **(args | {"active_context_unchanged": False}))
    expect(ERR_OWNER, plan, **(args | {"owner_validator": lambda *_: False}))
    expect(ERR_ALIAS, plan, **(args | {"writable_alias_resolver": lambda *_: 0}))
    expect(ERR_ALIAS, plan, **(args | {"writable_alias_resolver": lambda *_: 0xFFFF_9000_0000_3001}))
    expect(ERR_ALIAS, plan, **(args | {"writable_alias_resolver": lambda *_: 0x0000_8000_0000_3000}))
    expect(ERR_ALIAS, plan, **(args | {"alias_walker": lambda _: (plan.parent_table_physical, PRESENT, True)}))
    expect(ERR_ALIAS, plan, **(args | {"alias_walker": lambda _: (plan.parent_table_physical, PRESENT | WRITABLE | USER, True)}))
    expect(ERR_ALIAS, plan, **(args | {"alias_walker": lambda _: (plan.parent_table_physical + 0x1000, PRESENT | WRITABLE, True)}))

    plan, args, state, leaf, index = setup()
    leaf[index] = 0x200
    expect(ERR_STALE, plan, **args)

    print(
        "Paging commit reference tests passed: inactive-root guard, IF/lock policy, "
        "full-plan revalidation, table ownership, active writable-alias verification, "
        "single-leaf commit, no TLB operation, and failure atomicity."
    )


if __name__ == "__main__":
    run()
