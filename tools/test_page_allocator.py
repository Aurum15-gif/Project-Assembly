#!/usr/bin/env python3
"""Reference-model tests for bounded physical-page metadata and ownership."""
from dataclasses import dataclass, field

PAGE_SIZE = 4096
U64_MAX = (1 << 64) - 1
MAX_FREE_RANGES = 1024
MAX_OWNERS = 256
VALID = 1
ERR_NONE = 0
ERR_INPUT = 1
ERR_CAPACITY = 2
ERR_OVERFLOW = 3
ERR_NOT_FREE = 4
ERR_LEDGER = 5
ERR_COUNTER = 6


@dataclass(frozen=True)
class Plan:
    valid: bool
    ranges: list[tuple[int, int]]  # base byte address, byte length
    usable_bytes: int
    page_count: int


@dataclass(frozen=True)
class Owner:
    base: int
    pages: int
    owner_id: int


@dataclass
class Allocator:
    valid: bool
    total_pages: int
    free_pages: int
    owned_pages: int
    free_capacity: int
    owner_capacity: int
    free: list[tuple[int, int]] = field(default_factory=list)  # base, pages
    owners: list[Owner] = field(default_factory=list)
    last_error: int = ERR_NONE


def init_allocator(plan: Plan, free_capacity=MAX_FREE_RANGES,
                   owner_capacity=MAX_OWNERS) -> Allocator | None:
    if not plan.valid:
        return None
    if not (1 <= free_capacity <= MAX_FREE_RANGES):
        return None
    if not (1 <= owner_capacity <= MAX_OWNERS):
        return None
    if len(plan.ranges) > free_capacity:
        return None
    parsed: list[tuple[int, int]] = []
    total_pages = 0
    previous_end = 0
    for index, (base, length) in enumerate(plan.ranges):
        if base < 0 or length <= 0 or base > U64_MAX or length > U64_MAX:
            return None
        if base % PAGE_SIZE or length % PAGE_SIZE:
            return None
        end = base + length
        if end > U64_MAX:
            return None
        if index and base <= previous_end:
            # The plan is canonical: sorted, disjoint, and adjacent intervals
            # already coalesced by the planner.
            return None
        pages = length // PAGE_SIZE
        total_pages += pages
        if total_pages > U64_MAX:
            return None
        parsed.append((base, pages))
        previous_end = end
    if total_pages != plan.page_count or total_pages * PAGE_SIZE != plan.usable_bytes:
        return None
    return Allocator(True, total_pages, total_pages, 0,
                     free_capacity, owner_capacity, parsed, [])


def _overlap(a_base: int, a_pages: int, b_base: int, b_pages: int) -> bool:
    a_end = a_base + a_pages * PAGE_SIZE
    b_end = b_base + b_pages * PAGE_SIZE
    return a_base < b_end and b_base < a_end


def _consistent(state: Allocator) -> bool:
    free_sum = 0
    previous_end = 0
    for index, (base, pages) in enumerate(state.free):
        if base < 0 or base % PAGE_SIZE or pages <= 0 or pages > (U64_MAX >> 12):
            return False
        end = base + pages * PAGE_SIZE
        if end > U64_MAX or (index and base <= previous_end):
            return False
        previous_end = end
        free_sum += pages
    owner_sum = 0
    for i, owner in enumerate(state.owners):
        if (owner.base < 0 or owner.base % PAGE_SIZE or owner.pages <= 0
                or owner.pages > (U64_MAX >> 12) or owner.owner_id <= 0):
            return False
        end = owner.base + owner.pages * PAGE_SIZE
        if end > U64_MAX:
            return False
        owner_sum += owner.pages
        for other in state.owners[:i]:
            if _overlap(owner.base, owner.pages, other.base, other.pages):
                return False
        for free_base, free_pages in state.free:
            if _overlap(owner.base, owner.pages, free_base, free_pages):
                return False
    return (free_sum == state.free_pages and owner_sum == state.owned_pages
            and state.free_pages + state.owned_pages == state.total_pages
            and len(state.free) <= state.free_capacity
            and len(state.owners) <= state.owner_capacity)


def claim(state: Allocator, base: int, pages: int, owner_id: int) -> bool:
    def fail(code: int) -> bool:
        state.last_error = code
        return False

    if not state.valid:
        return fail(ERR_INPUT)
    if (base < 0 or base > U64_MAX or base % PAGE_SIZE or pages <= 0
            or owner_id <= 0 or pages > (U64_MAX >> 12)):
        return fail(ERR_INPUT)
    byte_count = pages * PAGE_SIZE
    end = base + byte_count
    if end > U64_MAX:
        return fail(ERR_OVERFLOW)
    if not _consistent(state):
        return fail(ERR_LEDGER)
    if len(state.owners) >= state.owner_capacity:
        return fail(ERR_CAPACITY)
    if pages > state.free_pages:
        return fail(ERR_NOT_FREE)

    index = -1
    old_base = old_end = old_pages = 0
    for i, (free_base, free_pages) in enumerate(state.free):
        free_end = free_base + free_pages * PAGE_SIZE
        if base >= free_base and end <= free_end:
            index = i
            old_base, old_end, old_pages = free_base, free_end, free_pages
            break
    if index < 0:
        return fail(ERR_NOT_FREE)
    for owner in state.owners:
        if _overlap(base, pages, owner.base, owner.pages):
            return fail(ERR_LEDGER)

    left_pages = (base - old_base) // PAGE_SIZE
    right_pages = (old_end - end) // PAGE_SIZE
    new_free = list(state.free)
    if left_pages and right_pages:
        if len(new_free) >= state.free_capacity:
            return fail(ERR_CAPACITY)
        new_free[index:index + 1] = [(old_base, left_pages), (end, right_pages)]
    elif left_pages:
        new_free[index] = (old_base, left_pages)
    elif right_pages:
        new_free[index] = (end, right_pages)
    else:
        del new_free[index]

    state.free = new_free
    state.owners.append(Owner(base, pages, owner_id))
    state.free_pages -= pages
    state.owned_pages += pages
    state.last_error = ERR_NONE
    assert _consistent(state)
    return True


def expect_failure_without_mutation(state: Allocator, base: int,
                                    pages: int, owner_id: int,
                                    expected_error: int) -> None:
    before = (list(state.free), list(state.owners), state.free_pages,
              state.owned_pages, state.total_pages)
    assert not claim(state, base, pages, owner_id)
    after = (list(state.free), list(state.owners), state.free_pages,
             state.owned_pages, state.total_pages)
    assert before == after
    assert state.last_error == expected_error


def main() -> None:
    plan = Plan(True, [(0x100000, 10 * PAGE_SIZE),
                       (0x200000, 4 * PAGE_SIZE)],
                14 * PAGE_SIZE, 14)
    state = init_allocator(plan)
    assert state is not None and state.valid
    assert state.free == [(0x100000, 10), (0x200000, 4)]
    assert state.total_pages == state.free_pages == 14
    assert state.owned_pages == 0 and state.owners == []

    # Left-edge trim, right-edge trim, and an interior split.
    assert claim(state, 0x100000, 2, 1)
    assert state.free[0] == (0x102000, 8)
    assert claim(state, 0x108000, 2, 2)
    assert state.free[0] == (0x102000, 6)
    assert claim(state, 0x104000, 2, 3)
    assert state.free == [(0x102000, 2), (0x106000, 2), (0x200000, 4)]
    assert claim(state, 0x200000, 4, 4)  # exact removal and tail compaction
    assert state.free == [(0x102000, 2), (0x106000, 2)]
    assert [(o.base, o.pages, o.owner_id) for o in state.owners] == [
        (0x100000, 2, 1), (0x108000, 2, 2),
        (0x104000, 2, 3), (0x200000, 4, 4),
    ]
    assert state.free_pages == 4 and state.owned_pages == 10

    # A repeated claim cannot alias an already-owned extent.
    expect_failure_without_mutation(state, 0x104000, 1, 9, ERR_NOT_FREE)
    expect_failure_without_mutation(state, 0x300000, 1, 9, ERR_NOT_FREE)

    # Input validation and overflow never change either metadata array.
    expect_failure_without_mutation(state, 0x102001, 1, 1, ERR_INPUT)
    expect_failure_without_mutation(state, 0x102000, 0, 1, ERR_INPUT)
    expect_failure_without_mutation(state, 0x102000, 1, 0, ERR_INPUT)
    expect_failure_without_mutation(state, U64_MAX - 0xFFF, 2, 1, ERR_OVERFLOW)

    # Owner ledger capacity and interior split capacity are checked before
    # changing the free list or writing an owner record.
    one_owner = init_allocator(plan, owner_capacity=1)
    assert one_owner is not None
    assert claim(one_owner, 0x100000, 1, 1)
    expect_failure_without_mutation(one_owner, 0x101000, 1, 2, ERR_CAPACITY)
    one_free = init_allocator(Plan(True, [(0x300000, 8 * PAGE_SIZE)],
                                   8 * PAGE_SIZE, 8), free_capacity=1)
    assert one_free is not None
    expect_failure_without_mutation(one_free, 0x302000, 2, 1, ERR_CAPACITY)

    # Empty plans are valid metadata states but have no claimable pages.
    empty = init_allocator(Plan(True, [], 0, 0))
    assert empty is not None and empty.total_pages == empty.free_pages == 0
    expect_failure_without_mutation(empty, 0x400000, 1, 1, ERR_NOT_FREE)

    # Malformed candidate plans are rejected before metadata initialization.
    assert init_allocator(Plan(False, [(0x100000, PAGE_SIZE)], PAGE_SIZE, 1)) is None
    assert init_allocator(Plan(True, [(0x100001, PAGE_SIZE)], PAGE_SIZE, 1)) is None
    assert init_allocator(Plan(True, [(0x100000, 2 * PAGE_SIZE),
                                      (0x102000, PAGE_SIZE)],
                               3 * PAGE_SIZE, 3)) is None  # adjacent, not canonical
    assert init_allocator(Plan(True, [(0x100000, PAGE_SIZE)], 2 * PAGE_SIZE, 2)) is None
    assert init_allocator(plan, free_capacity=1) is None
    assert init_allocator(plan, owner_capacity=0) is None

    # Detect corrupted accounting before allowing another ownership mutation.
    corrupt = init_allocator(plan)
    assert corrupt is not None
    corrupt.free_pages -= 1
    expect_failure_without_mutation(corrupt, 0x100000, 1, 7, ERR_LEDGER)

    print("Physical page allocator: bounded free extents, metadata-only claims, ownership ledger and fail-closed checks passed.")


if __name__ == "__main__":
    main()
