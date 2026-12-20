#!/usr/bin/env python3
"""Reference-model tests for bounded physical-page metadata and ownership."""
import ctypes
import mmap
from dataclasses import dataclass, field
import re
from pathlib import Path
from rust_harness import load as load_rust_harness

ROOT = Path(__file__).resolve().parents[1]
APERTURE_REGISTRY_RUST = (ROOT / "kernel/rust/src/mm/aperture_registry.rs").read_text(encoding="utf-8")
PAGE_ALLOCATOR_MAPPING_RUST = (ROOT / "kernel/rust/src/mm/allocator_mapping.rs").read_text(encoding="utf-8")
PAGE_ALLOCATOR_CLAIM_RUST = (ROOT / "kernel/rust/src/mm/allocator_claim.rs").read_text(encoding="utf-8")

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
ERR_NOT_OWNED = 7
ERR_OWNER_MISMATCH = 8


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
    generation: int = 1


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
        if base <= 0 or length <= 0 or base > U64_MAX or length > U64_MAX:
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
        if base <= 0 or base % PAGE_SIZE or pages <= 0 or pages > (U64_MAX >> 12):
            return False
        end = base + pages * PAGE_SIZE
        if end > U64_MAX or (index and base <= previous_end):
            return False
        previous_end = end
        free_sum += pages
    owner_sum = 0
    for i, owner in enumerate(state.owners):
        if (owner.base <= 0 or owner.base % PAGE_SIZE or owner.pages <= 0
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
            and len(state.owners) <= state.owner_capacity
            and 0 < state.generation <= U64_MAX)


def claim(state: Allocator, base: int, pages: int, owner_id: int) -> bool:
    def fail(code: int) -> bool:
        state.last_error = code
        return False

    if not state.valid:
        return fail(ERR_INPUT)
    if (base <= 0 or base > U64_MAX or base % PAGE_SIZE or pages <= 0
            or owner_id <= 0 or pages > (U64_MAX >> 12)):
        return fail(ERR_INPUT)
    byte_count = pages * PAGE_SIZE
    end = base + byte_count
    if end > U64_MAX:
        return fail(ERR_OVERFLOW)
    if not _consistent(state):
        return fail(ERR_LEDGER)
    if state.generation == U64_MAX:
        return fail(ERR_OVERFLOW)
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
    state.generation += 1
    state.last_error = ERR_NONE
    assert _consistent(state)
    return True



def allocate(state: Allocator, pages: int, alignment_pages: int,
             owner_id: int) -> int | None:
    """First-fit aligned allocation; ownership is committed through claim()."""
    if (not state.valid or pages <= 0 or pages > (U64_MAX >> 12)
            or alignment_pages <= 0 or alignment_pages > (U64_MAX >> 12)
            or alignment_pages & (alignment_pages - 1) or owner_id <= 0):
        state.last_error = ERR_INPUT
        return None
    if not _consistent(state):
        state.last_error = ERR_LEDGER
        return None
    if state.generation == U64_MAX:
        state.last_error = ERR_OVERFLOW
        return None
    if pages > state.free_pages:
        state.last_error = ERR_NOT_FREE
        return None

    for base, extent_pages in state.free:
        first_page = base // PAGE_SIZE
        aligned_page = (first_page + alignment_pages - 1) & -alignment_pages
        candidate = aligned_page * PAGE_SIZE
        extent_end = base + extent_pages * PAGE_SIZE
        end = candidate + pages * PAGE_SIZE
        if end <= extent_end:
            if claim(state, candidate, pages, owner_id):
                return candidate
            return None
    state.last_error = ERR_NOT_FREE
    return None


def release(state: Allocator, base: int, pages: int, owner_id: int) -> bool:
    """Release one wholly owned extent; model free-list insertion/coalescing."""
    def fail(code: int) -> bool:
        state.last_error = code
        return False

    if not state.valid:
        return fail(ERR_INPUT)
    if (base <= 0 or base > U64_MAX or base % PAGE_SIZE or pages <= 0
            or owner_id <= 0 or pages > (U64_MAX >> 12)):
        return fail(ERR_INPUT)
    byte_count = pages * PAGE_SIZE
    end = base + byte_count
    if end > U64_MAX:
        return fail(ERR_OVERFLOW)
    if not _consistent(state):
        return fail(ERR_LEDGER)
    if state.generation == U64_MAX:
        return fail(ERR_OVERFLOW)
    if pages > state.owned_pages:
        return fail(ERR_NOT_OWNED)

    owner_index = None
    owner = None
    for index, candidate in enumerate(state.owners):
        candidate_end = candidate.base + candidate.pages * PAGE_SIZE
        if base >= candidate.base and end <= candidate_end:
            owner_index, owner = index, candidate
            break
    if owner is None:
        return fail(ERR_NOT_OWNED)
    if owner.owner_id != owner_id:
        return fail(ERR_OWNER_MISMATCH)

    owner_end = owner.base + owner.pages * PAGE_SIZE
    left_pages = (base - owner.base) // PAGE_SIZE
    right_pages = (owner_end - end) // PAGE_SIZE
    new_owners = list(state.owners)
    if left_pages and right_pages:
        if len(new_owners) >= state.owner_capacity:
            return fail(ERR_CAPACITY)
        new_owners[owner_index:owner_index + 1] = [
            Owner(owner.base, left_pages, owner_id),
            Owner(end, right_pages, owner_id),
        ]
    elif left_pages:
        new_owners[owner_index] = Owner(owner.base, left_pages, owner_id)
    elif right_pages:
        new_owners[owner_index] = Owner(end, right_pages, owner_id)
    else:
        del new_owners[owner_index]

    insert_index = 0
    while insert_index < len(state.free) and state.free[insert_index][0] < base:
        insert_index += 1
    prev_adjacent = False
    next_adjacent = False
    if insert_index:
        prev_base, prev_pages = state.free[insert_index - 1]
        prev_adjacent = prev_base + prev_pages * PAGE_SIZE == base
    if insert_index < len(state.free):
        next_base, _next_pages = state.free[insert_index]
        next_adjacent = end == next_base

    new_free = list(state.free)
    if prev_adjacent and next_adjacent:
        prev_base, prev_pages = new_free[insert_index - 1]
        _next_base, next_pages = new_free[insert_index]
        new_free[insert_index - 1] = (prev_base, prev_pages + pages + next_pages)
        del new_free[insert_index]
    elif prev_adjacent:
        prev_base, prev_pages = new_free[insert_index - 1]
        new_free[insert_index - 1] = (prev_base, prev_pages + pages)
    elif next_adjacent:
        next_base, next_pages = new_free[insert_index]
        new_free[insert_index] = (base, next_pages + pages)
    else:
        if len(new_free) >= state.free_capacity:
            return fail(ERR_CAPACITY)
        new_free.insert(insert_index, (base, pages))

    state.free = new_free
    state.owners = new_owners
    state.free_pages += pages
    state.owned_pages -= pages
    state.generation += 1
    state.last_error = ERR_NONE
    assert _consistent(state)
    return True


def expect_release_failure_without_mutation(state: Allocator, base: int,
                                            pages: int, owner_id: int,
                                            expected_error: int) -> None:
    before = (list(state.free), list(state.owners), state.free_pages,
              state.owned_pages, state.total_pages, state.generation)
    assert not release(state, base, pages, owner_id)
    after = (list(state.free), list(state.owners), state.free_pages,
             state.owned_pages, state.total_pages, state.generation)
    assert before == after
    assert state.last_error == expected_error


def expect_failure_without_mutation(state: Allocator, base: int,
                                    pages: int, owner_id: int,
                                    expected_error: int) -> None:
    before = (list(state.free), list(state.owners), state.free_pages,
              state.owned_pages, state.total_pages, state.generation)
    assert not claim(state, base, pages, owner_id)
    after = (list(state.free), list(state.owners), state.free_pages,
             state.owned_pages, state.total_pages, state.generation)
    assert before == after
    assert state.last_error == expected_error



def test_inactive_root_smoke_contract() -> None:
    """The Rust live smoke builds only a zeroed, owned, inactive root."""
    abi = (ROOT / "include/page_allocator.inc").read_text(encoding="utf-8")
    entry = (ROOT / "kernel/entry.asm").read_text(encoding="utf-8")
    assert "%if PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT_size != 104" in abi
    assert "call page_allocator_inactive_root_smoke" in entry
    for token in (
        "page_allocator_allocate(",
        "paging_walk_virtual(",
        "PAGING_RESULT_PRESENT",
        "PAGING_RESULT_WRITABLE",
        "PAGING_RESULT_USER",
        "PAT_SMALL_FORBIDDEN",
        "PAT_LARGE_FORBIDDEN",
        "cache_policy_range_is_wb(",
        "page_access_init(",
        "page_access_register_verified(",
        "page_access_zero_owned(",
        "ROOT_SMOKE_PAGE_QWORDS",
        "paging_root_set_register_inactive(",
        "paging_root_set_validate_locked(",
        "paging_space_init(",
        "SPACE_FLAG_TLB_FLUSH_REQUIRED",
        "ROOT_DESCRIPTOR_INACTIVE",
        "PAGING_FLAG_UEFI_IDENTITY_VALIDATED",
        "paging_root_set_unregister_inactive(",
        "page_allocator_release(",
    ):
        assert token in PAGE_ALLOCATOR_MAPPING_RUST, token
    smoke = PAGE_ALLOCATOR_MAPPING_RUST.split(
        "fn page_allocator_inactive_root_smoke", 1
    )[1]
    assert smoke.index("page_access_register_verified(") < smoke.index("page_access_zero_owned(")
    assert smoke.index("page_access_zero_owned(") < smoke.index("paging_root_set_register_inactive(")
    cleanup = PAGE_ALLOCATOR_MAPPING_RUST.split("unsafe fn root_smoke_cleanup(", 1)[1].split(
        "fn page_allocator_inactive_root_smoke", 1
    )[0]
    assert "root_smoke_cleanup(" in smoke
    assert cleanup.index("paging_root_set_unregister_inactive(") < cleanup.index("page_allocator_release(")
    assert not re.search(r"\bmov\s+cr[0-4]|\binvlpg\b|\binvpcid\b", smoke, re.IGNORECASE)
    assert "serial_allocator_inactive_root_ready" in entry
    assert "call page_allocator_inactive_root_smoke" in entry
    assert entry.index("serial_paging_space_active_root_rejected") < entry.index("call page_allocator_inactive_root_smoke")
    assert "inactive_root_smoke_mappings" in entry
    assert "PAGING_SPACE_MAX_MAPPINGS * PAGING_SPACE_MAPPING_size" in entry
    assert "PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.mapping_capacity], PAGING_SPACE_MAX_MAPPINGS" in entry


def test_checked_table_walk_call_abi() -> None:
    """Every checked-table walk passes VA, resolver, and cookie in ABI order."""
    def checked_calls(source: str, expected_cookie: str) -> int:
        lines = source.splitlines()
        count = 0
        for index, line in enumerate(lines):
            if "call paging_walk_virtual" not in line:
                continue
            window = lines[max(0, index - 5):index]
            if not any("paging_space_checked_table_resolver" in item for item in window):
                continue
            joined = "\n".join(window)
            cookie = re.search(r"(?m)^\s*mov rcx, (r[a-z0-9]+)$", joined)
            assert cookie, joined
            if cookie.group(1) != expected_cookie:
                continue
            assert re.search(r"(?m)^\s*mov rsi, (?:\[.*\]|rax)$", joined), joined
            assert re.search(r"(?m)^\s*lea rdx, \[rel paging_space_checked_table_resolver\]$", joined), joined
            count += 1
        return count

    # AP guard reserve/release walks now use the typed Rust System V ABI.

    guard_registry = (ROOT / "kernel/rust/src/mm/guard_registry.rs").read_text(encoding="utf-8")
    leaf_walk = guard_registry[
        guard_registry.index("unsafe fn leaf_is_absent"):
        guard_registry.index("unsafe fn ledger_interval_is_absent")
    ]
    assert "let resolver = checked_table_resolver_address()" in leaf_walk
    assert "paging_walk_virtual(" in leaf_walk

    for start_marker, end_marker in (
        ("unsafe fn reserve_locked", "/// Atomically reserve"),
        ("unsafe fn release_locked", "/// Query whether any sparse aperture"),
    ):
        start = APERTURE_REGISTRY_RUST.index(start_marker)
        end = APERTURE_REGISTRY_RUST.index(end_marker, start)
        aperture_walk = APERTURE_REGISTRY_RUST[start:end]
        assert "for slot in 0..(APERTURE_SIZE / PAGE_SIZE)" in aperture_walk
        assert "paging_walk_virtual(" in aperture_walk


def test_inactive_mapping_smoke_contract() -> None:
    """The Rust mapping smoke keeps the two-range map/unmap lifecycle contract."""
    abi = (ROOT / "include/page_allocator.inc").read_text(encoding="utf-8")
    entry = (ROOT / "kernel/entry.asm").read_text(encoding="utf-8")
    assert "%if PAGE_ALLOCATOR_ALIAS_CONTEXT_size != 32" in abi
    assert "%if PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE_size != 32" in abi
    assert "%if PAGE_ALLOCATOR_MAPPING_SMOKE_CONTEXT_size != 32" in abi
    for token in (
        'pub unsafe extern "sysv64" fn page_allocator_inactive_mapping_smoke',
        "paging_plan_map_4k(",
        "paging_commit_map_full(",
        "paging_space_register_verified(",
        "paging_space_unmap_page(",
        "mapping_smoke_leaf_matches(",
        "mapping_smoke_absent(",
        "MAPPING_SMOKE_MAP_USER",
        "MAPPING_SMOKE_MAP_WRITE",
        "MAPPING_SMOKE_MAP_NX",
        "MAPPING_SMOKE_TABLE_CAPACITY",
        "page_allocator_mapping_table_allocate",
        "page_allocator_mapping_table_release",
        "page_allocator_validate_table_owner",
        "page_allocator_mapping_resolve_writable_alias",
        "page_allocator_mapping_refresh_access(",
        "unmap_offsets = [0u64, 1, 3, 4]",
        "table_pages.iter().any",
        "root_smoke_interrupt_restore(saved_flags)",
        "refresh_eligible",
    ):
        assert token in PAGE_ALLOCATOR_MAPPING_RUST, token
    smoke = PAGE_ALLOCATOR_MAPPING_RUST.split(
        'pub unsafe extern "sysv64" fn page_allocator_inactive_mapping_smoke', 1
    )[1]
    assert smoke.index("paging_plan_map_4k(") < smoke.index("paging_commit_map_full(")
    assert smoke.index("paging_commit_map_full(") < smoke.index("paging_space_register_verified(")
    assert smoke.index("paging_space_register_verified(") < smoke.index("mapping_smoke_leaf_matches(")
    assert smoke.index("mapping_smoke_leaf_matches(") < smoke.index("paging_space_unmap_page(")
    assert smoke.index("paging_space_unmap_page(") < smoke.index("page_allocator_mapping_refresh_access(")
    assert smoke.count("paging_space_register_verified(") == 2
    assert smoke.count("paging_space_unmap_page(") == 1
    assert "for (index, offset_pages) in unmap_offsets.into_iter().enumerate()" in smoke
    assert "let expected_reclaimed = target.level_count.saturating_sub(1)" in smoke
    assert "committed" in smoke and "data_base" in smoke
    assert "mov cr3" not in smoke.lower()
    assert not re.search(r"\binvlpg\b|\binvpcid\b", smoke, re.IGNORECASE)
    assert "serial_allocator_inactive_mapping_ready" in entry
    assert "serial_allocator_inactive_user_permissions_ready" in entry
    assert "call page_allocator_inactive_mapping_smoke" in entry
    assert entry.index("serial_allocator_inactive_root_ready") < entry.index("call page_allocator_inactive_mapping_smoke")
    assert entry.index("serial_allocator_inactive_unmap_ready") < entry.index("serial_allocator_inactive_user_permissions_ready")




def test_rust_allocator_init() -> None:
    """Drive the Rust initializer through its exported System V ABI."""
    library = load_rust_harness()
    assert library is not None, "the Rust host harness requires the pinned Rust toolchain"

    class UsableRange(ctypes.Structure):
        _fields_ = [("base", ctypes.c_uint64), ("length", ctypes.c_uint64)]

    class UsableInfo(ctypes.Structure):
        _fields_ = [
            ("flags", ctypes.c_uint32), ("candidate_count", ctypes.c_uint32),
            ("blocked_count", ctypes.c_uint32), ("output_count", ctypes.c_uint32),
            ("usable_bytes", ctypes.c_uint64), ("page_count", ctypes.c_uint64),
            ("ranges_pointer", ctypes.c_uint64), ("ranges_capacity", ctypes.c_uint32),
            ("reserved0", ctypes.c_uint32),
        ]

    class FreeRange(ctypes.Structure):
        _fields_ = [("base", ctypes.c_uint64), ("page_count", ctypes.c_uint64)]

    class OwnerRange(ctypes.Structure):
        _fields_ = [
            ("base", ctypes.c_uint64), ("page_count", ctypes.c_uint64),
            ("owner_id", ctypes.c_uint32), ("flags", ctypes.c_uint32),
        ]

    class AllocatorInfo(ctypes.Structure):
        _fields_ = [
            ("flags", ctypes.c_uint32), ("last_error", ctypes.c_uint32),
            ("free_range_count", ctypes.c_uint32), ("free_range_capacity", ctypes.c_uint32),
            ("owner_count", ctypes.c_uint32), ("owner_capacity", ctypes.c_uint32),
            ("total_pages", ctypes.c_uint64), ("free_pages", ctypes.c_uint64),
            ("owned_pages", ctypes.c_uint64), ("free_ranges_pointer", ctypes.c_uint64),
            ("owners_pointer", ctypes.c_uint64), ("generation", ctypes.c_uint64),
        ]

    init = library.page_allocator_init
    init.argtypes = [
        ctypes.c_uint64, ctypes.c_uint64, ctypes.c_uint64, ctypes.c_uint32,
        ctypes.c_uint64, ctypes.c_uint32,
    ]
    init.restype = ctypes.c_uint32

    def invoke(
        pairs: list[tuple[int, int]],
        *,
        flags: int = VALID,
        page_count: int | None = None,
        usable_bytes: int | None = None,
        free_capacity: int = 4,
        owner_capacity: int = 3,
        ranges_pointer: int | None = None,
        output_count: int | None = None,
        ranges_capacity: int | None = None,
    ):
        ranges = (UsableRange * max(1, len(pairs)))()
        for index, (base, length) in enumerate(pairs):
            ranges[index] = UsableRange(base, length)
        free = (FreeRange * max(1, free_capacity))()
        owners = (OwnerRange * max(1, owner_capacity))()
        out = AllocatorInfo()
        out.flags = 0xA5A5A5A5
        info = UsableInfo(
            flags=flags,
            output_count=len(pairs) if output_count is None else output_count,
            usable_bytes=sum(length for _, length in pairs) if usable_bytes is None else usable_bytes,
            page_count=sum(length // PAGE_SIZE for _, length in pairs) if page_count is None else page_count,
            ranges_pointer=ctypes.addressof(ranges) if ranges_pointer is None else ranges_pointer,
            ranges_capacity=len(pairs) if ranges_capacity is None else ranges_capacity,
        )
        result = init(
            ctypes.addressof(info), ctypes.addressof(out), ctypes.addressof(free),
            free_capacity, ctypes.addressof(owners), owner_capacity,
        )
        return result, info, out, free, owners, ranges

    good, _, out, free, owners, _ = invoke([
        (0x100000, 2 * PAGE_SIZE), (0x200000, PAGE_SIZE),
    ], free_capacity=4, owner_capacity=3)
    assert good == 1
    assert (out.flags, out.last_error, out.free_range_count, out.free_range_capacity) == (1, 0, 2, 4)
    assert (out.owner_count, out.owner_capacity, out.total_pages, out.free_pages) == (0, 3, 3, 3)
    assert out.owned_pages == 0 and out.generation == 1
    assert out.free_ranges_pointer == ctypes.addressof(free)
    assert out.owners_pointer == ctypes.addressof(owners)
    assert [(free[i].base, free[i].page_count) for i in range(2)] == [
        (0x100000, 2), (0x200000, 1),
    ]
    assert all((owners[i].base, owners[i].page_count, owners[i].owner_id, owners[i].flags)
               == (0, 0, 0, 0) for i in range(3))

    empty, _, empty_out, empty_free, empty_owners, _ = invoke(
        [], page_count=0, usable_bytes=0, free_capacity=2, owner_capacity=1,
    )
    assert empty == 1 and empty_out.flags == 1
    assert empty_out.free_range_count == 0 and empty_out.total_pages == 0
    assert empty_out.generation == 1
    assert empty_free[0].base == 0 and empty_owners[0].flags == 0

    invalid, _, invalid_out, invalid_free, invalid_owners, _ = invoke(
        [(0x300000, PAGE_SIZE)], flags=0,
    )
    assert invalid == 0 and invalid_out.flags == 0 and invalid_out.last_error == ERR_INPUT
    assert invalid_free[0].base == 0 and invalid_owners[0].flags == 0

    capacity, _, capacity_out, _, _, _ = invoke(
        [(0x100000, PAGE_SIZE), (0x200000, PAGE_SIZE)], free_capacity=1,
    )
    assert capacity == 0 and capacity_out.last_error == ERR_CAPACITY

    bad_plans = [
        [(0, PAGE_SIZE)],  # reserved allocation-failure sentinel
        [(0x100001, PAGE_SIZE)],  # unaligned
        [(0x100000, 0)],  # empty extent
        [(0x102000, PAGE_SIZE), (0x100000, PAGE_SIZE)],  # unsorted
        [(0x100000, 2 * PAGE_SIZE), (0x102000, PAGE_SIZE)],  # adjacent
        [(0x100000, 2 * PAGE_SIZE), (0x101000, PAGE_SIZE)],  # overlap
    ]
    for pairs in bad_plans:
        result, _, record, _, _, _ = invoke(pairs)
        assert result == 0 and record.last_error == ERR_INPUT

    mismatch, _, mismatch_out, _, _, _ = invoke(
        [(0x100000, PAGE_SIZE)], page_count=2,
    )
    assert mismatch == 0 and mismatch_out.last_error == ERR_INPUT

    overflow, _, overflow_out, _, _, _ = invoke(
        [(0x100000, PAGE_SIZE)], ranges_pointer=U64_MAX - 7,
    )
    assert overflow == 0 and overflow_out.last_error == ERR_OVERFLOW

    byte_overflow, _, byte_overflow_out, _, _, _ = invoke(
        [(U64_MAX - 0xFFF, 2 * PAGE_SIZE)],
    )
    assert byte_overflow == 0 and byte_overflow_out.last_error == ERR_OVERFLOW

    print("Rust page allocator initialization: validated plans, capacities, empty plans, and transactional rejection passed.")



def test_rust_allocator_owner_validation() -> None:
    """Exercise both Rust owner callbacks against the real page-access ledger."""
    library = load_rust_harness()
    assert library is not None, "the Rust host harness requires the pinned Rust toolchain"

    class FreeRange(ctypes.Structure):
        _fields_ = [("base", ctypes.c_uint64), ("pages", ctypes.c_uint64)]

    class OwnerRange(ctypes.Structure):
        _fields_ = [
            ("base", ctypes.c_uint64), ("pages", ctypes.c_uint64),
            ("owner_id", ctypes.c_uint32), ("flags", ctypes.c_uint32),
        ]

    class AllocatorInfo(ctypes.Structure):
        _fields_ = [
            ("flags", ctypes.c_uint32), ("last_error", ctypes.c_uint32),
            ("free_count", ctypes.c_uint32), ("free_capacity", ctypes.c_uint32),
            ("owner_count", ctypes.c_uint32), ("owner_capacity", ctypes.c_uint32),
            ("total_pages", ctypes.c_uint64), ("free_pages", ctypes.c_uint64),
            ("owned_pages", ctypes.c_uint64), ("free", ctypes.c_uint64),
            ("owners", ctypes.c_uint64), ("generation", ctypes.c_uint64),
        ]

    table = library.page_allocator_validate_table_owner
    table.argtypes = [ctypes.c_uint64, ctypes.c_uint32, ctypes.c_uint64]
    table.restype = ctypes.c_uint32
    mapping = library.page_allocator_validate_mapping_owner
    mapping.argtypes = [
        ctypes.c_uint64, ctypes.c_uint32, ctypes.c_uint64, ctypes.c_uint64,
    ]
    mapping.restype = ctypes.c_uint32

    free = (FreeRange * 1)(FreeRange(0x8000, 4))
    owners = (OwnerRange * 2)(
        OwnerRange(0x2000, 1, 2, 1),
        OwnerRange(0x5000, 1, 5, 1),
    )
    info = AllocatorInfo(
        flags=1, free_count=1, free_capacity=1, owner_count=2,
        owner_capacity=2, total_pages=6, free_pages=4, owned_pages=2,
        free=ctypes.addressof(free), owners=ctypes.addressof(owners), generation=1,
    )
    address = ctypes.addressof(info)

    assert table(0x2000, 2, address) == 1
    assert table(0x2000, 1, address) == 0
    assert table(0x5000, 2, address) == 0
    assert table(0x2001, 2, address) == 0
    assert table(U64_MAX - 0xFFF, 2, address) == 0
    assert table(0x2000, 2, 0) == 0

    assert mapping(0x5000, 5, 0xDEADBEEF, address) == 1  # map flags are intentionally ignored
    assert mapping(0x2000, 2, 0, address) == 1
    assert mapping(0x5000, 2, 0, address) == 0
    assert mapping(0x5000, 0, 0, address) == 0
    assert mapping(0x5000, 5, 0, 0) == 0
    assert mapping(U64_MAX - 0xFFF, 5, 0, address) == 0

    info.flags = 0
    assert table(0x2000, 2, address) == 0
    assert mapping(0x5000, 5, 0, address) == 0
    print("Rust page allocator owner callbacks: exact owner, page bounds, overflow, and invalid-ledger checks passed.")



def test_rust_allocator_table_owner_claim() -> None:
    """Exercise the locked direct owner-ledger callback and lock ownership rules."""
    library = load_rust_harness()
    assert library is not None, "the Rust host harness requires the pinned Rust toolchain"

    class OwnerRange(ctypes.Structure):
        _fields_ = [
            ("base", ctypes.c_uint64), ("pages", ctypes.c_uint64),
            ("owner_id", ctypes.c_uint32), ("flags", ctypes.c_uint32),
        ]

    class AllocatorInfo(ctypes.Structure):
        _fields_ = [
            ("flags", ctypes.c_uint32), ("last_error", ctypes.c_uint32),
            ("free_count", ctypes.c_uint32), ("free_capacity", ctypes.c_uint32),
            ("owner_count", ctypes.c_uint32), ("owner_capacity", ctypes.c_uint32),
            ("total_pages", ctypes.c_uint64), ("free_pages", ctypes.c_uint64),
            ("owned_pages", ctypes.c_uint64), ("free", ctypes.c_uint64),
            ("owners", ctypes.c_uint64), ("generation", ctypes.c_uint64),
        ]

    callback = library.page_allocator_validate_table_owner_claim
    callback.argtypes = [ctypes.c_uint64, ctypes.c_uint32, ctypes.c_uint64]
    callback.restype = ctypes.c_uint32
    try_acquire = library.paging_global_lock_try_acquire
    try_acquire.argtypes = []
    try_acquire.restype = ctypes.c_uint32
    is_owned = library.paging_global_lock_is_owned
    is_owned.argtypes = []
    is_owned.restype = ctypes.c_uint32
    release_lock = library.paging_global_lock_release
    release_lock.argtypes = []
    release_lock.restype = None

    host_if = ctypes.c_uint32.in_dll(library, "paging_smp_host_interrupts_enabled")
    host_apic = ctypes.c_uint32.in_dll(library, "paging_smp_host_apic_id")
    lock_available = ctypes.c_uint32.in_dll(library, "paging_guard_host_lock_available")
    host_if.value = 0
    host_apic.value = 0
    lock_available.value = 1

    owners = (OwnerRange * 2)(
        OwnerRange(0x2000, 1, 2, 1),
        OwnerRange(0x5000, 1, 5, 1),
    )
    info = AllocatorInfo(
        flags=1, owner_count=2, owner_capacity=2,
        owners=ctypes.addressof(owners), generation=1,
    )
    address = ctypes.addressof(info)

    assert callback(0x2000, 2, address) == 1
    assert is_owned() == 0  # callback acquired and released the lock
    assert callback(0x5000, 2, address) == 0
    assert callback(0x2000, 1, address) == 0
    assert callback(0x2001, 2, address) == 0
    assert callback(U64_MAX - 0xFFF, 2, address) == 0
    assert callback(0x2000, 2, 0) == 0

    assert try_acquire() == 1
    assert callback(0x2000, 2, address) == 1
    assert is_owned() == 1  # borrowed lock remains owned by its caller
    release_lock()
    assert is_owned() == 0

    lock_available.value = 0
    assert callback(0x2000, 2, address) == 0
    lock_available.value = 1
    host_if.value = 1
    assert callback(0x2000, 2, address) == 0
    host_if.value = 0

    info.owner_count = 0
    assert callback(0x2000, 2, address) == 0
    info.owner_count = 2
    info.owner_capacity = 1
    assert callback(0x2000, 2, address) == 0
    info.owner_capacity = 2
    owners[1].flags = 0
    assert callback(0x2000, 2, address) == 0
    owners[1].flags = 1
    owners[1].owner_id = 0
    assert callback(0x2000, 2, address) == 0
    owners[1].owner_id = 5
    owners[1].base = U64_MAX - 0xFFF
    owners[1].pages = 2
    assert callback(0x2000, 2, address) == 0
    owners[1] = OwnerRange(0x2000, 1, 2, 1)
    assert callback(0x2000, 2, address) == 0  # duplicate matching claims

    owners[1] = OwnerRange(0x2000, 1, 5, 1)
    assert callback(0x2000, 2, address) == 0  # another owner overlaps the page
    owners[1] = OwnerRange(0x5000, 1, 5, 1)
    info.owners = U64_MAX - 7
    assert callback(0x2000, 2, address) == 0
    info.owners = ctypes.addressof(owners)
    assert callback(0x2000, 2, U64_MAX - 7) == 0
    info.generation = 0
    assert callback(0x2000, 2, address) == 0
    info.generation = 1
    info.flags = 0
    assert callback(0x2000, 2, address) == 0
    assert is_owned() == 0
    print("Rust page-table owner-claim validator: ledger corruption and lock borrow/acquire/release checks passed.")



def test_rust_allocator_mapping_owner_claim() -> None:
    """Exercise the exclusive user-image owner claim and mapping flag policy."""
    library = load_rust_harness()
    assert library is not None, "the Rust host harness requires the pinned Rust toolchain"

    class OwnerRange(ctypes.Structure):
        _fields_ = [
            ("base", ctypes.c_uint64), ("pages", ctypes.c_uint64),
            ("owner_id", ctypes.c_uint32), ("flags", ctypes.c_uint32),
        ]

    class AllocatorInfo(ctypes.Structure):
        _fields_ = [
            ("flags", ctypes.c_uint32), ("last_error", ctypes.c_uint32),
            ("free_count", ctypes.c_uint32), ("free_capacity", ctypes.c_uint32),
            ("owner_count", ctypes.c_uint32), ("owner_capacity", ctypes.c_uint32),
            ("total_pages", ctypes.c_uint64), ("free_pages", ctypes.c_uint64),
            ("owned_pages", ctypes.c_uint64), ("free", ctypes.c_uint64),
            ("owners", ctypes.c_uint64), ("generation", ctypes.c_uint64),
        ]

    callback = library.page_allocator_validate_mapping_owner_claim
    callback.argtypes = [
        ctypes.c_uint64, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_uint64,
    ]
    callback.restype = ctypes.c_uint32
    host_if = ctypes.c_uint32.in_dll(library, "paging_smp_host_interrupts_enabled")
    host_apic = ctypes.c_uint32.in_dll(library, "paging_smp_host_apic_id")
    lock_available = ctypes.c_uint32.in_dll(library, "paging_guard_host_lock_available")
    host_if.value = 0
    host_apic.value = 0
    lock_available.value = 1

    owners = (OwnerRange * 1)(OwnerRange(0x2000, 1, 8, 1))
    info = AllocatorInfo(
        flags=1, owner_count=1, owner_capacity=1,
        owners=ctypes.addressof(owners), generation=9,
    )
    address = ctypes.addressof(info)
    user = 1 << 1
    write = 1 << 0
    nx = 1 << 2

    assert callback(0x2000, 8, user, address) == 1
    assert callback(0x2000, 8, user | nx, address) == 1
    assert callback(0x2000, 8, user | write | nx, address) == 1
    assert callback(0x2000, 8, user | write, address) == 0
    assert callback(0x2000, 8, 0, address) == 0
    assert callback(0x2000, 8, user | 0x8, address) == 0
    assert callback(0x2000, 2, user, address) == 0
    assert callback(0x2000, 8, user, 0) == 0
    assert callback(0x2001, 8, user, address) == 0
    assert callback(U64_MAX - 0xFFF, 8, user, address) == 0

    info.generation = 0
    assert callback(0x2000, 8, user, address) == 0
    info.generation = 9
    info.owner_count = 0
    assert callback(0x2000, 8, user, address) == 0
    info.owner_count = 1

    info.owners = U64_MAX - 7
    assert callback(0x2000, 8, user, address) == 0  # checked full owner-table extent
    info.owners = ctypes.addressof(owners)
    owners[0].flags = 0
    assert callback(0x2000, 8, user, address) == 0
    owners[0].flags = 1
    owners[0].pages = 1 << 52
    assert callback(0x2000, 8, user, address) == 0
    owners[0].pages = 1

    duplicate = (OwnerRange * 2)(
        OwnerRange(0x2000, 1, 8, 1),
        OwnerRange(0x2000, 1, 8, 1),
    )
    info.owner_count = 2
    info.owner_capacity = 2
    info.owners = ctypes.addressof(duplicate)
    assert callback(0x2000, 8, user, address) == 0  # overlapping records are ambiguous

    info.owner_count = 1
    info.owner_capacity = 1
    info.owners = ctypes.addressof(owners)
    owners[0] = OwnerRange(0x2000, 1, 8, 1)
    lock_available.value = 0
    assert callback(0x2000, 8, user, address) == 0
    lock_available.value = 1
    host_if.value = 1
    assert callback(0x2000, 8, user, address) == 0
    host_if.value = 0
    info.flags = 0
    assert callback(0x2000, 8, user, address) == 0
    print("Rust mapping-owner validator: user permissions, exclusive ownership, checked extents and lock policy passed.")



def test_rust_direct_alias_one_adapter() -> None:
    """The one-page adapter reaches the Rust direct-map verifier with count one."""
    library = load_rust_harness()
    assert library is not None, "the Rust host harness requires the pinned Rust toolchain"

    class PagingInfo(ctypes.Structure):
        _fields_ = [
            ("flags", ctypes.c_uint32), ("last_error", ctypes.c_uint32),
            ("cr0", ctypes.c_uint64), ("cr3_raw", ctypes.c_uint64),
            ("root_physical", ctypes.c_uint64), ("cr4", ctypes.c_uint64),
            ("efer", ctypes.c_uint64), ("physical_address_bits", ctypes.c_uint32),
            ("virtual_address_bits", ctypes.c_uint32), ("level_count", ctypes.c_uint32),
            ("reserved", ctypes.c_uint32),
        ]

    class ResolverContext(ctypes.Structure):
        _fields_ = [
            ("plan_info", ctypes.c_uint64), ("install_info", ctypes.c_uint64),
            ("flags", ctypes.c_uint32), ("reserved", ctypes.c_uint32),
        ]

    class InstallInfo(ctypes.Structure):
        _fields_ = [
            ("flags", ctypes.c_uint32), ("last_error", ctypes.c_uint32),
            ("root_physical", ctypes.c_uint64), ("tail", ctypes.c_uint8 * 72),
        ]

    class AliasContext(ctypes.Structure):
        _fields_ = [
            ("active_paging_info", ctypes.c_uint64), ("direct_map_context", ctypes.c_uint64),
            ("cache_policy_info", ctypes.c_uint64), ("flags", ctypes.c_uint32),
            ("reserved", ctypes.c_uint32),
        ]

    one = library.page_allocator_mapping_resolve_direct_alias_one
    one.argtypes = [ctypes.c_uint64, ctypes.c_uint64]
    one.restype = ctypes.c_uint64
    plan_status = ctypes.c_uint32.in_dll(library, "page_allocator_host_direct_plan_status")
    plan_alias = ctypes.c_uint64.in_dll(library, "page_allocator_host_direct_plan_alias")
    plan_info_seen = ctypes.c_uint64.in_dll(library, "page_allocator_host_direct_plan_info")
    plan_physical = ctypes.c_uint64.in_dll(library, "page_allocator_host_direct_plan_physical")
    plan_length = ctypes.c_uint64.in_dll(library, "page_allocator_host_direct_plan_length")
    walk_va = ctypes.c_uint64.in_dll(library, "page_allocator_host_walk_virtual_address")
    walk_resolver = ctypes.c_uint64.in_dll(library, "page_allocator_host_walk_resolver")
    walk_cookie = ctypes.c_uint64.in_dll(library, "page_allocator_host_walk_cookie")
    walk_pa = ctypes.c_uint64.in_dll(library, "paging_guard_host_walk_present_pa")
    walk_present_va = ctypes.c_uint64.in_dll(library, "paging_guard_host_walk_present_va")
    walk_flags = ctypes.c_uint64.in_dll(library, "page_allocator_host_walk_effective_flags")
    cache_info_seen = ctypes.c_uint64.in_dll(library, "page_allocator_host_cache_policy_info")
    cache_base_seen = ctypes.c_uint64.in_dll(library, "page_allocator_host_cache_policy_base")
    cache_length_seen = ctypes.c_uint64.in_dll(library, "page_allocator_host_cache_policy_length")
    data_base = ctypes.c_uint64.in_dll(library, "page_allocator_inactive_mapping_data_base")

    physical = 0x9000
    direct_alias = 0xFFFF800000009000
    paging = PagingInfo(flags=1, root_physical=0x100000, physical_address_bits=52,
                        virtual_address_bits=48, level_count=4)
    paging_address = ctypes.addressof(paging)
    plan = (ctypes.c_uint64 * 9)()
    install = InstallInfo(flags=1 | 8, root_physical=0x100000)
    direct_context = ResolverContext(
        plan_info=ctypes.addressof(plan), install_info=ctypes.addressof(install),
        flags=1, reserved=0,
    )
    cache = (ctypes.c_uint64 * 19)()
    context = AliasContext(
        active_paging_info=paging_address,
        direct_map_context=ctypes.addressof(direct_context),
        cache_policy_info=ctypes.addressof(cache), flags=1, reserved=0,
    )
    plan_status.value = 0
    plan_alias.value = direct_alias
    walk_present_va.value = direct_alias
    walk_pa.value = physical
    walk_flags.value = 0xB
    walk_resolver.value = walk_cookie.value = 0
    walk_cookie.value = ctypes.addressof(direct_context)
    data_base.value = 0xABCDEF

    assert one(physical, ctypes.addressof(context)) == direct_alias
    assert plan_info_seen.value == ctypes.addressof(plan)
    assert (plan_physical.value, plan_length.value) == (physical, PAGE_SIZE)
    assert walk_va.value == direct_alias and walk_resolver.value != 0
    assert walk_cookie.value == ctypes.addressof(direct_context)
    assert (cache_info_seen.value, cache_base_seen.value, cache_length_seen.value) == (
        ctypes.addressof(cache), physical, PAGE_SIZE,
    )
    assert data_base.value == 0xABCDEF
    print("Rust one-page direct-alias adapter: one-page plan, live translation and WB proof passed.")


def test_rust_direct_alias_range_resolver() -> None:
    """Check direct-map install state, full-range planning, live walk and WB policy."""
    library = load_rust_harness()
    assert library is not None, "the Rust host harness requires the pinned Rust toolchain"

    class PagingInfo(ctypes.Structure):
        _fields_ = [
            ("flags", ctypes.c_uint32), ("last_error", ctypes.c_uint32),
            ("cr0", ctypes.c_uint64), ("cr3_raw", ctypes.c_uint64),
            ("root_physical", ctypes.c_uint64), ("cr4", ctypes.c_uint64),
            ("efer", ctypes.c_uint64), ("physical_address_bits", ctypes.c_uint32),
            ("virtual_address_bits", ctypes.c_uint32), ("level_count", ctypes.c_uint32),
            ("reserved", ctypes.c_uint32),
        ]

    class ResolverContext(ctypes.Structure):
        _fields_ = [
            ("plan_info", ctypes.c_uint64), ("install_info", ctypes.c_uint64),
            ("flags", ctypes.c_uint32), ("reserved", ctypes.c_uint32),
        ]

    class InstallInfo(ctypes.Structure):
        _fields_ = [
            ("flags", ctypes.c_uint32), ("last_error", ctypes.c_uint32),
            ("root_physical", ctypes.c_uint64), ("tail", ctypes.c_uint8 * 72),
        ]

    class AliasContext(ctypes.Structure):
        _fields_ = [
            ("active_paging_info", ctypes.c_uint64), ("direct_map_context", ctypes.c_uint64),
            ("cache_policy_info", ctypes.c_uint64), ("flags", ctypes.c_uint32),
            ("reserved", ctypes.c_uint32),
        ]

    resolve = library.page_allocator_mapping_resolve_direct_alias
    resolve.argtypes = [ctypes.c_uint64, ctypes.c_uint64, ctypes.c_uint64]
    resolve.restype = ctypes.c_uint64

    def ctrl(name, kind):
        return kind.in_dll(library, name)

    plan_status = ctrl("page_allocator_host_direct_plan_status", ctypes.c_uint32)
    plan_alias = ctrl("page_allocator_host_direct_plan_alias", ctypes.c_uint64)
    plan_physical = ctrl("page_allocator_host_direct_plan_physical", ctypes.c_uint64)
    plan_length = ctrl("page_allocator_host_direct_plan_length", ctypes.c_uint64)
    walk_status = ctrl("page_allocator_host_walk_status", ctypes.c_uint32)
    walk_present_va = ctrl("paging_guard_host_walk_present_va", ctypes.c_uint64)
    walk_present_pa = ctrl("paging_guard_host_walk_present_pa", ctypes.c_uint64)
    walk_flags = ctrl("page_allocator_host_walk_effective_flags", ctypes.c_uint64)
    cache_status = ctrl("page_allocator_host_cache_policy_status", ctypes.c_uint32)
    cache_info_seen = ctrl("page_allocator_host_cache_policy_info", ctypes.c_uint64)
    cache_base_seen = ctrl("page_allocator_host_cache_policy_base", ctypes.c_uint64)
    cache_length_seen = ctrl("page_allocator_host_cache_policy_length", ctypes.c_uint64)

    physical = 0x120000
    direct_alias = 0xFFFF800000120000
    paging = PagingInfo(flags=1, root_physical=0x200000, physical_address_bits=52,
                        virtual_address_bits=48, level_count=4)
    paging_address = ctypes.addressof(paging)
    plan = (ctypes.c_uint64 * 9)()
    install = InstallInfo(flags=1 | 8, root_physical=0x200000)
    direct_context = ResolverContext(
        plan_info=ctypes.addressof(plan), install_info=ctypes.addressof(install),
        flags=1, reserved=0,
    )
    cache = (ctypes.c_uint64 * 19)()
    context = AliasContext(
        active_paging_info=paging_address,
        direct_map_context=ctypes.addressof(direct_context),
        cache_policy_info=ctypes.addressof(cache), flags=1, reserved=0,
    )
    address = ctypes.addressof(context)

    def configure(*, plan_result=0, alias=direct_alias, walk_result=0,
                  resolved=physical, flags=0xB, cache_result=0):
        plan_status.value = plan_result
        plan_alias.value = alias
        walk_status.value = walk_result
        walk_present_va.value = direct_alias
        walk_present_pa.value = resolved
        walk_flags.value = flags
        cache_status.value = cache_result

    configure()
    assert resolve(physical, 3, address) == direct_alias
    assert (plan_physical.value, plan_length.value) == (physical, 3 * PAGE_SIZE)
    assert (cache_info_seen.value, cache_base_seen.value, cache_length_seen.value) == (
        ctypes.addressof(cache), physical, 3 * PAGE_SIZE,
    )
    assert resolve(physical, 0, address) == 0
    assert resolve(physical + 1, 3, address) == 0
    assert resolve(physical, 1 << 52, address) == 0
    assert resolve(U64_MAX - 0xFFF, 2, address) == 0
    assert resolve(physical, 3, 0) == 0
    assert resolve(physical, 3, address + 1) == 0

    context.flags = 0
    assert resolve(physical, 3, address) == 0
    context.flags = 1
    context.reserved = 1
    assert resolve(physical, 3, address) == 0
    context.reserved = 0
    context.active_paging_info = 0
    assert resolve(physical, 3, address) == 0
    context.active_paging_info = paging_address

    paging.flags = 0
    assert resolve(physical, 3, address) == 0
    paging.flags = 1
    paging.virtual_address_bits = 32
    assert resolve(physical, 3, address) == 0
    paging.virtual_address_bits = 57

    context.direct_map_context = 0
    assert resolve(physical, 3, address) == 0
    context.direct_map_context = ctypes.addressof(direct_context)
    direct_context.flags = 0
    assert resolve(physical, 3, address) == 0
    direct_context.flags = 1
    direct_context.reserved = 1
    assert resolve(physical, 3, address) == 0
    direct_context.reserved = 0
    direct_context.plan_info = 0
    assert resolve(physical, 3, address) == 0
    direct_context.plan_info = ctypes.addressof(plan)
    direct_context.install_info = 0
    assert resolve(physical, 3, address) == 0
    direct_context.install_info = ctypes.addressof(install)

    install.flags = 1
    assert resolve(physical, 3, address) == 0
    install.flags = 1 | 8 | 16
    assert resolve(physical, 3, address) == 0
    install.flags = 1 | 8 | 32
    assert resolve(physical, 3, address) == 0
    install.flags = 1 | 8
    install.root_physical = 0x300000
    assert resolve(physical, 3, address) == 0
    install.root_physical = paging.root_physical

    configure(plan_result=5)
    assert resolve(physical, 3, address) == 0
    configure(alias=0)
    assert resolve(physical, 3, address) == 0
    configure(alias=direct_alias + 1)
    assert resolve(physical, 3, address) == 0
    configure(walk_result=7)
    assert resolve(physical, 3, address) == 0
    configure(resolved=physical + PAGE_SIZE)
    assert resolve(physical, 3, address) == 0
    configure(flags=0x3)  # missing NX
    assert resolve(physical, 3, address) == 0
    configure(flags=0xF)  # PRESENT | WRITABLE | USER | NO_EXECUTE
    assert resolve(physical, 3, address) == 0
    configure(cache_result=26)
    assert resolve(physical, 3, address) == 0
    configure()
    context.cache_policy_info = 0
    assert resolve(physical, 3, address) == 0

    print("Rust direct-alias resolver: installation epoch, whole-range plan, translation and WB policy passed.")


def test_rust_writable_identity_alias_resolver() -> None:
    """Exercise the Rust identity-alias proof and each failure gate."""
    library = load_rust_harness()
    assert library is not None, "the Rust host harness requires the pinned Rust toolchain"

    class PagingInfo(ctypes.Structure):
        _fields_ = [
            ("flags", ctypes.c_uint32), ("last_error", ctypes.c_uint32),
            ("cr0", ctypes.c_uint64), ("cr3_raw", ctypes.c_uint64),
            ("root_physical", ctypes.c_uint64), ("cr4", ctypes.c_uint64),
            ("efer", ctypes.c_uint64), ("physical_address_bits", ctypes.c_uint32),
            ("virtual_address_bits", ctypes.c_uint32), ("level_count", ctypes.c_uint32),
            ("reserved", ctypes.c_uint32),
        ]

    class ResolverContext(ctypes.Structure):
        _fields_ = [("boot_info", ctypes.c_uint64), ("paging_info", ctypes.c_uint64)]

    class AliasContext(ctypes.Structure):
        _fields_ = [
            ("active_paging_info", ctypes.c_uint64), ("resolver_cookie", ctypes.c_uint64),
            ("cache_policy_info", ctypes.c_uint64), ("flags", ctypes.c_uint32),
            ("reserved", ctypes.c_uint32),
        ]

    resolver = library.page_allocator_mapping_resolve_writable_alias
    resolver.argtypes = [ctypes.c_uint64, ctypes.c_uint64]
    resolver.restype = ctypes.c_uint64

    def control(name, kind):
        return kind.in_dll(library, name)

    present_va = control("paging_guard_host_walk_present_va", ctypes.c_uint64)
    present_pa = control("paging_guard_host_walk_present_pa", ctypes.c_uint64)
    walk_status = control("page_allocator_host_walk_status", ctypes.c_uint32)
    page_size = control("page_allocator_host_walk_page_size", ctypes.c_uint64)
    leaf_entry = control("page_allocator_host_walk_leaf_entry", ctypes.c_uint64)
    effective = control("page_allocator_host_walk_effective_flags", ctypes.c_uint64)
    walk_paging = control("page_allocator_host_walk_paging_info", ctypes.c_uint64)
    walk_va = control("page_allocator_host_walk_virtual_address", ctypes.c_uint64)
    walk_resolver = control("page_allocator_host_walk_resolver", ctypes.c_uint64)
    walk_cookie = control("page_allocator_host_walk_cookie", ctypes.c_uint64)
    cache_status = control("page_allocator_host_cache_policy_status", ctypes.c_uint32)
    cache_info_seen = control("page_allocator_host_cache_policy_info", ctypes.c_uint64)
    cache_base_seen = control("page_allocator_host_cache_policy_base", ctypes.c_uint64)
    cache_length_seen = control("page_allocator_host_cache_policy_length", ctypes.c_uint64)

    physical = 0x9000
    paging = PagingInfo(flags=1, physical_address_bits=52, virtual_address_bits=48, level_count=4)
    paging_address = ctypes.addressof(paging)
    cookie = ResolverContext(boot_info=0x1000, paging_info=paging_address)
    cookie_address = ctypes.addressof(cookie)
    cache_record = (ctypes.c_uint64 * 19)()  # ABI-sized, aligned cache-policy record
    cache_address = ctypes.addressof(cache_record)
    context = AliasContext(
        active_paging_info=paging_address, resolver_cookie=cookie_address,
        cache_policy_info=cache_address, flags=1, reserved=0,
    )
    context_address = ctypes.addressof(context)

    # Earlier mapping fixtures model every address as present. This test
    # controls one specific translation, including its physical address.
    control("page_allocator_host_walk_any_present", ctypes.c_uint32).value = 0
    control("page_allocator_host_mapping_target_info", ctypes.c_uint64).value = 0

    def configure_walk(
        *, status=0, resolved=physical, size=PAGE_SIZE,
        leaf=1, flags=0x3,
    ):
        present_va.value = physical
        present_pa.value = resolved
        walk_status.value = status
        page_size.value = size
        leaf_entry.value = leaf
        effective.value = flags
        cache_status.value = 0

    configure_walk()
    assert resolver(physical, context_address) == physical
    assert walk_paging.value == paging_address and walk_va.value == physical
    assert walk_resolver.value != 0 and walk_cookie.value == cookie_address
    assert (cache_info_seen.value, cache_base_seen.value, cache_length_seen.value) == (
        cache_address, physical, PAGE_SIZE,
    )

    assert resolver(physical, 0) == 0
    assert resolver(physical, context_address + 1) == 0
    assert resolver(physical + 1, context_address) == 0
    context.flags = 0
    assert resolver(physical, context_address) == 0
    context.flags = 1
    context.reserved = 1
    assert resolver(physical, context_address) == 0
    context.reserved = 0
    context.active_paging_info = 0
    assert resolver(physical, context_address) == 0
    context.active_paging_info = paging_address

    paging.flags = 0
    assert resolver(physical, context_address) == 0
    paging.flags = 1
    paging.physical_address_bits = 31
    assert resolver(physical, context_address) == 0
    paging.physical_address_bits = 52
    assert resolver(1 << 52, context_address) == 0

    context.resolver_cookie = 0
    assert resolver(physical, context_address) == 0
    context.resolver_cookie = cookie_address
    assert resolver(physical, context_address + 1) == 0
    cookie.paging_info = 0x1000
    assert resolver(physical, context_address) == 0
    cookie.paging_info = paging_address

    context.cache_policy_info = 0
    assert resolver(physical, context_address) == 0
    context.cache_policy_info = cache_address + 1
    assert resolver(physical, context_address) == 0
    context.cache_policy_info = cache_address

    configure_walk(status=7)
    assert resolver(physical, context_address) == 0
    configure_walk(resolved=physical + PAGE_SIZE)
    assert resolver(physical, context_address) == 0
    configure_walk(size=0x400000)
    assert resolver(physical, context_address) == 0
    configure_walk(size=PAGE_SIZE, leaf=1 | (1 << 3))
    assert resolver(physical, context_address) == 0
    configure_walk(size=PAGE_SIZE, leaf=1 | (1 << 4))
    assert resolver(physical, context_address) == 0
    configure_walk(size=PAGE_SIZE, leaf=1 | (1 << 7))
    assert resolver(physical, context_address) == 0
    configure_walk(size=0x200000, leaf=1 | (1 << 12))
    assert resolver(physical, context_address) == 0
    configure_walk(size=0x40000000, leaf=1 | (1 << 12))
    assert resolver(physical, context_address) == 0

    configure_walk(flags=0x1)
    assert resolver(physical, context_address) == 0
    configure_walk(flags=0x7)
    assert resolver(physical, context_address) == 0
    configure_walk(flags=0x3, size=0x200000, leaf=1)
    assert resolver(physical, context_address) == physical
    configure_walk(flags=0x3, size=0x40000000, leaf=1)
    assert resolver(physical, context_address) == physical

    configure_walk()
    cache_status.value = 26
    assert resolver(physical, context_address) == 0
    cache_status.value = 0
    paging.physical_address_bits = 53
    assert resolver(physical, context_address) == 0
    paging.physical_address_bits = 52

    print("Rust writable identity-alias resolver: paging, PAT, permission and WB checks passed.")



def test_rust_allocator_mapping_refresh_access() -> None:
    """Exercise the rebuilt page-access registry and each refresh validation gate."""
    library = load_rust_harness()
    assert library is not None, "the Rust host harness requires the pinned Rust toolchain"

    class OwnerRange(ctypes.Structure):
        _fields_ = [
            ("base", ctypes.c_uint64), ("pages", ctypes.c_uint64),
            ("owner_id", ctypes.c_uint32), ("flags", ctypes.c_uint32),
        ]

    class AllocatorInfo(ctypes.Structure):
        _fields_ = [
            ("flags", ctypes.c_uint32), ("last_error", ctypes.c_uint32),
            ("free_count", ctypes.c_uint32), ("free_capacity", ctypes.c_uint32),
            ("owner_count", ctypes.c_uint32), ("owner_capacity", ctypes.c_uint32),
            ("total_pages", ctypes.c_uint64), ("free_pages", ctypes.c_uint64),
            ("owned_pages", ctypes.c_uint64), ("free", ctypes.c_uint64),
            ("owners", ctypes.c_uint64), ("generation", ctypes.c_uint64),
        ]

    class PagingInfo(ctypes.Structure):
        _fields_ = [
            ("flags", ctypes.c_uint32), ("last_error", ctypes.c_uint32),
            ("cr0", ctypes.c_uint64), ("cr3_raw", ctypes.c_uint64),
            ("root_physical", ctypes.c_uint64), ("cr4", ctypes.c_uint64),
            ("efer", ctypes.c_uint64), ("physical_address_bits", ctypes.c_uint32),
            ("virtual_address_bits", ctypes.c_uint32), ("level_count", ctypes.c_uint32),
            ("reserved", ctypes.c_uint32),
        ]

    class ResolverContext(ctypes.Structure):
        _fields_ = [("boot_info", ctypes.c_uint64), ("paging_info", ctypes.c_uint64)]

    class AliasContext(ctypes.Structure):
        _fields_ = [
            ("active_paging_info", ctypes.c_uint64), ("resolver_cookie", ctypes.c_uint64),
            ("cache_policy_info", ctypes.c_uint64), ("flags", ctypes.c_uint32),
            ("reserved", ctypes.c_uint32),
        ]

    class PageAccessInfo(ctypes.Structure):
        _fields_ = [
            ("flags", ctypes.c_uint32), ("last_error", ctypes.c_uint32),
            ("mapping_count", ctypes.c_uint32), ("mapping_capacity", ctypes.c_uint32),
            ("mappings_pointer", ctypes.c_uint64), ("allocator_generation", ctypes.c_uint64),
            ("virtual_address_bits", ctypes.c_uint32), ("reserved", ctypes.c_uint32),
        ]

    class AccessMapping(ctypes.Structure):
        _fields_ = [
            ("virtual_base", ctypes.c_uint64), ("physical_base", ctypes.c_uint64),
            ("page_count", ctypes.c_uint64), ("owner_id", ctypes.c_uint32),
            ("flags", ctypes.c_uint32),
        ]

    class TableCookie(ctypes.Structure):
        _fields_ = [
            ("allocator_info", ctypes.c_uint64), ("table_pages_pointer", ctypes.c_uint64),
            ("table_capacity", ctypes.c_uint32), ("table_count", ctypes.c_uint32),
            ("flags", ctypes.c_uint32), ("reserved", ctypes.c_uint32),
        ]

    class RootSmokeContext(ctypes.Structure):
        _fields_ = [
            ("allocator_info", ctypes.c_uint64), ("page_access_info", ctypes.c_uint64),
            ("active_paging_info", ctypes.c_uint64), ("resolver_cookie", ctypes.c_uint64),
            ("cache_policy_info", ctypes.c_uint64), ("root_set", ctypes.c_uint64),
            ("target_paging_info", ctypes.c_uint64), ("root_descriptor", ctypes.c_uint64),
            ("space_info", ctypes.c_uint64), ("space_context", ctypes.c_uint64),
            ("mapping_storage", ctypes.c_uint64), ("mapping_capacity", ctypes.c_uint32),
            ("flags", ctypes.c_uint32), ("reserved", ctypes.c_uint64),
        ]

    refresh = library.page_allocator_mapping_refresh_access
    refresh.argtypes = [
        ctypes.c_uint64, ctypes.c_uint64, ctypes.c_uint64,
        ctypes.c_uint64, ctypes.c_uint64, ctypes.c_uint64,
    ]
    refresh.restype = ctypes.c_uint32

    any_present = ctypes.c_uint32.in_dll(library, "page_allocator_host_walk_any_present")
    walk_status = ctypes.c_uint32.in_dll(library, "page_allocator_host_walk_status")
    cache_status = ctypes.c_uint32.in_dll(library, "page_allocator_host_cache_policy_status")
    any_present.value = 1
    walk_status.value = 0
    cache_status.value = 0

    root_pa = 0x100000
    data_pa = 0x200000
    table_pa = 0x300000
    owners = (OwnerRange * 3)(
        OwnerRange(root_pa, 1, 2, 1),
        OwnerRange(data_pa, 2, 5, 1),
        OwnerRange(table_pa, 2, 2, 1),
    )
    free = (ctypes.c_uint64 * 2)()
    allocator = AllocatorInfo(
        flags=1, owner_count=3, owner_capacity=3, total_pages=5,
        free_pages=0, owned_pages=5, free=ctypes.addressof(free),
        owners=ctypes.addressof(owners), generation=7,
    )
    allocator_address = ctypes.addressof(allocator)

    active = PagingInfo(flags=1, root_physical=0x900000,
                        physical_address_bits=52, virtual_address_bits=48, level_count=4)
    target = PagingInfo(flags=1, root_physical=root_pa,
                        physical_address_bits=52, virtual_address_bits=48, level_count=4)
    active_address = ctypes.addressof(active)
    target_address = ctypes.addressof(target)
    resolver = ResolverContext(boot_info=0x8000, paging_info=active_address)
    resolver_address = ctypes.addressof(resolver)
    cache = (ctypes.c_uint64 * 19)()
    cache_address = ctypes.addressof(cache)
    alias = AliasContext(
        active_paging_info=active_address, resolver_cookie=resolver_address,
        cache_policy_info=cache_address, flags=1, reserved=0,
    )
    alias_address = ctypes.addressof(alias)

    access_mappings = (AccessMapping * 8)()
    access = PageAccessInfo(
        mappings_pointer=ctypes.addressof(access_mappings),
        mapping_capacity=8,
    )
    access_address = ctypes.addressof(access)
    smoke = RootSmokeContext(
        allocator_info=allocator_address,
        page_access_info=access_address,
        active_paging_info=active_address,
        target_paging_info=target_address,
    )
    smoke_address = ctypes.addressof(smoke)
    table_pages = (ctypes.c_uint64 * 2)(table_pa, table_pa + PAGE_SIZE)
    cookie = TableCookie(
        allocator_info=allocator_address,
        table_pages_pointer=ctypes.addressof(table_pages),
        table_capacity=2, table_count=2, flags=1, reserved=0,
    )
    cookie_address = ctypes.addressof(cookie)

    assert refresh(smoke_address, alias_address, data_pa, cookie_address, 0, 2) == 1
    assert (access.flags, access.mapping_count, access.mapping_capacity) == (1, 5, 8)
    assert access.allocator_generation == allocator.generation
    assert access.virtual_address_bits == 48
    assert [
        (access_mappings[i].virtual_base, access_mappings[i].physical_base,
         access_mappings[i].page_count, access_mappings[i].owner_id,
         access_mappings[i].flags)
        for i in range(5)
    ] == [
        (root_pa, root_pa, 1, 2, 0x1F),
        (data_pa, data_pa, 1, 5, 0x1F),
        (data_pa + PAGE_SIZE, data_pa + PAGE_SIZE, 1, 5, 0x1F),
        (table_pa, table_pa, 1, 2, 0x1F),
        (table_pa + PAGE_SIZE, table_pa + PAGE_SIZE, 1, 2, 0x1F),
    ]

    # A null data base intentionally skips the data segment.
    assert refresh(smoke_address, alias_address, 0, cookie_address, 0, 0) == 1
    assert access.mapping_count == 3

    assert refresh(smoke_address, alias_address, data_pa, cookie_address, 0, 0) == 0
    cookie.flags = 0
    assert refresh(smoke_address, alias_address, 0, ctypes.addressof(cookie), 0, 0) == 0
    cookie.flags = 1
    cookie.reserved = 1
    assert refresh(smoke_address, alias_address, 0, cookie_address, 0, 0) == 0
    cookie.reserved = 0
    cookie.table_count = 3
    assert refresh(smoke_address, alias_address, 0, cookie_address, 0, 0) == 0
    cookie.table_count = 2
    cookie.table_pages_pointer = U64_MAX - 7
    assert refresh(smoke_address, alias_address, 0, cookie_address, 0, 0) == 0
    cookie.table_pages_pointer = ctypes.addressof(table_pages)

    cookie.table_pages_pointer = ctypes.addressof(table_pages)
    any_present.value = 0
    walk_status.value = 7
    assert refresh(smoke_address, alias_address, 0, cookie_address, 0, 0) == 0
    any_present.value = 1
    walk_status.value = 0

    smoke.page_access_info = 0
    assert refresh(smoke_address, alias_address, 0, 0, 0, 0) == 0
    smoke.page_access_info = access_address
    smoke.target_paging_info = 0
    assert refresh(smoke_address, alias_address, 0, 0, 0, 0) == 0
    smoke.target_paging_info = target_address

    print("Rust access-registry refresh: root, data and table verification plus validation failure paths passed.")



def test_rust_allocator_claim_transaction() -> None:
    """Exercise free-extent splitting, trimming, removal and failure atomicity."""
    library = load_rust_harness()
    assert library is not None, "the Rust host harness requires the pinned Rust toolchain"

    class FreeRange(ctypes.Structure):
        _fields_ = [("base", ctypes.c_uint64), ("pages", ctypes.c_uint64)]

    class OwnerRange(ctypes.Structure):
        _fields_ = [
            ("base", ctypes.c_uint64), ("pages", ctypes.c_uint64),
            ("owner_id", ctypes.c_uint32), ("flags", ctypes.c_uint32),
        ]

    class AllocatorInfo(ctypes.Structure):
        _fields_ = [
            ("flags", ctypes.c_uint32), ("last_error", ctypes.c_uint32),
            ("free_count", ctypes.c_uint32), ("free_capacity", ctypes.c_uint32),
            ("owner_count", ctypes.c_uint32), ("owner_capacity", ctypes.c_uint32),
            ("total_pages", ctypes.c_uint64), ("free_pages", ctypes.c_uint64),
            ("owned_pages", ctypes.c_uint64), ("free", ctypes.c_uint64),
            ("owners", ctypes.c_uint64), ("generation", ctypes.c_uint64),
        ]

    claim = library.page_allocator_claim
    claim.argtypes = [ctypes.c_uint64, ctypes.c_uint64, ctypes.c_uint64, ctypes.c_uint32]
    claim.restype = ctypes.c_uint32
    acquire = library.paging_global_lock_try_acquire
    acquire.argtypes = []
    acquire.restype = ctypes.c_uint32
    release = library.paging_global_lock_release
    release.argtypes = []
    release.restype = None

    host_if = ctypes.c_uint32.in_dll(library, "paging_smp_host_interrupts_enabled")
    host_apic = ctypes.c_uint32.in_dll(library, "paging_smp_host_apic_id")
    lock_available = ctypes.c_uint32.in_dll(library, "paging_guard_host_lock_available")
    lock_owned = ctypes.c_uint32.in_dll(library, "paging_guard_host_lock_owned")
    reclamation = ctypes.c_uint32.in_dll(library, "page_allocator_host_reclamation_allowed")
    host_if.value = 0
    host_apic.value = 0
    lock_available.value = 1
    lock_owned.value = 0
    reclamation.value = 1

    def fixture(
        free_rows: list[tuple[int, int]],
        *,
        free_capacity: int,
        owner_rows: list[tuple[int, int, int]] | None = None,
        owner_capacity: int = 4,
        generation: int = 1,
        total_pages: int | None = None,
        free_pages: int | None = None,
        owned_pages: int | None = None,
    ):
        owned = owner_rows or []
        free_storage = (FreeRange * max(1, free_capacity))()
        owner_storage = (OwnerRange * max(1, owner_capacity))()
        for index, (base, pages) in enumerate(free_rows):
            free_storage[index] = FreeRange(base, pages)
        for index, (base, pages, owner_id) in enumerate(owned):
            owner_storage[index] = OwnerRange(base, pages, owner_id, 1)
        free_total = sum(pages for _, pages in free_rows) if free_pages is None else free_pages
        owned_total = sum(pages for _, pages, _ in owned) if owned_pages is None else owned_pages
        record = AllocatorInfo(
            flags=1, last_error=0, free_count=len(free_rows),
            free_capacity=free_capacity, owner_count=len(owned),
            owner_capacity=owner_capacity,
            total_pages=free_total + owned_total if total_pages is None else total_pages,
            free_pages=free_total, owned_pages=owned_total,
            free=ctypes.addressof(free_storage),
            owners=ctypes.addressof(owner_storage), generation=generation,
        )
        return record, free_storage, owner_storage

    def under_lock(record, base, pages, owner_id):
        assert acquire() == 1
        try:
            return claim(ctypes.addressof(record), base, pages, owner_id)
        finally:
            release()

    # Interior claim splits one free run and appends an owner ledger row.
    record, free, owners = fixture([(0x100000, 8)], free_capacity=2)
    assert under_lock(record, 0x102000, 2, 5) == 1
    assert (record.free_count, record.owner_count, record.free_pages,
            record.owned_pages, record.generation, record.last_error) == (2, 1, 6, 2, 2, 0)
    assert [(free[i].base, free[i].pages) for i in range(2)] == [
        (0x100000, 2), (0x104000, 4),
    ]
    assert (owners[0].base, owners[0].pages, owners[0].owner_id, owners[0].flags) == (
        0x102000, 2, 5, 1,
    )

    # Exact removal compacts later extents; edge claims trim the remaining run.
    record, free, owners = fixture(
        [(0x100000, 1), (0x200000, 2)], free_capacity=3,
    )
    assert under_lock(record, 0x100000, 1, 4) == 1
    assert record.free_count == 1 and (free[0].base, free[0].pages) == (0x200000, 2)

    record, free, owners = fixture([(0x300000, 4)], free_capacity=2)
    assert under_lock(record, 0x300000, 2, 3) == 1
    assert record.free_count == 1 and (free[0].base, free[0].pages) == (0x302000, 2)

    record, free, owners = fixture([(0x400000, 4)], free_capacity=2)
    assert under_lock(record, 0x402000, 2, 3) == 1
    assert record.free_count == 1 and (free[0].base, free[0].pages) == (0x400000, 2)

    # A full free table rejects an interior split without changing either ledger.
    record, free, owners = fixture([(0x500000, 4)], free_capacity=1)
    before = (free[0].base, free[0].pages, record.free_pages, record.owned_pages, record.generation)
    assert under_lock(record, 0x501000, 1, 5) == 0
    assert record.last_error == 2
    assert (free[0].base, free[0].pages, record.free_pages, record.owned_pages,
            record.generation) == before

    # A contiguous request cannot be assembled from two disjoint extents.
    record, free, owners = fixture(
        [(0x600000, 1), (0x602000, 1)], free_capacity=2,
    )
    assert under_lock(record, 0x600000, 2, 5) == 0
    assert record.last_error == 4

    # An overlapping owner ledger entry and inconsistent totals are rejected.
    record, free, owners = fixture(
        [(0x700000, 2)], free_capacity=2,
        owner_rows=[(0x700000, 1, 2)],
    )
    assert under_lock(record, 0x700000, 1, 5) == 0
    assert record.last_error == 5 and record.free_count == 1 and record.owner_count == 1

    record, free, owners = fixture([(0x800000, 2)], free_capacity=2, total_pages=9)
    assert under_lock(record, 0x800000, 1, 5) == 0 and record.last_error == 6

    record, free, owners = fixture(
        [(0x900000, 2)], free_capacity=2,
        owner_rows=[(0xA00000, 1, 2)], owner_capacity=1,
    )
    assert under_lock(record, 0x900000, 1, 5) == 0 and record.last_error == 2

    # Input, arithmetic, generation, lock and SMP-barrier failures.
    record, free, owners = fixture([(0xB00000, 2)], free_capacity=2)
    assert under_lock(record, 0xB00001, 1, 5) == 0 and record.last_error == 1
    assert under_lock(record, 0xB00000, 1 << 52, 5) == 0 and record.last_error == 3
    assert under_lock(record, U64_MAX - 0xFFF, 2, 5) == 0 and record.last_error == 3
    record.generation = U64_MAX
    assert under_lock(record, 0xB00000, 1, 5) == 0 and record.last_error == 3
    record.generation = 1
    assert claim(ctypes.addressof(record), 0xB00000, 1, 5) == 0
    assert record.last_error == 9

    assert acquire() == 1
    try:
        reclamation.value = 0
        assert claim(ctypes.addressof(record), 0xB00000, 1, 5) == 0
        assert record.last_error == 10
        reclamation.value = 1
        host_if.value = 1
        assert claim(ctypes.addressof(record), 0xB00000, 1, 5) == 0
        assert record.last_error == 9
        host_if.value = 0
    finally:
        release()

    # A wrapping storage extent is rejected before any free-row dereference.
    record, free, owners = fixture([(0xC00000, 2)], free_capacity=1)
    record.free = U64_MAX - 7
    assert under_lock(record, 0xC00000, 1, 5) == 0 and record.last_error == 3

    print("Rust allocator claim: split/trim/remove, owner ledger, counters and lock/SMP paths passed.")



def test_rust_allocator_allocate_aligned_first_fit() -> None:
    """Exercise aligned first-fit selection and commit-only output publication."""
    library = load_rust_harness()
    assert library is not None, "the Rust host harness requires the pinned Rust toolchain"

    class FreeRange(ctypes.Structure):
        _fields_ = [("base", ctypes.c_uint64), ("pages", ctypes.c_uint64)]

    class OwnerRange(ctypes.Structure):
        _fields_ = [
            ("base", ctypes.c_uint64), ("pages", ctypes.c_uint64),
            ("owner_id", ctypes.c_uint32), ("flags", ctypes.c_uint32),
        ]

    class AllocatorInfo(ctypes.Structure):
        _fields_ = [
            ("flags", ctypes.c_uint32), ("last_error", ctypes.c_uint32),
            ("free_count", ctypes.c_uint32), ("free_capacity", ctypes.c_uint32),
            ("owner_count", ctypes.c_uint32), ("owner_capacity", ctypes.c_uint32),
            ("total_pages", ctypes.c_uint64), ("free_pages", ctypes.c_uint64),
            ("owned_pages", ctypes.c_uint64), ("free", ctypes.c_uint64),
            ("owners", ctypes.c_uint64), ("generation", ctypes.c_uint64),
        ]

    allocate = library.page_allocator_allocate
    allocate.argtypes = [
        ctypes.c_uint64, ctypes.c_uint64, ctypes.c_uint64,
        ctypes.c_uint32, ctypes.c_uint64,
    ]
    allocate.restype = ctypes.c_uint32
    acquire = library.paging_global_lock_try_acquire
    acquire.argtypes = []
    acquire.restype = ctypes.c_uint32
    release = library.paging_global_lock_release
    release.argtypes = []
    release.restype = None

    host_if = ctypes.c_uint32.in_dll(library, "paging_smp_host_interrupts_enabled")
    host_apic = ctypes.c_uint32.in_dll(library, "paging_smp_host_apic_id")
    lock_available = ctypes.c_uint32.in_dll(library, "paging_guard_host_lock_available")
    lock_owned = ctypes.c_uint32.in_dll(library, "paging_guard_host_lock_owned")
    reclamation = ctypes.c_uint32.in_dll(library, "page_allocator_host_reclamation_allowed")
    host_if.value = 0
    host_apic.value = 0
    lock_available.value = 1
    lock_owned.value = 0
    reclamation.value = 1

    def fixture(rows, *, free_capacity=4, owner_capacity=4, owners=()):
        free = (FreeRange * max(1, free_capacity))()
        owner_rows = (OwnerRange * max(1, owner_capacity))()
        for index, (base, pages) in enumerate(rows):
            free[index] = FreeRange(base, pages)
        for index, (base, pages, owner_id) in enumerate(owners):
            owner_rows[index] = OwnerRange(base, pages, owner_id, 1)
        free_pages = sum(pages for _, pages in rows)
        owned_pages = sum(pages for _, pages, _ in owners)
        info = AllocatorInfo(
            flags=1, free_count=len(rows), free_capacity=free_capacity,
            owner_count=len(owners), owner_capacity=owner_capacity,
            total_pages=free_pages + owned_pages, free_pages=free_pages,
            owned_pages=owned_pages, free=ctypes.addressof(free),
            owners=ctypes.addressof(owner_rows), generation=1,
        )
        return info, free, owner_rows

    def locked_call(info, pages, alignment, owner, output):
        assert acquire() == 1
        try:
            return allocate(
                ctypes.addressof(info), pages, alignment, owner,
                ctypes.addressof(output),
            )
        finally:
            release()

    info, free, owners = fixture([(0, 2)])
    output = ctypes.c_uint64(0xDEADBEEF)
    assert locked_call(info, 1, 1, 41, output) == 0
    assert info.last_error == ERR_LEDGER and output.value == 0xDEADBEEF
    assert (info.free_pages, info.owner_count, info.generation) == (2, 0, 1)

    info, free, owners = fixture([(0x100000, 3), (0x200000, 8)])
    output = ctypes.c_uint64(0xDEADBEEF)
    assert locked_call(info, 4, 4, 41, output) == 1
    assert output.value == 0x200000
    assert info.free_pages == 7 and info.owned_pages == 4 and info.generation == 2
    assert info.owner_count == 1
    assert (owners[0].base, owners[0].pages, owners[0].owner_id) == (0x200000, 4, 41)

    info, free, owners = fixture([(0x300000, 4)])
    output = ctypes.c_uint64(0xDEADBEEF)
    assert locked_call(info, 2, 1, 5, output) == 1
    assert output.value == 0x300000
    assert info.free_count == 1 and (free[0].base, free[0].pages) == (0x302000, 2)

    # Invalid arguments and output aliases never publish an output address.
    info, free, owners = fixture([(0x400000, 4)])
    output = ctypes.c_uint64(0xDEADBEEF)
    assert locked_call(info, 0, 1, 5, output) == 0 and info.last_error == 1
    assert output.value == 0xDEADBEEF
    assert locked_call(info, 1, 3, 5, output) == 0 and info.last_error == 1
    assert locked_call(info, 1, 1, 0, output) == 0 and info.last_error == 1

    assert acquire() == 1
    try:
        assert allocate(ctypes.addressof(info), 1, 1, 5, ctypes.addressof(info)) == 0
        assert info.last_error == 1
        free_alias = ctypes.c_uint64.from_address(info.free)
        assert allocate(ctypes.addressof(info), 1, 1, 5, ctypes.addressof(free_alias)) == 0
        assert info.last_error == 1
        assert allocate(ctypes.addressof(info), 1, 1, 5, U64_MAX - 7) == 0
        assert info.last_error == 3
    finally:
        release()

    # Free extents must be sorted and coalesced, not merely non-overlapping.
    info, free, owners = fixture([(0x500000, 1), (0x501000, 1)])
    output = ctypes.c_uint64()
    assert locked_call(info, 1, 1, 5, output) == 0
    assert info.last_error == 5

    # The wrapper propagates a downstream owner-capacity rejection.
    info, free, owners = fixture(
        [(0x600000, 2)], owner_capacity=1, owners=[(0x700000, 1, 2)],
    )
    output = ctypes.c_uint64(0xDEADBEEF)
    assert locked_call(info, 1, 1, 5, output) == 0
    assert info.last_error == 2 and output.value == 0xDEADBEEF

    info, free, owners = fixture([(0x800000, 2)])
    output = ctypes.c_uint64(0xDEADBEEF)
    assert acquire() == 1
    try:
        reclamation.value = 0
        assert allocate(
            ctypes.addressof(info), 1, 1, 5, ctypes.addressof(output)
        ) == 0
        assert info.last_error == 10 and output.value == 0xDEADBEEF
        reclamation.value = 1
    finally:
        release()

    print("Rust allocator allocate: aligned first-fit, alias checks and commit-only output passed.")



def test_rust_allocator_release_transaction() -> None:
    """Exercise free-list coalescing and owner-record removal, trims and splits."""
    library = load_rust_harness()
    assert library is not None, "the Rust host harness requires the pinned Rust toolchain"

    class FreeRange(ctypes.Structure):
        _fields_ = [("base", ctypes.c_uint64), ("pages", ctypes.c_uint64)]

    class OwnerRange(ctypes.Structure):
        _fields_ = [
            ("base", ctypes.c_uint64), ("pages", ctypes.c_uint64),
            ("owner_id", ctypes.c_uint32), ("flags", ctypes.c_uint32),
        ]

    class AllocatorInfo(ctypes.Structure):
        _fields_ = [
            ("flags", ctypes.c_uint32), ("last_error", ctypes.c_uint32),
            ("free_count", ctypes.c_uint32), ("free_capacity", ctypes.c_uint32),
            ("owner_count", ctypes.c_uint32), ("owner_capacity", ctypes.c_uint32),
            ("total_pages", ctypes.c_uint64), ("free_pages", ctypes.c_uint64),
            ("owned_pages", ctypes.c_uint64), ("free", ctypes.c_uint64),
            ("owners", ctypes.c_uint64), ("generation", ctypes.c_uint64),
        ]

    release = library.page_allocator_release
    release.argtypes = [ctypes.c_uint64, ctypes.c_uint64, ctypes.c_uint64, ctypes.c_uint32]
    release.restype = ctypes.c_uint32
    acquire = library.paging_global_lock_try_acquire
    acquire.argtypes = []
    acquire.restype = ctypes.c_uint32
    unlock = library.paging_global_lock_release
    unlock.argtypes = []
    unlock.restype = None

    host_if = ctypes.c_uint32.in_dll(library, "paging_smp_host_interrupts_enabled")
    host_apic = ctypes.c_uint32.in_dll(library, "paging_smp_host_apic_id")
    lock_available = ctypes.c_uint32.in_dll(library, "paging_guard_host_lock_available")
    lock_owned = ctypes.c_uint32.in_dll(library, "paging_guard_host_lock_owned")
    reclamation = ctypes.c_uint32.in_dll(library, "page_allocator_host_reclamation_allowed")
    host_if.value = 0
    host_apic.value = 0
    lock_available.value = 1
    lock_owned.value = 0
    reclamation.value = 1

    def fixture(free_rows, owner_rows, *, free_capacity=8, owner_capacity=8,
                generation=1, total_pages=None, free_pages=None, owned_pages=None):
        free = (FreeRange * max(1, free_capacity))()
        owners = (OwnerRange * max(1, owner_capacity))()
        for index, (base, pages) in enumerate(free_rows):
            free[index] = FreeRange(base, pages)
        for index, (base, pages, owner_id) in enumerate(owner_rows):
            owners[index] = OwnerRange(base, pages, owner_id, 1)
        fp = sum(pages for _, pages in free_rows) if free_pages is None else free_pages
        op = sum(pages for _, pages, _ in owner_rows) if owned_pages is None else owned_pages
        info = AllocatorInfo(
            flags=1, free_count=len(free_rows), free_capacity=free_capacity,
            owner_count=len(owner_rows), owner_capacity=owner_capacity,
            total_pages=fp + op if total_pages is None else total_pages,
            free_pages=fp, owned_pages=op,
            free=ctypes.addressof(free), owners=ctypes.addressof(owners),
            generation=generation,
        )
        return info, free, owners

    def under_lock(info, base, pages, owner=5):
        assert acquire() == 1
        try:
            return release(ctypes.addressof(info), base, pages, owner)
        finally:
            unlock()

    # Releasing an extent that bridges two free extents coalesces all three.
    info, free, owners = fixture(
        [(0x100000, 2), (0x104000, 2)], [(0x102000, 2, 5)],
    )
    assert under_lock(info, 0x102000, 2) == 1
    assert (info.free_count, info.owner_count, info.free_pages, info.owned_pages,
            info.generation, info.last_error) == (1, 0, 6, 0, 2, 0)
    assert (free[0].base, free[0].pages) == (0x100000, 6)

    # The remaining merge directions and standalone sorted insertion.
    info, free, owners = fixture([(0x200000, 2)], [(0x202000, 2, 5)])
    assert under_lock(info, 0x202000, 2) == 1
    assert info.free_count == 1 and (free[0].base, free[0].pages) == (0x200000, 4)

    info, free, owners = fixture([(0x302000, 2)], [(0x300000, 2, 5)])
    assert under_lock(info, 0x300000, 2) == 1
    assert info.free_count == 1 and (free[0].base, free[0].pages) == (0x300000, 4)

    info, free, owners = fixture([(0x500000, 2)], [(0x400000, 2, 5)])
    assert under_lock(info, 0x400000, 2) == 1
    assert info.free_count == 2
    assert [(free[i].base, free[i].pages) for i in range(2)] == [
        (0x400000, 2), (0x500000, 2),
    ]

    # Right-edge, left-edge and interior releases transform owner records.
    info, free, owners = fixture([], [(0x600000, 4, 5)])
    assert under_lock(info, 0x602000, 2) == 1
    assert (owners[0].base, owners[0].pages) == (0x600000, 2)
    assert (free[0].base, free[0].pages) == (0x602000, 2)

    info, free, owners = fixture([], [(0x700000, 4, 5)])
    assert under_lock(info, 0x700000, 2) == 1
    assert (owners[0].base, owners[0].pages) == (0x702000, 2)
    assert (free[0].base, free[0].pages) == (0x700000, 2)

    info, free, owners = fixture([], [(0x800000, 5, 5)])
    assert under_lock(info, 0x802000, 1) == 1
    assert info.owner_count == 2 and info.free_count == 1
    assert [
        (owners[i].base, owners[i].pages, owners[i].owner_id, owners[i].flags)
        for i in range(2)
    ] == [(0x800000, 2, 5, 1), (0x803000, 2, 5, 1)]
    assert (free[0].base, free[0].pages) == (0x802000, 1)

    # Exact release removes the owner row and compacts the remaining ledger.
    info, free, owners = fixture(
        [(0xA00000, 1)], [(0x900000, 1, 5), (0xB00000, 1, 7)],
    )
    assert under_lock(info, 0x900000, 1) == 1
    assert info.owner_count == 1 and (owners[0].base, owners[0].owner_id) == (0xB00000, 7)

    # Capacity checks happen before changing the free or owner tables.
    info, free, owners = fixture(
        [(0xC00000, 1)], [(0xB00000, 2, 5)], free_capacity=1,
    )
    before = (free[0].base, free[0].pages, owners[0].base, owners[0].pages,
              info.free_count, info.owner_count, info.free_pages, info.owned_pages, info.generation)
    assert under_lock(info, 0xB00000, 2) == 0
    assert info.last_error == 2
    assert (free[0].base, free[0].pages, owners[0].base, owners[0].pages,
            info.free_count, info.owner_count, info.free_pages, info.owned_pages,
            info.generation) == before

    info, free, owners = fixture(
        [], [(0xD00000, 4, 5)], owner_capacity=1,
    )
    before_owner = (owners[0].base, owners[0].pages, info.free_count, info.owner_count,
                    info.free_pages, info.owned_pages, info.generation)
    assert under_lock(info, 0xD01000, 1) == 0
    assert info.last_error == 2
    assert (owners[0].base, owners[0].pages, info.free_count, info.owner_count,
            info.free_pages, info.owned_pages, info.generation) == before_owner

    # Reject absent, mismatched, crossing and corrupt ledger claims.
    info, free, owners = fixture([(0xE00000, 2)], [])
    assert under_lock(info, 0xE00000, 1) == 0 and info.last_error == 7

    info, free, owners = fixture([], [(0xF00000, 2, 9)])
    assert under_lock(info, 0xF00000, 1, 5) == 0 and info.last_error == 8

    info, free, owners = fixture([], [(0x1100000, 2, 5)])
    assert under_lock(info, 0x10FF000, 2) == 0 and info.last_error == 7

    info, free, owners = fixture(
        [(0x1200000, 1)], [(0x1200000, 1, 5)],
    )
    assert under_lock(info, 0x1200000, 1) == 0 and info.last_error == 5

    info, free, owners = fixture(
        [], [(0x1300000, 2, 5), (0x1301000, 1, 7)],
    )
    assert under_lock(info, 0x1300000, 1) == 0 and info.last_error == 5

    info, free, owners = fixture([], [(0x1400000, 1, 5)], generation=U64_MAX)
    assert under_lock(info, 0x1400000, 1) == 0 and info.last_error == 3
    info, free, owners = fixture([], [(0x1500000, 1, 5)], total_pages=9)
    assert under_lock(info, 0x1500000, 1) == 0 and info.last_error == 6

    info, free, owners = fixture([], [(0x1600000, 1, 5)])
    assert under_lock(info, 0x1600001, 1) == 0 and info.last_error == 1
    assert under_lock(info, U64_MAX - 0xFFF, 2) == 0 and info.last_error == 3

    # Lock ownership, IF state and the global SMP reclamation barrier are mandatory.
    info, free, owners = fixture([], [(0x1700000, 1, 5)])
    assert release(ctypes.addressof(info), 0x1700000, 1, 5) == 0
    assert info.last_error == 9
    assert acquire() == 1
    try:
        reclamation.value = 0
        assert release(ctypes.addressof(info), 0x1700000, 1, 5) == 0
        assert info.last_error == 10
        reclamation.value = 1
        host_if.value = 1
        assert release(ctypes.addressof(info), 0x1700000, 1, 5) == 0
        assert info.last_error == 9
        host_if.value = 0
    finally:
        unlock()

    print("Rust allocator release: coalescing, owner transforms, ledger and lock/SMP validation passed.")



def test_rust_allocator_runtime_smoke_round_trip() -> None:
    """Run the startup smoke against a live Rust allocator record and lock fixture."""
    library = load_rust_harness()
    assert library is not None, "the Rust host harness requires the pinned Rust toolchain"

    class FreeRange(ctypes.Structure):
        _fields_ = [("base", ctypes.c_uint64), ("pages", ctypes.c_uint64)]

    class OwnerRange(ctypes.Structure):
        _fields_ = [
            ("base", ctypes.c_uint64), ("pages", ctypes.c_uint64),
            ("owner_id", ctypes.c_uint32), ("flags", ctypes.c_uint32),
        ]

    class AllocatorInfo(ctypes.Structure):
        _fields_ = [
            ("flags", ctypes.c_uint32), ("last_error", ctypes.c_uint32),
            ("free_count", ctypes.c_uint32), ("free_capacity", ctypes.c_uint32),
            ("owner_count", ctypes.c_uint32), ("owner_capacity", ctypes.c_uint32),
            ("total_pages", ctypes.c_uint64), ("free_pages", ctypes.c_uint64),
            ("owned_pages", ctypes.c_uint64), ("free", ctypes.c_uint64),
            ("owners", ctypes.c_uint64), ("generation", ctypes.c_uint64),
        ]

    smoke = library.page_allocator_runtime_smoke
    smoke.argtypes = [ctypes.c_uint64]
    smoke.restype = ctypes.c_uint32

    host_if = ctypes.c_uint32.in_dll(library, "paging_smp_host_interrupts_enabled")
    host_apic = ctypes.c_uint32.in_dll(library, "paging_smp_host_apic_id")
    lock_available = ctypes.c_uint32.in_dll(library, "paging_guard_host_lock_available")
    lock_owned = ctypes.c_uint32.in_dll(library, "paging_guard_host_lock_owned")
    reclamation = ctypes.c_uint32.in_dll(library, "page_allocator_host_reclamation_allowed")
    host_if.value = 0
    host_apic.value = 0
    lock_available.value = 1
    lock_owned.value = 0
    reclamation.value = 1

    free = (FreeRange * 4)(FreeRange(0x200000, 1024))
    owners = (OwnerRange * 4)()
    info = AllocatorInfo(
        flags=1, last_error=0, free_count=1, free_capacity=4,
        owner_count=0, owner_capacity=4, total_pages=1024, free_pages=1024,
        owned_pages=0, free=ctypes.addressof(free), owners=ctypes.addressof(owners),
        generation=1,
    )
    address = ctypes.addressof(info)
    status = smoke(address)
    assert status == 0, f"allocator smoke returned {status:#x}"
    assert (info.flags, info.last_error, info.free_count, info.owner_count) == (1, 0, 1, 0)
    assert (info.free_pages, info.owned_pages, info.total_pages, info.generation) == (
        1024, 0, 1024, 5,
    )
    assert (free[0].base, free[0].pages) == (0x200000, 1024)
    assert lock_owned.value == 0

    info.flags = 0
    assert smoke(address) == 1
    info.flags = 1

    lock_available.value = 0
    assert smoke(address) == 2
    lock_available.value = 1
    host_if.value = 1
    assert smoke(address) == 2
    host_if.value = 0
    assert lock_owned.value == 0

    free[0] = FreeRange(0x201000, 1)
    info.free_pages = 1
    info.total_pages = 1
    info.last_error = 0
    assert smoke(address) == 7
    assert info.free_pages == 1 and info.owned_pages == 0
    assert info.owner_count == 0 and info.generation == 5
    assert lock_owned.value == 0

    print("Rust allocator runtime smoke: lock gate, invalid request, aligned round-trip and first-fit reuse passed.")



def test_rust_inactive_root_smoke_transaction_and_rollback() -> None:
    """Exercise the Rust inactive-root build, publication and rollback paths."""
    library = load_rust_harness()
    assert library is not None, "the Rust host harness requires the pinned Rust toolchain"

    class FreeRange(ctypes.Structure):
        _fields_ = [("base", ctypes.c_uint64), ("pages", ctypes.c_uint64)]
    class OwnerRange(ctypes.Structure):
        _fields_ = [
            ("base", ctypes.c_uint64), ("pages", ctypes.c_uint64),
            ("owner", ctypes.c_uint32), ("flags", ctypes.c_uint32),
        ]
    class AllocatorInfo(ctypes.Structure):
        _fields_ = [
            ("flags", ctypes.c_uint32), ("last_error", ctypes.c_uint32),
            ("free_count", ctypes.c_uint32), ("free_capacity", ctypes.c_uint32),
            ("owner_count", ctypes.c_uint32), ("owner_capacity", ctypes.c_uint32),
            ("total_pages", ctypes.c_uint64), ("free_pages", ctypes.c_uint64),
            ("owned_pages", ctypes.c_uint64), ("free", ctypes.c_uint64),
            ("owners", ctypes.c_uint64), ("generation", ctypes.c_uint64),
        ]
    class PagingInfo(ctypes.Structure):
        _fields_ = [
            ("flags", ctypes.c_uint32), ("last_error", ctypes.c_uint32),
            ("cr0", ctypes.c_uint64), ("cr3", ctypes.c_uint64),
            ("root", ctypes.c_uint64), ("cr4", ctypes.c_uint64),
            ("efer", ctypes.c_uint64), ("physical_bits", ctypes.c_uint32),
            ("virtual_bits", ctypes.c_uint32), ("levels", ctypes.c_uint32),
            ("reserved", ctypes.c_uint32),
        ]
    class Resolver(ctypes.Structure):
        _fields_ = [("boot_info", ctypes.c_uint64), ("paging_info", ctypes.c_uint64)]
    class AccessInfo(ctypes.Structure):
        _fields_ = [
            ("flags", ctypes.c_uint32), ("error", ctypes.c_uint32),
            ("count", ctypes.c_uint32), ("capacity", ctypes.c_uint32),
            ("mappings", ctypes.c_uint64), ("generation", ctypes.c_uint64),
            ("width", ctypes.c_uint32), ("reserved", ctypes.c_uint32),
        ]
    class RootSet(ctypes.Structure):
        _fields_ = [
            ("flags", ctypes.c_uint32), ("count", ctypes.c_uint32),
            ("capacity", ctypes.c_uint32), ("reserved0", ctypes.c_uint32),
            ("generation", ctypes.c_uint64), ("roots", ctypes.c_uint64),
            ("reserved1", ctypes.c_uint64),
        ]
    class RootDescriptor(ctypes.Structure):
        _fields_ = [
            ("paging", ctypes.c_uint64), ("resolver", ctypes.c_uint64),
            ("resolver_cookie", ctypes.c_uint64), ("owner_validator", ctypes.c_uint64),
            ("owner_cookie", ctypes.c_uint64), ("flags", ctypes.c_uint32),
            ("reserved", ctypes.c_uint32),
        ]
    class SpaceInfo(ctypes.Structure):
        _fields_ = [
            ("flags", ctypes.c_uint32), ("error", ctypes.c_uint32),
            ("root", ctypes.c_uint64), ("generation", ctypes.c_uint64),
            ("count", ctypes.c_uint32), ("capacity", ctypes.c_uint32),
            ("rows", ctypes.c_uint64), ("pcid", ctypes.c_uint32),
            ("levels", ctypes.c_uint32), ("activation_generation", ctypes.c_uint64),
            ("release_failures", ctypes.c_uint32), ("physical_bits", ctypes.c_uint32),
        ]
    class SpaceContext(ctypes.Structure):
        _fields_ = [
            ("target", ctypes.c_uint64), ("active", ctypes.c_uint64),
            ("resolver", ctypes.c_uint64), ("resolver_cookie", ctypes.c_uint64),
            ("table_owner", ctypes.c_uint64), ("table_cookie", ctypes.c_uint64),
            ("target_owner", ctypes.c_uint64), ("target_cookie", ctypes.c_uint64),
            ("lock", ctypes.c_uint64), ("flags", ctypes.c_uint32),
            ("reserved", ctypes.c_uint32),
        ]
    class AccessMapping(ctypes.Structure):
        _fields_ = [
            ("va", ctypes.c_uint64), ("pa", ctypes.c_uint64), ("pages", ctypes.c_uint64),
            ("owner", ctypes.c_uint32), ("flags", ctypes.c_uint32),
        ]
    class Mapping(ctypes.Structure):
        _fields_ = [
            ("va", ctypes.c_uint64), ("pa", ctypes.c_uint64), ("pages", ctypes.c_uint64),
            ("owner", ctypes.c_uint32), ("map_flags", ctypes.c_uint32),
            ("flags", ctypes.c_uint32), ("reserved", ctypes.c_uint32),
        ]
    class RootSmokeContext(ctypes.Structure):
        _fields_ = [
            ("allocator", ctypes.c_uint64), ("access", ctypes.c_uint64),
            ("active", ctypes.c_uint64), ("resolver", ctypes.c_uint64),
            ("cache", ctypes.c_uint64), ("root_set", ctypes.c_uint64),
            ("target", ctypes.c_uint64), ("descriptor", ctypes.c_uint64),
            ("space_info", ctypes.c_uint64), ("space_context", ctypes.c_uint64),
            ("mapping_storage", ctypes.c_uint64), ("mapping_capacity", ctypes.c_uint32),
            ("flags", ctypes.c_uint32), ("reserved", ctypes.c_uint64),
        ]

    smoke = library.page_allocator_inactive_root_smoke
    smoke.argtypes = [ctypes.c_uint64]
    smoke.restype = ctypes.c_uint32

    def fixture():
        page_memory = mmap.mmap(-1, PAGE_SIZE)
        page_address = ctypes.addressof(ctypes.c_char.from_buffer(page_memory))
        page_words = (ctypes.c_uint64 * (PAGE_SIZE // 8)).from_address(page_address)
        page_words[0] = 0xA55A
        free_rows = (FreeRange * 4)(FreeRange(page_address, 1))
        owners = (OwnerRange * 4)()
        allocator = AllocatorInfo(
            flags=1, free_count=1, free_capacity=4,
            owner_count=0, owner_capacity=4, total_pages=1,
            free_pages=1, owned_pages=0, free=ctypes.addressof(free_rows),
            owners=ctypes.addressof(owners), generation=1,
        )
        access_rows = (AccessMapping * 8)()
        access = AccessInfo(
            flags=1, capacity=8, mappings=ctypes.addressof(access_rows),
        )
        active = PagingInfo(
            flags=1 | (1 << 7), cr0=0x80000033, cr3=0x1000, root=0x1000,
            cr4=0x20, efer=0x500, physical_bits=52, virtual_bits=48, levels=4,
        )
        resolver = Resolver(boot_info=0x8000, paging_info=ctypes.addressof(active))
        cache = (ctypes.c_uint64 * 19)()
        ctypes.c_uint32.from_address(ctypes.addressof(cache)).value = 1 | 2 | 8
        ctypes.c_uint32.from_address(ctypes.addressof(cache) + 8).value = 52
        roots = (RootDescriptor * 4)(
            RootDescriptor(
                paging=ctypes.addressof(active), resolver=1, resolver_cookie=1,
                owner_validator=1, owner_cookie=1, flags=1 | 2 | 8,
            )
        )
        root_set = RootSet(
            flags=7, count=1, capacity=4,
            generation=1, roots=ctypes.addressof(roots),
        )
        target = PagingInfo()
        descriptor = RootDescriptor()
        space_info = SpaceInfo()
        space_context = SpaceContext()
        mappings = (Mapping * 8)()
        context = RootSmokeContext(
            allocator=ctypes.addressof(allocator), access=ctypes.addressof(access),
            active=ctypes.addressof(active), resolver=ctypes.addressof(resolver),
            cache=ctypes.addressof(cache), root_set=ctypes.addressof(root_set),
            target=ctypes.addressof(target), descriptor=ctypes.addressof(descriptor),
            space_info=ctypes.addressof(space_info),
            space_context=ctypes.addressof(space_context),
            mapping_storage=ctypes.addressof(mappings), mapping_capacity=8, flags=1,
        )
        return {
            "page_memory":page_memory,"page_address":page_address,"page_words":page_words,
            "free_rows":free_rows,"owners":owners,"allocator":allocator,
            "access_rows":access_rows,"access":access,"active":active,"resolver":resolver,
            "cache":cache,"roots":roots,"root_set":root_set,"target":target,
            "descriptor":descriptor,"space_info":space_info,"space_context":space_context,
            "mappings":mappings,"context":context,
        }

    host_if = ctypes.c_uint32.in_dll(library, "paging_smp_host_interrupts_enabled")
    host_apic = ctypes.c_uint32.in_dll(library, "paging_smp_host_apic_id")
    lock_available = ctypes.c_uint32.in_dll(library, "paging_guard_host_lock_available")
    lock_owned = ctypes.c_uint32.in_dll(library, "paging_guard_host_lock_owned")
    reclamation = ctypes.c_uint32.in_dll(library, "page_allocator_host_reclamation_allowed")
    any_walk = ctypes.c_uint32.in_dll(library, "page_allocator_host_walk_any_present")
    walk_status = ctypes.c_uint32.in_dll(library, "page_allocator_host_walk_status")
    walk_size = ctypes.c_uint64.in_dll(library, "page_allocator_host_walk_page_size")
    walk_leaf = ctypes.c_uint64.in_dll(library, "page_allocator_host_walk_leaf_entry")
    walk_flags = ctypes.c_uint64.in_dll(library, "page_allocator_host_walk_effective_flags")
    cache_status = ctypes.c_uint32.in_dll(library, "page_allocator_host_cache_policy_status")
    register_status = ctypes.c_uint32.in_dll(library, "page_allocator_host_root_register_status")
    validate_result = ctypes.c_uint32.in_dll(library, "page_allocator_host_root_validate_result")
    host_if.value = 0
    host_apic.value = 0
    lock_available.value = 1
    lock_owned.value = 0
    reclamation.value = 1
    any_walk.value = 1
    walk_status.value = 0
    walk_size.value = PAGE_SIZE
    walk_leaf.value = 1
    walk_flags.value = 1 | 2
    cache_status.value = 0
    register_status.value = 0
    validate_result.value = 1

    world = fixture()
    context_address = ctypes.addressof(world["context"])
    status = smoke(context_address)
    assert status == 0, f"root bootstrap returned {status:#x}"
    assert (world["allocator"].free_pages, world["allocator"].owned_pages,
            world["allocator"].generation) == (0, 1, 2)
    assert (world["root_set"].count, world["root_set"].generation) == (2, 2)
    assert world["roots"][1].paging == ctypes.addressof(world["target"])
    assert world["roots"][1].flags == 5
    assert world["target"].root == world["page_address"]
    assert world["target"].flags & (1 << 7) == 0
    assert (world["space_info"].flags, world["space_info"].generation,
            world["space_info"].count, world["space_info"].root) == (9, 1, 0, world["page_address"])
    assert (world["access"].count, world["access"].generation) == (1, 2)
    registered = world["access_rows"][0]
    assert (registered.va, registered.pa, registered.pages, registered.owner, registered.flags) == (
        world["page_address"], world["page_address"], 1, 2, 0x1F,
    )
    assert all(world["page_words"][i] == 0 for i in range(PAGE_SIZE // 8))
    assert lock_owned.value == 0

    # A root-set validation failure after publication exercises unregister,
    # allocator release and page-access generation rebasing.
    failed = fixture()
    validate_result.value = 0
    assert smoke(ctypes.addressof(failed["context"])) == 10
    validate_result.value = 1
    # Register and unregister each advance the inventory generation. Rolling
    # it back would make stale readers mistake the changed set for the old one.
    assert (failed["root_set"].count, failed["root_set"].generation) == (1, 3)
    assert failed["roots"][1].paging == 0
    assert (failed["allocator"].free_pages, failed["allocator"].owned_pages,
            failed["allocator"].generation) == (1, 0, 3)
    assert failed["access"].count == 0 and failed["access"].generation == 3
    assert lock_owned.value == 0

    # If unregister fails, the inventory can still reach the page. Keep its
    # ownership and the live descriptor even though bootstrap has failed.
    pinned = fixture()
    unregister = ctypes.c_uint32.in_dll(library, "page_allocator_host_root_unregister_status")
    validate_result.value = 0
    unregister.value = 7
    try:
        status = smoke(ctypes.addressof(pinned["context"]))
        assert status == 0xFF, status
    finally:
        unregister.value = 0
        validate_result.value = 1
    assert (pinned["root_set"].count, pinned["root_set"].generation) == (2, 2)
    assert pinned["roots"][1].paging == ctypes.addressof(pinned["target"])
    assert pinned["target"].root == pinned["page_address"]
    assert (pinned["allocator"].free_pages, pinned["allocator"].owned_pages,
            pinned["allocator"].generation) == (0, 1, 2)
    assert lock_owned.value == 0

    # A failed descriptor registration still returns the claimed root page.
    rejected = fixture()
    register_status.value = 5
    assert smoke(ctypes.addressof(rejected["context"])) == 9
    register_status.value = 0
    assert (rejected["allocator"].free_pages, rejected["allocator"].owned_pages,
            rejected["allocator"].generation) == (1, 0, 3)
    assert rejected["root_set"].count == 1
    assert rejected["access"].count == 0 and rejected["access"].generation == 3
    assert lock_owned.value == 0

    # Bad input and inability to acquire the global mutation lock fail safely.
    assert smoke(0) == 1
    locked_world = fixture()
    lock_available.value = 0
    assert smoke(ctypes.addressof(locked_world["context"])) == 2
    lock_available.value = 1
    assert lock_owned.value == 0
    print("Rust inactive-root smoke: identity/WB verification, registry zeroing, registration and rollback passed.")



def test_rust_inactive_mapping_smoke_maps_verifies_unmaps_and_reclaims_tables() -> None:
    """Run the Rust mapping smoke against live allocator and access ledgers."""
    library = load_rust_harness()
    assert library is not None, "the Rust host harness requires the pinned Rust toolchain"

    class FreeRange(ctypes.Structure):
        _fields_ = [("base", ctypes.c_uint64), ("pages", ctypes.c_uint64)]
    class OwnerRange(ctypes.Structure):
        _fields_ = [
            ("base", ctypes.c_uint64), ("pages", ctypes.c_uint64),
            ("owner", ctypes.c_uint32), ("flags", ctypes.c_uint32),
        ]
    class AllocatorInfo(ctypes.Structure):
        _fields_ = [
            ("flags", ctypes.c_uint32), ("last_error", ctypes.c_uint32),
            ("free_count", ctypes.c_uint32), ("free_capacity", ctypes.c_uint32),
            ("owner_count", ctypes.c_uint32), ("owner_capacity", ctypes.c_uint32),
            ("total_pages", ctypes.c_uint64), ("free_pages", ctypes.c_uint64),
            ("owned_pages", ctypes.c_uint64), ("free", ctypes.c_uint64),
            ("owners", ctypes.c_uint64), ("generation", ctypes.c_uint64),
        ]
    class PagingInfo(ctypes.Structure):
        _fields_ = [
            ("flags", ctypes.c_uint32), ("last_error", ctypes.c_uint32),
            ("cr0", ctypes.c_uint64), ("cr3", ctypes.c_uint64),
            ("root", ctypes.c_uint64), ("cr4", ctypes.c_uint64),
            ("efer", ctypes.c_uint64), ("physical_bits", ctypes.c_uint32),
            ("virtual_bits", ctypes.c_uint32), ("levels", ctypes.c_uint32),
            ("reserved", ctypes.c_uint32),
        ]
    class Resolver(ctypes.Structure):
        _fields_ = [("boot_info", ctypes.c_uint64), ("paging_info", ctypes.c_uint64)]
    class AccessMapping(ctypes.Structure):
        _fields_ = [
            ("virt", ctypes.c_uint64), ("phys", ctypes.c_uint64),
            ("pages", ctypes.c_uint64), ("owner", ctypes.c_uint32),
            ("flags", ctypes.c_uint32),
        ]
    class AccessInfo(ctypes.Structure):
        _fields_ = [
            ("flags", ctypes.c_uint32), ("error", ctypes.c_uint32),
            ("count", ctypes.c_uint32), ("capacity", ctypes.c_uint32),
            ("mappings", ctypes.c_uint64), ("generation", ctypes.c_uint64),
            ("width", ctypes.c_uint32), ("reserved", ctypes.c_uint32),
        ]
    class SpaceInfo(ctypes.Structure):
        _fields_ = [
            ("flags", ctypes.c_uint32), ("error", ctypes.c_uint32),
            ("root", ctypes.c_uint64), ("generation", ctypes.c_uint64),
            ("count", ctypes.c_uint32), ("capacity", ctypes.c_uint32),
            ("rows", ctypes.c_uint64), ("pcid", ctypes.c_uint32),
            ("levels", ctypes.c_uint32), ("activation_generation", ctypes.c_uint64),
            ("release_failures", ctypes.c_uint32), ("physical_bits", ctypes.c_uint32),
        ]
    class SpaceContext(ctypes.Structure):
        _fields_ = [
            ("target", ctypes.c_uint64), ("active", ctypes.c_uint64),
            ("resolver", ctypes.c_uint64), ("resolver_cookie", ctypes.c_uint64),
            ("table_owner", ctypes.c_uint64), ("table_cookie", ctypes.c_uint64),
            ("target_owner", ctypes.c_uint64), ("target_cookie", ctypes.c_uint64),
            ("lock", ctypes.c_uint64), ("flags", ctypes.c_uint32),
            ("reserved", ctypes.c_uint32),
        ]
    class SpaceMapping(ctypes.Structure):
        _fields_ = [
            ("va", ctypes.c_uint64), ("pa", ctypes.c_uint64), ("pages", ctypes.c_uint64),
            ("owner", ctypes.c_uint32), ("map_flags", ctypes.c_uint32),
            ("flags", ctypes.c_uint32), ("reserved", ctypes.c_uint32),
        ]
    class RootSmokeContext(ctypes.Structure):
        _fields_ = [
            ("allocator", ctypes.c_uint64), ("access", ctypes.c_uint64),
            ("active", ctypes.c_uint64), ("resolver", ctypes.c_uint64),
            ("cache", ctypes.c_uint64), ("root_set", ctypes.c_uint64),
            ("target", ctypes.c_uint64), ("descriptor", ctypes.c_uint64),
            ("space_info", ctypes.c_uint64), ("space_context", ctypes.c_uint64),
            ("mapping_storage", ctypes.c_uint64), ("mapping_capacity", ctypes.c_uint32),
            ("flags", ctypes.c_uint32), ("reserved", ctypes.c_uint64),
        ]
    class MmioRegistryInfo(ctypes.Structure):
        _fields_ = [
            ("flags", ctypes.c_uint32), ("capacity", ctypes.c_uint32),
            ("active_count", ctypes.c_uint32), ("lock", ctypes.c_uint32),
            ("entries", ctypes.c_uint64), ("next_generation", ctypes.c_uint64),
            ("reserved", ctypes.c_uint64),
        ]
    class MappingSmokeContext(ctypes.Structure):
        _fields_ = [
            ("root_context", ctypes.c_uint64), ("mmio", ctypes.c_uint64),
            ("virtual_address", ctypes.c_uint64), ("flags", ctypes.c_uint32),
            ("reserved", ctypes.c_uint32),
        ]

    assert ctypes.sizeof(AllocatorInfo) == 72
    assert ctypes.sizeof(AccessMapping) == 32
    assert ctypes.sizeof(AccessInfo) == 40
    assert ctypes.sizeof(SpaceInfo) == 64
    assert ctypes.sizeof(SpaceContext) == 80
    assert ctypes.sizeof(SpaceMapping) == 40
    assert ctypes.sizeof(RootSmokeContext) == 104
    assert ctypes.sizeof(MmioRegistryInfo) == 40
    assert ctypes.sizeof(MappingSmokeContext) == 32

    smoke = library.page_allocator_inactive_mapping_smoke
    smoke.argtypes = [ctypes.c_uint64]
    smoke.restype = ctypes.c_uint32

    def address_of(symbol: str) -> int:
        return ctypes.cast(getattr(library, symbol), ctypes.c_void_p).value

    host_if = ctypes.c_uint32.in_dll(library, "paging_smp_host_interrupts_enabled")
    host_apic = ctypes.c_uint32.in_dll(library, "paging_smp_host_apic_id")
    lock_available = ctypes.c_uint32.in_dll(library, "paging_guard_host_lock_available")
    lock_owned = ctypes.c_uint32.in_dll(library, "paging_guard_host_lock_owned")
    reclamation = ctypes.c_uint32.in_dll(library, "page_allocator_host_reclamation_allowed")
    any_walk = ctypes.c_uint32.in_dll(library, "page_allocator_host_walk_any_present")
    walk_status = ctypes.c_uint32.in_dll(library, "page_allocator_host_walk_status")
    walk_size = ctypes.c_uint64.in_dll(library, "page_allocator_host_walk_page_size")
    walk_leaf = ctypes.c_uint64.in_dll(library, "page_allocator_host_walk_leaf_entry")
    walk_flags = ctypes.c_uint64.in_dll(library, "page_allocator_host_walk_effective_flags")
    cache_status = ctypes.c_uint32.in_dll(library, "page_allocator_host_cache_policy_status")
    target_info = ctypes.c_uint64.in_dll(library, "page_allocator_host_mapping_target_info")
    leaf_count = ctypes.c_uint32.in_dll(library, "page_allocator_host_mapping_leaf_count")
    plan_status = ctypes.c_uint32.in_dll(library, "page_allocator_host_mapping_plan_status")
    commit_status = ctypes.c_uint32.in_dll(library, "page_allocator_host_mapping_commit_status")
    register_status = ctypes.c_uint32.in_dll(library, "page_allocator_host_mapping_register_status")
    unmap_status = ctypes.c_uint32.in_dll(library, "page_allocator_host_mapping_unmap_status")
    plan_calls = ctypes.c_uint32.in_dll(library, "page_allocator_host_mapping_plan_calls")
    commit_calls = ctypes.c_uint32.in_dll(library, "page_allocator_host_mapping_commit_calls")
    register_calls = ctypes.c_uint32.in_dll(library, "page_allocator_host_mapping_register_calls")
    unmap_calls = ctypes.c_uint32.in_dll(library, "page_allocator_host_mapping_unmap_calls")
    table_fail_after = ctypes.c_uint32.in_dll(library, "page_allocator_host_mapping_table_fail_after")
    data_base_scratch = ctypes.c_uint64.in_dll(library, "page_allocator_inactive_mapping_data_base")
    global_lock = ctypes.c_uint64.in_dll(library, "paging_global_mutation_lock")

    def reset_controls(target: PagingInfo) -> None:
        host_if.value = 0
        host_apic.value = 0
        lock_available.value = 1
        lock_owned.value = 0
        reclamation.value = 1
        any_walk.value = 1
        walk_status.value = 0
        walk_size.value = PAGE_SIZE
        walk_leaf.value = 3
        walk_flags.value = 3
        cache_status.value = 0
        target_info.value = ctypes.addressof(target)
        leaf_count.value = 0
        plan_status.value = 0
        commit_status.value = 0
        register_status.value = 0
        unmap_status.value = 0
        plan_calls.value = 0
        commit_calls.value = 0
        register_calls.value = 0
        unmap_calls.value = 0
        table_fail_after.value = (1 << 32) - 1
        data_base_scratch.value = 0

    def fixture():
        memory = mmap.mmap(-1, PAGE_SIZE * 32)
        physical = ctypes.addressof(ctypes.c_char.from_buffer(memory))
        free = (FreeRange * 4)(FreeRange(physical + PAGE_SIZE, 31))
        owners = (OwnerRange * 8)(OwnerRange(physical, 1, 2, 1))
        allocator = AllocatorInfo(
            flags=1, free_count=1, free_capacity=4,
            owner_count=1, owner_capacity=8, total_pages=32,
            free_pages=31, owned_pages=1,
            free=ctypes.addressof(free), owners=ctypes.addressof(owners),
            generation=1,
        )
        access_rows = (AccessMapping * 16)()
        access = AccessInfo(
            flags=0, capacity=16, mappings=ctypes.addressof(access_rows),
        )
        active = PagingInfo(
            flags=1, cr0=0x80000033, cr3=0x1000, root=0x1000,
            cr4=0x20, efer=0x500, physical_bits=52, virtual_bits=48, levels=4,
        )
        target = PagingInfo(
            flags=1 | (1 << 1), cr0=0x80000033, cr3=physical, root=physical,
            cr4=0x20, efer=0x500, physical_bits=52, virtual_bits=48, levels=4,
        )
        resolver = Resolver(boot_info=0x8000, paging_info=ctypes.addressof(active))
        cache = (ctypes.c_uint64 * 19)()
        ctypes.c_uint32.from_address(ctypes.addressof(cache)).value = 1 | 2 | 8
        ctypes.c_uint32.from_address(ctypes.addressof(cache) + 8).value = 52
        access_pointer = ctypes.addressof(access)
        active_pointer = ctypes.addressof(active)
        target_pointer = ctypes.addressof(target)
        allocator_pointer = ctypes.addressof(allocator)
        space_rows = (SpaceMapping * 8)()
        space = SpaceInfo(
            flags=1 | (1 << 3), root=physical, generation=1,
            count=0, capacity=8, rows=ctypes.addressof(space_rows),
            pcid=0, levels=4, physical_bits=52,
        )
        space_context = SpaceContext(
            target=target_pointer, active=active_pointer,
            resolver=1, resolver_cookie=ctypes.addressof(resolver),
            table_owner=address_of("page_allocator_validate_table_owner"),
            table_cookie=allocator_pointer,
            target_owner=address_of("page_allocator_validate_mapping_owner"),
            target_cookie=allocator_pointer,
            lock=ctypes.addressof(global_lock), flags=1,
        )
        root_context = RootSmokeContext(
            allocator=allocator_pointer, access=access_pointer,
            active=active_pointer, resolver=ctypes.addressof(resolver),
            cache=ctypes.addressof(cache), root_set=0,
            target=target_pointer, descriptor=0,
            space_info=ctypes.addressof(space),
            space_context=ctypes.addressof(space_context),
            mapping_storage=ctypes.addressof(space_rows), mapping_capacity=8,
            flags=1,
        )
        mmio_rows = (ctypes.c_uint64 * 24)()
        mmio = MmioRegistryInfo(
            flags=1, capacity=4, active_count=0,
            entries=ctypes.addressof(mmio_rows), next_generation=1,
        )
        smoke_context = MappingSmokeContext(
            root_context=ctypes.addressof(root_context),
            mmio=ctypes.addressof(mmio),
            virtual_address=0x40000000,
            flags=1,
        )
        return {
            "memory":memory, "physical":physical, "free":free, "owners":owners,
            "allocator":allocator, "access_rows":access_rows, "access":access,
            "active":active, "target":target, "resolver":resolver, "cache":cache,
            "space_rows":space_rows, "space":space, "space_context":space_context,
            "root_context":root_context, "mmio_rows":mmio_rows, "mmio":mmio,
            "smoke_context":smoke_context,
        }

    # Full path: allocate four data pages; build and register RX and RW+NX
    # ranges; verify the hole and all leaves; then unmap every page and release
    # the now-empty intermediate-table chain without releasing caller data.
    world = fixture()
    reset_controls(world["target"])
    status = smoke(ctypes.addressof(world["smoke_context"]))
    assert status == 0, f"mapping smoke returned {status:#x}"
    assert (world["space"].count, world["space"].generation,
            world["space"].release_failures) == (0, 7, 0)
    assert leaf_count.value == 0
    assert (plan_calls.value, commit_calls.value, register_calls.value, unmap_calls.value) == (4, 4, 2, 4)
    assert (world["allocator"].free_pages, world["allocator"].owned_pages,
            world["allocator"].total_pages, world["allocator"].generation) == (27, 5, 32, 8)
    assert world["allocator"].owner_count == 2
    assert (world["owners"][0].base, world["owners"][0].pages, world["owners"][0].owner) == (
        world["physical"], 1, 2,
    )
    assert (world["owners"][1].base, world["owners"][1].pages, world["owners"][1].owner) == (
        world["physical"] + PAGE_SIZE, 4, 5,
    )
    assert (world["free"][0].base, world["free"][0].pages) == (
        world["physical"] + 5 * PAGE_SIZE, 27,
    )
    assert (world["access"].count, world["access"].generation) == (5, world["allocator"].generation)
    assert data_base_scratch.value == world["physical"] + PAGE_SIZE
    assert lock_owned.value == 0

    # A failure on the first unmap happens after mappings are committed and
    # registered. The failure refresh must preserve every still-owned page.
    post_commit = fixture()
    reset_controls(post_commit["target"])
    unmap_status.value = 33
    assert smoke(ctypes.addressof(post_commit["smoke_context"])) == 33
    assert (post_commit["space"].count, post_commit["space"].generation) == (2, 3)
    assert leaf_count.value == 4
    assert (post_commit["allocator"].free_pages, post_commit["allocator"].owned_pages,
            post_commit["allocator"].owner_count, post_commit["allocator"].generation) == (24, 8, 5, 5)
    assert post_commit["access"].count == 8
    assert data_base_scratch.value == 0
    assert lock_owned.value == 0

    # A planner failure before the first table is published returns the
    # temporary data extent, then refreshes the registry to the root page only.
    pre_commit = fixture()
    reset_controls(pre_commit["target"])
    plan_status.value = 13
    assert smoke(ctypes.addressof(pre_commit["smoke_context"])) == 13
    assert (pre_commit["allocator"].free_pages, pre_commit["allocator"].owned_pages,
            pre_commit["allocator"].owner_count, pre_commit["allocator"].generation) == (31, 1, 1, 3)
    assert (pre_commit["space"].count, pre_commit["space"].generation, leaf_count.value) == (0, 1, 0)
    assert pre_commit["access"].count == 1
    assert data_base_scratch.value == 0
    assert lock_owned.value == 0

    # A partial table-allocation callback failure must roll back the first
    # table page and the data extent before any PTE is published.
    partial_tables = fixture()
    reset_controls(partial_tables["target"])
    table_fail_after.value = 1
    assert smoke(ctypes.addressof(partial_tables["smoke_context"])) == 0x50
    assert (partial_tables["allocator"].free_pages, partial_tables["allocator"].owned_pages,
            partial_tables["allocator"].owner_count, partial_tables["allocator"].generation) == (31, 1, 1, 5)
    assert (partial_tables["space"].count, partial_tables["space"].generation, leaf_count.value) == (0, 1, 0)
    assert partial_tables["access"].count == 1
    assert partial_tables["access"].generation == partial_tables["allocator"].generation
    assert lock_owned.value == 0

    print("Rust inactive-mapping smoke: RX/RW+NX mappings, target walks, hole, four unmaps, table reclamation and failure ownership passed.")


def main() -> None:
    test_inactive_root_smoke_contract()
    test_checked_table_walk_call_abi()
    test_inactive_mapping_smoke_contract()
    test_rust_allocator_init()
    test_rust_allocator_owner_validation()
    test_rust_allocator_table_owner_claim()
    test_rust_allocator_mapping_owner_claim()
    test_rust_direct_alias_one_adapter()
    test_rust_direct_alias_range_resolver()
    test_rust_allocator_mapping_refresh_access()
    test_rust_allocator_claim_transaction()
    test_rust_allocator_allocate_aligned_first_fit()
    test_rust_allocator_release_transaction()
    test_rust_allocator_runtime_smoke_round_trip()
    test_rust_inactive_root_smoke_transaction_and_rollback()
    test_rust_inactive_mapping_smoke_maps_verifies_unmaps_and_reclaims_tables()
    test_rust_writable_identity_alias_resolver()

    assert 'pub unsafe extern "sysv64" fn page_allocator_claim' in PAGE_ALLOCATOR_CLAIM_RUST
    claim_source = PAGE_ALLOCATOR_CLAIM_RUST
    for token in (
        "paging_global_lock_is_owned",
        "paging_smp_reclamation_allowed",
        "MAX_FREE_RANGES",
        "MAX_OWNERS",
        "free_sum != info.free_pages",
        "owner_sum != info.owned_pages",
        "old_end",
        "ptr::copy",
        "ERROR_NOT_FREE",
        "ERROR_LEDGER",
        "ERROR_COUNTER",
        "new_generation",
    ):
        assert token in claim_source, token
    assert 'pub unsafe extern "sysv64" fn page_allocator_allocate' in PAGE_ALLOCATOR_CLAIM_RUST
    allocate_source = PAGE_ALLOCATOR_CLAIM_RUST.split(
        'pub unsafe extern "sysv64" fn page_allocator_allocate', 1
    )[1]
    for token in (
        "paging_global_lock_is_owned",
        "paging_smp_reclamation_allowed",
        "MAX_FREE_RANGES",
        "MAX_OWNERS",
        "free_pages",
        "owned_pages",
        "alignment_pages",
        "checked_add",
        "overlaps(output, output_end",
        "page_allocator_claim",
        "ERROR_NOT_FREE",
        "ERROR_LOCK_REQUIRED",
        "ERROR_SMP_BARRIER",
    ):
        assert token in allocate_source, token
    assert allocate_source.index("page_allocator_claim") < allocate_source.index("core::ptr::write(output")
    assert 'pub unsafe extern "sysv64" fn page_allocator_release' in PAGE_ALLOCATOR_CLAIM_RUST
    release_source = PAGE_ALLOCATOR_CLAIM_RUST.split(
        'pub unsafe extern "sysv64" fn page_allocator_release', 1
    )[1]
    for token in (
        "paging_global_lock_is_owned",
        "paging_smp_reclamation_allowed",
        "free_sum != info.free_pages",
        "owner_sum != info.owned_pages",
        "intervals_overlap",
        "previous_adjacent",
        "next_adjacent",
        "ERROR_NOT_OWNED",
        "ERROR_OWNER_MISMATCH",
        "ERROR_CAPACITY",
        "core::ptr::copy",
        "info.generation += 1",
    ):
        assert token in release_source, token
    plan = Plan(True, [(0x100000, 10 * PAGE_SIZE),
                       (0x200000, 4 * PAGE_SIZE)],
                14 * PAGE_SIZE, 14)
    assert init_allocator(Plan(True, [(0, PAGE_SIZE)], PAGE_SIZE, 1)) is None
    state = init_allocator(plan)
    assert state is not None and state.valid
    assert state.free == [(0x100000, 10), (0x200000, 4)]
    assert state.total_pages == state.free_pages == 14
    assert state.owned_pages == 0 and state.owners == []
    assert state.generation == 1

    # First-fit contiguous allocation and power-of-two page alignment.
    alloc_plan = Plan(True, [(0x100000, 3 * PAGE_SIZE),
                             (0x200000, 8 * PAGE_SIZE)],
                      11 * PAGE_SIZE, 11)
    alloc_state = init_allocator(alloc_plan)
    assert alloc_state is not None
    assert allocate(alloc_state, 4, 4, 41) == 0x200000
    assert alloc_state.owners == [Owner(0x200000, 4, 41)]
    assert alloc_state.free_pages == 7 and alloc_state.owned_pages == 4
    assert alloc_state.generation == 2
    assert allocate(alloc_state, 3, 1, 42) == 0x100000
    assert allocate(alloc_state, 4, 4, 43) == 0x204000
    assert alloc_state.free == []
    assert alloc_state.owned_pages == 11

    # Invalid alignment and no-fit failures leave ownership/counters unchanged.
    invalid_alloc = init_allocator(alloc_plan)
    assert invalid_alloc is not None
    before = (list(invalid_alloc.free), list(invalid_alloc.owners),
              invalid_alloc.free_pages, invalid_alloc.owned_pages,
              invalid_alloc.generation)
    assert allocate(invalid_alloc, 1, 3, 44) is None
    assert invalid_alloc.last_error == ERR_INPUT
    assert before == (list(invalid_alloc.free), list(invalid_alloc.owners),
                      invalid_alloc.free_pages, invalid_alloc.owned_pages,
                      invalid_alloc.generation)
    assert allocate(invalid_alloc, 12, 1, 44) is None
    assert invalid_alloc.last_error == ERR_NOT_FREE
    no_aligned_fit = init_allocator(Plan(True, [(0x101000, 2 * PAGE_SIZE)],
                                         2 * PAGE_SIZE, 2))
    assert no_aligned_fit is not None
    assert allocate(no_aligned_fit, 1, 4, 45) is None
    assert no_aligned_fit.last_error == ERR_NOT_FREE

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
    assert state.generation == 5  # one increment per successful claim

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

    # Release exact claims in an order that exercises next-only, both-neighbor,
    # previous-only, and isolated free-range insertion/coalescing.
    assert release(state, 0x100000, 2, 1)  # merge with next range
    assert state.free[0] == (0x100000, 4)
    assert release(state, 0x104000, 2, 3)  # bridge previous and next ranges
    assert state.free[0] == (0x100000, 8)
    assert release(state, 0x108000, 2, 2)  # merge with previous range
    assert state.free[0] == (0x100000, 10)
    assert release(state, 0x200000, 4, 4)  # isolated range insertion
    assert state.free == [(0x100000, 10), (0x200000, 4)]
    assert state.free_pages == state.total_pages == 14
    assert state.owned_pages == 0 and state.owners == []
    assert state.generation == 9  # four successful releases also invalidate mappings
    expect_release_failure_without_mutation(state, 0x100000, 1, 1, ERR_NOT_OWNED)

    # Partial release trims either edge or splits an owner record in the middle.
    partial = init_allocator(Plan(True, [(0x300000, 8 * PAGE_SIZE)],
                                  8 * PAGE_SIZE, 8))
    assert partial is not None and claim(partial, 0x300000, 8, 77)
    assert release(partial, 0x300000, 2, 77)
    assert partial.owners == [Owner(0x302000, 6, 77)]
    assert release(partial, 0x306000, 2, 77)
    assert partial.owners == [Owner(0x302000, 4, 77)]
    assert partial.free == [(0x300000, 2), (0x306000, 2)]
    assert release(partial, 0x303000, 2, 77)
    assert partial.owners == [Owner(0x302000, 1, 77), Owner(0x305000, 1, 77)]
    assert partial.free == [(0x300000, 2), (0x303000, 2), (0x306000, 2)]
    assert release(partial, 0x302000, 1, 77)
    assert release(partial, 0x305000, 1, 77)
    assert partial.free == [(0x300000, 8)]
    assert partial.owners == [] and partial.free_pages == 8

    # Wrong-owner, double-free, out-of-range, and boundary-crossing releases fail.
    wrong = init_allocator(Plan(True, [(0x400000, 8 * PAGE_SIZE)],
                                8 * PAGE_SIZE, 8))
    assert wrong is not None and claim(wrong, 0x400000, 4, 11)
    expect_release_failure_without_mutation(wrong, 0x400000, 1, 12, ERR_OWNER_MISMATCH)
    assert release(wrong, 0x400000, 4, 11)
    expect_release_failure_without_mutation(wrong, 0x400000, 1, 11, ERR_NOT_OWNED)
    crossing = init_allocator(Plan(True, [(0x500000, 8 * PAGE_SIZE)],
                                   8 * PAGE_SIZE, 8))
    assert crossing is not None
    assert claim(crossing, 0x500000, 2, 1)
    assert claim(crossing, 0x502000, 2, 2)
    expect_release_failure_without_mutation(crossing, 0x500000, 4, 1, ERR_NOT_OWNED)

    # Owner-ledger and free-range capacity failures are transactional.
    owner_limited = init_allocator(Plan(True, [(0x600000, 8 * PAGE_SIZE)],
                                        8 * PAGE_SIZE, 8), owner_capacity=1)
    assert owner_limited is not None and claim(owner_limited, 0x600000, 8, 9)
    expect_release_failure_without_mutation(owner_limited, 0x602000, 2, 9, ERR_CAPACITY)
    free_limited = init_allocator(Plan(True, [(0x700000, 8 * PAGE_SIZE)],
                                       8 * PAGE_SIZE, 8), free_capacity=2)
    assert free_limited is not None and claim(free_limited, 0x701000, 6, 5)
    # Claim leaves two free fragments; releasing an interior owner fragment
    # would need a third free record and a second owner record.
    expect_release_failure_without_mutation(free_limited, 0x703000, 2, 5, ERR_CAPACITY)

    # Invalid arguments and overflow are rejected without touching ownership.
    assert free_limited.last_error == ERR_CAPACITY
    expect_release_failure_without_mutation(owner_limited, 0x600001, 1, 9, ERR_INPUT)
    expect_release_failure_without_mutation(owner_limited, 0x600000, 0, 9, ERR_INPUT)
    expect_release_failure_without_mutation(owner_limited, U64_MAX - 0xFFF, 2, 9, ERR_OVERFLOW)

    corrupt_owner = init_allocator(Plan(True, [(0x800000, 4 * PAGE_SIZE)],
                                        4 * PAGE_SIZE, 4))
    assert corrupt_owner is not None and claim(corrupt_owner, 0x800000, 2, 31)
    corrupt_owner.owners[0] = Owner(0x800000, 0, 31)
    expect_release_failure_without_mutation(corrupt_owner, 0x800000, 1, 31, ERR_LEDGER)

    # Generation is monotonic and cannot wrap into an old mapping epoch.
    generation_full = init_allocator(Plan(True, [(0x900000, 4 * PAGE_SIZE)],
                                          4 * PAGE_SIZE, 4))
    assert generation_full is not None and claim(generation_full, 0x900000, 1, 51)
    generation_full.generation = U64_MAX
    expect_failure_without_mutation(generation_full, 0x901000, 1, 52, ERR_OVERFLOW)
    expect_release_failure_without_mutation(generation_full, 0x900000, 1, 51, ERR_OVERFLOW)

    print("Physical page allocator: bounded claims/releases, coalescing, generation invalidation, and transactional failure checks passed.")


if __name__ == "__main__":
    main()
