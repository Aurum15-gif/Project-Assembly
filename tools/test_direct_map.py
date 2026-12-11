#!/usr/bin/env python3
"""Reference tests for the allocator-RAM direct-map layout plan.

The plan and translation helper return prospective addresses only. These
models do not execute NASM, dereference the resulting addresses, or establish
that the page-table entries have been installed.
"""

from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DIRECT_MAP_ASM = (ROOT / "kernel/mm/direct_map.asm").read_text(encoding="utf-8")
CACHE_POLICY_ASM = (ROOT / "kernel/mm/cache_policy.asm").read_text(encoding="utf-8")

PAGE_SIZE = 4096
U64_MAX = (1 << 64) - 1
MAX_RANGES = 1024

PLAN_VALID = 1 << 0
PLAN_ONLY = 1 << 1
PLAN_LA57 = 1 << 2
RANGE_VALID = 1 << 0

ERR_NONE = 0
ERR_INPUT = 1
ERR_PAGING = 2
ERR_USABLE = 3
ERR_CAPACITY = 4
ERR_OVERFLOW = 5
ERR_RANGE = 6
ERR_ALIAS = 7
ERR_NOT_COVERED = 8
ERR_LEDGER = 9
ERR_ADDRESS_WIDTH = 10


@dataclass(frozen=True)
class Paging:
    root: int
    physical_bits: int = 46
    virtual_bits: int = 48
    levels: int = 4
    valid: bool = True
    la57: bool = False


@dataclass(frozen=True)
class Usable:
    flags: int
    ranges: list[tuple[int, int]]
    page_count: int
    usable_bytes: int
    reserved0: int = 0


@dataclass(frozen=True)
class DirectRange:
    physical_base: int
    virtual_base: int
    page_count: int
    flags: int = RANGE_VALID
    reserved: int = 0


@dataclass(frozen=True)
class DirectPlan:
    flags: int
    ranges: tuple[DirectRange, ...]
    virtual_base: int
    total_pages: int
    total_bytes: int
    highest_physical_end: int
    physical_bits: int
    virtual_bits: int
    levels: int
    capacity: int


class DirectMapError(Exception):
    def __init__(self, code: int):
        super().__init__(f"direct-map error {code}")
        self.code = code


def make_usable(ranges: list[tuple[int, int]], flags: int = 1) -> Usable:
    pages = sum(length // PAGE_SIZE for _, length in ranges)
    return Usable(flags, ranges, pages, pages * PAGE_SIZE)


def build_plan(paging: Paging, usable: Usable, capacity: int = MAX_RANGES) -> DirectPlan:
    if capacity < 1 or capacity > MAX_RANGES:
        raise DirectMapError(ERR_INPUT)
    if not paging or not usable:
        raise DirectMapError(ERR_INPUT)
    if not paging.valid or paging.physical_bits < 32 or paging.physical_bits > 52:
        raise DirectMapError(ERR_PAGING)
    if paging.levels == 4:
        if paging.virtual_bits != 48 or paging.la57:
            raise DirectMapError(ERR_PAGING)
        direct_base = 0xFFFF800000000000
    elif paging.levels == 5:
        if paging.virtual_bits != 57 or not paging.la57:
            raise DirectMapError(ERR_PAGING)
        direct_base = 0xFF00000000000000
    else:
        raise DirectMapError(ERR_PAGING)
    if paging.root < 0 or paging.root % PAGE_SIZE or paging.root >= (1 << paging.physical_bits):
        raise DirectMapError(ERR_PAGING)
    if usable.flags != 1 or usable.reserved0 != 0:
        raise DirectMapError(ERR_USABLE)
    if len(usable.ranges) > MAX_RANGES:
        raise DirectMapError(ERR_USABLE)
    if len(usable.ranges) > capacity:
        raise DirectMapError(ERR_CAPACITY)
    lower_limit = 1 << (paging.virtual_bits - 1)
    physical_limit = 1 << paging.physical_bits
    if usable.page_count * PAGE_SIZE != usable.usable_bytes or usable.usable_bytes > U64_MAX:
        raise DirectMapError(ERR_USABLE)

    planned: list[DirectRange] = []
    pages = 0
    byte_sum = 0
    previous_end = 0
    highest_end = 0
    for index, (base, length) in enumerate(usable.ranges):
        if base < 0 or length <= 0 or base % PAGE_SIZE or length % PAGE_SIZE:
            raise DirectMapError(ERR_RANGE)
        if base > U64_MAX - length:
            raise DirectMapError(ERR_OVERFLOW)
        end = base + length
        if end > physical_limit or end > lower_limit:
            raise DirectMapError(ERR_ADDRESS_WIDTH)
        if index and base <= previous_end:
            # The usable planner promises sorted, disjoint, fully coalesced ranges.
            raise DirectMapError(ERR_RANGE)
        virtual = direct_base + base
        last_virtual = direct_base + end - 1
        if virtual > U64_MAX or last_virtual > U64_MAX:
            raise DirectMapError(ERR_OVERFLOW)
        page_count = length // PAGE_SIZE
        pages += page_count
        byte_sum += length
        if pages > U64_MAX or byte_sum > U64_MAX:
            raise DirectMapError(ERR_OVERFLOW)
        planned.append(DirectRange(base, virtual, page_count))
        previous_end = end
        highest_end = end

    if pages != usable.page_count or byte_sum != usable.usable_bytes:
        raise DirectMapError(ERR_USABLE)
    flags = PLAN_VALID | PLAN_ONLY | (PLAN_LA57 if paging.levels == 5 else 0)
    return DirectPlan(
        flags, tuple(planned), direct_base, pages, byte_sum, highest_end,
        paging.physical_bits, paging.virtual_bits, paging.levels, capacity,
    )


def plan_address(plan: DirectPlan, physical: int, length: int) -> int:
    if not plan or not (plan.flags & PLAN_VALID and plan.flags & PLAN_ONLY):
        raise DirectMapError(ERR_LEDGER)
    if plan.flags & ~(PLAN_VALID | PLAN_ONLY | PLAN_LA57):
        raise DirectMapError(ERR_LEDGER)
    if length <= 0 or physical < 0:
        raise DirectMapError(ERR_INPUT)
    if physical > U64_MAX - length:
        raise DirectMapError(ERR_OVERFLOW)
    end = physical + length
    lower_limit = 1 << (plan.virtual_bits - 1)
    physical_limit = 1 << plan.physical_bits
    if end > lower_limit or end > physical_limit:
        raise DirectMapError(ERR_ADDRESS_WIDTH)
    pages = 0
    bytes_total = 0
    previous_end = 0
    matched: list[int] = []
    highest = 0
    for index, item in enumerate(plan.ranges):
        if item.flags != RANGE_VALID or item.reserved or item.page_count <= 0:
            raise DirectMapError(ERR_LEDGER)
        if item.physical_base < 0 or item.physical_base % PAGE_SIZE:
            raise DirectMapError(ERR_LEDGER)
        if item.page_count > (U64_MAX >> 12):
            raise DirectMapError(ERR_LEDGER)
        byte_length = item.page_count * PAGE_SIZE
        if item.physical_base > U64_MAX - byte_length:
            raise DirectMapError(ERR_OVERFLOW)
        range_end = item.physical_base + byte_length
        if range_end > lower_limit or range_end > physical_limit:
            raise DirectMapError(ERR_LEDGER)
        if index and item.physical_base <= previous_end:
            raise DirectMapError(ERR_LEDGER)
        expected_virtual = plan.virtual_base + item.physical_base
        if expected_virtual > U64_MAX or item.virtual_base != expected_virtual:
            raise DirectMapError(ERR_LEDGER)
        if physical >= item.physical_base and end <= range_end:
            matched.append(plan.virtual_base + physical)
        pages += item.page_count
        bytes_total += byte_length
        previous_end = range_end
        highest = range_end
    if pages != plan.total_pages or bytes_total != plan.total_bytes or highest != plan.highest_physical_end:
        raise DirectMapError(ERR_LEDGER)
    if len(matched) != 1:
        raise DirectMapError(ERR_NOT_COVERED)
    result = matched[0]
    if result > U64_MAX or result + length - 1 > U64_MAX:
        raise DirectMapError(ERR_OVERFLOW)
    return result


def expect_error(code: int, fn, *args, **kwargs) -> None:
    try:
        fn(*args, **kwargs)
    except DirectMapError as exc:
        assert exc.code == code, (exc.code, code)
    else:
        raise AssertionError(f"expected direct-map error {code}")


def test_plan_address_does_not_overwrite_ledger_accumulators() -> None:
    start = DIRECT_MAP_ASM.index("direct_map_plan_address:\\n")
    end = DIRECT_MAP_ASM.index("; Validate the effective cache type", start)
    address_fn = DIRECT_MAP_ASM[start:end]
    # These DMC_LOCAL slots alias previous_end, highest_end, and match_count
    # in direct_map_plan_address. They remain valid scratch slots in the separate
    # direct_map_validate_cache frame, but must not be written by this helper.
    for token in (
        "mov [rsp + DMC_LOCAL_RANGE_BASE], r8",
        "mov [rsp + DMC_LOCAL_RANGE_VA], r9",
        "mov [rsp + DMC_LOCAL_RANGE_PAGES], r10",
    ):
        assert token not in address_fn


def main() -> None:
    assert "EXTERN cache_policy_range_is_wb" in DIRECT_MAP_ASM
    for trace_symbol in (
        "serial_dm_builder_entered",
        "serial_dm_inputs_validated",
        "serial_dm_paging_mode_valid",
        "serial_dm_validate_range_index",
        "serial_dm_range_validated",
        "serial_dm_all_ranges_validated",
        "serial_dm_copy_range_index",
        "serial_dm_range_copied",
        "serial_dm_builder_success",
    ):
        assert trace_symbol in DIRECT_MAP_ASM
    assert "EXTERN arch_serial_write" in DIRECT_MAP_ASM
    assert "EXTERN arch_serial_write_hex64" in DIRECT_MAP_ASM
    # The copy loop must use the saved, validated input count. Loading the
    # highest physical end into RAX clobbers EAX, so publishing that value would
    # make the ledger-copy loop walk past the valid ranges.
    _range_count_publish = DIRECT_MAP_ASM.split(".build_ranges_valid:", 1)[1].split(
        ".build_publish_empty:", 1
    )[0]
    _saved_count = _range_count_publish.find("mov eax, [rsp + 80]")
    _publish_count = _range_count_publish.find("mov [rbx + DIRECT_MAP_INFO.range_count], eax")
    assert _saved_count >= 0 and _publish_count > _saved_count
    test_plan_address_does_not_overwrite_ledger_accumulators()
    _copy_loop = DIRECT_MAP_ASM.split(".build_copy_range:", 1)[1].split(
        ".build_publish_empty:", 1
    )[0]
    assert "mov ecx, [rbx + DIRECT_MAP_INFO.range_count]" in _copy_loop
    assert "cmp rax, rcx" in _copy_loop
    assert "cmp rax, [rbx + DIRECT_MAP_INFO.range_count]" not in _copy_loop
    assert "GLOBAL cache_policy_range_is_wb" in CACHE_POLICY_ASM
    for symbol in ("DMC_LOCAL_RANGE_BASE", "DMC_LOCAL_RANGE_VA", "DMC_LOCAL_RANGE_PAGES"):
        assert DIRECT_MAP_ASM.index(f"%define {symbol}") < DIRECT_MAP_ASM.index(f"[rsp + {symbol}]")
    paging4 = Paging(root=0x1000, physical_bits=46, virtual_bits=48, levels=4)
    usable = make_usable([(0x100000, 0x4000), (0x200000, 0x3000)])
    plan = build_plan(paging4, usable)
    assert plan.flags == PLAN_VALID | PLAN_ONLY
    assert plan.virtual_base == 0xFFFF800000000000
    assert plan.ranges[0].virtual_base == plan.virtual_base + 0x100000
    assert plan.total_pages == 7 and plan.total_bytes == 7 * PAGE_SIZE
    assert plan_address(plan, 0x100123, 0x80) == plan.virtual_base + 0x100123
    assert plan_address(plan, 0x203000 - 8, 8) == plan.virtual_base + 0x202FF8

    # Requests must fit wholly inside one coalesced range; holes are not bridged.
    expect_error(ERR_NOT_COVERED, plan_address, plan, 0x103FF0, 0x100020)
    expect_error(ERR_NOT_COVERED, plan_address, plan, 0x180000, PAGE_SIZE)
    expect_error(ERR_ADDRESS_WIDTH, plan_address, plan, 0, 1 << 47)
    expect_error(ERR_INPUT, plan_address, plan, 0x100000, 0)

    # 4-level mode can describe a low physical subset even when MAXPHYADDR is
    # wider than its 47-bit high-half direct-map offset window.
    wide_physical = Paging(root=0x1000, physical_bits=52)
    assert build_plan(wide_physical, usable).ranges
    expect_error(
        ERR_ADDRESS_WIDTH, build_plan, wide_physical,
        make_usable([(1 << 47, PAGE_SIZE)]),
    )

    # Five-level paging maps a physical interval above 128 TiB while retaining
    # canonical upper-half addresses.
    paging5 = Paging(
        root=0x2000, physical_bits=52, virtual_bits=57, levels=5, la57=True
    )
    high_physical = (1 << 48) + 0x800000
    plan5 = build_plan(paging5, make_usable([(high_physical, 3 * PAGE_SIZE)]))
    assert plan5.flags == PLAN_VALID | PLAN_ONLY | PLAN_LA57
    assert plan_address(plan5, high_physical + 8, 128) == plan5.virtual_base + high_physical + 8

    # Empty plans remain valid, but have no addressable extent.
    empty = build_plan(paging4, make_usable([]))
    assert empty.flags & PLAN_VALID and not empty.ranges
    expect_error(ERR_NOT_COVERED, plan_address, empty, 0x1000, 1)

    # Invalid paging modes, bad roots, partial plans, and capacity exhaustion fail.
    expect_error(ERR_PAGING, build_plan, Paging(root=0x1000, virtual_bits=57), usable)
    expect_error(ERR_PAGING, build_plan, Paging(root=3), usable)
    expect_error(ERR_USABLE, build_plan, paging4, make_usable(usable.ranges, flags=0))
    corrupt_usable_reserved = Usable(
        usable.flags, usable.ranges, usable.page_count, usable.usable_bytes, reserved0=1
    )
    expect_error(ERR_USABLE, build_plan, paging4, corrupt_usable_reserved)
    expect_error(ERR_CAPACITY, build_plan, paging4, usable, capacity=1)
    expect_error(ERR_INPUT, build_plan, paging4, usable, capacity=MAX_RANGES + 1)

    # Overlap, adjacency (must already be coalesced), malformed alignment,
    # endpoint overflow, and aggregate mismatch are rejected.
    expect_error(ERR_RANGE, build_plan, paging4, make_usable([(0x100000, 0x3000), (0x102000, 0x2000)]))
    expect_error(ERR_RANGE, build_plan, paging4, make_usable([(0x100000, 0x1000), (0x101000, 0x1000)]))
    expect_error(ERR_RANGE, build_plan, paging4, make_usable([(0x100001, PAGE_SIZE)]))
    expect_error(ERR_OVERFLOW, build_plan, paging4, make_usable([(U64_MAX - 0xFFF, PAGE_SIZE)]))
    expect_error(ERR_USABLE, build_plan, paging4, Usable(1, usable.ranges, 1, PAGE_SIZE))

    # Query-time ledger corruption is detected instead of returning a pointer.
    corrupt = DirectPlan(
        plan.flags, (DirectRange(0x100000, plan.ranges[0].virtual_base, 4, flags=0), plan.ranges[1]),
        plan.virtual_base, plan.total_pages, plan.total_bytes, plan.highest_physical_end,
        plan.physical_bits, plan.virtual_bits, plan.levels, plan.capacity,
    )
    expect_error(ERR_LEDGER, plan_address, corrupt, 0x100000, PAGE_SIZE)
    corrupt_total = DirectPlan(
        plan.flags, plan.ranges, plan.virtual_base, plan.total_pages + 1,
        plan.total_bytes, plan.highest_physical_end, plan.physical_bits,
        plan.virtual_bits, plan.levels, plan.capacity,
    )
    expect_error(ERR_LEDGER, plan_address, corrupt_total, 0x100000, PAGE_SIZE)

    print(
        "Direct-map reference checks passed: 4/5-level layout, canonical bounds, "
        "physical-width checks, range containment, gaps, capacity, overflow, "
        "empty plans, and corruption rejection."
    )
    print("Note: this models prospective addresses only; it does not install or test PTEs.")


if __name__ == "__main__":
    main()
