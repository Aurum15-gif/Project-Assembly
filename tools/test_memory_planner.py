#!/usr/bin/env python3
"""Reference tests for the fail-closed usable physical-range planner.

The model does not allocate pages, touch page tables, or execute physical
addresses. It specifies the interval policy used by the NASM routine.
"""

from dataclasses import dataclass

from test_memory_inventory import (
    Descriptor, EFI_CONVENTIONAL_MEMORY, EFI_LOADER_DATA, PAGE_SIZE,
    EFI_MEMORY_WB, EFI_MEMORY_CACHE_MASK, EFI_MEMORY_MAP_UNSUPPORTED,
    RANGE_CONVENTIONAL, RANGE_RESERVED, RANGE_RUNTIME, RANGE_MAP_INELIGIBLE, RANGE_VALID, MAP_VALID, MAP_PARTIAL,
    MAP_TRUNCATED, MAP_ENTRY_REJECTED, MAP_COUNTER_OVERFLOW,
    MAP_RESERVATION_REJECTED, U64_MAX, boot_data, inventory, make_map,
)

MAX_USABLE_RANGES = 1024
USABLE_VALID = 1 << 0
USABLE_CAPACITY = 1 << 1
USABLE_OVERLAP = 1 << 2
USABLE_INPUT_INVALID = 1 << 3
USABLE_OVERFLOW = 1 << 4
_BAD_MAP_FLAGS = (
    MAP_PARTIAL | MAP_TRUNCATED | MAP_ENTRY_REJECTED
    | MAP_COUNTER_OVERFLOW | MAP_RESERVATION_REJECTED
)


@dataclass
class UsablePlan:
    flags: int
    candidate_count: int
    blocked_count: int
    ranges: list[tuple[int, int]]
    usable_bytes: int
    page_count: int


def _subtract(segment: tuple[int, int], block: tuple[int, int]) -> list[tuple[int, int]]:
    start, end = segment
    block_start, block_end = block
    if block_start >= end or block_end <= start:
        return [segment]
    result = []
    if block_start > start:
        result.append((start, block_start))
    if block_end < end:
        result.append((block_end, end))
    return result


def plan_usable(inv, capacity: int = MAX_USABLE_RANGES) -> UsablePlan:
    """Create sorted, merged, page-aligned candidates; invalid input fails closed."""
    def failed(flag: int) -> UsablePlan:
        return UsablePlan(flag, 0, 0, [], 0, 0)

    if inv is None or capacity < 1 or capacity > MAX_USABLE_RANGES:
        return failed(USABLE_INPUT_INVALID)
    if not (inv.flags & MAP_VALID) or inv.flags & _BAD_MAP_FLAGS:
        return failed(USABLE_INPUT_INVALID)
    if not (
        inv.descriptor_count == inv.valid_count == inv.stored_count
        and inv.ranges is not None
        and len(inv.ranges) == inv.stored_count
        and inv.reservations is not None
        and len(inv.reservations) == 5
    ):
        return failed(USABLE_INPUT_INVALID)

    conventional: list[tuple[int, int]] = []
    blocked: list[tuple[int, int]] = []
    for item in inv.ranges:
        flags = item["flags"]
        if not (flags & RANGE_VALID):
            return failed(USABLE_INPUT_INVALID)
        kind_flags = flags & (RANGE_CONVENTIONAL | RANGE_RESERVED)
        if kind_flags not in (RANGE_CONVENTIONAL, RANGE_RESERVED):
            return failed(USABLE_INPUT_INVALID)
        base, length = item["base"], item["length"]
        if (
            length <= 0 or base < 0 or base > U64_MAX - length
            or base % PAGE_SIZE or length % PAGE_SIZE
        ):
            return failed(USABLE_OVERFLOW if base > U64_MAX - length else USABLE_INPUT_INVALID)
        extent = (base, base + length)
        if (kind_flags == RANGE_CONVENTIONAL and not (flags & RANGE_RUNTIME)
                and not (flags & RANGE_MAP_INELIGIBLE)):
            conventional.append(extent)
        else:
            blocked.append(extent)

    # Duplicate conventional ownership is ambiguous and must never create two
    # allocatable references to the same physical page.
    all_conventional = sorted(
        (item["base"], item["base"] + item["length"])
        for item in inv.ranges
        if (item["flags"] & (RANGE_CONVENTIONAL | RANGE_RESERVED)) == RANGE_CONVENTIONAL
    )
    ordered_conventional = all_conventional
    for previous, current in zip(ordered_conventional, ordered_conventional[1:]):
        if current[0] < previous[1]:
            return failed(USABLE_OVERLAP)

    reservations: list[tuple[int, int]] = []
    for item in inv.reservations:
        base, length = item.base, item.length
        if base <= 0 or length <= 0 or base > U64_MAX - length:
            return failed(USABLE_OVERFLOW if base > U64_MAX - length else USABLE_INPUT_INVALID)
        end = base + length
        if end > U64_MAX - (PAGE_SIZE - 1):
            return failed(USABLE_OVERFLOW)
        rounded = (base & ~(PAGE_SIZE - 1), (end + PAGE_SIZE - 1) & ~(PAGE_SIZE - 1))
        reservations.append(rounded)

    output: list[tuple[int, int]] = []
    blockers = blocked + reservations
    # Physical address 0 means "no allocation"; page 0 is never offered, even
    # when firmware reports it as conventional RAM. Not counted as a blocker.
    page_zero = (0, PAGE_SIZE)
    for candidate in conventional:
        segments = [candidate]
        for block in blockers:
            next_segments: list[tuple[int, int]] = []
            for segment in segments:
                next_segments.extend(_subtract(segment, block))
            segments = next_segments
            if len(output) + len(segments) > capacity:
                return failed(USABLE_CAPACITY)
        segments = [part for segment in segments for part in _subtract(segment, page_zero)]
        output.extend(segments)
        if len(output) > capacity:
            return failed(USABLE_CAPACITY)

    output.sort()
    merged: list[tuple[int, int]] = []
    for start, end in output:
        if start % PAGE_SIZE or end % PAGE_SIZE or end <= start:
            return failed(USABLE_INPUT_INVALID)
        if not merged:
            merged.append((start, end))
            continue
        previous_start, previous_end = merged[-1]
        if start < previous_end:
            return failed(USABLE_OVERLAP)
        if start == previous_end:
            merged[-1] = (previous_start, end)
        else:
            merged.append((start, end))

    usable_bytes = sum(end - start for start, end in merged)
    if usable_bytes > U64_MAX:
        return failed(USABLE_OVERFLOW)
    return UsablePlan(
        USABLE_VALID, len(conventional), len(blockers), merged,
        usable_bytes, usable_bytes // PAGE_SIZE,
    )


def main() -> None:
    # Deliberately unsorted conventional ranges. Reserved descriptors and the
    # five explicit overlays split and remove pages, including unaligned ranges.
    raw = make_map(
        Descriptor(EFI_CONVENTIONAL_MEMORY, 0x400000, 16),
        Descriptor(EFI_LOADER_DATA, 0x404000, 2),
        Descriptor(EFI_CONVENTIONAL_MEMORY, 0x200000, 4),
    )
    boot = boot_data(len(raw))
    boot.update({
        "kernel_base": 0x401000, "kernel_size": 0x1000,
        "bootinfo_base": 0x403020, "bootinfo_size": 176,
        "map_base": 0x406000, "framebuffer_base": 0xD0000000,
        "framebuffer_size": 0x200000,
    })
    inv = inventory(raw, 40, boot)
    assert inv is not None
    plan = plan_usable(inv)
    assert plan.flags == USABLE_VALID
    assert plan.candidate_count == 2
    assert plan.ranges == [
        (0x200000, 0x204000),
        (0x400000, 0x401000),
        (0x402000, 0x403000),
    ]
    assert plan.usable_bytes == 6 * PAGE_SIZE
    assert plan.page_count == 6

    # The low SIPI page is explicitly withheld even if a malformed firmware
    # map were to label its physical interval as conventional memory.
    raw = make_map(Descriptor(EFI_CONVENTIONAL_MEMORY, 0xFF000, 4))
    boot = boot_data(len(raw))
    boot.update({
        "kernel_base": 0x200000, "kernel_size": 0x1000,
        "bootinfo_base": 0x300000, "map_base": 0x400000,
        "framebuffer_base": 0xD0000000, "framebuffer_size": 0x1000,
        "ap_trampoline_base": 0xFF000, "ap_trampoline_size": PAGE_SIZE,
    })
    trampoline_reserved = plan_usable(inventory(raw, 40, boot))
    assert trampoline_reserved.flags == USABLE_VALID
    assert trampoline_reserved.ranges == [(0x100000, 0x103000)]

    # Some firmware reports page 0 as conventional RAM. Physical address 0
    # means "no allocation", so the plan must start at the next page.
    raw = make_map(Descriptor(EFI_CONVENTIONAL_MEMORY, 0x0, 4))
    boot = boot_data(len(raw))
    boot.update({
        "kernel_base": 0x200000, "kernel_size": 0x1000,
        "bootinfo_base": 0x300000, "map_base": 0x400000,
        "framebuffer_base": 0xD0000000, "framebuffer_size": 0x1000,
    })
    page_zero = plan_usable(inventory(raw, 40, boot))
    assert page_zero.flags == USABLE_VALID
    assert page_zero.ranges == [(0x1000, 0x4000)]
    assert page_zero.page_count == 3

    # Full coverage can remove a whole candidate; an empty valid plan is legal.
    raw = make_map(Descriptor(EFI_CONVENTIONAL_MEMORY, 0x800000, 2))
    boot = boot_data(len(raw))
    boot.update({
        "kernel_base": 0x800000, "kernel_size": 0x2000,
        "bootinfo_base": 0x900000, "map_base": 0xA00000,
        "framebuffer_base": 0xD0000000,
    })
    empty = plan_usable(inventory(raw, 40, boot))
    assert empty.flags == USABLE_VALID and empty.ranges == []
    assert empty.usable_bytes == empty.page_count == 0

    # Adjacent conventional descriptors are sorted and coalesced.
    raw = make_map(
        Descriptor(EFI_CONVENTIONAL_MEMORY, 0xB01000, 2),
        Descriptor(EFI_CONVENTIONAL_MEMORY, 0xB00000, 1),
    )
    boot = boot_data(len(raw))
    boot.update({"kernel_base": 0xC00000, "bootinfo_base": 0xC01000,
                 "map_base": 0xC02000, "framebuffer_base": 0xD0000000})
    adjacent = plan_usable(inventory(raw, 40, boot))
    assert adjacent.flags == USABLE_VALID
    assert adjacent.ranges == [(0xB00000, 0xB03000)]

    # A runtime-attributed range is withheld even if firmware labels it
    # conventional; it is subtracted as a blocker rather than exposed.
    raw = make_map(
        Descriptor(EFI_CONVENTIONAL_MEMORY, 0xD10000, 4, 1 << 63),
        Descriptor(EFI_CONVENTIONAL_MEMORY, 0xD20000, 4),
    )
    runtime = plan_usable(inventory(raw, 40, boot_data(len(raw))))
    assert runtime.flags == USABLE_VALID
    assert runtime.ranges == [(0xD20000, 0xD24000)]

    # Conventional ranges with non-WB cache attributes or unsupported memory
    # semantics are not handed to the allocator, so a future direct map cannot
    # create aliases with unknown/cache-incompatible behavior.
    from test_memory_inventory import EFI_MEMORY_UC, EFI_MEMORY_RP, EFI_MEMORY_NV
    cache_filtered = plan_usable(inventory(make_map(
        Descriptor(EFI_CONVENTIONAL_MEMORY, 0xE80000, 2, EFI_MEMORY_WB),
        Descriptor(EFI_CONVENTIONAL_MEMORY, 0xE82000, 2, EFI_MEMORY_UC),
        Descriptor(EFI_CONVENTIONAL_MEMORY, 0xE84000, 2, EFI_MEMORY_WB | EFI_MEMORY_RP),
        Descriptor(EFI_CONVENTIONAL_MEMORY, 0xE86000, 2, EFI_MEMORY_WB | EFI_MEMORY_NV),
    ), 40, boot_data(4 * 40)))
    assert cache_filtered.flags == USABLE_VALID
    assert cache_filtered.ranges == [(0xE80000, 0xE82000)]

    # Overlapping conventional descriptors fail closed instead of creating
    # duplicate pages. Adjacent ones above remain legal.
    raw = make_map(
        Descriptor(EFI_CONVENTIONAL_MEMORY, 0xE00000, 4),
        Descriptor(EFI_CONVENTIONAL_MEMORY, 0xE02000, 4),
    )
    overlap = plan_usable(inventory(raw, 40, boot_data(len(raw))))
    assert overlap.flags == USABLE_OVERLAP and not overlap.ranges

    # The planner refuses truncated/partial inventories and output exhaustion.
    raw = make_map(
        Descriptor(EFI_CONVENTIONAL_MEMORY, 0x1000000, 8),
        Descriptor(EFI_LOADER_DATA, 0x1002000, 1),
    )
    partial = inventory(raw, 40, boot_data(len(raw)), range_capacity=1)
    assert plan_usable(partial).flags == USABLE_INPUT_INVALID
    cap_boot = boot_data(len(raw))
    cap_boot.update({"kernel_base": 0x1003000, "kernel_size": 0x1000})
    complete = inventory(raw, 40, cap_boot)
    assert plan_usable(complete, capacity=1).flags == USABLE_CAPACITY
    assert plan_usable(complete, capacity=0).flags == USABLE_INPUT_INVALID

    # Malformed reservation geometry is rejected before any candidate escapes.
    broken = inventory(make_map(Descriptor(EFI_CONVENTIONAL_MEMORY, 0x1100000, 8)),
                       40, boot_data(40))
    assert broken is not None
    broken.reservations[0] = type(broken.reservations[0])(1, U64_MAX - 3, 8)
    assert plan_usable(broken).flags == USABLE_OVERFLOW

    print(
        "Physical usable-range planner reference checks passed: page rounding, "
        "descriptor/boot reservations, splitting, removal, sorting, merging, "
        "overlap rejection, and fail-closed capacity handling."
    )
    print("Note: these checks model the planner policy; they do not execute NASM or allocate pages.")


if __name__ == "__main__":
    main()
