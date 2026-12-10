#!/usr/bin/env python3
"""Reference tests for generation-bound, verified physical page access."""
from dataclasses import dataclass, field
from test_page_allocator import (
    PAGE_SIZE, U64_MAX, Plan, Allocator, _consistent, init_allocator, claim,
    release, ERR_NONE, ERR_INPUT, ERR_CAPACITY, ERR_OVERFLOW, ERR_NOT_OWNED,
    ERR_OWNER_MISMATCH, ERR_LEDGER,
)

ERR_NOT_MAPPED = 6
MAX_MAPPINGS = 256
VALID = 1
REQUIRED_MAPPING_FLAGS = 0x1F


@dataclass(frozen=True)
class Mapping:
    virtual_base: int
    physical_base: int
    pages: int
    owner_id: int
    flags: int = REQUIRED_MAPPING_FLAGS


@dataclass
class AccessRegistry:
    valid: bool
    capacity: int
    allocator_generation: int
    mappings: list[Mapping] = field(default_factory=list)
    last_error: int = ERR_NONE


def canonical(addr: int) -> bool:
    if addr < 0 or addr > U64_MAX:
        return False
    upper = addr >> 48
    return upper == (0xFFFF if ((addr >> 47) & 1) else 0)


def valid_virtual_range(base: int, end: int) -> bool:
    return (base < end and canonical(base) and canonical(end - 1)
            and ((base >> 47) & 1) == (((end - 1) >> 47) & 1))


def init_access(allocator: Allocator, capacity: int = MAX_MAPPINGS) -> AccessRegistry | None:
    if not _consistent(allocator) or not (1 <= capacity <= MAX_MAPPINGS):
        return None
    return AccessRegistry(True, capacity, allocator.generation)


def _owner_check(allocator: Allocator, base: int, pages: int,
                 owner_id: int) -> int:
    if not _consistent(allocator):
        return ERR_LEDGER
    end = base + pages * PAGE_SIZE
    matches = []
    for owner in allocator.owners:
        owner_end = owner.base + owner.pages * PAGE_SIZE
        if base < owner_end and owner.base < end:
            if base < owner.base or end > owner_end:
                return ERR_NOT_OWNED
            matches.append(owner)
    if len(matches) > 1:
        return ERR_LEDGER
    if not matches:
        return ERR_NOT_OWNED
    if matches[0].owner_id != owner_id:
        return ERR_OWNER_MISMATCH
    return ERR_NONE


def register_verified(registry: AccessRegistry, allocator: Allocator,
                      virtual_base: int, physical_base: int, pages: int,
                      owner_id: int, *, verified: bool = True) -> bool:
    def fail(code: int) -> bool:
        registry.last_error = code
        return False

    if not registry.valid or not _consistent(allocator):
        return fail(ERR_INPUT)
    if (not verified or virtual_base % PAGE_SIZE or physical_base % PAGE_SIZE
            or pages <= 0 or pages > (U64_MAX >> 12) or owner_id <= 0):
        return fail(ERR_INPUT)
    size = pages * PAGE_SIZE
    virtual_end = virtual_base + size
    physical_end = physical_base + size
    if virtual_end > U64_MAX or physical_end > U64_MAX:
        return fail(ERR_OVERFLOW)
    if not valid_virtual_range(virtual_base, virtual_end):
        return fail(ERR_INPUT)
    owner_error = _owner_check(allocator, physical_base, pages, owner_id)
    if owner_error:
        return fail(owner_error)

    # A claim or release changes the allocator generation. Drop every old
    # mapping before accepting entries for the new ownership epoch.
    if registry.allocator_generation != allocator.generation:
        registry.mappings.clear()
        registry.allocator_generation = allocator.generation
    if len(registry.mappings) >= registry.capacity:
        return fail(ERR_CAPACITY)

    for mapping in registry.mappings:
        map_size = mapping.pages * PAGE_SIZE
        map_vend = mapping.virtual_base + map_size
        map_pend = mapping.physical_base + map_size
        if (mapping.pages <= 0 or mapping.flags != REQUIRED_MAPPING_FLAGS
                or mapping.owner_id <= 0
                or not valid_virtual_range(mapping.virtual_base, map_vend)
                or map_pend > U64_MAX):
            return fail(ERR_LEDGER)
        if virtual_base < map_vend and mapping.virtual_base < virtual_end:
            return fail(ERR_INPUT)

    registry.mappings.append(Mapping(virtual_base, physical_base, pages, owner_id))
    registry.mappings.sort(key=lambda entry: entry.virtual_base)
    registry.last_error = ERR_NONE
    return True


def zero_owned(registry: AccessRegistry, allocator: Allocator,
               physical_base: int, pages: int, owner_id: int,
               physical_memory: dict[int, bytearray]) -> int | None:
    def fail(code: int) -> None:
        registry.last_error = code
        return None

    if not registry.valid or not _consistent(allocator):
        return fail(ERR_INPUT)
    if (physical_base % PAGE_SIZE or pages <= 0 or pages > (U64_MAX >> 12)
            or owner_id <= 0):
        return fail(ERR_INPUT)
    size = pages * PAGE_SIZE
    physical_end = physical_base + size
    if physical_end > U64_MAX:
        return fail(ERR_OVERFLOW)
    if registry.allocator_generation != allocator.generation:
        return fail(ERR_NOT_MAPPED)
    owner_error = _owner_check(allocator, physical_base, pages, owner_id)
    if owner_error:
        return fail(owner_error)

    matches: list[tuple[Mapping, int]] = []
    previous_virtual_end = 0
    for index, mapping in enumerate(registry.mappings):
        map_size = mapping.pages * PAGE_SIZE
        map_virtual_end = mapping.virtual_base + map_size
        map_physical_end = mapping.physical_base + map_size
        if (mapping.pages <= 0 or mapping.flags != REQUIRED_MAPPING_FLAGS
                or mapping.owner_id <= 0 or map_virtual_end > U64_MAX
                or map_physical_end > U64_MAX
                or not valid_virtual_range(mapping.virtual_base, map_virtual_end)
                or (index and mapping.virtual_base < previous_virtual_end)):
            return fail(ERR_LEDGER)
        previous_virtual_end = map_virtual_end
        if physical_base >= mapping.physical_base and physical_end <= map_physical_end:
            if mapping.owner_id != owner_id:
                return fail(ERR_OWNER_MISMATCH)
            resolved = mapping.virtual_base + (physical_base - mapping.physical_base)
            resolved_end = resolved + size
            if resolved_end > U64_MAX or not valid_virtual_range(resolved, resolved_end):
                return fail(ERR_NOT_MAPPED)
            matches.append((mapping, resolved))

    if len(matches) != 1:
        return fail(ERR_NOT_MAPPED if not matches else ERR_LEDGER)
    resolved = matches[0][1]

    # Preflight every backing page before changing any contents, so a partial
    # mapping cannot leave the first pages zeroed and the remainder untouched.
    pages_to_zero = []
    for page_offset in range(pages):
        page_address = physical_base + page_offset * PAGE_SIZE
        page = physical_memory.get(page_address)
        if page is None or len(page) != PAGE_SIZE:
            return fail(ERR_NOT_MAPPED)
        pages_to_zero.append(page)
    for page in pages_to_zero:
        page[:] = bytes(PAGE_SIZE)
    registry.last_error = ERR_NONE
    return resolved


def main() -> None:
    plan = Plan(True, [(0x300000, 16 * PAGE_SIZE)], 16 * PAGE_SIZE, 16)
    allocator = init_allocator(plan)
    assert allocator is not None
    assert claim(allocator, 0x300000, 8, 77)
    registry = init_access(allocator, capacity=4)
    assert registry is not None
    memory = {0x300000 + i * PAGE_SIZE: bytearray(b"X" * PAGE_SIZE)
              for i in range(8)}

    # No registered mapping means no physical access and no data mutation.
    original = bytes(memory[0x300000])
    assert zero_owned(registry, allocator, 0x300000, 1, 77, memory) is None
    assert registry.last_error == ERR_NOT_MAPPED
    assert bytes(memory[0x300000]) == original

    # A verified writable-WB window authorizes only its owner's contained pages.
    assert register_verified(registry, allocator, 0xFFFF800000000000,
                             0x300000, 8, 77)
    resolved = zero_owned(registry, allocator, 0x302000, 2, 77, memory)
    assert resolved == 0xFFFF800000002000
    assert memory[0x302000] == bytearray(PAGE_SIZE)
    assert memory[0x303000] == bytearray(PAGE_SIZE)
    assert memory[0x300000] == bytearray(b"X" * PAGE_SIZE)

    # Wrong owner and a request that crosses the registered mapping are rejected.
    assert zero_owned(registry, allocator, 0x302000, 1, 78, memory) is None
    assert registry.last_error == ERR_OWNER_MISMATCH
    assert zero_owned(registry, allocator, 0x307000, 2, 77, memory) is None
    assert registry.last_error == ERR_NOT_OWNED

    # A second virtual alias of the same physical pages is rejected as ambiguous
    # for zeroing, even though the registration itself is valid.
    assert register_verified(registry, allocator, 0xFFFF800000100000,
                             0x300000, 8, 77)
    before = bytes(memory[0x304000])
    assert zero_owned(registry, allocator, 0x304000, 1, 77, memory) is None
    assert registry.last_error == ERR_LEDGER
    assert bytes(memory[0x304000]) == before

    # Virtual overlap and unverified mapping claims are never registered.
    assert not register_verified(registry, allocator, 0xFFFF800000000000,
                                 0x300000, 1, 77)
    assert registry.last_error == ERR_INPUT
    assert not register_verified(registry, allocator, 0xFFFF800000200000,
                                 0x300000, 1, 77, verified=False)
    assert registry.last_error == ERR_INPUT

    # Successful allocator mutations increment the epoch and invalidate every
    # previously verified mapping before a stale pointer can be used.
    assert claim(allocator, 0x308000, 1, 88)
    before = bytes(memory[0x304000])
    assert zero_owned(registry, allocator, 0x304000, 1, 77, memory) is None
    assert registry.last_error == ERR_NOT_MAPPED
    assert bytes(memory[0x304000]) == before
    assert register_verified(registry, allocator, 0xFFFF800000300000,
                             0x300000, 8, 77)
    assert len(registry.mappings) == 1  # stale rows were discarded
    assert release(allocator, 0x308000, 1, 88)
    assert zero_owned(registry, allocator, 0x304000, 1, 77, memory) is None
    assert registry.last_error == ERR_NOT_MAPPED

    # Canonical-address and arithmetic checks reject malformed map windows.
    bad_registry = init_access(allocator)
    assert bad_registry is not None
    assert not register_verified(bad_registry, allocator, 0x0000800000000000,
                                 0x300000, 1, 77)
    assert bad_registry.last_error == ERR_INPUT
    assert not register_verified(bad_registry, allocator, 0xFFFF_FFFF_FFFF_F000,
                                 0x300000, 1, 77)
    assert bad_registry.last_error == ERR_OVERFLOW

    # A backing-memory gap is detected before any page is zeroed.
    gap_registry = init_access(allocator)
    assert gap_registry is not None
    assert register_verified(gap_registry, allocator, 0xFFFF900000000000,
                             0x300000, 8, 77)
    del memory[0x303000]
    before = bytes(memory[0x302000])
    assert zero_owned(gap_registry, allocator, 0x302000, 2, 77, memory) is None
    assert gap_registry.last_error == ERR_NOT_MAPPED
    assert bytes(memory[0x302000]) == before

    print("Page access: verified mapping registry, owner checks, zero-before-use preflight, epoch invalidation, and fail-closed errors passed.")


if __name__ == "__main__":
    main()
