#!/usr/bin/env python3
"""Reference tests for generation-bound, verified physical page access."""
from dataclasses import dataclass, field
from pathlib import Path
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
    virtual_address_bits: int = 48
    mappings: list[Mapping] = field(default_factory=list)
    last_error: int = ERR_NONE


def canonical(addr: int, virtual_bits: int = 48) -> bool:
    if addr < 0 or addr > U64_MAX or virtual_bits not in (48, 57):
        return False
    low_limit = 1 << (virtual_bits - 1)
    high_start = (1 << 64) - low_limit
    return addr < low_limit or addr >= high_start


def valid_virtual_range(base: int, end: int, virtual_bits: int = 48) -> bool:
    sign_bit = virtual_bits - 1
    return (base < end and canonical(base, virtual_bits)
            and canonical(end - 1, virtual_bits)
            and ((base >> sign_bit) & 1) == (((end - 1) >> sign_bit) & 1))


def init_access(allocator: Allocator, capacity: int = MAX_MAPPINGS,
                virtual_address_bits: int = 48) -> AccessRegistry | None:
    if (not _consistent(allocator) or not (1 <= capacity <= MAX_MAPPINGS)
            or virtual_address_bits not in (48, 57)):
        return None
    return AccessRegistry(True, capacity, allocator.generation, virtual_address_bits)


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


def free_contains(allocator: Allocator, base: int, pages: int) -> bool:
    """Return true only for a complete coalesced free extent with no owner."""
    if (not _consistent(allocator) or base < 0 or base % PAGE_SIZE
            or pages <= 0 or pages > (U64_MAX >> 12)):
        return False
    end = base + pages * PAGE_SIZE
    if end > U64_MAX:
        return False
    containing = [
        (free_base, free_pages)
        for free_base, free_pages in allocator.free
        if base < free_base + free_pages * PAGE_SIZE and free_base < end
    ]
    if len(containing) != 1:
        return False
    free_base, free_pages = containing[0]
    if base < free_base or end > free_base + free_pages * PAGE_SIZE:
        return False
    return not any(
        base < owner.base + owner.pages * PAGE_SIZE and owner.base < end
        for owner in allocator.owners
    )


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
    if not valid_virtual_range(virtual_base, virtual_end, registry.virtual_address_bits):
        return fail(ERR_INPUT)
    owner_error = _owner_check(allocator, physical_base, pages, owner_id)
    if owner_error:
        return fail(owner_error)

    # A claim or release changes the allocator generation. Drop every old
    # mapping before accepting entries for the new ownership epoch.
    if registry.allocator_generation != allocator.generation:
        registry.mappings.clear()
        registry.allocator_generation = allocator.generation
    exact_existing = False
    exact_count = 0
    for mapping in registry.mappings:
        map_size = mapping.pages * PAGE_SIZE
        map_vend = mapping.virtual_base + map_size
        map_pend = mapping.physical_base + map_size
        if (mapping.pages <= 0 or mapping.flags != REQUIRED_MAPPING_FLAGS
                or mapping.owner_id <= 0
                or not valid_virtual_range(mapping.virtual_base, map_vend, registry.virtual_address_bits)
                or map_vend > U64_MAX or map_pend > U64_MAX):
            return fail(ERR_LEDGER)
        exact = (mapping.virtual_base == virtual_base
                 and mapping.physical_base == physical_base
                 and mapping.pages == pages and mapping.owner_id == owner_id)
        if exact:
            exact_existing = True
            exact_count += 1
            if exact_count > 1:
                return fail(ERR_LEDGER)
        virtual_overlap = virtual_base < map_vend and mapping.virtual_base < virtual_end
        physical_overlap = physical_base < map_pend and mapping.physical_base < physical_end
        if (virtual_overlap or physical_overlap) and not exact:
            return fail(ERR_INPUT)

    if exact_existing:
        registry.last_error = ERR_NONE
        return True
    if len(registry.mappings) >= registry.capacity:
        return fail(ERR_CAPACITY)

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
                or not valid_virtual_range(mapping.virtual_base, map_virtual_end, registry.virtual_address_bits)
                or (index and mapping.virtual_base < previous_virtual_end)):
            return fail(ERR_LEDGER)
        previous_virtual_end = map_virtual_end
        physical_overlap = (physical_base < map_physical_end
                            and mapping.physical_base < physical_end)
        if physical_overlap:
            # A mapping intersecting the request must contain all of it. A
            # partial physical overlap is an ambiguous second alias.
            if not (physical_base >= mapping.physical_base
                    and physical_end <= map_physical_end):
                return fail(ERR_LEDGER)
            if mapping.owner_id != owner_id:
                return fail(ERR_OWNER_MISMATCH)
            resolved = mapping.virtual_base + (physical_base - mapping.physical_base)
            resolved_end = resolved + size
            if (resolved_end > U64_MAX
                    or not valid_virtual_range(resolved, resolved_end, registry.virtual_address_bits)):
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



def test_assembly_registry_stack_frame() -> None:
    """Keep registry locals disjoint from the physical-end qword."""
    root = Path(__file__).resolve().parent.parent
    source = (root / "kernel/mm/page_access.asm").read_text(encoding="utf-8")
    routine = source.split("page_access_register_verified:", 1)[1].split(
        "; Zero allocator-owned", 1
    )[0]
    assert "sub rsp, 104" in routine
    assert "add rsp, 104" in routine
    assert "mov [rsp + 64], rax             ; existing physical end" in routine
    assert "mov dword [rsp + 80], 0         ; exact existing row found" in routine
    assert "[rsp + 68]" not in routine


def main() -> None:
    test_assembly_registry_stack_frame()
    plan = Plan(True, [(0x300000, 16 * PAGE_SIZE)], 16 * PAGE_SIZE, 16)
    allocator = init_allocator(plan)
    assert allocator is not None
    # A release callback can classify only a wholly free, coalesced range as
    # ALREADY. Owned, partially free, malformed and out-of-range requests fail.
    assert free_contains(allocator, 0x300000, 2)
    assert claim(allocator, 0x300000, 8, 77)
    assert not free_contains(allocator, 0x300000, 1)
    assert not free_contains(allocator, 0x307000, 2)
    assert release(allocator, 0x300000, 8, 77)
    assert free_contains(allocator, 0x300000, 8)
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

    # Re-registering an exact verified extent is idempotent, while a second
    # virtual alias of the same physical extent is rejected at registration.
    assert register_verified(registry, allocator, 0xFFFF800000000000,
                             0x300000, 8, 77)
    assert len(registry.mappings) == 1
    full_registry = init_access(allocator, capacity=1)
    assert full_registry is not None
    assert register_verified(full_registry, allocator, 0xFFFF800000000000,
                             0x300000, 8, 77)
    assert register_verified(full_registry, allocator, 0xFFFF800000000000,
                             0x300000, 8, 77)  # exact retry succeeds at capacity
    assert len(full_registry.mappings) == 1
    assert not register_verified(registry, allocator, 0xFFFF800000100000,
                                 0x300000, 8, 77)
    assert registry.last_error == ERR_INPUT
    before = bytes(memory[0x304000])
    assert zero_owned(registry, allocator, 0x304000, 1, 77, memory) == 0xFFFF800000004000
    assert memory[0x304000] == bytearray(PAGE_SIZE)
    assert bytes(memory[0x304000]) != before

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

    # Corrupted duplicate rows cannot masquerade as idempotent registration.
    duplicate_registry = init_access(allocator, capacity=4)
    assert duplicate_registry is not None
    duplicate = Mapping(0xFFFF800000000000, 0x300000, 8, 77)
    duplicate_registry.mappings = [duplicate, duplicate]
    assert not register_verified(duplicate_registry, allocator,
                                 duplicate.virtual_base, duplicate.physical_base,
                                 duplicate.pages, duplicate.owner_id)
    assert duplicate_registry.last_error == ERR_LEDGER
    assert zero_owned(duplicate_registry, allocator, 0x300000, 1, 77, memory) is None
    assert duplicate_registry.last_error == ERR_LEDGER

    # A partial second physical alias invalidates the target zeroing request.
    partial_alias_registry = init_access(allocator, capacity=4)
    assert partial_alias_registry is not None
    assert register_verified(partial_alias_registry, allocator,
                             0xFFFF800000000000, 0x300000, 8, 77)
    partial_alias_registry.mappings.append(
        Mapping(0xFFFF900000000000, 0x302000, 1, 77))
    assert zero_owned(partial_alias_registry, allocator,
                      0x302000, 2, 77, memory) is None
    assert partial_alias_registry.last_error == ERR_LEDGER

    # Five-level canonicality is explicit and uses bit 56, not bit 47.
    allocator57 = init_allocator(plan)
    assert allocator57 is not None
    assert claim(allocator57, 0x300000, 2, 90)
    registry57 = init_access(allocator57, capacity=4, virtual_address_bits=57)
    assert registry57 is not None
    assert register_verified(registry57, allocator57, 0xFF00000000000000,
                             0x300000, 2, 90)
    memory57 = {0x300000 + i * PAGE_SIZE: bytearray(b"Y" * PAGE_SIZE)
                for i in range(2)}
    assert zero_owned(registry57, allocator57, 0x300000, 2, 90, memory57) == 0xFF00000000000000
    assert memory57[0x300000] == bytearray(PAGE_SIZE)
    assert memory57[0x301000] == bytearray(PAGE_SIZE)
    assert init_access(allocator57, virtual_address_bits=56) is None
    assert not register_verified(registry57, allocator57, 0x0100000000000000,
                                 0x300000, 1, 90)

    print("Page access: verified mapping registry, 48/57-bit canonicality, owner checks, zero-before-use preflight, epoch invalidation, and fail-closed errors passed.")


if __name__ == "__main__":
    main()
