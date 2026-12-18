#!/usr/bin/env python3
"""Reference tests for the read-only UEFI physical-memory inventory.

The tests model the policy implemented by memory_map_inventory; they do not
execute the NASM routine or establish that firmware mappings are usable.
"""

from dataclasses import dataclass
import struct

EFI_RESERVED_MEMORY_TYPE = 0
EFI_LOADER_CODE = 1
EFI_LOADER_DATA = 2
EFI_BOOT_SERVICES_CODE = 3
EFI_BOOT_SERVICES_DATA = 4
EFI_RUNTIME_SERVICES_CODE = 5
EFI_RUNTIME_SERVICES_DATA = 6
EFI_CONVENTIONAL_MEMORY = 7
EFI_UNUSABLE_MEMORY = 8
EFI_ACPI_RECLAIM_MEMORY = 9
EFI_ACPI_MEMORY_NVS = 10
EFI_MEMORY_MAPPED_IO = 11
EFI_MEMORY_MAPPED_IO_PORT_SPACE = 12
EFI_PAL_CODE = 13
EFI_PERSISTENT_MEMORY = 14
EFI_UNACCEPTED_MEMORY = 15

EFI_MEMORY_UC = 1 << 0
EFI_MEMORY_WC = 1 << 1
EFI_MEMORY_WT = 1 << 2
EFI_MEMORY_WB = 1 << 3
EFI_MEMORY_UCE = 1 << 4
EFI_MEMORY_WP = 1 << 8
EFI_MEMORY_RP = 1 << 9
EFI_MEMORY_XP = 1 << 10
EFI_MEMORY_NV = 1 << 11
EFI_MEMORY_MORE_RELIABLE = 1 << 12
EFI_MEMORY_RO = 1 << 13
EFI_MEMORY_SP = 1 << 14
EFI_MEMORY_CPU_CRYPTO = 1 << 15
EFI_MEMORY_HOT_PLUGGABLE = 1 << 16
EFI_MEMORY_ISA_VALID = 1 << 62
EFI_MEMORY_RUNTIME = 1 << 63
EFI_MEMORY_CACHE_MASK = (EFI_MEMORY_UC | EFI_MEMORY_WC | EFI_MEMORY_WT | EFI_MEMORY_WB | EFI_MEMORY_UCE)
EFI_MEMORY_MAP_UNSUPPORTED = (EFI_MEMORY_RP | EFI_MEMORY_WP | EFI_MEMORY_RO | EFI_MEMORY_NV | EFI_MEMORY_SP | EFI_MEMORY_CPU_CRYPTO | EFI_MEMORY_HOT_PLUGGABLE | EFI_MEMORY_ISA_VALID)

PAGE_SIZE = 4096
DESCRIPTOR_MIN = 40
DESCRIPTOR_MAX = 4096
MAP_MAX_BYTES = 0x00100000
MAX_RANGES = 512
MAX_RESERVATIONS = 5
U64_MAX = (1 << 64) - 1
MAX_PAGE_COUNT = (1 << 52) - 1

MAP_VALID = 1 << 0
MAP_PARTIAL = 1 << 1
MAP_TRUNCATED = 1 << 2
MAP_ENTRY_REJECTED = 1 << 3
MAP_COUNTER_OVERFLOW = 1 << 4
MAP_RESERVATION_REJECTED = 1 << 5

RANGE_VALID = 1 << 0
RANGE_CONVENTIONAL = 1 << 1
RANGE_RESERVED = 1 << 2
RANGE_UNUSABLE = 1 << 3
RANGE_MMIO = 1 << 4
RANGE_ACPI = 1 << 5
RANGE_PERSISTENT = 1 << 6
RANGE_UNACCEPTED = 1 << 7
RANGE_RUNTIME = 1 << 8
RANGE_MAP_INELIGIBLE = 1 << 9

RES_KERNEL = 1
RES_BOOTINFO = 2
RES_MEMORY_MAP = 3
RES_FRAMEBUFFER = 4
RES_AP_TRAMPOLINE = 5


@dataclass(frozen=True)
class Descriptor:
    kind: int
    base: int
    pages: int
    attributes: int = EFI_MEMORY_WB
    tail: bytes = b""

    def encode(self, descriptor_size: int = DESCRIPTOR_MIN) -> bytes:
        if descriptor_size < DESCRIPTOR_MIN:
            raise ValueError("descriptor too small")
        fixed = struct.pack(
            "<I4xQQQQ", self.kind, self.base, 0, self.pages, self.attributes
        )
        tail_size = descriptor_size - len(fixed)
        return fixed + (self.tail + bytes(tail_size))[:tail_size]


@dataclass(frozen=True)
class Reservation:
    kind: int
    base: int
    length: int


@dataclass
class Inventory:
    flags: int = 0
    descriptor_count: int = 0
    valid_count: int = 0
    rejected_count: int = 0
    stored_count: int = 0
    truncated_count: int = 0
    conventional_count: int = 0
    reserved_count: int = 0
    conventional_bytes: int = 0
    reserved_bytes: int = 0
    unusable_bytes: int = 0
    mmio_bytes: int = 0
    highest_physical_end: int = 0
    ranges: list[dict[str, int]] | None = None
    reservations: list[Reservation] | None = None


def _saturating_add(inv: Inventory, field: str, amount: int) -> None:
    current = getattr(inv, field)
    total = current + amount
    if total > U64_MAX:
        setattr(inv, field, U64_MAX)
        inv.flags |= MAP_PARTIAL | MAP_COUNTER_OVERFLOW
    else:
        setattr(inv, field, total)


def build_reservations(boot: dict[str, int], capacity: int = MAX_RESERVATIONS) -> tuple[list[Reservation], int]:
    """Build explicit overlays for all boot-owned memory, including the SIPI page."""
    items = (
        (RES_KERNEL, boot.get("kernel_base", 0), boot.get("kernel_size", 0)),
        (RES_BOOTINFO, boot.get("bootinfo_base", 0), boot.get("bootinfo_size", 176)),
        (RES_MEMORY_MAP, boot.get("map_base", 0), boot.get("map_capacity", MAP_MAX_BYTES)),
        (RES_FRAMEBUFFER, boot.get("framebuffer_base", 0), boot.get("framebuffer_size", 0)),
        (RES_AP_TRAMPOLINE, boot.get("ap_trampoline_base", 0), boot.get("ap_trampoline_size", 0)),
    )
    result: list[Reservation] = []
    flags = 0
    for kind, base, length in items:
        if base <= 0 or length <= 0 or base > U64_MAX - length:
            flags |= MAP_PARTIAL | MAP_RESERVATION_REJECTED
            continue
        if len(result) >= capacity:
            flags |= MAP_PARTIAL | MAP_TRUNCATED
            continue
        result.append(Reservation(kind, base, length))
    return result, flags


def inventory(
    memory_map: bytes | None,
    descriptor_size: int,
    boot: dict[str, int],
    range_capacity: int = MAX_RANGES,
    reservation_capacity: int = MAX_RESERVATIONS,
    map_address: int = 0x1000,
    descriptor_version: int = 1,
) -> Inventory | None:
    """Return None for structurally invalid maps, otherwise a bounded snapshot."""
    if memory_map is None or not memory_map or len(memory_map) > MAP_MAX_BYTES:
        return None
    if descriptor_version < 1:
        return None
    if map_address <= 0 or map_address % 8 or map_address > U64_MAX - len(memory_map):
        return None
    if not DESCRIPTOR_MIN <= descriptor_size <= DESCRIPTOR_MAX or descriptor_size % 8:
        return None
    if len(memory_map) % descriptor_size or range_capacity < 1 or range_capacity > MAX_RANGES:
        return None
    if reservation_capacity < 1 or reservation_capacity > MAX_RESERVATIONS:
        return None

    inv = Inventory(flags=MAP_VALID, ranges=[], reservations=[])
    for offset in range(0, len(memory_map), descriptor_size):
        inv.descriptor_count += 1
        kind, base, _virtual, pages, attributes = struct.unpack_from(
            "<I4xQQQQ", memory_map, offset
        )
        if pages <= 0 or pages > MAX_PAGE_COUNT or base % PAGE_SIZE:
            inv.rejected_count += 1
            inv.flags |= MAP_PARTIAL | MAP_ENTRY_REJECTED
            continue
        length = pages * PAGE_SIZE
        end = base + length
        if end > U64_MAX:
            inv.rejected_count += 1
            inv.flags |= MAP_PARTIAL | MAP_ENTRY_REJECTED
            continue

        flags = RANGE_VALID
        if kind == EFI_CONVENTIONAL_MEMORY:
            flags |= RANGE_CONVENTIONAL
        else:
            flags |= RANGE_RESERVED
            if kind == EFI_UNUSABLE_MEMORY:
                flags |= RANGE_UNUSABLE
            if kind in (EFI_MEMORY_MAPPED_IO, EFI_MEMORY_MAPPED_IO_PORT_SPACE):
                flags |= RANGE_MMIO
            if kind in (EFI_ACPI_RECLAIM_MEMORY, EFI_ACPI_MEMORY_NVS):
                flags |= RANGE_ACPI
            if kind == EFI_PERSISTENT_MEMORY:
                flags |= RANGE_PERSISTENT
            if kind == EFI_UNACCEPTED_MEMORY:
                flags |= RANGE_UNACCEPTED
        if attributes & EFI_MEMORY_RUNTIME:
            flags |= RANGE_RUNTIME
        # UEFI cacheability attributes are capability bits and may be ORed.
        if not (attributes & EFI_MEMORY_WB) or attributes & EFI_MEMORY_MAP_UNSUPPORTED:
            flags |= RANGE_MAP_INELIGIBLE

        inv.valid_count += 1
        if len(inv.ranges) < range_capacity:
            inv.ranges.append(
                {"type": kind, "flags": flags, "base": base,
                 "length": length, "attributes": attributes}
            )
            inv.stored_count += 1
        else:
            inv.truncated_count += 1
            inv.flags |= MAP_PARTIAL | MAP_TRUNCATED

        inv.highest_physical_end = max(inv.highest_physical_end, end)
        if kind == EFI_CONVENTIONAL_MEMORY:
            inv.conventional_count += 1
            _saturating_add(inv, "conventional_bytes", length)
        else:
            inv.reserved_count += 1
            _saturating_add(inv, "reserved_bytes", length)
            if kind == EFI_UNUSABLE_MEMORY:
                _saturating_add(inv, "unusable_bytes", length)
            if kind in (EFI_MEMORY_MAPPED_IO, EFI_MEMORY_MAPPED_IO_PORT_SPACE):
                _saturating_add(inv, "mmio_bytes", length)

    inv.reservations, reservation_flags = build_reservations(boot, reservation_capacity)
    inv.flags |= reservation_flags
    return inv


def make_map(*descriptors: Descriptor, descriptor_size: int = DESCRIPTOR_MIN) -> bytes:
    return b"".join(item.encode(descriptor_size) for item in descriptors)


def boot_data(map_size: int = DESCRIPTOR_MIN) -> dict[str, int]:
    return {
        "kernel_base": 0x100000,
        "kernel_size": 0x80000,
        "bootinfo_base": 0x180000,
        "bootinfo_size": 176,
        "map_base": 0x200000,
        "map_size": map_size,
        "framebuffer_base": 0xE0000000,
        "framebuffer_size": 0x400000,
        "ap_trampoline_base": 0xFF000,
        "ap_trampoline_size": 4096,
    }


def main() -> None:
    mixed = make_map(
        Descriptor(EFI_CONVENTIONAL_MEMORY, 0x100000, 16),
        Descriptor(EFI_LOADER_DATA, 0x110000, 4, EFI_MEMORY_UC | EFI_MEMORY_WC | EFI_MEMORY_WT | EFI_MEMORY_WB),
        Descriptor(EFI_ACPI_RECLAIM_MEMORY, 0x120000, 2),
        Descriptor(EFI_ACPI_MEMORY_NVS, 0x122000, 1),
        Descriptor(EFI_MEMORY_MAPPED_IO, 0xF0000000, 8),
        Descriptor(EFI_UNUSABLE_MEMORY, 0xF0008000, 1),
        Descriptor(EFI_PERSISTENT_MEMORY, 0xF0009000, 1),
        Descriptor(EFI_UNACCEPTED_MEMORY, 0xF000A000, 1),
        Descriptor(0x7FFFFFFF, 0xF000B000, 1, 1 << 63),
    )
    inv = inventory(mixed, 40, boot_data(len(mixed)))
    assert inv is not None
    assert inv.flags & MAP_VALID
    assert inv.descriptor_count == inv.valid_count == inv.stored_count == 9
    assert inv.conventional_count == 1 and inv.conventional_bytes == 16 * PAGE_SIZE
    assert inv.reserved_count == 8
    assert inv.reserved_bytes == (4 + 2 + 1 + 8 + 1 + 1 + 1 + 1) * PAGE_SIZE
    assert inv.unusable_bytes == PAGE_SIZE
    assert inv.mmio_bytes == 8 * PAGE_SIZE
    assert inv.highest_physical_end == 0xF000C000
    # PhysicalStart must survive the cache-attribute eligibility calculation.
    assert [item["base"] for item in inv.ranges] == [
        0x100000, 0x110000, 0x120000, 0x122000, 0xF0000000,
        0xF0008000, 0xF0009000, 0xF000A000, 0xF000B000,
    ]
    assert inv.ranges[1]["flags"] & RANGE_RESERVED
    assert not (inv.ranges[1]["flags"] & RANGE_MAP_INELIGIBLE)
    assert inv.ranges[2]["flags"] & RANGE_ACPI
    assert inv.ranges[4]["flags"] & RANGE_MMIO
    assert inv.ranges[5]["flags"] & RANGE_UNUSABLE
    assert inv.ranges[6]["flags"] & RANGE_PERSISTENT
    assert inv.ranges[7]["flags"] & RANGE_UNACCEPTED
    assert inv.ranges[8]["flags"] & RANGE_RUNTIME

    # A descriptor with no WB capability remains ineligible for allocator/map use.
    no_wb_map = make_map(
        Descriptor(EFI_CONVENTIONAL_MEMORY, 0x130000, 1, EFI_MEMORY_UC | EFI_MEMORY_WT)
    )
    no_wb = inventory(no_wb_map, 40, boot_data(len(no_wb_map)))
    assert no_wb is not None
    assert no_wb.ranges[0]["flags"] & RANGE_MAP_INELIGIBLE

    assert inv.reservations == [
        Reservation(RES_KERNEL, 0x100000, 0x80000),
        Reservation(RES_BOOTINFO, 0x180000, 176),
        Reservation(RES_MEMORY_MAP, 0x200000, MAP_MAX_BYTES),
        Reservation(RES_FRAMEBUFFER, 0xE0000000, 0x400000),
        Reservation(RES_AP_TRAMPOLINE, 0xFF000, 4096),
    ]

    # Extended descriptor strides preserve the raw 40-byte base fields.
    extended = make_map(
        Descriptor(EFI_CONVENTIONAL_MEMORY, 0x300000, 3, tail=b"extended"),
        descriptor_size=64,
    )
    ext = inventory(extended, 64, boot_data(len(extended)))
    assert ext is not None and ext.stored_count == 1
    assert ext.ranges[0]["base"] == 0x300000

    # A descriptor may be valid but omitted from the bounded detail array.
    capped = make_map(
        Descriptor(EFI_CONVENTIONAL_MEMORY, 0x400000, 1),
        Descriptor(EFI_LOADER_DATA, 0x401000, 1),
        Descriptor(EFI_ACPI_RECLAIM_MEMORY, 0x402000, 1),
    )
    small = inventory(capped, 40, boot_data(len(capped)), range_capacity=1)
    assert small is not None
    assert small.valid_count == 3 and small.stored_count == 1
    assert small.truncated_count == 2
    assert small.flags & MAP_PARTIAL and small.flags & MAP_TRUNCATED
    assert small.conventional_bytes == PAGE_SIZE and small.reserved_bytes == 2 * PAGE_SIZE

    # Bad entries are rejected independently; valid neighbors remain inventoried.
    invalid_entries = make_map(
        Descriptor(EFI_CONVENTIONAL_MEMORY, 0x500000, 1),
        Descriptor(EFI_CONVENTIONAL_MEMORY, 0x501001, 1),
        Descriptor(EFI_CONVENTIONAL_MEMORY, 0x502000, 0),
        Descriptor(EFI_CONVENTIONAL_MEMORY, 0x503000, 1 << 52),
        Descriptor(EFI_CONVENTIONAL_MEMORY, 0xFFFFFFFFFFFFF000, 2),
    )
    bad = inventory(invalid_entries, 40, boot_data(len(invalid_entries)))
    assert bad is not None
    assert bad.descriptor_count == 5 and bad.valid_count == 1 and bad.rejected_count == 4
    assert bad.flags & MAP_ENTRY_REJECTED and bad.flags & MAP_PARTIAL

    # Aggregate byte counters saturate rather than wrapping.
    huge = make_map(
        Descriptor(EFI_CONVENTIONAL_MEMORY, 0, MAX_PAGE_COUNT),
        Descriptor(EFI_CONVENTIONAL_MEMORY, 0, MAX_PAGE_COUNT),
    )
    overflow = inventory(huge, 40, boot_data(len(huge)))
    assert overflow is not None
    assert overflow.conventional_bytes == U64_MAX
    assert overflow.flags & MAP_COUNTER_OVERFLOW and overflow.flags & MAP_PARTIAL

    # Malformed reservation values are omitted and reported without invalidating
    # the structurally valid UEFI map snapshot.
    reservation_boot = boot_data(DESCRIPTOR_MIN)
    reservation_boot["framebuffer_base"] = U64_MAX - 1
    reservation_boot["framebuffer_size"] = 8
    reservation_inv = inventory(make_map(Descriptor(EFI_CONVENTIONAL_MEMORY, 0x600000, 1)), 40, reservation_boot)
    assert reservation_inv is not None
    assert len(reservation_inv.reservations) == 4
    assert reservation_inv.flags & MAP_RESERVATION_REJECTED

    malformed = make_map(Descriptor(EFI_CONVENTIONAL_MEMORY, 0x700000, 1))
    assert inventory(None, 40, boot_data()) is None
    assert inventory(b"", 40, boot_data()) is None
    assert inventory(malformed + b"x", 40, boot_data()) is None
    assert inventory(malformed, 39, boot_data()) is None
    assert inventory(malformed, 41, boot_data()) is None
    assert inventory(malformed, 4097, boot_data()) is None
    assert inventory(bytes(MAP_MAX_BYTES + 1), 40, boot_data()) is None
    assert inventory(malformed, 40, boot_data(), range_capacity=0) is None
    assert inventory(malformed, 40, boot_data(), range_capacity=MAX_RANGES + 1) is None
    assert inventory(malformed, 40, boot_data(), reservation_capacity=0) is None
    assert inventory(malformed, 40, boot_data(), reservation_capacity=MAX_RESERVATIONS + 1) is None
    assert inventory(malformed, 40, boot_data(), map_address=0x1001) is None
    assert inventory(malformed, 40, boot_data(), map_address=U64_MAX - 4) is None
    assert inventory(malformed, 40, boot_data(), descriptor_version=0) is None

    print(
        "UEFI physical-memory inventory reference checks passed: typed ranges, "
        "reserved classification, runtime/cache attributes, bounded storage, "
        "explicit overlays, malformed entries, and overflow."
    )
    print("Note: these checks model policy; they do not execute NASM or allocate memory.")


if __name__ == "__main__":
    main()
