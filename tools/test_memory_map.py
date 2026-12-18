#!/usr/bin/env python3
"""Reference tests for UEFI ACPI-table memory-map range validation.

These tests model the NASM helper; they do not execute the assembly routine.
"""

from dataclasses import dataclass
import struct

EFI_ACPI_RECLAIM_MEMORY = 9
EFI_ACPI_MEMORY_NVS = 10
EFI_MEMORY_DESCRIPTOR_MIN = 40
EFI_MEMORY_DESCRIPTOR_MAX = 4096
EFI_MEMORY_MAP_MAX_BYTES = 0x00100000
EFI_MAX_PAGE_COUNT = 0x000FFFFFFFFFFFFF
PAGE_SIZE = 4096


@dataclass(frozen=True)
class Descriptor:
    kind: int
    physical_start: int
    pages: int
    stride_tail: bytes = b""

    def encode(self, descriptor_size: int = EFI_MEMORY_DESCRIPTOR_MIN) -> bytes:
        if descriptor_size < EFI_MEMORY_DESCRIPTOR_MIN:
            raise ValueError("descriptor size is smaller than EFI base structure")
        base = struct.pack(
            "<I4xQQQQ",
            self.kind,
            self.physical_start,
            0,
            self.pages,
            0,
        )
        tail_size = descriptor_size - len(base)
        tail = (self.stride_tail + bytes(tail_size))[:tail_size]
        return base + tail


def range_is_acpi_memory(
    memory_map: bytes | None,
    descriptor_size: int,
    address: int,
    length: int,
) -> bool:
    if memory_map is None or not memory_map:
        return False
    if len(memory_map) > EFI_MEMORY_MAP_MAX_BYTES:
        return False
    if descriptor_size < EFI_MEMORY_DESCRIPTOR_MIN or descriptor_size > EFI_MEMORY_DESCRIPTOR_MAX:
        return False
    if descriptor_size % 8:
        return False
    if len(memory_map) % descriptor_size:
        return False
    if address <= 0 or length <= 0:
        return False
    limit = (1 << 64) - 1
    if address > limit - length:
        return False
    target_end = address + length

    for offset in range(0, len(memory_map), descriptor_size):
        kind, physical_start, _virtual_start, pages, _attributes = struct.unpack_from(
            "<I4xQQQQ", memory_map, offset
        )
        if kind not in (EFI_ACPI_RECLAIM_MEMORY, EFI_ACPI_MEMORY_NVS):
            continue
        if pages == 0 or pages > EFI_MAX_PAGE_COUNT:
            continue
        if physical_start % PAGE_SIZE:
            continue
        descriptor_end = physical_start + pages * PAGE_SIZE
        if descriptor_end > limit:
            continue
        if address >= physical_start and target_end <= descriptor_end:
            return True
    return False


def make_map(*descriptors: Descriptor, descriptor_size: int = 40) -> bytes:
    return b"".join(item.encode(descriptor_size) for item in descriptors)


def main() -> None:
    acpi = make_map(Descriptor(EFI_ACPI_RECLAIM_MEMORY, 0x100000, 4))
    nvs = make_map(Descriptor(EFI_ACPI_MEMORY_NVS, 0x200000, 2))
    ordinary = make_map(Descriptor(7, 0x300000, 4))

    assert range_is_acpi_memory(acpi, 40, 0x100000, 36)
    assert range_is_acpi_memory(acpi, 40, 0x103FF0, 16)
    assert range_is_acpi_memory(nvs, 40, 0x200800, 0x1000)
    assert not range_is_acpi_memory(ordinary, 40, 0x300000, 36)
    assert not range_is_acpi_memory(acpi, 40, 0x0FFFFF, 2)
    assert not range_is_acpi_memory(acpi, 40, 0x103FF0, 32)

    # A request must fit inside one allowed descriptor, even where adjacent
    # descriptors are individually valid and physically contiguous.
    adjacent = make_map(
        Descriptor(EFI_ACPI_RECLAIM_MEMORY, 0x400000, 1),
        Descriptor(EFI_ACPI_MEMORY_NVS, 0x401000, 1),
    )
    assert not range_is_acpi_memory(adjacent, 40, 0x400FF0, 32)
    assert range_is_acpi_memory(adjacent, 40, 0x401000, 16)

    # Strides larger than the base descriptor are supported and preserved.
    extended_stride = make_map(
        Descriptor(EFI_ACPI_RECLAIM_MEMORY, 0x500000, 2, b"future"),
        descriptor_size=64,
    )
    assert range_is_acpi_memory(extended_stride, 64, 0x500100, 0x100)

    malformed = make_map(Descriptor(EFI_ACPI_RECLAIM_MEMORY, 0x600000, 1))
    assert not range_is_acpi_memory(malformed + b"x", 40, 0x600000, 1)
    assert not range_is_acpi_memory(malformed, 39, 0x600000, 1)
    assert not range_is_acpi_memory(malformed, 41, 0x600000, 1)
    assert not range_is_acpi_memory(malformed, 4097, 0x600000, 1)
    assert not range_is_acpi_memory(bytes(0x00100001), 40, 0x600000, 1)
    assert not range_is_acpi_memory(None, 40, 0x600000, 1)
    assert not range_is_acpi_memory(malformed, 40, 0, 1)
    assert not range_is_acpi_memory(malformed, 40, 0x600000, 0)
    assert not range_is_acpi_memory(malformed, 40, 0xFFFFFFFFFFFFFFF0, 0x20)

    bad_pages = make_map(Descriptor(EFI_ACPI_RECLAIM_MEMORY, 0x700000, 0))
    assert not range_is_acpi_memory(bad_pages, 40, 0x700000, 1)
    misaligned = make_map(Descriptor(EFI_ACPI_RECLAIM_MEMORY, 0x700001, 1))
    assert not range_is_acpi_memory(misaligned, 40, 0x700001, 1)
    overflow_pages = make_map(Descriptor(EFI_ACPI_RECLAIM_MEMORY, 0x700000, 1 << 52))
    assert not range_is_acpi_memory(overflow_pages, 40, 0x700000, 1)
    overflow_end = make_map(Descriptor(EFI_ACPI_RECLAIM_MEMORY, 0xFFFFFFFFFFFFF000, 2))
    assert not range_is_acpi_memory(overflow_end, 40, 0xFFFFFFFFFFFFF000, 1)

    print(
        "UEFI memory-map reference checks passed: ACPI Reclaim/NVS membership, "
        "descriptor stride, single-descriptor containment, malformed maps, and overflow."
    )
    print("Note: these tests model the policy and do not execute the NASM helper.")


if __name__ == "__main__":
    main()
