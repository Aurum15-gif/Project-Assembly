#!/usr/bin/env python3
"""Reference and source-contract tests for BSP Local APIC MMIO ownership."""
from __future__ import annotations

from dataclasses import dataclass, replace
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / "kernel/bus/lapic_ownership.asm").read_text(encoding="utf-8")
BUILD = (ROOT / "build.sh").read_text(encoding="utf-8")
MAKEFILE = (ROOT / "Makefile").read_text(encoding="utf-8")
CHECK_SOURCE = (ROOT / "tools/check_source.py").read_text(encoding="utf-8")

U64_MAX = (1 << 64) - 1
PAGE = 0x1000
EFI_MEMORY_MAPPED_IO = 11
EFI_MEMORY_UC = 1 << 0
EFI_MEMORY_WC = 1 << 1
EFI_MEMORY_WT = 1 << 2
EFI_MEMORY_WB = 1 << 3
EFI_MEMORY_UCE = 1 << 4
EFI_MEMORY_WP = 1 << 8
CACHE_MASK = EFI_MEMORY_UC | EFI_MEMORY_WC | EFI_MEMORY_WT | EFI_MEMORY_WB | EFI_MEMORY_UCE | EFI_MEMORY_WP
MAP_VALID = 1
RANGE_VALID = 1 << 0
RANGE_CONVENTIONAL = 1 << 1
RANGE_RESERVED = 1 << 2
RANGE_UNUSABLE = 1 << 3
RANGE_MMIO = 1 << 4
RANGE_ACPI = 1 << 5
RANGE_PERSISTENT = 1 << 6
RANGE_UNACCEPTED = 1 << 7
RANGE_MAP_INELIGIBLE = 1 << 9
RES_VALID = 1
MAX_RANGES = 512
MAX_RESERVATIONS = 5


@dataclass(frozen=True)
class Region:
    kind: int
    base: int
    length: int
    flags: int = RANGE_VALID | RANGE_RESERVED | RANGE_MMIO | RANGE_MAP_INELIGIBLE
    attributes: int = EFI_MEMORY_UC


@dataclass(frozen=True)
class Reservation:
    kind: int
    base: int
    length: int
    flags: int = RES_VALID


@dataclass(frozen=True)
class Madt:
    flags: int = 1
    entry_count: int = 2
    processor_count: int = 1
    local_apic_address: int = 0xFEE00000
    reserved: int = 0
    pointer: int = 0x300000


@dataclass(frozen=True)
class MemoryInventory:
    flags: int = MAP_VALID
    info_pointer: int = 0x400000
    descriptor_count: int = 1
    valid_count: int = 1
    stored_count: int = 1
    rejected_count: int = 0
    truncated_count: int = 0
    reserved0: int = 0
    ranges_capacity: int = MAX_RANGES
    ranges_pointer: int = 0x100000
    ranges: tuple[Region, ...] = (Region(EFI_MEMORY_MAPPED_IO, 0xFEE00000, PAGE),)
    reservations_capacity: int = MAX_RESERVATIONS
    reservation_count: int = MAX_RESERVATIONS
    reservations_pointer: int = 0x200000
    reservations: tuple[Reservation, ...] = (
        Reservation(1, 0x800000, 0x1000),
        Reservation(2, 0x801000, 0x1000),
        Reservation(3, 0x802000, 0x1000),
        Reservation(4, 0xC0000000, 0x1000),
        Reservation(5, 0xFF000, 0x1000),
    )


def _interval(base: int, length: int, allow_zero: bool = False) -> tuple[int, int] | None:
    if not isinstance(base, int) or not isinstance(length, int):
        return None
    if base < (0 if allow_zero else 1) or base > U64_MAX or length <= 0 or length > U64_MAX:
        return None
    end = base + length
    if end > U64_MAX:
        return None
    return base, end


def validate_lapic_ownership(madt: Madt | None, memory: MemoryInventory | None) -> bool:
    """Model strict ownership of the single 4-KiB LAPIC register page."""
    if madt is None or memory is None:
        return False
    if madt.pointer <= 0 or madt.pointer % 8 or madt.pointer + 2856 > U64_MAX:
        return False
    if memory.info_pointer <= 0 or memory.info_pointer % 8 or memory.info_pointer + 104 > U64_MAX:
        return False
    madt_record = (madt.pointer, madt.pointer + 2856)
    memory_record = (memory.info_pointer, memory.info_pointer + 104)
    if madt_record[0] < memory_record[1] and memory_record[0] < madt_record[1]:
        return False
    if madt.flags & 1 == 0 or madt.flags & (1 << 3) or madt.flags & ~0xF or madt.reserved:
        return False
    if not 0 < madt.entry_count <= 4096 or not 0 < madt.processor_count <= 64:
        return False
    if madt.local_apic_address <= 0 or madt.local_apic_address % PAGE:
        return False
    target = _interval(madt.local_apic_address, PAGE)
    if target is None:
        return False
    target_start, target_end = target

    if memory.flags != MAP_VALID:
        return False
    if not 0 < memory.descriptor_count <= MAX_RANGES:
        return False
    if not (memory.descriptor_count == memory.valid_count == memory.stored_count == len(memory.ranges)):
        return False
    if memory.rejected_count or memory.truncated_count or memory.reserved0:
        return False
    if not memory.stored_count <= memory.ranges_capacity <= MAX_RANGES:
        return False
    if memory.ranges_pointer <= 0 or memory.ranges_pointer % 8:
        return False
    ranges_end = memory.ranges_pointer + memory.stored_count * 32
    if ranges_end > U64_MAX:
        return False

    if (memory.reservations_capacity != MAX_RESERVATIONS
            or memory.reservation_count != MAX_RESERVATIONS
            or len(memory.reservations) != MAX_RESERVATIONS):
        return False
    if memory.reservations_pointer <= 0 or memory.reservations_pointer % 8:
        return False
    reservations_end = memory.reservations_pointer + MAX_RESERVATIONS * 24
    if reservations_end > U64_MAX:
        return False

    if memory.ranges_pointer < reservations_end and memory.reservations_pointer < ranges_end:
        return False
    for array in ((memory.ranges_pointer, ranges_end),
                  (memory.reservations_pointer, reservations_end)):
        for record in (madt_record, memory_record):
            if array[0] < record[1] and record[0] < array[1]:
                return False

    owners = 0
    for region in memory.ranges:
        if region.flags & RANGE_VALID == 0 or region.flags & ~0x3FF:
            return False
        if not 0 <= region.kind <= 15:
            return False
        interval = _interval(region.base, region.length, allow_zero=True)
        if interval is None or region.base % PAGE or region.length % PAGE:
            return False
        start, end = interval
        if start >= target_end or end <= target_start:
            continue
        if region.kind != EFI_MEMORY_MAPPED_IO:
            return False
        if not (region.flags & RANGE_MMIO and region.flags & RANGE_RESERVED):
            return False
        if region.flags & RANGE_CONVENTIONAL or not region.flags & RANGE_MAP_INELIGIBLE:
            return False
        if region.flags & (RANGE_UNUSABLE | RANGE_ACPI | RANGE_PERSISTENT | RANGE_UNACCEPTED):
            return False
        if start > target_start or end < target_end:
            return False
        if region.attributes & CACHE_MASK != EFI_MEMORY_UC:
            return False
        owners += 1
        if owners > 1:
            return False
    if owners != 1:
        return False

    for index, reservation in enumerate(memory.reservations):
        if reservation.flags != RES_VALID or reservation.kind != index + 1:
            return False
        interval = _interval(reservation.base, reservation.length)
        if interval is None:
            return False
        if interval[0] < target_end and interval[1] > target_start:
            return False
    return True


class LapicOwnershipReferenceTests(unittest.TestCase):
    def test_one_uc_mmio_descriptor_owning_lapic_page_is_accepted(self) -> None:
        self.assertTrue(validate_lapic_ownership(Madt(), MemoryInventory()))

    def test_lapic_page_may_be_contained_in_larger_mmio_descriptor(self) -> None:
        memory = replace(MemoryInventory(), ranges=(Region(EFI_MEMORY_MAPPED_IO, 0xFEE00000, 0x2000),))
        self.assertTrue(validate_lapic_ownership(Madt(), memory))

    def test_split_adjacent_descriptors_are_not_combined(self) -> None:
        regions = (Region(EFI_MEMORY_MAPPED_IO, 0xFEE00000, 0x800),
                   Region(EFI_MEMORY_MAPPED_IO, 0xFEE00800, 0x800))
        memory = replace(MemoryInventory(), descriptor_count=2, valid_count=2, stored_count=2, ranges=regions)
        self.assertFalse(validate_lapic_ownership(Madt(), memory))

    def test_ram_alias_or_second_mmio_owner_is_rejected(self) -> None:
        ram = Region(7, 0xFEE00000, PAGE, RANGE_VALID | RANGE_CONVENTIONAL, EFI_MEMORY_WB)
        self.assertFalse(validate_lapic_ownership(Madt(), replace(MemoryInventory(), ranges=(ram,))))
        regions = (Region(EFI_MEMORY_MAPPED_IO, 0xFEE00000, PAGE),
                   Region(EFI_MEMORY_MAPPED_IO, 0xFEE00000, PAGE))
        memory = replace(MemoryInventory(), descriptor_count=2, valid_count=2, stored_count=2, ranges=regions)
        self.assertFalse(validate_lapic_ownership(Madt(), memory))

    def test_wrong_type_or_incomplete_mmio_coverage_is_rejected(self) -> None:
        self.assertFalse(validate_lapic_ownership(Madt(), replace(
            MemoryInventory(), ranges=(Region(0, 0xFEE00000, PAGE),))))
        self.assertFalse(validate_lapic_ownership(Madt(), replace(
            MemoryInventory(), ranges=(Region(EFI_MEMORY_MAPPED_IO, 0xFEE00000, PAGE // 2),))))

    def test_descriptor_must_have_unambiguous_uc_cacheability(self) -> None:
        for attribute in (0, EFI_MEMORY_UC | EFI_MEMORY_WB, EFI_MEMORY_UC | EFI_MEMORY_WC,
                          EFI_MEMORY_UC | EFI_MEMORY_WT, EFI_MEMORY_UC | EFI_MEMORY_UCE,
                          EFI_MEMORY_UC | EFI_MEMORY_WP):
            with self.subTest(attribute=attribute):
                region = Region(EFI_MEMORY_MAPPED_IO, 0xFEE00000, PAGE, attributes=attribute)
                self.assertFalse(validate_lapic_ownership(Madt(), replace(MemoryInventory(), ranges=(region,))))

    def test_madt_must_be_complete_and_have_valid_lapic_page(self) -> None:
        for mutation in ({"flags": 0}, {"flags": 1 | (1 << 3)}, {"flags": 1 << 9},
                         {"reserved": 1}, {"entry_count": 0}, {"processor_count": 0},
                         {"local_apic_address": 0}, {"local_apic_address": 0xFEE00001},
                         {"local_apic_address": U64_MAX - PAGE + 1}):
            with self.subTest(mutation=mutation):
                self.assertFalse(validate_lapic_ownership(replace(Madt(), **mutation), MemoryInventory()))

    def test_incomplete_or_malformed_memory_map_is_rejected(self) -> None:
        for mutation in ({"flags": MAP_VALID | 2}, {"descriptor_count": 2},
                         {"valid_count": 0}, {"stored_count": 0}, {"rejected_count": 1},
                         {"truncated_count": 1}, {"reserved0": 1}, {"ranges_capacity": 0},
                         {"ranges_pointer": 0}, {"ranges_pointer": 0x100004},
                         {"reservations_capacity": 4}, {"reservation_count": 4},
                         {"reservations_pointer": 0}):
            with self.subTest(mutation=mutation):
                self.assertFalse(validate_lapic_ownership(Madt(), replace(MemoryInventory(), **mutation)))

    def test_boot_reservation_overlap_is_rejected(self) -> None:
        reservations = list(MemoryInventory().reservations)
        reservations[3] = Reservation(4, 0xFEE00000, PAGE)
        self.assertFalse(validate_lapic_ownership(Madt(), replace(MemoryInventory(), reservations=tuple(reservations))))

    def test_control_records_and_inventory_arrays_must_be_disjoint(self) -> None:
        self.assertFalse(validate_lapic_ownership(Madt(), replace(MemoryInventory(), info_pointer=0x300000)))
        self.assertFalse(validate_lapic_ownership(Madt(), replace(MemoryInventory(), ranges_pointer=0x300000)))
        self.assertFalse(validate_lapic_ownership(Madt(), replace(MemoryInventory(), reservations_pointer=0x300000)))
        self.assertFalse(validate_lapic_ownership(Madt(), replace(MemoryInventory(), reservations_pointer=0x100000)))

    def test_missing_inputs_are_rejected(self) -> None:
        self.assertFalse(validate_lapic_ownership(None, MemoryInventory()))
        self.assertFalse(validate_lapic_ownership(Madt(), None))


class LapicOwnershipAssemblyContractTests(unittest.TestCase):
    def test_validator_is_assembled_and_linked_into_both_kernel_outputs(self) -> None:
        self.assertIn('"$ROOT/kernel/bus/lapic_ownership.asm"', BUILD)
        self.assertIn('"$BUILD/obj/kernel-lapic-ownership.o"', BUILD)
        self.assertEqual(BUILD.count('"$BUILD/obj/kernel-lapic-ownership.o"'), 3)

    def test_validator_checks_complete_madt_inventory_and_exclusive_uc_owner(self) -> None:
        for token in ("GLOBAL lapic_validate_resource_ownership", "MADT_FLAG_VALID",
                      "MADT_FLAG_TRUNCATED", "MADT_INFO.local_apic_address",
                      "MEMORY_MAP_FLAG_VALID", "MEMORY_MAP_INFO.stored_count",
                      "EFI_MEMORY_MAPPED_IO", "MEMORY_RANGE_FLAG_MMIO",
                      "MEMORY_RANGE_FLAG_MAP_INELIGIBLE", "EFI_MEMORY_UC",
                      "MEMORY_MAP_MAX_RESERVATIONS", "fixed_records_disjoint",
                      "range_reservation_disjoint", "inventory_storage_disjoint"):
            self.assertIn(token, SOURCE)

    def test_validator_is_metadata_only(self) -> None:
        code = "\n".join(line.split(";", 1)[0] for line in SOURCE.splitlines())
        for pattern in (r"\bin\s+", r"\bout\s+", r"\brdmsr\b", r"\bwrmsr\b",
                        r"\bmov\s+cr[0-4]\s*,", r"\binvlpg\b",
                        r"\bmov\s+\[[^]]+\]\s*,"):
            self.assertIsNone(re.search(pattern, code, re.IGNORECASE), pattern)

    def test_mapping_target_callback_requires_exact_lapi_page_and_uc_selector(self) -> None:
        self.assertIn("GLOBAL lapic_mapping_target_validate", SOURCE)
        body = SOURCE.split("lapic_mapping_target_validate:", 1)[1]
        for token in (
            "cmp esi, 0x4C415049",
            "PAGING_MAP_FLAG_WRITE | PAGING_MAP_FLAG_NX | PAGING_MAP_FLAG_PWT | PAGING_MAP_FLAG_PCD",
            "ADDRESS_SPACE_MAPPING_OWNER_CONTEXT.flags",
            "ADDRESS_SPACE_MAPPING_OWNER_CONTEXT.lapic_physical_base",
            "cmp rdi, rax",
        ):
            self.assertIn(token, body)
        self.assertIn('%include "include/address_space_build.inc"', SOURCE)
        self.assertIn('%include "include/paging.inc"', SOURCE)

    def test_reference_suite_is_in_make_check_and_source_audit(self) -> None:
        self.assertGreaterEqual(MAKEFILE.count("tools/test_lapic_resource_ownership.py"), 2)
        self.assertIn("lapic_validate_resource_ownership", CHECK_SOURCE)


if __name__ == "__main__":
    unittest.main(verbosity=2)
