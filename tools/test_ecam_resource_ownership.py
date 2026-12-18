#!/usr/bin/env python3
"""Reference and source-contract tests for ECAM MMIO resource ownership."""
from __future__ import annotations

from dataclasses import dataclass, replace
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / "kernel/bus/pcie_ecam_ownership.asm").read_text(encoding="utf-8")
BUILD = (ROOT / "build.sh").read_text(encoding="utf-8")
MAKEFILE = (ROOT / "Makefile").read_text(encoding="utf-8")
CHECK_SOURCE = (ROOT / "tools/check_source.py").read_text(encoding="utf-8")

U64_MAX = (1 << 64) - 1
PAGE = 0x1000
EFI_CONVENTIONAL_MEMORY = 7
EFI_MEMORY_MAPPED_IO = 11
EFI_MEMORY_MAPPED_IO_PORT_SPACE = 12
EFI_MEMORY_UC = 1 << 0
EFI_MEMORY_WC = 1 << 1
EFI_MEMORY_WT = 1 << 2
EFI_MEMORY_WB = 1 << 3
EFI_MEMORY_UCE = 1 << 4
EFI_MEMORY_WP = 1 << 8
EFI_MEMORY_CACHEABILITY_MASK = EFI_MEMORY_UC | EFI_MEMORY_WC | EFI_MEMORY_WT | EFI_MEMORY_WB | EFI_MEMORY_UCE | EFI_MEMORY_WP

MCFG_VALID = 1 << 0
MCFG_PARTIAL = 1 << 1
MCFG_TRUNCATED = 1 << 2
MCFG_HAS_ALLOCATIONS = 1 << 3
MCFG_MALFORMED = 1 << 4
MCFG_COMPLETE_FLAGS = MCFG_VALID | MCFG_HAS_ALLOCATIONS

MAP_VALID = 1 << 0
RANGE_VALID = 1 << 0
RANGE_CONVENTIONAL = 1 << 1
RANGE_RESERVED = 1 << 2
RANGE_MMIO = 1 << 4
RANGE_UNUSABLE = 1 << 3
RANGE_ACPI = 1 << 5
RANGE_PERSISTENT = 1 << 6
RANGE_UNACCEPTED = 1 << 7
RANGE_MAP_INELIGIBLE = 1 << 9
RES_VALID = 1 << 0
RES_KERNEL = 1
RES_BOOTINFO = 2
RES_MEMORY_MAP = 3
RES_FRAMEBUFFER = 4
RES_AP_TRAMPOLINE = 5
MAX_RANGES = 512
MAX_RESERVATIONS = 5


@dataclass(frozen=True)
class Allocation:
    base: int = 0xE0000000
    start_bus: int = 0
    end_bus: int = 0
    reserved: int = 0

    @property
    def length(self) -> int:
        return (self.end_bus - self.start_bus + 1) << 20


@dataclass(frozen=True)
class Mcfg:
    flags: int = MCFG_COMPLETE_FLAGS
    allocations: tuple[Allocation, ...] = (Allocation(),)
    source_count: int = 1
    rejected_count: int = 0
    pointer: int = 0x300000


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
    ranges: tuple[Region, ...] = (Region(EFI_MEMORY_MAPPED_IO, 0xE0000000, 0x100000),)
    reservations_capacity: int = MAX_RESERVATIONS
    reservation_count: int = MAX_RESERVATIONS
    reservations_pointer: int = 0x200000
    reservations: tuple[Reservation, ...] = (
        Reservation(RES_KERNEL, 0x100000, 0x80000),
        Reservation(RES_BOOTINFO, 0x180000, 0x1000),
        Reservation(RES_MEMORY_MAP, 0x200000, 0x100000),
        Reservation(RES_FRAMEBUFFER, 0xC0000000, 0x400000),
        Reservation(RES_AP_TRAMPOLINE, 0xFF000, 0x1000),
    )


def _valid_u64_interval(base: int, length: int, *, allow_zero: bool = False) -> tuple[int, int] | None:
    if not ((0 <= base if allow_zero else 0 < base) and base <= U64_MAX and 0 < length <= U64_MAX):
        return None
    end = base + length
    if end > U64_MAX:
        return None
    return base, end


def validate_resource_ownership(mcfg: Mcfg | None, memory: MemoryInventory | None, index: int) -> bool:
    """Model the strict single-MMIO-descriptor ownership policy."""
    if mcfg is None or memory is None:
        return False
    if mcfg.flags != MCFG_COMPLETE_FLAGS or mcfg.rejected_count != 0:
        return False
    if mcfg.pointer <= 0 or mcfg.pointer % 8 or mcfg.pointer + 16 + 32 * 16 > U64_MAX:
        return False
    if memory.info_pointer <= 0 or memory.info_pointer % 8 or memory.info_pointer + 104 > U64_MAX:
        return False
    mcfg_info = (mcfg.pointer, mcfg.pointer + 16 + 32 * 16)
    memory_info = (memory.info_pointer, memory.info_pointer + 104)
    if mcfg_info[0] < memory_info[1] and memory_info[0] < mcfg_info[1]:
        return False
    if not 0 < len(mcfg.allocations) <= 32 or mcfg.source_count != len(mcfg.allocations):
        return False
    if not isinstance(index, int) or index < 0 or index >= len(mcfg.allocations):
        return False

    allocation = mcfg.allocations[index]
    if allocation.base <= 0 or allocation.base > U64_MAX or allocation.base % 0x100000:
        return False
    if not (0 <= allocation.start_bus <= allocation.end_bus <= 255) or allocation.reserved != 0:
        return False
    aperture = _valid_u64_interval(allocation.base, allocation.length)
    if aperture is None:
        return False
    aperture_start, aperture_end = aperture

    if memory.flags != MAP_VALID:
        return False
    if not (0 < memory.descriptor_count <= MAX_RANGES):
        return False
    if not (memory.descriptor_count == memory.valid_count == memory.stored_count == len(memory.ranges)):
        return False
    if memory.rejected_count != 0 or memory.truncated_count != 0 or memory.reserved0 != 0:
        return False
    if not (memory.stored_count <= memory.ranges_capacity <= MAX_RANGES):
        return False
    if memory.ranges_pointer <= 0 or memory.ranges_pointer % 8:
        return False
    if memory.ranges_pointer + memory.stored_count * 32 > U64_MAX:
        return False

    if (memory.reservations_capacity != MAX_RESERVATIONS
            or memory.reservation_count != MAX_RESERVATIONS
            or len(memory.reservations) != MAX_RESERVATIONS):
        return False
    if memory.reservations_pointer <= 0 or memory.reservations_pointer % 8:
        return False
    if memory.reservations_pointer + MAX_RESERVATIONS * 24 > U64_MAX:
        return False

    ranges_end = memory.ranges_pointer + memory.stored_count * 32
    reservations_end = memory.reservations_pointer + MAX_RESERVATIONS * 24
    if (memory.ranges_pointer < reservations_end
            and memory.reservations_pointer < ranges_end):
        return False
    for array in ((memory.ranges_pointer, ranges_end),
                  (memory.reservations_pointer, reservations_end)):
        for record in (mcfg_info, memory_info):
            if array[0] < record[1] and record[0] < array[1]:
                return False

    owners = 0
    for region in memory.ranges:
        if region.flags & RANGE_VALID == 0 or region.flags & ~0x3FF:
            return False
        if not 0 <= region.kind <= 15:
            return False
        interval = _valid_u64_interval(region.base, region.length, allow_zero=True)
        if interval is None or region.base % PAGE or region.length % PAGE:
            return False
        region_start, region_end = interval
        if region_start >= aperture_end or region_end <= aperture_start:
            continue

        # Every descriptor touching the aperture must be the one complete
        # EfiMemoryMappedIO owner; conventional/RAM aliases fail here too.
        if region.kind != EFI_MEMORY_MAPPED_IO:
            return False
        if not (region.flags & RANGE_MMIO and region.flags & RANGE_RESERVED):
            return False
        if region.flags & RANGE_CONVENTIONAL:
            return False
        if not (region.flags & RANGE_MAP_INELIGIBLE):
            return False
        if region.flags & (RANGE_UNUSABLE | RANGE_ACPI | RANGE_PERSISTENT | RANGE_UNACCEPTED):
            return False
        if region_start > aperture_start or region_end < aperture_end:
            return False
        if region.attributes & EFI_MEMORY_CACHEABILITY_MASK != EFI_MEMORY_UC:
            return False
        owners += 1
        if owners > 1:
            return False

    if owners != 1:
        return False

    if tuple(item.kind for item in memory.reservations) != (RES_KERNEL, RES_BOOTINFO, RES_MEMORY_MAP, RES_FRAMEBUFFER, RES_AP_TRAMPOLINE):
        return False
    for reservation in memory.reservations:
        if reservation.flags != RES_VALID:
            return False
        interval = _valid_u64_interval(reservation.base, reservation.length)
        if interval is None:
            return False
        reserve_start, reserve_end = interval
        if reserve_start < aperture_end and reserve_end > aperture_start:
            return False
    return True


class EcamResourceOwnershipReferenceTests(unittest.TestCase):
    def test_complete_mmio_owner_is_accepted(self) -> None:
        self.assertTrue(validate_resource_ownership(Mcfg(), MemoryInventory(), 0))

    def test_aperture_may_be_strictly_contained_by_one_mmio_descriptor(self) -> None:
        memory = MemoryInventory(ranges=(Region(EFI_MEMORY_MAPPED_IO, 0xE0000000, 0x400000),))
        self.assertTrue(validate_resource_ownership(Mcfg(), memory, 0))

    def test_exact_half_open_end_is_accepted(self) -> None:
        allocation = Allocation(base=0xE0400000, start_bus=4, end_bus=4)
        memory = MemoryInventory(ranges=(Region(EFI_MEMORY_MAPPED_IO, 0xE0400000, 0x100000),))
        self.assertTrue(validate_resource_ownership(Mcfg(allocations=(allocation,), source_count=1), memory, 0))

    def test_missing_owner_is_rejected(self) -> None:
        memory = replace(MemoryInventory(), ranges=())
        self.assertFalse(validate_resource_ownership(Mcfg(), memory, 0))

    def test_split_adjacent_mmio_descriptors_are_not_combined(self) -> None:
        regions = (
            Region(EFI_MEMORY_MAPPED_IO, 0xE0000000, 0x80000),
            Region(EFI_MEMORY_MAPPED_IO, 0xE0080000, 0x80000),
        )
        memory = replace(MemoryInventory(), descriptor_count=2, valid_count=2, stored_count=2, ranges=regions)
        self.assertFalse(validate_resource_ownership(Mcfg(), memory, 0))

    def test_partial_mmio_coverage_is_rejected(self) -> None:
        memory = MemoryInventory(ranges=(Region(EFI_MEMORY_MAPPED_IO, 0xE0000000, 0x80000),))
        self.assertFalse(validate_resource_ownership(Mcfg(), memory, 0))

    def test_unrelated_zero_based_memory_descriptor_is_valid(self) -> None:
        regions = (
            Region(0, 0, 0x100000, RANGE_VALID | RANGE_RESERVED, 0),
            Region(EFI_MEMORY_MAPPED_IO, 0xE0000000, 0x100000),
        )
        memory = replace(MemoryInventory(), descriptor_count=2, valid_count=2, stored_count=2, ranges=regions)
        self.assertTrue(validate_resource_ownership(Mcfg(), memory, 0))

    def test_conventional_ram_overlap_is_rejected(self) -> None:
        ram = Region(EFI_CONVENTIONAL_MEMORY, 0xE0000000, 0x100000,
                     RANGE_VALID | RANGE_CONVENTIONAL | RANGE_RESERVED, EFI_MEMORY_WB)
        memory = MemoryInventory(ranges=(ram,))
        self.assertFalse(validate_resource_ownership(Mcfg(), memory, 0))

    def test_additional_alias_descriptor_is_rejected(self) -> None:
        regions = (
            Region(EFI_MEMORY_MAPPED_IO, 0xE0000000, 0x100000),
            Region(EFI_CONVENTIONAL_MEMORY, 0xE0000000, 0x100000,
                   RANGE_VALID | RANGE_CONVENTIONAL, EFI_MEMORY_WB),
        )
        memory = replace(MemoryInventory(), descriptor_count=2, valid_count=2, stored_count=2, ranges=regions)
        self.assertFalse(validate_resource_ownership(Mcfg(), memory, 0))

    def test_overlapping_second_mmio_descriptor_is_rejected(self) -> None:
        regions = (
            Region(EFI_MEMORY_MAPPED_IO, 0xE0000000, 0x100000),
            Region(EFI_MEMORY_MAPPED_IO, 0xE0000000, 0x100000),
        )
        memory = replace(MemoryInventory(), descriptor_count=2, valid_count=2, stored_count=2, ranges=regions)
        self.assertFalse(validate_resource_ownership(Mcfg(), memory, 0))

    def test_mmio_port_space_is_not_ecam_memory(self) -> None:
        memory = MemoryInventory(ranges=(Region(EFI_MEMORY_MAPPED_IO_PORT_SPACE, 0xE0000000, 0x100000),))
        self.assertFalse(validate_resource_ownership(Mcfg(), memory, 0))

    def test_mmio_descriptor_page_alignment_is_revalidated(self) -> None:
        for region in (
            Region(EFI_MEMORY_MAPPED_IO, 0xE0000001, 0x100000),
            Region(EFI_MEMORY_MAPPED_IO, 0xE0000000, 0x100001),
        ):
            with self.subTest(region=region):
                self.assertFalse(validate_resource_ownership(Mcfg(), MemoryInventory(ranges=(region,)), 0))

    def test_owner_must_have_consistent_reserved_mmio_classification(self) -> None:
        for flags in (
            RANGE_VALID | RANGE_MMIO | RANGE_MAP_INELIGIBLE,
            RANGE_VALID | RANGE_RESERVED | RANGE_MAP_INELIGIBLE,
            RANGE_VALID | RANGE_RESERVED | RANGE_MMIO | RANGE_MAP_INELIGIBLE | RANGE_ACPI,
        ):
            region = Region(EFI_MEMORY_MAPPED_IO, 0xE0000000, 0x100000, flags=flags)
            with self.subTest(flags=flags):
                self.assertFalse(validate_resource_ownership(Mcfg(), MemoryInventory(ranges=(region,)), 0))

    def test_descriptor_without_uc_attribute_is_rejected(self) -> None:
        memory = MemoryInventory(ranges=(Region(EFI_MEMORY_MAPPED_IO, 0xE0000000, 0x100000,
                                                attributes=0),))
        self.assertFalse(validate_resource_ownership(Mcfg(), memory, 0))

    def test_descriptor_advertising_wb_is_rejected(self) -> None:
        memory = MemoryInventory(ranges=(Region(EFI_MEMORY_MAPPED_IO, 0xE0000000, 0x100000,
                                                attributes=EFI_MEMORY_UC | EFI_MEMORY_WB),))
        self.assertFalse(validate_resource_ownership(Mcfg(), memory, 0))

    def test_descriptor_must_have_exactly_uc_cacheability_attributes(self) -> None:
        conflicting = (EFI_MEMORY_WC, EFI_MEMORY_WT, EFI_MEMORY_UCE, EFI_MEMORY_WP)
        for attribute in conflicting:
            with self.subTest(attribute=attribute):
                memory = MemoryInventory(ranges=(Region(
                    EFI_MEMORY_MAPPED_IO, 0xE0000000, 0x100000,
                    attributes=EFI_MEMORY_UC | attribute,
                ),))
                self.assertFalse(validate_resource_ownership(Mcfg(), memory, 0))

        # Unrelated non-cacheability attributes do not change UC classification.
        memory = MemoryInventory(ranges=(Region(
            EFI_MEMORY_MAPPED_IO, 0xE0000000, 0x100000,
            attributes=EFI_MEMORY_UC | (1 << 10) | (1 << 13),
        ),))
        self.assertTrue(validate_resource_ownership(Mcfg(), memory, 0))

    def test_map_partial_or_unknown_state_is_rejected(self) -> None:
        for flags in (MAP_VALID | (1 << 1), MAP_VALID | (1 << 2), 0, 1 << 20):
            with self.subTest(flags=flags):
                self.assertFalse(validate_resource_ownership(Mcfg(), replace(MemoryInventory(), flags=flags), 0))

    def test_map_counts_must_be_complete_and_identical(self) -> None:
        mutations = (
            {"descriptor_count": 2},
            {"valid_count": 0},
            {"stored_count": 0},
            {"stored_count": MAX_RANGES + 1},
        )
        for mutation in mutations:
            with self.subTest(mutation=mutation):
                self.assertFalse(validate_resource_ownership(Mcfg(), replace(MemoryInventory(), **mutation), 0))

    def test_rejected_or_truncated_inventory_counts_are_rejected(self) -> None:
        for mutation in (
            {"rejected_count": 1},
            {"truncated_count": 1},
            {"reserved0": 1},
        ):
            with self.subTest(mutation=mutation):
                self.assertFalse(validate_resource_ownership(Mcfg(), replace(MemoryInventory(), **mutation), 0))

    def test_inventory_arrays_must_not_alias_fixed_control_records(self) -> None:
        default = MemoryInventory()
        mcfg_end = Mcfg().pointer + 16 + 32 * 16
        map_end = default.info_pointer + 104
        cases = (
            replace(default, ranges_pointer=Mcfg().pointer),
            replace(default, ranges_pointer=mcfg_end - 8),
            replace(default, reservations_pointer=default.info_pointer),
            replace(default, reservations_pointer=map_end - 8),
        )
        for memory in cases:
            with self.subTest(ranges=memory.ranges_pointer, reservations=memory.reservations_pointer):
                self.assertFalse(validate_resource_ownership(Mcfg(), memory, 0))

    def test_fixed_control_records_must_not_overlap(self) -> None:
        mcfg = Mcfg(pointer=0x400000)
        memory = MemoryInventory(info_pointer=0x400100)
        self.assertFalse(validate_resource_ownership(mcfg, memory, 0))

    def test_range_and_reservation_storage_must_not_overlap(self) -> None:
        for ranges_pointer, reservations_pointer in (
            (0x200000, 0x200000),
            (0x200000, 0x200010),
            (0x200040, 0x200000),
        ):
            memory = replace(
                MemoryInventory(),
                ranges_pointer=ranges_pointer,
                reservations_pointer=reservations_pointer,
            )
            with self.subTest(ranges_pointer=ranges_pointer, reservations_pointer=reservations_pointer):
                self.assertFalse(validate_resource_ownership(Mcfg(), memory, 0))

    def test_adjacent_inventory_storage_arrays_are_allowed(self) -> None:
        ranges_pointer = 0x200000
        reservations_pointer = ranges_pointer + 32
        memory = replace(
            MemoryInventory(),
            ranges_pointer=ranges_pointer,
            reservations_pointer=reservations_pointer,
        )
        self.assertTrue(validate_resource_ownership(Mcfg(), memory, 0))

    def test_range_capacity_and_pointer_must_be_bounded(self) -> None:
        for mutation in (
            {"ranges_capacity": MAX_RANGES + 1},
            {"ranges_capacity": 0},
            {"ranges_pointer": 0},
            {"ranges_pointer": 0x100001},
            {"ranges_pointer": U64_MAX - 8},
        ):
            with self.subTest(mutation=mutation):
                self.assertFalse(validate_resource_ownership(Mcfg(), replace(MemoryInventory(), **mutation), 0))

    def test_invalid_range_metadata_is_rejected(self) -> None:
        for region in (
            Region(EFI_MEMORY_MAPPED_IO, 0xE0000000, 0),
            Region(EFI_MEMORY_MAPPED_IO, U64_MAX - 0xFFF, 0x2000),
            Region(EFI_MEMORY_MAPPED_IO, 0xE0000000, 0x100000, flags=0),
            Region(EFI_MEMORY_MAPPED_IO, 0xE0000000, 0x100000, flags=RANGE_VALID | (1 << 12)),
        ):
            with self.subTest(region=region):
                self.assertFalse(validate_resource_ownership(Mcfg(), MemoryInventory(ranges=(region,)), 0))

    def test_all_five_valid_reservations_are_required(self) -> None:
        for mutation in (
            {"reservation_count": 3},
            {"reservations_capacity": 3},
            {"reservations_pointer": 0},
            {"reservations_pointer": 0x200004},
            {"reservations_pointer": U64_MAX - 8},
        ):
            with self.subTest(mutation=mutation):
                self.assertFalse(validate_resource_ownership(Mcfg(), replace(MemoryInventory(), **mutation), 0))

    def test_reservation_overlap_is_rejected(self) -> None:
        reservations = list(MemoryInventory().reservations)
        reservations[3] = Reservation(RES_FRAMEBUFFER, 0xE0000000, 0x1000)
        memory = replace(MemoryInventory(), reservations=tuple(reservations))
        self.assertFalse(validate_resource_ownership(Mcfg(), memory, 0))
        reservations = list(MemoryInventory().reservations)
        reservations[4] = Reservation(RES_AP_TRAMPOLINE, 0xE0000000, 0x1000)
        memory = replace(MemoryInventory(), reservations=tuple(reservations))
        self.assertFalse(validate_resource_ownership(Mcfg(), memory, 0))

    def test_duplicate_or_reordered_reservation_kinds_are_rejected(self) -> None:
        reservations = list(MemoryInventory().reservations)
        reservations[1] = replace(reservations[1], kind=RES_KERNEL)
        memory = replace(MemoryInventory(), reservations=tuple(reservations))
        self.assertFalse(validate_resource_ownership(Mcfg(), memory, 0))
        reservations = list(MemoryInventory().reservations)
        reservations[0], reservations[1] = reservations[1], reservations[0]
        memory = replace(MemoryInventory(), reservations=tuple(reservations))
        self.assertFalse(validate_resource_ownership(Mcfg(), memory, 0))

    def test_invalid_reservation_metadata_is_rejected(self) -> None:
        invalid_items = (
            Reservation(RES_KERNEL, 0, 0x1000),
            Reservation(RES_BOOTINFO, 0x1000, 0),
            Reservation(99, 0x300000, 0x1000),
            Reservation(RES_MEMORY_MAP, 0x300000, 0x1000, flags=0),
            Reservation(RES_FRAMEBUFFER, U64_MAX - 0xFFF, 0x2000),
        )
        for item in invalid_items:
            reservations = list(MemoryInventory().reservations)
            reservations[0] = item
            with self.subTest(item=item):
                memory = replace(MemoryInventory(), reservations=tuple(reservations))
                self.assertFalse(validate_resource_ownership(Mcfg(), memory, 0))

    def test_mcfg_partial_truncated_or_inconsistent_inventory_is_rejected(self) -> None:
        for mutation in (
            {"flags": MCFG_COMPLETE_FLAGS | (1 << 1)},
            {"flags": MCFG_COMPLETE_FLAGS | (1 << 2)},
            {"flags": MCFG_COMPLETE_FLAGS | (1 << 4)},
            {"source_count": 2},
            {"rejected_count": 1},
        ):
            with self.subTest(mutation=mutation):
                self.assertFalse(validate_resource_ownership(replace(Mcfg(), **mutation), MemoryInventory(), 0))

    def test_bad_mcfg_allocation_and_index_are_rejected(self) -> None:
        bad_allocations = (
            Allocation(base=0),
            Allocation(base=0xE0001000),
            Allocation(start_bus=2, end_bus=1),
            Allocation(end_bus=256),
            Allocation(reserved=1),
            Allocation(base=U64_MAX - 0xFFFFF),
        )
        for allocation in bad_allocations:
            with self.subTest(allocation=allocation):
                self.assertFalse(validate_resource_ownership(Mcfg(allocations=(allocation,)), MemoryInventory(), 0))
        self.assertFalse(validate_resource_ownership(Mcfg(), MemoryInventory(), -1))
        self.assertFalse(validate_resource_ownership(Mcfg(), MemoryInventory(), 1))
        self.assertFalse(validate_resource_ownership(None, MemoryInventory(), 0))
        self.assertFalse(validate_resource_ownership(Mcfg(), None, 0))


class EcamResourceOwnershipAssemblyContractTests(unittest.TestCase):
    def test_validator_is_assembled_and_linked_into_both_kernel_outputs(self) -> None:
        self.assertIn('"$ROOT/kernel/bus/pcie_ecam_ownership.asm"', BUILD)
        self.assertIn('"$BUILD/obj/kernel-pcie-ecam-ownership.o"', BUILD)
        self.assertEqual(BUILD.count('"$BUILD/obj/kernel-pcie-ecam-ownership.o"'), 3)

    def test_validator_requires_complete_memory_and_mcfg_ledgers(self) -> None:
        for token in (
            "GLOBAL pcie_ecam_validate_resource_ownership",
            "MCFG_FLAG_TABLE_VALID", "MCFG_FLAG_HAS_ALLOCATIONS",
            "MEMORY_MAP_FLAG_VALID", "MEMORY_MAP_INFO.descriptor_count",
            "MEMORY_MAP_INFO.stored_count", "MEMORY_MAP_INFO.rejected_count",
            "MEMORY_RANGE.type", "EFI_MEMORY_MAPPED_IO", "MEMORY_MAP_MAX_RESERVATIONS",
            "exclusive end of range-array storage", "inventory_storage_disjoint",
            "fixed_records_disjoint", "ranges_mcfg_disjoint", "ranges_map_disjoint",
            "reservations_mcfg_disjoint",
        ):
            self.assertIn(token, SOURCE)

    def test_validator_requires_one_uc_mmio_owner_without_alias(self) -> None:
        for token in (
            "MEMORY_RANGE_FLAG_MMIO", "MEMORY_RANGE_FLAG_CONVENTIONAL",
            "MEMORY_RANGE_FLAG_MAP_INELIGIBLE", "EFI_MEMORY_UC", "EFI_MEMORY_WC", "EFI_MEMORY_WT", "EFI_MEMORY_WB", "EFI_MEMORY_UCE", "EFI_MEMORY_WP",
            "owner descriptor count",
            "reservation overlaps ECAM",
        ):
            self.assertIn(token, SOURCE)

    def test_validator_is_read_only_and_has_no_hardware_access(self) -> None:
        code = "\n".join(line.split(";", 1)[0] for line in SOURCE.splitlines())
        forbidden = (
            r"\bin\s+", r"\bout\s+", r"\brdmsr\b", r"\bwrmsr\b",
            r"\bmov\s+cr[0-4]\s*,", r"\binvlpg\b", r"\bmovnti\b",
            r"\bmov\s+\[[^]]+\]\s*,",
        )
        for pattern in forbidden:
            self.assertIsNone(re.search(pattern, code, re.IGNORECASE), pattern)

    def test_reference_suite_is_in_firmware_gate_and_compile_gate(self) -> None:
        self.assertGreaterEqual(MAKEFILE.count("tools/test_ecam_resource_ownership.py"), 2)

    def test_source_audit_knows_about_ownership_gate(self) -> None:
        self.assertIn("pcie_ecam_validate_resource_ownership", CHECK_SOURCE)


if __name__ == "__main__":
    unittest.main(verbosity=2)
