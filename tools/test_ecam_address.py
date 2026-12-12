#!/usr/bin/env python3
"""Reference-model and source-contract tests for PCIe ECAM address calculation.

These tests verify checked address arithmetic only. They do not assemble the
NASM routine, establish page tables, map ECAM, or access PCI configuration.
"""
from __future__ import annotations

import unittest
from pathlib import Path

from test_mcfg import (
    Allocation,
    FLAG_HAS_ALLOCATIONS,
    FLAG_TABLE_VALID,
    Inventory,
    MAX_ALLOCATIONS,
    inventory_mcfg,
    make_mcfg,
)

ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / "kernel/bus/pcie_ecam_address.asm").read_text(encoding="utf-8")
BUILD = (ROOT / "build.sh").read_text(encoding="utf-8")
UINT64_MAX = (1 << 64) - 1
BUS_WINDOW_BYTES = 1 << 20


def calculate_address(
    inventory: Inventory,
    segment: int,
    bus: int,
    device: int,
    function: int,
    register_offset: int,
) -> int | None:
    """Pure reference implementation of the assembly routine's contract."""
    if inventory.flags & (FLAG_TABLE_VALID | FLAG_HAS_ALLOCATIONS) != (
        FLAG_TABLE_VALID | FLAG_HAS_ALLOCATIONS
    ):
        return None
    allocations = inventory.allocations or []
    if inventory.flags != (FLAG_TABLE_VALID | FLAG_HAS_ALLOCATIONS):
        return None
    if not 1 <= len(allocations) <= MAX_ALLOCATIONS:
        return None
    if inventory.source_count != len(allocations) or inventory.rejected_count != 0:
        return None
    if not (0 <= segment <= 0xFFFF and 0 <= bus <= 0xFF):
        return None
    if not (0 <= device <= 31 and 0 <= function <= 7):
        return None
    if not (0 <= register_offset <= 4092 and register_offset % 4 == 0):
        return None

    for allocation in allocations:
        if allocation.segment != segment:
            continue
        if not (allocation.start_bus <= bus <= allocation.end_bus):
            continue
        if allocation.base == 0 or allocation.base % BUS_WINDOW_BYTES:
            return None
        if allocation.start_bus > allocation.end_bus:
            return None
        end_exclusive = allocation.end_exclusive
        if end_exclusive > UINT64_MAX:
            return None
        address = (
            allocation.base
            + ((bus - allocation.start_bus) << 20)
            + (device << 15)
            + (function << 12)
            + register_offset
        )
        if address > UINT64_MAX or address >= end_exclusive:
            return None
        return address
    return None


class EcamAddressReferenceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.inventory = inventory_mcfg(make_mcfg([
            (0xE0000000, 0, 32, 63, 0),
            (0xF0000000, 7, 0, 15, 0),
        ]))

    def test_start_bus_address_is_exactly_allocation_base(self) -> None:
        self.assertEqual(calculate_address(self.inventory, 0, 32, 0, 0, 0), 0xE0000000)

    def test_middle_bus_device_function_and_register_offsets(self) -> None:
        expected = 0xE0000000 + (5 << 20) + (11 << 15) + (3 << 12) + 0xABC
        self.assertEqual(calculate_address(self.inventory, 0, 37, 11, 3, 0xABC), expected)

    def test_last_dword_of_last_bus_stays_inside_window(self) -> None:
        expected = 0xE0000000 + (31 << 20) + (31 << 15) + (7 << 12) + 4092
        self.assertEqual(calculate_address(self.inventory, 0, 63, 31, 7, 4092), expected)
        self.assertLess(expected, 0xE0000000 + (32 << 20))

    def test_segment_group_selects_the_matching_allocation(self) -> None:
        self.assertEqual(calculate_address(self.inventory, 7, 4, 1, 2, 0x40),
                         0xF0000000 + (4 << 20) + (1 << 15) + (2 << 12) + 0x40)

    def test_wrong_segment_or_bus_outside_window_is_rejected(self) -> None:
        self.assertIsNone(calculate_address(self.inventory, 1, 32, 0, 0, 0))
        self.assertIsNone(calculate_address(self.inventory, 0, 31, 0, 0, 0))
        self.assertIsNone(calculate_address(self.inventory, 0, 64, 0, 0, 0))

    def test_invalid_device_function_and_register_offsets_are_rejected(self) -> None:
        for args in (
            (32, 0, 0), (0, 8, 0), (0, 0, -4),
            (0, 0, 4096), (0, 0, 4093), (0, 0, 2),
        ):
            device, function, offset = args
            self.assertIsNone(calculate_address(self.inventory, 0, 32, device, function, offset))

    def test_invalid_or_empty_inventory_is_rejected(self) -> None:
        self.assertIsNone(calculate_address(Inventory(), 0, 32, 0, 0, 0))
        no_allocations = Inventory(flags=FLAG_TABLE_VALID)
        self.assertIsNone(calculate_address(no_allocations, 0, 32, 0, 0, 0))
        malformed_flags = Inventory(flags=FLAG_HAS_ALLOCATIONS)
        self.assertIsNone(calculate_address(malformed_flags, 0, 32, 0, 0, 0))

    def test_inventory_count_above_capacity_is_rejected(self) -> None:
        allocation = Allocation(0xE0000000, 0, 32, 63)
        oversized = Inventory(
            flags=FLAG_TABLE_VALID | FLAG_HAS_ALLOCATIONS,
            source_count=MAX_ALLOCATIONS + 1,
            allocations=[allocation] * (MAX_ALLOCATIONS + 1),
        )
        self.assertIsNone(calculate_address(oversized, 0, 32, 0, 0, 0))

    def test_corrupt_window_alignment_and_bus_order_are_rejected(self) -> None:
        for allocation in (
            Allocation(0xE0000001, 0, 32, 63),
            Allocation(0, 0, 32, 63),
            Allocation(0xE0000000, 0, 64, 32),
        ):
            damaged = Inventory(
                flags=FLAG_TABLE_VALID | FLAG_HAS_ALLOCATIONS,
                source_count=1,
                allocations=[allocation],
            )
            self.assertIsNone(calculate_address(damaged, 0, 32, 0, 0, 0))

    def test_partial_truncated_and_rejected_inventories_are_rejected(self) -> None:
        allocation = Allocation(0xE0000000, 0, 0, 0)
        for flags, source_count, rejected_count in (
            (FLAG_TABLE_VALID | FLAG_HAS_ALLOCATIONS | (1 << 1), 1, 0),
            (FLAG_TABLE_VALID | FLAG_HAS_ALLOCATIONS | (1 << 2), 1, 0),
            (FLAG_TABLE_VALID | FLAG_HAS_ALLOCATIONS | (1 << 4), 1, 0),
            (FLAG_TABLE_VALID | FLAG_HAS_ALLOCATIONS, 2, 0),
            (FLAG_TABLE_VALID | FLAG_HAS_ALLOCATIONS, 1, 1),
        ):
            damaged = Inventory(flags=flags, source_count=source_count,
                                rejected_count=rejected_count, allocations=[allocation])
            with self.subTest(flags=flags, source_count=source_count, rejected_count=rejected_count):
                self.assertIsNone(calculate_address(damaged, 0, 0, 0, 0, 0))

    def test_window_end_overflow_is_rejected(self) -> None:
        overflowing = Inventory(
            flags=FLAG_TABLE_VALID | FLAG_HAS_ALLOCATIONS,
            source_count=1,
            allocations=[Allocation(0xFFFFFFFFFFF00000, 0, 0, 0)],
        )
        self.assertIsNone(calculate_address(overflowing, 0, 0, 0, 0, 0))


class EcamAddressAssemblyContractTests(unittest.TestCase):
    def test_calculator_is_built_and_linked_in_both_kernel_outputs(self) -> None:
        self.assertIn('"$ROOT/kernel/bus/pcie_ecam_address.asm"', BUILD)
        self.assertIn('"$BUILD/obj/kernel-pcie-ecam-address.o"', BUILD)
        self.assertEqual(BUILD.count('"$BUILD/obj/kernel-pcie-ecam-address.o"'), 3)

    def test_assembly_exposes_expected_abi_and_checks_bounds(self) -> None:
        for token in (
            "GLOBAL pcie_ecam_calculate_address",
            "pcie_ecam_calculate_address:",
            "MCFG_FLAG_TABLE_VALID", "MCFG_FLAG_HAS_ALLOCATIONS",
            "MCFG_MAX_ALLOCATIONS", "MCFG_INFO_size", "MCFG_INFO.source_count",
            "MCFG_INFO.rejected_count", "test rbx, 7", "cmp r14d, 31", "cmp r15d, 7",
            "cmp ebp, 4092", "test ebp, 3", "jc .return",
            "MCFG_ALLOCATION.segment_group", "MCFG_ALLOCATION.start_bus",
            "MCFG_ALLOCATION.end_bus", "MCFG_ALLOCATION.base_address",
        ):
            self.assertIn(token, SOURCE)

    def test_calculator_never_maps_or_accesses_mmio_or_pci_ports(self) -> None:
        source = "\n".join(line.split(";", 1)[0] for line in SOURCE.lower().splitlines())
        for forbidden in ("in eax", "out dx", "wrmsr", "mov cr3", "invlpg", "movnti"):
            self.assertNotIn(forbidden, source)
        self.assertIn("does not map, dereference, or", SOURCE)


if __name__ == "__main__":
    unittest.main(verbosity=2)
