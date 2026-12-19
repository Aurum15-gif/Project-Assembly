#!/usr/bin/env python3
"""Reference-model tests for ECAM MAXPHYADDR validation.

The kernel implementation is Rust (kernel/rust/src/bus/pcie_ecam_width.rs,
M636); its unit tests compare it with this model's rules under cargo test.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
UINT64_MAX = (1 << 64) - 1
MAXPHYADDR_LEAF = 0x80000008
MIN_PHYSICAL_ADDRESS_BITS = 36
MAX_PHYSICAL_ADDRESS_BITS = 52


@dataclass(frozen=True)
class CpuAddressCapabilities:
    max_extended_leaf: int
    physical_address_bits: int


def address_fits_physical_width(
    cpu: CpuAddressCapabilities | None,
    address: int,
) -> bool:
    """Return whether a uint64 physical address fits a valid CPU_INFO width."""
    if cpu is None or not 0 <= address <= UINT64_MAX:
        return False
    if cpu.max_extended_leaf < MAXPHYADDR_LEAF:
        return False
    width = cpu.physical_address_bits
    if not MIN_PHYSICAL_ADDRESS_BITS <= width <= MAX_PHYSICAL_ADDRESS_BITS:
        return False
    return address < (1 << width)


class EcamPhysicalWidthReferenceTests(unittest.TestCase):
    def test_last_address_is_accepted_for_minimum_supported_width(self) -> None:
        cpu = CpuAddressCapabilities(MAXPHYADDR_LEAF, 36)
        self.assertTrue(address_fits_physical_width(cpu, (1 << 36) - 1))

    def test_first_address_outside_width_is_rejected(self) -> None:
        cpu = CpuAddressCapabilities(MAXPHYADDR_LEAF, 36)
        self.assertFalse(address_fits_physical_width(cpu, 1 << 36))

    def test_maximum_supported_width_accepts_its_highest_address(self) -> None:
        cpu = CpuAddressCapabilities(MAXPHYADDR_LEAF, 52)
        self.assertTrue(address_fits_physical_width(cpu, (1 << 52) - 1))

    def test_address_at_or_above_uint64_boundary_is_rejected(self) -> None:
        cpu = CpuAddressCapabilities(MAXPHYADDR_LEAF, 52)
        self.assertFalse(address_fits_physical_width(cpu, 1 << 64))
        self.assertFalse(address_fits_physical_width(cpu, UINT64_MAX + 1))

    def test_negative_address_is_rejected_by_reference_model(self) -> None:
        cpu = CpuAddressCapabilities(MAXPHYADDR_LEAF, 48)
        self.assertFalse(address_fits_physical_width(cpu, -1))

    def test_missing_extended_leaf_is_rejected(self) -> None:
        cpu = CpuAddressCapabilities(0x80000007, 48)
        self.assertFalse(address_fits_physical_width(cpu, 0xE0000000))

    def test_missing_cpu_snapshot_is_rejected(self) -> None:
        self.assertFalse(address_fits_physical_width(None, 0xE0000000))

    def test_zero_and_out_of_range_widths_are_rejected(self) -> None:
        for width in (0, 31, 35, 53, 63, 255):
            with self.subTest(width=width):
                cpu = CpuAddressCapabilities(MAXPHYADDR_LEAF, width)
                self.assertFalse(address_fits_physical_width(cpu, 0xE0000000))

    def test_low_ecam_address_fits_supported_cpu_widths(self) -> None:
        for width in (36, 39, 46, 48, 52):
            with self.subTest(width=width):
                cpu = CpuAddressCapabilities(MAXPHYADDR_LEAF, width)
                self.assertTrue(address_fits_physical_width(cpu, 0xE0000000))


if __name__ == "__main__":
    unittest.main(verbosity=2)
