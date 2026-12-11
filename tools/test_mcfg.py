#!/usr/bin/env python3
"""Reference-model and source-contract tests for ACPI MCFG discovery.

The byte parser below models the accepted MCFG allocation layout. It does not
execute the NASM parser or map/access ECAM registers.
"""
from __future__ import annotations

from dataclasses import dataclass
import struct
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MCFG_SOURCE = (ROOT / "kernel/firmware/mcfg.asm").read_text(encoding="utf-8")
MCFG_INFO = (ROOT / "include/mcfg_info.inc").read_text(encoding="utf-8")
KERNEL_SOURCE = (ROOT / "kernel/entry.asm").read_text(encoding="utf-8")
MAX_TABLE_LENGTH = 0x00100000
MAX_ALLOCATIONS = 32
BUS_WINDOW_BYTES = 1 << 20
UINT64_MAX = (1 << 64) - 1

FLAG_TABLE_VALID = 1 << 0
FLAG_PARTIAL = 1 << 1
FLAG_TRUNCATED = 1 << 2
FLAG_HAS_ALLOCATIONS = 1 << 3
FLAG_MALFORMED = 1 << 4


@dataclass(frozen=True)
class Allocation:
    base: int
    segment: int
    start_bus: int
    end_bus: int

    @property
    def end_exclusive(self) -> int:
        return self.base + (self.end_bus - self.start_bus + 1) * BUS_WINDOW_BYTES


@dataclass
class Inventory:
    flags: int = 0
    source_count: int = 0
    rejected_count: int = 0
    allocations: list[Allocation] | None = None

    def __post_init__(self) -> None:
        if self.allocations is None:
            self.allocations = []


def make_mcfg(allocations: list[tuple[int, int, int, int, int]] = (), *,
              reserved: int = 0, bad_checksum: bool = False,
              declared_length: int | None = None) -> bytes:
    entries = b"".join(
        struct.pack("<QHBBI", base, segment, start, end, entry_reserved)
        for base, segment, start, end, entry_reserved in allocations
    )
    length = 44 + len(entries) if declared_length is None else declared_length
    header = bytearray(36)
    header[:4] = b"MCFG"
    struct.pack_into("<I", header, 4, length)
    header[8] = 1
    header[10:16] = b"PYTEST"
    table = header + bytearray(struct.pack("<Q", reserved)) + bytearray(entries)
    if len(table) >= 10:
        table[9] = (-sum(table)) & 0xFF
        if bad_checksum:
            table[9] = (table[9] + 1) & 0xFF
    return bytes(table)


def inventory_mcfg(table: bytes) -> Inventory:
    out = Inventory()
    if len(table) < 44 or len(table) > MAX_TABLE_LENGTH or table[:4] != b"MCFG":
        out.flags = FLAG_MALFORMED
        return out
    declared = int.from_bytes(table[4:8], "little")
    if declared < 44 or declared > MAX_TABLE_LENGTH or declared > len(table):
        out.flags = FLAG_MALFORMED
        return out
    if int.from_bytes(table[36:44], "little") != 0:
        out.flags = FLAG_MALFORMED
        return out
    if sum(table[:declared]) & 0xFF:
        out.flags = FLAG_MALFORMED
        return out
    payload_bytes = declared - 44
    if payload_bytes % 16:
        out.flags = FLAG_MALFORMED
        return out

    payload = table[44:declared]
    out.flags = FLAG_TABLE_VALID
    out.source_count = payload_bytes // 16
    for offset in range(0, len(payload), 16):
        base, segment, start, end, reserved = struct.unpack_from("<QHBBI", payload, offset)
        valid = (
            base != 0
            and base % BUS_WINDOW_BYTES == 0
            and start <= end
            and reserved == 0
        )
        candidate = None
        if valid:
            candidate = Allocation(base, segment, start, end)
            valid = candidate.end_exclusive <= UINT64_MAX
        if valid and candidate is not None:
            for previous in out.allocations:
                physical_overlap = (
                    candidate.base < previous.end_exclusive
                    and previous.base < candidate.end_exclusive
                )
                bus_overlap = (
                    candidate.segment == previous.segment
                    and candidate.start_bus <= previous.end_bus
                    and previous.start_bus <= candidate.end_bus
                )
                if physical_overlap or bus_overlap:
                    valid = False
                    break
        if not valid or candidate is None:
            out.rejected_count += 1
            out.flags |= FLAG_PARTIAL
            continue
        if len(out.allocations) >= MAX_ALLOCATIONS:
            out.flags |= FLAG_PARTIAL | FLAG_TRUNCATED
            continue
        out.allocations.append(candidate)
        out.flags |= FLAG_HAS_ALLOCATIONS
    return out


class McfgReferenceTests(unittest.TestCase):
    def test_valid_single_and_multiple_segment_windows(self) -> None:
        table = make_mcfg([
            (0xE0000000, 0, 0, 63, 0),
            (0xF0000000, 1, 0, 31, 0),
        ])
        result = inventory_mcfg(table)
        self.assertEqual(result.flags, FLAG_TABLE_VALID | FLAG_HAS_ALLOCATIONS)
        self.assertEqual(result.source_count, 2)
        self.assertEqual(result.rejected_count, 0)
        self.assertEqual(len(result.allocations), 2)

    def test_nonoverlapping_bus_ranges_in_same_segment_are_allowed(self) -> None:
        result = inventory_mcfg(make_mcfg([
            (0xE0000000, 0, 0, 63, 0),
            (0xF0000000, 0, 64, 127, 0),
        ]))
        self.assertEqual(len(result.allocations), 2)
        self.assertEqual(result.rejected_count, 0)

    def test_misaligned_zero_and_reversed_windows_are_rejected(self) -> None:
        result = inventory_mcfg(make_mcfg([
            (0, 0, 0, 0, 0),
            (0xE0000001, 0, 0, 0, 0),
            (0xE1000000, 0, 9, 8, 0),
        ]))
        self.assertEqual(len(result.allocations), 0)
        self.assertEqual(result.rejected_count, 3)
        self.assertTrue(result.flags & FLAG_PARTIAL)

    def test_nonzero_allocation_reserved_field_is_rejected(self) -> None:
        result = inventory_mcfg(make_mcfg([(0xE0000000, 0, 0, 7, 1)]))
        self.assertEqual(result.rejected_count, 1)
        self.assertEqual(result.allocations, [])

    def test_physical_overlap_is_rejected_even_across_segments(self) -> None:
        result = inventory_mcfg(make_mcfg([
            (0xE0000000, 0, 0, 15, 0),
            (0xE0100000, 1, 0, 0, 0),
        ]))
        self.assertEqual(len(result.allocations), 1)
        self.assertEqual(result.rejected_count, 1)

    def test_same_segment_bus_overlap_is_rejected_even_with_separate_bases(self) -> None:
        result = inventory_mcfg(make_mcfg([
            (0xE0000000, 4, 0, 20, 0),
            (0xF0000000, 4, 20, 30, 0),
        ]))
        self.assertEqual(len(result.allocations), 1)
        self.assertEqual(result.rejected_count, 1)

    def test_end_address_overflow_is_rejected(self) -> None:
        result = inventory_mcfg(make_mcfg([
            (0xFFFFFFFFFFF00000, 0, 0, 1, 0),
        ]))
        self.assertEqual(result.rejected_count, 1)
        self.assertEqual(result.allocations, [])

    def test_capacity_is_bounded_and_explicitly_truncated(self) -> None:
        windows = [
            (0x100000000 + index * 0x100000, 0, index, index, 0)
            for index in range(MAX_ALLOCATIONS + 3)
        ]
        result = inventory_mcfg(make_mcfg(windows))
        self.assertEqual(len(result.allocations), MAX_ALLOCATIONS)
        self.assertEqual(result.source_count, MAX_ALLOCATIONS + 3)
        self.assertTrue(result.flags & FLAG_TRUNCATED)
        self.assertTrue(result.flags & FLAG_PARTIAL)

    def test_fixed_reserved_field_is_rejected_as_malformed(self) -> None:
        result = inventory_mcfg(make_mcfg([], reserved=1))
        self.assertEqual(result.flags, FLAG_MALFORMED)

    def test_bad_signature_checksum_and_table_lengths_are_rejected(self) -> None:
        base = make_mcfg([])
        bad_signature = b"NOPE" + base[4:]
        bad_checksum = make_mcfg([], bad_checksum=True)
        bad_length = make_mcfg([], declared_length=43)
        non_multiple = bytearray(make_mcfg([]) + b"X")
        struct.pack_into("<I", non_multiple, 4, 45)
        non_multiple[9] = 0
        non_multiple[9] = (-sum(non_multiple)) & 0xFF
        self.assertEqual(inventory_mcfg(bad_signature).flags, FLAG_MALFORMED)
        self.assertEqual(inventory_mcfg(bad_checksum).flags, FLAG_MALFORMED)
        self.assertEqual(inventory_mcfg(bad_length).flags, FLAG_MALFORMED)
        self.assertEqual(inventory_mcfg(non_multiple).flags, FLAG_MALFORMED)

    def test_valid_empty_mcfg_table_is_not_malformed(self) -> None:
        result = inventory_mcfg(make_mcfg([]))
        self.assertEqual(result.flags, FLAG_TABLE_VALID)
        self.assertEqual(result.source_count, 0)


class McfgAssemblyContractTests(unittest.TestCase):
    def test_parser_is_integrated_into_kernel_startup_and_build(self) -> None:
        self.assertIn('%include "include/mcfg_info.inc"', KERNEL_SOURCE)
        self.assertIn("extern mcfg_parse", KERNEL_SOURCE)
        self.assertIn("call mcfg_parse", KERNEL_SOURCE)
        self.assertIn("MCFG_FLAG_PARTIAL", KERNEL_SOURCE)
        self.assertIn("serial_mcfg_partial", KERNEL_SOURCE)
        build = (ROOT / "build.sh").read_text(encoding="utf-8")
        self.assertIn("kernel/firmware/mcfg.asm", build)
        self.assertIn('"$BUILD/obj/kernel-mcfg.o"', build)

    def test_parser_enforces_mcfg_envelope_and_ecam_window_contract(self) -> None:
        for token in (
            'cmp dword [r12], 0x4746434D', "cmp r15d, 44",
            "cmp r15d, 0x00100000", "cmp qword [r12 + 36], 0",
            "test eax, MCFG_ALLOCATION_SIZE - 1", "test r8, 0xFFFFF",
            "cmp r11d, ebp", "cmp dword [r14 + MCFG_ALLOCATION.reserved], 0",
            "add r9, rax", "jc .reject_entry", "jb .reject_entry",
            "MCFG_MAX_ALLOCATIONS", "MCFG_FLAG_TRUNCATED", "MCFG_FLAG_PARTIAL",
        ):
            self.assertIn(token, MCFG_SOURCE)

    def test_parser_does_not_access_ecam_or_program_pci_hardware(self) -> None:
        lower = MCFG_SOURCE.lower()
        for forbidden in ("out dx", "out dx,", "wrmsr", "mov cr3", "invlpg"):
            self.assertNotIn(forbidden, lower)
        self.assertNotIn("PCI config mechanism", MCFG_SOURCE)

    def test_mcfg_info_layout_is_fixed_and_bounded(self) -> None:
        self.assertIn("MCFG_MAX_ALLOCATIONS       32", MCFG_INFO)
        self.assertIn("MCFG_ALLOCATION_SIZE       16", MCFG_INFO)
        self.assertIn("MCFG_INFO_size != (MCFG_INFO_ALLOCATIONS_OFFSET + MCFG_MAX_ALLOCATIONS * MCFG_ALLOCATION_SIZE)", MCFG_INFO)


if __name__ == "__main__":
    unittest.main(verbosity=2)
