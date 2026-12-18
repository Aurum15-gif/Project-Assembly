#!/usr/bin/env python3
"""Reference tests for the M177 final allocator-RAM direct-map rewalk."""
from __future__ import annotations

from dataclasses import dataclass
import unittest

PAGE = 0x1000
LARGE = 0x200000
PRESENT, WRITABLE, USER = 1, 2, 4
PWT, PCD, PS, GLOBAL, PAT_LARGE = 8, 16, 128, 256, 1 << 12
NX = 1 << 3
REQUIRED = PRESENT | WRITABLE | NX


@dataclass(frozen=True)
class Extent:
    physical_base: int
    page_count: int


@dataclass(frozen=True)
class Leaf:
    physical_base: int
    page_size: int
    effective_flags: int = REQUIRED
    entry: int = 0


def expected_leaves(extent: Extent, virtual_base: int) -> list[tuple[int, int, int]]:
    if extent.physical_base % PAGE or extent.page_count <= 0:
        raise ValueError("invalid extent")
    prefix = min(((-extent.physical_base) % LARGE) // PAGE, extent.page_count)
    large_count, suffix = divmod(extent.page_count - prefix, LARGE // PAGE)
    rows = []
    pa = extent.physical_base
    for _ in range(prefix):
        rows.append((virtual_base + pa, pa, PAGE))
        pa += PAGE
    for _ in range(large_count):
        rows.append((virtual_base + pa, pa, LARGE))
        pa += LARGE
    for _ in range(suffix):
        rows.append((virtual_base + pa, pa, PAGE))
        pa += PAGE
    return rows


def verify_direct_map(extents: list[Extent], virtual_base: int,
                      leaves: dict[int, Leaf],
                      wb_ranges: set[tuple[int, int]]) -> bool:
    if not extents:
        return False
    previous_end = 0
    for extent in extents:
        end = extent.physical_base + extent.page_count * PAGE
        if extent.physical_base < previous_end or end <= extent.physical_base:
            return False
        if (extent.physical_base, end - extent.physical_base) not in wb_ranges:
            return False
        for va, pa, size in expected_leaves(extent, virtual_base):
            leaf = leaves.get(va)
            if leaf is None or leaf.physical_base != pa or leaf.page_size != size:
                return False
            if leaf.effective_flags & REQUIRED != REQUIRED or leaf.effective_flags & USER:
                return False
            forbidden = PWT | PCD | GLOBAL
            if size == PAGE:
                forbidden |= PS
            else:
                forbidden |= PAT_LARGE
                if not leaf.entry & PS:
                    return False
            if leaf.entry & forbidden:
                return False
        previous_end = end
    return True


class DirectMapFinalRewalkTests(unittest.TestCase):
    def make_leaves(self, extents: list[Extent], base: int) -> dict[int, Leaf]:
        return {va: Leaf(pa, size, REQUIRED, PS if size == LARGE else 0)
                for extent in extents for va, pa, size in expected_leaves(extent, base)}

    def test_aligned_sixteen_gib_rewalks_8192_large_leaves(self):
        extent = Extent(0, (16 * 1024**3) // PAGE)
        leaves = self.make_leaves([extent], 0xFFFF800000000000)
        self.assertEqual(len(leaves), 8192)
        self.assertTrue(verify_direct_map([extent], 0xFFFF800000000000,
                                          leaves, {(0, 16 * 1024**3)}))

    def test_unaligned_extent_has_boundary_fragments(self):
        extent = Extent(0x100000, (16 * 1024**3) // PAGE + 1)
        rows = expected_leaves(extent, 0xFFFF800000000000)
        self.assertEqual(len(rows), 8704)
        self.assertEqual([rows[i][2] for i in (0, 255, 256, -1)],
                         [PAGE, PAGE, LARGE, PAGE])

    def test_missing_leaf_wrong_translation_and_wrong_size_rejected(self):
        extent = Extent(0x400000, 1024)
        rows = self.make_leaves([extent], 0xFFFF800000000000)
        va = next(iter(rows))
        missing = dict(rows)
        missing.pop(va)
        self.assertFalse(verify_direct_map([extent], 0xFFFF800000000000, missing,
                                           {(extent.physical_base, extent.page_count * PAGE)}))
        wrong = dict(rows)
        wrong[va] = Leaf(0x900000, LARGE, REQUIRED, PS)
        self.assertFalse(verify_direct_map([extent], 0xFFFF800000000000, wrong,
                                           {(extent.physical_base, extent.page_count * PAGE)}))

    def test_permissions_user_global_and_cache_selector_drift_rejected(self):
        extent = Extent(0x400000, 512)
        good = self.make_leaves([extent], 0xFFFF800000000000)
        va = next(iter(good))
        mutations = (Leaf(extent.physical_base, LARGE, PRESENT | WRITABLE, PS),
                     Leaf(extent.physical_base, LARGE, REQUIRED | USER, PS),
                     Leaf(extent.physical_base, LARGE, REQUIRED, PS | GLOBAL),
                     Leaf(extent.physical_base, LARGE, REQUIRED, PS | PWT),
                     Leaf(extent.physical_base, LARGE, REQUIRED, PS | PAT_LARGE))
        for changed in mutations:
            with self.subTest(changed=changed):
                rows = dict(good)
                rows[va] = changed
                self.assertFalse(verify_direct_map(
                    [extent], 0xFFFF800000000000, rows,
                    {(extent.physical_base, extent.page_count * PAGE)}))

    def test_missing_effective_wb_proof_rejected(self):
        extent = Extent(0, 512)
        leaves = self.make_leaves([extent], 0xFFFF800000000000)
        self.assertFalse(verify_direct_map([extent], 0xFFFF800000000000, leaves, set()))

    def test_physical_holes_remain_separate_ranges(self):
        extents = [Extent(0, 512), Extent(0x400000, 512)]
        leaves = self.make_leaves(extents, 0xFFFF800000000000)
        self.assertTrue(verify_direct_map(
            extents, 0xFFFF800000000000, leaves,
            {(0, 512 * PAGE), (0x400000, 512 * PAGE)}))
        self.assertNotIn(0xFFFF800000200000, leaves)


if __name__ == "__main__":
    unittest.main(verbosity=2)
