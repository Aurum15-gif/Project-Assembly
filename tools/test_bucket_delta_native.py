#!/usr/bin/env python3
"""Exercise the direct-map bucket-delta helper through the host harness.

The boot-map bucket helper is covered by kernel/rust/src/boot_map.rs unit tests;
this native test retains the direct-map ABI and arithmetic regression coverage.
"""
from __future__ import annotations

import ctypes
import unittest

import rust_harness

MASK64 = (1 << 64) - 1


def expected(start: int, end: int, shift: int, previous: int | None) -> int:
    """How many buckets the range needs beyond the last one that is there."""
    first = start >> shift
    if previous is not None:
        first = max(first, previous + 1)
    return max(0, ((end - 1) >> shift) - first + 1)


class BucketDeltaNativeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.function = rust_harness.load().direct_map_install_bucket_delta
        cls.function.restype = ctypes.c_uint64
        cls.function.argtypes = [ctypes.c_uint64, ctypes.c_uint64, ctypes.c_uint32,
                                 ctypes.c_uint64, ctypes.c_uint32]

    def test_maximum_previous_bucket_adds_nothing(self):
        self.assertEqual(self.function(0x1000, 0x3000, 12, MASK64, 1), 0)

    def test_counts_across_shifts_and_previous_buckets(self):
        for start in (0, 0x1000, 0x200000, 0x3FFFF000, 0x7FFFFFFFF000):
            for length in (0x1000, 0x2000, 0x201000, 0x40000000):
                end = start + length
                for shift in (12, 21, 30, 39, 48):
                    last = (end - 1) >> shift
                    for previous in (None, 0, max(last - 1, 0), last, last + 5, MASK64):
                        valid = previous is not None
                        with self.subTest(start=start, end=end, shift=shift, previous=previous):
                            self.assertEqual(self.function(start, end, shift, previous or 0, valid),
                                             expected(start, end, shift, previous))

    def test_invalid_intervals_return_all_ones(self):
        self.assertEqual(self.function(0x1001, 0x3000, 12, 0, 0), MASK64)
        self.assertEqual(self.function(0x2000, 0x2000, 12, 0, 0), MASK64)


if __name__ == "__main__":
    unittest.main(verbosity=2)
