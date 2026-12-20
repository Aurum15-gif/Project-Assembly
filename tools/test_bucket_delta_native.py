#!/usr/bin/env python3
"""Exercise Rust bucket-delta helpers through the host harness.

Both entry points are compiled from the same Rust source used by the kernel.
This keeps the native ABI regression coverage active after the boot-map helper
moves out of NASM.
"""
from __future__ import annotations

import ctypes
import platform
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import rust_harness  # noqa: E402

PAGE = 4096
MASK64 = (1 << 64) - 1
RUST_FUNCTIONS = ("direct_map_install_bucket_delta", "boot_map_bucket_delta_host")


def model(start: int, end: int, shift: int, previous_last: int, previous_valid: bool):
    """Return the bucket count, or UINT64_MAX for an invalid interval."""
    if start & (PAGE - 1) or end <= start or shift >= 64:
        return MASK64
    first = start >> shift
    last = (end - 1) >> shift
    if previous_valid:
        first = max(first, previous_last + 1)
    return max(0, last - first + 1)


class BucketDeltaNativeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.functions = {}
        if platform.system() != "Linux" or platform.machine() != "x86_64":
            return
        harness = rust_harness.load()
        if harness is None:
            return
        for name in RUST_FUNCTIONS:
            function = getattr(harness, name)
            function.restype = ctypes.c_uint64
            function.argtypes = [
                ctypes.c_uint64,
                ctypes.c_uint64,
                ctypes.c_uint32,
                ctypes.c_uint64,
                ctypes.c_uint32,
            ]
            cls.functions[name] = (harness, function)

    def call(self, name, start, end, shift, previous_last, previous_valid):
        if name not in self.functions:
            self.skipTest("native x86-64 Linux Rust toolchain is required")
        return self.functions[name][1](
            start, end, shift, previous_last, 1 if previous_valid else 0
        )

    def test_maximum_previous_bucket_adds_nothing(self):
        for name in RUST_FUNCTIONS:
            with self.subTest(name=name):
                self.assertEqual(self.call(name, 0x1000, 0x3000, 12, MASK64, True), 0)

    def test_matches_model_across_shifts_and_previous_buckets(self):
        starts = (0, 0x1000, 0x200000, 0x3FFFF000, 0x7FFFFFFFF000)
        lengths = (0x1000, 0x2000, 0x201000, 0x40000000)
        shifts = (12, 21, 30, 39, 48)
        for name in RUST_FUNCTIONS:
            for start in starts:
                for length in lengths:
                    end = start + length
                    for shift in shifts:
                        last = (end - 1) >> shift
                        for previous in (None, 0, last - 1, last, last + 5, MASK64):
                            if previous is not None and previous < 0:
                                continue
                            valid = previous is not None
                            prev = previous if valid else 0
                            with self.subTest(
                                name=name,
                                start=start,
                                end=end,
                                shift=shift,
                                previous=previous,
                            ):
                                self.assertEqual(
                                    self.call(name, start, end, shift, prev, valid),
                                    model(start, end, shift, prev, valid),
                                )

    def test_invalid_intervals_return_all_ones(self):
        for name in RUST_FUNCTIONS:
            with self.subTest(name=name):
                self.assertEqual(self.call(name, 0x1001, 0x3000, 12, 0, False), MASK64)
                self.assertEqual(self.call(name, 0x2000, 0x2000, 12, 0, False), MASK64)


if __name__ == "__main__":
    unittest.main(verbosity=2)
