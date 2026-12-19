#!/usr/bin/env python3
"""Run the linked bucket-delta helpers natively against the reference model.

boot_map_bucket_delta is extracted from its NASM source and assembled as a
shared object; direct_map_install_bucket_delta is the Rust kernel function,
built by the host harness. Both are called through ctypes.
The previous-last overflow case regressed when the carry check followed INC,
which does not update CF.
"""
from __future__ import annotations

import ctypes
import platform
import re
import shutil
import subprocess
import tempfile
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import rust_harness  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
PAGE = 4096
MASK64 = (1 << 64) - 1
NASM_FUNCTIONS = (("kernel/mm/boot_map.asm", "boot_map_bucket_delta"),)
RUST_FUNCTIONS = ("direct_map_install_bucket_delta",)
FUNCTIONS = NASM_FUNCTIONS + tuple((None, name) for name in RUST_FUNCTIONS)


def model(start: int, end: int, shift: int, previous_last: int, previous_valid: bool):
    """RAX/RDX contract: -1 for a misaligned or empty interval, else the
    number of buckets past previous_last and the interval's last bucket."""
    if start & (PAGE - 1) or end <= start:
        return MASK64
    first = start >> shift
    last = (end - 1) >> shift
    if previous_valid:
        first = max(first, previous_last + 1)
    return max(0, last - first + 1)


def extract(source: str, name: str) -> str:
    text = (ROOT / source).read_text(encoding="utf-8")
    match = re.search(rf"^{name}:\n(.*?)\n(?=[A-Za-z_][^\n]*:\n|;)", text, re.S | re.M)
    if match is None:
        raise AssertionError(f"{name} not found in {source}")
    return f"BITS 64\nDEFAULT REL\nGLOBAL {name}\nSECTION .text\n{name}:\n{match.group(1)}\n"


class BucketDeltaNativeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.functions = {}
        harness = rust_harness.load()
        if harness is not None:
            for name in RUST_FUNCTIONS:
                function = getattr(harness, name)
                function.restype = ctypes.c_uint64
                function.argtypes = [ctypes.c_uint64, ctypes.c_uint64, ctypes.c_uint32,
                                     ctypes.c_uint64, ctypes.c_uint32]
                cls.functions[name] = (harness, function)
        if (platform.system() != "Linux" or platform.machine() != "x86_64"
                or not shutil.which("nasm") or not shutil.which("ld.lld")):
            return
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        for source, name in NASM_FUNCTIONS:
            asm = Path(temp.name) / f"{name}.asm"
            obj = asm.with_suffix(".o")
            lib = asm.with_suffix(".so")
            asm.write_text(extract(source, name), encoding="utf-8")
            subprocess.run(["nasm", "-f", "elf64", str(asm), "-o", str(obj)], check=True)
            subprocess.run(["ld.lld", "-shared", "-z", "noexecstack", str(obj), "-o", str(lib)],
                           check=True)
            library = ctypes.CDLL(str(lib))
            function = getattr(library, name)
            function.restype = ctypes.c_uint64
            function.argtypes = [ctypes.c_uint64, ctypes.c_uint64, ctypes.c_uint32,
                                 ctypes.c_uint64, ctypes.c_uint32]
            cls.functions[name] = (library, function)

    def call(self, name, start, end, shift, previous_last, previous_valid):
        if name not in self.functions:
            self.skipTest("native x86-64 Linux with nasm, ld.lld and cargo is required")
        return self.functions[name][1](start, end, shift, previous_last, 1 if previous_valid else 0)

    def test_maximum_previous_bucket_adds_nothing(self):
        for _, name in FUNCTIONS:
            with self.subTest(name=name):
                self.assertEqual(self.call(name, 0x1000, 0x3000, 12, MASK64, True), 0)

    def test_matches_model_across_shifts_and_previous_buckets(self):
        starts = (0, 0x1000, 0x200000, 0x3FFFF000, 0x7FFFFFFFF000)
        lengths = (0x1000, 0x2000, 0x201000, 0x40000000)
        shifts = (12, 21, 30, 39, 48)
        for _, name in FUNCTIONS:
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
                            with self.subTest(name=name, start=start, end=end, shift=shift, previous=previous):
                                self.assertEqual(self.call(name, start, end, shift, prev, valid),
                                                 model(start, end, shift, prev, valid))

    def test_invalid_intervals_return_all_ones(self):
        for _, name in FUNCTIONS:
            with self.subTest(name=name):
                self.assertEqual(self.call(name, 0x1001, 0x3000, 12, 0, False), MASK64)
                self.assertEqual(self.call(name, 0x2000, 0x2000, 12, 0, False), MASK64)


if __name__ == "__main__":
    unittest.main(verbosity=2)
