#!/usr/bin/env python3
"""Exercise brk(2) through the Rust syscall dispatcher in the native harness."""
from __future__ import annotations

import ctypes as c
import unittest

import rust_harness


LOAD_PLAN_BYTES = 848


class BrkSyscallTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.library = rust_harness.load()
        if cls.library is None:
            raise unittest.SkipTest("x86-64 Linux Rust host harness is unavailable")
        cls.brk = cls.library.kernel_user_brk_host
        cls.brk.argtypes = (c.c_uint64,)
        cls.brk.restype = c.c_int64

    def record(self, ctype, name: str):
        value = ctype.in_dll(self.library, name)
        address = c.addressof(value)
        length = c.sizeof(value)
        original = c.string_at(address, length)
        self.addCleanup(c.memmove, address, original, length)
        c.memset(address, 0, length)
        return value

    def setUp(self) -> None:
        self.heap_base = self.record(c.c_uint64, "kernel_user_heap_base")
        self.heap_limit = self.record(c.c_uint64, "kernel_user_heap_limit")
        self.current_break = self.record(c.c_uint64, "kernel_user_current_break")
        self.plan = self.record(c.c_uint8 * LOAD_PLAN_BYTES, "kernel_elf64_test_plan")
        self.image_segments = self.record(c.c_uint32, "kernel_user_image_segments")

    def test_zero_request_lazily_initializes_to_the_image_end(self) -> None:
        # LoadPlan header: segment_count at 16, flags at 20; the first
        # LoadSegment starts at 80 with vaddr at +8 and memsz at +24.
        c.c_uint32.from_buffer(self.plan, 16).value = 1
        c.c_uint32.from_buffer(self.plan, 20).value = 1  # PLAN_FLAG_VALID
        c.c_uint64.from_buffer(self.plan, 88).value = 0x400123
        c.c_uint64.from_buffer(self.plan, 104).value = 0x1A00
        self.image_segments.value = 1
        self.heap_base.value = 0x402000
        self.heap_limit.value = 0x403000

        self.assertEqual(self.brk(0), 0x402000)
        self.assertEqual(self.current_break.value, 0x402000)

    def test_growth_zeroes_only_new_bytes_and_shrink_defers_zeroing(self) -> None:
        storage = (c.c_uint8 * 16).from_buffer_copy(b"abcdefghijklmnop")
        base = c.addressof(storage)
        self.heap_base.value = base
        self.heap_limit.value = base + len(storage)
        self.current_break.value = base + 4

        self.assertEqual(self.brk(base + 9), base + 9)
        self.assertEqual(bytes(storage), b"abcd\0\0\0\0\0jklmnop")
        self.assertEqual(self.brk(base + 2), base + 2)
        self.assertEqual(bytes(storage), b"abcd\0\0\0\0\0jklmnop")
        self.assertEqual(self.brk(base + 7), base + 7)
        self.assertEqual(bytes(storage), b"ab\0\0\0\0\0\0\0jklmnop")

    def test_invalid_requests_preserve_the_current_break_and_heap_bytes(self) -> None:
        storage = (c.c_uint8 * 8).from_buffer_copy(b"abcdefgh")
        base = c.addressof(storage)
        current = base + 4
        self.heap_base.value = base
        self.heap_limit.value = base + len(storage)
        self.current_break.value = current

        self.assertEqual(self.brk(base - 1), current)
        self.assertEqual(self.brk(base + len(storage) + 1), current)
        self.assertEqual(self.brk(0), current)
        self.assertEqual(self.current_break.value, current)
        self.assertEqual(bytes(storage), b"abcdefgh")


if __name__ == "__main__":
    unittest.main(verbosity=2)
