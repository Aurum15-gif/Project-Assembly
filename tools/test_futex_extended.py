#!/usr/bin/env python3
"""Exercise the Rust futex_waitv and futex2_wait syscall helpers."""
from __future__ import annotations

import ctypes as c
import unittest

import rust_harness


FUTEX_32 = 2
FUTEX_PRIVATE = 128
ETIMEDOUT = -110
EAGAIN = -11
EINVAL = -22


class Waiter(c.Structure):
    _fields_ = [
        ("value", c.c_uint64),
        ("address", c.c_uint64),
        ("flags", c.c_uint32),
        ("reserved", c.c_uint32),
    ]


class FutexExtendedTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.library = rust_harness.load()
        if cls.library is None:
            raise unittest.SkipTest("x86-64 Linux Rust host harness is unavailable")
        cls.waitv = cls.library.kernel_user_futex_waitv_host
        cls.waitv.argtypes = (
            c.c_uint64, c.c_uint64, c.c_uint64, c.c_uint64, c.c_uint64
        )
        cls.waitv.restype = c.c_int64
        cls.futex2 = cls.library.kernel_user_futex2_wait_host
        cls.futex2.argtypes = (
            c.c_uint64, c.c_uint64, c.c_uint64,
            c.c_uint64, c.c_uint64, c.c_uint64,
        )
        cls.futex2.restype = c.c_int64

    def test_waitv_matches_all_words_or_returns_eagain_for_any_mismatch(self) -> None:
        first = c.c_uint32(0x12345678)
        second = c.c_uint32(0xABCDEF01)
        entries = (Waiter * 2)(
            Waiter(first.value, c.addressof(first), FUTEX_32, 0),
            Waiter(second.value, c.addressof(second), FUTEX_32 | FUTEX_PRIVATE, 0),
        )
        address = c.addressof(entries)
        self.assertEqual(self.waitv(address, 2, 0, 0, 99), ETIMEDOUT)
        second.value ^= 1
        self.assertEqual(self.waitv(address, 2, 0, 0, 0), EAGAIN)

    def test_waitv_checks_entry_metadata_and_accepts_private_flag(self) -> None:
        word = c.c_uint32(7)
        entries = (Waiter * 1)(
            Waiter(7, c.addressof(word), FUTEX_32 | FUTEX_PRIVATE, 0)
        )
        self.assertEqual(self.waitv(c.addressof(entries), 1, 0, 0, 0), ETIMEDOUT)
        entries[0].flags = 1
        self.assertEqual(self.waitv(c.addressof(entries), 1, 0, 0, 0), EINVAL)
        entries[0].flags = FUTEX_32
        entries[0].reserved = 1
        self.assertEqual(self.waitv(c.addressof(entries), 1, 0, 0, 0), EINVAL)
        entries[0].reserved = 0
        entries[0].address += 1
        self.assertEqual(self.waitv(c.addressof(entries), 1, 0, 0, 0), EINVAL)

    def test_waitv_validates_counts_flags_and_clock(self) -> None:
        word = c.c_uint32(9)
        entries = (Waiter * 1)(Waiter(9, c.addressof(word), FUTEX_32, 0))
        address = c.addressof(entries)
        self.assertEqual(self.waitv(address, 0, 0, 0, 0), EINVAL)
        self.assertEqual(self.waitv(address, 129, 0, 0, 0), EINVAL)
        self.assertEqual(self.waitv(address, 1, 1, 0, 0), EINVAL)
        self.assertEqual(self.waitv(address, 1, 0, 1, 2), EINVAL)
        self.assertEqual(
            self.waitv(address, (1 << 32) | 1, 1 << 32, 0, (1 << 32) | 99),
            ETIMEDOUT,
        )

    def test_futex2_wait_checks_value_flags_alignment_mask_and_clock(self) -> None:
        word = c.c_uint32(0x13579BDF)
        address = c.addressof(word)
        self.assertEqual(
            self.futex2(address, 0xFFFFFFFF13579BDF, 0xFFFFFFFF, FUTEX_32, 1, 1),
            ETIMEDOUT,
        )
        self.assertEqual(self.futex2(address, 1, 1, FUTEX_32, 0, 0), EAGAIN)
        self.assertEqual(self.futex2(address, word.value, 0, FUTEX_32, 0, 0), EINVAL)
        self.assertEqual(self.futex2(address, word.value, 1, 0, 0, 0), EINVAL)
        self.assertEqual(
            self.futex2(address, word.value, 1, FUTEX_32 | (1 << 32), 0, 0),
            EINVAL,
        )
        self.assertEqual(self.futex2(address + 1, 0, 1, FUTEX_32, 0, 0), EINVAL)
        self.assertEqual(self.futex2(address, 0, 1, FUTEX_32, 0, 2), EINVAL)

    def test_futex2_accepts_private_flag_and_ignores_timeout(self) -> None:
        word = c.c_uint32(0x55667788)
        self.assertEqual(
            self.futex2(
                c.addressof(word), word.value, 1,
                FUTEX_32 | FUTEX_PRIVATE, (1 << 64) - 1, 0
            ),
            ETIMEDOUT,
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
