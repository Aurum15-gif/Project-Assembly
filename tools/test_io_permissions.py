#!/usr/bin/env python3
"""Exercise the Rust iopl/ioperm syscall adapters through the native harness."""
from __future__ import annotations

import ctypes as c
import unittest

import rust_harness


CAP_SYS_RAWIO = 1 << 17
EINVAL = -22
EPERM = -1
EOPNOTSUPP = -95
IOPORT_LIMIT = 65_536


class IoPortPermissionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.library = rust_harness.load()
        if cls.library is None:
            raise unittest.SkipTest("x86-64 Linux Rust host harness is unavailable")
        cls.iopl = cls.library.kernel_user_iopl_compat
        cls.iopl.argtypes = (c.c_uint64,)
        cls.iopl.restype = c.c_int64
        cls.ioperm = cls.library.kernel_user_ioperm_compat
        cls.ioperm.argtypes = (c.c_uint64, c.c_uint64, c.c_uint64)
        cls.ioperm.restype = c.c_int64

    def setUp(self) -> None:
        self.caps = c.c_uint64.in_dll(self.library, "kernel_user_test_effective_caps")
        self.original_caps = self.caps.value
        self.addCleanup(setattr, self.caps, "value", self.original_caps)
        self.caps.value = 0

    def test_iopl_zero_is_a_noop_and_invalid_levels_are_einval(self) -> None:
        self.assertEqual(self.iopl(0), 0)
        self.assertEqual(self.iopl(4), EINVAL)
        self.assertEqual(self.iopl((1 << 32) | 4), EINVAL)

    def test_iopl_raising_requires_rawio_but_never_grants_access(self) -> None:
        self.assertEqual(self.iopl(1), EPERM)
        self.caps.value = CAP_SYS_RAWIO
        self.assertEqual(self.iopl(1), EOPNOTSUPP)
        self.assertEqual(self.iopl(3), EOPNOTSUPP)

    def test_ioperm_rejects_invalid_ranges_before_capability_checks(self) -> None:
        self.assertEqual(self.ioperm(0, 0, 1), EINVAL)
        self.assertEqual(self.ioperm(1, (1 << 64) - 1, 1), EINVAL)
        self.assertEqual(self.ioperm(IOPORT_LIMIT, 1, 1), EINVAL)
        self.assertEqual(self.ioperm(IOPORT_LIMIT - 1, 2, 1), EINVAL)

    def test_ioperm_disable_and_zero_low_word_turn_on_are_noops(self) -> None:
        self.assertEqual(self.ioperm(IOPORT_LIMIT - 1, 1, 0), 0)
        self.assertEqual(self.ioperm(0, IOPORT_LIMIT, 1 << 32), 0)

    def test_ioperm_enable_requires_rawio_but_never_grants_access(self) -> None:
        self.assertEqual(self.ioperm(0, 1, 1), EPERM)
        self.caps.value = CAP_SYS_RAWIO
        self.assertEqual(self.ioperm(0, 1, 1), EOPNOTSUPP)
        self.assertEqual(self.ioperm(0, IOPORT_LIMIT, 1), EOPNOTSUPP)


if __name__ == "__main__":
    unittest.main(verbosity=2)
