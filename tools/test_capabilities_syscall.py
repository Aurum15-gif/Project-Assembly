#!/usr/bin/env python3
"""Exercise capget(2)/capset(2) through the Rust syscall dispatcher."""
from __future__ import annotations

import ctypes as c
import unittest

import rust_harness


CAPGET = 125
CAPSET = 126
CAPABILITY_VERSION_3 = 0x20080522
ALL_CAPABILITIES = (0x1FF << 32) | 0xFFFFFFFF
CAP_SETPCAP = 1 << 8

EFAULT = -14
EINVAL = -22
EPERM = -1
ESRCH = -3

LOAD_PLAN_BYTES = 848
PF_R = 4
PF_W = 2


class CapabilityHeader(c.Structure):
    _fields_ = [("version", c.c_uint32), ("pid", c.c_int32)]


class CapabilityData(c.Structure):
    _fields_ = [
        ("effective", c.c_uint32),
        ("permitted", c.c_uint32),
        ("inheritable", c.c_uint32),
    ]


class CapabilitySyscallTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.library = rust_harness.load()
        if cls.library is None:
            raise unittest.SkipTest("x86-64 Linux Rust host harness is unavailable")
        cls.call = cls.library.kernel_user_capability_host
        cls.call.argtypes = (c.c_uint64, c.c_uint64, c.c_uint64)
        cls.call.restype = c.c_int64

    def record(self, ctype, name: str):
        value = ctype.in_dll(self.library, name)
        address = c.addressof(value)
        length = c.sizeof(value)
        original = c.string_at(address, length)
        self.addCleanup(c.memmove, address, original, length)
        return value

    def setUp(self) -> None:
        self.plan = self.record(c.c_uint8 * LOAD_PLAN_BYTES, "kernel_elf64_test_plan")
        self.effective = self.record(c.c_uint64, "kernel_user_test_effective_caps")
        self.permitted = self.record(c.c_uint64, "kernel_user_test_permitted_caps")
        self.inheritable = self.record(c.c_uint64, "kernel_user_cap_inheritable")

    def set_caps(self, effective: int, permitted: int, inheritable: int) -> None:
        self.effective.value = effective
        self.permitted.value = permitted
        self.inheritable.value = inheritable

    def caps(self) -> tuple[int, int, int]:
        return (
            self.effective.value,
            self.permitted.value,
            self.inheritable.value,
        )

    def set_user_spans(
        self,
        spans: list[tuple[int, int, int]],
    ) -> None:
        if len(spans) > 16:
            raise ValueError("the ELF load plan has at most 16 program headers")
        c.memset(c.addressof(self.plan), 0, c.sizeof(self.plan))
        c.c_uint32.from_buffer(self.plan, 16).value = len(spans)
        c.c_uint32.from_buffer(self.plan, 20).value = 1  # PLAN_FLAG_VALID
        for index, (address, length, flags) in enumerate(spans):
            segment = 80 + index * 48
            c.c_uint64.from_buffer(self.plan, segment + 8).value = address
            c.c_uint64.from_buffer(self.plan, segment + 24).value = length
            c.c_uint32.from_buffer(self.plan, segment + 32).value = flags

    def header(self, *, version: int = CAPABILITY_VERSION_3, pid: int = 0):
        return CapabilityHeader(version, pid)

    @staticmethod
    def data_for(effective: int, permitted: int, inheritable: int):
        values = [effective, permitted, inheritable]
        low = [value & 0xFFFFFFFF for value in values]
        high = [(value >> 32) & 0xFFFFFFFF for value in values]
        data = (CapabilityData * 2)()
        data[0] = CapabilityData(*low)
        data[1] = CapabilityData(*high)
        return data

    @staticmethod
    def unpack_data(data) -> tuple[int, int, int]:
        low = (data[0].effective, data[0].permitted, data[0].inheritable)
        high = (data[1].effective, data[1].permitted, data[1].inheritable)
        return tuple(low[i] | (high[i] << 32) for i in range(3))

    def header_only_plan(self, header) -> None:
        self.set_user_spans([(c.addressof(header), c.sizeof(header), PF_R | PF_W)])

    def test_capget_returns_all_three_sets_in_linux_low_then_high_word_order(self) -> None:
        effective = (1 << 40) | (1 << 33) | 0x12345678
        permitted = (1 << 40) | (1 << 35) | 0x87654321
        inheritable = (1 << 39) | (1 << 32) | 0xA5A5A5A5
        self.set_caps(effective, permitted, inheritable)

        header = self.header(pid=1)
        output = (CapabilityData * 2)()
        self.set_user_spans([
            (c.addressof(header), c.sizeof(header), PF_R | PF_W),
            (c.addressof(output), c.sizeof(output), PF_W),
        ])

        self.assertEqual(self.call(CAPGET, c.addressof(header), c.addressof(output)), 0)
        self.assertEqual(self.unpack_data(output), (effective, permitted, inheritable))

    def test_capget_null_data_is_a_valid_version_probe(self) -> None:
        header = self.header()
        self.header_only_plan(header)
        self.assertEqual(self.call(CAPGET, c.addressof(header), 0), 0)

    def test_invalid_header_version_is_replaced_before_pid_validation(self) -> None:
        header = self.header(version=0x19980330, pid=-1)
        self.header_only_plan(header)
        self.assertEqual(self.call(CAPGET, c.addressof(header), 0), EINVAL)
        self.assertEqual(header.version, CAPABILITY_VERSION_3)

        header = self.header(version=0x19980330, pid=0)
        self.header_only_plan(header)
        self.assertEqual(self.call(CAPSET, c.addressof(header), 0), EINVAL)
        self.assertEqual(header.version, CAPABILITY_VERSION_3)

    def test_capget_and_capset_keep_their_distinct_pid_error_results(self) -> None:
        header = self.header(pid=-1)
        self.header_only_plan(header)
        self.assertEqual(self.call(CAPGET, c.addressof(header), 0), EINVAL)
        self.assertEqual(self.call(CAPSET, c.addressof(header), 0), EINVAL)

        header = self.header(pid=2)
        self.header_only_plan(header)
        self.assertEqual(self.call(CAPGET, c.addressof(header), 0), ESRCH)
        self.assertEqual(self.call(CAPSET, c.addressof(header), 0), EPERM)

    def test_capget_requires_writable_header_and_complete_output(self) -> None:
        header = self.header()
        data = (CapabilityData * 2)()
        self.set_user_spans([(c.addressof(data), c.sizeof(data), PF_W)])
        self.assertEqual(self.call(CAPGET, c.addressof(header), c.addressof(data)), EFAULT)

        self.header_only_plan(header)
        self.assertEqual(self.call(CAPGET, c.addressof(header), c.addressof(data)), EFAULT)

    def test_capset_requires_a_complete_readable_data_array(self) -> None:
        header = self.header()
        self.header_only_plan(header)
        self.assertEqual(self.call(CAPSET, c.addressof(header), 0), EFAULT)

        data = self.data_for(0, 0, 0)
        self.set_user_spans([
            (c.addressof(header), c.sizeof(header), PF_R | PF_W),
            (c.addressof(data), c.sizeof(data), PF_W),
        ])
        self.assertEqual(self.call(CAPSET, c.addressof(header), c.addressof(data)), EFAULT)

    def test_capset_commits_valid_drop_only_replacements(self) -> None:
        self.set_caps(ALL_CAPABILITIES, ALL_CAPABILITIES, 0)
        requested = (
            (1 << 1) | CAP_SETPCAP,
            (1 << 1) | CAP_SETPCAP | (1 << 9),
            (1 << 2) | (1 << 40),
        )
        header = self.header(pid=1)
        data = self.data_for(*requested)
        self.set_user_spans([
            (c.addressof(header), c.sizeof(header), PF_R | PF_W),
            (c.addressof(data), c.sizeof(data), PF_R),
        ])

        self.assertEqual(self.call(CAPSET, c.addressof(header), c.addressof(data)), 0)
        self.assertEqual(self.caps(), requested)

    def test_capset_denies_new_permitted_and_effective_capabilities_atomically(self) -> None:
        current = (1 << 1, (1 << 1) | (1 << 3), 0)
        self.set_caps(*current)
        header = self.header()
        data = self.data_for(1 << 1, (1 << 1) | (1 << 3) | (1 << 9), 0)
        self.set_user_spans([
            (c.addressof(header), c.sizeof(header), PF_R | PF_W),
            (c.addressof(data), c.sizeof(data), PF_R),
        ])

        self.assertEqual(self.call(CAPSET, c.addressof(header), c.addressof(data)), EPERM)
        self.assertEqual(self.caps(), current)

        data = self.data_for(1 << 5, 1 << 3, 0)
        self.set_user_spans([
            (c.addressof(header), c.sizeof(header), PF_R | PF_W),
            (c.addressof(data), c.sizeof(data), PF_R),
        ])
        self.assertEqual(self.call(CAPSET, c.addressof(header), c.addressof(data)), EPERM)
        self.assertEqual(self.caps(), current)

    def test_capset_enforces_inheritable_subset_without_cap_setpcap(self) -> None:
        current = (1 << 1, (1 << 1) | (1 << 4), 1 << 2)
        self.set_caps(*current)
        header = self.header()
        allowed = self.data_for(
            current[0],
            current[1],
            (1 << 2) | (1 << 4),
        )
        self.set_user_spans([
            (c.addressof(header), c.sizeof(header), PF_R | PF_W),
            (c.addressof(allowed), c.sizeof(allowed), PF_R),
        ])
        self.assertEqual(self.call(CAPSET, c.addressof(header), c.addressof(allowed)), 0)
        allowed_state = self.caps()

        denied = self.data_for(
            allowed_state[0],
            allowed_state[1],
            (1 << 2) | (1 << 6),
        )
        self.set_user_spans([
            (c.addressof(header), c.sizeof(header), PF_R | PF_W),
            (c.addressof(denied), c.sizeof(denied), PF_R),
        ])
        self.assertEqual(self.call(CAPSET, c.addressof(header), c.addressof(denied)), EPERM)
        self.assertEqual(self.caps(), allowed_state)

    def test_capset_masks_bits_above_capability_forty(self) -> None:
        self.set_caps(ALL_CAPABILITIES, ALL_CAPABILITIES, 0)
        header = self.header()
        data = self.data_for(1 << 63, ALL_CAPABILITIES | (1 << 63), 1 << 63)
        self.set_user_spans([
            (c.addressof(header), c.sizeof(header), PF_R | PF_W),
            (c.addressof(data), c.sizeof(data), PF_R),
        ])

        self.assertEqual(self.call(CAPSET, c.addressof(header), c.addressof(data)), 0)
        self.assertEqual(self.caps(), (0, ALL_CAPABILITIES, 0))


if __name__ == "__main__":
    unittest.main(verbosity=2)
