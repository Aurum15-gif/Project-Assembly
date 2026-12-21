#!/usr/bin/env python3
"""Exercise positional vectored syscall routing through the Rust host dispatcher."""
from __future__ import annotations

import ctypes as c
import unittest

import rust_harness


PREADV = 295
PWRITEV = 296
PREADV2 = 327
PWRITEV2 = 328

FD_EXT4_READ = 0x08
FD_EXT4_DIR = 0x04
FD_PIPE_READ = 0x10
FD_PIPE_WRITE = 0x20
FD_EVENTFD = 0x40

EBADF = -9
EINVAL = -22
EOPNOTSUPP = -95
ESPIPE = -29

LOAD_PLAN_BYTES = 848
PIPE_COUNT = 8
PIPE_SIZE = 4112
PIPE_CAPACITY = 4096
PIPE_HEAD_OFFSET = 4096
PIPE_COUNT_OFFSET = 4100
PIPE_WRITERS_OFFSET = 4105
PIPE_IN_USE_OFFSET = 4107

PF_W = 2
PF_R = 4
U64_MAX = (1 << 64) - 1


class Iovec(c.Structure):
    _fields_ = [("base", c.c_uint64), ("length", c.c_uint64)]


class PositionalVectorSyscallTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.library = rust_harness.load()
        if cls.library is None:
            raise unittest.SkipTest("x86-64 Linux Rust host harness is unavailable")
        cls.call_positional = cls.library.kernel_user_positional_vector_host
        cls.call_positional.argtypes = (c.c_uint64,) * 7
        cls.call_positional.restype = c.c_int64
        cls.store_fd = cls.library.kernel_user_fd_store
        cls.store_fd.argtypes = (c.c_uint64, c.c_uint32)
        cls.store_fd.restype = None

    def record(self, ctype, name: str):
        value = ctype.in_dll(self.library, name)
        address = c.addressof(value)
        length = c.sizeof(value)
        original = c.string_at(address, length)
        self.addCleanup(c.memmove, address, original, length)
        c.memset(address, 0, length)
        return value

    def setUp(self) -> None:
        self.fd_table = self.record(c.c_uint8 * 1024, "kernel_user_fd_xor")
        self.pipes = self.record(c.c_uint8 * (PIPE_COUNT * PIPE_SIZE), "kernel_user_pipes")
        self.plan = self.record(c.c_uint8 * LOAD_PLAN_BYTES, "kernel_elf64_test_plan")

    def call(
        self,
        syscall: int,
        fd: int,
        iovecs: int = 0,
        count: int = 0,
        offset_low: int = 0,
        offset_high: int = 0,
        flags: int = 0,
    ) -> int:
        return self.call_positional(
            syscall, fd, iovecs, count, offset_low, offset_high, flags
        )

    def set_user_spans(self, spans: list[tuple[int, int, int]]) -> None:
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

    def set_read_pipe(self, fd: int, slot: int, data: bytes, head: int) -> int:
        row = slot * PIPE_SIZE
        self.store_fd(fd, FD_PIPE_READ | slot)
        self.pipes[row + PIPE_IN_USE_OFFSET] = 1
        self.pipes[row + PIPE_WRITERS_OFFSET] = 1
        c.c_uint32.from_buffer(self.pipes, row + PIPE_HEAD_OFFSET).value = head
        c.c_uint32.from_buffer(self.pipes, row + PIPE_COUNT_OFFSET).value = len(data)
        for index, byte in enumerate(data):
            self.pipes[row + ((head + index) & (PIPE_CAPACITY - 1))] = byte
        return row

    def test_preadv2_position_minus_one_reuses_rust_readv_pipe_scatter(self) -> None:
        fd, slot = 30, 2
        data = b"rust!!"
        head = PIPE_CAPACITY - 3
        row = self.set_read_pipe(fd, slot, data, head)

        output = (c.c_uint8 * len(data))()
        vectors = (Iovec * 1)(Iovec(c.addressof(output), len(output)))
        self.set_user_spans([
            (c.addressof(vectors), c.sizeof(vectors), PF_R),
            (c.addressof(output), c.sizeof(output), PF_W),
        ])

        self.assertEqual(
            self.call(PREADV2, fd, c.addressof(vectors), 1, U64_MAX, U64_MAX, 0),
            len(data),
        )
        self.assertEqual(bytes(output), data)
        self.assertEqual(
            c.c_uint32.from_buffer(self.pipes, row + PIPE_HEAD_OFFSET).value,
            (head + len(data)) & (PIPE_CAPACITY - 1),
        )
        self.assertEqual(
            c.c_uint32.from_buffer(self.pipes, row + PIPE_COUNT_OFFSET).value,
            0,
        )

    def test_v2_flags_are_rejected_before_offset_or_descriptor_checks(self) -> None:
        self.assertEqual(
            self.call(PREADV2, 90, 0, 0, U64_MAX, U64_MAX, 0x80),
            EOPNOTSUPP,
        )
        self.assertEqual(
            self.call(PWRITEV2, 90, 0, 0, U64_MAX, U64_MAX, 0x80),
            EOPNOTSUPP,
        )

    def test_positional_offset_and_descriptor_error_precedence_matches_assembly(self) -> None:
        self.assertEqual(self.call(PREADV, 90, offset_low=U64_MAX), EINVAL)
        self.assertEqual(self.call(PWRITEV, 90, offset_low=U64_MAX), EINVAL)
        self.assertEqual(self.call(PREADV, 90, offset_low=0), EBADF)
        self.assertEqual(self.call(PWRITEV, 90, offset_low=0), EBADF)

        self.store_fd(91, FD_EXT4_READ | 4)
        self.assertEqual(self.call(PREADV, 91, offset_low=0), EOPNOTSUPP)
        self.assertEqual(self.call(PWRITEV, 91, offset_low=0), EOPNOTSUPP)
        self.assertEqual(self.call(PREADV2, 91, offset_low=0), EOPNOTSUPP)
        self.assertEqual(self.call(PWRITEV2, 91, offset_low=0), EOPNOTSUPP)

        self.store_fd(92, FD_PIPE_READ | 1)
        self.assertEqual(self.call(PREADV, 92, offset_low=0), ESPIPE)
        self.assertEqual(self.call(PREADV2, 92, offset_low=0), ESPIPE)
        self.store_fd(93, FD_PIPE_WRITE | 1)
        self.assertEqual(self.call(PWRITEV, 93, offset_low=0), ESPIPE)
        self.assertEqual(self.call(PWRITEV2, 93, offset_low=0), ESPIPE)
        self.store_fd(94, FD_EVENTFD | 1)
        self.assertEqual(self.call(PREADV, 94, offset_low=0), ESPIPE)
        self.store_fd(95, FD_EXT4_DIR)
        self.assertEqual(self.call(PREADV, 95, offset_low=0), ESPIPE)


if __name__ == "__main__":
    unittest.main(verbosity=2)
