#!/usr/bin/env python3
"""Exercise the Rust pipe/pipe2 creation syscall through the native kernel harness."""
from __future__ import annotations

import ctypes as c
import unittest

import rust_harness


FD_TABLE_BYTES = 1024
PIPE_COUNT = 256
PIPE_SIZE = 4112
PIPE_COUNT_OFFSET = 4100
PIPE_READERS_OFFSET = 4104
PIPE_WRITERS_OFFSET = 4105
PIPE_FLAGS_OFFSET = 4106
PIPE_IN_USE_OFFSET = 4107
FD_PIPE_READ = 0x10
FD_PIPE_WRITE = 0x20
FD_CLOEXEC = 0x80
O_NONBLOCK = 0x800
O_CLOEXEC = 0x80000
EINVAL = -22
EFAULT = -14
EMFILE = -24
ENFILE = -23
LOAD_PLAN_BYTES = 848


class PipeCreateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.library = rust_harness.load()
        if cls.library is None:
            raise unittest.SkipTest("x86-64 Linux Rust host harness is unavailable")
        cls.create_pipe = cls.library.kernel_user_pipe_create_compat
        cls.create_pipe.argtypes = (c.c_uint64, c.c_uint32)
        cls.create_pipe.restype = c.c_int64
        cls.fd_state = cls.library.kernel_user_fd_state
        cls.fd_state.argtypes = (c.c_uint64,)
        cls.fd_state.restype = c.c_uint32
        cls.fd_store = cls.library.kernel_user_fd_store
        cls.fd_store.argtypes = (c.c_uint64, c.c_uint32)
        cls.fd_store.restype = None

    def record(self, ctype, name: str):
        value = ctype.in_dll(self.library, name)
        address = c.addressof(value)
        length = c.sizeof(value)
        original = c.string_at(address, length)
        self.addCleanup(c.memmove, address, original, length)
        c.memset(address, 0, length)
        return value

    def setUp(self) -> None:
        self.fd_table = self.record(c.c_uint8 * FD_TABLE_BYTES, "kernel_user_fd_xor")
        self.pipes = self.record(c.c_uint8 * (PIPE_COUNT * PIPE_SIZE), "kernel_user_pipes")
        self.plan = self.record(c.c_uint8 * LOAD_PLAN_BYTES, "kernel_elf64_test_plan")
        self.output = (c.c_uint32 * 2)()
        self.set_writable_plan(c.addressof(self.output), c.sizeof(self.output))

    def set_writable_plan(self, address: int, length: int) -> None:
        # One valid writable PT_LOAD covers the output array. The syscall then
        # performs its normal kernel user-range validation.
        c.c_uint32.from_buffer(self.plan, 16).value = 1  # segment_count
        c.c_uint32.from_buffer(self.plan, 20).value = 1  # PLAN_FLAG_VALID
        c.c_uint64.from_buffer(self.plan, 80 + 8).value = address  # virtual_address
        c.c_uint64.from_buffer(self.plan, 80 + 24).value = length  # memory_size
        c.c_uint32.from_buffer(self.plan, 80 + 32).value = 2  # PF_W

    def test_pipe2_allocates_two_descriptors_and_applies_both_flags(self) -> None:
        result = self.create_pipe(c.addressof(self.output), O_CLOEXEC | O_NONBLOCK)
        self.assertEqual(result, 0)
        self.assertEqual(tuple(self.output), (3, 4))
        self.assertEqual(self.fd_state(3), FD_PIPE_READ | FD_CLOEXEC)
        self.assertEqual(self.fd_state(4), FD_PIPE_WRITE | FD_CLOEXEC)
        row = 0
        self.assertEqual(self.pipes[row * PIPE_SIZE + PIPE_IN_USE_OFFSET], 1)
        self.assertEqual(
            int.from_bytes(bytes(self.pipes[row * PIPE_SIZE + PIPE_COUNT_OFFSET:
                                             row * PIPE_SIZE + PIPE_COUNT_OFFSET + 4]), "little"),
            0,
        )
        self.assertEqual(self.pipes[row * PIPE_SIZE + PIPE_READERS_OFFSET], 1)
        self.assertEqual(self.pipes[row * PIPE_SIZE + PIPE_WRITERS_OFFSET], 1)
        self.assertEqual(self.pipes[row * PIPE_SIZE + PIPE_FLAGS_OFFSET], 3)

    def test_pipe_allocates_first_free_pipe_slot_and_keeps_cloexec_clear(self) -> None:
        for index in range(6):
            self.pipes[index * PIPE_SIZE + PIPE_IN_USE_OFFSET] = 1
        result = self.create_pipe(c.addressof(self.output), 0)
        self.assertEqual(result, 0)
        self.assertEqual(tuple(self.output), (3, 4))
        self.assertEqual(self.fd_state(3), FD_PIPE_READ | 6)
        self.assertEqual(self.fd_state(4), FD_PIPE_WRITE | 6)
        self.assertEqual(self.pipes[6 * PIPE_SIZE + PIPE_IN_USE_OFFSET], 1)
        self.assertEqual(self.pipes[6 * PIPE_SIZE + PIPE_FLAGS_OFFSET], 0)

    def test_invalid_flags_precede_user_pointer_validation(self) -> None:
        self.assertEqual(self.create_pipe(0, 1), EINVAL)
        self.assertEqual(self.create_pipe(0, 0), EFAULT)
        self.assertEqual(self.fd_state(3), 0)
        self.assertTrue(all(
            self.pipes[index * PIPE_SIZE + PIPE_IN_USE_OFFSET] == 0
            for index in range(PIPE_COUNT)
        ))

    def test_missing_descriptor_pair_does_not_allocate_a_pipe(self) -> None:
        for fd in range(4, FD_TABLE_BYTES):
            self.fd_store(fd, 1)
        self.assertEqual(self.create_pipe(c.addressof(self.output), 0), EMFILE)
        self.assertEqual(self.fd_state(3), 0)
        self.assertTrue(all(
            self.pipes[index * PIPE_SIZE + PIPE_IN_USE_OFFSET] == 0
            for index in range(PIPE_COUNT)
        ))

    def test_full_pipe_resource_table_returns_enfile_without_opening_fds(self) -> None:
        for index in range(PIPE_COUNT):
            self.pipes[index * PIPE_SIZE + PIPE_IN_USE_OFFSET] = 1
        self.assertEqual(self.create_pipe(c.addressof(self.output), 0), ENFILE)
        self.assertEqual(self.fd_state(3), 0)
        self.assertEqual(self.fd_state(4), 0)

    def test_close_on_exec_only_sets_descriptor_bits(self) -> None:
        self.assertEqual(self.create_pipe(c.addressof(self.output), O_CLOEXEC), 0)
        self.assertEqual(self.fd_state(3), FD_PIPE_READ | FD_CLOEXEC)
        self.assertEqual(self.pipes[PIPE_FLAGS_OFFSET], 0)

    def test_nonblocking_only_sets_pipe_status_bits(self) -> None:
        self.assertEqual(self.create_pipe(c.addressof(self.output), O_NONBLOCK), 0)
        self.assertEqual(self.fd_state(3), FD_PIPE_READ)
        self.assertEqual(self.pipes[PIPE_FLAGS_OFFSET], 3)


if __name__ == "__main__":
    unittest.main(verbosity=2)
