#!/usr/bin/env python3
"""Exercise the Rust read(2) dispatcher through the native kernel harness."""
from __future__ import annotations

import ctypes as c
import unittest

import rust_harness


FD_EXT4_READ = 0x08
FD_EXT4_DIR = 0x04
FD_PIPE_READ = 0x10
FD_PIPE_WRITE = 0x20
FD_EVENTFD = 0x40
EBADF = -9
EFAULT = -14
EISDIR = -21
EINVAL = -22
EAGAIN = -11
ESPIPE = -29
LOAD_PLAN_BYTES = 848
EXT4_FD_COUNT = 8
EXT4_FD_SIZE = 32
EXT4_NAMESPACE_BYTES = 56 + 128 * (64 + 48)
NAMESPACE_COUNT_OFFSET = 48
NAMESPACE_NODES_OFFSET = 56
NODE_SIZE = 64
NODE_SIZE_OFFSET = 20
NODE_DATA_OFFSET = 32
NODE_KIND_OFFSET = 56
REGULAR_ROW_INDEX = 4
PIPE_COUNT = 8
PIPE_SIZE = 4112
PIPE_CAPACITY = 4096
PIPE_HEAD_OFFSET = 4096
PIPE_COUNT_OFFSET = 4100
PIPE_READERS_OFFSET = 4104
PIPE_WRITERS_OFFSET = 4105
PIPE_IN_USE_OFFSET = 4107
EVENTFD_COUNT = 8
EVENTFD_SIZE = 16
EVENTFD_FLAGS_OFFSET = 12
EVENTFD_IN_USE_OFFSET = 13
EVENTFD_SEMAPHORE_FLAG = 1


class ReadSyscallTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.library = rust_harness.load()
        if cls.library is None:
            raise unittest.SkipTest("x86-64 Linux Rust host harness is unavailable")
        cls.read = cls.library.kernel_user_read_host
        cls.read.argtypes = (c.c_uint64, c.c_uint64, c.c_uint64)
        cls.read.restype = c.c_int64
        cls.pread64 = cls.library.kernel_user_pread64_host
        cls.pread64.argtypes = (c.c_uint64, c.c_uint64, c.c_uint64, c.c_uint64)
        cls.pread64.restype = c.c_int64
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
        self.eventfds = self.record(
            c.c_uint8 * (EVENTFD_COUNT * EVENTFD_SIZE), "kernel_user_eventfds"
        )
        self.ext4_files = self.record(
            c.c_uint8 * (EXT4_FD_COUNT * EXT4_FD_SIZE), "kernel_user_ext4_files"
        )
        self.namespace = self.record(c.c_uint8 * EXT4_NAMESPACE_BYTES, "ext4_namespace")
        self.snapshot_state = self.record(c.c_uint8, "kernel_user_snapshot_dirty")
        self.plan = self.record(c.c_uint8 * LOAD_PLAN_BYTES, "kernel_elf64_test_plan")

    def set_writable_plan(self, address: int, length: int) -> None:
        # One writable PT_LOAD makes the real Rust range validator accept only
        # the exact host buffer passed to the syscall.
        c.c_uint32.from_buffer(self.plan, 16).value = 1
        c.c_uint32.from_buffer(self.plan, 20).value = 1
        c.c_uint64.from_buffer(self.plan, 80 + 8).value = address
        c.c_uint64.from_buffer(self.plan, 80 + 24).value = length
        c.c_uint32.from_buffer(self.plan, 80 + 32).value = 2

    def install_regular_file(
        self, fd: int, data, *, file_size: int, offset: int = 0, flags: int = 0
    ) -> None:
        row_offset = NAMESPACE_NODES_OFFSET + REGULAR_ROW_INDEX * NODE_SIZE
        node_address = c.addressof(self.namespace) + row_offset
        c.c_uint32.from_buffer(self.namespace, NAMESPACE_COUNT_OFFSET).value = REGULAR_ROW_INDEX + 1
        c.c_uint32.from_buffer(self.namespace, row_offset + NODE_SIZE_OFFSET).value = file_size
        c.c_uint64.from_buffer(self.namespace, row_offset + NODE_DATA_OFFSET).value = c.addressof(data)
        c.c_uint32.from_buffer(self.namespace, row_offset + NODE_KIND_OFFSET).value = 1

        descriptor_offset = REGULAR_ROW_INDEX * EXT4_FD_SIZE
        c.c_uint64.from_buffer(self.ext4_files, descriptor_offset).value = offset
        c.c_uint32.from_buffer(self.ext4_files, descriptor_offset + 12).value = 1
        c.c_uint32.from_buffer(self.ext4_files, descriptor_offset + 16).value = flags
        c.c_uint64.from_buffer(self.ext4_files, descriptor_offset + 24).value = node_address
        self.store_fd(fd, FD_EXT4_READ | REGULAR_ROW_INDEX)
        self.snapshot_state.value = 2

    def test_pread64_reads_at_the_explicit_offset_without_advancing_the_open_description(self) -> None:
        data = c.create_string_buffer(b"abcdefgh")
        fd = 40
        self.install_regular_file(fd, data, file_size=8, offset=6, flags=0)
        output = c.create_string_buffer(b"--------")
        self.set_writable_plan(c.addressof(output), c.sizeof(output))

        self.assertEqual(self.pread64(fd, c.addressof(output), 3, 2), 3)
        self.assertEqual(output.raw[:3], b"cde")
        descriptor_offset = REGULAR_ROW_INDEX * EXT4_FD_SIZE
        self.assertEqual(c.c_uint64.from_buffer(self.ext4_files, descriptor_offset).value, 6)

    def test_pread64_preserves_offset_and_descriptor_error_precedence(self) -> None:
        self.assertEqual(self.pread64(90, 0, 0, (1 << 64) - 1), EINVAL)
        self.assertEqual(self.pread64(90, 0, 0, 0), EBADF)
        self.store_fd(91, FD_PIPE_READ | 1)
        self.assertEqual(self.pread64(91, 0, 0, 0), ESPIPE)
        self.store_fd(92, FD_PIPE_WRITE | 1)
        self.assertEqual(self.pread64(92, 0, 0, 0), ESPIPE)
        self.store_fd(93, FD_EVENTFD | 1)
        self.assertEqual(self.pread64(93, 0, 0, 0), ESPIPE)
        self.store_fd(94, FD_EXT4_DIR)
        self.assertEqual(self.pread64(94, 0, 0, 0), EISDIR)

    def test_console_read_reports_eof_after_validating_one_byte(self) -> None:
        output = (c.c_uint8 * 8)()
        self.set_writable_plan(c.addressof(output), c.sizeof(output))
        self.assertEqual(self.read(0, 0, 0), 0)
        self.assertEqual(self.read(0, 0, 1), EFAULT)
        self.assertEqual(self.read(0, c.addressof(output), 1), 0)

    def test_descriptor_type_errors_keep_linux_errno_results(self) -> None:
        self.assertEqual(self.read(20, 0, 0), EBADF)
        self.store_fd(20, FD_EXT4_DIR)
        self.assertEqual(self.read(20, 0, 0), EISDIR)
        self.store_fd(21, FD_PIPE_WRITE)
        self.assertEqual(self.read(21, 0, 0), EBADF)
        # The first four ext4 resource rows are reserved for directories.
        self.store_fd(22, FD_EXT4_READ)
        self.assertEqual(self.read(22, 0, 0), EBADF)

    def test_pipe_read_handles_ring_wrap_and_updates_head_and_count(self) -> None:
        fd, slot = 30, 0
        row = slot * PIPE_SIZE
        self.store_fd(fd, FD_PIPE_READ | slot)
        self.pipes[row + PIPE_IN_USE_OFFSET] = 1
        self.pipes[row + PIPE_WRITERS_OFFSET] = 1
        head = PIPE_CAPACITY - 2
        c.c_uint32.from_buffer(self.pipes, row + PIPE_HEAD_OFFSET).value = head
        c.c_uint32.from_buffer(self.pipes, row + PIPE_COUNT_OFFSET).value = 4
        for index, byte in enumerate(b"data"):
            self.pipes[row + ((head + index) & (PIPE_CAPACITY - 1))] = byte

        output = (c.c_uint8 * 8)()
        self.set_writable_plan(c.addressof(output), c.sizeof(output))
        self.assertEqual(self.read(fd, c.addressof(output), len(output)), 4)
        self.assertEqual(bytes(output[:4]), b"data")
        self.assertEqual(
            c.c_uint32.from_buffer(self.pipes, row + PIPE_HEAD_OFFSET).value,
            2,
        )
        self.assertEqual(
            c.c_uint32.from_buffer(self.pipes, row + PIPE_COUNT_OFFSET).value,
            0,
        )

    def test_empty_pipe_distinguishes_live_writer_from_eof(self) -> None:
        fd, slot = 31, 1
        row = slot * PIPE_SIZE
        self.store_fd(fd, FD_PIPE_READ | slot)
        self.pipes[row + PIPE_IN_USE_OFFSET] = 1
        self.pipes[row + PIPE_WRITERS_OFFSET] = 1
        self.assertEqual(self.read(fd, 0, 1), EAGAIN)
        self.pipes[row + PIPE_WRITERS_OFFSET] = 0
        self.assertEqual(self.read(fd, 0, 1), 0)

    def test_eventfd_read_consumes_counter_and_observes_semaphore_mode(self) -> None:
        fd, slot = 32, 0
        row = slot * EVENTFD_SIZE
        self.store_fd(fd, FD_EVENTFD | slot)
        self.eventfds[row + EVENTFD_IN_USE_OFFSET] = 1
        c.c_uint64.from_buffer(self.eventfds, row).value = 9
        output = (c.c_uint8 * 8)()
        self.set_writable_plan(c.addressof(output), c.sizeof(output))
        self.assertEqual(self.read(fd, c.addressof(output), 8), 8)
        self.assertEqual(c.c_uint64.from_buffer(output).value, 9)
        self.assertEqual(c.c_uint64.from_buffer(self.eventfds, row).value, 0)
        self.assertEqual(self.read(fd, c.addressof(output), 8), EAGAIN)
        self.assertEqual(self.read(fd, c.addressof(output), 7), EINVAL)

        semaphore_fd, semaphore_slot = 33, 1
        semaphore_row = semaphore_slot * EVENTFD_SIZE
        self.store_fd(semaphore_fd, FD_EVENTFD | semaphore_slot)
        self.eventfds[semaphore_row + EVENTFD_IN_USE_OFFSET] = 1
        self.eventfds[semaphore_row + EVENTFD_FLAGS_OFFSET] = EVENTFD_SEMAPHORE_FLAG
        c.c_uint64.from_buffer(self.eventfds, semaphore_row).value = 3
        c.memset(c.addressof(output), 0, c.sizeof(output))
        self.assertEqual(self.read(semaphore_fd, c.addressof(output), 8), 8)
        self.assertEqual(c.c_uint64.from_buffer(output).value, 1)
        self.assertEqual(c.c_uint64.from_buffer(self.eventfds, semaphore_row).value, 2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
