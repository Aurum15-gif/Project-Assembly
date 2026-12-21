
#!/usr/bin/env python3
"""Exercise the Rust write(2)/pwrite64(2) dispatcher through the native harness."""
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
EINVAL = -22
ESPIPE = -29

LOAD_PLAN_BYTES = 848
PIPE_COUNT = 8
PIPE_SIZE = 4112
PIPE_COUNT_OFFSET = 4100
PIPE_READERS_OFFSET = 4104
PIPE_IN_USE_OFFSET = 4107
EVENTFD_COUNT = 8
EVENTFD_SIZE = 16
EVENTFD_IN_USE_OFFSET = 13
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


class WriteSyscallTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.library = rust_harness.load()
        if cls.library is None:
            raise unittest.SkipTest("x86-64 Linux Rust host harness is unavailable")
        cls.write = cls.library.kernel_user_write_host
        cls.write.argtypes = (c.c_uint64, c.c_uint64, c.c_uint64)
        cls.write.restype = c.c_int64
        cls.pwrite = cls.library.kernel_user_pwrite64_host
        cls.pwrite.argtypes = (c.c_uint64, c.c_uint64, c.c_uint64, c.c_uint64)
        cls.pwrite.restype = c.c_int64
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
        self.eventfds = self.record(c.c_uint8 * (EVENTFD_COUNT * EVENTFD_SIZE), "kernel_user_eventfds")
        self.ext4_files = self.record(c.c_uint8 * (EXT4_FD_COUNT * EXT4_FD_SIZE), "kernel_user_ext4_files")
        self.namespace = self.record(c.c_uint8 * EXT4_NAMESPACE_BYTES, "ext4_namespace")
        self.dirty_rows = self.record(c.c_uint8 * 128, "ext4_snapshot_dirty_rows")
        self.snapshot_state = self.record(c.c_uint8, "kernel_user_snapshot_dirty")
        self.write_count = self.record(c.c_uint64, "kernel_user_write_count")
        self.plan = self.record(c.c_uint8 * LOAD_PLAN_BYTES, "kernel_elf64_test_plan")

    def set_readable_plan(self, address: int, length: int) -> None:
        # The real Rust segment validator permits reads only from this exact
        # source span; PF_R is the ELF readable-segment bit.
        c.c_uint32.from_buffer(self.plan, 16).value = 1
        c.c_uint32.from_buffer(self.plan, 20).value = 1
        c.c_uint64.from_buffer(self.plan, 80 + 8).value = address
        c.c_uint64.from_buffer(self.plan, 80 + 24).value = length
        c.c_uint32.from_buffer(self.plan, 80 + 32).value = 4

    def install_regular_file(self, fd: int, data, *, offset: int = 0, flags: int = 1) -> int:
        row_offset = NAMESPACE_NODES_OFFSET + REGULAR_ROW_INDEX * NODE_SIZE
        node_address = c.addressof(self.namespace) + row_offset
        c.c_uint32.from_buffer(self.namespace, NAMESPACE_COUNT_OFFSET).value = REGULAR_ROW_INDEX + 1
        c.c_uint32.from_buffer(self.namespace, row_offset + NODE_SIZE_OFFSET).value = len(data)
        c.c_uint64.from_buffer(self.namespace, row_offset + NODE_DATA_OFFSET).value = c.addressof(data)
        c.c_uint32.from_buffer(self.namespace, row_offset + NODE_KIND_OFFSET).value = 1

        descriptor_offset = REGULAR_ROW_INDEX * EXT4_FD_SIZE
        c.c_uint64.from_buffer(self.ext4_files, descriptor_offset).value = offset
        c.c_uint32.from_buffer(self.ext4_files, descriptor_offset + 12).value = 1
        c.c_uint32.from_buffer(self.ext4_files, descriptor_offset + 16).value = flags
        c.c_uint64.from_buffer(self.ext4_files, descriptor_offset + 24).value = node_address
        self.store_fd(fd, FD_EXT4_READ | REGULAR_ROW_INDEX)
        return node_address

    def test_console_write_checks_source_and_keeps_the_4k_short_write_limit(self) -> None:
        self.assertEqual(self.write(1, 0, 0), 0)
        payload = c.create_string_buffer(b"x" * (4096 + 16))
        self.set_readable_plan(c.addressof(payload), 4096)
        self.assertEqual(self.write(1, c.addressof(payload), 4097), 4096)
        self.assertEqual(self.write_count.value, 1)
        self.assertEqual(self.write(1, 0, 1), EFAULT)
        self.assertEqual(self.write_count.value, 1)

    def test_pipe_write_updates_the_real_rust_ring_buffer(self) -> None:
        fd, slot = 30, 2
        row = slot * PIPE_SIZE
        self.store_fd(fd, FD_PIPE_WRITE | slot)
        self.pipes[row + PIPE_IN_USE_OFFSET] = 1
        self.pipes[row + PIPE_READERS_OFFSET] = 1
        payload = c.create_string_buffer(b"pipe")
        self.set_readable_plan(c.addressof(payload), 4)
        self.assertEqual(self.write(fd, c.addressof(payload), 4), 4)
        self.assertEqual(bytes(self.pipes[row : row + 4]), b"pipe")
        self.assertEqual(c.c_uint32.from_buffer(self.pipes, row + PIPE_COUNT_OFFSET).value, 4)

    def test_eventfd_write_adds_the_user_counter_value(self) -> None:
        fd, slot = 31, 3
        row = slot * EVENTFD_SIZE
        self.store_fd(fd, FD_EVENTFD | slot)
        self.eventfds[row + EVENTFD_IN_USE_OFFSET] = 1
        payload = c.c_uint64(7)
        self.set_readable_plan(c.addressof(payload), c.sizeof(payload))
        self.assertEqual(self.write(fd, c.addressof(payload), 8), 8)
        self.assertEqual(c.c_uint64.from_buffer(self.eventfds, row).value, 7)

    def test_regular_write_and_pwrite_share_bytes_but_only_write_advances_offset(self) -> None:
        fd = 32
        data = (c.c_uint8 * 8).from_buffer_copy(b"abcdefgh")
        self.install_regular_file(fd, data, offset=2)
        payload = c.create_string_buffer(b"XY")
        self.set_readable_plan(c.addressof(payload), 2)
        self.assertEqual(self.write(fd, c.addressof(payload), 2), 2)
        self.assertEqual(bytes(data), b"abXYefgh")
        descriptor_offset = REGULAR_ROW_INDEX * EXT4_FD_SIZE
        self.assertEqual(c.c_uint64.from_buffer(self.ext4_files, descriptor_offset).value, 4)
        self.assertEqual(self.snapshot_state.value, 2)
        self.assertEqual(self.dirty_rows[REGULAR_ROW_INDEX] & 1, 1)

        replacement = c.create_string_buffer(b"Z")
        self.set_readable_plan(c.addressof(replacement), 1)
        self.assertEqual(self.pwrite(fd, c.addressof(replacement), 1, 1), 1)
        self.assertEqual(bytes(data), b"aZXYefgh")
        self.assertEqual(c.c_uint64.from_buffer(self.ext4_files, descriptor_offset).value, 4)

    def test_descriptor_and_positional_error_precedence_is_preserved(self) -> None:
        self.assertEqual(self.write(90, 0, 0), EBADF)
        self.store_fd(91, FD_PIPE_READ | 1)
        self.assertEqual(self.write(91, 0, 0), EBADF)
        self.store_fd(92, FD_EXT4_DIR)
        self.assertEqual(self.write(92, 0, 0), EBADF)
        self.assertEqual(self.pwrite(90, 0, 0, 1 << 63), EINVAL)
        self.store_fd(93, FD_PIPE_READ | 1)
        self.assertEqual(self.pwrite(93, 0, 0, 0), ESPIPE)
        self.store_fd(94, FD_EVENTFD | 1)
        self.assertEqual(self.pwrite(94, 0, 0, 0), ESPIPE)
        self.store_fd(95, FD_EXT4_DIR)
        self.assertEqual(self.pwrite(95, 0, 0, 0), EBADF)


if __name__ == "__main__":
    unittest.main(verbosity=2)
