#!/usr/bin/env python3
"""Exercise the Rust lseek syscall implementation through the native harness."""
from __future__ import annotations

import ctypes as c
import unittest

import rust_harness


FD_EXT4_READ = 0x08
FD_EVENTFD = 0x40
FD_PIPE_READ = 0x10
EBADF = -9
EINVAL = -22
ESPIPE = -29
EOVERFLOW = -75
SEEK_SET = 0
SEEK_CUR = 1
SEEK_END = 2
EXT4_FD_SIZE = 32
EXT4_FD_COUNT = 8
EXT4_FD_IN_USE_OFFSET = 12
EXT4_FD_FILE_NODE_OFFSET = 24
EXT4_FD_FILE_OFFSET_OFFSET = 0
EXT4_NODE_SIZE_OFFSET = 20


class LseekTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.library = rust_harness.load()
        if cls.library is None:
            raise unittest.SkipTest("x86-64 Linux Rust host harness is unavailable")
        cls.seek = cls.library.kernel_user_lseek_host
        cls.seek.argtypes = (c.c_uint64, c.c_uint64, c.c_uint64)
        cls.seek.restype = c.c_int64
        cls.store_fd = cls.library.kernel_user_fd_store
        cls.store_fd.argtypes = (c.c_uint64, c.c_uint32)
        cls.store_fd.restype = None
        cls.files = (c.c_uint8 * (EXT4_FD_COUNT * EXT4_FD_SIZE)).in_dll(
            cls.library, "kernel_user_ext4_files"
        )

    def setUp(self) -> None:
        self.fd = 900
        self.file_index = 4
        self.row_offset = self.file_index * EXT4_FD_SIZE
        for index in range(len(self.files)):
            self.files[index] = 0
        self.store_fd(self.fd, FD_EXT4_READ | self.file_index)
        c.c_uint32.from_buffer(
            self.files, self.row_offset + EXT4_FD_IN_USE_OFFSET
        ).value = 1
        self.node = (c.c_uint8 * 64)()
        self.node_size = 100
        c.c_uint32.from_buffer(self.node, EXT4_NODE_SIZE_OFFSET).value = self.node_size
        c.c_uint64.from_buffer(
            self.files, self.row_offset + EXT4_FD_FILE_NODE_OFFSET
        ).value = c.addressof(self.node)

    def test_regular_file_shared_offset_and_signed_seek_validation(self) -> None:
        self.assertEqual(self.seek(self.fd, 7, SEEK_SET), 7)
        self.assertEqual(self.seek(self.fd, (1 << 64) - 2, SEEK_CUR), 5)
        self.assertEqual(self.seek(self.fd, (1 << 64) - 3, SEEK_END), 97)
        self.assertEqual(self.seek(self.fd, 5, (1 << 32) | SEEK_SET), 5)
        self.assertEqual(self.seek(self.fd, (1 << 64) - 101, SEEK_END), EINVAL)
        self.assertEqual(self.seek(self.fd, 0, 3), EINVAL)
        c.c_uint64.from_buffer(
            self.files, self.row_offset + EXT4_FD_FILE_OFFSET_OFFSET
        ).value = (1 << 63) - 1
        self.assertEqual(self.seek(self.fd, 1, SEEK_CUR), EOVERFLOW)

    def test_descriptor_errors_match_lseek_type_rules(self) -> None:
        self.store_fd(self.fd + 1, 0)
        self.assertEqual(self.seek(self.fd + 1, 0, SEEK_SET), EBADF)
        self.store_fd(self.fd + 2, FD_PIPE_READ)
        self.assertEqual(self.seek(self.fd + 2, 0, SEEK_SET), ESPIPE)
        self.store_fd(self.fd + 3, FD_EVENTFD)
        self.assertEqual(self.seek(self.fd + 3, 0, SEEK_SET), ESPIPE)
        c.c_uint32.from_buffer(
            self.files, self.row_offset + EXT4_FD_IN_USE_OFFSET
        ).value = 0
        self.assertEqual(self.seek(self.fd, 0, SEEK_SET), EBADF)


if __name__ == "__main__":
    unittest.main(verbosity=2)
