"""Resolve paths in one snapshot with the kernel's lookup."""

import ctypes as c
import struct
import unittest

from test_ext4_namespace import SnapshotPathFixture

FOLLOW = 1


class PathResult(c.Structure):
    _fields_ = [("value", c.c_int64), ("status", c.c_uint64)]


class SnapshotPathTests(SnapshotPathFixture):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.lookup = cls.lib.ext4_root_path_lookup
        cls.lookup.argtypes = [c.c_uint64, c.c_int32, c.c_uint32]
        cls.lookup.restype = PathResult

    def call(self, address, fd=-100, flags=0):
        result = self.lookup(address, fd, flags)
        return result.value, result.status

    def walk(self, path, fd=-100, flags=0):
        return self.call(self.paths(path)[0], fd, flags)

    def test_per_segment_reads_stop_at_the_terminator_on_the_process_root(self):
        address, = self.paths(b"child")
        self.map_segments((address, 2, 4), (address + 2, 4, 2))
        self.assertEqual(self.call(address), (-14, 2))
        self.map_segments((address, 5, 4))
        self.assertEqual(self.call(address), (-14, 2))
        self.map_segments((address, 2, 4), (address + 3, 3, 4))
        self.assertEqual(self.call(address), (-14, 2))
        self.assertEqual(self.call(0), (-14, 2))
        self.assertEqual(self.call(2**64 - 1), (-14, 2))
        self.assert_root_pairs(0)
        self.map_segments((address, 2, 4), (address + 2, 4, 4))
        self.assertEqual(self.call(address), (self.row, 0))
        self.assert_root_pairs(1)

    def test_path_and_component_limits_and_mount_publication(self):
        self.assertEqual(self.walk(b""), (-2, 2))
        self.assertEqual(self.walk(b"/" * 4096), (-36, 2))
        self.assertEqual(self.walk(b"x" * 256, flags=2), (-36, 2))
        self.assertEqual(self.walk(b"only/", flags=2), (-2, 2))
        self.assertEqual(self.walk(b"////", flags=6), (-17, 2))
        self.mode.value = 0
        self.assertEqual(self.walk(b"child"), (-2, 2))
        self.mode.value = 0o040755
        self.assert_root_pairs(0)
        self.assertEqual(self.walk(b"/" * 4095), (self.root, 0))
        self.assertEqual(self.walk(b"x" * 255, flags=2), (self.root, 0))
        self.assertEqual((self.name.value, self.length.value), (b"x" * 255, 255))
        self.assert_root_pairs(2)

    def test_absolute_paths_cwd_dirfd_and_descriptor_type_precedence(self):
        self.child_directory()
        self.cwd.value = self.row
        self.assertEqual(self.walk(b"."), (self.row, 0))
        self.assertEqual(self.walk(b".."), (self.root, 0))
        self.assertEqual(self.walk(b"/child", fd=-1), (self.row, 0))
        self.assertEqual(self.walk(b".", fd=-1), (-9, 2))
        self.assertEqual(self.walk(b".", fd=1), (-20, 2))
        for state in (0x0F, 0x14, 0x24, 0x44):
            self.fds[9] = state
            self.assertEqual(self.walk(b".", fd=9), (-20, 2))
        self.fds[9] = 0x87
        self.assertEqual(self.walk(b".", fd=9), (-9, 2))
        struct.pack_into("<QII", self.files, 3 * 32, self.root, 1, 1)
        self.assertEqual(self.walk(b".", fd=9), (self.root, 0))
        self.assert_root_pairs(4)

    def test_parent_search_checks_the_final_directory_and_real_ids(self):
        self.child_directory()
        c.c_uint32.from_address(self.row + 4).value = 0o040700
        self.ids[0] = 1000
        self.assertEqual(self.walk(b"child//new///", flags=6), (self.row, 0))
        self.assertEqual((self.name.value, self.length.value, self.trailing.value),
                         (b"new", 3, 1))
        self.assertEqual(self.walk(b"child/new", flags=2 | 8), (-13, 2))
        self.assertEqual(self.trailing.value, 0)
        self.assertEqual(self.walk(b"new", flags=2), (self.root, 0))
        self.assertEqual(self.name.value, b"new")
        self.assert_root_pairs(3)

    def test_symlink_follow_policy_and_distinct_corruption_return(self):
        self.entries((11, b"child", 7))
        self.data.value = self.base + 1024
        c.memmove(self.data.value, b"/", 1)
        self.size.value = 1
        c.c_uint32.from_address(self.row + 56).value = 7
        self.assertEqual(self.walk(b"child"), (self.row, 0))
        self.assertEqual(self.walk(b"child", flags=FOLLOW), (self.root, 0))
        self.assertEqual(self.walk(b"child/new", flags=2), (self.root, 0))
        self.assertEqual(self.walk(b"missing"), (-2, 2))
        c.c_uint16.from_address(self.base + 4).value = 0
        self.assertEqual(self.walk(b"child"), (0, 1))
        self.assert_root_pairs(5)

    def test_walks_use_what_is_in_memory_and_restore_the_root_on_failure(self):
        for dirty in (0, 1):
            self.state.value = dirty
            self.reads.clear()
            self.assertEqual(self.walk(b"child"), (self.row, 0))
            self.assertEqual(self.reads, [])
        self.evict()
        self.assertEqual(self.walk(b"child"), (0, 1))
        self.sparse.value = 1
        self.assertEqual(self.walk(b"child"), (self.row, 0))
        self.assertEqual(self.reads[-1], ("inode", 11, 7))
        self.assert_root_pairs(4)


if __name__ == "__main__":
    unittest.main()
