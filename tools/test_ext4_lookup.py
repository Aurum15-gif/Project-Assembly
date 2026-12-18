"""Resolve paths in one snapshot with the model and the kernel's NASM lookup."""

import ctypes as c
import unittest

from ext4_model import (ext4_build_namespace, ext4_namespace_lookup,
                        ext4_original_directory_lookup, ext4_discover_regular_row)
from test_ext4_namespace import COPY_BLOCK, CONTEXT_SIZE, HEADER, READ_INODE, ROW, directory, inode



ENOENT, ENOTDIR, ENAMETOOLONG, ELOOP = 2, 20, 36, 40
FOLLOW = 1


def tree(size=4096):
    """/bin/{busybox,sh->busybox}, /tests/run.sh, links that loop or escape."""
    records = {
        2: inode(0o040755, size), 11: inode(0o040755, size), 12: inode(0o040755, size),
        13: inode(0o100755, 5), 14: inode(0o120777, 7, link=b"busybox", blocks=0, flags=0),
        15: inode(0o100644, 3), 16: inode(0o120777, 4, link=b"/bin", blocks=0, flags=0),
        17: inode(0o120777, 4, link=b"loop", blocks=0, flags=0),
        18: inode(0o120777, 9, link=b"../tests/", blocks=0, flags=0),
        19: inode(0o120777, 7, link=b"missing", blocks=0, flags=0),
    }
    blocks = {
        (2, 0): directory(2, 2, (11, b"bin", 2), (12, b"tests", 2), (16, b"usr", 7),
                          (17, b"loop", 7), size=size),
        (11, 0): directory(11, 2, (13, b"busybox", 1), (14, b"sh", 7), (18, b"up", 7),
                           (19, b"dangling", 7), size=size),
        (12, 0): directory(12, 2, (15, b"run.sh", 1), size=size),
        (13, 0): b"ELF!!".ljust(size, b"\0"), (15, 0): b"ok\n".ljust(size, b"\0"),
    }
    return records, blocks


class LookupTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from test_ext4_namespace import NamespaceTests as loader
        loader.setUpClass()
        cls.loader = loader
        cls.lookup = None
        if loader.native is not None:
            cls.lookup = loader.library.ext4_namespace_lookup

    def setUp(self):
        records, blocks = tree()
        self.records, self.blocks = records, blocks
        self.nodes = ext4_build_namespace(records.get, lambda i, n: blocks.get((i, n)))
        self.native = None
        if self.lookup is None:
            return
        self.buffers = {i: c.create_string_buffer(r) for i, r in records.items()}
        address = {c.addressof(b): i for i, b in self.buffers.items()}
        def read(i):
            if i not in records:
                return None
            c.memmove(self.buffers[i], records[i], len(records[i]))
            return c.addressof(self.buffers[i])
        self.read = READ_INODE(read)

        def copy(pointer, logical, destination):
            data = blocks.get((address[pointer], logical))
            if data is None:
                return 1
            c.memmove(destination, data, len(data))
            return 0
        self.copy = COPY_BLOCK(copy)
        self.arena = c.create_string_buffer(65536)
        self.context = c.create_string_buffer(CONTEXT_SIZE)
        HEADER.pack_into(self.context, 0, c.addressof(self.arena), 65536, 0, 4096, 0xFFFFFFFF,
                         1, 0, c.cast(self.read, c.c_void_p).value,
                         c.cast(self.copy, c.c_void_p).value, 0, 128)
        self.assertEqual(self.loader.native(self.context), 0)
        base = c.addressof(self.context) + HEADER.size
        self.rows = {ROW.unpack_from(self.context, HEADER.size + ROW.size * k)[0]: base + ROW.size * k
                     for k in range(len(self.nodes))}
        self.inodes = {v: k for k, v in self.rows.items()}
        self.native = self.lookup
        self.native.argtypes = [c.c_void_p, c.c_void_p, c.c_char_p, c.c_uint32,
                                c.c_void_p, c.POINTER(c.c_uint64), c.c_void_p]
        self.native.restype = c.c_int

    def check(self, path, expected, start=2, follow=False):
        self.assertEqual(ext4_namespace_lookup(self.nodes, start, path, follow=follow),
                         expected, path)
        if self.native is None:
            return
        scratch = c.create_string_buffer(8192)
        out = c.c_uint64(0)
        status = self.native(self.context, self.rows[start], path, FOLLOW if follow else 0,
                             scratch, c.byref(out), None)
        got = -status if status else self.inodes[out.value]
        self.assertEqual(got, expected, path)

    def test_checked_walk_callback(self):
        # The native walker must call the supplied policy before each
        # component and after restarting at a symlink target.
        callback_type = c.CFUNCTYPE(c.c_int64, c.c_void_p, c.c_uint32, c.c_uint32)
        calls = []
        def check_row(pointer, mode, real):
            ino = self.inodes[pointer]
            calls.append((ino, mode, real))
            return -13 if ino == 11 else 0
        callback = callback_type(check_row)
        for path, expected in ((b"/bin", 11), (b"/bin/sh", -13),
                               (b"/bin/..", -13), (b"/usr/sh", -13),
                               (b"/tests/run.sh", 15)):
            self.assertEqual(ext4_namespace_lookup(self.nodes, 2, path, follow=True,
                             search_permission=lambda row: -13 if row.inode == 11 else 0), expected)
            if self.native is None:
                continue
            scratch = c.create_string_buffer(8192)
            out = c.c_uint64()
            calls.clear()
            status = self.native(self.context, self.rows[2], path, 1 | 4 | 8,
                                 scratch, c.byref(out), c.cast(callback, c.c_void_p))
            self.assertEqual(-status if status else self.inodes[out.value], expected)
            self.assertTrue(calls)
            self.assertTrue(all(mode == 1 and real == 1 for _, mode, real in calls))
            if expected == -13:
                self.assertEqual(calls[-1][0], 11)

    def test_streamed_path_walk_uses_disk_not_cached_names(self):
        def lookup(node, name):
            return ext4_original_directory_lookup(
                node, name, block_size=4096, inode_count=0xFFFFFFFF,
                has_filetype=True, read_inode=self.records.get,
                read_block=lambda ino, logical: self.blocks.get((ino, logical)))

        def check(path, expected, follow=False):
            self.assertEqual(ext4_namespace_lookup(self.nodes, 2, path,
                             follow=follow, disk_lookup=lookup), expected)
            if self.native is None:
                return
            scratch = c.create_string_buffer(8192)
            out = c.c_uint64(0)
            status = self.native(self.context, self.rows[2], path,
                                 16 | int(follow), scratch, c.byref(out), None)
            self.assertEqual(-status if status else self.inodes[out.value], expected)
            if status:
                self.assertEqual(out.value, 0)

        check(b"/bin/sh", 13, True)
        check(b"/usr/up/run.sh", 15, True)
        check(b"/nope", -ENOENT)
        check(b"/bin/sh/", -ENOTDIR)
        # Change only the simulated disk. RAM still has /bin.
        self.blocks[2, 0] = directory(2, 2, (11, b"alt", 2), (12, b"tests", 2))
        self.check(b"/bin/sh", 13, follow=True)
        check(b"/bin/sh", -ENOENT, True)
        check(b"/alt/sh", 13, True)
        self.blocks[2, 0] = directory(2, 2, (99, b"unknown", 1))
        check(b"/unknown", -5)
        self.blocks[2, 0] = bytes(4096)
        check(b"/unknown", -5)
        del self.blocks[2, 0]
        check(b"/unknown", -5)
        self.records[2] = inode(0o040755, 8192)
        check(b"/unknown", -5)

    def test_discover_missing_regular_row_without_data_reads(self):
        # The fixture's final queued row is /tests/run.sh. Keep the
        # directory and its reference, but simulate an absent metadata row.
        self.assertEqual(list(self.nodes)[-1], 15)
        original = self.nodes.pop(15)
        if self.native is not None:
            c.c_uint32.from_buffer(self.context, 48).value -= 1
            expected_pointer = self.rows[15]
            self.inodes.pop(expected_pointer)
        reads = []

        def read_inode(number):
            reads.append(number)
            return self.records.get(number)

        def lookup(node, name):
            return ext4_original_directory_lookup(
                node, name, block_size=4096, inode_count=0xFFFFFFFF,
                has_filetype=True, read_inode=self.records.get,
                read_block=lambda ino, logical: self.blocks.get((ino, logical)))

        def discover(parent, number):
            return ext4_discover_regular_row(
                self.nodes, parent, number, read_inode=read_inode)

        def walk(expected):
            self.assertEqual(ext4_namespace_lookup(
                self.nodes, 2, b"/tests/run.sh", disk_lookup=lookup,
                discover=discover), expected)
            if self.native is not None:
                scratch = c.create_string_buffer(8192)
                out = c.c_uint64()
                status = self.native(self.context, self.rows[2], b"/tests/run.sh",
                                     16, scratch, c.byref(out), None)
                self.assertEqual(status, 0 if expected == 15 else 5)
                self.assertEqual(out.value, expected_pointer if expected == 15 else 0)
                self.assertEqual(c.c_uint32.from_buffer(self.context, 48).value,
                                 len(self.nodes))
                if expected == 15:
                    row = ROW.unpack(c.string_at(out.value, ROW.size))
                    self.assertEqual(row[:8], (15, original.mode, original.uid,
                                     original.gid, original.nlink, len(original.data),
                                     original.blocks, 0))
                    self.assertEqual(row[8], self.rows[12])
                    # i_links_count is global: this inode has one visible entry
                    # here but nlink=2, so an undiscovered hardlink stays accounted.
                    self.assertEqual(row[10:], (1, 2))

        # A corrupt inode must not publish a row. Retry the same slot.
        saved = self.records[15]
        self.records[15] = inode(0o040755, 4096)
        walk(-5)
        self.assertNotIn(15, self.nodes)
        self.records[15] = saved
        walk(15)
        self.assertIsNone(self.nodes[15].data)
        self.assertEqual(self.nodes[15].logical_size, len(original.data))
        walk(15)
        self.assertEqual(reads, [15, 15])

    def test_components_dots_and_slashes(self):
        for path, ino in ((b"/", 2), (b"//bin//busybox", 13), (b"bin/./busybox", 13),
                          (b"/../..", 2), (b"tests/../bin/", 11), (b"/tests/run.sh", 15),
                          (b".", 2), (b"bin/..//tests/.", 12)):
            self.check(path, ino)
        self.check(b"busybox", 13, start=11)
        self.check(b"../tests/run.sh", 15, start=11)

    def test_errors(self):
        self.check(b"", -ENOENT)
        self.check(b"/nope", -ENOENT)
        self.check(b"/bin/busybox/", -ENOTDIR)
        self.check(b"/bin/busybox/x", -ENOTDIR)
        self.check(b"/tests/run.sh/.", -ENOTDIR)
        self.check(b"/" + b"a" * 256, -ENAMETOOLONG)
        self.check(b"/" + b"a" * 255, -ENOENT)
        self.check(b"/" * 4096, -ENAMETOOLONG)
        self.check(b"/" * 4095, 2)

    def test_symlinks(self):
        self.check(b"/bin/sh", 14)
        self.check(b"/bin/sh", 13, follow=True)
        self.check(b"/usr/sh", 14)
        self.check(b"/usr/sh", 13, follow=True)
        self.check(b"/usr", 16)
        self.check(b"/usr/", 11)
        self.check(b"/bin/up", 12, follow=True)
        self.check(b"/bin/up/run.sh", 15)
        self.check(b"/usr/up/../bin/sh", 13, follow=True)
        self.check(b"/bin/dangling", 19)
        self.check(b"/bin/dangling", -ENOENT, follow=True)
        self.check(b"/loop", 17)
        self.check(b"/loop", -ELOOP, follow=True)
        self.check(b"/loop/x", -ELOOP)
        self.check(b"/bin/sh/", -ENOTDIR)


if __name__ == "__main__":
    unittest.main()
